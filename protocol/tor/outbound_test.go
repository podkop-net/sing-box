//go:build !windows

package tor_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/tor"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The test program is run again as a tor (fakeTor) and as an engine to be killed (engine).
func TestMain(m *testing.M) {
	switch {
	case os.Getenv("FAKE_TOR") != "":
		fakeTor(os.Getenv("FAKE_TOR"), os.Args[1:])
	case os.Getenv("FAKE_ENGINE") != "":
		engine(os.Getenv("FAKE_ENGINE"))
	default:
		os.Exit(m.Run())
	}
}

const torAnswer = "through tor\n"

// fakeTor does what tor does as far as the outbound sees it. The file "mode" of its directory
// tells how it behaves, "starts" and "commands" what happened to it.
func fakeTor(directory string, arguments []string) {
	note := func(name string, line string) {
		file, err := os.OpenFile(filepath.Join(directory, name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintln(file, line)
			file.Close()
		}
	}
	argument := func(name string) string {
		if index := slices.Index(arguments, name); index >= 0 && index+1 < len(arguments) {
			return arguments[index+1]
		}
		return ""
	}
	note("starts", fmt.Sprint(time.Now().UnixMilli(), " ", os.Getpid(), " ", strings.Join(arguments, " ")))
	content, _ := os.ReadFile(filepath.Join(directory, "mode"))
	mode, value, _ := strings.Cut(strings.TrimSpace(string(content)), " ")
	delay, _ := time.ParseDuration(value)
	switch mode {
	case "exit":
		fmt.Println("Dec 22 10:00:00.000 [warn] Failed to parse/validate config: Unknown option 'Foo'.  Failing.")
		fmt.Println("Dec 22 10:00:00.000 [err] Reading config failed--see warnings above.")
		os.Exit(1)
	case "never":
		time.Sleep(time.Hour)
	case "slow":
		time.Sleep(delay)
	case "dies":
		time.AfterFunc(delay, func() { os.Exit(3) })
	case "stubborn":
		signal.Ignore(syscall.SIGTERM)
	}
	socksListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(2)
	}
	go func() {
		for {
			conn, err := socksListener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				reader := bufio.NewReader(conn)
				// one method, then CONNECT to a name or an IPv4 address
				io.ReadFull(reader, make([]byte, 3))
				conn.Write([]byte{5, 0})
				request := make([]byte, 5)
				io.ReadFull(reader, request)
				rest := 5
				if request[3] == 3 {
					rest = int(request[4]) + 2
				}
				io.ReadFull(reader, make([]byte, rest))
				conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				io.WriteString(conn, torAnswer)
				io.Copy(io.Discard, reader)
			}()
		}
	}()
	controlListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		os.Exit(2)
	}
	portFile := argument("--ControlPortWriteToFile")
	os.WriteFile(portFile+".tmp", []byte("PORT="+controlListener.Addr().String()+"\n"), 0o600)
	os.Rename(portFile+".tmp", portFile)
	owned := false
	for {
		conn, err := controlListener.Accept()
		if err != nil {
			os.Exit(2)
		}
		reader := bufio.NewReader(conn)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				break
			}
			line = strings.TrimSpace(line)
			note("commands", line)
			command, _, _ := strings.Cut(line, " ")
			switch command {
			case "PROTOCOLINFO":
				io.WriteString(conn, "250-PROTOCOLINFO 1\r\n250-AUTH METHODS=NULL\r\n250-VERSION Tor=\"0.4.8.0\"\r\n250 OK\r\n")
				continue
			case "TAKEOWNERSHIP":
				owned = true
			case "SETCONF":
				if strings.Contains(line, "Wrong=") {
					io.WriteString(conn, "552 Unrecognized option: Unknown option 'Wrong'.  Failing.\r\n")
					continue
				}
			case "GETINFO":
				io.WriteString(conn, "250-net/listeners/socks=\""+socksListener.Addr().String()+"\"\r\n250 OK\r\n")
				continue
			}
			io.WriteString(conn, "250 OK\r\n")
		}
		if owned && mode != "stubborn" {
			os.Exit(0)
		}
	}
}

// torStand is a directory with a program named tor that is the fake one.
type torStand struct {
	t         *testing.T
	directory string
	program   string
	temporary string
	// experimental is what the configuration has beside the cache file
	experimental string
	// target answers "direct" to the outbound direct
	target string
	logged *logged
	box    *box.Box
	ctx    context.Context
}

func newTorStand(t *testing.T, mode string) *torStand {
	directory := t.TempDir()
	self, err := os.Executable()
	require.NoError(t, err)
	stand := &torStand{t: t, directory: directory, program: filepath.Join(directory, "tor"), temporary: filepath.Join(directory, "temporary"), logged: new(logged)}
	require.NoError(t, os.WriteFile(stand.program, []byte("#!/bin/sh\nFAKE_TOR='"+directory+"' exec '"+self+"' \"$@\"\n"), 0o700))
	require.NoError(t, os.Mkdir(stand.temporary, 0o700))
	t.Setenv("TMPDIR", stand.temporary)
	stand.mode(mode)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			io.WriteString(conn, "direct\n")
			conn.Close()
		}
	}()
	stand.target = listener.Addr().String()
	t.Cleanup(func() {
		// whatever a test left
		for _, start := range stand.starts() {
			syscall.Kill(start.pid, syscall.SIGKILL)
		}
	})
	return stand
}

func (s *torStand) mode(mode string) {
	require.NoError(s.t, os.WriteFile(filepath.Join(s.directory, "mode"), []byte(mode), 0o600))
}

func (s *torStand) lines(name string) []string {
	content, _ := os.ReadFile(filepath.Join(s.directory, name))
	return strings.FieldsFunc(string(content), func(r rune) bool { return r == '\n' })
}

type torStart struct {
	at        time.Time
	pid       int
	arguments string
}

func (s *torStand) starts() []torStart {
	var starts []torStart
	for _, line := range s.lines("starts") {
		fields := strings.SplitN(line, " ", 3)
		at, _ := strconv.ParseInt(fields[0], 10, 64)
		pid, _ := strconv.Atoi(fields[1])
		starts = append(starts, torStart{time.UnixMilli(at), pid, fields[2]})
	}
	return starts
}

// runs tells whether the process is there and no zombie.
func runs(pid int) bool {
	content, err := os.ReadFile(fmt.Sprint("/proc/", pid, "/stat"))
	if os.IsNotExist(err) {
		if _, noProc := os.Stat("/proc/self/stat"); noProc != nil {
			return syscall.Kill(pid, 0) == nil
		}
		return false
	}
	_, state, _ := strings.Cut(string(content), ") ")
	return err == nil && !strings.HasPrefix(state, "Z")
}

type logged struct {
	access sync.Mutex
	lines  []string
}

func (l *logged) WriteMessage(level log.Level, message string) {
	l.access.Lock()
	defer l.access.Unlock()
	l.lines = append(l.lines, log.FormatLevel(level)+" "+message)
}

func (l *logged) with(text string) []string {
	l.access.Lock()
	defer l.access.Unlock()
	return slices.DeleteFunc(slices.Clone(l.lines), func(line string) bool { return !strings.Contains(line, text) })
}

func torOutbound(program string, more string) string {
	return `{"type": "tor", "tag": "tor", "executable_path": "` + program + `"` + more + `}`
}

func torBox(directory string, experimental string, outbounds string, writer log.PlatformWriter) (*box.Box, context.Context, error) {
	registry := include.OutboundRegistry()
	tor.RegisterOutbound(registry)
	ctx := service.ContextWith(context.Background(), deprecated.NewStderrManager(log.StdLogger()))
	ctx = box.Context(ctx, include.InboundRegistry(), registry, include.EndpointRegistry(), include.DNSTransportRegistry(), include.ServiceRegistry(), include.CertificateProviderRegistry())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{"log": {"level": "debug"}, "experimental": {"cache_file": {"enabled": true, "path": "`+directory+`/cache.db"}`+experimental+`}, "outbounds": [{"type": "direct", "tag": "direct"}, `+outbounds+`]}`))
	if err != nil {
		return nil, nil, err
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options, PlatformLogWriter: writer})
	return instance, ctx, err
}

// start starts the box and returns how long that took.
func (s *torStand) start(more string) time.Duration {
	instance, ctx, err := torBox(s.t.TempDir(), s.experimental, torOutbound(s.program, more), s.logged)
	require.NoError(s.t, err)
	s.t.Cleanup(func() { instance.Close() })
	started := time.Now()
	require.NoError(s.t, instance.Start())
	s.box, s.ctx = instance, ctx
	return time.Since(started)
}

// ask connects through the outbound and returns the line that comes back.
func (s *torStand) ask(through string) (string, error) {
	outbound, loaded := s.box.Outbound().Outbound(through)
	require.True(s.t, loaded)
	destination := M.ParseSocksaddr(s.target)
	if through == "tor" {
		destination = M.ParseSocksaddr("example.org:80")
	}
	conn, err := outbound.DialContext(context.Background(), N.NetworkTCP, destination)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	return bufio.NewReader(conn).ReadString('\n')
}

func (s *torStand) directWorks() {
	s.t.Helper()
	answer, err := s.ask("direct")
	require.NoError(s.t, err)
	require.Equal(s.t, "direct\n", answer)
}

func (s *torStand) torWorks() {
	s.t.Helper()
	require.EventuallyWithT(s.t, func(c *assert.CollectT) {
		answer, err := s.ask("tor")
		require.NoError(c, err)
		require.Equal(c, torAnswer, answer)
	}, 20*time.Second, 20*time.Millisecond)
}

func (s *torStand) temporaryDirectories() []string {
	entries, err := os.ReadDir(s.temporary)
	require.NoError(s.t, err)
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// A tor that needs 3 s to open its control port: the engine starts without it, a connection
// waits for it.
func TestSlowTorDoesNotHoldTheStart(t *testing.T) {
	stand := newTorStand(t, "slow 3s")
	require.Less(t, stand.start(""), 2*time.Second)
	stand.directWorks()
	asked := time.Now()
	answer, err := stand.ask("tor")
	require.NoError(t, err)
	require.Equal(t, torAnswer, answer)
	require.Greater(t, time.Since(asked), 2*time.Second)
	stand.directWorks()
	require.Len(t, stand.starts(), 1)
	require.Len(t, stand.logged.with("tor is ready after "), 1)
	require.NoError(t, stand.box.Close())
	require.False(t, runs(stand.starts()[0].pid))
	require.Empty(t, stand.temporaryDirectories())
}

// A tor that never opens its control port, and one that is not there: only what goes through it
// fails, with the reason.
func TestTorNeverReady(t *testing.T) {
	t.Cleanup(tor.SlowStart(300 * time.Millisecond))
	stand := newTorStand(t, "never")
	stand.start("")
	stand.directWorks()
	asked := time.Now()
	_, err := stand.ask("tor")
	require.ErrorContains(t, err, "tor is starting")
	require.InDelta(t, 5, time.Since(asked).Seconds(), 1, "for as long as a connect may take")
	require.Len(t, stand.logged.with("tor is slow"), 1)
	require.Len(t, stand.starts(), 1, "it still runs")
	stand.directWorks()
	closed := time.Now()
	require.NoError(t, stand.box.Close())
	require.Less(t, time.Since(closed), 2*time.Second)
	require.False(t, runs(stand.starts()[0].pid))
	require.Empty(t, stand.temporaryDirectories())
}

func TestTorMissing(t *testing.T) {
	stand := newTorStand(t, "ok")
	program := stand.program
	stand.program += "-away/tor"
	stand.start("")
	stand.directWorks()
	asked := time.Now()
	require.Eventually(t, func() bool { return len(stand.logged.with("tor does not run")) == 1 }, 5*time.Second, 10*time.Millisecond)
	_, err := stand.ask("tor")
	require.ErrorContains(t, err, "tor is not running: ")
	require.ErrorContains(t, err, "no such file or directory")
	require.Less(t, time.Since(asked), 5*time.Second, "tor is not started again within the wait")
	// it is installed: no start of the engine is needed
	require.NoError(t, os.Mkdir(filepath.Dir(stand.program), 0o700))
	require.NoError(t, os.Rename(program, stand.program))
	stand.torWorks()
}

// A tor that dies is started again; what goes through it fails meanwhile, and nothing else.
func TestTorThatDies(t *testing.T) {
	t.Cleanup(tor.Pauses(6*time.Second, time.Minute))
	stand := newTorStand(t, "ok")
	stand.start("")
	stand.torWorks()
	first := stand.starts()[0]
	require.NoError(t, syscall.Kill(first.pid, syscall.SIGKILL))
	require.Eventually(t, func() bool { return len(stand.logged.with("tor does not run")) == 1 }, 2*time.Second, 10*time.Millisecond)
	_, err := stand.ask("tor")
	require.ErrorContains(t, err, "tor is not running: it ended (signal: killed)")
	stand.directWorks()
	require.Eventually(t, func() bool { return len(stand.starts()) == 2 }, 10*time.Second, 10*time.Millisecond)
	stand.torWorks()
	second := stand.starts()[1]
	require.InDelta(t, 6, second.at.Sub(first.at).Seconds(), 2)
	directory := func(start torStart) string {
		_, rest, _ := strings.Cut(start.arguments, "--DataDirectory ")
		path, _, _ := strings.Cut(rest, " ")
		return path
	}
	require.Equal(t, directory(first), directory(second), "the data directory is kept between the starts")
	require.Len(t, stand.temporaryDirectories(), 1)
}

// The pause doubles up to the longest, for a tor that does not start and for one that dies
// right after it was ready; the log tells the same reason no more then.
func TestTorPausesGrow(t *testing.T) {
	for _, mode := range []string{"exit", "dies 50ms"} {
		t.Run(mode, func(t *testing.T) {
			t.Cleanup(tor.Pauses(100*time.Millisecond, 800*time.Millisecond))
			stand := newTorStand(t, mode)
			stand.start("")
			require.Eventually(t, func() bool { return len(stand.starts()) >= 10 }, 30*time.Second, 20*time.Millisecond)
			starts := stand.starts()
			for i, least := range []int{100, 200, 400, 800, 800, 800, 800, 800, 800} {
				between := starts[i+1].at.Sub(starts[i].at)
				require.GreaterOrEqual(t, between, time.Duration(least)*time.Millisecond, i)
				require.Less(t, between, time.Duration(least)*time.Millisecond+2*time.Second, i)
			}
			stand.directWorks()
			reason := "it ended (exit status 3)"
			if mode == "exit" {
				reason = "it ended (exit status 1): Failed to parse/validate config: Unknown option 'Foo'.  Failing."
			}
			if mode == "exit" {
				_, err := stand.ask("tor")
				require.ErrorContains(t, err, reason)
			}
			errors := slices.DeleteFunc(stand.logged.with("tor does not run: "+reason), func(line string) bool { return !strings.HasPrefix(line, "error ") })
			require.Len(t, errors, 4)
			require.Contains(t, errors[3], "started again every 800ms")
			// it recovers by itself
			stand.mode("ok")
			stand.torWorks()
		})
	}
}

// A hundred tors that end leave nothing in this process.
func TestTorManyStarts(t *testing.T) {
	t.Cleanup(tor.Pauses(time.Millisecond, time.Millisecond))
	stand := newTorStand(t, "exit")
	stand.start("")
	count := func() (goroutines int, threads int, files int) {
		status, _ := os.ReadFile("/proc/self/status")
		_, rest, _ := strings.Cut(string(status), "Threads:")
		fmt.Sscan(rest, &threads)
		entries, _ := os.ReadDir("/proc/self/fd")
		return runtime.NumGoroutine(), threads, len(entries)
	}
	starts := func(number int) {
		require.Eventually(t, func() bool { return len(stand.starts()) >= number }, 60*time.Second, 10*time.Millisecond)
	}
	starts(10)
	goroutinesBefore, threadsBefore, filesBefore := count()
	starts(110)
	goroutines, threads, files := count()
	t.Log("goroutines ", goroutinesBefore, " -> ", goroutines, ", threads ", threadsBefore, " -> ", threads, ", files ", filesBefore, " -> ", files)
	require.InDelta(t, goroutinesBefore, goroutines, 10)
	require.InDelta(t, threadsBefore, threads, 10)
	require.InDelta(t, filesBefore, files, 10)
	require.Len(t, stand.temporaryDirectories(), 1)
}

// A tor that does not take SIGTERM is killed.
func TestStubbornTorIsKilled(t *testing.T) {
	stand := newTorStand(t, "stubborn")
	stand.start("")
	stand.torWorks()
	closed := time.Now()
	require.NoError(t, stand.box.Close())
	require.Less(t, time.Since(closed), 8*time.Second)
	require.False(t, runs(stand.starts()[0].pid))
}

// An outbound that is closed while it waits to start tor again starts none: nothing is made again
// where the data directory was.
func TestTorClosedInPause(t *testing.T) {
	stand := newTorStand(t, "exit")
	data := filepath.Join(stand.directory, "data")
	stand.start(`, "data_directory": "` + data + `"`)
	require.Eventually(t, func() bool { return len(stand.logged.with("tor does not run")) == 1 }, 3*time.Second, 10*time.Millisecond)
	require.NoError(t, os.RemoveAll(data))
	require.NoError(t, stand.box.Close())
	require.NoDirExists(t, data)
	require.Len(t, stand.starts(), 1)
}

// The options of tor: it is told of the proxy it goes out by before anything else, the user's
// come in one command, and only then it may use the network. The user does not set the proxy.
func TestTorOptions(t *testing.T) {
	stand := newTorStand(t, "ok")
	stand.start(`, "torrc": {"UseBridges": "1", "Bridge": "192.0.2.1:443", "socks5proxy": "192.0.2.9:1", "DisableNetwork": "0"}`)
	stand.torWorks()
	commands := slices.DeleteFunc(stand.lines("commands"), func(line string) bool {
		return !strings.HasPrefix(line, "SETCONF") && !strings.HasPrefix(line, "RESETCONF Socks") && line != "TAKEOWNERSHIP"
	})
	require.Len(t, commands, 4)
	require.Equal(t, "TAKEOWNERSHIP", commands[0])
	require.Contains(t, commands[1], "RESETCONF Socks5Proxy=127.0.0.1:")
	require.Equal(t, "SETCONF Bridge=192.0.2.1:443 UseBridges=1", commands[2])
	require.Equal(t, "SETCONF DisableNetwork=0", commands[3])
}

// A percent sign in an option arrives as it is. bine sends its commands as formats: here "%[" and
// "]%" would swallow the quotes between two values, and what the value of Ex holds would be options
// of their own, a control port with a password among them.
func TestTorOptionsWithPercent(t *testing.T) {
	stand := newTorStand(t, "ok")
	stand.start(`, "torrc": {"Bridge": "webtunnel 192.0.2.1:443 url=https://example.org/a%20b", "ContactInfo": "x %[", "Dx": "]%", "Ex": " HashedControlPassword=16:00 ControlPort=9999 Address=", "Fx": " ContactInfo=a%[", "Gx": "]%", "Nickname": "50%"}`)
	stand.torWorks()
	commands := slices.DeleteFunc(stand.lines("commands"), func(line string) bool { return !strings.HasPrefix(line, "SETCONF") })
	require.Equal(t, []string{
		`SETCONF Bridge="webtunnel 192.0.2.1:443 url=https://example.org/a%20b" ContactInfo="x %[" Dx=]% Ex=" HashedControlPassword=16:00 ControlPort=9999 Address=" Fx=" ContactInfo=a%[" Gx=]% Nickname=50%`,
		"SETCONF DisableNetwork=0",
	}, commands)
}

// An option tor does not know closes the outbound alone, and is named.
func TestTorWrongOption(t *testing.T) {
	stand := newTorStand(t, "ok")
	stand.start(`, "torrc": {"Wrong": "1"}`)
	stand.directWorks()
	require.Eventually(t, func() bool { return len(stand.logged.with("tor does not run")) == 1 }, 3*time.Second, 10*time.Millisecond)
	_, err := stand.ask("tor")
	require.ErrorContains(t, err, "Unknown option 'Wrong'")
	require.Eventually(t, func() bool { return !runs(stand.starts()[0].pid) }, 3*time.Second, 10*time.Millisecond, "the one of no use does not stay")
}

// The data directory of the option: made with its torrc, told of its GeoIP files, and kept.
func TestTorDataDirectory(t *testing.T) {
	stand := newTorStand(t, "ok")
	data := filepath.Join(stand.directory, "not there", "data")
	stand.start(`, "data_directory": "` + data + `"`)
	stand.torWorks()
	require.Contains(t, stand.starts()[0].arguments, "--DataDirectory "+data+" ")
	require.Contains(t, stand.starts()[0].arguments, "-f "+filepath.Join(data, "torrc")+" ")
	require.Contains(t, stand.starts()[0].arguments, "--RunAsDaemon 0 ", "the torrc of the user may say 1")
	require.NotContains(t, stand.starts()[0].arguments, "GeoIP")
	require.Empty(t, stand.temporaryDirectories())
	require.NoError(t, stand.box.Close())
	entries, err := os.ReadDir(data)
	require.NoError(t, err)
	require.Len(t, entries, 1, "no control port file is left")
	require.NoError(t, os.WriteFile(filepath.Join(data, "geoip"), nil, 0o600))
	stand.start(`, "data_directory": "` + data + `"`)
	stand.torWorks()
	require.Contains(t, stand.starts()[1].arguments, "--GeoIPFile "+filepath.Join(data, "geoip"))
}

// An outbound that is replaced while the box runs lets go of its tor at once: the box may keep
// the outbound for a day, and the new tor may need its data directory.
func TestReplacedOutboundEndsTor(t *testing.T) {
	stand := newTorStand(t, "ok")
	stand.start("")
	stand.torWorks()
	options, err := json.UnmarshalExtendedContext[option.Options](stand.ctx, []byte(`{"outbounds": [`+torOutbound(stand.program, `, "torrc": {"SafeLogging": "0"}`)+`]}`))
	require.NoError(t, err)
	before, _ := stand.box.Outbound().Outbound("tor")
	_, err = stand.box.UpdateOutbounds(options.Outbounds, nil, 0)
	require.NoError(t, err)
	stand.torWorks()
	starts := stand.starts()
	require.Len(t, starts, 2)
	require.Eventually(t, func() bool { return !runs(starts[0].pid) }, 3*time.Second, 10*time.Millisecond)
	require.True(t, runs(starts[1].pid))
	_, err = before.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("example.org:80"))
	require.ErrorContains(t, err, "the outbound was closed")
}

// An outbound starts no other program than tor and gives it no arguments, unless the
// configuration permits it outside the outbound. The configuration is valid either way: the outbound
// is made and says why it stays closed, and Restricted says the same before one is made.
func TestTorRestricted(t *testing.T) {
	const permitted = "experimental.tor_unrestricted permits it"
	for _, test := range []struct{ options, refused string }{
		{`"executable_path": "/usr/sbin/tor"`, ""},
		{`"executable_path": "tor"`, ""},
		{`"extra_args": []`, ""},
		{`"torrc": {"ClientOnly": "1", "__MaxCircuitDirtiness": "60", "Bridge": "obfs4 192.0.2.1:443 cert=a+/b iat-mode=0", "SafeLogging": ""}`, ""},
		{`"torrc": {"ClientTransportPlugin": "obfs4,meek_lite  socks5 127.0.0.1:9999"}`, ""},
		{`"torrc": {"ServerTransportPlugin": "obfs4 socks4 127.0.0.1:9999"}`, ""},
		{`"executable_path": "/bin/sh"`, "executable_path: a program that is not named tor: /bin/sh; " + permitted},
		{`"executable_path": "/tmp/tor/x"`, "executable_path: "},
		{`"executable_path": "/tmp/tor/"`, ""}, // no program: it does not start
		{`"executable_path": "/usr/bin/tor-0.4"`, "executable_path: "},
		{`"executable_path": "/tmp/Tor"`, "executable_path: "},
		{`"extra_args": ["--ClientTransportPlugin", "x exec /bin/sh"]`, "extra_args: arguments for tor; " + permitted},
		{`"torrc": {"ClientTransportPlugin": "obfs4 exec /bin/sh -c true"}`, "torrc: ClientTransportPlugin starts a program; " + permitted},
		{`"torrc": {"clienttransportpl": "obfs4 exec /bin/sh"}`, "torrc: clienttransportpl starts a program"},
		{`"torrc": {"ServerTransportPlugin": "obfs4 exec /bin/sh"}`, "torrc: ServerTransportPlugin starts a program"},
		{`"torrc": {"ClientTransportPlugin": "x\u00a0socks5 exec /bin/sh"}`, "torrc: ClientTransportPlugin starts a program"},
		{`"torrc": {"ClientTransportPlugin": "x\texec\t/bin/sh"}`, "torrc: ClientTransportPlugin: a control character"},
		{`"torrc": {"ClientOnly=1 ClientTransportPlugin": "x exec /bin/sh"}`, "torrc: not the name of an option: "},
		{`"torrc": {"ClientOnly\r\nSETCONF ClientTransportPlugin": "x exec /bin/sh"}`, "torrc: not the name of an option: "},
		{`"torrc": {"": "x"}`, "torrc: not the name of an option: "},
		{`"torrc": {"HashedControlPassword": "16:00"}`, "torrc: HashedControlPassword lets others control tor; " + permitted},
		{`"torrc": {"controlp": "192.168.1.1:9051"}`, "torrc: controlp lets others control tor"},
		{`"torrc": {"__ControlPort": "9051"}`, "torrc: __ControlPort lets others control tor"},
		{`"torrc": {"CookieAuthentication": "0"}`, "torrc: CookieAuthentication lets others control tor"},
		{`"torrc": {"Log": "notice syslog", "LogMessageDomains": "1"}`, ""},
		{`"torrc": {"Log": "notice file /etc/hotplug.d/iface/99-x"}`, "torrc: Log writes to a file; " + permitted},
		{`"torrc": {"l": "[general, net]info  FILE /tmp/x"}`, "torrc: l writes to a file"},
		{`"torrc": {"ClientOnly": "1\r\nQUIT"}`, "torrc: ClientOnly: a control character"},
	} {
		outbound := `{"type": "tor", "tag": "tor", ` + test.options + `}`
		refused := func(experimental string) error {
			instance, _, err := torBox(t.TempDir(), experimental, outbound, new(logged))
			require.NoError(t, err, outbound)
			defer instance.Close()
			made, loaded := instance.Outbound().Outbound("tor")
			require.True(t, loaded)
			return made.(*tor.Outbound).Refused()
		}
		var options option.TorOutboundOptions
		require.NoError(t, json.Unmarshal([]byte(`{`+test.options+`}`), &options), outbound)
		restricted := tor.Restricted(options)
		if test.refused == "" {
			require.NoError(t, refused(""), outbound)
			require.NoError(t, restricted, outbound)
		} else {
			require.ErrorContains(t, refused(""), test.refused, outbound)
			why, _, _ := strings.Cut(test.refused, "; "+permitted)
			require.ErrorContains(t, restricted, why, outbound)
			require.NotContains(t, restricted.Error(), permitted, outbound)
		}
		require.NoError(t, refused(`, "tor_unrestricted": true`), outbound)
	}
	// of several it tells the same one each time: who asks before and the log of the start agree
	for range 50 {
		require.EqualError(t, tor.Restricted(option.TorOutboundOptions{Options: map[string]string{"Log": "notice file /tmp/x", "ClientOnly": "1", "CookieAuthentication": "0"}}),
			"torrc: CookieAuthentication lets others control tor")
	}
}

// An outbound the configuration does not permit stays closed, and nothing else does: the others run,
// it starts no tor, tells its reason once at the start and to each connection, and a URL test group
// takes it for a member that fails.
func TestTorRefusedStaysClosed(t *testing.T) {
	stand := newTorStand(t, "ok")
	data := filepath.Join(stand.directory, "data")
	test := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	t.Cleanup(test.Close)
	closed := `{"type": "tor", "tag": "closed", "executable_path": "` + stand.program + `", "data_directory": "` + data + `", "extra_args": ["--quiet"]}`
	group := func(tag string, members string) string {
		return `, {"type": "urltest", "tag": "` + tag + `", "outbounds": [` + members + `], "url": "` + test.URL + `", "download_url": "", "interval": "1s"}`
	}
	instance, ctx, err := torBox(t.TempDir(), "", closed+", "+torOutbound(stand.program, "")+group("group", `"closed", "direct"`)+group("only", `"closed"`), stand.logged)
	require.NoError(t, err)
	t.Cleanup(func() { instance.Close() })
	require.NoError(t, instance.Start())
	stand.box, stand.ctx = instance, ctx

	const reason = "this outbound stays closed: extra_args: arguments for tor; experimental.tor_unrestricted permits it, or SING_BOX_TOR_UNRESTRICTED=1 in the environment"
	stand.directWorks()
	stand.torWorks()
	asked := time.Now()
	_, err = stand.ask("closed")
	require.EqualError(t, err, reason)
	require.Less(t, time.Since(asked), time.Second, "nothing is waited for")
	// the groups test their members once a second
	history := service.PtrFromContext[urltest.HistoryStorage](ctx)
	require.NotNil(t, history)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		_, err := stand.ask("group")
		require.NoError(c, err)
		require.NotNil(c, history.LoadURLTestHistory("direct"))
	}, 10*time.Second, 20*time.Millisecond)
	for range 30 {
		answer, err := stand.ask("group")
		require.NoError(t, err)
		require.Equal(t, "direct\n", answer)
		_, err = stand.ask("only")
		require.ErrorContains(t, err, reason, "it goes no other way")
		require.Nil(t, history.LoadURLTestHistory("closed"), "never one that works")
		time.Sleep(100 * time.Millisecond)
	}
	chosen, _ := instance.Outbound().Outbound("group")
	require.Equal(t, "direct", chosen.(adapter.OutboundGroup).Selected(N.NetworkTCP).Tag())

	starts := stand.starts()
	require.Len(t, starts, 1, "the one that is permitted")
	require.NotContains(t, starts[0].arguments, "--quiet")
	require.NoDirExists(t, data)
	warnings := slices.DeleteFunc(stand.logged.with(reason), func(line string) bool { return !strings.HasPrefix(line, "warn ") })
	require.Len(t, warnings, 1)
	require.Contains(t, warnings[0], "outbound/tor[closed]: ")
	require.NoError(t, instance.Close())
}

// The environment of the process permits it as the configuration does; no other value than 1.
func TestTorUnrestrictedEnvironment(t *testing.T) {
	for _, value := range []string{"0", "", "true", "1"} {
		t.Setenv("SING_BOX_TOR_UNRESTRICTED", value)
		stand := newTorStand(t, "ok")
		stand.start(`, "extra_args": ["--quiet"]`)
		if value != "1" {
			_, err := stand.ask("tor")
			require.ErrorContains(t, err, "extra_args: arguments for tor")
			require.Empty(t, stand.starts())
			continue
		}
		stand.torWorks()
		require.Contains(t, stand.starts()[0].arguments, "--quiet")
		require.Empty(t, stand.logged.with("stays closed"))
	}
}

// What the configuration permits holds for the outbounds a running box is given: one it does not
// permit takes the place of the one before and stays closed, as it would after a start.
func TestTorRestrictedHotSwap(t *testing.T) {
	stand := newTorStand(t, "ok")
	stand.start("")
	stand.torWorks()
	swap := func() error {
		options, err := json.UnmarshalExtendedContext[option.Options](stand.ctx, []byte(`{"outbounds": [`+torOutbound(stand.program, `, "extra_args": ["--ClientOnly", "1"]`)+`]}`))
		require.NoError(t, err)
		_, err = stand.box.UpdateOutbounds(options.Outbounds, nil, 0)
		return err
	}
	require.NoError(t, swap())
	_, err := stand.ask("tor")
	require.ErrorContains(t, err, "extra_args: arguments for tor")
	require.Len(t, stand.logged.with("outbound/tor[tor]: this outbound stays closed: "), 1)
	require.Eventually(t, func() bool { return !runs(stand.starts()[0].pid) }, 3*time.Second, 10*time.Millisecond, "the one before ends")
	stand.directWorks()
	require.Len(t, stand.starts(), 1)
	require.NoError(t, stand.box.Close())

	stand.experimental = `, "tor_unrestricted": true`
	stand.start("")
	stand.torWorks()
	require.NoError(t, swap())
	stand.torWorks()
	starts := stand.starts()
	require.Len(t, starts, 3)
	require.Contains(t, starts[2].arguments, "--ClientOnly 1")
}

// engine is an engine with a tor, for the test that kills it.
func engine(outbounds string) {
	instance, _, err := torBox(os.Getenv("FAKE_ENGINE_CACHE"), "", outbounds, new(logged))
	if err == nil {
		err = instance.Start()
	}
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	fmt.Println("started")
	time.Sleep(time.Hour)
}

// The tor of an engine that was killed goes with it, ready or not, and the next engine removes
// its temporary directory, and not the one of an engine that runs.
func TestTorOfKilledEngine(t *testing.T) {
	for _, mode := range []string{"ok", "never"} {
		t.Run(mode, func(t *testing.T) {
			stand := newTorStand(t, mode)
			self, err := os.Executable()
			require.NoError(t, err)
			command := exec.Command(self)
			command.Env = append(os.Environ(), "FAKE_ENGINE="+torOutbound(stand.program, ""), "FAKE_ENGINE_CACHE="+t.TempDir())
			output, err := command.StdoutPipe()
			require.NoError(t, err)
			require.NoError(t, command.Start())
			defer command.Process.Kill()
			line, err := bufio.NewReader(output).ReadString('\n')
			require.NoError(t, err)
			require.Equal(t, "started\n", line)
			require.Eventually(t, func() bool { return len(stand.starts()) == 1 }, 5*time.Second, 10*time.Millisecond)
			if mode == "ok" {
				require.Eventually(t, func() bool { return slices.Contains(stand.lines("commands"), "TAKEOWNERSHIP") }, 5*time.Second, 10*time.Millisecond)
			}
			killed := stand.starts()[0]
			require.True(t, runs(killed.pid))
			left := stand.temporaryDirectories()
			require.Len(t, left, 1)

			// another engine beside it leaves its directory alone
			stand.mode("ok")
			stand.start("")
			stand.torWorks()
			require.Len(t, stand.temporaryDirectories(), 2)
			require.NoError(t, stand.box.Close())
			require.Equal(t, left, stand.temporaryDirectories())
			require.True(t, runs(killed.pid))

			require.NoError(t, command.Process.Signal(syscall.SIGKILL))
			command.Wait()
			require.Eventually(t, func() bool { return !runs(killed.pid) }, 2*time.Second, 10*time.Millisecond, "no tor is left behind")
			require.Equal(t, left, stand.temporaryDirectories())
			stand.start("")
			stand.torWorks()
			directories := stand.temporaryDirectories()
			require.Len(t, directories, 1)
			require.NotEqual(t, left, directories)
		})
	}
}
