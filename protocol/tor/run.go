package tor

import (
	"context"
	"errors"
	"net"
	"net/textproto"
	"os"
	"slices"
	"strings"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/cretz/bine/control"
)

// runOptions are the options of the outbound a tor is started with.
type runOptions struct {
	executablePath string
	extraArgs      []string
	dataDirectory  string
	torrc          map[string]string
}

// controlPortPoll is how often the file tor writes its control port to is looked at (as bine
// does, tor/tor.go).
const controlPortPoll = 200 * time.Millisecond

// slowStart is after how long a tor that is not ready is told: the time the engine gives a
// start of its own before it tells.
var slowStart = C.StartTimeout

// runOnce starts tor, makes the outbound ready when tor is, and returns when tor has ended:
// how long the outbound was ready, and why tor ended or did not start. told: what tor says
// before it is ready was told already.
func (t *Outbound) runOnce(ctx context.Context, directory *dataDirectory, told bool) (time.Duration, error) {
	err := directory.prepare()
	if err != nil {
		return 0, E.Cause(err, "data directory")
	}
	portFile, err := os.CreateTemp(directory.path, "control-port-")
	if err != nil {
		return 0, err
	}
	portFile.Close()
	defer os.Remove(portFile.Name())
	executable := t.options.executablePath
	if executable == "" {
		executable = "tor"
	}
	arguments := []string{
		"--DataDirectory", directory.path,
		"--CookieAuthentication", "1",
		"--DisableNetwork", "1",
		// the process that is started is tor itself, whatever the torrc of the directory says:
		// its end is the end of tor here
		"--RunAsDaemon", "0",
		"--hush",
		"--SocksPort", "auto",
		"-f", directory.torrc,
		"--ControlPort", "auto",
		"--ControlPortWriteToFile", portFile.Name(),
		// tor ends when this process is gone (it looks every 15 s), until it has a control
		// connection that owns it
		"--__OwningControllerProcess", F.ToString(os.Getpid()),
	}
	arguments = append(arguments, t.options.extraArgs...)
	for option, path := range directory.geoIP {
		if !common.Contains(t.options.extraArgs, option) {
			arguments = append(arguments, option, path)
		}
	}
	started := time.Now()
	// what tor writes: told until its events come by the control connection
	output := &outputLog{logger: t.logger, told: told}
	process, err := startProcess(executable, arguments, output)
	if err != nil {
		return 0, err
	}
	defer process.stop()
	slow := time.AfterFunc(slowStart, func() {
		t.logger.Warn("tor is slow: started ", slowStart, " ago and not ready, what goes through it fails until it is")
	})
	defer slow.Stop()
	// why tor is of no use, where err broke off what was asked of it
	failure := func(err error) error {
		var refused *textproto.Error
		if ctx.Err() != nil || errors.As(err, &refused) {
			return err
		}
		return process.reason(err)
	}
	address, err := controlAddress(ctx, process, portFile.Name())
	if err != nil {
		return 0, err
	}
	conn, err := net.DialTimeout("tcp", address, C.TCPConnectTimeout)
	if err != nil {
		return 0, failure(E.Cause(err, "connect to its control port"))
	}
	defer conn.Close()
	// ends what waits for an answer of tor
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	controlConn := control.NewConn(textproto.NewConn(conn))
	events := make(chan control.Event, 8)
	go t.recvLoop(events)
	client, err := t.configure(controlConn, events, output)
	if err != nil {
		close(events)
		return 0, failure(err)
	}
	controlDone := make(chan struct{})
	go func() {
		defer close(controlDone)
		defer close(events)
		for controlConn.HandleNextEvent() == nil {
		}
	}()
	slow.Stop()
	ready := time.Now()
	t.setState(torState{client: client})
	t.logger.Info("tor is ready after ", ready.Sub(started).Round(time.Millisecond))
	select {
	case <-ctx.Done():
		err = ctx.Err()
	case <-process.done:
		err = process.reason(nil)
	case <-controlDone:
		// it ends with the control connection that owns it
		err = failure(E.New("its control connection ended"))
	}
	return time.Since(ready), err
}

// controlAddress waits for the control port of tor, for as long as tor runs.
func controlAddress(ctx context.Context, process *process, portFile string) (string, error) {
	ticker := time.NewTicker(controlPortPoll)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-process.done:
			return "", process.reason(nil)
		case <-ticker.C:
		}
		content, err := os.ReadFile(portFile)
		if err != nil && !os.IsNotExist(err) {
			return "", E.Cause(err, "read its control port")
		}
		for line := range strings.Lines(string(content)) {
			address, isPort := strings.CutPrefix(strings.TrimSpace(line), "PORT=")
			if isPort && strings.HasSuffix(line, "\n") {
				return address, nil
			}
		}
	}
}

var torLogEvents = []control.EventCode{
	control.EventCodeLogErr,
	control.EventCodeLogInfo,
	control.EventCodeLogNotice,
	control.EventCodeLogWarn,
}

// The options of tor that this outbound sets: tor goes out through the dialer of the outbound,
// and not before it has been told so.
var ownOptions = []string{"Socks5Proxy", "Socks5ProxyUsername", "Socks5ProxyPassword", "DisableNetwork"}

func (t *Outbound) configure(controlConn *control.Conn, events chan<- control.Event, output *outputLog) (*socks.Client, error) {
	err := controlConn.Authenticate("")
	if err != nil {
		return nil, E.Cause(err, "authenticate")
	}
	// Tor ends with this connection, which the kernel closes when this process is killed. The
	// process of its owner is looked at no more then.
	err = controlConn.TakeOwnership()
	if err != nil {
		t.logger.Debug("take ownership of tor: ", err)
	} else {
		err = controlConn.ResetConf(control.NewKeyVal("__OwningControllerProcess", ""))
		if err != nil {
			t.logger.Debug("reset the owner of tor: ", err)
		}
	}
	output.quiet.Store(true)
	err = controlConn.AddEventListener(events, torLogEvents...)
	if err != nil {
		return nil, err
	}
	proxyPort := "127.0.0.1:" + F.ToString(t.proxy.Port())
	proxyUsername := t.proxy.Username()
	proxyPassword := t.proxy.Password()
	t.logger.Trace("created upstream proxy at ", proxyPort)
	t.logger.Trace("upstream proxy username ", proxyUsername)
	t.logger.Trace("upstream proxy password ", proxyPassword)
	err = controlConn.ResetConf(
		control.NewKeyVal("Socks5Proxy", proxyPort),
		control.NewKeyVal("Socks5ProxyUsername", proxyUsername),
		control.NewKeyVal("Socks5ProxyPassword", proxyPassword),
	)
	if err != nil {
		return nil, err
	}
	var torrc []*control.KeyVal
	for key, value := range t.options.torrc {
		if !slices.ContainsFunc(ownOptions, func(own string) bool { return abbreviates(key, own) }) {
			torrc = append(torrc, torOption(key, value))
		}
	}
	if len(torrc) > 0 {
		// at once: tor checks them together, and some need each other (UseBridges, Bridge)
		slices.SortFunc(torrc, func(a, b *control.KeyVal) int { return strings.Compare(a.Key, b.Key) })
		err = controlConn.SetConf(torrc...)
		if err != nil {
			return nil, E.Cause(err, "set the torrc options")
		}
	}
	err = controlConn.SetConf(control.NewKeyVal("DisableNetwork", "0"))
	if err != nil {
		return nil, err
	}
	info, err := controlConn.GetInfo("net/listeners/socks")
	if err != nil {
		return nil, err
	}
	if len(info) != 1 || info[0].Key != "net/listeners/socks" {
		return nil, E.New("get socks proxy address")
	}
	t.logger.Trace("obtained tor socks5 address ", info[0].Val)
	// TODO: set password for tor socks5 server if supported
	return socks.NewClient(N.SystemDialer, M.ParseSocksaddr(info[0].Val), socks.Version5, "", ""), nil
}

// torOption is an option of the user for the control connection. bine sends the text of the
// command as a format (control/conn.go, SendRequest), so each percent sign is written twice.
// Without it "%20" in the URL of a bridge arrives as something else, and "%[" in one value
// swallows all up to the "]" of another, the quotes between them too: the text of a third value
// becomes options that checkOptions has not seen.
func torOption(key string, value string) *control.KeyVal {
	return control.NewKeyVal(strings.ReplaceAll(key, "%", "%%"), strings.ReplaceAll(value, "%", "%%"))
}

func (t *Outbound) recvLoop(events <-chan control.Event) {
	for rawEvent := range events {
		switch event := rawEvent.(type) {
		case *control.LogEvent:
			event.Raw = strings.ToLower(event.Raw)
			switch event.Severity {
			case control.EventCodeLogInfo:
				t.logger.Trace(event.Raw)
			case control.EventCodeLogNotice:
				if strings.Contains(event.Raw, "disablenetwork") || strings.Contains(event.Raw, "socks listener") {
					t.logger.Trace(event.Raw)
					continue
				}
				t.logger.Info(event.Raw)
			case control.EventCodeLogWarn:
				t.logger.Warn(event.Raw)
			case control.EventCodeLogErr:
				t.logger.Error(event.Raw)
			}
		}
	}
}
