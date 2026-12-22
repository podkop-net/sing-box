package ssh

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

// The tests of this file see the outbound from outside, so that they also run on a version without the
// watch: the way to the server and the server are of the test, the time is that of synctest.

// halfPipe is one direction of a way: a buffer without a limit.
type halfPipe struct {
	access  sync.Mutex
	changed *sync.Cond
	buffer  []byte
	closed  bool
}

func newHalfPipe() *halfPipe {
	pipe := &halfPipe{}
	pipe.changed = sync.NewCond(&pipe.access)
	return pipe
}

func (p *halfPipe) Read(b []byte) (int, error) {
	p.access.Lock()
	defer p.access.Unlock()
	for len(p.buffer) == 0 {
		if p.closed {
			return 0, io.EOF
		}
		p.changed.Wait()
	}
	n := copy(b, p.buffer)
	p.buffer = p.buffer[n:]
	return n, nil
}

func (p *halfPipe) write(b []byte) {
	p.access.Lock()
	defer p.access.Unlock()
	p.buffer = append(p.buffer, b...)
	p.changed.Broadcast()
}

func (p *halfPipe) close() {
	p.access.Lock()
	defer p.access.Unlock()
	p.closed = true
	p.changed.Broadcast()
}

// way is what lies between the two ends of a connection.
type way struct {
	toServer, toClient *halfPipe
	// silent drops everything in both directions and tells nobody, the end of the connection neither
	silent  atomic.Bool
	written atomic.Int64 // by the client
}

func (w *way) end() {
	w.toServer.close()
	w.toClient.close()
}

type wayConn struct {
	way      *way
	in, out  *halfPipe
	isClient bool
	closed   atomic.Bool
}

func (c *wayConn) Read(p []byte) (int, error) {
	n, err := c.in.Read(p)
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	return n, err
}

func (c *wayConn) Write(p []byte) (int, error) {
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if c.isClient {
		c.way.written.Add(int64(len(p)))
	}
	if !c.way.silent.Load() {
		c.out.write(p)
	}
	return len(p), nil
}

func (c *wayConn) Close() error {
	c.closed.Store(true)
	c.in.close()
	if !c.way.silent.Load() {
		c.out.close()
	}
	return nil
}

func (c *wayConn) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }
func (c *wayConn) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22} }
func (c *wayConn) SetDeadline(t time.Time) error      { return nil }
func (c *wayConn) SetReadDeadline(t time.Time) error  { return nil }
func (c *wayConn) SetWriteDeadline(t time.Time) error { return nil }

// testServer is an SSH server that forwards to four destinations: echo.test answers what it is
// sent, slow.test does so too after its name has held up the server for 40 s, refused.test is refused,
// dead.test is never answered.
type testServer struct {
	t      *testing.T
	config *ssh.ServerConfig
	access sync.Mutex
	ways   []*way
	// mute: a server that breaks RFC 4254 and answers no global request
	mute bool
	// stuck holds the one thread of the server while it is locked, as a name does that the DNS of
	// the server does not answer
	stuck sync.RWMutex
	// cipher is the one of the last connection
	cipher atomic.Pointer[string]
	// dialing is what a dial of the client does before it connects
	dialing func(ctx context.Context) error
}

func newTestServer(t *testing.T, hostKeys ...ssh.Signer) *testServer {
	server := &testServer{t: t, config: &ssh.ServerConfig{NoClientAuth: true}}
	if len(hostKeys) == 0 {
		hostKeys = append(hostKeys, testHostKey(t))
	}
	for _, hostKey := range hostKeys {
		server.config.AddHostKey(hostKey)
	}
	return server
}

func testHostKey(t *testing.T) ssh.Signer {
	_, key, err := ed25519.GenerateKey(nil)
	require.NoError(t, err)
	signer, err := ssh.NewSignerFromKey(key)
	require.NoError(t, err)
	return signer
}

func (s *testServer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if s.dialing != nil {
		err := s.dialing(ctx)
		if err != nil {
			return nil, err
		}
	}
	w := &way{toServer: newHalfPipe(), toClient: newHalfPipe()}
	s.access.Lock()
	s.ways = append(s.ways, w)
	s.access.Unlock()
	go s.serve(&wayConn{way: w, in: w.toServer, out: w.toClient})
	return &wayConn{way: w, in: w.toClient, out: w.toServer, isClient: true}, nil
}

func (s *testServer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, E.New("not here")
}

// connections returns the ways of all connections made so far.
func (s *testServer) connections() []*way {
	s.access.Lock()
	defer s.access.Unlock()
	return append([]*way(nil), s.ways...)
}

// end cuts every connection, so that nothing outlives the test.
func (s *testServer) end() {
	for _, w := range s.connections() {
		w.end()
	}
}

func (s *testServer) serve(conn *wayConn) {
	defer conn.Close()
	serverConn, channels, requests, err := ssh.NewServerConn(&stuckConn{conn, &s.stuck}, s.config)
	if err != nil {
		return
	}
	algorithms := serverConn.Conn.(ssh.AlgorithmsConnMetadata).Algorithms()
	s.cipher.Store(&algorithms.Read.Cipher)
	go func() {
		for request := range requests {
			if request.WantReply && !s.mute {
				request.Reply(false, nil)
			}
		}
	}()
	for channel := range channels {
		var destination struct {
			Host       string
			Port       uint32
			OriginHost string
			OriginPort uint32
		}
		if ssh.Unmarshal(channel.ExtraData(), &destination) != nil {
			channel.Reject(ssh.Prohibited, "bad request")
			continue
		}
		switch destination.Host {
		case "slow.test":
			time.Sleep(700 * time.Millisecond) // a question of the same second is answered
			s.stuck.Lock()
			time.Sleep(40 * time.Second)
			s.stuck.Unlock()
			fallthrough
		case "echo.test":
			stream, streamRequests, err := channel.Accept()
			if err != nil {
				return
			}
			go ssh.DiscardRequests(streamRequests)
			go func() {
				defer stream.Close()
				_, _ = io.Copy(stream, stream)
			}()
		case "refused.test":
			channel.Reject(ssh.ConnectionFailed, "refused")
		}
	}
}

// stuckConn reads nothing while the server is stuck.
type stuckConn struct {
	*wayConn
	stuck *sync.RWMutex
}

func (c *stuckConn) Read(p []byte) (int, error) {
	n, err := c.wayConn.Read(p)
	for !c.stuck.TryRLock() {
		time.Sleep(100 * time.Millisecond)
	}
	defer c.stuck.RUnlock()
	return n, err
}

type warnLogger struct {
	log.ContextLogger
	access sync.Mutex
	lines  []string
}

func (l *warnLogger) Warn(args ...any) {
	l.access.Lock()
	defer l.access.Unlock()
	l.lines = append(l.lines, F.ToString(args...))
}

func (l *warnLogger) warnings(part string) (lines []string) {
	l.access.Lock()
	defer l.access.Unlock()
	for _, line := range l.lines {
		if strings.Contains(line, part) {
			lines = append(lines, line)
		}
	}
	return
}

func newTestOutbound(server *testServer) (*Outbound, *warnLogger) {
	logger := &warnLogger{ContextLogger: log.NewNOPFactory().Logger()}
	return &Outbound{
		logger:        logger,
		dialer:        server,
		serverAddr:    M.ParseSocksaddrHostPort("127.0.0.1", 22),
		user:          "root",
		clientVersion: "SSH-2.0-OpenSSH_8.4",
	}, logger
}

func destination(host string) M.Socksaddr {
	return M.Socksaddr{Fqdn: host, Port: 80}
}

// open opens a connection as a device does: it waits for patience and goes away.
func open(outbound *Outbound, host string, patience time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), patience)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	done := make(chan result, 1)
	go func() {
		conn, err := outbound.DialContext(ctx, N.NetworkTCP, destination(host))
		done <- result{conn, err}
	}()
	select {
	case r := <-done:
		return r.conn, r.err
	case <-time.After(patience + time.Second):
		return nil, E.New("still waiting after ", patience)
	}
}

func echoes(conn net.Conn) bool {
	_, err := conn.Write([]byte("ping"))
	if err != nil {
		return false
	}
	answer := make(chan bool, 1)
	go func() {
		var reply [4]byte
		_, err := io.ReadFull(conn, reply[:])
		answer <- err == nil && string(reply[:]) == "ping"
	}()
	select {
	case ok := <-answer:
		return ok
	case <-time.After(5 * time.Second):
		return false
	}
}

const patient = 24 * time.Hour

// The way drops an open connection without a word while new ones pass: the devices behind the
// outbound try again and again, each giving up after 8 s.
func TestSilentDrop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, _ := newTestOutbound(server)
		held, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		require.True(t, echoes(held))
		server.connections()[0].silent.Store(true)
		start := time.Now()
		for {
			conn, err := open(outbound, "echo.test", 8*time.Second)
			if err == nil && echoes(conn) {
				break
			}
			require.Less(t, time.Since(start), 20*time.Minute, "the outbound is still dead")
			time.Sleep(2 * time.Second)
		}
		t.Log("works again after ", time.Since(start))
		require.LessOrEqual(t, time.Since(start), 32*time.Second)
		require.False(t, echoes(held))
	})
}

// One client, one request at a time, after a rest during which the way forgot the connection: each
// try is given up before the server could be found dead, and between two tries nothing is open.
func TestSilentAfterRest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, _ := newTestOutbound(server)
		conn, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		require.True(t, echoes(conn))
		conn.Close()
		time.Sleep(5 * time.Minute)
		server.connections()[0].silent.Store(true)
		start := time.Now()
		for {
			conn, err := open(outbound, "echo.test", 5*time.Second)
			if err == nil && echoes(conn) {
				break
			}
			require.Less(t, time.Since(start), 20*time.Minute, "the outbound is still dead")
			time.Sleep(time.Second)
		}
		t.Log("works again after ", time.Since(start))
		require.LessOrEqual(t, time.Since(start), 17*time.Second)
	})
}

// A destination the server gets no answer from holds up nobody but the one who asked for it.
func TestDeadDestination(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, logger := newTestOutbound(server)
		var living []net.Conn
		for range 10 {
			conn, err := open(outbound, "echo.test", patient)
			require.NoError(t, err)
			living = append(living, conn)
		}
		var given sync.WaitGroup
		for range 5 {
			given.Go(func() {
				start := time.Now()
				_, err := open(outbound, "dead.test", time.Hour)
				require.Error(t, err)
				require.LessOrEqual(t, time.Since(start), 20*time.Second)
			})
		}
		given.Wait()
		for range 60 {
			time.Sleep(time.Minute)
			for _, conn := range living {
				require.True(t, echoes(conn))
			}
		}
		_, err := open(outbound, "refused.test", patient)
		require.ErrorContains(t, err, "refused")
		require.Len(t, server.connections(), 1)
		require.Empty(t, logger.warnings("SSH session"))
	})
}

// A living server that is busy with names its DNS does not answer says nothing for a while, the
// answer to the question neither. The connections in the session go on after it.
func TestBusyServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, logger := newTestOutbound(server)
		var living []net.Conn
		for range 10 {
			conn, err := open(outbound, "echo.test", patient)
			require.NoError(t, err)
			living = append(living, conn)
		}
		server.stuck.Lock()
		for range 4 {
			go open(outbound, "refused.test", time.Hour)
		}
		time.Sleep(2 * time.Minute) // four names at 28 s
		server.stuck.Unlock()
		time.Sleep(time.Minute)
		for _, conn := range living {
			require.True(t, echoes(conn))
		}
		require.Len(t, server.connections(), 1)
		require.Empty(t, logger.warnings("SSH session"))
	})
}

// A server that is held up by names serves those who wait, as late as it is: the limit is for what the
// destination takes, not for the queue at the server.
func TestSlowServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, logger := newTestOutbound(server)
		held, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		time.Sleep(59500 * time.Millisecond) // the watch asks half a second after the next channel
		for _, first := range []string{"slow.test", "echo.test"} {
			start := time.Now()
			if first != "slow.test" {
				// before the first caller starts: it could be served before the lock
				server.stuck.Lock()
				time.AfterFunc(40*time.Second, server.stuck.Unlock)
			}
			var waiting sync.WaitGroup
			waiting.Go(func() {
				conn, err := open(outbound, first, patient)
				require.NoError(t, err)
				require.True(t, echoes(conn))
			})
			time.Sleep(time.Second)
			for range 8 {
				waiting.Go(func() {
					conn, err := open(outbound, "echo.test", patient)
					require.NoError(t, err)
					require.True(t, echoes(conn))
				})
			}
			waiting.Wait()
			require.InDelta(t, 40, time.Since(start).Seconds(), 1)
			_, err = open(outbound, "dead.test", patient)
			require.Error(t, err)
			require.InDelta(t, 60, time.Since(start).Seconds(), 1, "the limit of a dead destination")
		}
		require.True(t, echoes(held))
		require.Len(t, server.connections(), 1)
		require.Empty(t, logger.warnings("SSH session"))
	})
}

// With no connection open nothing is sent, however long the rest is; with one open and quiet the
// server is asked and its refusal is an answer.
func TestQuiet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, logger := newTestOutbound(server)
		conn, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		require.True(t, echoes(conn))
		time.Sleep(time.Hour)
		require.True(t, echoes(conn))
		require.Empty(t, logger.warnings("SSH session"))
		conn.Close()
		time.Sleep(time.Minute)
		written := server.connections()[0].written.Load()
		time.Sleep(time.Hour)
		require.Equal(t, written, server.connections()[0].written.Load())
		conn, err = open(outbound, "echo.test", patient)
		require.NoError(t, err)
		require.True(t, echoes(conn))
		require.Len(t, server.connections(), 1)
	})
}

// A server that cannot be reached: everyone who waits for a session learns it at once, not one
// after the other.
func TestUnreachable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		var dials atomic.Int32
		server.dialing = func(ctx context.Context) error {
			dials.Add(1)
			select {
			case <-time.After(5 * time.Second):
				return E.New("no route")
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		outbound, _ := newTestOutbound(server)
		start := time.Now()
		var waiting sync.WaitGroup
		for range 20 {
			waiting.Go(func() {
				_, err := open(outbound, "echo.test", patient)
				require.ErrorContains(t, err, "no route")
			})
		}
		waiting.Wait()
		require.Equal(t, 5*time.Second, time.Since(start))
		require.Equal(t, int32(1), dials.Load())
	})
}

// The one who began the dial goes away, the other still gets the session; when nobody waits the dial
// ends.
func TestDialOutlivesItsCaller(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		var dials, ended atomic.Int32
		server.dialing = func(ctx context.Context) error {
			dials.Add(1)
			select {
			case <-time.After(3 * time.Second):
				return nil
			case <-ctx.Done():
				ended.Add(1)
				return ctx.Err()
			}
		}
		outbound, _ := newTestOutbound(server)
		go open(outbound, "echo.test", time.Second)
		synctest.Wait()
		conn, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		require.True(t, echoes(conn))
		require.Equal(t, int32(1), dials.Load())

		outbound.InterfaceUpdated(context.Background())
		time.Sleep(time.Second)
		_, err = open(outbound, "echo.test", time.Second)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		synctest.Wait()
		require.Equal(t, int32(2), dials.Load())
		require.Equal(t, int32(1), ended.Load())
	})
}

// slowClose is a connection whose Close takes a second to act.
type slowClose struct{ net.Conn }

func (c *slowClose) Close() error {
	time.Sleep(time.Second)
	return c.Conn.Close()
}

type slowCloseDialer struct{ *testServer }

func (d *slowCloseDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.testServer.DialContext(ctx, network, destination)
	return &slowClose{conn}, err
}

// The last one who waits goes away while the login ends: the session that comes of it is closed, and
// the outbound goes on. It used to end the whole process.
func TestDialGivenUpAtItsEnd(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, _ := newTestOutbound(server)
		outbound.dialer = &slowCloseDialer{server}
		server.stuck.Lock()
		time.AfterFunc(1500*time.Millisecond, server.stuck.Unlock)
		_, err := open(outbound, "echo.test", time.Second)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		time.Sleep(5 * time.Second)
		require.NotNil(t, server.cipher.Load(), "the login did not end")
		outbound.dialer = server
		conn, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		require.True(t, echoes(conn))
		require.Len(t, server.connections(), 2)
	})
}

// A change of the network while a dial hangs is not held up by it, and closes the session in use.
func TestInterfaceUpdated(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, _ := newTestOutbound(server)
		conn, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		outbound.InterfaceUpdated(context.Background())
		time.Sleep(time.Second)
		require.False(t, echoes(conn))

		release := make(chan struct{})
		server.dialing = func(ctx context.Context) error {
			select {
			case <-release:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		go open(outbound, "echo.test", patient)
		synctest.Wait()
		start := time.Now()
		outbound.InterfaceUpdated(context.Background())
		require.Zero(t, time.Since(start))
		close(release)
		conn, err = open(outbound, "echo.test", patient)
		require.NoError(t, err)
		require.True(t, echoes(conn))
	})
}

// The network changes while connections are being opened (for the race detector).
func TestInterfaceUpdatedWhileOpening(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, _ := newTestOutbound(server)
		var opening sync.WaitGroup
		for range 20 {
			opening.Go(func() {
				conn, err := open(outbound, "echo.test", patient)
				if err == nil {
					conn.Close()
				}
			})
			opening.Go(func() {
				outbound.InterfaceUpdated(context.Background())
			})
		}
		opening.Wait()
	})
}

// A session that ends while a connection is opened in it: the connection goes to another.
func TestSessionEndsWhileOpening(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, _ := newTestOutbound(server)
		conn, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		require.True(t, echoes(conn))
		server.stuck.Lock()
		go func() {
			time.Sleep(3 * time.Second)
			server.stuck.Unlock()
			server.connections()[0].end()
		}()
		server.connections()[0].silent.Store(true)
		conn, err = open(outbound, "echo.test", patient)
		require.NoError(t, err)
		require.True(t, echoes(conn))
		require.Len(t, server.connections(), 2)
	})
}

// A name x/crypto refuses by itself does not cost the session.
func TestBadDestination(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, _ := newTestOutbound(server)
		conn, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		_, err = open(outbound, "a]b", patient)
		require.Error(t, err)
		require.True(t, echoes(conn))
	})
}

// Without host_key the log tells once of each key the server shows.
func TestHostKeyWarning(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		first, second := testHostKey(t), testHostKey(t)
		server := newTestServer(t, first)
		defer server.end()
		outbound, logger := newTestOutbound(server)
		connect := func() {
			conn, err := open(outbound, "echo.test", patient)
			require.NoError(t, err)
			require.True(t, echoes(conn))
			outbound.InterfaceUpdated(context.Background())
			time.Sleep(time.Second)
		}
		connect()
		connect()
		warnings := logger.warnings("host_key")
		require.Len(t, warnings, 1)
		require.Contains(t, warnings[0], ssh.FingerprintSHA256(first.PublicKey()))
		require.Contains(t, warnings[0], strings.TrimSpace(string(ssh.MarshalAuthorizedKey(first.PublicKey()))))

		server.config = &ssh.ServerConfig{NoClientAuth: true}
		server.config.AddHostKey(second)
		connect()
		connect()
		warnings = logger.warnings("another key than before")
		require.Len(t, warnings, 1)
		require.Contains(t, warnings[0], ssh.FingerprintSHA256(second.PublicKey()))
		require.Len(t, logger.warnings("host_key"), 2)

		outbound.hostKey = []ssh.PublicKey{second.PublicKey()}
		connect()
		require.Len(t, logger.warnings("host_key"), 2)
	})
}

// A server with keys of three types, one of them in host_key: that one is asked for and passes, a
// server without it is refused.
func TestHostKeyOfSeveral(t *testing.T) {
	ed25519Key := testHostKey(t)
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecdsaSigner, err := ssh.NewSignerFromKey(ecdsaKey)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	rsaSigner, err := ssh.NewSignerFromKey(rsaKey)
	require.NoError(t, err)
	for _, key := range []ssh.Signer{ed25519Key, ecdsaSigner, rsaSigner} {
		t.Run(key.PublicKey().Type(), func(t *testing.T) {
			options := option.SSHOutboundOptions{
				ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 22},
				HostKey:       []string{string(ssh.MarshalAuthorizedKey(key.PublicKey()))},
			}
			created, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "ssh", options)
			require.NoError(t, err)
			outbound := created.(*Outbound)
			synctest.Test(t, func(t *testing.T) {
				server := newTestServer(t, ecdsaSigner, rsaSigner, ed25519Key)
				defer server.end()
				outbound.dialer = server
				conn, err := open(outbound, "echo.test", patient)
				require.NoError(t, err)
				require.True(t, echoes(conn))
			})
			synctest.Test(t, func(t *testing.T) {
				server := newTestServer(t, testHostKey(t))
				defer server.end()
				outbound.dialer = server
				_, err := open(outbound, "echo.test", patient)
				require.Error(t, err)
			})
		})
	}
}

// An old key of one type and the present key of another in host_key: the server is asked for the type
// it was asked for without the list, and passes.
func TestHostKeyOfBefore(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecdsaSigner, err := ssh.NewSignerFromKey(ecdsaKey)
	require.NoError(t, err)
	options := option.SSHOutboundOptions{ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 22}}
	for _, key := range []ssh.Signer{testHostKey(t), ecdsaSigner} {
		options.HostKey = append(options.HostKey, string(ssh.MarshalAuthorizedKey(key.PublicKey())))
	}
	created, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "ssh", options)
	require.NoError(t, err)
	outbound := created.(*Outbound)
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t, ecdsaSigner, testHostKey(t))
		defer server.end()
		outbound.dialer = server
		conn, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		require.True(t, echoes(conn))
	})
}
