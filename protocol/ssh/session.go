package ssh

import (
	"net"
	"sync/atomic"
	"time"

	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/crypto/ssh"
)

// Every connection of the outbound is a channel of one SSH connection, and nothing in SSH or in
// x/crypto/ssh asks whether the server is still there: when the way dropped that connection without
// a word, all of them stood still until the kernel gave up its retransmissions, 952 to 963 s later.
const (
	// keepAliveInterval is the silence after which the server is asked for a sign of life: the
	// value ssh_config(5) explains ServerAliveInterval with.
	keepAliveInterval = 15 * time.Second
	// keepAliveTimeout is how long it may stay silent after the question. Every server answers it,
	// one that does not know it too (RFC 4254, section 4), and any other byte does as well.
	keepAliveTimeout = C.TCPTimeout
	// unknownTimeout takes its place where the kernel cannot tell a server that is busy from one
	// that is gone (see ask): through another outbound, or not on Linux. With keepAliveInterval it
	// makes the 45 s of an OpenSSH client that has ServerAliveInterval 15 and the
	// ServerAliveCountMax of the default.
	unknownTimeout = 2 * keepAliveInterval
	// resolveTimeout is what one channel may add to the silence of a server that is there. OpenSSH
	// and dropbear look up the name of a destination in the one thread that serves the session, and
	// while the DNS of the server does not answer they answer nothing, the question neither. The
	// resolver of glibc gives up a name after 28 s at most: 5 s, 3 s and 6 s for the three servers it
	// can have, twice (resolv.conf(5); res_send.c).
	resolveTimeout = 30 * time.Second
	// maxResolving is the most channels this is granted for.
	maxResolving = 10
	// openTimeout limits the opening of one channel. The server confirms a channel when it has
	// reached the destination, so a channel that takes longer says something about the destination
	// and nothing about the session. It is longer than keepAliveTimeout, by the time a TCP connect
	// gets: a session found dead when a channel is opened in it after a rest is replaced while the
	// caller still waits. It does not end while the server has not come to the channel yet (see
	// openStream).
	openTimeout = keepAliveTimeout + C.TCPConnectTimeout
)

// keepAliveRequest is the question of the OpenSSH client.
const keepAliveRequest = "keepalive@openssh.com"

// session is one SSH connection to the server, with the channels in it.
type session struct {
	client *ssh.Client
	conn   *sessionConn
	// closed is closed when the connection has ended
	closed chan struct{}
	// streams counts the channels that are open or being opened, those given up included until the
	// server answers them. It changes under Outbound.access.
	streams atomic.Int32
	// inUse tells the watch that streams is no longer zero
	inUse chan struct{}
	// opening counts the channels the server has not answered yet
	opening atomic.Int32
	// asking is set while the server owes the answer to a question: x/crypto lets one wait at a
	// time and has no way to give it up. probing is set while a request without an answer is
	// being written.
	asking  atomic.Bool
	probing atomic.Bool
	// answered is when the last question was sent that the server has answered
	answered atomic.Int64
}

func newSession(client *ssh.Client, conn *sessionConn) *session {
	return &session{
		client: client,
		conn:   conn,
		closed: make(chan struct{}),
		inUse:  make(chan struct{}, 1),
	}
}

// addStreams is called under Outbound.access.
func (s *session) addStreams(count int) {
	if count > 0 && s.streams.Add(int32(count)) == int32(count) {
		select {
		case s.inUse <- struct{}{}:
		default:
		}
	}
}

// watch returns when the session has ended (nil) or when the server is found dead (why).
// While no channel is open nothing is sent, but a question once sent is followed to its end: a
// caller that opens one channel at a time and gives each up would otherwise never let the watch
// finish.
func (s *session) watch() error {
	for {
		select {
		case <-s.closed:
			return nil
		default:
		}
		if s.streams.Load() == 0 {
			select {
			case <-s.inUse:
			case <-s.closed:
			}
			continue
		}
		if silence := s.conn.now() - s.conn.lastRead(); silence < keepAliveInterval {
			s.wait(keepAliveInterval - silence)
			continue
		}
		err := s.ask()
		if err != nil {
			return err
		}
	}
}

// ask asks the server for a sign of life and waits for one, or for the end of the session. The error
// says that there was none.
//
// The silence of a way that no longer carries the connection and the silence of a server that is
// busy with a name look alike here, but not to the kernel: the TCP of the busy server confirms the
// question at once. So a question TCP does not confirm ends the session after keepAliveTimeout, and
// one it confirms waits for the names the server may have to look up.
func (s *session) ask() error {
	asked := s.conn.now()
	probed := asked
	var resolving time.Duration
	s.probe()
	for {
		if !s.wait(keepAliveTimeout) || s.conn.lastRead() > asked {
			return nil
		}
		if resolving == 0 {
			// The channels opened behind the question cannot hold up its answer: they are
			// counted once, and not again while their callers go on trying.
			resolving = resolveTimeout * time.Duration(min(max(s.opening.Load(), 1), maxResolving))
		}
		timeout := unknownTimeout
		switch s.conn.tcpState(probed) {
		case tcpReceived:
			return nil
		case tcpUnconfirmed:
			return E.New("no answer from the server for ", s.silence(), ", nor from its TCP")
		case tcpConfirmed:
			timeout = keepAliveTimeout + resolving
		}
		now := s.conn.now()
		if now-asked >= timeout {
			return E.New("no answer from the server for ", s.silence())
		}
		probed = now
		s.probe()
	}
}

func (s *session) silence() time.Duration {
	return (s.conn.now() - s.conn.lastRead()).Round(time.Second)
}

// probe sends the question or, while the server still owes the answer to the last one, the same
// request without the wish for an answer: what counts then is that TCP has something to confirm.
// It does not wait: a write stands still behind a full send buffer.
func (s *session) probe() {
	pending, wantReply := &s.asking, true
	if pending.Load() {
		pending, wantReply = &s.probing, false
	}
	if !pending.CompareAndSwap(false, true) {
		return
	}
	asked := s.conn.now()
	go func() {
		defer pending.Store(false)
		_, _, err := s.client.SendRequest(keepAliveRequest, wantReply, nil)
		if err == nil && wantReply {
			s.answered.Store(int64(asked))
		}
	}()
}

// passed tells whether the server has come past what was sent to it at the time since. It works off
// in turn what it gets, so the answer to a later question says so. When there is no such answer yet
// the server is asked, unless it still owes one.
func (s *session) passed(since time.Duration) bool {
	if time.Duration(s.answered.Load()) > since {
		return true
	}
	if !s.asking.Load() {
		s.probe()
	}
	return false
}

// wait returns false when the session has ended meanwhile.
func (s *session) wait(duration time.Duration) bool {
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-s.closed:
		return false
	}
}

// sessionConn remembers when the last byte came from the server. Its clock is the monotonic one:
// the wall clock of a router jumps by years when it is set after the start.
type sessionConn struct {
	net.Conn
	// throughOutbound: another outbound made the connection, so a socket below it ends at a proxy
	throughOutbound bool
	start           time.Time
	read            atomic.Int64
}

func newSessionConn(conn net.Conn, throughOutbound bool) *sessionConn {
	return &sessionConn{Conn: conn, throughOutbound: throughOutbound, start: time.Now()}
}

func (c *sessionConn) Read(p []byte) (n int, err error) {
	n, err = c.Conn.Read(p)
	if n > 0 {
		c.read.Store(int64(c.now()))
	}
	return
}

func (c *sessionConn) now() time.Duration {
	return time.Since(c.start)
}

func (c *sessionConn) lastRead() time.Duration {
	return time.Duration(c.read.Load())
}

// tcpState tells what the kernel knows of the connection since the time since of its clock. The
// socket to a proxy is good for bad news only: what is not confirmed there does not get to the SSH
// server either, but a proxy confirms, and may send, whether the server behind it lives or not.
func (c *sessionConn) tcpState(since time.Duration) tcpStatus {
	state := tcpState(c.Conn, c.start.Add(since))
	if c.throughOutbound && state != tcpUnconfirmed {
		return tcpUnknown
	}
	return state
}

type tcpStatus int

const (
	// tcpUnknown: the connection is no socket of this host or goes through another outbound, or this
	// is not Linux
	tcpUnknown tcpStatus = iota
	// tcpReceived: data of the server has come, whether it has been read yet or not
	tcpReceived
	// tcpConfirmed: the TCP of the server has confirmed what was sent
	tcpConfirmed
	// tcpUnconfirmed: data is in flight and the TCP of the server has confirmed nothing
	tcpUnconfirmed
)

// tcpState tells what the kernel knows of a connection since a time. A variable for the tests,
// whose connections are not sockets.
var tcpState = kernelTCPState
