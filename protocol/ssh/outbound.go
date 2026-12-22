package ssh

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/filemanager"

	"golang.org/x/crypto/ssh"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.SSHOutboundOptions](registry, C.TypeSSH, NewOutbound)
}

var (
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper    = (*Outbound)(nil)
	_ adapter.OutboundWithMultiplex   = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger            logger.ContextLogger
	dialer            N.Dialer
	hasDetour         bool
	serverAddr        M.Socksaddr
	user              string
	hostKey           []ssh.PublicKey
	hostKeyAlgorithms []string
	cipher            []string
	mac               []string
	kexAlgorithm      []string
	clientVersion     string
	authMethod        []ssh.AuthMethod

	access    sync.Mutex // short: never held over a dial, a handshake or a write
	session   *session
	dial      *sessionDial
	closeIdle bool
	closed    bool

	hostKeysSeen []string // the fingerprints the log has told of
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.SSHOutboundOptions) (adapter.Outbound, error) {
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	outbound := &Outbound{
		Adapter:           outbound.NewAdapterWithDialerOptions(C.TypeSSH, tag, []string{N.NetworkTCP}, options.DialerOptions),
		logger:            logger,
		dialer:            outboundDialer,
		hasDetour:         options.Detour != "",
		serverAddr:        options.ServerOptions.Build(),
		user:              options.User,
		hostKeyAlgorithms: options.HostKeyAlgorithms,
		cipher:            options.Cipher,
		mac:               options.MAC,
		kexAlgorithm:      options.KexAlgorithm,
		clientVersion:     options.ClientVersion,
	}
	if outbound.serverAddr.Port == 0 {
		outbound.serverAddr.Port = 22
	}
	if outbound.user == "" {
		outbound.user = "root"
	}
	if outbound.clientVersion == "" {
		outbound.clientVersion = randomVersion()
	}
	if options.Password != "" {
		outbound.authMethod = append(outbound.authMethod, ssh.Password(options.Password))
	}
	if len(options.PrivateKey) > 0 || options.PrivateKeyPath != "" {
		var privateKey []byte
		if len(options.PrivateKey) > 0 {
			privateKey = []byte(strings.Join(options.PrivateKey, "\n"))
		} else {
			var err error
			privateKey, err = filemanager.ReadFile(ctx, os.ExpandEnv(options.PrivateKeyPath))
			if err != nil {
				return nil, E.Cause(err, "read private key")
			}
		}
		var signer ssh.Signer
		var err error
		if options.PrivateKeyPassphrase == "" {
			signer, err = ssh.ParsePrivateKey(privateKey)
		} else {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(privateKey, []byte(options.PrivateKeyPassphrase))
		}
		if err != nil {
			return nil, E.Cause(err, "parse private key")
		}
		outbound.authMethod = append(outbound.authMethod, ssh.PublicKeys(signer))
	}
	if len(options.HostKey) > 0 {
		for _, hostKey := range options.HostKey {
			key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(hostKey))
			if err != nil {
				return nil, E.Cause(err, "parse host key: ", hostKey)
			}
			outbound.hostKey = append(outbound.hostKey, key)
		}
		if len(outbound.hostKeyAlgorithms) == 0 {
			outbound.hostKeyAlgorithms = hostKeyAlgorithms(outbound.hostKey)
		}
	}
	return outbound, nil
}

func randomVersion() string {
	version := "SSH-2.0-OpenSSH_"
	if rand.Intn(2) == 0 {
		version += "7." + strconv.Itoa(rand.Intn(10))
	} else {
		version += "8." + strconv.Itoa(rand.Intn(9))
	}
	return version
}

// sessionDial is the making of a session, for everyone who waits for it.
type sessionDial struct {
	cancel  context.CancelFunc
	done    chan struct{}
	waiting int // under Outbound.access
	session *session
	err     error
}

// acquire returns the session with a stream of it taken, and whether the session was there before.
//
// One dial serves all who need a session: with a server that is not there each of them used to dial
// in its turn, one after the other, and the last waited for the sum. The dial goes on for as long as
// one of them waits.
func (s *Outbound) acquire(ctx context.Context) (session *session, reused bool, err error) {
	s.access.Lock()
	if s.closed {
		s.access.Unlock()
		return nil, false, net.ErrClosed
	}
	if s.session != nil {
		session = s.session
		session.addStreams(1)
		s.access.Unlock()
		return session, true, nil
	}
	dial := s.dial
	if dial == nil {
		dialCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
		dial = &sessionDial{cancel: cancel, done: make(chan struct{})}
		s.dial = dial
		go s.runDial(dialCtx, dial)
	}
	dial.waiting++
	s.access.Unlock()

	select {
	case <-dial.done:
		return dial.session, false, dial.err
	case <-ctx.Done():
	}
	s.access.Lock()
	select {
	case <-dial.done:
		// both at once: a stream is taken already
		s.access.Unlock()
		if dial.session != nil {
			s.releaseStream(dial.session, false)
		}
		return nil, false, ctx.Err()
	default:
	}
	dial.waiting--
	if dial.waiting == 0 {
		dial.cancel()
		if s.dial == dial {
			s.dial = nil
		}
	}
	s.access.Unlock()
	return nil, false, ctx.Err()
}

func (s *Outbound) runDial(ctx context.Context, dial *sessionDial) {
	defer dial.cancel()
	session, err := s.connect(ctx)
	s.access.Lock()
	if s.dial == dial {
		s.dial = nil
	}
	unwanted := s.closed || dial.waiting == 0
	if err == nil && !unwanted {
		session.addStreams(dial.waiting)
		s.session = session
		dial.session = session
		go s.watchSession(session)
	} else if err == nil {
		dial.err = net.ErrClosed
	} else {
		dial.err = err
	}
	close(dial.done)
	s.access.Unlock()
	if err == nil && unwanted {
		session.conn.Close()
	}
}

// watchSession closes a session whose server has fallen silent.
func (s *Outbound) watchSession(session *session) {
	err := session.watch()
	if err != nil {
		s.logger.Warn(err, ", closing the SSH session with ", session.streams.Load(), " connections")
		s.dropSession(session)
	}
}

// dropSession closes a session; the next connection makes another.
func (s *Outbound) dropSession(session *session) {
	s.access.Lock()
	if s.session == session {
		s.session = nil
	}
	s.access.Unlock()
	session.conn.Close()
}

func (s *Outbound) connect(ctx context.Context) (session *session, err error) {
	conn, err := s.dialer.DialContext(adapter.ContextForMultiplexSession(ctx), N.NetworkTCP, s.serverAddr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
	defer cancel()
	stopContext := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	defer func() {
		if !stopContext() {
			session = nil
			err = E.Cause(ctx.Err(), "connect to ssh server")
		}
	}()
	config := &ssh.ClientConfig{
		User:              s.user,
		Auth:              s.authMethod,
		ClientVersion:     s.clientVersion,
		HostKeyAlgorithms: s.hostKeyAlgorithms,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if len(s.hostKey) == 0 {
				s.warnHostKey(key)
				return nil
			}
			serverKey := key.Marshal()
			for _, hostKey := range s.hostKey {
				if bytes.Equal(serverKey, hostKey.Marshal()) {
					return nil
				}
			}
			return E.New("host key mismatch, server send ", key.Type(), " ", base64.StdEncoding.EncodeToString(serverKey))
		},
	}
	if len(s.cipher) > 0 {
		config.Ciphers = s.cipher
	} else {
		config.Ciphers = defaultCiphers()
	}
	if len(s.mac) > 0 {
		config.MACs = s.mac
	}
	if len(s.kexAlgorithm) > 0 {
		config.KeyExchanges = s.kexAlgorithm
	}
	watchedConn := newSessionConn(conn, s.hasDetour)
	clientConn, chans, reqs, err := ssh.NewClientConn(watchedConn, s.serverAddr.Addr.String(), config)
	if err != nil {
		conn.Close()
		return nil, E.Cause(err, "connect to ssh server")
	}

	// Not in the named result: the function above takes that one back when the wait ended meanwhile,
	// and the goroutine would find nil in it.
	established := newSession(ssh.NewClient(clientConn, chans, reqs), watchedConn)
	go func() {
		established.client.Wait()
		s.dropSession(established)
		close(established.closed)
	}()
	return established, nil
}

func (s *Outbound) InterfaceUpdated(ctx context.Context) {
	s.access.Lock()
	session := s.session
	s.access.Unlock()
	if session != nil {
		s.dropSession(session)
	}
}

func (s *Outbound) MultiplexEnabled() bool {
	return true
}

func (s *Outbound) SetKeepIdleConnections(keep bool) {
	s.access.Lock()
	s.closeIdle = !keep
	s.access.Unlock()
	if !keep {
		s.CloseIdleConnections()
	}
}

func (s *Outbound) CloseIdleConnections() {
	s.access.Lock()
	session := s.session
	if session == nil || session.streams.Load() > 0 {
		s.access.Unlock()
		return
	}
	s.session = nil
	s.access.Unlock()
	session.conn.Close()
}

func (s *Outbound) releaseStream(session *session, keepSession bool) {
	s.access.Lock()
	streams := session.streams.Add(-1)
	if s.session != session || !s.closeIdle || keepSession || streams > 0 {
		s.access.Unlock()
		return
	}
	s.session = nil
	s.access.Unlock()
	session.conn.Close()
}

func (s *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(s.close)
	return nil
}

func (s *Outbound) close() error {
	s.access.Lock()
	s.closed = true
	if s.dial != nil {
		s.dial.cancel()
	}
	session := s.session
	s.session = nil
	s.access.Unlock()
	if session == nil {
		return nil
	}
	return session.conn.Close()
}

func (s *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	// What x/crypto refuses by itself (a name with a bracket in it) is refused before: any other
	// failure of an opening is the server's word or the end of the session.
	if N.NetworkName(network) != N.NetworkTCP {
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
	address := destination.String()
	_, _, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	session, reused, err := s.acquire(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := s.openStream(ctx, session, network, address)
	if err == errSessionClosed && reused {
		// The session ended while this channel was being opened in it. Nothing of the caller
		// has been sent yet, so another session can take it, once.
		session, _, err = s.acquire(ctx)
		if err != nil {
			return nil, err
		}
		conn, err = s.openStream(ctx, session, network, address)
	}
	return conn, err
}

var errSessionClosed = E.New("the SSH session has ended")

// openStream opens a channel in the session, whose stream it takes over. A channel that is given up,
// by its caller or by the limit, stays a stream of the session until the server has answered it.
//
// The limit is for a destination the server does not reach. A server that looks up one name after the
// other may not even have come to the channel when openTimeout is over: with a dead first nameserver a
// name takes 5 s, and eight devices that gave up and asked again, each time behind the channels given
// up before, were never served. So the server is asked shortly before (see passed), and the last
// TCPConnectTimeout of the limit begins with its answer. Without one the channel waits for as long as
// the watch lets the session live, unless TCP says that the server does not get what is sent.
func (s *Outbound) openStream(ctx context.Context, session *session, network string, address string) (net.Conn, error) {
	type openResult struct {
		conn net.Conn
		err  error
	}
	var (
		keepSession = adapter.KeepSessionFromContext(ctx)
		answered    = make(chan openResult)
		givenUp     = make(chan struct{})
	)
	session.opening.Add(1)
	opened := session.conn.now()
	go func() {
		conn, err := session.client.Dial(network, address)
		session.opening.Add(-1)
		if err != nil {
			var refused *ssh.OpenChannelError
			if !errors.As(err, &refused) {
				s.dropSession(session)
				err = errSessionClosed
			}
			s.releaseStream(session, false)
		} else {
			conn = &chanConnWrapper{Conn: conn, onClose: func() { s.releaseStream(session, keepSession) }}
		}
		select {
		case answered <- openResult{conn, err}:
		case <-givenUp:
			if conn != nil {
				conn.Close()
			}
		}
	}()
	timer := time.NewTimer(openTimeout - C.TCPConnectTimeout - time.Second)
	defer timer.Stop()
	passed := false
	for {
		select {
		case result := <-answered:
			return result.conn, result.err
		case <-ctx.Done():
			close(givenUp)
			return nil, ctx.Err()
		case <-timer.C:
		}
		switch {
		case passed, session.conn.now()-opened >= openTimeout && session.conn.tcpState(opened) == tcpUnconfirmed:
			close(givenUp)
			return nil, E.Cause(os.ErrDeadlineExceeded, "open a connection to ", address, " on the SSH server")
		case session.passed(opened + time.Second): // one of the same second may have gone out before the channel
			passed = true
			timer.Reset(C.TCPConnectTimeout)
		default:
			timer.Reset(time.Second)
		}
	}
}

func (s *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

type chanConnWrapper struct {
	net.Conn
	closeOnce sync.Once
	onClose   func()
}

func (c *chanConnWrapper) Close() error {
	err := c.Conn.Close()
	c.closeOnce.Do(c.onClose)
	return err
}

func (c *chanConnWrapper) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *chanConnWrapper) SetReadDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *chanConnWrapper) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}
