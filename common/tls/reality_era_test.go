//go:build with_utls

package tls

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	F "github.com/sagernet/sing/common/format"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/hkdf"
)

// realityAge is what the REALITY servers of one time take a Client Hello for a stranger's by, read
// in XTLS/REALITY and seen of the released servers (lab/rperf/r35cha, 2026-12-22).
type realityAge struct {
	name string
	// the session ID is opened with ChaCha20-Poly1305 when the first cipher suite the server knows
	// is not one of AES-GCM (e07c3b0 to 4df2ec9), else always with AES-GCM
	openBySuites bool
	// a connection whose target takes X25519MLKEM768 is not the server's (up to v25.4.30): the client
	// gets the answer of the target, or, of the oldest servers, none (closesHybrid: the releases
	// 1.8.1 and 1.8.3 of Xray-core, not 1.8.4, and 1.11.15 of sing-box close it)
	noHybridTarget bool
	closesHybrid   bool
	// a Client Hello without an X25519MLKEM768 key share is a stranger's (since 8cdf7bf)
	wantsHybridShare bool
}

var (
	reality1_8_1   = realityAge{name: "Xray-core v1.8.1", noHybridTarget: true, closesHybrid: true}
	reality25_4_30 = realityAge{name: "Xray-core v25.4.30", openBySuites: true, noHybridTarget: true}
	reality26_7_28 = realityAge{name: "Xray-core v26.7.28"}
	reality26_11_9 = realityAge{name: "Xray-core v26.11.9", wantsHybridShare: true}
)

// realityHandshake is what a realityAgeServer met on one connection.
type realityHandshake struct {
	// the first cipher suite of the Client Hello but GREASE, whether there was one of GREASE (Chrome,
	// Edge and Safari send it, Firefox does not), and whether it has an X25519MLKEM768 key share
	first  uint16
	grease bool
	hybrid bool
	// it was one of the server's clients, and the suite of the connection
	accepted bool
	suite    uint16
	// its place among the server's: a refused one may end after the one that followed it
	order int
}

// realityAgeServer is a REALITY server of a given age, with a target that takes X25519MLKEM768 or
// not. The handshake with its clients is crypto/tls's: a certificate of an Ed25519 key signed by
// the authentication key is all REALITY adds to it. Strangers get the certificate of the target: one
// this host knows, which the client asks for a page then, or, of a target that takes
// X25519MLKEM768, one it does not know.
type realityAgeServer struct {
	t        *testing.T
	listener net.Listener
	key      *ecdh.PrivateKey
	stranger stdtls.Certificate

	access sync.Mutex
	age    realityAge
	// the target takes X25519MLKEM768
	hybridTarget bool
	// nobody is a client; the next so many handshakes are refused, whoever they are of
	closed bool
	refuse int
	// the next so many connections are closed, their hello read and not answered
	shut       int
	handshakes []realityHandshake
	// handshakes that have begun, and of them those that have not ended
	begun   int
	pending int
	// connections the client has not ended
	open sync.WaitGroup
}

func newRealityAgeServer(t *testing.T, age realityAge, hybridTarget bool) *realityAgeServer {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	server := &realityAgeServer{t: t, listener: listener, key: key, age: age, hybridTarget: hybridTarget}
	// before anything of this process verifies a certificate
	trusted, areSet := trustedServerCertificate()
	require.True(t, areSet, "the system roots of this process cannot be set: were they loaded by an earlier test?")
	server.stranger = trusted
	if hybridTarget {
		server.stranger = handshakeCertificate(t)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			server.open.Add(1)
			go func() {
				defer server.open.Done()
				defer conn.Close()
				server.serve(conn)
			}()
		}
	}()
	return server
}

func (s *realityAgeServer) address() M.Socksaddr {
	return M.SocksaddrFromNet(s.listener.Addr())
}

// options are those of a client of the server.
func (s *realityAgeServer) options(fingerprint string) option.OutboundTLSOptions {
	return option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: "example.org",
		UTLS:       &option.OutboundUTLSOptions{Enabled: true, Fingerprint: fingerprint},
		Reality: &option.OutboundRealityOptions{
			Enabled:   true,
			PublicKey: base64.RawURLEncoding.EncodeToString(s.key.PublicKey().Bytes()),
			ShortID:   "0123456789abcdef",
		},
	}
}

func (s *realityAgeServer) become(age realityAge, closed bool) {
	s.access.Lock()
	defer s.access.Unlock()
	s.age, s.closed = age, closed
}

// settle returns the handshakes since the last call, count at least: the server is done with one a
// moment after its client.
func (s *realityAgeServer) settle(t *testing.T, count int) []realityHandshake {
	t.Helper()
	var handshakes []realityHandshake
	require.Eventually(t, func() bool {
		s.access.Lock()
		defer s.access.Unlock()
		if s.pending > 0 || len(s.handshakes) < count {
			return false
		}
		handshakes, s.handshakes = s.handshakes, nil
		return true
	}, 5*time.Second, time.Millisecond)
	slices.SortFunc(handshakes, func(a, b realityHandshake) int { return a.order - b.order })
	return handshakes
}

type replayConn struct {
	net.Conn
	reader io.Reader
}

func (c replayConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (s *realityAgeServer) serve(conn net.Conn) {
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	reader := bufio.NewReaderSize(conn, 16<<10)
	header, err := reader.Peek(5)
	if err != nil {
		return
	}
	record, err := reader.Peek(5 + int(binary.BigEndian.Uint16(header[3:])))
	if err != nil {
		return
	}
	hello, read := readRealityHello(bytes.Clone(record[5:]))
	if !read {
		s.t.Error("not a Client Hello")
		return
	}
	s.access.Lock()
	if s.shut > 0 {
		s.shut--
		s.access.Unlock()
		return
	}
	age, hybridTarget, closed := s.age, s.hybridTarget, s.closed || s.refuse > 0
	s.refuse = max(s.refuse-1, 0)
	s.pending++
	s.begun++
	met := realityHandshake{first: hello.suites[0], grease: hello.grease, hybrid: hello.hybrid != nil, order: s.begun}
	s.access.Unlock()
	authKey := hello.open(s.key, age.openBySuites && !hello.aesFirst())
	known := !closed && authKey != nil && !(age.wantsHybridShare && hello.hybrid == nil)
	notServed := age.noHybridTarget && hybridTarget && hello.hybrid != nil
	met.accepted = known && !notServed
	if known && notServed && age.closesHybrid {
		s.access.Lock()
		s.handshakes = append(s.handshakes, met)
		s.pending--
		s.access.Unlock()
		return
	}
	config := &stdtls.Config{
		MinVersion:       stdtls.VersionTLS13,
		CurvePreferences: []stdtls.CurveID{stdtls.X25519},
		Certificates:     []stdtls.Certificate{s.stranger},
	}
	if hybridTarget {
		config.CurvePreferences = []stdtls.CurveID{stdtls.X25519MLKEM768, stdtls.X25519}
	}
	if met.accepted {
		config.Certificates = []stdtls.Certificate{realityCertificate(s.t, authKey)}
		config.GetConfigForClient = func(info *stdtls.ClientHelloInfo) (*stdtls.Config, error) {
			// A browser does not offer Ed25519 and the client of REALITY takes it all the same:
			// the list crypto/tls chooses from is the one it shows here.
			info.SignatureSchemes[0] = stdtls.Ed25519
			return nil, nil
		}
	}
	server := stdtls.Server(replayConn{conn, reader}, config)
	err = server.Handshake()
	if err == nil {
		met.suite = server.ConnectionState().CipherSuite
	}
	s.access.Lock()
	s.handshakes = append(s.handshakes, met)
	s.pending--
	s.access.Unlock()
	if err != nil {
		// until the client closes its connection
		_, _ = io.Copy(io.Discard, conn)
		return
	}
	_, _ = io.Copy(server, server)
}

type realityHelloMessage struct {
	raw       []byte
	random    []byte
	sessionID []byte
	// without GREASE, and whether there was any
	suites []uint16
	grease bool
	// the key shares, nil when there is none
	x25519 []byte
	hybrid []byte
}

func readRealityHello(raw []byte) (hello realityHelloMessage, read bool) {
	var (
		message                                        = cryptobyte.String(raw)
		body, session, suites, compression, extensions cryptobyte.String
		random                                         []byte
		kind                                           uint8
		version                                        uint16
	)
	if !message.ReadUint8(&kind) || kind != 1 || !message.ReadUint24LengthPrefixed(&body) || !message.Empty() ||
		!body.ReadUint16(&version) || !body.ReadBytes(&random, 32) || !body.ReadUint8LengthPrefixed(&session) ||
		!body.ReadUint16LengthPrefixed(&suites) || !body.ReadUint8LengthPrefixed(&compression) ||
		!body.ReadUint16LengthPrefixed(&extensions) || len(session) != 32 {
		return
	}
	hello.raw, hello.random, hello.sessionID = raw, random, bytes.Clone(session)
	for !suites.Empty() {
		var suite uint16
		if !suites.ReadUint16(&suite) {
			return
		}
		if isGREASE(suite) {
			hello.grease = true
		} else {
			hello.suites = append(hello.suites, suite)
		}
	}
	for !extensions.Empty() {
		var (
			extension    uint16
			data, shares cryptobyte.String
		)
		if !extensions.ReadUint16(&extension) || !extensions.ReadUint16LengthPrefixed(&data) {
			return
		}
		if extension != 51 {
			continue
		}
		if !data.ReadUint16LengthPrefixed(&shares) {
			return
		}
		for !shares.Empty() {
			var (
				group uint16
				share cryptobyte.String
			)
			if !shares.ReadUint16(&group) || !shares.ReadUint16LengthPrefixed(&share) {
				return
			}
			switch stdtls.CurveID(group) {
			case stdtls.X25519:
				hello.x25519 = share
			case stdtls.X25519MLKEM768:
				hello.hybrid = share
			}
		}
	}
	return hello, len(hello.suites) > 0
}

// aesFirst is aesgcmPreferred of XTLS/REALITY: whether the first suite the server knows is one of
// AES-GCM. Every hello here begins with a suite of TLS 1.3, which it does.
func (h realityHelloMessage) aesFirst() bool {
	return h.suites[0] == stdtls.TLS_AES_128_GCM_SHA256 || h.suites[0] == stdtls.TLS_AES_256_GCM_SHA384
}

// open opens the session ID and returns the authentication key, nil when it does not open.
func (h realityHelloMessage) open(key *ecdh.PrivateKey, chacha bool) []byte {
	share := h.x25519
	if share == nil && len(h.hybrid) > 32 {
		share = h.hybrid[len(h.hybrid)-32:]
	}
	public, err := ecdh.X25519().NewPublicKey(share)
	if err != nil {
		return nil
	}
	authKey, err := key.ECDH(public)
	if err != nil {
		return nil
	}
	_, err = hkdf.New(sha256.New, authKey, h.random[:20], []byte("REALITY")).Read(authKey)
	if err != nil {
		return nil
	}
	var aead cipher.AEAD
	if chacha {
		aead, _ = chacha20poly1305.New(authKey)
	} else {
		block, _ := aes.NewCipher(authKey)
		aead, _ = cipher.NewGCM(block)
	}
	// the session ID as it was when the hello was sealed: zeros
	additional := bytes.Clone(h.raw)
	clear(additional[39 : 39+32])
	plain, err := aead.Open(nil, h.random[20:], h.sessionID, additional)
	if err != nil || !bytes.Equal(plain[8:], []byte{0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef}) {
		return nil
	}
	return authKey
}

// realityCertificate is what a REALITY server shows its client: a certificate whose signature is
// the MAC of its key by the authentication key.
func realityCertificate(t *testing.T, authKey []byte) stdtls.Certificate {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Error(err)
		return stdtls.Certificate{}
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "example.org"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Error(err)
		return stdtls.Certificate{}
	}
	mac := hmac.New(sha512.New, authKey)
	mac.Write(public)
	copy(der[len(der)-ed25519.SignatureSize:], mac.Sum(nil))
	return stdtls.Certificate{Certificate: [][]byte{der}, PrivateKey: private}
}

// eraProxy is a proxy outbound a detour leads to: a connection through it is no socket to the
// server for the client.
type eraProxy struct {
	adapter.Outbound
}

func (eraProxy) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return new(net.Dialer).DialContext(ctx, network, destination.String())
}

// dialReality makes one connection and sends something over it.
func dialReality(t *testing.T, client Dialer, destination M.Socksaddr) (uint16, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	conn, err := client.DialTLSContext(ctx, destination)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	echo := make([]byte, 4)
	_, err = io.ReadFull(conn, echo)
	require.NoError(t, err)
	require.Equal(t, "ping", string(echo))
	return conn.ConnectionState().CipherSuite, nil
}

// realityMode is how a client dials its server.
type realityMode struct {
	name string
	// the option of the fingerprint fallback, and a connection inside that of a proxy outbound
	fallback, tunnel bool
}

// newRealityDialer makes the dialer of a client of the server.
func (s *realityAgeServer) newDialer(t *testing.T, ctx context.Context, fingerprint string, mode realityMode) Dialer {
	t.Helper()
	setFallback(t, mode.fallback)
	config, err := NewClient(ctx, log.NewNOPFactory().NewLogger(""), "example.org", s.options(fingerprint))
	require.NoError(t, err)
	var outbound N.Dialer = N.SystemDialer
	if mode.tunnel {
		outbound = dialer.NewDetour(detourOutbounds{outbounds: map[string]adapter.Outbound{"proxy": eraProxy{}}}, "proxy", false)
	}
	return NewDialer(outbound, config)
}

func withoutAESHardware(t *testing.T) {
	setAESHardware(t, false)
}

func setAESHardware(t *testing.T, present bool) {
	hardware := hasAESGCMHardware
	hasAESGCMHardware = present
	t.Cleanup(func() { hasAESGCMHardware = hardware })
}

// A client gets to the REALITY servers of every age, and on a CPU without AES hardware with
// ChaCha20-Poly1305 whatever fingerprint with such a hello it has: the first connection finds the
// hello the server takes, the next ones begin with it. The first hello is the browser's own, with the
// X25519MLKEM768 key share where it has one, but for safari and randomized: a server of today takes it
// at once.
// With the fallback off, or through another outbound, a client without a search has the hello as
// configured alone: what it does not get to then, a server that does not serve its key share or wants
// one it has not, it did not before.
func TestRealityServersOfEveryAge(t *testing.T) {
	quietLog(t)
	const (
		chacha = stdtls.TLS_CHACHA20_POLY1305_SHA256
		aes    = stdtls.TLS_AES_128_GCM_SHA256
	)
	ages := []realityAge{reality1_8_1, reality25_4_30, reality26_7_28, reality26_11_9}
	type expectation struct {
		mode         realityMode
		fingerprints []string
		// the handshakes of the first connection to the server of each age, 0 when there is none;
		// with a target that takes X25519MLKEM768 (hybrid) or with any
		handshakes [4]int
		hybrid     [4]int
		// the suite the servers take
		suites      [4]uint16
		aesHardware bool
	}
	var (
		withFallback = realityMode{name: "fallback", fallback: true}
		throughProxy = realityMode{name: "fallback, through a proxy", fallback: true, tunnel: true}
		withoutIt    = realityMode{name: "no fallback"}
		withoutProxy = realityMode{name: "no fallback, through a proxy", tunnel: true}
		allChaCha    = [4]uint16{chacha, chacha, chacha, chacha}
		allAES       = [4]uint16{aes, aes, aes, aes}
		browsers     = []string{"chrome", "firefox", "edge159", "random"}
		any          = append([]string{"randomized"}, browsers...)
		// what a fingerprint has with the key share: the fallback makes no search with AES hardware
		// but where the option asks for it
		withKeyShare = append([]string{"safari"}, browsers...)
	)
	// one that has drawn Safari begins as safari (TestRealitySafariBurst)
	drawRandom(t, helloChrome155)
	for _, expected := range []expectation{
		{withFallback, browsers, [4]int{1, 2, 1, 1}, [4]int{3, 2, 1, 1}, allChaCha, false},
		{withFallback, []string{"randomized"}, [4]int{1, 3, 1, 2}, [4]int{1, 3, 1, 2}, allChaCha, false},
		{withFallback, []string{"edge"}, [4]int{1, 2, 1, 3}, [4]int{1, 2, 1, 3}, allChaCha, false},
		// one order on every CPU; firefox is what it goes on to
		{withFallback, []string{"safari", "ios"}, [4]int{1, 1, 1, 2}, [4]int{1, 1, 1, 2}, [4]uint16{aes, aes, aes, chacha}, false},
		{throughProxy, browsers, [4]int{1, 2, 1, 1}, [4]int{3, 2, 1, 1}, allChaCha, false},
		{throughProxy, []string{"randomized"}, [4]int{1, 3, 1, 2}, [4]int{1, 3, 1, 2}, allChaCha, false},
		{throughProxy, []string{"edge"}, [4]int{1, 2, 1, 3}, [4]int{1, 2, 1, 3}, allChaCha, false},
		{throughProxy, []string{"safari"}, [4]int{1, 1, 1, 1}, [4]int{0, 0, 1, 1}, allAES, false},
		{withoutIt, any, [4]int{1, 2, 1, 1}, [4]int{0, 0, 1, 1}, allChaCha, false},
		{withoutIt, []string{"edge"}, [4]int{1, 2, 1, 0}, [4]int{1, 2, 1, 0}, allChaCha, false},
		{withoutIt, []string{"safari"}, [4]int{1, 1, 1, 1}, [4]int{0, 0, 1, 1}, allAES, false},
		{withoutIt, []string{"ios"}, [4]int{1, 1, 1, 0}, [4]int{1, 1, 1, 0}, allAES, false},
		{withoutProxy, any, [4]int{1, 2, 1, 1}, [4]int{0, 0, 1, 1}, allChaCha, false},
		{withoutProxy, []string{"edge"}, [4]int{1, 2, 1, 0}, [4]int{1, 2, 1, 0}, allChaCha, false},

		{withFallback, browsers, [4]int{1, 1, 1, 1}, [4]int{2, 2, 1, 1}, allAES, true},
		{withFallback, []string{"safari", "edge", "ios"}, [4]int{1, 1, 1, 2}, [4]int{1, 1, 1, 2}, allAES, true},
		{throughProxy, withKeyShare, [4]int{1, 1, 1, 1}, [4]int{0, 0, 1, 1}, allAES, true},
		{withoutIt, withKeyShare, [4]int{1, 1, 1, 1}, [4]int{0, 0, 1, 1}, allAES, true},
		{withoutIt, []string{"edge", "ios"}, [4]int{1, 1, 1, 0}, [4]int{1, 1, 1, 0}, allAES, true},
	} {
		setAESHardware(t, expected.aesHardware)
		for _, fingerprint := range expected.fingerprints {
			for _, hybridTarget := range []bool{false, true} {
				for index, age := range ages {
					name := fingerprint + ", " + expected.mode.name + ", " + age.name
					if expected.aesHardware {
						name += ", AES hardware"
					}
					handshakes := expected.handshakes[index]
					if hybridTarget {
						name += ", X25519MLKEM768 target"
						handshakes = expected.hybrid[index]
					}
					t.Run(name, func(t *testing.T) {
						server := newRealityAgeServer(t, age, hybridTarget)
						client := server.newDialer(t, context.Background(), fingerprint, expected.mode)
						suite, err := dialReality(t, client, server.address())
						if handshakes == 0 {
							require.Error(t, err)
							// a connection that ends without an answer is no refusal
							require.Equal(t, !(hybridTarget && age.closesHybrid), realityVerificationError(err), "%v", err)
							return
						}
						require.NoError(t, err)
						require.Equal(t, expected.suites[index], suite, stdtls.CipherSuiteName(suite))
						met := server.settle(t, handshakes)
						require.Len(t, met, handshakes)
						small := slices.Contains([]string{"edge", "ios"}, fingerprint) || fingerprint == "randomized" && expected.mode.fallback ||
							fingerprint == "safari" && expected.mode == withFallback
						require.Equal(t, !small, met[0].hybrid, "the first hello")
						for number, handshake := range met {
							require.Equal(t, number == handshakes-1, handshake.accepted, number)
						}
						// what the first connection found
						suite, err = dialReality(t, client, server.address())
						require.NoError(t, err)
						require.Equal(t, expected.suites[index], suite)
						require.Len(t, server.settle(t, 1), 1)
					})
				}
			}
		}
	}
}

// drawRandom makes random the fingerprint of an ID, where ChaCha20-Poly1305 does not come first.
func drawRandom(t *testing.T, id utls.ClientHelloID) {
	previous := randomFingerprint
	randomFingerprint = id
	t.Cleanup(func() { randomFingerprint = previous })
}

// The hello of Safari 26.3 with its X25519MLKEM768 key share froze a server in every burst through a
// line with a DPI (utlsKeyShareFirst). With the fallback on, a burst of a client of safari, or of a random
// that has drawn it, gets to a server of every age and does not send that hello once. With the fallback
// off nobody asked for another one, and it is what the client sends.
func TestRealitySafariBurst(t *testing.T) {
	quietLog(t)
	drawRandom(t, helloSafari26_3)
	const burst = 16
	for _, test := range []struct {
		fingerprint string
		aesHardware bool
	}{
		{"safari", true},
		{"safari", false},
		// without AES hardware random does not draw Safari
		{"random", true},
	} {
		setAESHardware(t, test.aesHardware)
		for _, fallback := range []bool{true, false} {
			for _, age := range []realityAge{reality1_8_1, reality25_4_30, reality26_7_28, reality26_11_9} {
				for _, hybridTarget := range []bool{false, true} {
					if !fallback && hybridTarget && age.noHybridTarget {
						// the server does not take the one hello of the client
						continue
					}
					name := F.ToString(test.fingerprint, ", AES hardware ", test.aesHardware, ", fallback ", fallback, ", ", age.name, ", X25519MLKEM768 target ", hybridTarget)
					t.Run(name, func(t *testing.T) {
						server := newRealityAgeServer(t, age, hybridTarget)
						client := server.newDialer(t, context.Background(), test.fingerprint, realityMode{fallback: fallback})
						met, full := server.burst(t, client, burst)
						if fallback {
							require.Zero(t, full, "of %d hellos", len(met))
						} else {
							require.Equal(t, burst, full)
						}
					})
				}
			}
		}
	}
}

// burst makes so many connections at once, all of which get through. It returns the handshakes of the
// server, and how many of the hellos had GREASE and the X25519MLKEM768 key share: that of Safari, where
// the client has no other with both.
func (s *realityAgeServer) burst(t *testing.T, client Dialer, count int) (met []realityHandshake, full int) {
	t.Helper()
	results := make(chan error, count)
	for range count {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			conn, err := client.DialTLSContext(ctx, s.address())
			if err == nil {
				conn.Close()
			}
			results <- err
		}()
	}
	for range count {
		require.NoError(t, <-results)
	}
	met = s.settle(t, count)
	for _, handshake := range met {
		if handshake.grease && handshake.hybrid {
			full++
		}
	}
	return
}

// random draws a browser at every start of the program, and the cache file outlives the start. What one
// start keeps for the full hello of Chrome or Firefox has the name that Safari's has in the next: a start
// that has drawn Safari does not begin with it. One that has drawn Chrome or Firefox goes on with it.
func TestRandomDrawnAnew(t *testing.T) {
	quietLog(t)
	setAESHardware(t, true)
	setFallback(t, true)
	const burst = 16
	for _, reality := range []bool{true, false} {
		for _, age := range []realityAge{reality26_7_28, reality26_11_9} {
			for before, first := range map[string]utls.ClientHelloID{"Chrome": helloChrome155, "Firefox": helloFirefox162} {
				t.Run(F.ToString("REALITY ", reality, ", ", age.name, ", ", before, " first"), func(t *testing.T) {
					server := newRealityAgeServer(t, age, false)
					options := server.options("random")
					if !reality {
						// the target alone
						server.become(age, true)
						options.Reality = nil
					}
					cache := &choiceCache{choices: make(map[string]choiceEntry)}
					ctx := service.ContextWith[adapter.CacheFile](context.Background(), adapter.CacheFile(cache))
					start := func(drawn utls.ClientHelloID) Dialer {
						drawRandom(t, drawn)
						config, err := NewClient(ctx, log.NewNOPFactory().NewLogger(""), "example.org", options)
						require.NoError(t, err)
						return NewDialer(N.SystemDialer, config)
					}
					_, err := dialReality(t, start(first), server.address())
					require.NoError(t, err)
					require.True(t, server.settle(t, 1)[0].hybrid)
					cache.wait(t, "random")

					met, _ := server.burst(t, start(helloChrome155), burst)
					require.Len(t, met, burst)
					for _, handshake := range met {
						require.True(t, handshake.hybrid && handshake.grease)
					}
					cache.wait(t, "random")

					met, full := server.burst(t, start(helloSafari26_3), burst)
					require.Zero(t, full, "of %d hellos", len(met))
				})
			}
		}
	}
}

// A server that is replaced by one of another age is found again by the next connection, in one
// dial, whatever worked before, also one that closes the connection of a hello it does not serve; one
// that refused everything for a moment, by the first connection after it, while the search rests.
func TestRealityServerReplaced(t *testing.T) {
	quietLog(t)
	ages := []realityAge{reality1_8_1, reality25_4_30, reality26_7_28, reality26_11_9}
	for _, test := range []struct {
		mode        realityMode
		aesHardware bool
	}{
		{realityMode{name: "fallback", fallback: true}, false},
		{realityMode{name: "through a proxy", fallback: true, tunnel: true}, false},
		{realityMode{name: "fallback, AES hardware", fallback: true}, true},
	} {
		setAESHardware(t, test.aesHardware)
		mode := test.mode
		for _, fingerprint := range []string{"chrome", "firefox", "edge", "safari", "randomized"} {
			if mode.tunnel && fingerprint == "safari" || test.aesHardware && fingerprint == "randomized" {
				// one order on every CPU: no search through a proxy; the order this process drew,
				// which may be one the servers of v1.8.3 to v25.4.30 refuse
				continue
			}
			for _, before := range ages {
				for _, after := range ages {
					t.Run(mode.name+", "+fingerprint+", "+before.name+" then "+after.name, func(t *testing.T) {
						server := newRealityAgeServer(t, before, true)
						client := server.newDialer(t, context.Background(), fingerprint, mode)
						_, err := dialReality(t, client, server.address())
						require.NoError(t, err)
						server.become(after, false)
						last, err := dialReality(t, client, server.address())
						require.NoError(t, err)

						server.become(after, true)
						for range 3 {
							_, err = dialReality(t, client, server.address())
							require.Error(t, err)
						}
						server.become(after, false)
						suite, err := dialReality(t, client, server.address())
						require.NoError(t, err, "the server is well again, the search rests")
						require.Equal(t, last, suite, "on what worked last")

						// nothing has ever worked
						server.become(after, true)
						client = server.newDialer(t, context.Background(), fingerprint, mode)
						for range 3 {
							_, err = dialReality(t, client, server.address())
							require.Error(t, err)
						}
						server.become(after, false)
						server.settle(t, 0)
						_, err = dialReality(t, client, server.address())
						require.NoError(t, err)
						require.LessOrEqual(t, len(server.settle(t, 1)), 2)
					})
				}
			}
		}
	}
}

// The target of a server of up to Xray-core v25.4.30 begins to take X25519MLKEM768 while a client uses
// the hello with that key share, which such a server does not serve from then on: the first dial
// after it finds the hello without, the next one tries the first again, and the ones after that make
// one handshake each, also those of a restarted client.
func TestRealityTargetTakesTheKeyShare(t *testing.T) {
	quietLog(t)
	// Safari begins without the key share
	drawRandom(t, helloChrome155)
	for _, test := range []struct {
		mode        realityMode
		aesHardware bool
	}{
		{realityMode{name: "fallback", fallback: true}, false},
		{realityMode{name: "through a proxy", fallback: true, tunnel: true}, false},
		{realityMode{name: "fallback, AES hardware", fallback: true}, true},
	} {
		setAESHardware(t, test.aesHardware)
		for _, fingerprint := range []string{"chrome", "firefox", "edge159", "random"} {
			for _, age := range []realityAge{reality1_8_1, reality25_4_30} {
				if !test.aesHardware && age.openBySuites {
					// it has the hello without the key share all along: with ChaCha20-Poly1305 first
					// it takes no other
					continue
				}
				t.Run(test.mode.name+", "+fingerprint+", "+age.name, func(t *testing.T) {
					server := newRealityAgeServer(t, age, false)
					cache := &choiceCache{choices: make(map[string]choiceEntry)}
					ctx := service.ContextWith[adapter.CacheFile](context.Background(), adapter.CacheFile(cache))
					client := server.newDialer(t, ctx, fingerprint, test.mode)
					dial := func(handshakes int, hybrid bool) {
						t.Helper()
						_, err := dialReality(t, client, server.address())
						require.NoError(t, err)
						met := server.settle(t, 1)
						if handshakes > 0 {
							require.Len(t, met, handshakes)
						}
						require.Equal(t, hybrid, met[len(met)-1].hybrid)
					}
					dial(0, true)
					dial(1, true)
					server.access.Lock()
					server.hybridTarget = true
					server.access.Unlock()
					dial(0, false)
					dial(0, false)
					for range 3 {
						dial(1, false)
					}
					config := client.(*defaultDialer).config
					fallback := newDialOf(config).(*utlsFallbackDial).fallback
					cache.wait(t, fallback.choiceName(fallback.paths[0].position))
					client = server.newDialer(t, ctx, fingerprint, test.mode)
					for range 2 {
						dial(1, false)
					}
				})
			}
		}
	}
}

// A server that refuses a single handshake is searched again by the next dial, on every CPU, and gets
// the hello it had. The dial that is refused gets through only when the server takes another hello of
// the list.
func TestRealityOneHandshakeRefused(t *testing.T) {
	quietLog(t)
	for _, aesHardware := range []bool{false, true} {
		setAESHardware(t, aesHardware)
		for _, fingerprint := range []string{"chrome", "firefox", "edge", "safari"} {
			for _, age := range []realityAge{reality1_8_1, reality25_4_30, reality26_7_28, reality26_11_9} {
				server := newRealityAgeServer(t, age, true)
				client := server.newDialer(t, context.Background(), fingerprint, realityMode{fallback: true})
				_, err := dialReality(t, client, server.address())
				require.NoError(t, err)
				met := server.settle(t, 1)
				before := met[len(met)-1]
				server.access.Lock()
				server.refuse = 1
				server.access.Unlock()
				_, _ = dialReality(t, client, server.address())
				_, err = dialReality(t, client, server.address())
				require.NoError(t, err, "%s, %s, AES hardware: %v", fingerprint, age.name, aesHardware)
				server.settle(t, 3)
				_, err = dialReality(t, client, server.address())
				require.NoError(t, err)
				met = server.settle(t, 1)
				require.Len(t, met, 1)
				require.Equal(t, before.hybrid, met[0].hybrid, "%s, %s, AES hardware: %v", fingerprint, age.name, aesHardware)
				require.Equal(t, before.suite, met[0].suite)
			}
		}
	}
}

// A server that is replaced while the search rests is found again by the next connection as well: in a
// rest after a server that refused everything for a moment, came back and let a connection through, and
// in one after a hello that was lost once. Either may last for minutes. After the rest a client has the
// hello that a new one finds, unless the one of the rest was never refused.
func TestRealityServerReplacedInARest(t *testing.T) {
	quietLog(t)
	ages := []realityAge{reality1_8_1, reality25_4_30, reality26_7_28, reality26_11_9}
	for _, test := range []struct {
		mode        realityMode
		aesHardware bool
		lost        bool
	}{
		{realityMode{name: "fallback", fallback: true}, false, false},
		{realityMode{name: "through a proxy", fallback: true, tunnel: true}, false, false},
		{realityMode{name: "fallback, AES hardware", fallback: true}, true, false},
		{realityMode{name: "fallback, a lost hello", fallback: true}, false, true},
		{realityMode{name: "fallback, AES hardware, a lost hello", fallback: true}, true, true},
	} {
		setAESHardware(t, test.aesHardware)
		mode := test.mode
		for _, fingerprint := range []string{"chrome", "firefox", "edge", "safari", "randomized"} {
			if mode.tunnel && fingerprint == "safari" || test.aesHardware && fingerprint == "randomized" {
				// as in TestRealityServerReplaced
				continue
			}
			for _, before := range ages {
				for _, after := range ages {
					t.Run(mode.name+", "+fingerprint+", "+before.name+" then "+after.name, func(t *testing.T) {
						server := newRealityAgeServer(t, before, true)
						client := server.newDialer(t, context.Background(), fingerprint, mode)
						dial := func(message string) {
							t.Helper()
							_, err := dialReality(t, client, server.address())
							require.NoError(t, err, message)
						}
						fallback := client.(*defaultDialer).config.(fingerprintFallbackConfig).fingerprintDial(mode.tunnel).(*utlsFallbackDial).fallback
						dial("the first server")
						if test.lost {
							fallback.access.Lock()
							fallback.paths[0].suspected = time.Now()
							fallback.access.Unlock()
						} else {
							server.become(before, true)
							_, err := dialReality(t, client, server.address())
							require.Error(t, err)
							server.become(before, false)
						}
						dial("the server is back")
						require.True(t, time.Now().Before(fallback.paths[0].restUntil), "the search does not rest")

						server.settle(t, 0)
						server.become(after, false)
						dial("another server in its place")
						rested := server.settle(t, 1)[0]
						dial("the same server")
						require.True(t, time.Now().Before(fallback.paths[0].restUntil), "the rest is over")

						fallback.access.Lock()
						fallback.paths[0].restUntil = time.Now()
						fallback.access.Unlock()
						dial("after the rest")
						server.settle(t, 0)
						dial("after the search")
						found := server.settle(t, 1)[0]
						require.True(t, found.accepted, "the hello after the rest")
						if !test.lost || !rested.accepted {
							client = server.newDialer(t, context.Background(), fingerprint, mode)
							dial("a new client")
							met := server.settle(t, 1)
							rested = met[len(met)-1]
						}
						require.Equal(t, rested.hybrid, found.hybrid)
						require.Equal(t, rested.suite, found.suite)
					})
				}
			}
		}
	}
}

// In a rest a dial makes a handshake with each hello at most once, and one that is refused goes on with
// what another dial has found meanwhile.
func TestRealityDialsOfARest(t *testing.T) {
	setFallback(t, true)
	quietLog(t)
	setAESHardware(t, false)
	config, _ := fallbackClient(t, "chrome", true)
	ctx, conn := context.Background(), localAddrConn{local: "192.0.2.10"}
	refused := &realityStrangerError{new(realityVerifyError)}
	begin := func() *utlsFallbackDial {
		dial := newDialOf(config).(*utlsFallbackDial)
		require.NoError(t, dial.ready(ctx, fallbackServer))
		dial.attempt(conn)
		return dial
	}
	dial := begin()
	dial.answered(0x1301)
	dial.done()
	f := dial.fallback
	resting := slices.IndexFunc(f.candidates, func(c utlsFallbackCandidate) bool {
		return c != f.candidates[f.keyShare] && c != f.candidates[f.configured]
	})
	require.GreaterOrEqual(t, resting, 0)
	f.access.Lock()
	f.paths[0].last, f.paths[0].good = resting, resting
	f.rests(f.paths[0], time.Now(), utlsFallbackRest)
	f.access.Unlock()

	first, second := begin(), begin()
	require.Equal(t, resting, first.position)
	require.Equal(t, resting, second.position)
	for _, next := range []int{f.keyShare, f.configured} {
		require.True(t, first.failed(ctx, fallbackServer, refused))
		first.attempt(conn)
		require.Equal(t, next, first.position)
	}
	first.answered(0x1301)
	require.True(t, second.failed(ctx, fallbackServer, refused))
	second.attempt(conn)
	require.Equal(t, f.configured, second.position, "what the first has found")
	second.answered(0x1301)

	third := begin()
	require.Equal(t, f.configured, third.position)
	require.True(t, third.failed(ctx, fallbackServer, refused))
	third.attempt(conn)
	require.Equal(t, f.keyShare, third.position)
	require.False(t, third.failed(ctx, fallbackServer, refused), "none is left")
}

// A server that is updated, and one that refuses a single handshake, keep ChaCha20-Poly1305: the dial
// that meets it may end on AES-GCM first, the last of the list and the one nearly every server takes,
// but the next one tries the others again, and that is what the cache file keeps. Once a day alone: a
// name that leads to servers of two ages by turns is not searched for ever.
func TestRealityWayBackIsNoChoice(t *testing.T) {
	withoutAESHardware(t)
	quietLog(t)
	const chacha, aes = stdtls.TLS_CHACHA20_POLY1305_SHA256, stdtls.TLS_AES_128_GCM_SHA256
	for _, mode := range []realityMode{{name: "fallback", fallback: true}, {name: "through a proxy", fallback: true, tunnel: true}, {name: "no fallback"}} {
		for _, fingerprint := range []string{"chrome", "firefox", "edge"} {
			for _, updated := range []bool{false, true} {
				name := mode.name + ", " + fingerprint + ", one handshake refused"
				if updated {
					name = mode.name + ", " + fingerprint + ", updated"
				}
				t.Run(name, func(t *testing.T) {
					server := newRealityAgeServer(t, reality25_4_30, false)
					cache := &choiceCache{choices: make(map[string]choiceEntry)}
					ctx := service.ContextWith[adapter.CacheFile](context.Background(), adapter.CacheFile(cache))
					client := server.newDialer(t, ctx, fingerprint, mode)
					suiteOf := func(handshakes int) uint16 {
						t.Helper()
						suite, err := dialReality(t, client, server.address())
						require.NoError(t, err)
						if met := server.settle(t, 1); handshakes > 0 {
							require.Len(t, met, handshakes)
						}
						return suite
					}
					require.Equal(t, chacha, suiteOf(0))
					server.access.Lock()
					if updated {
						server.age = reality26_7_28
					} else {
						server.refuse = 1
					}
					server.access.Unlock()
					if suiteOf(0) == aes {
						// it would be written in the background
						time.Sleep(20 * time.Millisecond)
						cache.access.Lock()
						for _, entry := range cache.choices {
							require.NotContains(t, entry.choice, "AES-GCM first", "kept before the others are tried")
						}
						cache.access.Unlock()
					}
					require.Equal(t, chacha, suiteOf(0), "the dial after it")
					require.Equal(t, chacha, suiteOf(1))
					if updated {
						return
					}
					sealed := fingerprint + sealedWithChaCha
					if mode.fallback && fingerprint != "edge" {
						sealed = fingerprint + " without X25519MLKEM768" + sealedWithChaCha + " after " + fingerprint + " (ChaCha20-Poly1305 first)"
					}
					cache.wait(t, sealed)

					// the same again within the day: what every server takes, without another search
					server.access.Lock()
					server.refuse = 1
					server.access.Unlock()
					require.Equal(t, aes, suiteOf(0))
					require.Equal(t, aes, suiteOf(1))
				})
			}
		}
	}
}

// One refused handshake does not end on a hello the server closes the connection for. A server of
// before v1.8.4 behind a target that takes X25519MLKEM768 does so with the key share, which the dial
// that meets the refusal comes to in some lists, and the next one, which tries those before what it
// got through with again, in the others: both go on, and the one after them has what worked before.
func TestRealityClosedHelloIsLeft(t *testing.T) {
	withoutAESHardware(t)
	quietLog(t)
	for _, mode := range []realityMode{{name: "fallback", fallback: true}, {name: "through a proxy", fallback: true, tunnel: true}} {
		for _, fingerprint := range []string{"chrome", "firefox", "edge", "edge159", "randomized"} {
			t.Run(mode.name+", "+fingerprint, func(t *testing.T) {
				server := newRealityAgeServer(t, reality1_8_1, true)
				client := server.newDialer(t, context.Background(), fingerprint, mode)
				_, err := dialReality(t, client, server.address())
				require.NoError(t, err)
				server.settle(t, 1)
				server.access.Lock()
				server.refuse = 1
				server.access.Unlock()
				_, err = dialReality(t, client, server.address())
				require.NoError(t, err, "the dial that is refused")
				server.settle(t, 2)
				_, err = dialReality(t, client, server.address())
				require.NoError(t, err, "the dial after it")
				server.settle(t, 1)
				for range 2 {
					suite, err := dialReality(t, client, server.address())
					require.NoError(t, err)
					require.Equal(t, stdtls.TLS_CHACHA20_POLY1305_SHA256, suite)
					require.Len(t, server.settle(t, 1), 1)
				}
			})
		}
	}
}

// A server that closes connections whatever their hello, one that is restarted or a relay in front of
// one that is down, does not change the hello of a client, with the key share or without: one closed
// connection is made again with the same, and after more of them the path is back on it. A dial that
// meets one closed connection gets through.
func TestRealityConnectionClosed(t *testing.T) {
	quietLog(t)
	for _, test := range []struct {
		mode        realityMode
		aesHardware bool
	}{
		{realityMode{name: "fallback", fallback: true}, false},
		{realityMode{name: "through a proxy", fallback: true, tunnel: true}, false},
		{realityMode{name: "fallback, AES hardware", fallback: true}, true},
	} {
		setAESHardware(t, test.aesHardware)
		for _, fingerprint := range []string{"chrome", "edge"} {
			t.Run(test.mode.name+", "+fingerprint, func(t *testing.T) {
				server := newRealityAgeServer(t, reality26_11_9, true)
				client := server.newDialer(t, context.Background(), fingerprint, test.mode)
				_, err := dialReality(t, client, server.address())
				require.NoError(t, err)
				met := server.settle(t, 1)
				require.True(t, met[len(met)-1].hybrid, "a server since v26.9.8 takes no other")
				shut := func(connections int) {
					server.access.Lock()
					server.shut = connections
					server.access.Unlock()
				}

				for range 2 {
					// a connection closed before the hello was taken again does not count
					shut(1)
					_, err = dialReality(t, client, server.address())
					require.NoError(t, err, "one connection closed")
					require.Len(t, server.settle(t, 1), 1, "the same hello, no other")
				}

				// connections that were open when the server went are one closed connection
				var dials []*utlsFallbackDial
				for range 3 {
					dial := client.(*defaultDialer).config.(fingerprintFallbackConfig).fingerprintDial(test.mode.tunnel).(*utlsFallbackDial)
					require.NoError(t, dial.ready(context.Background(), server.address()))
					dial.attempt(localAddrConn{local: "127.0.0.1"})
					dials = append(dials, dial)
				}
				hello := dials[0].position
				for _, dial := range dials {
					require.True(t, dial.failed(context.Background(), server.address(), io.EOF))
					dial.attempt(localAddrConn{local: "127.0.0.1"})
					require.Equal(t, hello, dial.position)
					dial.done()
				}
				_, err = dialReality(t, client, server.address())
				require.NoError(t, err)
				require.Len(t, server.settle(t, 1), 1)

				for _, burst := range []int{1, 8} {
					shut(1 << 20)
					results := make(chan error, burst)
					for range burst {
						go func() {
							conn, err := client.DialTLSContext(context.Background(), server.address())
							if err == nil {
								conn.Close()
							}
							results <- err
						}()
					}
					for range burst {
						require.Error(t, <-results)
					}
					shut(0)
					server.settle(t, 0)
					for again := range 2 {
						_, err = dialReality(t, client, server.address())
						require.NoError(t, err)
						met = server.settle(t, 1)
						require.LessOrEqual(t, len(met), 2-again, "after %d dials that met closed connections alone", burst)
						require.True(t, met[len(met)-1].hybrid && met[len(met)-1].accepted)
					}
				}
			})
		}
	}
}

// A path that does not let the hellos of the configured fingerprint through lets the client get to
// the servers of every age with firefox, also to those that refuse firefox with ChaCha20-Poly1305
// first: up to podkop-engine r34 firefox had AES-GCM first on every CPU, and they took it. The
// fingerprints are those of one order; the others go on to no other browser's hello.
func TestRealityHelloDropped(t *testing.T) {
	withoutAESHardware(t)
	quietLog(t)
	setFallback(t, true)
	const chacha, aes = stdtls.TLS_CHACHA20_POLY1305_SHA256, stdtls.TLS_AES_128_GCM_SHA256
	for _, fingerprint := range []string{"safari", "ios", "qq"} {
		for index, age := range []realityAge{reality1_8_1, reality25_4_30, reality26_7_28, reality26_11_9} {
			server := newRealityAgeServer(t, age, false)
			config, err := NewClient(context.Background(), log.NewNOPFactory().NewLogger(""), "example.org", server.options(fingerprint))
			require.NoError(t, err)
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			dial := newDialOf(config).(*utlsFallbackDial)
			require.NoError(t, dial.ready(ctx, server.address()))
			dials := 1
			for {
				conn, err := net.Dial("tcp", server.listener.Addr().String())
				require.NoError(t, err)
				defer conn.Close()
				attempt, _ := dial.attempt(conn)
				candidate := dial.fallback.candidates[dial.position]
				if candidate.name == fingerprint {
					again, err := dial.unanswered(server.address())
					require.True(t, again, "%s, %s: %v", fingerprint, age.name, err)
					continue
				}
				tlsConn, err := ClientHandshake(ctx, conn, attempt)
				if err != nil {
					if !dial.failed(ctx, server.address(), err) {
						dial.done()
						dial = newDialOf(config).(*utlsFallbackDial)
						require.NoError(t, dial.ready(ctx, server.address()))
						dials++
					}
					continue
				}
				require.Equal(t, "firefox", candidate.name)
				require.Equal(t, [4]uint16{chacha, aes, chacha, chacha}[index], tlsConn.ConnectionState().CipherSuite, "%s, %s", fingerprint, age.name)
				require.Equal(t, 1, dials, "%s, %s", fingerprint, age.name)
				tlsConn.Close()
				break
			}
			dial.done()
		}
	}
}

// A dial that goes on after refusals alone waits for no other: the connections of a burst (a probe
// of the block detector is one) go out at once, each finds what the server takes, and what one
// found the next ones begin with.
func TestRealityBurstWithoutFallback(t *testing.T) {
	withoutAESHardware(t)
	quietLog(t)
	for _, mode := range []realityMode{{name: "no fallback"}, {name: "through a proxy", fallback: true, tunnel: true}} {
		t.Run(mode.name, func(t *testing.T) {
			server := newRealityAgeServer(t, reality25_4_30, false)
			client := server.newDialer(t, context.Background(), "edge", mode)
			const burst = 16
			results := make(chan error, burst)
			for range burst {
				go func() {
					ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
					defer cancel()
					conn, err := client.DialTLSContext(ctx, server.address())
					if err == nil {
						conn.Close()
					}
					results <- err
				}()
			}
			for range burst {
				require.NoError(t, <-results)
			}
			met := server.settle(t, burst+1)
			refused := 0
			for _, handshake := range met {
				if !handshake.accepted {
					refused++
				}
			}
			t.Logf("%d refused handshakes on %d connections", refused, burst)
			require.LessOrEqual(t, refused, burst, "at most one of each connection")
			_, err := dialReality(t, client, server.address())
			require.NoError(t, err)
			require.Len(t, server.settle(t, 1), 1)
		})
	}
}

// Without the watch only a refusal moves a dial on. A server that does not answer keeps the dial
// until its caller gives up, one connection, and the next dial sends the same hello: what a tunnel
// or a path without the fallback does with a ClientHello is not known. A connection that is closed is
// a refusal of the key share where the list has a hello without: the dial goes through the list once,
// and the next ones make one connection while the search rests.
func TestRealityRefusalsOnly(t *testing.T) {
	withoutAESHardware(t)
	quietLog(t)
	for _, mode := range []realityMode{{name: "no fallback"}, {name: "through a proxy", fallback: true, tunnel: true}} {
		t.Run(mode.name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer listener.Close()
			hellos := make(chan realityHelloMessage, 8)
			var silent atomic.Bool
			silent.Store(true)
			go func() {
				for {
					conn, err := listener.Accept()
					if err != nil {
						return
					}
					t.Cleanup(func() { conn.Close() })
					go func() {
						record := make([]byte, 16<<10)
						n, _ := io.ReadAtLeast(conn, record, 5)
						for n < 5+int(binary.BigEndian.Uint16(record[3:])) {
							more, err := conn.Read(record[n:])
							if err != nil {
								return
							}
							n += more
						}
						hello, _ := readRealityHello(record[5:n])
						hellos <- hello
						if !silent.Load() {
							// a failure of another kind: the connection ends
							conn.Close()
						}
					}()
				}
			}()
			server := newRealityAgeServer(t, reality25_4_30, false)
			cache := &choiceCache{choices: make(map[string]choiceEntry)}
			client := server.newDialer(t, service.ContextWith[adapter.CacheFile](context.Background(), adapter.CacheFile(cache)), "chrome", mode)
			destination := M.SocksaddrFromNet(listener.Addr())
			const full, small, smallAES = "with the key share", "without", "without, AES-GCM first"
			for index, expected := range [][]string{{full}, {full}, {full}, {full}} {
				if index == 2 {
					silent.Store(false)
				}
				if index >= 2 && mode.fallback {
					expected = [][]string{{full, small, small, smallAES}, {smallAES}}[index-2]
				}
				ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
				_, err = client.DialTLSContext(ctx, destination)
				cancel()
				require.Error(t, err)
				time.Sleep(50 * time.Millisecond)
				var sent []string
				for range len(hellos) {
					switch hello := <-hellos; {
					case hello.hybrid != nil:
						require.Equal(t, uint16(stdtls.TLS_CHACHA20_POLY1305_SHA256), hello.suites[0])
						sent = append(sent, full)
					case hello.suites[0] == stdtls.TLS_CHACHA20_POLY1305_SHA256:
						sent = append(sent, small)
					default:
						sent = append(sent, smallAES)
					}
				}
				require.Equal(t, expected, sent, "dial %d", index+1)
			}
			require.Zero(t, cache.writeCount())
		})
	}
}

// The block detector is told once what a dial met, however many hellos a server refused on the way:
// a server that took the second one is well. Through a tunnel it is told nothing.
func TestRealityOutcomeWithoutFallback(t *testing.T) {
	withoutAESHardware(t)
	quietLog(t)
	for _, mode := range []realityMode{{name: "no fallback"}, {name: "through a proxy", fallback: true, tunnel: true}, {name: "no fallback, through a proxy", tunnel: true}} {
		t.Run(mode.name, func(t *testing.T) {
			server := newRealityAgeServer(t, reality25_4_30, false)
			cache := &choiceCache{choices: make(map[string]choiceEntry)}
			ctx := service.ContextWith[adapter.CacheFile](context.Background(), adapter.CacheFile(cache))
			client := server.newDialer(t, ctx, "edge", mode)
			_, err := dialReality(t, client, server.address())
			require.NoError(t, err)
			require.Len(t, server.settle(t, 2), 2)
			key := adapter.DetectOutcomeKey("edge", "example.org", server.address())
			cache.wait(t, "edge"+sealedWithChaCha)
			if mode.tunnel {
				time.Sleep(50 * time.Millisecond)
				require.Zero(t, cache.outcomeWriteCount())
				server.become(reality25_4_30, true)
				_, err = dialReality(t, client, server.address())
				require.Error(t, err)
				time.Sleep(50 * time.Millisecond)
				require.Zero(t, cache.outcomeWriteCount())
				return
			}
			outcome := func() (byte, string, int) {
				time.Sleep(50 * time.Millisecond)
				flags, fingerprint, _, _ := cache.LoadDetectOutcome(key)
				return flags, fingerprint, cache.outcomeWriteCount()
			}
			flags, fingerprint, writes := outcome()
			require.Zero(t, flags)
			require.Equal(t, "edge", fingerprint)
			require.Equal(t, 1, writes)
			server.become(reality25_4_30, true)
			_, err = dialReality(t, client, server.address())
			require.Error(t, err)
			flags, _, writes = outcome()
			require.Equal(t, adapter.DetectFailed, flags)
			require.Equal(t, 2, writes)

			// a restart begins with what the cache file holds
			server.become(reality25_4_30, false)
			server.settle(t, 0)
			client = server.newDialer(t, ctx, "edge", mode)
			_, err = dialReality(t, client, server.address())
			require.NoError(t, err)
			require.Len(t, server.settle(t, 1), 1)
		})
	}
}

// On a CPU with AES hardware nothing is searched for where nothing was: with the fallback off, and
// through another outbound, a client dials once, with the hello as configured.
func TestRealityOnceWithAESHardware(t *testing.T) {
	hardware := hasAESGCMHardware
	hasAESGCMHardware = true
	t.Cleanup(func() { hasAESGCMHardware = hardware })
	quietLog(t)
	for _, mode := range []realityMode{{name: "no fallback"}, {name: "through a proxy", fallback: true, tunnel: true}} {
		for _, fingerprint := range []string{"chrome", "firefox", "edge", "safari", "randomized"} {
			server := newRealityAgeServer(t, reality26_7_28, true)
			client := server.newDialer(t, context.Background(), fingerprint, mode)
			server.become(reality26_7_28, true)
			for range 2 {
				_, err := dialReality(t, client, server.address())
				require.Error(t, err)
				met := server.settle(t, 1)
				require.Len(t, met, 1, fingerprint)
				require.Equal(t, fingerprint != "edge", met[0].hybrid, fingerprint)
			}
			server.become(reality26_7_28, false)
			_, err := dialReality(t, client, server.address())
			require.NoError(t, err)
		}
	}
}

// The connection of a handshake that ends on the certificate of the target is closed at once: no
// request of a browser runs over it, as over one whose certificate this host accepts, and the
// dialer leaves the connection of a failed verification to that request.
func TestRealityRejectedConnectionClosed(t *testing.T) {
	quietLog(t)
	for _, fingerprint := range []string{"edge", "chrome"} {
		// with this target the certificate is one this host does not know
		server := newRealityAgeServer(t, reality26_11_9, true)
		server.become(reality26_11_9, true)
		_, err := dialReality(t, server.newDialer(t, context.Background(), fingerprint, realityMode{}), server.address())
		require.True(t, realityVerificationError(err), "%v", err)
		ended := make(chan struct{})
		go func() {
			server.open.Wait()
			close(ended)
		}()
		select {
		case <-ended:
		case <-time.After(3 * time.Second):
			t.Fatalf("%s: the connection is still open", fingerprint)
		}
	}
}

// lineLog keeps every line of a client's log.
type lineLog struct {
	access sync.Mutex
	lines  []string
}

func (l *lineLog) WriteMessage(level log.Level, message string) {
	l.access.Lock()
	defer l.access.Unlock()
	l.lines = append(l.lines, message)
}

func (l *lineLog) take() []string {
	l.access.Lock()
	defer l.access.Unlock()
	lines := l.lines
	l.lines = nil
	return lines
}

// The log says which hello is used, where it comes from, and the suite the server took, once and
// not on every connection; of a refusal, which servers refuse such a hello; and of a server that
// takes none that the hello is not the cause.
func TestRealityLog(t *testing.T) {
	withoutAESHardware(t)
	quietLog(t)
	setFallback(t, true)
	writer := new(lineLog)
	factory := log.NewDefaultFactory(context.Background(), log.Formatter{BaseTime: time.Now()}, io.Discard, "", writer, false)
	factory.SetLevel(log.LevelInfo)
	require.NoError(t, factory.Start())
	defer factory.Close()
	cache := &choiceCache{choices: make(map[string]choiceEntry)}
	ctx := service.ContextWith[adapter.CacheFile](context.Background(), adapter.CacheFile(cache))
	server := newRealityAgeServer(t, reality25_4_30, false)
	address := server.address().String()
	client := func(fingerprint string) Dialer {
		config, err := NewClient(ctx, factory.NewLogger("tls"), "example.org", server.options(fingerprint))
		require.NoError(t, err)
		return NewDialer(N.SystemDialer, config)
	}
	has := func(line string, parts ...string) {
		t.Helper()
		for _, part := range parts {
			require.Contains(t, line, part)
		}
	}
	edge := client("edge")
	for range 2 {
		_, err := dialReality(t, edge, server.address())
		require.NoError(t, err)
	}
	lines := writer.take()
	require.Len(t, lines, 2, "%q", lines)
	has(lines[0], "the handshake with "+address+" refused edge (ChaCha20-Poly1305 first), retrying with edge"+sealedWithChaCha+": REALITY servers since Xray-core v26.9.8 reject",
		"; those of Xray-core v1.8.3 to v25.4.30 and sing-box v1.12.0 to v1.12.9 reject ChaCha20-Poly1305 first unless the session ID is sealed with it")
	has(lines[1], "edge"+sealedWithChaCha+" is answered where edge (ChaCha20-Poly1305 first) was not; it is used from now on; the server "+address+" took TLS_CHACHA20_POLY1305_SHA256")

	// after a restart
	cache.wait(t, "edge"+sealedWithChaCha)
	edge = client("edge")
	for range 2 {
		_, err := dialReality(t, edge, server.address())
		require.NoError(t, err)
	}
	lines = writer.take()
	require.Len(t, lines, 1, "%q", lines)
	has(lines[0], "edge"+sealedWithChaCha+" is used as it was before; the server "+address+" took TLS_CHACHA20_POLY1305_SHA256")

	// a client no server knows
	server.become(reality25_4_30, true)
	_, err := dialReality(t, client("chrome"), server.address())
	require.Error(t, err)
	has(err.Error(), "or because of a wrong public_key, short_id or server_name")
	lines = writer.take()
	require.Len(t, lines, 4, "%q", lines)
	has(lines[0], "refused chrome (ChaCha20-Poly1305 first), retrying with chrome without X25519MLKEM768"+sealedWithChaCha+": REALITY servers up to Xray-core v25.4.30 reject a Client Hello with an X25519MLKEM768 key share when their target takes it; those of")
	has(lines[1], ", retrying with chrome without X25519MLKEM768 (ChaCha20-Poly1305 first): REALITY servers since Xray-core v26.9.8 reject", "; all but Xray-core v1.8.3 to v25.4.30 and sing-box v1.12.0 to v1.12.9 reject a session ID sealed with ChaCha20-Poly1305")
	has(lines[2], ", retrying with chrome without X25519MLKEM768 (AES-GCM first): REALITY servers since Xray-core v26.9.8 reject", "; those of Xray-core v1.8.3 to v25.4.30 and sing-box v1.12.0 to v1.12.9 reject ChaCha20-Poly1305 first unless the session ID is sealed with it")
	has(lines[3], "got through to "+address+" (the server took every one for a stranger's: a wrong public_key, short_id or server_name, or a clock that is off)", "; the fallback rests for 30s, chrome without X25519MLKEM768 (AES-GCM first) is used meanwhile")

	// with AES hardware too
	hasAESGCMHardware = true
	server.become(reality26_7_28, false)
	_, err = dialReality(t, client("firefox"), server.address())
	require.NoError(t, err)
	lines = writer.take()
	require.Len(t, lines, 1, "%q", lines)
	has(lines[0], "firefox is answered; it is used; the server "+address+" took TLS_AES_128_GCM_SHA256")
}
