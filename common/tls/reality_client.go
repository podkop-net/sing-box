//go:build with_utls

package tls

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	mRand "math/rand"
	"net"
	"net/http"
	"os"
	"reflect"
	"strings"
	"time"
	"unsafe"

	"github.com/sagernet/sing-box/adapter"
	tf "github.com/sagernet/sing-box/common/tlsfragment"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/debug"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	aTLS "github.com/sagernet/sing/common/tls"
	"github.com/sagernet/sing/service"

	utls "github.com/metacubex/utls"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/net/http2"
)

var _ ConfigCompat = (*RealityClientConfig)(nil)

type RealityClientConfig struct {
	ctx       context.Context
	uClient   *UTLSClientConfig
	publicKey []byte
	shortID   [8]byte
	// the name of a uTLS fingerprint without an X25519MLKEM768 key share, otherwise empty
	classicFingerprint string
	// that fingerprint is one the fingerprint fallback has gone on to, not the configured one
	classicFallback bool
	// the configured fingerprint name, for the block detector's key when the fallback is off
	// (podkop-engine); it defaults to "chrome", as the fallback does
	fingerprint string
	// what the block detector reads of the server when the fallback is off, shared with the
	// clones (podkop-engine)
	outcome *detectOutcomeWriter
}

// REALITY servers since Xray-core v26.9.8 (XTLS/REALITY@8cdf7bf) take a Client Hello
// without an X25519MLKEM768 key share for a stranger and pass it on to the target, whose
// certificate then fails the verification. Older servers accept such a Client Hello, so
// the fingerprints that carry only X25519 are not refused, but the cause is named.
const (
	realityHybridKeyShareNote = "REALITY servers since Xray-core v26.9.8 reject a Client Hello without an X25519MLKEM768 key share"
	// what to configure in place of such a fingerprint
	realityHybridKeyShareAdvice = ", use chrome, firefox, safari, random or randomized"
)

// realityFallbackRequestWait bounds the request a client that failed the verification sends
// to the target, as a browser would. Since sing-box 1.14.7 the request runs in the background
// and owns the connection, so the error returns at once and the fingerprint fallback tries its
// next candidate without waiting; upstream bounds the request by the handshake timeout, here
// it has this long. The common targets of REALITY answer their whole first page within 1.34 s
// of the handshake from a datacenter, and www.microsoft.com did not answer at all
// (lab/runs/2026-11-28-reality-fallback); with the handshake timeout such a target would hold
// a connection of every failed attempt for 15 s.
const realityFallbackRequestWait = 2 * time.Second

// realityStrangerError is the failure of a handshake with a fingerprint without the
// X25519MLKEM768 key share that the server answered as it answers a stranger, with the
// certificate of its target: what a server since Xray-core v26.9.8 does with every such
// Client Hello, whatever it did before it was updated.
type realityStrangerError struct {
	error
}

func (e *realityStrangerError) Unwrap() error {
	return e.error
}

// checkRealityFingerprint refuses the uTLS fingerprints REALITY cannot work with and
// reports whether the named one lacks the X25519MLKEM768 key share.
func checkRealityFingerprint(name string) (classic bool, err error) {
	switch name {
	case "android", "360":
		// Client Hellos of TLS 1.2: no key share to derive the authentication key from
		return false, E.New("uTLS fingerprint ", name, " is unsupported in reality: a TLS 1.2 Client Hello without a key share, use chrome, firefox, safari, random or randomized")
	case "edge", "ios", "qq":
		return true, nil
	default:
		return false, nil
	}
}

// verificationFailed is the error of a failed verification, cause being what the
// handshake itself failed with, if it did. It names the fingerprint that may be the
// cause, and what to configure in its place when it is the configured one.
func (e *RealityClientConfig) verificationFailed(cause error) error {
	failure := &realityVerifyError{cause: cause}
	if e.classicFingerprint == "" {
		return failure
	}
	failure.note = ", possibly because of the uTLS fingerprint " + e.classicFingerprint + ": " + realityHybridKeyShareNote
	if !e.classicFallback {
		failure.note += realityHybridKeyShareAdvice
	}
	return &realityStrangerError{failure}
}

func NewRealityClient(ctx context.Context, logger logger.ContextLogger, serverAddress string, options option.OutboundTLSOptions) (Config, error) {
	return newRealityClient(ctx, logger, serverAddress, options, false)
}

func newRealityClient(ctx context.Context, logger logger.ContextLogger, serverAddress string, options option.OutboundTLSOptions, allowEmptyServerName bool) (Config, error) {
	if options.UTLS == nil || !options.UTLS.Enabled {
		return nil, E.New("uTLS is required by reality client")
	}
	// REALITY checks the server by its own key, not by a certificate's names (podkop-engine)
	if len(options.CertificateServerName) > 0 {
		return nil, E.New("certificate_server_name is unavailable in reality")
	}

	classicFingerprint, err := checkRealityFingerprint(options.UTLS.Fingerprint)
	if err != nil {
		return nil, err
	}

	uClient, err := newUTLSClient(ctx, logger, serverAddress, options, allowEmptyServerName, nil, false)
	if err != nil {
		return nil, err
	}

	publicKey, err := base64.RawURLEncoding.DecodeString(options.Reality.PublicKey)
	if err != nil {
		return nil, E.Cause(err, "decode public_key")
	}
	if len(publicKey) != 32 {
		return nil, E.New("invalid public_key")
	}
	var shortID [8]byte
	// hex.Decode writes past a destination shorter than its input (podkop-engine)
	if len(options.Reality.ShortID) > 2*len(shortID) {
		return nil, E.New("invalid short_id")
	}
	decodedLen, err := hex.Decode(shortID[:], []byte(options.Reality.ShortID))
	if err != nil {
		return nil, E.Cause(err, "decode short_id")
	}
	if decodedLen > 8 {
		return nil, E.New("invalid short_id")
	}

	realityConfig := &RealityClientConfig{ctx: ctx, uClient: uClient.(*UTLSClientConfig), publicKey: publicKey, shortID: shortID, outcome: new(detectOutcomeWriter)}
	realityConfig.fingerprint = options.UTLS.Fingerprint
	if realityConfig.fingerprint == "" {
		realityConfig.fingerprint = "chrome"
	}
	if classicFingerprint {
		realityConfig.classicFingerprint = options.UTLS.Fingerprint
		if logger != nil {
			logger.Warn("uTLS fingerprint ", options.UTLS.Fingerprint, " carries no X25519MLKEM768 key share: ", realityHybridKeyShareNote, realityHybridKeyShareAdvice)
		}
	}
	var config Config = realityConfig
	if options.KernelRx || options.KernelTx {
		if !C.IsLinux {
			return nil, E.New("kTLS is only supported on Linux")
		}
		config = &KTLSClientConfig{
			Config:   config,
			logger:   logger,
			kernelTx: options.KernelTx,
			kernelRx: options.KernelRx,
		}
	}
	return config, nil
}

func (e *RealityClientConfig) ServerName() string {
	return e.uClient.ServerName()
}

func (e *RealityClientConfig) SetServerName(serverName string) {
	e.uClient.SetServerName(serverName)
}

// recordDetectOutcome tells the block detector what this handshake met, used when the uTLS
// fingerprint fallback is off (the fallback records the outcome itself when on). The key matches
// the fallback's: the configured fingerprint, the server name, the server (podkop-engine). ctx is
// the dial's: a deadline of its caller tells nothing of the server.
func (e *RealityClientConfig) recordDetectOutcome(ctx context.Context, destination M.Socksaddr, handshakeErr error) {
	cache := service.FromContext[adapter.CacheFile](e.ctx)
	if cache == nil {
		return
	}
	e.outcome.open(cache, adapter.DetectOutcomeKey(e.fingerprint, e.ServerName(), destination))
	now := time.Now()
	switch {
	case handshakeErr == nil:
		e.outcome.deadlines.Store(0)
		e.outcome.answered(now, func(byte, string) (byte, string) {
			return 0, e.fingerprint
		})
	case errors.Is(handshakeErr, context.Canceled):
		// the caller gave up: nothing about the server
	case errors.Is(handshakeErr, context.DeadlineExceeded) || errors.Is(handshakeErr, os.ErrDeadlineExceeded):
		if callerEnded(ctx) {
			// the caller's deadline cut the handshake, such as the end of the round of a group
			// test: neither counts nor breaks the row
			return
		}
		// one may be a lost ClientHello or a deadline of the caller's
		if e.outcome.deadlines.Add(1) >= 2 {
			e.outcome.failed(now, adapter.DetectNoAnswer)
		}
	case realityVerificationError(handshakeErr):
		e.outcome.deadlines.Store(0)
		e.outcome.failed(now, adapter.DetectFailed)
	default:
		// another handshake error is no signal the detector uses, but the server was reached
		e.outcome.deadlines.Store(0)
	}
}

// callerEnded tells whether the caller of a dial has given it up: canceled, or its deadline has
// come (podkop-engine). The timer of the context closes it a moment after the deadline, and a
// handshake the deadline cut fails meanwhile, while Err is still nil.
func callerEnded(ctx context.Context) bool {
	if ctx.Err() != nil {
		return true
	}
	deadline, hasDeadline := ctx.Deadline()
	return hasDeadline && !time.Now().Before(deadline)
}

// realityVerificationError tells a handshake that ended in a certificate that is not the server's:
// the verification of REALITY, or of the certificate of the target it passed the connection on to.
func realityVerificationError(err error) bool {
	var (
		unknownAuthority x509.UnknownAuthorityError
		hostname         x509.HostnameError
		invalid          x509.CertificateInvalidError
	)
	return errors.Is(err, ErrRealityVerification) || errors.As(err, &unknownAuthority) || errors.As(err, &hostname) || errors.As(err, &invalid)
}

func (e *RealityClientConfig) NextProtos() []string {
	return e.uClient.NextProtos()
}

func (e *RealityClientConfig) SetNextProtos(nextProto []string) {
	e.uClient.SetNextProtos(nextProto)
}

func (e *RealityClientConfig) HandshakeTimeout() time.Duration {
	return e.uClient.HandshakeTimeout()
}

func (e *RealityClientConfig) SetHandshakeTimeout(timeout time.Duration) {
	e.uClient.SetHandshakeTimeout(timeout)
}

func (e *RealityClientConfig) STDConfig() (*STDConfig, error) {
	return nil, E.New("unsupported usage for reality")
}

func (e *RealityClientConfig) Client(conn net.Conn) (Conn, error) {
	return ClientHandshake(context.Background(), conn, e)
}

func (e *RealityClientConfig) ClientHandshake(ctx context.Context, conn net.Conn) (aTLS.Conn, error) {
	uConfig := e.uClient.config.Clone()
	var nowTime time.Time
	if uConfig.Time != nil {
		nowTime = uConfig.Time()
	} else {
		nowTime = time.Now()
	}
	verifier := &realityVerifier{
		serverName:  e.uClient.ServerName(),
		rootCAs:     uConfig.RootCAs,
		currentTime: nowTime,
	}
	uConfig.InsecureSkipVerify = true
	uConfig.SessionTicketsDisabled = true
	uConfig.VerifyPeerCertificate = verifier.VerifyPeerCertificate
	// fragment and record_fragment act on this connection too: upstream wraps only the uTLS
	// client (UTLSClientConfig.Client), so on REALITY both were silently ignored. The record
	// layer is below the handshake: the server reassembles the same ClientHello and the
	// REALITY authentication in it still verifies (podkop-engine).
	if e.uClient.fragment || e.uClient.recordFragment {
		conn = tf.NewConn(conn, e.uClient.ctx, e.uClient.fragment, e.uClient.recordFragment, e.uClient.fragmentFallbackDelay)
	}
	// the forged ClientHello goes before the real one on the same connection, as with any
	// other TLS client; REALITY authenticates by the real one
	conn, err := applyTLSSpoof(conn, e.uClient.spoof, e.uClient.spoofMethod)
	if err != nil {
		return nil, err
	}
	uConn, err := newUClient(conn, uConfig, e.uClient.id, e.uClient.chachaFirstReality, e.uClient.noMLKEM)
	if err != nil {
		return nil, err
	}
	verifier.UConn = uConn
	// X25519MLKEM768 is kept as the fingerprint carries it: REALITY servers
	// since Xray-core v26.9.8 (XTLS/REALITY@8cdf7bf) reject a Client Hello
	// without an X25519MLKEM768 key share placed before the optional X25519 one.
	err = uConn.BuildHandshakeState()
	if err != nil {
		return nil, err
	}
	if e.uClient.noMLKEM {
		// a candidate of the fingerprint fallback: the ClientHello as stock sing-box sent it up to 1.14.4
		dropMLKEM(uConn)
		err = uConn.BuildHandshakeState()
		if err != nil {
			return nil, err
		}
	}

	// The ALPN of the ClientHello is the fingerprint's: BuildHandshakeState has already put
	// its list in uConfig.NextProtos, and changing the extension here would not reach the
	// wire before the session ID is sealed below anyway. Only "randomized" reads the
	// configured ALPN, when it builds its spec.

	hello := uConn.HandshakeState.Hello
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[39:], hello.SessionId)

	// Client version checked against the server's minClientVer
	// (Xray-core v26.7.x defaults to 26.3.27 and refuses older clients).
	hello.SessionId[0] = 26
	hello.SessionId[1] = 3
	hello.SessionId[2] = 27
	binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(nowTime.Unix()))
	copy(hello.SessionId[8:], e.shortID[:])
	if debug.Enabled {
		fmt.Printf("REALITY hello.sessionId[:16]: %v\n", hello.SessionId[:16])
	}
	publicKey, err := ecdh.X25519().NewPublicKey(e.publicKey)
	if err != nil {
		return nil, err
	}
	keyShareKeys := uConn.HandshakeState.State13.KeyShareKeys
	if keyShareKeys == nil {
		return nil, E.New("nil KeyShareKeys")
	}
	// Same share the server picks: plain X25519 if present,
	// otherwise the X25519 part of X25519MLKEM768.
	ecdheKey := keyShareKeys.Ecdhe
	if ecdheKey == nil {
		ecdheKey = keyShareKeys.MlkemEcdhe
	}
	if ecdheKey == nil {
		return nil, E.New("nil ecdheKey")
	}
	authKey, err := ecdheKey.ECDH(publicKey)
	if err != nil {
		return nil, err
	}
	if authKey == nil {
		return nil, E.New("nil auth_key")
	}
	verifier.authKey = authKey
	_, err = hkdf.New(sha256.New, authKey, hello.Random[:20], []byte("REALITY")).Read(authKey)
	if err != nil {
		return nil, err
	}
	aesBlock, _ := aes.NewCipher(authKey)
	aesGcmCipher, _ := cipher.NewGCM(aesBlock)
	aesGcmCipher.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[39:], hello.SessionId)
	if debug.Enabled {
		fmt.Printf("REALITY hello.sessionId: %v\n", hello.SessionId)
		fmt.Printf("REALITY uConn.AuthKey: %v\n", authKey)
	}

	err = uConn.HandshakeContext(ctx)
	if err != nil {
		if verifier.rejected && e.classicFingerprint != "" {
			// the server passed the connection on to its target, and the certificate of
			// the target is not valid here: the cause is the same as below
			return nil, e.verificationFailed(err)
		}
		return nil, err
	}

	if debug.Enabled {
		fmt.Printf("REALITY Conn.Verified: %v\n", verifier.verified)
	}

	if !verifier.verified {
		// the request a browser would make runs in the background and closes the connection
		// (upstream 1.14.7): the dialer of this package leaves the connection to it. Within
		// realityFallbackRequestWait, not the handshake timeout (podkop-engine)
		go realityClientFallback(e.ctx, realityFallbackRequestWait, uConn, e.uClient.ServerName(), e.uClient.id)
		return nil, e.verificationFailed(nil)
	}

	releaseHandshakeState(uConn)
	return &realityClientConnWrapper{uConn}, nil
}

func realityClientFallback(ctx context.Context, timeout time.Duration, uConn net.Conn, serverName string, fingerprint utls.ClientHelloID) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	defer uConn.Close()
	stop := context.AfterFunc(ctx, func() {
		uConn.Close()
	})
	defer stop()
	transport := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string, config *tls.Config) (net.Conn, error) {
			return uConn, nil
		},
	}
	serverAddress := M.ParseSocksaddrHostPort(serverName, 0)
	host := serverAddress.AddrString()
	if serverAddress.IsIPv6() {
		host = "[" + host + "]"
	}
	request, err := http.NewRequestWithContext(ctx, "GET", "https://"+host, nil)
	if err != nil {
		return
	}
	request.Header.Set("User-Agent", fingerprint.Client)
	request.AddCookie(&http.Cookie{Name: "padding", Value: strings.Repeat("0", mRand.Intn(32)+30)})
	response, err := transport.RoundTrip(request)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
}

func (e *RealityClientConfig) Clone() Config {
	return &RealityClientConfig{
		e.ctx,
		e.uClient.Clone().(*UTLSClientConfig),
		e.publicKey,
		e.shortID,
		e.classicFingerprint,
		e.classicFallback,
		e.fingerprint,
		e.outcome,
	}
}

type realityVerifier struct {
	*utls.UConn
	serverName  string
	rootCAs     *x509.CertPool
	currentTime time.Time
	authKey     []byte
	verified    bool
	// the certificate is not the server's and did not pass the system verification
	rejected bool
}

func (c *realityVerifier) VerifyPeerCertificate(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	p, _ := reflect.TypeFor[utls.Conn]().FieldByName("peerCertificates")
	certs := *(*([]*x509.Certificate))(unsafe.Add(unsafe.Pointer(c.Conn), p.Offset))
	if pub, ok := certs[0].PublicKey.(ed25519.PublicKey); ok {
		h := hmac.New(sha512.New, c.authKey)
		h.Write(pub)
		if bytes.Equal(h.Sum(nil), certs[0].Signature) {
			c.verified = true
			return nil
		}
	}
	opts := x509.VerifyOptions{
		Roots:         c.rootCAs,
		CurrentTime:   c.currentTime,
		DNSName:       c.serverName,
		Intermediates: x509.NewCertPool(),
	}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	if _, err := certs[0].Verify(opts); err != nil {
		c.rejected = true
		return err
	}
	return nil
}

type realityClientConnWrapper struct {
	*utls.UConn
}

func (c *realityClientConnWrapper) ConnectionState() tls.ConnectionState {
	state := c.Conn.ConnectionState()
	//nolint:staticcheck
	return tls.ConnectionState{
		Version:                     state.Version,
		HandshakeComplete:           state.HandshakeComplete,
		DidResume:                   state.DidResume,
		CipherSuite:                 state.CipherSuite,
		NegotiatedProtocol:          state.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  state.NegotiatedProtocolIsMutual,
		ServerName:                  state.ServerName,
		PeerCertificates:            state.PeerCertificates,
		VerifiedChains:              state.VerifiedChains,
		SignedCertificateTimestamps: state.SignedCertificateTimestamps,
		OCSPResponse:                state.OCSPResponse,
		TLSUnique:                   state.TLSUnique,
	}
}

func (c *realityClientConnWrapper) Upstream() any {
	return c.UConn
}

// Due to low implementation quality, the reality server intercepted half close and caused memory leaks.
// We fixed it by calling Close() directly.
func (c *realityClientConnWrapper) CloseWrite() error {
	return c.Close()
}

func (c *realityClientConnWrapper) ReaderReplaceable() bool {
	return true
}

func (c *realityClientConnWrapper) WriterReplaceable() bool {
	return false
}

func (e *RealityClientConfig) spoofs() bool {
	return e.uClient.spoof != ""
}
