//go:build with_utls

package tls

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"testing"
	"testing/cryptotest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/cryptobyte"
)

// Chrome's suites as BoringSSL writes them on a CPU with AES hardware and on one without
// (ssl_write_client_cipher_list, ssl_create_cipher_list), after the GREASE value.
var (
	chromeSuitesAESHardware = []uint16{
		0x1301, 0x1302, 0x1303,
		0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
		0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
	}
	chromeSuitesNoAESHardware = []uint16{
		0x1303, 0x1301, 0x1302,
		0xcca9, 0xcca8, 0xc02b, 0xc02f, 0xc02c, 0xc030,
		0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
	}
)

type helloExtension struct {
	kind uint16
	data []byte
}

// parseHello reads the cipher suites and the extensions of a Client Hello message.
func parseHello(t *testing.T, raw []byte) ([]uint16, []helloExtension) {
	t.Helper()
	message := cryptobyte.String(raw)
	var (
		kind                             uint8
		body, random, session, list, ext cryptobyte.String
		version                          uint16
		compression                      cryptobyte.String
	)
	require.True(t, message.ReadUint8(&kind) && kind == 1 && message.ReadUint24LengthPrefixed(&body) && message.Empty())
	require.True(t, body.ReadUint16(&version) && body.ReadBytes((*[]byte)(&random), 32) && body.ReadUint8LengthPrefixed(&session))
	require.True(t, body.ReadUint16LengthPrefixed(&list) && body.ReadUint8LengthPrefixed(&compression) && body.ReadUint16LengthPrefixed(&ext) && body.Empty())
	var suites []uint16
	for !list.Empty() {
		var suite uint16
		require.True(t, list.ReadUint16(&suite))
		suites = append(suites, suite)
	}
	var extensions []helloExtension
	for !ext.Empty() {
		var (
			extensionKind uint16
			data          cryptobyte.String
		)
		require.True(t, ext.ReadUint16(&extensionKind) && ext.ReadUint16LengthPrefixed(&data))
		extensions = append(extensions, helloExtension{extensionKind, data})
	}
	return suites, extensions
}

func isGREASE(value uint16) bool {
	return value&0x0f0f == 0x0a0a && value>>8 == value&0xff
}

// buildHello returns the Client Hello of a fingerprint, made from one and the same random
// stream every time.
func buildHello(t *testing.T, name string, chachaFirst bool) []byte {
	t.Helper()
	id, err := uTLSClientHelloID(name)
	require.NoError(t, err, name)
	cryptotest.SetGlobalRandom(t, 20261205)
	uConn, err := newUClient(nil, &utls.Config{ServerName: "example.com", NextProtos: []string{"h2", "http/1.1"}}, id, chachaFirst, false)
	require.NoError(t, err, name)
	require.NoError(t, uConn.BuildHandshakeState(), name)
	return uConn.HandshakeState.Hello.Raw
}

const extensionECH = 0xfe0d

// The hello of chrome and edge for a CPU without AES hardware is the hello of before in
// everything but the three things BoringSSL decides by the hardware: the order of the TLS
// 1.3 suites, the order of the ECDHE AEAD suites, the AEAD of the GREASE ECH extension.
func TestChromeHelloWithoutAESHardware(t *testing.T) {
	// as TestNewUClientHelloUnchanged: a key share must not read, at random, one byte more
	t.Setenv("GODEBUG", "cryptocustomrand=0")
	for _, name := range []string{"chrome", "edge", "chrome_pq", "edge159"} {
		desktop := buildHello(t, name, false)
		require.True(t, bytes.Equal(desktop, buildHello(t, name, false)), "%s: the test is not deterministic", name)
		router := buildHello(t, name, true)
		require.Equal(t, len(desktop), len(router), "%s: the length of the hello", name)

		suites, extensions := parseHello(t, desktop)
		require.True(t, isGREASE(suites[0]), name)
		require.Equal(t, chromeSuitesAESHardware, suites[1:], "%s: uTLS has the order of a CPU with AES hardware", name)
		routerSuites, routerExtensions := parseHello(t, router)
		require.Equal(t, suites[0], routerSuites[0], "%s: the GREASE value", name)
		require.Equal(t, chromeSuitesNoAESHardware, routerSuites[1:], name)

		require.Equal(t, len(extensions), len(routerExtensions), name)
		var withECH bool
		for i, extension := range extensions {
			other := routerExtensions[i]
			require.Equal(t, extension.kind, other.kind, "%s: extension %d", name, i)
			if extension.kind != extensionECH {
				require.True(t, bytes.Equal(extension.data, other.data), "%s: extension %#04x differs", name, extension.kind)
				continue
			}
			withECH = true
			// outer(1) kdf(2) aead(2) config(1) ...: HKDF-SHA256 with AES-128-GCM, with
			// ChaCha20-Poly1305 on a CPU without AES hardware
			require.Equal(t, []byte{0, 0, 1, 0, 1}, extension.data[:5], name)
			require.Equal(t, []byte{0, 0, 1, 0, 3}, other.data[:5], name)
			require.True(t, bytes.Equal(extension.data[5:], other.data[5:]), "%s: the rest of the GREASE ECH extension", name)
		}
		// Edge 85 is older than ECH
		require.Equal(t, name != "edge", withECH, "%s: a GREASE ECH extension", name)
	}
}

// The other fingerprints have one order on every CPU.
func TestOtherHellosKeepTheirOrder(t *testing.T) {
	t.Setenv("GODEBUG", "cryptocustomrand=0")
	for _, name := range []string{"firefox", "safari", "ios", "qq", "360", "android"} {
		desktop := buildHello(t, name, false)
		require.True(t, bytes.Equal(desktop, buildHello(t, name, true)), "%s: the hello changed", name)
	}
}

func TestChaChaBefore(t *testing.T) {
	suites := []uint16{9, 1, 2, 3, 8, 4, 7}
	chachaBefore(suites, []uint16{3, 4}, []uint16{1, 2})
	require.Equal(t, []uint16{9, 3, 4, 1, 8, 2, 7}, suites, "the places stay, ChaCha20 comes first")
	suites = []uint16{1, 2, 5}
	chachaBefore(suites, []uint16{3}, []uint16{1, 2})
	require.Equal(t, []uint16{1, 2, 5}, suites, "a list without the ChaCha20 suite is left as it is")
	chachaBefore(nil, []uint16{3}, []uint16{1, 2})
}

func TestCipherOrderOption(t *testing.T) {
	hardware := hasAESGCMHardware
	t.Cleanup(func() { hasAESGCMHardware = hardware })
	for _, withHardware := range []bool{true, false} {
		hasAESGCMHardware = withHardware
		for _, fallback := range []bool{false, true} {
			for order, expected := range map[string][2]bool{
				// for TLS by the CPU; for REALITY by the CPU while the fallback is on (it goes on to
				// firefox when an old server refuses ChaCha20-Poly1305), else the order of uTLS
				"": {!withHardware, !withHardware && fallback}, "auto": {!withHardware, !withHardware && fallback},
				"aes_first": {false, false}, "chacha20_first": {true, true},
			} {
				forTLS, forReality, err := chachaFirstOf(order, fallback)
				require.NoError(t, err, order)
				require.Equal(t, expected, [2]bool{forTLS, forReality}, "%q with AES hardware %v, fallback %v", order, withHardware, fallback)
			}
		}
	}
	_, _, err := chachaFirstOf("fastest", true)
	require.ErrorContains(t, err, "unknown uTLS cipher order: fastest")
	// What the client of a configuration is made with: without the fallback, then with it. With
	// the fallback on, a REALITY dial it does not follow (through a detour, say) keeps the order
	// of a client without it: the candidates carry the order of the dials it follows
	// (TestUTLSFallbackCandidatesWithoutAES).
	hasAESGCMHardware = false
	setFallback(t, false)
	clients := func(expectations map[string][2]bool) {
		t.Helper()
		for order, expected := range expectations {
			config, err := NewClient(context.Background(), log.NewNOPFactory().NewLogger(""), "example.org", option.OutboundTLSOptions{
				Enabled: true,
				UTLS:    &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome", CipherOrder: order},
			})
			require.NoError(t, err, order)
			client := config.(*UTLSClientConfig)
			require.Equal(t, expected, [2]bool{client.chachaFirst, client.chachaFirstReality}, order)
			clone := client.Clone().(*UTLSClientConfig)
			require.Equal(t, expected, [2]bool{clone.chachaFirst, clone.chachaFirstReality}, "the clone, %q", order)
		}
	}
	clients(map[string][2]bool{"": {true, false}, "auto": {true, false}, "aes_first": {false, false}, "chacha20_first": {true, true}})
	setFallback(t, true)
	clients(map[string][2]bool{"": {true, false}, "auto": {true, false}, "aes_first": {false, false}, "chacha20_first": {true, true}})
	_, err = NewClient(context.Background(), log.NewNOPFactory().NewLogger(""), "example.org", option.OutboundTLSOptions{
		Enabled: true,
		UTLS:    &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome", CipherOrder: "fastest"},
	})
	require.ErrorContains(t, err, "unknown uTLS cipher order: fastest")
}

// A Go server (Xray's too) takes the first suite of the client that it supports when that
// is not AES-GCM: with the order of a CPU without AES hardware the connection is
// ChaCha20-Poly1305, under TLS 1.3 and under TLS 1.2, with either kind of certificate.
func TestCipherOrderDecidesTheCipher(t *testing.T) {
	hardware := hasAESGCMHardware
	t.Cleanup(func() { hasAESGCMHardware = hardware })
	serve := func(t *testing.T, certificate stdtls.Certificate, maxVersion uint16) string {
		listener, err := stdtls.Listen("tcp", "127.0.0.1:0", &stdtls.Config{Certificates: []stdtls.Certificate{certificate}, MaxVersion: maxVersion})
		require.NoError(t, err)
		t.Cleanup(func() { listener.Close() })
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				go func() {
					defer conn.Close()
					conn.SetDeadline(time.Now().Add(10 * time.Second))
					if conn.(*stdtls.Conn).Handshake() == nil {
						var one [1]byte
						conn.Read(one[:])
					}
				}()
			}
		}()
		return listener.Addr().String()
	}
	negotiated := func(t *testing.T, address string, fingerprint string, order string) uint16 {
		config, err := NewClient(context.Background(), log.NewNOPFactory().NewLogger(""), "127.0.0.1", option.OutboundTLSOptions{
			Enabled:    true,
			ServerName: "test.example",
			Insecure:   true,
			UTLS:       &option.OutboundUTLSOptions{Enabled: true, Fingerprint: fingerprint, CipherOrder: order},
		})
		require.NoError(t, err)
		conn, err := net.DialTimeout("tcp", address, 5*time.Second)
		require.NoError(t, err)
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		tlsConn, err := config.Client(conn)
		require.NoError(t, err)
		require.NoError(t, tlsConn.HandshakeContext(context.Background()))
		return tlsConn.ConnectionState().CipherSuite
	}
	ecdsaCertificate := cipherOrderCertificate(t, false)
	rsaCertificate := cipherOrderCertificate(t, true)
	tls13 := serve(t, ecdsaCertificate, stdtls.VersionTLS13)
	tls12ECDSA := serve(t, ecdsaCertificate, stdtls.VersionTLS12)
	tls12RSA := serve(t, rsaCertificate, stdtls.VersionTLS12)

	for _, fingerprint := range []string{"chrome", "edge"} {
		require.Equal(t, uint16(0x1303), negotiated(t, tls13, fingerprint, "chacha20_first"), fingerprint)
		require.Equal(t, uint16(0xcca9), negotiated(t, tls12ECDSA, fingerprint, "chacha20_first"), fingerprint)
		require.Equal(t, uint16(0xcca8), negotiated(t, tls12RSA, fingerprint, "chacha20_first"), fingerprint)
	}
	// by the CPU when nothing is set
	hasAESGCMHardware = false
	require.Equal(t, uint16(0x1303), negotiated(t, tls13, "chrome", ""))
	require.Equal(t, uint16(0x1303), negotiated(t, tls13, "chrome", "auto"))
	if !hardware {
		// the server of this test runs on the same CPU: without AES hardware it takes
		// ChaCha20 whatever the client prefers
		return
	}
	require.Equal(t, uint16(0x1301), negotiated(t, tls13, "chrome", "aes_first"), "the switch off")
	require.Equal(t, uint16(0xc02b), negotiated(t, tls12ECDSA, "chrome", "aes_first"))
	require.Equal(t, uint16(0xc02f), negotiated(t, tls12RSA, "chrome", "aes_first"))
	require.Equal(t, uint16(0x1301), negotiated(t, tls13, "firefox", "chacha20_first"), "firefox has one order")
	hasAESGCMHardware = true
	require.Equal(t, uint16(0x1301), negotiated(t, tls13, "chrome", ""))
}

func cipherOrderCertificate(t *testing.T, withRSA bool) stdtls.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.example"},
		DNSNames:     []string{"test.example"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if withRSA {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
		require.NoError(t, err)
		return stdtls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return stdtls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// helloTarget is an outbound a detour leads to: each connection it gives is one end of a
// pipe, whose other end reads the ClientHello the dial sends and closes.
type helloTarget struct {
	adapter.Outbound
	hellos chan []byte
}

func (o helloTarget) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		var header [5]byte
		_, err := io.ReadFull(server, header[:])
		if err != nil {
			return
		}
		record := make([]byte, binary.BigEndian.Uint16(header[3:]))
		_, err = io.ReadFull(server, record)
		if err != nil {
			return
		}
		select {
		case o.hellos <- record:
		default:
		}
	}()
	return client, nil
}

// helloDirectTarget is what a detour takes for a direct outbound.
type helloDirectTarget struct {
	helloTarget
}

func (o helloDirectTarget) IsEmpty() bool {
	return false
}

// firstSuite is the first cipher suite of a Client Hello, GREASE left out.
func firstSuite(t *testing.T, hello []byte) uint16 {
	t.Helper()
	suites, _ := parseHello(t, hello)
	for _, suite := range suites {
		if !isGREASE(suite) {
			return suite
		}
	}
	t.Fatal("no cipher suite")
	return 0
}

// A REALITY dial through a detour to a proxy outbound is one the fingerprint fallback does not
// follow: under auto it sends the hello of a client without the fallback, AES-GCM first, which
// every server takes, also on a CPU without AES hardware; chacha20_first sends
// ChaCha20-Poly1305 first there too, as asked. A dial through a detour to a direct outbound is
// followed by the fallback and sends its first candidate, ChaCha20-Poly1305 first.
func TestRealityOrderThroughDetour(t *testing.T) {
	hardware := hasAESGCMHardware
	t.Cleanup(func() { hasAESGCMHardware = hardware })
	hasAESGCMHardware = false
	setFallback(t, true)
	quietLog(t)
	destination := M.ParseSocksaddrHostPort("192.0.2.1", 443)
	for _, testCase := range []struct {
		fingerprint, order string
		throughProxy       uint16
	}{
		{"chrome", "", 0x1301},
		{"edge", "", 0x1301},
		{"edge159", "auto", 0x1301},
		{"chrome", "chacha20_first", 0x1303},
		{"edge", "chacha20_first", 0x1303},
	} {
		name := testCase.fingerprint + " " + testCase.order
		logger, _ := newWarnLogger(t)
		options := realityOptionsForTest(testCase.fingerprint, true)
		options.UTLS.CipherOrder = testCase.order
		config, err := NewClient(context.Background(), logger, "192.0.2.1", options)
		require.NoError(t, err, name)
		proxy := helloTarget{hellos: make(chan []byte, 1)}
		direct := helloDirectTarget{helloTarget{hellos: make(chan []byte, 1)}}
		outbounds := detourOutbounds{outbounds: map[string]adapter.Outbound{"proxy": proxy, "direct": direct}}
		for detour, target := range map[string]helloTarget{"proxy": proxy, "direct": direct.helloTarget} {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			_, err = NewDialer(dialer.NewDetour(outbounds, detour, false), config).DialTLSContext(ctx, destination)
			cancel()
			require.Error(t, err, name)
			var hello []byte
			select {
			case hello = <-target.hellos:
			case <-time.After(5 * time.Second):
				t.Fatalf("%s through %s: no ClientHello", name, detour)
			}
			expected := testCase.throughProxy
			if detour == "direct" {
				expected = 0x1303
			}
			require.Equal(t, expected, firstSuite(t, hello), "%s through %s", name, detour)
		}
	}
}
