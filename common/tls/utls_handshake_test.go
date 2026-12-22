//go:build with_utls

package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdtls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

// The hellos whose keys are made another way than before complete a TLS 1.3 handshake with
// the keys they announce, against the standard library's server: with the hybrid share, with
// the X25519 share alone (for Firefox the key it shares with the hybrid one), as the
// fallback hello without X25519MLKEM768, built the way its callers build it, and with P-256.
// Firefox sends a P-256 share of its own; uTLS kept the private key of the first classical
// share only, and a server that picked the P-256 one failed the handshake ("tls: invalid
// server key share") until podkop-net/utls v1.9.0-alpha.1-pdk.1. The others offer P-256
// without a share and get to it through a HelloRetryRequest.
func TestNewUClientHandshake(t *testing.T) {
	certificate := handshakeCertificate(t)
	for _, name := range []string{"chrome", "firefox", "safari", "edge", "edge159"} {
		id, err := uTLSClientHelloID(name)
		require.NoError(t, err, name)
		for _, test := range []struct {
			label   string
			noMLKEM bool
			group   stdtls.CurveID
		}{
			{"hybrid", false, stdtls.X25519MLKEM768},
			{"x25519", false, stdtls.X25519},
			{"fallback", true, stdtls.X25519},
			{"p256", false, stdtls.CurveP256},
		} {
			t.Run(name+"/"+test.label, func(t *testing.T) {
				spec, err := utls.UTLSIdToSpec(id)
				// the specifications of ours are not uTLS's (err): they offer the hybrid share
				if err == nil && test.group == stdtls.X25519MLKEM768 && !offersGroup(&spec, utls.X25519MLKEM768) {
					t.Skip("the fingerprint has no hybrid share")
				}
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				defer listener.Close()
				serverConfig := &stdtls.Config{
					Certificates:     []stdtls.Certificate{certificate},
					MinVersion:       stdtls.VersionTLS13,
					CurvePreferences: []stdtls.CurveID{test.group},
				}
				type result struct {
					group stdtls.CurveID
					err   error
				}
				done := make(chan result, 1)
				go func() {
					conn, err := listener.Accept()
					if err != nil {
						done <- result{err: err}
						return
					}
					defer conn.Close()
					conn.SetDeadline(time.Now().Add(10 * time.Second))
					server := stdtls.Server(conn, serverConfig)
					err = server.Handshake()
					if err != nil {
						done <- result{err: err}
						return
					}
					buffer := make([]byte, 4)
					_, err = io.ReadFull(server, buffer)
					if err == nil {
						_, err = server.Write(buffer)
					}
					done <- result{group: server.ConnectionState().CurveID, err: err}
				}()
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				conn, err := net.Dial("tcp", listener.Addr().String())
				require.NoError(t, err)
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second))
				uConn, err := newUClient(conn, &utls.Config{ServerName: "example.org", InsecureSkipVerify: true}, id, suitesOfFingerprint, test.noMLKEM)
				require.NoError(t, err)
				require.NoError(t, uConn.BuildHandshakeState())
				if test.noMLKEM {
					// as the callers do (reality_client.go, utls_client.go)
					dropMLKEM(uConn)
					require.NoError(t, uConn.BuildHandshakeState())
				}
				require.NoError(t, uConn.HandshakeContext(ctx))
				_, err = uConn.Write([]byte("ping"))
				require.NoError(t, err)
				echo := make([]byte, 4)
				_, err = io.ReadFull(uConn, echo)
				require.NoError(t, err)
				require.Equal(t, "ping", string(echo))
				served := <-done
				require.NoError(t, served.err)
				require.Equal(t, test.group, served.group)
			})
		}
	}
}

func offersGroup(spec *utls.ClientHelloSpec, group utls.CurveID) bool {
	for _, extension := range spec.Extensions {
		if curves, isCurves := extension.(*utls.SupportedCurvesExtension); isCurves {
			for _, curve := range curves.Curves {
				if curve == group {
					return true
				}
			}
		}
	}
	return false
}

func handshakeCertificate(t *testing.T) stdtls.Certificate {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.org"},
		DNSNames:     []string{"example.org"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	return stdtls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
