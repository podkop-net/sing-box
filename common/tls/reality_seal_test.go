//go:build with_utls

package tls

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A server that opens the session ID by the cipher suites of the hello (Xray-core v1.8.3 to
// v25.4.30, sing-box v1.12.0 to v1.12.9) takes a hello with ChaCha20-Poly1305 first whose session
// ID is sealed with ChaCha20-Poly1305, one with AES-GCM first sealed with AES-GCM, and neither the
// other way round; every other server takes what is sealed with AES-GCM alone.
func TestRealitySessionIDSeal(t *testing.T) {
	for _, age := range []realityAge{reality1_8_1, reality25_4_30, reality26_7_28} {
		server := newRealityAgeServer(t, age, false)
		for _, fingerprint := range []string{"chrome", "edge"} {
			config, err := NewClient(context.Background(), nil, "example.org", server.options(fingerprint))
			require.NoError(t, err)
			for _, chachaFirst := range []bool{false, true} {
				for _, chachaSeal := range []bool{false, true} {
					attempt := config.Clone().(*RealityClientConfig)
					attempt.uClient.orderReality = suitesOfFingerprint
					if chachaFirst {
						attempt.uClient.orderReality = suitesChaChaFirst
					}
					attempt.uClient.chachaSeal = chachaSeal
					require.Equal(t, chachaSeal, attempt.Clone().(*RealityClientConfig).uClient.chachaSeal)
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					conn, err := net.Dial("tcp", server.listener.Addr().String())
					require.NoError(t, err)
					tlsConn, err := attempt.ClientHandshake(ctx, conn)
					cancel()
					expected := chachaSeal == (age.openBySuites && chachaFirst)
					require.Equal(t, expected, err == nil, "%s, %s, ChaCha20-Poly1305 first %v, in the session ID %v: %v", age.name, fingerprint, chachaFirst, chachaSeal, err)
					if err == nil {
						tlsConn.Close()
					}
					conn.Close()
					met := server.settle(t, 1)
					require.Len(t, met, 1)
					require.Equal(t, expected, met[0].accepted)
					require.Equal(t, chachaFirst, met[0].first == 0x1303)
				}
			}
		}
	}
}
