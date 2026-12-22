//go:build with_utls

package tls

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// closedHereConn is closed by its own side when the handshake begins to wait for the answer to the
// ClientHello.
type closedHereConn struct {
	net.Conn
}

func (c *closedHereConn) Read(p []byte) (int, error) {
	c.Conn.Close()
	return c.Conn.Read(p)
}

func (c *closedHereConn) Upstream() any {
	return c.Conn
}

// closingDialer closes the next connections it makes so, as this host does when its network changes.
type closingDialer struct {
	N.Dialer
	closes atomic.Int32
}

func (d *closingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil || d.closes.Add(-1) < 0 {
		return conn, err
	}
	return &closedHereConn{conn}, nil
}

// A connection this host closes during the handshake is no answer of the server: the dial makes it
// again with the same ClientHello, whether that one has worked here, is the first one tried of all, or is
// tried again because the choice is old, and it takes none of the later ones. The server is one that
// takes every hello of the list, so a hello that is left is seen in what it met.
func TestRealityConnectionClosedHere(t *testing.T) {
	quietLog(t)
	for _, aesHardware := range []bool{false, true} {
		setAESHardware(t, aesHardware)
		for _, fingerprint := range []string{"chrome", "firefox", "edge", "safari"} {
			name := fingerprint
			if aesHardware {
				name += ", AES hardware"
			}
			t.Run(name, func(t *testing.T) {
				setFallback(t, true)
				server := newRealityAgeServer(t, reality26_7_28, false)
				newClient := func() (Dialer, *closingDialer, *utlsFallback) {
					config, err := NewClient(context.Background(), log.NewNOPFactory().NewLogger(""), "example.org", server.options(fingerprint))
					require.NoError(t, err)
					outbound := &closingDialer{Dialer: N.SystemDialer}
					return NewDialer(outbound, config), outbound, newDialOf(config).(*utlsFallbackDial).fallback
				}
				position := func(fallback *utlsFallback) int {
					fallback.access.Lock()
					defer fallback.access.Unlock()
					return fallback.paths[0].position
				}
				// dial makes a connection of which this host closes the first ones, and returns the
				// first hello the server met: the others have to be the same
				dial := func(client Dialer, outbound *closingDialer, closes int) realityHandshake {
					t.Helper()
					outbound.closes.Store(int32(closes))
					_, err := dialReality(t, client, server.address())
					require.NoError(t, err)
					met := server.settle(t, closes+1)
					require.Len(t, met, closes+1)
					for _, handshake := range met {
						require.Equal(t, met[0].first, handshake.first)
						require.Equal(t, met[0].hybrid, handshake.hybrid)
					}
					return met[0]
				}

				for closes := 1; closes <= 3; closes++ {
					client, outbound, fallback := newClient()
					first := dial(client, outbound, closes)
					require.Equal(t, 0, position(fallback), "nothing known of the server, %d closed", closes)
					require.Equal(t, first.first, dial(client, outbound, closes).first)
					require.Equal(t, 0, position(fallback), "the hello has worked, %d closed", closes)

					// the choice is a later one, and old
					fallback.access.Lock()
					path := fallback.paths[0]
					path.position, path.last, path.good = 1, 1, 1
					path.worked = 1 << 1
					path.choice, path.chosen = 1, time.Now().Add(-2*utlsFallbackRecheck)
					fallback.access.Unlock()
					dial(client, outbound, closes)
					require.Equal(t, 0, position(fallback), "the first hello tried again, %d closed", closes)
				}

				// all the connections of a dial: it fails, and the next one begins with the same hello
				client, outbound, fallback := newClient()
				outbound.closes.Store(utlsFallbackAttempts)
				_, err := client.DialTLSContext(context.Background(), server.address())
				require.ErrorIs(t, err, net.ErrClosed)
				server.settle(t, utlsFallbackAttempts)
				dial(client, outbound, 0)
				require.Equal(t, 0, position(fallback))
			})
		}
	}
}

// Where only a refusal moves a dial on, a connection this host closes ends it. Inside the connection of
// another outbound the same error may be the end the server made of the connection, so there it stays a
// refusal of a hello with the X25519MLKEM768 key share, as io.EOF is.
func TestRealityClosedHereRefusalsOnly(t *testing.T) {
	withoutAESHardware(t)
	quietLog(t)
	server := newRealityAgeServer(t, reality26_7_28, false)
	for _, mode := range []realityMode{{name: "fallback off"}, {name: "through a proxy", fallback: true, tunnel: true}} {
		t.Run(mode.name, func(t *testing.T) {
			left := make(map[error]bool)
			for _, cause := range []error{io.EOF, net.ErrClosed} {
				client := server.newDialer(t, context.Background(), "chrome", mode)
				dial := client.(*defaultDialer).config.(fingerprintFallbackConfig).fingerprintDial(mode.tunnel).(*utlsFallbackDial)
				require.NoError(t, dial.ready(context.Background(), server.address()))
				// the hello of the list that has the key share
				fallback := dial.fallback
				path := fallback.path(netip.Addr{})
				path.position = max(fallback.keyShare, 0)
				dial.attempt(localAddrConn{local: "127.0.0.1"})
				before := dial.position
				again := dial.failed(context.Background(), server.address(), cause)
				left[cause] = path.position != before
				require.Equal(t, left[cause], again)
				dial.done()
			}
			require.Equal(t, mode.tunnel, left[io.EOF])
			require.Equal(t, mode.tunnel, left[net.ErrClosed])
		})
	}
}
