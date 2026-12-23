package transport

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A connection whose server names no time to keep it (EDNS0 tcp-keepalive) is used again for 10 s after
// its last answer, not for as long as the server leaves it open.
func TestMultiplexerIdleConnection(t *testing.T) {
	newConn := func(tcpKeepalive bool) *multiplexConn {
		client, server := net.Pipe()
		t.Cleanup(func() {
			client.Close()
			server.Close()
		})
		multiplexer := newQueryMultiplexer(queryMultiplexerOptions{
			dial:         func(context.Context) (net.Conn, error) { return client, nil },
			tcpKeepalive: tcpKeepalive,
		})
		t.Cleanup(func() { multiplexer.Close() })
		conn, err := multiplexer.dialConn(context.Background())
		require.NoError(t, err)
		return conn
	}
	// as if the time had passed
	pass := func(conn *multiplexConn, duration time.Duration) { conn.expiresAt.Add(-int64(duration)) }

	conn := newConn(true)
	pass(conn, 9*time.Second)
	require.True(t, conn.isAlive(), "9 s after the dial")
	conn.refreshDeadline() // an answer came
	pass(conn, 9*time.Second)
	require.True(t, conn.isAlive(), "9 s after an answer")
	pass(conn, time.Second)
	require.False(t, conn.isAlive(), "10 s after an answer")
	conn.inFlight.Add(1)
	require.True(t, conn.isAlive(), "a query is on its way")

	require.True(t, newConn(false).isAlive(), "a protocol with an idle time of its own")
}
