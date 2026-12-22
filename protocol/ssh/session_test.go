package ssh

import (
	"net"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

// The ways of the tests are no sockets, so this stands in for the kernel, in outbound_test.go too.
func init() {
	tcpState = func(conn net.Conn, since time.Time) tcpStatus {
		if conn.(*wayConn).way.silent.Load() {
			return tcpUnconfirmed
		}
		return tcpConfirmed
	}
}

func setTCPState(t *testing.T, state func(conn net.Conn, since time.Time) tcpStatus) {
	original := tcpState
	tcpState = state
	t.Cleanup(func() { tcpState = original })
}

// The kernel confirms nothing: 15 s of silence and 15 s for the answer, however many channels wait.
func TestWatchUnconfirmed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, logger := newTestOutbound(server)
		held, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		require.True(t, echoes(held))
		server.connections()[0].silent.Store(true)
		for range 20 {
			go open(outbound, "dead.test", 10*time.Second)
		}
		start := time.Now()
		var end [1]byte
		_, err = held.Read(end[:])
		require.Error(t, err)
		require.InDelta(t, 30, time.Since(start).Seconds(), 0.5)
		require.Equal(t, []string{"no answer from the server for 30s, nor from its TCP, closing the SSH session with 21 connections"},
			logger.warnings("SSH session"))
	})
}

// The first connection after a rest finds the session dead while it is being opened, and gets another
// one before its own limit.
func TestWatchReplacesWhileOpening(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, _ := newTestOutbound(server)
		conn, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		conn.Close()
		time.Sleep(5 * time.Minute)
		server.connections()[0].silent.Store(true)
		start := time.Now()
		conn, err = open(outbound, "echo.test", patient)
		require.NoError(t, err)
		require.True(t, echoes(conn))
		require.InDelta(t, 15, time.Since(start).Seconds(), 0.5)
	})
}

// Where the kernel cannot tell, the session ends after 45 s of silence, as with OpenSSH.
func TestWatchUnknown(t *testing.T) {
	setTCPState(t, func(conn net.Conn, since time.Time) tcpStatus { return tcpUnknown })
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, _ := newTestOutbound(server)
		held, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		require.True(t, echoes(held))
		server.connections()[0].silent.Store(true)
		for range 20 {
			go open(outbound, "dead.test", 10*time.Second)
		}
		start := time.Now()
		var end [1]byte
		_, err = held.Read(end[:])
		require.Error(t, err)
		require.InDelta(t, 45, time.Since(start).Seconds(), 0.5)
	})
}

// Behind a proxy the kernel sees the proxy, which confirms, and may send, although the server is dead:
// 45 s however many channels wait. What the proxy itself does not confirm ends the session after 30 s.
func TestWatchThroughOutbound(t *testing.T) {
	for _, test := range []struct {
		name  string
		state tcpStatus
		after float64
	}{
		{"confirmed", tcpConfirmed, 45},
		{"received", tcpReceived, 45},
		{"unconfirmed", tcpUnconfirmed, 30},
	} {
		t.Run(test.name, func(t *testing.T) {
			setTCPState(t, func(conn net.Conn, since time.Time) tcpStatus { return test.state })
			synctest.Test(t, func(t *testing.T) {
				server := newTestServer(t)
				defer server.end()
				outbound, _ := newTestOutbound(server)
				outbound.hasDetour = true
				held, err := open(outbound, "echo.test", patient)
				require.NoError(t, err)
				require.True(t, echoes(held))
				server.connections()[0].silent.Store(true)
				for range 20 {
					go open(outbound, "dead.test", 10*time.Second)
				}
				start := time.Now()
				time.AfterFunc(time.Hour, server.end)
				var end [1]byte
				_, err = held.Read(end[:])
				require.Error(t, err)
				require.InDelta(t, test.after, time.Since(start).Seconds(), 0.5)
			})
		})
	}
}

// The session ends while the server is being asked, and nobody closes the connections in it: the
// watch ends too.
func TestWatchEndsWithTheSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		outbound, logger := newTestOutbound(server)
		conn, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		require.True(t, echoes(conn))
		server.connections()[0].silent.Store(true)
		time.Sleep(20 * time.Second)
		server.end()
		time.Sleep(time.Minute)
		require.Empty(t, logger.warnings("SSH session"))
		// a goroutine that is still there keeps synctest.Test from returning
	})
}

// A question once sent is followed to its end although nothing is open any more, and the time a busy
// server gets does not grow with the channels opened behind the question.
func TestWatchFollowsTheQuestion(t *testing.T) {
	setTCPState(t, func(conn net.Conn, since time.Time) tcpStatus { return tcpConfirmed })
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, logger := newTestOutbound(server)
		conn, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		require.True(t, echoes(conn))
		server.connections()[0].silent.Store(true)
		time.Sleep(16 * time.Second)
		conn.Close()
		require.Zero(t, outbound.session.streams.Load())
		time.Sleep(15 * time.Second)
		for range 30 {
			go open(outbound, "dead.test", time.Second)
		}
		time.Sleep(28 * time.Second)
		require.Empty(t, logger.warnings("SSH session"))
		time.Sleep(2 * time.Second)
		require.Len(t, logger.warnings("SSH session"), 1)
	})
}

// A server that answers no question at all is closed only when it is silent: other bytes count.
func TestWatchMuteServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		server.mute = true
		defer server.end()
		outbound, logger := newTestOutbound(server)
		conn, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		for range 60 {
			time.Sleep(25 * time.Second)
			require.True(t, echoes(conn))
		}
		require.Empty(t, logger.warnings("SSH session"))
		time.Sleep(59 * time.Second)
		require.Empty(t, logger.warnings("SSH session"))
		time.Sleep(2 * time.Second)
		require.Len(t, logger.warnings("SSH session"), 1)
	})
}

// Data the kernel has and nobody has read yet is a sign of life.
func TestWatchReceived(t *testing.T) {
	setTCPState(t, func(conn net.Conn, since time.Time) tcpStatus { return tcpReceived })
	synctest.Test(t, func(t *testing.T) {
		server := newTestServer(t)
		defer server.end()
		outbound, logger := newTestOutbound(server)
		conn, err := open(outbound, "echo.test", patient)
		require.NoError(t, err)
		server.stuck.Lock()
		time.Sleep(time.Hour)
		require.Empty(t, logger.warnings("SSH session"))
		server.stuck.Unlock()
		require.True(t, echoes(conn))
	})
}
