package tf_test

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	tf "github.com/sagernet/sing-box/common/tlsfragment"

	"github.com/stretchr/testify/require"
)

// The connection is as fast after a cut ClientHello as without one: TCP_NODELAY, which Go sets on every
// connection it makes, stays on. Without it a small write waits for the acknowledgment of the one before
// it, for as long as the connection lives.
func TestFragmentKeepsNoDelay(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		for {
			server, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				readClientHello(server)
				server.Close()
			}()
		}
	}()
	noDelay := func(conn net.Conn) int {
		rawConn, err := conn.(*net.TCPConn).SyscallConn()
		require.NoError(t, err)
		var (
			value  int
			optErr error
		)
		require.NoError(t, rawConn.Control(func(fd uintptr) {
			value, optErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY)
		}))
		require.NoError(t, optErr)
		return value
	}
	for _, mode := range []struct{ splitPacket, splitRecord bool }{{false, true}, {true, false}, {true, true}} {
		conn, err := net.Dial("tcp4", listener.Addr().String())
		require.NoError(t, err)
		require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))
		require.NotZero(t, noDelay(conn))
		var after int
		fragmented := tf.NewConn(conn, context.Background(), mode.splitPacket, mode.splitRecord, time.Millisecond)
		tlsConn := tls.Client(&afterWrite{Conn: fragmented, do: func() { after = noDelay(conn) }}, &tls.Config{ServerName: "www.example.org", InsecureSkipVerify: true})
		// the server ends the connection when it has the ClientHello
		require.ErrorIs(t, tlsConn.Handshake(), io.EOF)
		require.NotZero(t, after, "split packet %v, split record %v", mode.splitPacket, mode.splitRecord)
		conn.Close()
	}
}

// afterWrite does something after each write.
type afterWrite struct {
	net.Conn
	do func()
}

func (c *afterWrite) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.do()
	return n, err
}
