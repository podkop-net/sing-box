package ssh

import (
	"errors"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/control"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// deafen makes the kernel drop what arrives for a socket before TCP sees it, the confirmations too.
// Without CAP_NET_ADMIN, which the container of the CI has, it was refused.
func deafen(t *testing.T, conn net.Conn) {
	filter := unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: 0}
	err := control.Conn(conn.(*net.TCPConn), func(fd uintptr) error {
		return unix.SetsockoptSockFprog(int(fd), unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: 1, Filter: &filter})
	})
	if errors.Is(err, unix.EPERM) {
		t.Skip("no right to attach a socket filter: ", err)
	}
	require.NoError(t, err)
}

func tcpPair(t *testing.T) (client net.Conn, server net.Conn) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	client, err = net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	server, err = listener.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { server.Close() })
	return
}

// A server that reads nothing closes its window: nothing is in flight then, whether it is busy or gone.
func TestKernelTCPStateClosedWindow(t *testing.T) {
	client, server := tcpPair(t)
	require.NoError(t, client.SetWriteDeadline(time.Now().Add(200*time.Millisecond)))
	for {
		_, err := client.Write(make([]byte, 1<<20))
		if err != nil {
			break
		}
	}
	time.Sleep(200 * time.Millisecond)
	var info *unix.TCPInfo
	read := func() {
		require.NoError(t, control.Conn(client.(*net.TCPConn), func(fd uintptr) (err error) {
			info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
			return
		}))
	}
	read()
	require.Zero(t, info.Unacked, "the window is not closed")
	// a time to come: no confirmation is younger, so the count of the probes alone decides
	require.Equal(t, tcpConfirmed, kernelTCPState(client, time.Now().Add(time.Minute)), "a server that answers the probes")

	deafen(t, client)
	deafen(t, server)
	time.Sleep(1200 * time.Millisecond)
	since := time.Now()
	require.Eventually(t, func() bool { return kernelTCPState(client, since) == tcpUnconfirmed }, 30*time.Second, 50*time.Millisecond)
	read()
	require.Zero(t, info.Unacked)
	require.EqualValues(t, deadProbes, info.Probes)
}

func TestKernelTCPState(t *testing.T) {
	client, server := tcpPair(t)
	var err error

	// confirmed by the TCP of the server, which reads nothing: a busy server
	time.Sleep(50 * time.Millisecond)
	since := time.Now()
	_, err = client.Write([]byte("question"))
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond)
	require.Equal(t, tcpConfirmed, kernelTCPState(client, since))

	// data that came and was not read
	_, err = server.Write([]byte("answer"))
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond)
	require.Equal(t, tcpReceived, kernelTCPState(client, since))

	// the way is gone
	time.Sleep(1200 * time.Millisecond)
	deafen(t, client)
	deafen(t, server)
	since = time.Now()
	require.Equal(t, tcpConfirmed, kernelTCPState(client, since))
	_, err = client.Write([]byte("question"))
	require.NoError(t, err)
	time.Sleep(100 * time.Millisecond)
	require.Equal(t, tcpUnconfirmed, kernelTCPState(client, since))

	require.Equal(t, tcpUnknown, kernelTCPState(&wayConn{}, since))
}
