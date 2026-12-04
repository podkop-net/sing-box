package urltest

import (
	"context"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// udpTestDialer opens a UDP socket of this host for every packet connection.
type udpTestDialer struct {
	listenErr error
}

func (d udpTestDialer) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, os.ErrInvalid
}

func (d udpTestDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	if d.listenErr != nil {
		return nil, d.listenErr
	}
	return net.ListenPacket("udp", "127.0.0.1:0")
}

// headroomDialer opens packet connections of a protocol that writes a header in front of
// every packet and a tag behind it, in the buffer it is given, as Shadowsocks does: a
// buffer without the room for them is a panic of the protocol.
type headroomDialer struct {
	udpTestDialer
}

const (
	testFrontHeadroom = 23
	testRearHeadroom  = 16
)

func (d headroomDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := d.udpTestDialer.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return &headroomConn{NetPacketConn: bufio.NewPacketConn(conn)}, nil
}

type headroomConn struct {
	N.NetPacketConn
}

func (c *headroomConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	length := buffer.Len()
	clear(buffer.ExtendHeader(testFrontHeadroom))
	clear(buffer.Extend(testRearHeadroom))
	// the far end of the test is a plain socket: what the protocol added comes off again
	buffer.Advance(testFrontHeadroom)
	buffer.Truncate(length)
	return c.NetPacketConn.WritePacket(buffer, destination)
}

func (c *headroomConn) FrontHeadroom() int {
	return testFrontHeadroom
}

func (c *headroomConn) RearHeadroom() int {
	return testRearHeadroom
}

// udpTestServer answers DNS questions over UDP: from the question number from on (0:
// never), with what answer makes of the question.
func udpTestServer(t *testing.T, from int32, answer func(question *mDNS.Msg) []byte) (M.Socksaddr, *atomic.Int32) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	var questions atomic.Int32
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, addr, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			var question mDNS.Msg
			if question.Unpack(buffer[:n]) != nil {
				continue
			}
			if count := questions.Add(1); from == 0 || count < from {
				continue
			}
			conn.WriteTo(answer(&question), addr)
		}
	}()
	return M.SocksaddrFromNet(conn.LocalAddr()), &questions
}

func dnsReply(question *mDNS.Msg) []byte {
	reply := new(mDNS.Msg)
	reply.SetReply(question)
	packed, _ := reply.Pack()
	return packed
}

func TestUDPTest(t *testing.T) {
	t.Parallel()
	every := 50 * time.Millisecond
	limited := func(limit time.Duration) context.Context {
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		t.Cleanup(cancel)
		return ctx
	}
	t.Run("an answer passes", func(t *testing.T) {
		t.Parallel()
		server, questions := udpTestServer(t, 1, dnsReply)
		require.NoError(t, UDPTest(limited(5*time.Second), udpTestDialer{}, []M.Socksaddr{server}, every))
		require.Equal(t, int32(1), questions.Load())
	})
	t.Run("an answer with an error code passes: the way there and back is what is tested", func(t *testing.T) {
		t.Parallel()
		server, _ := udpTestServer(t, 1, func(question *mDNS.Msg) []byte {
			reply := new(mDNS.Msg)
			reply.SetRcode(question, mDNS.RcodeRefused)
			packed, _ := reply.Pack()
			return packed
		})
		require.NoError(t, UDPTest(limited(5*time.Second), udpTestDialer{}, []M.Socksaddr{server}, every))
	})
	t.Run("no answer: asked again until the time is over", func(t *testing.T) {
		t.Parallel()
		server, questions := udpTestServer(t, 0, dnsReply)
		start := time.Now()
		err := UDPTest(limited(300*time.Millisecond), udpTestDialer{}, []M.Socksaddr{server}, every)
		require.ErrorIs(t, err, ErrUDPNoAnswer)
		require.GreaterOrEqual(t, time.Since(start), 300*time.Millisecond)
		require.GreaterOrEqual(t, questions.Load(), int32(3))
		require.Contains(t, err.Error(), "questions")
	})
	t.Run("the third question is answered", func(t *testing.T) {
		t.Parallel()
		server, questions := udpTestServer(t, 3, dnsReply)
		start := time.Now()
		require.NoError(t, UDPTest(limited(5*time.Second), udpTestDialer{}, []M.Socksaddr{server}, every))
		require.GreaterOrEqual(t, time.Since(start), 2*every)
		require.Equal(t, int32(3), questions.Load())
	})
	t.Run("one of two servers answers", func(t *testing.T) {
		t.Parallel()
		silent, _ := udpTestServer(t, 0, dnsReply)
		server, _ := udpTestServer(t, 1, dnsReply)
		require.NoError(t, UDPTest(limited(5*time.Second), udpTestDialer{}, []M.Socksaddr{silent, server}, every))
	})
	t.Run("what is no answer to the question does not pass", func(t *testing.T) {
		t.Parallel()
		garbage, _ := udpTestServer(t, 1, func(*mDNS.Msg) []byte { return []byte("not a DNS message") })
		other, _ := udpTestServer(t, 1, func(question *mDNS.Msg) []byte {
			reply := new(mDNS.Msg)
			reply.SetReply(question)
			reply.Id++
			packed, _ := reply.Pack()
			return packed
		})
		echo, _ := udpTestServer(t, 1, func(question *mDNS.Msg) []byte {
			packed, _ := question.Pack()
			return packed
		})
		for _, server := range []M.Socksaddr{garbage, other, echo} {
			require.ErrorIs(t, UDPTest(limited(150*time.Millisecond), udpTestDialer{}, []M.Socksaddr{server}, every), ErrUDPNoAnswer)
		}
	})
	t.Run("through a protocol that writes its header into the packet's buffer", func(t *testing.T) {
		t.Parallel()
		// the buffer of a question had no room for it: the engine ended with a panic at the
		// first UDP test through a Shadowsocks server (an OpenWrt VM, 2026-12-05)
		server, questions := udpTestServer(t, 2, dnsReply)
		require.NoError(t, UDPTest(limited(5*time.Second), headroomDialer{}, []M.Socksaddr{server}, every))
		require.Equal(t, int32(2), questions.Load())
	})
	t.Run("a packet connection that cannot be opened", func(t *testing.T) {
		t.Parallel()
		refused := errors.New("udp is not relayed")
		require.ErrorIs(t, UDPTest(limited(time.Second), udpTestDialer{listenErr: refused}, []M.Socksaddr{M.ParseSocksaddr("192.0.2.1:53")}, every), refused)
		require.Error(t, UDPTest(limited(time.Second), udpTestDialer{}, nil, every))
	})
}

func TestUDPResult(t *testing.T) {
	t.Parallel()
	history := NewHistoryStorage()
	_, tested := history.LoadUDPResult("a")
	require.False(t, tested)
	at := time.Now()
	history.StoreUDPResult("a", UDPResult{At: at, Passed: false})
	result, tested := history.LoadUDPResult("a")
	require.True(t, tested)
	require.Equal(t, UDPResult{At: at, Passed: false}, result)
	// a member that fails its URL test is down altogether: what was found of its UDP goes
	history.StoreURLTestFailure("a", time.Now())
	_, tested = history.LoadUDPResult("a")
	require.False(t, tested)
	history.StoreUDPResult("a", UDPResult{At: at, Passed: true})
	history.DeleteURLTestHistory("a")
	_, tested = history.LoadUDPResult("a")
	require.False(t, tested)
	var none *HistoryStorage
	_, tested = none.LoadUDPResult("a")
	require.False(t, tested)
}
