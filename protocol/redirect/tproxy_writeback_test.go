package redirect

import (
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// newTestWriteBack is a cache whose sockets are plain UDP sockets of the loopback: what is
// tested is which sockets are kept, not the transparent bind.
func newTestWriteBack(t *testing.T, most int) (*writeBackCache, *atomic.Int32) {
	cache := newWriteBackCache(most)
	var made atomic.Int32
	cache.listen = func(writer *tproxyPacketWriter, farEnd M.Socksaddr) (*net.UDPConn, error) {
		made.Add(1)
		return net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	}
	t.Cleanup(func() {
		for cache.order.Len() > 0 {
			if conn := cache.forget(cache.order.Back().Value.(*writeBackSocket)); conn != nil {
				conn.Close()
			}
		}
	})
	return cache, &made
}

func farEnd(last byte) M.Socksaddr {
	return M.SocksaddrFromNetIP(netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 51, 100, last}), 6881))
}

func isOpen(conn *net.UDPConn) bool {
	_, err := conn.WriteToUDPAddrPort([]byte{0}, netip.MustParseAddrPort("127.0.0.1:9"))
	return !errors.Is(err, net.ErrClosed)
}

// A second packet of a far end goes through the socket of the first, a session has its own
// sockets, and the close of a session closes its sockets and no other's.
func TestWriteBackSocketsAreKept(t *testing.T) {
	cache, made := newTestWriteBack(t, 8)
	one, other := &tproxyPacketWriter{writeBack: cache}, &tproxyPacketWriter{writeBack: cache}

	first, err := cache.take(one, farEnd(1))
	require.NoError(t, err)
	cache.release(first, false)
	again, err := cache.take(one, farEnd(1))
	require.NoError(t, err)
	cache.release(again, false)
	require.Same(t, first, again)
	require.Equal(t, int32(1), made.Load(), "one socket for two packets of a far end")

	second, err := cache.take(one, farEnd(2))
	require.NoError(t, err)
	cache.release(second, false)
	theirs, err := cache.take(other, farEnd(1))
	require.NoError(t, err)
	cache.release(theirs, false)
	require.NotSame(t, first, theirs, "the far end of another session is another socket")
	require.Equal(t, 3, cache.kept())

	one.close()
	require.Equal(t, 1, cache.kept())
	require.False(t, isOpen(first.conn))
	require.False(t, isOpen(second.conn))
	require.True(t, isOpen(theirs.conn))

	// a packet that comes after the session ended is written and its socket not kept
	late, err := cache.take(one, farEnd(3))
	require.NoError(t, err)
	require.True(t, isOpen(late.conn))
	cache.release(late, false)
	require.False(t, isOpen(late.conn))
	require.Equal(t, 1, cache.kept())
}

// Past the most, the socket written through longest ago is closed; one in use then is closed
// when its write ends; a socket whose write failed is not kept.
func TestWriteBackSocketsAreBounded(t *testing.T) {
	cache, made := newTestWriteBack(t, 3)
	writer := &tproxyPacketWriter{writeBack: cache}
	sockets := make([]*writeBackSocket, 5)
	take := func(last byte) *writeBackSocket {
		socket, err := cache.take(writer, farEnd(last))
		require.NoError(t, err)
		return socket
	}
	for i := 1; i <= 3; i++ {
		sockets[i] = take(byte(i))
		cache.release(sockets[i], false)
	}
	// the first is written through again: the second is the oldest now
	cache.release(take(1), false)
	sockets[4] = take(4)
	cache.release(sockets[4], false)
	require.Equal(t, 3, cache.kept())
	require.True(t, isOpen(sockets[1].conn))
	require.False(t, isOpen(sockets[2].conn), "the one written through longest ago")
	require.True(t, isOpen(sockets[3].conn))

	// the third is in use while two more far ends push it out
	busy := take(3)
	cache.release(take(1), false)
	cache.release(take(4), false)
	cache.release(take(5), false)
	require.Equal(t, 3, cache.kept())
	require.True(t, isOpen(busy.conn), "a socket in use is not closed under the write")
	cache.release(busy, false)
	require.False(t, isOpen(busy.conn))

	// a failed write: the next packet of the far end makes a new socket
	before := made.Load()
	failed := take(5)
	cache.release(failed, true)
	require.False(t, isOpen(failed.conn))
	require.Equal(t, 2, cache.kept())
	cache.release(take(5), false)
	require.Equal(t, before+1, made.Load())
}

// Many writers at once: nothing is left open or counted wrong (run with -race).
func TestWriteBackSocketsConcurrently(t *testing.T) {
	cache, _ := newTestWriteBack(t, 4)
	writers := []*tproxyPacketWriter{{writeBack: cache}, {writeBack: cache}}
	done := make(chan struct{})
	for g := 0; g < 8; g++ {
		go func(g int) {
			defer func() { done <- struct{}{} }()
			for i := 0; i < 400; i++ {
				socket, err := cache.take(writers[g%2], farEnd(byte(1+(g+i)%7)))
				if err != nil {
					t.Error(err)
					return
				}
				_, err = socket.conn.WriteToUDPAddrPort([]byte{0}, netip.MustParseAddrPort("127.0.0.1:9"))
				cache.release(socket, err != nil)
			}
		}(g)
	}
	for g := 0; g < 8; g++ {
		<-done
	}
	require.LessOrEqual(t, cache.kept(), 4)
	writers[0].close()
	writers[1].close()
	require.Zero(t, cache.kept())
}
