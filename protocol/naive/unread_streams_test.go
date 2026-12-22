package naive

import (
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeStream is a stream of the server: a read gets what there is, or waits.
type fakeStream struct {
	net.Conn
	data   chan int
	closed chan struct{}
}

func (s *fakeStream) Read(p []byte) (int, error) {
	select {
	case n := <-s.data:
		if n == 0 {
			return 0, io.EOF
		}
		return n, nil
	case <-s.closed:
		return 0, io.ErrClosedPipe
	}
}

type testStream struct {
	*fakeStream
	unread unreadStream
	cut    atomic.Bool
}

type unreadTest struct {
	t       *testing.T
	watch   *unreadStreams
	streams int
}

func (u *unreadTest) open() *testStream {
	u.streams++
	stream := &testStream{fakeStream: &fakeStream{data: make(chan int, 1<<20), closed: make(chan struct{})}}
	u.watch.add(&stream.unread, M.ParseSocksaddrHostPort(fmt.Sprintf("d%d.example.org", u.streams), 443), sync.OnceValue(func() error {
		stream.cut.Store(stream.unread.since.Load() == streamCut)
		stream.unread.remove()
		close(stream.closed)
		return nil
	}))
	return stream
}

// paused is a stream whose device took one piece and nothing since.
func (u *unreadTest) paused() *testStream {
	stream := u.open()
	stream.data <- 1000
	n, err := stream.unread.read(stream, make([]byte, 1000))
	require.NoError(u.t, err)
	require.Equal(u.t, 1000, n)
	return stream
}

// device is a stream whose device takes a piece every gap; it is closed with the context.
func (u *unreadTest) device(ctx context.Context, gap time.Duration) *testStream {
	stream := u.open()
	go func() {
		defer stream.unread.close()
		for ctx.Err() == nil {
			stream.data <- 1000
			if _, err := stream.unread.read(stream, make([]byte, 1000)); err != nil {
				return
			}
			select {
			case <-time.After(gap):
			case <-ctx.Done():
			}
		}
	}()
	return stream
}

// waiting is a stream whose relay waits for the first byte.
func (u *unreadTest) waiting() *testStream {
	stream := u.open()
	go stream.unread.read(stream, make([]byte, 1000))
	return stream
}

func cuts(streams []*testStream) (which []int) {
	for i, stream := range streams {
		if stream.cut.Load() {
			which = append(which, i)
		}
	}
	return
}

func testUnread(t *testing.T, windows receiveWindows, test func(t *testing.T, u *unreadTest)) {
	synctest.Test(t, func(t *testing.T) {
		u := &unreadTest{t: t, watch: newUnreadStreams(log.NewNOPFactory().Logger(), windows)}
		defer func() {
			// the reads that wait end
			u.watch.access.Lock()
			left := slices.Collect(maps.Keys(u.watch.streams))
			u.watch.access.Unlock()
			for _, stream := range left {
				stream.close()
			}
			time.Sleep(time.Minute)
			synctest.Wait()
			assert.False(t, u.watch.armed.Load(), "no check is due when nothing is open")
		}()
		test(t, u)
	})
}

var bounded = receiveWindows{session: 64 * miB, stream: 4 * miB, bounded: true}

// Seven unread downloads stay as long as they like; with the eighth, which would block the others, the
// one unread longest is closed, once it has not been read for 30 s, and only it.
func TestUnreadStreamsCutBeyondHalfTheWindow(t *testing.T) {
	testUnread(t, bounded, func(t *testing.T, u *unreadTest) {
		var streams []*testStream
		for i := 0; i < 7; i++ {
			streams = append(streams, u.paused())
			time.Sleep(time.Second)
		}
		time.Sleep(10 * time.Minute)
		require.Empty(t, cuts(streams))
		// the eighth: nothing for 30 s, then the first one goes
		streams = append(streams, u.paused())
		time.Sleep(29 * time.Second)
		require.Empty(t, cuts(streams))
		time.Sleep(checkInterval + 2*time.Second)
		require.Equal(t, []int{0}, cuts(streams))
		time.Sleep(10 * time.Minute)
		require.Equal(t, []int{0}, cuts(streams))
		// five more at once: five more go, the longest first
		for i := 0; i < 5; i++ {
			streams = append(streams, u.paused())
		}
		time.Sleep(36 * time.Second)
		require.Equal(t, []int{0, 1, 2, 3, 4, 5}, cuts(streams))
		// a read after the cut ends the relay
		_, err := streams[0].unread.read(streams[0], make([]byte, 10))
		require.ErrorIs(t, err, net.ErrClosed)
	})
}

// Ten downloads that pause together leave the others nothing of a window of 8 MiB. Once a new connection has
// waited for 10 s they are closed down to three, not after 30 s. While nobody waits, or while data come,
// they have their 30 s, and over QUIC they have them unless they can hold all of the window.
func TestUnreadStreamsCutSoonerWhenTheSessionStandsStill(t *testing.T) {
	small := receiveWindows{session: 8 * miB, stream: miB, bounded: true}
	quic := receiveWindows{session: quicSessionWindow, stream: quicStreamWindow}
	for _, test := range []struct {
		name          string
		windows       receiveWindows
		paused        int
		waiting, data bool
		after         time.Duration
		cut           int
	}{
		{"one waits", small, 10, true, false, stuckAfter, 7},
		// they need not hold all of it: the server may send nothing once half is unread
		{"one waits, and six hold three quarters", small, 6, true, false, stuckAfter, 3},
		{"nobody waits", small, 10, false, false, unreadAfter, 7},
		{"data come", small, 10, true, true, unreadAfter, 7},
		{"QUIC, all of the window", quic, 3, true, false, stuckAfter, 2},
		{"QUIC, less than that", quic, 2, true, false, unreadAfter, 1},
	} {
		testUnread(t, test.windows, func(t *testing.T, u *unreadTest) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var streams []*testStream
			for range test.paused {
				streams = append(streams, u.paused())
			}
			if test.waiting {
				u.waiting()
			}
			if test.data {
				u.device(ctx, time.Second)
			}
			time.Sleep(test.after - time.Second)
			require.Empty(t, cuts(streams), test.name)
			time.Sleep(checkInterval + 2*time.Second)
			require.Len(t, cuts(streams), test.cut, test.name)
			time.Sleep(10 * time.Minute)
			require.Len(t, cuts(streams), test.cut, test.name)
		})
	}
}

// A device that reads, however slowly, is not cut: 64 KB/s is a read every 20 s, each device at its own
// time. Nor is a stream that waits for data, whatever their number.
func TestUnreadStreamsKeepReadersAndIdleConnections(t *testing.T) {
	testUnread(t, bounded, func(t *testing.T, u *unreadTest) {
		ctx, cancel := context.WithCancel(t.Context())
		var streams []*testStream
		for i := 0; i < 20; i++ {
			streams = append(streams, u.device(ctx, 20*time.Second))
			time.Sleep(time.Second)
		}
		for i := 0; i < 20; i++ {
			streams = append(streams, u.waiting())
		}
		for i := 0; i < 7; i++ {
			streams = append(streams, u.paused())
		}
		time.Sleep(10 * time.Minute)
		require.Empty(t, cuts(streams))
		cancel()
	})
}

// A download that has ended while its device still sends (a half-closed connection) holds nothing: it is
// neither counted nor closed.
func TestUnreadStreamsPassOverEndedDownloads(t *testing.T) {
	testUnread(t, bounded, func(t *testing.T, u *unreadTest) {
		var streams []*testStream
		for i := 0; i < 20; i++ {
			stream := u.paused()
			stream.data <- 0
			_, err := stream.unread.read(stream, make([]byte, 1000))
			require.ErrorIs(t, err, io.EOF)
			streams = append(streams, stream)
		}
		for i := 0; i < 7; i++ {
			streams = append(streams, u.paused())
		}
		time.Sleep(10 * time.Minute)
		require.Empty(t, cuts(streams))
	})
}

// A router at rest: many connections that wait for data and none that is unread run no check.
func TestUnreadStreamsAtRestRunNoCheck(t *testing.T) {
	testUnread(t, bounded, func(t *testing.T, u *unreadTest) {
		for i := 0; i < 30; i++ {
			stream := u.open()
			stream.data <- 100
			_, err := stream.unread.read(stream, make([]byte, 100))
			require.NoError(t, err)
			go stream.unread.read(stream, make([]byte, 100))
		}
		time.Sleep(2 * checkInterval)
		synctest.Wait()
		require.False(t, u.watch.armed.Load())
	})
}

// Chrome's windows over QUIC: two unread downloads can block the server. The longer one is closed when
// the session stands still while a new connection waits, and not before.
func TestUnreadStreamsOverQUICCutOnlyWhenOthersWait(t *testing.T) {
	quic := receiveWindows{session: quicSessionWindow, stream: quicStreamWindow}
	testUnread(t, quic, func(t *testing.T, u *unreadTest) {
		ctx, cancel := context.WithCancel(t.Context())
		streams := []*testStream{u.paused()}
		time.Sleep(time.Second)
		streams = append(streams, u.paused())
		// an idle session, then one on which data comes
		time.Sleep(10 * time.Minute)
		require.Empty(t, cuts(streams))
		u.device(ctx, time.Second)
		u.waiting() // a server that is slow to answer
		time.Sleep(10 * time.Minute)
		require.Empty(t, cuts(streams))
		// nothing comes any more, and one waits
		cancel()
		time.Sleep(stuckAfter + checkInterval + 2*time.Second)
		require.Equal(t, []int{0}, cuts(streams))
		time.Sleep(10 * time.Minute)
		require.Equal(t, []int{0}, cuts(streams), "one unread stream leaves the session open")
	})
	// a single one is never closed, even on a server that does not answer
	testUnread(t, quic, func(t *testing.T, u *unreadTest) {
		streams := []*testStream{u.paused()}
		u.waiting()
		time.Sleep(10 * time.Minute)
		require.Empty(t, cuts(streams))
	})
}
