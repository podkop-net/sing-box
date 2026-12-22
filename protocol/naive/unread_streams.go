package naive

import (
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/byteformats"
	M "github.com/sagernet/sing/common/metadata"
)

// Streams nobody reads (podkop-engine).
//
// A paused download keeps its part of the session's window, and once the unread ones hold half of it the
// server may send nothing to any device (receive_window.go). Chromium does not tell how much a stream
// holds, but the relay of a device reads its stream only when the device's socket has room, so a stream
// whose relay has not come back for a while holds up to its window. While the streams unread for
// unreadAfter can hold half of the session's window, the one unread longest is closed: Chromium lets go
// of its data and the credit returns at once. The device gets what is on its way to it and then the end
// of the connection; a player or a browser asks for the rest again.
//
// Of a small window that many can hold the most at once, and then unreadAfter is too long to wait: ten players
// that paused together, with a session's window of 8 MiB, left the others 35 s without an answer. So the
// streams unread for stuckAfter count once the session is seen to stand still: nothing has come on any stream
// for stuckAfter, and a stream opened before that is still without its first byte.
//
// Where the windows are not the ones of this outbound (Chrome's over QUIC, those of the configuration), two
// unread streams are too many already, and a server that sends little goes on for long beside them. There
// a stream is closed only when the session stands still, and stuckAfter is enough only if the unread ones can
// hold all of the window: two devices at 64 KB/s and an idle connection look the same for 10 s.
//
// A stream that waits for data is not unread: a router at rest, however many idle connections it has,
// runs no check.

var (
	// unreadAfter: the relay of a slow device reads about every 1.1-1.3 MB (half of the router's send
	// buffer towards it), at 64 KB/s every 20 s at the most (lab/runs/2026-12-05-hy2fc/s6m-512-g1, the
	// same path). 30 s keeps devices down to about 45 KB/s, as for the streams of Hysteria2 and TUIC in
	// quic-go (stalled_streams.go of that fork).
	unreadAfter = 30 * time.Second
	// stuckAfter: a session whose streams are read stands still for up to 5 s, the time after which
	// Chromium returns the credit of a small read (kDefaultTimeToBufferSmallWindowUpdates), and the gap to
	// that read, 4 s for a device at 256 KB/s (s6m, above).
	stuckAfter = 10 * time.Second
	// checkInterval: a session that stands still is seen after 10 to 12 s
	checkInterval = 2 * time.Second
)

type unreadStreams struct {
	logger  log.ContextLogger
	windows receiveWindows
	started time.Time
	most    int          // so many unread streams stay below half of the session's window
	arrived atomic.Int64 // when data last came on any stream, on the clock of now
	armed   atomic.Bool  // a check is due
	open    atomic.Int32
	access  sync.Mutex
	streams map[*unreadStream]struct{}
}

// newUnreadStreams watches the streams of an outbound; nil where the windows are not known.
// With several connections (insecure_concurrency) cronet-go spreads the streams over them, and which
// stream is on which is not known: they are counted as if on one, so that none of them can block.
func newUnreadStreams(logger log.ContextLogger, windows receiveWindows) *unreadStreams {
	if windows.session == 0 || windows.stream == 0 {
		return nil
	}
	return &unreadStreams{
		logger:  logger,
		windows: windows,
		started: time.Now(),
		most:    int((windows.session/2 - 1) / windows.stream),
		streams: make(map[*unreadStream]struct{}),
	}
}

// now is the time since the start of the watch in nanoseconds, never 0.
func (w *unreadStreams) now() int64 {
	return max(int64(time.Since(w.started)), 1)
}

// unreadStream is what the watch keeps of a stream; the zero value is a stream of no watch.
type unreadStream struct {
	watch       *unreadStreams
	destination M.Socksaddr
	close       func() error
	opened      int64
	answered    atomic.Bool // the first read has ended
	// since is when the relay took the last data and has not asked for more; 0 while it waits for
	// data and after the end of the data, streamCut once the stream was closed by the watch
	since atomic.Int64
}

const streamCut = -1

// add takes a stream into the watch; closeStream closes it. A nil watch takes none.
func (w *unreadStreams) add(stream *unreadStream, destination M.Socksaddr, closeStream func() error) {
	if w == nil {
		return
	}
	stream.watch, stream.destination, stream.close, stream.opened = w, destination, closeStream, w.now()
	w.access.Lock()
	w.streams[stream] = struct{}{}
	w.open.Store(int32(len(w.streams)))
	w.access.Unlock()
}

func (s *unreadStream) remove() {
	w := s.watch
	if w == nil {
		return
	}
	w.access.Lock()
	delete(w.streams, s)
	w.open.Store(int32(len(w.streams)))
	w.access.Unlock()
}

// read is a read of the relay.
func (s *unreadStream) read(reader net.Conn, p []byte) (n int, err error) {
	w := s.watch
	if w == nil {
		return reader.Read(p)
	}
	if since := s.since.Load(); since == streamCut || !s.since.CompareAndSwap(since, 0) {
		return 0, net.ErrClosed
	}
	n, err = reader.Read(p)
	now := w.now()
	if n > 0 {
		w.arrived.Store(now)
	}
	if !s.answered.Load() {
		s.answered.Store(true)
	}
	if err != nil {
		return // the server ended it: nothing is held, whatever the device still sends
	}
	s.since.CompareAndSwap(0, now)
	if !w.armed.Load() && int(w.open.Load()) > w.most {
		w.arm()
	}
	return
}

func (w *unreadStreams) arm() {
	if w.armed.CompareAndSwap(false, true) {
		time.AfterFunc(checkInterval, w.check)
	}
}

func (w *unreadStreams) check() {
	// a read that ends from here on arms the next check itself
	w.armed.Store(false)
	now := w.now()
	type unread struct {
		stream *unreadStream
		since  int64
	}
	var streams []unread
	waiting := false
	w.access.Lock()
	for stream := range w.streams {
		since := stream.since.Load()
		switch {
		case since > 0:
			streams = append(streams, unread{stream, since})
		case since == 0 && !stream.answered.Load() && now-stream.opened >= int64(stuckAfter):
			waiting = true
		}
	}
	w.access.Unlock()
	if len(streams) > 0 && int(w.open.Load()) > w.most {
		w.arm()
	}
	unreadFor := func(least time.Duration) []unread {
		return slices.DeleteFunc(slices.Clone(streams), func(u unread) bool { return now-u.since < int64(least) })
	}
	stuck := waiting && now-w.arrived.Load() >= int64(stuckAfter)
	if !stuck && !w.windows.bounded {
		return
	}
	if all := unreadFor(stuckAfter); stuck && (w.windows.bounded || uint64(len(all))*w.windows.stream >= w.windows.session) {
		streams = all
	} else {
		streams = unreadFor(unreadAfter)
	}
	excess := len(streams) - w.most
	if excess <= 0 {
		return
	}
	slices.SortFunc(streams, func(a, b unread) int { return int(min(max(a.since-b.since, -1), 1)) })
	for _, longest := range streams[:excess] {
		if !longest.stream.since.CompareAndSwap(longest.since, streamCut) {
			continue // read again meanwhile
		}
		w.logger.Warn("closing the connection to ", longest.stream.destination, ": its device has read nothing for ",
			time.Duration(now-longest.since).Round(time.Second), ", and the ", len(streams), " connections of this server left unread can hold ",
			byteformats.FormatMemoryBytes(uint64(len(streams))*w.windows.stream), " of the receive window of ", byteformats.FormatMemoryBytes(w.windows.session), " all share")
		longest.stream.close()
	}
}
