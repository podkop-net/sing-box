package urltest

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// DownloadTestSize is how much of the body a download test reads at most: 64 KiB. Connections
// to foreign servers are reported frozen after 16-20 KB, or 25 packets, in either direction
// (net4people/bbs#490); 64 KiB is 45 full-size segments, past the largest reported threshold
// three times over, and what the default test URL asks the server for.
const DownloadTestSize = 64 * 1024

// A download that is throttled (podkop-engine). Some operators do not freeze a connection
// to a foreign server but slow it down: after its first 10-20 KB it runs at 2-20 KB/s (seen
// in some regions of Russia; the hand-over's table of blocks). Such a download passes the
// test, in a few seconds, and nothing larger than a page works through the server. So the
// test also tells how long the body took from the request (DownloadResult.Tail). Under such
// a throttle the head comes at once and the time is that of the bytes after
// DownloadTestHead, which is past the largest size reported for the start of the
// throttling: those bytes at DownloadSlowRate or less are a throttled download
// (DownloadResult.Slow), 64 KiB in 2.2 s or more.
//
// The time is not taken from the moment the head is in, nor from the first bytes of the
// body. The bytes come in pieces delivered whole (a Shadowsocks chunk holds up to 16 KiB),
// with smaller TLS records inside, so either moment is seen when its piece is complete, up
// to a piece late, a second at these speeds. Timed from the head, a download throttled to
// 16 KB/s through a Shadowsocks server measured 20 KB/s, the very edge, and was not held;
// timed from the first bytes, two tests of that server measured 19 and 15 KB/s (an OpenWrt
// VM, lab/runs/2026-12-05-r31-wider, s2d). The request is written when this side says so.
// What that adds: the way of the request to the server and back, and for a download that
// is slow from its first byte the time of its head, so that 64 KiB at up to 30 KB/s are
// taken for throttled too; such a server is no better.
const (
	DownloadTestHead = 20 * 1024
	// DownloadSlowRate is the top of the reported speeds, in bytes a second
	DownloadSlowRate = 20 * 1024
)

// ErrDownloadStopped is the failure of a download test that says something about the link:
// the connection of the test brought something from the far side and then stopped, by a
// stall or a close, before the size arrived. Any other failure (a status, a TLS error, a
// connection that brought nothing at all, a body the server announced shorter than the
// size) is the test's own and proves nothing about the member.
//
// What came before the stall need not be the body. A connection frozen after some 16 KB
// through a protocol that delivers whole frames only (a Shadowsocks chunk holds up to
// 16 KB) ends for the test after the TLS handshake with the server of the link: the
// answer is in the frame that never came whole. Such a test waited for its time limit
// and was taken for one that could not run, and the member was not held back (an OpenWrt
// VM: "context deadline exceeded" at every test of the frozen member,
// lab/runs/2026-12-04-r31-stand).
var ErrDownloadStopped = E.New("download stopped")

// DownloadTest fetches link through detour and reads DownloadTestSize bytes of the body. It
// returns the bytes received and the time they took; the error is ErrDownloadStopped when
// the download stopped on the way (see there), another error when the test could not run.
func DownloadTest(ctx context.Context, link string, detour N.Dialer) (received int64, elapsed time.Duration, err error) {
	received, elapsed, _, err = DownloadTestTail(ctx, link, detour)
	return
}

// DownloadTestTail is DownloadTest that also tells how long the body took from the request
// (0 when the download did not get past DownloadTestHead).
func DownloadTestTail(ctx context.Context, link string, detour N.Dialer) (received int64, elapsed time.Duration, tail time.Duration, err error) {
	linkURL, err := url.Parse(link)
	if err != nil {
		return
	}
	hostname := linkURL.Hostname()
	port := linkURL.Port()
	if port == "" {
		switch linkURL.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	ctx = ContextWithTest(ctx)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	start := time.Now()
	instance, err := detour.DialContext(ctx, "tcp", M.ParseSocksaddrHostPortStr(hostname, port))
	if err != nil {
		return
	}
	defer instance.Close()
	// a connection that brought something and then brings nothing for lossStall has stopped:
	// the test says so then, and does not wait for the time limit of its caller (15 s in a
	// group, for every frozen member it tests)
	conn := &stallConn{Conn: instance}
	stopWatch := conn.watch(lossStall, cancel)
	defer stopWatch()
	// when the request was written, after start
	var wrote atomic.Int64
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) {
		wrote.Store(int64(time.Since(start)))
	}})
	req, err := http.NewRequestWithContext(traced, http.MethodGet, link, nil)
	if err != nil {
		return
	}
	// a server that honours ranges sends no more than is read (the default one does not: its
	// bytes= query sets the size); one that does not is cut off by the read itself. With a
	// range Go asks for no compression either; the flag below says so explicitly.
	req.Header.Set("Range", "bytes=0-"+strconv.Itoa(DownloadTestSize-1))
	client := probeClient(ctx, conn)
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		if conn.stalled.Load() {
			return 0, time.Since(start), 0, E.Cause(ErrDownloadStopped, "before the answer, ", conn.received.Load(), " bytes into the connection: nothing came for ", lossStall)
		}
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return 0, 0, 0, E.New("HTTP ", resp.StatusCode)
	}
	var piece [4096]byte
	for received < DownloadTestSize {
		n, readErr := resp.Body.Read(piece[:min(int64(len(piece)), DownloadTestSize-received)])
		received += int64(n)
		if readErr != nil {
			err = readErr
			break
		}
	}
	if received == DownloadTestSize {
		err = nil
	}
	stopWatch()
	elapsed = time.Since(start)
	if received > DownloadTestHead {
		tail = elapsed - time.Duration(wrote.Load())
	}
	switch {
	case err == nil:
		return received, elapsed, tail, nil
	case conn.stalled.Load():
		return received, elapsed, tail, E.Cause(ErrDownloadStopped, "after ", received, " bytes: nothing came for ", lossStall)
	case received == 0:
		return 0, elapsed, 0, E.Cause(err, "no body")
	case errors.Is(err, io.EOF) && (resp.ContentLength < 0 || received == resp.ContentLength):
		// the whole body, as far as can be told, and it is shorter than the size: the URL
		// cannot show what the test is for
		return received, elapsed, tail, E.New("the body is ", received, " bytes, ", DownloadTestSize, " needed")
	default:
		return received, elapsed, tail, E.Cause(ErrDownloadStopped, "after ", received, " bytes")
	}
}

// stallConn is the connection of a download that is given up once it has brought something
// and then nothing for a while.
type stallConn struct {
	net.Conn
	received atomic.Int64
	last     atomic.Int64 // when the last bytes came, UnixNano; 0 before any
	stalled  atomic.Bool
}

func (c *stallConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.received.Add(int64(n))
		c.last.Store(time.Now().UnixNano())
	}
	return n, err
}

// watch calls giveUp, once, when the connection has brought something and then nothing
// for stall; it returns what ends the watch.
func (c *stallConn) watch(stall time.Duration, giveUp func()) func() {
	done := make(chan struct{})
	go func() {
		ticker := time.NewTicker(max(stall/10, time.Millisecond))
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
			}
			last := c.last.Load()
			if last != 0 && time.Since(time.Unix(0, last)) >= stall {
				c.stalled.Store(true)
				giveUp()
				return
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(done) }) }
}
