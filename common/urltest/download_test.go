package urltest

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

func TestDownloadTest(t *testing.T) {
	var sawRange, sawEncoding bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawRange = r.Header.Get("Range") == "bytes=0-"+strconv.Itoa(DownloadTestSize-1)
		sawEncoding = r.Header.Get("Accept-Encoding") != ""
		switch r.URL.Path {
		case "/full":
			w.Header().Set("Content-Length", strconv.Itoa(DownloadTestSize))
			w.Write(make([]byte, DownloadTestSize))
		case "/big": // a server that ignores the range: only the size is read
			w.Header().Set("Content-Length", strconv.Itoa(4*DownloadTestSize))
			w.Write(make([]byte, 4*DownloadTestSize))
		case "/short":
			w.Header().Set("Content-Length", "1000")
			w.Write(make([]byte, 1000))
		case "/chunked-short": // a short body of unknown length cannot be told from a cut one
			w.(http.Flusher).Flush() // chunked: the server would otherwise count the body itself
			w.Write(make([]byte, 1000))
		case "/stall":
			w.Header().Set("Content-Length", strconv.Itoa(DownloadTestSize))
			w.Write(make([]byte, 16384))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		case "/close":
			w.Header().Set("Content-Length", strconv.Itoa(DownloadTestSize))
			w.Write(make([]byte, 16384))
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()
	for _, testCase := range []struct {
		path     string
		received int64
		ok       bool
		stopped  bool
	}{
		{"/full", DownloadTestSize, true, false},
		{"/big", DownloadTestSize, true, false},
		{"/short", 1000, false, false},         // the URL cannot show a freeze: not the member's fault
		{"/chunked-short", 1000, false, false}, // the same, as far as can be told
		{"/stall", 16384, false, true},         // the body stopped: the link
		{"/close", 16384, false, true},
		{"/missing", 0, false, false},
	} {
		t.Run(testCase.path, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
			defer cancel()
			received, _, err := DownloadTest(ctx, server.URL+testCase.path, N.SystemDialer)
			require.Equal(t, testCase.ok, err == nil, "%v", err)
			require.Equal(t, testCase.stopped, errors.Is(err, ErrDownloadStopped), "%v", err)
			require.Equal(t, testCase.received, received)
			require.True(t, sawRange, "no range asked")
			require.False(t, sawEncoding, "compression accepted")
		})
	}
}

// A connection that brought something and then brings nothing is given up after lossStall,
// not at the time limit of the caller: a group ran the test under a lock, 15 s for every
// member that stayed frozen. What it brought may be part of the body, the headers alone, or
// only the TLS handshake with the server of the link (a frozen connection through a
// protocol of whole frames ends there: the test said "could not run" and the member was not
// held back). A connection that brought nothing at all is no stop: the test waits for it
// as before.
func TestDownloadTestStalls(t *testing.T) {
	saved := lossStall
	lossStall = 200 * time.Millisecond
	defer func() { lossStall = saved }()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stall":
			w.Header().Set("Content-Length", strconv.Itoa(DownloadTestSize))
			w.Write(make([]byte, 16384))
			w.(http.Flusher).Flush()
		case "/headers":
			w.Header().Set("Content-Length", strconv.Itoa(DownloadTestSize))
			w.(http.Flusher).Flush()
		}
		<-r.Context().Done()
	})
	server := httptest.NewServer(handler)
	defer server.Close()
	for _, testCase := range []struct {
		path     string
		received int64
		message  string
	}{
		{"/stall", 16384, "after 16384 bytes: nothing came for"},
		{"/headers", 0, "after 0 bytes: nothing came for"},
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		started := time.Now()
		received, _, err := DownloadTest(ctx, server.URL+testCase.path, N.SystemDialer)
		cancel()
		require.ErrorIs(t, err, ErrDownloadStopped, testCase.path)
		require.ErrorContains(t, err, testCase.message)
		require.Equal(t, testCase.received, received)
		require.Less(t, time.Since(started), time.Second, "the test waited for the time limit of its caller")
	}

	// nothing came from the far side: the test's own failure, at its time limit
	ctx, cancel := context.WithTimeout(context.Background(), 600*time.Millisecond)
	defer cancel()
	started := time.Now()
	received, _, err := DownloadTest(ctx, server.URL+"/silent", N.SystemDialer)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrDownloadStopped)
	require.Zero(t, received)
	require.GreaterOrEqual(t, time.Since(started), 500*time.Millisecond)

	// the TLS handshake with the server of the link, and then nothing
	secure := httptest.NewTLSServer(handler)
	defer secure.Close()
	roots := x509.NewCertPool()
	roots.AddCert(secure.Certificate())
	ctx = service.ContextWith[adapter.CertificateStore](context.Background(), testRoots{roots})
	ctx, cancel = context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	started = time.Now()
	received, _, err = DownloadTest(ctx, secure.URL+"/silent", N.SystemDialer)
	require.ErrorIs(t, err, ErrDownloadStopped)
	require.ErrorContains(t, err, "before the answer")
	require.Zero(t, received)
	require.Less(t, time.Since(started), time.Second, "the test waited for the time limit of its caller")
}

type testRoots struct{ pool *x509.CertPool }

func (r testRoots) Name() string                                   { return "test roots" }
func (r testRoots) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (r testRoots) Close() error                                   { return nil }
func (r testRoots) Pool() *x509.CertPool                           { return r.pool }
func (r testRoots) ExclusiveAnchors() bool                         { return false }

// The test tells how long the bytes after the first DownloadTestHead took: a download that
// comes whole at the speed operators throttle to is a slow one, a quick one is not, and
// one whose head alone came has no speed to tell.
func TestDownloadTestTail(t *testing.T) {
	const (
		pause      = 2300 * time.Millisecond
		piecePause = 900 * time.Millisecond
	)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(DownloadTestSize))
		switch r.URL.Path {
		case "/full":
			w.Write(make([]byte, DownloadTestSize))
		case "/slow":
			w.Write(make([]byte, DownloadTestHead))
			w.(http.Flusher).Flush()
			select {
			case <-time.After(pause):
			case <-r.Context().Done():
				return
			}
			w.Write(make([]byte, DownloadTestSize-DownloadTestHead))
		case "/pieces":
			// what a Shadowsocks server behind a throttle gives: whole pieces of 16 KiB, one
			// every 900 ms (18 KB/s)
			for sent := 0; sent < DownloadTestSize; sent += 16 << 10 {
				if sent > 0 {
					select {
					case <-time.After(piecePause):
					case <-r.Context().Done():
						return
					}
				}
				w.Write(make([]byte, 16<<10))
				w.(http.Flusher).Flush()
			}
		case "/head":
			w.Write(make([]byte, DownloadTestHead))
			w.(http.Flusher).Flush()
			panic(http.ErrAbortHandler)
		}
	}))
	defer server.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	received, elapsed, tail, err := DownloadTestTail(ctx, server.URL+"/full", N.SystemDialer)
	require.NoError(t, err)
	quick := DownloadResult{Received: received, Elapsed: elapsed, Tail: tail}
	require.Less(t, tail, time.Second)
	require.False(t, quick.Slow(), "%.0f bytes a second", quick.Rate())

	received, elapsed, tail, err = DownloadTestTail(ctx, server.URL+"/slow", N.SystemDialer)
	require.NoError(t, err)
	require.Equal(t, int64(DownloadTestSize), received)
	require.GreaterOrEqual(t, tail, pause-50*time.Millisecond)
	require.GreaterOrEqual(t, elapsed, tail)
	slow := DownloadResult{Received: received, Elapsed: elapsed, Tail: tail}
	require.True(t, slow.Slow(), "%.0f bytes a second", slow.Rate())
	require.InDelta(t, float64(DownloadTestSize-DownloadTestHead)/pause.Seconds(), slow.Rate(), 2000)

	// in whole pieces of 16 KiB the head is in with the second piece, 900 ms after the first
	// bytes. Timed from then, as it was, the bytes after the head measured 44 KiB in 1.8 s,
	// 24 KB/s, and the download passed for a quick one; from the request the body took 2.7 s
	received, elapsed, tail, err = DownloadTestTail(ctx, server.URL+"/pieces", N.SystemDialer)
	require.NoError(t, err)
	pieces := DownloadResult{Received: received, Elapsed: elapsed, Tail: tail}
	require.InDelta(t, (3 * piecePause).Seconds(), tail.Seconds(), 0.2)
	require.True(t, pieces.Slow(), "%.0f bytes a second", pieces.Rate())
	require.Greater(t, float64(DownloadTestSize-DownloadTestHead)/(tail-piecePause).Seconds(), float64(DownloadSlowRate), "the control: timed from the piece that passed the head")

	received, _, tail, err = DownloadTestTail(ctx, server.URL+"/head", N.SystemDialer)
	require.ErrorIs(t, err, ErrDownloadStopped)
	stopped := DownloadResult{Received: received, Tail: tail, Stopped: true}
	require.False(t, stopped.Slow(), "a download that stopped is not a slow one")

	// the edges of the rule
	size := int64(DownloadTestSize)
	atTheRate := time.Duration(float64(size-DownloadTestHead) / DownloadSlowRate * float64(time.Second))
	require.True(t, DownloadResult{Received: size, Tail: atTheRate}.Slow())
	require.False(t, DownloadResult{Received: size, Tail: atTheRate - 100*time.Millisecond}.Slow())
	require.False(t, DownloadResult{Received: size}.Slow(), "a result without a tail was not measured")
	require.Zero(t, DownloadResult{Received: DownloadTestHead, Tail: time.Second}.Rate())
}
