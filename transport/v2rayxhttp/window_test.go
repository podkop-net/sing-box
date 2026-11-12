package v2rayxhttp

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The window follows the memory the system can still give: 1 MiB at the least, the
// library's 4 MiB at the most, a 32nd of it between; unknown memory leaves the library's, no memory
// left does not. It is taken when a connection is opened.
func TestStreamWindowByAvailableMemory(t *testing.T) {
	const kB = 1024
	require.Equal(t, 0, windowFor(knownMemory(0, false)), "not known: the library's")
	require.Equal(t, 1<<20, windowFor(knownMemory(0, true)), "known, and nothing left")
	require.Equal(t, 1<<20, windowFor(17768*kB), "an x86 VM with 128 MB: 18 MB available")
	require.Equal(t, 1728*kB, windowFor(55296*kB), "an MT7621 VM with 128 MB: 54 MB available")
	require.Equal(t, 4<<20, windowFor(140*1024*kB), "a VM with 256 MB: 140 MB available")
	require.Zero(t, windowFor(80*1024*kB)%(64*kB))

	defer func(read func() (uint64, bool)) { systemMemory = read }(systemMemory)
	available, known := uint64(256<<20), true
	systemMemory = func() (uint64, bool) { return available, known }
	require.Equal(t, 4<<20, streamWindow())
	available = 40 << 20
	require.Equal(t, 1280*kB, streamWindow(), "the memory of the moment")
	// what a connection asks for has to keep the two cases apart, not only knownMemory
	available = 0
	require.Equal(t, 1<<20, streamWindow(), "nothing left when the connection is opened")
	known = false
	require.Equal(t, 0, streamWindow(), "not known when the connection is opened")
}

// A download nobody reads stops at the window of its stream: 1 MiB when it is set so, the
// 4 MiB of the library when it is not.
func TestHTTP2StreamWindowHoldsADownloadNobodyReads(t *testing.T) {
	const body = 8 << 20
	var written atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := make([]byte, 16<<10)
		for sent := 0; sent < body; sent += len(chunk) {
			if _, err := w.Write(chunk); err != nil {
				return
			}
			written.Add(int64(len(chunk)))
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	// how much the server gets to write of a download whose body is not read
	taken := func(streamWindow int) int64 {
		written.Store(0)
		transport := newHTTP2Transport(streamWindow)
		transport.DialTLSContext = func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			return tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
		}
		defer transport.CloseIdleConnections()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
		require.NoError(t, err)
		response, err := transport.RoundTrip(request)
		require.NoError(t, err)
		defer response.Body.Close()
		// until the server has written nothing more for 300 ms
		last, since := int64(-1), time.Now()
		for time.Since(since) < 300*time.Millisecond {
			if now := written.Load(); now != last {
				last, since = now, time.Now()
			}
			time.Sleep(10 * time.Millisecond)
		}
		return last
	}
	// the server's own buffers hold a little more than the window
	const slack = 256 << 10
	library := taken(0)
	require.InDelta(t, 4<<20, library, slack, "the window of the library")
	small := taken(1 << 20)
	require.InDelta(t, 1<<20, small, slack)
}
