package transport

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// dohAnswerOfSize is an answer for q.example.com of exactly size bytes.
func dohAnswerOfSize(t *testing.T, size int) []byte {
	var query, reply mDNS.Msg
	query.SetQuestion("q.example.com.", mDNS.TypeA)
	reply.SetReply(&query)
	record := &mDNS.NULL{Hdr: mDNS.RR_Header{Name: "q.example.com.", Rrtype: mDNS.TypeNULL, Class: mDNS.ClassINET, Ttl: 60}}
	reply.Answer = append(reply.Answer, record)
	record.Data = strings.Repeat("x", size-reply.Len())
	packed, err := reply.Pack()
	require.NoError(t, err)
	require.Len(t, packed, size)
	return packed
}

// An answer is read up to the largest size of a DNS message and not beyond: neither the length the
// server names nor a body that does not end takes memory. What is refused is let go: the server stops
// sending it, and the next query is answered, over HTTP/2 on the same connection.
func TestHTTPSResponseSize(t *testing.T) {
	t.Parallel()
	small := dohAnswerOfSize(t, 512)
	for _, test := range []struct {
		name    string
		size    int
		length  int64 // the Content-Length, 0 for none
		endless bool
		refused bool
	}{
		{name: "largest", size: mDNS.MaxMsgSize, length: mDNS.MaxMsgSize},
		{name: "largest without a length", size: mDNS.MaxMsgSize},
		{name: "too large", size: mDNS.MaxMsgSize + 1, length: mDNS.MaxMsgSize + 1, refused: true},
		{name: "too large without a length", size: mDNS.MaxMsgSize + 1, refused: true},
		{name: "wrong length", size: 512, length: 1<<63 - 1, refused: true},
		{name: "without an end", size: mDNS.MaxMsgSize + 1, endless: true, refused: true},
	} {
		body := dohAnswerOfSize(t, test.size)
		for _, isHTTP2 := range []bool{true, false} {
			protocol := "HTTP/1.1"
			if isHTTP2 {
				protocol = "HTTP/2"
			}
			t.Run(test.name+", "+protocol, func(t *testing.T) {
				t.Parallel()
				var requests, connections atomic.Int32
				released := make(chan struct{})
				server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					io.Copy(io.Discard, r.Body)
					w.Header().Set("Content-Type", MimeType)
					if requests.Add(1) > 1 {
						w.Write(small)
						return
					}
					if test.length > 0 {
						w.Header().Set("Content-Length", strconv.FormatInt(test.length, 10))
					}
					w.Write(body)
					if test.endless {
						w.(http.Flusher).Flush()
						<-r.Context().Done()
						close(released)
					}
				}))
				server.EnableHTTP2 = isHTTP2
				server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
					if state == http.StateNew {
						connections.Add(1)
					}
				}
				server.StartTLS()
				t.Cleanup(server.Close)
				transport := newTestHTTPS(t, &dohServer{Server: server})
				response, err := testDoHQuery(t, transport, "q.example.com")
				if test.refused {
					require.ErrorContains(t, err, "response too large")
				} else {
					require.NoError(t, err)
					require.Equal(t, test.size, response.Len())
				}
				if test.endless {
					select {
					case <-released:
					case <-time.After(5 * time.Second):
						t.Fatal("the server still sends")
					}
				}
				response, err = testDoHQuery(t, transport, "q.example.com")
				require.NoError(t, err)
				require.Len(t, response.Answer, 1)
				if isHTTP2 {
					require.EqualValues(t, 1, connections.Load())
				}
				require.EqualValues(t, 2, requests.Load())
			})
		}
	}
}
