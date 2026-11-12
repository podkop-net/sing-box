//go:build with_quic

package v2rayxhttp

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// sessionContext stands for the context of a session, which is never done
// while its requests come and go, and counts the functions waiting on it:
// context.AfterFunc registers through the AfterFunc method of a context that
// has one.
type sessionContext struct {
	done    chan struct{}
	waiting atomic.Int64
}

func (c *sessionContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *sessionContext) Done() <-chan struct{}       { return c.done }
func (c *sessionContext) Err() error                  { return nil }
func (c *sessionContext) Value(any) any               { return nil }

func (c *sessionContext) AfterFunc(func()) (stop func() bool) {
	c.waiting.Add(1)
	var once sync.Once
	return func() bool {
		stopped := false
		once.Do(func() {
			stopped = true
			c.waiting.Add(-1)
		})
		return stopped
	}
}

// The packets of an upload are requests under the context of their session. A
// finished request must leave nothing on that context: what it left stayed
// until the session ended, a function for every packet uploaded.
func TestXHTTPHTTP3RequestLeavesNothingOnContext(t *testing.T) {
	certificateServer := httptest.NewUnstartedServer(nil)
	certificateServer.StartTLS()
	serverTLS := certificateServer.TLS.Clone()
	certificateServer.Close()
	serverTLS.NextProtos = []string{http3.NextProtoH3}
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &http3.Server{
		Handler:   http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) { writer.Write([]byte("ok")) }),
		TLSConfig: serverTLS,
	}
	go server.Serve(packetConn)
	t.Cleanup(func() {
		server.Close()
		packetConn.Close()
	})
	tlsConfig, err := tls.NewClient(context.Background(), log.StdLogger(), "example.com", option.OutboundTLSOptions{
		Enabled: true, Insecure: true, ServerName: "example.com", ALPN: badoption.Listable[string]{"h3"},
	})
	require.NoError(t, err)
	newConnection, err := newHTTP3Connections(N.SystemDialer, M.SocksaddrFromNet(packetConn.LocalAddr()), tlsConfig, 0)
	require.NoError(t, err)
	connection := newConnection()
	t.Cleanup(connection.close)

	session := &sessionContext{done: make(chan struct{})}
	const requests = 50
	for i := 0; i < requests; i++ {
		request, err := http.NewRequestWithContext(session, http.MethodPost, "https://example.com/", http.NoBody)
		require.NoError(t, err)
		response, err := connection.roundTrip(request)
		require.NoError(t, err, "request %d", i)
		require.Equal(t, http.StatusOK, response.StatusCode)
		require.NoError(t, discardBody(response.Body))
	}
	// the HTTP/3 client takes its own off when the stream is done, a moment
	// after the body is closed
	require.Eventually(t, func() bool { return session.waiting.Load() == 0 }, 5*time.Second, 10*time.Millisecond,
		"%d functions wait on the session's context after %d finished requests", session.waiting.Load(), requests)
}
