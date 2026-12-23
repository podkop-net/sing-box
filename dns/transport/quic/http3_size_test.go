package quic

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/dns/transport"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// An answer over HTTP/3 is read up to the largest size of a DNS message and not beyond, as one over
// HTTP/2 is, and the connection stays (TestHTTPSResponseSize).
func TestHTTP3ResponseSize(t *testing.T) {
	t.Parallel()
	answer := func(size int) []byte {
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
	small := answer(512)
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
		{name: "wrong length", size: 512, length: 1<<63 - 1, refused: true},
		{name: "without an end", size: mDNS.MaxMsgSize + 1, endless: true, refused: true},
	} {
		body := answer(test.size)
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			var requests, connections atomic.Int32
			released := make(chan struct{})
			// httptest only provides the certificate here
			certificateServer := httptest.NewUnstartedServer(nil)
			certificateServer.StartTLS()
			serverTLS := certificateServer.TLS.Clone()
			certificateServer.Close()
			serverTLS.NextProtos = []string{http3.NextProtoH3}
			packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
			require.NoError(t, err)
			server := &http3.Server{
				TLSConfig: serverTLS,
				ConnContext: func(ctx context.Context, _ *quic.Conn) context.Context {
					connections.Add(1)
					return ctx
				},
				Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					io.Copy(io.Discard, r.Body)
					w.Header().Set("Content-Type", transport.MimeType)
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
				}),
			}
			go server.Serve(packetConn)
			t.Cleanup(func() {
				server.Close()
				packetConn.Close()
			})
			address := M.SocksaddrFromNet(packetConn.LocalAddr())
			tlsConfig, err := tls.NewClient(context.Background(), log.NewNOPFactory().Logger(), address.AddrString(),
				option.OutboundTLSOptions{Enabled: true, Insecure: true})
			require.NoError(t, err)
			tlsConfig.SetNextProtos([]string{http3.NextProtoH3})
			client := &HTTP3Transport{
				TransportAdapter: dns.NewTransportAdapter(C.DNSTypeHTTP3, "test", nil),
				logger:           log.NewNOPFactory().Logger(),
				dialer:           N.SystemDialer,
				destination:      &url.URL{Scheme: "https", Host: address.String(), Path: "/dns-query"},
				headers:          http.Header{},
				serverAddr:       address,
				tlsConfig:        tlsConfig,
			}
			client.transport = client.newTransport()
			t.Cleanup(func() { client.transport.Close() })
			ask := func() (*mDNS.Msg, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				message := new(mDNS.Msg)
				message.SetQuestion("q.example.com.", mDNS.TypeA)
				return client.Exchange(ctx, message)
			}
			response, err := ask()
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
			response, err = ask()
			require.NoError(t, err)
			require.Len(t, response.Answer, 1)
			require.EqualValues(t, 1, connections.Load())
			require.EqualValues(t, 2, requests.Load())
		})
	}
}
