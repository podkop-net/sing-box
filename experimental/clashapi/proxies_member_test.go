package clashapi

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/group/urltestgroup"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// heldServer is a server in a URL test group at rest, whose last round was 8 minutes ago.
type heldServer struct {
	outbound.Adapter
	dials atomic.Int32
	dial  func(ctx context.Context, destination M.Socksaddr) (net.Conn, error)

	api     *Server
	manager *delayLinkManager
	history *urltest.HistoryStorage
}

func (o *heldServer) DialContext(ctx context.Context, _ string, destination M.Socksaddr) (net.Conn, error) {
	o.dials.Add(1)
	return o.dial(ctx, destination)
}

func (o *heldServer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

const heldAge = 8 * time.Minute

func newHeldServer(t *testing.T) *heldServer {
	t.Helper()
	server := &heldServer{
		Adapter: outbound.NewAdapter(C.TypeVLESS, "s", []string{N.NetworkTCP}, nil),
		dial:    dialDestination, manager: &delayLinkManager{}, history: urltest.NewHistoryStorage(),
	}
	old := time.Now().Add(-heldAge)
	server.history.StoreURLTestSample("s", 1, 2, 100, old)
	server.history.StoreURLTestSample("s", 2, 2, 100, old)
	server.history.StoreURLTestHistory("s", &adapter.URLTestHistory{Time: old, Delay: 100})
	ctx := service.ContextWithDefaultRegistry(service.ContextWithPtr(context.Background(), server.history))
	service.MustRegister[adapter.OutboundManager](ctx, server.manager)
	link := testSite(t, false)
	rule, err := urltestgroup.NewURLTest(ctx, nil, log.NewNOPFactory().NewLogger("urltest"), "rule", option.URLTestOutboundOptions{
		Outbounds: []string{"s"}, URLs: []string{link + "/1", link + "/2"}, Interval: badoption.Duration(time.Minute),
	})
	require.NoError(t, err)
	server.manager.outbounds = []adapter.Outbound{server, rule}
	require.NoError(t, rule.(*urltestgroup.URLTest).Start(adapter.StartStateStart, nil))
	t.Cleanup(rule.(*urltestgroup.URLTest).Retire)
	server.api = &Server{urlTestHistory: server.history, outbound: server.manager}
	return server
}

func dialDestination(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, N.NetworkTCP, destination.String())
}

// testSite answers a URL test, or, blocked, ends every connection.
func testSite(t *testing.T, blocked bool) string {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if blocked {
			panic(http.ErrAbortHandler)
		}
		time.Sleep(5 * time.Millisecond) // the API takes a delay of 0 ms for a failure
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(site.Close)
	return site.URL
}

// clientTest is the delay test of the server that a client asks for with the URL link.
func (o *heldServer) clientTest(link string, timeout time.Duration) int {
	request := httptest.NewRequest(http.MethodGet, "/delay?url="+url.QueryEscape(link)+"&timeout="+strconv.Itoa(int(timeout.Milliseconds())), nil)
	request = request.WithContext(context.WithValue(request.Context(), CtxKeyProxy, adapter.Outbound(o)))
	recorder := httptest.NewRecorder()
	getProxyDelay(o.api)(recorder, request)
	return recorder.Code
}

// age is how old the result of the server is, -1 when it has none.
func (o *heldServer) age() time.Duration {
	result := o.history.LoadURLTestHistory("s")
	if result == nil {
		return -1
	}
	return time.Since(result.Time)
}

// clientURL gives the group the URL of the client as well: the API keeps an http:// one then.
func (o *heldServer) clientURL(link string) string {
	o.manager.outbounds = append(o.manager.outbounds, &delayLinkGroup{tag: "of the client", members: []string{"s"}, links: []string{link}})
	return link
}

// A client's test of a server fails, whose delay is a median of rounds that ended minutes ago. The
// failure was dropped, and a dead server went on showing its delay; now the group tests it.
func TestProxyDelayFailureHasTheGroupTest(t *testing.T) {
	server := newHeldServer(t)
	server.dial = func(context.Context, M.Socksaddr) (net.Conn, error) { return nil, syscall.ECONNREFUSED }
	require.Equal(t, http.StatusServiceUnavailable, server.clientTest("https://site.test/", time.Second))
	require.Eventually(t, func() bool { return server.age() == -1 }, 5*time.Second, 5*time.Millisecond, "the dead server keeps its delay")

	// the server works and the URL of the client is blocked behind it: the delay is one of now
	server = newHeldServer(t)
	blocked := server.clientURL(testSite(t, true))
	require.Equal(t, http.StatusServiceUnavailable, server.clientTest(blocked, time.Second))
	require.Eventually(t, func() bool { return server.age() >= 0 && server.age() < time.Minute }, 5*time.Second, 5*time.Millisecond)
}

// A server without a result that works again gets one from the test of a client. That one is no median
// of rounds, and the next failed test of a client took it away: with a URL that is blocked behind
// the server, from a server that works.
func TestProxyDelayFailureLeavesAWorkingServerItsDelay(t *testing.T) {
	server := newHeldServer(t)
	works, blocked := server.clientURL(testSite(t, false)), server.clientURL(testSite(t, true))
	server.history.StoreURLTestFailure("s", time.Now().Add(-heldAge))
	require.Equal(t, http.StatusOK, server.clientTest(works, time.Second))
	require.GreaterOrEqual(t, server.age(), time.Duration(0))
	server.dials.Store(0)
	require.Equal(t, http.StatusServiceUnavailable, server.clientTest(blocked, time.Second))
	require.GreaterOrEqual(t, server.age(), time.Duration(0), "taken away by the URL of the client")
	require.Eventually(t, func() bool { return server.history.URLTestSmoothed("s") }, 5*time.Second, 5*time.Millisecond, "the group tests it")
	require.Equal(t, int32(2), server.dials.Load())
	require.GreaterOrEqual(t, server.age(), time.Duration(0))

	// without a result there is nothing to take away and nothing to test
	server.history.StoreURLTestFailure("s", time.Now().Add(-heldAge))
	server.dials.Store(0)
	before := time.Now()
	require.Equal(t, http.StatusServiceUnavailable, server.clientTest(blocked, time.Second))
	failed, _ := server.history.LoadURLTestFailure("s")
	require.False(t, failed.Before(before))
	time.Sleep(100 * time.Millisecond)
	require.Equal(t, int32(1), server.dials.Load())
}

// lookupRouter is a DNS router whose lookups end as lookup does, and counts them.
type lookupRouter struct {
	adapter.DNSRouter
	lookups atomic.Int32
	lookup  func(ctx context.Context) error
}

func (r *lookupRouter) Lookup(ctx context.Context, domain string, _ adapter.DNSQueryOptions) ([]netip.Addr, error) {
	r.lookups.Add(1)
	err := r.lookup(ctx)
	if err != nil {
		return nil, E.Cause(err, "lookup ", domain)
	}
	return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
}

type toDestination struct {
	N.Dialer
	destination M.Socksaddr
}

func (d toDestination) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	return dialDestination(ctx, d.destination)
}

// byName has the dials of the server look its name up first.
func (o *heldServer) byName(router *lookupRouter) {
	registry := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.DNSRouter](registry, router)
	o.dial = func(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
		resolving := dialer.NewResolveDialer(registry, toDestination{destination: destination}, false, "", adapter.DNSQueryOptions{}, 0)
		return resolving.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("server.example", 443))
	}
}

// The DNS client takes a server for silent after two lookups in a row it did not reply to, and fails
// the queries of every outbound then. So a client's test whose lookup got no reply within the time
// of the client is not followed by one of the group; a reply that the name does not exist is.
func TestProxyDelayFailureAfterALookup(t *testing.T) {
	const wait = 100 * time.Millisecond
	// a test of the group begins 2 s after that of the client at the latest (hopSpacing)
	const tested = 2500 * time.Millisecond
	for _, testCase := range []struct {
		name    string
		lookup  func(ctx context.Context) error
		lookups int32
		alive   bool
	}{
		{"never answered", func(ctx context.Context) error {
			<-ctx.Done()
			return ctx.Err()
		}, 1, true},
		{"answered after the time of the client", func(ctx context.Context) error {
			select {
			case <-time.After(3 * wait):
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		}, 1, true},
		{"a DNS server taken for silent", func(context.Context) error { return dns.ErrServerSilent }, 1, true},
		{"the name does not exist", func(context.Context) error { return dns.RcodeNameError }, 2, false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			t.Parallel()
			server := newHeldServer(t)
			router := &lookupRouter{lookup: testCase.lookup}
			server.byName(router)
			require.NotEqual(t, http.StatusOK, server.clientTest("https://site.test/", wait))
			if testCase.alive {
				time.Sleep(tested)
			} else {
				require.Eventually(t, func() bool { return server.age() == -1 }, 5*time.Second, 5*time.Millisecond)
			}
			require.Equal(t, testCase.lookups, router.lookups.Load())
			require.Equal(t, testCase.alive, server.age() >= heldAge)
		})
	}
	// the DNS server answers late, not never: a test somebody asks the group for waits for it
	server := newHeldServer(t)
	router := &lookupRouter{lookup: func(context.Context) error {
		time.Sleep(3 * wait)
		return nil
	}}
	server.byName(router)
	require.Equal(t, urltestgroup.MemberPassed, urltestgroup.TestMember(context.Background(), server.manager, "s", true).Result)
}

// A test out of turn makes one lookup of the name of the server that no DNS server replies to, not one for
// each URL. The dial of a VLESS server tells that by itself; that of a SOCKS server may have failed
// behind it. A direct outbound looks up the names of the URLs, and tries the second.
func TestMemberOutOfTurnAfterALookup(t *testing.T) {
	for outboundType, lookups := range map[string]int32{C.TypeVLESS: 1, C.TypeSOCKS: 1, C.TypeDirect: 2} {
		for _, wrap := range []bool{false, true} {
			server := newHeldServer(t)
			server.Adapter = outbound.NewAdapter(outboundType, "s", []string{N.NetworkTCP}, nil)
			router := &lookupRouter{lookup: func(context.Context) error { return context.DeadlineExceeded }}
			server.byName(router)
			if wrap {
				// a transport that dials when the first bytes are read
				dial := server.dial
				server.dial = func(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
					_, err := dial(ctx, destination)
					return failedConn{err: E.Cause(err, "read")}, nil
				}
			}
			require.Equal(t, urltestgroup.MemberFailed, urltestgroup.TestMember(context.Background(), server.manager, "s", true).Result)
			require.Equal(t, lookups, router.lookups.Load(), "%s %v", outboundType, wrap)
			require.Equal(t, time.Duration(-1), server.age())
		}
	}
}

// failedConn is a connection whose dial has failed since.
type failedConn struct {
	net.Conn
	err error
}

func (c failedConn) Read([]byte) (int, error)         { return 0, c.err }
func (c failedConn) Write(b []byte) (int, error)      { return len(b), nil }
func (c failedConn) Close() error                     { return nil }
func (c failedConn) SetDeadline(time.Time) error      { return nil }
func (c failedConn) SetReadDeadline(time.Time) error  { return nil }
func (c failedConn) SetWriteDeadline(time.Time) error { return nil }
func (c failedConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c failedConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
