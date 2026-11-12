package route

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type fakeSelector struct{ fakeGroup }

type fakeURLTest struct{ fakeGroup }

func (fakeURLTest) URLTest(context.Context) (map[string]uint16, error) { return nil, nil }
func (fakeURLTest) PerformUpdateCheck()                                {}

// A routed connection of a chain with a URL test is dialed through the URL test, which judges
// the dials of its members; other chains through their last outbound, as sing-box dials them.
func TestDialTarget(t *testing.T) {
	member := fakeOutbound{typ: "vless"}
	urltest := fakeURLTest{fakeGroup{fakeOutbound{typ: "urltest"}, member}}
	selector := fakeSelector{fakeGroup{fakeOutbound{typ: "selector"}, urltest}}
	var _ adapter.URLTestGroup = urltest

	chain, err := resolveOutbound(selector, N.NetworkTCP)
	require.NoError(t, err)
	require.Equal(t, []adapter.Outbound{selector, urltest, member}, chain)
	require.Equal(t, adapter.Outbound(urltest), dialTarget(chain))

	// a member chosen by hand in the selector
	selector = fakeSelector{fakeGroup{fakeOutbound{typ: "selector"}, member}}
	chain, err = resolveOutbound(selector, N.NetworkUDP)
	require.NoError(t, err)
	require.Equal(t, adapter.Outbound(member), dialTarget(chain))
	require.Equal(t, adapter.Outbound(member), dialTarget([]adapter.Outbound{member}))
}

type countingURLTest struct {
	fakeGroup
	checks *int
}

func (countingURLTest) URLTest(context.Context) (map[string]uint16, error) { return nil, nil }
func (g countingURLTest) PerformUpdateCheck()                              { *g.checks++ }

// A failed dial of a chain with a URL test is the group's to judge (it was dialed through it):
// sing-box 1.14.5 takes the result of the last outbound of the chain away and asks each URL test of
// the chain to select again, here the history stays as it is and no group is asked.
func TestFailedDialLeftToTheURLTest(t *testing.T) {
	history := urltest.NewHistoryStorage()
	history.StoreURLTestHistory("vless", &adapter.URLTestHistory{Time: time.Now(), Delay: 100})
	checks := 0
	member := fakeOutbound{typ: "vless"}
	group := countingURLTest{fakeGroup{fakeOutbound{typ: "urltest"}, member}, &checks}
	var _ adapter.URLTestGroup = group
	manager := &ConnectionManager{urlTestHistory: history}
	manager.deleteURLTestHistory([]adapter.Outbound{group, member}, E.New("connection refused"))
	require.NotNil(t, history.LoadURLTestHistory("vless"))
	require.Zero(t, checks)
}

// dialRecorder is the connection manager of a router: it keeps the outbound each connection is
// given to for the dial.
type dialRecorder struct {
	adapter.ConnectionManager
	dialed map[string]N.Dialer
}

func (r *dialRecorder) NewConnection(ctx context.Context, this N.Dialer, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.dialed[N.NetworkTCP] = this
	conn.Close()
}

func (r *dialRecorder) NewPacketConnection(ctx context.Context, this N.Dialer, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	r.dialed[N.NetworkUDP] = this
	conn.Close()
}

type finalOutboundManager struct {
	adapter.OutboundManager
	final adapter.Outbound
}

func (m finalOutboundManager) Default() adapter.Outbound { return m.final }

// The router itself gives a TCP and a UDP connection whose outbound is a URL test, also inside a
// selector, to the group for the dial and not to the member past it, and one of a selector alone to
// the member. dialTarget says so (TestDialTarget); this holds the two calls of it in route.go,
// which no other test missed when they were gone.
func TestRoutedConnectionDialedThroughTheURLTest(t *testing.T) {
	member := fakeOutbound{typ: "vless"}
	group := fakeURLTest{fakeGroup{fakeOutbound{typ: "urltest"}, member}}
	for _, test := range []struct {
		name            string
		final, dialedAs adapter.Outbound
	}{
		{"URL test", group, group},
		{"URL test in a selector", fakeSelector{fakeGroup{fakeOutbound{typ: "selector"}, group}}, group},
		{"selector", fakeSelector{fakeGroup{fakeOutbound{typ: "selector"}, member}}, member},
	} {
		t.Run(test.name, func(t *testing.T) {
			router, output := newLoggedRouter(t)
			router.dnsTransport = fakeDNSTransportManager{}
			router.dns = fakeDNSRouter{}
			router.outbound = finalOutboundManager{final: test.final}
			recorder := &dialRecorder{dialed: make(map[string]N.Dialer)}
			router.connection = recorder
			metadata := adapter.InboundContext{
				Inbound:     "tproxy-in",
				Source:      M.ParseSocksaddr("192.168.1.2:40000"),
				Destination: M.ParseSocksaddr("203.0.113.5:443"),
			}
			conn, peer := net.Pipe()
			defer peer.Close()
			router.RouteConnectionEx(context.Background(), conn, metadata, nil)
			router.RoutePacketConnectionEx(context.Background(), closedPacketConn{}, metadata, nil)
			require.Equal(t, map[string]N.Dialer{N.NetworkTCP: test.dialedAs, N.NetworkUDP: test.dialedAs}, recorder.dialed, output.String())
		})
	}
}
