package route

import (
	"io"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type fakeOutbound struct {
	adapter.Outbound
	typ string
}

func (o fakeOutbound) Type() string { return o.typ }
func (o fakeOutbound) Tag() string  { return o.typ }
func (o fakeOutbound) Network() []string {
	return []string{N.NetworkTCP, N.NetworkUDP}
}

type fakeListenInbound struct {
	adapter.Inbound
	addr M.Socksaddr
}

func (i fakeListenInbound) ListenAddress() M.Socksaddr { return i.addr }

type fakeGroup struct {
	fakeOutbound
	member adapter.Outbound
}

func (g fakeGroup) All() []string                              { return nil }
func (g fakeGroup) Selected(string) adapter.Outbound           { return g.member }
func (g fakeGroup) AttachConnection(io.Closer) (detach func()) { return func() {} }

type fakeOutboundManager struct {
	adapter.OutboundManager
	outbounds map[string]adapter.Outbound
}

func (m fakeOutboundManager) Outbound(tag string) (adapter.Outbound, bool) {
	out, ok := m.outbounds[tag]
	return out, ok
}

type fakeInboundManager struct {
	adapter.InboundManager
	inbounds map[string]adapter.Inbound
}

func (m fakeInboundManager) Get(tag string) (adapter.Inbound, bool) {
	in, ok := m.inbounds[tag]
	return in, ok
}

// The loop guard must fire exactly on a connection a direct outbound would dial back to the
// same inbound it arrived on, and never on legitimate chaining to another local inbound.
func TestWouldLoopToInbound(t *testing.T) {
	t.Parallel()
	dnsIn := M.ParseSocksaddr("127.0.0.42:53")
	tproxyIn := M.ParseSocksaddr("127.0.0.1:1602")
	mixedIn := M.ParseSocksaddr("127.0.0.1:17001")
	r := &Router{inbound: fakeInboundManager{inbounds: map[string]adapter.Inbound{
		"dns-in":    fakeListenInbound{addr: dnsIn},
		"tproxy-in": fakeListenInbound{addr: tproxyIn},
		"mixed-in":  fakeListenInbound{addr: mixedIn},
	}}}
	direct := fakeOutbound{typ: C.TypeDirect}
	socks := fakeOutbound{typ: C.TypeSOCKS}
	mk := func(inbound string, dest M.Socksaddr) *adapter.InboundContext {
		return &adapter.InboundContext{Inbound: inbound, Destination: dest}
	}

	// the loop: a datagram on dns-in that was not hijacked is dialled by the direct outbound
	// back to dns-in's own address
	require.True(t, r.wouldLoopToInbound(mk("dns-in", dnsIn), direct))

	// legitimate chaining: a connection on tproxy-in routed through a urltest/selector to a
	// socks outbound that points at a local mixed inbound. The outbound is socks, not direct.
	require.False(t, r.wouldLoopToInbound(mk("tproxy-in", mixedIn), socks))

	// even a direct outbound to a DIFFERENT inbound's address is left alone
	require.False(t, r.wouldLoopToInbound(mk("tproxy-in", dnsIn), direct))

	// a direct outbound to the same inbound but a different port is not the loop
	require.False(t, r.wouldLoopToInbound(mk("dns-in", M.ParseSocksaddr("127.0.0.42:80")), direct))

	// a socks outbound to the same inbound address is allowed: only the direct outbound dials
	// the raw destination that forms the loop
	require.False(t, r.wouldLoopToInbound(mk("dns-in", dnsIn), socks))

	// an unknown inbound tag (no listener) is not treated as a loop
	require.False(t, r.wouldLoopToInbound(mk("gone", dnsIn), direct))
}

// A group dials through its selected member, which the router resolves before the check
// (the last outbound of the chain): a selector or urltest whose current member is the direct
// outbound forms the same loop; one whose member is a proxy does not.
func TestWouldLoopToInboundThroughGroup(t *testing.T) {
	t.Parallel()
	dnsIn := M.ParseSocksaddr("127.0.0.42:53")
	direct := fakeOutbound{typ: C.TypeDirect}
	socks := fakeOutbound{typ: C.TypeSOCKS}
	r := &Router{
		inbound:  fakeInboundManager{inbounds: map[string]adapter.Inbound{"dns-in": fakeListenInbound{addr: dnsIn}}},
		outbound: fakeOutboundManager{outbounds: map[string]adapter.Outbound{"direct": direct, "socks": socks}},
	}
	metadata := &adapter.InboundContext{Inbound: "dns-in", Destination: dnsIn}
	last := func(outbound adapter.Outbound) adapter.Outbound {
		chain, err := resolveOutbound(outbound, N.NetworkTCP)
		require.NoError(t, err)
		return chain[len(chain)-1]
	}
	require.True(t, r.wouldLoopToInbound(metadata, last(fakeGroup{fakeOutbound{typ: C.TypeURLTest}, direct})))
	require.True(t, r.wouldLoopToInbound(metadata, last(fakeGroup{fakeOutbound{typ: C.TypeSelector}, fakeGroup{fakeOutbound{typ: C.TypeSelector}, direct}})), "a group inside a group")
	require.False(t, r.wouldLoopToInbound(metadata, last(fakeGroup{fakeOutbound{typ: C.TypeURLTest}, socks})))
	_, err := resolveOutbound(fakeGroup{fakeOutbound{typ: C.TypeURLTest}, nil}, N.NetworkTCP)
	require.Error(t, err, "a group without a member is refused before the check")
}

// A listener on every address (0.0.0.0, ::) is reached at whichever address the connection
// came in on: that address, with the listen port, is the loop; another port, or another
// host's address, is not.
func TestWouldLoopToInboundWildcard(t *testing.T) {
	t.Parallel()
	direct := fakeOutbound{typ: C.TypeDirect}
	r := &Router{inbound: fakeInboundManager{inbounds: map[string]adapter.Inbound{
		"any4": fakeListenInbound{addr: M.ParseSocksaddr("0.0.0.0:53")},
		"any6": fakeListenInbound{addr: M.ParseSocksaddr("[::]:53")},
	}}}
	accepted := M.ParseSocksaddr("192.168.1.1:53")
	// TCP: the destination is the original one, the address the connection was accepted on
	require.True(t, r.wouldLoopToInbound(&adapter.InboundContext{Inbound: "any4", Destination: accepted, OriginDestination: accepted}, direct))
	require.True(t, r.wouldLoopToInbound(&adapter.InboundContext{Inbound: "any6", Destination: accepted, OriginDestination: accepted}, direct))
	// UDP: the destination is the bind address itself
	require.True(t, r.wouldLoopToInbound(&adapter.InboundContext{Inbound: "any4", Destination: M.ParseSocksaddr("0.0.0.0:53")}, direct))
	// an override to another host, or to another port, is no loop
	require.False(t, r.wouldLoopToInbound(&adapter.InboundContext{Inbound: "any4", Destination: M.ParseSocksaddr("8.8.8.8:53"), OriginDestination: accepted}, direct))
	require.False(t, r.wouldLoopToInbound(&adapter.InboundContext{Inbound: "any4", Destination: M.ParseSocksaddr("192.168.1.1:5353"), OriginDestination: accepted}, direct))
}

type fakeNetworkManager struct {
	adapter.NetworkManager
	finder control.InterfaceFinder
}

func (m fakeNetworkManager) InterfaceFinder() control.InterfaceFinder { return m.finder }

// The destination of a connection on a transparent inbound is what the client dials, so a
// listener on every address sees destinations all over the network, some with its own port. Only
// those that are addresses of this host come back to it; what passes to another host is not
// refused, whatever its port. A listener on one address is reached at that address only.
func TestWouldLoopToTransparentInbound(t *testing.T) {
	t.Parallel()
	finder := control.NewDefaultInterfaceFinder()
	finder.UpdateInterfaces([]control.Interface{
		{Index: 1, Name: "lo", Addresses: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8"), netip.MustParsePrefix("::1/128")}},
		{Index: 2, Name: "br-lan", Addresses: []netip.Prefix{netip.MustParsePrefix("192.168.1.1/24"), netip.MustParsePrefix("2001:db8::1/64"), netip.MustParsePrefix("fe80::1/64")}},
	})
	r := &Router{
		network: fakeNetworkManager{finder: finder},
		inbound: fakeInboundManager{inbounds: map[string]adapter.Inbound{
			"one":  fakeListenInbound{addr: M.ParseSocksaddr("127.0.0.1:1602")},
			"any4": fakeListenInbound{addr: M.ParseSocksaddr("0.0.0.0:1602")},
			"any6": fakeListenInbound{addr: M.ParseSocksaddr("[::]:1602")},
		}},
	}
	for _, test := range []struct {
		inbound, destination string
		loop                 bool
	}{
		{"one", "127.0.0.1:1602", true},
		{"one", "192.168.1.1:1602", false},
		{"one", "203.0.113.7:1602", false},
		{"one", "[2001:db8::1]:1602", false},
		{"any4", "127.0.0.1:1602", true},
		{"any4", "127.0.0.9:1602", true},
		{"any4", "192.168.1.1:1602", true},
		{"any4", "192.168.1.1:443", false},
		{"any4", "192.168.1.50:1602", false}, // a device of the LAN
		{"any4", "203.0.113.7:1602", false},
		{"any4", "[2001:db8::1]:1602", false}, // nobody listens there
		{"any4", "[::1]:1602", false},
		{"any6", "192.168.1.1:1602", true},
		{"any6", "[2001:db8::1]:1602", true},
		{"any6", "[::1]:1602", true},
		{"any6", "[fe80::1%br-lan]:1602", true},
		{"any6", "203.0.113.7:1602", false},
		{"any6", "[2001:db8::50]:1602", false},
		{"any6", "[2001:db8::1]:443", false},
	} {
		for _, inboundType := range []string{C.TypeTProxy, C.TypeRedirect} {
			destination := M.ParseSocksaddr(test.destination)
			tcp := &adapter.InboundContext{Inbound: test.inbound, InboundType: inboundType, Destination: destination, OriginDestination: destination}
			require.Equal(t, test.loop, r.wouldLoopToInbound(tcp, fakeOutbound{typ: C.TypeDirect}), "%+v", test)
			require.False(t, r.wouldLoopToInbound(tcp, fakeOutbound{typ: C.TypeSOCKS}), "%+v", test)
			if inboundType == C.TypeTProxy {
				// UDP: the original destination is the listen address (TProxy.NewPacketConnectionEx)
				udp := &adapter.InboundContext{Inbound: test.inbound, InboundType: inboundType, Destination: destination, OriginDestination: r.inbound.(fakeInboundManager).inbounds[test.inbound].(fakeListenInbound).addr}
				require.Equal(t, test.loop, r.wouldLoopToInbound(udp, fakeOutbound{typ: C.TypeDirect}), "UDP %+v", test)
			}
		}
	}
	// a name (FakeIP) is compared once it is dialed: the connection comes back with its address
	require.False(t, r.wouldLoopToInbound(&adapter.InboundContext{Inbound: "any4", InboundType: C.TypeTProxy, Destination: M.Socksaddr{Fqdn: "loop.example", Port: 1602}}, fakeOutbound{typ: C.TypeDirect}))
}

// The addresses the system gives are compared as they come: IPv4 ones in the short form.
func TestLocalAddressOfTheSystem(t *testing.T) {
	t.Parallel()
	finder := control.NewDefaultInterfaceFinder()
	require.NoError(t, finder.Update())
	r := &Router{network: fakeNetworkManager{finder: finder}}
	for _, networkInterface := range finder.Interfaces() {
		for _, prefix := range networkInterface.Addresses {
			require.True(t, r.isLocalAddress(M.SocksaddrFrom(prefix.Addr(), 1).Unwrap().Addr), "%s", prefix)
		}
	}
	require.False(t, r.isLocalAddress(netip.MustParseAddr("203.0.113.7")))
}
