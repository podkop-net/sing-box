package dns

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A name looked up on behalf of a FakeIP connection (that of the proxy server the connection
// goes through) is matched by itself: the DNS rules do not see the name the FakeIP address was
// given for, which the domain items of the route rules try too.
func TestDNSRulesDoNotSeeTheNameOfAFakeIPConnection(t *testing.T) {
	t.Parallel()
	listed := &fakeDNSTransport{tag: "listed", address: netip.MustParseAddr("192.0.2.1")}
	final := &fakeDNSTransport{tag: "final", address: netip.MustParseAddr("192.0.2.9")}
	router := raceTestRouter(t, listed, final)
	rule := routeRule("listed", false)
	rule.Type = C.RuleTypeDefault
	rule.DefaultOptions.DomainSuffix = badoption.Listable[string]{"listed.example"}
	router.rules = raceTestRules(t, []option.DNSRule{rule})
	ctx := adapter.WithContext(context.Background(), &adapter.InboundContext{
		Domain:                   "shown.example",
		Destination:              M.Socksaddr{Fqdn: "u.listed.example", Port: 443},
		RouteOriginalDestination: M.Socksaddr{Fqdn: "u.listed.example", Port: 80},
		FakeIP:                   true,
	})
	addresses, err := router.Lookup(ctx, "proxy.example", adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only})
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{final.address}, addresses)
	response, err := router.Exchange(ctx, &mDNS.Msg{
		MsgHdr:   mDNS.MsgHdr{Id: 1, RecursionDesired: true},
		Question: []mDNS.Question{{Name: "proxy.example.", Qtype: mDNS.TypeA, Qclass: mDNS.ClassINET}},
	}, adapter.DNSQueryOptions{})
	require.NoError(t, err)
	require.Equal(t, final.address, responseAddress(t, response))
	require.Zero(t, listed.queryCount.Load())
	addresses, err = router.Lookup(ctx, "u.listed.example", adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only})
	require.NoError(t, err)
	require.Equal(t, []netip.Addr{listed.address}, addresses)
}
