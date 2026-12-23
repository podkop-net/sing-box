package rule

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// fakeIPConnection is a connection to the FakeIP address of asked whose first bytes show shown.
func fakeIPConnection(shown, asked string) *adapter.InboundContext {
	return &adapter.InboundContext{
		Domain:            shown,
		Destination:       M.Socksaddr{Fqdn: asked, Port: 443},
		OriginDestination: M.ParseSocksaddr("198.18.0.7:443"),
		FakeIP:            true,
	}
}

func routeRuleOf(t *testing.T, options option.RawDefaultRule) adapter.Rule {
	rule, err := NewRule(context.Background(), log.NewNOPFactory().NewLogger("router"), option.Rule{
		Type: C.RuleTypeDefault,
		DefaultOptions: option.DefaultRule{
			RawDefaultRule: options,
			RuleAction:     option.RuleAction{Action: C.RuleActionTypeRoute, RouteOptions: option.RouteActionOptions{Outbound: "proxy"}},
		},
	}, true)
	require.NoError(t, err)
	return rule
}

// A connection to a FakeIP address belongs to the name the address was given for, also when
// the client shows another name in its first bytes. For every other connection the shown name
// alone counts, as before.
func TestDomainItemsMatchTheNameOfAFakeIPAddress(t *testing.T) {
	t.Parallel()
	for name, options := range map[string]option.RawDefaultRule{
		"domain":         {Domain: badoption.Listable[string]{"u.listed.example"}},
		"domain_suffix":  {DomainSuffix: badoption.Listable[string]{"listed.example"}},
		"domain_keyword": {DomainKeyword: badoption.Listable[string]{"listed"}},
		"domain_regex":   {DomainRegex: badoption.Listable[string]{`^u\.listed\.example$`}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			rule := routeRuleOf(t, options)
			require.True(t, rule.Match(fakeIPConnection("", "u.listed.example")), "no name shown")
			require.True(t, rule.Match(fakeIPConnection("u.listed.example", "u.listed.example")), "the same name")
			require.True(t, rule.Match(fakeIPConnection("other.example", "u.listed.example")), "another name shown")
			require.True(t, rule.Match(fakeIPConnection("other.example", "U.Listed.Example")), "asked in capitals")
			require.True(t, rule.Match(fakeIPConnection("u.listed.example", "other.example")), "the shown name is in the rule")
			require.False(t, rule.Match(fakeIPConnection("other.example", "another.example")), "neither name is in the rule")

			// a SOCKS client that names its destination: no FakeIP address was given
			named := fakeIPConnection("other.example", "u.listed.example")
			named.FakeIP = false
			require.False(t, rule.Match(named))
			// a rule has sent the connection to another name (override_address), or to another port only
			overridden := fakeIPConnection("other.example", "u.listed.example")
			overridden.RouteOriginalDestination = M.Socksaddr{Fqdn: "another.example", Port: 443}
			require.False(t, rule.Match(overridden))
			overridden.RouteOriginalDestination = M.Socksaddr{Fqdn: "u.listed.example", Port: 80}
			require.True(t, rule.Match(overridden))
			// a DNS query made for the connection: the DNS router clears the destination
			query := fakeIPConnection("proxy.example", "")
			query.Destination = M.Socksaddr{}
			require.False(t, rule.Match(query))
		})
	}
}

// The asked name counts wherever the shown one does: in the names of a rule set, in a rule
// that is inverted, and in the parts of a logical rule.
func TestNameOfAFakeIPAddressInOtherRules(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	headless, err := NewHeadlessRule(ctx, option.HeadlessRule{
		Type:           C.RuleTypeDefault,
		DefaultOptions: option.DefaultHeadlessRule{DomainSuffix: badoption.Listable[string]{"listed.example"}},
	})
	require.NoError(t, err)
	require.True(t, headless.Match(fakeIPConnection("other.example", "u.listed.example")))

	// "everything but": a name of the exception, asked or shown, keeps the connection out
	inverted := routeRuleOf(t, option.RawDefaultRule{DomainSuffix: badoption.Listable[string]{"listed.example"}, Invert: true})
	require.False(t, inverted.Match(fakeIPConnection("other.example", "u.listed.example")))
	require.False(t, inverted.Match(fakeIPConnection("u.listed.example", "other.example")))
	require.True(t, inverted.Match(fakeIPConnection("other.example", "another.example")))

	names := func(invert bool, suffix string) option.Rule {
		return option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{RawDefaultRule: option.RawDefaultRule{DomainSuffix: badoption.Listable[string]{suffix}, Invert: invert}}}
	}
	logical, err := NewRule(ctx, log.NewNOPFactory().NewLogger("router"), option.Rule{
		Type: C.RuleTypeLogical,
		LogicalOptions: option.LogicalRule{
			RawLogicalRule: option.RawLogicalRule{Mode: C.LogicalTypeAnd, Rules: []option.Rule{names(false, "listed.example"), names(true, "not.listed.example")}},
			RuleAction:     option.RuleAction{Action: C.RuleActionTypeRoute, RouteOptions: option.RouteActionOptions{Outbound: "proxy"}},
		},
	}, true)
	require.NoError(t, err)
	require.True(t, logical.Match(fakeIPConnection("other.example", "u.listed.example")))
	require.False(t, logical.Match(fakeIPConnection("other.example", "u.not.listed.example")))
	require.False(t, logical.Match(fakeIPConnection("u.not.listed.example", "u.listed.example")))
	require.False(t, logical.Match(fakeIPConnection("u.listed.example", "u.not.listed.example")), "asked for a name of the exception")
}
