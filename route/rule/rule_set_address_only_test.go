package rule_test

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// A rule-set of addresses only in a DNS rule that is matched before the response
// (podkop-engine, dns/address_only_rule_set.go): it can match no query there, and
// sing-box 1.14 refused it. As a remote set it was downloaded, refused, and downloaded
// again every few seconds for ever; with its content known at the start (an inline or a
// local set, a remote one from the cache file) the box did not start. It is taken now,
// matches nothing, and the log tells it once.

const addressOnlyList = `{"version":3,"rules":[{"ip_cidr":["10.0.0.0/8"]}]}`

// podkop's rules: a query_type rule pins the non-legacy mode, and the lists go to a
// server by a rule without match_response.
const addressOnlyDNSRules = `{"action": "reject", "query_type": "HTTPS"}, {"rule_set": ["list"], "action": "route", "server": "dns-x"}`

func TestAddressOnlyRemoteRuleSetIsTaken(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(addressOnlyList))
	}))
	t.Cleanup(server.Close)
	logs := &memLog{}
	instance := startBox(t, startEmptyConfig(server.URL, addressOnlyDNSRules), logs)
	ruleSet, loaded := instance.Router().RuleSet("list")
	require.True(t, loaded)
	metadata := ruleSet.Metadata()
	require.True(t, metadata.ContainsIPCIDRRule && !metadata.ContainsNonIPCIDRRule, "the content of the set is in use")
	require.Equal(t, int32(1), requests.Load(), logs.dump())
	require.Equal(t, 0, logs.count("Legacy Address Filter Fields"), logs.dump())
	require.Equal(t, 1, logs.count("rule-set list holds addresses only"), logs.dump())
}

func TestAddressOnlyInlineRuleSetStarts(t *testing.T) {
	logs := &memLog{}
	startBox(t, `{
  "log": {"level": "debug"},
  "dns": {
    "servers": [{"type": "udp", "tag": "dns-x", "server": "127.0.0.1", "server_port": 1}],
    "rules": [`+addressOnlyDNSRules+`]
  },
  "route": {
    "rule_set": [{"type": "inline", "tag": "list", "rules": [{"ip_cidr": ["10.0.0.0/8"]}]}],
    "rules": [{"rule_set": ["list"], "outbound": "direct"}],
    "final": "direct"
  },
  "outbounds": [{"type": "direct", "tag": "direct"}]
}`, logs)
	require.Equal(t, 1, logs.count("rule-set list holds addresses only"), logs.dump())
}
