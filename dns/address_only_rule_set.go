package dns

import (
	"sync"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	F "github.com/sagernet/sing/common/format"
)

// A rule-set of addresses only in a DNS rule matched before the response (podkop-engine).
//
// Such a set can match no query there: a query has a name, and the addresses come with the
// response. sing-box 1.14 refuses it as a use of the legacy address filter: the
// configuration, for a set whose content is known at the start, and the content itself,
// for a remote set once it is downloaded, which then stays empty and is downloaded again
// for ever. What is in a remote set is not known to the one who wrote the configuration,
// and a list put into the wrong rule should cost that list, not the configuration: the
// set is taken, matches nothing, and a warning tells it, once per set.

// addressOnly tells a set that holds destination addresses and nothing a query could
// match.
func addressOnly(metadata adapter.RuleSetMetadata) bool {
	return metadata.ContainsIPCIDRRule && !metadata.ContainsNonIPCIDRRule
}

type addressOnlyWarnings struct {
	access sync.Mutex
	warned map[string]bool
}

// take tells whether the set has not been warned of yet.
func (w *addressOnlyWarnings) take(tag string) bool {
	w.access.Lock()
	defer w.access.Unlock()
	if w.warned[tag] {
		return false
	}
	if w.warned == nil {
		w.warned = make(map[string]bool)
	}
	w.warned[tag] = true
	return true
}

func addressOnlyWarning(tag string) string {
	return F.ToString("rule-set ", tag, " holds addresses only: it matches no query in a DNS rule without match_response")
}

// rulesReferToBeforeResponse tells whether a rule matched before the response refers to
// the set.
func rulesReferToBeforeResponse(rules []option.DNSRule, tag string) bool {
	for _, rule := range rules {
		switch rule.Type {
		case "", C.RuleTypeDefault:
			if rule.DefaultOptions.MatchResponse.IsEnabled() {
				continue
			}
			for _, ruleSet := range rule.DefaultOptions.RuleSet {
				if ruleSet == tag {
					return true
				}
			}
		case C.RuleTypeLogical:
			if rulesReferToBeforeResponse(rule.LogicalOptions.Rules, tag) {
				return true
			}
		}
	}
	return false
}

// addressOnlyRuleSets lists the sets of addresses only that rules matched before the
// response refer to.
func addressOnlyRuleSets(router adapter.Router, rules []option.DNSRule, found []string) []string {
	for _, rule := range rules {
		switch rule.Type {
		case "", C.RuleTypeDefault:
			if rule.DefaultOptions.MatchResponse.IsEnabled() {
				continue
			}
			for _, tag := range rule.DefaultOptions.RuleSet {
				metadata, err := lookupDNSRuleSetMetadata(router, tag, nil)
				if err == nil && addressOnly(metadata) {
					found = append(found, tag)
				}
			}
		case C.RuleTypeLogical:
			found = addressOnlyRuleSets(router, rule.LogicalOptions.Rules, found)
		}
	}
	return found
}

// warnAddressOnlyRuleSets tells the sets of addresses only among those the rules refer
// to: when the rules are built.
func (r *Router) warnAddressOnlyRuleSets(router adapter.Router) {
	if router == nil {
		return
	}
	for _, tag := range addressOnlyRuleSets(router, r.rawRules, nil) {
		if r.addressOnly.take(tag) {
			r.logger.Warn(addressOnlyWarning(tag))
		}
	}
}

// warnAddressOnlyUpdate tells a set whose new content is addresses only: when a remote
// set is downloaded.
func (r *Router) warnAddressOnlyUpdate(tag string, metadata adapter.RuleSetMetadata) {
	if addressOnly(metadata) && rulesReferToBeforeResponse(r.rawRules, tag) && r.addressOnly.take(tag) {
		r.logger.Warn(addressOnlyWarning(tag))
	}
}
