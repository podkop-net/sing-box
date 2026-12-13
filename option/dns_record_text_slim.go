//go:build podkop_slim && !podkop_full

package option

import (
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/miekg/dns"
)

// podkop_slim without podkop_full (podkop-engine) leaves out DNS records written as text
// (predefined answers, response_answer and the like): their parser is the zone file parser of
// github.com/miekg/dns. A record in the wire format, written as base64, is read as in the other
// builds. podkop writes neither: its predefined answers are an rcode only.
func parseDNSRecord(string) (dns.RR, error) {
	return nil, E.New("DNS record as text is not included in this build (podkop_slim), install podkop-engine-full or rebuild with -tags podkop_full (or write the record as base64 of its wire format)")
}
