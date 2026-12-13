//go:build !podkop_slim || podkop_full

package option

import (
	"strings"

	"github.com/miekg/dns"
)

func parseDNSRecord(stringValue string) (dns.RR, error) {
	if len(stringValue) > 0 && stringValue[len(stringValue)-1] != '\n' {
		stringValue += "\n"
	}
	parser := dns.NewZoneParser(strings.NewReader(stringValue), "", "")
	parser.SetDefaultTTL(defaultDNSRecordTTL)
	record, _ := parser.Next()
	return record, parser.Err()
}
