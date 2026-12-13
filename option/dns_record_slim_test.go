//go:build podkop_slim && !podkop_full

package option

import (
	"encoding/base64"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// podkop_slim without podkop_full: a record as text is refused, one as base64 of its wire
// format is read.
func TestDNSRecordOptionsTextNotIncluded(t *testing.T) {
	var value DNSRecordOptions
	err := value.UnmarshalJSON([]byte(`"example.com. 600 IN A 192.0.2.1"`))
	require.ErrorContains(t, err, "DNS record as text is not included in this build (podkop_slim), install podkop-engine-full")

	record := &dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 600}, A: []byte{192, 0, 2, 1}}
	buffer := make([]byte, dns.Len(record))
	offset, err := dns.PackRR(record, buffer, 0, nil, false)
	require.NoError(t, err)
	require.NoError(t, value.UnmarshalJSON([]byte(`"`+base64.StdEncoding.EncodeToString(buffer[:offset])+`"`)))
	require.True(t, value.Match(record))
}
