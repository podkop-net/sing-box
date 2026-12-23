package rule

import (
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
)

// askedDomain is the name the FakeIP address of a connection was given for, when the client
// shows another one in its first bytes: a TLS client with a server name of its own, an HTTP
// proxy that is reached by its name, a name with a dot at the end. The items of a rule that
// match names try it after the shown one: the address was given because of this name, and it
// is what the direct outbound would resolve and dial.
//
// It is empty for a connection to any other address, for a DNS query made on behalf of a
// FakeIP connection (its metadata has no destination), and for a connection a rule has given
// another destination.
func askedDomain(metadata *adapter.InboundContext) string {
	if !metadata.FakeIP {
		return ""
	}
	return fakeIPDomain(metadata.Domain, metadata.Destination, metadata.RouteOriginalDestination)
}

func fakeIPDomain(shown string, destination M.Socksaddr, original M.Socksaddr) string {
	if shown == "" || shown == destination.Fqdn {
		return ""
	}
	if original.IsValid() && original.Fqdn != destination.Fqdn {
		return ""
	}
	return destination.Fqdn
}
