//go:build linux && podkop_slim && !podkop_full

package route

import (
	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

// podkop_slim without podkop_full (podkop-engine) leaves out the neighbor resolver of Linux: the
// neighbor table over rtnetlink and the watch of the DHCP lease files. A configuration that needs
// it (route.find_neighbor, source_mac_address or source_hostname in a rule or a DNS rule, or the
// neighbor_domain of a local DNS server) is refused when the router is created, so that it fails
// at check and at start instead of a rule that never matches.
var errNeighborResolverNotIncluded = E.New("neighbor resolver (find_neighbor, source_mac_address, source_hostname, neighbor_domain) is not included in this build (podkop_slim), install podkop-engine-full or rebuild with -tags podkop_full")

func newNeighborResolver(_ logger.ContextLogger, _ []string) (adapter.NeighborResolver, error) {
	return nil, errNeighborResolverNotIncluded
}
