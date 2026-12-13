//go:build podkop_slim && !podkop_full

package hysteria2

import (
	"github.com/sagernet/sing-quic/hysteria2/realm"
	E "github.com/sagernet/sing/common/exceptions"
)

// podkop_slim without podkop_full (podkop-engine) leaves out the port mapping of a realm: in
// sing-quic's realm it is a stub with the same tags (portmap_stub.go), so that github.com/libp2p/go-nat
// with goupnp, go-nat-pmp, go-ssdp and go-netroute stays out of the build. The realm itself works.
// An outbound whose realm turns port_mapping on is refused when it is created, not when the
// mapping is tried.
var errRealmPortMappingNotIncluded = E.New("hysteria2 realm port_mapping is not included in this build (podkop_slim), install podkop-engine-full or rebuild with -tags podkop_full")

// sing-quic is built with its stub of the port mapping in this build
var _ = realm.ErrPortMappingNotIncluded
