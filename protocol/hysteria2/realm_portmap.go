//go:build !podkop_slim || podkop_full

package hysteria2

// errRealmPortMappingNotIncluded is set where the build left the port mapping of a realm out
// (podkop-engine, realm_portmap_slim.go).
var errRealmPortMappingNotIncluded error
