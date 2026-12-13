//go:build !linux || !podkop_slim || podkop_full

package route

// errNeighborResolverNotIncluded is set where the build left the neighbor resolver out
// (podkop-engine, neighbor_podkop_slim.go).
var errNeighborResolverNotIncluded error
