//go:build !podkop_slim || podkop_full

package tls

// errKernelTLSNotIncluded is set where the build left kernel TLS out (podkop-engine,
// ktls_podkop_slim.go).
var errKernelTLSNotIncluded error
