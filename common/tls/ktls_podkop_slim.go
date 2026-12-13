//go:build podkop_slim && !podkop_full

package tls

import E "github.com/sagernet/sing/common/exceptions"

// podkop_slim without podkop_full (podkop-engine) leaves kernel TLS out (common/ktls takes its
// stub). kernel_tx and kernel_rx are refused when the TLS client or server is made, at check and
// at start, not at each handshake.
var errKernelTLSNotIncluded = E.New("kernel TLS (kernel_tx, kernel_rx) is not included in this build (podkop_slim), install podkop-engine-full or rebuild with -tags podkop_full")
