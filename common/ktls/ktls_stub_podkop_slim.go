//go:build linux && go1.25 && badlinkname && podkop_slim && !podkop_full

package ktls

import (
	"context"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	aTLS "github.com/sagernet/sing/common/tls"
)

// podkop_slim without podkop_full (podkop-engine) leaves kernel TLS out. common/tls refuses
// kernel_tx and kernel_rx when the TLS client or server is made, so this is not reached.
func NewConn(ctx context.Context, logger logger.ContextLogger, conn aTLS.Conn, txOffload, rxOffload bool) (aTLS.Conn, error) {
	return nil, E.New("kernel TLS is not included in this build (podkop_slim), install podkop-engine-full or rebuild with -tags podkop_full")
}
