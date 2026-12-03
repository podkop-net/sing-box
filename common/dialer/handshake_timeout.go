package dialer

import (
	"context"
	"net"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// handshakeTimeout bounds every dial of a proxy client (podkop-engine). Up to sing-box 1.14.6 the
// SOCKS and HTTP clients of sing gave the handshake with the proxy C.TCPTimeout; since 1.14.7
// they wait as long as the caller's context, and the context of a routed connection has no
// end: through a proxy that accepts the connection and answers nothing, a connection stayed
// open until its client gave up (lab/r31/follow.py: 15.0 s with 1.14.6, still open after 60 s
// with 1.14.7). The bound covers the connection to the proxy too, which the old one did not.
//
// The clients tie only the handshake to the context: the connection they return outlives it.
type handshakeTimeout struct {
	N.Dialer
	timeout time.Duration
}

// NewHandshakeTimeout is client with every dial ended after timeout.
func NewHandshakeTimeout(client N.Dialer, timeout time.Duration) N.Dialer {
	return &handshakeTimeout{client, timeout}
}

func (d *handshakeTimeout) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	return d.Dialer.DialContext(ctx, network, destination)
}

func (d *handshakeTimeout) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, cancel := context.WithTimeout(ctx, d.timeout)
	defer cancel()
	return d.Dialer.ListenPacket(ctx, destination)
}

func (d *handshakeTimeout) Upstream() any {
	return d.Dialer
}
