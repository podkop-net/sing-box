package anytls

import (
	"context"
	"net"
	"time"

	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// The close of a stream while a write of it is stuck (podkop-engine). The end of a stream writes
// a FIN, under the write lock of its session. A write that waits in the connection, because the way
// to the server is dead or the server does not read, holds that lock, and sing-anytls gives a write
// of data no limit: the close would wait until TCP gives the connection up, some 15 minutes on a
// dead way, and without end when the server only does not read. Those who close may not wait so
// long: a URL test group that left a member closes its connections one after another, under the lock
// of its selection when it interrupts them, and so does the guard against a shortage of memory.
//
// streamConn gives the close closeTimeout and then closes the connection of the session, which ends
// the write. Nothing else is lost with it: a session carries one stream at a time. closeTimeout is
// what the library gives the FIN itself once it has the lock (controlFrameWriteTimeout), and what
// sing-anytls 0.0.11 gave the stuck write, whose deadline it set before it took the lock.
const closeTimeout = 5 * time.Second

type streamConn struct {
	N.ExtendedConn
	// the connection of the session that carries the stream
	session net.Conn
}

func (h *Outbound) dialStream(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	stream, err := h.client.DialContext(ctx, destination)
	if err != nil {
		return nil, err
	}
	address, isLinked := stream.LocalAddr().(*linkedAddr)
	if !isLinked {
		return stream, nil
	}
	return &streamConn{ExtendedConn: bufio.NewExtendedConn(stream), session: address.session}, nil
}

func (c *streamConn) Close() error {
	timer := time.AfterFunc(closeTimeout, func() {
		c.session.Close()
	})
	defer timer.Stop()
	return c.ExtendedConn.Close()
}

func (c *streamConn) LocalAddr() net.Addr {
	return c.session.LocalAddr()
}

func (c *streamConn) ReaderReplaceable() bool {
	return true
}

func (c *streamConn) WriterReplaceable() bool {
	return true
}

func (c *streamConn) Upstream() any {
	return c.ExtendedConn
}

// linkedConn is what the library gets as the connection of a session. A stream does not tell its
// session, but it asks the connection of the session for the local address, and that one leads
// back to the connection.
type linkedConn struct {
	net.Conn
}

type linkedAddr struct {
	M.Socksaddr
	session net.Conn
}

func (c *linkedConn) LocalAddr() net.Addr {
	return &linkedAddr{Socksaddr: M.SocksaddrFromNet(c.Conn.LocalAddr()), session: c.Conn}
}
