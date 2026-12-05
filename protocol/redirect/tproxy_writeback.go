package redirect

import (
	"container/list"
	"net"
	"net/netip"
	"sync"

	M "github.com/sagernet/sing/common/metadata"
)

// The sockets a tproxy inbound writes UDP back through (podkop-engine).
//
// A UDP session of a tproxy inbound is one per socket of the device (the mapping is
// endpoint-independent unless the options say otherwise), and what comes for the device is
// written back from a transparent socket bound to the address it came from. The writer of a
// session kept one such socket, for the destination the session began with. For a packet
// from any other far end it made a socket, set two options, bound it, wrote and closed it:
// five system calls more for each packet. A device that talks to many far ends from one
// socket (the uTP and the DHT of a BitTorrent client, WebRTC, a game) pays that for every
// packet but those of its first far end. On an OpenWrt VM, a packet echoed through a
// Shadowsocks server from one of eight far ends cost 241-255 µs of the process's CPU, from a
// single far end 198-220 µs (lab/runs/2026-12-05-r31-wider, s6h); with the sockets kept,
// 194-205 µs from either.
//
// The inbound keeps those sockets: at most writeBackMost of them in all, the one written
// through longest ago closed first, and those of a session closed with the session. A
// socket whose write fails is not kept. Nothing comes in through these sockets: they are
// not connected, and the TPROXY rule delivers to the listener of the inbound.

// writeBackMost is how many of those sockets an inbound keeps: the connections BitTorrent
// clients hold in all by default (qBittorrent 500, Transmission 200), so every peer of a
// client can have one. Each is a file descriptor.
const writeBackMost = 512

type writeBackKey struct {
	writer *tproxyPacketWriter
	farEnd netip.AddrPort
}

type writeBackSocket struct {
	key     writeBackKey
	conn    *net.UDPConn
	element *list.Element // nil once out of the cache
	writes  int           // in flight
}

type writeBackCache struct {
	access  sync.Mutex
	sockets map[writeBackKey]*writeBackSocket
	order   list.List // the front was written through last
	most    int
	// listen makes the socket of a far end (tproxyPacketWriter.listenPacket)
	listen func(writer *tproxyPacketWriter, farEnd M.Socksaddr) (*net.UDPConn, error)
}

func newWriteBackCache(most int) *writeBackCache {
	return &writeBackCache{
		sockets: make(map[writeBackKey]*writeBackSocket),
		most:    most,
		listen: func(writer *tproxyPacketWriter, farEnd M.Socksaddr) (*net.UDPConn, error) {
			return writer.listenPacket(farEnd)
		},
	}
}

// take gives the socket of the writer for a far end, a new one when none is kept; release
// follows the write.
func (c *writeBackCache) take(writer *tproxyPacketWriter, farEnd M.Socksaddr) (*writeBackSocket, error) {
	key := writeBackKey{writer, farEnd.AddrPort()}
	c.access.Lock()
	if socket := c.sockets[key]; socket != nil {
		c.order.MoveToFront(socket.element)
		socket.writes++
		c.access.Unlock()
		return socket, nil
	}
	c.access.Unlock()
	// the system calls are made outside the lock
	conn, err := c.listen(writer, farEnd)
	if err != nil {
		return nil, err
	}
	socket := &writeBackSocket{key: key, conn: conn, writes: 1}
	// a far end without an address is not kept
	if !key.farEnd.IsValid() {
		return socket, nil
	}
	var closing []*net.UDPConn
	c.access.Lock()
	// neither is anything for a session that has ended. Asked under the lock: the session
	// is marked closed before its sockets are dropped, so one put in here before the drop is
	// dropped, and after it the mark is seen
	if writer.isClosed() {
		c.access.Unlock()
		return socket, nil
	}
	if kept := c.sockets[key]; kept != nil {
		// another packet of the far end made its socket meanwhile
		c.order.MoveToFront(kept.element)
		kept.writes++
		c.access.Unlock()
		conn.Close()
		return kept, nil
	}
	socket.element = c.order.PushFront(socket)
	c.sockets[key] = socket
	for c.order.Len() > c.most {
		if conn := c.forget(c.order.Back().Value.(*writeBackSocket)); conn != nil {
			closing = append(closing, conn)
		}
	}
	c.access.Unlock()
	for _, conn := range closing {
		conn.Close()
	}
	return socket, nil
}

// forget takes a socket out of the cache and returns its connection when nothing writes
// through it: the caller closes it, outside the lock. A socket in use is closed by the
// release of its last write.
func (c *writeBackCache) forget(socket *writeBackSocket) *net.UDPConn {
	if socket.element == nil {
		return nil
	}
	c.order.Remove(socket.element)
	socket.element = nil
	delete(c.sockets, socket.key)
	if socket.writes > 0 {
		return nil
	}
	return socket.conn
}

// release ends a write through a socket; failed says the write failed, and the socket is
// not kept.
func (c *writeBackCache) release(socket *writeBackSocket, failed bool) {
	c.access.Lock()
	socket.writes--
	if failed {
		c.forget(socket)
	}
	closeNow := socket.element == nil && socket.writes == 0
	c.access.Unlock()
	if closeNow {
		socket.conn.Close()
	}
}

// drop closes the sockets of a session that has ended.
func (c *writeBackCache) drop(writer *tproxyPacketWriter) {
	var closing []*net.UDPConn
	c.access.Lock()
	for element := c.order.Front(); element != nil; {
		next := element.Next()
		if socket := element.Value.(*writeBackSocket); socket.key.writer == writer {
			if conn := c.forget(socket); conn != nil {
				closing = append(closing, conn)
			}
		}
		element = next
	}
	c.access.Unlock()
	for _, conn := range closing {
		conn.Close()
	}
}

// kept is how many sockets the cache holds.
func (c *writeBackCache) kept() int {
	c.access.Lock()
	defer c.access.Unlock()
	return c.order.Len()
}
