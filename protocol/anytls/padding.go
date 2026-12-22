package anytls

import (
	"encoding/binary"
	"net"
	"time"

	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
)

// The padding of a session has a limit (podkop-engine). The padding scheme is the server's to
// choose, and one of 64 KB holds four thousand records of 1 MiB, the largest sing-anytls takes:
// a single request then sends the server 4 GB. Nothing ends such a session when the request is
// given up, since the write of the session outlives the stream that waits for it, so a server
// that is only tested keeps the uplink full, and every further request or test leaves one more
// session with a record of 1 MiB in memory.
//
// sessionConn counts the padding (cmdWaste) of the connection of a session and fails the write
// that goes past paddingLimit, and gives a write that contains padding paddingTimeout, for the
// server that stops to read. The library closes the session at the first error of a write. The
// limit is the largest single record sing-anytls takes from a scheme (maxPaddingSize); the
// default scheme makes 10 KB at most in a session.
const (
	paddingLimit   = 1 << 20
	paddingTimeout = C.TCPTimeout
)

const (
	// the password, its SHA-256, and the length of the padding that follows it
	requestOverhead = 32 + 2
	frameOverhead   = 7
	commandWaste    = 0
)

// sessionConn is written by one goroutine at a time, the holder of the session's write lock.
type sessionConn struct {
	net.Conn
	requestWritten bool
	header         [frameOverhead]byte
	headerLen      int
	// what is left of the data of the frame whose header was the last
	remaining int
	padding   int
	deadline  time.Time
}

func (c *sessionConn) Write(p []byte) (int, error) {
	before := c.padding
	c.count(p)
	if c.padding == before {
		return c.Conn.Write(p)
	}
	if c.padding > paddingLimit {
		return 0, E.New("the padding scheme of the server asks for more than ", paddingLimit, " bytes of padding in a session")
	}
	limit := time.Now().Add(paddingTimeout)
	if !c.deadline.IsZero() && c.deadline.Before(limit) {
		return c.Conn.Write(p)
	}
	c.Conn.SetWriteDeadline(limit)
	defer c.Conn.SetWriteDeadline(c.deadline)
	return c.Conn.Write(p)
}

// count follows the frames through p, which may begin and end anywhere in one.
func (c *sessionConn) count(p []byte) {
	if !c.requestWritten {
		// the request is written at once
		c.requestWritten = true
		c.padding += max(0, len(p)-requestOverhead)
		return
	}
	for len(p) > 0 {
		if c.remaining > 0 {
			n := min(c.remaining, len(p))
			c.remaining -= n
			p = p[n:]
			continue
		}
		n := copy(c.header[c.headerLen:], p)
		c.headerLen += n
		p = p[n:]
		if c.headerLen < frameOverhead {
			return
		}
		c.headerLen = 0
		c.remaining = int(binary.BigEndian.Uint16(c.header[5:]))
		if c.header[0] == commandWaste {
			c.padding += c.remaining
		}
	}
}

// SetWriteDeadline is called under the write lock of the session as well.
func (c *sessionConn) SetWriteDeadline(t time.Time) error {
	c.deadline = t
	return c.Conn.SetWriteDeadline(t)
}
