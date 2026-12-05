package v2raygrpclite

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/common/readwait"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/baderror"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/varbin"
)

// kanged from: https://github.com/Qv2ray/gun-lite

var _ net.Conn = (*GunConn)(nil)

type GunConn struct {
	rawReader io.Reader
	// what was read of the stream and is not delivered yet, and the error the stream ended
	// with (podkop-engine, see read)
	buffered      *buf.Buffer
	readErr       error
	writer        io.Writer
	flusher       http.Flusher
	create        chan struct{}
	err           error
	cancel        context.CancelFunc
	readRemaining uint64
	onClose       func()
	access        sync.Mutex
	closed        bool
}

func newGunConn(reader io.Reader, writer io.Writer, flusher http.Flusher) *GunConn {
	return &GunConn{
		rawReader: reader,
		writer:    writer,
		flusher:   flusher,
	}
}

func newLateGunConn(writer io.Writer, cancel context.CancelFunc) *GunConn {
	return &GunConn{
		create: make(chan struct{}),
		writer: writer,
		cancel: cancel,
	}
}

func (c *GunConn) setup(reader io.Reader, err error) {
	c.access.Lock()
	closed := c.closed
	if closed {
		c.err = net.ErrClosed
	} else {
		if reader != nil {
			c.rawReader = reader
		}
		c.err = err
		if err != nil && c.cancel != nil {
			// the client has closed the request-body pipe with the error; cancel the request
			// too, so that the transport lets its goroutine go
			c.cancel()
		}
	}
	close(c.create)
	c.access.Unlock()
	if closed {
		common.Close(reader)
	}
}

func (c *GunConn) Read(b []byte) (n int, err error) {
	n, err = c.read(b)
	return n, baderror.WrapH2(err)
}

// The messages of a stream are read through a buffer of this side (podkop-engine).
//
// A read used to deliver one message, in two steps: what a 4 KiB buffer had taken of it
// with its header, then the rest. An Xray server sends messages of 8 KiB, so a download
// went to the device in pieces of 4 KiB, a write for each: 8.9-10.3 s of CPU a GB on an
// OpenWrt VM, where XHTTP on the same HTTP/2 client took 6.0-6.8 s (lab/runs/
// 2026-12-05-r31-wider, m4).
//
// Now a read delivers what the stream has, across the messages, as much as its buffer takes:
// 3.0-3.2 s a GB there. What is read ahead is kept in a buffer of the pool that is given
// back as soon as it is empty: 32 KiB while a download runs, and the few bytes of a header
// while the connection waits (waitData), where the buffer of before stayed, 4 KiB, with
// every connection.
const (
	// gunHeaderMost is the longest header of a message: the 5 bytes of gRPC, the tag of the
	// field and its length
	gunHeaderMost = 5 + 1 + binary.MaxVarintLen64
	gunReadBuffer = buf.BufferSize
)

// gunHeader reads the header a message begins with: the length of its data and of the header
// itself; whole is false while the header is not all there. A message of no length has no
// field either: its 5 bytes are the whole of it (upstream's fix ce80d4615, sing-box 1.14.10).
func gunHeader(b []byte) (dataLen uint64, headerLen int, whole bool, err error) {
	if len(b) >= 5 && binary.BigEndian.Uint32(b[1:5]) == 0 {
		return 0, 5, true, nil
	}
	if len(b) < 7 {
		return 0, 0, false, nil
	}
	dataLen, n := binary.Uvarint(b[6:])
	switch {
	case n > 0:
		return dataLen, 6 + n, true, nil
	case n < 0 || len(b) >= gunHeaderMost:
		return 0, 0, false, E.New("gun: malformed message header")
	default:
		return 0, 0, false, nil
	}
}

// fill reads the stream once into the buffer of what was read ahead, a new one of size when
// there is none. It returns an error only when nothing came with it; an error that came with
// bytes is kept for the read after them.
func (c *GunConn) fill(size int) error {
	if c.readErr != nil {
		return c.readErr
	}
	switch {
	case c.buffered == nil:
		c.buffered = buf.NewSize(size)
	case c.buffered.FreeLen() == 0:
		// the start of a header at the very end of the buffer: it moves to a new one
		rest := buf.NewSize(max(size, c.buffered.Len()+gunHeaderMost))
		common.Must1(rest.Write(c.buffered.Bytes()))
		c.buffered.Release()
		c.buffered = rest
	}
	n, err := c.buffered.ReadOnceFrom(c.rawReader)
	if err != nil {
		c.readErr = err
	}
	if n == 0 {
		c.release()
		return err
	}
	return nil
}

// release gives the buffer back when all of it was delivered.
func (c *GunConn) release() {
	if c.buffered != nil && c.buffered.IsEmpty() {
		c.buffered.Release()
		c.buffered = nil
	}
}

func (c *GunConn) read(b []byte) (n int, err error) {
	if c.create != nil {
		<-c.create
		if c.err != nil {
			return 0, c.err
		}
	}
	for n < len(b) {
		if c.readRemaining == 0 {
			// the header of the next message
			var header []byte
			if c.buffered != nil {
				header = c.buffered.Bytes()
			}
			dataLen, headerLen, whole, headerErr := gunHeader(header)
			if headerErr != nil {
				return n, headerErr
			}
			if !whole {
				// what is in hand is delivered before a message that has not come yet
				if n > 0 {
					return n, nil
				}
				err = c.fill(gunHeaderMost)
				if err != nil {
					return 0, err
				}
				continue
			}
			c.buffered.Advance(headerLen)
			c.release()
			c.readRemaining = dataLen
			continue
		}
		if c.buffered != nil {
			taken := copy(b[n:], c.buffered.To(int(min(uint64(c.buffered.Len()), c.readRemaining))))
			c.buffered.Advance(taken)
			c.release()
			n += taken
			c.readRemaining -= uint64(taken)
			continue
		}
		// Inside a message, nothing read ahead: its next bytes are on their way, the server
		// wrote the message whole. One that fills the buffer of the caller goes straight
		// into it; a shorter one is read with what follows it.
		if room := b[n:]; c.readRemaining >= uint64(len(room)) {
			if c.readErr != nil {
				return n, c.readErr
			}
			var read int
			read, err = c.rawReader.Read(room)
			if err != nil {
				c.readErr = err
			}
			n += read
			c.readRemaining -= uint64(read)
			return n, err
		}
		err = c.fill(gunReadBuffer)
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// CreateReadWaiter lets the copy loop wait for the next bytes of the stream before it takes
// a buffer (podkop-engine, see common/readwait).
func (c *GunConn) CreateReadWaiter() (N.ReadWaiter, bool) {
	return readwait.NewPeekWaiter(c, c.waitData), true
}

// waitData waits for the header of the next message, in a buffer of its size: inside a
// message, or with a header read ahead, the read has something to go on with.
func (c *GunConn) waitData() error {
	if c.create != nil {
		<-c.create
		if c.err != nil {
			return c.err
		}
	}
	if c.readRemaining > 0 {
		return nil
	}
	if c.buffered != nil {
		if _, _, whole, _ := gunHeader(c.buffered.Bytes()); whole {
			return nil
		}
	}
	return c.fill(gunHeaderMost)
}

func (c *GunConn) Write(b []byte) (n int, err error) {
	varLen := varbin.UvarintLen(uint64(len(b)))
	buffer := buf.NewSize(6 + varLen + len(b))
	defer buffer.Release()
	header := buffer.Extend(6 + varLen)
	header[0] = 0x00
	binary.BigEndian.PutUint32(header[1:5], uint32(1+varLen+len(b)))
	header[5] = 0x0A
	binary.PutUvarint(header[6:], uint64(len(b)))
	common.Must1(buffer.Write(b))
	_, err = c.writer.Write(buffer.Bytes())
	if err != nil {
		return 0, baderror.WrapH2(err)
	}
	if c.flusher != nil {
		c.flusher.Flush()
	}
	return len(b), nil
}

func (c *GunConn) WriteBuffer(buffer *buf.Buffer) error {
	defer buffer.Release()
	dataLen := buffer.Len()
	varLen := varbin.UvarintLen(uint64(dataLen))
	header := buffer.ExtendHeader(6 + varLen)
	header[0] = 0x00
	binary.BigEndian.PutUint32(header[1:5], uint32(1+varLen+dataLen))
	header[5] = 0x0A
	binary.PutUvarint(header[6:], uint64(dataLen))
	err := common.Error(c.writer.Write(buffer.Bytes()))
	if err != nil {
		return baderror.WrapH2(err)
	}
	if c.flusher != nil {
		c.flusher.Flush()
	}
	return nil
}

func (c *GunConn) FrontHeadroom() int {
	return 6 + binary.MaxVarintLen64
}

func (c *GunConn) Close() error {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return net.ErrClosed
	}
	c.closed = true
	reader := c.rawReader
	c.access.Unlock()
	err := common.Close(reader, c.writer)
	if c.cancel != nil {
		c.cancel()
	}
	if c.onClose != nil {
		c.onClose()
	}
	return err
}

func (c *GunConn) LocalAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *GunConn) RemoteAddr() net.Addr {
	return M.Socksaddr{}
}

func (c *GunConn) SetDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *GunConn) SetReadDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *GunConn) SetWriteDeadline(t time.Time) error {
	return os.ErrInvalid
}

func (c *GunConn) NeedAdditionalReadDeadline() bool {
	return true
}
