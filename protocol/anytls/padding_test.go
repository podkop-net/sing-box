package anytls

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func testFrame(command byte, length int) []byte {
	frame := make([]byte, frameOverhead+length)
	frame[0] = command
	binary.BigEndian.PutUint32(frame[1:], 1)
	binary.BigEndian.PutUint16(frame[5:], uint16(length))
	return frame
}

// The padding is counted wherever the writes cut the frames, and nothing else is.
func TestSessionConnCount(t *testing.T) {
	const commandPSH = 2
	request := make([]byte, requestOverhead+30)
	stream := bytes.Join([][]byte{
		testFrame(4, 60), testFrame(commandPSH, 0), testFrame(commandPSH, 65535), testFrame(commandWaste, 1), testFrame(commandPSH, 500),
		testFrame(commandWaste, 0), testFrame(commandWaste, 65535), testFrame(3, 0), testFrame(commandWaste, 700),
	}, nil)
	for _, size := range []int{1, 2, 6, 7, 8, 13, 500, 1400, 65535, len(stream)} {
		var written bytes.Buffer
		conn := &sessionConn{Conn: &recordConn{writer: &written}}
		_, err := conn.Write(request)
		require.NoError(t, err)
		for left := stream; len(left) > 0; {
			n := min(size, len(left))
			_, err = conn.Write(left[:n])
			require.NoError(t, err)
			left = left[n:]
		}
		require.Equal(t, 30+1+65535+700, conn.padding, "writes of %d bytes", size)
		require.True(t, bytes.Equal(append(bytes.Clone(request), stream...), written.Bytes()))
	}
}

// A session stops at the limit, before the write that goes past it, and data has none.
func TestSessionConnLimit(t *testing.T) {
	var written bytes.Buffer
	conn := &sessionConn{Conn: &recordConn{writer: &written}, requestWritten: true}
	for range 40 {
		_, err := conn.Write(testFrame(2, 65535))
		require.NoError(t, err)
	}
	var (
		count int
		err   error
	)
	for err == nil {
		_, err = conn.Write(testFrame(commandWaste, 65535))
		count++
	}
	require.ErrorContains(t, err, "padding")
	require.Equal(t, paddingLimit/65535+1, count)
	require.Equal(t, (40+paddingLimit/65535)*(frameOverhead+65535), written.Len())
}

type recordConn struct {
	net.Conn
	writer    io.Writer
	deadlines []time.Time
}

func (c *recordConn) Write(p []byte) (int, error) {
	return c.writer.Write(p)
}

func (c *recordConn) SetWriteDeadline(t time.Time) error {
	c.deadlines = append(c.deadlines, t)
	return nil
}

// A write that contains padding ends when the server does not read; one that has a nearer
// deadline of the library keeps it, and one without padding waits as before.
func TestSessionConnStalledServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer server.Close()
		conn := &sessionConn{Conn: client, requestWritten: true}
		defer conn.Close()

		startAt := time.Now()
		_, err := conn.Write(testFrame(commandWaste, 100))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, paddingTimeout, time.Since(startAt))

		startAt = time.Now()
		conn.SetWriteDeadline(startAt.Add(5 * time.Second))
		_, err = conn.Write(testFrame(commandWaste, 100))
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, 5*time.Second, time.Since(startAt))
		conn.SetWriteDeadline(time.Time{})

		startAt = time.Now()
		written := make(chan error, 1)
		go func() {
			_, writeErr := conn.Write(testFrame(2, 100))
			written <- writeErr
		}()
		time.Sleep(time.Hour)
		synctest.Wait()
		require.Empty(t, written)
		_, err = io.ReadFull(server, make([]byte, frameOverhead+100))
		require.NoError(t, err)
		require.NoError(t, <-written)
	})
}
