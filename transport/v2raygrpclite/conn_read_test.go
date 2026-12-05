package v2raygrpclite

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand"
	"testing"

	"github.com/sagernet/sing/common/varbin"

	"github.com/stretchr/testify/require"
)

// gunMessage frames data the way a server does.
func gunMessage(data []byte) []byte {
	varLen := varbin.UvarintLen(uint64(len(data)))
	message := make([]byte, 6+varLen, 6+varLen+len(data))
	binary.BigEndian.PutUint32(message[1:5], uint32(1+varLen+len(data)))
	message[5] = 0x0A
	binary.PutUvarint(message[6:], uint64(len(data)))
	return append(message, data...)
}

// pieceReader gives a stream in pieces of the sizes drawn, and records how much room each
// read offered.
type pieceReader struct {
	data   []byte
	random *rand.Rand
	most   int
	rooms  []int
}

func (r *pieceReader) Read(p []byte) (int, error) {
	r.rooms = append(r.rooms, len(p))
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := min(len(p), len(r.data))
	if r.most > 0 {
		n = min(n, 1+r.random.Intn(r.most))
	}
	copy(p, r.data[:n])
	r.data = r.data[n:]
	return n, nil
}

// Whatever the sizes of the messages, of the pieces the stream comes in and of the buffer of
// the reader, the data of the messages comes out whole and in order, with and without the
// wait for data before a read.
func TestGunReadAcrossMessages(t *testing.T) {
	random := rand.New(rand.NewSource(1))
	var stream, data []byte
	for i := 0; i < 60; i++ {
		size := random.Intn(12000)
		switch i % 10 {
		case 3:
			size = 0
		case 5:
			size = random.Intn(20)
		case 7:
			size = 70000
		}
		message := make([]byte, size)
		random.Read(message)
		data = append(data, message...)
		stream = append(stream, gunMessage(message)...)
	}
	for _, most := range []int{1, 3, 17, 1000, 5000, 0} {
		for _, room := range []int{1, 7, 100, 4096, 32768, 65536} {
			for _, wait := range []bool{false, true} {
				conn := newGunConn(&pieceReader{data: stream, random: rand.New(rand.NewSource(int64(most + room))), most: most}, nil, nil)
				var got []byte
				buffer := make([]byte, room)
				for {
					if wait {
						// its error is the read's to tell
						_ = conn.waitData()
					}
					n, err := conn.read(buffer)
					got = append(got, buffer[:n]...)
					if err != nil {
						require.ErrorIs(t, err, io.EOF)
						break
					}
					require.NotZero(t, n, "a read without data and without an error")
				}
				require.True(t, bytes.Equal(data, got), "pieces of %d, a buffer of %d, wait %v: %d bytes of %d", most, room, wait, len(got), len(data))
				require.Nil(t, conn.buffered, "the buffer is given back at the end")
			}
		}
	}
}

// A message of no length, 5 bytes without a field, is passed over wherever it falls, as upstream's
// reader does since sing-box 1.14.10: the data of the messages around it comes out whole.
func TestGunReadPassesEmptyMessages(t *testing.T) {
	empty := []byte{0, 0, 0, 0, 0}
	var stream []byte
	stream = append(stream, empty...)
	stream = append(stream, gunMessage([]byte("first"))...)
	stream = append(stream, empty...)
	stream = append(stream, empty...)
	stream = append(stream, gunMessage([]byte("second"))...)
	stream = append(stream, empty...)
	for _, most := range []int{1, 2, 4, 5, 6, 0} {
		for _, room := range []int{1, 3, 64} {
			conn := newGunConn(&pieceReader{data: stream, random: rand.New(rand.NewSource(int64(most*100 + room))), most: most}, nil, nil)
			var got []byte
			buffer := make([]byte, room)
			for {
				n, err := conn.read(buffer)
				got = append(got, buffer[:n]...)
				if err != nil {
					require.ErrorIs(t, err, io.EOF)
					break
				}
				require.NotZero(t, n, "a read without data and without an error")
			}
			require.Equal(t, "firstsecond", string(got), "pieces of %d, a buffer of %d", most, room)
		}
	}
}

// A read delivers what the stream has across the messages: a buffer of 32 KiB is filled from
// messages of 8 KiB, where a read used to bring 4 KiB. While the connection waits it holds
// room for a header only.
func TestGunReadDeliversWhatTheStreamHas(t *testing.T) {
	var stream []byte
	for i := 0; i < 16; i++ {
		stream = append(stream, gunMessage(make([]byte, 8192))...)
	}
	reader := &pieceReader{data: stream}
	conn := newGunConn(reader, nil, nil)
	require.NoError(t, conn.waitData())
	require.Equal(t, []int{gunHeaderMost}, reader.rooms, "the wait reads into a buffer of a header")
	buffer := make([]byte, 32768)
	n, err := conn.read(buffer)
	require.NoError(t, err)
	require.Equal(t, len(buffer), n)
	// one read of the stream brought the data of four messages but 16 bytes, which the last
	// read put into what was left of the buffer
	require.Equal(t, []int{gunHeaderMost, gunReadBuffer, 16}, reader.rooms)

	// a message longer than the buffer of the reader goes straight into it
	big := &pieceReader{data: gunMessage(make([]byte, 200000))}
	conn = newGunConn(big, nil, nil)
	total := 0
	for {
		n, err = conn.read(buffer)
		total += n
		if err != nil {
			break
		}
	}
	require.Equal(t, 200000, total)
	require.Contains(t, big.rooms, len(buffer), "read into the buffer of the caller")
}

// A stream that ends inside a header or inside a message ends the read with its error after
// what came; a header that is no header is an error.
func TestGunReadEnds(t *testing.T) {
	whole := gunMessage([]byte("first"))
	for _, cut := range []int{1, 5, 6} {
		conn := newGunConn(&pieceReader{data: append(append([]byte{}, whole...), gunMessage([]byte("second"))[:cut]...)}, nil, nil)
		buffer := make([]byte, 64)
		n, err := conn.read(buffer)
		require.NoError(t, err)
		require.Equal(t, "first", string(buffer[:n]))
		_, err = conn.read(buffer)
		require.ErrorIs(t, err, io.EOF, "a header cut after %d bytes", cut)
	}
	// inside the data of a message
	conn := newGunConn(&pieceReader{data: gunMessage(make([]byte, 100))[:50]}, nil, nil)
	buffer := make([]byte, 64)
	n, err := conn.read(buffer)
	if err == nil {
		require.Equal(t, 50-7, n)
		_, err = conn.read(buffer)
	}
	require.ErrorIs(t, err, io.EOF)

	// a length of its own (a message of no length is an empty message, which has no field), and
	// then a length of the field that never ends
	malformed := append([]byte{0, 0, 0, 0, 13, 0x0A}, bytes.Repeat([]byte{0xFF}, 12)...)
	conn = newGunConn(&pieceReader{data: malformed}, nil, nil)
	_, err = conn.read(buffer)
	require.ErrorContains(t, err, "malformed")
}
