package naive

import (
	"slices"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/byteformats"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

const (
	kiB = 1 << 10
	miB = 1 << 20
)

func memoryBytes(t *testing.T, value string) *byteformats.MemoryBytes {
	var bytes byteformats.MemoryBytes
	require.NoError(t, json.Unmarshal([]byte(`"`+value+`"`), &bytes))
	return &bytes
}

func withAvailableMemory(t *testing.T, available uint64) {
	read := availableMemory
	availableMemory = func() uint64 { return available }
	t.Cleanup(func() { availableMemory = read })
}

// The session's window is half of the memory available, 8 to 64 MiB, or an eighth of it where that is more,
// up to 128 MiB. A stream's is a sixteenth of the session's, 1 to 8 MiB, and seven streams nobody reads (three
// or four where the least of a stream decides) stay below half.
func TestReceiveWindowsByAvailableMemory(t *testing.T) {
	for _, test := range []struct {
		name            string
		available       uint64
		connections     int
		session, stream uint64
		most            int
	}{
		{"nothing left", 1, 1, 8 * miB, miB, 3},
		{"an x86 VM with 128 MB: 17 MB available", 17 * miB, 1, 8*miB + 512*kiB, miB, 4},
		{"an MT7621 with 128 MB: 54 MB", 54 * miB, 1, 27 * miB, 1728 * kiB, 7},
		{"256 MB with files in /tmp: 121 MB", 121 * miB, 1, 60*miB + 512*kiB, 3840 * kiB, 8},
		{"512 MB: 378 MB", 378 * miB, 1, 64 * miB, 4 * miB, 7},
		{"512 MB, two connections", 378 * miB, 2, 64 * miB, 4 * miB, 7},
		{"121 MB, four connections share the half", 121 * miB, 4, 15*miB + 128*kiB, miB, 7},
		{"1 GB: 880 MB", 880 * miB, 1, 110 * miB, 7040 * kiB, 7},
		{"an x86 VM with 2 GB: 1909 MB", 1909 * miB, 1, 128 * miB, 8 * miB, 7},
		{"2 GB, two connections share the eighth", 1909 * miB, 2, 119*miB + 320*kiB, 7616 * kiB, 8},
		{"2 GB, four connections: 64 MiB each are more", 1909 * miB, 4, 64 * miB, 4 * miB, 7},
	} {
		withAvailableMemory(t, test.available)
		windows := newReceiveWindows(option.NaiveOutboundOptions{}, test.connections, log.NewNOPFactory().Logger())
		require.Equal(t, test.session, windows.session, test.name)
		require.Equal(t, test.stream, windows.stream, test.name)
		require.True(t, windows.bounded, test.name)
		require.Equal(t, test.most, newUnreadStreams(log.NewNOPFactory().Logger(), windows).most, test.name)
	}
	// the memory is not known: the windows of cronet-go, and nothing to watch by
	withAvailableMemory(t, 0)
	windows := newReceiveWindows(option.NaiveOutboundOptions{}, 1, log.NewNOPFactory().Logger())
	require.Zero(t, windows.session)
	require.Zero(t, windows.stream)
	require.Nil(t, newUnreadStreams(log.NewNOPFactory().Logger(), windows))
}

// Over the whole range, with each number of connections: up to 512 MiB available the windows are half of the
// memory, 8 to 64 MiB, and a sixteenth of that; they never get smaller when there is more memory; from there
// they grow to 128 and 8 MiB. A window of the configuration may always be as large as the one made here.
func TestReceiveWindowsOverTheWholeRange(t *testing.T) {
	const beforeTheEighth, theMost = 512 * miB, 1024 * miB
	logger := log.NewNOPFactory().Logger()
	byHand := option.NaiveOutboundOptions{ReceiveWindow: memoryBytes(t, "100 GB")}
	withAvailableMemory(t, 0) // put back at the end
	for connections := uint64(1); connections <= option.NaiveMaxInsecureConcurrency; connections++ {
		sizes := []uint64{1}
		for available := uint64(511 * kiB); available < 5<<30; available += 511 * kiB {
			sizes = append(sizes, available)
		}
		for _, border := range []uint64{16 * miB, 128 * miB, beforeTheEighth, theMost, beforeTheEighth * connections, theMost * connections} {
			sizes = append(sizes, border-64*kiB, border-1, border, border+1, border+64*kiB, border+128*kiB)
		}
		slices.Sort(sizes)
		var last receiveWindows
		for _, available := range sizes {
			availableMemory = func() uint64 { return available }
			windows := newReceiveWindows(option.NaiveOutboundOptions{}, int(connections), logger)
			if windows.session < last.session || windows.stream < last.stream {
				t.Fatalf("%d connections, %d bytes available: %+v is less than %+v", connections, available, windows, last)
			}
			last = windows
			half := min(max(available/2/connections, 8*miB), 64*miB)
			half -= half % (64 * kiB)
			if available <= beforeTheEighth*connections && windows.session != half {
				t.Fatalf("%d connections, %d bytes available: %d, not half of the memory, %d", connections, available, windows.session, half)
			}
			if available >= theMost*connections && windows.session != 128*miB {
				t.Fatalf("%d connections, %d bytes available: %d, not the most", connections, available, windows.session)
			}
			stream := max(windows.session/16, miB)
			stream -= stream % (64 * kiB)
			if windows.stream != stream || !windows.bounded {
				t.Fatalf("%d connections, %d bytes available: %+v, a stream has to have %d", connections, available, windows, stream)
			}
			most := uint64(newUnreadStreams(logger, windows).most)
			if most < 3 || most*windows.stream >= windows.session/2 || (most+1)*windows.stream < windows.session/2 {
				t.Fatalf("%d connections, %d bytes available: %d unread streams are let be with %+v", connections, available, most, windows)
			}
			if most := newReceiveWindows(byHand, int(connections), logger).session; most < windows.session {
				t.Fatalf("%d connections, %d bytes available: %d at most by hand, %d by itself", connections, available, most, windows.session)
			}
		}
		require.EqualValues(t, 128*miB, last.session)
		require.EqualValues(t, 8*miB, last.stream)
	}
}

// A system with nothing left is not one whose memory is not known: it gets the least windows, and the watch.
func TestReceiveWindowsWithNothingLeft(t *testing.T) {
	require.Zero(t, knownMemory(0, false))
	require.EqualValues(t, 17*miB, knownMemory(17*miB, true))
	withAvailableMemory(t, knownMemory(0, true))
	logger := log.NewNOPFactory().Logger()
	windows := newReceiveWindows(option.NaiveOutboundOptions{}, 1, logger)
	require.EqualValues(t, 8*miB, windows.session)
	require.EqualValues(t, miB, windows.stream)
	require.NotNil(t, newUnreadStreams(logger, windows))
	windows = newReceiveWindows(option.NaiveOutboundOptions{ReceiveWindow: memoryBytes(t, "128 MB")}, 1, logger)
	require.EqualValues(t, 8*miB, windows.session)
}

// A window of the configuration is the session's, and a stream has half of it as upstream has it, but a
// little less, so that one unread stream is below half. It is no larger than half of the memory available, or 1 GiB.
func TestReceiveWindowsOfTheConfiguration(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	withAvailableMemory(t, 121*miB)
	windows := newReceiveWindows(option.NaiveOutboundOptions{ReceiveWindow: memoryBytes(t, "16 MB")}, 1, logger)
	require.EqualValues(t, 16*miB, windows.session)
	require.EqualValues(t, 8*miB-256*kiB, windows.stream)
	require.False(t, windows.bounded)
	require.Equal(t, 1, newUnreadStreams(logger, windows).most)

	windows = newReceiveWindows(option.NaiveOutboundOptions{ReceiveWindow: memoryBytes(t, "1 GB")}, 1, logger)
	require.EqualValues(t, 60*miB+512*kiB, windows.session)

	// not above the most of the windows made here only: 100 MB are taken where they are there
	withAvailableMemory(t, 378*miB)
	windows = newReceiveWindows(option.NaiveOutboundOptions{ReceiveWindow: memoryBytes(t, "100 MB")}, 1, logger)
	require.EqualValues(t, 100*miB, windows.session)

	// a window HTTP/2 does not have, on a system with 12 GB available and where the memory is not known
	for _, available := range []uint64{12 << 30, 0} {
		withAvailableMemory(t, available)
		windows = newReceiveWindows(option.NaiveOutboundOptions{ReceiveWindow: memoryBytes(t, "100 GB")}, 1, logger)
		require.EqualValues(t, 1024*miB, windows.session)
		require.EqualValues(t, 496*miB, windows.stream)
	}
}

// Over QUIC the windows an observer can read are Chrome's, whatever the memory is.
func TestReceiveWindowsOverQUIC(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	for _, available := range []uint64{0, 17 * miB, 378 * miB} {
		withAvailableMemory(t, available)
		windows := newReceiveWindows(option.NaiveOutboundOptions{QUIC: true}, 1, logger)
		require.EqualValues(t, 15*miB, windows.session)
		require.EqualValues(t, 6*miB, windows.stream)
		require.False(t, windows.bounded)
		require.Equal(t, 1, newUnreadStreams(logger, windows).most)
	}
	withAvailableMemory(t, 121*miB)
	windows := newReceiveWindows(option.NaiveOutboundOptions{
		QUIC: true, ReceiveWindow: memoryBytes(t, "2 MB"), QUICSessionReceiveWindow: memoryBytes(t, "1 GB"),
	}, 1, logger)
	require.EqualValues(t, 60*miB+512*kiB, windows.session)
	require.EqualValues(t, 2*miB, windows.stream)
}
