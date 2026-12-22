package naive

import (
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/byteformats"
	"github.com/sagernet/sing/common/memory"
)

// The receive windows of a naive outbound (podkop-engine).
//
// All downloads through a server share one HTTP/2 connection (a session). The server sends what the
// windows allow, one of each stream and one of the session, and what a device has not taken yet
// stays in Chromium's memory. Chromium's windows for NaiveProxy are 128 MiB for the session and 64 MiB
// for a stream, on a router as on a computer: on an OpenWrt VM with 256 MB two slow downloads took the
// process from 7 to 152 MB and stopped the router (lab/runs/2026-12-22-full-review, P2-1).
//
// Chromium gives credit back late: once more than half of a window has been read, or on a read 5 s
// after the last time (SpdySession::IncreaseRecvWindowSize; measured frame by frame,
// lab/runs/2026-12-22-r35-build/naive.md). So streams nobody reads block all others once they hold half
// of the session's window: what is left can be used up without the update ever being due. With a
// stream of half the session, as the library has it, one is enough. Here a stream gets a sixteenth, so
// that seven unread ones leave the session open; unread_streams.go sees to the eighth.
//
// The session gets half of the memory the system can still give when the outbound is made, 8 MiB at
// least and 64 MiB at most: the other half is for the rest of the router, and for the memory the
// kernel holds towards the devices. From 512 MiB available on an eighth of the memory is more than
// those 64 MiB, and then the session gets the eighth, 128 MiB at most, the library's own window. A
// stream gets 1 MiB at least, as in the transport xhttp (transport/v2rayxhttp/window.go: 256 KiB cost
// speed on an MT7621, 1 MiB did not), and by its share 8 MiB at most.
//
// A stream brings half of its window a round trip, 42 MB/s with 4 MiB and 50 ms. The kernel's receive
// window, which all streams share, is smaller than that half on the router measured, 1.35 MB on an MT6000
// (lab/runs/2026-12-19-t3, 7.4), and on OpenWrt with 256 and 512 MB of memory. With 2 GB the kernel gives
// 2.0 to 2.9 MB, and there one download took 4 MiB for the limit: 38 MB/s at 50 ms instead of 50 with the
// library's windows (lab/runs/2026-12-22-r35-build/naive-review.md). Hence the eighth.
const (
	sessionWindowShare = 2 // the session's window is this part of the memory available,
	sessionWindowLeast = 8 << 20
	sessionWindowMost  = 64 << 20  // no more than this,
	ampleWindowShare   = 8         // or this part of it, where that is more,
	ampleWindowMost    = 128 << 20 // and no more than this
	streamWindowShare  = 16        // a stream's window is this part of the session's
	streamWindowLeast  = 1 << 20
	windowRounds       = 64 << 10
	// windowMost: a window of HTTP/2 is below 2 GiB, and Chromium takes neither of two windows when one
	// is not (it announced its own, 15 and 6 MiB, for 5.7 and 2.8 GiB)
	windowMost = 1 << 30

	// the windows Chrome announces over QUIC, which cronet-go takes too when it is given none: an
	// observer of the handshake can read them, so they stay whatever the memory is
	quicStreamWindow  = 6 << 20
	quicSessionWindow = 15 << 20
)

// availableMemory is what the system can still give, 0 where that is not known; a variable for the tests.
var availableMemory = func() uint64 {
	return knownMemory(memory.Available(), memory.AvailableAvailable())
}

// knownMemory tells "nothing left" from "not known": memory.Available is 0 for both. The kernel cuts
// MemAvailable off at 0, and a container that has used up its limit, page cache included, has 0 too.
// There the windows have to be the least, not the library's 128 and 64 MiB with nothing watching them.
func knownMemory(available uint64, known bool) uint64 {
	if known {
		return max(available, 1)
	}
	return available
}

type receiveWindows struct {
	session uint64 // 0: the windows of cronet-go, the memory is not known
	stream  uint64
	// bounded tells that a stream has a small part of the session's window, as in the windows made
	// here. Chrome's over QUIC and those of the configuration leave room for a single unread stream.
	bounded   bool
	available uint64 // the memory the windows were made for
}

// newReceiveWindows are the windows of an outbound made now, its connections to the server being
// connections (each has a session of its own).
func newReceiveWindows(options option.NaiveOutboundOptions, connections int, logger log.ContextLogger) receiveWindows {
	available := availableMemory()
	// what one connection may take of the memory
	budget := roundWindow(max(available/sessionWindowShare/uint64(connections), sessionWindowLeast))
	most := uint64(windowMost)
	if available > 0 {
		most = min(most, budget)
	}
	configured := func(name string, value *byteformats.MemoryBytes, byDefault uint64) uint64 {
		window := value.Value()
		if window == 0 {
			return byDefault
		}
		if window > most {
			logger.Warn(name, " is ", byteformats.FormatMemoryBytes(window), ", too large for this system: ", byteformats.FormatMemoryBytes(most), " is used")
			return most
		}
		return window
	}
	if options.QUIC {
		return receiveWindows{
			session:   configured("quic_session_receive_window", options.QUICSessionReceiveWindow, quicSessionWindow),
			stream:    configured("stream_receive_window", options.ReceiveWindow, quicStreamWindow),
			available: available,
		}
	}
	if session := configured("stream_receive_window", options.ReceiveWindow, 0); session > 0 {
		// half of the session's window for a stream, as upstream has it, less a little: a stream of
		// exactly half blocks the others when it is not read, one below half does not
		return receiveWindows{session: session, stream: session/2 - session/64, available: available}
	}
	if available == 0 || C.IsIos {
		return receiveWindows{}
	}
	// both parts grow with the memory, so the larger of them does too
	ample := roundWindow(available / ampleWindowShare / uint64(connections))
	session := max(min(budget, sessionWindowMost), min(ample, ampleWindowMost))
	return receiveWindows{
		session:   session,
		stream:    roundWindow(max(session/streamWindowShare, streamWindowLeast)),
		bounded:   true,
		available: available,
	}
}

func roundWindow(window uint64) uint64 {
	return window - window%windowRounds
}
