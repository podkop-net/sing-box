package v2rayxhttp

import (
	"github.com/sagernet/sing/common/memory"
)

// The receive window of a download (podkop-engine).
//
// A download is a stream of HTTP/2 or HTTP/3, and the server may send as much of it as the
// window of the stream allows before this side has read it. A device that reads slower than
// the server sends, or stops reading (a paused download, a tab in the background, a phone
// on weak Wi-Fi), leaves a full window in memory for as long as the stream stays open. The
// window of golang.org/x/net's HTTP/2 client is 4 MiB a stream, with 1 GiB for the
// connection: on an OpenWrt VM 20 paused downloads through an XHTTP server took the process
// from 34 MB to 119 MB, 4.3 MB each (through a Shadowsocks server: 1.4 MB for the 20;
// lab/runs/2026-12-05-r31-wider, s6f). On a router with 128 MB a dozen of them is all the
// memory there is.
//
// The window is what limits the speed of one download on a long path, a window a round
// trip: with 50, 100 and 200 ms added to the round trip a download through the VM ran at
// 70, 36 and 18 MB/s with 4 MiB, at 37, 19 and 9.7 MB/s with 2 MiB, at 19, 9.8 and 5.0 MB/s
// with 1 MiB and at 9.7, 5.0 and 2.5 MB/s with 512 KiB (s6k there; without the delay
// 165-233 MB/s with any of them).
//
// So the window of a connection is taken, when the connection is opened, by the memory the
// system can still give then (sing's memory.Available: MemAvailable, or a cgroup's limit):
// a 32nd of it, so that 32 downloads left unread at once would take what there was, at
// least 1 MiB and at most the 4 MiB of the library. The routers measured give: 1.7 MiB on an
// MT7621 VM with 128 MB (54 MB available with the engine running), 1 MiB on an x86 VM with
// 128 MB (18 MB available), 4 MiB from some 128 MB available on. 1 MiB is what the
// hand-over measured on an MT7621 with 128 MB to cost no speed there (256 KiB did), and
// such a processor relays 2-3 MB/s through TLS, below what 1 MiB gives on any path above.
// What a download left unread holds beyond that, when the memory runs short, is the memory
// guard's to take back (route/conn_guard.go): such a connection carries nothing, and the
// guard closes the connections idle longest first.
const (
	windowLeast  = 1024 * 1024
	windowMost   = 4 * 1024 * 1024
	windowShare  = 32 // the window is this part of the memory available
	windowRounds = 64 * 1024
)

// systemMemory is what the system can still give, and whether that is known; a variable for the tests.
var systemMemory = func() (available uint64, known bool) {
	return memory.Available(), memory.AvailableAvailable()
}

// knownMemory tells "nothing left" from "not known": memory.Available is 0 for both. The kernel cuts
// MemAvailable off at 0, where it stood for 14 to 176 s on a VM with 128 MB while downloads were paused
// (route/conn_guard_linux.go), and a container that has used up its limit, page cache included, has 0 too.
// A connection opened then has to have the least window, not the library's: it keeps it for its life.
// The outbound of naive has the same rule (protocol/naive/receive_window.go).
func knownMemory(available uint64, known bool) uint64 {
	if known {
		return max(available, 1)
	}
	return available
}

// windowFor is the window for a system that can still give available bytes; 0, the window
// of the library, when that is not known.
func windowFor(available uint64) int {
	if available == 0 {
		return 0
	}
	window := available / windowShare
	window -= window % windowRounds
	return int(min(max(window, windowLeast), windowMost))
}

// streamWindow is the window of a stream of a connection opened now.
func streamWindow() int {
	return windowFor(knownMemory(systemMemory()))
}
