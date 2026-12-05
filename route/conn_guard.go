package route

import (
	"cmp"
	"context"
	"io"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

// The connections closed when the system runs short of memory (podkop-engine).
//
// Why there is a guard. Nothing limited the connections the box relays, and each of them costs
// memory: in the process (its buffers and goroutines) and in the kernel (two sockets with their
// buffers and an entry of the connection tracking). On an OpenWrt VM with 128 MB, connections
// held open through one server took the memory the system could still give from 17.8 MB to
// 7.8 MB at 937 of them, and at some 1500 the kernel killed the process. That happened with r30
// and r31 alike, and with the smaller buffers of with_low_memory too. Every connection was gone,
// and so was every service the box provides, such as its DNS server, until it was started again
// (lab/runs/2026-12-05-r31-wider, s6e). The process itself had grown by only 4 MB; what ran out
// was the kernel's memory.
//
// What the guard does. Once a second, while it is awake (When the guard sleeps, below), it
// reads the memory the system can still give
// (guardAvailable: MemAvailable, with whether it could be read) and the memory of the TCP and
// UDP sockets against the kernel's own mark of pressure (net.ipv4.tcp_mem, udp_mem). When the
// memory falls below the floor (guardFloor: half of the kernel's reserve, which is 8 MB on
// OpenWrt from 128 MB on) or the sockets reach the mark, an episode of shortage begins. A
// reading of 0 is a real 0: it begins an episode and never ends one. A reading that could not
// be taken (a failed read of /proc/meminfo, or a kernel without MemAvailable) begins none, and
// counts as memory back for the end of one: with the sockets below the mark the episode ends
// there, and the next short reading begins a new one. At the first tick of the episode the
// guard closes an eighth of the connections it holds, or one when it holds fewer than sixteen.
// It takes those that have carried nothing for longest first and passes over those it spares
// (see below). It closes more at later ticks only while the memory is very short or the
// shortage grows (see below). The episode ends when the memory is back above the floor by half
// of it again and the sockets are below seven eighths of the mark. What waits is what goes
// first: a download that nobody reads, whose window of HTTP/2 or QUIC holds memory for as long
// as it stays open, or a socket that an application left open.
//
// When the guard sleeps. Once no connection under the guard has carried a byte, and none has
// come under it, for guardQuiet seconds, while no episode is open, the guard sleeps: it reads
// the memory every guardRest instead of every second, and the first byte a connection carries,
// or the first connection that comes, wakes it at once with a reading (conn_guard_sleep.go). A
// router at rest paid for the reading every second with most of the wakeups of the process:
// on an OpenWrt VM (mipsel, 128 MB, idle, Go 1.26.12) the process used 0.83% of a core and made
// 5379 system calls a minute with the guard reading every second, 0.40% and 577 without the
// guard, and 0.37% and 846 with the guard asleep; with one connection carrying a byte a minute,
// 0.82% against 0.51% (lab/runs/2026-12-13-guard-idle, gi1). A burst that fills the memory
// through connections under the guard wakes it with its first bytes: eight paused downloads
// started at once after a minute at rest on the 128 MB x86 VM took the memory below the floor
// 1-4 s after their start, and the guard read it short 1-2 s after the start, as a guard that
// never slept did (gi3, three rounds each, no process killed). What the guard sees late is
// memory taken by something else (a file written to a tmpfs, another program) while every
// connection under it is quiet: up to guardRest later than a guard that never sleeps, as
// upstream's oom-killer at rest (service/oomkiller/timer.go, 10 s). What it can do then is
// close idle connections, which frees less than the other program takes.
//
// When the guard closes again. After a tick that closed connections, the guard closes more
// only when the memory the system can still give is below half the floor (4 MB on OpenWrt from
// 128 MB on), or has fallen by guardStep (2 MB, above the noise of the reading) or more below
// the most it read since that tick (something takes more). While the reading does neither, the
// guard waits; the episode still ends as above. The fall is the re-arm of sing-box's own OOM
// killer (service/oomkiller, since 1.14.5: after a reset it resets again only when the memory
// falls by its step below the best reading since the reset), for a guard that closes a part of
// the connections at a time. Before it, a shortage that the connections do not cause, such as
// files written to a tmpfs, had every connection idle for guardIdleMin seconds closed at every
// tick for as long as the shortage lasted (lab/runs/2026-12-06-guard/REVIEWS-guardfix.md, the
// second review, F5); now that happens only while the reading is below half the floor.
//
// Why the guard does not wait below half the floor. Near 0 the memory thrashes (see
// guardFloor), and a reading whose best since the closes is below guardStep cannot fall by
// guardStep: the kernel reports an estimate below nothing as 0, and in the bursts on the stand
// MemAvailable stayed at 0 for 14-176 s (lab/runs/2026-12-06-guard/ab/REPORT.md, "The burst").
// A guard that waited there for a fall, or for a rise that showed its closes had helped, let
// the reading sit at 0 kB for 8-21 s in the runs of paused downloads on the 128 MB VM, and
// waited 7 s at 1.2-3 MB with four downloads open. With this mark the reading did not reach 0
// kB in those runs (548 kB at the least), and in a repeat of them with the code as released it
// sat at 0 kB for 6 and 10 s, 3 s of each among the paused downloads and the rest in a burst of
// six; no process was killed in any of them. With 1000, 2000 and 3000 held connections opened
// in steps it stayed above 2.6 MB with no process killed
// (lab/runs/2026-12-06-guard/g2f/REPORT.md, s6o and s6e, V2; lab/runs/2026-12-07-final, s6o and
// s6e-128-fin2, 2.8 MB at the least; for 3000 opened at once see the known limits). What the
// mark costs: when the memory is held by something closing cannot free, such as a file in a
// tmpfs, the reading sits near the mark and the guard closes connections for as long as that
// lasts: on the stand (s6q, a file in /tmp held the reading under the floor for 180 s) 107
// closes, against 36 for a guard that closed again only on a fall and 178 for one that closed
// at every tick, and 8-10 in 10 s while the reading sat under the mark.
//
// Why a closed connection is reset. Before the guard closes a TCP connection, it sets the
// device's socket under the wrappers of the inbound to SO_LINGER 0, so that the close sends a
// reset. The socket is found with common.Cast, as sing's N.CloseOnHandshakeFailure finds it; a
// stream of a sing-mux session does not lead to the socket it shares, and is closed as it is.
// A plain close does not free the socket of a download that the device has stopped reading:
// the kernel keeps it as an orphan in FIN_WAIT1, with its whole send queue, until the probes of
// the zero window give up. Measured in containers with OpenWrt's settings, such an orphan held
// 0.7-0.86 MB with the send buffer of a 128 MB router and up to 4.2 MB with the kernel's cap,
// for 4-6 minutes from the moment its window closed, whether the device was still there or
// gone. With SO_LINGER 0 it was gone at once (lab/runs/2026-12-06-guard/data/REPORT.md,
// question 1). On the 128 MB VM stand, the orphans of the downloads that the guard had closed
// kept an episode open for minutes, and the guard went on closing new connections all that
// time (lab/runs/2026-12-06-guard/stand/REPORT.md, H2). The reset also tells the device at once
// that the connection is over. What the device loses is what its socket had not delivered yet
// (see the known limits). A packet connection keeps no such queue and is closed as before.
//
// Which connections are spared. The inbound end of each connection notes the second of its
// last bytes in either direction by the guard's clock (the second of the guard's last tick),
// and whether it has ever given the device a byte. Two kinds of connection are never closed:
//
//   - A connection that has given the device nothing yet, for its first guardYoung seconds. A
//     new request carries the device's bytes at once and then nothing until the answer comes
//     back through the outbound. On real paths through proxies that took 0.40 s at the median,
//     5.8 s at p99 and 7.0 s at most over 732 fresh requests
//     (lab/runs/2026-12-06-guard/data/REPORT.md, question 2). The age is counted in the guard's
//     seconds from the moment the connection comes under the guard, which is when the dial of
//     the outbound has returned. So at the first tick that may close it, it has been under the
//     guard for more than guardYoung-1 seconds, and the request is older than that by the time
//     the dial took.
//   - A connection that has carried bytes fewer than guardIdleMin seconds of the guard's clock
//     ago. With 2, that is a connection that carried bytes since the previous tick, so a
//     connection the guard closes has been silent for at least the whole second between the
//     previous tick and this one. This spares a stream that is being read or written.
//
// When every connection is spared, none is closed. The guard used to close at least one
// connection at each tick, however recently it had carried bytes. On the stand that closed a
// lone new request, or a stream in the middle of its answer, at every tick of an episode
// (lab/runs/2026-12-06-guard/stand/REPORT.md, H1).
//
// Known limits.
//
//   - A device that reads slowly but steadily shows gaps between the writes that the engine
//     completes, of about the drained part of its socket's send buffer divided by its rate. On
//     the 128 MB VM stand the guard closed readers of 64 KB/s at an idle time of 3-6 s and of
//     32 KB/s at 2-5 s (lab/runs/2026-12-06-guard/ab/REPORT.md). So during a real shortage
//     such a reader can be closed in a gap of guardIdleMin seconds or more.
//   - A connection that holds much memory but carries bytes at every tick is never closed: a
//     device that reads a download over XHTTP on HTTP/3 steadily at 256 KB/s or more, slower
//     than the path, keeps the stream's window of about 6 MB full in the process and its socket
//     full in the kernel, some 7 MB together, and is never idle for guardIdleMin seconds
//     (lab/runs/2026-12-06-guard/REVIEWS-guardfix.md, both reviews, the first finding; derived
//     from the code and measured parts, not run on the stand). The guard does not choose by
//     memory.
//   - A burst of paused downloads over XHTTP on HTTP/3 on a fast path fills the memory faster
//     than a guard that reads once a second and closes a part at a tick: on the stand
//     MemAvailable fell from 13-19 MB to 0 within one second (ab/REPORT.md, "The burst").
//   - Many held connections opened soon after a start. On the 128 MB VM, 3000 connections that
//     read 16 KB each and then stay idle, opened 50 at a time from 15 s after the start, got
//     the process killed by the kernel after 8.5 minutes; the same 3000 opened 5 minutes after
//     the start, after steps of 1000 and 2000 each closed before the next, did not, nor did the
//     steps. The guard began its episode half a minute into the flood and closed some 120
//     connections at a time five times in its first 30 s; then, for the 7 minutes the reading
//     stayed at 0-4 MB and the system thrashed (a shell loop of one second took 2.8 s on
//     average and up to 25 s), no close showed in the system's sockets, which kept rising to
//     about 2500, and the episode never ended. In the steps the guard closed 300, 1658 and 2538
//     connections in its episodes, until 1-52 were left. Why it closed no more in the flood was
//     not found: its lines and the box's were lost from the log's ring, and none of those
//     connections was one it spares (lab/runs/2026-12-07-final, s6e-128-fin and s6e-128-fin2).
//     r30, without the guard, was killed at 1517 and 1588 connections opened in steps.
//   - The reset discards what the device's socket had not delivered yet. For a slow device
//     that is still reading, that can be the end of an answer that the server had completed: a
//     reader taking 4 KB every 2 ms got all 307200 bytes after a plain close and 4096 of them
//     after the reset (REVIEWS-guardfix.md, the first review, finding 2).
//   - The guard does not make the Go runtime give back the memory of the connections it closed:
//     their buffers become garbage in the heap, and the runtime gives them back to the system
//     after its next collection, which on the 128 MB VM stand came 15-54 s after the closes,
//     because the soft memory limit that this engine sets for the runtime (memory_limit.go)
//     keeps the goal of the heap close to the heap (stand/REPORT.md, H3). Of what is given
//     back, MemAvailable shows a part at once; the pages wait on the kernel's per-CPU free
//     lists, which it does not count, up to 13.5 MB on the stand, and come into view over 1-3
//     minutes. So an episode lasts longer than the shortage: in the runs of paused downloads
//     its episodes took 121-183 s in all, against 66-71 s for a guard that forced a collection
//     (debug.FreeOSMemory) after each tick that closed connections. After a burst of paused
//     downloads the reading stayed between 3.2 and 6.5 MB until 55 s after the last of them was
//     closed, and below half the floor at times, so the guard closed three more connections
//     there, two of them test downloads still running (g2f/REPORT.md, s6o, XHTTP/3: 2 of 21
//     test requests of the burst failed). The forced collection was left out: below half the
//     floor it would run at every tick, and its cost on a slow router was not measured (scaled
//     from the stand to MT7621, 0.8-3.3 s of collection under pressure; g2f/REVIEW-guard2.md,
//     F5).
//   - After a tick that closed connections, the guard waits for a fall of guardStep or a
//     reading below half the floor. When the connections idle longest are small, such as
//     keep-alives an application left open, the closes free little, and paused downloads idle
//     for a shorter time stay until the memory falls further: with 40 idle keep-alives and 4
//     paused downloads at a steady 5 MB, the guard closed 5 keep-alives and then waited
//     (g2f/REVIEW-guard2.md, F3; a test, not run on the stand).
//   - The guard reads MemAvailable, the memory of the whole system. In a container with a
//     memory limit it does not see the limit and does not act on the container's shortage at
//     all, only on the system's or the sockets': the container's OOM killer can kill the
//     process while the system has memory to spare. The memory limit that this engine sets for
//     the Go runtime (memory_limit.go) still counts the container's. It does not read the room
//     under the limit as sing's memory.Available does, because that counts the cache of files,
//     which the kernel can drop, as used: in a container with a limit of 64 MB that wrote a 150
//     MB file, that room was 0.1-2.4 MB for 20 s while the process used 0.4 MB, and the guard
//     would have closed connections at every tick (g2f/REVIEW-guard2.md, F4).
//   - A plain HTTP request through the http or mixed inbound is relayed through a pipe in
//     memory, which leads to no socket, so the guard closes it without a reset, and a paused
//     one leaves its orphan (REVIEWS-guardfix.md, the first review, finding 6).
//   - The guard's clock is wall time in seconds. A step of the system's clock, such as the
//     first NTP sync after a boot, moves the idle times and the ages of the connections by the
//     size of the step for a tick: forward, every connection looks idle and old; backward, the
//     connections idle since before the step are spared for its size. The clock also moves
//     with the ticks the guard takes: when a tick is missed under heavy load, the connections
//     that carried bytes, or came under the guard, during the second it missed look a second
//     more idle, or a second older, than they are.

// guardClock is the second of the last tick of the guard (Unix time): the connections
// relayed write it when they carry bytes, which costs a load and, once a second at most, a
// store. Before the guard runs it stays at the start of the process.
var guardClock atomic.Int64

func init() {
	guardClock.Store(time.Now().Unix())
}

const (
	// guardShare: a tick of the guard closes at most this part of the connections it holds, or
	// one when that is less than one
	guardShare = 8
	// guardTick is how often the guard reads the memory
	guardTick = time.Second
	// guardYoung is how long, in seconds of the guard's clock, a connection that has given the
	// device nothing yet is spared: the first byte of fresh requests through proxies came at
	// p99 5.8 s, at most 7.0 s (lab/runs/2026-12-06-guard/data/REPORT.md)
	guardYoung = 10
	// guardIdleMin is how long, in seconds of the guard's clock, a connection must have carried
	// nothing to be closed; 2 is "no bytes since the previous tick". A larger value spares
	// slower readers and keeps the memory of paused downloads longer
	guardIdleMin = 2
	// guardStep is how far the memory the system can still give must fall below the most it
	// read since a tick that closed connections before the guard closes again (above half the
	// floor). It is above the noise of MemAvailable when nothing changes: on the 128 MB VM,
	// over 3147 s of steady state, it moved by 2 MB or more in a second 7 times (where the
	// sampler saw why, the kernel had moved pages between its free lists and the per-CPU
	// lists), and a guard waiting with this step would have been re-armed by the noise once in
	// 73 s (with 1 MB, once in 9 s). Each step of 5 to 20 paused downloads through this engine
	// put the reading 2 MB below its best within 1-2 s, and a flood of new connections lowered
	// it by 0.3-0.9 MB a second, 2 MB within 1-7 s (lab/runs/2026-12-06-guard/ab, the samplers
	// of s6o and s6e)
	guardStep = 2 << 20
)

// guardReading is what the guard reads of the system at a tick.
type guardReading struct {
	// available is the memory the system can still give, which may really be 0;
	// availableKnown tells whether it could be read
	available      uint64
	availableKnown bool
	// socketPages and socketPressure: the pages of TCP and UDP sockets, and the kernel's mark
	// of pressure for them (the second of tcp_mem and of udp_mem, summed); 0 when unknown
	socketPages, socketPressure uint64
}

// short tells a reading below the floor or past the mark; ended, one back above the floor
// by half of it and below seven eighths of the mark. A memory that could not be read counts
// for neither.
func (r guardReading) short(floor uint64) bool {
	return (r.availableKnown && r.available < floor) || (r.socketPressure != 0 && r.socketPages >= r.socketPressure)
}

func (r guardReading) ended(floor uint64) bool {
	return (!r.availableKnown || r.available >= floor+floor/2) && (r.socketPressure == 0 || r.socketPages < r.socketPressure-r.socketPressure/8)
}

// guardedConn is a connection the guard may close: both of its ends, the second its bytes
// last went either way, the second it came under the guard, and whether it has given the
// device a byte yet.
type guardedConn struct {
	inbound, outbound io.Closer
	last              atomic.Int64
	started           int64
	given             atomic.Bool
	// packet: a packet connection, closed without a reset
	packet bool
}

// touch is what the inbound end counts as it takes bytes from the device.
func (c *guardedConn) touch(int64) {
	if guardSleeping.Load() {
		guardWakeUp()
	}
	if now := guardClock.Load(); c.last.Load() != now {
		c.last.Store(now)
		guardActive.Store(now)
	}
}

// give is what the inbound end counts as it gives the device bytes: touch, and the first of
// them noted once.
func (c *guardedConn) give(n int64) {
	c.touch(n)
	if !c.given.Load() {
		c.given.Store(true)
	}
}

// young tells a connection that has given the device nothing yet and came under the guard
// fewer than guardYoung seconds before now.
func (c *guardedConn) young(now int64) bool {
	return now-c.started < guardYoung && !c.given.Load()
}

// close resets the device's side of a TCP connection when its socket can linger, and closes
// both ends; reset tells whether the reset was set.
func (c *guardedConn) close() (reset bool) {
	if !c.packet {
		if socket, canLinger := common.Cast[interface{ SetLinger(sec int) error }](c.inbound); canLinger {
			reset = socket.SetLinger(0) == nil
		}
	}
	common.Close(c.inbound, c.outbound)
	return reset
}

type connGuard struct {
	logger logger.ContextLogger
	access sync.Mutex
	conns  map[*guardedConn]struct{}
	// read reads the system (readGuard of the platform); floor is the memory the guard keeps
	// free, from the memory of the system (guardFloor)
	read  func() guardReading
	floor uint64
	// release closes what read keeps open, when the guard ends; nil when it keeps nothing
	release func()
	// an episode of shortage: when it began, what it closed and how many of those it reset
	shedding   bool
	since      time.Time
	closed     int
	reset      int
	idleLeast  int64
	firstShort guardReading
	// after a tick of the episode that closed connections (judging): the most memory the
	// system could still give since that tick (rearmed)
	judging   bool
	bestSince uint64
}

func newConnGuard(logger logger.ContextLogger) *connGuard {
	return &connGuard{
		logger: logger,
		conns:  make(map[*guardedConn]struct{}),
	}
}

// track puts a relayed connection under the guard: its inbound end counts the bytes either
// way (what the device sends and what it is given), and the guard lets it go when it ends.
func (g *connGuard) track(conn net.Conn, remote io.Closer, onClose N.CloseHandlerFunc) (net.Conn, N.CloseHandlerFunc) {
	record := g.add(conn, remote, false)
	return bufio.NewCounterConn(conn, []N.CountFunc{record.touch}, []N.CountFunc{record.give}),
		N.AppendClose(onClose, func(error) { g.remove(record) })
}

// trackPacket is track for a packet connection.
func (g *connGuard) trackPacket(conn N.PacketConn, remote io.Closer, onClose N.CloseHandlerFunc) (N.PacketConn, N.CloseHandlerFunc) {
	record := g.add(conn, remote, true)
	return bufio.NewCounterPacketConn(conn, []N.CountFunc{record.touch}, []N.CountFunc{record.give}),
		N.AppendClose(onClose, func(error) { g.remove(record) })
}

func (g *connGuard) add(inbound, outbound io.Closer, packet bool) *guardedConn {
	if guardSleeping.Load() {
		guardWakeUp()
	}
	now := guardClock.Load()
	guardActive.Store(now)
	record := &guardedConn{inbound: inbound, outbound: outbound, started: now, packet: packet}
	record.last.Store(now)
	g.access.Lock()
	g.conns[record] = struct{}{}
	g.access.Unlock()
	return record
}

func (g *connGuard) remove(record *guardedConn) {
	g.access.Lock()
	delete(g.conns, record)
	g.access.Unlock()
}

// count is how many connections the guard holds.
func (g *connGuard) count() int {
	g.access.Lock()
	defer g.access.Unlock()
	return len(g.conns)
}

// run reads the system every tick until ctx ends, and sleeps while the connections under the
// guard are quiet (When the guard sleeps); on a platform the guard cannot read it is not
// started (startGuard).
func (g *connGuard) run(ctx context.Context) {
	if g.release != nil {
		defer g.release()
	}
	done := ctx.Done()
	ticker := time.NewTicker(guardTick)
	defer ticker.Stop()
	guardActive.Store(guardClock.Load())
	for {
		select {
		case <-done:
			return
		case now := <-ticker.C:
			guardClock.Store(now.Unix())
			g.tick(now)
			if g.shedding || now.Unix()-guardActive.Load() < guardQuiet {
				continue
			}
			// a wake that came after an earlier sleep had ended is dropped
			select {
			case <-guardWake:
			default:
			}
			guardSleeping.Store(true)
			// a byte that came between the test and the store did not wake it
			if now.Unix()-guardActive.Load() < guardQuiet {
				guardSleeping.Store(false)
				continue
			}
			ticker.Stop()
			if !g.sleep(done) {
				return
			}
			ticker.Reset(guardTick)
			now = time.Now()
			guardClock.Store(now.Unix())
			g.tick(now)
		}
	}
}

// tick is a tick of the guard: it reads the system and checks the reading.
func (g *connGuard) tick(now time.Time) {
	g.check(now, g.read())
}

// check takes a reading: it begins or ends an episode of shortage, and in one closes an
// eighth of the connections idle longest, of those it does not spare, at its first tick and
// then whenever it is re-armed (rearmed).
func (g *connGuard) check(now time.Time, reading guardReading) {
	if !g.shedding {
		if !reading.short(g.floor) {
			return
		}
		g.shedding, g.since, g.closed, g.reset, g.idleLeast, g.firstShort, g.judging = true, now, 0, 0, -1, reading, false
		g.logger.Warn("memory short: ", reading.available>>10, " KiB the system can still give (floor ", g.floor>>10, " KiB), ",
			reading.socketPages, " pages of sockets (pressure at ", reading.socketPressure, "): closing the connections idle longest, of ", g.count())
	} else if reading.ended(g.floor) {
		g.shedding = false
		var idle string
		if g.idleLeast >= 0 {
			idle = F.ToString(", idle ", g.idleLeast, " s and longer")
		}
		g.logger.Warn("memory back: ", reading.available>>10, " KiB the system can still give, ", reading.socketPages,
			" pages of sockets, after ", now.Sub(g.since).Round(time.Second), ": ", g.closed, " connections closed (",
			g.reset, " of them reset)", idle, "; ", g.count(), " left")
		return
	} else if g.judging && !g.rearmed(reading) {
		return
	}
	victims, idle := g.idlest(now.Unix())
	if len(victims) == 0 {
		return
	}
	for _, victim := range victims {
		if victim.close() {
			g.reset++
		}
	}
	g.closed += len(victims)
	if g.idleLeast < 0 || idle < g.idleLeast {
		g.idleLeast = idle
	}
	// the closes of a tick whose memory could not be read cannot be judged: the guard does not
	// wait after them
	g.judging, g.bestSince = reading.availableKnown, reading.available
}

// rearmed tells, after a tick of the episode that closed connections, whether the guard closes
// again at this reading: when the memory the system can still give is below half the floor, or
// has fallen by guardStep below the most it read since that tick. A reading that could not be
// taken tells nothing, and the guard waits.
func (g *connGuard) rearmed(reading guardReading) bool {
	if !reading.availableKnown {
		return false
	}
	available := reading.available
	again := available < g.floor/2 || available+guardStep <= g.bestSince
	g.bestSince = max(g.bestSince, available)
	return again
}

// idlest takes out of the guard an eighth of the connections it holds (or one when that is
// less than one), those that carried bytes longest ago first (of two as idle, the older
// first), passing over those it spares: the ones that carried bytes fewer than guardIdleMin
// seconds ago, and the young ones that have given the device nothing yet. When it spares all,
// it takes none. idle is how long the last of them had been idle, in seconds.
func (g *connGuard) idlest(now int64) ([]*guardedConn, int64) {
	type candidate struct {
		record *guardedConn
		last   int64
	}
	g.access.Lock()
	defer g.access.Unlock()
	var candidates []candidate
	for record := range g.conns {
		// the second of the last bytes read once: the connection may carry more meanwhile
		last := record.last.Load()
		if now-last < guardIdleMin || record.young(now) {
			continue
		}
		candidates = append(candidates, candidate{record, last})
	}
	if len(candidates) == 0 {
		return nil, 0
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		return cmp.Or(cmp.Compare(a.last, b.last), cmp.Compare(a.record.started, b.record.started))
	})
	candidates = candidates[:min(max(len(g.conns)/guardShare, 1), len(candidates))]
	victims := make([]*guardedConn, len(candidates))
	for i, chosen := range candidates {
		victims[i] = chosen.record
		delete(g.conns, chosen.record)
	}
	return victims, now - candidates[len(candidates)-1].last
}
