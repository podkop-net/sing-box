package route

import (
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/bufio"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type closeCounter struct{ closed atomic.Int32 }

func (c *closeCounter) Close() error {
	c.closed.Add(1)
	return nil
}

func newTestGuard() *connGuard {
	g := newConnGuard(log.NewNOPFactory().Logger())
	g.floor = 8 << 20
	return g
}

// readingOf is a reading of the memory the system can still give, with nothing to say of the
// sockets.
func readingOf(available uint64) guardReading {
	return guardReading{available: available, availableKnown: true}
}

// addAt puts a connection that came under the guard at started and last carried bytes at last
// under the guard.
func addAt(g *connGuard, end *closeCounter, started, last int64) *guardedConn {
	guardClock.Store(started)
	record := g.add(end, end, false)
	record.last.Store(last)
	return record
}

// The guard closes an eighth of the connections at a tick, those that carried bytes longest
// ago first; an episode begins below the floor or past the mark of the sockets, and ends back
// above the floor by half of it and below seven eighths of the mark.
func TestGuardClosesTheIdlestFirst(t *testing.T) {
	defer guardClock.Store(guardClock.Load())
	g := newTestGuard()
	ends := make([]*closeCounter, 16)
	records := make([]*guardedConn, 16)
	for i := range ends {
		ends[i] = &closeCounter{}
		guardClock.Store(int64(1000 + i))
		records[i] = g.add(ends[i], ends[i], false)
	}
	// the first two carried bytes last: they are the busiest now
	guardClock.Store(2000)
	records[0].touch(1)
	records[1].touch(1)
	now := time.Unix(2001, 0)

	g.check(now, readingOf(9<<20))
	require.Equal(t, 16, g.count(), "above the floor nothing happens")

	g.check(now, readingOf(7<<20))
	require.Equal(t, 14, g.count(), "an eighth of 16")
	require.EqualValues(t, 2, ends[2].closed.Load(), "the idlest: both of its ends")
	require.EqualValues(t, 2, ends[3].closed.Load())
	require.Zero(t, ends[0].closed.Load())

	// still short, though above the floor: not by half of it again; a rise does not re-arm the
	// guard, a fall of guardStep below the most it read since does
	g.check(now, readingOf(10<<20))
	require.Equal(t, 14, g.count(), "risen since the closes: the guard waits")
	g.check(now, readingOf(8<<20))
	require.Equal(t, 13, g.count(), "fallen by guardStep")
	require.EqualValues(t, 2, ends[4].closed.Load())
	g.check(now, readingOf(12<<20))
	require.Equal(t, 13, g.count(), "the episode ended")
	require.False(t, g.shedding)

	// the sockets past the kernel's mark of pressure, the memory plentiful
	g.check(now, guardReading{available: 64 << 20, availableKnown: true, socketPages: 1600, socketPressure: 1557})
	require.Equal(t, 12, g.count())
	g.check(now, guardReading{available: 64 << 20, availableKnown: true, socketPages: 1400, socketPressure: 1557})
	require.Equal(t, 12, g.count(), "below the mark but not by an eighth: the episode goes on, but the memory did not move")
	require.True(t, g.shedding)
	g.check(now, guardReading{available: 62 << 20, availableKnown: true, socketPages: 1400, socketPressure: 1557})
	require.Equal(t, 11, g.count(), "the memory fell by guardStep")
	g.check(now, guardReading{available: 62 << 20, availableKnown: true, socketPages: 1300, socketPressure: 1557})
	require.Equal(t, 11, g.count())
	require.False(t, g.shedding)
	require.Zero(t, ends[0].closed.Load(), "the busiest are still there")
	require.Zero(t, ends[1].closed.Load())

	// one connection left, neither young nor busy: it is closed too
	single := newTestGuard()
	end := &closeCounter{}
	addAt(single, end, 1990, 1990)
	single.check(now, readingOf(1<<20))
	require.Zero(t, single.count())
	require.EqualValues(t, 2, end.closed.Load())
	// unknown readings never begin an episode
	single.add(end, end, false)
	single.check(now, guardReading{})
	require.Equal(t, 1, single.count())
}

// The share is an eighth of all the connections the guard holds, the spared ones counted; it
// is taken from the others, the idlest first.
func TestGuardPassesOverTheSpared(t *testing.T) {
	defer guardClock.Store(guardClock.Load())
	g := newTestGuard()
	quiet, young, older, newer := &closeCounter{}, &closeCounter{}, &closeCounter{}, &closeCounter{}
	addAt(g, quiet, 1000, 1980).given.Store(true)
	addAt(g, young, 1992, 1992)
	addAt(g, older, 1000, 1993).given.Store(true)
	addAt(g, newer, 1001, 1993).given.Store(true)
	busy := make([]*closeCounter, 12)
	for i := range busy {
		busy[i] = &closeCounter{}
		addAt(g, busy[i], 1000, 1999).given.Store(true)
	}
	g.check(time.Unix(2000, 0), readingOf(1<<20))
	require.Equal(t, 14, g.count(), "an eighth of 16, though only three may be closed")
	require.EqualValues(t, 2, quiet.closed.Load(), "the idlest")
	require.Zero(t, young.closed.Load(), "idler than the next, but young and waiting")
	require.EqualValues(t, 2, older.closed.Load(), "of two as idle, the older")
	require.Zero(t, newer.closed.Load())
	for _, end := range busy {
		require.Zero(t, end.closed.Load())
	}
	require.EqualValues(t, 7, g.idleLeast)
}

// A connection that has given the device nothing yet is spared for its first guardYoung
// seconds, however idle; one that has given the device bytes is not.
func TestGuardSparesTheYoung(t *testing.T) {
	defer guardClock.Store(guardClock.Load())
	g := newTestGuard()
	waiting, answered := &closeCounter{}, &closeCounter{}
	addAt(g, waiting, 1992, 1992)
	addAt(g, answered, 1992, 1992).given.Store(true)
	// readings of 0: the guard is re-armed at every tick, so only the age spares the waiting one
	g.check(time.Unix(2000, 0), readingOf(0))
	require.EqualValues(t, 2, answered.closed.Load(), "idle and given bytes")
	require.Zero(t, waiting.closed.Load(), "idle, but young and nothing given yet")
	for now := int64(2001); now < 1992+guardYoung; now++ {
		g.check(time.Unix(now, 0), readingOf(0))
		require.Equal(t, 1, g.count(), "younger than guardYoung: %d s", now-1992)
	}
	require.True(t, g.shedding)
	g.check(time.Unix(1992+guardYoung, 0), readingOf(0))
	require.Zero(t, g.count(), "guardYoung old: as any other idle connection")
	require.EqualValues(t, 2, waiting.closed.Load())
	require.Equal(t, 2, g.closed)
}

// A connection is closed only when it has carried nothing for guardIdleMin seconds of the
// guard's clock or more, however old it is.
func TestGuardSparesTheBusy(t *testing.T) {
	defer guardClock.Store(guardClock.Load())
	g := newTestGuard()
	recent, quiet := &closeCounter{}, &closeCounter{}
	addAt(g, recent, 1000, 2000-(guardIdleMin-1)).given.Store(true)
	addAt(g, quiet, 1000, 2000-guardIdleMin).given.Store(true)
	// readings of 0: the guard is re-armed at every tick, so only the idle time spares
	g.check(time.Unix(2000, 0), readingOf(0))
	require.Zero(t, recent.closed.Load(), "idle guardIdleMin-1 s")
	require.EqualValues(t, 2, quiet.closed.Load(), "idle guardIdleMin s")
	require.EqualValues(t, guardIdleMin, g.idleLeast)
	g.check(time.Unix(2001, 0), readingOf(0))
	require.EqualValues(t, 2, recent.closed.Load(), "idle guardIdleMin s now")
	require.Zero(t, g.count())
}

// When the guard spares every connection it closes none, not even a lone one, and the
// episode goes on until the memory is back.
func TestGuardClosesNoneWhenAllAreSpared(t *testing.T) {
	defer guardClock.Store(guardClock.Load())
	recorder := &warnRecorder{ContextLogger: log.NewNOPFactory().Logger()}
	g := newConnGuard(recorder)
	g.floor = 8 << 20
	lone := &closeCounter{}
	addAt(g, lone, 1999, 1999)
	g.check(time.Unix(2000, 0), readingOf(1<<20))
	require.Equal(t, 1, g.count(), "a new request waiting for its answer")
	require.True(t, g.shedding)

	ends := make([]*closeCounter, 16)
	records := make([]*guardedConn, 16)
	for i := range ends {
		ends[i] = &closeCounter{}
		records[i] = addAt(g, ends[i], 1000, 2000)
		records[i].given.Store(true)
	}
	for now := int64(2001); now < 1999+guardYoung; now++ {
		guardClock.Store(now)
		for _, record := range records {
			record.give(1)
		}
		g.check(time.Unix(now, 0), readingOf(1<<20))
	}
	require.Equal(t, 17, g.count(), "all of them carry bytes at every tick")
	require.Zero(t, g.closed)
	require.Zero(t, lone.closed.Load())
	g.check(time.Unix(2010, 0), readingOf(12<<20))
	require.False(t, g.shedding)
	require.Len(t, recorder.lines, 2)
	require.True(t, strings.HasSuffix(recorder.lines[1], ": 0 connections closed (0 of them reset); 17 left"), recorder.lines[1])
}

// A reading of 0 that could be taken is a real 0: it begins an episode, never ends one, and
// re-arms the guard at every tick. A reading that could not be taken begins none.
func TestGuardTakesAZeroForReal(t *testing.T) {
	defer guardClock.Store(guardClock.Load())
	g := newTestGuard()
	ends := make([]*closeCounter, 3)
	for i := range ends {
		ends[i] = &closeCounter{}
		addAt(g, ends[i], 1000, int64(1900+i)).given.Store(true)
	}
	g.check(time.Unix(2000, 0), guardReading{})
	require.False(t, g.shedding, "a reading that could not be taken")
	require.Equal(t, 3, g.count())
	for i := range ends {
		g.check(time.Unix(int64(2001+i), 0), readingOf(0))
		require.True(t, g.shedding, "0 never ends an episode")
		require.EqualValues(t, 2, ends[i].closed.Load(), "0 re-arms the guard at every tick: tick %d", i)
	}
	require.Zero(t, g.count())
}

// After a tick that closed connections, the guard closes again only when the memory is below
// half the floor or has fallen by guardStep below the most it read since (something takes
// more); a rise does not re-arm it. While it does neither, as when the shortage is not in the
// connections, the guard waits, and the episode still ends as before.
func TestGuardWaitsWhileClosingDoesNotHelp(t *testing.T) {
	defer guardClock.Store(guardClock.Load())
	recorder := &warnRecorder{ContextLogger: log.NewNOPFactory().Logger()}
	g := newConnGuard(recorder)
	g.floor = 8 << 20
	for i := range 32 {
		addAt(g, &closeCounter{}, 1000, int64(1000+i)).given.Store(true)
	}
	const mb = 1 << 20
	now := int64(2000)
	closes := func(available uint64) int {
		before := g.count()
		g.check(time.Unix(now, 0), readingOf(available))
		now++
		return before - g.count()
	}
	require.Equal(t, 4, closes(6*mb), "the first tick of the episode: an eighth of 32")
	// the noise of a steady state: within guardStep of the most read since the closes
	for _, available := range []uint64{6 * mb, 6*mb + mb/2, 5*mb + mb/2, 8*mb - 1, 6*mb + 1, 6 * mb} {
		require.Zero(t, closes(available), "%d KiB", available>>10)
	}
	require.Equal(t, 3, closes(6*mb-1), "guardStep below the most read since the closes: an eighth of 28")
	require.Zero(t, closes(4*mb), "half the floor is not below it, and less than guardStep below the most read since")
	require.Zero(t, closes(8*mb-1), "a rise does not re-arm the guard")
	require.True(t, g.shedding)
	require.Zero(t, closes(12*mb), "the episode ends as before")
	require.False(t, g.shedding)
	require.Len(t, recorder.lines, 2)
	require.Contains(t, recorder.lines[1], ": 7 connections closed (0 of them reset), idle ")
	require.True(t, strings.HasSuffix(recorder.lines[1], "; 25 left"), recorder.lines[1])
}

// Below half the floor the guard closes at every tick, whatever it read before: there the
// memory thrashes, and a reading that sits low cannot fall by guardStep.
func TestGuardClosesAtEveryTickBelowHalfTheFloor(t *testing.T) {
	defer guardClock.Store(guardClock.Load())
	g := newTestGuard()
	for i := range 32 {
		addAt(g, &closeCounter{}, 1000, int64(1000+i)).given.Store(true)
	}
	const mb = 1 << 20
	now := int64(2000)
	closes := func(available uint64) int {
		before := g.count()
		g.check(time.Unix(now, 0), readingOf(available))
		now++
		return before - g.count()
	}
	require.Equal(t, 4, closes(3*mb), "the first tick of the episode: an eighth of 32")
	require.Equal(t, 3, closes(3*mb+mb/2), "below half the floor though risen since the closes: an eighth of 28")
	require.Equal(t, 3, closes(4*mb-1), "an eighth of 25")
	require.Zero(t, closes(4*mb), "half the floor, and no fall of guardStep")
	require.Equal(t, 2, closes(mb), "an eighth of 22")
	require.Equal(t, 12, g.closed)
}

// idleGuard is a guard with a floor of 8 MB that holds n connections, all of which have given
// the device bytes and been idle since before the ticks of a test.
func idleGuard(recorder logger.ContextLogger, n int) *connGuard {
	g := newConnGuard(recorder)
	g.floor = 8 << 20
	for i := range n {
		addAt(g, &closeCounter{}, 1000, int64(1000+i)).given.Store(true)
	}
	return g
}

// The mark is half of the floor, whatever the floor is (the other tests use 8 MB, where half
// the floor is also 4 MB and twice guardStep).
func TestGuardMarkIsHalfTheFloor(t *testing.T) {
	defer guardClock.Store(guardClock.Load())
	for _, floor := range []uint64{16 << 20, 6 << 20} {
		g := idleGuard(log.NewNOPFactory().Logger(), 32)
		g.floor = floor
		closes := func(now int64, available uint64) int {
			before := g.count()
			g.check(time.Unix(now, 0), readingOf(available))
			return before - g.count()
		}
		require.Equal(t, 4, closes(2000, floor/2-1), "floor %d: the first tick", floor)
		require.Zero(t, closes(2001, floor/2), "floor %d: half the floor, and no fall", floor)
		require.Equal(t, 3, closes(2002, floor/2-1), "floor %d: below half the floor", floor)
	}
}

// With the sockets past their mark and the memory unread, the closes cannot be judged and the
// guard does not wait after them; an unread reading while it judges tells nothing, and it waits.
func TestGuardJudgesOnlyWhatItRead(t *testing.T) {
	defer guardClock.Store(guardClock.Load())
	g := idleGuard(log.NewNOPFactory().Logger(), 32)
	now := int64(2000)
	closes := func(known bool, available uint64) int {
		before := g.count()
		g.check(time.Unix(now, 0), guardReading{available: available, availableKnown: known, socketPages: 1600, socketPressure: 1557})
		now++
		return before - g.count()
	}
	require.Equal(t, 4, closes(false, 0), "the first tick, by the sockets")
	require.Equal(t, 3, closes(false, 0), "the closes before were not judged")
	require.Equal(t, 3, closes(true, 64<<20), "nor these; the guard judges the ones of this tick")
	require.Zero(t, closes(false, 0), "unread while it judges: a wait")
	require.Zero(t, closes(true, 63<<20), "less than guardStep below the best")
	require.Equal(t, 2, closes(true, 62<<20), "guardStep below the best")
}

// A new episode judges nothing of the one before: when its first ticks spare every connection,
// the first tick that finds one closes it, whatever the guard read in the episode before.
func TestGuardBeginsAnEpisodeAfresh(t *testing.T) {
	defer guardClock.Store(guardClock.Load())
	g := idleGuard(log.NewNOPFactory().Logger(), 32)
	closes := func(now int64, available uint64) int {
		before := g.count()
		g.check(time.Unix(now, 0), readingOf(available))
		return before - g.count()
	}
	require.Equal(t, 4, closes(2000, 6<<20), "the first episode")
	require.Zero(t, closes(2001, 13<<20), "back above the floor by half of it")
	require.False(t, g.shedding)
	g.access.Lock()
	for conn := range g.conns {
		conn.last.Store(2002)
	}
	g.access.Unlock()
	require.Zero(t, closes(2002, 7<<20), "the second episode: every connection carried bytes")
	require.True(t, g.shedding)
	require.Zero(t, closes(2003, 7<<20), "every connection carried bytes since the previous tick")
	require.Equal(t, 3, closes(2004, 7<<20), "the first that can close: an eighth of 28, not judged")
}

// A reading that could not be taken counts as memory back for the end of an episode, and the
// next short reading begins a new one, which closes at its first tick.
func TestGuardEndsAnEpisodeAtAnUnreadReading(t *testing.T) {
	defer guardClock.Store(guardClock.Load())
	recorder := &warnRecorder{ContextLogger: log.NewNOPFactory().Logger()}
	g := idleGuard(recorder, 32)
	g.check(time.Unix(2000, 0), readingOf(6<<20))
	g.check(time.Unix(2001, 0), readingOf(6<<20))
	require.Equal(t, 28, g.count(), "no fall: a wait")
	g.check(time.Unix(2002, 0), guardReading{})
	require.False(t, g.shedding)
	require.Len(t, recorder.lines, 2)
	require.True(t, strings.HasPrefix(recorder.lines[1], "memory back: 0 KiB"), recorder.lines[1])
	g.check(time.Unix(2003, 0), readingOf(6<<20))
	require.True(t, g.shedding)
	require.Equal(t, 25, g.count(), "a new episode: an eighth of 28")
}

// lingerConn stands for the device's TCP socket under the wrappers of the inbound: it tells
// whether it was set to reset before it was closed.
type lingerConn struct {
	net.Conn
	lingerZero  atomic.Bool
	closedReset atomic.Bool
	closed      atomic.Bool
}

func (c *lingerConn) SetLinger(sec int) error {
	c.lingerZero.Store(sec == 0)
	return nil
}

func (c *lingerConn) Close() error {
	c.closedReset.Store(c.lingerZero.Load())
	c.closed.Store(true)
	return c.Conn.Close()
}

// lingerPacketConn is a packet connection that could be set to linger.
type lingerPacketConn struct {
	N.PacketConn
	lingered, closed atomic.Bool
}

func (c *lingerPacketConn) SetLinger(int) error {
	c.lingered.Store(true)
	return nil
}

func (c *lingerPacketConn) Close() error {
	c.closed.Store(true)
	return nil
}

type warnRecorder struct {
	logger.ContextLogger
	access sync.Mutex
	lines  []string
}

func (r *warnRecorder) Warn(args ...any) {
	r.access.Lock()
	defer r.access.Unlock()
	r.lines = append(r.lines, F.ToString(args...))
}

// A TCP connection the guard closes is set to reset first, found under the wrappers of the
// inbound; a packet connection, or a socket that cannot linger, is closed as it is. The line
// of the end of the episode tells how many were reset.
func TestGuardResetsTheDeviceSide(t *testing.T) {
	defer guardClock.Store(guardClock.Load())
	recorder := &warnRecorder{ContextLogger: log.NewNOPFactory().Logger()}
	g := newConnGuard(recorder)
	g.floor = 8 << 20
	near, far := net.Pipe()
	defer far.Close()
	socket := &lingerConn{Conn: near}
	guardClock.Store(1000)
	// as the counters of the statistics wrap the socket before the guard does
	g.track(bufio.NewCounterConn(socket, nil, nil), &closeCounter{}, nil)
	guardClock.Store(1001)
	packet := &lingerPacketConn{}
	g.trackPacket(packet, &closeCounter{}, nil)
	guardClock.Store(1002)
	plain := &closeCounter{}
	g.add(plain, plain, false)

	// readings of 0: the guard is re-armed at every tick
	g.check(time.Unix(2000, 0), readingOf(0))
	require.True(t, socket.closed.Load())
	require.True(t, socket.closedReset.Load(), "set to SO_LINGER 0 before the close")
	require.False(t, packet.closed.Load())
	g.check(time.Unix(2001, 0), readingOf(0))
	require.True(t, packet.closed.Load())
	require.False(t, packet.lingered.Load(), "a packet connection is closed as it is")
	g.check(time.Unix(2002, 0), readingOf(0))
	require.EqualValues(t, 2, plain.closed.Load(), "a socket that cannot linger is closed as it is")
	require.Equal(t, 3, g.closed)
	require.Equal(t, 1, g.reset)
	g.check(time.Unix(2003, 0), readingOf(12<<20))
	require.Len(t, recorder.lines, 2)
	require.True(t, strings.HasSuffix(recorder.lines[1], ": 3 connections closed (1 of them reset), idle 1000 s and longer; 0 left"), recorder.lines[1])
}

// A tracked connection writes the second of its last bytes either way, notes the first bytes
// it gives the device, and leaves the guard when it ends.
func TestGuardTracksTheBytes(t *testing.T) {
	defer guardClock.Store(guardClock.Load())
	g := newTestGuard()
	near, far := net.Pipe()
	defer far.Close()
	remote := &closeCounter{}
	guardClock.Store(100)
	var ended atomic.Bool
	conn, onClose := g.track(near, remote, func(error) { ended.Store(true) })
	require.Equal(t, 1, g.count())
	var record *guardedConn
	for r := range g.conns {
		record = r
	}
	require.EqualValues(t, 100, record.last.Load())
	require.False(t, record.packet)
	guardClock.Store(105)
	go far.Write([]byte("up"))
	buffer := make([]byte, 2)
	_, err := conn.Read(buffer)
	require.NoError(t, err)
	require.EqualValues(t, 105, record.last.Load(), "what the device sends")
	require.False(t, record.given.Load(), "the device has been given nothing yet")
	guardClock.Store(107)
	go func() { _, _ = far.Read(buffer) }()
	_, err = conn.Write([]byte("dn"))
	require.NoError(t, err)
	require.EqualValues(t, 107, record.last.Load(), "what the device is given")
	require.True(t, record.given.Load())
	onClose(nil)
	require.True(t, ended.Load())
	require.Zero(t, g.count())
}
