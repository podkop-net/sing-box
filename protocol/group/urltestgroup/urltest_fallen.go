package urltestgroup

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
)

// A group that fell back (podkop-engine).
//
// While no outbound of the group answers, its choice is a fallback: a block fallback refuses
// the connections, a direct one sends them past the proxy. The outbounds were then tested
// again by the rounds only: 30 s after a block fallback was chosen and twice as late each
// time after, up to the interval (retryBlock), at the next periodic round for another
// fallback. An outage of the line that the network monitor does not see (the link is up
// and the route is there, the network of the provider or a modem behind the link is down)
// fails the tests of every member, and when the line was back the group went on refusing,
// or sending past the proxy, for up to an interval and the length of a round.
//
// Nothing the group sees tells the line from the servers: in both cases the members fail
// one after another, a connect timeout apart. So the fallback stays what it is; what
// changes is how soon an outbound that answers again is found. While the choice is a
// fallback, no outbound answers and connections still come, the outbounds are tested one at
// a time, one after another, beginning with the one the group used last. The first that
// answers is taken at once, and a round of all the members follows.
//
// The pace is the tests' own: one that gets no answer ends after the connect timeout, and
// only one runs. Between the starts of two there is hopSpacing at least (the spacing of
// connections to one server, measured), twice as much after every test that failed sooner
// than that, up to the time limit of a test: a server that refuses at once is not asked
// every moment. The tests take none of the places of the rounds (probeSlots), as the test
// of a member whose connections fail takes none: behind a round of members that do not
// answer they would wait for its whole length. No connection since the test before, and
// the tests stop; the next connection starts them again.

// fallenWatch is the state of those tests.
type fallenWatch struct {
	// when a connection last went to a fallback, and when the tests were last started,
	// since the epoch of the group
	demand  atomic.Int64
	started atomic.Int64
	running atomic.Bool
	// the least time between the starts of two tests, and the most it grows to; set when
	// the group is made
	floorFirst time.Duration
	floorMost  time.Duration

	access sync.Mutex
	// the outbound the group left for the fallback: tested first
	from adapter.Outbound
	// how many tests the run has made, the floor of now, and when the last test began
	count int
	floor time.Duration
	last  time.Time
}

func (g *URLTestGroup) watchFallen() {
	g.fallen.floorFirst, g.fallen.floorMost = hopSpacing, C.TCPTimeout
}

// fellFrom notes the outbound the choice left for a fallback.
func (g *URLTestGroup) fellFrom(outbound adapter.Outbound) {
	g.fallen.access.Lock()
	g.fallen.from = outbound
	g.fallen.access.Unlock()
}

// fallenDial notes a connection that goes to a fallback, and starts the tests of the
// outbounds when none runs: at most once in floorFirst, whatever comes (a fallback that is
// the choice while outbounds answer, frozen, starts nothing that lasts).
func (g *URLTestGroup) fallenDial() {
	watch := &g.fallen
	now := max(int64(g.now()), 1)
	watch.demand.Store(now)
	if watch.running.Load() {
		return
	}
	if last := watch.started.Load(); last != 0 && now-last < int64(watch.floorFirst) {
		return
	}
	if !watch.running.CompareAndSwap(false, true) {
		return
	}
	watch.started.Store(now)
	go g.probeFallen()
}

// fallenBy is fallenDial for a connection of ctx that goes through the member, unless it is
// the dial of a test.
func (g *URLTestGroup) fallenBy(ctx context.Context, member adapter.Outbound) {
	if g.isFallback(member) && !urltest.TestFromContext(ctx) {
		g.fallenDial()
	}
}

// fallenNow tells whether the choice is a fallback because no outbound answers.
func (g *URLTestGroup) fallenNow() bool {
	if g.closed.Load() || g.ctx.Err() != nil || g.networkPaused() {
		return false
	}
	current := g.selectedOutboundTCP.Load()
	return current != nil && g.isFallback(current) && !g.anyOutboundAnswers()
}

// nextFallen is the outbound the next test is of: the one the group fell from, then the
// others in the order of the list, round and round. A nested group tests its own members
// and is passed over; nil when there is nothing to test.
func (g *URLTestGroup) nextFallen() adapter.Outbound {
	watch := &g.fallen
	watch.access.Lock()
	defer watch.access.Unlock()
	var order []adapter.Outbound
	for _, member := range g.outbounds {
		if _, isGroup := member.(adapter.OutboundGroup); isGroup || member.Type() == C.TypeBlock {
			continue
		}
		if member == watch.from {
			order = append([]adapter.Outbound{member}, order...)
		} else {
			order = append(order, member)
		}
	}
	if len(order) == 0 {
		return nil
	}
	member := order[watch.count%len(order)]
	watch.count++
	return member
}

// paceFallen tells how long to wait after a test that began at start and failed, before the
// next one begins.
func (g *URLTestGroup) paceFallen(start time.Time) time.Duration {
	watch := &g.fallen
	watch.access.Lock()
	defer watch.access.Unlock()
	if watch.floor == 0 || start.Sub(watch.last) > watch.floorMost {
		// the first of a run, or of one that comes after a rest
		watch.floor = watch.floorFirst
	}
	watch.last = start
	wait := watch.floor - time.Since(start)
	if wait <= 0 {
		return 0
	}
	// it failed sooner than the tests may follow each other: the next waits longer
	watch.floor = min(2*watch.floor, watch.floorMost)
	return wait
}

// probeFallen tests the outbounds of a group that fell back, one at a time, until one
// answers, the group is no longer fallen, or no connection came since the test before.
func (g *URLTestGroup) probeFallen() {
	watch := &g.fallen
	defer watch.running.Store(false)
	for g.fallenNow() {
		member := g.nextFallen()
		if member == nil {
			return
		}
		began, start := max(int64(g.now()), 1), time.Now()
		tag := member.Tag()
		if probes.waitHop(g.ctx, firstHop(g.outbound, member)) != nil {
			return
		}
		// a URL that answered through the member last time, as the test of a member whose
		// connections fail takes
		link := roundPlan(g.links, g.interval, start).confirmLink(g.history, tag)
		delay, err := probeOutbound(g.ctx, link, member)
		if g.ctx.Err() != nil || g.closed.Load() {
			return
		}
		if err == nil {
			g.history.StoreURLTestLinkResult(tag, link, true)
			g.memberUp(tag, &adapter.URLTestHistory{Time: time.Now(), Delay: delay})
			g.memberTestPassed(tag, start)
			g.logger.Info("outbound ", tag, " answers again after ", watch.count, " tests of the outbounds: leaving the fallback")
			watch.access.Lock()
			watch.count, watch.floor = 0, 0
			watch.access.Unlock()
			g.performUpdateCheck()
			// the others: the rounds had given them up for a while
			go g.CheckOutbounds(g.ctx, true)
			return
		}
		g.logger.Debug("outbound ", tag, " does not answer yet: ", err)
		if wait := g.paceFallen(start); wait > 0 {
			if sleepContext(g.ctx, wait) != nil {
				return
			}
		}
		if watch.demand.Load() < began {
			// nothing asked for the group since this test began
			return
		}
	}
}
