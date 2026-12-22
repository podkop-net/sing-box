package urltestgroup

import (
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/protocol/group"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// UDP through a member (podkop-engine).
//
// The members are tested over TCP, and the choice for UDP was the choice for TCP: a member
// whose TCP works and whose UDP does not get through (a Shadowsocks server behind a
// firewall that passes TCP only, a proxy with its UDP relay off, UDP to the server filtered
// on the way) went on carrying the UDP of the group, QUIC, calls and games, while another
// member could (an OpenWrt VM: every packet of 10 rounds lost, the group stayed, no line in
// the log; lab/runs/2026-12-03-vm-confirm, F63). A packet connection through such a member
// is opened without an error: nothing is sent when it is opened.
//
// With the option udp_test (DNS servers, host:port) the group keeps a verdict of the UDP of
// each member, made the way the one of TCP is: what the traffic shows is a suspicion, a
// test decides.
//
//   - The group wraps the packet connections it dials. A flow that has written and has had
//     no packet back for one retransmission timeout of the member (the one the first answers
//     of its TCP connections give, urltest_response.go) is silent. udpHits packets written
//     by silent flows after the last packet that came back through the member are a
//     suspicion. They need not go to different destinations, nor come from different flows:
//     a game or a call is one socket to one server, which sends again and again. Traffic
//     that is never answered (one dead destination, the peers of BitTorrent) is a suspicion
//     too, and the test clears it.
//   - The test asks the servers of udp_test a DNS question over UDP through the member
//     (urltest.UDPTest), again every retransmission timeout, for the time limit of a URL
//     test. Any answer passes. After a test that passed the next one waits: two
//     retransmission timeouts the first time (a suspicion takes one to form, so a shorter
//     pause would hold back nothing), twice as long each time after, up to an interval, and
//     from the start again after an interval without a suspicion. Traffic that is never
//     answered so comes to cost one question an interval.
//   - A member that failed the test is passed over by the choice for UDP, as one the
//     download test froze is; its TCP is untouched. When every outbound is so, UDP follows
//     the choice for TCP, as it did. The verdict is kept in the history of the process
//     (urltest.UDPResult), for the Clash API and a program that embeds sing-box, and is
//     forgotten when the member fails a URL test.
//   - Such a member is tested again after a round, then after 1, 3 and udpRoundsMost rounds
//     more each time it fails, while the group carries UDP: the traffic that showed the
//     failure goes through another member by then.

const (
	// udpHits is how many packets the silent flows of a suspicion have written: as many as
	// the connections of a suspicion of the stalled watch (stalledHits)
	udpHits = stalledHits
	// udpSilentMost bounds the ended flows a member is remembered by: a bound on memory
	udpSilentMost = 64
	// udpRoundsMost bounds the rounds between two tests of a member whose UDP stays down,
	// as deadRoundsMost does for one that is down altogether: not a measured time
	udpRoundsMost = 7
)

// What a UDP test of a member came to.
const (
	udpTestPassed = iota
	udpTestFailed
	// ended by the group or by the network, or the member is down altogether
	udpTestUnsure
)

// udpWatch is what the record of a member keeps of its UDP.
type udpWatch struct {
	access sync.Mutex
	// the flows through the member that have had no packet back yet
	pending map[*udpFlow]struct{}
	// those that ended without one
	silent []udpSilent
	// when a packet last came back through the member, or its UDP test last passed, and
	// when its flows were last looked at, since the epoch of the group
	answered time.Duration
	checked  time.Duration
	// its UDP tests that failed in a row, when it is to be tested again, and whether a
	// test of it runs
	stops   int
	retest  time.Time
	testing bool
}

// udpSilent is a flow that ended without a packet back: where it went, when it first
// wrote, how long it waited after that, and how many packets it wrote.
type udpSilent struct {
	host   string
	wrote  time.Duration
	waited time.Duration
	writes int32
}

// udpFlow is a packet connection the group dialed through a member, until its first
// packet back.
type udpFlow struct {
	group   *URLTestGroup
	watch   *udpWatch
	host    string
	wroteAt atomic.Int64 // the first packet written, since the epoch; 0: none
	writes  atomic.Int32 // the packets written before the first one back
	state   atomic.Uint32
}

// parseUDPTest reads the option udp_test.
func parseUDPTest(servers []string) ([]M.Socksaddr, error) {
	var parsed []M.Socksaddr
	for _, server := range servers {
		address := M.ParseSocksaddr(server)
		if !address.IsValid() || address.Port == 0 {
			return nil, E.New("udp_test: a DNS server as host:port expected: ", server)
		}
		parsed = append(parsed, address)
	}
	return parsed, nil
}

// watchUDP begins the watch of a packet connection dialed through the member to the
// destination: nil when the group has no UDP test, or the member is not one whose answers
// are watched.
func (g *URLTestGroup) watchUDP(member adapter.Outbound, destination M.Socksaddr) *udpFlow {
	if len(g.udpServers) == 0 || !watchResponses(member) {
		return nil
	}
	tag := group.RealTag(member, N.NetworkUDP)
	if !g.alive(tag) {
		return nil
	}
	g.udpUse.Store(max(int64(g.now()), 1))
	watch := &g.state(tag).udp
	flow := &udpFlow{group: g, watch: watch, host: destination.AddrString()}
	watch.access.Lock()
	if watch.pending == nil {
		watch.pending = make(map[*udpFlow]struct{})
	}
	watch.pending[flow] = struct{}{}
	watch.access.Unlock()
	// the flows before this one
	g.checkUDP(tag, member)
	return flow
}

func (f *udpFlow) wrote() {
	if f.state.Load() != responseWaiting {
		return
	}
	f.writes.Add(1)
	if f.wroteAt.Load() == 0 {
		f.wroteAt.CompareAndSwap(0, max(int64(f.group.now()), 1))
	}
}

func (f *udpFlow) read() {
	if f.state.Load() != responseWaiting || !f.state.CompareAndSwap(responseWaiting, responseAnswered) {
		return
	}
	now := f.group.now()
	f.watch.access.Lock()
	delete(f.watch.pending, f)
	f.watch.answered = max(f.watch.answered, now)
	f.watch.access.Unlock()
}

func (f *udpFlow) closed() {
	if f.state.Swap(responseClosed) != responseWaiting {
		return
	}
	now := f.group.now()
	f.watch.access.Lock()
	delete(f.watch.pending, f)
	if wrote := time.Duration(f.wroteAt.Load()); wrote != 0 && wrote > f.watch.answered && len(f.watch.silent) < udpSilentMost {
		f.watch.silent = append(f.watch.silent, udpSilent{host: f.host, wrote: wrote, waited: now - wrote, writes: f.writes.Load()})
	}
	f.watch.access.Unlock()
}

// udpWait is how long a flow through the member waits for its first packet back before it
// counts as silent, and how often a UDP test asks again: the retransmission timeout of the
// member.
func (g *URLTestGroup) udpWait(tag string) time.Duration {
	responses := g.memberResponses(tag)
	responses.access.Lock()
	defer responses.access.Unlock()
	return g.retransmissionTimeout(responses, tag)
}

// udpDown tells whether the last UDP test of the member failed.
func (g *URLTestGroup) udpDown(tag string) bool {
	result, tested := g.history.LoadUDPResult(tag)
	return tested && !result.Passed
}

// udpInUse tells whether the group carries UDP: a packet connection was dialed through it
// within idle_timeout.
func (g *URLTestGroup) udpInUse() bool {
	last := g.udpUse.Load()
	return last != 0 && g.now()-time.Duration(last) <= g.idleTimeout
}

// checkUDP looks at the flows of a member, once in its retransmission timeout at most, and
// has its UDP tested when they are a suspicion.
func (g *URLTestGroup) checkUDP(tag string, member adapter.Outbound) {
	if g.closed.Load() || g.networkPaused() {
		return
	}
	wait := g.udpWait(tag)
	now := g.now()
	watch := &g.state(tag).udp
	watch.access.Lock()
	if watch.checked != 0 && now-watch.checked < wait {
		watch.access.Unlock()
		return
	}
	watch.checked = now
	hosts := make(map[string]struct{})
	var packets int32
	for flow := range watch.pending {
		wrote := time.Duration(flow.wroteAt.Load())
		if wrote != 0 && wrote > watch.answered && now-wrote >= wait {
			hosts[flow.host] = struct{}{}
			packets += flow.writes.Load()
		}
	}
	kept := watch.silent[:0]
	for _, flow := range watch.silent {
		// refuted by a packet that came back later, or of the past
		if flow.wrote <= watch.answered || now-flow.wrote > g.interval {
			continue
		}
		kept = append(kept, flow)
		if flow.waited >= wait {
			hosts[flow.host] = struct{}{}
			packets += flow.writes
		}
	}
	watch.silent = kept
	watch.access.Unlock()
	if packets < udpHits || g.udpDown(tag) {
		// a member whose UDP is known to be down is tested again by the rounds
		return
	}
	g.confirmUDP(tag, member, packets, len(hosts))
}

// confirmUDP has one UDP test of the member decide a suspicion, with a pause after each
// test that passed.
func (g *URLTestGroup) confirmUDP(tag string, member adapter.Outbound, packets int32, hosts int) {
	now := time.Now()
	wait := g.udpWait(tag)
	state := &g.state(tag).udpConfirm
	g.confirmAccess.Lock()
	if now.Sub(state.lastFailure) > g.interval {
		state.pause, state.notBefore = 0, time.Time{}
	}
	state.lastFailure = now
	if state.running || now.Before(state.notBefore) {
		g.confirmAccess.Unlock()
		return
	}
	state.running = true
	g.confirmAccess.Unlock()
	g.logger.Info("outbound ", tag, ": ", packets, " UDP packets to ", hosts, " destinations got no answer, testing UDP through the outbound")
	go func() {
		result := g.udpTest(tag, member)
		ended := time.Now()
		g.confirmAccess.Lock()
		state.running = false
		if result == udpTestPassed {
			state.pause = min(max(2*state.pause, 2*wait), g.interval)
			state.notBefore = ended.Add(state.pause)
		}
		g.confirmAccess.Unlock()
	}()
}

// udpTest runs the UDP test of a member and writes what it found.
func (g *URLTestGroup) udpTest(tag string, member adapter.Outbound) int {
	ctx, cancel := context.WithTimeout(g.ctx, g.udpTimeout)
	defer cancel()
	// a new connection to the first server of the member, like a URL test (probes)
	if probes.waitHop(ctx, firstHop(g.outbound, member)) != nil {
		return udpTestUnsure
	}
	start := time.Now()
	err := urltest.UDPTest(ctx, member, g.udpServers, g.udpWait(tag))
	if g.ctx.Err() != nil || g.closed.Load() || g.networkPaused() || g.networkChangedSince(start) || !g.alive(tag) {
		// a test the close of the group or a change of the network cut says nothing, and
		// the UDP of a member that is down altogether is nobody's question
		return udpTestUnsure
	}
	watch := &g.state(tag).udp
	wasDown := g.udpDown(tag)
	if err == nil {
		g.history.StoreUDPResult(tag, urltest.UDPResult{At: time.Now(), Passed: true})
		watch.access.Lock()
		watch.answered = max(watch.answered, g.now())
		watch.stops, watch.retest = 0, time.Time{}
		watch.access.Unlock()
		if wasDown {
			g.logger.Info("outbound ", tag, ": UDP gets through again")
			g.requestUpdateCheck()
		} else {
			g.logger.Debug("outbound ", tag, " UDP test: answered in ", time.Since(start).Milliseconds(), "ms")
		}
		return udpTestPassed
	}
	g.history.StoreUDPResult(tag, urltest.UDPResult{At: time.Now(), Passed: false})
	watch.access.Lock()
	watch.stops = min(watch.stops+1, 8)
	rounds := min(1<<(watch.stops-1)-1, udpRoundsMost)
	watch.retest = time.Now().Add(time.Duration(rounds) * g.interval)
	watch.access.Unlock()
	if wasDown {
		g.logger.Debug("outbound ", tag, ": UDP still does not get through: ", err)
		return udpTestFailed
	}
	// selected here and not in the background: the line tells what the selection came to
	g.performUpdateCheck()
	g.logger.Warn("outbound ", tag, ": UDP does not get through (", err, "): ", g.udpGoes())
	return udpTestFailed
}

// udpGoes tells where the UDP of the group goes after the selection, for the log line of a member
// whose UDP was found down: through the outbounds whose UDP is not known to be down, or, when none
// is left, on through the choice as it is. A fallback does not take it then: a fallback is for a
// group none of whose outbounds answers (selectUDP).
func (g *URLTestGroup) udpGoes() string {
	var members []adapter.Outbound
	if b := g.balance.Load(); b != nil {
		b.access.Lock()
		members = slices.Clone(b.udp)
		b.access.Unlock()
	}
	if selected := g.selectedOutboundUDP.Load(); len(members) == 0 && selected != nil {
		members = []adapter.Outbound{selected}
	}
	var through, down []string
	for _, member := range members {
		if g.udpDown(group.RealTag(member, N.NetworkUDP)) {
			down = append(down, member.Tag())
		} else {
			through = append(through, member.Tag())
		}
	}
	switch {
	case len(through) > 0:
		return "the UDP of the group goes through " + strings.Join(through, ", ")
	case len(down) > 0:
		return "the group has no outbound left whose UDP gets through, its UDP goes on through " + strings.Join(down, ", ")
	default:
		return "the group has no outbound for UDP"
	}
}

// roundUDP follows a round: the flows of the member UDP goes through are looked at (they
// may have waited their time with no new flow to look at them), and the members whose UDP is
// down and due are tested again, while the group carries UDP.
func (g *URLTestGroup) roundUDP() {
	if len(g.udpServers) == 0 || g.closed.Load() || g.networkPaused() || !g.udpInUse() {
		return
	}
	if selected := g.selectedOutboundUDP.Load(); selected != nil && watchResponses(selected) {
		if tag := group.RealTag(selected, N.NetworkUDP); g.alive(tag) {
			g.checkUDP(tag, selected)
		}
	}
	now := time.Now()
	for _, member := range g.outbounds {
		if !watchResponses(member) {
			continue
		}
		tag := group.RealTag(member, N.NetworkUDP)
		if !g.alive(tag) || !g.udpDown(tag) {
			continue
		}
		watch := &g.state(tag).udp
		watch.access.Lock()
		due := !watch.testing && !now.Before(watch.retest)
		if due {
			watch.testing = true
		}
		watch.access.Unlock()
		if !due {
			continue
		}
		go func() {
			g.udpTest(tag, member)
			watch.access.Lock()
			watch.testing = false
			watch.access.Unlock()
		}()
	}
}

// skipUDPDown passes over what skip does, and the members whose UDP is down.
func (g *URLTestGroup) skipUDPDown(skip func(tag string, history *adapter.URLTestHistory) bool) func(tag string, history *adapter.URLTestHistory) bool {
	return func(tag string, history *adapter.URLTestHistory) bool {
		return skip(tag, history) || g.udpDown(tag)
	}
}
