package urltestgroup

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
)

// What the group closes (podkop-engine).
//
// A connection goes through the member that was the choice when it was made, for as long as
// it lives. A new choice moves only the connections that come after it. interrupt_exist_connections
// closes them all at every change, and podkop does not set it on the group. Two changes leave
// connections where they should not stay, whatever the member is: a server, a direct outbound
// (Directly, an interface of the router), or a group (a tier of fallbacks). The same two rules hold
// for all of them, for TCP and for UDP.
//
// The group left a member that stopped answering (closeSilent). What is open through the member
// and has received nothing since it stopped answering would hang until its own timeouts: some 15
// minutes for TCP, and for as long as the device sends for UDP, which the keepalive of a tunnel
// makes forever. In issue #10 of podkop-experimental an AmneziaWG tunnel stayed on a dead Directly
// for 11 hours while the group was on its fallback. Those connections are closed, and the device
// makes them again through the new choice. A connection that still receives is left alone: where only new connections are
// blocked, the old ones work. A direct member under the whitelists of an operator is such a case:
// its check URL is blocked while other hosts still answer. The look is made again each time the
// member is found down, at every round while it stays down. So a connection that last received
// within silentMargin of one failure is closed at the next, when it has received nothing since.
//
// The group came back up its order (closeReturned): from its fallbacks to an outbound, or from a
// fallback to one before it in the list. The outbounds come before every fallback, and the
// fallbacks come in the order of the list. What is open through a member after the choice stays
// there for as long as it lives, and the keepalive of a tunnel makes that forever: on a worse way,
// by the order of the group. When the choice for a network has come up the order, the connections
// of that network open through the fallbacks after it are closed at the end of the round after,
// whether they receive or not, if the choice has not gone down again: that round has tested the
// member again. Back on an outbound, that is all the fallbacks; on a fallback, those after it. The
// round after is the first that began half an interval after the move at least. The group's rounds
// are an interval apart, so it is the next of them, an interval after the round that made the
// move, every time; the age of the move set against a whole interval would make it that round or
// the one after by a few milliseconds either way. A round that begins sooner, asked for at once
// (by a probe, the API), does not count: a member that has just come back is not one that stays.
// A choice that comes up and goes down again before the round after closes nothing, so a member
// that flaps does not move the connections back and forth with it. The choice for UDP may stay
// on a fallback when the outbound has no UDP: only the network that came up is closed. For TCP
// the cost is one reconnection of what was open through the worse member. UDP loses nothing: the
// next datagram makes a new flow through the choice.
//
// The UDP of a member stopped getting through while its TCP works (closeUDPDown). The UDP test
// (urltest_udp.go) passes over such a member in the choice for UDP, and its TCP stays: the member
// keeps its URL test result, so closeSilent never looks at it. What is open through it for UDP would
// stay there for as long as the device sends, the keepalive of a tunnel again (a WireGuard tunnel of
// the rule's devices, the same as in issue #10, but on a server whose UDP is filtered and whose TCP
// is not). The UDP connections open through the member that have received nothing since its test
// began are closed, once for each failed test of it: at the first, and at each test of a round
// that finds it still down. A connection that still receives stays: the test asks DNS servers, and
// a member may fail it while UDP to other hosts gets through. Nothing is closed while the choice for
// UDP is itself a member whose UDP is down (every outbound is so, and UDP follows the choice for
// TCP): there is no better way for those connections to go.
//
// All three find the connections in the records of the box (common/trafficcontrol), when it keeps them.
// It does with the Clash API, which podkop always has. They go by the chain of a connection: the
// member the group took it through is the outbound right before the group in it. Matching by the
// outbound a connection went out through would close those that other groups took through the same
// outbound: podkop's direct outbound is a fallback tier of every rule that has one, and an interface
// is the member of every rule that goes through it. It would also miss what went through a member
// that is a group by its other servers.
//
// All three close only connections made by the router. The connections the box makes itself (DNS
// through the group, a detour) are closed at every change of the choice already, by the interrupt
// group. A group that carries connections is not idle (loopCheck): its rounds go on, so that the
// changes are seen while only a lasting connection goes through it.

// closeSilent closes what is open through the members the group has left after they lost their
// test result, and has received nothing since they stopped answering. Once for each time a member
// is found down. When every member is down the selection stays, and so do its connections.
func (g *URLTestGroup) closeSilent() {
	if g.flows == nil || g.tag == "" {
		return
	}
	selectedTCP, selectedUDP := g.selectedOutboundTCP.Load(), g.selectedOutboundUDP.Load()
	for _, member := range g.members {
		if member == selectedTCP || member == selectedUDP || !carriesConnections(member) {
			continue
		}
		tag := group.RealTag(member, N.NetworkTCP)
		if tag == "" || g.alive(tag) {
			continue
		}
		failedAt, failed := g.history.LoadURLTestFailure(tag)
		if !failed {
			continue
		}
		state := g.state(tag)
		if handled, done := state.silentClosed.load(); done && !failedAt.After(handled) {
			continue
		}
		state.silentClosed.store(failedAt)
		through := member.Tag()
		go func() {
			// a close may wait: not under the lock of the selection
			if closed := g.flows.CloseThrough(g.tag, []string{through}, "", failedAt.Add(-g.stalled.margin)); closed > 0 {
				g.logger.Info("outbound ", through, " is down: closed ", closed, " connections through it that have received nothing since")
			}
		}()
	}
}

// closeUDPDown closes the UDP connections open through the members whose UDP does not get through
// while their TCP works, and that have received nothing since the test that found it began. Once
// for each failed test of a member. Under updateAccess, after the selection, which has passed over
// those members for UDP.
func (g *URLTestGroup) closeUDPDown() {
	if g.flows == nil || g.tag == "" || len(g.udpServers) == 0 {
		return
	}
	selectedUDP := g.selectedOutboundUDP.Load()
	if selectedUDP == nil || g.udpDown(group.RealTag(selectedUDP, N.NetworkUDP)) {
		return
	}
	for _, member := range g.members {
		if member == selectedUDP || !watchResponses(member) {
			continue
		}
		tag := group.RealTag(member, N.NetworkUDP)
		if tag == "" || !g.alive(tag) {
			// a member down altogether is closeSilent's
			continue
		}
		result, tested := g.history.LoadUDPResult(tag)
		if !tested || result.Passed {
			continue
		}
		state := g.state(tag)
		if handled, done := state.udpClosed.load(); done && !result.At.After(handled) {
			continue
		}
		state.udpClosed.store(result.At)
		// the test ended at At, after its time limit without an answer: it began that much before
		silentSince := result.At.Add(-g.udpTimeout)
		through := member.Tag()
		go func() {
			// a close may wait: not under the lock of the selection
			if closed := g.flows.CloseThrough(g.tag, []string{through}, N.NetworkUDP, silentSince); closed > 0 {
				g.logger.Info("outbound ", through, ": UDP does not get through: closed ", closed, " UDP connections through it that have received nothing since")
			}
		}()
	}
}

// carriesConnections tells whether a connection can stay open through the member: none does
// through block, which refuses it, or through the DNS outbound, which answers it at once.
func carriesConnections(member adapter.Outbound) bool {
	switch member.Type() {
	case C.TypeBlock, C.TypeDNS:
		return false
	}
	return true
}

// rank is the place of a member in the order of the group: 0 for an outbound, as the outbounds
// all come before the fallbacks, and from 1 on for the fallbacks, in the order of the list.
func (g *URLTestGroup) rank(member adapter.Outbound) int {
	for index, fallback := range g.fallbacks {
		if fallback == member {
			return index + 1
		}
	}
	return 0
}

// noteReturn notes a change of the choice for a network from one member to another, under
// updateAccess: when it comes up the order of the group, and that it went down again. A change
// between two outbounds, of the same rank, leaves the note as it is.
func (g *URLTestGroup) noteReturn(returned *time.Time, from, to adapter.Outbound) {
	fromRank, toRank := g.rank(from), g.rank(to)
	switch {
	case toRank > fromRank:
		*returned = time.Time{}
	case toRank < fromRank:
		*returned = time.Now()
	}
}

// closeReturned closes what is open through the fallbacks after the choice, of each network whose
// choice came up the order half an interval at least before the last round began, and has not
// gone down since. Under updateAccess. Not while a round runs: it has not tested the member yet.
func (g *URLTestGroup) closeReturned() {
	if g.flows == nil || g.tag == "" || len(g.fallbacks) == 0 || g.checking.Load() {
		return
	}
	began := g.epoch.Add(time.Duration(g.lastRound.Load()))
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		returned, selected := &g.returnedTCP, g.selectedOutboundTCP.Load()
		if network == N.NetworkUDP {
			returned, selected = &g.returnedUDP, g.selectedOutboundUDP.Load()
		}
		if returned.IsZero() || began.Sub(*returned) < g.interval/2 {
			continue
		}
		*returned = time.Time{}
		if selected == nil {
			continue
		}
		after := g.fallbacks[g.rank(selected):]
		if len(after) == 0 {
			continue
		}
		fallbacks := common.Map(after, adapter.Outbound.Tag)
		to := selected.Tag()
		go func() {
			if closed := g.flows.CloseThrough(g.tag, fallbacks, network, time.Time{}); closed > 0 {
				g.logger.Info("back on ", to, " for ", network, ": closed ", closed, " connections through the fallbacks after it")
			}
		}()
	}
}

// carrying tells whether connections the group dialed are open.
func (g *URLTestGroup) carrying() bool {
	g.useAccess.Lock()
	defer g.useAccess.Unlock()
	return len(g.uses) > 0
}
