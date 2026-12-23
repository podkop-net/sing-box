package urltestgroup

import (
	"errors"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/protocol/group"
	N "github.com/sagernet/sing/common/network"
)

// Members that are down cost the rounds less (podkop-engine).
//
// A test of a member whose server cannot be reached holds one of the places of the tests of
// the process (probeSlots, four of them) for its whole time limit, 15 s, and a round then
// tested it once more with the next URL of the list, for another 15 s. Some eight such
// members held the four places for the length of a round of a minute, while the member in
// use and those the group could switch to waited behind them.
//
// Two things are left out. A member whose dial never reached its own server
// (serverNotReached) is not tested with a second URL: that test is for a URL that does not
// answer through a server, and this one would fail as the first did. And a member that
// has failed the rounds in a row is passed over by the periodic rounds for a while: for one
// round after two failed rounds, three after three, then deadRoundsMost, so it is tested
// at every 8th round at least. Not in a forced round (a change of the network, a test
// asked for through the Clash API), and not while no outbound of the group answers, or
// while the one in use is held by the download test, frozen or throttled, and was taken for
// want of another: then every member is what the group waits for, and all are tested at
// every round as before. A member that has a result again, whoever found it (a client of the
// Clash API, a round of another group, a test out of turn), has not stayed down: its failed
// rounds are forgotten. The group may be on it by then, and a round that passed it over would
// leave the group there if it died again.

// deadRoundsMost bounds the rounds a member that stays down is passed over between two
// tests of it. A bound on how late a server that came back is found while the group has
// another to use, weighed against the place its test holds: not a measured time.
const deadRoundsMost = 7

// serverNotReached tells a failed URL test through the member whose dial did not reach the
// server of the member itself.
func serverNotReached(member adapter.Outbound, err error) bool {
	var dialErr *urltest.DialError
	return errors.As(err, &dialErr) && serverOnlyDial(member)
}

// nameUnanswered tells a failed URL test through the member for whose server's name no DNS server gave a
// reply (dialer.UnansweredError). A second URL needs the same name: two such lookups in a row, and the
// DNS client takes the server that was asked for silent, for every other outbound too. A direct
// outbound looks up the name in the URL, and the next URL has another.
func nameUnanswered(member adapter.Outbound, err error) bool {
	var unanswered *dialer.UnansweredError
	return member.Type() != C.TypeDirect && errors.As(err, &unanswered)
}

// anyOutboundAnswers tells whether an outbound of the group, not a fallback, has a test
// result.
func (g *URLTestGroup) anyOutboundAnswers() bool {
	for _, member := range g.outbounds {
		if g.alive(group.RealTag(member, N.NetworkTCP)) {
			return true
		}
	}
	return false
}

// onHeld tells whether the member the group uses is one the download test holds now (the
// selections would pass it over, had they another).
func (g *URLTestGroup) onHeld() bool {
	if g.held.Load() == 0 {
		return false
	}
	current := g.selectedOutboundTCP.Load()
	if current == nil {
		return false
	}
	tag := group.RealTag(current, N.NetworkTCP)
	history := g.history.LoadURLTestHistory(tag)
	return history != nil && g.skipHeld()(tag, history)
}

// withoutResting is the members a round tests: all of them when it is forced, no outbound
// answers or the one in use is held, else those that are not passed over for having stayed
// down.
func (g *URLTestGroup) withoutResting(members []adapter.Outbound, force bool) []adapter.Outbound {
	all := force || !g.anyOutboundAnswers() || g.onHeld()
	now := time.Now()
	g.deadAccess.Lock()
	defer g.deadAccess.Unlock()
	tested := make([]adapter.Outbound, 0, len(members))
	for _, member := range members {
		state := g.state(member.Tag())
		switch {
		case g.alive(member.Tag()):
			state.deadRounds, state.deadUntil = 0, time.Time{}
		case !all && now.Before(state.deadUntil):
			continue
		}
		tested = append(tested, member)
	}
	return tested
}

// rests tells whether the periodic rounds pass the member over now.
func (g *URLTestGroup) rests(tag string) bool {
	g.deadAccess.Lock()
	defer g.deadAccess.Unlock()
	return time.Now().Before(g.state(tag).deadUntil) && !g.alive(tag)
}

// countDead takes what a round came to for the members it tested: one that has no result
// has failed one round more, one that has a result none.
func (g *URLTestGroup) countDead(tested []adapter.Outbound) {
	now := time.Now()
	g.deadAccess.Lock()
	defer g.deadAccess.Unlock()
	for _, member := range tested {
		if _, isGroup := member.(adapter.OutboundGroup); isGroup || member.Type() == C.TypeBlock {
			// a group tests its own members, a block fallback is never tested
			continue
		}
		state := g.state(member.Tag())
		if g.alive(group.RealTag(member, N.NetworkTCP)) {
			state.deadRounds, state.deadUntil = 0, time.Time{}
			continue
		}
		state.deadRounds = min(state.deadRounds+1, 8)
		rounds := min(1<<(state.deadRounds-1)-1, deadRoundsMost)
		if rounds == 0 {
			state.deadUntil = time.Time{}
			continue
		}
		// past the rounds it rests for, before the one after them
		state.deadUntil = now.Add(time.Duration(rounds)*g.interval + g.interval/2)
	}
}
