package urltestgroup

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/protocol/group"
	N "github.com/sagernet/sing/common/network"
)

// One member tested out of turn (podkop-engine).
//
// A group no connection goes through runs no rounds, and what its last one found stays for hours: a
// server that has died since goes on showing its delay. Whoever wants to know of one server (a
// client of the Clash API, the page of a program that embeds sing-box) had only a test of its own,
// with a URL that a server's hoster may block while the group's work. Its failure was dropped where
// the delay is the median of rounds, as one test is no round, and believed where it is not.
//
// TestMember has the group test the member as a round does: with its URLs, a second one when the
// first does not answer (not when the name of the server got no reply: nameUnanswered), its limits and
// its median, and what it finds is written as that of a round. The groups that hold the member select
// by it. It starts no rounds: a group at rest stays at rest, and RoundsRun tells that it is.

// MemberResult is what TestMember came to.
type MemberResult int

const (
	// MemberNoGroup: no URL test group holds the outbound, itself or through another group.
	MemberNoGroup MemberResult = iota
	// MemberNotTested: the group left it alone and nothing was written. There is no network, the
	// group is closed, or, without force, its rounds test the member as it is, or another such test
	// of it waits or runs.
	MemberNotTested
	// MemberNotFinished: ctx was over before the test, which goes on and writes what it finds. Or
	// the group was closed (replaced) in the middle of it, and nothing is written.
	MemberNotFinished
	// MemberFailed: the member does not answer, and has no result now.
	MemberFailed
	// MemberPassed: the member answers, and has a new result.
	MemberPassed
)

// MemberTest is the end of a test of one member.
type MemberTest struct {
	Result MemberResult
	// Delay is the delay the member has now, in milliseconds, when it passed: as after a round,
	// the median of its last ones.
	Delay uint16
}

// TestMember has the URL test group that holds the outbound tag, itself or through a group in it,
// test it once now. For the tag of a group it is the outbound its connections go to now.
//
// With force somebody waits for the answer: the test is made whatever the rounds do, and takes none
// of their places (probeSlots). Without it, a member the rounds of a group test is left to them,
// unless they pass it over for having stayed down, and the test waits for its turn (aloneTurn), then
// for a place.
func TestMember(ctx context.Context, manager adapter.OutboundManager, tag string, force bool) MemberTest {
	member, loaded := manager.Outbound(tag)
	if loaded {
		tag = group.RealTag(member, N.NetworkTCP)
		member, loaded = manager.Outbound(tag)
	}
	if !loaded {
		return MemberTest{Result: MemberNoGroup}
	}
	groups := holders(manager, tag)
	if len(groups) == 0 {
		return MemberTest{Result: MemberNoGroup}
	}
	g := groups[0].group
	if member.Type() == C.TypeBlock || g.closed.Load() || g.networkPaused() {
		return MemberTest{Result: MemberNotTested}
	}
	leftToRounds := func() bool {
		return !force && slices.ContainsFunc(groups, (*URLTest).roundsRun) &&
			!slices.ContainsFunc(groups, func(it *URLTest) bool { return it.group.rests(tag) })
	}
	if leftToRounds() {
		return MemberTest{Result: MemberNotTested}
	}
	slots := probeSlots
	if force {
		slots = nil
	} else if _, asked := aloneAsked.LoadOrStore(member, true); asked {
		return MemberTest{Result: MemberNotTested}
	}
	var answered bool
	test := func() MemberTest {
		if !force {
			defer aloneAsked.Delete(member)
			select {
			case aloneTurn <- struct{}{}:
				defer func() { <-aloneTurn }()
			case <-g.ctx.Done():
				return MemberTest{Result: MemberNotFinished}
			}
			if leftToRounds() {
				return MemberTest{Result: MemberNotTested}
			}
		}
		plan := roundPlan(g.links, g.interval, time.Now())
		plan.alone = true
		answered = g.alive(tag)
		// on the context of the group: a caller that stops waiting does not cut the test
		delays := urlTestOutboundsOf(g.ctx, g, manager, g.history, g.logger, []adapter.Outbound{member}, plan, g.interval, true, false, 1, slots)
		if delay, passed := delays[tag]; passed {
			return MemberTest{Result: MemberPassed, Delay: delay}
		}
		if g.ctx.Err() != nil {
			return MemberTest{Result: MemberNotFinished}
		}
		return MemberTest{Result: MemberFailed}
	}
	done := make(chan MemberTest, 1)
	go func() {
		tested := test()
		if tested.Result == MemberFailed || tested.Result == MemberPassed {
			for _, holder := range groups {
				if answered && tested.Result == MemberFailed {
					holder.group.silenced.Store(int64(holder.group.now()))
				}
				holder.group.performUpdateCheck()
			}
		}
		done <- tested
	}()
	select {
	case tested := <-done:
		return tested
	case <-ctx.Done():
		return MemberTest{Result: MemberNotFinished}
	}
}

// aloneTurn is the turn of the tests nobody waits for: one at a time in the whole process, so that they
// take no more than one of the places of the rounds (probeSlots). A client that tests the servers of a
// rule at rest one after another has the group test every dead one, each for up to two time limits. All
// of them waited for the four places at once, which are given in the order of asking, and the next
// round of a rule in use came after the last: with 60 such servers after 15 times the time of one.
// aloneAsked are the members whose test waits for it or runs: one for each, however often a client asks.
var (
	aloneTurn  = make(chan struct{}, 1)
	aloneAsked sync.Map
)

// holders are the URL test groups that hold the outbound tag, themselves or through a group in
// them (a selector, the group of a tier of fallbacks), each after those it holds: a group chooses
// by what the groups in it have chosen.
func holders(manager adapter.OutboundManager, tag string) []*URLTest {
	outbounds := manager.Outbounds()
	var found []*URLTest
	level := []string{tag}
	// groups do not hold each other in a circle: the count is a bound, not a rule
	for range outbounds {
		var above []string
		for _, detour := range outbounds {
			holder, isGroup := detour.(adapter.OutboundGroup)
			if !isGroup || !slices.ContainsFunc(holder.All(), func(it string) bool { return slices.Contains(level, it) }) {
				continue
			}
			above = append(above, detour.Tag())
			if s, isURLTest := detour.(*URLTest); isURLTest && s.group != nil {
				found = append(slices.DeleteFunc(found, func(it *URLTest) bool { return it == s }), s)
			}
		}
		if len(above) == 0 {
			break
		}
		level = above
	}
	return found
}

// RoundsRun tells whether the outbound tag is tested by rounds now, one an interval: it is a URL
// test group, or is held by one, itself or through another group, that a connection went through
// within its idle_timeout or is open through. When not, what the tests found last stays as it is
// until a connection comes, however old. How old a result is does not tell it: in a round of many
// members, some of them silent, the result of a member that answers grows older than an interval. A
// pause of the network stops the rounds for its time and is no rest.
func RoundsRun(manager adapter.OutboundManager, tag string) bool {
	groups := holders(manager, tag)
	if detour, loaded := manager.Outbound(tag); loaded {
		if s, isURLTest := detour.(*URLTest); isURLTest && s.group != nil {
			groups = append(groups, s)
		}
	}
	return slices.ContainsFunc(groups, (*URLTest).roundsRun)
}

func (s *URLTest) roundsRun() bool {
	s.group.access.Lock()
	defer s.group.access.Unlock()
	return s.group.ticker != nil
}

// ExtraRound runs a round of the group at rest for somebody who looks at its members and has not
// asked for one, and tells whether it did. It is the limit of such rounds: each costs a test of
// every member, and whoever looks at a group whose server is dead would ask for one a minute. One
// is made when a member has turned silent in a test out of turn (TestMember) since the last round
// began; with repeat also while no outbound of the group has a result, which is how a group at
// rest learns that its servers are back. None while the rounds run, and none sooner than an
// interval after the last. For a group whose connections do not go by its choice (a selector above
// it is on one of its members), repeat is not worth its cost.
func (s *URLTest) ExtraRound(repeat bool) bool {
	g := s.group
	if g == nil || g.closed.Load() || g.checking.Load() || g.networkPaused() || RoundsRun(s.outbound, s.Tag()) {
		return false
	}
	now, last := int64(g.now()), g.lastRound.Load()
	if now-last < int64(g.interval) || g.silenced.Load() <= last && !(repeat && !g.anyOutboundAnswers()) {
		return false
	}
	if !g.lastRound.CompareAndSwap(last, now) {
		return false
	}
	go g.CheckOutbounds(g.ctx, false)
	return true
}

// NoteTest tells the tester of the process of a connection to the server of detour that was begun
// at began past it: the test of a client, a probe. The next test through the same first server
// waits until hopSpacing after it, as after a test of its own (podkop-engine).
func NoteTest(manager adapter.OutboundManager, detour adapter.Outbound, began time.Time) {
	probes.note(firstHop(manager, detour), began)
}
