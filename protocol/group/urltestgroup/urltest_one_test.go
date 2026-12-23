package urltestgroup

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

// asOutbound puts the group into its manager under the tag, as the box has it.
func asOutbound(group *URLTestGroup, tag string) *URLTest {
	manager := group.outbound.(*testOutboundManager)
	s := &URLTest{
		Adapter:  outbound.NewAdapter(C.TypeURLTest, tag, []string{N.NetworkTCP, N.NetworkUDP}, nil),
		outbound: manager, group: group, logger: log.NewNOPFactory().NewLogger("urltest"),
	}
	for _, member := range group.members {
		s.all = append(s.all, member.Tag())
	}
	manager.members[tag] = s
	return s
}

// restRule is a restGroup as an outbound with two test URLs of one server.
func restRule(t *testing.T, delay time.Duration, members ...*testMember) *URLTest {
	link, _ := testURL(t, delay)
	return asOutbound(restGroup(t, link+","+link+"/2", members...), testGroupTag)
}

func (s *URLTest) testOne(tag string, force bool) MemberTest {
	return TestMember(context.Background(), s.outbound, tag, force)
}

// requireOld holds that the result of a member is the one of the last round.
func requireOld(t *testing.T, group *URLTestGroup, tag string) {
	t.Helper()
	result := group.history.LoadURLTestHistory(tag)
	require.NotNil(t, result)
	require.Greater(t, time.Since(result.Time), restAge-time.Second)
}

func requireTCP(t *testing.T, s *URLTest, tag string) {
	t.Helper()
	waitSettled(t, s.group)
	tcp, _ := selectedTags(s.group)
	require.Equal(t, tag, tcp)
}

func dialSlowlyRefused(wait time.Duration) func(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		select {
		case <-time.After(wait):
			return dialRefused(ctx, network, destination)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// touch starts the rounds of the group, as a connection does. Its last round is of now, so that none
// comes within the test.
func touch(t *testing.T, group *URLTestGroup) {
	group.interval = time.Hour
	group.idleTimeout = time.Hour
	group.started.Store(true)
	group.lastActive.Store(time.Now())
	group.Touch()
	group.access.Lock()
	defer group.access.Unlock()
	require.NotNil(t, group.ticker)
}

// A server that has died while the group rested loses its result, and the group leaves it; one that
// answers has a result of now. Nothing else is tested and the group goes on resting.
func TestMemberOutOfTurn(t *testing.T) {
	dead := newTestMember(C.TypeVLESS, "dead", dialRefused)
	live := newTestMember(C.TypeVLESS, "live", dialWorking)
	s := restRule(t, 0, dead, live)
	require.Equal(t, MemberTest{Result: MemberFailed}, s.testOne("dead", true))
	require.False(t, s.group.alive("dead"))
	require.Equal(t, int32(1), dead.dials.Load(), "its server was not reached: no second URL")
	requireTCP(t, s, "live")
	requireOld(t, s.group, "live")

	test := s.testOne("live", true)
	require.Equal(t, MemberPassed, test.Result)
	result := s.group.history.LoadURLTestHistory("live")
	require.Equal(t, result.Delay, test.Delay)
	require.Less(t, time.Since(result.Time), 5*time.Second)
	require.Equal(t, int32(1), live.dials.Load())
	require.False(t, RoundsRun(s.outbound, "live"), "no rounds start")

	require.Equal(t, MemberTest{Result: MemberNoGroup}, s.testOne("unknown", true))
	s.outbound.(*testOutboundManager).members["alone"] = newTestMember(C.TypeVLESS, "alone", dialWorking)
	require.Equal(t, MemberTest{Result: MemberNoGroup}, s.testOne("alone", true))
	// the tag of the group: what its connections go through
	require.Equal(t, MemberPassed, s.testOne(testGroupTag, true).Result)
	require.Equal(t, int32(2), live.dials.Load())
}

// One URL of the group that is blocked behind a working server takes nothing away.
func TestMemberOutOfTurnBlockedURL(t *testing.T) {
	works, _ := testURL(t, 0)
	blocked := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	t.Cleanup(blocked.Close)
	for _, links := range []string{works + "," + blocked.URL, blocked.URL + "," + works} {
		live := newTestMember(C.TypeVLESS, "live", dialWorking)
		s := asOutbound(restGroup(t, links, live), testGroupTag)
		require.Equal(t, MemberPassed, s.testOne("live", true).Result)
	}
}

// The rule rests on a living server whose delay was renewed, and a third one, not in use and dead,
// is tested: the rule stays, and does not go to a server that has only its old delay and is dead.
// (check-design.md 2.1)
func TestMemberOutOfTurnMovesNoOther(t *testing.T) {
	live := newTestMember(C.TypeVLESS, "live", dialWorking)
	gone := newTestMember(C.TypeVLESS, "gone", dialRefused)
	third := newTestMember(C.TypeVLESS, "third", dialRefused)
	s := restRule(t, 300*time.Millisecond, live, gone, third)
	test := s.testOne("live", true)
	require.Equal(t, MemberPassed, test.Result)
	require.Greater(t, test.Delay, uint16(260), "slower than the old delay of gone by more than the tolerance")
	requireTCP(t, s, "live")
	require.Equal(t, MemberFailed, s.testOne("third", true).Result)
	requireTCP(t, s, "live")
}

// Without force the rounds that run test the member, however old its result is: in a round of 100
// members, 30 of them silent, the results of the others were up to 281 s old at an interval of a
// minute (check-design.md 2.5). At rest nobody does, and one the rounds pass over is tested too.
func TestMemberOutOfTurnLeftToTheRounds(t *testing.T) {
	dead := newTestMember(C.TypeVLESS, "dead", dialRefused)
	live := newTestMember(C.TypeVLESS, "live", dialWorking)
	s := restRule(t, 0, live, dead)
	require.False(t, RoundsRun(s.outbound, testGroupTag))
	touch(t, s.group)
	for _, tag := range []string{testGroupTag, "live", "dead"} {
		require.True(t, RoundsRun(s.outbound, tag), tag)
	}
	require.Equal(t, MemberTest{Result: MemberNotTested}, s.testOne("dead", false))
	require.Zero(t, dead.dials.Load())
	requireOld(t, s.group, "dead")

	s.group.memberDown("dead", time.Now())
	dead.dial = dialWorking
	require.Equal(t, MemberNotTested, s.testOne("dead", false).Result)
	s.group.deadAccess.Lock()
	s.group.state("dead").deadUntil = time.Now().Add(time.Hour)
	s.group.deadAccess.Unlock()
	require.Equal(t, MemberPassed, s.testOne("dead", false).Result, "the rounds pass it over, and it is back")
	require.Equal(t, MemberNotTested, s.testOne("dead", false).Result, "they test it again")

	require.Equal(t, MemberPassed, s.testOne("live", true).Result, "with force")

	// nothing for idle_timeout: the group rests
	idle := restRule(t, 0, newTestMember(C.TypeVLESS, "dead", dialRefused))
	idle.group.interval, idle.group.idleTimeout = 20*time.Millisecond, time.Millisecond
	idle.group.started.Store(true)
	idle.group.lastActive.Store(time.Now())
	idle.group.Touch()
	require.Eventually(t, func() bool { return !RoundsRun(idle.outbound, "dead") }, 5*time.Second, 5*time.Millisecond)
	setResult(idle.group, "dead", 100)
	require.Equal(t, MemberFailed, idle.testOne("dead", false).Result)
}

// No network, or a closed group: nothing is tested and nothing written.
func TestMemberOutOfTurnNotNow(t *testing.T) {
	dead := newTestMember(C.TypeVLESS, "dead", dialRefused)
	s := restRule(t, 0, dead)
	paused := s.group.pause.(*testPause)
	paused.set(true)
	require.Equal(t, MemberTest{Result: MemberNotTested}, s.testOne("dead", true))
	paused.set(false)
	require.NoError(t, s.group.Close())
	require.Equal(t, MemberTest{Result: MemberNotTested}, s.testOne("dead", true))
	require.Zero(t, dead.dials.Load())
	requireOld(t, s.group, "dead")
}

// A caller that stops waiting is told so, and the test goes on. A group that is closed in the middle
// of it (another took its tag) writes nothing, and the caller is not told that the member was
// tested: the result in the history is the old one (check-design.md 2.7 and 5).
func TestMemberOutOfTurnNotFinished(t *testing.T) {
	s := restRule(t, 0, newTestMember(C.TypeVLESS, "dead", dialSlowlyRefused(300*time.Millisecond)))
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	require.Equal(t, MemberTest{Result: MemberNotFinished}, TestMember(ctx, s.outbound, "dead", true))
	requireOld(t, s.group, "dead")
	require.Eventually(t, func() bool { return !s.group.alive("dead") }, 5*time.Second, 5*time.Millisecond)

	s = restRule(t, 0, newTestMember(C.TypeVLESS, "dead", dialSlowlyRefused(300*time.Millisecond)))
	time.AfterFunc(50*time.Millisecond, func() { s.group.Close() })
	require.Equal(t, MemberTest{Result: MemberNotFinished}, s.testOne("dead", true))
	time.Sleep(400 * time.Millisecond)
	requireOld(t, s.group, "dead")
}

// The only server of a tier of fallbacks, a group of its own in the group of the rule, dies: the rule
// goes on to the next tier. With two servers in the tier it goes on with the other one, and does
// not leave the tier for a moment (check-design.md 2.9).
func TestMemberOutOfTurnOfAGroupInAGroup(t *testing.T) {
	for _, tier := range [][]string{{"s1"}, {"s1", "s2"}} {
		link, _ := testURL(t, 0)
		history := urltest.NewHistoryStorage()
		ctx := service.ContextWith[pause.Manager](service.ContextWithPtr(context.Background(), history), &testPause{})
		manager := &testOutboundManager{members: make(map[string]adapter.Outbound)}
		old := time.Now().Add(-restAge)
		build := func(tag string, outbounds, fallbacks []adapter.Outbound) *URLTest {
			group, err := NewURLTestGroup(ctx, manager, log.NewNOPFactory().Logger(), outbounds, fallbacks, link, "", time.Minute, 50, 0, false)
			require.NoError(t, err)
			t.Cleanup(func() { group.Close() })
			group.tag = tag
			group.roundDone.Store(true)
			settle(t, group)
			return asOutbound(group, tag)
		}
		rest := func(tag string, dial func(context.Context, string, M.Socksaddr) (net.Conn, error)) *testMember {
			member := newTestMember(C.TypeVLESS, tag, dial)
			manager.members[tag] = member
			history.StoreURLTestHistory(tag, &adapter.URLTestHistory{Time: old, Delay: 100})
			return member
		}
		main, last := rest("main", dialRefused), rest("last", dialWorking)
		history.StoreURLTestFailure("main", old)
		var servers []*testMember
		for _, tag := range tier {
			servers = append(servers, rest(tag, dialRefused))
		}
		nested := build("fallback-1", members(servers...), nil)
		rule := build("rule", members(main), []adapter.Outbound{nested, last})
		requireTCP(t, rule, "fallback-1")
		require.Equal(t, []*URLTest{nested, rule}, holders(manager, "s1"))

		require.Equal(t, MemberFailed, rule.testOne("s1", true).Result)
		if len(tier) == 1 {
			requireTCP(t, rule, "last")
		} else {
			requireTCP(t, nested, "s2")
			requireTCP(t, rule, "fallback-1")
			require.True(t, rule.group.returnedTCP.IsZero(), "it went away and came back")
		}
		// the rounds of the rule test the servers of the group in it
		require.False(t, RoundsRun(manager, "s1"))
		touch(t, rule.group)
		require.True(t, RoundsRun(manager, "s1"))
		require.True(t, RoundsRun(manager, "fallback-1"))
	}
}

// A round and the test of one of its members at once: one dial.
func TestMemberOutOfTurnWithARound(t *testing.T) {
	dead := newTestMember(C.TypeVLESS, "dead", dialSlowlyRefused(300*time.Millisecond))
	s := restRule(t, 0, dead)
	done := make(chan struct{})
	go func() {
		s.group.CheckOutbounds(s.group.ctx, true)
		close(done)
	}()
	require.Eventually(t, func() bool { return dead.dials.Load() == 1 }, 5*time.Second, time.Millisecond)
	require.Equal(t, MemberFailed, s.testOne("dead", true).Result)
	<-done
	require.Equal(t, int32(1), dead.dials.Load())
}

// Silent members hold the places of the tests of the process, each for up to 15 s. A test somebody
// waits for does not wait behind them; one nobody waits for does.
func TestMemberOutOfTurnPlaces(t *testing.T) {
	live := newTestMember(C.TypeVLESS, "live", dialWorking)
	s := restRule(t, 0, live)
	for range cap(probeSlots) {
		probeSlots <- struct{}{}
	}
	taken := true
	release := func() {
		if taken {
			taken = false
			for range cap(probeSlots) {
				<-probeSlots
			}
		}
	}
	defer release()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	require.Equal(t, MemberNotFinished, TestMember(ctx, s.outbound, "live", false).Result)
	require.Zero(t, live.dials.Load())
	release()
	require.Eventually(t, func() bool { return time.Since(s.group.history.LoadURLTestHistory("live").Time) < restAge/2 }, 5*time.Second, time.Millisecond)

	other := newTestMember(C.TypeVLESS, "other", dialWorking)
	s = restRule(t, 0, other)
	for range cap(probeSlots) {
		probeSlots <- struct{}{}
	}
	taken = true
	ctx, cancel = context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.Equal(t, MemberPassed, TestMember(ctx, s.outbound, "other", true).Result)
}

// A client tests the servers of a rule at rest one by one, and most are silent: the tests of the group
// that follow take one place at a time, and the round of another rule goes on beside them. A server
// that is asked for again meanwhile is tested once.
func TestMemberOutOfTurnLeavesPlacesToTheRounds(t *testing.T) {
	release := make(chan struct{})
	var silent []*testMember
	for i := range 2 * cap(probeSlots) {
		silent = append(silent, newTestMember(C.TypeVLESS, "silent"+strconv.Itoa(i), func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			select {
			case <-release:
			case <-ctx.Done():
			}
			return dialRefused(ctx, network, destination)
		}))
	}
	rest := restRule(t, 0, silent...)
	results := make(chan MemberResult, 2*len(silent))
	for range 2 {
		for _, member := range silent {
			go func() { results <- rest.testOne(member.Tag(), false).Result }()
		}
	}
	dials := func() (count int32) {
		for _, member := range silent {
			count += member.dials.Load()
		}
		return
	}
	require.Eventually(t, func() bool { return dials() > 0 }, 5*time.Second, time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	used := restRule(t, 0, newTestMember(C.TypeVLESS, "live", dialWorking))
	done := make(chan struct{})
	go func() {
		used.group.CheckOutbounds(used.group.ctx, true)
		close(done)
	}()
	var waited bool
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		waited = true
	}
	taken := dials()
	close(release)
	<-done
	require.False(t, waited, "the round waits behind the tests of the client")
	require.Equal(t, int32(1), taken)
	count := make(map[MemberResult]int)
	for range cap(results) {
		count[<-results]++
	}
	require.Equal(t, map[MemberResult]int{MemberFailed: len(silent), MemberNotTested: len(silent)}, count)
	require.Equal(t, int32(len(silent)), dials())
}

// A test that waits for its turn is left to the rounds when they begin, and to nobody when the group ends.
func TestMemberOutOfTurnWaitsForItsTurn(t *testing.T) {
	aloneTurn <- struct{}{}
	taken := true
	defer func() {
		if taken {
			<-aloneTurn
		}
	}()
	member := newTestMember(C.TypeVLESS, "dead", dialRefused)
	closed, touched := restRule(t, 0, member), restRule(t, 0, member)
	results := make(chan MemberTest, 2)
	go func() { results <- closed.testOne("dead", false) }()
	time.Sleep(50 * time.Millisecond)
	closed.Retire()
	require.Equal(t, MemberTest{Result: MemberNotFinished}, <-results)
	go func() { results <- touched.testOne("dead", false) }()
	time.Sleep(50 * time.Millisecond)
	touch(t, touched.group)
	<-aloneTurn
	taken = false
	require.Equal(t, MemberTest{Result: MemberNotTested}, <-results)
	require.Zero(t, member.dials.Load())
}

// The limit of the rounds nobody asked for. A chosen server that is dead fails every test: there is
// one round when it turns silent, and no other. With repeat, one an interval while no outbound
// answers. None while the rounds run.
func TestExtraRound(t *testing.T) {
	dead := newTestMember(C.TypeVLESS, "dead", dialRefused)
	other := newTestMember(C.TypeVLESS, "other", dialWorking)
	s := restRule(t, 0, dead, other)
	group := s.group
	// an hour of asking once a minute: the clock of the group is what moves
	ago := func(by time.Duration) {
		group.epoch = group.epoch.Add(-by)
	}
	extra := func(repeat bool) bool {
		ran := s.ExtraRound(repeat)
		require.Eventually(t, func() bool { return !group.checking.Load() }, 5*time.Second, time.Millisecond)
		if ran {
			require.Eventually(t, func() bool { return group.roundEnd.Load() >= group.lastRound.Load() }, 5*time.Second, time.Millisecond)
			waitSettled(t, group)
		}
		return ran
	}
	ago(restAge)
	require.False(t, extra(false), "nothing has changed")
	require.False(t, extra(true), "an outbound has a result")
	rounds := 0
	for range 60 {
		require.Equal(t, MemberFailed, s.testOne("dead", true).Result)
		if extra(false) {
			rounds++
		}
		ago(group.interval)
	}
	require.Equal(t, 1, rounds)
	require.Less(t, time.Since(group.history.LoadURLTestHistory("other").Time), 5*time.Minute, "the round tested the other one")

	other.dial = dialRefused
	require.Equal(t, MemberFailed, s.testOne("other", true).Result)
	require.True(t, extra(false), "another one has turned silent")
	require.False(t, extra(true), "within an interval of the last")
	ago(group.interval)
	require.False(t, extra(false))
	require.True(t, extra(true), "none answers")
	ago(group.interval)
	other.dial = dialWorking
	require.True(t, extra(true))
	ago(group.interval)
	require.True(t, group.alive("other"))
	require.False(t, extra(true), "one answers again")

	other.dial = dialRefused
	require.Equal(t, MemberFailed, s.testOne("other", true).Result)
	touch(t, group)
	ago(2 * group.interval)
	require.False(t, s.ExtraRound(true), "the rounds run")
}

// A connection to a server that was made past the tester keeps the spacing of the tests of that server.
func TestNoteTest(t *testing.T) {
	saved := probes
	probes = newProber(300 * time.Millisecond)
	defer func() { probes = saved }()
	var at atomic.Int64
	member := newTestMember(C.TypeVLESS, "live", func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		at.Store(time.Now().UnixNano())
		return dialWorking(ctx, network, destination)
	})
	s := restRule(t, 0, member)
	began := time.Now()
	NoteTest(s.outbound, member, began)
	require.Equal(t, MemberPassed, s.testOne("live", true).Result)
	require.GreaterOrEqual(t, time.Unix(0, at.Load()).Sub(began), 300*time.Millisecond)
	NoteTest(s.outbound, member, began) // an earlier one takes nothing away
	probes.access.Lock()
	require.True(t, probes.hops[firstHop(s.outbound, member)].After(began.Add(500*time.Millisecond)))
	probes.access.Unlock()
}
