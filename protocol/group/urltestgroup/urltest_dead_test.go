package urltestgroup

import (
	"context"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// A selection does not wait for a download test: the test of the member it would switch to
// runs on its own, the member in use stays meanwhile, and when that one goes down it is
// left at once, while the test still runs. Before, the selection held the lock of the group
// for the whole test, and the one that leaves a dead member waited behind it.
func TestSelectionDoesNotWaitForDownloadTest(t *testing.T) {
	full := newDownloadServer(t, "full")
	slow := newDownloadServer(t, "stall")
	a := newTestMember(C.TypeVLESS, "a", dialTo(full))
	b := newTestMember(C.TypeVLESS, "b", dialTo(slow))
	c := newTestMember(C.TypeVLESS, "c", dialTo(full))
	_, group := newTestURLTest(t, full.URL, a, b, c)
	t.Cleanup(func() { group.Close() })
	group.downloadLink = full.URL
	// b becomes the fastest by more than the tolerance: its download test stalls for the time
	// limit of the test, 15 s
	setResult(group, "a", 200)
	setResult(group, "b", 1)
	started := time.Now()
	group.performUpdateCheck()
	require.Less(t, time.Since(started), time.Second, "the selection waited for the download test")
	require.Equal(t, "a", group.selectedOutboundTCP.Load().Tag(), "the member in use stays while the candidate is tested")
	require.True(t, group.downloadTestRuns("b"))
	// the member in use goes down while the test of b runs
	setResult(group, "a", 0)
	started = time.Now()
	group.performUpdateCheck()
	require.Less(t, time.Since(started), time.Second, "the selection that leaves a dead member waited for the download test")
	require.NotEqual(t, "a", group.selectedOutboundTCP.Load().Tag())
	require.True(t, group.downloadTestRuns("b"), "the test still runs")
}

// A member that stays down is passed over by the periodic rounds: after two failed rounds
// for one round, then for three, while another outbound answers. A forced round tests it,
// and so does every round while no outbound answers.
func TestDeadMemberRests(t *testing.T) {
	link, _ := testURL(t, 0)
	var deadDown atomic.Bool
	deadDown.Store(true)
	live := newTestMember(C.TypeVLESS, "live", dialWorking)
	dead := newTestMember(C.TypeVLESS, "dead", func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		if deadDown.Load() {
			return nil, syscall.ECONNREFUSED
		}
		return dialWorking(ctx, network, destination)
	})
	_, group := newTestURLTest(t, link, live, dead)
	t.Cleanup(func() { group.Close() })
	setResult(group, "dead", 0)
	round := func(force bool) int32 {
		before := dead.dials.Load()
		_, err := group.urlTestMembers(context.Background(), group.members, urlTestConcurrency, force, true)
		require.NoError(t, err)
		return dead.dials.Load() - before
	}
	// each round is a round later for the group: its members rest by the clock
	later := func() {
		group.deadAccess.Lock()
		group.states.Range(func(_, value any) bool {
			if state := value.(*memberState); !state.deadUntil.IsZero() {
				state.deadUntil = state.deadUntil.Add(-group.interval)
			}
			return true
		})
		group.deadAccess.Unlock()
	}
	var tested []int32
	for range 10 {
		// the rounds of the schedule are not forced: their own rule of freshness is taken
		// out of the way by an old result of the live member
		group.history.StoreURLTestHistory("live", &adapter.URLTestHistory{Time: time.Now().Add(-2 * group.interval), Delay: 10})
		tested = append(tested, round(false))
		later()
	}
	// rounds 1 and 2 test it (its server is not reached: one test a round), then it rests
	// for 1 round, is tested, rests for 3, is tested, rests for 7
	require.Equal(t, []int32{1, 1, 0, 1, 0, 0, 0, 1, 0, 0}, tested)
	require.Equal(t, int32(1), round(true), "a forced round tests every member")

	// no outbound answers: every round tests it
	setResult(group, "live", 0)
	live.dial = dialRefused
	for range 3 {
		require.Equal(t, int32(1), round(false))
		later()
	}
	// the outbound in use is held by the download test (throttled, taken for want of
	// another): every round tests the one that is down, which is what the group waits for
	live.dial = dialWorking
	require.Equal(t, int32(1), round(true))
	require.NotNil(t, group.history.LoadURLTestHistory("live"))
	group.selectedOutboundTCP.Store(live)
	for range 4 {
		group.history.StoreURLTestHistory("live", &adapter.URLTestHistory{Time: time.Now().Add(-2 * group.interval), Delay: 10})
		round(false)
		later()
	}
	group.deadAccess.Lock()
	rests := !group.state("dead").deadUntil.IsZero()
	group.deadAccess.Unlock()
	require.True(t, rests, "the control: it rests again while the outbound in use is not held")
	group.setFrozen("live", time.Now(), true)
	for range 3 {
		group.history.StoreURLTestHistory("live", &adapter.URLTestHistory{Time: time.Now().Add(-2 * group.interval), Delay: 10})
		require.Equal(t, int32(1), round(false))
	}
	group.setFrozen("live", time.Time{}, false)

	// it is back: the next test finds it, and it rests no more
	deadDown.Store(false)
	require.Equal(t, int32(1), round(true))
	require.NotNil(t, group.history.LoadURLTestHistory("dead"))
	group.deadAccess.Lock()
	resting := group.state("dead").deadRounds != 0
	group.deadAccess.Unlock()
	require.False(t, resting)
}

// A member that rests from the rounds passes a test outside them, the group takes it, and it dies
// again without a word: the next round tests it, and it begins its rest anew.
func TestRestEndsWithAPassedTest(t *testing.T) {
	link, _ := testURL(t, 0)
	back := newTestMember(C.TypeVLESS, "back", dialRefused)
	other := newTestMember(C.TypeVLESS, "other", dialWorking)
	group := restGroup(t, link, back, other)
	aged := func(tag string, delay uint16) {
		// not the delays of the rounds here, which the one in use would be compared by
		group.history.DeleteURLTestHistory(tag)
		group.history.StoreURLTestHistory(tag, &adapter.URLTestHistory{Time: time.Now().Add(-group.interval), Delay: delay})
	}
	group.memberDown("back", time.Now())
	for range 4 {
		aged("other", 200)
		group.CheckOutbounds(group.ctx, false)
		group.deadAccess.Lock()
		if group.state("back").deadRounds < 4 {
			group.state("back").deadUntil = time.Time{}
		}
		group.deadAccess.Unlock()
	}
	back.dials.Store(0)
	aged("other", 200)
	group.CheckOutbounds(group.ctx, false)
	require.Zero(t, back.dials.Load(), "the control: it rests")

	// as a client of the Clash API stores it
	aged("other", 200)
	aged("back", 20)
	group.performUpdateCheck()
	tcp, _ := selectedTags(group)
	require.Equal(t, "back", tcp)
	group.CheckOutbounds(group.ctx, false)
	require.Equal(t, int32(1), back.dials.Load())
	tcp, _ = selectedTags(group)
	require.Equal(t, "other", tcp)
	group.deadAccess.Lock()
	defer group.deadAccess.Unlock()
	require.Equal(t, 1, group.state("back").deadRounds)
}
