package urltestgroup

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"

	"github.com/stretchr/testify/require"
)

// storeRound writes what a round of one URL found of a member, at the time at, as the round
// does: the median of the round, and the result.
func storeRound(group *URLTestGroup, tag string, round int64, delay uint16, at time.Time) {
	median := group.history.StoreURLTestSample(tag, round, 1, delay, at)
	group.memberUp(tag, &adapter.URLTestHistory{Time: at, Delay: median})
}

// forgetRounds forgets what the history keeps of the members, the delays of their rounds with it:
// the member in use is compared by the least of those (inUseHistory), and after this by the result
// a test sets.
func forgetRounds(group *URLTestGroup, tags ...string) {
	for _, tag := range tags {
		group.history.DeleteURLTestHistory(tag)
	}
}

func requireChoice(t *testing.T, group *URLTestGroup, tag string) {
	t.Helper()
	tcp, udp := selectedTags(group)
	require.Equal(t, tag, tcp, "TCP")
	require.Equal(t, tag, udp, "UDP")
}

// The member in use whose test its own download delays stays, for TCP and UDP and in the modes
// fastest and loss: it is compared by the least of its delays within the window. What the history
// shows of it is the delay measured. The delays are those of the F98 stand: 45 and 209 ms idle,
// 251 to 273 ms under a download through the first member.
func TestInUseComparedByItsLeast(t *testing.T) {
	for _, mode := range []string{modeFastest, modeLoss} {
		t.Run(mode, func(t *testing.T) {
			a, b := newTestMember(C.TypeSOCKS, "a", dialWorking), newTestMember(C.TypeSOCKS, "b", dialWorking)
			_, group := newModeGroup(t, mode, members(a, b), nil, nil)
			now, step := time.Now(), urltest.LeastWindow/5
			storeRound(group, "a", 1, 45, now.Add(-3*step))
			storeRound(group, "b", 1, 209, now.Add(-3*step))
			settle(t, group)
			requireChoice(t, group, "a")
			for i, delay := range []uint16{262, 273, 251} {
				at := now.Add(time.Duration(i-2) * step)
				storeRound(group, "a", int64(i+2), delay, at)
				storeRound(group, "b", int64(i+2), 209, at)
				settle(t, group)
				requireChoice(t, group, "a")
			}
			require.Equal(t, uint16(251), group.history.LoadURLTestHistory("a").Delay, "the delay measured")
		})
	}
}

// A member in use that really became slower (150 ms more on the way to it, the cost case of the
// F98 stand) is left once its faster rounds are older than the window, and kept while one is in it.
func TestInUseLeftAfterTheWindow(t *testing.T) {
	for name, age := range map[string]time.Duration{"within": urltest.LeastWindow * 4 / 5, "past": urltest.LeastWindow + time.Second} {
		t.Run(name, func(t *testing.T) {
			a, b := newTestMember(C.TypeSOCKS, "a", dialWorking), newTestMember(C.TypeSOCKS, "b", dialWorking)
			_, group := newModeGroup(t, modeFastest, members(a, b), nil, nil)
			now := time.Now()
			storeRound(group, "a", 1, 45, now.Add(-age))
			storeRound(group, "b", 1, 209, now.Add(-age))
			settle(t, group)
			requireChoice(t, group, "a")
			storeRound(group, "a", 2, 307, now.Add(-urltest.LeastWindow/5))
			storeRound(group, "b", 2, 209, now.Add(-urltest.LeastWindow/5))
			storeRound(group, "a", 3, 322, now)
			storeRound(group, "b", 3, 209, now)
			settle(t, group)
			if name == "within" {
				requireChoice(t, group, "a")
			} else {
				requireChoice(t, group, "b")
			}
		})
	}
}

// A candidate is compared by the delay it measures now: one whose delay rose is not taken for the
// faster delay it had within the window, and one whose delay fell is taken at once.
func TestCandidateComparedByItsDelayNow(t *testing.T) {
	a, b := newTestMember(C.TypeSOCKS, "a", dialWorking), newTestMember(C.TypeSOCKS, "b", dialWorking)
	_, group := newModeGroup(t, modeFastest, members(a, b), nil, nil)
	now, step := time.Now(), urltest.LeastWindow/5
	storeRound(group, "a", 1, 200, now.Add(-3*step))
	settle(t, group)
	requireChoice(t, group, "a")
	storeRound(group, "a", 2, 200, now.Add(-2*step))
	storeRound(group, "b", 2, 20, now.Add(-2*step))
	storeRound(group, "a", 3, 200, now.Add(-step))
	storeRound(group, "b", 3, 300, now.Add(-step))
	settle(t, group)
	requireChoice(t, group, "a")
	storeRound(group, "a", 4, 200, now)
	storeRound(group, "b", 4, 100, now)
	settle(t, group)
	requireChoice(t, group, "b")
}

// A member in use that fails is left at once, whatever its least delay; when it answers again its
// window starts over, and the group comes back to it once it is faster by the tolerance.
func TestInUseFailureLeftAtOnce(t *testing.T) {
	a, b := newTestMember(C.TypeSOCKS, "a", dialWorking), newTestMember(C.TypeSOCKS, "b", dialWorking)
	_, group := newModeGroup(t, modeFastest, members(a, b), nil, nil)
	now, step := time.Now(), urltest.LeastWindow/5
	storeRound(group, "a", 1, 45, now.Add(-3*step))
	storeRound(group, "b", 1, 209, now.Add(-3*step))
	storeRound(group, "a", 2, 262, now.Add(-2*step))
	storeRound(group, "b", 2, 209, now.Add(-2*step))
	settle(t, group)
	requireChoice(t, group, "a")
	group.memberDown("a", now.Add(-2*step))
	settle(t, group)
	requireChoice(t, group, "b")
	_, loaded := group.history.LoadURLTestLeast("a", time.Now())
	require.False(t, loaded, "the window of a member that failed")

	storeRound(group, "a", 3, 262, now.Add(-step))
	storeRound(group, "b", 3, 209, now.Add(-step))
	settle(t, group)
	requireChoice(t, group, "b")
	least, _ := group.history.LoadURLTestLeast("a", time.Now())
	require.Equal(t, uint16(262), least)
	storeRound(group, "a", 4, 45, now)
	storeRound(group, "b", 4, 209, now)
	settle(t, group)
	requireChoice(t, group, "a")
}
