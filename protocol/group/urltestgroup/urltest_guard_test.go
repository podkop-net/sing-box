package urltestgroup

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

// restAge is how old the results of a restGroup are.
const restAge = 8 * time.Minute

// restGroup is a group at rest: its rounds ended restAge ago and left the members a delay of 100
// ms, 200 ms and so on, in their order.
func restGroup(t *testing.T, link string, members ...*testMember) *URLTestGroup {
	t.Helper()
	history := urltest.NewHistoryStorage()
	manager := &testOutboundManager{members: make(map[string]adapter.Outbound)}
	outbounds := make([]adapter.Outbound, len(members))
	old := time.Now().Add(-restAge)
	for i, member := range members {
		outbounds[i], manager.members[member.Tag()] = member, member
		history.StoreURLTestSample(member.Tag(), 1, 2, uint16(100+100*i), old)
		history.StoreURLTestHistory(member.Tag(), &adapter.URLTestHistory{Time: old, Delay: uint16(100 + 100*i)})
	}
	ctx := service.ContextWith[pause.Manager](service.ContextWithPtr(context.Background(), history), &testPause{})
	group, err := NewURLTestGroup(ctx, manager, log.NewNOPFactory().Logger(), outbounds, nil, "", "", time.Minute, 50, 0, false)
	require.NoError(t, err)
	t.Cleanup(func() { group.Close() })
	group.links = strings.Split(link, ",")
	group.tag = testGroupTag
	group.roundDone.Store(true)
	settle(t, group)
	require.Equal(t, members[0].Tag(), group.selectedOutboundTCP.Load().Tag())
	return group
}

// renew gives a member the result of a test of now.
func renew(group *URLTestGroup, tag string, delay uint16) {
	group.memberUp(tag, &adapter.URLTestHistory{Time: time.Now(), Delay: delay})
}

// The group rests on a member that answers, slower than minutes ago. The other one has only an old
// delay and is dead by now: no selection goes to it, one that a client's test of any member asks
// for neither. A result of now is compared as ever.
func TestSelectionKeepsAnAnsweringMemberFromOldResults(t *testing.T) {
	live := newTestMember(C.TypeVLESS, "live", dialWorking)
	gone := newTestMember(C.TypeVLESS, "gone", dialRefused)
	group := restGroup(t, "", live, gone)
	renew(group, "live", 400)
	group.requestUpdateCheck()
	waitSettled(t, group)
	tcp, udp := selectedTags(group)
	require.Equal(t, "live", tcp)
	require.Equal(t, "live", udp)

	renew(group, "gone", 200)
	group.performUpdateCheck()
	tcp, _ = selectedTags(group)
	require.Equal(t, "gone", tcp, "a faster one with a result of now is taken")

	// a member in use that answers no more is left, whatever the age of the other's result
	group = restGroup(t, "", live, gone)
	group.memberDown("live", time.Now())
	group.performUpdateCheck()
	tcp, _ = selectedTags(group)
	require.Equal(t, "gone", tcp)
}

// A round of many members, some of them silent, takes minutes: the member in use may be tested at
// its end and a faster one at its beginning. They are of one round, and are compared.
func TestSelectionComparesTheResultsOfALongRound(t *testing.T) {
	used := newTestMember(C.TypeVLESS, "used", dialWorking)
	faster := newTestMember(C.TypeVLESS, "faster", dialWorking)
	for _, running := range []bool{false, true} {
		group := restGroup(t, "", used, faster)
		group.epoch = time.Now().Add(-time.Hour)
		now := time.Now()
		group.history.StoreURLTestHistory("used", &adapter.URLTestHistory{Time: now.Add(-10 * time.Second), Delay: 400})
		group.history.StoreURLTestHistory("faster", &adapter.URLTestHistory{Time: now.Add(-235 * time.Second), Delay: 100})
		group.lastRound.Store(int64(now.Add(-240 * time.Second).Sub(group.epoch)))
		if running {
			group.checking.Store(true)
		} else {
			group.roundEnd.Store(int64(now.Add(-5 * time.Second).Sub(group.epoch)))
		}
		group.performUpdateCheck()
		tcp, _ := selectedTags(group)
		require.Equal(t, "faster", tcp, "the round runs: %v", running)
		group.checking.Store(false)

		// the round ended long ago: a test of the member in use alone is of another time
		group = restGroup(t, "", used, faster)
		group.epoch = now.Add(-time.Hour)
		group.history.StoreURLTestHistory("used", &adapter.URLTestHistory{Time: now, Delay: 400})
		group.lastRound.Store(int64(now.Add(-restAge - time.Minute).Sub(group.epoch)))
		group.roundEnd.Store(int64(now.Add(-restAge).Sub(group.epoch)))
		group.performUpdateCheck()
		tcp, _ = selectedTags(group)
		require.Equal(t, "used", tcp)
	}
}
