package urltestgroup

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// fallenStand is a group whose outbounds answer only while they are up, with a block
// fallback; the order in which the outbounds were dialed is kept.
type fallenStand struct {
	group  *URLTestGroup
	test   *URLTest
	up     map[string]*atomic.Bool
	member map[string]*testMember
	access sync.Mutex
	dialed []string
	at     []time.Time
}

func (s *fallenStand) order() []string {
	s.access.Lock()
	defer s.access.Unlock()
	return append([]string(nil), s.dialed...)
}

func (s *fallenStand) times() []time.Time {
	s.access.Lock()
	defer s.access.Unlock()
	return append([]time.Time(nil), s.at...)
}

// newFallenStand makes the group with the outbounds tags, none of them up. The floor of
// its tests is 20 ms, growing to 200 ms; the rounds of a block fallback (30 s and later)
// and the periodic ones (10 minutes) do not come within a test.
func newFallenStand(t *testing.T, tags ...string) *fallenStand {
	link, _ := testURL(t, 0)
	stand := &fallenStand{up: make(map[string]*atomic.Bool), member: make(map[string]*testMember)}
	manager := &testOutboundManager{members: make(map[string]adapter.Outbound)}
	var outbounds []adapter.Outbound
	for _, tag := range tags {
		up := new(atomic.Bool)
		member := newTestMember(C.TypeSOCKS, tag, func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			stand.access.Lock()
			stand.dialed = append(stand.dialed, tag)
			stand.at = append(stand.at, time.Now())
			stand.access.Unlock()
			if !up.Load() {
				return nil, errors.New("down")
			}
			return dialWorking(ctx, network, destination)
		})
		stand.up[tag], stand.member[tag] = up, member
		manager.members[tag] = member
		outbounds = append(outbounds, member)
	}
	block := newTestMember(C.TypeBlock, "block", dialRefused)
	manager.members["block"] = block
	ctx := service.ContextWithPtr(context.Background(), urltest.NewHistoryStorage())
	group, err := NewURLTestGroup(ctx, manager, log.NewNOPFactory().Logger(), outbounds, members(block), link, "", 10*time.Minute, 50, 0, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = group.Close() })
	group.fallen.floorFirst, group.fallen.floorMost = 20*time.Millisecond, 200*time.Millisecond
	group.lastActive.Store(time.Now())
	stand.group = group
	stand.test = &URLTest{group: group, logger: log.NewNOPFactory().NewLogger("urltest")}
	return stand
}

// fall runs the round that finds every outbound down: the choice is block.
func (s *fallenStand) fall(t *testing.T) {
	t.Helper()
	s.group.CheckOutbounds(s.group.ctx, true)
	tcp, _ := selectedTags(s.group)
	require.Equal(t, "block", tcp)
	s.access.Lock()
	s.dialed, s.at = nil, nil
	s.access.Unlock()
}

// connections keeps connections coming to the group until the test ends or stop is called.
func (s *fallenStand) connections(t *testing.T) (stop func()) {
	done := make(chan struct{})
	var once sync.Once
	stop = func() { once.Do(func() { close(done) }) }
	t.Cleanup(stop)
	go func() {
		for {
			select {
			case <-done:
				return
			case <-time.After(5 * time.Millisecond):
				s.group.fallenDial()
			}
		}
	}()
	return stop
}

// While block is the choice and connections come, the outbounds are tested one after
// another, and the first that answers is taken at once: not at the round that follows a
// block fallback half a minute later. A round of all the members follows.
func TestFallenGroupTakesTheFirstOutboundThatAnswers(t *testing.T) {
	stand := newFallenStand(t, "a", "b")
	stand.fall(t)
	time.Sleep(300 * time.Millisecond)
	require.Empty(t, stand.order(), "without a connection nothing is tested")

	stop := stand.connections(t)
	require.Eventually(t, func() bool { return len(stand.order()) >= 2 }, 5*time.Second, 5*time.Millisecond)
	require.Equal(t, []string{"a", "b"}, stand.order()[:2], "one after another, in the order of the list")
	tcp, _ := selectedTags(stand.group)
	require.Equal(t, "block", tcp)

	started := time.Now()
	stand.up["b"].Store(true)
	require.Eventually(t, func() bool {
		tcp, _ := selectedTags(stand.group)
		return tcp == "b"
	}, 10*time.Second, 5*time.Millisecond)
	// the tests of one member are hopSpacing apart at least, so b is asked again within it
	require.Less(t, time.Since(started), blockRetryFirst/2, "found by the tests of the fallen group, not by the round of the block fallback")
	stop()
	// the round that follows tests a as well; then nothing more is tested
	waitSettled(t, stand.group)
	require.Eventually(t, func() bool { return !stand.group.checking.Load() && !stand.group.fallen.running.Load() }, 10*time.Second, 5*time.Millisecond)
	count := len(stand.order())
	time.Sleep(300 * time.Millisecond)
	require.Equal(t, count, len(stand.order()))
	require.NotNil(t, stand.group.history.LoadURLTestHistory("b"))
	require.Nil(t, stand.group.history.LoadURLTestHistory("a"))
}

// One connection brings one test: without another since it began, the tests stop.
func TestFallenGroupStopsWithoutConnections(t *testing.T) {
	stand := newFallenStand(t, "a", "b")
	stand.fall(t)
	stand.group.fallenDial()
	require.Eventually(t, func() bool { return len(stand.order()) == 1 }, 5*time.Second, 5*time.Millisecond)
	require.Eventually(t, func() bool { return !stand.group.fallen.running.Load() }, 5*time.Second, 5*time.Millisecond)
	time.Sleep(300 * time.Millisecond)
	require.Equal(t, []string{"a"}, stand.order())
	// the next connection starts them again, with the next outbound
	stand.group.fallenDial()
	require.Eventually(t, func() bool { return len(stand.order()) == 2 }, 5*time.Second, 5*time.Millisecond)
	require.Equal(t, []string{"a", "b"}, stand.order())
}

// Tests that fail at once follow each other at the floor, which doubles up to its most: a
// server that refuses is not asked every moment.
func TestFallenGroupPace(t *testing.T) {
	// six outbounds, each asked once: two tests of one are hopSpacing apart, which is not
	// what is measured here
	stand := newFallenStand(t, "a", "b", "c", "d", "e", "f")
	stand.fall(t)
	stand.connections(t)
	require.Eventually(t, func() bool { return len(stand.times()) >= 6 }, 10*time.Second, 5*time.Millisecond)
	times := stand.times()
	for i, least := range []time.Duration{20, 40, 80, 160, 200} {
		gap := times[i+1].Sub(times[i])
		require.GreaterOrEqual(t, gap, least*time.Millisecond-time.Millisecond, "between tests %d and %d", i+1, i+2)
	}
	require.Equal(t, []string{"a", "b", "c", "d", "e", "f"}, stand.order()[:6])
}

// The outbound the choice left for the fallback is asked first.
func TestFallenGroupBeginsWithTheOutboundItLeft(t *testing.T) {
	stand := newFallenStand(t, "a", "b", "c")
	group := stand.group
	group.roundDone.Store(true)
	setResult(group, "a", 100)
	setResult(group, "b", 20)
	setResult(group, "c", 100)
	group.performUpdateCheck()
	tcp, _ := selectedTags(group)
	require.Equal(t, "b", tcp)
	for _, tag := range []string{"a", "b", "c"} {
		setResult(group, tag, 0)
	}
	group.performUpdateCheck()
	tcp, _ = selectedTags(group)
	require.Equal(t, "block", tcp)
	stand.connections(t)
	require.Eventually(t, func() bool { return len(stand.order()) >= 3 }, 10*time.Second, 5*time.Millisecond)
	require.Equal(t, []string{"b", "a", "c"}, stand.order()[:3])
}

// A fallback that is the choice while an outbound answers (it is frozen, or the choice has
// not been made again yet) is no fallen group: nothing is tested.
func TestFallenGroupNotWhileAnOutboundAnswers(t *testing.T) {
	stand := newFallenStand(t, "a", "b")
	stand.fall(t)
	setResult(stand.group, "a", 100)
	stand.connections(t)
	time.Sleep(300 * time.Millisecond)
	require.Empty(t, stand.order())
	require.False(t, stand.group.fallenNow())
}

// A connection the group dials to its block fallback starts the tests; the dial of a test
// does not.
func TestFallenGroupStartedByADial(t *testing.T) {
	stand := newFallenStand(t, "a", "b")
	stand.fall(t)
	_, err := stand.test.DialContext(urltest.ContextWithTest(context.Background()), N.NetworkTCP, M.ParseSocksaddr("192.0.2.1:443"))
	require.Error(t, err)
	time.Sleep(200 * time.Millisecond)
	require.Empty(t, stand.order(), "the dial of a test is no connection")
	_, err = stand.test.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("192.0.2.1:443"))
	require.Error(t, err, "block refuses")
	require.Eventually(t, func() bool { return len(stand.order()) >= 1 }, 5*time.Second, 5*time.Millisecond)
	require.Equal(t, "a", stand.order()[0])
}
