package rule

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// timedServer serves the list from the request numbered good on, a failure before, and
// keeps when each request came.
type timedServer struct {
	*httptest.Server
	access sync.Mutex
	times  []time.Time
}

func newTimedServer(t *testing.T, good int) *timedServer {
	server := &timedServer{}
	server.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		server.access.Lock()
		server.times = append(server.times, time.Now())
		number := len(server.times)
		server.access.Unlock()
		if number < good {
			http.Error(w, "not yet", http.StatusBadGateway)
			return
		}
		io.WriteString(w, testSourceSet)
	}))
	t.Cleanup(server.Close)
	return server
}

func (s *timedServer) requests() []time.Time {
	s.access.Lock()
	defer s.access.Unlock()
	return append([]time.Time(nil), s.times...)
}

// startTestUpdater starts an updater of one set with the pauses first and most and the
// longest sleep; the set starts empty when it was never updated.
func startTestUpdater(t *testing.T, url string, lastUpdated time.Time, first, most, sleep time.Duration, now func() time.Time) (*RuleSetUpdater, *RemoteRuleSet) {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	set := newTestRuleSet(url)
	set.ctx = ctx
	set.options.Format = C.RuleSetFormatSource
	set.updateInterval = time.Hour
	set.lastUpdated = lastUpdated
	set.startedEmpty = lastUpdated.IsZero()
	updater := NewRuleSetUpdater(ctx, logger.NOP(), []adapter.RuleSet{set})
	updater.times.retryFirst, updater.times.retryMost, updater.times.longestSleep = first, most, sleep
	if now != nil {
		updater.times.now = now
	}
	updater.Start()
	t.Cleanup(func() { updater.Close() })
	return updater, set
}

// The pause after a failed update doubles with each failure in a row, up to the longest
// one, and is never longer than the update_interval of the set.
func TestRuleSetScheduleFailed(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	var schedule ruleSetSchedule
	var pauses []time.Duration
	times := defaultRuleSetTimes()
	for i := 0; i < 11; i++ {
		schedule.failed(now, 24*time.Hour, times)
		require.Equal(t, now.Add(schedule.retry), schedule.next)
		pauses = append(pauses, schedule.retry)
	}
	require.Equal(t, []time.Duration{
		5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second,
		320 * time.Second, 640 * time.Second, 1280 * time.Second, 30 * time.Minute, 30 * time.Minute,
	}, pauses)
	schedule = ruleSetSchedule{}
	for i := 0; i < 6; i++ {
		schedule.failed(now, time.Minute, times)
	}
	require.Equal(t, time.Minute, schedule.retry)
}

// A set that has a list and whose update failed is tried again after the pauses, not after
// its update_interval; once the list came, the tries stop.
func TestRuleSetUpdaterRetriesAFailedUpdate(t *testing.T) {
	server := newTimedServer(t, 4)
	updater, _ := startTestUpdater(t, server.URL, time.Now(), 40*time.Millisecond, time.Second, time.Hour, nil)
	time.Sleep(100 * time.Millisecond)
	require.Empty(t, server.requests(), "a set that is not due was updated")
	summary, err := updater.UpdateNow(context.Background())
	require.NoError(t, err)
	require.Equal(t, RuleSetUpdateSummary{Total: 1, Failed: 1}, summary)
	require.Eventually(t, func() bool { return len(server.requests()) == 4 }, 3*time.Second, 10*time.Millisecond)
	times := server.requests()
	for i, least := range []time.Duration{40 * time.Millisecond, 80 * time.Millisecond, 160 * time.Millisecond} {
		require.GreaterOrEqual(t, times[i+1].Sub(times[i]), least, "pause %d", i+1)
	}
	time.Sleep(400 * time.Millisecond)
	require.Len(t, server.requests(), 4, "a set that got its list was downloaded again")
}

// A set that never got a list is not tried every few seconds for ever: its pauses grow to
// the longest one.
func TestRuleSetUpdaterNeverLoadedBacksOff(t *testing.T) {
	server := newTimedServer(t, 1000)
	startTestUpdater(t, server.URL, time.Time{}, 20*time.Millisecond, 320*time.Millisecond, time.Hour, nil)
	time.Sleep(1500 * time.Millisecond)
	// 20, 40, 80, 160 ms, then every 320 ms: 5 requests in the first 300 ms, 3 or 4 more
	// in the 1200 ms after
	count := len(server.requests())
	require.GreaterOrEqual(t, count, 7)
	require.LessOrEqual(t, count, 10)
}

// What failed is tried at once when sing-box is on another network.
func TestRuleSetUpdaterNetworkReset(t *testing.T) {
	server := newTimedServer(t, 2)
	updater, _ := startTestUpdater(t, server.URL, time.Time{}, time.Hour, time.Hour, time.Hour, nil)
	require.Eventually(t, func() bool { return len(server.requests()) == 1 }, 3*time.Second, 10*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	require.Len(t, server.requests(), 1)
	updater.ResetNetwork()
	require.Eventually(t, func() bool { return len(server.requests()) == 2 }, 3*time.Second, 10*time.Millisecond, "the network reset did not bring the next try")
	// the list came: a reset brings nothing more
	time.Sleep(100 * time.Millisecond)
	updater.ResetNetwork()
	time.Sleep(200 * time.Millisecond)
	require.Len(t, server.requests(), 2)
}

// The updater reads the clock again before the time it counted at the start: a clock that
// was behind when sing-box started and is set later (a router after a cold boot) makes a
// list due, and it is updated within the longest sleep, not after the wait counted from
// the wrong clock.
func TestRuleSetUpdaterReadsTheClockAgain(t *testing.T) {
	var (
		access sync.Mutex
		ahead  time.Duration
	)
	clock := func() time.Time {
		access.Lock()
		defer access.Unlock()
		return time.Now().Round(0).Add(ahead)
	}
	server := newTimedServer(t, 1)
	// the list was downloaded a day after what the clock says now: the clock is behind
	startTestUpdater(t, server.URL, time.Now().Add(24*time.Hour), time.Hour, time.Hour, 50*time.Millisecond, clock)
	time.Sleep(300 * time.Millisecond)
	require.Empty(t, server.requests())
	// the clock is set: two days later
	access.Lock()
	ahead = 48 * time.Hour
	access.Unlock()
	require.Eventually(t, func() bool { return len(server.requests()) == 1 }, 3*time.Second, 10*time.Millisecond, "the list was not updated after the clock was set")
}
