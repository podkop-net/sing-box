package rule

import (
	"cmp"
	"context"
	"runtime"
	"slices"
	"sync"
	"time"
)

// RuleSetUpdateSummary is what an update of the remote rule-sets came to.
type RuleSetUpdateSummary struct {
	// Total is the number of remote rule-sets.
	Total int
	// Loaded is how many of them got a new list.
	Loaded int
	// Failed is how many could not be downloaded or read.
	Failed int
}

// ruleSetUpdateConcurrency is how many rule-sets an update downloads at once, as many as
// the start does (route.Router): rule-sets that start empty, or that are due together,
// are not fetched one after another.
const ruleSetUpdateConcurrency = 5

// UpdateNow updates every remote rule-set at once, whatever its update_interval, and
// returns what that came to. The update runs where the scheduled ones run, up to
// ruleSetUpdateConcurrency rule-sets at a time; the next scheduled update of each is
// counted from now.
func (u *RuleSetUpdater) UpdateNow(ctx context.Context) (RuleSetUpdateSummary, error) {
	if len(u.ruleSets) == 0 {
		// local rule-sets only: the updater watches their files and runs no loop to ask
		return RuleSetUpdateSummary{}, nil
	}
	reply := make(chan RuleSetUpdateSummary, 1)
	select {
	case u.requests <- reply:
	case <-u.ctx.Done():
		return RuleSetUpdateSummary{}, u.ctx.Err()
	case <-ctx.Done():
		return RuleSetUpdateSummary{}, ctx.Err()
	}
	select {
	case summary := <-reply:
		return summary, nil
	case <-u.ctx.Done():
		return RuleSetUpdateSummary{}, u.ctx.Err()
	case <-ctx.Done():
		return RuleSetUpdateSummary{}, ctx.Err()
	}
}

// The times of the updates.
//
// A set is due one update_interval after it was last downloaded or found up to date, by
// the clock of the wall. A router starts with a clock that may be weeks behind and sets
// it from the network later: a wait counted at the start from that clock ran for as long
// as the clock was wrong, and a list stayed as old (the timer does not see the clock
// change). So the updater never sleeps longer than ruleSetLongestSleep before it reads
// the clock again.
//
// An update that failed is tried again after ruleSetRetryFirst, and after twice as long
// with each failure in a row, up to ruleSetRetryMost and never longer than the
// update_interval. That holds for a set that has a list (it waited a whole
// update_interval, a day by default) and for one that never got one (it was tried every
// 30 s for ever, through every way a download has). The quick tries are for a start
// before the uplink is up; a network reset starts them over at once.
const (
	ruleSetRetryFirst   = 5 * time.Second
	ruleSetRetryMost    = 30 * time.Minute
	ruleSetLongestSleep = time.Hour
)

// ruleSetTimes are the times of an updater: those above, and the clock of the wall.
type ruleSetTimes struct {
	retryFirst   time.Duration
	retryMost    time.Duration
	longestSleep time.Duration
	// now is the time without the monotonic reading: times compared with it are compared
	// by the clock of the wall, which may have been set since they were taken
	now func() time.Time
}

func defaultRuleSetTimes() ruleSetTimes {
	return ruleSetTimes{
		retryFirst:   ruleSetRetryFirst,
		retryMost:    ruleSetRetryMost,
		longestSleep: ruleSetLongestSleep,
		now:          func() time.Time { return time.Now().Round(0) },
	}
}

// ruleSetSchedule is when a set is updated next, and the pause after its last failed
// update (zero: the last update did not fail).
type ruleSetSchedule struct {
	next  time.Time
	retry time.Duration
}

// failed sets the next try after a failed update.
func (s *ruleSetSchedule) failed(now time.Time, interval time.Duration, times ruleSetTimes) {
	if s.retry == 0 {
		s.retry = times.retryFirst
	} else {
		s.retry = min(s.retry*2, times.retryMost)
	}
	if interval > 0 {
		s.retry = min(s.retry, interval)
	}
	s.next = now.Add(s.retry)
}

func (u *RuleSetUpdater) loopUpdate() {
	schedule := make([]ruleSetSchedule, len(u.ruleSets))
	for i, ruleSet := range u.ruleSets {
		schedule[i].next = ruleSet.lastUpdated.Round(0).Add(ruleSet.updateInterval)
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		// an update asked for now takes every rule-set, due or not
		var reply chan RuleSetUpdateSummary
		select {
		case <-u.ctx.Done():
			return
		case <-timer.C:
		case reply = <-u.requests:
		case <-u.networkReset:
			// what failed on the network that is gone is tried on the new one now, the
			// pauses starting over
			for i := range schedule {
				if schedule[i].retry > 0 {
					schedule[i] = ruleSetSchedule{}
				}
			}
		}
		now := u.times.now()
		var loaded bool
		summary := RuleSetUpdateSummary{Total: len(u.ruleSets)}
		var due []int
		for i := range u.ruleSets {
			if reply == nil && now.Before(schedule[i].next) {
				continue
			}
			due = append(due, i)
		}
		results := u.updateAll(due)
		if u.ctx.Err() != nil {
			// closed during the update: nothing recovered is told of a closed box
			return
		}
		now = u.times.now()
		for _, i := range due {
			ruleSet := u.ruleSets[i]
			if results[i].loaded {
				loaded = true
				summary.Loaded++
			} else if results[i].failed {
				summary.Failed++
			}
			if results[i].failed {
				schedule[i].failed(now, ruleSet.updateInterval, u.times)
				continue
			}
			schedule[i] = ruleSetSchedule{next: now.Add(ruleSet.updateInterval)}
			if ruleSet.startedEmpty && !ruleSet.lastUpdated.IsZero() {
				ruleSet.startedEmpty = false
				notifyRuleSetRecovered(ruleSet.logger, ruleSet.tag)
			}
		}
		if reply != nil {
			reply <- summary
		}
		// the old list is garbage once a new one is loaded; a failed or not-modified
		// update leaves nothing to collect
		if loaded {
			runtime.GC()
		}
		timer.Reset(min(waitUntilNext(schedule, u.times.now()), u.times.longestSleep))
	}
}

// ResetNetwork tells the updater that sing-box is on another network: the sets whose
// last update failed are tried now.
func (u *RuleSetUpdater) ResetNetwork() {
	select {
	case u.networkReset <- struct{}{}:
	default:
	}
}

// updateResult is what one update of a rule-set came to.
type updateResult struct {
	loaded bool
	failed bool
}

// heavyRuleSetSize is the size of a list from which its update waits for the update of
// any other such list (podkop-engine): the download holds the list, the parse builds the
// next one beside the one in use, and the save writes it; big lists updated together took
// all of that at once. Small lists, and those that hold nothing yet, go together as before.
const heavyRuleSetSize = 1 << 20

// updateAll updates the rule-sets of the indexes, ruleSetUpdateConcurrency at a time and
// the big ones one at a time, and returns what each came to, by index. A rule-set is
// touched by one goroutine only.
func (u *RuleSetUpdater) updateAll(indexes []int) []updateResult {
	results := make([]updateResult, len(u.ruleSets))
	slots := make(chan struct{}, ruleSetUpdateConcurrency)
	heavy := make(chan struct{}, 1)
	isHeavy := func(i int) bool {
		return u.ruleSets[i].contentSize.Load() >= heavyRuleSetSize
	}
	// the small ones first: big ones waiting for each other hold slots meanwhile
	indexes = slices.Clone(indexes)
	slices.SortStableFunc(indexes, func(left int, right int) int {
		return cmp.Compare(boolOrder(isHeavy(left)), boolOrder(isHeavy(right)))
	})
	var group sync.WaitGroup
	for _, i := range indexes {
		group.Add(1)
		slots <- struct{}{}
		go func(i int) {
			defer group.Done()
			defer func() { <-slots }()
			if isHeavy(i) {
				heavy <- struct{}{}
				defer func() { <-heavy }()
			}
			ruleSet := u.ruleSets[i]
			failures := ruleSet.failures
			results[i].loaded = ruleSet.updateOnce()
			results[i].failed = !results[i].loaded && ruleSet.failures > failures
		}(i)
	}
	group.Wait()
	return results
}

func boolOrder(value bool) int {
	if value {
		return 1
	}
	return 0
}

func waitUntilNext(schedule []ruleSetSchedule, now time.Time) time.Duration {
	next := schedule[0].next
	for _, set := range schedule[1:] {
		if set.next.Before(next) {
			next = set.next
		}
	}
	wait := next.Sub(now)
	if wait < 0 {
		return 0
	}
	return wait
}
