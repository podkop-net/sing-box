package urltestgroup

import (
	"context"
	"errors"
	"github.com/sagernet/sing-box/protocol/group"
	"net/url"
	"os"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

// The download test (podkop-engine).
//
// The URL test asks for a few hundred bytes, and a server behind a DPI that freezes every
// connection after ~16 KB passes it with a good delay: the group selects a member through
// which nothing but small requests works. So before the group switches to a member, it
// downloads urltest.DownloadTestSize through it (urltest.DownloadTest). A member whose
// download stopped on the way is passed over, and tried again once a test result of it
// has come that is newer than the freeze: at the next round after the first stop, and
// after twice as many rounds each time it stops again (frozenRounds). A member whose
// download came whole and throttled (urltest.DownloadResult.Slow: the bytes after the
// first 20 KiB at 20 KB/s or less) is held the same way, with one difference: it carries
// connections, slowly, so it is passed over only while another outbound is neither frozen
// nor slow, and no fallback is taken in its place. A test that could
// not run (the URL answers with a status, a short body, nothing) says nothing about the
// member and holds it back from nothing; it is logged, as the URL is the user's. The
// member in use is tested when it was taken as the last resort, frozen, and when its
// connections stop the way a frozen one's do (urltest_stalled.go).
//
// The test runs on its own (startDownloadTest), not in the selection: the selection is
// made under the lock of the group, and a test takes up to its time limit, 15 s, for each
// member that stays frozen, one after another, while every other selection waited behind
// it, the one that leaves a member that just died among them. The selection that wants a
// test starts it, keeps the member in use (or, when that one is down, takes the best that
// is not known to be frozen), and is made again when the test is done, with its result.
//
// The test URL is the group's download_url; a group without the option takes
// SING_BOX_URLTEST_DOWNLOAD_URL (the init script sets it from /etc/config/sing-box), and an
// empty download_url turns the test off for the group. Without either nothing changes.
// An environment value the test could not use is no reason to refuse the start: the
// group warns once and goes without the test.

var (
	downloadTestLink    = os.Getenv("SING_BOX_URLTEST_DOWNLOAD_URL")
	downloadTestTimeout = C.TCPTimeout
)

// groupDownloadLink is the download test URL of a group with the download_url option
// downloadURL (nil when absent). A URL the test could not use is a configuration error,
// which sing-box check reports: an http or https URL with a host.
func groupDownloadLink(downloadURL *string) (string, error) {
	if downloadURL == nil {
		return downloadTestLink, nil
	}
	link := *downloadURL
	if link == "" {
		return "", nil
	}
	err := checkDownloadLink("download_url", link)
	if err != nil {
		return "", err
	}
	return link, nil
}

// checkDownloadLink tells whether the download test can use link, the value of the
// setting name.
func checkDownloadLink(name string, link string) error {
	linkURL, err := url.Parse(link)
	if err != nil {
		return E.Cause(err, "parse ", name)
	}
	if (linkURL.Scheme != "http" && linkURL.Scheme != "https") || linkURL.Hostname() == "" {
		return E.New(name, ": an http or https URL with a host expected: ", link)
	}
	return nil
}

// selectTested chooses the TCP member as Select does, except that a member the group would
// switch to first passes the download test, and in the mode loss is first probed for loss
// when it has no fresh count (podkop-engine). Both run in the background: the member in use
// stays meanwhile, and the test or the probe asks for a selection when it is done. When no
// candidate has passed, a current member with a test result stays; without one, the best
// member that is not known to be frozen is taken, tested or not, and the plain choice when
// all are: a member frozen after 16 KB carries small requests, a dead one none.
func (g *URLTestGroup) selectTested() (adapter.Outbound, bool) {
	if g.downloadLink == "" && g.mode != modeLoss {
		return g.Select(N.NetworkTCP)
	}
	current := g.selectedOutboundTCP.Load()
	// first without the outbounds whose download was slow; when that leaves none, they are
	// what there is: a throttled server carries connections, a fallback is for a group none
	// of whose outbounds does
	candidate, exists := g.selectAmong(N.NetworkTCP, g.skipHeld())
	if !exists || candidate == nil || g.isFallback(candidate) {
		candidate, exists = g.selectAmong(N.NetworkTCP, g.skipFrozen())
	}
	if candidate != nil && exists && g.mayTake(candidate, current) {
		return candidate, true
	}
	if current != nil && g.alive(group.RealTag(current, N.NetworkTCP)) {
		return current, true
	}
	if candidate != nil && exists {
		// the member in use is down: the best that is not known to be frozen, tested or not
		return candidate, true
	}
	return g.Select(N.NetworkTCP)
}

// mayTake tells whether the selection may take the candidate now: it is the member in use
// and no test of it is due, or what a switch to it waits for is done. What is due is
// started here, in the background.
func (g *URLTestGroup) mayTake(candidate adapter.Outbound, current adapter.Outbound) bool {
	if candidate.Type() == C.TypeBlock {
		// a block fallback downloads nothing: it refuses (podkop-engine)
		return true
	}
	tag := group.RealTag(candidate, N.NetworkTCP)
	if candidate == current {
		if _, wasFrozen := g.frozenAt(tag); !wasFrozen {
			return true
		}
		// the member in use was taken as the last resort, frozen, and a newer result made
		// it a candidate again: it is tested, or it would keep out, by the tolerance, a
		// member that has recovered meanwhile
	}
	// a member in use that is down is left at once, without a probe, as before
	currentAlive := current != nil && !g.isFallback(current) && g.memberAlive(current)
	// the switch waits for a count of the candidate: the member in use stays until the probe
	// is done, and the selection then runs again with what it counted. A fallback is chosen by
	// its place in the list, whatever it loses: nothing to wait for
	waits := g.mode == modeLoss && currentAlive && candidate != current && !g.isFallback(candidate)
	if waits && g.switchProbeRuns(tag) {
		// without another download test: the selection after the probe makes the one before
		// the switch
		return false
	}
	if g.downloadLink != "" && !g.downloadTested(tag) {
		// its result is for the selection the test asks for when it is done: a stop freezes
		// the member, which is then passed over
		g.startDownloadTest(tag, candidate, func() bool { return g.downloadTested(tag) })
		return false
	}
	if waits && g.needsSwitchProbe(tag) {
		g.startSwitchProbe(tag, candidate)
		return false
	}
	return true
}

// downloadTestTime is how long a download test may run before a selection stops waiting for
// its result: its time limit, and the wait for the first server of the member before it
// (probes.waitHop), which is bounded by the same.
func (g *URLTestGroup) downloadTestTime() time.Duration {
	return 2 * g.downloadTimeout
}

// downloadTestRuns tells whether a download test of a member runs. One that did not end
// within its time (a dial that does not end with its context) is waited for no longer.
func (g *URLTestGroup) downloadTestRuns(tag string) bool {
	started, running := g.state(tag).downloadTest.load()
	return running && time.Since(started) < g.downloadTestTime()
}

// downloadTested tells whether the member has been through a download test that did not
// stop since its last URL test: the test before a switch to it has been made. One whose
// test runs is not tested yet. A test that could not run counts as one that passed: it holds
// the member back from nothing, and is not made again for the same test result.
func (g *URLTestGroup) downloadTested(tag string) bool {
	history := g.history.LoadURLTestHistory(tag)
	if history == nil {
		return false
	}
	if result, known := g.history.LoadDownloadResult(tag); known && !result.Stopped && result.At.After(history.Time) {
		return true
	}
	unsure, tested := g.state(tag).downloadUnsure.load()
	return tested && unsure.After(history.Time)
}

// frozenNow tells whether the member is frozen: it failed the download test and has no test
// result newer than its freeze. Such a member is passed over, and no test of it is due.
func (g *URLTestGroup) frozenNow(tag string) bool {
	frozenAt, isFrozen := g.frozenAt(tag)
	if !isFrozen {
		return false
	}
	history := g.history.LoadURLTestHistory(tag)
	return history == nil || !history.Time.After(frozenAt)
}

// downloadTestedWithin tells whether the member passed the download test within the time
// and is not frozen since, or a test of it could not run within it: such a test is not made
// again at every selection.
func (g *URLTestGroup) downloadTestedWithin(tag string, within time.Duration) bool {
	if _, isFrozen := g.frozenAt(tag); isFrozen {
		return false
	}
	if result, known := g.history.LoadDownloadResult(tag); known && !result.Stopped && time.Since(result.At) < within {
		return true
	}
	unsure, tested := g.state(tag).downloadUnsure.load()
	return tested && time.Since(unsure) < within
}

// startDownloadTest runs the download test of a member in the background, and asks for a
// selection once it is done. One test of a member at a time. A download that stopped
// freezes the member as of the start of the test: a URL test that passed while the
// download ran (the round forced by a change of the network, which also cut this download)
// is a newer result and brings the member back. tested is what the caller asked before it
// came here: a test that ended between that look and this start has left its result (a
// pass, or the freeze of the member), and is not made twice.
func (g *URLTestGroup) startDownloadTest(tag string, member adapter.Outbound, tested func() bool) {
	started := time.Now()
	state := g.state(tag)
	if earlier, began := state.downloadTest.begin(started); !began {
		if g.downloadTestRuns(tag) || !state.downloadTest.replace(earlier, started) {
			return
		}
	}
	if tested() || g.frozenNow(tag) {
		state.downloadTest.end(started)
		// the selection that test asked for takes its result
		return
	}
	g.downloadsStarted.Add(1)
	go func() {
		// counted as ended once the selection is asked for: whoever waits for the group to
		// settle (the tests) finds either the test running or the selection due
		defer g.downloadsEnded.Add(1)
		switch g.downloadTest(tag, member) {
		case downloadTestStopped:
			g.setFrozen(tag, started, false)
		case downloadTestSlow:
			g.setFrozen(tag, started, true)
			state.downloadUnsure.clear()
		case downloadTestUnsure:
			g.setFrozen(tag, time.Time{}, false)
			state.downloadUnsure.store(time.Now())
		default:
			g.setFrozen(tag, time.Time{}, false)
			state.downloadUnsure.clear()
		}
		// before the selection it asks for, which would take it for one that runs
		state.downloadTest.end(started)
		if g.ctx.Err() == nil {
			g.requestUpdateCheck()
		}
	}()
}

// selectionPending reports whether the selected member has lost its test result and the
// selection that leaves it has not been made yet (it waits for its turn behind the lock of
// the group): connections then go by the plain choice instead of a member known to be down.
func (g *URLTestGroup) selectionPending(selected adapter.Outbound) bool {
	return g.selectionMayWait() && !g.alive(group.RealTag(selected, N.NetworkTCP))
}

// selectionMayWait tells whether the group tests a candidate before it switches to it (the
// download test): what the dials do while a selection is due (selectionPending) holds for
// such a group, as it did when the selection itself waited for the test.
func (g *URLTestGroup) selectionMayWait() bool {
	return g.downloadLink != ""
}

// selectUDP chooses the UDP member as Select does, passing over the members frozen for TCP
// and, with a UDP test, the outbounds whose UDP does not get through (urltest_udp.go). When
// that leaves no outbound, UDP goes as it did without the test: a fallback is for a group
// none of whose outbounds answers, not for one whose outbounds carry TCP.
func (g *URLTestGroup) selectUDP() (adapter.Outbound, bool) {
	if len(g.udpServers) > 0 {
		if candidate, exists := g.selectAmong(N.NetworkUDP, g.skipUDPDown(g.skipFrozen())); exists && !g.isFallback(candidate) {
			return candidate, true
		}
	}
	if candidate, exists := g.selectAmong(N.NetworkUDP, g.skipFrozen()); exists {
		return candidate, true
	}
	return g.Select(N.NetworkUDP)
}

// skipFrozen passes over the members whose download stopped and that have no test result
// newer than their freeze: nothing larger than a small request works through them.
func (g *URLTestGroup) skipFrozen() func(tag string, history *adapter.URLTestHistory) bool {
	if g.held.Load() == 0 {
		return skipNone
	}
	return func(tag string, history *adapter.URLTestHistory) bool {
		state := g.state(tag)
		frozenAt, isFrozen := state.frozen.load()
		return isFrozen && !state.frozenSlow.Load() && !history.Time.After(frozenAt)
	}
}

// skipHeld passes over those, and the members whose download came whole and throttled.
func (g *URLTestGroup) skipHeld() func(tag string, history *adapter.URLTestHistory) bool {
	if g.held.Load() == 0 {
		return skipNone
	}
	return func(tag string, history *adapter.URLTestHistory) bool {
		frozenAt, isFrozen := g.frozenAt(tag)
		return isFrozen && !history.Time.After(frozenAt)
	}
}

// skipNone passes over no member: what skipFrozen and skipHeld are while none is held.
func skipNone(string, *adapter.URLTestHistory) bool {
	return false
}

// frozenRoundsMost bounds the rounds a member that stays frozen is passed over between two
// download tests of it: it is tested at every 8th round at least, 8 minutes at the default
// interval. A bound on how late a server that thawed is found, weighed against a test that
// costs its 64 KB and, worse, a place among the tests of the round: not a measured time.
const frozenRoundsMost = 7

// setFrozen records that a member failed the download test that began at at, or forgets it
// (zero time). A member is frozen until a test result of it comes that is newer than the
// time kept. For the first stop that is at: the next round brings such a result, and the
// member is tested again. Each stop in a row after it holds the member for twice as many
// rounds as the one before (1, 3, then frozenRoundsMost): a server that stays frozen was
// tested, and failed, at every round, for as long as it was the faster one.
// Selections read the freeze without a lock. slow: the download came whole and throttled
// (skipHeld), the member is held the same way.
func (g *URLTestGroup) setFrozen(tag string, at time.Time, slow bool) {
	g.frozenAccess.Lock()
	defer g.frozenAccess.Unlock()
	state := g.state(tag)
	_, wasHeld := state.frozen.load()
	if at.IsZero() {
		if wasHeld {
			g.held.Add(-1)
		}
		state.frozen.clear()
		state.frozenSlow.Store(false)
		state.frozenStops = 0
		return
	}
	state.frozenStops = min(state.frozenStops+1, 8)
	rounds := min(1<<(state.frozenStops-1)-1, frozenRoundsMost)
	state.frozenSlow.Store(slow)
	state.frozen.store(at.Add(time.Duration(rounds) * g.interval))
	if !wasHeld {
		g.held.Add(1)
	}
}

// What a download test of a member came to.
const (
	downloadTestPassed = iota
	// the download stopped on the way: the one failure that is the member's
	downloadTestStopped
	// the test could not run: it says nothing of the member
	downloadTestUnsure
	// the download came whole and throttled (urltest.DownloadResult.Slow)
	downloadTestSlow
)

// downloadStopped runs the download test through member and reports whether the download
// stopped on the way.
func (g *URLTestGroup) downloadStopped(tag string, member adapter.Outbound) bool {
	return g.downloadTest(tag, member) == downloadTestStopped
}

// downloadTest runs the download test through member and tells what it came to.
func (g *URLTestGroup) downloadTest(tag string, member adapter.Outbound) int {
	ctx, cancel := context.WithTimeout(g.ctx, g.downloadTimeout)
	defer cancel()
	// a new connection to the first server of the member, like a URL test (probes)
	if probes.waitHop(ctx, firstHop(g.outbound, member)) != nil {
		return downloadTestUnsure
	}
	start := time.Now()
	received, elapsed, tail, err := urltest.DownloadTestTail(ctx, g.downloadLink, member)
	switch {
	case err == nil:
		result := urltest.DownloadResult{At: time.Now(), Received: received, Elapsed: elapsed, Tail: tail}
		g.history.StoreDownloadResult(tag, result)
		g.memberTestPassed(tag, start)
		if result.Slow() && g.ctx.Err() == nil && !g.networkChangedSince(start) {
			g.logger.Warn("outbound ", tag, " download test: ", received, " bytes in ", elapsed.Milliseconds(), "ms, the last ", (received-urltest.DownloadTestHead)>>10, " KiB at ", int64(result.Rate())>>10, " KB/s: throttled, passed over while another outbound is not")
			return downloadTestSlow
		}
		g.logger.Debug("outbound ", tag, " download test: ", received, " bytes in ", elapsed.Milliseconds(), "ms")
		return downloadTestPassed
	case errors.Is(err, urltest.ErrDownloadStopped):
		g.logger.Warn("outbound ", tag, " download test: ", err)
		// a download cut by the close of the group or a change of the network says nothing of the
		// member, and after a swap the tag may be another outbound's
		if g.ctx.Err() == nil && !g.networkChangedSince(start) {
			g.history.StoreDownloadResult(tag, urltest.DownloadResult{At: time.Now(), Received: received, Stopped: true, Elapsed: elapsed, Tail: tail})
		}
		return downloadTestStopped
	default:
		g.logger.Warn("outbound ", tag, " download test could not run, the member is not held back: ", err)
		return downloadTestUnsure
	}
}
