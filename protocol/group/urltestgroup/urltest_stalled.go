package urltestgroup

import (
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/protocol/group"
	N "github.com/sagernet/sing/common/network"
)

// What the connections of the members in use tell (podkop-engine).
//
// The download test is made before the group switches to a member. A member that starts to
// freeze its connections after some 16 KB while the group is on it goes on passing the URL
// test, which asks for a few hundred bytes: the group stayed on it, and nothing larger than a
// small page worked (an OpenWrt VM: 0 of 36 downloads of a megabyte in 6 minutes, with a
// healthy member beside it, lab/runs/2026-12-03-vm-confirm, F61).
//
// The traffic of such a member shows it, in the records of the connections
// (common/trafficcontrol, when the box keeps them): its connections end in the band of
// those records, trafficcontrol.DetectBandLow to DetectBandHigh bytes received (4 to 48 KB),
// ended by their client and not by the server, and none carries more. So stalledHits such
// ends, in different intervals of stalledSpread (a mass close ends many at once), are a
// suspicion, when they came after the last connection that carried more and after the last
// download test the member passed, and a connection that got data was opened after each of
// them (an outage of the uplink ends connections too). An open connection whose client has
// waited for the server for stalledOpenAfter counts as one. The numbers are those by which
// podkop's block detector reads the same records (its policy, set on stands in 2026-11:
// three cut flows in different 2 s with at most 64 KB sent, an open one after a wait of
// 90 s, which is above a long poll of 45 s). Two things differ from that detector. An end
// counts whether or not its client wrote after the cut: a download writes nothing while it
// waits. And the band begins where the records begin, not at that detector's 8 KB: what a
// client has received of a connection cut at 16 KB depends on the frames of the protocol
// (through a Shadowsocks server on the stand it was 7.4 KB: the chunk after it never came
// whole).
//
// A suspicion is no verdict: small answers end in the band through a healthy member too.
// The group runs the download test of the member, on its own (startDownloadTest). A
// download that stops freezes the member, and the selection leaves it as it passes over any
// frozen member; one that passes clears it, and the ends before it count no more. After a
// test that passed, the next one waits twice as long each time, from an interval up to
// stalledPauseMost of them: a healthy member whose traffic looks like this costs one
// download test, 64 KB, in that time. A test that could not run (the link of the test is
// not reached through the member) is paced the same: it was made again at every round, for
// its whole time limit, while the ends it could not judge stayed in the window.
//
// And when the group has left a member that stopped answering, what is still open through
// it and has received nothing since is closed (closeSilent): those connections would hang
// until their own timeouts, some 15 minutes for TCP, and for as long as the device sends for
// UDP, while the applications reconnect through the new member at once. A connection that
// still receives is left alone: where only new connections are blocked, the old ones work.

const (
	stalledUpload    int64 = 64 << 10
	stalledHits            = 3
	stalledSpread          = 2 * time.Second
	stalledWindow          = 15 * time.Minute
	stalledOpenAfter       = 90 * time.Second
	// stalledPauseMost bounds, in intervals, the pause between two download tests of a member
	// whose connections go on ending in the band while it passes: a bound on the traffic of
	// the tests, not a measured time.
	stalledPauseMost = 8
	// silentMargin is how long before a member was found down a connection must have
	// received something to count as silent since: the time limit of the test, or of the
	// dial, that found it.
	silentMargin = C.TCPTimeout
)

// stalledWatch is the state of the suspicions of a group: when the test of a suspicion
// began, for which member, and the pause after tests that passed.
type stalledWatch struct {
	access    sync.Mutex
	testedTag string
	testAt    time.Time
	pause     time.Duration
	notBefore time.Time
	// spread and margin are stalledSpread and silentMargin; set once, by watchFlows
	spread time.Duration
	margin time.Duration
}

// start begins the watch of a member anew, under access.
func (w *stalledWatch) start(tag string) {
	w.testedTag, w.testAt, w.pause, w.notBefore = tag, time.Time{}, 0, time.Time{}
}

// watchFlows makes the group read the records of the connections of the box, when it keeps
// them and the group has a download test to run.
func (g *URLTestGroup) watchFlows(flows *trafficcontrol.Manager) {
	if flows == nil {
		return
	}
	g.flows = flows
	g.stalled.spread, g.stalled.margin = stalledSpread, silentMargin
	g.flowsRemove = flows.OnBandEnd(func(outbound string) {
		// off the close of the connection that told it
		go g.checkStalled(outbound)
	})
}

// membersInUse are the members connections go through now: the choice for TCP, and those of
// the balance.
func (g *URLTestGroup) membersInUse() []adapter.Outbound {
	var members []adapter.Outbound
	if selected := g.selectedOutboundTCP.Load(); selected != nil {
		members = append(members, selected)
	}
	if b := g.balance.Load(); b != nil {
		b.access.Lock()
		for _, member := range b.tcp {
			if len(members) == 0 || member != members[0] {
				members = append(members, member)
			}
		}
		b.access.Unlock()
	}
	return members
}

// checkStalled looks at the connections of the member with the tag, when connections go
// through it now, or of every member in use for "".
func (g *URLTestGroup) checkStalled(tag string) {
	if g.flows == nil || g.downloadLink == "" || g.closed.Load() || g.networkPaused() {
		return
	}
	for _, member := range g.membersInUse() {
		if !watchResponses(member) {
			continue
		}
		memberTag := group.RealTag(member, N.NetworkTCP)
		if tag == "" || tag == memberTag {
			g.checkStalledMember(memberTag, member)
		}
	}
}

func (g *URLTestGroup) checkStalledMember(tag string, member adapter.Outbound) {
	now := time.Now()
	watch := &g.stalled
	if _, isFrozen := g.frozenAt(tag); isFrozen {
		// known, and the selection leaves it; the pauses start over for whoever is next
		watch.access.Lock()
		if watch.testedTag == tag {
			watch.start("")
		}
		watch.access.Unlock()
		return
	}
	if g.downloadTestRuns(tag) {
		return
	}
	sample, _ := g.flows.DetectFlowsOf(tag)
	// what came before the last connection that carried more, or the last test that passed,
	// counts no more
	since := sample.LastBigAt
	passed, tested := g.history.LoadDownloadResult(tag)
	if tested && !passed.Stopped && passed.At.After(since) {
		since = passed.At
	}
	hits := make(map[int64]struct{})
	lastData := sample.LastDataAt
	var open []*trafficcontrol.TrackerMetadata
	for _, connection := range g.flows.Connections() {
		if connection.Outbound != tag {
			continue
		}
		download := connection.Download.Load()
		if download > trafficcontrol.DetectBandHigh && connection.LastDownload().After(since) {
			// one carries more now
			return
		}
		if download > 0 && connection.CreatedAt.After(lastData) {
			lastData = connection.CreatedAt
		}
		open = append(open, connection)
	}
	inBand := func(download int64, upload int64) bool {
		return download >= trafficcontrol.DetectBandLow && download <= trafficcontrol.DetectBandHigh && upload <= stalledUpload
	}
	for _, end := range sample.BandEnds {
		if inBand(end.Download, end.Upload) && end.ClosedAt.After(since) && now.Sub(end.ClosedAt) <= stalledWindow && lastData.After(end.CreatedAt) {
			hits[end.ClosedAt.UnixNano()/int64(watch.spread)] = struct{}{}
		}
	}
	for _, connection := range open {
		pending := connection.PendingSince()
		if pending.IsZero() || !inBand(connection.Download.Load(), connection.Upload.Load()) {
			continue
		}
		if waited := now.Sub(pending); waited > stalledOpenAfter && waited <= stalledWindow && pending.After(since) && lastData.After(pending) {
			hits[pending.UnixNano()/int64(watch.spread)] = struct{}{}
		}
	}
	if len(hits) < stalledHits {
		return
	}
	watch.access.Lock()
	if watch.testedTag == tag && !watch.testAt.IsZero() {
		// the test of the last suspicion passed, or could not run: the next one waits longer
		var endedAt time.Time
		if tested && !passed.Stopped && passed.At.After(watch.testAt) {
			endedAt = passed.At
		} else if unsure, could := g.state(tag).downloadUnsure.load(); could && unsure.After(watch.testAt) {
			endedAt = unsure
		}
		if !endedAt.IsZero() {
			watch.pause = min(max(2*watch.pause, g.interval), time.Duration(stalledPauseMost)*g.interval)
			watch.notBefore = endedAt.Add(watch.pause)
			watch.testAt = time.Time{}
		}
	}
	if watch.testedTag != tag {
		watch.start(tag)
	}
	if now.Before(watch.notBefore) {
		watch.access.Unlock()
		return
	}
	watch.testAt = now
	// until the test is done, and has said how long the next one waits
	watch.notBefore = now.Add(g.downloadTestTime())
	watch.access.Unlock()
	g.logger.Info("outbound ", tag, ": ", len(hits), " connections ended after ", trafficcontrol.DetectBandLow>>10, "-", trafficcontrol.DetectBandHigh>>10, " KB and none carried more: testing a download through it")
	// not when a test of it ended since this look: another connection's end came here too
	g.startDownloadTest(tag, member, func() bool {
		result, done := g.history.LoadDownloadResult(tag)
		return done && result.At.After(now)
	})
}

// closeSilent closes what is still open through the members the group has left after they
// lost their test result, and that has received nothing since they stopped answering. Once
// for each time a member is found down. When every member is down the selection stays, and
// so do its connections.
func (g *URLTestGroup) closeSilent() {
	if g.flows == nil {
		return
	}
	selectedTCP, selectedUDP := g.selectedOutboundTCP.Load(), g.selectedOutboundUDP.Load()
	for _, member := range g.members {
		if member == selectedTCP || member == selectedUDP {
			continue
		}
		if _, isGroup := member.(adapter.OutboundGroup); isGroup {
			continue
		}
		switch member.Type() {
		case C.TypeBlock, C.TypeDNS:
			continue
		}
		tag := group.RealTag(member, N.NetworkTCP)
		if g.alive(tag) {
			continue
		}
		failedAt, failed := g.history.LoadURLTestFailure(tag)
		if !failed {
			continue
		}
		state := g.state(tag)
		if handled, done := state.silentClosed.load(); done && !failedAt.After(handled) {
			continue
		}
		state.silentClosed.store(failedAt)
		go func() {
			// a close may wait: not under the lock of the selection
			if closed := g.flows.CloseSilent(tag, failedAt.Add(-g.stalled.margin)); closed > 0 {
				g.logger.Info("outbound ", tag, " is down: closed ", closed, " connections through it that have received nothing since")
			}
		}()
	}
}
