package urltestgroup

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	C "github.com/sagernet/sing-box/constant"

	"github.com/stretchr/testify/require"
)

// trackedFlow is a routed connection through member in the records of the box that has
// received so many bytes.
func trackedFlow(t *testing.T, flows *trafficcontrol.Manager, member adapter.Outbound, received int) net.Conn {
	t.Helper()
	near, far := net.Pipe()
	t.Cleanup(func() {
		near.Close()
		far.Close()
	})
	go io.Copy(io.Discard, far)
	conn := flows.RoutedConnection(context.Background(), near, adapter.InboundContext{OutboundChain: []adapter.Outbound{member}}, nil, member)
	if received > 0 {
		_, err := conn.Write(make([]byte, received))
		require.NoError(t, err)
	}
	return conn
}

// watchTestFlows makes the group read the records of a box, with a short spread of the ends
// and a short margin of silence.
func watchTestFlows(group *URLTestGroup) *trafficcontrol.Manager {
	flows := trafficcontrol.NewManager()
	group.watchFlows(flows)
	group.stalled.spread, group.stalled.margin = 10*time.Millisecond, 100*time.Millisecond
	return flows
}

// The member in use starts to freeze its connections after 16 KB: they end in the band and
// none carries more. The group tests a download through it, which stops, and leaves it for
// the next member. Before, the URL test of a few hundred bytes kept the group on it.
func TestStalledMemberInUseIsLeft(t *testing.T) {
	shortDownloadTimeout(t)
	full := newDownloadServer(t, "full")
	aServer := newDownloadServer(t, "full")
	a := newTestMember(C.TypeVLESS, "a", dialTo(aServer))
	b := newTestMember(C.TypeVLESS, "b", dialTo(full))
	_, group := newTestURLTest(t, full.URL, a, b)
	t.Cleanup(func() { group.Close() })
	group.downloadLink = full.URL
	flows := watchTestFlows(group)
	end := func(received int) {
		trackedFlow(t, flows, a, received).Close()
		time.Sleep(15 * time.Millisecond)
	}
	// healthy: answers that end in the band, and larger ones between them
	for range 4 {
		end(16 << 10)
		end(80 << 10)
	}
	waitSettled(t, group)
	require.Zero(t, aServer.gets.Load(), "a member whose connections carry more was tested")
	require.Equal(t, "a", group.selectedOutboundTCP.Load().Tag())

	// frozen: every connection ends in the band, at what the frames of the protocol let
	// through of 16 KB (5 KB here), or at all of it
	aServer.mode.Store("stall")
	for _, received := range []int{5 << 10, 16 << 10, 5 << 10, 7 << 10} {
		end(received)
	}
	waitSelected(t, group, "b")
	waitSettled(t, group)
	require.Equal(t, int32(1), aServer.gets.Load(), "one download test of the member in use")
	_, isFrozen := group.frozenAt("a")
	require.True(t, isFrozen)
}

// A healthy member whose connections happen to end in the band is tested, passes and stays;
// the ends before the test count no more, and while such ends go on the next test waits.
func TestStalledSuspicionOfAHealthyMember(t *testing.T) {
	shortDownloadTimeout(t)
	full := newDownloadServer(t, "full")
	a := newTestMember(C.TypeVLESS, "a", dialTo(full))
	b := newTestMember(C.TypeVLESS, "b", dialTo(full))
	_, group := newTestURLTest(t, full.URL, a, b)
	t.Cleanup(func() { group.Close() })
	group.downloadLink = full.URL
	flows := watchTestFlows(group)
	end := func() {
		trackedFlow(t, flows, a, 16<<10).Close()
		time.Sleep(15 * time.Millisecond)
	}
	for range 4 {
		end()
	}
	require.Eventually(t, func() bool { return full.gets.Load() == 1 }, 5*time.Second, 5*time.Millisecond, "no download test of the member in use")
	waitSettled(t, group)
	require.Equal(t, "a", group.selectedOutboundTCP.Load().Tag())
	_, isFrozen := group.frozenAt("a")
	require.False(t, isFrozen)
	// they go on: the next test waits (an interval at first)
	for range 12 {
		end()
	}
	waitSettled(t, group)
	require.Equal(t, int32(1), full.gets.Load(), "a healthy member was tested again at once")
	// the ends of another member say nothing of the one in use
	for range 4 {
		trackedFlow(t, flows, b, 16<<10).Close()
		time.Sleep(15 * time.Millisecond)
	}
	waitSettled(t, group)
	require.Equal(t, int32(1), full.gets.Load())
}

// The download test cannot run through the member in use (the body of the link is too short
// to show a freeze): the member stays, and while its connections go on ending in the band
// the next test waits as after one that passed. Before, the test was made again as soon as
// its time limit was over, for as long as the ends stayed in the window.
func TestStalledSuspicionWhenTheTestCannotRun(t *testing.T) {
	shortDownloadTimeout(t)
	full := newDownloadServer(t, "full")
	aServer := newDownloadServer(t, "full")
	a := newTestMember(C.TypeVLESS, "a", dialTo(aServer))
	b := newTestMember(C.TypeVLESS, "b", dialTo(full))
	_, group := newTestURLTest(t, full.URL, a, b)
	t.Cleanup(func() { group.Close() })
	group.downloadLink = full.URL
	flows := watchTestFlows(group)
	aServer.mode.Store("short")
	end := func() {
		trackedFlow(t, flows, a, 16<<10).Close()
		time.Sleep(15 * time.Millisecond)
	}
	for range 4 {
		end()
	}
	require.Eventually(t, func() bool { return aServer.gets.Load() == 1 }, 5*time.Second, 5*time.Millisecond, "no download test of the member in use")
	waitSettled(t, group)
	require.Equal(t, "a", group.selectedOutboundTCP.Load().Tag())
	_, isFrozen := group.frozenAt("a")
	require.False(t, isFrozen)
	// past the time a test may take: the ends are still there, and more come
	time.Sleep(group.downloadTestTime() + 50*time.Millisecond)
	for range 4 {
		end()
	}
	waitSettled(t, group)
	require.Equal(t, int32(1), aServer.gets.Load(), "a test that could not run was made again at once")
	require.Equal(t, "a", group.selectedOutboundTCP.Load().Tag())
}

// The group has left a member that stopped answering: what is still open through it and has
// received nothing since is closed, a connection that still receives is left alone.
func TestSilentConnectionsOfADeadMemberAreClosed(t *testing.T) {
	link, _ := testURL(t, 0)
	a := newTestMember(C.TypeVLESS, "a", dialWorking)
	b := newTestMember(C.TypeVLESS, "b", dialWorking)
	_, group := newTestURLTest(t, link, a, b)
	t.Cleanup(func() { group.Close() })
	flows := watchTestFlows(group)
	silent := trackedFlow(t, flows, a, 1000)
	idle := trackedFlow(t, flows, a, 0)
	elsewhere := trackedFlow(t, flows, b, 1000)
	// a stops answering: the test that finds it takes its time (silentMargin here)
	time.Sleep(150 * time.Millisecond)
	active := trackedFlow(t, flows, a, 1000)
	group.history.StoreURLTestFailure("a", time.Now())
	settle(t, group)
	waitSelected(t, group, "b")
	open := func() int { return flows.ConnectionsLen() }
	require.Eventually(t, func() bool { return open() == 2 }, 5*time.Second, 5*time.Millisecond, "the silent connections of the member that is down stay open")
	_, err := active.Write([]byte("still receives"))
	require.NoError(t, err)
	_, err = elsewhere.Write([]byte("another member"))
	require.NoError(t, err)
	_, err = silent.Write([]byte("closed"))
	require.Error(t, err)
	_, err = idle.Write([]byte("closed"))
	require.Error(t, err)
	// once for each time the member is found down: a selection later closes nothing more
	late := trackedFlow(t, flows, a, 0)
	settle(t, group)
	time.Sleep(50 * time.Millisecond)
	_, err = late.Write([]byte("open"))
	require.NoError(t, err)
}

// A direct (or interface) member with a fallback: when it stops answering and the group falls
// back, its silent connections are closed too, while one that still receives is left alone.
func TestSilentConnectionsOfADeadDirectMemberAreClosed(t *testing.T) {
	link, _ := testURL(t, 0)
	direct := newTestMember(C.TypeDirect, "direct", dialWorking)
	fb := newTestMember(C.TypeVLESS, "fb", dialWorking)
	_, group := newTestFallbackGroup(t, link, "", members(direct), members(fb), map[string]uint16{"direct": 100, "fb": 200})
	t.Cleanup(func() { group.Close() })
	flows := watchTestFlows(group)
	silent := trackedFlow(t, flows, direct, 1000)
	idle := trackedFlow(t, flows, direct, 0)
	time.Sleep(150 * time.Millisecond)
	active := trackedFlow(t, flows, direct, 1000)
	group.history.StoreURLTestFailure("direct", time.Now())
	settle(t, group)
	waitSelected(t, group, "fb")
	open := func() int { return flows.ConnectionsLen() }
	require.Eventually(t, func() bool { return open() == 1 }, 5*time.Second, 5*time.Millisecond, "the silent connections of the direct member that is down stay open")
	_, err := active.Write([]byte("still receives"))
	require.NoError(t, err)
	_, err = silent.Write([]byte("closed"))
	require.Error(t, err)
	_, err = idle.Write([]byte("closed"))
	require.Error(t, err)
}
