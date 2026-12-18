package urltestgroup

import (
	"context"
	"io"
	"net"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// testGroupTag is the tag of the groups of the tests, by which the records name the connections
// they took (URLTestGroup.tag).
const testGroupTag = "group"

// chainOutbound stands for an outbound of a chain in the records of a connection, of which they
// read the tag and, for the last, the type.
type chainOutbound struct {
	adapter.Outbound
	tag string
}

func (o chainOutbound) Tag() string  { return o.tag }
func (o chainOutbound) Type() string { return "test" }

// record makes an open connection of the network in the records of the box: routed by a rule to
// the group, which took it through the member, out through leaf (the member itself, or a server
// of a member that is a group).
func record(t *testing.T, flows *trafficcontrol.Manager, network, groupTag, member, leaf string) trafficcontrol.Tracker {
	t.Helper()
	chain := []adapter.Outbound{chainOutbound{tag: "rule-" + groupTag}, chainOutbound{tag: groupTag}, chainOutbound{tag: member}}
	if leaf != member {
		chain = append(chain, chainOutbound{tag: leaf})
	}
	metadata := adapter.InboundContext{Network: network, OutboundChain: chain}
	if network == N.NetworkUDP {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { conn.Close() })
		return flows.RoutedPacketConnection(context.Background(), bufio.NewPacketConn(conn), metadata, nil, chain[0]).(trafficcontrol.Tracker)
	}
	near, far := net.Pipe()
	t.Cleanup(func() {
		near.Close()
		far.Close()
	})
	go io.Copy(io.Discard, far)
	return flows.RoutedConnection(context.Background(), near, metadata, nil, chain[0]).(trafficcontrol.Tracker)
}

// receive makes the connection receive something now: what is written to the device is what
// came from the outbound.
func receive(t *testing.T, tracker trafficcontrol.Tracker) {
	t.Helper()
	switch conn := tracker.(type) {
	case net.Conn:
		_, err := conn.Write([]byte("data"))
		require.NoError(t, err)
	case N.PacketConn:
		// to the socket itself, which nothing reads
		local := M.SocksaddrFromNet(conn.LocalAddr())
		require.NoError(t, conn.WritePacket(buf.As([]byte("data")), local))
	default:
		t.Fatalf("%T", tracker)
	}
}

func openOnes(flows *trafficcontrol.Manager) []string {
	var ids []string
	for _, connection := range flows.Connections() {
		ids = append(ids, connection.ID.String())
	}
	return ids
}

func ids(trackers []trafficcontrol.Tracker) []string {
	result := make([]string, len(trackers))
	for i, tracker := range trackers {
		result[i] = tracker.Metadata().ID.String()
	}
	return result
}

// waitOpen waits until the open connections of the records are those.
func waitOpen(t *testing.T, flows *trafficcontrol.Manager, open []trafficcontrol.Tracker, message string) {
	t.Helper()
	same := func() bool {
		want, have := ids(open), openOnes(flows)
		slices.Sort(want)
		slices.Sort(have)
		return slices.Equal(want, have)
	}
	require.Eventually(t, same, 5*time.Second, 5*time.Millisecond, message)
	require.ElementsMatch(t, ids(open), openOnes(flows), message)
}

// testRoundLength is how long a round of the tests' groups takes, as one of a stand's does.
const testRoundLength = 2 * time.Second

// roundAfterReturn begins the round after the returns of the group from its fallbacks, as the
// group's ticks bring it: an interval after the round that came back began, so the returns, noted at
// the end of that round, are a round's length less than an interval old; and a round begins now.
// The test groups run no rounds of their own; the selection that follows (settle) is the end of
// that round.
func roundAfterReturn(group *URLTestGroup) {
	group.updateAccess.Lock()
	defer group.updateAccess.Unlock()
	for _, returned := range []*time.Time{&group.returnedTCP, &group.returnedUDP} {
		if !returned.IsZero() {
			*returned = returned.Add(-(group.interval - testRoundLength))
		}
	}
	group.lastRound.Store(int64(time.Since(group.epoch)))
}

// memberKind makes a member of a kind with a tag: its leaves are the outbounds its connections go
// out through, the first the one it uses now (its real tag).
type memberKind struct {
	name   string
	member func(tag string) (adapter.Outbound, []string)
}

// memberKinds are the kinds a member of podkop's groups is: a server, its own direct outbound
// (Directly with fallbacks), an interface of the router (a direct outbound too, which every rule
// through the interface shares), and a group (a tier of fallbacks of several servers).
var memberKinds = []memberKind{
	{"proxy", func(tag string) (adapter.Outbound, []string) {
		return newTestMember(C.TypeVLESS, tag, dialWorking), []string{tag}
	}},
	{"direct", func(tag string) (adapter.Outbound, []string) {
		return newTestMember(C.TypeDirect, tag, dialWorking), []string{tag}
	}},
	{"interface", func(tag string) (adapter.Outbound, []string) {
		return newTestMember(C.TypeDirect, tag, dialWorking), []string{tag}
	}},
	{"group", func(tag string) (adapter.Outbound, []string) {
		inner := newTestMember(C.TypeVLESS, tag+"-1", dialWorking)
		return &testGroup{testMember: newTestMember(C.TypeURLTest, tag, inner.dial), member: inner}, []string{tag + "-1", tag + "-2"}
	}},
}

var networks = []string{N.NetworkTCP, N.NetworkUDP}

// The group leaves a member that stopped answering: what is open through it and has received
// nothing since is closed, whatever the member is, TCP and UDP alike, by any server of a member
// that is a group. A connection that still receives stays; so do the connections of the member
// the group goes to, and those another group took through the same outbound. Before, only a
// server's were closed (a direct member, an interface and a group were passed over), and those
// of another group through the same server with them.
func TestCloseLeftMemberOfAnyKind(t *testing.T) {
	for _, kind := range memberKinds {
		t.Run(kind.name, func(t *testing.T) {
			link, _ := testURL(t, 0)
			member, leaves := kind.member("m")
			f := newTestMember(C.TypeVLESS, "f", dialWorking)
			_, group := newTestFallbackGroup(t, link, "", []adapter.Outbound{member}, members(f), map[string]uint16{leaves[0]: 10, "f": 20})
			t.Cleanup(func() { group.Close() })
			flows := watchTestFlows(group)
			require.Equal(t, "m", group.selectedOutboundTCP.Load().Tag())
			var kept []trafficcontrol.Tracker
			for _, network := range networks {
				for _, leaf := range leaves {
					receive(t, record(t, flows, network, testGroupTag, "m", leaf))
				}
				record(t, flows, network, testGroupTag, "m", leaves[0]) // received nothing ever
				kept = append(kept,
					record(t, flows, network, "other", "m", leaves[0]),
					record(t, flows, network, testGroupTag, "f", "f"))
			}
			// it stops answering: the test that finds it takes its time (silentMargin here)
			time.Sleep(150 * time.Millisecond)
			for _, network := range networks {
				active := record(t, flows, network, testGroupTag, "m", leaves[0])
				receive(t, active)
				kept = append(kept, active)
			}
			group.history.StoreURLTestFailure(leaves[0], time.Now())
			settle(t, group)
			tcp, udp := selectedTags(group)
			require.Equal(t, [2]string{"f", "f"}, [2]string{tcp, udp})
			waitOpen(t, flows, kept, "the silent connections of the member left stay open, or others were closed")
		})
	}
}

// The same when the member left is a fallback the group goes on from to the next one: podkop's
// direct outbound, a tier of every rule that has it, closes for this group only.
func TestCloseLeftFallbackTier(t *testing.T) {
	link, _ := testURL(t, 0)
	a := newTestMember(C.TypeVLESS, "a", dialWorking)
	direct := newTestMember(C.TypeDirect, "direct-out", dialWorking)
	f := newTestMember(C.TypeVLESS, "f", dialWorking)
	_, group := newTestFallbackGroup(t, link, "", members(a), members(direct, f), map[string]uint16{"direct-out": 10, "f": 20})
	t.Cleanup(func() { group.Close() })
	flows := watchTestFlows(group)
	require.Equal(t, "direct-out", group.selectedOutboundTCP.Load().Tag())
	var kept []trafficcontrol.Tracker
	for _, network := range networks {
		receive(t, record(t, flows, network, testGroupTag, "direct-out", "direct-out"))
		kept = append(kept, record(t, flows, network, "other", "direct-out", "direct-out"))
	}
	time.Sleep(150 * time.Millisecond)
	group.history.StoreURLTestFailure("direct-out", time.Now())
	settle(t, group)
	require.Equal(t, "f", group.selectedOutboundTCP.Load().Tag())
	waitOpen(t, flows, kept, "")
}

// The group comes back from its fallbacks to an outbound: at the end of the round after, when it is
// on it still, what is open through the fallbacks is closed, receiving or not, whatever the
// fallback is, TCP and UDP alike, by any server of a fallback that is a group. Not before: an
// outbound that comes back is not one that stays. The connections another group took through the same outbound stay,
// and so do those through the outbound the group came back to. Before, all of them stayed for as
// long as they lived.
func TestCloseReturnedFromFallbackOfAnyKind(t *testing.T) {
	for _, kind := range memberKinds {
		t.Run(kind.name, func(t *testing.T) {
			link, _ := testURL(t, 0)
			a := newTestMember(C.TypeVLESS, "a", dialWorking)
			fallback, leaves := kind.member("f")
			_, group := newTestFallbackGroup(t, link, "", members(a), []adapter.Outbound{fallback}, map[string]uint16{"a": 10, leaves[0]: 20})
			t.Cleanup(func() { group.Close() })
			flows := watchTestFlows(group)
			group.history.StoreURLTestFailure("a", time.Now())
			settle(t, group)
			tcp, udp := selectedTags(group)
			require.Equal(t, [2]string{"f", "f"}, [2]string{tcp, udp})
			var kept, all []trafficcontrol.Tracker
			for _, network := range networks {
				for _, leaf := range leaves {
					through := record(t, flows, network, testGroupTag, "f", leaf)
					receive(t, through)
					all = append(all, through)
				}
				all = append(all, record(t, flows, network, testGroupTag, "f", leaves[0]))
				other := record(t, flows, network, "other", "f", leaves[0])
				kept = append(kept, other)
				all = append(all, other)
			}
			setResult(group, "a", 10)
			settle(t, group)
			tcp, udp = selectedTags(group)
			require.Equal(t, [2]string{"a", "a"}, [2]string{tcp, udp})
			for _, network := range networks {
				through := record(t, flows, network, testGroupTag, "a", "a")
				kept = append(kept, through)
				all = append(all, through)
			}
			// before the round after: a selection closes nothing
			settle(t, group)
			time.Sleep(50 * time.Millisecond)
			require.ElementsMatch(t, ids(all), openOnes(flows), "closed before the round after the return")
			roundAfterReturn(group)
			settle(t, group)
			waitOpen(t, flows, kept, "the connections of the fallback stay after the round after the return, or others were closed")
			// once: they are not looked for again
			again := record(t, flows, N.NetworkUDP, testGroupTag, "f", leaves[0])
			roundAfterReturn(group)
			settle(t, group)
			time.Sleep(50 * time.Millisecond)
			require.Contains(t, openOnes(flows), again.Metadata().ID.String())
		})
	}
}

// The fallbacks are closed at the end of the round after the return: the first that began half an
// interval after it at least, the next of the group's rounds. Not at a round that began sooner, asked
// for at once: an outbound that has just come back is not one that stays. Not at a selection while
// the round after still runs: it has not tested the outbound yet.
func TestCloseReturnedAtTheRoundAfter(t *testing.T) {
	link, _ := testURL(t, 0)
	a := newTestMember(C.TypeVLESS, "a", dialWorking)
	f := newTestMember(C.TypeVLESS, "f", dialWorking)
	_, group := newTestFallbackGroup(t, link, "", members(a), members(f), map[string]uint16{"a": 10, "f": 20})
	t.Cleanup(func() { group.Close() })
	flows := watchTestFlows(group)
	group.history.StoreURLTestFailure("a", time.Now())
	settle(t, group)
	through := record(t, flows, N.NetworkTCP, testGroupTag, "f", "f")
	setResult(group, "a", 10)
	settle(t, group)
	require.Equal(t, "a", group.selectedOutboundTCP.Load().Tag())
	// a round that began right after the return, and ended
	group.lastRound.Store(int64(time.Since(group.epoch)))
	settle(t, group)
	time.Sleep(50 * time.Millisecond)
	require.Contains(t, openOnes(flows), through.Metadata().ID.String(), "closed at a round that began right after the return")
	// the round after begins; a selection while it runs
	roundAfterReturn(group)
	group.checking.Store(true)
	settle(t, group)
	time.Sleep(50 * time.Millisecond)
	require.Contains(t, openOnes(flows), through.Metadata().ID.String(), "closed while the round after the return ran")
	// it ends
	group.checking.Store(false)
	settle(t, group)
	waitOpen(t, flows, nil, "the fallback's connection stays after the round after the return")
}

// The group comes up the order of its fallbacks: from a fallback to one before it in the list,
// its outbound still down. At the end of the round after, what is open through the fallbacks after
// the choice is closed, receiving or not, whatever that fallback is, TCP and UDP alike. What is
// open through the choice stays, and so do the connections another group took through the same
// outbound. When the group then comes back to its outbound, what is open through the fallback
// before is closed too.
func TestCloseUpTheFallbacksOfAnyKind(t *testing.T) {
	for _, kind := range memberKinds {
		t.Run(kind.name, func(t *testing.T) {
			link, _ := testURL(t, 0)
			a := newTestMember(C.TypeVLESS, "a", dialWorking)
			f1 := newTestMember(C.TypeVLESS, "f1", dialWorking)
			f2, leaves := kind.member("f2")
			_, group := newTestFallbackGroup(t, link, "", members(a), []adapter.Outbound{f1, f2}, map[string]uint16{leaves[0]: 20})
			t.Cleanup(func() { group.Close() })
			flows := watchTestFlows(group)
			tcp, udp := selectedTags(group)
			require.Equal(t, [2]string{"f2", "f2"}, [2]string{tcp, udp})
			var lower, kept []trafficcontrol.Tracker
			for _, network := range networks {
				for _, leaf := range leaves {
					through := record(t, flows, network, testGroupTag, "f2", leaf)
					receive(t, through)
					lower = append(lower, through)
				}
				kept = append(kept, record(t, flows, network, "other", "f2", leaves[0]))
			}
			setResult(group, "f1", 10)
			settle(t, group)
			tcp, udp = selectedTags(group)
			require.Equal(t, [2]string{"f1", "f1"}, [2]string{tcp, udp})
			var upper []trafficcontrol.Tracker
			for _, network := range networks {
				upper = append(upper, record(t, flows, network, testGroupTag, "f1", "f1"))
			}
			// before the round after: a selection closes nothing
			settle(t, group)
			time.Sleep(50 * time.Millisecond)
			all := append(append(slices.Clone(lower), kept...), upper...)
			require.ElementsMatch(t, ids(all), openOnes(flows), "closed before the round after the move")
			roundAfterReturn(group)
			settle(t, group)
			waitOpen(t, flows, append(slices.Clone(kept), upper...), "the connections of the fallback after the choice stay after the round after the move, or others were closed")
			// back on the outbound: what is open through the fallback before is closed as well
			setResult(group, "a", 10)
			settle(t, group)
			require.Equal(t, "a", group.selectedOutboundTCP.Load().Tag())
			roundAfterReturn(group)
			settle(t, group)
			waitOpen(t, flows, kept, "the connections of the first fallback stay after the round after the return, or others were closed")
		})
	}
}

// An outbound that comes back and falls again before the round after moves nothing: the connections
// through the fallback stay, then and later. When it comes back to stay, they are closed at the end
// of the round after.
func TestCloseReturnedThatFallsAgainKeeps(t *testing.T) {
	link, _ := testURL(t, 0)
	a := newTestMember(C.TypeVLESS, "a", dialWorking)
	f := newTestMember(C.TypeVLESS, "f", dialWorking)
	_, group := newTestFallbackGroup(t, link, "", members(a), members(f), map[string]uint16{"a": 10, "f": 20})
	t.Cleanup(func() { group.Close() })
	flows := watchTestFlows(group)
	group.history.StoreURLTestFailure("a", time.Now())
	settle(t, group)
	var through []trafficcontrol.Tracker
	for _, network := range networks {
		conn := record(t, flows, network, testGroupTag, "f", "f")
		receive(t, conn)
		through = append(through, conn)
	}
	setResult(group, "a", 10)
	settle(t, group)
	require.Equal(t, "a", group.selectedOutboundTCP.Load().Tag())
	group.history.StoreURLTestFailure("a", time.Now())
	settle(t, group)
	require.Equal(t, "f", group.selectedOutboundTCP.Load().Tag())
	roundAfterReturn(group)
	settle(t, group)
	time.Sleep(50 * time.Millisecond)
	require.ElementsMatch(t, ids(through), openOnes(flows), "a return that did not hold closed the fallback's connections")

	setResult(group, "a", 10)
	settle(t, group)
	roundAfterReturn(group)
	settle(t, group)
	waitOpen(t, flows, nil, "")
}

// The choice comes back for TCP only: the outbound has no UDP, and the choice for UDP stays on the
// fallback. What is open through the fallback for TCP is closed at the end of the round after; for
// UDP it stays, where the choice still is.
func TestCloseReturnedOfTheNetworkThatCameBack(t *testing.T) {
	link, _ := testURL(t, 0)
	a := &testMember{Adapter: outbound.NewAdapter(C.TypeVLESS, "a", []string{N.NetworkTCP}, nil), dial: dialWorking}
	f := newTestMember(C.TypeVLESS, "f", dialWorking)
	_, group := newTestFallbackGroup(t, link, "", members(a), members(f), map[string]uint16{"a": 10, "f": 20})
	t.Cleanup(func() { group.Close() })
	flows := watchTestFlows(group)
	tcp, udp := selectedTags(group)
	require.Equal(t, [2]string{"a", "f"}, [2]string{tcp, udp})
	group.history.StoreURLTestFailure("a", time.Now())
	settle(t, group)
	require.Equal(t, "f", group.selectedOutboundTCP.Load().Tag())
	overTCP := record(t, flows, N.NetworkTCP, testGroupTag, "f", "f")
	overUDP := record(t, flows, N.NetworkUDP, testGroupTag, "f", "f")
	receive(t, overTCP)
	receive(t, overUDP)
	setResult(group, "a", 10)
	settle(t, group)
	tcp, udp = selectedTags(group)
	require.Equal(t, [2]string{"a", "f"}, [2]string{tcp, udp})
	roundAfterReturn(group)
	settle(t, group)
	waitOpen(t, flows, []trafficcontrol.Tracker{overUDP}, "")
}

// Issue #10: a rule of Directly with a fallback carries a tunnel, one UDP flow, which its keepalive
// keeps open. The direct way dies, and the flow, which has received nothing since, is closed: the
// device makes it again, through the fallback. The direct way comes back, and at the end of the
// round after the flow through the fallback is closed: the device makes it again, directly.
func TestCloseTunnelFollowsTheGroup(t *testing.T) {
	link, _ := testURL(t, 0)
	direct := newTestMember(C.TypeDirect, "Tunnel-direct-out", dialWorking)
	f := newTestMember(C.TypeVLESS, "f", dialWorking)
	_, group := newTestFallbackGroup(t, link, "", members(direct), members(f), map[string]uint16{"Tunnel-direct-out": 5, "f": 50})
	t.Cleanup(func() { group.Close() })
	flows := watchTestFlows(group)
	tunnel := record(t, flows, N.NetworkUDP, testGroupTag, direct.Tag(), direct.Tag())
	receive(t, tunnel)
	time.Sleep(150 * time.Millisecond)
	// it goes on sending; nothing comes back, and the test of the direct way fails
	group.history.StoreURLTestFailure(direct.Tag(), time.Now())
	settle(t, group)
	require.Equal(t, "f", group.selectedOutboundUDP.Load().Tag())
	waitOpen(t, flows, nil, "the tunnel stays on the dead direct way")

	tunnel = record(t, flows, N.NetworkUDP, testGroupTag, "f", "f")
	receive(t, tunnel)
	setResult(group, direct.Tag(), 5)
	settle(t, group)
	require.Equal(t, direct.Tag(), group.selectedOutboundUDP.Load().Tag())
	roundAfterReturn(group)
	settle(t, group)
	waitOpen(t, flows, nil, "the tunnel stays on the fallback")
}

// A group whose one connection lasts goes on testing its members. Before, it was idle once its
// idle_timeout had passed since the connection was made, and its rounds stopped: a member that died
// under the connection was not left, nor a fallback it was on when the outbounds came back. Closed,
// the group is idle again after its idle_timeout.
func TestCarryingGroupIsNotIdle(t *testing.T) {
	const interval = 300 * time.Millisecond
	link, tests := testURL(t, 0)
	target, err := url.Parse(link)
	require.NoError(t, err)
	a := newTestMember(C.TypeVLESS, "a", dialWorking)
	urlTest, group := newTestURLTest(t, link, a)
	t.Cleanup(func() { group.Close() })
	group.interval, group.idleTimeout = interval, interval
	group.watchPause(&testPause{})
	group.PostStart()
	require.Eventually(t, func() bool { return tests.Load() >= 1 }, 5*time.Second, time.Millisecond)
	ticking := func() bool {
		group.access.Lock()
		defer group.access.Unlock()
		return group.ticker != nil
	}
	conn, err := urlTest.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr(target.Host))
	require.NoError(t, err)
	require.True(t, group.carrying())
	time.Sleep(4 * interval)
	before := tests.Load()
	time.Sleep(4 * interval)
	require.True(t, ticking(), "the ticker of a group that carries a connection stopped")
	require.GreaterOrEqual(t, tests.Load()-before, int32(2), "no rounds while a connection is open")

	require.NoError(t, conn.Close())
	require.False(t, group.carrying())
	time.Sleep(4 * interval)
	require.False(t, ticking(), "the ticker did not stop once nothing was open")
	before = tests.Load()
	time.Sleep(3 * interval)
	require.Equal(t, before, tests.Load(), "rounds of an idle group")
}

// udpDownAt gives the member a failed UDP test that ended now, as a test of the group writes it,
// and has the group select again.
func udpDownAt(t *testing.T, group *URLTestGroup, tag string) {
	t.Helper()
	group.history.StoreUDPResult(tag, urltest.UDPResult{At: time.Now(), Passed: false})
	settle(t, group)
}

// The UDP of a member stops getting through while its TCP works: the choice for UDP passes over
// it, and what is open through it for UDP and has received nothing since its test began is
// closed. A UDP connection that received while the test ran or after stays; so do its TCP
// connections, the UDP connections of the member UDP goes to, and those another group took
// through the same server. Before, the UDP verdict closed nothing: a tunnel open through the
// member stayed on it for as long as its keepalive went on (chat 1836904).
func TestCloseUDPDownSilentOnes(t *testing.T) {
	stand := newUDPStand(t)
	flows := watchTestFlows(stand.group)
	var kept []trafficcontrol.Tracker
	// to be closed: one that received before the test began, one that received nothing ever
	receive(t, record(t, flows, N.NetworkUDP, testGroupTag, "a", "a"))
	record(t, flows, N.NetworkUDP, testGroupTag, "a", "a")
	tcp := record(t, flows, N.NetworkTCP, testGroupTag, "a", "a")
	receive(t, tcp)
	kept = append(kept, tcp,
		record(t, flows, N.NetworkUDP, testGroupTag, "b", "b"),
		record(t, flows, N.NetworkUDP, "other", "a", "a"))
	// the test begins (udpTimeout before it ends: 300 ms here)
	time.Sleep(stand.group.udpTimeout + 200*time.Millisecond)
	during := record(t, flows, N.NetworkUDP, testGroupTag, "a", "a")
	receive(t, during)
	time.Sleep(stand.group.udpTimeout / 2)
	active := record(t, flows, N.NetworkUDP, testGroupTag, "a", "a")
	receive(t, active)
	kept = append(kept, during, active)
	udpDownAt(t, stand.group, "a")
	tcpTag, udpTag := selectedTags(stand.group)
	require.Equal(t, [2]string{"a", "b"}, [2]string{tcpTag, udpTag})
	waitOpen(t, flows, kept, "the silent UDP connections of the member stay open, or others were closed")
}

// The look is made once for each failed test: a UDP connection that received while the first test
// ran stays, and is closed by the next test that fails, when it has received nothing since.
func TestCloseUDPDownAgainAtTheNextTest(t *testing.T) {
	stand := newUDPStand(t)
	flows := watchTestFlows(stand.group)
	other := record(t, flows, N.NetworkUDP, testGroupTag, "b", "b")
	conn := record(t, flows, N.NetworkUDP, testGroupTag, "a", "a")
	receive(t, conn)
	udpDownAt(t, stand.group, "a")
	waitOpen(t, flows, []trafficcontrol.Tracker{other, conn}, "a UDP connection that received while the test ran was closed")
	// a selection without a new test closes nothing more
	time.Sleep(stand.group.udpTimeout + 200*time.Millisecond)
	settle(t, stand.group)
	time.Sleep(100 * time.Millisecond)
	require.ElementsMatch(t, ids([]trafficcontrol.Tracker{other, conn}), openOnes(flows), "closed without a new test")
	// the test of a round finds it still down
	udpDownAt(t, stand.group, "a")
	waitOpen(t, flows, []trafficcontrol.Tracker{other}, "the UDP connection silent since the first test stays open after the second")
}

// When the UDP of every outbound is down, UDP follows the choice for TCP: there is no better way,
// and nothing is closed.
func TestCloseUDPDownEverywhereKeeps(t *testing.T) {
	stand := newUDPStand(t)
	flows := watchTestFlows(stand.group)
	open := []trafficcontrol.Tracker{
		record(t, flows, N.NetworkUDP, testGroupTag, "a", "a"),
		record(t, flows, N.NetworkUDP, testGroupTag, "b", "b"),
	}
	time.Sleep(stand.group.udpTimeout + 200*time.Millisecond)
	stand.group.history.StoreUDPResult("a", urltest.UDPResult{At: time.Now(), Passed: false})
	stand.group.history.StoreUDPResult("b", urltest.UDPResult{At: time.Now(), Passed: false})
	settle(t, stand.group)
	_, udpTag := selectedTags(stand.group)
	require.Equal(t, "a", udpTag)
	time.Sleep(100 * time.Millisecond)
	require.ElementsMatch(t, ids(open), openOnes(flows), "a UDP connection was closed while there is no better way")
}
