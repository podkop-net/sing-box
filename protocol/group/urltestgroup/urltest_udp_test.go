package urltestgroup

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// udpMember is a test member whose packet connections reach the responder of the stand
// while its UDP is up: whatever the destination, but those of port 9, which never answer.
type udpMember struct {
	*testMember
	up      atomic.Bool
	listens atomic.Int32
	target  net.Addr
}

func (m *udpMember) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	m.listens.Add(1)
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	return &udpMemberConn{PacketConn: conn, member: m}, nil
}

type udpMemberConn struct {
	net.PacketConn
	member *udpMember
}

func (c *udpMemberConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if !c.member.up.Load() || addr.(*net.UDPAddr).Port == 9 {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, c.member.target)
}

// udpStand is a group of the members a (faster) and b with a UDP test, and a responder
// that answers DNS questions and sends everything else back.
type udpStand struct {
	test  *URLTest
	group *URLTestGroup
	a, b  *udpMember
}

func newUDPStand(t *testing.T) *udpStand {
	responder, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { responder.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, addr, err := responder.ReadFrom(buffer)
			if err != nil {
				return
			}
			var question mDNS.Msg
			if question.Unpack(buffer[:n]) == nil && !question.Response && len(question.Question) == 1 {
				reply := new(mDNS.Msg)
				reply.SetReply(&question)
				packed, _ := reply.Pack()
				responder.WriteTo(packed, addr)
				continue
			}
			responder.WriteTo(buffer[:n], addr)
		}
	}()
	stand := &udpStand{}
	make := func(tag string) *udpMember {
		member := &udpMember{testMember: newTestMember(C.TypeSOCKS, tag, dialRefused), target: responder.LocalAddr()}
		member.up.Store(true)
		return member
	}
	stand.a, stand.b = make("a"), make("b")
	stand.test, stand.group = newTestFallbackGroup(t, "http://www.example.com/generate_204", "", []adapter.Outbound{stand.a, stand.b}, nil, map[string]uint16{"a": 20, "b": 100})
	t.Cleanup(func() { _ = stand.group.Close() })
	stand.group.udpServers = []M.Socksaddr{M.ParseSocksaddr("192.0.2.53:53")}
	stand.group.udpTimeout = 300 * time.Millisecond
	stand.test.logger = log.NewNOPFactory().NewLogger("urltest")
	tcp, udp := selectedTags(stand.group)
	require.Equal(t, "a", tcp)
	require.Equal(t, "a", udp)
	return stand
}

// flow opens a packet connection through the group to the host and writes one packet.
func (s *udpStand) flow(t *testing.T, host string) net.PacketConn {
	t.Helper()
	destination := M.ParseSocksaddr(host)
	conn, err := s.test.ListenPacket(context.Background(), destination)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	_, err = conn.WriteTo([]byte("hello"), destination.UDPAddr())
	require.NoError(t, err)
	return conn
}

func (s *udpStand) udpChoice(t *testing.T, tag string) {
	t.Helper()
	require.Eventually(t, func() bool {
		_, udp := selectedTags(s.group)
		return udp == tag
	}, 10*time.Second, 10*time.Millisecond)
}

// waitOut waits out the time after which a flow through the member counts as silent.
func (s *udpStand) waitOut(tag string) {
	time.Sleep(s.group.udpWait(tag) + 50*time.Millisecond)
}

// The member whose UDP does not get through is found by its flows and one test, and the
// choice for UDP passes over it; its TCP stays. When its UDP is back, a test after a round
// finds it and the choice returns.
func TestUDPDownMemberIsPassedOver(t *testing.T) {
	stand := newUDPStand(t)
	stand.a.up.Store(false)
	for _, host := range []string{"198.51.100.1:443", "198.51.100.2:443", "198.51.100.3:443"} {
		stand.flow(t, host)
	}
	tests := stand.a.listens.Load()
	require.Equal(t, int32(3), tests)
	_, tested := stand.group.history.LoadUDPResult("a")
	require.False(t, tested, "three flows that have just written are no suspicion yet")

	stand.waitOut("a")
	// the next flow looks at those before it
	stand.flow(t, "198.51.100.4:443")
	stand.udpChoice(t, "b")
	tcp, _ := selectedTags(stand.group)
	require.Equal(t, "a", tcp, "its TCP is untouched")
	result, tested := stand.group.history.LoadUDPResult("a")
	require.True(t, tested)
	require.False(t, result.Passed)
	require.Equal(t, int32(5), stand.a.listens.Load(), "four flows and one test")

	// a flow goes through b now
	before := stand.b.listens.Load()
	conn := stand.flow(t, "198.51.100.5:443")
	require.Equal(t, before+1, stand.b.listens.Load())
	buffer := make([]byte, 64)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, _, err := conn.ReadFrom(buffer)
	require.NoError(t, err)
	require.Equal(t, "hello", string(buffer[:n]))

	// back: the test after a round
	stand.a.up.Store(true)
	stand.group.roundUDP()
	stand.udpChoice(t, "a")
	result, _ = stand.group.history.LoadUDPResult("a")
	require.True(t, result.Passed)
}

// One socket to one server that sends again and again and gets nothing, a game or a call,
// is a suspicion as well: the packets count, not the destinations.
func TestUDPDownMemberFoundByOneFlow(t *testing.T) {
	stand := newUDPStand(t)
	stand.a.up.Store(false)
	conn := stand.flow(t, "198.51.100.1:27015")
	destination := M.ParseSocksaddr("198.51.100.1:27015").UDPAddr()
	for range 2 {
		_, err := conn.WriteTo([]byte("hello"), destination)
		require.NoError(t, err)
	}
	stand.waitOut("a")
	stand.group.roundUDP()
	stand.udpChoice(t, "b")
	result, tested := stand.group.history.LoadUDPResult("a")
	require.True(t, tested)
	require.False(t, result.Passed)
	require.Equal(t, int32(2), stand.a.listens.Load(), "one flow and one test")
}

// Two packets are not enough.
func TestUDPTwoPacketsAreNoSuspicion(t *testing.T) {
	stand := newUDPStand(t)
	stand.a.up.Store(false)
	conn := stand.flow(t, "198.51.100.1:27015")
	_, err := conn.WriteTo([]byte("hello"), M.ParseSocksaddr("198.51.100.1:27015").UDPAddr())
	require.NoError(t, err)
	stand.waitOut("a")
	stand.group.roundUDP()
	time.Sleep(200 * time.Millisecond)
	require.Equal(t, int32(1), stand.a.listens.Load(), "no test was made")
}

// Flows that are answered are no suspicion, and neither are silent ones when a packet came
// back through the member after they wrote.
func TestUDPAnsweredFlowsAreNoSuspicion(t *testing.T) {
	stand := newUDPStand(t)
	// port 9 never answers; the member's UDP works
	for _, host := range []string{"198.51.100.1:9", "198.51.100.2:9", "198.51.100.3:9"} {
		stand.flow(t, host)
	}
	answered := stand.flow(t, "198.51.100.4:443")
	buffer := make([]byte, 64)
	answered.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _, err := answered.ReadFrom(buffer)
	require.NoError(t, err)
	stand.waitOut("a")
	stand.flow(t, "198.51.100.5:443")
	stand.group.roundUDP()
	time.Sleep(200 * time.Millisecond)
	require.Equal(t, int32(5), stand.a.listens.Load(), "no test was made")
	_, tested := stand.group.history.LoadUDPResult("a")
	require.False(t, tested)
}

// Traffic that is never answered while the member's UDP works costs one test, which
// passes, and no other for the pause after it.
func TestUDPUnansweredTrafficIsTestedOnce(t *testing.T) {
	stand := newUDPStand(t)
	silent := func(first int) {
		for i := range 3 {
			stand.flow(t, net.JoinHostPort("198.51.100."+string(rune('1'+first+i)), "9"))
		}
	}
	silent(0)
	stand.waitOut("a")
	stand.flow(t, "198.51.100.200:9")
	require.Eventually(t, func() bool {
		result, tested := stand.group.history.LoadUDPResult("a")
		return tested && result.Passed
	}, 10*time.Second, 10*time.Millisecond)
	require.Equal(t, int32(5), stand.a.listens.Load(), "four flows and the test")
	_, udp := selectedTags(stand.group)
	require.Equal(t, "a", udp)

	// more of the same right after: within the pause of a test that passed
	silent(3)
	stand.waitOut("a")
	stand.flow(t, "198.51.100.201:9")
	stand.group.roundUDP()
	time.Sleep(200 * time.Millisecond)
	require.Equal(t, int32(9), stand.a.listens.Load(), "four more flows, no test")
}

// When the UDP of every outbound is down, UDP goes by the choice for TCP, as without the
// test.
func TestUDPDownEverywhereFollowsTCP(t *testing.T) {
	stand := newUDPStand(t)
	now := time.Now()
	stand.group.history.StoreUDPResult("a", urltest.UDPResult{At: now, Passed: false})
	stand.group.performUpdateCheck()
	stand.udpChoice(t, "b")
	stand.group.history.StoreUDPResult("b", urltest.UDPResult{At: now, Passed: false})
	stand.group.performUpdateCheck()
	stand.udpChoice(t, "a")
	tcp, _ := selectedTags(stand.group)
	require.Equal(t, "a", tcp)
}

// Without the option nothing is watched or tested.
func TestUDPNotJudgedWithoutTheOption(t *testing.T) {
	stand := newUDPStand(t)
	stand.group.udpServers = nil
	stand.a.up.Store(false)
	for _, host := range []string{"198.51.100.1:443", "198.51.100.2:443", "198.51.100.3:443"} {
		stand.flow(t, host)
	}
	stand.waitOut("a")
	stand.flow(t, "198.51.100.4:443")
	stand.group.roundUDP()
	time.Sleep(200 * time.Millisecond)
	require.Equal(t, int32(4), stand.a.listens.Load())
	_, udp := selectedTags(stand.group)
	require.Equal(t, "a", udp)
}

// The copy loop of the router reads and writes below the connection of the group and tells
// it through the counters.
func TestUDPFlowCountedBelowTheConnection(t *testing.T) {
	stand := newUDPStand(t)
	conn, err := stand.test.ListenPacket(context.Background(), M.ParseSocksaddr("198.51.100.1:443"))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	watched := conn.(*usePacketConn)
	require.NotNil(t, watched.flow)
	require.False(t, watched.ReaderReplaceable())
	require.False(t, watched.WriterReplaceable())
	_, writeCounters := N.UnwrapCountPacketWriter(N.PacketWriter(watched), nil)
	require.Len(t, writeCounters, 1)
	require.Zero(t, watched.flow.wroteAt.Load())
	writeCounters[0](5)
	require.NotZero(t, watched.flow.wroteAt.Load())
	_, readCounters := N.UnwrapCountPacketReader(N.PacketReader(watched), nil)
	require.Len(t, readCounters, 1)
	require.Equal(t, responseWaiting, watched.flow.state.Load())
	readCounters[0](5)
	require.Equal(t, responseAnswered, watched.flow.state.Load())

	// the dial of a test is not watched
	conn, err = stand.test.ListenPacket(urltest.ContextWithTest(context.Background()), M.ParseSocksaddr("198.51.100.1:443"))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	require.Nil(t, conn.(*usePacketConn).flow)
	require.True(t, conn.(*usePacketConn).ReaderReplaceable())
}

func TestUDPTestOption(t *testing.T) {
	servers, err := parseUDPTest([]string{"1.1.1.1:53", "dns.example:5353", "[2606:4700:4700::1111]:53"})
	require.NoError(t, err)
	require.Len(t, servers, 3)
	require.Equal(t, uint16(5353), servers[1].Port)
	for _, wrong := range []string{"1.1.1.1", "", ":53", "dns.example:0"} {
		_, err = parseUDPTest([]string{wrong})
		require.ErrorContains(t, err, "udp_test", wrong)
	}
	servers, err = parseUDPTest(nil)
	require.NoError(t, err)
	require.Empty(t, servers)
}

// The line of a member whose UDP was found down tells where the UDP of the group goes after it:
// through another outbound, or on through the same one when no other carries UDP. A fallback does
// not take it.
func TestUDPDownLineTellsWhereUDPGoes(t *testing.T) {
	stand := newUDPStand(t)
	logged := func(group *URLTestGroup) *restLog {
		output := new(restLog)
		factory := log.NewDefaultFactory(context.Background(), log.Formatter{BaseTime: time.Now(), DisableColors: true}, output, "", nil, false)
		factory.SetLevel(log.LevelInfo)
		require.NoError(t, factory.Start())
		t.Cleanup(func() { factory.Close() })
		group.logger = factory.NewLogger("urltest")
		return output
	}
	stand.a.up.Store(false)
	output := logged(stand.group)
	require.Equal(t, udpTestFailed, stand.group.udpTest("a", stand.a))
	_, udp := selectedTags(stand.group)
	require.Equal(t, "b", udp, "selected before the line is written")
	require.Equal(t, 1, output.count("outbound a: UDP does not get through ("))
	require.Equal(t, 1, output.count("): the UDP of the group goes through b\n"))
	// a balance: its members for UDP but the one that is down
	stand.group.balance.Store(&balancer{udp: []adapter.Outbound{stand.a, stand.b}})
	require.Equal(t, "the UDP of the group goes through b", stand.group.udpGoes())
	stand.group.balance.Store(nil)

	// b too: it goes on by the choice for TCP
	stand.b.up.Store(false)
	require.Equal(t, udpTestFailed, stand.group.udpTest("b", stand.b))
	_, udp = selectedTags(stand.group)
	require.Equal(t, "a", udp)
	require.Equal(t, 1, output.count("outbound b: UDP does not get through ("))
	require.Equal(t, 1, output.count("): the group has no outbound left whose UDP gets through, its UDP goes on through a\n"))

	// one outbound and a fallback that carries UDP
	alone := &udpMember{testMember: newTestMember(C.TypeSOCKS, "alone", dialRefused), target: stand.a.target}
	fallback := newTestMember(C.TypeDirect, "direct", dialWorking)
	_, group := newTestFallbackGroup(t, "http://www.example.com/generate_204", "", []adapter.Outbound{alone}, members(fallback), map[string]uint16{"alone": 20, "direct": 10})
	t.Cleanup(func() { _ = group.Close() })
	group.udpServers = stand.group.udpServers
	group.udpTimeout = 300 * time.Millisecond
	output = logged(group)
	require.Equal(t, udpTestFailed, group.udpTest("alone", alone))
	_, udp = selectedTags(group)
	require.Equal(t, "alone", udp)
	require.Equal(t, 1, output.count("): the group has no outbound left whose UDP gets through, its UDP goes on through alone\n"))
}
