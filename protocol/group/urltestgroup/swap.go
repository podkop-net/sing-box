package urltestgroup

import (
	"github.com/sagernet/sing-box/protocol/group"
	"net"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// What a group does when another takes its tag while the box runs (podkop-engine,
// box.UpdateOutbounds). The group that is replaced still carries the connections it dialed,
// and those the router gave it just before; it no longer tests, chooses or judges a member
// (Retire), tells which members its open connections go through (MembersInUse), and a while
// after lets go of the others (ReleaseMembers): the Clash API lists a connection with the
// outbounds of its chain long after the change, and a group must not keep every server it
// had with it. The group that replaces it starts from what it knew (TakeOver).

// hotRoundConcurrency is how many members the first round of a group that took over tests
// at a time: a burst of TLS hellos to many servers at once is what a censor stalls.
const hotRoundConcurrency = 3

// TakeOver gives the group what the group it replaces knew: the member it chose, when this
// group has the same one, and the members the download test froze, of those it has too. Its
// first round tests only the members without a test result. Called after the start stage,
// before the group is started.
func (s *URLTest) TakeOver(previous adapter.Outbound) {
	old, isURLTest := previous.(*URLTest)
	if !isURLTest || old.group == nil || s.group == nil {
		return
	}
	g, from := s.group, old.group
	members := make(map[adapter.Outbound]bool, len(g.members))
	for _, member := range g.members {
		members[member] = true
	}
	shared := make(map[adapter.Outbound]bool)
	sharedTags := make(map[string]bool)
	for _, member := range from.members {
		if members[member] {
			shared[member] = true
			sharedTags[member.Tag()] = true
		}
	}
	if selected := from.selectedOutboundTCP.Load(); selected != nil && shared[selected] {
		g.selectedOutboundTCP.Store(selected)
	}
	if selected := from.selectedOutboundUDP.Load(); selected != nil && shared[selected] {
		g.selectedOutboundUDP.Store(selected)
	}
	from.states.Range(func(key, value any) bool {
		if at, isFrozen := value.(*memberState).frozen.load(); isFrozen && sharedTags[key.(string)] {
			state := g.state(key.(string))
			state.frozenSlow.Store(value.(*memberState).frozenSlow.Load())
			if _, wasHeld := state.frozen.load(); !wasHeld {
				g.held.Add(1)
			}
			state.frozen.store(at)
		}
		return true
	})
	// a group in use goes on as one: its loss probes do not wait for the next connection
	g.lastUse.Store(from.lastUse.Load())
	g.usedSince.Store(from.usedSince.Load())
	// a balance goes on with its devices: their connections end on the balancer they began on
	g.takeBalance(from)
	g.hotStart = true
}

// GiveBack returns to the group this one replaced what TakeOver took from it, when the update
// that put this group in its place is undone: its balancer, with the devices. The rest TakeOver
// only read.
func (s *URLTest) GiveBack(previous adapter.Outbound) {
	old, isURLTest := previous.(*URLTest)
	if !isURLTest || old.group == nil || s.group == nil {
		return
	}
	s.group.returnBalance(old.group)
}

// Retire stops the group for good: no round, no selection, no judgement of a member from a
// connection that failed. The connections it carries go on through the members they have.
func (s *URLTest) Retire() {
	if s.group != nil {
		s.group.Close()
	}
}

// ReleaseMembers lets go of the members but the chosen ones. Nothing dials through the group
// any more: the router finds the one that took the tag.
func (s *URLTest) ReleaseMembers() {
	g := s.group
	if g == nil {
		return
	}
	g.access.Lock()
	g.outbounds, g.fallbacks, g.members = nil, nil, nil
	g.access.Unlock()
	// under the lock of the freezes: a download test of the group may still end
	g.frozenAccess.Lock()
	g.states.Range(func(_, value any) bool {
		value.(*memberState).frozen.clear()
		return true
	})
	g.held.Store(0)
	g.frozenAccess.Unlock()
}

// MembersInUse are the members the connections the group dialed that are open go through.
func (s *URLTest) MembersInUse() []adapter.Outbound {
	g := s.group
	if g == nil {
		return nil
	}
	g.useAccess.Lock()
	defer g.useAccess.Unlock()
	members := make([]adapter.Outbound, 0, len(g.uses))
	for member := range g.uses {
		members = append(members, member)
	}
	return members
}

// checkUntested is the first round of a group that took over (TakeOver): only the members
// without a test result are tested, hotRoundConcurrency at a time; the others were tested by
// the group before, which shares the history.
func (g *URLTestGroup) checkUntested() {
	var untested []adapter.Outbound
	for _, member := range g.members {
		if !g.alive(group.RealTag(member, N.NetworkTCP)) {
			untested = append(untested, member)
		}
	}
	if len(untested) > 0 {
		_, _ = g.urlTestMembers(g.ctx, untested, hotRoundConcurrency, true, true)
	} else {
		// every member has a result already: as good as a round (selectAmong falls back)
		g.roundDone.Store(true)
	}
	g.performUpdateCheck()
}

// use counts a connection through member until the function it returns is called.
func (g *URLTestGroup) use(member adapter.Outbound) func() {
	g.useAccess.Lock()
	if g.uses == nil {
		g.uses = make(map[adapter.Outbound]int)
	}
	g.uses[member]++
	g.useAccess.Unlock()
	return func() {
		g.useAccess.Lock()
		if g.uses[member] <= 1 {
			delete(g.uses, member)
		} else {
			g.uses[member]--
		}
		g.useAccess.Unlock()
	}
}

// useConn is a connection the group dialed through a member: in the interrupt list of the
// group, as interrupt.Conn would be, and a use of the member while it is open.
type useConn struct {
	net.Conn
	done func()
	once sync.Once
}

func (g *URLTestGroup) newUseConn(member adapter.Outbound, conn net.Conn, isExternal bool, balanced func()) net.Conn {
	remove := g.interruptGroup.Add(conn, isExternal)
	release := g.use(member)
	return &useConn{Conn: conn, done: func() {
		remove()
		release()
		if balanced != nil {
			balanced()
		}
	}}
}

func (c *useConn) Close() error {
	c.once.Do(c.done)
	return c.Conn.Close()
}

func (c *useConn) ReaderReplaceable() bool {
	return true
}

func (c *useConn) WriterReplaceable() bool {
	return true
}

func (c *useConn) Upstream() any {
	return c.Conn
}

// usePacketConn is useConn of a packet connection, as interrupt.PacketConn. With a flow
// (urltest_udp.go) it tells the first packet written and the first one read: the copy loop
// reads and writes below it and reports through the counters, and a caller that reads and
// writes the connection itself is seen by the methods.
type usePacketConn struct {
	N.NetPacketConn
	done func()
	once sync.Once
	flow *udpFlow
}

func (g *URLTestGroup) newUsePacketConn(member adapter.Outbound, conn net.PacketConn, isExternal bool, balanced func(), flow *udpFlow) net.PacketConn {
	remove := g.interruptGroup.Add(conn, isExternal)
	release := g.use(member)
	return &usePacketConn{NetPacketConn: bufio.NewPacketConn(conn), flow: flow, done: func() {
		remove()
		release()
		if balanced != nil {
			balanced()
		}
		if flow != nil {
			flow.closed()
		}
	}}
}

func (c *usePacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	destination, err := c.NetPacketConn.ReadPacket(buffer)
	if err == nil && c.flow != nil {
		c.flow.read()
	}
	return destination, err
}

func (c *usePacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	if c.flow != nil {
		c.flow.wrote()
	}
	return c.NetPacketConn.WritePacket(buffer, destination)
}

func (c *usePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.NetPacketConn.ReadFrom(p)
	if err == nil && c.flow != nil {
		c.flow.read()
	}
	return n, addr, err
}

func (c *usePacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.flow != nil {
		c.flow.wrote()
	}
	return c.NetPacketConn.WriteTo(p, addr)
}

func (c *usePacketConn) UnwrapPacketReader() (N.PacketReader, []N.CountFunc) {
	if c.flow == nil {
		return c.NetPacketConn, nil
	}
	return c.NetPacketConn, []N.CountFunc{func(int64) { c.flow.read() }}
}

func (c *usePacketConn) UnwrapPacketWriter() (N.PacketWriter, []N.CountFunc) {
	if c.flow == nil {
		return c.NetPacketConn, nil
	}
	return c.NetPacketConn, []N.CountFunc{func(int64) { c.flow.wrote() }}
}

func (c *usePacketConn) Close() error {
	c.once.Do(c.done)
	return c.NetPacketConn.Close()
}

func (c *usePacketConn) ReaderReplaceable() bool {
	return c.flow == nil
}

func (c *usePacketConn) WriterReplaceable() bool {
	return c.flow == nil
}

func (c *usePacketConn) Upstream() any {
	return c.NetPacketConn
}
