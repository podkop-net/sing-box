package urltestgroup

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
)

// The member of a connection is chosen once (podkop-engine).
//
// The router resolved the chain of a connection through Selected, for its record and for
// the trackers, and then dialed through the group, which chose again in DialContext and in
// ListenPacket. The three could differ: in the mode balance the dial goes by the member the
// device falls on, and while the test of the selected member is pending (selectionPending) by
// the plain choice. The records of the connections (the Clash API, what a block detector
// reads of each server) then named a server the connection never used.
//
// choose is the one place where a member is chosen. The router asks for it through
// ChooseOutbound (adapter.OutboundChooser) when it routes the connection and gets a context
// that carries the choice; the dial through the group with that context takes it. A dial that
// comes without one (a test, a detour of another outbound, a connection of the box itself)
// chooses at that moment, as before.

// memberChoice is the member chosen for a connection, and the device of the balance it was
// chosen for, when it was.
type memberChoice struct {
	member   adapter.Outbound
	balancer *balancer
	device   *balanceDevice
}

// choiceKey is the key of the choice of a group for a network in the context of a
// connection: a chain may hold more than one group that chooses.
type choiceKey struct {
	group   *URLTestGroup
	network string
}

// choose chooses the member a connection of the network goes through: of the balance, when
// the group balances and has a member for the device; else the selected one, or the plain
// choice while there is none or its test is pending.
func (g *URLTestGroup) choose(ctx context.Context, network string) memberChoice {
	if member, b, device := g.balanceChoose(ctx, network); member != nil {
		return memberChoice{member: member, balancer: b, device: device}
	}
	var member adapter.Outbound
	if network == N.NetworkUDP {
		member = g.selectedOutboundUDP.Load()
	} else {
		member = g.selectedOutboundTCP.Load()
	}
	if member == nil || g.selectionPending(member) {
		member, _ = g.Select(network)
	}
	return memberChoice{member: member}
}

// chosen is the member a dial of ctx goes through, the one the router was told when ctx
// carries it, and what to call when the connection is closed (nil when there is nothing).
func (g *URLTestGroup) chosen(ctx context.Context, network string) (adapter.Outbound, func()) {
	choice, routed := ctx.Value(choiceKey{g, network}).(*memberChoice)
	if !routed {
		made := g.choose(ctx, network)
		choice = &made
	}
	if choice.member == nil || choice.balancer == nil {
		return choice.member, nil
	}
	return choice.member, choice.balancer.hold(choice.device)
}

// ChooseOutbound chooses the member the connection of ctx goes through
// (adapter.OutboundChooser).
func (s *URLTest) ChooseOutbound(ctx context.Context, network string) (context.Context, adapter.Outbound) {
	g := s.group
	network = N.NetworkName(network)
	choice := g.choose(ctx, network)
	if choice.member == nil {
		return ctx, nil
	}
	return context.WithValue(ctx, choiceKey{g, network}, &choice), choice.member
}
