package route

import (
	"context"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

// resolveConnection is resolveOutbound for a connection about to be dialed (podkop-engine).
// A group that chooses the outbound of each connection itself (adapter.OutboundChooser) is
// asked for the outbound of this one, where resolveOutbound takes what the group shows as
// selected: the chain, which the records of the connection are made of, then names the
// outbound the connection is dialed through. The context returned carries the choice to the
// dial through the group.
func resolveConnection(ctx context.Context, outbound adapter.Outbound, network string) (context.Context, []adapter.Outbound, error) {
	chain := []adapter.Outbound{outbound}
	for {
		group, isGroup := outbound.(adapter.OutboundGroup)
		if !isGroup {
			break
		}
		if chooser, chooses := outbound.(adapter.OutboundChooser); chooses {
			ctx, outbound = chooser.ChooseOutbound(ctx, network)
		} else {
			outbound = group.Selected(network)
		}
		if outbound == nil {
			return ctx, nil, E.New(strings.ToUpper(network), " is not supported by outbound: ", group.Tag())
		}
		chain = append(chain, outbound)
	}
	if !common.Contains(outbound.Network(), network) {
		return ctx, nil, E.New(strings.ToUpper(network), " is not supported by outbound: ", outbound.Tag())
	}
	return ctx, chain, nil
}
