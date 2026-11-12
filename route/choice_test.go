package route

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type choiceContextKey struct{}

// choosingURLTest shows one member as selected and chooses another for a connection, as
// a URL test that balances does.
type choosingURLTest struct {
	fakeURLTest
	chosen adapter.Outbound
}

func (g choosingURLTest) ChooseOutbound(ctx context.Context, network string) (context.Context, adapter.Outbound) {
	return context.WithValue(ctx, choiceContextKey{}, g.chosen), g.chosen
}

// The chain of a connection names the outbound its group chose for it, not the one the group
// shows as selected, and the context that goes to the dial carries the choice. A chain
// resolved for anything else (resolveOutbound) goes by what is selected, as before.
func TestResolveConnection(t *testing.T) {
	shown, chosen := fakeOutbound{typ: "vless"}, fakeOutbound{typ: "trojan"}
	group := choosingURLTest{fakeURLTest{fakeGroup{fakeOutbound{typ: "urltest"}, shown}}, chosen}
	selector := fakeSelector{fakeGroup{fakeOutbound{typ: "selector"}, group}}
	var _ adapter.OutboundChooser = group

	ctx, chain, err := resolveConnection(context.Background(), selector, N.NetworkTCP)
	require.NoError(t, err)
	require.Equal(t, []adapter.Outbound{selector, group, chosen}, chain)
	require.Equal(t, adapter.Outbound(chosen), ctx.Value(choiceContextKey{}))
	require.Equal(t, adapter.Outbound(group), dialTarget(chain))

	chain, err = resolveOutbound(selector, N.NetworkTCP)
	require.NoError(t, err)
	require.Equal(t, []adapter.Outbound{selector, group, shown}, chain)

	// a group that chooses nothing for the network: no chain
	none := choosingURLTest{fakeURLTest{fakeGroup{fakeOutbound{typ: "urltest"}, shown}}, nil}
	_, _, err = resolveConnection(context.Background(), none, N.NetworkUDP)
	require.ErrorContains(t, err, "UDP is not supported by outbound: urltest")

	// without a group that chooses: as resolveOutbound
	plain := fakeSelector{fakeGroup{fakeOutbound{typ: "selector"}, shown}}
	_, chain, err = resolveConnection(context.Background(), plain, N.NetworkTCP)
	require.NoError(t, err)
	require.Equal(t, []adapter.Outbound{plain, shown}, chain)
}
