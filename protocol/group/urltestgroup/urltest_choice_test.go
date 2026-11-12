package urltestgroup

import (
	"context"
	"fmt"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// In the mode balance the member a connection is told to go by when it is routed is the one
// it is dialed through, whatever the group shows as selected, and even if the balance would
// choose another by the time of the dial. The connection is counted for its device when it
// is dialed, not when it is chosen.
func TestChoiceOfBalanceIsDialed(t *testing.T) {
	a, b := newTestMember(C.TypeSOCKS, "a", dialWorking), newTestMember(C.TypeSOCKS, "b", dialWorking)
	urlTest, group := newModeGroup(t, modeBalance, members(a, b), map[string]uint16{"a": 100, "b": 110}, nil)
	var _ adapter.OutboundChooser = urlTest
	target := balanceTarget(t)
	var (
		routed context.Context
		source string
	)
	for i := 1; i < 250 && routed == nil; i++ {
		source = fmt.Sprint("10.7.0.", i)
		ctx, member := urlTest.ChooseOutbound(sourceContext(source), N.NetworkTCP)
		if member.Tag() == "b" {
			routed = ctx
		}
	}
	require.NotNil(t, routed, "no device on b")
	require.Equal(t, "a", urlTest.Selected(N.NetworkTCP).Tag(), "what the group shows")
	device := group.balance.Load().devices[source]
	require.NotNil(t, device)
	require.Zero(t, device.active, "a choice alone is no connection")

	// b goes down before the dial: a choice made now is a
	setResult(group, "b", 0)
	_, now := urlTest.ChooseOutbound(sourceContext(source), N.NetworkTCP)
	require.Equal(t, "a", now.Tag())
	dialsA, dialsB := a.dials.Load(), b.dials.Load()
	conn, err := urlTest.DialContext(routed, N.NetworkTCP, target)
	require.NoError(t, err)
	require.Equal(t, dialsB+1, b.dials.Load(), "the connection went through another member than its record names")
	require.Equal(t, dialsA, a.dials.Load())
	require.Equal(t, 1, device.active)
	conn.Close()
	require.Zero(t, device.active)

	// a dial that comes without a choice chooses at the dial, as before
	conn, err = urlTest.DialContext(sourceContext(source), N.NetworkTCP, target)
	require.NoError(t, err)
	conn.Close()
	require.Equal(t, dialsA+1, a.dials.Load())
}

// While the test of the selected member is pending (it lost its result, the selection that
// follows may wait for a download test) connections go by the plain choice: the choice a
// connection is routed with names that member, not the selected one, and the dial goes
// through it.
func TestChoiceWhileSelectionPending(t *testing.T) {
	a, b := newTestMember(C.TypeSOCKS, "a", dialWorking), newTestMember(C.TypeSOCKS, "b", dialWorking)
	urlTest, group := newTestFallbackGroup(t, "", "http://127.0.0.1:1/download", members(a, b), nil, map[string]uint16{"a": 100, "b": 200})
	t.Cleanup(func() { group.Close() })
	target := balanceTarget(t)
	require.Equal(t, "a", urlTest.Selected(N.NetworkTCP).Tag())
	setResult(group, "a", 0)
	require.Equal(t, "a", urlTest.Selected(N.NetworkTCP).Tag(), "no selection has run")
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		_, member := urlTest.ChooseOutbound(context.Background(), network)
		require.Equal(t, "b", member.Tag(), network)
	}
	routed, _ := urlTest.ChooseOutbound(context.Background(), N.NetworkTCP)
	// the selection runs between the routing and the dial, and a comes back: the dial keeps
	// to what the record of the connection names
	setResult(group, "a", 100)
	dialsA, dialsB := a.dials.Load(), b.dials.Load()
	conn, err := urlTest.DialContext(routed, N.NetworkTCP, target)
	require.NoError(t, err)
	conn.Close()
	require.Equal(t, dialsB+1, b.dials.Load())
	require.Equal(t, dialsA, a.dials.Load())
}
