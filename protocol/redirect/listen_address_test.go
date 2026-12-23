package redirect

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type finderManager struct {
	adapter.NetworkManager
}

func (finderManager) InterfaceFinder() control.InterfaceFinder {
	return control.NewDefaultInterfaceFinder()
}

// The transparent inbounds tell the address they listen on, as the listener binds it: without
// it the router does not see that a connection to that address would come back, round after
// round (adapter.InboundListenAddress).
func TestTransparentInboundsTellTheirAddress(t *testing.T) {
	t.Parallel()
	ctx := service.ContextWith[adapter.NetworkManager](context.Background(), finderManager{})
	logger := log.NewNOPFactory().NewLogger("inbound")
	for listen, expected := range map[string]string{
		"":            "127.0.0.1:1602",
		"0.0.0.0":     "0.0.0.0:1602",
		"::":          "[::]:1602",
		"192.168.1.1": "192.168.1.1:1602",
	} {
		options := option.ListenOptions{ListenPort: 1602}
		if listen != "" {
			address := badoption.Addr(netip.MustParseAddr(listen))
			options.Listen = &address
		}
		tproxy, err := NewTProxy(ctx, nil, logger, "tproxy", option.TProxyInboundOptions{ListenOptions: options})
		require.NoError(t, err)
		redirect, err := NewRedirect(ctx, nil, logger, "redirect", option.RedirectInboundOptions{ListenOptions: options})
		require.NoError(t, err)
		for _, inbound := range []adapter.Inbound{tproxy, redirect} {
			listening, tells := inbound.(adapter.InboundListenAddress)
			require.True(t, tells, inbound.Type())
			require.Equal(t, expected, listening.ListenAddress().String(), inbound.Type())
		}
	}
}
