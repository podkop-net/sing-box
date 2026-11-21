//go:build with_utls

package tls

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

// A REALITY server cannot ask for a certificate: the option is refused as the others of client authentication are, and not
// passed over.
func TestRealityServerClientCertificateSHA256(t *testing.T) {
	t.Parallel()
	_, err := NewRealityServer(context.Background(), log.NewNOPFactory().Logger(), option.InboundTLSOptions{
		Enabled:                 true,
		ClientCertificateSHA256: badoption.Listable[[]byte]{make([]byte, 32)},
	})
	require.ErrorContains(t, err, "client authentication is unavailable in reality")
}
