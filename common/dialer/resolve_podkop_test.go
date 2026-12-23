package dialer_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// resolveTestRouter fails every lookup with cause, under the text dns.Router gives it.
type resolveTestRouter struct {
	adapter.DNSRouter
	cause error
}

func (r *resolveTestRouter) Lookup(ctx context.Context, domain string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	return nil, E.Cause(r.cause, "lookup ", domain)
}

// resolveTestDialer is the dialer behind the lookup. It is never reached: the name is not
// resolved.
type resolveTestDialer struct{}

func (resolveTestDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return nil, os.ErrInvalid
}

func (resolveTestDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

// resolveTestParallelDialer makes the resolve dialer the one of a dialer with network
// strategies, which looks the name up in two places of its own.
type resolveTestParallelDialer struct {
	resolveTestDialer
}

func (resolveTestParallelDialer) DialParallelNetwork(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy, fallbackDelay time.Duration) (net.Conn, error) {
	return nil, os.ErrInvalid
}

func (resolveTestParallelDialer) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	return nil, netip.Addr{}, os.ErrInvalid
}

// resolveTestErrors are the errors of every way to dial or listen through a resolve dialer
// over inner, with a name whose lookup fails with cause.
func resolveTestErrors(t *testing.T, inner N.Dialer, cause error) []error {
	t.Helper()
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.DNSRouter](ctx, &resolveTestRouter{cause: cause})
	resolveDialer := dialer.NewResolveDialer(ctx, inner, false, "", adapter.DNSQueryOptions{}, 0)
	destination := M.ParseSocksaddrHostPort("dns.example", 853)
	_, dialErr := resolveDialer.DialContext(ctx, N.NetworkTCP, destination)
	_, listenErr := resolveDialer.ListenPacket(ctx, destination)
	failures := []error{dialErr, listenErr}
	parallelDialer, isParallel := resolveDialer.(dialer.ParallelNetworkDialer)
	_, innerIsParallel := inner.(dialer.ParallelNetworkDialer)
	require.Equal(t, innerIsParallel, isParallel)
	if isParallel {
		_, dialErr = parallelDialer.DialParallelNetwork(ctx, N.NetworkTCP, destination, nil, nil, 0)
		_, _, listenErr = parallelDialer.ListenSerialNetworkPacket(ctx, destination, nil, nil)
		failures = append(failures, dialErr, listenErr)
	}
	return failures
}

// A name that is not resolved is a failure to connect: the error of the dialer says what the
// lookup said and carries no response code, which a DNS client would take for the reply of
// the DNS server whose dialer this is. What is no reply to the lookup keeps its cause and is told
// from a reply (UnansweredError); a lookup that was cut says neither.
func TestResolveDialerNameNotResolved(t *testing.T) {
	t.Parallel()
	for _, inner := range []N.Dialer{resolveTestDialer{}, resolveTestParallelDialer{}} {
		for _, code := range []dns.RcodeError{dns.RcodeNameError, dns.RcodeServerFailure, dns.RcodeRefused} {
			for index, err := range resolveTestErrors(t, inner, code) {
				require.EqualError(t, err, "lookup dns.example: "+code.Error(), "%T, call %d", inner, index)
				var rcodeError dns.RcodeError
				require.False(t, errors.As(err, &rcodeError), "%T, call %d: the error carries the response code %v", inner, index, rcodeError)
				var unanswered *dialer.UnansweredError
				require.False(t, errors.As(err, &unanswered), "%T, call %d: there was a reply", inner, index)
			}
		}
		for _, cause := range []error{context.DeadlineExceeded, context.Canceled, dns.ErrServerSilent, os.ErrDeadlineExceeded} {
			for index, err := range resolveTestErrors(t, inner, cause) {
				require.ErrorIs(t, err, cause, "%T, call %d", inner, index)
				require.EqualError(t, err, "lookup dns.example: "+cause.Error(), "%T, call %d", inner, index)
				var unanswered *dialer.UnansweredError
				require.Equal(t, cause != context.Canceled, errors.As(err, &unanswered), "%T, call %d: %v", inner, index, cause)
			}
		}
	}
}
