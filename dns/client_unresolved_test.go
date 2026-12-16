package dns

import (
	"context"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// unresolvedTestDialer is the dialer behind the lookup of the server's name; it is reached
// only when the name was resolved.
type unresolvedTestDialer struct{}

func (unresolvedTestDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return nil, os.ErrInvalid
}

func (unresolvedTestDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

// unresolvedTestServer is a DNS server given by name, dns.example, whose name is asked of a
// resolver that replies rcode: its exchange fails with what its dialer returns. The router,
// the client of the lookup and the dialer are the real ones.
func unresolvedTestServer(t *testing.T, rcode int) func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	t.Helper()
	resolver := &fakeDNSTransport{tag: "resolver", rcode: rcode}
	ctx := service.ContextWithDefaultRegistry(context.Background())
	service.MustRegister[adapter.DNSRouter](ctx, raceTestRouter(t, resolver))
	serverDialer := dialer.NewResolveDialer(ctx, unresolvedTestDialer{}, false, "", adapter.DNSQueryOptions{Transport: resolver, Strategy: C.DomainStrategyIPv4Only}, 0)
	return func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
		conn, err := serverDialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("dns.example", 853))
		if err != nil {
			return nil, err
		}
		conn.Close()
		return fallbackTestAnswers(ctx, message)
	}
}

// The name of a DNS server gets NXDOMAIN (or another response code) from the resolver of
// names: the server could not be reached, which is a failure of the exchange. It was the
// reply to the question: every name asked of that server did not exist.
func TestServerNameNotResolvedIsNoReply(t *testing.T) {
	t.Parallel()
	for _, rcode := range []int{mDNS.RcodeNameError, mDNS.RcodeServerFailure, mDNS.RcodeRefused} {
		client, transport := newSilentTest()
		transport.serve(unresolvedTestServer(t, rcode))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		query := freshTestQuery()
		response, err := client.exchangeToTransport(ctx, transport, query)
		cancel()
		require.Nil(t, response, "a reply %v for the question, from the lookup of the server's name", response)
		require.EqualError(t, err, "lookup dns.example: "+mDNS.RcodeToString[rcode])
		// what an asker is sent for it
		response, err = FailureResponse(query, response, err)
		require.NoError(t, err)
		require.Equal(t, mDNS.RcodeServerFailure, response.Rcode)
	}

	// a server that itself reports a response code as its error has replied, as before
	client, transport := newSilentTest()
	transport.serve(func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
		return nil, RcodeNameError
	})
	response, err, _ := silentTestExchange(client, transport)
	require.NoError(t, err)
	require.Equal(t, mDNS.RcodeNameError, response.Rcode)
}

// In a group such a server has failed: the next member is asked, and after two failures the
// server is set aside, with the reply to its name in the line.
func TestServerNameNotResolvedInGroup(t *testing.T) {
	t.Parallel()
	byName, second := newGroupTestMember("by-name", unresolvedTestServer(t, mDNS.RcodeNameError)), newGroupTestMember("second", groupTestAnswer(2, 0))
	group, output := newGroupTest(t, nil, C.DNSGroupStrategyOrder, false, byName, second)
	group.timing.probeFirst = time.Minute // no probe of by-name within the test
	groupTestExpect(t, group, "10.0.0.2")
	require.Equal(t, uint64(1), group.testMember("by-name").Failures)
	groupTestExpect(t, group, "10.0.0.2")
	require.True(t, group.testMember("by-name").SetAside)
	require.True(t, output.has("server by-name failed 2 times in a row (lookup dns.example: NXDOMAIN), set aside until it answers again"), output.String())
	groupTestExpect(t, group, "10.0.0.2")
	require.Equal(t, 2, byName.asked(), "set aside: not asked with the third query")
}

// A single server with the provider fallback: the provider answers, and the failure counts
// against the server.
func TestServerNameNotResolvedWithFallback(t *testing.T) {
	t.Parallel()
	transport, state, _ := newFallbackTest(testResolver(t, mDNS.RcodeSuccess))
	transport.serve(unresolvedTestServer(t, mDNS.RcodeNameError))
	for failures := 1; failures <= fallbackDownAfter; failures++ {
		who, err := fallbackTestExchange(transport, state)
		require.NoError(t, err)
		require.Equal(t, "provider", who)
		got := state.testState()
		require.Equal(t, failures, got.failures)
		require.Equal(t, failures == fallbackDownAfter, got.down)
	}
}
