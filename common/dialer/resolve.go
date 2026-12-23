package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/probesock"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

var (
	_ ResolveDialer               = (*resolveDialer)(nil)
	_ ResolveDialer               = (*resolveParallelNetworkDialer)(nil)
	_ ParallelNetworkDialer       = (*resolveParallelNetworkDialer)(nil)
	_ PacketDialerWithDestination = (*resolveParallelNetworkDialer)(nil)
)

type ResolveDialer interface {
	N.Dialer
	QueryOptions() adapter.DNSQueryOptions
}

type resolveDialer struct {
	transport     adapter.DNSTransportManager
	router        adapter.DNSRouter
	dialer        N.Dialer
	parallel      bool
	server        string
	initOnce      sync.Once
	initErr       error
	queryOptions  adapter.DNSQueryOptions
	fallbackDelay time.Duration
}

func NewResolveDialer(ctx context.Context, dialer N.Dialer, parallel bool, server string, queryOptions adapter.DNSQueryOptions, fallbackDelay time.Duration) ResolveDialer {
	if parallelDialer, isParallel := dialer.(ParallelNetworkDialer); isParallel {
		return &resolveParallelNetworkDialer{
			resolveDialer{
				transport:     service.FromContext[adapter.DNSTransportManager](ctx),
				router:        service.FromContext[adapter.DNSRouter](ctx),
				dialer:        dialer,
				parallel:      parallel,
				server:        server,
				queryOptions:  queryOptions,
				fallbackDelay: fallbackDelay,
			},
			parallelDialer,
		}
	}
	return &resolveDialer{
		transport:     service.FromContext[adapter.DNSTransportManager](ctx),
		router:        service.FromContext[adapter.DNSRouter](ctx),
		dialer:        dialer,
		parallel:      parallel,
		server:        server,
		queryOptions:  queryOptions,
		fallbackDelay: fallbackDelay,
	}
}

type resolveParallelNetworkDialer struct {
	resolveDialer
	dialer ParallelNetworkDialer
}

// notResolved is the error of a dial whose destination's name was not resolved (podkop-engine).
//
// A lookup that got a reply with a response code (NXDOMAIN, SERVFAIL, REFUSED) fails with
// that code as its error, dns.RcodeError. The same type is how a DNS server reports such a
// reply to the DNS client, which takes an error of a server that carries a code for the
// server's reply to the question it was asked (dns/client.go, exchangeToTransport). So the
// dialer of a DNS server returned the code of the lookup of the server's own name, and the
// client answered every question sent to that server with it: with a resolver that says
// NXDOMAIN for the name of a DoH or DoT server (a filter, a resolver that lies) every name a
// device asked did not exist, the reply was final, and the servers behind that one were not
// asked. The same came through a proxy with such a name that a DNS server is reached by.
//
// For the caller of a dialer a name that is not resolved is a failure to connect, whatever
// the reply to the lookup was: the error keeps its text and no longer carries the code. Any
// other error of a lookup is returned with what its callers read in it (a deadline, a failure
// that was logged, a server that is not waited for), as an UnansweredError; a cancel as it is.
func notResolved(err error) error {
	var code interface {
		error
		Rcode() int
	}
	if errors.As(err, &code) {
		return E.New(err.Error())
	}
	if errors.Is(err, context.Canceled) {
		return err
	}
	return &UnansweredError{err}
}

// UnansweredError is the failure of a dial for whose destination's name no DNS server gave a reply
// (podkop-engine). It says nothing of the destination, and the DNS client counts such lookups: two
// in a row, and it takes the server for silent (dns/client_silent.go). A reply without a code that
// gave no address (none in it, a reply that was rejected) is not told from it.
type UnansweredError struct {
	Err error
}

func (e *UnansweredError) Error() string {
	return e.Err.Error()
}

func (e *UnansweredError) Unwrap() error {
	return e.Err
}

func (d *resolveDialer) initialize() error {
	d.initOnce.Do(d.initServer)
	return d.initErr
}

func (d *resolveDialer) initServer() {
	if d.server == "" {
		return
	}
	transport, loaded := d.transport.Transport(d.server)
	if !loaded {
		d.initErr = E.New("domain resolver not found: " + d.server)
		return
	}
	d.queryOptions.Transport = transport
}

func (d *resolveDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	err := d.initialize()
	if err != nil {
		return nil, err
	}
	if !destination.IsDomain() {
		return d.dialer.DialContext(ctx, network, destination)
	}
	ctx = log.ContextWithOverrideLevel(ctx, log.LevelDebug)
	addresses, err := d.router.Lookup(probesock.Without(ctx), destination.Fqdn, d.queryOptions)
	if err != nil {
		return nil, notResolved(err)
	}
	if d.parallel {
		return N.DialParallel(ctx, d.dialer, network, destination, addresses, addresses[0].Is6(), d.fallbackDelay)
	} else {
		return N.DialSerial(ctx, d.dialer, network, destination, addresses)
	}
}

func (d *resolveDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, destinationAddress, err := d.ListenPacketWithDestination(ctx, destination)
	if err != nil {
		return nil, err
	}
	if !destinationAddress.IsValid() {
		return conn, nil
	}
	return bufio.NewNATPacketConn(bufio.NewPacketConn(conn), M.SocksaddrFrom(destinationAddress, destination.Port), destination), nil
}

func (d *resolveDialer) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	err := d.initialize()
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if !destination.IsDomain() {
		conn, err := d.dialer.ListenPacket(ctx, destination)
		return conn, netip.Addr{}, err
	}
	ctx = log.ContextWithOverrideLevel(ctx, log.LevelDebug)
	addresses, err := d.router.Lookup(probesock.Without(ctx), destination.Fqdn, d.queryOptions)
	if err != nil {
		return nil, netip.Addr{}, notResolved(err)
	}
	return N.ListenSerial(ctx, d.dialer, destination, addresses)
}

func (d *resolveDialer) QueryOptions() adapter.DNSQueryOptions {
	return d.queryOptions
}

func (d *resolveDialer) Upstream() any {
	return d.dialer
}

func (d *resolveParallelNetworkDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if destination.IsDomain() {
		return d.DialParallelNetwork(ctx, network, destination, nil, nil, 0)
	}
	err := d.initialize()
	if err != nil {
		return nil, err
	}
	return d.dialer.DialContext(ctx, network, destination)
}

func (d *resolveParallelNetworkDialer) DialParallelNetwork(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy, fallbackDelay time.Duration) (net.Conn, error) {
	err := d.initialize()
	if err != nil {
		return nil, err
	}
	if len(destinationAddresses) == 0 && destination.IsDomain() {
		ctx = log.ContextWithOverrideLevel(ctx, log.LevelDebug)
		destinationAddresses, err = d.router.Lookup(probesock.Without(ctx), destination.Fqdn, d.queryOptions)
		if err != nil {
			return nil, notResolved(err)
		}
	}
	if fallbackDelay == 0 {
		fallbackDelay = d.fallbackDelay
	}
	if d.parallel || len(destinationAddresses) <= 1 {
		return d.dialer.DialParallelNetwork(ctx, network, destination, destinationAddresses, strategy, fallbackDelay)
	}
	var errors []error
	for _, address := range destinationAddresses {
		conn, err := d.dialer.DialParallelNetwork(ctx, network, destination, []netip.Addr{address}, strategy, fallbackDelay)
		if err == nil {
			return conn, nil
		}
		errors = append(errors, err)
	}
	return nil, E.Errors(errors...)
}

func (d *resolveParallelNetworkDialer) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	err := d.initialize()
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if len(destinationAddresses) == 0 && destination.IsDomain() {
		ctx = log.ContextWithOverrideLevel(ctx, log.LevelDebug)
		destinationAddresses, err = d.router.Lookup(probesock.Without(ctx), destination.Fqdn, d.queryOptions)
		if err != nil {
			return nil, netip.Addr{}, notResolved(err)
		}
	}
	return d.dialer.ListenSerialNetworkPacket(ctx, destination, destinationAddresses, strategy)
}
