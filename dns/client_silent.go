package dns

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	R "github.com/sagernet/sing-box/route/rule"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"

	mDNS "github.com/miekg/dns"
)

// A failed exchange is answered, and a DNS server that has stopped answering is not
// waited for by every query (podkop-engine).
//
// sing-box sends nothing back for a query whose exchange failed. The asker then waits
// for its own timeout, and a forwarder in front of sing-box keeps the query for as long:
// dnsmasq for 10 s, no more than 150 of them at a time, after which it refuses every
// new name, the ones sing-box would have answered at once (FakeIP, the cache) included.
// FailureResponse is what the callers that answer askers send instead: SERVFAIL, the
// answer of a resolver that could not get one.
//
// That alone comes too late while a server answers nothing: the exchange fails when the
// timeout of the client ends, 10 s by default, which is as long as dnsmasq keeps the
// query. So after silentAfter failures in a row the server is taken for silent. A
// failure is an exchange that brought no response: a timeout, a refused or broken
// connection, the fallback of the server included (client_fallback.go: the provider did
// not answer either). A response with an error code is a response. Failures are counted
// as the fallback counts them: queries that fail together are one failure, the second
// is a query that started after the first was counted. That makes two timeouts one
// after the other with no response between them, some 20 s without any answer.
//
// A query to a silent server fails at once. It still goes to the server in the
// background, no more than silentProbes of them at a time: the first response ends the
// state, and the query after it is answered as usual. A network reset ends it too. What
// the state costs when it is wrong is the one query that found it: that takes two
// timeouts in a row first.
const (
	silentAfter = fallbackDownAfter
	// silentProbes: a probe lives for the timeout of the client at most, so while
	// queries come a new one leaves every 0.6 s on average (10 s / 16), and a server
	// that is back is found within that. It is a bound on what a dead server costs, not
	// a measured time: the number is that of the queries one connection of a DNS
	// transport carries at a time (transport/multiplexer.go).
	silentProbes = 16
)

// ErrServerSilent is the failure of a query that was not sent to wait: its server has
// answered nothing for silentAfter queries in a row.
var ErrServerSilent = E.New("the server has stopped answering")

type silentServers struct {
	access  sync.Mutex
	servers map[string]*silentServer
}

type silentServer struct {
	failures  int
	countedAt time.Time // the last failure counted
	silent    bool
	probes    int // in flight
}

func (s *silentServers) isSilent(tag string) bool {
	s.access.Lock()
	defer s.access.Unlock()
	server := s.servers[tag]
	return server != nil && server.silent
}

// begin tells whether the server is silent, and then whether the query goes out as a
// probe.
func (s *silentServers) begin(tag string) (silent bool, probe bool) {
	s.access.Lock()
	defer s.access.Unlock()
	server := s.servers[tag]
	if server == nil || !server.silent {
		return false, false
	}
	if server.probes >= silentProbes {
		return true, false
	}
	server.probes++
	return true, true
}

// done takes the end of an exchange that started at startAt: err is what the transport
// returned, ctx the context of the query. A probe only tells that the server responds:
// one that fails was sent to a server already taken for silent, perhaps before it came
// back, and is no failure in a row.
func (s *silentServers) done(ctx context.Context, logger logger.ContextLogger, tag string, startAt time.Time, err error, probe bool) {
	var rcodeError RcodeError
	answered := err == nil || errors.As(err, &rcodeError)
	var wasSilent, becameSilent bool
	s.access.Lock()
	server := s.servers[tag]
	if probe && server != nil {
		server.probes--
	}
	switch {
	case answered:
		if server != nil {
			wasSilent = server.silent
			server.failures, server.silent = 0, false
		}
	case probe, errors.Is(err, context.Canceled), errors.Is(err, ErrServerSilent):
		// a query its asker gave up says nothing about the server
	default:
		if server == nil {
			if s.servers == nil {
				s.servers = make(map[string]*silentServer)
			}
			server = &silentServer{}
			s.servers[tag] = server
		}
		if !server.silent && startAt.After(server.countedAt) {
			server.failures++
			server.countedAt = time.Now()
			if server.failures >= silentAfter {
				server.silent, becameSilent = true, true
			}
		}
	}
	if server != nil && !server.silent && server.failures == 0 && server.probes == 0 {
		delete(s.servers, tag)
	}
	s.access.Unlock()
	if logger == nil {
		return
	}
	if wasSilent {
		logger.WarnContext(stateContext(ctx), "server ", tag, " answers again")
	}
	if becameSilent {
		logger.WarnContext(stateContext(ctx), E.Cause(err, "server ", tag, " failed ", silentAfter, " times in a row: queries to it fail at once until it answers"))
	}
}

// reset forgets the servers: sing-box has left the network they were silent on.
func (s *silentServers) reset() {
	s.access.Lock()
	for tag, server := range s.servers {
		server.failures, server.silent = 0, false
		server.countedAt = time.Now()
		if server.probes == 0 {
			delete(s.servers, tag)
		}
	}
	s.access.Unlock()
}

// answersItself tells a transport that answers from what it holds and asks no server
// (FakeIP, hosts). Its error is about the query (FakeIP gives addresses only, and refuses
// a TXT or an SRV question), not the silence of a server: it is never taken for silent.
func answersItself(transport adapter.DNSTransport) bool {
	switch transport.Type() {
	case C.DNSTypeFakeIP, C.DNSTypeHosts:
		return true
	}
	return false
}

// exchangeWatched is exchangeTransport for a server that may be silent.
func (c *Client) exchangeWatched(ctx context.Context, transport adapter.DNSTransport, message *mDNS.Msg) (*mDNS.Msg, error) {
	if answersItself(transport) {
		return c.exchangeTransport(ctx, transport, message)
	}
	tag := transport.Tag()
	silent, probe := c.silent.begin(tag)
	if silent {
		if probe {
			go c.probeSilent(ctx, transport, message.Copy())
		}
		return nil, ErrServerSilent
	}
	startAt := time.Now()
	response, err := c.exchangeTransport(ctx, transport, message)
	c.silent.done(ctx, c.logger, tag, startAt, err, false)
	return response, err
}

func (c *Client) exchangeWatchedAsync(ctx context.Context, transport adapter.DNSTransport, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	if answersItself(transport) {
		c.exchangeTransportAsync(ctx, transport, message, callback)
		return
	}
	tag := transport.Tag()
	silent, probe := c.silent.begin(tag)
	if silent {
		if probe {
			go c.probeSilent(ctx, transport, message.Copy())
		}
		callback(nil, ErrServerSilent)
		return
	}
	startAt := time.Now()
	c.exchangeTransportAsync(ctx, transport, message, func(response *mDNS.Msg, err error) {
		c.silent.done(ctx, c.logger, tag, startAt, err, false)
		callback(response, err)
	})
}

// probeSilent sends the query of an asker who was not kept waiting: only whether the
// server responds is taken from it. It does not end with the asker, and not later than
// the box.
func (c *Client) probeSilent(ctx context.Context, transport adapter.DNSTransport, message *mDNS.Msg) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.timeout)
	defer cancel()
	if c.ctx != nil {
		defer context.AfterFunc(c.ctx, cancel)()
	}
	startAt := time.Now()
	_, err := c.exchangeTransport(ctx, transport, message)
	c.silent.done(ctx, c.logger, transport.Tag(), startAt, err, true)
}

// FailureResponse is what an asker is sent for a query whose exchange failed: SERVFAIL
// in place of the error. A query that a rule dropped keeps its error and gets nothing,
// as the rule says.
func FailureResponse(message *mDNS.Msg, response *mDNS.Msg, err error) (*mDNS.Msg, error) {
	if err == nil || errors.Is(err, R.ErrDrop) || R.IsRejected(err) || len(message.Question) == 0 {
		return response, err
	}
	return FixedResponseStatus(message, mDNS.RcodeServerFailure), nil
}
