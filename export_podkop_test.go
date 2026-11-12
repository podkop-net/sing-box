package box

import (
	"context"
	"os"
	"time"

	"github.com/sagernet/sing-box/common/trafficcontrol"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

// What the tests of UpdateOutbounds (box_podkop_test.go) look at.

func (s *Box) DrainOnce(now time.Time) bool {
	return s.drainOnce(now)
}

func (s *Box) KeptOutbounds() int {
	s.hot.access.Lock()
	defer s.hot.access.Unlock()
	return len(s.hot.kept)
}

func (s *Box) TrafficManager() *trafficcontrol.Manager {
	return service.PtrFromContext[trafficcontrol.Manager](s.scope.Context())
}

// DrainEvery sets how often the kept outbounds are looked at, until restore is called.
func DrainEvery(every time.Duration) (restore func()) {
	before := drainEvery
	drainEvery = every
	return func() { drainEvery = before }
}

var DrainMin, DrainMax = drainMin, drainMax

// ExchangeDNS asks the DNS server of the tag itself, past the rules.
func (s *Box) ExchangeDNS(ctx context.Context, server string, message *mDNS.Msg) (*mDNS.Msg, error) {
	transport, loaded := s.dnsTransport.Transport(server)
	if !loaded {
		return nil, os.ErrNotExist
	}
	return transport.Exchange(ctx, message)
}
