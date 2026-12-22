package urltest

import (
	"context"
	"crypto/tls"
	"maps"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/sagernet/sing-anytls"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-mux"
	"github.com/sagernet/sing-snell"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/common/observable"
)

type HistoryStorage struct {
	access       sync.RWMutex
	delayHistory map[string]*adapter.URLTestHistory
	updateHooks  []*observable.Subscriber[struct{}]
	detail       historyDetail
}

func NewHistoryStorage() *HistoryStorage {
	return &HistoryStorage{
		delayHistory: make(map[string]*adapter.URLTestHistory),
		detail:       newHistoryDetail(),
	}
}

func (s *HistoryStorage) AddUpdateHook(hook *observable.Subscriber[struct{}]) {
	s.access.Lock()
	defer s.access.Unlock()
	s.updateHooks = append(s.updateHooks, hook)
}

func (s *HistoryStorage) NotifyUpdated() {
	s.access.RLock()
	defer s.access.RUnlock()
	s.notifyUpdated()
}

func (s *HistoryStorage) LoadURLTestHistory(tag string) *adapter.URLTestHistory {
	if s == nil {
		return nil
	}
	s.access.RLock()
	defer s.access.RUnlock()
	return s.delayHistory[tag]
}

func (s *HistoryStorage) DeleteURLTestHistory(tag string) {
	s.access.Lock()
	delete(s.delayHistory, tag)
	s.detail.forget(tag)
	s.notifyUpdated()
	s.access.Unlock()
}

func (s *HistoryStorage) StoreURLTestHistory(tag string, history *adapter.URLTestHistory) {
	s.access.Lock()
	s.delayHistory[tag] = history
	s.detail.passed(tag)
	s.notifyUpdated()
	s.access.Unlock()
}

func (s *HistoryStorage) UpdateURLTestHistory(stored map[string]*adapter.URLTestHistory, deleted []string) {
	s.access.Lock()
	defer s.access.Unlock()
	for _, tag := range deleted {
		delete(s.delayHistory, tag)
		s.detail.forget(tag)
	}
	maps.Copy(s.delayHistory, stored)
	for tag := range stored {
		s.detail.passed(tag)
	}
}

func (s *HistoryStorage) notifyUpdated() {
	for _, updateHook := range s.updateHooks {
		updateHook.Emit(struct{}{})
	}
}

func (s *HistoryStorage) Close() error {
	s.access.Lock()
	defer s.access.Unlock()
	s.updateHooks = nil
	return nil
}

// DialError is the failure of a URL test whose dial through the detour failed
// (podkop-engine): the request never went out, so the failure says nothing of the URL.
// Through an outbound whose dial contacts only its own server it is that server which was
// not reached, and a test with another URL would fail the same way.
type DialError struct {
	Err error
}

func (e *DialError) Error() string {
	return e.Err.Error()
}

func (e *DialError) Unwrap() error {
	return e.Err
}

func URLTest(ctx context.Context, link string, detour N.Dialer) (uint16, error) {
	ctx = ContextWithTest(ctx)
	multiplexOutbound, isMultiplexOutbound := common.Cast[adapter.OutboundWithMultiplex](detour)
	if isMultiplexOutbound && multiplexOutbound.MultiplexEnabled() {
		warmContext := adapter.ContextWithKeepSession(ctx)
		warmContext = mux.ContextWithKeepSession(warmContext)
		warmContext = anytls.ContextWithKeepSession(warmContext)
		warmContext = contextWithQUICKeepSession(warmContext)
		warmContext = snell.ContextWithKeepSession(warmContext)
		_, err := urlTest(warmContext, link, detour)
		if err != nil {
			return 0, err
		}
	}
	return urlTest(ctx, link, detour)
}

func urlTest(ctx context.Context, link string, detour N.Dialer) (t uint16, err error) {
	if link == "" {
		link = "https://www.gstatic.com/generate_204"
	}
	linkURL, err := url.Parse(link)
	if err != nil {
		return
	}
	hostname := linkURL.Hostname()
	port := linkURL.Port()
	if port == "" {
		switch linkURL.Scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}

	start := time.Now()
	instance, err := detour.DialContext(ctx, "tcp", M.ParseSocksaddrHostPortStr(hostname, port))
	if err != nil {
		// podkop-engine: nothing was asked of the URL (DialError)
		return 0, &DialError{err}
	}
	defer instance.Close()
	if N.NeedHandshakeForWrite(instance) {
		start = time.Now()
	}
	req, err := http.NewRequest(http.MethodHead, link, nil)
	if err != nil {
		return
	}
	client := probeClient(ctx, instance)
	defer client.CloseIdleConnections()
	resp, err := client.Do(req.WithContext(ctx))
	if err != nil {
		return
	}
	resp.Body.Close()
	t = uint16(time.Since(start) / time.Millisecond)
	return
}

// probeHeaderLimit bounds the response headers a test reads (podkop-engine). The answer comes
// through the member tested, and net/http keeps up to 10 MB of headers by default: a member (or
// what it reaches) that sends headers without end would cost that for each test of a round, on
// a router. The headers of a test URL are some hundreds of bytes; web servers bound a header at
// 8 KB (nginx, Apache), all of them at 64 KB to 1 MB.
const probeHeaderLimit = 64 << 10

// probeClient makes an HTTP client that speaks over instance only, the connection the test
// dialed through the member: no redirects, no compression asked for (a download test counts
// the bytes that cross the link, and a body of zeros would compress to nothing), the TCP
// timeout, and response headers of probeHeaderLimit at most.
func probeClient(ctx context.Context, instance net.Conn) *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			MaxResponseHeaderBytes: probeHeaderLimit,
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return instance, nil
			},
			TLSClientConfig: &tls.Config{
				Time:    ntp.TimeFuncFromContext(ctx),
				RootCAs: adapter.RootPoolFromContext(ctx),
			},
			DisableCompression: true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: C.TCPTimeout,
	}
}
