package clashapi

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

type delayTestOutbound struct {
	adapter.Outbound
	tag string
}

func (o *delayTestOutbound) Tag() string { return o.tag }

func (o *delayTestOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, syscall.ECONNREFUSED
}

type delayTestManager struct {
	adapter.OutboundManager
}

func (m *delayTestManager) Outbounds() []adapter.Outbound { return nil }

// A manual test that fails is a failure with its time, as one of a round: it takes the delay away,
// and what the download test found stays. The block detector reads both.
func TestProxyDelayFailureIsKept(t *testing.T) {
	history := urltest.NewHistoryStorage()
	history.StoreURLTestHistory("s", &adapter.URLTestHistory{Time: time.Now(), Delay: 10})
	history.StoreDownloadResult("s", urltest.DownloadResult{At: time.Now(), Received: 16 << 10, Stopped: true})
	server := &Server{urlTestHistory: history, outbound: &delayTestManager{}}
	before := time.Now()

	request := httptest.NewRequest(http.MethodGet, "/delay?url=https%3A%2F%2Fexample.invalid%2F&timeout=1000", nil)
	request = request.WithContext(context.WithValue(request.Context(), CtxKeyProxy, &delayTestOutbound{tag: "s"}))
	recorder := httptest.NewRecorder()
	getProxyDelay(server)(recorder, request)
	require.Equal(t, http.StatusServiceUnavailable, recorder.Code)

	require.Nil(t, history.LoadURLTestHistory("s"))
	failed, loaded := history.LoadURLTestFailure("s")
	require.True(t, loaded)
	require.False(t, failed.Before(before))
	download, loaded := history.LoadDownloadResult("s")
	require.True(t, loaded)
	require.True(t, download.Stopped)
}

// delayDialOutbound tells where a delay test through it went, and refuses the connection.
type delayDialOutbound struct {
	adapter.Outbound
	tag   string
	dials chan string
}

func (o *delayDialOutbound) Tag() string { return o.tag }

func (o *delayDialOutbound) DialContext(_ context.Context, _ string, destination M.Socksaddr) (net.Conn, error) {
	o.dials <- destination.String()
	return nil, syscall.ECONNREFUSED
}

// delayLinkGroup is a URL test group with the URLs of its tests.
type delayLinkGroup struct {
	adapter.Outbound
	tag     string
	members []string
	links   []string
}

func (g *delayLinkGroup) Tag() string                                        { return g.tag }
func (g *delayLinkGroup) All() []string                                      { return g.members }
func (g *delayLinkGroup) Selected(string) adapter.Outbound                   { return nil }
func (g *delayLinkGroup) AttachConnection(io.Closer) func()                  { return func() {} }
func (g *delayLinkGroup) TestLinks() []string                                { return g.links }
func (g *delayLinkGroup) PerformUpdateCheck()                                {}
func (g *delayLinkGroup) URLTest(context.Context) (map[string]uint16, error) { return nil, nil }

type delayLinkManager struct {
	adapter.OutboundManager
	outbounds []adapter.Outbound
}

func (m *delayLinkManager) Outbounds() []adapter.Outbound { return m.outbounds }

func (m *delayLinkManager) Outbound(tag string) (adapter.Outbound, bool) {
	for _, outbound := range m.outbounds {
		if outbound.Tag() == tag {
			return outbound, true
		}
	}
	return nil, false
}

// A delay test with an http:// URL goes to that URL when a URL test group that holds the outbound,
// itself or through a group in it, tests with it; a plain-HTTP URL no group of the outbound names,
// a dashboard's default, is replaced by the default URL of the engine, as upstream does.
func TestProxyDelayKeepsTheURLOfItsGroup(t *testing.T) {
	server := &delayDialOutbound{tag: "s", dials: make(chan string, 4)}
	rule := &delayLinkGroup{tag: "rule", members: []string{"s"}, links: []string{"http://check.test/x", "https://site.test/"}}
	outer := &delayLinkGroup{tag: "outer", members: []string{"inner"}, links: []string{"http://outer.test/"}}
	inner := &delayLinkGroup{tag: "inner", members: []string{"s"}, links: []string{"https://inner.test/"}}
	other := &delayLinkGroup{tag: "other", members: []string{"t"}, links: []string{"http://other.test/"}}
	manager := &delayLinkManager{outbounds: []adapter.Outbound{server, rule, outer, inner, other}}
	apiServer := &Server{urlTestHistory: urltest.NewHistoryStorage(), outbound: manager}
	for _, testCase := range []struct {
		link string
		went string
	}{
		{"http://check.test/x", "check.test:80"},
		{"http://outer.test/", "outer.test:80"},
		{"http://other.test/", "www.gstatic.com:443"},
		{"http://www.gstatic.com/generate_204", "www.gstatic.com:443"},
		{"https://elsewhere.test/", "elsewhere.test:443"},
	} {
		request := httptest.NewRequest(http.MethodGet, "/delay?url="+url.QueryEscape(testCase.link)+"&timeout=1000", nil)
		request = request.WithContext(context.WithValue(request.Context(), CtxKeyProxy, server))
		getProxyDelay(apiServer)(httptest.NewRecorder(), request)
		select {
		case went := <-server.dials:
			require.Equal(t, testCase.went, went, testCase.link)
		default:
			t.Fatalf("%s: no dial", testCase.link)
		}
	}
}

// delayMember is a member of a group whose delay is tested through the group.
type delayMember struct {
	*delayDialOutbound
}

func (o delayMember) Type() string           { return "socks" }
func (o delayMember) Dependencies() []string { return nil }

// delaySelector is a group that is not a URL test group.
type delaySelector struct {
	adapter.Outbound
	tag     string
	members []string
}

func (g *delaySelector) Tag() string                       { return g.tag }
func (g *delaySelector) All() []string                     { return g.members }
func (g *delaySelector) Selected(string) adapter.Outbound  { return nil }
func (g *delaySelector) AttachConnection(io.Closer) func() { return func() {} }

// The delay test of a group that is not a URL test group keeps an http:// URL for each member
// that a URL test group of the member tests with, as the test of the member alone does, and
// tests the other members with the default URL of the engine.
func TestGroupDelayKeepsTheURLOfEachMember(t *testing.T) {
	for _, testCase := range []struct {
		link        string
		wentS       string
		wentT       string
		description string
	}{
		{"http://check.test/x", "check.test:80", "www.gstatic.com:443", "the URL of the group of s"},
		{"http://other.test/", "www.gstatic.com:443", "other.test:80", "the URL of the group of t"},
		{"http://www.gstatic.com/generate_204", "www.gstatic.com:443", "www.gstatic.com:443", "a URL no group names"},
		{"https://elsewhere.test/", "elsewhere.test:443", "elsewhere.test:443", "an https:// URL"},
	} {
		// members of their own: a test through the same first server waits its turn
		s := delayMember{&delayDialOutbound{tag: "s", dials: make(chan string, 4)}}
		u := delayMember{&delayDialOutbound{tag: "t", dials: make(chan string, 4)}}
		rule := &delayLinkGroup{tag: "rule", members: []string{"s"}, links: []string{"http://check.test/x", "https://site.test/"}}
		other := &delayLinkGroup{tag: "other", members: []string{"t"}, links: []string{"http://other.test/"}}
		selector := &delaySelector{tag: "select", members: []string{"s", "t"}}
		manager := &delayLinkManager{outbounds: []adapter.Outbound{s, u, rule, other, selector}}
		apiServer := &Server{urlTestHistory: urltest.NewHistoryStorage(), outbound: manager, logger: log.NewNOPFactory().NewLogger("clash-api")}
		request := httptest.NewRequest(http.MethodGet, "/delay?url="+url.QueryEscape(testCase.link)+"&timeout=3000", nil)
		request = request.WithContext(context.WithValue(request.Context(), CtxKeyProxy, selector))
		getGroupDelay(apiServer)(httptest.NewRecorder(), request)
		for member, went := range map[*delayDialOutbound]string{s.delayDialOutbound: testCase.wentS, u.delayDialOutbound: testCase.wentT} {
			select {
			case dialed := <-member.dials:
				require.Equal(t, went, dialed, "%s: %s", testCase.description, member.tag)
			default:
				t.Fatalf("%s: no dial through %s", testCase.description, member.tag)
			}
		}
	}
}
