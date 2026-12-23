package clashapi

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/protocol/group"
	"github.com/sagernet/sing-box/protocol/group/urltestgroup"
	"github.com/sagernet/sing/common"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/json/badjson"
	N "github.com/sagernet/sing/common/network"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
)

func proxyRouter(server *Server, router adapter.Router) http.Handler {
	r := chi.NewRouter()
	r.Get("/", getProxies(server))

	r.Route("/{name}", func(r chi.Router) {
		r.Use(parseProxyName, findProxyByName(server))
		r.Get("/", getProxy(server))
		r.Get("/delay", getProxyDelay(server))
		r.Put("/", updateProxy)
	})
	return r
}

func parseProxyName(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := getEscapeParam(r, "name")
		ctx := context.WithValue(r.Context(), CtxKeyProxyName, name)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func findProxyByName(server *Server) func(next http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			name := r.Context().Value(CtxKeyProxyName).(string)
			proxy, exist := server.outbound.Outbound(name)
			if !exist {
				render.Status(r, http.StatusNotFound)
				render.JSON(w, r, ErrNotFound)
				return
			}
			ctx := context.WithValue(r.Context(), CtxKeyProxy, proxy)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func proxyInfo(server *Server, detour adapter.Outbound) *badjson.JSONObject {
	var info badjson.JSONObject
	var clashType string
	switch detour.Type() {
	case C.TypeBlock:
		clashType = "Reject"
	default:
		clashType = C.ProxyDisplayName(detour.Type())
	}
	info.Put("type", clashType)
	info.Put("name", detour.Tag())
	info.Put("udp", common.Contains(detour.Network(), N.NetworkUDP))
	delayHistory := server.urlTestHistory.LoadURLTestHistory(group.RealTag(detour, N.NetworkTCP))
	if delayHistory != nil {
		info.Put("history", []*adapter.URLTestHistory{delayHistory})
	} else {
		info.Put("history", []*adapter.URLTestHistory{})
	}
	if loss := lossInfo(server.urlTestHistory, group.RealTag(detour, N.NetworkTCP)); loss != nil {
		info.Put("loss", loss)
	}
	if urlTest, isURLTest := detour.(*urltestgroup.URLTest); isURLTest {
		if mode := urlTest.Mode(); mode != "fastest" {
			info.Put("mode", mode)
		}
		if balance := urlTest.Balance(); balance != nil {
			info.Put("balance", balance)
		}
	}
	if group, isGroup := detour.(adapter.OutboundGroup); isGroup {
		var now string
		if selected := group.Selected(N.NetworkTCP); selected != nil {
			now = selected.Tag()
		}
		info.Put("now", now)
		info.Put("all", group.All())
		// the end of "all" that a delay test of the group leaves out (podkop-engine)
		if withFallbacks, isURLTest := detour.(interface{ Fallbacks() []string }); isURLTest && len(withFallbacks.Fallbacks()) > 0 {
			info.Put("fallbacks", withFallbacks.Fallbacks())
		}
	}
	return &info
}

// lossInfo is what the loss probes of a tag counted (podkop-engine): the probes, segments
// and lost segments over the last 1, 3, 6, 12 and 24 hours, the least RTT, and when a probe
// last could not count; nil when there was no probe.
func lossInfo(history *urltest.HistoryStorage, tag string) *badjson.JSONObject {
	now := time.Now()
	windows := history.LossWindows(tag, now)
	notCounted := history.LossNotCounted(tag)
	if len(windows) == 0 && notCounted.IsZero() {
		return nil
	}
	var info badjson.JSONObject
	list := make([]map[string]any, 0, len(windows))
	for _, window := range windows {
		list = append(list, map[string]any{
			"hours":    window.Hours,
			"probes":   window.Probes,
			"segments": window.Segments,
			"lost":     window.Lost,
		})
	}
	info.Put("windows", list)
	if rtt := history.LossRTT(tag, now); rtt > 0 {
		info.Put("rtt", rtt.Milliseconds())
	}
	if !notCounted.IsZero() {
		info.Put("not_counted", notCounted)
	}
	return &info
}

func getProxies(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		var proxyMap badjson.JSONObject
		outbounds := common.Filter(server.outbound.Outbounds(), func(detour adapter.Outbound) bool {
			return detour.Tag() != ""
		})
		outbounds = append(outbounds, common.Map(common.Filter(server.endpoint.Endpoints(), func(detour adapter.Endpoint) bool {
			return detour.Tag() != ""
		}), func(it adapter.Endpoint) adapter.Outbound {
			return it
		})...)

		allProxies := make([]string, 0, len(outbounds))

		for _, detour := range outbounds {
			switch detour.Type() {
			case C.TypeDirect, C.TypeBlock, C.TypeDNS:
				continue
			}
			allProxies = append(allProxies, detour.Tag())
		}

		defaultTag := server.outbound.Default().Tag()

		sort.SliceStable(allProxies, func(i, j int) bool {
			return allProxies[i] == defaultTag
		})

		// fix clash dashboard
		proxyMap.Put("GLOBAL", map[string]any{
			"type":    "Fallback",
			"name":    "GLOBAL",
			"udp":     true,
			"history": []*adapter.URLTestHistory{},
			"all":     allProxies,
			"now":     defaultTag,
		})

		for i, detour := range outbounds {
			var tag string
			if detour.Tag() == "" {
				tag = F.ToString(i)
			} else {
				tag = detour.Tag()
			}
			proxyMap.Put(tag, proxyInfo(server, detour))
		}
		var responseMap badjson.JSONObject
		responseMap.Put("proxies", &proxyMap)
		response, err := responseMap.MarshalJSON()
		if err != nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError(err.Error()))
			return
		}
		w.Write(response)
	}
}

func getProxy(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		proxy := r.Context().Value(CtxKeyProxy).(adapter.Outbound)
		response, err := proxyInfo(server, proxy).MarshalJSON()
		if err != nil {
			render.Status(r, http.StatusInternalServerError)
			render.JSON(w, r, newError(err.Error()))
			return
		}
		w.Write(response)
	}
}

type UpdateProxyRequest struct {
	Name string `json:"name"`
}

func updateProxy(w http.ResponseWriter, r *http.Request) {
	req := UpdateProxyRequest{}
	if err := render.DecodeJSON(r.Body, &req); err != nil {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, ErrBadRequest)
		return
	}

	proxy := r.Context().Value(CtxKeyProxy).(adapter.Outbound)
	selector, ok := proxy.(*group.Selector)
	if !ok {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("Must be a Selector"))
		return
	}

	if !selector.SelectOutbound(req.Name) {
		render.Status(r, http.StatusBadRequest)
		render.JSON(w, r, newError("Selector update error: not found"))
		return
	}

	render.NoContent(w, r)
}

// urlTestLinks is a URL test group that tells the URLs of its tests (podkop-engine: the group of
// protocol/group/urltestgroup).
type urlTestLinks interface {
	adapter.URLTestGroup
	TestLinks() []string
}

// testedWith is whether a URL test group that holds the outbound tag, itself or through a group
// in it, tests with link (podkop-engine). A delay test with an http:// URL is tested with the
// default URL of the engine instead (upstream 9d32fc9bd): a dashboard asks with a plain-HTTP
// default of its own. A URL the configuration gives a group is no such default, and a test of
// one of its members with another URL measures what the group never asks for: a server that
// reaches the group's site and not the default one was told down, and the group, which takes
// the result of a test by hand, left it.
func testedWith(outboundManager adapter.OutboundManager, tag string, link string) bool {
	for _, detour := range outboundManager.Outbounds() {
		urlTestGroup, isURLTestGroup := detour.(urlTestLinks)
		if !isURLTestGroup || !slices.Contains(urlTestGroup.TestLinks(), link) {
			continue
		}
		if groupContains(outboundManager, urlTestGroup, tag, map[string]bool{detour.Tag(): true}) {
			return true
		}
	}
	return false
}

func groupContains(outboundManager adapter.OutboundManager, outboundGroup adapter.OutboundGroup, tag string, visited map[string]bool) bool {
	for _, memberTag := range outboundGroup.All() {
		if memberTag == tag {
			return true
		}
		member, loaded := outboundManager.Outbound(memberTag)
		if !loaded {
			continue
		}
		if group.RealTag(member, N.NetworkTCP) == tag {
			return true
		}
		memberGroup, isGroup := member.(adapter.OutboundGroup)
		if !isGroup || visited[memberTag] {
			continue
		}
		visited[memberTag] = true
		if groupContains(outboundManager, memberGroup, tag, visited) {
			return true
		}
	}
	return false
}

// testByGroup has the URL test group that holds an outbound with a result test it, after a test of
// a client, begun at began, failed with err (podkop-engine). The URL of the client may be blocked
// where those of the group are not, so its failure takes no result away; but no round comes for a
// group at rest, and the outbound may be dead. Not after a lookup no DNS server replied to: the
// test would be the second in a row, and the queries of every other outbound to that DNS server
// would fail at once until it replies. A dial that is made apart from its caller (gRPC, XHTTP,
// multiplex, SSH, the QUIC protocols) reports the end of the time only, not the lookup: the group
// tests then, with one lookup for both its URLs (nameUnanswered in urltestgroup).
func testByGroup(outboundManager adapter.OutboundManager, tag string, began time.Time, err error) {
	if unanswered := (*dialer.UnansweredError)(nil); errors.As(err, &unanswered) {
		return
	}
	if outbound, loaded := outboundManager.Outbound(tag); loaded {
		urltestgroup.NoteTest(outboundManager, outbound, began)
	}
	go urltestgroup.TestMember(context.Background(), outboundManager, tag, false)
}

func getProxyDelay(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		proxy := r.Context().Value(CtxKeyProxy).(adapter.Outbound)
		url := query.Get("url")
		if strings.HasPrefix(url, "http://") && !testedWith(server.outbound, proxy.Tag(), url) {
			url = ""
		}
		timeout, err := strconv.ParseInt(query.Get("timeout"), 10, 16)
		if err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, ErrBadRequest)
			return
		}

		ctx, cancel := context.WithTimeout(context.Background(), time.Millisecond*time.Duration(timeout))
		defer cancel()

		began := time.Now()
		delay, err := urltest.URLTest(ctx, url, proxy)
		defer func() {
			realTag := group.RealTag(proxy, N.NetworkTCP)
			var urlTestGroups []adapter.URLTestGroup
			for _, detour := range server.outbound.Outbounds() {
				urlTestGroup, isURLTestGroup := detour.(adapter.URLTestGroup)
				if isURLTestGroup && groupContains(server.outbound, urlTestGroup, realTag, map[string]bool{detour.Tag(): true}) {
					urlTestGroups = append(urlTestGroups, urlTestGroup)
				}
			}
			if err != nil && len(urlTestGroups) > 0 && server.urlTestHistory.LoadURLTestHistory(realTag) != nil {
				testByGroup(server.outbound, realTag, began, err)
				return
			}
			switch {
			case server.urlTestHistory.URLTestSmoothed(realTag):
				// a member whose delay is the median of the rounds of its groups keeps it: one
				// test with the URL of the client is no round (podkop-engine)
			case err != nil:
				server.urlTestHistory.StoreURLTestFailure(realTag, time.Now())
			default:
				server.urlTestHistory.StoreURLTestHistory(realTag, &adapter.URLTestHistory{
					Time:  time.Now(),
					Delay: delay,
				})
			}
			for _, urlTestGroup := range urlTestGroups {
				urlTestGroup.PerformUpdateCheck()
			}
		}()

		if ctx.Err() != nil {
			render.Status(r, http.StatusGatewayTimeout)
			render.JSON(w, r, ErrRequestTimeout)
			return
		}

		if err != nil || delay == 0 {
			render.Status(r, http.StatusServiceUnavailable)
			render.JSON(w, r, newError("An error occurred in the delay test"))
			return
		}

		render.JSON(w, r, render.M{
			"delay": delay,
		})
	}
}
