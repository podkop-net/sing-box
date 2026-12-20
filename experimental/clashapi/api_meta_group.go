package clashapi

import (
	"context"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/protocol/group/urltestgroup"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/json/badjson"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/render"
)

func groupRouter(server *Server) http.Handler {
	r := chi.NewRouter()
	r.Get("/", getGroups(server))
	r.Route("/{name}", func(r chi.Router) {
		r.Use(parseProxyName, findProxyByName(server))
		r.Get("/", getGroup(server))
		r.Get("/delay", getGroupDelay(server))
	})
	return r
}

func getGroups(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		groups := common.Map(common.Filter(server.outbound.Outbounds(), func(it adapter.Outbound) bool {
			_, isGroup := it.(adapter.OutboundGroup)
			return isGroup
		}), func(it adapter.Outbound) *badjson.JSONObject {
			return proxyInfo(server, it)
		})
		render.JSON(w, r, render.M{
			"proxies": groups,
		})
	}
}

func getGroup(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		proxy := r.Context().Value(CtxKeyProxy).(adapter.Outbound)
		if _, ok := proxy.(adapter.OutboundGroup); ok {
			render.JSON(w, r, proxyInfo(server, proxy))
			return
		}
		render.Status(r, http.StatusNotFound)
		render.JSON(w, r, ErrNotFound)
	}
}

func getGroupDelay(server *Server) func(w http.ResponseWriter, r *http.Request) {
	return func(w http.ResponseWriter, r *http.Request) {
		proxy := r.Context().Value(CtxKeyProxy).(adapter.Outbound)
		outboundGroup, ok := proxy.(adapter.OutboundGroup)
		if !ok {
			render.Status(r, http.StatusNotFound)
			render.JSON(w, r, ErrNotFound)
			return
		}

		query := r.URL.Query()
		url := query.Get("url")
		timeout, err := strconv.ParseInt(query.Get("timeout"), 10, 32)
		if err != nil {
			render.Status(r, http.StatusBadRequest)
			render.JSON(w, r, ErrBadRequest)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), time.Millisecond*time.Duration(timeout))
		defer cancel()

		var result map[string]uint16
		if urlTestGroup, isURLTestGroup := outboundGroup.(adapter.URLTestGroup); isURLTestGroup {
			result, err = urlTestGroup.URLTest(ctx)
		} else {
			outbounds := common.FilterNotNil(common.Map(outboundGroup.All(), func(it string) adapter.Outbound {
				itOutbound, _ := server.outbound.Outbound(it)
				return itOutbound
			}))
			result = urlTestMembers(ctx, server, outbounds, url)
		}

		if err != nil {
			render.Status(r, http.StatusGatewayTimeout)
			render.JSON(w, r, newError(err.Error()))
			return
		}

		render.JSON(w, r, result)
	}
}

// urlTestMembers tests the members of a group that is not a URL test group with link
// (podkop-engine). An http:// URL is kept for a member that a URL test group tests with it, as a
// delay test of the member alone keeps it (testedWith), and the others are tested with the
// default URL of the engine (upstream 9d32fc9bd): a member that reaches the sites of its group
// and not the default one is no longer told down by a test of a selector that holds it. Both
// kinds are tested at once, within the time of the request.
func urlTestMembers(ctx context.Context, server *Server, outbounds []adapter.Outbound, link string) map[string]uint16 {
	test := func(outbounds []adapter.Outbound, link string) map[string]uint16 {
		return urltestgroup.URLTestOutbounds(ctx, server.outbound, server.urlTestHistory, server.logger, outbounds, link, 0, true, false)
	}
	if !strings.HasPrefix(link, "http://") {
		return test(outbounds, link)
	}
	var kept, replaced []adapter.Outbound
	for _, outbound := range outbounds {
		if testedWith(server.outbound, outbound.Tag(), link) {
			kept = append(kept, outbound)
		} else {
			replaced = append(replaced, outbound)
		}
	}
	if len(kept) == 0 {
		return test(replaced, "")
	}
	var (
		wait       sync.WaitGroup
		keptResult map[string]uint16
	)
	wait.Go(func() {
		keptResult = test(kept, link)
	})
	result := test(replaced, "")
	wait.Wait()
	maps.Copy(result, keptResult)
	return result
}
