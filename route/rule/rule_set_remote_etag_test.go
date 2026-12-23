package rule

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"

	"github.com/stretchr/testify/require"
)

// A list that came without an ETag (another node of a CDN, a page in its place) does not keep
// the ETag of the one before it: the server that has the list before again would answer "not
// modified", and the content of the answer without an ETag would stay, also after a restart.
func TestRemoteRuleSetWithoutETagForgetsTheOldOne(t *testing.T) {
	var withoutETag atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if withoutETag.Load() {
			w.Write([]byte(`{"version":3,"rules":[{"domain_suffix":["second.example"]}]}`))
			return
		}
		if r.Header.Get("If-None-Match") == `"first"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Etag", `"first"`)
		w.Write([]byte(`{"version":3,"rules":[{"domain_suffix":["first.example"]}]}`))
	}))
	defer server.Close()
	cache := &savingCache{saved: make(map[string]*adapter.SavedBinary)}
	newSet := func() *RemoteRuleSet {
		set := newTestRuleSet(server.URL)
		set.options.Format = C.RuleSetFormatSource
		set.cacheFile = cache
		return set
	}
	has := func(set *RemoteRuleSet, name string) bool {
		return set.content.Load().rules[0].Match(&adapter.InboundContext{Domain: name})
	}
	set := newSet()
	require.NoError(t, set.fetch(context.Background(), false))
	require.True(t, has(set, "first.example"))
	require.Equal(t, `"first"`, cache.saved["test"].LastEtag)

	withoutETag.Store(true)
	require.NoError(t, set.fetch(context.Background(), false))
	require.True(t, has(set, "second.example"))

	withoutETag.Store(false)
	restarted := newSet()
	restarted.loadCached()
	require.True(t, has(restarted, "second.example"))
	for name, current := range map[string]*RemoteRuleSet{"running": set, "restarted": restarted} {
		require.NoError(t, current.fetch(context.Background(), false))
		require.True(t, has(current, "first.example"), name)
		require.Equal(t, `"first"`, current.lastEtag, name)
	}
}
