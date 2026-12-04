package rule_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/stretchr/testify/require"
)

// A cache file that cannot be opened moves to the temporary directory (podkop-engine,
// experimental/cachefile/runtime_file.go): the box starts with a cache, the remote
// rule-set it downloads is saved there and FakeIP keeps its table there. A box that
// replaces it finds the file and starts with the list from it, with the list's server
// gone.
func TestBoxMovesItsCacheFile(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(mixedList))
	}))
	// the path of the cache file is a directory: it cannot be opened as a file
	directory := t.TempDir()
	temp := t.TempDir()
	t.Chdir(t.TempDir())
	configuration := `{
  "log": {"level": "debug"},
  "dns": {
    "servers": [
      {"type": "udp", "tag": "dns-x", "server": "127.0.0.1", "server_port": 1},
      {"type": "fakeip", "tag": "fakeip", "inet4_range": "198.18.0.0/15"}
    ],
    "rules": [{"action": "reject", "query_type": "HTTPS"}, {"rule_set": ["list"], "action": "route", "server": "fakeip"}]
  },
  "route": {
    "rule_set": [{"type": "remote", "tag": "list", "format": "source", "url": "` + server.URL + `", "update_interval": "1h"}],
    "rules": [{"rule_set": ["list"], "outbound": "direct"}],
    "final": "direct"
  },
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "experimental": {"cache_file": {"enabled": true, "path": "` + directory + `", "store_fakeip": true}}
}`
	start := func() (*box.Box, *memLog, adapter.CacheFile) {
		logs := &memLog{}
		ctx := include.Context(service.ContextWith[deprecated.Manager](filemanager.WithDefault(context.Background(), "", temp, os.Getuid(), os.Getgid()), deprecated.NewStderrManager(log.StdLogger())))
		var options option.Options
		require.NoError(t, options.UnmarshalJSONContext(ctx, []byte(configuration)))
		instance, err := box.New(box.Options{Context: ctx, Options: options, PlatformLogWriter: logs})
		require.NoError(t, err)
		require.NoError(t, instance.Start(), logs.dump())
		cacheFile := service.FromContext[adapter.CacheFile](ctx)
		require.NotNil(t, cacheFile)
		require.False(t, adapter.CacheFileUnopened(cacheFile), logs.dump())
		return instance, logs, cacheFile
	}

	instance, logs, cacheFile := start()
	moved, reason := cacheFile.(adapter.CacheFileMoved).Moved()
	require.True(t, strings.HasPrefix(moved, temp), moved)
	require.Error(t, reason)
	require.Equal(t, 1, logs.count("the cache moved to "+moved), logs.dump())
	require.Zero(t, logs.count("running without it"), logs.dump())
	require.Zero(t, logs.count("the cache file is not open"), logs.dump())
	ruleSet, loaded := instance.Router().RuleSet("list")
	require.True(t, loaded)
	require.Eventually(t, func() bool {
		saved := cacheFile.LoadRuleSet("list")
		return ruleSet.Metadata().ContainsNonIPCIDRRule && saved != nil && string(saved.Content) == mixedList
	}, 5*time.Second, 50*time.Millisecond, logs.dump())
	require.NoError(t, instance.Close())
	server.Close()
	asked := requests.Load()

	instance, logs, cacheFile = start()
	defer instance.Close()
	again, reason := cacheFile.(adapter.CacheFileMoved).Moved()
	require.Equal(t, moved, again)
	require.Error(t, reason)
	require.Equal(t, 1, logs.count("before this box started"), logs.dump())
	ruleSet, loaded = instance.Router().RuleSet("list")
	require.True(t, loaded)
	require.True(t, ruleSet.Metadata().ContainsNonIPCIDRRule, "the list is read from the moved cache: %s", logs.dump())
	require.Zero(t, logs.count("starting empty"), logs.dump())
	require.Equal(t, asked, requests.Load())
}
