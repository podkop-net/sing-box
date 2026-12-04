package rule_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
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

// A cache file that cannot be opened, where the temporary directory cannot hold one either
// (podkop-engine, experimental/cachefile/start_error.go and runtime_file.go): the box
// starts, a remote rule-set is downloaded and used, FakeIP has its store, and the log and
// the cache file itself tell that nothing is kept. Before, the start failed with
// "initialize cache-file: ...", on a read-only filesystem and on jffs2 alike.
func TestBoxStartsWithoutACacheFile(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(mixedList))
	}))
	t.Cleanup(server.Close)
	logs := &memLog{}
	// the path of the cache file is a directory: it cannot be opened as a file
	directory := t.TempDir()
	t.Chdir(t.TempDir())
	// the context the box is made with holds its services: the cache file is read from it,
	// as a program that embeds sing-box reads it
	// the temporary directory is a file
	temp := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(temp, nil, 0o644))
	ctx := include.Context(service.ContextWith[deprecated.Manager](filemanager.WithDefault(context.Background(), "", temp, os.Getuid(), os.Getgid()), deprecated.NewStderrManager(log.StdLogger())))
	var options option.Options
	require.NoError(t, options.UnmarshalJSONContext(ctx, []byte(`{
  "log": {"level": "debug"},
  "dns": {
    "servers": [
      {"type": "udp", "tag": "dns-x", "server": "127.0.0.1", "server_port": 1},
      {"type": "fakeip", "tag": "fakeip", "inet4_range": "198.18.0.0/15"}
    ],
    "rules": [{"action": "reject", "query_type": "HTTPS"}, {"rule_set": ["list"], "action": "route", "server": "fakeip"}]
  },
  "route": {
    "rule_set": [{"type": "remote", "tag": "list", "format": "source", "url": "`+server.URL+`", "update_interval": "1h"}],
    "rules": [{"rule_set": ["list"], "outbound": "direct"}],
    "final": "direct"
  },
  "outbounds": [{"type": "direct", "tag": "direct"}],
  "experimental": {"cache_file": {"enabled": true, "path": "`+directory+`", "store_fakeip": true}}
}`)))
	instance, err := box.New(box.Options{Context: ctx, Options: options, PlatformLogWriter: logs})
	require.NoError(t, err)
	require.NoError(t, instance.Start(), "the box must start without its cache file")
	t.Cleanup(func() { instance.Close() })
	require.Equal(t, 1, logs.count("running without it"), logs.dump())
	// the FakeIP store says once that it saves nothing, and tries no read or save
	require.Equal(t, 1, logs.count("the cache file is not open, addresses are not saved"), logs.dump())
	require.Zero(t, logs.count("database not open"), logs.dump())
	cacheFile := service.FromContext[adapter.CacheFile](ctx)
	require.NotNil(t, cacheFile)
	reporter, reports := cacheFile.(interface{ StartError() error })
	require.True(t, reports)
	require.Error(t, reporter.StartError())
	ruleSet, loaded := instance.Router().RuleSet("list")
	require.True(t, loaded)
	require.Eventually(t, func() bool { return ruleSet.Metadata().ContainsNonIPCIDRRule && logs.count("starting empty") == 0 }, 5*time.Second, 50*time.Millisecond, logs.dump())
}
