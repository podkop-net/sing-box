package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// A check passes with a tor outbound the configuration does not permit, as the start does, and warns
// of it, once; it is silent when the configuration permits it, and where it is not the command.
func TestCheckWarnsOfRefusedOutbound(t *testing.T) {
	ctx, paths, logger := globalCtx, configPaths, log.StdLogger()
	t.Cleanup(func() {
		globalCtx, configPaths = ctx, paths
		log.SetStdLogger(logger)
	})
	run := func(experimental string, more string, look bool) (string, error) {
		var output bytes.Buffer
		factory := log.NewDefaultFactory(context.Background(), log.Formatter{DisableColors: true}, &output, "", nil, false)
		require.NoError(t, factory.Start())
		log.SetStdLogger(factory.Logger())
		path := filepath.Join(t.TempDir(), "config.json")
		require.NoError(t, os.WriteFile(path, []byte(`{"outbounds": [{"type": "direct", "tag": "direct-out"}, {"type": "tor", "tag": "tor-out", "extra_args": ["--quiet"]`+more+`}], "experimental": {`+experimental+`}}`), 0o600))
		configPaths = []string{path}
		globalCtx = include.Context(service.ContextWith(context.Background(), deprecated.NewStderrManager(log.StdLogger())))
		var err error
		if look {
			err = check(tellRefused)
		} else {
			err = check()
		}
		return output.String(), err
	}
	output, err := run("", "", true)
	if err != nil && strings.Contains(err.Error(), "not included in this build") {
		t.Skip("a build without tor")
	}
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(output, "\n"), output)
	require.Contains(t, output, "WARN")
	require.Contains(t, output, "outbound/tor[tor-out]: this outbound stays closed: extra_args: arguments for tor; experimental.tor_unrestricted permits it")

	output, err = run(`"tor_unrestricted": true`, "", true)
	require.NoError(t, err)
	require.Empty(t, output)
	output, err = run("", "", false)
	require.NoError(t, err)
	require.Empty(t, output)
	// what is wrong with the configuration stays an error
	_, err = run("", `, "detour": "missing"`, true)
	require.ErrorContains(t, err, "missing")
}
