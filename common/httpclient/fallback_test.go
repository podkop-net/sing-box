package httpclient

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

// The fallbacks of a client are the shared transports of the tags it names, in their order: of
// the default client, of a client named by tag, of inline options. A tag that names no client,
// or the client itself, is an error.
func TestResolveFallbacks(t *testing.T) {
	clients := []option.HTTPClient{
		{Tag: "lists", Fallback: badoption.Listable[string]{"via-b", "via-a"}},
		{Tag: "via-a"},
		{Tag: "via-b"},
		{Tag: "loop", Fallback: badoption.Listable[string]{"loop"}},
		{Tag: "lost", Fallback: badoption.Listable[string]{"nowhere"}},
	}
	manager := NewManager(context.Background(), log.NewNOPFactory().NewLogger("test"), clients, "lists")
	for _, tag := range []string{"via-a", "via-b"} {
		manager.sharedTransports[tag] = &sharedManagedTransport{managed: &ManagedTransport{tag: tag}, shared: &sharedState{}}
	}
	tags := func(fallbacks []adapter.HTTPFallback) []string {
		var result []string
		for _, fallback := range fallbacks {
			result = append(result, fallback.Tag)
			require.Equal(t, fallback.Tag, fallback.Transport.(*sharedRef).managed.tag)
		}
		return result
	}
	fallbacks, err := manager.ResolveFallbacks(nil)
	require.NoError(t, err)
	require.Equal(t, []string{"via-b", "via-a"}, tags(fallbacks))
	fallbacks, err = manager.ResolveFallbacks(&option.HTTPClientOptions{Tag: "lists"})
	require.NoError(t, err)
	require.Equal(t, []string{"via-b", "via-a"}, tags(fallbacks))
	fallbacks, err = manager.ResolveFallbacks(&option.HTTPClientOptions{Fallback: badoption.Listable[string]{"via-a"}})
	require.NoError(t, err)
	require.Equal(t, []string{"via-a"}, tags(fallbacks))
	fallbacks, err = manager.ResolveFallbacks(&option.HTTPClientOptions{Tag: "via-a"})
	require.NoError(t, err)
	require.Empty(t, fallbacks)
	_, err = manager.ResolveFallbacks(&option.HTTPClientOptions{Tag: "loop"})
	require.ErrorContains(t, err, "names the client itself")
	_, err = manager.ResolveFallbacks(&option.HTTPClientOptions{Tag: "lost"})
	require.ErrorContains(t, err, "http_client not found: nowhere")
	_, err = manager.ResolveFallbacks(&option.HTTPClientOptions{Tag: "unknown"})
	require.ErrorContains(t, err, "http_client not found: unknown")
	// no client is defined: the default one has no fallbacks
	fallbacks, err = NewManager(context.Background(), log.NewNOPFactory().NewLogger("test"), nil, "").ResolveFallbacks(nil)
	require.NoError(t, err)
	require.Empty(t, fallbacks)
}

// A client with fallback is told that the option goes away, once at the start, whether something
// uses it or not; so is a client written inline, where it is resolved. A client with outbounds, or
// with neither, is told nothing.
func TestFallbackDeprecated(t *testing.T) {
	var output bytes.Buffer
	factory := log.NewDefaultFactory(context.Background(), log.Formatter{BaseTime: time.Now(), DisableColors: true}, &output, "", nil, false)
	require.NoError(t, factory.Start())
	logger := factory.NewLogger("httpclient")
	lines := func() []string {
		var result []string
		for line := range strings.Lines(output.String()) {
			require.Contains(t, line, "WARN")
			_, message, _ := strings.Cut(strings.TrimSpace(line), "httpclient: ")
			result = append(result, message)
		}
		output.Reset()
		return result
	}
	manager := NewManager(context.Background(), logger, []option.HTTPClient{
		{Tag: "main"},
		{Tag: "ways", Outbounds: badoption.Listable[string]{"a", "b"}},
		{Tag: "unused", Fallback: badoption.Listable[string]{"main"}},
		{Tag: "lists", Fallback: badoption.Listable[string]{"main", "ways"}},
	}, "main")
	manager.sharedTransports["main"] = &sharedManagedTransport{managed: &ManagedTransport{tag: "main"}, shared: &sharedState{}}
	scope := adapter.NewScope(context.Background(), logger)
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, manager.Start(stage, scope))
	}
	const deprecated = "fallback is deprecated and will be removed in a later podkop-engine release, use a client of http_clients with outbounds instead"
	require.Equal(t, []string{"http_client[lists]: " + deprecated, "http_client[unused]: " + deprecated}, lines())
	// still in force
	_, err := manager.ResolveFallbacks(&option.HTTPClientOptions{Tag: "unused"})
	require.NoError(t, err)
	require.Empty(t, lines())

	// inline, with a detour: there is no outbound here to build the client on, the warning comes first
	inline := option.HTTPClientOptions{DialerOptions: option.DialerOptions{Detour: "a"}}
	_, err = manager.ResolveTransport(context.Background(), logger, inline)
	require.ErrorContains(t, err, "missing outbound manager")
	require.Empty(t, lines())
	inline.Fallback = badoption.Listable[string]{"main"}
	_, err = manager.ResolveTransport(context.Background(), logger, inline)
	require.ErrorContains(t, err, "missing outbound manager")
	require.Equal(t, []string{"http_client: " + deprecated}, lines())
	// why the line says where: outbounds in the place of an inline fallback does not start
	_, err = manager.ResolveDownloader(&option.HTTPClientOptions{Outbounds: badoption.Listable[string]{"a"}})
	require.ErrorContains(t, err, "one of http_clients")
}

// the option round-trips through JSON, by tag or inline
func TestFallbackOptionJSON(t *testing.T) {
	var client option.HTTPClient
	require.NoError(t, client.UnmarshalJSON([]byte(`{"tag":"lists","fallback":["via-a","via-b"]}`)))
	require.Equal(t, badoption.Listable[string]{"via-a", "via-b"}, client.Fallback)
	content, err := client.MarshalJSON()
	require.NoError(t, err)
	var again option.HTTPClient
	require.NoError(t, again.UnmarshalJSON(content))
	require.Equal(t, client.Fallback, again.Fallback)
}
