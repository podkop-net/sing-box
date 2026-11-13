package httpclient

import (
	"maps"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

var _ adapter.HTTPClientFallbacks = (*Manager)(nil)

// fallbackDeprecated is what a client with fallback is told: a client with outbounds does the
// same with one client, and remembers which way brought the last file. It has to be one of
// http_clients: outbounds on a client written inline is refused at the start (ResolveDownloader).
const fallbackDeprecated = "fallback is deprecated and will be removed in a later podkop-engine release, use a client of http_clients with outbounds instead"

// warnFallbacks names the clients that still use fallback, once each and in the order of their
// tags. A client nothing uses is named too: it is refused as well once the option is gone.
func (m *Manager) warnFallbacks() {
	for _, tag := range slices.Sorted(maps.Keys(m.defines)) {
		if len(m.defines[tag].Fallback) > 0 {
			m.logger.Warn("http_client[", tag, "]: ", fallbackDeprecated)
		}
	}
}

// ResolveFallbacks resolves the fallback clients of the client of options, or of the default
// client for nil: the shared transports of the tags its Fallback names, in their order.
func (m *Manager) ResolveFallbacks(options *option.HTTPClientOptions) ([]adapter.HTTPFallback, error) {
	var own string
	var tags []string
	switch {
	case options == nil:
		own = m.defaultTag
		if own == "" {
			return nil, nil
		}
		tags = m.defines[own].Fallback
	case options.Tag != "":
		own = options.Tag
		define, loaded := m.defines[own]
		if !loaded {
			return nil, E.New("http_client not found: ", own)
		}
		tags = define.Fallback
	default:
		tags = options.Fallback
	}
	fallbacks := make([]adapter.HTTPFallback, 0, len(tags))
	for _, tag := range tags {
		if own != "" && tag == own {
			return nil, E.New("http_client[", own, "]: fallback names the client itself")
		}
		sharedTransport, err := m.resolveShared(tag)
		if err != nil {
			return nil, E.Cause(err, "fallback")
		}
		fallbacks = append(fallbacks, adapter.HTTPFallback{Tag: tag, Transport: newSharedRef(sharedTransport.managed, sharedTransport.shared)})
	}
	return fallbacks, nil
}
