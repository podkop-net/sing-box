package option

import "github.com/sagernet/sing/common/json/badoption"

type ExperimentalOptions struct {
	CacheFile *CacheFileOptions `json:"cache_file,omitempty"`
	ClashAPI  *ClashAPIOptions  `json:"clash_api,omitempty"`
	V2RayAPI  *V2RayAPIOptions  `json:"v2ray_api,omitempty"`
	Debug     *DebugOptions     `json:"debug,omitempty"`
	// podkop-engine
	UTLSFallback    *UTLSFallbackOptions `json:"utls_fallback,omitempty"`
	TorUnrestricted TorUnrestricted      `json:"tor_unrestricted,omitempty"`
}

// TorUnrestricted lets a tor outbound start a program of any name and give it arguments
// (podkop-engine). It is no option of the outbound, which may come from elsewhere than the rest
// of the configuration (see protocol/tor/restrict.go). SING_BOX_TOR_UNRESTRICTED=1 in the
// environment does the same.
type TorUnrestricted bool

// UTLSFallbackOptions turn the uTLS fingerprint fallback of TLS clients on or off for the
// whole configuration (podkop-engine): a client with a uTLS fingerprint tries the
// fingerprint as it is, then without its X25519MLKEM768 key share, then firefox (safari, a random
// that has drawn Safari, and randomized without the key share first), and keeps the first that the
// server takes and the path lets through (see common/tls/utls_fallback.go). It does not decide the cipher (utls.cipher_order):
// off, a REALITY client on a CPU without AES hardware still goes from ChaCha20-Poly1305 first to
// AES-GCM first with a server that refuses it, with no other change of the fingerprint. Without the
// option the environment decides (SING_BOX_UTLS_FALLBACK, any value turns it on). With it the
// environment is not read.
// Fingerprints is no longer used: it is read so that configurations written for the list
// of earlier revisions stay valid.
type UTLSFallbackOptions struct {
	Enabled      bool                       `json:"enabled,omitempty"`
	Fingerprints badoption.Listable[string] `json:"fingerprints,omitempty"`
}

type CacheFileOptions struct {
	Enabled     bool               `json:"enabled,omitempty"`
	Path        string             `json:"path,omitempty"`
	CacheID     string             `json:"cache_id,omitempty"`
	StoreFakeIP bool               `json:"store_fakeip,omitempty"`
	StoreRDRC   bool               `json:"store_rdrc,omitempty" schema:"omit"`
	RDRCTimeout badoption.Duration `json:"rdrc_timeout,omitempty"`
	StoreDNS    bool               `json:"store_dns,omitempty"`
}

type ClashAPIOptions struct {
	ExternalController               string                     `json:"external_controller,omitempty"`
	ExternalUI                       string                     `json:"external_ui,omitempty"`
	ExternalUIDownloadURL            string                     `json:"external_ui_download_url,omitempty"`
	ExternalUIDownloadDetour         string                     `json:"external_ui_download_detour,omitempty" reference:"outbound"`
	Secret                           string                     `json:"secret,omitempty"`
	DefaultMode                      string                     `json:"default_mode,omitempty"`
	AccessControlAllowOrigin         badoption.Listable[string] `json:"access_control_allow_origin,omitempty"`
	AccessControlAllowPrivateNetwork bool                       `json:"access_control_allow_private_network,omitempty"`

	// Deprecated: migrated to global cache file
	CacheFile string `json:"cache_file,omitempty" schema:"omit"`
	// Deprecated: migrated to global cache file
	CacheID string `json:"cache_id,omitempty" schema:"omit"`
	// Deprecated: migrated to global cache file
	StoreMode bool `json:"store_mode,omitempty" schema:"omit"`
	// Deprecated: migrated to global cache file
	StoreSelected bool `json:"store_selected,omitempty" schema:"omit"`
	// Deprecated: migrated to global cache file
	StoreFakeIP bool `json:"store_fakeip,omitempty" schema:"omit"`
}

type V2RayAPIOptions struct {
	Listen string                    `json:"listen,omitempty"`
	Stats  *V2RayStatsServiceOptions `json:"stats,omitempty"`
}

type V2RayStatsServiceOptions struct {
	Enabled   bool     `json:"enabled,omitempty"`
	Inbounds  []string `json:"inbounds,omitempty"`
	Outbounds []string `json:"outbounds,omitempty"`
	Users     []string `json:"users,omitempty"`
}
