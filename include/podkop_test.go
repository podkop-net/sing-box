//go:build podkop_slim

package include

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// newBox creates (and closes) an instance from a configuration, as `sing-box check` does.
func newBox(content string) error {
	ctx := Context(service.ContextWith(context.Background(), deprecated.NewStderrManager(log.StdLogger())))
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(content))
	if err != nil {
		return err
	}
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		return err
	}
	return instance.Close()
}

const (
	testUUID      = `"uuid": "6f1c9a0e-3b52-4c1e-9a55-2d4a1b0f7c11"`
	testServer    = `"server": "127.0.0.1", "server_port": 1`
	testServerTLS = testServer + `, "tls": {"enabled": true, "server_name": "example.com"}`
)

// The types podkop writes: a configuration like the one it generates must load.
func TestPodkopConfigurationLoads(t *testing.T) {
	err := newBox(`{
		"dns": {"servers": [
			{"type": "udp", "tag": "udp", "server": "127.0.0.1"},
			{"type": "tls", "tag": "dot", "server": "127.0.0.1"},
			{"type": "https", "tag": "doh", "server": "127.0.0.1"},
			{"type": "fakeip", "tag": "fakeip", "inet4_range": "198.18.0.0/15"}
		]},
		"inbounds": [
			{"type": "tproxy", "tag": "tproxy-in", "listen": "127.0.0.1", "listen_port": 0},
			{"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": 0},
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 0}
		],
		"outbounds": [
			{"type": "direct", "tag": "direct-out"},
			{"type": "socks", "tag": "socks-out", ` + testServer + `},
			{"type": "shadowsocks", "tag": "ss-out", ` + testServer + `, "method": "aes-128-gcm", "password": "p"},
			{"type": "trojan", "tag": "trojan-out", ` + testServerTLS + `, "password": "p"},
			{"type": "vless", "tag": "vless-out", ` + testServerTLS + `, ` + testUUID + `},
			{"type": "hysteria2", "tag": "hy2-out", ` + testServerTLS + `, "password": "p"},
			{"type": "tuic", "tag": "tuic-out", ` + testServerTLS + `, ` + testUUID + `},
			{"type": "selector", "tag": "select", "outbounds": ["direct-out", "vless-out"]},
			{"type": "block", "tag": "block-out"},
			{"type": "http", "tag": "http-out", ` + testServer + `},
			{"type": "urltest", "tag": "auto", "outbounds": ["vless-out", "hy2-out"]}
		]
	}`)
	require.NoError(t, err)
}

// The types neither podkop-engine nor podkop-engine-full has fail with a message.
func TestPodkopSlimStubs(t *testing.T) {
	for _, testCase := range []struct {
		config  string
		message string
	}{
		{`{"inbounds": [{"type": "vless", "listen": "127.0.0.1", "listen_port": 0}]}`, "vless inbound is not included in this build (podkop_slim)"},
		{`{"inbounds": [{"type": "hysteria2", "listen": "127.0.0.1", "listen_port": 0}]}`, "hysteria2 inbound is not included in this build (podkop_slim)"},
		{`{"inbounds": [{"type": "tun"}]}`, "tun inbound is not included in this build (podkop_slim)"},
		{`{"dns": {"servers": [{"type": "quic", "tag": "doq", "server": "127.0.0.1"}]}}`, "quic DNS server is not included in this build (podkop_slim)"},
		{`{"services": [{"type": "ssm-api", "servers": {"/": "ss-in"}}]}`, "ssm-api service is not included in this build (podkop_slim)"},
	} {
		err := newBox(testCase.config)
		require.ErrorContains(t, err, testCase.message, testCase.config)
	}
}

// The outbounds of podkop-engine-full: stubs in podkop-engine, real in podkop-engine-full
// (a real constructor may still reject the test options, but never with a stub message).
func TestPodkopFullOutbounds(t *testing.T) {
	for _, outbound := range []string{
		`{"type": "snell", ` + testServer + `, "psk": "p", "version": 4}`,
		`{"type": "vmess", ` + testServer + `, ` + testUUID + `}`,
		`{"type": "naive", ` + testServerTLS + `, "username": "u", "password": "p"}`,
		`{"type": "tor"}`,
		`{"type": "ssh", ` + testServer + `, "user": "u", "password": "p"}`,
		`{"type": "shadowtls", ` + testServerTLS + `, "version": 3, "password": "p"}`,
		`{"type": "anytls", ` + testServerTLS + `, "password": "p"}`,
		`{"type": "hysteria", ` + testServerTLS + `, "up_mbps": 10, "down_mbps": 10}`,
	} {
		err := newBox(`{"outbounds": [` + outbound + `]}`)
		if podkopFull {
			if err != nil {
				require.NotContains(t, err.Error(), "(podkop_slim)", outbound)
			}
		} else {
			require.ErrorContains(t, err, "is not included in this build (podkop_slim), install podkop-engine-full", outbound)
		}
	}
}

// naive is real only with with_naive_outbound (cronet exists for some architectures only).
func TestPodkopNaiveOutbound(t *testing.T) {
	err := newBox(`{"outbounds": [{"type": "naive", ` + testServerTLS + `, "username": "u", "password": "p"}]}`)
	if !podkopFull {
		require.ErrorContains(t, err, "naive outbound is not included in this build (podkop_slim)")
	} else if err != nil {
		require.ErrorContains(t, err, "rebuild with -tags with_naive_outbound")
	}
}

// What podkop-engine leaves out and podkop-engine-full has (podkop_slim without podkop_full):
// a configuration that asks for it is refused when it is loaded, with the message of its
// feature followed by notIncludedFull (podkop_tags_slim_test.go), and podkop-engine-full loads it
// (podkop_tags_full_test.go).
var podkopFullFeatures = []struct {
	config  string
	feature string
}{
	{`{"route": {"find_neighbor": true}}`, neighborFeature},
	{`{"route": {"rules": [{"source_mac_address": ["00:11:22:33:44:55"], "action": "reject"}]}}`, neighborFeature},
	{`{"route": {"rules": [{"type": "logical", "mode": "or", "rules": [{"source_hostname": ["laptop"]}, {"domain": ["example.com"]}], "action": "reject"}]}}`, neighborFeature},
	{`{"dns": {"rules": [{"source_mac_address": ["00:11:22:33:44:55"], "action": "reject"}]}}`, neighborFeature},
	{`{"dns": {"servers": [{"type": "local", "tag": "local", "neighbor_domain": [".lan"]}]}}`, neighborFeature},
	{`{"dns": {"rules": [{"domain": ["example.com"], "action": "predefined", "answer": ["example.com. IN A 192.0.2.1"]}]}}`, "DNS record as text"},
	{`{"outbounds": [{"type": "vless", ` + testServer + `, ` + testUUID + `, "tls": {"enabled": true, "server_name": "example.com", "kernel_tx": true}}]}`, kernelTLSFeature},
	{`{"outbounds": [{"type": "trojan", ` + testServer + `, "password": "p", "tls": {"enabled": true, "server_name": "example.com", "utls": {"enabled": true, "fingerprint": "chrome"}, "kernel_rx": true}}]}`, kernelTLSFeature},
	{`{"outbounds": [{"type": "hysteria2", ` + testServer + `, "password": "p", "tls": {"enabled": true, "server_name": "example.com", "kernel_tx": true}}]}`, kernelTLSFeature},
	{`{"dns": {"servers": [{"type": "tls", "tag": "dot", "server": "127.0.0.1", "tls": {"kernel_tx": true}}]}}`, kernelTLSFeature},
	{`{"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": 0, "tls": {"enabled": true, ` + testCertificate + `, "kernel_tx": true}}]}`, kernelTLSFeature},
	{`{"outbounds": [{"type": "hysteria2", "password": "p", "tls": {"enabled": true, "server_name": "example.com"}, ` + testRealm + `, "port_mapping": {"enabled": true}}}]}`, "hysteria2 realm port_mapping"},
}

const (
	neighborFeature  = "neighbor resolver (find_neighbor, source_mac_address, source_hostname, neighbor_domain)"
	kernelTLSFeature = "kernel TLS (kernel_tx, kernel_rx)"
	testRealm        = `"realm": {"server_url": "https://realm.example.com", "realm_id": "r1", "stun_servers": ["192.0.2.1:3478"]`
)

// The realm of a hysteria2 outbound works in podkop-engine too; only its port mapping is left out.
func TestPodkopHysteria2Realm(t *testing.T) {
	for _, portMapping := range []string{``, `, "port_mapping": {"enabled": false}`} {
		outbound := `{"type": "hysteria2", "password": "p", "tls": {"enabled": true, "server_name": "example.com"}, ` + testRealm + portMapping + `}}`
		require.NoError(t, newBox(`{"outbounds": [`+outbound+`]}`), outbound)
	}
}

// testCertificate is the certificate and key options of a TLS server: a self-signed
// certificate made for the tests.
var testCertificate = func() string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "example.com"},
		DNSNames:     []string{"example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		panic(err)
	}
	keyBytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}
	certificatePEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes})
	return `"certificate": [` + strconv.Quote(string(certificatePEM)) + `], "key": [` + strconv.Quote(string(keyPEM)) + `]`
}()
