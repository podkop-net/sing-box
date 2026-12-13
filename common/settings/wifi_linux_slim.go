//go:build linux && podkop_slim

package settings

import "github.com/sagernet/sing-box/adapter"

// podkop_slim (podkop-engine) leaves out the monitors that ask NetworkManager, iwd and ConnMan
// over D-Bus, and github.com/godbus/dbus/v5 with them. wpa_supplicant is asked over its control
// socket without D-Bus; it is the one an OpenWrt router in client mode runs, so the wifi_ssid
// and wifi_bssid rules keep working there.
var wifiMonitorFactories = []func(func(adapter.WIFIState)) (WIFIMonitor, error){
	newWpaSupplicantMonitor,
}
