//go:build linux && !podkop_slim

package settings

import "github.com/sagernet/sing-box/adapter"

var wifiMonitorFactories = []func(func(adapter.WIFIState)) (WIFIMonitor, error){
	newNetworkManagerMonitor,
	newIWDMonitor,
	newWpaSupplicantMonitor,
	newConnManMonitor,
}
