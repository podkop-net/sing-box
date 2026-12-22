//go:build !linux

package ssh

import (
	"net"
	"time"
)

func kernelTCPState(conn net.Conn, since time.Time) tcpStatus {
	return tcpUnknown
}
