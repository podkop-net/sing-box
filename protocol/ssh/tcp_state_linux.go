package ssh

import (
	"net"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"

	"golang.org/x/sys/unix"
)

// kernelTCPState reads TCP_INFO of the socket below conn, which is the one to a proxy when conn goes
// through one (see sessionConn.tcpState).
//
// With a closed receive window nothing is in flight, and the window probes of the kernel come at
// pauses that grow to two minutes: a server that is busy closes its window when something is uploaded
// to it, and it answers every probe, so this passes for confirmed. Nothing is in flight either when
// this host cannot send at all, because the address of the connection went with a line that was
// dialled again: the kernel then probes in the same way. deadProbes without an answer are a way that
// is gone in both cases.
//
// A confirmation of the second before since does not make the connection silent: the kernel counts in
// ticks of up to 10 ms, and what since stands for was written a moment after it.
func kernelTCPState(conn net.Conn, since time.Time) tcpStatus {
	tcpConn, isTCP := common.Cast[*net.TCPConn](conn)
	if !isTCP || tcpConn == nil {
		return tcpUnknown
	}
	var info *unix.TCPInfo
	err := control.Conn(tcpConn, func(fd uintptr) error {
		var err error
		info, err = unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		return err
	})
	if err != nil {
		return tcpUnknown
	}
	last := time.Since(since)
	switch {
	case time.Duration(info.Last_data_recv)*time.Millisecond < last:
		return tcpReceived
	case (info.Unacked > 0 || info.Probes >= deadProbes) && time.Duration(info.Last_ack_recv)*time.Millisecond >= last+time.Second:
		return tcpUnconfirmed
	default:
		return tcpConfirmed
	}
}

// deadProbes: any confirmation takes the count of the kernel back to zero, so three are three losses in
// a row. The pauses begin with the retransmission timeout and double, so that on a way of up to 2 s
// they are sent within the 15 s the answer to a question gets.
const deadProbes = 3
