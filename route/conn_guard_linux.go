//go:build linux && !android

package route

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"syscall"
)

// guardFloor is the memory the guard keeps free: half of the kernel's own reserve
// (vm.min_free_kbytes, in bytes), or, when that cannot be read, a 16th of the memory.
//
// The reserve is what the distribution sets for the size of the system: OpenWrt 16 MB from
// 128 MB on, 8 MB from 64 MB; and MemAvailable, which the guard reads, already leaves out
// the kernel's high watermark above it. On an x86 VM with 128 MB (reserve 16 MB, 17.4 MB
// available with the engine idle; lab/runs/2026-12-05-r31-wider, s6e-128-smp2), with 930
// connections held 5.8 MB were available; with 1352 the figure swung between 0 and 2.6 MB
// and the system was thrashing (a sampler meant to run every second ran every 3-4 s), then
// fell silent for 20 s, and the kernel killed the process at some 1600. The memory of the
// TCP sockets stayed below the kernel's mark of pressure all along (1058 pages of 1606): the
// memory runs out before the sockets do. A floor of 8 MB acts some 900 connections in.
func guardFloor(reserve uint64, total uint64) uint64 {
	if reserve != 0 {
		return reserve / 2
	}
	return total / 16
}

// startGuard starts the guard; the function it returns stops it.
func startGuard(g *connGuard) func() {
	total := firstField("/proc/meminfo", "MemTotal:") * 1024
	if total == 0 {
		return nil
	}
	g.floor = guardFloor(nthField("/proc/sys/vm/min_free_kbytes", 0)*1024, total)
	tcpPressure := nthField("/proc/sys/net/ipv4/tcp_mem", 1)
	udpPressure := nthField("/proc/sys/net/ipv4/udp_mem", 1)
	// the two files are kept open and read again in place (procFile); when they cannot be, they
	// are read whole at each reading
	readMeminfo := func() []byte { content, _ := os.ReadFile("/proc/meminfo"); return content }
	readSockstat := func() []byte { content, _ := os.ReadFile("/proc/net/sockstat"); return content }
	meminfo, sockstat := openProcFile("/proc/meminfo"), openProcFile("/proc/net/sockstat")
	if meminfo != nil && sockstat != nil {
		readMeminfo, readSockstat = meminfo.read, sockstat.read
		g.release = func() {
			meminfo.close()
			sockstat.close()
		}
	} else {
		meminfo.close()
		sockstat.close()
	}
	g.read = func() guardReading {
		var reading guardReading
		reading.available, reading.availableKnown = availableOf(readMeminfo())
		tcp, udp := sockstatOf(readSockstat())
		// the mark the sockets come nearest to
		if tcpPressure != 0 && (udpPressure == 0 || tcp*udpPressure >= udp*tcpPressure) {
			reading.socketPages, reading.socketPressure = tcp, tcpPressure
		} else if udpPressure != 0 {
			reading.socketPages, reading.socketPressure = udp, udpPressure
		}
		return reading
	}
	ctx, cancel := context.WithCancel(context.Background())
	go g.run(ctx)
	return cancel
}

// procFile is a file of /proc kept open and read again in place, from its start (pread at 0:
// a file of seq_file starts again at offset 0): one system call a reading, instead of the
// open, the stat, the reads and the close of os.ReadFile, and without the runtime's poller.
type procFile struct {
	fd  int
	buf []byte
}

// openProcFile opens the file to be read again in place; nil when it cannot be opened.
func openProcFile(path string) *procFile {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	return &procFile{fd: fd, buf: make([]byte, 4096)}
}

// read is the whole file, nil when it cannot be read. The slice is the file's buffer: it holds
// until the next read.
func (f *procFile) read() []byte {
	for {
		n, err := syscall.Pread(f.fd, f.buf, 0)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil || n < 0 {
			return nil
		}
		if n < len(f.buf) {
			return f.buf[:n]
		}
		f.buf = make([]byte, 2*len(f.buf))
	}
}

func (f *procFile) close() {
	if f != nil {
		syscall.Close(f.fd)
	}
}

// guardAvailable is the memory the system can still give, in bytes, and whether it could be
// read: MemAvailable of /proc/meminfo, of the whole system, also in a container with a memory
// limit (see the known limits). sing's memory.Available returns 0 both when it cannot read and
// when there is really nothing left (procMemAvailable), so a guard that took 0 for "cannot be
// read" was blind exactly when the memory ran out: in every burst of paused downloads of the
// A/B on the 128 MB VM, MemAvailable sat at 0 kB for 14-176 s while the guard did nothing, and
// in two of them the kernel killed the process (lab/runs/2026-12-06-guard/ab/REPORT.md, "The
// burst"). The kernel itself reports an estimate below nothing as 0 (si_mem_available in
// mm/show_mem.c).
func guardAvailable(meminfo string) (uint64, bool) {
	content, err := os.ReadFile(meminfo)
	if err != nil {
		return 0, false
	}
	return availableOf(content)
}

// availableOf is guardAvailable of the content of the file.
func availableOf(meminfo []byte) (uint64, bool) {
	available, found := fieldOf(meminfo, "MemAvailable:")
	return available * 1024, found
}

// firstField is the number after name in the file (as "MemTotal:  118024 kB"); 0 when it is
// not there.
func firstField(path string, name string) uint64 {
	value, _ := field(path, name)
	return value
}

// field is the number after name in the file, and whether the file has it.
func field(path string, name string) (uint64, bool) {
	content, err := os.ReadFile(path)
	if err != nil {
		return 0, false
	}
	return fieldOf(content, name)
}

// fieldOf is the number after name in content, and whether content has it.
func fieldOf(content []byte, name string) (uint64, bool) {
	for _, line := range bytes.Split(content, []byte{'\n'}) {
		fields := bytes.Fields(line)
		if len(fields) >= 2 && string(fields[0]) == name {
			value, err := strconv.ParseUint(string(fields[1]), 10, 64)
			return value, err == nil
		}
	}
	return 0, false
}

// nthField is the n-th number of a file of numbers (as tcp_mem: "1167 1557 2334").
func nthField(path string, n int) uint64 {
	content, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	fields := bytes.Fields(content)
	if len(fields) <= n {
		return 0
	}
	value, _ := strconv.ParseUint(string(fields[n]), 10, 64)
	return value
}

// sockstatPages is the memory of TCP and UDP sockets in pages, from /proc/net/sockstat
// ("TCP: inuse 5 orphan 0 tw 0 alloc 7 mem 1", "UDP: inuse 3 mem 2").
func sockstatPages(path string) (tcp uint64, udp uint64) {
	content, err := os.ReadFile(path)
	if err != nil {
		return 0, 0
	}
	return sockstatOf(content)
}

// sockstatOf is sockstatPages of the content of the file.
func sockstatOf(content []byte) (tcp uint64, udp uint64) {
	for _, line := range bytes.Split(content, []byte{'\n'}) {
		fields := bytes.Fields(line)
		if len(fields) < 3 {
			continue
		}
		var pages uint64
		for i := 1; i+1 < len(fields); i++ {
			if string(fields[i]) == "mem" {
				pages, _ = strconv.ParseUint(string(fields[i+1]), 10, 64)
			}
		}
		switch string(fields[0]) {
		case "TCP:":
			tcp = pages
		case "UDP:":
			udp = pages
		}
	}
	return tcp, udp
}
