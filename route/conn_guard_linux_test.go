//go:build linux && !android

package route

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGuardReadsTheKernel(t *testing.T) {
	dir := t.TempDir()
	sockstat := filepath.Join(dir, "sockstat")
	require.NoError(t, os.WriteFile(sockstat, []byte("sockets: used 1925\nTCP: inuse 1872 orphan 0 tw 3 alloc 1880 mem 1401\nUDP: inuse 9 mem 4\nUDPLITE: inuse 0\nRAW: inuse 0\nFRAG: inuse 0 memory 0\n"), 0o644))
	tcp, udp := sockstatPages(sockstat)
	require.EqualValues(t, 1401, tcp)
	require.EqualValues(t, 4, udp)
	tcpMem := filepath.Join(dir, "tcp_mem")
	require.NoError(t, os.WriteFile(tcpMem, []byte("1167\t1557\t2334\n"), 0o644))
	require.EqualValues(t, 1557, nthField(tcpMem, 1))
	meminfo := filepath.Join(dir, "meminfo")
	require.NoError(t, os.WriteFile(meminfo, []byte("MemTotal:         107756 kB\nMemFree:            3020 kB\nMemAvailable:      14940 kB\n"), 0o644))
	require.EqualValues(t, 107756, firstField(meminfo, "MemTotal:"))
	require.EqualValues(t, 8<<20, guardFloor(16384<<10, 107756<<10), "OpenWrt from 128 MB on: half of 16 MB")
	require.EqualValues(t, 4<<20, guardFloor(8192<<10, 60<<20))
	require.EqualValues(t, 512<<20/16, guardFloor(0, 512<<20), "no reserve to read")
}

// The guard reads MemAvailable, and tells a real 0 from a reading it could not take.
func TestGuardReadsTheMemory(t *testing.T) {
	meminfo := filepath.Join(t.TempDir(), "meminfo")
	expect := func(available uint64, known bool, what string) {
		gotAvailable, gotKnown := guardAvailable(meminfo)
		require.Equal(t, known, gotKnown, what)
		require.Equal(t, available, gotAvailable, what)
	}
	write := func(content string) {
		require.NoError(t, os.WriteFile(meminfo, []byte(content), 0o644))
	}
	expect(0, false, "no file to read")
	write("MemTotal:         107756 kB\nMemFree:            3020 kB\n")
	expect(0, false, "no MemAvailable")
	write("MemTotal:         107756 kB\nMemFree:            3020 kB\nMemAvailable:          0 kB\n")
	expect(0, true, "MemAvailable of 0: the kernel's estimate was 0 or below")
	write("MemTotal:         107756 kB\nMemFree:            3020 kB\nMemAvailable:      14940 kB\n")
	expect(14940<<10, true, "MemAvailable")
}

// A file kept open is read again from its start, whole, as it is now.
func TestGuardProcFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "meminfo")
	require.NoError(t, os.WriteFile(path, []byte("MemTotal:         107756 kB\nMemAvailable:      14940 kB\n"), 0o644))
	file := openProcFile(path)
	require.NotNil(t, file)
	defer file.close()
	available, known := availableOf(file.read())
	require.True(t, known)
	require.EqualValues(t, 14940*1024, available)
	require.NoError(t, os.WriteFile(path, []byte("MemTotal:         107756 kB\nMemAvailable:       2048 kB\n"), 0o644))
	available, _ = availableOf(file.read())
	require.EqualValues(t, 2048*1024, available, "read again in place")
	long := make([]byte, 0, 10000)
	for len(long) < 9000 {
		long = append(long, "Filler:            1 kB\n"...)
	}
	long = append(long, "MemAvailable:        512 kB\n"...)
	require.NoError(t, os.WriteFile(path, long, 0o644))
	available, _ = availableOf(file.read())
	require.EqualValues(t, 512*1024, available, "longer than the buffer")
	require.Nil(t, openProcFile(filepath.Join(t.TempDir(), "none")))

	// the kernel's own files (seq_file) start again at offset 0
	for _, kernel := range []string{"/proc/meminfo", "/proc/net/sockstat"} {
		file := openProcFile(kernel)
		require.NotNil(t, file, kernel)
		first, second := string(file.read()), string(file.read())
		file.close()
		require.NotEmpty(t, first, kernel)
		require.NotEmpty(t, second, kernel)
	}
	meminfo := openProcFile("/proc/meminfo")
	defer meminfo.close()
	for range 3 {
		_, known := availableOf(meminfo.read())
		require.True(t, known)
	}
}
