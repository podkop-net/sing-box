package ssh

import (
	"runtime"
	"slices"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/cpu"
)

// hasAESGCMHardware is the test of common/tls (utls_cipher_order.go) and crypto/tls: a CPU on which
// AES-GCM is fast.
var hasAESGCMHardware = cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ && cpu.X86.HasSSE41 && cpu.X86.HasSSSE3 ||
	cpu.ARM64.HasAES && cpu.ARM64.HasPMULL ||
	runtime.GOOS == "darwin" && runtime.GOARCH == "arm64" ||
	cpu.S390X.HasAES && cpu.S390X.HasAESCBC && cpu.S390X.HasAESCTR && (cpu.S390X.HasGHASH || cpu.S390X.HasAESGCM) ||
	runtime.GOARCH == "ppc64" || runtime.GOARCH == "ppc64le"

// defaultCiphers are the ciphers to offer when the options name none; nil leaves the choice to
// x/crypto/ssh, which asks for AES-GCM first on every CPU. The server takes the first of the client's
// list that it knows (RFC 4253, section 7.1), so the order is ours to choose. On an MT7621 (MIPS, no
// AES instructions) AES-128-GCM ran at 3.2 MB/s and ChaCha20-Poly1305 at 35 (T14, 2026-12-20).
func defaultCiphers() []string {
	if hasAESGCMHardware {
		return nil
	}
	isChaCha := func(cipher string) bool { return cipher == ssh.CipherChaCha20Poly1305 }
	return append([]string{ssh.CipherChaCha20Poly1305}, slices.DeleteFunc(ssh.SupportedAlgorithms().Ciphers, isChaCha)...)
}
