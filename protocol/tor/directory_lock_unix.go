//go:build !windows

package tor

import (
	"os"
	"syscall"
)

// lockFile locks the file for this process, and fails when another one holds it.
func lockFile(file *os.File) error {
	return syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
}
