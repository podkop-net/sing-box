//go:build !linux || android

package route

// startGuard: the guard reads the memory of Linux only.
func startGuard(*connGuard) func() {
	return nil
}
