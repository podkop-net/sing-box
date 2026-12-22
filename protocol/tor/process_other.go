//go:build !linux

package tor

import "os/exec"

// endWithParent: here the tor of an engine that was killed ends by its control connection
// (TAKEOWNERSHIP), or by __OwningControllerProcess before it has one.
func endWithParent(command *exec.Cmd) {
}
