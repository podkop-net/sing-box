package tor

import (
	"os/exec"
	"syscall"
)

// endWithParent has the kernel kill the process when the thread that starts it ends, and with
// it when this process is killed: nothing else can be done then, and the tor of a killed engine
// would hold its data directory and its memory. The kernel forgets it for a tor that changes its
// user (the option User); the control connection ends that one (TAKEOWNERSHIP).
func endWithParent(command *exec.Cmd) {
	command.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
}
