package tor

import (
	"bytes"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

// process is a tor that was started.
type process struct {
	command *exec.Cmd
	output  *outputLog
	// done is closed when it has ended
	done chan struct{}
}

func startProcess(executable string, arguments []string, output *outputLog) (*process, error) {
	command := exec.Command(executable, arguments...)
	command.Stdout = output
	command.Stderr = output
	// what tor started may hold its output open after it
	command.WaitDelay = C.StopTimeout
	endWithParent(command)
	p := &process{command: command, output: output, done: make(chan struct{})}
	started := make(chan error, 1)
	go func() {
		// the kernel ends tor with the thread that started it (endWithParent): the thread is
		// kept for as long as tor runs
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		err := command.Start()
		started <- err
		if err != nil {
			return
		}
		_ = command.Wait()
		close(p.done)
	}()
	err := <-started
	if err != nil {
		return nil, err
	}
	return p, nil
}

// stop ends tor: SIGTERM, which it takes as the HALT of its control port, and SIGKILL when it
// has not ended by the time a stop may take.
func (p *process) stop() {
	select {
	case <-p.done:
		return
	default:
	}
	if p.command.Process.Signal(syscall.SIGTERM) == nil && p.endsWithin(C.StopTimeout) {
		return
	}
	_ = p.command.Process.Kill()
	// a process that waits for a device cannot be killed: the engine does not wait with it
	p.endsWithin(C.StopTimeout)
}

func (p *process) endsWithin(limit time.Duration) bool {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	select {
	case <-p.done:
		return true
	case <-timer.C:
		return false
	}
}

// reason tells why tor is of no use any more: how it ended and what it said last, or the error
// given, when it still runs after that error by the time a stop may take. A tor that ends breaks
// its control connection first.
func (p *process) reason(err error) error {
	if !p.endsWithin(C.StopTimeout) {
		return err
	}
	said := p.output.last()
	if said != "" && p.command.ProcessState.Exited() {
		return E.New("it ended (", p.command.ProcessState.String(), "): ", said)
	}
	// ended by a signal: what it said before is not why
	return E.New("it ended (", p.command.ProcessState.String(), ")")
}

// outputLog is what tor writes to its output (--hush: warnings and errors): the log of the
// outbound until the events of the control connection tell the same.
type outputLog struct {
	logger logger.ContextLogger
	// told: the same was told at the start before
	told bool
	// quiet: the events are coming
	quiet  atomic.Bool
	access sync.Mutex
	rest   []byte
	said   string
	saidAt time.Time
}

// outputLineMost bounds a line without an end.
const outputLineMost = 4096

func (l *outputLog) Write(content []byte) (int, error) {
	l.access.Lock()
	defer l.access.Unlock()
	l.rest = append(l.rest, content...)
	for {
		index := bytes.IndexByte(l.rest, '\n')
		if index < 0 {
			if len(l.rest) < outputLineMost {
				return len(content), nil
			}
			index = len(l.rest) - 1
		}
		l.line(strings.TrimSpace(string(l.rest[:index])))
		l.rest = append(l.rest[:0], l.rest[index+1:]...)
	}
}

func (l *outputLog) line(line string) {
	if line == "" {
		return
	}
	severity, text := splitSeverity(line)
	// "Reading config failed--see warnings above." says nothing by itself
	if severity != "notice" && !strings.Contains(text, "see warnings above") {
		l.said, l.saidAt = text, time.Now()
	}
	if l.quiet.Load() && severity != "" {
		return
	}
	switch {
	case l.told:
		l.logger.Debug(text)
	case severity == "err":
		l.logger.Error(text)
	case severity == "notice":
		l.logger.Info(text)
	default:
		l.logger.Warn(text)
	}
}

// last is what tor said right before it ended.
func (l *outputLog) last() string {
	l.access.Lock()
	defer l.access.Unlock()
	if time.Since(l.saidAt) > 2*C.StopTimeout {
		return ""
	}
	return l.said
}

// splitSeverity splits a line of the log of tor, "Dec 22 10:00:00.000 [warn] text"; the severity
// is empty for a line that is none.
func splitSeverity(line string) (string, string) {
	for _, severity := range []string{"err", "warn", "notice"} {
		_, text, found := strings.Cut(line, " ["+severity+"] ")
		if found {
			return severity, text
		}
	}
	return "", line
}
