package tor

import "time"

// Pauses sets the pauses before a restart, and SlowStart when a slow start is told, until
// restore is called.
func Pauses(first time.Duration, most time.Duration) (restore func()) {
	firstBefore, mostBefore := restartPauseFirst, restartPauseMost
	restartPauseFirst, restartPauseMost = first, most
	return func() { restartPauseFirst, restartPauseMost = firstBefore, mostBefore }
}

func SlowStart(after time.Duration) (restore func()) {
	before := slowStart
	slowStart = after
	return func() { slowStart = before }
}
