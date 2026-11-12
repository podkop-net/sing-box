package rule

import (
	"context"
	"os"
)

// One big list is parsed at a time (podkop-engine).
//
// A parse holds the text of the list and builds its rules beside the rules in use; for a
// list of several megabytes that is the most memory the list ever takes. The updater lets
// one list of heavyRuleSetSize or more be updated at a time, by the size of what the set
// holds: a set that holds nothing yet has no size, so at a start without a cache (a first
// start, a cache in memory after a reboot) up to five big lists were downloaded and parsed
// at once, and the start reads the cached and the local lists five at a time as well.
//
// So the turn is taken where the size is known: at the parse itself, by the size of the
// text that is parsed, for a remote list and for a file alike, at the start and at an
// update. Lists below the size are parsed together as before.

// heavyParse is the turn; of the process, not of a box: a box that replaces another one
// parses its lists while the other still holds its own.
var heavyParse = make(chan struct{}, 1)

// parseTurn waits for the turn to parse a list of size bytes, and returns what gives the
// turn back. A list below heavyRuleSetSize has no turn to wait for; a context that ends
// while it waits is the error.
func parseTurn(ctx context.Context, size int64) (func(), error) {
	if size < heavyRuleSetSize {
		return func() {}, nil
	}
	select {
	case heavyParse <- struct{}{}:
		return func() { <-heavyParse }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// parseTurnOfFile is parseTurn for the file of a local list; a file whose size cannot be
// told waits for nothing, and the read that follows tells what is wrong with it.
func parseTurnOfFile(ctx context.Context, path string) (func(), error) {
	info, err := os.Stat(path)
	if err != nil {
		return func() {}, nil
	}
	return parseTurn(ctx, info.Size())
}
