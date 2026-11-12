package rule

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Big lists take the turn one at a time; small ones wait for nothing; a context that ends
// ends the wait. Not parallel: the turn is the process's.
func TestParseTurn(t *testing.T) {
	ctx := context.Background()
	small, err := parseTurn(ctx, heavyRuleSetSize-1)
	require.NoError(t, err)
	first, err := parseTurn(ctx, heavyRuleSetSize)
	require.NoError(t, err)
	// a small one does not wait for the big one that parses
	again, err := parseTurn(ctx, 100)
	require.NoError(t, err)
	again()
	small()

	got := make(chan func(), 1)
	go func() {
		second, err := parseTurn(ctx, 5*heavyRuleSetSize)
		if err == nil {
			got <- second
		}
	}()
	select {
	case <-got:
		t.Fatal("two big lists were given the turn at once")
	case <-time.After(100 * time.Millisecond):
	}
	// one that gives up while it waits
	limited, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	_, err = parseTurn(limited, heavyRuleSetSize)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	first()
	select {
	case second := <-got:
		second()
	case <-time.After(5 * time.Second):
		t.Fatal("the turn was not passed on")
	}
	// the turn is free again
	last, err := parseTurn(ctx, heavyRuleSetSize)
	require.NoError(t, err)
	last()
}

// The file of a local list takes the turn by its size.
func TestParseTurnOfFile(t *testing.T) {
	directory := t.TempDir()
	big, small := filepath.Join(directory, "big.lst"), filepath.Join(directory, "small.lst")
	require.NoError(t, os.WriteFile(big, make([]byte, heavyRuleSetSize), 0o644))
	require.NoError(t, os.WriteFile(small, []byte("example.org\n"), 0o644))
	ctx := context.Background()
	held, err := parseTurnOfFile(ctx, big)
	require.NoError(t, err)

	free, err := parseTurnOfFile(ctx, small)
	require.NoError(t, err)
	free()
	free, err = parseTurnOfFile(ctx, filepath.Join(directory, "missing.lst"))
	require.NoError(t, err, "the read that follows tells what is wrong with the file")
	free()

	limited, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	_, err = parseTurnOfFile(limited, big)
	require.ErrorIs(t, err, context.DeadlineExceeded, "a second big file waits for the first")
	held()
}
