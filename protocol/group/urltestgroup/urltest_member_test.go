package urltestgroup

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// frozenTags are the members the group holds frozen.
func frozenTags(g *URLTestGroup) []string {
	var tags []string
	g.states.Range(func(key, value any) bool {
		if _, isFrozen := value.(*memberState).frozen.load(); isFrozen {
			tags = append(tags, key.(string))
		}
		return true
	})
	return tags
}

// anySwitchProbe tells whether a loss probe before a switch to some member runs.
func anySwitchProbe(g *URLTestGroup) bool {
	var runs bool
	g.states.Range(func(_, value any) bool {
		_, runs = value.(*memberState).switchProbe.load()
		return !runs
	})
	return runs
}

// A stamp is the entry of a table that was begun, replaced and ended by the value it held:
// a test that ends does not end the one that took its place.
func TestStamp(t *testing.T) {
	var s stamp
	_, set := s.load()
	require.False(t, set)
	first, second := time.Now(), time.Now().Add(time.Second)

	held, began := s.begin(first)
	require.True(t, began)
	require.Equal(t, first, held)
	held, began = s.begin(second)
	require.False(t, began, "one is held already")
	require.Equal(t, first, held)

	require.False(t, s.replace(second, second), "it does not hold that one")
	require.True(t, s.replace(first, second))
	require.False(t, s.end(first), "the end of the one before is not the end of this one")
	held, set = s.load()
	require.True(t, set)
	require.Equal(t, second, held)
	require.True(t, s.end(second))
	_, set = s.load()
	require.False(t, set)
	require.False(t, s.end(second))
	require.False(t, s.replace(second, first))

	s.store(first)
	s.clear()
	_, set = s.load()
	require.False(t, set)
}

// Of many that begin at once one begins.
func TestStampBeginOnce(t *testing.T) {
	for range 200 {
		var (
			s     stamp
			wait  sync.WaitGroup
			began [8]bool
		)
		start := time.Now()
		for i := range began {
			wait.Add(1)
			go func() {
				defer wait.Done()
				_, began[i] = s.begin(start.Add(time.Duration(i)))
			}()
		}
		wait.Wait()
		count := 0
		for _, one := range began {
			if one {
				count++
			}
		}
		require.Equal(t, 1, count)
	}
}

// The record of a tag is one, whoever asks first.
func TestMemberStateOnce(t *testing.T) {
	group := &URLTestGroup{}
	var (
		wait   sync.WaitGroup
		states [16]*memberState
	)
	for i := range states {
		wait.Add(1)
		go func() {
			defer wait.Done()
			states[i] = group.state("a")
		}()
	}
	wait.Wait()
	for _, state := range states {
		require.Same(t, states[0], state)
	}
	require.NotSame(t, states[0], group.state("b"))
}
