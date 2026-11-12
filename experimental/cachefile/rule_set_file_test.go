package cachefile

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/stretchr/testify/require"
)

// A big list changed again and again takes its size once in the file beside the cache file,
// and the cache file stays small; what is saved comes back across a reopen.
func TestRuleSetFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cacheFile := openTestCacheFile(t, path)
	list := bytes.Repeat([]byte("203.0.113.0/24\n"), 300000)
	for round := byte(0); round < 4; round++ {
		list[0] = '0' + round
		require.NoError(t, cacheFile.SaveRuleSet("big", &adapter.SavedBinary{Content: list, LastUpdated: time.Unix(100+int64(round), 0), LastEtag: "e", URLHash: []byte{1, 2}}))
	}
	require.NoError(t, cacheFile.Close())
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Less(t, info.Size(), int64(len(list)/4), "the list is not in the cache file")
	entries, err := os.ReadDir(path + ruleSetFileSuffix)
	require.NoError(t, err)
	require.Len(t, entries, 1)

	cacheFile = openTestCacheFile(t, path)
	defer cacheFile.Close()
	saved := cacheFile.LoadRuleSet("big")
	require.NotNil(t, saved)
	require.Equal(t, list, saved.Content)
	require.True(t, time.Unix(103, 0).Equal(saved.LastUpdated))
	require.Equal(t, "e", saved.LastEtag)
	require.Equal(t, []byte{1, 2}, saved.URLHash)
	require.Nil(t, cacheFile.LoadRuleSet("other"))
}

// A rule set an earlier version kept in the database is read from there until it is saved
// again; the save moves it into its file.
func TestRuleSetFileFromDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cacheFile := openTestCacheFile(t, path)
	old, err := (&adapter.SavedBinary{Content: []byte("old.lab.example\n"), LastUpdated: time.Unix(50, 0)}).MarshalBinary()
	require.NoError(t, err)
	require.NoError(t, cacheFile.batch(func(tx *bbolt.Tx) error {
		bucket, err := cacheFile.createBucket(tx, bucketRuleSet)
		if err != nil {
			return err
		}
		return bucket.Put([]byte("lists"), old)
	}))
	saved := cacheFile.LoadRuleSet("lists")
	require.NotNil(t, saved)
	require.Equal(t, "old.lab.example\n", string(saved.Content))

	require.NoError(t, cacheFile.SaveRuleSet("lists", &adapter.SavedBinary{Content: []byte("new.lab.example\n"), LastUpdated: time.Unix(60, 0)}))
	require.Equal(t, "new.lab.example\n", string(cacheFile.LoadRuleSet("lists").Content))
	require.NoError(t, cacheFile.view(func(tx *bbolt.Tx) error {
		require.Nil(t, cacheFile.bucket(tx, bucketRuleSet).Get([]byte("lists")), "the record of the earlier version is left")
		return nil
	}))
	require.NoError(t, cacheFile.Close())
}

// A file that is not whole (a write cut by a power loss) is not read: the rule set is
// downloaded again. A reopen removes the files no record names and the writes that were
// cut, and keeps those of every cache ID.
func TestRuleSetFileBroken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cacheFile := openTestCacheFile(t, path)
	require.NoError(t, cacheFile.SaveRuleSet("lists", &adapter.SavedBinary{Content: []byte("one.lab.example\ntwo.lab.example\n")}))
	directory := path + ruleSetFileSuffix
	file := filepath.Join(directory, ruleSetFileName(nil, "lists"))
	require.NoError(t, os.WriteFile(file, []byte("one.lab.example\n"), 0o644))
	require.Nil(t, cacheFile.LoadRuleSet("lists"))
	require.NoError(t, cacheFile.Close())

	other := New(context.Background(), logger.NOP(), option.CacheFileOptions{Enabled: true, Path: path, CacheID: "other"})
	scope := adapter.NewScope(context.Background(), logger.NOP())
	require.NoError(t, other.Start(adapter.StartStateInitialize, scope))
	require.NoError(t, other.SaveRuleSet("lists", &adapter.SavedBinary{Content: []byte("three.lab.example\n")}))
	require.NoError(t, scope.Close())

	require.NoError(t, os.WriteFile(filepath.Join(directory, "gone-01020304"), []byte("x"), 0o644))
	require.NoError(t, os.WriteFile(file+ruleSetFileWriting, []byte("x"), 0o644))
	cacheFile = openTestCacheFile(t, path)
	defer cacheFile.Close()
	entries, err := os.ReadDir(directory)
	require.NoError(t, err)
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	require.ElementsMatch(t, []string{ruleSetFileName(nil, "lists"), ruleSetFileName([]byte("\x00other"), "lists")}, names)
}

// File names keep what a file name can have of a tag and differ for every tag and cache ID.
func TestRuleSetFileName(t *testing.T) {
	require.Regexp(t, `^main-subnets_list\.lst-[0-9a-f]{8}$`, ruleSetFileName(nil, "main-subnets/list.lst"))
	require.NotEqual(t, ruleSetFileName(nil, "a/b"), ruleSetFileName(nil, "a_b"))
	require.NotEqual(t, ruleSetFileName(nil, "a"), ruleSetFileName([]byte("\x00x"), "a"))
}

// The lists an earlier version kept in the database move into their files at the start,
// and the cache file they left at three times their size is written anew, small; what was
// saved is read as before, and the rest of the database stays.
func TestRuleSetFileMovedAndCompacted(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cacheFile := openTestCacheFile(t, path)
	list := bytes.Repeat([]byte("203.0.113.0/24\n"), 300000)
	for round := byte(0); round < 3; round++ {
		list[0] = '0' + round
		value, err := (&adapter.SavedBinary{Content: list, LastUpdated: time.Unix(100+int64(round), 0)}).MarshalBinary()
		require.NoError(t, err)
		require.NoError(t, cacheFile.batch(func(tx *bbolt.Tx) error {
			bucket, err := cacheFile.createBucket(tx, bucketRuleSet)
			if err != nil {
				return err
			}
			return bucket.Put([]byte("big"), value)
		}))
	}
	require.NoError(t, cacheFile.StoreSelected("proxy", "main"))
	require.NoError(t, cacheFile.Close())
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Greater(t, info.Size(), int64(2*len(list)), "the database of an earlier version is not as big")

	cacheFile = openTestCacheFile(t, path)
	defer cacheFile.Close()
	info, err = os.Stat(path)
	require.NoError(t, err)
	require.Less(t, info.Size(), int64(len(list)/4), "the cache file is not compacted")
	saved := cacheFile.LoadRuleSet("big")
	require.NotNil(t, saved)
	require.Equal(t, list, saved.Content)
	require.True(t, time.Unix(102, 0).Equal(saved.LastUpdated))
	require.Equal(t, "main", cacheFile.LoadSelected("proxy"))
	require.NoError(t, cacheFile.view(func(tx *bbolt.Tx) error {
		require.Nil(t, cacheFile.bucket(tx, bucketRuleSet).Get([]byte("big")))
		return nil
	}))
}

// resetInMove is a file manager that resets the database when the move of the lists of an
// earlier version first makes the directory of their files, as a damaged page found on the
// way would. refuse makes the reset fail: the cache file cannot be removed. removed counts
// the removals of the cache file, one for each reset.
type resetInMove struct {
	filemanager.Manager
	cacheFile *CacheFile
	refuse    bool
	reset     bool
	removed   int
}

func (m *resetInMove) MkdirAll(path string, perm os.FileMode) error {
	if !m.reset {
		m.reset = true
		m.cacheFile.resetDB(m.cacheFile.database(), "test")
	}
	return m.Manager.MkdirAll(path, perm)
}

func (m *resetInMove) Remove(path string) error {
	if path == m.cacheFile.path {
		m.removed++
		if m.refuse {
			return os.ErrPermission
		}
	}
	return m.Manager.Remove(path)
}

// startResetInMove starts a cache file of an earlier version whose lists are reset in the
// move (resetInMove), and returns it with its file manager.
func startResetInMove(t *testing.T, path string, refuse bool) (*testCacheFile, *resetInMove) {
	t.Helper()
	base := service.FromContext[filemanager.Manager](filemanager.WithDefault(context.Background(), "", "", os.Getuid(), os.Getgid()))
	manager := &resetInMove{Manager: base, refuse: refuse}
	cacheFile := New(service.ContextWith[filemanager.Manager](context.Background(), manager), logger.NOP(), option.CacheFileOptions{Enabled: true, Path: path})
	manager.cacheFile = cacheFile
	scope := adapter.NewScope(context.Background(), logger.NOP())
	require.NotPanics(t, func() {
		require.NoError(t, cacheFile.Start(adapter.StartStateInitialize, scope))
	})
	require.True(t, manager.reset)
	return &testCacheFile{cacheFile, scope}, manager
}

// writeEarlierVersion writes a cache file as an earlier version left it: the lists in the
// bucket rule_set, each written rounds times, so that the pages of the earlier rounds stay
// in the file.
func writeEarlierVersion(t *testing.T, path string, lists map[string][]byte, rounds int) {
	t.Helper()
	db, err := bbolt.Open(path, 0o666, nil)
	require.NoError(t, err)
	for range rounds {
		for tag, content := range lists {
			value, err := (&adapter.SavedBinary{Content: content, LastUpdated: time.Unix(100, 0)}).MarshalBinary()
			require.NoError(t, err)
			require.NoError(t, db.Update(func(tx *bbolt.Tx) error {
				bucket, err := tx.CreateBucketIfNotExists(bucketRuleSet)
				if err != nil {
					return err
				}
				return bucket.Put([]byte(tag), value)
			}))
		}
	}
	require.NoError(t, db.Close())
}

// A reset in the move of the lists of an earlier version that cannot replace the database
// (here: the file cannot be removed) leaves the start without one: it goes on, and the cache
// runs as after any reset that failed. The compaction (a big file) and the removal of the
// files no record names (the directory the move made) took the database left for theirs,
// and the start panicked.
func TestRuleSetFileMoveWithAFailedReset(t *testing.T) {
	for name, list := range map[string][]byte{
		"directory":  []byte("203.0.113.0/24\n"),
		"compaction": bytes.Repeat([]byte("203.0.113.0/24\n"), 300000),
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "cache.db")
			writeEarlierVersion(t, path, map[string][]byte{"list": list}, 3)
			if name == "compaction" {
				info, err := os.Stat(path)
				require.NoError(t, err)
				require.GreaterOrEqual(t, info.Size(), int64(compactFrom))
			}
			cacheFile, manager := startResetInMove(t, path, true)
			defer cacheFile.Close()
			require.Equal(t, 1, manager.removed)
			require.Nil(t, cacheFile.database(), "the reset could not replace the database")
			require.Empty(t, cacheFile.LoadSelected("proxy"))
		})
	}
}

// A reset in the move that replaces the database with an empty one leaves the lists the
// earlier version kept to the damaged database: the move goes past them. The list it moved
// after the reset is kept, and the new database is not reset again for each list left, as
// it was when the move read them from a bucket the new database does not have.
func TestRuleSetFileMoveWithAReset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	writeEarlierVersion(t, path, map[string][]byte{
		"list-0": []byte("zero.lab.example\n"),
		"list-1": []byte("one.lab.example\n"),
		"list-2": []byte("two.lab.example\n"),
	}, 1)
	cacheFile, manager := startResetInMove(t, path, false)
	defer cacheFile.Close()
	require.Equal(t, 1, manager.removed, "one reset")
	require.NotNil(t, cacheFile.database())
	saved := cacheFile.LoadRuleSet("list-0")
	require.NotNil(t, saved, "the list moved after the reset is kept")
	require.Equal(t, "zero.lab.example\n", string(saved.Content))
	require.Nil(t, cacheFile.LoadRuleSet("list-1"))
	require.Nil(t, cacheFile.LoadRuleSet("list-2"))
}
