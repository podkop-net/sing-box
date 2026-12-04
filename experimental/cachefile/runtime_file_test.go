package cachefile

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/bbolt"
	bboltErrors "github.com/sagernet/bbolt/errors"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/filemanager"

	"github.com/stretchr/testify/require"
)

// testLog keeps the warnings and errors a cache file logs.
type testLog struct {
	access sync.Mutex
	lines  []string
}

func (l *testLog) add(level string, args ...any) {
	l.access.Lock()
	defer l.access.Unlock()
	l.lines = append(l.lines, level+" "+fmt.Sprint(args...))
}

func (l *testLog) Trace(args ...any) {}
func (l *testLog) Debug(args ...any) {}
func (l *testLog) Info(args ...any)  {}
func (l *testLog) Warn(args ...any)  { l.add("WARN", args...) }
func (l *testLog) Error(args ...any) { l.add("ERROR", args...) }
func (l *testLog) Fatal(args ...any) { l.add("FATAL", args...) }
func (l *testLog) Panic(args ...any) { l.add("PANIC", args...) }

func (l *testLog) count(text string) int {
	l.access.Lock()
	defer l.access.Unlock()
	var count int
	for _, line := range l.lines {
		if strings.Contains(line, text) {
			count++
		}
	}
	return count
}

func (l *testLog) dump() string {
	l.access.Lock()
	defer l.access.Unlock()
	return strings.Join(l.lines, "\n")
}

// testStorage is the file manager of a test: the cache moves into the temporary directory
// it is given, and the paths under a prefix that is read-only refuse to be opened for
// writing, created or made, as on a read-only filesystem; reads go on. A directory that is
// there is made without an error, as on such a filesystem.
type testStorage struct {
	filemanager.Manager
	access   sync.Mutex
	readOnly []string
	// errno is what the refused paths answer, EROFS when it is 0
	errno syscall.Errno
}

func newTestStorage(temp string) *testStorage {
	base := service.FromContext[filemanager.Manager](filemanager.WithDefault(context.Background(), "", temp, os.Getuid(), os.Getgid()))
	return &testStorage{Manager: base}
}

// unusableTemp is a temporary directory that cannot hold the runtime path: a file.
func unusableTemp(t *testing.T) string {
	path := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(path, nil, 0o644))
	return path
}

// ctx is a context with the storage, as a box has its file manager.
func (s *testStorage) ctx() context.Context {
	return service.ContextWith[filemanager.Manager](context.Background(), s)
}

func (s *testStorage) refuse(paths ...string) {
	s.access.Lock()
	defer s.access.Unlock()
	s.readOnly = append(s.readOnly, paths...)
}

func (s *testStorage) allow() {
	s.access.Lock()
	defer s.access.Unlock()
	s.readOnly = nil
}

func (s *testStorage) refused(operation string, path string) error {
	s.access.Lock()
	defer s.access.Unlock()
	for _, prefix := range s.readOnly {
		if strings.HasPrefix(path, prefix) {
			errno := s.errno
			if errno == 0 {
				errno = syscall.EROFS
			}
			return &os.PathError{Op: operation, Path: path, Err: errno}
		}
	}
	return nil
}

// hookStorage calls hook at every open of the file manager, before it opens.
type hookStorage struct {
	*testStorage
	hook func(name string)
}

func (s *hookStorage) OpenFile(name string, flag int, perm os.FileMode) (*os.File, error) {
	if s.hook != nil {
		s.hook(name)
	}
	return s.testStorage.OpenFile(name, flag, perm)
}

func (s *hookStorage) ctx() context.Context {
	return service.ContextWith[filemanager.Manager](context.Background(), s)
}

func (s *testStorage) OpenFile(name string, flag int, perm os.FileMode) (*os.File, error) {
	if flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC) != 0 {
		if err := s.refused("open", name); err != nil {
			return nil, err
		}
	}
	return s.Manager.OpenFile(name, flag, perm)
}

func (s *testStorage) MkdirAll(path string, perm os.FileMode) error {
	if info, err := os.Stat(path); err == nil && info.IsDir() {
		return nil
	}
	if err := s.refused("mkdir", path); err != nil {
		return err
	}
	return s.Manager.MkdirAll(path, perm)
}

// openCache starts a cache file at path in the storage of a test, as a box starts it.
func openCache(t *testing.T, path string, storage *testStorage) (*testCacheFile, *testLog) {
	t.Helper()
	log := &testLog{}
	cacheFile := New(storage.ctx(), log, option.CacheFileOptions{Enabled: true, Path: path, StoreFakeIP: true})
	scope := adapter.NewScope(context.Background(), logger.NOP())
	require.NoError(t, cacheFile.Start(adapter.StartStateInitialize, scope))
	return &testCacheFile{cacheFile, scope}, log
}

var testPosition = &adapter.FakeIPMetadata{Inet4Range: netip.MustParsePrefix("198.18.0.0/15"), Inet4Current: netip.MustParseAddr("198.18.0.9")}

// fill saves what a box saves: the choice of a group, a FakeIP record, two lists.
func fill(t *testing.T, cacheFile *testCacheFile) {
	t.Helper()
	require.NoError(t, cacheFile.StoreSelected("proxy", "server-1"))
	require.NoError(t, cacheFile.FakeIPSaveChanges(map[netip.Addr]string{netip.MustParseAddr("198.18.0.2"): "a.test"}, nil, testPosition, false))
	require.NoError(t, cacheFile.SaveRuleSet("list", &adapter.SavedBinary{Content: []byte("v1\n"), LastUpdated: time.Unix(100, 0)}))
	require.NoError(t, cacheFile.SaveRuleSet("other", &adapter.SavedBinary{Content: []byte("o1\n"), LastUpdated: time.Unix(100, 0)}))
}

// fakeIPDomain reads the domain of a FakeIP record without the write of FakeIPLoadTable.
func fakeIPDomain(t *testing.T, cacheFile *testCacheFile, address string) string {
	t.Helper()
	var domain string
	require.NoError(t, cacheFile.view(func(tx *bbolt.Tx) error {
		if bucket := tx.Bucket(bucketFakeIP); bucket != nil {
			domain = string(bucket.Get(netip.MustParseAddr(address).AsSlice()))
		}
		return nil
	}))
	return domain
}

// requireFilled checks what fill saved, with the content list has now.
func requireFilled(t *testing.T, cacheFile *testCacheFile, list string) {
	t.Helper()
	require.Equal(t, "server-1", cacheFile.LoadSelected("proxy"))
	require.Equal(t, "a.test", fakeIPDomain(t, cacheFile, "198.18.0.2"))
	saved := cacheFile.LoadRuleSet("list")
	require.NotNil(t, saved)
	require.Equal(t, list, string(saved.Content))
	saved = cacheFile.LoadRuleSet("other")
	require.NotNil(t, saved)
	require.Equal(t, "o1\n", string(saved.Content))
	require.Equal(t, time.Unix(100, 0), saved.LastUpdated)
}

// requireRuleSetFile checks the content in the file of a list beside a cache file at path.
func requireRuleSetFile(t *testing.T, path string, tag string, content string) {
	t.Helper()
	saved, err := os.ReadFile(filepath.Join(path+ruleSetFileSuffix, ruleSetFileName(nil, tag)))
	require.NoError(t, err)
	require.Equal(t, content, string(saved))
}

// fileSum is the sha256 of a file, empty when there is none.
func fileSum(t *testing.T, path string) string {
	t.Helper()
	content, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return ""
	}
	require.NoError(t, err)
	return fmt.Sprintf("%x", sha256.Sum256(content))
}

// A cache file that cannot be opened (a read-only filesystem) moves to its runtime path
// in the temporary directory: what can be read of it goes with it (an old file keeps its
// lists, its FakeIP table and the choices of its groups), the start does not fail, and the
// saves after it go there. The configured file is not written.
func TestStartMovesWhenTheFileCannotBeOpened(t *testing.T) {
	for _, old := range []bool{true, false} {
		t.Run(map[bool]string{true: "an old file", false: "no file"}[old], func(t *testing.T) {
			directory := t.TempDir()
			path := filepath.Join(directory, "cache.db")
			storage := newTestStorage(t.TempDir())
			if old {
				cacheFile, _ := openCache(t, path, storage)
				fill(t, cacheFile)
				require.NoError(t, cacheFile.Close())
			}
			before := fileSum(t, path)
			storage.refuse(directory)
			cacheFile, log := openCache(t, path, storage)
			defer cacheFile.Close()
			require.NoError(t, cacheFile.StartError())
			moved, reason := cacheFile.Moved()
			require.Equal(t, runtimePath(cacheFile.ctx, path), moved)
			require.True(t, strings.HasPrefix(moved, storage.TempPath()))
			require.ErrorIs(t, reason, syscall.EROFS)
			require.Equal(t, 1, log.count("the cache moved to "+moved), log.dump())
			require.Zero(t, log.count("ERROR"), log.dump())
			info, err := os.Lstat(filepath.Dir(moved))
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
			if old {
				requireFilled(t, cacheFile, "v1\n")
			} else {
				require.Empty(t, cacheFile.LoadSelected("proxy"))
				require.Nil(t, cacheFile.LoadRuleSet("list"))
			}
			require.NoError(t, cacheFile.StoreSelected("proxy", "server-2"))
			require.NoError(t, cacheFile.SaveRuleSet("list", &adapter.SavedBinary{Content: []byte("v2\n"), LastUpdated: time.Unix(200, 0)}))
			require.Equal(t, "server-2", cacheFile.LoadSelected("proxy"))
			require.Equal(t, "v2\n", string(cacheFile.LoadRuleSet("list").Content))
			requireRuleSetFile(t, moved, "list", "v2\n")
			require.Equal(t, before, fileSum(t, path), "the configured file is not written")
		})
	}
}

// A box that replaces one whose cache moved finds the runtime file, and keeps it even when
// the configured file could be opened again: it is newer.
func TestASecondBoxFindsTheRuntimeFile(t *testing.T) {
	directory := t.TempDir()
	path := filepath.Join(directory, "cache.db")
	storage := newTestStorage(t.TempDir())
	cacheFile, _ := openCache(t, path, storage)
	fill(t, cacheFile)
	require.NoError(t, cacheFile.Close())
	before := fileSum(t, path)
	storage.refuse(directory)
	cacheFile, _ = openCache(t, path, storage)
	require.NoError(t, cacheFile.SaveRuleSet("list", &adapter.SavedBinary{Content: []byte("v2\n"), LastUpdated: time.Unix(200, 0)}))
	require.NoError(t, cacheFile.Close())

	storage.allow()
	cacheFile, log := openCache(t, path, storage)
	defer cacheFile.Close()
	moved, reason := cacheFile.Moved()
	require.Equal(t, runtimePath(cacheFile.ctx, path), moved)
	require.ErrorIs(t, reason, errMovedBefore)
	require.Equal(t, 1, log.count("before this box started"), log.dump())
	requireFilled(t, cacheFile, "v2\n")
	require.NoError(t, cacheFile.StoreSelected("proxy", "server-3"))
	require.Equal(t, before, fileSum(t, path), "the configured file is not written")
	requireRuleSetFile(t, path, "list", "v1\n")
}

// Storage that refuses the file of a rule-set while the database still takes writes (a
// read-only bind mount over the directory: bbolt writes through the file it has open)
// moves the cache during the run: the database is copied with the directory of the lists,
// the save is made again there, and the choices of groups and the FakeIP records are
// carried, the generation of FakeIP with them. A box that replaces this one finds it.
func TestMoveWhenAFileIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	storage := newTestStorage(t.TempDir())
	cacheFile, log := openCache(t, path, storage)
	fill(t, cacheFile)
	generation := cacheFile.FakeIPGeneration()
	old := cacheFile.database()
	storage.refuse(path + ruleSetFileSuffix)
	require.NoError(t, cacheFile.SaveRuleSet("list", &adapter.SavedBinary{Content: []byte("v2\n"), LastUpdated: time.Unix(200, 0)}))
	moved, reason := cacheFile.Moved()
	require.Equal(t, runtimePath(cacheFile.ctx, path), moved)
	require.ErrorIs(t, reason, syscall.EROFS)
	require.Equal(t, 1, log.count("the cache moved to "+moved), log.dump())
	require.Zero(t, log.count("ERROR"), log.dump())
	// what was made in the old database is made again, in the new one only once; it moves once
	require.True(t, cacheFile.moveAfter(old, nil))
	require.False(t, cacheFile.moveAfter(cacheFile.database(), nil))
	require.False(t, cacheFile.moveAfter(cacheFile.database(), syscall.ENOSPC))
	again, _ := cacheFile.Moved()
	require.Equal(t, moved, again)
	require.ErrorIs(t, old.View(func(*bbolt.Tx) error { return nil }), bboltErrors.ErrDatabaseNotOpen, "the old database is closed")
	requireFilled(t, cacheFile, "v2\n")
	requireRuleSetFile(t, moved, "other", "o1\n")
	require.True(t, generation == cacheFile.FakeIPGeneration(), "the move carries what was saved")
	before := fileSum(t, path)
	require.NoError(t, cacheFile.StoreSelected("proxy", "server-2"))
	require.NoError(t, cacheFile.FakeIPSaveChanges(map[netip.Addr]string{netip.MustParseAddr("198.18.0.3"): "b.test"}, nil, testPosition, false))
	require.Equal(t, before, fileSum(t, path), "the configured file is not written after the move")
	requireRuleSetFile(t, path, "list", "v1\n")
	require.NoError(t, cacheFile.Close())

	cacheFile, _ = openCache(t, path, storage)
	defer cacheFile.Close()
	_, reason = cacheFile.Moved()
	require.ErrorIs(t, reason, errMovedBefore)
	require.Equal(t, "server-2", cacheFile.LoadSelected("proxy"))
	require.Equal(t, "b.test", fakeIPDomain(t, cacheFile, "198.18.0.3"))
	require.Equal(t, "v2\n", string(cacheFile.LoadRuleSet("list").Content))
}

// A cache that closes does not move any more: a write that failed while the box closed
// would leave a database at the runtime path that no one closes, and its lock would keep
// the next box from opening it.
func TestNoMoveAfterTheClose(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	storage := newTestStorage(t.TempDir())
	cacheFile, log := openCache(t, path, storage)
	fill(t, cacheFile)
	db := cacheFile.database()
	require.NoError(t, cacheFile.Close())
	require.False(t, cacheFile.moveAfter(db, &os.PathError{Op: "write", Path: path, Err: syscall.ENOSPC}))
	_, err := os.Lstat(runtimePath(cacheFile.ctx, path))
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Zero(t, log.count("the cache"), log.dump())
}

// Writes made while the cache moves are not lost: one made in the old database after its
// copy is made again in the new one, one that found it closed is made there.
func TestWritesWhileTheCacheMoves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	storage := newTestStorage(t.TempDir())
	cacheFile, log := openCache(t, path, storage)
	fill(t, cacheFile)
	storage.refuse(path + ruleSetFileSuffix)
	const writers, rounds = 8, 40
	errs := make(chan error, writers*rounds+rounds+1)
	var group sync.WaitGroup
	for writer := range writers {
		group.Add(1)
		go func() {
			defer group.Done()
			for round := range rounds {
				errs <- cacheFile.StoreSelected(fmt.Sprint("group-", writer), fmt.Sprint(round))
			}
		}()
	}
	group.Add(2)
	go func() {
		defer group.Done()
		for round := range rounds {
			address := netip.AddrFrom4([4]byte{198, 18, 1, byte(round)})
			errs <- cacheFile.FakeIPSaveChanges(map[netip.Addr]string{address: fmt.Sprint("n", round, ".test")}, nil, testPosition, false)
		}
	}()
	go func() {
		defer group.Done()
		time.Sleep(2 * time.Millisecond)
		errs <- cacheFile.SaveRuleSet("list", &adapter.SavedBinary{Content: []byte("v2\n"), LastUpdated: time.Unix(200, 0)})
	}()
	group.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	_, reason := cacheFile.Moved()
	require.ErrorIs(t, reason, syscall.EROFS, log.dump())
	check := func(cacheFile *testCacheFile) {
		for writer := range writers {
			require.Equal(t, fmt.Sprint(rounds-1), cacheFile.LoadSelected(fmt.Sprint("group-", writer)))
		}
		for round := range rounds {
			require.Equal(t, fmt.Sprint("n", round, ".test"), fakeIPDomain(t, cacheFile, netip.AddrFrom4([4]byte{198, 18, 1, byte(round)}).String()))
		}
		requireFilled(t, cacheFile, "v2\n")
	}
	check(cacheFile)
	require.NoError(t, cacheFile.Close())
	cacheFile, _ = openCache(t, path, storage)
	defer cacheFile.Close()
	check(cacheFile)
}

// Without a temporary directory that can hold the runtime path the cache does as before
// (start_error.go): a file that cannot be opened leaves the box without one, and a write
// the storage refuses during the run fails, with one error for the move that could not be
// made, which is not tried again.
func TestNoMoveWithoutATemporaryDirectory(t *testing.T) {
	t.Run("start", func(t *testing.T) {
		cacheFile, log := openCache(t, t.TempDir(), newTestStorage(unusableTemp(t)))
		defer cacheFile.Close()
		require.ErrorContains(t, cacheFile.StartError(), "move to ")
		require.Nil(t, cacheFile.database())
		moved, reason := cacheFile.Moved()
		require.Empty(t, moved)
		require.NoError(t, reason)
		require.ErrorIs(t, cacheFile.StoreSelected("proxy", "server-1"), bboltErrors.ErrDatabaseNotOpen)
		require.Equal(t, 1, log.count("running without it"), log.dump())
		require.Zero(t, log.count("moved"), log.dump())
	})
	t.Run("run", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "cache.db")
		storage := newTestStorage(unusableTemp(t))
		cacheFile, log := openCache(t, path, storage)
		defer cacheFile.Close()
		fill(t, cacheFile)
		storage.refuse(path + ruleSetFileSuffix)
		for range 2 {
			err := cacheFile.SaveRuleSet("list", &adapter.SavedBinary{Content: []byte("v2\n"), LastUpdated: time.Unix(200, 0)})
			require.ErrorIs(t, err, syscall.EROFS)
		}
		require.Equal(t, 1, log.count("the cache cannot move to"), log.dump())
		moved, reason := cacheFile.Moved()
		require.Empty(t, moved)
		require.NoError(t, reason)
		requireFilled(t, cacheFile, "v1\n")
		require.NoError(t, cacheFile.StoreSelected("proxy", "server-2"))
	})
}

// A file another program holds (bbolt's lock) is not a fault of the storage: the cache
// does not move, as two programs would keep two caches, and the box runs without one.
func TestNoMoveForAFileInUse(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "cache.db")
	storage := newTestStorage(t.TempDir())
	first, _ := openCache(t, path, storage)
	defer first.Close()
	second, log := openCache(t, path, storage)
	defer second.Close()
	require.ErrorIs(t, second.StartError(), bboltErrors.ErrTimeout)
	moved, reason := second.Moved()
	require.Empty(t, moved)
	require.NoError(t, reason)
	_, err := os.Lstat(runtimePath(second.ctx, path))
	require.ErrorIs(t, err, os.ErrNotExist)
	require.Zero(t, log.count("moved"), log.dump())
}

// What the storage refuses: the errors of a read-only, full or failing filesystem, as the
// os package and bbolt give them, and no other.
func TestStorageRefused(t *testing.T) {
	for _, err := range []error{
		&os.PathError{Op: "open", Path: "/x", Err: syscall.EROFS},
		&os.PathError{Op: "write", Path: "/x", Err: syscall.ENOSPC},
		syscall.EIO,
		fmt.Errorf("file resize error: %s", syscall.EROFS),
	} {
		require.True(t, storageRefused(err), err.Error())
	}
	for _, err := range []error{nil, bboltErrors.ErrTimeout, bboltErrors.ErrDatabaseNotOpen, &os.PathError{Op: "open", Path: "/x", Err: syscall.EISDIR}, syscall.EINVAL, syscall.EDQUOT} {
		require.False(t, storageRefused(err), fmt.Sprint(err))
	}
}

// legacyDatabase writes a database at path with a list in the bucket of an earlier version,
// which the start moves into its file (moveRuleSetsToFiles): a write during the start.
func legacyDatabase(t *testing.T, path string) {
	t.Helper()
	db, err := bbolt.Open(path, 0o600, &bbolt.Options{Timeout: time.Second})
	require.NoError(t, err)
	content, err := (&adapter.SavedBinary{Content: []byte("l1\n"), LastUpdated: time.Unix(100, 0)}).MarshalBinary()
	require.NoError(t, err)
	require.NoError(t, db.Update(func(tx *bbolt.Tx) error {
		bucket, err := tx.CreateBucketIfNotExists(bucketRuleSet)
		if err != nil {
			return err
		}
		return bucket.Put([]byte("legacy"), content)
	}))
	require.NoError(t, db.Close())
}

// A start at the runtime path (the cache moved there before, or moves there at this start)
// is marked as moved before it begins: a write refused during that start does not move the
// cache again, into the runtime path of its runtime path.
func TestNoMoveDuringAStartAtTheRuntimePath(t *testing.T) {
	for _, before := range []bool{true, false} {
		t.Run(map[bool]string{true: "moved before", false: "moves at this start"}[before], func(t *testing.T) {
			directory := t.TempDir()
			path := filepath.Join(directory, "cache.db")
			storage := &hookStorage{testStorage: newTestStorage(t.TempDir())}
			ctx := storage.ctx()
			runtime := runtimePath(ctx, path)
			if before {
				require.NoError(t, privateDirectory(filepath.Dir(runtime)))
				legacyDatabase(t, runtime)
			} else {
				legacyDatabase(t, path)
				storage.refuse(directory)
			}
			log := &testLog{}
			cacheFile := New(ctx, log, option.CacheFileOptions{Enabled: true, Path: path, StoreFakeIP: true})
			var doneAtOpen, doneAtSave []bool
			storage.hook = func(name string) {
				cacheFile.dbAccess.RLock()
				done := cacheFile.moveDone
				cacheFile.dbAccess.RUnlock()
				switch {
				case name == runtime:
					doneAtOpen = append(doneAtOpen, done)
				case strings.HasPrefix(name, runtime+ruleSetFileSuffix+string(filepath.Separator)):
					doneAtSave = append(doneAtSave, done)
					cacheFile.moveAfter(cacheFile.database(), &os.PathError{Op: "write", Path: name, Err: syscall.EROFS})
				}
			}
			scope := adapter.NewScope(context.Background(), logger.NOP())
			require.NoError(t, cacheFile.Start(adapter.StartStateInitialize, scope))
			started := &testCacheFile{cacheFile, scope}
			defer started.Close()
			require.Equal(t, []bool{true}, doneAtOpen, log.dump())
			require.NotEmpty(t, doneAtSave, "the start saved the list of the earlier version")
			nested := runtimePath(ctx, runtime)
			_, err := os.Lstat(nested)
			require.ErrorIs(t, err, os.ErrNotExist, "no file at the runtime path of the runtime path")
			require.Zero(t, log.count(nested), log.dump())
			moved, _ := started.Moved()
			require.Equal(t, runtime, moved)
			require.NoError(t, started.StartError())
			require.Equal(t, "l1\n", string(started.LoadRuleSet("legacy").Content))
		})
	}
}
