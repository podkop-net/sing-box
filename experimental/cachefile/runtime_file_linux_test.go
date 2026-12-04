package cachefile

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"

	"github.com/stretchr/testify/require"
)

// otherFilesystem is a new directory on a filesystem other than that of than (in /dev/shm),
// or "" when there is none.
func otherFilesystem(t *testing.T, than string) string {
	if !sameFilesystem("/dev/shm", "/dev/shm") || sameFilesystem("/dev/shm", than) {
		return ""
	}
	directory, err := os.MkdirTemp("/dev/shm", "cachefile-")
	if err != nil {
		return ""
	}
	t.Cleanup(func() { os.RemoveAll(directory) })
	return directory
}

// A full filesystem refuses the file of a rule-set with ENOSPC from the kernel (the file
// being written is /dev/full here): the cache moves to a temporary directory on another
// filesystem, and the list is saved there.
func TestMoveWhenTheFileSystemIsFull(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full")
	}
	path := filepath.Join(t.TempDir(), "cache.db")
	temp := otherFilesystem(t, filepath.Dir(path))
	if temp == "" {
		t.Skip("no /dev/shm on another filesystem than " + filepath.Dir(path))
	}
	storage := newTestStorage(temp)
	cacheFile, log := openCache(t, path, storage)
	defer cacheFile.Close()
	fill(t, cacheFile)
	writing := filepath.Join(path+ruleSetFileSuffix, ruleSetFileName(nil, "list")) + ruleSetFileWriting
	require.NoError(t, os.Symlink("/dev/full", writing))
	require.NoError(t, cacheFile.SaveRuleSet("list", &adapter.SavedBinary{Content: []byte("v2\n"), LastUpdated: time.Unix(200, 0)}))
	moved, reason := cacheFile.Moved()
	require.Equal(t, runtimePath(cacheFile.ctx, path), moved)
	require.ErrorIs(t, reason, syscall.ENOSPC)
	require.Equal(t, 1, log.count("the cache moved to "+moved), log.dump())
	requireFilled(t, cacheFile, "v2\n")
	requireRuleSetFile(t, path, "list", "v1\n")
}

// A full filesystem whose temporary directory is on it too: the cache does not move, as the
// copy would go to the storage that refused; the save fails, once told, and is not tried
// again as a move.
func TestNoMoveIntoTheSameFilesystem(t *testing.T) {
	if _, err := os.Stat("/dev/full"); err != nil {
		t.Skip("no /dev/full")
	}
	path := filepath.Join(t.TempDir(), "cache.db")
	storage := newTestStorage(t.TempDir())
	cacheFile, log := openCache(t, path, storage)
	defer cacheFile.Close()
	fill(t, cacheFile)
	writing := filepath.Join(path+ruleSetFileSuffix, ruleSetFileName(nil, "list")) + ruleSetFileWriting
	for range 2 {
		// a save that fails removes the file it was writing: the link again
		require.NoError(t, os.Symlink("/dev/full", writing))
		err := cacheFile.SaveRuleSet("list", &adapter.SavedBinary{Content: []byte("v2\n"), LastUpdated: time.Unix(200, 0)})
		require.ErrorIs(t, err, syscall.ENOSPC)
	}
	moved, reason := cacheFile.Moved()
	require.Empty(t, moved)
	require.NoError(t, reason)
	require.Equal(t, 1, log.count("the cache stays at "+path), log.dump())
	require.Zero(t, log.count("moved"), log.dump())
	_, err := os.Lstat(runtimePath(cacheFile.ctx, path))
	require.ErrorIs(t, err, os.ErrNotExist)
	requireRuleSetFile(t, path, "list", "v1\n")
}

// A move cannot leave a full or failing filesystem for a temporary directory on it; a
// read-only refusal is one of a mount and still moves, as does another error; so does any
// refusal when the temporary directory is elsewhere or cannot be read.
func TestMovesAway(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	temp := t.TempDir()
	full := &os.PathError{Op: "write", Path: path, Err: syscall.ENOSPC}
	require.False(t, movesAway(path, temp, full))
	require.False(t, movesAway(path, temp, syscall.EIO))
	require.True(t, movesAway(path, temp, syscall.EISDIR), "not a refusal of the filesystem")
	require.True(t, movesAway(path, temp, &os.PathError{Op: "open", Path: path, Err: syscall.EROFS}))
	require.True(t, movesAway(path, filepath.Join(temp, "none"), full))
	if other := otherFilesystem(t, temp); other != "" {
		require.True(t, movesAway(path, other, full))
	}
}

// A commit of the database that a full filesystem refuses, ENOSPC from the kernel (a tmpfs
// filled up: /dev/shm, which docker makes 64 MiB): bbolt still takes the read transaction
// that copies the database after the failed commit, and the cache moves with the choices
// of groups, the FakeIP records and the lists; the write is made again where it moved.
func TestMoveWhenACommitFails(t *testing.T) {
	var stat syscall.Statfs_t
	if syscall.Statfs("/dev/shm", &stat) != nil || int64(stat.Type) != 0x01021994 || stat.Blocks*uint64(stat.Bsize) > 256<<20 {
		t.Skip("needs /dev/shm as a tmpfs of 256 MiB or less, to fill it")
	}
	directory, err := os.MkdirTemp("/dev/shm", "cachefile-")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(directory) })
	path := filepath.Join(directory, "cache.db")
	temp := t.TempDir()
	if sameFilesystem(directory, temp) {
		t.Skip("the temporary directory of the test is on /dev/shm too")
	}
	storage := newTestStorage(temp)
	cacheFile, log := openCache(t, path, storage)
	defer cacheFile.Close()
	fill(t, cacheFile)
	generation := cacheFile.FakeIPGeneration()

	filler, err := os.Create(filepath.Join(directory, "filler"))
	require.NoError(t, err)
	chunk := make([]byte, 1<<20)
	for err == nil {
		_, err = filler.Write(chunk)
	}
	require.ErrorIs(t, err, syscall.ENOSPC)
	require.NoError(t, filler.Close())

	big := strings.Repeat("x", 2<<20)
	require.NoError(t, cacheFile.StoreSelected("big", big))
	moved, reason := cacheFile.Moved()
	require.Equal(t, runtimePath(cacheFile.ctx, path), moved)
	require.ErrorIs(t, reason, syscall.ENOSPC, log.dump())
	require.Equal(t, 1, log.count("the cache moved to "+moved), log.dump())
	require.Equal(t, big, cacheFile.LoadSelected("big"))
	requireFilled(t, cacheFile, "v1\n")
	require.True(t, generation == cacheFile.FakeIPGeneration(), "the move carries what was saved")
	t.Logf("the commit failed with: %v", reason)
}

// A directory at the runtime path that is not of this user only is not used: the cache does
// not open a file in it, and does not move there.
func TestRuntimeDirectoryOfAnother(t *testing.T) {
	for _, name := range []string{"open to others", "of another user"} {
		t.Run(name, func(t *testing.T) {
			if name == "of another user" && os.Geteuid() != 0 {
				t.Skip("chown needs root")
			}
			path := filepath.Join(t.TempDir(), "cache.db")
			storage := newTestStorage(t.TempDir())
			runtime := runtimePath(storage.ctx(), path)
			require.NoError(t, os.Mkdir(filepath.Dir(runtime), 0o700))
			planted, _ := openCache(t, runtime, newTestStorage(t.TempDir()))
			require.NoError(t, planted.StoreSelected("proxy", "planted"))
			require.NoError(t, planted.Close())
			if name == "open to others" {
				require.NoError(t, os.Chmod(filepath.Dir(runtime), 0o777))
			} else {
				require.NoError(t, os.Chown(filepath.Dir(runtime), 12345, 12345))
			}
			cacheFile, _ := openCache(t, path, storage)
			moved, reason := cacheFile.Moved()
			require.Empty(t, moved)
			require.NoError(t, reason)
			require.Empty(t, cacheFile.LoadSelected("proxy"))
			require.NoError(t, cacheFile.Close())

			storage.refuse(filepath.Dir(path))
			cacheFile, _ = openCache(t, path, storage)
			defer cacheFile.Close()
			require.ErrorContains(t, cacheFile.StartError(), "not a directory of this user only")
		})
	}
}

// A start whose configured file's filesystem is full does not move when the temporary
// directory is on it: the start does not fail, StartError tells why, and nothing is made in
// the temporary directory.
func TestNoMoveAtTheStartIntoTheSameFilesystem(t *testing.T) {
	directory := t.TempDir()
	temp := t.TempDir()
	if !sameFilesystem(directory, temp) {
		t.Skip("the temporary directories of the test are on two filesystems")
	}
	path := filepath.Join(directory, "cache.db")
	storage := newTestStorage(temp)
	storage.errno = syscall.ENOSPC
	storage.refuse(directory)
	cacheFile, log := openCache(t, path, storage)
	defer cacheFile.Close()
	err := cacheFile.StartError()
	require.ErrorIs(t, err, syscall.ENOSPC)
	runtime := runtimePath(cacheFile.ctx, path)
	require.ErrorContains(t, err, "not moved to "+runtime)
	require.Nil(t, cacheFile.database())
	moved, reason := cacheFile.Moved()
	require.Empty(t, moved)
	require.NoError(t, reason)
	_, statErr := os.Lstat(filepath.Dir(runtime))
	require.ErrorIs(t, statErr, os.ErrNotExist, "nothing is made in the temporary directory")
	require.Equal(t, 1, log.count("running without it"), log.dump())
	require.Zero(t, log.count("the cache moved"), log.dump())
}
