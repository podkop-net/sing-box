package cachefile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/sagernet/bbolt"
	bboltErrors "github.com/sagernet/bbolt/errors"
	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"
)

// The cache moves to the temporary directory when its storage cannot take writes
// (podkop-engine).
//
// A cache file that could not be opened left the box without one (start_error.go), and
// storage that stopped taking writes while the box ran (a full filesystem, one turned
// read-only) failed every save from then on: what a program reads back of the remote
// rule-sets, the FakeIP table and the choices of groups was what had been saved before,
// or nothing. The cache does what systemd-journald does with its journal when the
// persistent directory cannot be written: it keeps the same database in a file of the
// temporary directory of the platform (filemanager.TempPath: os.TempDir, /tmp on OpenWrt,
// which is RAM), at the runtime path of the configured one, for as long as that directory
// keeps it. Unlike journald, which moves its journal back on request (journalctl --flush,
// which systemd runs at boot), it does not move back, and nothing caps its size
// (RuntimeMaxUse=).
//
// At the start the cache opens the runtime file when there is one: it moved there earlier,
// and that file holds what was saved after the configured one stopped taking writes. It is
// used even when the configured file was written again or removed since. Else the
// configured file opens as before. When that fails, the configured file is copied to the
// runtime path whole, and the files of its rule-sets up to the first that cannot be read
// (an old file on a read-only filesystem keeps its lists and its FakeIP table), and the
// cache opens there. A file another program holds (bbolt's lock, which ends in a timeout)
// does not move: the storage did not refuse anything, and two programs would keep two
// caches. When the runtime file cannot be opened either, the box runs without a file
// (StartError).
//
// The cache does not move when the configured file's filesystem is full or failing and the
// temporary directory is on it, such as a cache kept in RAM already (/var/run on OpenWrt is
// /tmp/run, on the tmpfs of /tmp; movesAway): the copy would go to the storage that refused.
// On a VM with OpenWrt such a move took 40 kB of the 124 kB a full /tmp had left (a cache
// that stayed took 4 kB), the write failed again where the cache had moved, and the database
// then took RAM twice (lab/runs/2026-12-06-guard/s4d4/REPORT.md, ram-full). The cache that
// stays does not move later in the run either, after another refusal too. A read-only
// refusal still moves: it is one of a mount, which may be a read-only view of a filesystem
// the temporary directory can write. One filesystem is one device (st_dev) of the directory
// of the configured file: subvolumes of one pool, or an overlay over the disk the file is
// on, count as others, and a configured file that is a link is judged by the directory of
// the link; there the cache moves, and the move fails once as before.
//
// During the run a write to the database or to the file of a rule-set that the storage
// refuses (storageRefused) moves the cache, once: the database is copied in a read
// transaction, which bbolt still takes after a failed commit (its rollback leaves the
// pages of the last commit as they were, and only a write transaction refuses a database
// whose rollback failed), the directory of the rule-sets with it, the copy is opened, and
// the write is made again there. A write made in the old database while the cache moved
// is made again in the new one, and a read that found the old one closed reads the new
// one. A warning tells where the cache moved and why; a move that fails is an error, is
// not tried again, and the writes keep failing as before.
//
// A box that replaces this one (a restart, a reload of the configuration) finds the
// runtime file and all that was saved in it. Moved tells a program that embeds sing-box
// where the cache is (adapter.CacheFileMoved). Nothing caps the size of the file: tmpfs
// keeps it in pages that MemAvailable does not count as available and that an OOM kill
// does not free. It takes up to the size the database has grown to, free pages included,
// not the size of what is saved: a copy at the start is the whole configured file, which
// bbolt grows by doubling up to 16 MB, and a copy during the run is what bbolt has used of
// it (on the VM with podkop's lists: 32 KB copied at a start, 24 KB during the run). A cache
// that moved during a flood of 3000 FakeIP names grew in /tmp to 512 KB, of which about
// 300 KB took memory: tmpfs keeps what bbolt grows the file by and has not written yet as a
// hole. Nothing saved after the move survives a restart of the system where the
// temporary directory is RAM: the next start begins from the configured file as it was
// when it stopped taking writes (on jffs2, where bbolt cannot map it, an empty one).
//
// Once the cache has moved, two programs configured with the same path are not kept apart:
// bbolt locks a file, not a path, and a program that moves later renames its copy over the
// runtime file the other one holds, whose saves then go to a file without a name and are
// lost. A program that runs one box at a time never meets this.
//
// A reset of a damaged database (resetDB) is not a move: it replaces the database at the
// path in use with an empty one, or with none when it cannot, and what was saved before is
// gone, the records of the rule-sets with it (their files are not read without them). A
// list whose server then answers "not modified" stays unread until it changes.
//
// The runtime file is in a directory of the effective user (sing-box-cache-<euid>), which
// only that user can open, checked
// before a file in it is used (privateDirectory): a temporary directory that all users can
// write may hold a directory of the same name made by another user, with a cache of theirs.

// errMovedBefore is why a cache that found its runtime file at the start uses it.
var errMovedBefore = E.New("the cache moved there before this box started")

var _ adapter.CacheFileMoved = (*CacheFile)(nil)

// Moved tells where the cache keeps what it saves when that is not the configured path:
// the file in the temporary directory it moved to, and why it moved. path is empty while
// the cache is at the configured path, and when it has no file (StartError).
func (c *CacheFile) Moved() (path string, reason error) {
	c.dbAccess.RLock()
	defer c.dbAccess.RUnlock()
	if c.moved == nil {
		return "", nil
	}
	return c.path, c.moved
}

// runtimePath is the runtime path of a cache file: in a directory of the effective user in
// the temporary directory, named by a hash of the absolute path and its base name, so that
// every box with that path finds it and none with another path does.
func runtimePath(ctx context.Context, path string) string {
	if absolute, err := filepath.Abs(path); err == nil {
		path = absolute
	}
	sum := sha256.Sum256([]byte(path))
	return filepath.Join(filemanager.TempPath(ctx), "sing-box-cache-"+strconv.Itoa(os.Geteuid()), hex.EncodeToString(sum[:4])+"-"+filepath.Base(path))
}

// startWhereItIs starts the cache (start) at its runtime path when it moved there before,
// else at the configured path, and at the runtime path when that fails for another reason
// than a lock, unless the filesystem of the configured file refused and the temporary
// directory is on it (movesAway). It runs before anything uses the cache.
func (c *CacheFile) startWhereItIs() error {
	configured := c.path
	runtime := runtimePath(c.ctx, configured)
	directory := filepath.Dir(runtime)
	if _, err := os.Lstat(runtime); err == nil && privateDirectory(directory) == nil {
		// a cache at its runtime path does not move again, during its start either; nothing
		// uses the cache yet
		c.path, c.moveDone = runtime, true
		err = c.start()
		if err != nil {
			c.path = configured
			return E.Cause(err, "open ", runtime, ", where the cache moved before")
		}
		c.movedAt(errMovedBefore)
		c.logger.Warn("the cache moved to ", runtime, " (temporary directory) before this box started, and stays there: ", configured, " is not used")
		return nil
	}
	openErr := c.start()
	if openErr == nil || errors.Is(openErr, bboltErrors.ErrTimeout) {
		return openErr
	}
	if !movesAway(configured, filemanager.TempPath(c.ctx), openErr) {
		return E.Errors(openErr, E.New("not moved to ", runtime, ": the temporary directory is on the same filesystem"))
	}
	err := privateDirectory(directory)
	if err == nil {
		// what can be read of the configured file goes with it
		if copyFile(configured, runtime) == nil {
			_ = copyDirectory(configured+ruleSetFileSuffix, runtime+ruleSetFileSuffix)
		}
		c.path, c.moveDone = runtime, true
		err = c.start()
		if err != nil {
			c.path = configured
			_ = os.Remove(runtime)
			_ = os.RemoveAll(runtime + ruleSetFileSuffix)
		}
	}
	if err != nil {
		return E.Errors(openErr, E.Cause(err, "move to ", runtime))
	}
	c.movedAt(openErr)
	c.logger.Warn("the cache moved to ", runtime, " (temporary directory): ", configured, " cannot be opened: ", openErr)
	return nil
}

// movedAt keeps why the cache started at its runtime path; it does not move again.
func (c *CacheFile) movedAt(reason error) {
	c.dbAccess.Lock()
	defer c.dbAccess.Unlock()
	c.moved, c.moveDone = reason, true
}

// moveAfter moves the cache to its runtime path when err tells that the storage refused a
// write made in db, once, and tells whether what was made in db is to be made again: the
// cache has moved away from db, now or while it ran. err nil only asks the latter.
func (c *CacheFile) moveAfter(db *bbolt.DB, err error) bool {
	if db == nil {
		return false
	}
	c.dbAccess.RLock()
	current, done := c.DB, c.moveDone
	c.dbAccess.RUnlock()
	if current == db && !done && storageRefused(err) {
		c.move(db, err)
	}
	c.dbAccess.RLock()
	defer c.dbAccess.RUnlock()
	return c.moved != nil && c.DB != nil && c.DB != db
}

// move copies db, the database of the cache, and the directory of its rule-sets to the
// runtime path, and makes the copy the database of the cache. Reads wait for it.
func (c *CacheFile) move(db *bbolt.DB, cause error) {
	c.dbAccess.Lock()
	if c.DB != db || c.moveDone {
		c.dbAccess.Unlock()
		return
	}
	c.moveDone = true
	configured := c.path
	if !movesAway(configured, filemanager.TempPath(c.ctx), cause) {
		c.dbAccess.Unlock()
		c.logger.Warn("the cache stays at ", configured, ": the temporary directory is on its filesystem, which refused a write: ", cause)
		return
	}
	runtime := runtimePath(c.ctx, configured)
	moved, err := copyDatabase(db, configured, runtime)
	if err == nil {
		_ = filemanager.Chown(c.ctx, runtime)
		db.Close()
		c.DB, c.path, c.moved = moved, runtime, cause
		c.movedFrom, c.movedTo = db, moved
	}
	c.dbAccess.Unlock()
	// told outside the lock: what writes the log of a program may read the cache
	if err != nil {
		c.logger.Error("the cache cannot move to ", runtime, ": ", err, "; ", configured, " refused a write: ", cause)
		return
	}
	c.logger.Warn("the cache moved to ", runtime, " (temporary directory): ", configured, " refused a write: ", cause)
}

// copyDatabase copies db, the database of the cache file at path, and the directory of its
// rule-sets to runtime, and opens the copy.
func copyDatabase(db *bbolt.DB, path string, runtime string) (*bbolt.DB, error) {
	err := privateDirectory(filepath.Dir(runtime))
	if err != nil {
		return nil, err
	}
	writing := runtime + ruleSetFileWriting
	err = db.View(func(tx *bbolt.Tx) error {
		return tx.CopyFile(writing, 0o666)
	})
	if err == nil {
		err = os.Rename(writing, runtime)
	}
	if err == nil {
		err = copyDirectory(path+ruleSetFileSuffix, runtime+ruleSetFileSuffix)
	}
	var moved *bbolt.DB
	if err == nil {
		moved, err = bbolt.Open(runtime, 0o666, &bbolt.Options{Timeout: time.Second})
	}
	if err != nil {
		_ = os.Remove(writing)
		_ = os.Remove(runtime)
		_ = os.RemoveAll(runtime + ruleSetFileSuffix)
		return nil, err
	}
	return moved, nil
}

// copyDirectory copies the files of a directory of rule-sets, but those whose write was
// cut; none is copied when there is no directory.
func copyDirectory(from string, to string) error {
	entries, err := os.ReadDir(from)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil {
		err = os.MkdirAll(to, 0o755)
	}
	for _, entry := range entries {
		if err != nil {
			break
		}
		if entry.Type().IsRegular() && !strings.HasSuffix(entry.Name(), ruleSetFileWriting) {
			err = copyFile(filepath.Join(from, entry.Name()), filepath.Join(to, entry.Name()))
		}
	}
	return err
}

// copyFile copies a file through a file beside the destination renamed into place: a box
// that has the destination open keeps the file it opened.
func copyFile(from string, to string) error {
	source, err := os.Open(from)
	if err != nil {
		return err
	}
	defer source.Close()
	writing := to + ruleSetFileWriting
	destination, err := os.OpenFile(writing, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o666)
	if err != nil {
		return err
	}
	_, err = io.Copy(destination, source)
	closeErr := destination.Close()
	if err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(writing, to)
	}
	if err != nil {
		_ = os.Remove(writing)
	}
	return err
}

// storageRefused tells whether err is the storage refusing a write: read-only, full or
// failing (storageRefusal).
func storageRefused(err error) bool {
	return storageRefusal(err) != 0
}

// storageRefusal is the error of the storage in err when the storage refused a write
// (EROFS and ENOSPC were met on the stand; EIO is a failing flash), 0 for another error.
// bbolt words some errors of the file with the text of their cause only ("file resize
// error: read-only file system", db.go), so the text is looked at as well.
func storageRefusal(err error) syscall.Errno {
	if err == nil {
		return 0
	}
	for _, refusal := range []syscall.Errno{syscall.EROFS, syscall.ENOSPC, syscall.EIO} {
		if errors.Is(err, refusal) || strings.Contains(err.Error(), refusal.Error()) {
			return refusal
		}
	}
	return 0
}

// movesAway tells whether a move into the temporary directory temp can leave the storage of
// path after err: not when err tells that the filesystem of path is full or failing and temp
// is on it. A read-only refusal is one of a mount, and another error not one of the
// filesystem.
func movesAway(path string, temp string, err error) bool {
	refusal := storageRefusal(err)
	return (refusal != syscall.ENOSPC && refusal != syscall.EIO) || !sameFilesystem(filepath.Dir(path), temp)
}
