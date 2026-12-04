package cachefile

import (
	"strings"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

// A cache file that cannot be opened, and a start that writes nothing (podkop-engine).
//
// The cache file holds what makes a start quicker and steadier: the content of remote
// rule-sets, the FakeIP table, the choices of groups. Nothing in it is needed to run.
// sing-box refuses to start when it cannot open the file: a filesystem that is read-only
// or full, or one that cannot map a file the way bbolt opens it (jffs2: "invalid
// argument"). On a router that means no proxy at all until someone repairs the storage,
// and every restart fails the same way.
//
// The cache then moves to the temporary directory (runtime_file.go), unless the filesystem
// of the file was full or failing and the temporary directory is on it. When it cannot open
// a file there either, or does not move, the failure is logged as an error and kept
// (StartError). The box starts, and the cache works without a file as it does after a
// damaged database could not be replaced (resetDB): nothing is read, and every save fails
// with "database not open". The cost: remote rule-sets are downloaded at every start,
// FakeIP addresses start over, what a group chose is forgotten, also by a selector that
// replaces another while the box runs (UpdateOutbounds). With store_dns the DNS client
// caches its answers only in the file, and with store_rdrc the answers its rules rejected:
// without a file it caches none of them, and warns at each one it saves. A box that
// replaces this one has nothing cached either. A program that embeds sing-box reads
// StartError to tell it.
//
// A start also wrote to the file every time: the transaction that deletes unknown
// buckets was made whether or not there was one, and a write transaction of bbolt
// writes its pages. hasUnknownBuckets looks first, in a read transaction.

func (c *CacheFile) startFailed(err error) {
	c.dbAccess.Lock()
	c.startErr = err
	c.dbAccess.Unlock()
	c.logger.Error(E.Cause(err, "open cache file ", c.path, ": running without it, nothing is kept over a restart"))
}

// StartError is why the cache file could not be opened at the start where it is kept: at its
// runtime path when it moved there before, else at its path and then at its runtime path
// (not tried for a lock, or for a full or failing filesystem the temporary directory is on);
// nil when it was opened (Moved tells where). The cache then keeps nothing.
func (c *CacheFile) StartError() error {
	c.dbAccess.RLock()
	defer c.dbAccess.RUnlock()
	return c.startErr
}

// hasUnknownBuckets tells whether the start has a bucket to delete: the condition of
// the deleting transaction in start, read without writing.
func hasUnknownBuckets(db *bbolt.DB) bool {
	var unknown bool
	_ = db.View(func(tx *bbolt.Tx) error {
		return tx.ForEach(func(name []byte, b *bbolt.Bucket) error {
			if name[0] == 0 {
				return b.ForEachBucket(func(k []byte) error {
					if !common.Contains(bucketNameList, string(k)) {
						unknown = true
					}
					return nil
				})
			}
			bucketName := string(name)
			if !(common.Contains(bucketNameList, bucketName) || strings.HasPrefix(bucketName, fakeipBucketPrefix)) {
				unknown = true
			}
			return nil
		})
	})
	return unknown
}
