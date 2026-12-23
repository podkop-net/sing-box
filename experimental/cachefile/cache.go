package cachefile

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/bbolt"
	bboltErrors "github.com/sagernet/bbolt/errors"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service/filemanager"
)

var (
	bucketSelected = []byte("selected")
	bucketExpand   = []byte("group_expand")
	bucketMode     = []byte("clash_mode")
	bucketRuleSet  = []byte("rule_set")
	// when each remote rule set was last found up to date (podkop-engine)
	bucketRuleSetChecked = []byte("rule_set_checked")

	bucketNameList = []string{
		string(bucketSelected),
		string(bucketExpand),
		string(bucketMode),
		string(bucketRuleSet),
		string(bucketRuleSetChecked),
		string(bucketRuleSetFile),
		string(bucketUTLSChoice),
		string(bucketDetectOutcome),
		string(bucketRDRC),
		string(bucketDNSCache),
	}

	cacheIDDefault = []byte("default")
)

var _ adapter.CacheFile = (*CacheFile)(nil)

type CacheFile struct {
	ctx                context.Context
	logger             logger.Logger
	path               string
	cacheID            []byte
	cacheIDText        string
	storeFakeIP        bool
	storeRDRC          bool
	storeDNS           bool
	disableExpire      bool
	rdrcTimeout        time.Duration
	optimisticTimeout  time.Duration
	DB                 *bbolt.DB
	dbAccess           sync.RWMutex
	startErr           error // podkop-engine: why the file was not opened (start_error.go)
	saveFakeIPAccess   sync.RWMutex
	saveDomain         map[netip.Addr]string
	saveAddress4       map[string]netip.Addr
	saveAddress6       map[string]netip.Addr
	saveRDRCAccess     sync.RWMutex
	saveRDRC           map[saveCacheKey]bool
	saveDNSCacheAccess sync.RWMutex
	saveDNSCache       map[saveCacheKey]saveDNSCacheEntry
	// podkop-engine: why the cache moved to its runtime path (path is that one then), nil while
	// it is at the configured one; moveDone: it moved, tried to, found it could not leave the
	// filesystem, starts at its runtime path, or closed, and does not move again; movedFrom,
	// movedTo: the databases of a move during the run (runtime_file.go). Under dbAccess, as
	// path once the cache has started.
	moved              error
	moveDone           bool
	movedFrom, movedTo *bbolt.DB
}

type saveCacheKey struct {
	TransportName string
	QuestionName  string
	QType         uint16
}

type saveDNSCacheEntry struct {
	rawMessage []byte
	expireAt   time.Time
	sequence   uint64
	saving     bool
}

func New(ctx context.Context, logger logger.Logger, options option.CacheFileOptions) *CacheFile {
	var path string
	if options.Path != "" {
		path = options.Path
	} else {
		path = "cache.db"
	}
	var cacheIDBytes []byte
	if options.CacheID != "" {
		cacheIDBytes = append([]byte{0}, []byte(options.CacheID)...)
	}
	if options.StoreRDRC {
		deprecated.Report(ctx, deprecated.OptionStoreRDRC)
	}
	var rdrcTimeout time.Duration
	if options.StoreRDRC {
		if options.RDRCTimeout > 0 {
			rdrcTimeout = time.Duration(options.RDRCTimeout)
		} else {
			rdrcTimeout = 7 * 24 * time.Hour
		}
	}
	return &CacheFile{
		ctx:          ctx,
		logger:       logger,
		path:         filemanager.BasePath(ctx, path),
		cacheID:      cacheIDBytes,
		cacheIDText:  options.CacheID,
		storeFakeIP:  options.StoreFakeIP,
		storeRDRC:    options.StoreRDRC,
		storeDNS:     options.StoreDNS,
		rdrcTimeout:  rdrcTimeout,
		saveDomain:   make(map[netip.Addr]string),
		saveAddress4: make(map[string]netip.Addr),
		saveAddress6: make(map[string]netip.Addr),
		saveRDRC:     make(map[saveCacheKey]bool),
		saveDNSCache: make(map[saveCacheKey]saveDNSCacheEntry),
	}
}

func (c *CacheFile) Name() string {
	return "cache-file"
}

func (c *CacheFile) Dependencies() []string {
	return nil
}

func (c *CacheFile) CacheID() string {
	return c.cacheIDText
}

func (c *CacheFile) SetOptimisticTimeout(timeout time.Duration) {
	c.optimisticTimeout = timeout
}

func (c *CacheFile) SetDisableExpire(disableExpire bool) {
	c.disableExpire = disableExpire
}

func (c *CacheFile) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize:
		// podkop-engine: at the configured path or at the runtime one (runtime_file.go)
		err := c.startWhereItIs()
		if err != nil {
			// podkop-engine: the box starts without the file (start_error.go)
			c.startFailed(err)
		}
		scope.Add(func() error {
			// podkop-engine: a cache that closes does not move any more (runtime_file.go)
			c.dbAccess.Lock()
			c.moveDone = true
			db := c.DB
			c.dbAccess.Unlock()
			if db == nil {
				return nil
			}
			return db.Close()
		})
	case adapter.StartStateStart:
		c.startCacheCleanup()
	}
	return nil
}

func (c *CacheFile) startCacheCleanup() {
	if c.storeDNS {
		c.clearRDRC()
		c.cleanupDNSCache()
		interval := c.optimisticTimeout / 2
		if interval <= 0 {
			interval = time.Hour
		}
		go c.loopCacheCleanup(interval, c.cleanupDNSCache)
	} else if c.storeRDRC {
		c.cleanupRDRC()
		interval := c.rdrcTimeout / 2
		if interval <= 0 {
			interval = time.Hour
		}
		go c.loopCacheCleanup(interval, c.cleanupRDRC)
	}
}

func (c *CacheFile) start() error {
	const fileMode = 0o666
	cacheFile, err := filemanager.OpenFile(c.ctx, c.path, os.O_RDWR|os.O_CREATE, fileMode)
	if err != nil {
		return err
	}
	cacheFile.Close()
	options := bbolt.Options{Timeout: time.Second}
	var db *bbolt.DB
	for range 10 {
		db, err = bbolt.Open(c.path, fileMode, &options)
		if err == nil {
			err = checkDatabase(db)
			if err == nil {
				break
			}
			db.Close()
		} else if errors.Is(err, bboltErrors.ErrTimeout) {
			continue
		} else if !E.IsMulti(err, bboltErrors.ErrInvalid, bboltErrors.ErrChecksum, bboltErrors.ErrVersionMismatch) && !databaseTooCut(err) {
			time.Sleep(100 * time.Millisecond)
			continue
		}
		c.logger.Error("database corrupted: ", err, ": resetting")
		rmErr := filemanager.Remove(c.ctx, c.path)
		if rmErr != nil {
			return E.Errors(err, E.Cause(rmErr, "reset database"))
		}
	}
	if err != nil {
		return err
	}
	err = filemanager.Chown(c.ctx, c.path)
	if err != nil {
		db.Close()
		return E.Cause(err, "platform chown")
	}
	// podkop-engine: the buckets are looked at first, and the transaction that deletes is
	// made only when one is unknown: a write transaction writes its pages to the file
	// whether or not it changed anything, at every start (start_error.go)
	if hasUnknownBuckets(db) {
		err = db.Batch(func(tx *bbolt.Tx) error {
			return tx.ForEach(func(name []byte, b *bbolt.Bucket) error {
				if name[0] == 0 {
					return b.ForEachBucket(func(k []byte) error {
						bucketName := string(k)
						if !common.Contains(bucketNameList, bucketName) {
							_ = b.DeleteBucket(name)
						}
						return nil
					})
				} else {
					bucketName := string(name)
					if !(common.Contains(bucketNameList, bucketName) || strings.HasPrefix(bucketName, fakeipBucketPrefix)) {
						_ = tx.DeleteBucket(name)
					}
				}
				return nil
			})
		})
		if err != nil {
			db.Close()
			return err
		}
	}
	c.DB = db
	c.moveRuleSetsToFiles()
	// the move may have reset the database (a damaged page found on the way): the one it left
	db, err = c.compactSparse(c.DB)
	if err != nil {
		return err
	}
	c.DB = db
	c.pruneRuleSetFiles(db)
	return nil
}

func checkDatabase(db *bbolt.DB) error {
	return db.View(func(tx *bbolt.Tx) error {
		err := checkEntries(tx) // podkop-engine: before bbolt's own check (database_check.go)
		if err != nil {
			return err
		}
		var checkErr error
		for txErr := range tx.Check() {
			if checkErr == nil {
				checkErr = txErr
			}
		}
		return checkErr
	})
}

func (c *CacheFile) database() *bbolt.DB {
	c.dbAccess.RLock()
	defer c.dbAccess.RUnlock()
	return c.DB
}

func (c *CacheFile) view(fn func(tx *bbolt.Tx) error) (err error) {
	db := c.database()
	if db == nil {
		return bboltErrors.ErrDatabaseNotOpen
	}
	defer func() {
		r := recover()
		if r != nil {
			c.resetDB(db, r)
			err = E.New("database corrupted: ", r)
		}
	}()
	err = db.View(fn)
	// podkop-engine: a read of a database the cache moved away from reads the one it moved
	// to (runtime_file.go)
	if err != nil && c.moveAfter(db, nil) {
		return c.view(fn)
	}
	return err
}

func (c *CacheFile) batch(fn func(tx *bbolt.Tx) error) (err error) {
	db := c.database()
	if db == nil {
		return bboltErrors.ErrDatabaseNotOpen
	}
	defer func() {
		r := recover()
		if r != nil {
			c.resetDB(db, r)
			err = E.New("database corrupted: ", r)
		}
	}()
	err = db.Batch(fn)
	if panicErr, ok := errors.AsType[bbolt.PanickedError](err); ok {
		c.resetDB(db, panicErr.Reason)
		return E.New("database corrupted: ", panicErr.Reason)
	}
	// podkop-engine: a write the storage refused moves the cache, and is made again where it
	// moved, as is one made while it moved (runtime_file.go)
	if c.moveAfter(db, err) {
		return c.batch(fn)
	}
	return err
}

func (c *CacheFile) update(fn func(tx *bbolt.Tx) error) (err error) {
	db := c.database()
	if db == nil {
		return bboltErrors.ErrDatabaseNotOpen
	}
	defer func() {
		r := recover()
		if r != nil {
			c.resetDB(db, r)
			err = E.New("database corrupted: ", r)
		}
	}()
	err = db.Update(fn)
	// podkop-engine: as in batch (runtime_file.go)
	if c.moveAfter(db, err) {
		return c.update(fn)
	}
	return err
}

func (c *CacheFile) resetDB(failedDB *bbolt.DB, reason any) {
	c.dbAccess.Lock()
	defer c.dbAccess.Unlock()
	if c.DB != failedDB {
		return
	}
	c.logger.Error("database corrupted: ", reason, ": resetting")
	failedDB.Close()
	err := filemanager.Remove(c.ctx, c.path)
	if err != nil {
		c.logger.Error(E.Cause(err, "reset database"))
		c.DB = nil
		return
	}
	db, err := bbolt.Open(c.path, 0o666, &bbolt.Options{Timeout: time.Second})
	if err != nil {
		c.logger.Error(E.Cause(err, "reset database"))
		c.DB = nil
		return
	}
	_ = filemanager.Chown(c.ctx, c.path)
	c.DB = db
}

func (c *CacheFile) StoreFakeIP() bool {
	return c.storeFakeIP
}

func (c *CacheFile) LoadMode() string {
	var mode string
	c.view(func(t *bbolt.Tx) error {
		bucket := t.Bucket(bucketMode)
		if bucket == nil {
			return nil
		}
		var modeBytes []byte
		if len(c.cacheID) > 0 {
			modeBytes = bucket.Get(c.cacheID)
		} else {
			modeBytes = bucket.Get(cacheIDDefault)
		}
		mode = string(modeBytes)
		return nil
	})
	return mode
}

func (c *CacheFile) StoreMode(mode string) error {
	return c.batch(func(t *bbolt.Tx) error {
		bucket, err := t.CreateBucketIfNotExists(bucketMode)
		if err != nil {
			return err
		}
		if len(c.cacheID) > 0 {
			return bucket.Put(c.cacheID, []byte(mode))
		} else {
			return bucket.Put(cacheIDDefault, []byte(mode))
		}
	})
}

func (c *CacheFile) bucket(t *bbolt.Tx, key []byte) *bbolt.Bucket {
	if c.cacheID == nil {
		return t.Bucket(key)
	}
	bucket := t.Bucket(c.cacheID)
	if bucket == nil {
		return nil
	}
	return bucket.Bucket(key)
}

func (c *CacheFile) createBucket(t *bbolt.Tx, key []byte) (*bbolt.Bucket, error) {
	if c.cacheID == nil {
		return t.CreateBucketIfNotExists(key)
	}
	bucket, err := t.CreateBucketIfNotExists(c.cacheID)
	if bucket == nil {
		return nil, err
	}
	return bucket.CreateBucketIfNotExists(key)
}

func (c *CacheFile) LoadSelected(group string) string {
	var selected string
	c.view(func(t *bbolt.Tx) error {
		bucket := c.bucket(t, bucketSelected)
		if bucket == nil {
			return nil
		}
		selectedBytes := bucket.Get([]byte(group))
		if len(selectedBytes) > 0 {
			selected = string(selectedBytes)
		}
		return nil
	})
	return selected
}

func (c *CacheFile) StoreSelected(group, selected string) error {
	return c.batch(func(t *bbolt.Tx) error {
		bucket, err := c.createBucket(t, bucketSelected)
		if err != nil {
			return err
		}
		return bucket.Put([]byte(group), []byte(selected))
	})
}

func (c *CacheFile) LoadGroupExpand(group string) (isExpand bool, loaded bool) {
	c.view(func(t *bbolt.Tx) error {
		bucket := c.bucket(t, bucketExpand)
		if bucket == nil {
			return nil
		}
		expandBytes := bucket.Get([]byte(group))
		if len(expandBytes) == 1 {
			isExpand = expandBytes[0] == 1
			loaded = true
		}
		return nil
	})
	return
}

func (c *CacheFile) StoreGroupExpand(group string, isExpand bool) error {
	return c.batch(func(t *bbolt.Tx) error {
		bucket, err := c.createBucket(t, bucketExpand)
		if err != nil {
			return err
		}
		if isExpand {
			return bucket.Put([]byte(group), []byte{1})
		} else {
			return bucket.Put([]byte(group), []byte{0})
		}
	})
}

func (c *CacheFile) LoadRuleSet(tag string) *adapter.SavedBinary {
	if saved, found := c.loadRuleSetFile(tag); found {
		return saved
	}
	var savedSet adapter.SavedBinary
	err := c.view(func(t *bbolt.Tx) error {
		bucket := c.bucket(t, bucketRuleSet)
		if bucket == nil {
			return os.ErrNotExist
		}
		setBinary := bucket.Get([]byte(tag))
		if len(setBinary) == 0 {
			return os.ErrInvalid
		}
		return savedSet.UnmarshalBinary(setBinary)
	})
	if err != nil {
		return nil
	}
	return &savedSet
}

var _ adapter.RuleSetCheckCache = (*CacheFile)(nil)

// LoadRuleSetChecked is when the rule set was last found up to date, the zero time when
// that is not kept.
func (c *CacheFile) LoadRuleSetChecked(tag string) time.Time {
	var at time.Time
	_ = c.view(func(t *bbolt.Tx) error {
		bucket := c.bucket(t, bucketRuleSetChecked)
		if bucket == nil {
			return nil
		}
		if value := bucket.Get([]byte(tag)); len(value) == 8 {
			at = time.Unix(0, int64(binary.BigEndian.Uint64(value)))
		}
		return nil
	})
	return at
}

// StoreRuleSetChecked keeps when the rule set was found up to date: eight bytes, where a
// save of the rule set writes its whole content again.
func (c *CacheFile) StoreRuleSetChecked(tag string, at time.Time) error {
	return c.batch(func(t *bbolt.Tx) error {
		bucket, err := c.createBucket(t, bucketRuleSetChecked)
		if err != nil {
			return err
		}
		return bucket.Put([]byte(tag), binary.BigEndian.AppendUint64(nil, uint64(at.UnixNano())))
	})
}

// SaveRuleSet keeps the content of a rule set in a file of its own (rule_set_file.go).
// When the storage refuses the file, the cache moves and the save is made again there, as
// is one made while the cache moved (runtime_file.go).
func (c *CacheFile) SaveRuleSet(tag string, set *adapter.SavedBinary) error {
	db := c.database()
	err := c.saveRuleSetFile(tag, set)
	if c.moveAfter(db, err) {
		err = c.saveRuleSetFile(tag, set)
	}
	return err
}
