package cachefile

import (
	"bytes"
	"encoding/binary"
	"math"
	"os"
	"runtime/debug"
	"strings"
	"unsafe"

	"github.com/sagernet/bbolt"
	E "github.com/sagernet/sing/common/exceptions"
)

// What the check of a database at the start leaves out (podkop-engine).
//
// A start checks the database (checkDatabase) and replaces a damaged one. bbolt's own check
// (Tx.Check) follows the pages and compares the keys. It does not look at where a value lies
// and how long it is, nor into a small bucket, which bbolt keeps as a value inside a page of
// the bucket around it. A file damaged there passed the check, and the first reader read
// past the end of the mapped file, which is a fault that nothing recovers, or followed a page
// of zeros that leads to itself and took memory without end. The file stayed as it was, so
// every further start ended the same way.
//
// bbolt's check itself notes, one by one, the pages the list of the free pages says to take. A
// damaged count of them, of up to four thousand million, took all of the memory. So checkEntries
// is made first.
//
// It reads the headers of the pages and of their entries, and nothing of what they hold, straight
// from the mapped file. With 50,000 FakeIP names that takes less than a tenth of the time of
// bbolt's check; to read the entries through a cursor of bbolt takes longer than that check.
//
// It asks only for what bbolt never writes otherwise, so a sound file always passes:
//   - an entry lies inside its page and has a key
//   - the root holds buckets only
//   - a bucket has its header, and one kept inside a page is a single leaf without buckets
//   - the pages of the tree, and those of the list of the free pages, are in the file

// The format of a page as bbolt has it (internal/common), in the byte order of the machine:
// a header, then the entries, 16 bytes each. The value of a bucket is the page of its root
// (8 bytes, 0 when the page is in the value itself) and a sequence (8), then that page.
const (
	pageHeaderSize   = 16
	pageEntrySize    = 16
	bucketHeaderSize = 16
	metaFreelist     = pageHeaderSize + 32 // where the first two pages name the list of the free pages
	pageTypeBranch   = 0x01
	pageTypeLeaf     = 0x02
	entryTypeBucket  = 0x01
)

type pageHeader struct {
	id       uint64
	pageType uint16
	count    uint16 // of the entries
	beyond   uint32 // the pages it takes after the first
}

// the position of a key is counted from its entry; the value is behind the key
type leafEntry struct {
	entryType, position, keySize, valueSize uint32
}

type branchEntry struct {
	position, keySize uint32
	page              uint64
}

var errDamagedEntry = E.New("damaged entry")

// databaseTooCut tells whether err, of bbolt.Open, is that of a file of less than the two pages
// every database begins with: what is left when the first write of a new file found the
// filesystem full. bbolt has only a text for it.
func databaseTooCut(err error) bool {
	return strings.Contains(err.Error(), "file size too small")
}

func checkEntries(tx *bbolt.Tx) (err error) {
	size := tx.Size()
	if file, statErr := os.Stat(tx.DB().Path()); statErr == nil {
		// the file may be cut
		size = min(size, file.Size())
	}
	// the storage may fail to give a page of the mapped file
	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if r := recover(); r != nil {
			err = E.New("damaged entry: ", r)
		}
	}()
	info := tx.DB().Info()
	pages := size / int64(info.PageSize)
	checker := entryChecker{
		data:      unsafe.Slice(*(**byte)(unsafe.Pointer(&info.Data)), pages*int64(info.PageSize)),
		pageSize:  info.PageSize,
		pagesLeft: pages,
	}
	// the two first pages take turns, by the number of the transaction that wrote them
	freelist := binary.NativeEndian.Uint64(checker.data[(tx.ID()&1)*info.PageSize+metaFreelist:])
	if freelist != math.MaxUint64 { // the file has none
		_, err = checker.page(freelist)
		if err != nil {
			return err
		}
	}
	return checker.checkPage(uint64(tx.Cursor().Bucket().RootPage()), true)
}

type entryChecker struct {
	data      []byte
	pageSize  int
	pagesLeft int64 // a tree has no more pages than the file: more is a page that leads back
}

// page returns a page together with those it takes after its own.
func (c *entryChecker) page(id uint64) ([]byte, error) {
	c.pagesLeft--
	pages := uint64(len(c.data) / c.pageSize)
	if c.pagesLeft < 0 || id >= pages {
		return nil, errDamagedEntry
	}
	page := c.data[int(id)*c.pageSize:]
	beyond := uint64((*pageHeader)(unsafe.Pointer(&page[0])).beyond)
	if beyond >= pages-id {
		return nil, errDamagedEntry
	}
	return page[:int(beyond+1)*c.pageSize], nil
}

func (c *entryChecker) checkPage(id uint64, root bool) error {
	page, err := c.page(id)
	if err != nil {
		return err
	}
	return c.checkPageEntries(page, root, false)
}

func (c *entryChecker) checkPageEntries(page []byte, root bool, inline bool) error {
	header := (*pageHeader)(unsafe.Pointer(&page[0]))
	if header.pageType != pageTypeLeaf && (header.pageType != pageTypeBranch || inline) || len(page) < pageHeaderSize+int(header.count)*pageEntrySize {
		return errDamagedEntry
	}
	if header.count == 0 {
		return nil
	}
	page = page[pageHeaderSize:]
	left := uint64(len(page)) // from the entry to the end of its page
	if header.pageType == pageTypeBranch {
		for _, entry := range unsafe.Slice((*branchEntry)(unsafe.Pointer(&page[0])), header.count) {
			if uint64(entry.position)+uint64(entry.keySize) > left {
				return errDamagedEntry
			}
			err := c.checkPage(entry.page, root)
			if err != nil {
				return err
			}
			left -= pageEntrySize
		}
		return nil
	}
	for i, entry := range unsafe.Slice((*leafEntry)(unsafe.Pointer(&page[0])), header.count) {
		if entry.keySize == 0 || uint64(entry.position)+uint64(entry.keySize)+uint64(entry.valueSize) > left {
			return errDamagedEntry
		}
		left -= pageEntrySize
		if isBucket := entry.entryType&entryTypeBucket != 0; !isBucket && !root {
			continue
		} else if !isBucket || inline {
			return errDamagedEntry
		}
		value := page[i*pageEntrySize+int(entry.position)+int(entry.keySize):]
		err := c.checkBucket(value[:entry.valueSize])
		if err != nil {
			return err
		}
	}
	return nil
}

func (c *entryChecker) checkBucket(bucket []byte) error {
	if len(bucket) < bucketHeaderSize {
		return errDamagedEntry
	}
	rootPage := binary.NativeEndian.Uint64(bucket)
	if rootPage != 0 {
		return c.checkPage(rootPage, false)
	}
	// a value lies at any address, and not every processor reads a number there
	page := bytes.Clone(bucket[bucketHeaderSize:])
	if len(page) < pageHeaderSize {
		return errDamagedEntry
	}
	return c.checkPageEntries(page, false, true)
}
