package cachefile

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/sagernet/bbolt"

	"github.com/stretchr/testify/require"
)

// pageEntry is where an entry of a page of a database lies in its file: the header of the
// entry, its key and its value.
type pageEntry struct {
	header, key, value int
}

// pageEntries lists the entries of the page at an offset of the file (a leaf).
func pageEntries(t *testing.T, data []byte, page int) []pageEntry {
	t.Helper()
	require.EqualValues(t, pageTypeLeaf, binary.NativeEndian.Uint16(data[page+8:]))
	var entries []pageEntry
	for i := range int(binary.NativeEndian.Uint16(data[page+10:])) {
		header := page + pageHeaderSize + i*pageEntrySize
		key := header + int(binary.NativeEndian.Uint32(data[header+4:]))
		entries = append(entries, pageEntry{header, key, key + int(binary.NativeEndian.Uint32(data[header+8:]))})
	}
	return entries
}

// rootEntry finds a bucket in the root page of a database file.
func rootEntry(t *testing.T, path string, data []byte, name []byte) pageEntry {
	t.Helper()
	db, err := bbolt.Open(path, 0o666, nil)
	require.NoError(t, err)
	defer db.Close()
	var root int
	require.NoError(t, db.View(func(tx *bbolt.Tx) error {
		root = int(tx.Cursor().Bucket().RootPage()) * db.Info().PageSize
		return nil
	}))
	for _, entry := range pageEntries(t, data, root) {
		if bytes.Equal(data[entry.key:entry.value], name) {
			return entry
		}
	}
	require.Fail(t, "no such bucket", string(name))
	return pageEntry{}
}

// bboltCheck is what the start asked of a database before checkEntries.
func bboltCheck(tx *bbolt.Tx) error {
	var err error
	for checkErr := range tx.Check() {
		if err == nil {
			err = checkErr
		}
	}
	return err
}

// The check at the start finds an entry bbolt's own check does not look at, and the start
// replaces the file. Before, the first reader of such a file ended the process with a fault,
// at every start, or took memory without end.
func TestDamagedEntryAtTheStart(t *testing.T) {
	t.Parallel()
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("the damaged bytes are those of a little endian file")
	}
	path := filepath.Join(t.TempDir(), "cache.db")
	cacheFile := openTestCacheFile(t, path)
	fill(t, cacheFile)
	names := make(map[netip.Addr]string)
	address := netip.MustParseAddr("198.18.0.10")
	for i := range 700 {
		names[address] = fmt.Sprint("name", i, ".example")
		address = address.Next()
	}
	require.NoError(t, cacheFile.FakeIPSaveChanges(names, nil, testPosition, true))
	require.NoError(t, cacheFile.Close())
	sound, err := os.ReadFile(path)
	require.NoError(t, err)

	selected := rootEntry(t, path, sound, bucketSelected) // small: kept inside the page of the root
	require.Zero(t, binary.NativeEndian.Uint64(sound[selected.value:]))
	addresses := rootEntry(t, path, sound, bucketFakeIP) // has pages of its own
	branch := int(binary.NativeEndian.Uint64(sound[addresses.value:])) * os.Getpagesize()
	require.EqualValues(t, pageTypeBranch, binary.NativeEndian.Uint16(sound[branch+8:]))
	leaf := int(binary.NativeEndian.Uint64(sound[branch+pageHeaderSize+8:])) * os.Getpagesize()
	name := pageEntries(t, sound, leaf)[3]

	for _, damage := range []struct {
		name string
		at   int
		xor  byte
	}{
		{"a name longer than the file", name.header + 15, 0x40},
		{"a name that ends behind its page", name.header + 13, 0x40},
		{"a small bucket shorter than the header of a page", selected.header + 12, sound[selected.header+12] ^ 20},
		{"a bucket longer than its page", selected.header + 14, 0x01},
		{"a bucket of the root that is none", selected.header, entryTypeBucket},
		{"a small bucket without a page", selected.value + bucketHeaderSize + 8, pageTypeLeaf},
		{"a small bucket that is a branch", selected.value + bucketHeaderSize + 8, pageTypeLeaf | pageTypeBranch},
		{"more entries than a small bucket holds", selected.value + bucketHeaderSize + 11, 0x40},
		{"an entry of a small bucket outside it", selected.value + bucketHeaderSize + pageHeaderSize + 7, 0x10},
		{"a bucket in a small bucket", selected.value + bucketHeaderSize + pageHeaderSize, entryTypeBucket},
	} {
		t.Run(damage.name, func(t *testing.T) {
			t.Parallel()
			data := bytes.Clone(sound)
			data[damage.at] ^= damage.xor
			path := filepath.Join(t.TempDir(), "cache.db")
			require.NoError(t, os.WriteFile(path, data, 0o666))
			db, err := bbolt.Open(path, 0o666, nil)
			require.NoError(t, err)
			require.Error(t, checkDatabase(db))
			require.NoError(t, db.Close())

			cacheFile, log := openCache(t, path, newTestStorage(unusableTemp(t)))
			require.NoError(t, cacheFile.StartError())
			require.Equal(t, 1, log.count("database corrupted"), log.dump())
			table, _, _ := loadTable(t, cacheFile)
			require.Empty(t, table)
			fill(t, cacheFile)
			require.NoError(t, cacheFile.Close())
			cacheFile = openTestCacheFile(t, path)
			requireFilled(t, cacheFile, "v1\n")
			require.NoError(t, cacheFile.Close())
		})
	}
}

// A list of the free pages that says it takes a million pages is found before bbolt's own check
// notes them one by one: with a higher bit of that number the start took all of the memory.
func TestDamagedFreelistAtTheStart(t *testing.T) {
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("the damaged bytes are those of a little endian file")
	}
	path := filepath.Join(t.TempDir(), "cache.db")
	cacheFile := openTestCacheFile(t, path)
	fill(t, cacheFile)
	require.NoError(t, cacheFile.Close())
	sound, err := os.ReadFile(path)
	require.NoError(t, err)
	db, err := bbolt.Open(path, 0o666, nil)
	require.NoError(t, err)
	var freelist int
	require.NoError(t, db.View(func(tx *bbolt.Tx) error {
		for id := 2; ; id++ {
			page, pageErr := tx.Page(id)
			if pageErr != nil || page == nil {
				return pageErr
			}
			if page.Type == "freelist" {
				freelist = id * os.Getpagesize()
			}
		}
	}))
	require.NoError(t, db.Close())
	require.NotZero(t, freelist)
	data := bytes.Clone(sound)
	data[freelist+14] ^= 0x10
	require.NoError(t, os.WriteFile(path, data, 0o666))
	db, err = bbolt.Open(path, 0o666, nil)
	require.NoError(t, err)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err = checkDatabase(db)
	runtime.ReadMemStats(&after)
	require.Error(t, err)
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(8<<20))
	require.NoError(t, db.Close())

	cacheFile, log := openCache(t, path, newTestStorage(unusableTemp(t)))
	require.NoError(t, cacheFile.StartError())
	require.Equal(t, 1, log.count("database corrupted"), log.dump())
	fill(t, cacheFile)
	requireFilled(t, cacheFile, "v1\n")
	require.NoError(t, cacheFile.Close())
}

// The check at the start takes every file bbolt writes: buckets that are small, grow, shrink,
// hold buckets and go, values of several pages, pages of any size.
func TestSoundFilesPassTheCheck(t *testing.T) {
	t.Parallel()
	for _, pageSize := range []int{1024, 4096, 16384} {
		t.Run(fmt.Sprint(pageSize), func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "cache.db")
			random := rand.New(rand.NewSource(int64(pageSize)))
			open := func() *bbolt.DB {
				db, err := bbolt.Open(path, 0o666, &bbolt.Options{PageSize: pageSize, NoSync: true})
				require.NoError(t, err)
				require.NoError(t, checkDatabase(db))
				return db
			}
			db := open()
			for round := range 300 {
				require.NoError(t, db.Update(func(tx *bbolt.Tx) error {
					name := []byte{'a' + byte(random.Intn(12))}
					if random.Intn(20) == 0 && tx.Bucket(name) != nil {
						return tx.DeleteBucket(name)
					}
					bucket, err := tx.CreateBucketIfNotExists(name)
					if err == nil && random.Intn(3) == 0 {
						bucket, err = bucket.CreateBucketIfNotExists([]byte{0, byte(random.Intn(3))})
					}
					if err != nil {
						return err
					}
					for range 1 << random.Intn(10) {
						key := binary.BigEndian.AppendUint32(nil, uint32(random.Intn(2000)))
						if random.Intn(3) == 0 {
							err = bucket.Delete(key)
						} else if random.Intn(200) == 0 {
							err = bucket.Put(key, make([]byte, random.Intn(5*pageSize)))
						} else {
							err = bucket.Put(key, make([]byte, random.Intn(60)))
						}
						if err != nil {
							return err
						}
					}
					return nil
				}))
				require.NoError(t, checkDatabase(db), round)
				if round%50 == 49 {
					require.NoError(t, db.Close())
					db = open()
				}
			}
			require.NoError(t, db.Close())
		})
	}
}

// What is left of a new file whose first write found the filesystem full, less than two pages,
// is replaced. It was left as it is, and every start ran without a cache file.
func TestCutFileAtTheStart(t *testing.T) {
	t.Parallel()
	source := filepath.Join(t.TempDir(), "cache.db")
	require.NoError(t, openTestCacheFile(t, source).Close())
	data, err := os.ReadFile(source)
	require.NoError(t, err)
	pageSize := os.Getpagesize()
	for _, size := range []int{1, pageSize / 2, pageSize, 2*pageSize - 1, 2 * pageSize, 3 * pageSize} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "cache.db")
			require.NoError(t, os.WriteFile(path, data[:size], 0o666))
			cacheFile, log := openCache(t, path, newTestStorage(unusableTemp(t)))
			require.NoError(t, cacheFile.StartError())
			require.Equal(t, 1, log.count("database corrupted"), log.dump())
			fill(t, cacheFile)
			require.NoError(t, cacheFile.Close())
			cacheFile = openTestCacheFile(t, path)
			requireFilled(t, cacheFile, "v1\n")
			require.NoError(t, cacheFile.Close())
		})
	}
}

// What the check of the entries adds to bbolt's own at a start: a file of 50,000 FakeIP names.
func BenchmarkDatabaseCheck(b *testing.B) {
	path := filepath.Join(b.TempDir(), "cache.db")
	db, err := bbolt.Open(path, 0o666, &bbolt.Options{NoSync: true})
	require.NoError(b, err)
	defer db.Close()
	address := netip.MustParseAddr("198.18.0.2")
	for range 50 {
		require.NoError(b, db.Update(func(tx *bbolt.Tx) error {
			bucket, err := tx.CreateBucketIfNotExists(bucketFakeIP)
			for i := 0; i < 1000 && err == nil; i++ {
				err = bucket.Put(address.AsSlice(), []byte(fmt.Sprint("name-", address, ".cdn.example")))
				address = address.Next()
			}
			return err
		}))
	}
	check := func(check func(tx *bbolt.Tx) error) func(b *testing.B) {
		return func(b *testing.B) {
			for b.Loop() {
				require.NoError(b, db.View(check))
			}
		}
	}
	b.Run("bbolt", check(bboltCheck))
	b.Run("entries", check(checkEntries))
}
