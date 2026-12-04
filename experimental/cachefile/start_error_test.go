package cachefile

import (
	"crypto/sha256"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/bbolt"
	bboltErrors "github.com/sagernet/bbolt/errors"
	"github.com/sagernet/sing-box/adapter"

	"github.com/stretchr/testify/require"
)

// A cache file that cannot be opened (here: its path is a directory), where the temporary
// directory cannot hold one either (runtime_file.go), does not fail the start. The cache
// runs without the file: it reads nothing, its saves fail, and it tells why.
func TestStartWithoutTheFile(t *testing.T) {
	cacheFile, _ := openCache(t, t.TempDir(), newTestStorage(unusableTemp(t)))
	defer cacheFile.Close()
	require.Error(t, cacheFile.StartError())
	require.Nil(t, cacheFile.database())
	// the later stages of the start, and what the box does with a cache
	require.NoError(t, cacheFile.Start(adapter.StartStateStart, cacheFile.scope))
	require.Empty(t, cacheFile.LoadMode())
	require.ErrorIs(t, cacheFile.StoreMode("rule"), bboltErrors.ErrDatabaseNotOpen)
	require.Empty(t, cacheFile.LoadSelected("group"))
	require.ErrorIs(t, cacheFile.StoreSelected("group", "server"), bboltErrors.ErrDatabaseNotOpen)
	require.Nil(t, cacheFile.LoadRuleSet("list"))
	require.Error(t, cacheFile.SaveRuleSet("list", &adapter.SavedBinary{Content: []byte("example.com\n"), LastUpdated: time.Unix(100, 0)}))
	require.Nil(t, cacheFile.FakeIPMetadata())
	_, _, err := cacheFile.FakeIPLoadTable(func(netip.Addr, string) bool { return true })
	require.ErrorIs(t, err, bboltErrors.ErrDatabaseNotOpen)
}

// A file that opens tells no error.
func TestStartErrorOfAFileThatOpens(t *testing.T) {
	cacheFile := openTestCacheFile(t, filepath.Join(t.TempDir(), "cache.db"))
	defer cacheFile.Close()
	require.NoError(t, cacheFile.StartError())
	require.NotNil(t, cacheFile.database())
}

// A start with nothing to clean up writes nothing to the file; a bucket no version knows
// is still deleted.
func TestStartWritesNothing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	cacheFile := openTestCacheFile(t, path)
	require.NoError(t, cacheFile.StoreMode("rule"))
	require.NoError(t, cacheFile.Close())
	before, err := os.ReadFile(path)
	require.NoError(t, err)

	cacheFile = openTestCacheFile(t, path)
	require.Equal(t, "rule", cacheFile.LoadMode())
	require.NoError(t, cacheFile.Close())
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, sha256.Sum256(before), sha256.Sum256(after), "a start with nothing to do changed the file")

	cacheFile = openTestCacheFile(t, path)
	require.NoError(t, cacheFile.batch(func(tx *bbolt.Tx) error {
		_, err := tx.CreateBucket([]byte("of_another_version"))
		return err
	}))
	require.NoError(t, cacheFile.Close())
	cacheFile = openTestCacheFile(t, path)
	defer cacheFile.Close()
	require.NoError(t, cacheFile.view(func(tx *bbolt.Tx) error {
		require.Nil(t, tx.Bucket([]byte("of_another_version")))
		require.NotNil(t, tx.Bucket(bucketMode))
		return nil
	}))
}
