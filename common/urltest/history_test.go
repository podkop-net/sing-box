package urltest

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"

	"github.com/stretchr/testify/require"
)

// A failure takes the result away and is kept until a test passes; forgetting a tag is no failure
// and leaves nothing of it.
func TestHistoryStorageFailure(t *testing.T) {
	storage := NewHistoryStorage()
	at := time.Unix(100, 0)
	storage.StoreURLTestHistory("s", &adapter.URLTestHistory{Time: at, Delay: 10})
	_, loaded := storage.LoadURLTestFailure("s")
	require.False(t, loaded)

	storage.StoreURLTestFailure("s", at)
	require.Nil(t, storage.LoadURLTestHistory("s"))
	failed, loaded := storage.LoadURLTestFailure("s")
	require.True(t, loaded)
	require.True(t, at.Equal(failed))

	storage.StoreURLTestHistory("s", &adapter.URLTestHistory{Time: at, Delay: 10})
	_, loaded = storage.LoadURLTestFailure("s")
	require.False(t, loaded)

	storage.DeleteURLTestHistory("s")
	require.Nil(t, storage.LoadURLTestHistory("s"))
	_, loaded = storage.LoadURLTestFailure("s")
	require.False(t, loaded, "forgetting a tag recorded a failure")

	storage.StoreURLTestFailure("s", at)
	storage.StoreDownloadResult("s", DownloadResult{At: at, Received: 16 << 10, Stopped: true})
	storage.DeleteURLTestHistory("s")
	_, loaded = storage.LoadURLTestFailure("s")
	require.False(t, loaded, "the failure of what the tag was before")
	_, loaded = storage.LoadDownloadResult("s")
	require.False(t, loaded, "the download of what the tag was before")
}

// A passed URL test says nothing of a download; a failed one neither.
func TestHistoryStorageDownload(t *testing.T) {
	storage := NewHistoryStorage()
	_, loaded := storage.LoadDownloadResult("s")
	require.False(t, loaded)
	result := DownloadResult{At: time.Unix(100, 0), Received: 16 << 10, Stopped: true}
	storage.StoreDownloadResult("s", result)
	storage.StoreURLTestHistory("s", &adapter.URLTestHistory{Delay: 10})
	storage.StoreURLTestFailure("s", time.Unix(200, 0))
	found, loaded := storage.LoadDownloadResult("s")
	require.True(t, loaded)
	require.Equal(t, result, found)

	var none *HistoryStorage
	_, loaded = none.LoadURLTestFailure("s")
	require.False(t, loaded)
	_, loaded = none.LoadDownloadResult("s")
	require.False(t, loaded)
}

// The least of the medians of a tag counts within LeastWindow, once the median is of as many rounds
// as it is kept over; a failure, or forgetting the tag, takes the medians away.
func TestHistoryStorageLeast(t *testing.T) {
	storage := NewHistoryStorage()
	now := time.Unix(1000, 0)
	_, loaded := storage.LoadURLTestLeast("s", now)
	require.False(t, loaded)

	storage.StoreURLTestSample("s", 1, 1, 40, now.Add(-LeastWindow))
	storage.StoreURLTestSample("s", 2, 1, 260, now.Add(-time.Minute))
	least, loaded := storage.LoadURLTestLeast("s", now.Add(-time.Second))
	require.True(t, loaded)
	require.Equal(t, uint16(40), least)
	least, _ = storage.LoadURLTestLeast("s", now)
	require.Equal(t, uint16(260), least, "a median as old as the window")
	storage.StoreURLTestSample("s", 3, 1, 250, now)
	least, _ = storage.LoadURLTestLeast("s", now.Add(-time.Second))
	require.Equal(t, uint16(250), least, "a median the window has passed is dropped")

	storage.StoreURLTestFailure("s", now)
	_, loaded = storage.LoadURLTestLeast("s", now)
	require.False(t, loaded, "the medians of before a failure")

	// over three rounds: the first two medians are of one and two rounds, the delays to some
	// of the URLs only
	storage.StoreURLTestSample("s", 4, 3, 40, now)
	storage.StoreURLTestSample("s", 5, 3, 250, now)
	_, loaded = storage.LoadURLTestLeast("s", now)
	require.False(t, loaded)
	require.Equal(t, uint16(250), storage.StoreURLTestSample("s", 6, 3, 260, now))
	least, _ = storage.LoadURLTestLeast("s", now)
	require.Equal(t, uint16(250), least)

	storage.DeleteURLTestHistory("s")
	_, loaded = storage.LoadURLTestLeast("s", now)
	require.False(t, loaded, "the medians of what the tag was before")

	var none *HistoryStorage
	_, loaded = none.LoadURLTestLeast("s", now)
	require.False(t, loaded)
}
