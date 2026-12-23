package rule

import (
	"bytes"
	"compress/zlib"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

// A kept copy of a binary list that was damaged is not used, and the list is asked for without
// the mark of the copy. It was used without some of its names for as long as the server said that
// the list had not changed.
func TestRemoteRuleSetDamagedCopy(t *testing.T) {
	var file bytes.Buffer
	require.NoError(t, srs.Write(&file, option.PlainRuleSet{Rules: []option.HeadlessRule{
		{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{Domain: []string{"example.com"}}},
	}}, C.RuleSetVersionCurrent))
	content := file.Bytes()

	// one letter of the name changed, behind it the checksum of the right name: a copy whose rules
	// can be read
	reader, err := zlib.NewReader(bytes.NewReader(content[4:]))
	require.NoError(t, err)
	body, err := io.ReadAll(reader)
	require.NoError(t, err)
	store := func(body []byte) []byte {
		stored := bytes.NewBuffer(bytes.Clone(content[:4]))
		writer := zlib.NewWriter(stored)
		_, err = writer.Write(body)
		require.NoError(t, err)
		require.NoError(t, writer.Close())
		return stored.Bytes()
	}
	sound, changed := store(body), store(bytes.Replace(body, []byte{'x'}, []byte{'y'}, 1))
	_, err = srs.Read(bytes.NewReader(changed), false)
	require.NoError(t, err)
	damaged := append(changed[:len(changed)-4], sound[len(sound)-4:]...)

	var marks []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		marks = append(marks, r.Header.Get("If-None-Match"))
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Etag", `"v1"`)
		w.Write(content)
	}))
	defer server.Close()
	cache := &savingCache{saved: map[string]*adapter.SavedBinary{"test": {Content: damaged, LastUpdated: time.Now(), LastEtag: `"v1"`}}}
	set := newTestRuleSet(server.URL)
	set.options.Format = C.RuleSetFormatBinary
	set.cacheFile = cache
	set.loadCached()
	require.True(t, set.lastUpdated.IsZero(), "the damaged copy is used")
	require.NoError(t, set.fetch(context.Background(), false))
	require.Equal(t, []string{""}, marks)
	require.True(t, set.Match(&adapter.InboundContext{Domain: "example.com"}))
	require.Equal(t, content, cache.saved["test"].Content)
}
