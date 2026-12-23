package rule

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
)

// updateOnce updates the rule-set and reports whether it loaded a new list.
func (s *RemoteRuleSet) updateOnce() bool {
	s.fetchLoaded = false
	err := s.fetch(s.ctx, false)
	if err != nil {
		if s.ctx.Err() != nil {
			// cut by the shutdown, not a failed update
			return false
		}
		s.fetchFailed(err)
		return false
	}
	if s.failures > 0 {
		s.logger.Info("fetch rule-set ", s.tag, ": succeeded after ", s.failures, " failed attempts")
		s.failures = 0
	}
	s.Cleanup()
	return s.fetchLoaded
}

// ruleSetFailureLogInterval is how often a rule-set that keeps failing to update logs its
// failures as an error.
const ruleSetFailureLogInterval = 10 * time.Minute

// fetchFailed logs a failed update: the first of a series as an error, then a count with
// the last error once every ruleSetFailureLogInterval, the others at debug. A list that
// never came at the start is retried every 30 s, which logged 2880 errors a day.
func (s *RemoteRuleSet) fetchFailed(err error) {
	s.failures++
	switch {
	case s.failures == 1:
		s.failureLogged = time.Now()
		s.logger.Error("fetch rule-set ", s.tag, ": ", logText(err))
	case time.Since(s.failureLogged) >= ruleSetFailureLogInterval:
		s.failureLogged = time.Now()
		s.logger.Error("fetch rule-set ", s.tag, ": ", s.failures, " failed attempts, the last: ", logText(err))
	default:
		s.logger.Debug("fetch rule-set ", s.tag, ": ", logText(err))
	}
}

// logText makes one line of the error of a fetch. It may carry what the server sent: the
// status line of the answer, the text of a rule that does not parse. That text is cut,
// and what is not printable in it is replaced.
func logText(err error) string {
	text := err.Error()
	if len(text) > 512 {
		text = strings.ToValidUTF8(text[:512], "") + "..."
	}
	return strings.Map(func(r rune) rune {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, text)
}

// A rule-set download must not hang the start (the inbounds listen only after every rule-set
// has started) nor the background updates, yet a large list on a slow router link is normal
// and must still load. So the start gets a short TOTAL deadline — on timeout it starts empty
// and the updater fills it in later — while every fetch, start or update, is bounded by a
// no-progress (stall) timer that fires only when the transfer delivers nothing for a while,
// never cutting off a slow but steady download. ruleSetMaxSize caps the bytes read into
// memory: a backstop against an endless stream, not a memory guarantee (parsing a list costs
// several times its wire size, so a genuinely large list is a separate memory concern).
var (
	ruleSetStartDeadline = 30 * time.Second
	ruleSetStallTimeout  = 30 * time.Second
	ruleSetMaxSize       = 50 << 20
)

// stallResetReader resets a watchdog on every read that carries data, so a transfer making
// steady progress is never cut off while one that goes silent is.
type stallResetReader struct {
	reader io.Reader
	reset  func()
	// progress, when given, is told the size of every read that carries data
	progress func(int)
}

func (r *stallResetReader) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	if n > 0 {
		r.reset()
		if r.progress != nil {
			r.progress(n)
		}
	}
	return n, err
}

// readRuleSetBody reads the body of a 200 response. What cannot be a rule-set is refused
// before it is held in memory: a declared length above the cap, and for the binary format a
// body that does not start with the magic bytes (an error or login page served with status
// 200). The slice is sized by the declared length, so a normal download is read without
// regrowing.
func (s *RemoteRuleSet) readRuleSetBody(response *http.Response, body io.Reader) ([]byte, error) {
	if response.ContentLength > int64(ruleSetMaxSize) {
		return nil, E.New("rule-set larger than ", ruleSetMaxSize>>20, " MB")
	}
	reader := bufio.NewReader(io.LimitReader(body, int64(ruleSetMaxSize)+1))
	if s.options.Format == C.RuleSetFormatBinary {
		head, err := reader.Peek(len(srs.MagicBytes))
		if err != nil && err != io.EOF {
			return nil, err
		}
		if !bytes.Equal(head, srs.MagicBytes[:]) {
			sample, _ := reader.Peek(ruleSetSampleSize)
			return nil, E.New("not a binary rule-set: ", describeRuleSetBody(response, response.ContentLength, sample))
		}
	}
	capacity := 512
	if response.ContentLength > 0 {
		// one byte more: the read that finds the end must not regrow the slice
		capacity = int(response.ContentLength) + 1
	}
	content := make([]byte, 0, capacity)
	for {
		if len(content) == cap(content) {
			content = append(content, 0)[:len(content)]
		}
		n, err := reader.Read(content[len(content):cap(content)])
		content = content[:len(content)+n]
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}
	if len(content) > ruleSetMaxSize {
		return nil, E.New("rule-set larger than ", ruleSetMaxSize>>20, " MB")
	}
	return content, nil
}

// ruleSetSampleSize is how much of a body that is not a rule-set an error shows.
const ruleSetSampleSize = 16

// describeRuleSetBody tells a page from a damaged file in the log: the size, the declared
// type and the first bytes. The header and the bytes come from the server, so they are
// quoted and cut.
func describeRuleSetBody(response *http.Response, size int64, sample []byte) string {
	var description strings.Builder
	if size >= 0 {
		description.WriteString(strconv.FormatInt(size, 10))
		description.WriteString(" bytes, ")
	}
	contentType := response.Header.Get("Content-Type")
	if len(contentType) > 64 {
		contentType = contentType[:64]
	}
	description.WriteString("Content-Type ")
	description.WriteString(strconv.Quote(contentType))
	if len(sample) > ruleSetSampleSize {
		sample = sample[:ruleSetSampleSize]
	}
	description.WriteString(", starts with ")
	description.WriteString(strconv.Quote(string(sample)))
	return description.String()
}

// fetch downloads the list through the downloader of the http client of the rule-set when it has
// outbounds (fetchWays); else through the client and, while that fails, through each of its
// fallback clients in turn. Each way has the whole stall timeout of its own; the start
// deadline bounds them all. The error is that of every way.
func (s *RemoteRuleSet) fetch(ctx context.Context, isStart bool) error {
	if isStart {
		var stop context.CancelFunc
		ctx, stop = context.WithTimeout(ctx, ruleSetStartDeadline)
		defer stop()
	}
	if s.downloader != nil {
		return s.fetchWays(ctx, isStart)
	}
	err := s.fetchThrough(ctx, s.httpClient, isStart)
	if err == nil || len(s.fallbacks) == 0 {
		return err
	}
	var final *adapter.HTTPDownloadFinal
	if errors.As(err, &final) {
		// the file is not there: the fallback clients would be told the same
		return err
	}
	errs := []error{err}
	for _, fallback := range s.fallbacks {
		if s.ctx.Err() != nil || ctx.Err() != nil {
			break
		}
		s.logger.Info("update rule-set ", s.tag, " through http_client[", fallback.tag, "]: ", logText(err))
		err = s.fetchThrough(ctx, fallback.client, isStart)
		if err == nil {
			return nil
		}
		err = E.Cause(err, "http_client[", fallback.tag, "]")
		errs = append(errs, err)
	}
	return E.Errors(errs...)
}

// fetchThrough downloads the list through client and takes it.
func (s *RemoteRuleSet) fetchThrough(ctx context.Context, client *http.Client, isStart bool) error {
	fetched, err := s.download(ctx, client, isStart, s.lastEtag, nil)
	if err != nil {
		return err
	}
	return s.apply(fetched)
}

// ruleSetFetched is what a download of the list brought: the answer that it is not modified,
// or the body of a 200.
type ruleSetFetched struct {
	notModified bool
	response    *http.Response
	content     []byte
}

// download downloads the list through client, bounded by the stall timeout, as new if it is not
// etag. progress, when given, is told the headers (0) and every part of the body.
func (s *RemoteRuleSet) download(ctx context.Context, client *http.Client, isStart bool, etag string, progress func(int)) (*ruleSetFetched, error) {
	s.logger.Debug("updating rule-set ", s.tag, " from URL: ", s.url)
	// a group that switches members closes the connections it does not know as routed
	// ones: a list half downloaded through it would wait for the next update_interval
	ctx = interrupt.ContextWithIsExternalConnection(ctx, true)
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// Fire the stall timer if the request produces nothing (no response headers, then no body
	// bytes) for the stall timeout; each read that carries data resets it below.
	var stalled atomic.Bool
	stall := time.AfterFunc(ruleSetStallTimeout, func() {
		stalled.Store(true)
		cancel()
	})
	defer stall.Stop()
	// name the bound that cut the fetch: the context errors alone read like a shutdown
	describe := func(err error) error {
		if stalled.Load() {
			return E.Cause(err, "no data for ", ruleSetStallTimeout)
		}
		if isStart && errors.Is(err, context.DeadlineExceeded) {
			return E.Cause(err, "start deadline of ", ruleSetStartDeadline, " reached")
		}
		return err
	}
	request, err := http.NewRequest("GET", s.url, nil)
	if err != nil {
		return nil, err
	}
	if etag != "" {
		request.Header.Set("If-None-Match", etag)
	}
	if !isStart {
		defer client.CloseIdleConnections()
	}
	response, err := client.Do(request.WithContext(ctx))
	if err != nil {
		if isStart {
			// the start fetches share pooled connections: one that stalled would carry the
			// next batch of rule-sets into the same wait
			client.Transport.(adapter.HTTPTransport).Reset()
		}
		return nil, describe(err)
	}
	defer response.Body.Close()
	stall.Reset(ruleSetStallTimeout)
	if progress != nil {
		progress(0)
	}
	switch response.StatusCode {
	case http.StatusOK:
	case http.StatusNotModified:
		return &ruleSetFetched{notModified: true, response: response}, nil
	case http.StatusNotFound, http.StatusGone:
		err = E.New("unexpected status: ", response.Status)
		if request.URL.Scheme == "https" {
			// the server itself says that the file is not there (over plain HTTP anything on
			// the way could have said it): no other way of the download brings another answer
			return nil, &adapter.HTTPDownloadFinal{Err: err}
		}
		return nil, err
	default:
		return nil, E.New("unexpected status: ", response.Status)
	}
	body := &stallResetReader{reader: response.Body, reset: func() { stall.Reset(ruleSetStallTimeout) }, progress: progress}
	content, err := s.readRuleSetBody(response, body)
	// the transfer is over: parsing a large list must not look like a stalled download
	stall.Stop()
	if err != nil {
		return nil, describe(err)
	}
	return &ruleSetFetched{response: response, content: content}, nil
}

// apply takes what a download brought.
func (s *RemoteRuleSet) apply(fetched *ruleSetFetched) error {
	if fetched.notModified {
		s.lastUpdated = time.Now()
		if checks, kept := s.cacheFile.(adapter.RuleSetCheckCache); kept {
			// the time alone: a save of the set writes the whole list again, at every
			// update_interval, to a cache file that may be on flash
			err := checks.StoreRuleSetChecked(s.tag, s.lastUpdated)
			if err != nil {
				s.logger.Error("save rule-set updated time: ", err)
				return nil
			}
		} else if s.cacheFile != nil {
			savedRuleSet := s.cacheFile.LoadRuleSet(s.tag)
			if savedRuleSet != nil {
				savedRuleSet.LastUpdated = s.lastUpdated
				savedRuleSet.URLHash = s.urlHash[:]
				err := s.cacheFile.SaveRuleSet(s.tag, savedRuleSet)
				if err != nil {
					s.logger.Error("save rule-set updated time: ", err)
					return nil
				}
			}
		}
		s.logger.Info("update rule-set ", s.tag, ": not modified")
		return nil
	}
	response, content := fetched.response, fetched.content
	// a rule-set closed while its list came in does not parse it: the parse of a big list
	// is the most an update costs, and a box that replaces this one fetches its own
	if s.ctx.Err() != nil {
		return s.ctx.Err()
	}
	err := s.commitBytes(content)
	if err != nil {
		return E.Cause(err, "read rule-set (", describeRuleSetBody(response, int64(len(content)), content), ")")
	}
	if s.ctx.Err() != nil {
		// closed during the parse: its cache file and the callbacks are closed too
		return s.ctx.Err()
	}
	s.fetchLoaded = true
	// an answer without an ETag has none: with that of the list before, a server that has the
	// list before again would call it not modified, and this content would stay
	s.lastEtag = response.Header.Get("Etag")
	s.lastUpdated = time.Now()
	if s.cacheFile != nil {
		err = s.cacheFile.SaveRuleSet(s.tag, &adapter.SavedBinary{
			LastUpdated: s.lastUpdated,
			Content:     content,
			LastEtag:    s.lastEtag,
			URLHash:     s.urlHash[:],
		})
		if err != nil {
			s.logger.Error("save rule-set cache: ", err)
		}
	}
	s.logger.Info("updated rule-set ", s.tag)
	s.notifyUpdated()
	return nil
}
