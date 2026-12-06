package urltest

import (
	"slices"
	"time"
)

// historyDetail is what a HistoryStorage keeps of a tag beyond its last delay, under the lock of
// the storage: when its last URL test failed, while it has passed none since, and what its last
// download test found (for a block detector); the delays the URL tests of the last rounds
// measured (its delay is their median, over keeps[tag] rounds), and those medians over the last
// LeastWindow, with when they were measured; whether its last URL test with a
// URL answered, per URL (a server may not reach one operator for good, as its hoster blocks it,
// and a URL that answered through it last time is the one to try once more after the URL of a
// round did not); its loss probes; what its last UDP test found.
type historyDetail struct {
	failures  map[string]time.Time
	downloads map[string]DownloadResult
	udp       map[string]UDPResult
	samples   map[string][]Sample
	keeps     map[string]int
	medians   map[string][]storedDelay
	links     map[string]map[string]bool
	losses    map[string]*lossState
}

// storedDelay is a median StoreURLTestSample kept, and the time of the test it was stored at.
type storedDelay struct {
	at    time.Time
	delay uint16
}

func newHistoryDetail() historyDetail {
	return historyDetail{
		failures:  make(map[string]time.Time),
		downloads: make(map[string]DownloadResult),
		udp:       make(map[string]UDPResult),
		samples:   make(map[string][]Sample),
		keeps:     make(map[string]int),
		medians:   make(map[string][]storedDelay),
		links:     make(map[string]map[string]bool),
		losses:    make(map[string]*lossState),
	}
}

// forget drops all that was found of a tag (DeleteURLTestHistory): it may be another outbound's
// by now. A failed test is StoreURLTestFailure.
func (d *historyDetail) forget(tag string) {
	delete(d.failures, tag)
	delete(d.downloads, tag)
	delete(d.udp, tag)
	delete(d.samples, tag)
	delete(d.keeps, tag)
	delete(d.medians, tag)
	delete(d.links, tag)
	delete(d.losses, tag)
}

// passed notes a URL test of a tag that passed (StoreURLTestHistory).
func (d *historyDetail) passed(tag string) {
	delete(d.failures, tag)
}

// Sample is the delay a URL test measured in a round (podkop-engine).
type Sample struct {
	Round int64
	Delay uint16
}

// DownloadResult is what a download test that could run found (podkop-engine).
type DownloadResult struct {
	At       time.Time
	Received int64
	// the body stopped on the way, after Received bytes
	Stopped bool
	// how long the test took, and how long the body took from the request (0: not
	// measured, or the download did not get past DownloadTestHead)
	Elapsed time.Duration
	Tail    time.Duration
}

// Rate is the bytes after the first DownloadTestHead over the time the body took from the
// request, in bytes a second; 0 when it was not measured. It is the speed of those bytes
// when the head came at once, as it does under a throttle (see DownloadTestHead).
func (r DownloadResult) Rate() float64 {
	if r.Tail <= 0 || r.Received <= DownloadTestHead {
		return 0
	}
	return float64(r.Received-DownloadTestHead) / r.Tail.Seconds()
}

// Slow tells a download that came whole and throttled: its tail at DownloadSlowRate or less.
func (r DownloadResult) Slow() bool {
	rate := r.Rate()
	return !r.Stopped && rate > 0 && rate <= DownloadSlowRate
}

// StoreURLTestLinkResult keeps whether a URL test of a tag with link answered (podkop-engine).
// A failure of the tag as a whole (StoreURLTestFailure) leaves these alone: which URLs answer
// through a server is still known when it comes back.
func (s *HistoryStorage) StoreURLTestLinkResult(tag string, link string, answered bool) {
	s.access.Lock()
	defer s.access.Unlock()
	results := s.detail.links[tag]
	if results == nil {
		results = make(map[string]bool)
		s.detail.links[tag] = results
	}
	results[link] = answered
}

// URLTestLinkAnswered tells whether the last URL test of a tag with link answered, and whether
// one is known at all (podkop-engine).
func (s *HistoryStorage) URLTestLinkAnswered(tag string, link string) (answered bool, known bool) {
	if s == nil {
		return false, false
	}
	s.access.RLock()
	defer s.access.RUnlock()
	answered, known = s.detail.links[tag][link]
	return
}

// StoreURLTestFailure takes the result of a tag whose URL test failed away, as
// DeleteURLTestHistory does, and keeps the time of the failure (podkop-engine).
func (s *HistoryStorage) StoreURLTestFailure(tag string, at time.Time) {
	s.access.Lock()
	delete(s.delayHistory, tag)
	// what it measured before it went down says nothing of it when it comes back, nor does
	// what was found of its UDP
	delete(s.detail.samples, tag)
	delete(s.detail.keeps, tag)
	delete(s.detail.medians, tag)
	delete(s.detail.udp, tag)
	s.detail.failures[tag] = at
	s.notifyUpdated()
	s.access.Unlock()
}

// StoreURLTestSample keeps the delay a URL test of a tag measured in a round and returns the
// median of the delays of the last keep rounds, this one among them (podkop-engine). The rounds
// of a group test its members with its URLs in turn, one a round: the median over as many
// rounds as there are URLs is the delay to every operator of them, which the delay to one of
// them is not (a server's way to one operator may be hundreds of milliseconds longer than to
// another), and one stray test does not move it. A round whose URL did not answer through
// the member has no sample: it is left out, not counted as slow. A later sample of the same
// round replaces the earlier one. The median of an even number is the mean of the two
// middle ones. The median is kept with at, the time of the test, for LoadURLTestLeast, once it
// is of keep rounds: before, at a start, after a failure or a pause of the rounds, it is the
// delay to some of the URLs only.
func (s *HistoryStorage) StoreURLTestSample(tag string, round int64, keep int, delay uint16, at time.Time) uint16 {
	if keep < 1 {
		keep = 1
	}
	s.access.Lock()
	defer s.access.Unlock()
	kept := make([]Sample, 0, keep)
	for _, sample := range s.detail.samples[tag] {
		// a round ahead of this one is of another schedule (a group that was replaced)
		if sample.Round > round-int64(keep) && sample.Round < round {
			kept = append(kept, sample)
		}
	}
	kept = append(kept, Sample{Round: round, Delay: delay})
	s.detail.samples[tag] = kept
	s.detail.keeps[tag] = keep
	result := median(kept)
	medians := slices.DeleteFunc(s.detail.medians[tag], func(stored storedDelay) bool {
		return at.Sub(stored.at) >= LeastWindow
	})
	if len(kept) >= keep {
		medians = append(medians, storedDelay{at: at, delay: result})
	}
	s.detail.medians[tag] = medians
	return result
}

// LeastWindow is how long a median StoreURLTestSample kept counts for LoadURLTestLeast
// (podkop-engine): 5 minutes, as long as Linux keeps the least RTT of a TCP connection
// (net.ipv4.tcp_min_rtt_wlen, 300 s) and Tailscale the best latency of a DERP region. It holds
// at test intervals of a minute or less: at 3 minutes it keeps one loaded round of two, at 5
// minutes none.
const LeastWindow = 5 * time.Minute

// LoadURLTestLeast returns the least of the medians StoreURLTestSample kept of a tag within
// LeastWindow before now, and whether there is one (podkop-engine). A failed URL test of the tag
// (StoreURLTestFailure) takes them away with its result.
func (s *HistoryStorage) LoadURLTestLeast(tag string, now time.Time) (least uint16, loaded bool) {
	if s == nil {
		return
	}
	s.access.RLock()
	defer s.access.RUnlock()
	for _, stored := range s.detail.medians[tag] {
		if now.Sub(stored.at) < LeastWindow && (!loaded || stored.delay < least) {
			least, loaded = stored.delay, true
		}
	}
	return
}

// URLTestSmoothed tells whether the delay of a tag is the median of several rounds
// (StoreURLTestSample): one test outside the rounds must not replace it (podkop-engine).
func (s *HistoryStorage) URLTestSmoothed(tag string) bool {
	if s == nil {
		return false
	}
	s.access.RLock()
	defer s.access.RUnlock()
	return s.detail.keeps[tag] > 1 && len(s.detail.samples[tag]) > 0
}

// LoadURLTestSamples returns the delays StoreURLTestSample keeps of a tag (podkop-engine).
func (s *HistoryStorage) LoadURLTestSamples(tag string) []Sample {
	if s == nil {
		return nil
	}
	s.access.RLock()
	defer s.access.RUnlock()
	return slices.Clone(s.detail.samples[tag])
}

func median(samples []Sample) uint16 {
	delays := make([]int, len(samples))
	for i, sample := range samples {
		delays[i] = int(sample.Delay)
	}
	slices.Sort(delays)
	middle := len(delays) / 2
	if len(delays)%2 == 1 {
		return uint16(delays[middle])
	}
	return uint16((delays[middle-1] + delays[middle] + 1) / 2)
}

// LoadURLTestFailure returns when the last URL test of a tag failed, if it has passed none since
// (podkop-engine).
func (s *HistoryStorage) LoadURLTestFailure(tag string) (at time.Time, loaded bool) {
	if s == nil {
		return
	}
	s.access.RLock()
	defer s.access.RUnlock()
	at, loaded = s.detail.failures[tag]
	return
}

// UDPResult is what the last UDP test of a tag found (podkop-engine): whether packets sent
// through it came back.
type UDPResult struct {
	At     time.Time
	Passed bool
}

// StoreUDPResult keeps what a UDP test of a tag found (podkop-engine).
func (s *HistoryStorage) StoreUDPResult(tag string, result UDPResult) {
	s.access.Lock()
	s.detail.udp[tag] = result
	s.notifyUpdated()
	s.access.Unlock()
}

// LoadUDPResult returns what the last UDP test of a tag found, when one was made since its
// URL test last failed (podkop-engine).
func (s *HistoryStorage) LoadUDPResult(tag string) (result UDPResult, loaded bool) {
	if s == nil {
		return
	}
	s.access.RLock()
	defer s.access.RUnlock()
	result, loaded = s.detail.udp[tag]
	return
}

// StoreDownloadResult keeps what a download test of a tag found (podkop-engine).
func (s *HistoryStorage) StoreDownloadResult(tag string, result DownloadResult) {
	s.access.Lock()
	s.detail.downloads[tag] = result
	s.access.Unlock()
}

// LoadDownloadResult returns what the last download test of a tag that could run found
// (podkop-engine).
func (s *HistoryStorage) LoadDownloadResult(tag string) (result DownloadResult, loaded bool) {
	if s == nil {
		return
	}
	s.access.RLock()
	defer s.access.RUnlock()
	result, loaded = s.detail.downloads[tag]
	return
}
