package rule

import (
	"bytes"
	"context"
	"io"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/domainset"
	"github.com/sagernet/sing-box/common/ruletext"
	"github.com/sagernet/sing-box/common/srs"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// loadCached takes the content of the cache file, when there is one, made from the URL of
// the set, and when it was last downloaded or found up to date.
func (s *RemoteRuleSet) loadCached() {
	if s.cacheFile == nil {
		return
	}
	savedSet := s.cacheFile.LoadRuleSet(s.tag)
	if savedSet != nil {
		if len(savedSet.URLHash) > 0 && !bytes.Equal(savedSet.URLHash, s.urlHash[:]) {
			s.logger.Info("cached rule-set was downloaded from another URL, will refetch")
		} else {
			err := s.loadBytes(savedSet.Content)
			if err != nil {
				s.logger.Warn(E.Cause(err, "restore cached rule-set, will refetch"))
			} else {
				s.lastUpdated = savedSet.LastUpdated
				s.lastEtag = savedSet.LastEtag
				// found up to date since the content was saved
				if checks, kept := s.cacheFile.(adapter.RuleSetCheckCache); kept {
					if checked := checks.LoadRuleSetChecked(s.tag); checked.After(s.lastUpdated) {
						s.lastUpdated = checked
					}
				}
			}
		}
	}
}

// startWithNothingLoaded starts a set that has neither a cached nor an initial content.
func (s *RemoteRuleSet) startWithNothingLoaded(ctx context.Context) {
	if remoteStartEmpty(s.ctx) {
		// nothing waits for the download: the inbounds start now, the updater fetches the
		// set right after the start and the callbacks tell who needs to know
		s.logger.Info("initial rule-set: ", s.tag, ", nothing cached: starting empty, downloading in the background")
		s.startEmpty()
		return
	}
	err := s.fetch(ctx, true)
	if err != nil {
		// Start with an empty rule-set instead of failing the whole start:
		// RuleSetUpdater keeps retrying until the first download succeeds.
		s.logger.Error("initial rule-set: ", s.tag, ", starting empty and retrying: ", logText(err))
		s.startEmpty()
	}
}

// startEmpty marks a set that starts without content; the updater fetches it at once
// and then retries with a backoff until the first download succeeds. contentUnknown stays set
// until a list is in the content (commitBytes).
func (s *RemoteRuleSet) startEmpty() {
	s.startedEmpty = true
	// The DNS router decides its rule mode from the metadata of the referenced sets
	// when it starts, right after this. Until the content is known, report it as
	// mixed (domains and IP CIDRs): that is the only answer every later content is
	// compatible with under the DNS router's update validator.
	s.contentUnknown.Store(true)
}

// loadBytes takes a new content and runs the callbacks.
func (s *RemoteRuleSet) loadBytes(content []byte) error {
	err := s.commitBytes(content)
	if err != nil {
		return err
	}
	s.notifyUpdated()
	return nil
}

// commitBytes takes a new content without telling anyone: a download tells the callbacks
// once the content is in the cache file too. A rule set closed meanwhile stops reading it:
// the box that replaces this one reads its own, and two reads of a big list at once are
// the most memory an apply takes.
func (s *RemoteRuleSet) commitBytes(content []byte) error {
	// one big list at a time (rule_set_heavy.go)
	release, err := parseTurn(s.ctx, int64(len(content)))
	if err != nil {
		return err
	}
	defer release()
	var ruleSet option.PlainRuleSetCompat
	switch s.options.Format {
	case C.RuleSetFormatSource:
		ruleSet, err = domainset.ReadSourceContext(s.ctx, content)
		if err != nil {
			return err
		}
	case C.RuleSetFormatBinary:
		ruleSet, err = srs.ReadSets(contextReader{s.ctx, bytes.NewReader(content)})
		if err != nil {
			return err
		}
	case C.RuleSetFormatText:
		var skipped ruletext.Skipped
		ruleSet, skipped, err = ruletext.ReadContext(s.ctx, content)
		if err != nil {
			return err
		}
		if skipped.Count > 0 {
			s.logger.Warn("rule-set ", s.tag, ": ", skipped.Count, " line(s) are neither a domain nor an IP CIDR and are left out, the first: ", logText(E.New(skipped.First)))
		}
	default:
		return E.New("unknown rule-set format: ", s.options.Format)
	}
	plainRuleSet, err := ruleSet.Upgrade()
	if err != nil {
		return err
	}
	rules := make([]adapter.HeadlessRule, len(plainRuleSet.Rules))
	for i, ruleOptions := range plainRuleSet.Rules {
		if s.ctx.Err() != nil {
			return s.ctx.Err()
		}
		rules[i], err = NewHeadlessRule(s.ctx, ruleOptions)
		if err != nil {
			return E.Cause(err, "parse rule_set.rules.[", i, "]")
		}
	}
	metadata := buildRuleSetMetadata(plainRuleSet.Rules)
	err = validateRuleSetMetadataUpdate(s.ctx, s.tag, metadata)
	if err != nil {
		return err
	}
	s.content.Store(&ruleSetContent{rules: rules, metadata: metadata})
	// after the content: Metadata must not report the empty content in between
	s.contentUnknown.Store(false)
	s.contentSize.Store(int64(len(content)))
	if s.ctx.Err() != nil {
		// closed while it parsed: Close may have dropped the content before this stored it
		s.content.Store(&ruleSetContent{})
		return s.ctx.Err()
	}
	return nil
}

// contextReader ends with the error of ctx once it is done: a rule set of the binary
// format closed while it is read stops at the next read.
type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.reader.Read(p)
}

// notifyUpdated runs the callbacks of a new content. A download calls it once the content
// is saved to the cache file as well: a callback may read the set from there.
func (s *RemoteRuleSet) notifyUpdated() {
	s.access.Lock()
	callbacks := s.callbacks.Array()
	s.access.Unlock()
	for _, callback := range callbacks {
		callback(s)
	}
}
