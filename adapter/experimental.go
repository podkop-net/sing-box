package adapter

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/varbin"
)

type URLTestHistory struct {
	Time  time.Time `json:"time"`
	Delay uint16    `json:"delay"`
}

type V2RayServer interface {
	LifecycleService
	StatsService() ConnectionTracker
}

// CacheFileStartError is a cache file that tells why it could not be opened at the start
// where it is kept, at its path or in the temporary directory (CacheFileMoved)
// (podkop-engine): the box runs without it, and it keeps nothing. nil when it was opened.
type CacheFileStartError interface {
	StartError() error
}

// CacheFileUnopened tells whether the cache file of a box is there and could not be opened:
// who would read it or save to it then does without, and says nothing for each time.
func CacheFileUnopened(cacheFile CacheFile) bool {
	unopened, tells := cacheFile.(CacheFileStartError)
	return tells && unopened.StartError() != nil
}

// CacheFileMoved is a cache file that tells where it keeps what it saves when that is not
// its configured path (podkop-engine): the file in the temporary directory it moved to,
// because the configured file could not be opened at the start or refused a write during
// the run, or because it moved there before this box started (reason). It stays there for
// as long as that directory keeps the file. "" and nil while it is at the configured path.
type CacheFileMoved interface {
	Moved() (path string, reason error)
}

type CacheFile interface {
	LifecycleService

	CacheID() string

	StoreFakeIP() bool
	FakeIPStorage

	StoreRDRC() bool
	RDRCStore

	StoreDNS() bool
	DNSCacheStore

	SetDisableExpire(disableExpire bool)
	SetOptimisticTimeout(timeout time.Duration)

	LoadMode() string
	StoreMode(mode string) error
	LoadSelected(group string) string
	StoreSelected(group string, selected string) error
	LoadGroupExpand(group string) (isExpand bool, loaded bool)
	StoreGroupExpand(group string, expand bool) error
	LoadRuleSet(tag string) *SavedBinary
	SaveRuleSet(tag string, set *SavedBinary) error
	// what the uTLS fingerprint fallback chose for a server, and when (podkop-engine)
	LoadUTLSChoice(key string) (choice string, at time.Time, loaded bool)
	StoreUTLSChoice(key string, choice string, at time.Time) error
	// what the block detector read of a server (podkop-engine): a flags byte (DetectNoAnswer,
	// DetectRefused, DetectFailed) and the fingerprint in use, with the time it was recorded
	LoadDetectOutcome(key string) (flags byte, fingerprint string, at time.Time, loaded bool)
	StoreDetectOutcome(key string, flags byte, fingerprint string, at time.Time) error
}

// Flags of a block-detector outcome kept by the cache file (podkop-engine).
const (
	// DetectNoAnswer: TCP connects, and no ClientHello tried got an answer. Any completed
	// handshake clears it.
	DetectNoAnswer byte = 1 << 0
	// DetectRefused: the first candidate of the fingerprint fallback, where that is a ClientHello
	// without an X25519MLKEM768 key share (edge, ios, qq, safari, a random that has drawn Safari,
	// randomized), was answered as a stranger's and a later candidate completed the handshake: a
	// REALITY server since Xray-core v26.9.8. Informational (the server is new), not a block. It stays
	// until the first candidate completes a handshake. The other fingerprints begin with the key share,
	// which such a server takes.
	DetectRefused byte = 1 << 1
	// DetectFailed: the server answered, and the handshake did not complete. Any completed
	// handshake clears it.
	DetectFailed byte = 1 << 2
)

// RuleSetCheckCache is a cache file that keeps the time a remote rule set was last found
// up to date apart from its content (podkop-engine): an answer "not modified" writes the
// time alone, not the whole list again.
type RuleSetCheckCache interface {
	LoadRuleSetChecked(tag string) time.Time
	StoreRuleSetChecked(tag string, at time.Time) error
}

type SavedBinary struct {
	Content     []byte
	LastUpdated time.Time
	LastEtag    string
	URLHash     []byte
}

func (s *SavedBinary) MarshalBinary() ([]byte, error) {
	var buffer bytes.Buffer
	err := binary.Write(&buffer, binary.BigEndian, uint8(2))
	if err != nil {
		return nil, err
	}
	_, err = varbin.WriteUvarint(&buffer, uint64(len(s.Content)))
	if err != nil {
		return nil, err
	}
	_, err = buffer.Write(s.Content)
	if err != nil {
		return nil, err
	}
	err = binary.Write(&buffer, binary.BigEndian, s.LastUpdated.Unix())
	if err != nil {
		return nil, err
	}
	_, err = varbin.WriteUvarint(&buffer, uint64(len(s.LastEtag)))
	if err != nil {
		return nil, err
	}
	_, err = buffer.WriteString(s.LastEtag)
	if err != nil {
		return nil, err
	}
	_, err = varbin.WriteUvarint(&buffer, uint64(len(s.URLHash)))
	if err != nil {
		return nil, err
	}
	_, err = buffer.Write(s.URLHash)
	if err != nil {
		return nil, err
	}
	return buffer.Bytes(), nil
}

func (s *SavedBinary) UnmarshalBinary(data []byte) error {
	reader := bytes.NewReader(data)
	var version uint8
	err := binary.Read(reader, binary.BigEndian, &version)
	if err != nil {
		return err
	}
	contentLength, err := binary.ReadUvarint(reader)
	if err != nil {
		return err
	}
	if contentLength > uint64(reader.Len()) {
		return E.New("invalid content length: ", contentLength)
	}
	s.Content = make([]byte, contentLength)
	_, err = io.ReadFull(reader, s.Content)
	if err != nil {
		return err
	}
	var lastUpdated int64
	err = binary.Read(reader, binary.BigEndian, &lastUpdated)
	if err != nil {
		return err
	}
	s.LastUpdated = time.Unix(lastUpdated, 0)
	etagLength, err := binary.ReadUvarint(reader)
	if err != nil {
		return err
	}
	if etagLength > uint64(reader.Len()) {
		return E.New("invalid etag length: ", etagLength)
	}
	etagBytes := make([]byte, etagLength)
	_, err = io.ReadFull(reader, etagBytes)
	if err != nil {
		return err
	}
	s.LastEtag = string(etagBytes)
	if version < 2 {
		return nil
	}
	urlHashLength, err := binary.ReadUvarint(reader)
	if err != nil {
		return err
	}
	if urlHashLength > uint64(reader.Len()) {
		return E.New("invalid url hash length: ", urlHashLength)
	}
	s.URLHash = make([]byte, urlHashLength)
	_, err = io.ReadFull(reader, s.URLHash)
	if err != nil {
		return err
	}
	return nil
}

type OutboundGroup interface {
	Outbound
	All() []string
	Selected(network string) Outbound
	AttachConnection(closer io.Closer) (detach func())
}

type URLTestGroup interface {
	OutboundGroup
	URLTest(ctx context.Context) (map[string]uint16, error)
	PerformUpdateCheck()
}

// OutboundChooser is a group that chooses the outbound of each connection itself
// (podkop-engine): its choice for one connection may be another than Selected tells, the
// member of a balance the source of the connection falls on, or another member while the
// test of the selected one is pending. The router asks for the choice when it routes a
// connection, puts it in the chain it records, and dials through the group with the context
// it got back: the group then dials the outbound it chose, so that the records name the
// outbound the connection went through. nil when the group has no outbound for the network.
type OutboundChooser interface {
	ChooseOutbound(ctx context.Context, network string) (context.Context, Outbound)
}
