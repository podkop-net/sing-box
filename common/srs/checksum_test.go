package srs

import (
	"bytes"
	"compress/zlib"
	"fmt"
	"io"
	"testing"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func checksumTestSet(t *testing.T, version uint8) ([]byte, []string) {
	t.Helper()
	var names []string
	for i := range 200 {
		names = append(names, fmt.Sprintf("name%d.example%d.org", i*7919%1000, i%9))
	}
	var file bytes.Buffer
	require.NoError(t, Write(&file, option.PlainRuleSet{Rules: []option.HeadlessRule{
		{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{DomainSuffix: names}},
		{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultHeadlessRule{IPCIDR: []string{"192.0.2.0/24", "2001:db8::/32"}, Port: []uint16{443}}},
	}}, version))
	return file.Bytes(), names
}

// A file with one changed bit is refused, or it gives every name of the sound file, but for the few
// the checksum (Adler-32, which is short) does not tell: 1 of these 4,368 with the compressor of
// Go 1.26. When the checksum was not looked at, 1,117 of them were taken with names missing.
func TestReadDamaged(t *testing.T) {
	t.Parallel()
	data, names := checksumTestSet(t, C.RuleSetVersionCurrent)
	var taken int
	for bit := 8 * (len(MagicBytes) + 1); bit < 8*len(data); bit++ {
		damaged := bytes.Clone(data)
		damaged[bit/8] ^= 1 << (bit % 8)
		ruleSet, err := Read(bytes.NewReader(damaged), false)
		if err != nil {
			continue
		}
		for _, name := range names {
			if len(ruleSet.Options.Rules) == 0 || ruleSet.Options.Rules[0].DefaultOptions.DomainMatcher == nil || !ruleSet.Options.Rules[0].DefaultOptions.DomainMatcher.Match(name) {
				taken++
				break
			}
		}
	}
	require.LessOrEqual(t, taken, 5, "of %d damaged files taken with names missing", 8*(len(data)-4))
	// cut inside the checksum
	_, err := Read(bytes.NewReader(data[:len(data)-1]), false)
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
}

// What was read before is still read: a file of any version, one with something behind its end,
// one with something behind its last rule.
func TestReadToTheEnd(t *testing.T) {
	t.Parallel()
	for version := uint8(C.RuleSetVersion1); version <= C.RuleSetVersionCurrent; version++ {
		data, _ := checksumTestSet(t, version)
		ruleSet, err := Read(bytes.NewReader(data), false)
		require.NoError(t, err)
		require.Equal(t, version, ruleSet.Version)
		require.Len(t, ruleSet.Options.Rules, 2)
		ruleSet, err = Read(bytes.NewReader(append(bytes.Clone(data), "\r\nbehind the end"...)), false)
		require.NoError(t, err)
		require.Len(t, ruleSet.Options.Rules, 2)
	}
	data, _ := checksumTestSet(t, C.RuleSetVersionCurrent)
	content, err := zlib.NewReader(bytes.NewReader(data[4:]))
	require.NoError(t, err)
	body, err := io.ReadAll(content)
	require.NoError(t, err)
	ruleSet, err := ReadSets(bytes.NewReader(craftRuleSet(append(body, make([]byte, 100000)...))))
	require.NoError(t, err)
	require.Len(t, ruleSet.Options.Rules, 2)
}
