package dns

import (
	"context"
	"io"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"

	mDNS "github.com/miekg/dns"
)

func TestQuestionLine(t *testing.T) {
	question := mDNS.Question{Name: "example.org.", Qtype: mDNS.TypeA, Qclass: mDNS.ClassINET}
	if got, want := F.ToString("exchange ", QuestionLine{question}), "exchange "+FormatQuestion(question.String()); got != want {
		t.Fatalf("line %q, want %q", got, want)
	}
	// at warn the debug line is dropped before its arguments are formatted: the question costs
	// nothing, where the eager form formats it every time
	factory, err := log.New(log.Options{Context: context.Background(), Options: option.LogOptions{Level: "warn"}, DefaultWriter: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	dnsLogger := factory.NewLogger("dns")
	ctx := context.Background()
	lazy := testing.AllocsPerRun(200, func() {
		dnsLogger.DebugContext(ctx, "exchange ", QuestionLine{question})
	})
	eager := testing.AllocsPerRun(200, func() {
		dnsLogger.DebugContext(ctx, "exchange ", FormatQuestion(question.String()))
	})
	if lazy >= eager {
		t.Fatalf("allocations a dropped line: lazy %v, eager %v", lazy, eager)
	}
	t.Logf("allocations a dropped debug line: lazy %v, eager %v", lazy, eager)
}

func testAnswer(t testing.TB) *mDNS.Msg {
	response := new(mDNS.Msg)
	response.SetQuestion("example.org.", mDNS.TypeA)
	for _, text := range []string{
		"example.org. 300 IN CNAME edge.example.net.",
		"edge.example.net. 60 IN A 192.0.2.1",
		"edge.example.net. 60 IN A 192.0.2.2",
		"edge.example.net. 60 IN AAAA 2001:db8::1",
		"example.org. 300 IN HTTPS 1 . alpn=\"h3,h2\" ipv4hint=192.0.2.1",
	} {
		record, err := mDNS.NewRR(text)
		if err != nil {
			t.Fatal(err)
		}
		response.Answer = append(response.Answer, record)
	}
	return response
}

// The record lines keep their text (the type, a space, the record as FormatQuestion shows it), and
// at warn, podkop's level, an answer's lines cost no formatting.
func TestRecordLine(t *testing.T) {
	response := testAnswer(t)
	for _, record := range response.Answer {
		want := "cached " + mDNS.Type(record.Header().Rrtype).String() + " " + FormatQuestion(record.String())
		if got := F.ToString("cached ", RecordLine{record}); got != want {
			t.Fatalf("line %q, want %q", got, want)
		}
	}
	dnsLogger := warnLogger(t)
	ctx := context.Background()
	lazy := testing.AllocsPerRun(200, func() {
		logCachedResponse(dnsLogger, ctx, response, 60)
	})
	eager := testing.AllocsPerRun(200, func() {
		logCachedResponseEager(dnsLogger, ctx, response, 60)
	})
	if lazy*4 > eager {
		t.Fatalf("allocations of a cached answer's dropped lines: lazy %v, eager %v", lazy, eager)
	}
	t.Logf("allocations of a cached answer's dropped lines (5 records): lazy %v, eager %v", lazy, eager)
}

// warnLogger: a logger at podkop's level.
func warnLogger(t testing.TB) logger.ContextLogger {
	factory, err := log.New(log.Options{Context: context.Background(), Options: option.LogOptions{Level: "warn"}, DefaultWriter: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	return factory.NewLogger("dns")
}

// logCachedResponseEager is logCachedResponse as it was: the text of every record built before the
// logger sees the level.
func logCachedResponseEager(l logger.ContextLogger, ctx context.Context, response *mDNS.Msg, ttl int) {
	domain := FqdnToDomain(response.Question[0].Name)
	l.DebugContext(ctx, "cached ", domain, " ", mDNS.RcodeToString[response.Rcode], " ", ttl)
	for _, recordList := range [][]mDNS.RR{response.Answer, response.Ns, response.Extra} {
		for _, record := range recordList {
			l.InfoContext(ctx, "cached ", mDNS.Type(record.Header().Rrtype).String(), " ", FormatQuestion(record.String()))
		}
	}
}

// BenchmarkCachedAnswerLog: the log lines of one cached answer of five records at warn, as they
// were (eager) and as they are (lazy).
func BenchmarkCachedAnswerLog(b *testing.B) {
	response := testAnswer(b)
	dnsLogger := warnLogger(b)
	ctx := context.Background()
	b.Run("eager", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			logCachedResponseEager(dnsLogger, ctx, response, 60)
		}
	})
	b.Run("lazy", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			logCachedResponse(dnsLogger, ctx, response, 60)
		}
	})
}
