package dns

import (
	"context"
	"sync"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	R "github.com/sagernet/sing-box/route/rule"
	E "github.com/sagernet/sing/common/exceptions"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// silentTestTimeout is the timeout of the client of these tests: a server that answers
// nothing fails a query after it.
const silentTestTimeout = 300 * time.Millisecond

func newSilentTest() (*Client, *fallbackTestTransport) {
	transport := &fallbackTestTransport{TransportAdapter: NewTransportAdapter("test", "remote", nil)}
	return &Client{ctx: context.Background(), timeout: silentTestTimeout}, transport
}

// silentTestHangs is a server that answers nothing: the query ends with its deadline.
func silentTestHangs(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
	<-ctx.Done()
	return nil, E.Cause(ctx.Err(), "read")
}

func silentTestExchange(client *Client, transport *fallbackTestTransport) (*mDNS.Msg, error, time.Duration) {
	ctx, cancel := context.WithTimeout(context.Background(), client.timeout)
	defer cancel()
	startAt := time.Now()
	response, err := client.exchangeToTransport(ctx, transport, freshTestQuery())
	return response, err, time.Since(startAt)
}

// Two queries to a server that answers nothing wait for their timeout, one after the
// other. The third fails at once and still reaches the server; when the server answers
// again, the query after its first answer is answered.
func TestSilentServerFailsAtOnce(t *testing.T) {
	t.Parallel()
	client, transport := newSilentTest()
	transport.serve(silentTestHangs)
	for i := 0; i < silentAfter; i++ {
		_, err, took := silentTestExchange(client, transport)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrServerSilent, "query %d", i)
		require.GreaterOrEqual(t, took, silentTestTimeout, "query %d", i)
	}
	asked := transport.asked()
	require.Equal(t, silentAfter, asked)
	_, err, took := silentTestExchange(client, transport)
	require.ErrorIs(t, err, ErrServerSilent)
	require.Less(t, took, silentTestTimeout/2)
	require.Eventually(t, func() bool { return transport.asked() == asked+1 }, time.Second, 5*time.Millisecond, "the query did not go out in the background")

	transport.serve(fallbackTestAnswers)
	// the probe on its way fails with its deadline; the next query is the probe that is answered
	_, err, _ = silentTestExchange(client, transport)
	require.ErrorIs(t, err, ErrServerSilent)
	require.Eventually(t, func() bool { return !client.silent.isSilent("remote") }, time.Second, 5*time.Millisecond, "an answer did not end the state")
	response, err, _ := silentTestExchange(client, transport)
	require.NoError(t, err)
	require.Len(t, response.Answer, 1)
	require.Eventually(t, func() bool {
		client.silent.access.Lock()
		defer client.silent.access.Unlock()
		return len(client.silent.servers) == 0
	}, 2*time.Second, 5*time.Millisecond, "the state of a server that answers is kept")
}

// Queries that fail together are one failure, however many they are: the server is not
// taken for silent after a single timeout.
func TestSilentServerCountsABatchOnce(t *testing.T) {
	t.Parallel()
	client, transport := newSilentTest()
	transport.serve(silentTestHangs)
	var group sync.WaitGroup
	for i := 0; i < 8; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			silentTestExchange(client, transport)
		}()
	}
	group.Wait()
	require.False(t, client.silent.isSilent("remote"))
	_, err, took := silentTestExchange(client, transport)
	require.NotErrorIs(t, err, ErrServerSilent)
	require.GreaterOrEqual(t, took, silentTestTimeout)
}

// What is not the server's silence is not counted: a response with an error code, a
// query its asker gave up, and a response between two failures starts the count over.
func TestSilentServerCountsNoAnswerOnly(t *testing.T) {
	t.Parallel()
	client, transport := newSilentTest()
	transport.serve(fallbackTestServfail)
	for i := 0; i < 2*silentAfter; i++ {
		response, err, _ := silentTestExchange(client, transport)
		require.NoError(t, err)
		require.Equal(t, mDNS.RcodeServerFailure, response.Rcode)
	}
	transport.serve(func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
		return nil, RcodeError(mDNS.RcodeRefused)
	})
	for i := 0; i < 2*silentAfter; i++ {
		response, err, _ := silentTestExchange(client, transport)
		require.NoError(t, err)
		require.Equal(t, mDNS.RcodeRefused, response.Rcode)
	}
	transport.serve(silentTestHangs)
	for i := 0; i < 2*silentAfter; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(20*time.Millisecond, cancel)
		_, err := client.exchangeToTransport(ctx, transport, freshTestQuery())
		require.ErrorIs(t, err, context.Canceled)
	}
	for i := 0; i < 2*silentAfter; i++ {
		transport.serve(silentTestHangs)
		_, err, _ := silentTestExchange(client, transport)
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrServerSilent, "round %d", i)
		transport.serve(fallbackTestAnswers)
		_, err, _ = silentTestExchange(client, transport)
		require.NoError(t, err)
	}
}

// No more than silentProbes queries are on their way to a silent server, and the path of
// the queries hijacked from clients fails at once as well.
func TestSilentServerBoundsItsProbes(t *testing.T) {
	t.Parallel()
	client, transport := newSilentTest()
	client.timeout = 2 * time.Second
	transport.serve(fallbackTestFails)
	for i := 0; i < silentAfter; i++ {
		_, err, _ := silentTestExchange(client, transport)
		require.ErrorIs(t, err, errFallbackTestServer)
		time.Sleep(time.Millisecond) // the next one starts after this one was counted
	}
	asked := transport.asked()
	transport.serve(silentTestHangs)
	errs := make(chan error, 3*silentProbes)
	for i := 0; i < 3*silentProbes; i++ {
		client.exchangeToTransportAsync(context.Background(), transport, freshTestQuery(), func(response *mDNS.Msg, err error) {
			errs <- err
		})
	}
	for i := 0; i < 3*silentProbes; i++ {
		select {
		case err := <-errs:
			require.ErrorIs(t, err, ErrServerSilent)
		case <-time.After(time.Second):
			t.Fatal("a query to a silent server waited")
		}
	}
	require.Eventually(t, func() bool { return transport.asked() == asked+silentProbes }, time.Second, 5*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	require.Equal(t, asked+silentProbes, transport.asked())
	// a network reset ends the state
	client.silent.reset()
	require.False(t, client.silent.isSilent("remote"))
}

// FakeIP refuses the questions it has no address for (TXT, SRV): that is an answer about
// the question, and FakeIP is never taken for a server that stopped answering. Before this
// was told apart, two such questions in a row made the next address question fail.
func TestSilentServerIsNoTransportThatAnswersItself(t *testing.T) {
	t.Parallel()
	client := &Client{ctx: context.Background(), timeout: silentTestTimeout}
	transport := &fallbackTestTransport{TransportAdapter: NewTransportAdapter(C.DNSTypeFakeIP, "fakeip", nil)}
	refuses := E.New("only IP queries are supported by fakeip")
	transport.serve(func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
		if message.Question[0].Qtype != mDNS.TypeA {
			return nil, refuses
		}
		return fallbackTestAnswers(ctx, message)
	})
	text := new(mDNS.Msg)
	text.SetQuestion("example.com.", mDNS.TypeTXT)
	for i := 0; i < 3*silentAfter; i++ {
		_, err := client.exchangeToTransport(context.Background(), transport, text)
		require.ErrorIs(t, err, refuses)
		time.Sleep(time.Millisecond)
	}
	require.False(t, client.silent.isSilent("fakeip"))
	response, err, _ := silentTestExchange(client, transport)
	require.NoError(t, err)
	require.Len(t, response.Answer, 1)
	errs := make(chan error, 1)
	client.exchangeToTransportAsync(context.Background(), transport, text, func(response *mDNS.Msg, err error) { errs <- err })
	require.ErrorIs(t, <-errs, refuses)
}

// The asker of a failed exchange is sent SERVFAIL; nothing for a query a rule dropped.
func TestFailureResponse(t *testing.T) {
	t.Parallel()
	query := freshTestQuery()
	query.Id = 4242
	answer := new(mDNS.Msg).SetReply(query)
	response, err := FailureResponse(query, answer, nil)
	require.NoError(t, err)
	require.Same(t, answer, response)

	for _, failure := range []error{context.DeadlineExceeded, ErrServerSilent, &loggedFailure{E.New("connection refused")}} {
		response, err = FailureResponse(query, nil, failure)
		require.NoError(t, err)
		require.True(t, response.Response)
		require.Equal(t, uint16(4242), response.Id)
		require.Equal(t, mDNS.RcodeServerFailure, response.Rcode)
		require.Equal(t, query.Question, response.Question)
		_, err = response.Pack()
		require.NoError(t, err)
	}

	response, err = FailureResponse(query, nil, R.ErrDrop)
	require.ErrorIs(t, err, R.ErrDrop)
	require.Nil(t, response)
	response, err = FailureResponse(query, nil, &R.RejectedError{Cause: R.ErrDrop})
	require.True(t, R.IsRejected(err))
	require.Nil(t, response)
}
