package headers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
)

// tipSource is a native source with a tip stream: /v1/tip answers the
// height it holds and /v1/tip/stream sends what the test pushes.
type tipSource struct {
	height   atomic.Uint32
	events   chan string
	noStream bool
	streams  atomic.Int32
	asks     atomic.Int32
}

func (s *tipSource) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/tip":
			s.asks.Add(1)
			_, _ = fmt.Fprintf(w, `{"height":%d,"hash":"%s"}`, s.height.Load(), strings.Repeat("00", 32))
		case "/v1/tip/stream":
			if s.noStream {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			s.streams.Add(1)
			w.Header().Set("Content-Type", "text/event-stream")
			w.(http.Flusher).Flush()
			for {
				select {
				case <-r.Context().Done():
					return
				case ev := <-s.events:
					_, _ = fmt.Fprintf(w, ": keepalive\n\ndata: %s\n\n", ev)
					w.(http.Flusher).Flush()
				}
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// follow runs Follow and returns the tips it reports and a stop.
func follow(t *testing.T, c *Client, every time.Duration) (<-chan Tip, func() error) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	tips := make(chan Tip, 16)
	done := make(chan error, 1)
	go func() { done <- c.Follow(ctx, every, func(tip Tip) { tips <- tip }) }()
	var once sync.Once
	stop := func() error {
		var err error
		once.Do(func() { cancel(); err = <-done })
		return err
	}
	t.Cleanup(func() { _ = stop() })
	return tips, stop
}

func next(t *testing.T, tips <-chan Tip) Tip {
	t.Helper()
	select {
	case tip := <-tips:
		return tip
	case <-time.After(5 * time.Second):
		t.Fatal("no tip reported")
		return Tip{}
	}
}

func quiet(t *testing.T, tips <-chan Tip) {
	t.Helper()
	select {
	case tip := <-tips:
		t.Fatalf("a tip reported that did not change: %+v", tip)
	case <-time.After(150 * time.Millisecond):
	}
}

func ev(height uint32, hash string) string {
	return fmt.Sprintf(`{"height":%d,"hash":"%s","known":true}`, height, hash)
}

func TestFollowListensToAStream(t *testing.T) {
	s := &tipSource{events: make(chan string)}
	s.height.Store(100)
	srv := s.serve(t)
	c := client(srv, Native, Regtest)
	// An interval no test waits for: every report below is the stream's.
	tips, stop := follow(t, c, time.Hour)

	if tip := next(t, tips); tip.Height != 100 || tip.Hash != "" {
		t.Fatalf("the tip as it stands: %+v", tip)
	}
	a, b := strings.Repeat("aa", 32), strings.Repeat("bb", 32)

	// The stream names the tip already reported: nothing new.
	s.events <- ev(100, a)
	quiet(t, tips)

	s.height.Store(101)
	s.events <- ev(101, b)
	if tip := next(t, tips); tip.Height != 101 || tip.Hash != b {
		t.Fatalf("a new block: %+v", tip)
	}

	// The height is the one the source answers, whatever the event says,
	// and a hash is given only for the height it was named at.
	s.height.Store(103)
	s.events <- ev(102, a)
	if tip := next(t, tips); tip.Height != 103 || tip.Hash != "" {
		t.Fatalf("an event is a reason to ask: %+v", tip)
	}
	// The event for the height already reported is no second report.
	s.events <- ev(103, b)
	quiet(t, tips)

	// An event that is not JSON still wakes the ask.
	s.height.Store(104)
	s.events <- `not json`
	if tip := next(t, tips); tip.Height != 104 || tip.Hash != "" {
		t.Fatalf("an event with no hash: %+v", tip)
	}

	if err := stop(); !errors.Is(err, context.Canceled) {
		t.Fatalf("Follow returned %v", err)
	}
}

func TestFollowDropsKeptRootsOnAReorganisation(t *testing.T) {
	s := &tipSource{events: make(chan string)}
	s.height.Store(100)
	c := client(s.serve(t), Native, Regtest)
	tips, _ := follow(t, c, time.Hour)
	next(t, tips)
	a, b, d := strings.Repeat("aa", 32), strings.Repeat("bb", 32), strings.Repeat("dd", 32)
	kept := func() bool { _, ok := c.keptRoot(90); return ok }
	keep := func() { c.keepRoot(90, chainhash.Hash{1}) }

	s.height.Store(101)
	s.events <- ev(101, a)
	next(t, tips)
	keep()
	s.height.Store(102)
	s.events <- ev(102, b)
	next(t, tips)
	if !kept() {
		t.Fatal("a tip that only advanced drops nothing")
	}

	// Another block at a height the stream named: reported at the same
	// height, and the roots dropped.
	s.events <- ev(102, a)
	if tip := next(t, tips); tip.Height != 102 || tip.Hash != a || kept() {
		t.Fatalf("another block at one height: %+v, kept %v", tip, kept())
	}

	// The tip goes back.
	keep()
	s.height.Store(101)
	s.events <- ev(101, d)
	if tip := next(t, tips); tip.Height != 101 || kept() {
		t.Fatalf("a tip that went back: %+v, kept %v", tip, kept())
	}

	// The source's word of a reorganisation, with a higher tip.
	keep()
	s.height.Store(105)
	s.events <- `{"height":105,"hash":"` + a + `","ancestor":99,"removed":["` + b + `"]}`
	if tip := next(t, tips); tip.Height != 105 || kept() {
		t.Fatalf("a reorganisation named by the source: %+v, kept %v", tip, kept())
	}

	// A root asked for before a drop is not kept after it.
	gen := c.rootGeneration()
	c.dropRoots()
	c.keepRootSince(gen, 90, chainhash.Hash{1})
	if kept() {
		t.Fatal("an answer from before the drop was kept")
	}
}

// A sign of a reorganisation is acted on though the ask that follows it
// fails, and is reported when the source answers again.
func TestFollowKeepsAReorganisationThroughAFailedAsk(t *testing.T) {
	var fail atomic.Bool
	height := atomic.Uint32{}
	height.Store(100)
	events := make(chan string)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/tip":
			if fail.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = fmt.Fprintf(w, `{"height":%d}`, height.Load())
		case "/v1/tip/stream":
			w.(http.Flusher).Flush()
			for {
				select {
				case <-r.Context().Done():
					return
				case e := <-events:
					_, _ = fmt.Fprintf(w, "data: %s\n\n", e)
					w.(http.Flusher).Flush()
				}
			}
		}
	}))
	t.Cleanup(srv.Close)
	c := client(srv, Native, Regtest)
	tips, _ := follow(t, c, 30*time.Millisecond)
	next(t, tips)
	c.keepRoot(90, chainhash.Hash{1})

	fail.Store(true)
	events <- `{"height":100,"hash":"` + strings.Repeat("aa", 32) + `","ancestor":95}`
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := c.keptRoot(90); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the roots were kept through a reorganisation whose ask failed")
		}
		time.Sleep(5 * time.Millisecond)
	}
	quiet(t, tips)
	fail.Store(false)
	if tip := next(t, tips); tip.Height != 100 {
		t.Fatalf("the reorganisation is reported when the source answers: %+v", tip)
	}
	quiet(t, tips)
}

func TestHintsMerge(t *testing.T) {
	a, b := hint{hash: "a", height: 5}, hint{hash: "b", height: 5}
	if !b.replaces(a) || a.replaces(a) || (hint{hash: "c", height: 6}).replaces(a) || !(hint{hash: "c", height: 4}).replaces(a) {
		t.Fatal("another block at or below a named height replaces it")
	}
	if (hint{height: 5}).replaces(a) || b.replaces(hint{}) {
		t.Fatal("an event that names no block replaces nothing")
	}
}

func TestFollowPollsASourceWithNoStream(t *testing.T) {
	s := &tipSource{noStream: true}
	s.height.Store(7)
	c := client(s.serve(t), Native, Regtest)
	tips, _ := follow(t, c, 20*time.Millisecond)
	if tip := next(t, tips); tip.Height != 7 {
		t.Fatalf("%+v", tip)
	}
	quiet(t, tips)
	s.height.Store(8)
	if tip := next(t, tips); tip.Height != 8 {
		t.Fatalf("%+v", tip)
	}
	if n := s.streams.Load(); n != 0 {
		t.Fatalf("%d stream(s) opened on a source that has none", n)
	}

	// A kind with no stream is never asked for one.
	w := &tipSource{}
	wsrv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/chain/info" {
			w.streams.Add(1)
			rw.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = rw.Write([]byte(`{"blocks":55}`))
	}))
	t.Cleanup(wsrv.Close)
	wtips, _ := follow(t, client(wsrv, WhatsOnChain, Mainnet), 20*time.Millisecond)
	if tip := next(t, wtips); tip.Height != 55 {
		t.Fatalf("%+v", tip)
	}
	quiet(t, wtips)
	if n := w.streams.Load(); n != 0 {
		t.Fatalf("%d request(s) beside the height", n)
	}
}

func TestFollowPassesOverAFailedAsk(t *testing.T) {
	var fail atomic.Bool
	fail.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/height" || fail.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte(`{"status":"success","value":{"height":12}}`))
	}))
	t.Cleanup(srv.Close)
	tips, _ := follow(t, client(srv, Chaintracks, Mainnet), 20*time.Millisecond)
	quiet(t, tips)
	fail.Store(false)
	if tip := next(t, tips); tip.Height != 12 {
		t.Fatalf("%+v", tip)
	}

	if err := New("nonsense:").Follow(context.Background(), 0, func(Tip) {}); !errors.Is(err, ErrSource) {
		t.Fatalf("a source that does not parse: %v", err)
	}
}
