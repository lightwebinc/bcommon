package headers

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

// DefaultFollowEvery is how often Follow asks a source for its height when
// the caller names no interval.
const DefaultFollowEvery = 30 * time.Second

// streamRetry is how long Follow waits before it opens a tip stream again
// after one ended.
const streamRetry = 5 * time.Second

// Tip is a source's tip as Follow reports it.
type Tip struct {
	// Height is the height the source answered.
	Height uint32
	// Hash is the tip's hash in display hex when the source's stream named
	// it, and empty when the height was only asked for. It is a hint that
	// the tip changed under the same height; nothing is proven by it.
	Hash string
}

// Follow calls fn with the source's tip, first as it stands and then each
// time it changes, until ctx ends; it returns ctx's error, or at once the
// error of a source specification that did not parse.
//
// A source with a tip stream is listened to, so a new block is reported
// when the source learns of it: a native source's GET /v1/tip/stream (a
// header daemon serves one) and a chaintracks v2 service's GET /tip/stream,
// both server-sent events. An event is a reason to ask, not an answer: the
// height fn is given is always the one the source answered when asked.
// Every source is also asked every interval, so a source with no stream is
// polled and a stream that went quiet is not trusted to be the chain
// standing still. every of zero is DefaultFollowEvery.
//
// When the tip goes back, changes under the same height, or arrives with
// the source's word that blocks were reorganised away, the roots this
// client kept are dropped, so a proof is not judged against a block that
// was reorganised away.
//
// fn is called from one goroutine, never concurrently. A failed ask is
// passed over and asked again at the next event or interval: Follow says
// what the chain's height is when it is known, and is not a health check
// (CurrentHeight is).
func (c *Client) Follow(ctx context.Context, every time.Duration, fn func(Tip)) error {
	if c.err != nil {
		return c.err
	}
	if every <= 0 {
		every = DefaultFollowEvery
	}
	hints := make(chan hint, 1)
	if path := c.streamPath(); path != "" {
		go c.listen(ctx, path, hints)
	}
	tick := time.NewTicker(every)
	defer tick.Stop()
	var last Tip
	known := false
	ask := func(ev hint) {
		h, err := c.CurrentHeight(ctx)
		if err != nil {
			return
		}
		if ev.reorg {
			c.dropRoots()
		}
		next := Tip{Height: h, Hash: ev.hash}
		if known && next.Height == last.Height {
			switch {
			case ev.hash == "" || ev.hash == last.Hash:
				return
			case last.Hash == "":
				// The stream names the tip an ask already reported.
				last.Hash = ev.hash
				return
			}
			c.dropRoots() // another block at the same height
		}
		if known && next.Height < last.Height {
			c.dropRoots()
		}
		last, known = next, true
		fn(next)
	}
	ask(hint{})
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case ev := <-hints:
			ask(ev)
		case <-tick.C:
			ask(hint{})
		}
	}
}

// hint is what a stream event says: the tip's hash when it named one, and
// whether it told of blocks reorganised away.
type hint struct {
	hash  string
	reorg bool
}

// streamPath is where a source of this kind serves its tip stream, or ""
// for a kind that has none.
func (c *Client) streamPath() string {
	switch c.Kind {
	case Native:
		return "/v1/tip/stream"
	case Chaintracks:
		return "/tip/stream"
	}
	return ""
}

// dropRoots forgets every kept root.
func (c *Client) dropRoots() {
	c.mu.Lock()
	c.roots = nil
	c.mu.Unlock()
}

// listen reads the source's tip stream and sends a hint for each event,
// opening the stream again when it ends, until ctx ends. A source that
// answers that it has no such route is not asked again: it is polled.
func (c *Client) listen(ctx context.Context, path string, hints chan hint) {
	// A stream has no deadline; the caller's client keeps its transport.
	client := *c.httpClient()
	client.Timeout = 0
	for ctx.Err() == nil {
		if !c.stream(ctx, &client, path, hints) {
			return
		}
		select {
		case <-ctx.Done():
		case <-time.After(streamRetry):
		}
	}
}

// stream reads one connection of the tip stream to its end. It reports
// false when the source has no stream to open again.
func (c *Client) stream(ctx context.Context, client *http.Client, path string, hints chan hint) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.Base, "/")+path, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Accept", "text/event-stream")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return true
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusNotImplemented:
		return false
	default:
		return true
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 4096), 1<<16)
	for sc.Scan() {
		data, ok := strings.CutPrefix(sc.Text(), "data:")
		if !ok {
			continue
		}
		var ev struct {
			Hash     string  `json:"hash"`
			Ancestor *uint32 `json:"ancestor"`
		}
		_ = json.Unmarshal([]byte(strings.TrimSpace(data)), &ev)
		h := hint{hash: strings.ToLower(ev.Hash), reorg: ev.Ancestor != nil}
		if len(h.hash) != 64 {
			h.hash = ""
		}
		// One hint waiting is enough: the ask that takes it reads the
		// height as it then is. The newest hash replaces an older one, and
		// word of a reorganisation is not lost with it.
		select {
		case hints <- h:
		default:
			select {
			case old := <-hints:
				h.reorg = h.reorg || old.reorg
			default:
			}
			select {
			case hints <- h:
			default:
			}
		}
	}
	return true
}
