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

// How long Follow waits before it opens a tip stream again: after one that
// was open ended, and after a source refused to open one.
const (
	streamRetry   = 5 * time.Second
	streamRefused = time.Minute
)

// Tip is a source's tip as Follow reports it.
type Tip struct {
	// Height is the height the source answered.
	Height uint32
	// Hash is the tip's hash in display hex when the source's stream named
	// a block at this height, and empty otherwise. It is a hint; nothing
	// is proven by it.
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
// The roots this client kept are dropped on any sign that blocks were
// reorganised away: the height going back, the stream naming another block
// at a height it named before or below it, or the source's own word. A
// sign is acted on before the source is asked, so it is not lost with a
// failed ask, and fn is then called even when the height is the same.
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
	var (
		height uint32
		known  bool
		// named is the last block the stream named.
		named hint
		// owed is a reorganisation seen and not yet reported, because the
		// ask that followed it failed.
		owed bool
	)
	ask := func(ev hint) {
		reorg := ev.reorg || ev.replaces(named)
		if ev.hash != "" {
			named = ev
		}
		if reorg {
			c.dropRoots()
			owed = true
		}
		h, err := c.CurrentHeight(ctx)
		if err != nil {
			return
		}
		if known && h < height {
			c.dropRoots()
			owed = true
		}
		if known && h == height && !owed {
			return
		}
		tip := Tip{Height: h}
		if named.hash != "" && named.height == h {
			tip.Hash = named.hash
		}
		height, known, owed = h, true, false
		fn(tip)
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

// hint is what a stream event says: the block it named, when it named one,
// and whether blocks were reorganised away. The height is the event's own
// and is used only to tell one named block from the next: the height Follow
// reports is always asked for.
type hint struct {
	hash   string
	height uint32
	reorg  bool
}

// replaces reports whether h names another block at or below the height
// old named: a block took the place of one the stream had named.
func (h hint) replaces(old hint) bool {
	return h.hash != "" && old.hash != "" && h.height <= old.height && h.hash != old.hash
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

// listen reads the source's tip stream and sends a hint for each event,
// opening the stream again when it ends, until ctx ends. A source that
// will not open one is asked again at a longer interval: a route may not
// be there yet, and it is polled in the meantime.
func (c *Client) listen(ctx context.Context, path string, hints chan hint) {
	// A stream has no deadline; the caller's client keeps its transport.
	client := *c.httpClient()
	client.Timeout = 0
	for ctx.Err() == nil {
		wait := streamRefused
		if c.stream(ctx, &client, path, hints) {
			wait = streamRetry
		}
		select {
		case <-ctx.Done():
		case <-time.After(wait):
		}
	}
}

// stream reads one connection of the tip stream to its end. It reports
// whether the source opened one.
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
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false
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
			Height   uint32  `json:"height"`
			Ancestor *uint32 `json:"ancestor"`
		}
		_ = json.Unmarshal([]byte(strings.TrimSpace(data)), &ev)
		h := hint{hash: strings.ToLower(ev.Hash), height: ev.Height, reorg: ev.Ancestor != nil}
		if len(h.hash) != 64 {
			h.hash = ""
		}
		// One hint waiting is enough: the ask that takes it reads the
		// height as it then is. The newest block named replaces an older
		// one, and a sign of a reorganisation is kept: the one the older
		// hint carried, and the one the two make together.
		select {
		case hints <- h:
		default:
			select {
			case old := <-hints:
				h.reorg = h.reorg || old.reorg || h.replaces(old)
				if h.hash == "" {
					h.hash, h.height = old.hash, old.height
				}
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
