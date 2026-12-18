package principal

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	ec "github.com/bsv-blockchain/go-sdk/primitives/ec"
)

// GridBlocks is the commit grid: a device commits its queue only after a
// block whose height is a multiple of it (about six hours).
const GridBlocks = 36

// GridPoint is the latest grid height at or below tip.
func GridPoint(tip uint32) uint32 { return tip - tip%GridBlocks }

// Due says whether an entry queued when the tip was queuedAt is committed
// by the device at position pos (from 0 among the signers) now that the tip
// is tip: the entry predates the latest grid point, and the tip has reached
// that point plus the device's position.
func Due(tip uint32, pos int, queuedAt uint32) bool {
	g := GridPoint(tip)
	return g > 0 && queuedAt < g && tip >= g+uint32(pos)
}

// state is what the application home keeps of a principal.
type state struct {
	Hall   string `json:"hall"`
	Origin string `json:"origin,omitempty"`
	// Device is the device key's private half, hex, when the device
	// shares the root's wallet and so cannot derive one of its own.
	Device string `json:"device,omitempty"`
	// Paired marks an organization carried in by hand: this wallet's own
	// hall is not the organization's.
	Paired bool `json:"paired,omitempty"`
	// Root is the paired organization's root key, hex, as first read: the
	// member key's label names it, so a change is told, never followed.
	Root string `json:"root,omitempty"`
}

// queued is one line of the local queue.
type queued struct {
	Entry    Entry  `json:"entry"`
	QueuedAt uint32 `json:"queued_at"`
}

// home is a principal's files in an application home: its state, its queue
// and its copy of the committed index.
type home struct {
	mu   sync.Mutex
	dir  string
	name string
}

func (h *home) path(kind string) string {
	return filepath.Join(h.dir, "borg-"+kind+"-"+h.name+".json")
}

func (h *home) load() (state, error) {
	var s state
	b, err := os.ReadFile(h.path("principal"))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(b, &s); err != nil {
		return s, fmt.Errorf("principal: %s: %w", h.path("principal"), err)
	}
	return s, nil
}

func (h *home) save(s state) error { return writeJSON(h.path("principal"), s) }

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(path, append(b, '\n'))
}

// writeFile replaces path whole: a crash leaves the old file or the new.
func writeFile(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// readQueue reads the queue. A last line with no line feed is a torn
// append from a crash and is left out; any other line that does not parse
// is an error, never a silent loss.
func (h *home) readQueue() ([]queued, error) {
	b, err := os.ReadFile(h.path("queue"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if i := bytes.LastIndexByte(b, '\n'); i+1 < len(b) {
		b = b[:i+1]
	}
	var out []queued
	for n, line := range strings.Split(string(b), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var q queued
		if err := json.Unmarshal([]byte(line), &q); err != nil {
			return nil, fmt.Errorf("principal: %s line %d: %w", h.path("queue"), n+1, err)
		}
		out = append(out, q)
	}
	return out, nil
}

// repairQueue cuts a torn last line off the file, so the next append
// starts a line of its own.
func (h *home) repairQueue() error {
	b, err := os.ReadFile(h.path("queue"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	i := bytes.LastIndexByte(b, '\n')
	if i+1 == len(b) {
		return nil
	}
	return os.Truncate(h.path("queue"), int64(i+1))
}

func (h *home) append(q queued) error {
	if err := h.repairQueue(); err != nil {
		return err
	}
	b, err := json.Marshal(q)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(h.path("queue"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func (h *home) writeQueue(qs []queued) error {
	var sb strings.Builder
	for _, q := range qs {
		b, err := json.Marshal(q)
		if err != nil {
			return err
		}
		sb.Write(b)
		sb.WriteByte('\n')
	}
	return writeFile(h.path("queue"), []byte(sb.String()))
}

func (h *home) committed() ([]Entry, error) {
	b, err := os.ReadFile(h.path("index"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var es []Entry
	return es, json.Unmarshal(b, &es)
}

func deviceKey(s *state) (*ec.PrivateKey, bool, error) {
	if s.Device == "" {
		return nil, false, nil
	}
	raw, err := hex.DecodeString(s.Device)
	if err != nil || len(raw) != 32 {
		return nil, false, errors.New("principal: the stored device key is not one")
	}
	k, _ := ec.PrivateKeyFromBytes(raw)
	return k, true, nil
}
