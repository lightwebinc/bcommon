package door

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/bsv-blockchain/go-sdk/chainhash"
)

// grantRecord is one grant in Config.Grants.
type grantRecord struct {
	Principal string `json:"principal"`
	Topic     string `json:"topic"`
	Key       string `json:"key"`
	Carrier   string `json:"carrier"`
	Sheet     string `json:"sheet"`
	Until     int64  `json:"until"` // Unix nanoseconds
}

// GrantsErr is the error of the last save of Config.Grants, or nil when
// the last one worked or none is kept. A grant that could not be saved
// still holds until a restart.
func (d *Door) GrantsErr() error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.saveErr
}

// grantsSnap is the grants at one change, to be saved outside d.mu.
type grantsSnap struct {
	gen  uint64
	recs []grantRecord
}

// snapshot copies the grants that have not ended, for save. The caller
// holds d.mu.
func (d *Door) snapshot() *grantsSnap {
	if d.cfg.Grants == "" {
		return nil
	}
	d.gen++
	now := d.cfg.Now()
	recs := make([]grantRecord, 0, len(d.grants))
	for gk, g := range d.grants {
		if !now.Before(g.until) {
			continue
		}
		recs = append(recs, grantRecord{
			Principal: gk.principal, Topic: hex.EncodeToString(gk.topic[:]),
			Key: hex.EncodeToString([]byte(g.key)), Carrier: hex.EncodeToString(g.carrier[:]),
			Sheet: g.sheet.String(), Until: g.until.UnixNano(),
		})
	}
	return &grantsSnap{gen: d.gen, recs: recs}
}

// save writes a snapshot to Config.Grants, unless a later one is already
// written, and reports a failure to OnGrantsError.
func (d *Door) save(s *grantsSnap) {
	if s == nil {
		return
	}
	d.saveMu.Lock()
	defer d.saveMu.Unlock()
	if s.gen <= d.saved {
		return
	}
	err := writeGrants(d.cfg.Grants, s.recs)
	if err == nil {
		d.saved = s.gen
	}
	d.mu.Lock()
	d.saveErr = err
	d.mu.Unlock()
	if err != nil && d.cfg.OnGrantsError != nil {
		d.cfg.OnGrantsError(err)
	}
}

func writeGrants(path string, recs []grantRecord) error {
	b, err := json.Marshal(recs)
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if tmp != "" {
			_ = os.Remove(tmp)
		}
	}()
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
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	tmp = ""
	if d, err := os.Open(dir); err == nil {
		err = d.Sync()
		_ = d.Close()
		return err
	}
	return nil
}

// loadGrants reads Config.Grants: the grants whose period has not ended
// at now, none longer than period from now. A file that is not there
// holds none.
func loadGrants(path string, now time.Time, period time.Duration) (map[grantKey]grant, error) {
	out := map[grantKey]grant{}
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, fmt.Errorf("door: grants file: %w", err)
	}
	var recs []grantRecord
	if err := json.Unmarshal(b, &recs); err != nil {
		return nil, fmt.Errorf("door: grants file %s: %w", path, err)
	}
	for i, r := range recs {
		until := time.Unix(0, r.Until)
		if !now.Before(until) {
			continue
		}
		if limit := now.Add(period); until.After(limit) {
			until = limit
		}
		topic, e1 := hex.DecodeString(r.Topic)
		key, e2 := hex.DecodeString(r.Key)
		carrier, e3 := hex.DecodeString(r.Carrier)
		sheet, e4 := chainhash.NewHashFromHex(r.Sheet)
		if err := errors.Join(e1, e2, e3, e4); err != nil || len(topic) != 32 || len(carrier) != 32 || len(key) != 33 {
			return nil, fmt.Errorf("door: grants file %s: record %d does not parse", path, i)
		}
		var gk grantKey
		gk.principal = r.Principal
		copy(gk.topic[:], topic)
		g := grant{key: string(key), sheet: *sheet, until: until}
		copy(g.carrier[:], carrier)
		out[gk] = g
	}
	return out, nil
}
