package producer

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Inbox is how a fund reaches a producer that is running. The running
// producer holds the home's lock (homelock) and the coin pool in memory, so
// a second process must not import a payment into the pool itself: two
// writers of one pool lose coins. Instead the fund command, finding the home
// in use (homelock.ErrInUse), Puts the payment's BEEF here, without the
// lock, and the running producer Drains it on its own goroutine, between
// spends, importing each payment as its own fund command would.
//
// Dir is a directory inside the home, such as <home>/fund-inbox. A payment
// is one file named by its txid, written to a temporary name, synced and
// renamed into place, so Drain never reads a partial one and a payment put
// twice is one file. A drained payment moves to Dir/taken, and one its
// import refused to Dir/refused with the reason beside it; neither is read
// again. A payment whose import failed for another reason (a node that did
// not answer) stays and is tried at the next Drain. A producer that stops
// mid-import leaves the file in place; importing it again is harmless, since
// an import adds only outputs the pool does not hold.
type Inbox struct {
	Dir string
}

// MaxInboxBEEF bounds a payment's BEEF in the inbox.
const MaxInboxBEEF = 16 << 20

// ErrInboxRefused marks, wrapped by the import function's error, a payment
// that will never import (it does not pay this home, it does not parse): it
// moves to Dir/refused instead of being tried again.
var ErrInboxRefused = errors.New("producer: the payment was refused")

const inboxExt = ".beef"

// Put leaves a payment for the running producer. txid must be the
// payment's, 64 hex characters; the BEEF is not parsed here, Drain's import
// does that.
func (in Inbox) Put(txid string, beef []byte) error {
	txid = strings.ToLower(txid)
	if b, err := hex.DecodeString(txid); err != nil || len(b) != 32 {
		return fmt.Errorf("producer: inbox: %q is not a txid", txid)
	}
	if len(beef) == 0 || len(beef) > MaxInboxBEEF {
		return fmt.Errorf("producer: inbox: a BEEF of %d bytes", len(beef))
	}
	if err := os.MkdirAll(in.Dir, 0o700); err != nil {
		return fmt.Errorf("producer: inbox: %w", err)
	}
	f, err := os.CreateTemp(in.Dir, "."+txid+".*")
	if err != nil {
		return fmt.Errorf("producer: inbox: %w", err)
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(beef); err != nil {
		_ = f.Close()
		return fmt.Errorf("producer: inbox: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("producer: inbox: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("producer: inbox: %w", err)
	}
	if err := os.Rename(tmp, filepath.Join(in.Dir, txid+inboxExt)); err != nil {
		return fmt.Errorf("producer: inbox: %w", err)
	}
	return syncDir(in.Dir)
}

// Pending lists the txids waiting in the inbox, oldest name first.
func (in Inbox) Pending() ([]string, error) {
	ents, err := os.ReadDir(in.Dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("producer: inbox: %w", err)
	}
	var out []string
	for _, e := range ents {
		name := e.Name()
		if !e.Type().IsRegular() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, inboxExt) {
			continue
		}
		txid := strings.TrimSuffix(name, inboxExt)
		if b, err := hex.DecodeString(txid); err != nil || len(b) != 32 {
			continue
		}
		out = append(out, txid)
	}
	sort.Strings(out)
	return out, nil
}

// Drain imports every payment waiting, one at a time, through take, which
// is the application's own import (chaincfg.View.FundBEEF into its pool,
// and a save). Call it on the goroutine that owns the run's pool, between
// spends. It returns how many were taken, and the errors of the ones that
// were not, each naming its txid.
func (in Inbox) Drain(ctx context.Context, take func(ctx context.Context, txid string, beef []byte) error) (int, []error) {
	ids, err := in.Pending()
	if err != nil {
		return 0, []error{err}
	}
	n := 0
	var errs []error
	for _, txid := range ids {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		path := filepath.Join(in.Dir, txid+inboxExt)
		beef, err := readBounded(path, MaxInboxBEEF)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("producer: inbox %s: %w", txid, err))
			continue
		}
		if err := take(ctx, txid, beef); err != nil {
			if errors.Is(err, ErrInboxRefused) {
				if merr := in.move(path, "refused", txid); merr != nil {
					err = errors.Join(err, merr)
				}
				_ = os.WriteFile(filepath.Join(in.Dir, "refused", txid+".why"), []byte(err.Error()+"\n"), 0o600)
			}
			errs = append(errs, fmt.Errorf("producer: inbox %s: %w", txid, err))
			continue
		}
		if err := in.move(path, "taken", txid); err != nil {
			errs = append(errs, fmt.Errorf("producer: inbox %s: taken, but %w", txid, err))
		}
		n++
	}
	return n, errs
}

func (in Inbox) move(path, sub, txid string) error {
	dir := filepath.Join(in.Dir, sub)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Rename(path, filepath.Join(dir, txid+inboxExt)); err != nil {
		return err
	}
	return syncDir(in.Dir)
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("more than %d bytes", limit)
	}
	return b, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil && !errors.Is(err, os.ErrInvalid) {
		return err
	}
	return nil
}
