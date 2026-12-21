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
	"strconv"
	"strings"

	"github.com/lightwebinc/bcommon/guard"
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
// twice is one file. Drain claims a payment before importing it (moves it
// to Dir/taking), and moves it on to Dir/taken once imported, Dir/refused
// when its import refused it, back to Dir after an import that failed for
// another reason, and to Dir/quarantine after MaxInboxTries such failures.
// A txid already in Dir/taken is never imported again.
//
// A payment left in Dir/taking was claimed by a run that stopped before it
// recorded the outcome: its import may have happened, and its outputs may
// have been spent since. Importing it again could put a spent, unmined
// output back in the pool, so it is imported again only when Unspent says
// every output it pays this home is unspent; without Unspent, or when
// Unspent cannot tell, it goes to Dir/quarantine for the operator.
type Inbox struct {
	Dir string
	// Busy, when set, reports a spend in flight (Trees.Minting, or
	// Payer.Holding coins). Drain then does nothing and returns
	// ErrInboxBusy: a payment is imported only between spends. A nil Busy
	// is no guard: the caller then promises to call Drain only between
	// spends.
	Busy func() bool
	// Unspent, when set, reports whether every output that pays this home
	// of a payment that may have been imported already (a stopped run's
	// claim in Dir/taking, or one whose earlier import failed) is still
	// unspent: not spent from the pool, not spent on the chain. Without
	// it, such a payment is quarantined rather than imported again.
	Unspent func(ctx context.Context, txid string, beef []byte) (bool, error)
}

// MaxInboxBEEF bounds a payment's BEEF in the inbox.
const MaxInboxBEEF = 16 << 20

// MaxInboxTries is how many failed imports a payment gets before it is
// quarantined.
const MaxInboxTries = 5

var (
	// ErrInboxRefused marks, wrapped by the import function's error, a
	// payment that will never import (it does not pay this home, it does
	// not parse): it moves to Dir/refused instead of being tried again.
	ErrInboxRefused = errors.New("producer: the payment was refused")
	// ErrInboxBusy is a Drain called while a spend is in flight.
	ErrInboxBusy = errors.New("producer: inbox: a spend is in flight; drain between spends")
)

const inboxExt = ".beef"

func checkTxid(txid string) (string, error) {
	txid = strings.ToLower(txid)
	if b, err := hex.DecodeString(txid); err != nil || len(b) != 32 {
		return "", fmt.Errorf("producer: inbox: %q is not a txid", txid)
	}
	return txid, nil
}

// beefCarries reports whether beef parses and holds txid.
func beefCarries(beef []byte, txid string) error {
	b, _, _, err := guard.ParseBEEF(beef, MaxInboxBEEF)
	if err != nil {
		return fmt.Errorf("the BEEF does not parse: %w", err)
	}
	if b.FindTransaction(txid) == nil {
		return fmt.Errorf("the BEEF does not carry %s", txid)
	}
	return nil
}

// Put leaves a payment for the running producer. txid must be the
// payment's, and the BEEF must carry it.
func (in Inbox) Put(txid string, beef []byte) error {
	txid, err := checkTxid(txid)
	if err != nil {
		return err
	}
	if len(beef) == 0 || len(beef) > MaxInboxBEEF {
		return fmt.Errorf("producer: inbox: a BEEF of %d bytes", len(beef))
	}
	if err := beefCarries(beef, txid); err != nil {
		return fmt.Errorf("producer: inbox: %w", err)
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

// Pending lists the txids waiting in the inbox, in name order.
func (in Inbox) Pending() ([]string, error) { return listBEEF(in.Dir) }

func listBEEF(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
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
		if txid, err := checkTxid(strings.TrimSuffix(name, inboxExt)); err == nil {
			out = append(out, txid)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (in Inbox) path(sub, txid string) string {
	return filepath.Join(in.Dir, sub, txid+inboxExt)
}

// Drain imports every payment waiting, one at a time, through take, which
// is the application's own import (chaincfg.View.FundBEEF into its pool,
// and a save). Call it on the goroutine that owns the run's pool, between
// spends. It returns how many were taken, and the errors of the ones that
// were not, each naming its txid.
func (in Inbox) Drain(ctx context.Context, take func(ctx context.Context, txid string, beef []byte) error) (int, []error) {
	if in.Busy != nil && in.Busy() {
		return 0, []error{ErrInboxBusy}
	}
	for _, sub := range []string{"taking", "taken"} {
		if err := os.MkdirAll(filepath.Join(in.Dir, sub), 0o700); err != nil {
			return 0, []error{fmt.Errorf("producer: inbox: %w", err)}
		}
	}
	n := 0
	var errs []error
	// A claim a stopped run left first.
	left, err := listBEEF(filepath.Join(in.Dir, "taking"))
	if err != nil {
		return 0, []error{err}
	}
	for _, txid := range left {
		ok, err := in.leftover(ctx, txid, take)
		if err != nil {
			errs = append(errs, err)
		}
		if ok {
			n++
		}
	}
	ids, err := in.Pending()
	if err != nil {
		return n, append(errs, err)
	}
	for _, txid := range ids {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		if _, err := os.Stat(in.path("taken", txid)); err == nil {
			// Taken already: this is the same payment put again.
			_ = os.Remove(in.path("", txid))
			continue
		}
		if err := os.Rename(in.path("", txid), in.path("taking", txid)); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("producer: inbox %s: claim: %w", txid, err))
			}
			continue
		}
		if err := syncDir(in.Dir); err != nil {
			errs = append(errs, fmt.Errorf("producer: inbox %s: claim: %w", txid, err))
		}
		ok, err := in.importClaimed(ctx, txid, take, false)
		if err != nil {
			errs = append(errs, err)
		}
		if ok {
			n++
		}
	}
	return n, errs
}

// leftover settles a claim a stopped run left in taking/.
func (in Inbox) leftover(ctx context.Context, txid string, take func(context.Context, string, []byte) error) (bool, error) {
	if _, err := os.Stat(in.path("taken", txid)); err == nil {
		return false, in.move(in.path("taking", txid), "taken", txid)
	}
	beef, err := readBounded(in.path("taking", txid), MaxInboxBEEF)
	if err != nil {
		return false, fmt.Errorf("producer: inbox %s: %w", txid, err)
	}
	ok, why, uerr := in.unspent(ctx, txid, beef, "a stopped run claimed it")
	if uerr != nil {
		// Cannot tell now: leave the claim for the next drain.
		return false, fmt.Errorf("producer: inbox %s: a stopped run's claim, unspent unknown: %w", txid, uerr)
	}
	if !ok {
		return false, in.aside(txid, "quarantine", why)
	}
	// Its outputs are unspent: checked already.
	return in.importClaimed(ctx, txid, take, true)
}

// importClaimed imports a payment in taking/ and moves it on.
func (in Inbox) importClaimed(ctx context.Context, txid string, take func(context.Context, string, []byte) error, checked bool) (bool, error) {
	claimed := in.path("taking", txid)
	beef, err := readBounded(claimed, MaxInboxBEEF)
	if err == nil {
		if cerr := beefCarries(beef, txid); cerr != nil {
			err = fmt.Errorf("%w: %w", ErrInboxRefused, cerr)
		} else if !checked && in.priorTries(txid) > 0 {
			// An earlier take failed, and may have failed after it added
			// the payment's outputs, which may be spent since: imported
			// again only on Unspent's word, as a stopped run's claim is.
			ok, why, uerr := in.unspent(ctx, txid, beef, "an earlier import failed")
			switch {
			case uerr != nil:
				return false, in.putBack(txid, fmt.Errorf("producer: inbox %s: unspent unknown: %w", txid, uerr))
			case !ok:
				return false, in.aside(txid, "quarantine", why)
			}
			err = take(ctx, txid, beef)
		} else {
			err = take(ctx, txid, beef)
		}
	}
	switch {
	case err == nil:
		if merr := in.move(claimed, "taken", txid); merr != nil {
			return true, fmt.Errorf("producer: inbox %s: taken, but %w", txid, merr)
		}
		_ = os.Remove(filepath.Join(in.Dir, txid+".tries"))
		return true, nil
	case errors.Is(err, ErrInboxRefused):
		return false, errors.Join(fmt.Errorf("producer: inbox %s: %w", txid, err), in.aside(txid, "refused", err.Error()))
	}
	if ctx.Err() != nil {
		// Cut short by the caller: not a try.
		return false, in.putBack(txid, fmt.Errorf("producer: inbox %s: %w", txid, err))
	}
	tries, terr := in.tried(txid)
	if terr != nil {
		// A try that cannot be counted could be retried for ever.
		return false, errors.Join(fmt.Errorf("producer: inbox %s: %w", txid, err),
			in.aside(txid, "quarantine", fmt.Sprintf("failed import (%v), and its try could not be counted: %v", err, terr)))
	}
	if tries >= MaxInboxTries {
		return false, errors.Join(fmt.Errorf("producer: inbox %s: %w", txid, err),
			in.aside(txid, "quarantine", fmt.Sprintf("%d failed imports, the last: %v", tries, err)))
	}
	if merr := os.Rename(claimed, in.path("", txid)); merr != nil {
		err = errors.Join(err, merr)
	}
	return false, fmt.Errorf("producer: inbox %s (try %d of %d): %w", txid, tries, MaxInboxTries, err)
}

// priorTries is how many failed imports of txid are counted.
func (in Inbox) priorTries(txid string) int {
	b, _ := os.ReadFile(filepath.Join(in.Dir, txid+".tries")) //nolint:gosec // a file in the inbox, named by a checked txid
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// tried counts one more failed import of txid and returns the count.
func (in Inbox) tried(txid string) (int, error) {
	n := in.priorTries(txid) + 1
	if err := os.WriteFile(filepath.Join(in.Dir, txid+".tries"), []byte(strconv.Itoa(n)+"\n"), 0o600); err != nil {
		return n, err
	}
	return n, nil
}

// putBack returns a claim to the inbox, for the next drain.
func (in Inbox) putBack(txid string, err error) error {
	if merr := os.Rename(in.path("taking", txid), in.path("", txid)); merr != nil {
		return errors.Join(err, merr)
	}
	return err
}

// unspent asks Unspent about a payment that may have been imported already.
// Without Unspent the answer is no.
func (in Inbox) unspent(ctx context.Context, txid string, beef []byte, what string) (bool, string, error) {
	if in.Unspent == nil {
		return false, what + "; with no Unspent check it is not imported again", nil
	}
	ok, err := in.Unspent(ctx, txid, beef)
	if err != nil {
		return false, "", err
	}
	if !ok {
		return false, what + " and an output it pays is spent since: not imported again", nil
	}
	return true, "", nil
}

// aside moves a claimed payment to sub with the reason beside it.
func (in Inbox) aside(txid, sub, why string) error {
	if err := in.move(in.path("taking", txid), sub, txid); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(in.Dir, txid+".tries"))
	return os.WriteFile(filepath.Join(in.Dir, sub, txid+".why"), []byte(why+"\n"), 0o600)
}

func (in Inbox) move(path, sub, txid string) error {
	dir := filepath.Join(in.Dir, sub)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Rename(path, filepath.Join(dir, txid+inboxExt)); err != nil {
		return err
	}
	return syncDir(dir)
}

func readBounded(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // a file in the inbox, named by a checked txid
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
	d, err := os.Open(dir) //nolint:gosec // the inbox's own directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil && !errors.Is(err, os.ErrInvalid) {
		return err
	}
	return nil
}
