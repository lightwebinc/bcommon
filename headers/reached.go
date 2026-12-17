package headers

import (
	"context"

	"github.com/bsv-blockchain/go-sdk/transaction/chaintracker"
)

// Reached reports whether a chain tracker's tip is at or past height: one
// CurrentHeight call, nothing else.
//
// IsValidRootForHeight answers (false, nil) both for a root that differs
// and for a height the source holds no header at, so a source that is
// merely behind a block reads as a "no" for that block's root. A caller
// that must not take "behind" for "no" asks Reached after a "no": false
// means the source's own tip is below height, so its "no" was no verdict
// (ErrNotReached), and the same asking later can succeed. There is no
// margin: a source that has stalled is behind by any number of blocks.
//
// An error is the tracker failing to give its tip; nothing is known then.
func Reached(ctx context.Context, t chaintracker.ChainTracker, height uint32) (bool, error) {
	tip, err := t.CurrentHeight(ctx)
	if err != nil {
		return false, err
	}
	return tip >= height, nil
}
