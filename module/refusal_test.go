package module

import (
	"errors"
	"fmt"
	"testing"
)

func TestRefused(t *testing.T) {
	for _, c := range []struct {
		r                 *Refused
		refused, deferred bool
		text              string
	}{
		{&Refused{App: "bapp", Reason: "signature", Detail: "bad"}, true, false, "bapp: refused, signature: bad"},
		{&Refused{App: "bapp", Reason: "unmined", Detail: "no proof", NotYet: true}, false, true, "bapp: not yet, unmined: no proof"},
	} {
		err := fmt.Errorf("topic tm_x: %w", c.r)
		var rf Refusal
		if got := errors.As(err, &rf) && rf.Refused(); got != c.refused {
			t.Errorf("%s: Refused %v, want %v", c.r.Reason, got, c.refused)
		}
		var df Deferral
		if got := errors.As(err, &df) && df.Deferred(); got != c.deferred {
			t.Errorf("%s: Deferred %v, want %v", c.r.Reason, got, c.deferred)
		}
		if c.r.Error() != c.text {
			t.Errorf("Error %q, want %q", c.r.Error(), c.text)
		}
	}
}
