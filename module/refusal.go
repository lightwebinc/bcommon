package module

import "context"

// Refusal is an error a topic manager returns to refuse an object: a
// verdict on the object, not a failure of the host. A host answers an error
// that implements it with Refused true as a refusal, so a publisher can
// tell "this host will not take it" from "this host is broken".
//
// A refusal is final given what the topic holds: a host's catch-up takes it
// as decided and does not ask for the object again. Something the manager
// may take later is not a refusal; it is a Deferral.
type Refusal interface {
	error
	Refused() bool
}

// Deferral is an error a topic manager returns for an object it cannot
// decide yet: a parent that has not arrived, a proof against a header the
// host does not hold yet, a time that has not come. It is not a verdict on
// the object and not a fault of the host: a host that knows Deferral
// answers it as "not yet", and both the publisher and the host's catch-up
// may offer the object again. A host that does not know it treats the
// error as any other a manager returns, a fault of its own, and retries:
// nothing is lost either way.
type Deferral interface {
	error
	Deferred() bool
}

// Refused is the error an application's topic manager returns for an object
// it does not admit. Reason is one of the application's reason labels (the
// label its refusal counter carries) and Detail says what was wrong.
//
// NotYet says whether the verdict could change with nothing but time or
// what else arrives: false is a refusal (Refusal), final for this object on
// this topic; true is a deferral (Deferral). A manager sets NotYet for every
// reason that reads something outside the submission's own bytes and is not
// settled for good by what the topic holds: the host's headers, its clock,
// a parent or a sibling record that may still arrive. When in doubt it is
// NotYet: a deferral costs a retry, a wrong refusal loses a genuine object
// on a host that was merely behind.
type Refused struct {
	App    string
	Reason string
	Detail string
	NotYet bool
}

func (r *Refused) Error() string {
	word := "refused"
	if r.NotYet {
		word = "not yet"
	}
	return r.App + ": " + word + ", " + r.Reason + ": " + r.Detail
}

// Refused reports a final refusal (Refusal).
func (r *Refused) Refused() bool { return !r.NotYet }

// Deferred reports a deferral (Deferral).
func (r *Refused) Deferred() bool { return r.NotYet }

// Prechecker is a topic manager whose verdict reads nothing the topic holds
// but the previous coins: the host calls Precheck with the submission's
// context (WithSubmission) before it takes the topic's lock, and hands the
// context Precheck returns down to IdentifyAdmissibleOutputs under the
// lock, where the manager finishes the verdict it left there. Precheck
// counts, logs and stores nothing: the host may never show the manager the
// transaction (a duplicate, an earlier refusal).
type Prechecker interface {
	Precheck(ctx context.Context) context.Context
}
