package module

import "context"

// Registration (Go only).
//
// An application registers its module with a host as one value, an App: the
// name a host's settings mount it under and the constructor that builds it
// from the host and the settings. What the constructor answers, a Mounted,
// says everything a host does with a built module beyond mounting its topic
// managers and lookup services: the background work to run for the module's
// life (Starter), and the settings the module takes in place on a reload
// (ChangeKeys, Changer, Change). A host adapts any App the same way, so an
// application carries no code written for one engine, and an engine none
// written for one application.

// Starter is a built module with background work: a terms route, a
// retention tick, a payment watch. The host calls Start once, in a goroutine
// of its own, under a context that ends when the host closes or the module
// is built again; Start returns when ctx ends, and the host waits for it
// before it closes its storage. An error is the work stopping early; the
// host logs it and goes on serving.
type Starter interface {
	Start(ctx context.Context) error
}

// Change is a change of settings that a built module takes in place on a
// reload, without being built again (Mounted.Changer).
type Change interface {
	// Module is the module under the new settings. The host merges it
	// before Apply, and Apply runs only if the merge holds.
	Module() Module
	// Topics are the topics the change adds, whose unspent rows Apply is
	// handed, read the way a restore reads them. Each must be managed by
	// Module and not by the module as it runs: the host builds the module
	// afresh otherwise, so it never hands a module rows it already holds.
	Topics() []string
	// Apply makes the change. It forgets what the module held for the
	// topics Module no longer manages (the host tells it nothing of them),
	// takes in the rows of Topics, and answers how many it indexed.
	//
	// The host holds admissions from before it reads the rows until Apply
	// returns, so no admission reaches the module meanwhile. Everything else
	// may run concurrently with Apply, and the module must make its change
	// safe against it: lookups, a topic manager's Precheck, and the module's
	// own background work, which is not stopped.
	//
	// A failed Apply may leave the module half changed, so the host then
	// builds it afresh.
	Apply(ctx context.Context, rows []Output, storage RestoreStorage) (int, error)
}

// Changer turns new settings into a Change. It returns a nil Change when it
// cannot take them in place, and the host then builds the module afresh. It
// returns an error for settings a new build would refuse; the reload then
// fails and nothing changes. It must not change the module: only Apply does.
//
// The nil is the interface's own: a Changer over a function that answers a
// pointer of its own type returns nil itself when that pointer is nil.
type Changer func(getenv func(string) string) (Change, error)

// Mounted is a built module, as an App's constructor answers it. Only
// Module is required.
type Mounted struct {
	// Module is the topic managers and lookup services the host mounts.
	Module Module
	// Starter runs the module's background work; nil when it has none.
	Starter Starter
	// ChangeKeys are the settings whose change the module takes in place,
	// and Changer takes it: a reload that changes only those calls Changer
	// instead of building the module again, so the module keeps its
	// background work and its in-memory index. Any other change builds the
	// module afresh, as every change does when Changer is nil.
	ChangeKeys []string
	Changer    Changer
}

// App is an application's module as a host registers it.
type App struct {
	// Name is the name a host's settings mount the module under.
	Name string
	// New builds the module for one host. getenv reads the module's
	// settings from the host's settings source; the module reads every
	// setting through it while it is built, so the host knows what the
	// module read and builds it again only when one of those changed.
	New func(h Host, getenv func(string) string) (Mounted, error)
}
