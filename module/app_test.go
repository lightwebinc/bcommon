package module

import (
	"context"
	"errors"
	"testing"
)

// change is an application's own change type, as a module returns it: a
// pointer of its own, satisfying Change by its methods alone.
type change struct {
	next   Module
	added  []string
	rows   int
	failed error
}

func (c *change) Module() Module   { return c.next }
func (c *change) Topics() []string { return c.added }
func (c *change) Apply(_ context.Context, rows []Output, _ RestoreStorage) (int, error) {
	c.rows = len(rows)
	return len(rows), c.failed
}

// mounted is an application's own built module: its Start is what makes it
// a Starter.
type mounted struct {
	module  Module
	started chan struct{}
}

func (m *mounted) Start(ctx context.Context) error {
	close(m.started)
	<-ctx.Done()
	return nil
}

// take is the application's own way of taking settings: a pointer of its
// own type, nil when the settings are not ones it takes in place.
func (m *mounted) take(getenv func(string) string) (*change, error) {
	switch getenv("APP_UNITS") {
	case "":
		return nil, nil
	case "bad":
		return nil, errors.New("app: bad units")
	}
	return &change{next: m.module, added: []string{"tm_app_b"}}, nil
}

var _ Change = (*change)(nil)

// app registers the module the way an application does.
func app() App {
	return App{Name: "app", New: func(h Host, getenv func(string) string) (Mounted, error) {
		if getenv("APP_UNITS") == "" {
			return Mounted{}, errors.New("app: APP_UNITS is not set")
		}
		m := &mounted{module: Module{Topics: map[string]TopicManager{}, Lookups: map[string]LookupService{}}, started: make(chan struct{})}
		return Mounted{
			Module:     m.module,
			Starter:    m,
			ChangeKeys: []string{"APP_UNITS"},
			Changer: func(get func(string) string) (Change, error) {
				c, err := m.take(get)
				if err != nil || c == nil {
					return nil, err
				}
				return c, nil
			},
		}, nil
	}}
}

func env(kv map[string]string) func(string) string {
	return func(k string) string { return kv[k] }
}

func TestAppBuildsAMountedModule(t *testing.T) {
	a := app()
	if a.Name != "app" {
		t.Fatalf("name %q", a.Name)
	}
	if _, err := a.New(nil, env(nil)); err == nil {
		t.Fatal("settings the module refuses built a module")
	}
	m, err := a.New(nil, env(map[string]string{"APP_UNITS": "a"}))
	if err != nil {
		t.Fatal(err)
	}
	if m.Module.Topics == nil || m.Module.Lookups == nil {
		t.Fatal("no module")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Starter.Start(ctx) }()
	<-m.Starter.(*mounted).started
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("Start: %v", err)
	}
}

func TestChangerAnswersAChangeNoneOrAnError(t *testing.T) {
	m, err := app().New(nil, env(map[string]string{"APP_UNITS": "a"}))
	if err != nil {
		t.Fatal(err)
	}
	if len(m.ChangeKeys) != 1 || m.ChangeKeys[0] != "APP_UNITS" {
		t.Fatalf("change keys %v", m.ChangeKeys)
	}

	c, err := m.Changer(env(map[string]string{"APP_UNITS": "a,b"}))
	if err != nil || c == nil {
		t.Fatalf("a change the module takes: %v, %v", c, err)
	}
	if got := c.Topics(); len(got) != 1 || got[0] != "tm_app_b" {
		t.Fatalf("topics %v", got)
	}
	if n, err := c.Apply(context.Background(), make([]Output, 3), nil); err != nil || n != 3 {
		t.Fatalf("Apply = %d, %v", n, err)
	}

	// Settings the module does not take in place are a nil Change, the
	// interface's own nil: a host compares it to nil.
	if c, err := m.Changer(env(nil)); err != nil || c != nil {
		t.Fatalf("settings not taken in place: %v, %v", c, err)
	}
	if c, err := m.Changer(env(map[string]string{"APP_UNITS": "bad"})); err == nil || c != nil {
		t.Fatalf("settings a build refuses: %v, %v", c, err)
	}
}

// A module with no background work and no change in place is a Module and
// nothing else.
func TestMountedNeedsOnlyAModule(t *testing.T) {
	a := App{Name: "plain", New: func(Host, func(string) string) (Mounted, error) {
		return Mounted{Module: Module{}}, nil
	}}
	m, err := a.New(nil, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if m.Starter != nil || m.Changer != nil || m.ChangeKeys != nil {
		t.Fatalf("optional members set: %+v", m)
	}
}
