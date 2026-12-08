package module

import "testing"

// engineTable is overlay-engine's replay-only table, as its
// internal/catchup/policy.go holds it (the replayOnly variable): the
// prefixes, their rules and their order. This package's table must equal
// it, so that a host reading either refuses the same topics for the same
// reason.
var engineTable = []struct{ prefix, rule string }{
	{"tm_bsecret_", "bsecret spec section 11.6"},
	{"tm_bstore_", "bstore spec section 12.6"},
	{"tm_bstoreblob_", "bstore spec section 12.6"},
	{"tm_borg_", "borg spec section 11.6"},
	{"tm_bchat_", "reserved for bchat, a chain joined by replay"},
	{"tm_bweb_", "bweb spec section 8"},
	{"tm_bdns_", "bdns spec section 12"},
}

func TestReplayOnlyEqualsTheEngineTable(t *testing.T) {
	if len(replayOnly) != len(engineTable) {
		t.Fatalf("the table has %d rows, the engine's %d", len(replayOnly), len(engineTable))
	}
	for i, want := range engineTable {
		if got := replayOnly[i]; got.prefix != want.prefix || got.rule != want.rule {
			t.Errorf("row %d: %q %q, the engine has %q %q", i, got.prefix, got.rule, want.prefix, want.rule)
		}
	}
}

func TestReplayOnly(t *testing.T) {
	for _, r := range engineTable {
		for _, topic := range []string{r.prefix + "lab_abcdefghij", r.prefix} {
			if rule, ok := ReplayOnly(topic); !ok || rule != r.rule {
				t.Errorf("ReplayOnly(%q) = %q, %v; want %q, true", topic, rule, ok, r.rule)
			}
		}
	}
	// The reserved row holds on a host that mounts no module for it.
	if rule, ok := ReplayOnly("tm_bchat_w"); !ok || rule != "reserved for bchat, a chain joined by replay" {
		t.Errorf("ReplayOnly(tm_bchat_w) = %q, %v", rule, ok)
	}
	for _, topic := range []string{
		"",                // no topic
		"tm_finger",       // a family with no chain to replay
		"tm_log_lab_x",    // blogs
		"tm_bbox_o",       // bbox
		"tm_lab_a",        // a load topic
		"tm_bstore",       // a family's name without its underscore
		"tm_bstorex_a",    // a longer word starting with a family's name
		"ls_bstore",       // a lookup service
		"x_tm_bstore_a",   // the prefix is not at the start
		"TM_BSTORE_a",     // names are lowercase
		"tm_bchat",        // the reserved family's name alone
		"tm_bdnsrecord_z", // a longer word starting with a family's name
	} {
		if rule, ok := ReplayOnly(topic); ok || rule != "" {
			t.Errorf("ReplayOnly(%q) = %q, %v; want none", topic, rule, ok)
		}
	}
}

// No family's prefix is a prefix of another's, so a topic has one rule
// whatever the table's order.
func TestReplayOnlyPrefixesAreDisjoint(t *testing.T) {
	for i, a := range replayOnly {
		for j, b := range replayOnly {
			if i != j && len(b.prefix) >= len(a.prefix) && b.prefix[:len(a.prefix)] == a.prefix {
				t.Errorf("%q is a prefix of %q", a.prefix, b.prefix)
			}
		}
	}
}
