package module

import "strings"

// replayOnly names the topic families whose specifications forbid an
// unordered synchronization of unspent outputs: one carries only unspent
// outputs, so it never carries a chain's spent tokens, and it drops what a
// topic manager refuses without retrying it. Each family is a chain of
// tokens, joined by the application's own replay, each token with its
// parent (Replayer). The rule follows the topic name, whichever module
// manages the topic. tm_bchat_ is reserved: the family is bchat's, and a
// host that carries such a topic never synchronizes it unordered, whether
// or not it mounts a module for it.
//
// A family is added here in the change that registers its topics
// (docs/registry.md), and a row is never removed: a host built on an
// earlier table would go on synchronizing the family unordered.
var replayOnly = []struct{ prefix, rule string }{
	{"tm_bsecret_", "bsecret spec section 11.6"},
	{"tm_bstore_", "bstore spec section 12.6"},
	{"tm_bstoreblob_", "bstore spec section 12.6"},
	{"tm_borg_", "borg spec section 11.6"},
	{"tm_bchat_", "reserved for bchat, a chain joined by replay"},
	{"tm_bweb_", "bweb spec section 8"},
	{"tm_bdns_", "bdns spec section 12"},
}

// ReplayOnly reports whether a topic is caught up by its application's own
// replay and never by an unordered synchronization of unspent outputs, and
// the rule that says so. A topic belongs to a family by its prefix, the
// family's name with its trailing underscore.
func ReplayOnly(topic string) (rule string, ok bool) {
	for _, r := range replayOnly {
		if strings.HasPrefix(topic, r.prefix) {
			return r.rule, true
		}
	}
	return "", false
}
