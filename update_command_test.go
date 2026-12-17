package main

import (
	"slices"
	"testing"

	"github.com/romunac/cargo-unblock/internal/store"
)

func TestUpdateCommandsPinEveryRelease(t *testing.T) {
	for name, test := range map[string]struct {
		changes []store.Change
		want    []string
	}{
		"one crate": {
			[]store.Change{{Crate: "rustix", From: "1.1.4", To: "1.1.6"}},
			[]string{"cargo update rustix@1.1.4 --precise 1.1.6"},
		},
		// As in bat: defmt 1.1.1 needs defmt-macros =1.1.1, so the first command
		// already moves it, and the second has to match it at either version.
		"a crate and the one below it": {
			[]store.Change{{Crate: "defmt", From: "1.1.0", To: "1.1.1"}, {Crate: "defmt-macros", From: "1.1.0", To: "1.1.1"}},
			[]string{"cargo update defmt@1.1.0 --precise 1.1.1", "cargo update defmt-macros@1 --precise 1.1.1"},
		},
		"zero major versions": {
			[]store.Change{{Crate: "a", From: "0.3.1", To: "0.3.4"}, {Crate: "b", From: "0.2.9", To: "0.2.10"}, {Crate: "c", From: "0.0.3", To: "0.0.4"}},
			[]string{"cargo update a@0.3.1 --precise 0.3.4", "cargo update b@0.2 --precise 0.2.10", "cargo update c@0.0.3 --precise 0.0.4"},
		},
		"a move to another line keeps the exact version": {
			[]store.Change{{Crate: "a", From: "2.0.0", To: "2.1.0"}, {Crate: "getrandom", From: "0.3.4", To: "0.4.1"}},
			[]string{"cargo update a@2.0.0 --precise 2.1.0", "cargo update getrandom@0.3.4 --precise 0.4.1"},
		},
		"a pre-release keeps the exact version": {
			[]store.Change{{Crate: "a", From: "2.0.0", To: "2.1.0"}, {Crate: "b", From: "1.0.0-rc.1", To: "1.0.0-rc.2"}},
			[]string{"cargo update a@2.0.0 --precise 2.1.0", "cargo update b@1.0.0-rc.1 --precise 1.0.0-rc.2"},
		},
	} {
		if got := updateCommands(test.changes); !slices.Equal(got, test.want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, test.want)
		}
	}
}
