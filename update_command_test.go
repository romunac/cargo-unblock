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
			[]string{"cargo update a@0.3.1 --precise 0.3.4", "cargo update b@0.2 --precise 0.2.10", "cargo update c@0.0.4 --precise 0.0.4"},
		},
		// As in lapce: png 0.17.14 needs miniz_oxide 0.8, which Cargo adds next to
		// the 0.7.1 that backtrace still uses, so the new line is the one to pin.
		"a move to another line names the new line": {
			[]store.Change{{Crate: "png", From: "0.17.10", To: "0.17.14"}, {Crate: "miniz_oxide", From: "0.7.1", To: "0.8.0"}},
			[]string{"cargo update png@0.17.10 --precise 0.17.14", "cargo update miniz_oxide@0.8 --precise 0.8.0"},
		},
		// As in qdrant: the spec with the old build metadata no longer matches once
		// zstd has moved zstd-sys.
		"build metadata": {
			[]store.Change{{Crate: "zstd-safe", From: "7.2.4", To: "7.4.2"}, {Crate: "zstd-sys", From: "2.1.3+zstd.1.5.7", To: "2.2.0+zstd.1.6.0"}},
			[]string{"cargo update zstd-safe@7.2.4 --precise 7.4.2", "cargo update zstd-sys@2 --precise 2.2.0+zstd.1.6.0"},
		},
		"a pre-release keeps the exact version": {
			[]store.Change{{Crate: "a", From: "2.0.0", To: "2.1.0"}, {Crate: "b", From: "1.0.0-rc.1", To: "1.0.0-rc.2"}},
			[]string{"cargo update a@2.0.0 --precise 2.1.0", "cargo update b@1.0.0-rc.1 --precise 1.0.0-rc.2"},
		},
	} {
		if got := updateCommands(test.changes, false); !slices.Equal(got, test.want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, test.want)
		}
	}
}

// As with clap in tikv: after the edit to "4.1.12", an old Cargo picks clap
// 4.6.10, which needs Rust 1.85, so the release that was checked is pinned.
func TestAnEditPinsEveryReleaseItMoves(t *testing.T) {
	got := updateCommands([]store.Change{
		{Crate: "clap", From: "3.2.25", To: "4.1.12"},
		{Crate: "clap_derive", From: "3.2.25", To: "4.1.12"},
		{Crate: "pre", From: "1.0.0", To: "2.0.0-rc.1"},
	}, true)
	want := []string{
		"cargo update clap@4 --precise 4.1.12",
		"cargo update clap_derive@4 --precise 4.1.12",
		"cargo update pre --precise 2.0.0-rc.1",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}
