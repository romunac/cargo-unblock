package main

import (
	"strings"
	"testing"

	"github.com/romunac/cargo-unblock/internal/store"
)

func TestCratesThatMoveTooGetACheckLine(t *testing.T) {
	low := store.Crate{Name: "low", Version: "1.0.1"}
	f := store.Finding{
		Vulnerable: store.Crate{Name: "low", Version: "1.0.0"},
		Chain:      []store.Crate{{Name: "low", Version: "1.0.0"}},
		Verdict:    store.Update,
		Changes:    []store.Change{{Crate: "low", From: "1.0.0", To: "1.0.1"}},
		AlsoMoves:  []store.ForcedMove{{By: low, Crate: "mio", Req: "^1.2"}},
	}
	want := "  check     low 1.0.1 needs mio ^1.2, which no locked mio meets, so Cargo moves it too, unchecked\n"
	if got := answer(f, "1.80"); !strings.Contains(got, want) {
		t.Errorf("got:\n%s\nwant a line:\n%s", got, want)
	}
}
