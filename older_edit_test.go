package main

import (
	"strings"
	"testing"

	"github.com/romunac/cargo-unblock/internal/store"
)

// As with geo-types in meilisearch: milli asks for geo-types itself, so going
// back to 0.7.12 works only if its Cargo.toml allows that.
func TestAnOlderDirectDependencyMayNeedCargoToml(t *testing.T) {
	geo := store.Crate{Name: "geo-types", Version: "0.7.17"}
	heapless := store.Crate{Name: "heapless", Version: "0.8.0"}
	f := store.Finding{
		Vulnerable: heapless,
		Chain:      []store.Crate{geo, heapless},
		Verdict:    store.NoFix,
		StuckAt:    &heapless,
		Older:      []store.Change{{Crate: "geo-types", From: "0.7.17", To: "0.7.12"}},
		OlderEdit:  []string{"geo-types"},
	}
	want := "  older     going back avoids it on Rust 1.75, but loses newer fixes: geo-types 0.7.17 -> 0.7.12 if Cargo.toml allows it\n"
	if got := answer(f, "1.75"); !strings.Contains(got, want) {
		t.Errorf("got:\n%s\nwant a line:\n%s", got, want)
	}
}
