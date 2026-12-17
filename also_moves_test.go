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

func TestCheckedMovesSayWhatCargoDoes(t *testing.T) {
	by := store.Crate{Name: "tokio", Version: "1.51.6"}
	helper := store.Crate{Name: "signal-hook-mio", Version: "0.2.4"}
	for name, test := range map[string]struct {
		move store.ForcedMove
		want string
	}{
		"clash": {store.ForcedMove{By: by, Crate: "mio", Req: "^1.2.0", Checked: true, ClashWith: &helper, ClashReq: "~1.0"},
			"  check     tokio 1.51.6 needs mio ^1.2.0, but signal-hook-mio 0.2.4 asks for ~1.0, so Cargo refuses this update\n"},
		"move first": {store.ForcedMove{By: by, Crate: "mio", Req: "^1.2.0", Checked: true, MoveFirst: &store.Change{Crate: "mio", From: "1.0.2", To: "1.2.0"}},
			"  check     tokio 1.51.6 needs mio ^1.2.0, and other crates keep mio 1.0.2 locked, so move it first:\n" +
				"            cargo update mio@1.0.2 --precise 1.2.0\n"},
		"pin an older one": {store.ForcedMove{By: by, Crate: "mio", Req: "^1.2.0", Checked: true, Picks: "1.3.0", NeedsRust: "1.90", Fits: "1.2.0"},
			"  check     tokio 1.51.6 needs mio ^1.2.0: Cargo picks 1.3.0, which declares Rust 1.90, so pin an older one:\n" +
				"            cargo update mio@1 --precise 1.2.0\n"},
		"nothing fits": {store.ForcedMove{By: by, Crate: "mio", Req: "^1.2.0", Checked: true, Picks: "1.2.0", NeedsRust: "1.90"},
			"  check     tokio 1.51.6 needs mio ^1.2.0, and every such release needs a newer Rust than 1.80: mio 1.2.0 declares 1.90\n"},
		"nothing to say":                   {store.ForcedMove{By: by, Crate: "mio", Req: "^1.2.0", Checked: true, Picks: "1.2.0"}, ""},
		"a new crate that was not checked": {store.ForcedMove{By: by, Crate: "adapter", Req: "^1", New: true}, ""},
	} {
		var b strings.Builder
		forcedMoveLines(func(label, text string) { writeLine(&b, label, text) }, test.move, "1.80")
		if b.String() != test.want {
			t.Errorf("%s:\n got %q\nwant %q", name, b.String(), test.want)
		}
	}
}

func TestGoingBackSaysWhatItAdds(t *testing.T) {
	getrandom := store.Crate{Name: "getrandom", Version: "0.3.3"}
	f := store.Finding{
		Vulnerable: store.Crate{Name: "low", Version: "1.0.0"},
		Chain:      []store.Crate{getrandom, {Name: "low", Version: "1.0.0"}},
		Verdict:    store.NoFix,
		StuckAt:    &store.Crate{Name: "low", Version: "1.0.0"},
		Older:      []store.Change{{Crate: "getrandom", From: "0.3.4", To: "0.3.3"}},
		OlderAlsoMoves: []store.ForcedMove{{By: getrandom, Crate: "wasi", Req: "^0.14.0", New: true,
			Checked: true, Picks: "0.14.7", NeedsRust: "1.82.0", Fits: "0.14.2"}},
	}
	want := "  older     going back avoids it on Rust 1.70, but loses newer fixes: getrandom 0.3.4 -> 0.3.3\n" +
		"  check     getrandom 0.3.3 needs wasi ^0.14.0: Cargo picks 0.14.7, which declares Rust 1.82.0, so pin an older one:\n" +
		"            cargo update wasi@0.14 --precise 0.14.2\n"
	if got := answer(f, "1.70"); !strings.Contains(got, want) {
		t.Errorf("got:\n%s\nwant lines:\n%s", got, want)
	}
}

func TestOnePinPerCrate(t *testing.T) {
	pin := func(by string) store.ForcedMove {
		return store.ForcedMove{By: store.Crate{Name: by, Version: "1.0.0"}, Crate: "native-tls", Req: "^0.2",
			Checked: true, Picks: "0.2.18", NeedsRust: "1.80", Fits: "0.2.13"}
	}
	var b strings.Builder
	movesLines(func(label, text string) { writeLine(&b, label, text) }, []store.ForcedMove{pin("reqwest"), pin("hyper-tls")}, "1.75")
	if got := strings.Count(b.String(), "cargo update native-tls@0.2 --precise 0.2.13"); got != 1 {
		t.Errorf("the pin shows %d times, want once:\n%s", got, b.String())
	}
}

func TestALinksClashSaysWhichVersionStays(t *testing.T) {
	by := store.Crate{Name: "tikv-jemalloc-ctl", Version: "0.8.0"}
	allocator := store.Crate{Name: "tikv-jemallocator", Version: "0.7.0"}
	var b strings.Builder
	movesLines(func(label, text string) { writeLine(&b, label, text) }, []store.ForcedMove{{By: by, Crate: "tikv-jemalloc-sys",
		Req: "^0.8.0", Checked: true, ClashWith: &allocator, ClashReq: "0.7.1", ClashLinks: "jemalloc"}}, "1.75")
	want := "  check     tikv-jemalloc-ctl 0.8.0 needs tikv-jemalloc-sys ^0.8.0, but tikv-jemallocator 0.7.0 keeps tikv-jemalloc-sys 0.7.1, " +
		"which links \"jemalloc\" too, so Cargo refuses this update\n"
	if b.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}
