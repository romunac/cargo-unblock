package store

import "testing"

// checkForced explains the world, loads the releases of the crates that move
// too, as main does, and checks those moves.
func checkForced(t *testing.T, w world, extra []string, rust string) Finding {
	t.Helper()
	s := w.load(t)
	findings, err := s.Explain(rust)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(findings), findings)
	}
	missing, err := s.ForcedMoveCrates(findings)
	if err != nil {
		t.Fatal(err)
	}
	more := world{releases: extra}.releasesByCrate(t)
	for _, crate := range missing {
		if err := s.AddReleases(crate, more[crate]); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.CheckForcedMoves(findings, rust); err != nil {
		t.Fatal(err)
	}
	return findings[0]
}

// top 1.0.0 > low 1.0.0 is vulnerable; low 1.0.1 needs mio ^1.2, and helper
// uses the locked mio 1.0.0 too.
func forcedWorld(helperReq string) (world, []string) {
	return world{
		lock:       []string{"local app 0.1.0: top helper", "top 1.0.0: low", "low 1.0.0: mio", "mio 1.0.0", "helper 1.0.0: mio"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1")},
		releases:   []string{"top 1.0.0 1.60: low=^1", "low 1.0.0 1.60: mio=^1.0", "low 1.0.1 1.60: mio=^1.2"},
	}, []string{
		"helper 1.0.0 1.60: mio=" + helperReq,
		"mio 1.0.0 1.60", "mio 1.2.0 1.70", "mio 1.3.0 1.90",
	}
}

// As in helix: signal-hook-mio asks for mio ~1.0, so tokio 1.51.6 cannot have
// mio 1.2.
func TestAMoveThatACrateStayingForbidsIsAClash(t *testing.T) {
	w, extra := forcedWorld("~1.0")
	m := checkForced(t, w, extra, "1.80").AlsoMoves[0]
	check(t, "clash with", m.ClashWith, &Crate{"helper", "1.0.0"})
	check(t, "clash req", m.ClashReq, "~1.0")
}

// As with autocfg in helix: smartstring keeps autocfg 1.3.0 locked, so Cargo
// refuses to move it for faster-hex unless it is moved first.
func TestAVersionThatACrateStayingHoldsMovesFirst(t *testing.T) {
	w, extra := forcedWorld("^1")
	m := checkForced(t, w, extra, "1.80").AlsoMoves[0]
	check(t, "move first", m.MoveFirst, &Change{"mio", "1.0.0", "1.2.0"})
}

func TestAMoveNobodyHoldsIsLeftToCargoUnlessItNeedsANewerRust(t *testing.T) {
	w, extra := forcedWorld("^1")
	w.lock = []string{"local app 0.1.0: top", "top 1.0.0: low", "low 1.0.0: mio", "mio 1.0.0"}
	m := checkForced(t, w, extra, "1.95").AlsoMoves[0]
	check(t, "picks", m.Picks, "1.3.0")
	check(t, "needs rust", m.NeedsRust, "")

	m = checkForced(t, w, extra, "1.80").AlsoMoves[0]
	check(t, "needs rust", m.NeedsRust, "1.90")
	check(t, "fits", m.Fits, "1.2.0")
}
