package store

import (
	"strings"
	"testing"
)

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

// As with autocfg in helix: faster-hex 0.10.0 did not use autocfg, so updating
// it does not free the autocfg 1.3.0 that smartstring uses, and Cargo refuses
// to move it unless it is moved first.
func TestAVersionTheUpdateDoesNotFreeMovesFirst(t *testing.T) {
	w, extra := forcedWorld("^1")
	w.lock = []string{"local app 0.1.0: top helper", "top 1.0.0: low", "low 1.0.0", "mio 1.0.0", "helper 1.0.0: mio"}
	w.releases = []string{"top 1.0.0 1.60: low=^1", "low 1.0.0 1.60", "low 1.0.1 1.60: mio=^1.2"}
	m := checkForced(t, w, extra, "1.80").AlsoMoves[0]
	check(t, "move first", m.MoveFirst, &Change{"mio", "1.0.0", "1.2.0"})
}

// As with pkg-config in lapce: after zstd 0.11 -> 0.13 in Cargo.toml, cargo
// update --workspace moves pkg-config 0.3.25 by itself, so a command to move it
// first would name a version that is gone.
func TestNothingMovesFirstAfterAnEdit(t *testing.T) {
	w, extra := forcedWorld("^1")
	w.lock = []string{"local app 0.1.0: top helper", "top 1.0.0: low", "low 1.0.0", "mio 1.0.0", "helper 1.0.0: mio"}
	w.releases = []string{"top 1.0.0 1.60: low==1.0.0", "top 2.0.0 1.60: low=^1.0.1", "low 1.0.0 1.60", "low 1.0.1 1.60: mio=^1.2"}
	f := checkForced(t, w, extra, "1.80")
	check(t, "verdict", f.Verdict, Edit)
	m := f.AlsoMoves[0]
	check(t, "move first", m.MoveFirst, (*Change)(nil))
	check(t, "picks", m.Picks, "1.3.0")
	check(t, "fits", m.Fits, "1.2.0")
}

// As with percent-encoding in lapce: form_urlencoded used it before, so
// updating it frees the version, and Cargo moves it as long as every crate
// that uses it accepts the new one.
func TestAVersionTheUpdateFreesMovesWithIt(t *testing.T) {
	w, extra := forcedWorld("^1")
	m := checkForced(t, w, extra, "1.80").AlsoMoves[0]
	check(t, "move first", m.MoveFirst, (*Change)(nil))
	check(t, "picks", m.Picks, "1.3.0")
	check(t, "fits", m.Fits, "1.2.0")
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

// As with url in lapce: url 2.5.9 needs form_urlencoded ^1.2.3 and
// percent-encoding ^2.3.2. form_urlencoded moves too, so it does not hold
// percent-encoding back.
func TestACrateThatMovesTooHoldsNothing(t *testing.T) {
	s := world{
		lock: []string{
			"local app 0.1.0: url", "url 2.5.4: form pct", "form 1.2.1: pct", "pct 2.3.1",
		},
		advisories: []Advisory{vulnerable("url", "0.0.0-0", "2.5.9")},
		releases:   []string{"url 2.5.4 1.60: form=^1.2.1 pct=^2.3.1", "url 2.5.9 1.60: form=^1.2.3 pct=^2.3.2"},
	}
	f := checkForced(t, s, []string{
		"form 1.2.1 1.60: pct=^2.3.1", "form 1.2.3 1.60: pct=^2.3.2", "pct 2.3.1 1.60", "pct 2.3.2 1.60",
	}, "1.80")
	for _, m := range f.AlsoMoves {
		check(t, m.Crate+" move first", m.MoveFirst, (*Change)(nil))
		check(t, m.Crate+" picks", m.Picks != "", true)
	}
}

// As with idna 1.0.3, which adds idna_adapter: Cargo before 1.84 takes
// idna_adapter 1.2.2, which needs Rust 1.86, where 1.2.0 would fit.
func TestANewCrateThatNeedsANewerRustGetsAPin(t *testing.T) {
	f := checkForced(t, world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1")},
		releases:   []string{"top 1.0.0 1.60: low=^1", "low 1.0.0 1.60", "low 1.0.1 1.60: adapter=^1 ?optional-new=^1"},
	}, []string{"adapter 1.0.0 1.60", "adapter 1.2.0 1.90"}, "1.80")
	check(t, "also moves", len(f.AlsoMoves), 1)
	m := f.AlsoMoves[0]
	check(t, "new", m.New, true)
	check(t, "picks", m.Picks, "1.2.0")
	check(t, "needs rust", m.NeedsRust, "1.90")
	check(t, "fits", m.Fits, "1.0.0")
}

// As faster-hex 0.10.1 brings defmt through its default features in helix.
func TestANewOptionalCrateOnByDefaultGetsAPin(t *testing.T) {
	f := checkForced(t, world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1")},
		releases:   []string{"top 1.0.0 1.60: low=^1", "low 1.0.0 1.60", "low 1.0.1 1.60: +adapter=^1 ?off=^1"},
	}, []string{"adapter 1.0.0 1.60", "adapter 1.2.0 1.90", "off 1.0.0 1.90"}, "1.80")
	check(t, "also moves", len(f.AlsoMoves), 1)
	m := f.AlsoMoves[0]
	check(t, "crate", m.Crate, "adapter")
	check(t, "new", m.New, true)
	check(t, "fits", m.Fits, "1.0.0")
}

// As getrandom 0.3.3 adds wasi 0.14, whose newest release needs Rust 1.82, when
// going back avoids an advisory in qdrant at Rust 1.70.
func TestGoingBackChecksWhatItAdds(t *testing.T) {
	f := checkForced(t, world{
		lock:       []string{"local app 0.1.0: top", "top 1.3.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "1.0.0", "1.0.3")},
		releases: []string{"top 1.2.0 1.60: adapter=^1", "top 1.3.0 1.60: low=^1",
			"low 1.0.0 1.60", "low 1.0.3 1.90"},
	}, []string{"adapter 1.0.0 1.60", "adapter 1.2.0 1.90"}, "1.70")
	check(t, "older", f.Older, []Change{{"top", "1.3.0", "1.2.0"}})
	check(t, "also moves", len(f.AlsoMoves), 0)
	check(t, "older also moves", len(f.OlderAlsoMoves), 1)
	m := f.OlderAlsoMoves[0]
	check(t, "by", m.By, Crate{"top", "1.2.0"})
	check(t, "new", m.New, true)
	check(t, "fits", m.Fits, "1.0.0")
}

// As tikv-jemalloc-sys in qdrant: tikv-jemalloc-ctl 0.8 asks for sys 0.8, but
// tikv-jemallocator stays and keeps sys 0.7, and both link "jemalloc".
func TestTwoLinesThatLinkTheSameLibraryClash(t *testing.T) {
	for name, links := range map[string]string{"same library": " links=jemalloc", "no library": "", "another library": " links=ring_core"} {
		t.Run(name, func(t *testing.T) {
			f := checkForced(t, world{
				lock: []string{"local app 0.1.0: top alloc", "top 1.0.0: low sys", "low 1.0.0",
					"sys 0.7.1", "alloc 0.7.0: sys"},
				advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1")},
				releases: []string{"top 1.0.0 1.60: low==1.0.0 sys=^0.7", "top 1.1.0 1.60: low=^1.0.1 sys=^0.8",
					"low 1.0.0 1.60", "low 1.0.1 1.60"},
			}, []string{"sys 0.7.1 1.60" + links, "sys 0.8.0 1.60" + strings.ReplaceAll(links, "ring_core", "ring_core_0_8"),
				"alloc 0.7.0 1.60: sys=^0.7"}, "1.80")
			if len(f.AlsoMoves) != 1 {
				t.Fatalf("also moves: %+v in %+v", f.AlsoMoves, f)
			}
			m := f.AlsoMoves[0]
			if name != "same library" {
				check(t, "clash with", m.ClashWith, (*Crate)(nil))
				return
			}
			check(t, "clash with", m.ClashWith, &Crate{"alloc", "0.7.0"})
			check(t, "keeps", m.ClashReq, "0.7.1")
			check(t, "links", m.ClashLinks, "jemalloc")
		})
	}
}

// As in lapce: reqwest asks tower-http for "follow-redirect", which turns on
// its optional tower, a crate the lockfile does not have yet.
func TestAFeatureADependentAsksForBringsItsOptionalCrate(t *testing.T) {
	w := world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1")},
		releases:   []string{"top 1.0.0 1.60: low=^1", "low 1.0.0 1.60", "low 1.0.1 1.60: adapter=^1[redirect]"},
	}
	extra := world{releases: []string{
		"adapter 1.0.0 1.60: ?tower=^1 ?unasked=^1 !redirect=tower",
		"tower 1.0.0 1.60", "tower 1.1.0 1.90", "unasked 1.0.0 1.90",
	}}.releasesByCrate(t)
	s := w.load(t)
	findings, err := s.Explain("1.80")
	if err != nil {
		t.Fatal(err)
	}
	loaded := map[string]bool{}
	for round := 0; round < 3; round++ {
		missing, err := s.ForcedMoveCrates(findings)
		if err != nil {
			t.Fatal(err)
		}
		for _, crate := range missing {
			if !loaded[crate] {
				loaded[crate] = true
				if err := s.AddReleases(crate, extra[crate]); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := s.CheckForcedMoves(findings, "1.80"); err != nil {
			t.Fatal(err)
		}
		if more, err := s.FollowMoves(findings); err != nil {
			t.Fatal(err)
		} else if !more {
			break
		}
	}
	moves := findings[0].AlsoMoves
	check(t, "also moves", len(moves), 2)
	check(t, "first", moves[0].Crate, "adapter")
	m := moves[1]
	check(t, "crate", m.Crate, "tower")
	check(t, "by", m.By.Name, "adapter")
	check(t, "new", m.New, true)
	check(t, "needs rust", m.NeedsRust, "1.90")
	check(t, "fits", m.Fits, "1.0.0")
}
