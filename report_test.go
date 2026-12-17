package main

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/romunac/cargo-unblock/internal/store"
)

func crate(name, version string) store.Crate { return store.Crate{Name: name, Version: version} }

func TestAnswerLines(t *testing.T) {
	top, low := crate("top", "1.0.0"), crate("low", "1.0.0")
	base := store.Finding{Vulnerable: low, Chain: []store.Crate{top, low}}
	with := func(change func(*store.Finding)) store.Finding {
		f := base
		change(&f)
		return f
	}
	for name, test := range map[string]struct {
		finding store.Finding
		want    string
	}{
		"one update is exact": {with(func(f *store.Finding) {
			f.Verdict = store.Update
			f.Changes = []store.Change{{Crate: "low", From: "1.0.0", To: "1.0.2"}}
		}), "  UPDATE    cargo update low@1.0.0 --precise 1.0.2\n"},
		"several updates pin every release": {with(func(f *store.Finding) {
			f.Verdict = store.Update
			f.Changes = []store.Change{{Crate: "top", From: "1.0.0", To: "1.1.0"}, {Crate: "low", From: "1.0.0", To: "1.2.0"}}
		}), "  UPDATE    cargo update top@1.0.0 --precise 1.1.0\n            cargo update low@1 --precise 1.2.0\n"},
		"an edit pins what it moves": {with(func(f *store.Finding) {
			f.Verdict = store.Edit
			f.NeedsEdit = true
			f.Changes = []store.Change{{Crate: "top", From: "1.0.0", To: "2.0.1"}, {Crate: "low", From: "1.0.0", To: "1.0.2"}}
		}), "  EDIT      top 1.0.0 -> 2.0.1 in Cargo.toml\n  then      cargo update --workspace\n            cargo update top@2 --precise 2.0.1\n            cargo update low@1 --precise 1.0.2\n"},
		"no fixed release": {with(func(f *store.Finding) {
			f.Verdict = store.NoFix
			f.StuckAt = &low
		}), "  NO FIX    no unaffected newer release of low exists\n"},
		"a parent has not adopted the fix": {with(func(f *store.Finding) {
			f.Verdict = store.NoFix
			f.StuckAt = &top
		}), "  NO FIX    no release of top accepts a fixed version yet\n"},
		"older and undeclared": {with(func(f *store.Finding) {
			f.Verdict = store.NoFix
			f.StuckAt = &low
			f.Older = []store.Change{{Crate: "low", From: "1.0.0", To: "0.9.0"}}
			f.Undeclared = []store.Crate{crate("low", "0.9.0")}
		}), "  NO FIX    no unaffected newer release of low exists\n" +
			"  older     going back avoids it on Rust 1.70, but loses newer fixes: low 1.0.0 -> 0.9.0\n" +
			"  check     low 0.9.0 declares no Rust version, so it may not build on 1.70\n"},
		"blocked without an edit": {with(func(f *store.Finding) {
			f.Verdict = store.Blocked
			f.NeedsRust = "1.80"
			blocker := crate("low", "1.0.2")
			f.BlockedBy = &blocker
			f.Changes = []store.Change{{Crate: "low", From: "1.0.0", To: "1.0.2"}}
		}), "  BLOCKED   low 1.0.2 declares Rust 1.80\n  smallest  Rust 1.70 -> at least 1.80\n"},
	} {
		t.Run(name, func(t *testing.T) {
			if got := answer(test.finding, "1.70"); got != test.want {
				t.Errorf("got:\n%s\nwant:\n%s", got, test.want)
			}
		})
	}
}

func report(t *testing.T, tops ...string) string {
	t.Helper()
	low := crate("low", "1.0.0")
	r := result{Rust: "1.70", RustFrom: "--rust", AdvisoriesDownloaded: time.Date(2026, 12, 17, 3, 4, 0, 0, time.UTC)}
	for _, top := range tops {
		r.Findings = append(r.Findings, store.Finding{
			Advisories: []store.AdvisoryHit{{ID: "RUSTSEC-2026-0001", Summary: "bad", Kind: "vulnerability"}},
			Vulnerable: low, Chain: []store.Crate{crate(top, "1.0.0"), low},
			Verdict: store.NoFix, StuckAt: &low,
		})
	}
	var out bytes.Buffer
	if err := writeReport(&out, r); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

func TestReportGroupsDirectDependenciesWithTheSameAnswer(t *testing.T) {
	got := report(t, "a", "b", "c", "d", "e")
	want := "low 1.0.0\n" +
		"  RUSTSEC-2026-0001 (vulnerability, no fixed version): bad\n" +
		"  chain     a 1.0.0 > low 1.0.0\n" +
		"  chain     b 1.0.0 > low 1.0.0\n" +
		"  chain     c 1.0.0 > low 1.0.0\n" +
		"            and through 2 more direct dependencies\n" +
		"  NO FIX    no unaffected newer release of low exists\n" +
		"\nChecked for Rust 1.70 (from --rust) with advisories downloaded 2026-12-17 03:04 UTC.\n"
	if !strings.HasPrefix(got, want) {
		t.Errorf("got:\n%s\nwant it to start with:\n%s", got, want)
	}
	if got := report(t, "a", "b", "c", "d"); !strings.Contains(got, "and through 1 more direct dependency\n") {
		t.Errorf("one more chain is not singular:\n%s", got)
	}
}
