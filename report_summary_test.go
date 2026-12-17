package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/romunac/cargo-unblock/internal/store"
)

func TestLongReportsEndWithASummary(t *testing.T) {
	finding := func(vulnerable, top string, verdict store.Verdict) store.Finding {
		low := store.Crate{Name: vulnerable, Version: "1.0.0"}
		return store.Finding{
			Advisories: []store.AdvisoryHit{{ID: "RUSTSEC-2026-0001", Summary: "bad", Kind: "vulnerability"}},
			Vulnerable: low, Chain: []store.Crate{{Name: top, Version: "1.0.0"}, low},
			Verdict: verdict, StuckAt: &low,
		}
	}
	report := func(findings ...store.Finding) string {
		t.Helper()
		var out bytes.Buffer
		if err := writeReport(&out, result{Rust: "1.70", RustFrom: "--rust", Findings: findings}); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}

	got := report(finding("a", "x", store.NoFix), finding("a", "y", store.NoFix))
	if strings.Contains(got, "In all:") {
		t.Errorf("one answer block needs no summary, as x and y share it:\n%s", got)
	}

	got = report(finding("a", "x", store.NoFix), finding("b", "x", store.NoFix), finding("c", "x", store.NoFix))
	if !strings.Contains(got, "\nIn all: 3 vulnerable packages, 3 answers: 3 NO FIX.\nChecked for Rust 1.70") {
		t.Errorf("no summary before the footer:\n%s", got)
	}
	if want := "In all: 1 vulnerable package, 2 answers: 2 NO FIX."; summary([]store.Verdict{store.NoFix, store.NoFix}, 1) != want+"\n" {
		t.Errorf("summary = %q, want %q", summary([]store.Verdict{store.NoFix, store.NoFix}, 1), want)
	}
	if got := summary([]store.Verdict{store.NoFix, store.Update, store.Blocked, store.Update}, 3); got != "In all: 3 vulnerable packages, 4 answers: 2 UPDATE, 1 BLOCKED, 1 NO FIX.\n" {
		t.Errorf("summary = %q", got)
	}
}
