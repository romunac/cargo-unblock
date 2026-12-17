package cargover

import (
	"slices"
	"testing"
)

func TestSortKeyFollowsSemverPrecedence(t *testing.T) {
	// Ascending order, from the semver 2.0 specification plus numeric edge cases.
	ordered := []string{
		"0.0.0-0", "0.0.0", "0.9.4", "0.10.0",
		"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-alpha-x",
		"1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "2.0.0",
	}
	keys := make([]string, len(ordered))
	for i, v := range ordered {
		key, err := SortKey(v)
		if err != nil {
			t.Fatalf("SortKey(%q): %v", v, err)
		}
		keys[i] = key
	}
	if !slices.IsSorted(keys) {
		t.Errorf("keys are not ascending: %q", keys)
	}
}

func TestSortKeyIgnoresBuildMetadata(t *testing.T) {
	a, _ := SortKey("1.2.3")
	b, err := SortKey("1.2.3+zstd.1.5-x")
	if err != nil || a != b {
		t.Errorf("got %q and %q (err %v), want equal keys", a, b, err)
	}
	if IsPrerelease("1.2.3+zstd-x") {
		t.Error("build metadata was read as a pre-release")
	}
}

func TestSortKeyRejectsInvalidVersions(t *testing.T) {
	for _, v := range []string{"", "1", "1.2", "1.2.x", "1.2.3.4", "1.2.3-", "a.b.c", "-1.0.0"} {
		if _, err := SortKey(v); err == nil {
			t.Errorf("SortKey(%q) succeeded, want an error", v)
		}
	}
}

func TestMatches(t *testing.T) {
	tests := []struct {
		req, version string
		want         bool
	}{
		// A bare requirement is a caret requirement in Cargo.
		{"1.2", "1.9.0", true},
		{"1.2", "2.0.0", false},
		{"1.2", "1.1.9", false},
		{"^0.8", "0.8.17", true},
		{"^0.8", "0.9.4", false},
		{"^0.9.4", "0.9.3", false},
		{"^0.9.4", "0.9.4", true},
		{"^0.0.3", "0.0.3", true},
		{"^0.0.3", "0.0.4", false},
		{"^0.0", "0.0.9", true},
		{"^0.0", "0.1.0", false},
		{"^0", "0.9.0", true},
		{"^0", "1.0.0", false},
		{"~1.2.3", "1.2.9", true},
		{"~1.2.3", "1.3.0", false},
		{"~1.2", "1.2.0", true},
		{"~1", "1.9.0", true},
		{"~1", "2.0.0", false},
		{"*", "7.1.2", true},
		{"1.*", "1.9.9", true},
		{"1.*", "2.0.0", false},
		{"1.2.*", "1.2.7", true},
		{"1.2.*", "1.3.0", false},
		{"=1.2.3", "1.2.3", true},
		{"=1.2.3", "1.2.4", false},
		{"=1.2", "1.2.9", true},
		{">=1.2, <1.5", "1.4.9", true},
		{">=1.2, <1.5", "1.5.0", false},
		{">1.2", "1.2.9", false},
		{">1.2", "1.3.0", true},
		{"<=1.2", "1.2.9", true},
		{"<=1.2", "1.3.0", false},
		{">= 1.2.3", "1.2.3", true},
		{"=1.2.3", "1.2.3+build.5", true},
		// Pre-releases match only when a comparator names the same base version.
		{"^1.0", "1.5.0-rc.1", false},
		{"*", "1.0.0-rc.1", false},
		{"^1.0.0-rc.1", "1.0.0-rc.2", true},
		{"^1.0.0-rc.1", "1.0.0", true},
		{"^1.0.0-rc.1", "1.1.0-rc.1", false},
		{"=1.0.0-rc.1", "1.0.0-rc.1", true},
		{"=1.0.0-rc.1", "1.0.0-rc.1.5", false},
	}
	for _, tt := range tests {
		got, err := Matches(tt.req, tt.version)
		if err != nil {
			t.Errorf("Matches(%q, %q): %v", tt.req, tt.version, err)
		} else if got != tt.want {
			t.Errorf("Matches(%q, %q) = %v, want %v", tt.req, tt.version, got, tt.want)
		}
	}
}

func TestMatchesRejectsInvalidRequirements(t *testing.T) {
	for _, req := range []string{"", "nope", ">=", "1.2.3.4", "1.2,,1.3", "1.*.3"} {
		if _, err := Matches(req, "1.0.0"); err == nil {
			t.Errorf("Matches(%q) succeeded, want an error", req)
		}
	}
}

func TestRustNumber(t *testing.T) {
	order := []string{"1", "1.61.0", "1.88", "1.93", "1.93.1", "1.95", "1.100"}
	previous := -1
	for _, v := range order {
		n, err := RustNumber(v)
		if err != nil || n <= previous {
			t.Errorf("RustNumber(%q) = %d, %v; want more than %d", v, n, err, previous)
		}
		previous = n
	}
	for _, v := range []string{"", "stable", "nightly-2026-01-01", "1.2.3.4", "1.5000"} {
		if _, err := RustNumber(v); err == nil {
			t.Errorf("RustNumber(%q) succeeded, want an error", v)
		}
	}
}

func BenchmarkMatches(b *testing.B) {
	reqs := []string{"^1.2", ">=0.8, <0.10", "~1.2.3", "=2.0.0-rc.1", "0.4"}
	versions := []string{"1.2.9", "0.9.4", "1.2.7", "2.0.0-rc.1", "0.4.20"}
	for b.Loop() {
		for i := range reqs {
			if _, err := Matches(reqs[i], versions[i]); err != nil {
				b.Fatal(err)
			}
		}
	}
}
