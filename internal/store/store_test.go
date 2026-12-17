package store

import (
	"reflect"
	"strings"
	"testing"

	"github.com/romunac/cargo-unblock/internal/lockfile"
)

// world is a small lockfile, advisory and registry. Each package is
// "name version: dep dep"; a "local" prefix marks a workspace member. Each
// release is "name version rust: dep=req dep=req", with "-" for no declared Rust
// version and a "yanked" prefix for yanked ones. A dependency written
// "?key:dep=req" is optional and renamed to key in Cargo.toml; both parts are
// optional.
type world struct {
	lock       []string
	advisories []Advisory
	releases   []string
	builds     []Build
}

func vulnerable(crate string, events ...string) Advisory {
	a := Advisory{ID: "RUSTSEC-2026-0001", Summary: "bad", Crate: crate}
	for i := 0; i < len(events); i += 2 {
		a.Ranges = append(a.Ranges, Range{Introduced: events[i], Fixed: events[i+1]})
	}
	return a
}

func (w world) explain(t *testing.T, rust string) []Finding {
	t.Helper()
	findings, err := w.load(t).Explain(rust)
	if err != nil {
		t.Fatal(err)
	}
	return findings
}

// load fills a store with the world.
func (w world) load(t *testing.T) *Store {
	t.Helper()
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	var packages []lockfile.Package
	position := map[string]int{}
	for i, line := range w.lock {
		head, _, _ := strings.Cut(line, ":")
		head, local := strings.CutPrefix(head, "local ")
		name, version, _ := strings.Cut(head, " ")
		packages = append(packages, lockfile.Package{Name: name, Version: version, FromCratesIO: !local})
		position[name+"@"+version] = i
		if _, taken := position[name]; !taken {
			position[name] = i
		}
	}
	for i, line := range w.lock {
		_, deps, _ := strings.Cut(line, ":")
		for _, dep := range strings.Fields(deps) {
			target, ok := position[dep]
			if !ok {
				t.Fatalf("unknown package %q", dep)
			}
			packages[i].Dependencies = append(packages[i].Dependencies, target)
		}
	}
	if err := s.AddPackages(packages); err != nil {
		t.Fatal(err)
	}
	if err := s.AddAdvisories(w.advisories); err != nil {
		t.Fatal(err)
	}
	for crate, releases := range w.releasesByCrate(t) {
		if err := s.AddReleases(crate, releases); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.AddBuilds(w.builds); err != nil {
		t.Fatal(err)
	}
	return s
}

func (w world) releasesByCrate(t *testing.T) map[string][]Release {
	t.Helper()
	crates := map[string][]Release{}
	for _, line := range w.releases {
		head, deps, _ := strings.Cut(line, ":")
		head, yanked := strings.CutPrefix(head, "yanked ")
		f := strings.Fields(head)
		r := Release{Version: f[1], RustVersion: strings.TrimPrefix(f[2], "-"), Yanked: yanked}
		if len(f) > 3 {
			r.Links = strings.TrimPrefix(f[3], "links=")
		}
		for _, dep := range strings.Fields(deps) {
			if turns, ok := strings.CutPrefix(dep, "!"); ok { // !feature=key: turning on feature turns on key
				feature, key, _ := strings.Cut(turns, "=")
				if r.Turns == nil {
					r.Turns = map[string][]string{}
				}
				r.Turns[feature] = append(r.Turns[feature], key)
				continue
			}
			dep, asked, _ := strings.Cut(strings.TrimSuffix(dep, "]"), "[") // the features asked for
			dep, optional := strings.CutPrefix(dep, "?")
			dep, byDefault := strings.CutPrefix(dep, "+") // optional, on by default
			name, req, _ := strings.Cut(dep, "=")
			key, crate, renamed := strings.Cut(name, ":")
			if !renamed {
				crate = key
			}
			requirement := Requirement{Crate: crate, Req: req, Key: key, Optional: optional || byDefault, ByDefault: byDefault}
			if asked != "" {
				requirement.Features = strings.Split(asked, ",")
			}
			r.Dependencies = append(r.Dependencies, requirement)
		}
		crates[f[0]] = append(crates[f[0]], r)
	}
	return crates
}

func (w world) explainOne(t *testing.T, rust string) Finding {
	t.Helper()
	findings := w.explain(t, rust)
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(findings), findings)
	}
	return findings[0]
}

func check[T any](t *testing.T, what string, got, want T) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %+v, want %+v", what, got, want)
	}
}

func TestUpdateWhenTheFixFitsTheChain(t *testing.T) {
	f := world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.2")},
		releases:   []string{"top 1.0.0 1.60: low=^1.0", "low 1.0.0 1.60", "low 1.0.2 1.60", "low 1.0.3 1.60"},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, Update)
	check(t, "changes", f.Changes, []Change{{Crate: "low", From: "1.0.0", To: "1.0.2"}})
	check(t, "chain", f.Chain, []Crate{{"top", "1.0.0"}, {"low", "1.0.0"}})
	check(t, "fixed in", f.Advisories[0].FixedIn, "1.0.2")
	check(t, "required by", f.RequiredBy, []string{"app"})
}

func TestEditWhenADirectDependencyMustJump(t *testing.T) {
	f := world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "2.0.0")},
		releases:   []string{"top 1.0.0 1.60: low=^1", "top 1.1.0 1.60: low=^1", "top 2.0.0 1.65: low=^2", "low 1.0.0 1.60", "low 2.0.0 1.60"},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, Edit)
	check(t, "changes", f.Changes, []Change{{"top", "1.0.0", "2.0.0"}, {"low", "1.0.0", "2.0.0"}})
}

func TestBlockedNamesTheLowestCompilerAndItsCause(t *testing.T) {
	f := world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "2.0.0")},
		releases: []string{
			"top 1.0.0 1.60: low=^1", "top 2.0.0 1.95: low=^2", "top 3.0.0 1.97: low=^2",
			"low 1.0.0 1.60", "low 2.0.0 1.80",
		},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, Blocked)
	check(t, "needs", f.NeedsRust, "1.95")
	check(t, "blocked by", f.BlockedBy, &Crate{"top", "2.0.0"})
	check(t, "needs manifest edit", f.NeedsEdit, true)
}

func TestNoFixWhenNothingFixedWasReleased(t *testing.T) {
	f := world{
		lock:       []string{"local app 0.1.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "")},
		releases:   []string{"low 1.0.0 1.60", "low 1.1.0 1.60"},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, NoFix)
	check(t, "stuck at", f.StuckAt, &Crate{"low", "1.0.0"})
}

func TestNoFixWhenAParentHasNotAdoptedIt(t *testing.T) {
	f := world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: mid", "mid 1.0.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "2.0.0")},
		releases:   []string{"top 1.0.0 1.60: mid=^1", "mid 1.0.0 1.60: low=^1", "mid 1.1.0 1.60: low=^1", "low 1.0.0 1.60", "low 2.0.0 1.60"},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, NoFix)
	check(t, "stuck at", f.StuckAt, &Crate{"mid", "1.0.0"})
	check(t, "fixed in", f.Advisories[0].FixedIn, "2.0.0")
}

// As with pin-utils in nushell: it is unmaintained with no replacement, but
// nix 0.31.4 drops it. gatekeeper only accepts nix 0.26, so that is where the
// fix stops, not at pin-utils.
func TestNoFixNamesWhereADroppedDependencyStops(t *testing.T) {
	f := world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: mid", "mid 1.0.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "")},
		releases:   []string{"top 1.0.0 1.60: mid=^1", "top 1.1.0 1.60: mid=^1", "mid 1.0.0 1.60: low=^1", "mid 2.0.0 1.60", "low 1.0.0 1.60"},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, NoFix)
	check(t, "stuck at", f.StuckAt, &Crate{"top", "1.0.0"})
}

func TestDroppingTheDependencyIsAFix(t *testing.T) {
	f := world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "")},
		releases:   []string{"top 1.0.0 1.60: low=^1", "top 1.1.0 1.60", "low 1.0.0 1.60"},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, Update)
	check(t, "changes", f.Changes, []Change{{"top", "1.0.0", "1.1.0"}})
}

func TestEveryRouteToTheVulnerableCrateMustBeFixed(t *testing.T) {
	// top reaches low through left and right; right's fixed release needs 1.90.
	f := world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: left right", "left 1.0.0: low", "right 1.0.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "2.0.0")},
		releases: []string{
			"top 1.0.0 1.60: left=^1 right=^1",
			"left 1.0.0 1.60: low=^1", "left 1.1.0 1.60: low=^2",
			"right 1.0.0 1.60: low=^1", "right 1.1.0 1.90: low=^2",
			"low 1.0.0 1.60", "low 2.0.0 1.60",
		},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, Blocked)
	check(t, "needs", f.NeedsRust, "1.90")
	check(t, "blocked by", f.BlockedBy, &Crate{"right", "1.1.0"})
	check(t, "needs manifest edit", f.NeedsEdit, false)
}

func TestEachDirectDependencyGetsItsOwnVerdict(t *testing.T) {
	findings := world{
		lock:       []string{"local app 0.1.0: one two", "one 1.0.0: low", "two 1.0.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "2.0.0")},
		releases: []string{
			"one 1.0.0 1.60: low=^1", "one 1.1.0 1.60: low=^2",
			"two 1.0.0 1.60: low=^1", "low 1.0.0 1.60", "low 2.0.0 1.60",
		},
	}.explain(t, "1.70")
	got := map[string]Verdict{}
	for _, f := range findings {
		got[f.Chain[0].Name] = f.Verdict
	}
	check(t, "verdicts", got, map[string]Verdict{"one": Update, "two": NoFix})
}

func ids(f Finding) []string {
	var all []string
	for _, a := range f.Advisories {
		all = append(all, a.ID)
	}
	return all
}

func TestAdvisoriesOnOnePackageAreSolvedTogether(t *testing.T) {
	first, second := vulnerable("low", "0.0.0-0", "1.0.1"), vulnerable("low", "0.0.0-0", "1.0.2")
	second.ID = "RUSTSEC-2026-0002"
	f := world{
		lock:       []string{"local app 0.1.0: low", "low 1.0.0"},
		advisories: []Advisory{first, second},
		releases:   []string{"low 1.0.0 1.60", "low 1.0.1 1.60", "low 1.0.2 1.60"},
	}.explainOne(t, "1.70")
	check(t, "changes", f.Changes, []Change{{"low", "1.0.0", "1.0.2"}})
	check(t, "advisories", ids(f), []string{"RUSTSEC-2026-0001", "RUSTSEC-2026-0002"})
}

func TestAPartialFixIsKeptWhenTheFullOneIsBlocked(t *testing.T) {
	first, second := vulnerable("low", "0.0.0-0", "1.0.1"), vulnerable("low", "0.0.0-0", "2.0.0")
	second.ID = "RUSTSEC-2026-0002"
	findings := world{
		lock:       []string{"local app 0.1.0: low", "low 1.0.0"},
		advisories: []Advisory{first, second},
		releases:   []string{"low 1.0.0 1.60", "low 1.0.1 1.60", "low 2.0.0 1.90"},
	}.explain(t, "1.70")
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}
	check(t, "full fix", findings[0].Verdict, Blocked)
	check(t, "full fix advisories", ids(findings[0]), []string{"RUSTSEC-2026-0002"})
	check(t, "partial fix", findings[1].Verdict, Update)
	check(t, "partial fix advisories", ids(findings[1]), []string{"RUSTSEC-2026-0001"})
}

func TestAnUnfixableAdvisoryDoesNotHideAFixableOne(t *testing.T) {
	fixable, unmaintained := vulnerable("low", "0.0.0-0", "1.0.1"), vulnerable("low", "0.0.0-0", "")
	unmaintained.ID = "RUSTSEC-2026-0002"
	findings := world{
		lock:       []string{"local app 0.1.0: low", "low 1.0.0"},
		advisories: []Advisory{fixable, unmaintained},
		releases:   []string{"low 1.0.0 1.60", "low 1.0.1 1.60"},
	}.explain(t, "1.70")
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2: %+v", len(findings), findings)
	}
	check(t, "verdicts", []Verdict{findings[0].Verdict, findings[1].Verdict}, []Verdict{Update, NoFix})
}

// As tempfile in zed: it accepts getrandom ">=0.3.0, <0.5", and getrandom 0.3.4
// is locked too. Moving getrandom 0.4.1 back to 0.3.4 avoids the advisory, but it
// is a downgrade, so it must not hide that the fix needs a newer compiler.
func TestAWideRequirementDoesNotMoveBack(t *testing.T) {
	f := world{
		lock: []string{
			"local app 0.1.0: top other", "top 1.0.0: mid@0.4.1", "other 1.0.0: mid@0.3.4",
			"mid 0.3.4", "mid 0.4.1: low", "low 1.0.0",
		},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1")},
		releases: []string{
			"top 1.0.0 1.60: mid=>=0.3.0,<0.5", "other 1.0.0 1.60: mid=^0.3",
			"mid 0.3.4 1.60", "mid 0.4.1 1.60: low=^1",
			"low 1.0.0 1.60", "low 1.0.1 1.90",
		},
	}.explainOne(t, "1.80")
	check(t, "verdict", f.Verdict, Blocked)
	check(t, "changes", f.Changes, []Change{{"low", "1.0.0", "1.0.1"}})
}

func TestYankedAndPrereleaseVersionsAreNotSuggested(t *testing.T) {
	f := world{
		lock:       []string{"local app 0.1.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1")},
		releases:   []string{"low 1.0.0 1.60", "yanked low 1.0.1 1.60", "low 1.0.2-rc.1 1.60", "low 1.0.2 1.60"},
	}.explainOne(t, "1.70")
	check(t, "changes", f.Changes, []Change{{"low", "1.0.0", "1.0.2"}})
}

func TestUndeclaredCompilerIsReportedAndDeclaredReleasesWin(t *testing.T) {
	w := world{
		lock:       []string{"local app 0.1.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1")},
		releases:   []string{"low 1.0.0 -", "low 1.0.1 -"},
	}
	f := w.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, Update)
	check(t, "undeclared", f.Undeclared, []Crate{{"low", "1.0.1"}})

	w.releases = append(w.releases, "low 1.0.2 1.60")
	f = w.explainOne(t, "1.70")
	check(t, "changes", f.Changes, []Change{{"low", "1.0.0", "1.0.2"}})
	check(t, "undeclared", f.Undeclared, nil)
}

func TestLockedReleasesAreTrustedOnThePinnedCompiler(t *testing.T) {
	// top 1.0.0 declares 1.80 but is already in this build, so it is no blocker.
	f := world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1")},
		releases:   []string{"top 1.0.0 1.80: low=^1", "low 1.0.0 1.60", "low 1.0.1 1.60"},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, Update)
}

func TestOnlyAffectedVersionsAreFound(t *testing.T) {
	ranges := vulnerable("low", "0.0.0-0", "0.6.14", "1.0.0", "1.6.1")
	for version, affected := range map[string]bool{"0.6.13": true, "0.6.14": false, "1.0.0": true, "1.6.1": false} {
		got := world{
			lock:       []string{"local app 0.1.0: low", "low " + version},
			advisories: []Advisory{ranges},
			releases:   []string{"low " + version + " 1.60", "low 1.7.0 1.60"},
		}.explain(t, "1.70")
		check(t, version+" affected", len(got) == 1, affected)
	}
}

func TestASecondCleanVersionOfTheCrateDoesNotHideTheFix(t *testing.T) {
	// top needs both the old, unaffected low 1 and the affected low 2.
	f := world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: low@1.0.0 low@2.0.0", "low 1.0.0", "low 2.0.0"},
		advisories: []Advisory{vulnerable("low", "2.0.0", "2.0.1")},
		releases:   []string{"top 1.0.0 1.60: low=^1 low=^2", "low 1.0.0 1.60", "low 2.0.0 1.60", "low 2.0.1 1.60"},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, Update)
	check(t, "changes", f.Changes, []Change{{"low", "2.0.0", "2.0.1"}})
}

// One workspace member already uses the fixed major version, so that release is
// locked. Moving the other member to it is still a change.
func TestEditToAReleaseAnotherMemberAlreadyLocks(t *testing.T) {
	f := world{
		lock: []string{
			"local app 0.1.0: top@1.0.0", "local tool 0.1.0: top@2.0.0",
			"top 1.0.0: low@1.0.0", "top 2.0.0: low@2.0.0", "low 1.0.0", "low 2.0.0",
		},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "2.0.0")},
		releases:   []string{"top 1.0.0 1.60: low=^1", "top 2.0.0 1.60: low=^2", "low 1.0.0 1.60", "low 2.0.0 1.60"},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, Edit)
	check(t, "changes", f.Changes, []Change{{"top", "1.0.0", "2.0.0"}})
	check(t, "required by", f.RequiredBy, []string{"app"})

	// The other member already builds top 2.0.0, so its missing Rust version is
	// no reason for a warning.
	f = world{
		lock: []string{
			"local app 0.1.0: top@1.0.0", "local tool 0.1.0: top@2.0.0",
			"top 1.0.0: low@1.0.0", "top 2.0.0: low@2.0.0", "low 1.0.0", "low 2.0.0",
		},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "2.0.0")},
		releases:   []string{"top 1.0.0 1.60: low=^1", "top 2.0.0 -: low=^2", "low 1.0.0 1.60", "low 2.0.0 1.60"},
	}.explainOne(t, "1.70")
	check(t, "undeclared", f.Undeclared, []Crate(nil))
}

// An old version can re-export the new one, as defmt 0.3 does, so the new one is
// reached both directly and through the old one.
func TestAReleaseReachedTwiceMovesOnce(t *testing.T) {
	f := world{
		lock: []string{
			"local app 0.1.0: top", "top 1.0.0: shim@0.3.0 shim@1.1.0",
			"shim 0.3.0: shim@1.1.0", "shim 1.1.0: low", "low 1.0.0",
		},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "2.0.0")},
		releases: []string{
			"top 1.0.0 1.60: shim=^0.3 shim=^1", "shim 0.3.0 1.60: shim=^1",
			"shim 1.1.0 1.60: low=^1", "shim 1.1.1 1.60: low=^2",
			"low 1.0.0 1.60", "low 2.0.0 1.60",
		},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, Update)
	check(t, "changes", f.Changes, []Change{{"shim", "1.1.0", "1.1.1"}, {"low", "1.0.0", "2.0.0"}})
}

// As in rustdesk: time 0.1 and 0.3 are both locked. The second locked line must
// not make an older 0.3 release look like an update, even when it fits the
// compiler and the fix does not.
func TestNoDowngradeWithinALockedLine(t *testing.T) {
	f := world{
		lock: []string{
			"local app 0.1.0: top old", "top 1.0.0: time@0.3.36", "old 1.0.0: time@0.1.45",
			"time 0.1.45", "time 0.3.36",
		},
		advisories: []Advisory{vulnerable("time", "0.3.6", "0.3.47")},
		releases: []string{
			"top 1.0.0 1.60: time=^0.3", "old 1.0.0 1.60: time=^0.1",
			"time 0.1.45 1.60", "time 0.3.5 1.60", "time 0.3.36 1.60", "time 0.3.47 1.81",
		},
	}.explainOne(t, "1.80")
	check(t, "verdict", f.Verdict, Blocked)
	check(t, "changes", f.Changes, []Change{{"time", "0.3.36", "0.3.47"}})
	check(t, "older", f.Older, []Change{{"time", "0.3.36", "0.3.5"}})
}

// As smoldot in polkadot-sdk: locked at 0.18 and 2.2, and the older option moves
// 2.2.0 back to 2.1.1. The move starts from the locked version of its own line.
func TestAnOlderMoveStartsFromItsOwnLine(t *testing.T) {
	findings := world{
		lock: []string{
			"local app 0.1.0: a b", "a 1.0.0: mid@2.2.0", "b 1.0.0: mid@0.18.0",
			"mid 0.18.0: low", "mid 2.2.0: low", "low 1.0.0",
		},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "")},
		releases: []string{
			"a 1.0.0 1.60: mid=^2", "b 1.0.0 1.60: mid=^0.18",
			"mid 0.18.0 1.60: low=^1", "mid 2.1.1 1.60", "mid 2.2.0 1.60: low=^1", "mid 2.3.0 1.90",
			"low 1.0.0 1.60",
		},
	}.explain(t, "1.80")
	for _, f := range findings {
		if f.Chain[0].Name == "a" {
			check(t, "verdict", f.Verdict, Blocked)
			check(t, "older", f.Older, []Change{{"mid", "2.2.0", "2.1.1"}})
			return
		}
	}
	t.Fatalf("no finding for a: %+v", findings)
}

func TestOlderReleaseIsASeparateOption(t *testing.T) {
	// mid 1.0.0 predates the dependency on low and top still accepts it, but
	// losing a crate's own fixes is not an answer to give without saying so.
	f := world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: mid", "mid 1.1.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1")},
		releases:   []string{"top 1.0.0 1.60: mid=^1", "mid 1.0.0 1.60", "mid 1.1.0 1.60: low=^1", "low 1.0.0 1.60", "low 1.0.1 1.90"},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, Blocked)
	check(t, "needs", f.NeedsRust, "1.90")
	check(t, "older", f.Older, []Change{{"mid", "1.1.0", "1.0.0"}})
}

func TestOlderReleaseOfADirectDependency(t *testing.T) {
	lowVulnerable := vulnerable("low", "1.0.0", "1.0.3")
	old := func(id, crate, from, fixed string) Advisory {
		return Advisory{ID: id, Crate: crate, Ranges: []Range{{from, fixed}}}
	}
	for name, test := range map[string]struct {
		advisories []Advisory
		releases   []string
		want       []Change
	}{
		"closest clean release":         {nil, []string{"top 1.1.0 1.60", "top 1.2.0 1.60", "top 1.3.0 1.60: low=^1"}, []Change{{"top", "1.3.0", "1.2.0"}}},
		"not across a breaking version": {nil, []string{"top 0.9.0 1.60", "top 1.3.0 1.60: low=^1"}, nil},
		"not into another vulnerability": {[]Advisory{old("RUSTSEC-2020-0001", "top", "0.0.0-0", "1.2.1")},
			[]string{"top 1.1.0 1.60", "top 1.3.0 1.60: low=^1"}, nil},
		"an advisory on the locked version too changes nothing": {[]Advisory{old("RUSTSEC-2020-0002", "top", "0.0.0-0", "")},
			[]string{"top 1.1.0 1.60", "top 1.3.0 1.60: low=^1"}, []Change{{"top", "1.3.0", "1.1.0"}}},
		"not one that needs a newer compiler": {nil, []string{"top 1.1.0 1.80", "top 1.3.0 1.60: low=^1"}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			findings := world{
				lock:       []string{"local app 0.1.0: top", "top 1.3.0: low", "low 1.0.0"},
				advisories: append(test.advisories, lowVulnerable),
				releases:   append(test.releases, "low 1.0.0 1.60", "low 1.0.3 1.90"),
			}.explain(t, "1.70")
			check(t, "vulnerable", findings[0].Vulnerable.Name, "low")
			check(t, "verdict", findings[0].Verdict, Blocked)
			check(t, "older", findings[0].Older, test.want)
			if test.want != nil {
				// app asks for top in its own Cargo.toml, which may not allow going back.
				check(t, "older edit", findings[0].OlderEdit, []string{"top"})
			}
		})
	}
}

func TestOlderReleaseThatAnotherCrateRulesOut(t *testing.T) {
	// As with geo-types in qdrant: geo stays where it is and asks for a newer
	// geo-types than the one going back would pick, so Cargo refuses it.
	for name, test := range map[string]struct {
		req  string
		want []Change
	}{
		"asks for at least the locked version": {"^1.3", nil},
		"allows the older one":                 {"^1", []Change{{"top", "1.3.0", "1.2.0"}}},
	} {
		t.Run(name, func(t *testing.T) {
			findings := world{
				lock:       []string{"local app 0.1.0: top other", "top 1.3.0: low", "other 1.0.0: top", "low 1.0.0"},
				advisories: []Advisory{vulnerable("low", "1.0.0", "1.0.3")},
				releases: []string{"top 1.2.0 1.60", "top 1.3.0 1.60: low=^1", "other 1.0.0 1.60: top=" + test.req,
					"low 1.0.0 1.60", "low 1.0.3 1.90"},
			}.explain(t, "1.70")
			for _, f := range findings {
				check(t, "older", f.Older, test.want)
			}
		})
	}
}

func TestFixIsNotAReleaseThatIsVulnerableItself(t *testing.T) {
	f := world{
		lock:       []string{"local app 0.1.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1"), {ID: "RUSTSEC-2026-0002", Crate: "low", Ranges: []Range{{"1.0.1", "1.0.3"}}}},
		releases:   []string{"low 1.0.0 1.60", "low 1.0.1 1.60", "low 1.0.2 1.60", "low 1.0.3 1.60"},
	}.explainOne(t, "1.70")
	check(t, "changes", f.Changes, []Change{{"low", "1.0.0", "1.0.3"}})
}

func TestBuildNotes(t *testing.T) {
	build := func(version, rust, target string, passed bool) Build {
		return Build{Crate: "low", Version: version, Rust: rust, Target: target, Passed: passed}
	}
	f := world{
		lock:       []string{"local app 0.1.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1")},
		releases:   []string{"low 1.0.0 1.60", "low 1.0.1 1.90"},
		builds: []Build{
			build("1.0.1", "1.60", "arm", false), // an older compiler says less than 1.70
			build("1.0.1", "1.70", "arm", true),
			build("1.0.1", "1.70", "arm", false), // the same target with other dependency versions
			build("1.0.1", "1.70", "linux", false),
			build("1.0.1", "1.80", "linux", true), // newer than the pinned compiler
			build("1.0.0", "1.70", "arm", true),   // another version of the crate
		},
	}.explainOne(t, "1.70.1")
	check(t, "verdict", f.Verdict, Blocked)
	check(t, "builds", f.Builds, []BuildNote{{Crate: Crate{"low", "1.0.1"}, Rust: "1.70", Passed: 1, Targets: 2}})
}

func TestLocalDependencyCyclesEnd(t *testing.T) {
	// Workspace members may depend on each other in a circle through dev-dependencies.
	f := world{
		lock:       []string{"local app 0.1.0: helper low", "local helper 0.1.0: app", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1")},
		releases:   []string{"low 1.0.0 1.60", "low 1.0.1 1.60"},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, Update)
}

func TestExplainFailsWithoutReleaseData(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.AddPackages([]lockfile.Package{{Name: "app", Version: "0.1.0", Dependencies: []int{1}}, {Name: "low", Version: "1.0.0", FromCratesIO: true}}); err != nil {
		t.Fatal(err)
	}
	if err := s.AddAdvisories([]Advisory{vulnerable("low", "0.0.0-0", "1.0.1")}); err != nil {
		t.Fatal(err)
	}
	crates, err := s.ChainCrates()
	if err != nil {
		t.Fatal(err)
	}
	check(t, "chain crates", crates, []string{"low"})
	if _, err := s.Explain("1.70"); err == nil {
		t.Error("Explain succeeded with no release data, want an error instead of a false NO FIX")
	}
}

// As combine 4.6 does with bytes: an optional dependency on an older major
// version that no feature turns on, so the lockfile does not have it.
func TestAnOptionalDependencyThatIsOffIsNotRequired(t *testing.T) {
	f := world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: mid", "mid 4.6.7: low", "low 1.10.1"},
		advisories: []Advisory{vulnerable("low", "1.2.1", "1.11.1")},
		releases: []string{
			"top 1.0.0 1.60: mid=^4", "mid 4.6.7 -: ?low=^1 ?low_05:low=^0.5",
			"low 0.5.6 -", "low 1.10.1 1.39", "low 1.11.1 1.39",
		},
	}.explainOne(t, "1.80")
	check(t, "verdict", f.Verdict, Update)
	check(t, "changes", f.Changes, []Change{{"low", "1.10.1", "1.11.1"}})
	check(t, "older", f.Older, []Change(nil))
}

func TestAnOptionalDependencyThatIsOnIsRequired(t *testing.T) {
	// mid 2.0.0 drops low, but low 1 is turned on in mid 1.0.0 and has no fix.
	f := world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: mid", "mid 1.0.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "")},
		releases: []string{
			"top 1.0.0 1.60: mid=^1", "top 1.1.0 1.60: mid=^2",
			"mid 1.0.0 1.60: ?low=^1", "mid 1.0.1 1.60: ?low=^1", "mid 2.0.0 1.60",
			"low 1.0.0 1.60",
		},
	}.explainOne(t, "1.80")
	check(t, "verdict", f.Verdict, Update)
	check(t, "changes", f.Changes, []Change{{"top", "1.0.0", "1.1.0"}, {"mid", "1.0.0", "2.0.0"}})
}

// As in meilisearch: rand 0.10.2 leads to the vulnerable crate, but the rand
// ^0.9 that top asks for is met by rand 0.9.4, which does not, so rand has no
// reason to move for top.
func TestARequirementMetOffTheChainStays(t *testing.T) {
	findings := world{
		lock: []string{
			"local app 0.1.0: top other", "top 1.0.0: rand@0.9.4 mid", "mid 1.0.0: pool", "other 1.0.0: rand@0.10.2",
			"rand 0.9.4", "rand 0.10.2: pool", "pool 1.0.0: low", "low 1.0.0",
		},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1")},
		releases: []string{
			// top is further from low than rand 0.10.2, so rand is processed first.
			"top 1.0.0 1.60: rand=^0.9 mid=^1", "mid 1.0.0 1.60: pool=^1", "other 1.0.0 1.60: rand=^0.10",
			"rand 0.9.4 1.60", "rand 0.9.5 1.60", "rand 0.10.2 1.60: pool=^1",
			"pool 1.0.0 1.60: low=^1", "low 1.0.0 1.60", "low 1.0.1 1.60",
		},
	}.explain(t, "1.80")
	for _, f := range findings {
		if f.Vulnerable.Name != "low" || f.Chain[0].Name != "top" {
			continue
		}
		check(t, "verdict", f.Verdict, Update)
		check(t, "changes", f.Changes, []Change{{"low", "1.0.0", "1.0.1"}})
		return
	}
	t.Fatalf("no finding for low through top in %+v", findings)
}

// As with ttf-parser in lapce: the version off the chain is affected too, so
// keeping it is no fix.
func TestAnAffectedVersionOffTheChainIsNoFix(t *testing.T) {
	findings := world{
		lock: []string{
			"local app 0.1.0: top other", "top 1.0.0: mid", "mid 1.0.0: low@1.0.0", "other 1.0.0: low@2.0.0",
			"low 1.0.0", "low 2.0.0",
		},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "")},
		releases: []string{
			"top 1.0.0 1.60: mid=^1", "mid 1.0.0 1.60: low=^1", "mid 1.1.0 1.60: low=^2", "other 1.0.0 1.60: low=^2",
			"low 1.0.0 1.60", "low 2.0.0 1.60",
		},
	}.explain(t, "1.80")
	for _, f := range findings {
		if f.Vulnerable.Version == "1.0.0" {
			check(t, "verdict", f.Verdict, NoFix)
			return
		}
	}
	t.Fatalf("no finding for low 1.0.0 in %+v", findings)
}

// As with h2 in polkadot-sdk: hyper 1 is not affected itself, but it leads to
// h2 0.4.5, which is, so a move that ends on hyper 1 still has to move h2.
func TestAVersionOffTheChainThatLeadsToTheAdvisoryIsNotSafe(t *testing.T) {
	findings := world{
		lock: []string{
			"local app 0.1.0: top other", "top 1.0.0: mid@1.0.0", "other 1.0.0: mid@2.0.0",
			"mid 1.0.0: low@1.0.0", "mid 2.0.0: low@2.0.0", "low 1.0.0", "low 2.0.0",
		},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1", "2.0.0", "2.0.1")},
		releases: []string{
			"top 1.0.0 1.60: mid=^1", "top 1.1.0 1.60: mid=^2", "other 1.0.0 1.60: mid=^2",
			"mid 1.0.0 1.60: low=^1", "mid 2.0.0 1.60: low=^2",
			"low 1.0.0 1.60", "low 1.0.1 1.90", "low 2.0.0 1.60", "low 2.0.1 1.60",
		},
	}.explain(t, "1.80")
	for _, f := range findings {
		if f.Vulnerable.Version == "1.0.0" {
			check(t, "verdict", f.Verdict, Update)
			moves := map[string]string{}
			for _, c := range f.Changes {
				moves[c.Crate] = c.To
			}
			check(t, "moves", moves, map[string]string{"top": "1.1.0", "low": "2.0.1"})
			return
		}
	}
	t.Fatalf("no finding for low 1.0.0 in %+v", findings)
}

// As in helix: tokio 1.51.6 needs mio ^1.2, and the locked mio 1.0.0 does not
// meet it, so Cargo has to move mio too, which nothing here checked.
func TestCratesOffTheChainThatMoveTooAreListed(t *testing.T) {
	f := world{
		lock: []string{
			"local app 0.1.0: top helper", "top 1.0.0: low", "low 1.0.0: mio", "mio 1.0.0", "helper 1.0.0: mio",
		},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1")},
		releases: []string{
			"top 1.0.0 1.60: low=^1",
			"low 1.0.0 1.60: ?mio=^1.0", "low 1.0.1 1.60: ?mio=^1.2 brand-new=^1",
		},
	}.explainOne(t, "1.80")
	check(t, "verdict", f.Verdict, Update)
	check(t, "also moves", f.AlsoMoves, []ForcedMove{
		{By: Crate{"low", "1.0.1"}, Crate: "brand-new", Req: "^1", New: true},
		{By: Crate{"low", "1.0.1"}, Crate: "mio", Req: "^1.2"},
	})
}
