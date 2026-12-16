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
// version and a "yanked" prefix for yanked ones.
type world struct {
	lock       []string
	advisories []Advisory
	releases   []string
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
	crates := map[string][]Release{}
	for _, line := range w.releases {
		head, deps, _ := strings.Cut(line, ":")
		head, yanked := strings.CutPrefix(head, "yanked ")
		f := strings.Fields(head)
		r := Release{Version: f[1], RustVersion: strings.TrimPrefix(f[2], "-"), Yanked: yanked}
		for _, dep := range strings.Fields(deps) {
			name, req, _ := strings.Cut(dep, "=")
			r.Dependencies = append(r.Dependencies, Requirement{Crate: name, Req: req})
		}
		crates[f[0]] = append(crates[f[0]], r)
	}
	for crate, releases := range crates {
		if err := s.AddReleases(crate, releases); err != nil {
			t.Fatal(err)
		}
	}
	findings, err := s.Explain(rust)
	if err != nil {
		t.Fatal(err)
	}
	return findings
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
	check(t, "blocked by", f.BlockedBy, Crate{"top", "2.0.0"})
	check(t, "needs manifest edit", f.NeedsEdit, true)
}

func TestNoFixWhenNothingFixedWasReleased(t *testing.T) {
	f := world{
		lock:       []string{"local app 0.1.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "")},
		releases:   []string{"low 1.0.0 1.60", "low 1.1.0 1.60"},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, NoFix)
	check(t, "stuck at", f.StuckAt, Crate{"low", "1.0.0"})
}

func TestNoFixWhenAParentHasNotAdoptedIt(t *testing.T) {
	f := world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: mid", "mid 1.0.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "2.0.0")},
		releases:   []string{"top 1.0.0 1.60: mid=^1", "mid 1.0.0 1.60: low=^1", "mid 1.1.0 1.60: low=^1", "low 1.0.0 1.60", "low 2.0.0 1.60"},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, NoFix)
	check(t, "stuck at", f.StuckAt, Crate{"mid", "1.0.0"})
	check(t, "fixed in", f.Advisories[0].FixedIn, "2.0.0")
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
	check(t, "blocked by", f.BlockedBy, Crate{"right", "1.1.0"})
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

func TestDowngradesAreNotSuggested(t *testing.T) {
	// mid 1.0.0 predates the dependency on low and top still accepts it, but
	// losing a crate's own fixes is not an answer to give without saying so.
	f := world{
		lock:       []string{"local app 0.1.0: top", "top 1.0.0: mid", "mid 1.1.0: low", "low 1.0.0"},
		advisories: []Advisory{vulnerable("low", "0.0.0-0", "1.0.1")},
		releases:   []string{"top 1.0.0 1.60: mid=^1", "mid 1.0.0 1.60", "mid 1.1.0 1.60: low=^1", "low 1.0.0 1.60", "low 1.0.1 1.90"},
	}.explainOne(t, "1.70")
	check(t, "verdict", f.Verdict, Blocked)
	check(t, "needs", f.NeedsRust, "1.90")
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
