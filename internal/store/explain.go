package store

import (
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/romunac/cargo-unblock/internal/cargover"
)

// Verdict says what it takes to install a fix.
type Verdict string

const (
	Update  Verdict = "UPDATE"  // cargo update is enough
	Edit    Verdict = "EDIT"    // a direct dependency needs a new version in Cargo.toml
	Blocked Verdict = "BLOCKED" // every fixed route needs a newer compiler
	NoFix   Verdict = "NO FIX"  // no route avoids the vulnerable version
)

// Crate is a crate at one version.
type Crate struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Change is a crate that has to move to another version.
type Change struct {
	Crate string `json:"crate"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// AdvisoryHit is an advisory that affects a locked package.
type AdvisoryHit struct {
	ID      string `json:"id"`
	Summary string `json:"summary"`
	Kind    string `json:"kind"`
	FixedIn string `json:"fixed_in,omitempty"` // empty when the crate has no fixed version
}

// BuildNote is what TierWatch saw when it built a release on a real compiler, the
// newest it tried that is not newer than the pinned one.
type BuildNote struct {
	Crate   Crate  `json:"crate"`
	Rust    string `json:"rust"`
	Passed  int    `json:"targets_passed"`
	Targets int    `json:"targets_tried"`
}

// ForcedMove is a crate off the chain that a release to move to asks for at a
// version no locked one meets, so Cargo has to move it too.
type ForcedMove struct {
	By    Crate  `json:"by"`
	Crate string `json:"crate"`
	Req   string `json:"req"`
	New   bool   `json:"new,omitempty"` // no version is locked yet, so Cargo adds it

	// Filled by CheckForcedMoves when the crate's releases are known.
	Checked   bool    `json:"checked"`
	Picks     string  `json:"cargo_picks,omitempty"`    // what Cargo before 1.84 chooses
	NeedsRust string  `json:"needs_rust,omitempty"`     // Picks declares a newer Rust than the pin
	Fits      string  `json:"fits,omitempty"`           // the newest release that fits the pin, when Picks does not
	ClashWith *Crate  `json:"clash_with,omitempty"`     // a locked crate whose requirement no release meets as well
	ClashReq  string  `json:"clash_with_req,omitempty"` // that requirement
	MoveFirst *Change `json:"move_first,omitempty"`     // a version that crates staying keep locked, to move before the fix

	// The native library that the release Cargo picks links, which the version
	// that ClashWith keeps links too, and ClashReq then holds that version.
	// Cargo allows one package per library.
	ClashLinks string `json:"clash_links,omitempty"`

	followed bool // FollowMoves has added what it asks for
}

// Finding is the answer for one vulnerable package and one direct dependency.
type Finding struct {
	Advisories []AdvisoryHit `json:"advisories"` // all solved by the same answer
	Vulnerable Crate         `json:"vulnerable"`
	Chain      []Crate       `json:"chain"`       // from the direct dependency down to the vulnerable crate
	RequiredBy []string      `json:"required_by"` // workspace, path or git packages that ask for the direct dependency
	Verdict    Verdict       `json:"verdict"`
	Changes    []Change      `json:"changes,omitempty"`
	NeedsEdit  bool          `json:"needs_edit"`           // Cargo.toml has to change, also when Blocked
	NeedsRust  string        `json:"needs_rust,omitempty"` // Blocked: the lowest compiler known to be needed
	BlockedBy  *Crate        `json:"blocked_by,omitempty"` // Blocked: the release that needs it
	StuckAt    *Crate        `json:"stuck_at,omitempty"`   // NoFix: where the fix stops travelling up the chain
	Older      []Change      `json:"older,omitempty"`      // Blocked and NoFix: moving back to these also avoids it
	OlderEdit  []string      `json:"older_edit,omitempty"` // crates in Older that a workspace member asks for itself
	Undeclared []Crate       `json:"undeclared,omitempty"` // releases to move to that declare no Rust version
	Builds     []BuildNote   `json:"builds,omitempty"`     // for BlockedBy and Undeclared, where TierWatch has results
	AlsoMoves  []ForcedMove  `json:"also_moves,omitempty"` // Update and Edit: crates off the chain that move too, unchecked

	// What going back to Older moves or adds too.
	OlderAlsoMoves []ForcedMove `json:"older_also_moves,omitempty"`
}

// hit is a locked package with the advisories that share a fixed version.
type hit struct {
	packageID  int64
	vulnerable Crate
	advisories []AdvisoryHit
}

func (h hit) fixedIn() string { return h.advisories[0].FixedIn }

// Explain answers, for every affected package, how its fix can be installed on
// the given compiler. ChainCrates must have been loaded with AddReleases.
func (s *Store) Explain(rust string) ([]Finding, error) {
	rustNumber, err := cargover.RustNumber(rust)
	if err != nil {
		return nil, err
	}
	var findings []Finding
	err = s.inTransaction(func(tx *sql.Tx) error {
		if err := requireReleases(tx); err != nil {
			return err
		}
		for _, table := range []string{"active_dependency", "chain_crate"} {
			if _, err := tx.Exec("DELETE FROM " + table); err != nil {
				return err
			}
		}
		if _, err := tx.Exec("INSERT INTO chain_crate (name) " + query("chain_crates")); err != nil {
			return fmt.Errorf("list the chain crates: %w", err)
		}
		if _, err := tx.Exec(query("active_dependencies")); err != nil {
			return fmt.Errorf("find the dependencies in use: %w", err)
		}
		hits, err := readHits(tx)
		if err != nil {
			return fmt.Errorf("find affected packages: %w", err)
		}
		for start := 0; start < len(hits); {
			end := start + 1
			for end < len(hits) && hits[end].packageID == hits[start].packageID {
				end++
			}
			found, err := explainPackage(tx, hits[start:end], rustNumber)
			if err != nil {
				return fmt.Errorf("explain %s: %w", hits[start].vulnerable.Name, err)
			}
			findings = append(findings, found...)
			start = end
		}
		return nil
	})
	return findings, err
}

// requireReleases fails when a chain crate has no release data, which would
// otherwise look the same as a crate that has no fix.
func requireReleases(tx *sql.Tx) error {
	crates, err := collect(tx, query("chain_crates"), func(rows *sql.Rows) (name string, err error) {
		return name, rows.Scan(&name)
	})
	if err != nil {
		return err
	}
	for _, crate := range crates {
		var known bool
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM release WHERE crate = ?)`, crate).Scan(&known); err != nil {
			return err
		}
		if !known {
			return fmt.Errorf("no release data for crate %s", crate)
		}
	}
	return nil
}

func readHits(tx *sql.Tx) ([]hit, error) {
	single, err := collect(tx, query("hits"), func(rows *sql.Rows) (h hit, err error) {
		var a AdvisoryHit
		err = rows.Scan(&a.ID, &a.Summary, &a.Kind, &h.packageID, &h.vulnerable.Name, &h.vulnerable.Version, &a.FixedIn)
		h.advisories = []AdvisoryHit{a}
		return h, err
	})
	if err != nil {
		return nil, err
	}
	var hits []hit
	for _, h := range single {
		if last := len(hits) - 1; last >= 0 && hits[last].packageID == h.packageID && hits[last].fixedIn() == h.fixedIn() {
			hits[last].advisories = append(hits[last].advisories, h.advisories...)
		} else {
			hits = append(hits, h)
		}
	}
	return hits, nil
}

// explainPackage answers for all advisories on one package. hits are ordered by
// fixed version, highest first. Each fix has to solve the lower ones too, so a
// lower one gets its own finding only when it is easier to install.
func explainPackage(tx *sql.Tx, hits []hit, rust int) ([]Finding, error) {
	var findings []Finding
	for i, h := range hits {
		targets := h.advisories
		if h.fixedIn() != "" {
			for _, lower := range hits[i+1:] {
				if lower.fixedIn() != "" {
					targets = append(slices.Clone(targets), lower.advisories...)
				}
			}
		}
		found, err := explainHit(tx, h, targets, rust)
		if err != nil {
			return nil, err
		}
		for _, f := range found {
			easierThanBefore := true
			for j := range findings {
				if earlier := &findings[j]; h.fixedIn() != "" && earlier.Chain[0] == f.Chain[0] && earlier.Verdict == f.Verdict {
					earlier.Advisories = append(earlier.Advisories, f.Advisories...)
					easierThanBefore = false
				}
			}
			if easierThanBefore {
				findings = append(findings, f)
			}
		}
	}
	for _, f := range findings {
		slices.SortFunc(f.Advisories, func(a, b AdvisoryHit) int { return strings.Compare(a.ID, b.ID) })
	}
	return findings, nil
}

func explainHit(tx *sql.Tx, h hit, targets []AdvisoryHit, rust int) ([]Finding, error) {
	if err := fillCandidates(tx, h.packageID, targets, rust, false); err != nil {
		return nil, err
	}
	type row struct {
		directID   int64
		requiredBy string
		candidate  sql.NullInt64
		needsRust  sql.NullInt64
		verdict    Verdict
		needsEdit  bool
	}
	rows, err := collect(tx, query("verdicts"), func(rows *sql.Rows) (r row, err error) {
		return r, rows.Scan(&r.directID, &r.requiredBy, &r.candidate, &r.needsRust, &r.verdict, &r.needsEdit)
	}, sql.Named("rust", rust))
	if err != nil {
		return nil, fmt.Errorf("pick verdicts: %w", err)
	}

	var findings []Finding
	for _, r := range rows {
		f := Finding{
			Advisories: slices.Clone(h.advisories),
			Vulnerable: h.vulnerable,
			RequiredBy: strings.Split(r.requiredBy, ","),
			Verdict:    r.verdict, NeedsEdit: r.needsEdit,
		}
		f.Chain, err = collect(tx, query("shortest_chain"), scanCrate, sql.Named("direct", r.directID))
		if err != nil {
			return nil, fmt.Errorf("trace the chain: %w", err)
		}
		if f.Verdict == NoFix {
			f.StuckAt = &Crate{}
			if err := tx.QueryRow(query("stuck_at"), sql.Named("direct", r.directID)).Scan(&f.StuckAt.Name, &f.StuckAt.Version); err != nil {
				return nil, fmt.Errorf("find where the fix stops: %w", err)
			}
		} else if err := addSteps(tx, &f, r.candidate.Int64, int(r.needsRust.Int64)); err != nil {
			return nil, err
		}
		findings = append(findings, f)
	}

	stuck := func(f Finding) bool { return f.Verdict == Blocked || f.Verdict == NoFix }
	if slices.ContainsFunc(findings, stuck) {
		if err := fillCandidates(tx, h.packageID, targets, rust, true); err != nil {
			return nil, err
		}
	}
	for i := range findings {
		f := &findings[i]
		if stuck(*f) {
			if err := addOlderOption(tx, f, rows[i].directID, rust); err != nil {
				return nil, fmt.Errorf("look for an older release: %w", err)
			}
		}
		if err := addBuilds(tx, f, rust); err != nil {
			return nil, fmt.Errorf("read build results: %w", err)
		}
	}
	return findings, nil
}

// fillCandidates works up the chain from the vulnerable package, so that when a
// package is processed, everything below it already has its candidates.
func fillCandidates(tx *sql.Tx, packageID int64, targets []AdvisoryHit, rust int, allowOlder bool) error {
	for _, table := range []string{"pick", "candidate", "chain", "unsafe", "target"} {
		if _, err := tx.Exec("DELETE FROM " + table); err != nil {
			return err
		}
	}
	for _, a := range targets {
		if _, err := tx.Exec(`INSERT INTO target (advisory_id) VALUES (?)`, a.ID); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(query("fill_chain"), sql.Named("package", packageID)); err != nil {
		return fmt.Errorf("fill the chain: %w", err)
	}
	if _, err := tx.Exec(query("fill_unsafe")); err != nil {
		return fmt.Errorf("find what leads to the advisories: %w", err)
	}
	type node struct {
		id    int64
		crate string
	}
	nodes, err := collect(tx, `SELECT p.id, p.name FROM chain c JOIN package p ON p.id = c.package_id ORDER BY c.longest, p.id`,
		func(rows *sql.Rows) (n node, err error) { return n, rows.Scan(&n.id, &n.crate) })
	if err != nil {
		return err
	}
	for _, n := range nodes {
		args := []any{sql.Named("package", n.id), sql.Named("crate", n.crate)}
		if _, err := tx.Exec(query("pick"), append(args, sql.Named("rust", rust), sql.Named("allow_older", allowOlder))...); err != nil {
			return fmt.Errorf("match requirements of %s: %w", n.crate, err)
		}
		// A crate locked at two versions is processed twice. The later pass knows
		// more of the chain, so its candidates replace the earlier ones.
		if _, err := tx.Exec(`UPDATE candidate SET current = 0 WHERE crate = ?`, n.crate); err != nil {
			return err
		}
		if _, err := tx.Exec(query("candidates"), append(args, sql.Named("allow_older", allowOlder))...); err != nil {
			return fmt.Errorf("find fixed releases of %s: %w", n.crate, err)
		}
		if _, err := tx.Exec(`UPDATE chain SET done = 1 WHERE package_id = ?`, n.id); err != nil {
			return err
		}
	}
	return nil
}

// step is a release that a candidate brings with it.
type step struct {
	crate      Crate
	rust       string
	rustNumber int
	from       string // empty when the release is already locked
	locked     bool   // the lockfile already has it, so it builds on the pinned compiler
}

func (s step) change() Change { return Change{Crate: s.crate.Name, From: s.from, To: s.crate.Version} }

// readSteps lists the releases to move to for a candidate, top first.
func readSteps(tx *sql.Tx, candidate int64) ([]step, error) {
	steps, err := collect(tx, query("steps"), func(rows *sql.Rows) (s step, err error) {
		return s, rows.Scan(&s.crate.Name, &s.crate.Version, &s.rust, &s.rustNumber, &s.from, &s.locked)
	}, sql.Named("candidate", candidate))
	if err != nil {
		return nil, fmt.Errorf("list what moves: %w", err)
	}
	return slices.DeleteFunc(steps, func(s step) bool { return s.from == "" }), nil
}

// addSteps fills in what moves, what needs the newer compiler and which of the
// releases declare none.
func addSteps(tx *sql.Tx, f *Finding, candidate int64, needsRust int) error {
	steps, err := readSteps(tx, candidate)
	if err != nil {
		return err
	}
	for _, s := range steps {
		f.Changes = append(f.Changes, s.change())
		if s.locked {
			continue // the candidate counted it as needing no newer compiler
		}
		if s.rust == "" {
			f.Undeclared = append(f.Undeclared, s.crate)
		}
		if f.Verdict == Blocked && f.NeedsRust == "" && s.rustNumber == needsRust {
			f.NeedsRust, f.BlockedBy = s.rust, &s.crate
		}
	}
	if f.Verdict == Update || f.Verdict == Edit {
		return addForcedMoves(tx, f)
	}
	return nil
}

// addForcedMoves lists what the releases to move to need from crates that are
// not moving with them, at versions that no locked one meets.
func addForcedMoves(tx *sql.Tx, f *Finding) (err error) {
	f.AlsoMoves, err = forcedMoves(tx, f.Changes)
	return err
}

// forcedMoves lists what one set of changes moves too.
func forcedMoves(tx *sql.Tx, changes []Change) ([]ForcedMove, error) {
	moving := map[string]bool{}
	for _, c := range changes {
		moving[c.Crate] = true
	}
	var moves []ForcedMove
	for _, c := range changes {
		by := Crate{Name: c.Crate, Version: c.To}
		forced, err := collect(tx, query("forced_moves"), func(rows *sql.Rows) (m ForcedMove, err error) {
			m.By = by
			return m, rows.Scan(&m.Crate, &m.Req, &m.New)
		}, sql.Named("crate", by.Name), sql.Named("version", by.Version),
			sql.Named("asker", nil), sql.Named("asker_version", nil), sql.Named("asker_req", nil))
		if err != nil {
			return nil, fmt.Errorf("find what %s %s moves: %w", by.Name, by.Version, err)
		}
		for _, m := range forced {
			if !moving[m.Crate] {
				moves = append(moves, m)
			}
		}
	}
	return moves, nil
}

// addOlderOption needs candidates filled with older releases allowed.
func addOlderOption(tx *sql.Tx, f *Finding, directID int64, rust int) error {
	var candidate int64
	err := tx.QueryRow(query("older_option"), sql.Named("direct", directID), sql.Named("rust", rust)).Scan(&candidate)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	} else if err != nil {
		return err
	}
	steps, err := readSteps(tx, candidate)
	if err != nil {
		return err
	}
	edits, ok, err := olderNeeds(tx, steps)
	if err != nil || !ok {
		return err
	}
	f.OlderEdit = edits
	for _, s := range steps {
		f.Older = append(f.Older, s.change())
		if s.rust == "" && !s.locked && !slices.Contains(f.Undeclared, s.crate) {
			f.Undeclared = append(f.Undeclared, s.crate)
		}
	}
	// Going back can move or add crates too, as getrandom 0.3.3 adds wasi.
	f.OlderAlsoMoves, err = forcedMoves(tx, f.Older)
	return err
}

// olderNeeds says which of the crates going back needs an edit to a workspace
// member's Cargo.toml, and whether a crate that stays rules going back out.
func olderNeeds(tx *sql.Tx, steps []step) (edits []string, ok bool, err error) {
	older := make([]Change, len(steps))
	for i, s := range steps {
		older[i] = s.change()
	}
	for _, c := range older {
		users, err := lockedUsers(tx, c)
		if err != nil {
			return nil, false, err
		}
		for _, u := range users {
			switch {
			case slices.ContainsFunc(older, func(o Change) bool { return o.Crate == u.name }):
				// it moves back too, with a requirement of its own
			case !u.fromCratesIO:
				// A workspace member's Cargo.toml may ask for at least the locked
				// version, and Cargo.lock does not say. Going back below it would
				// need an edit there.
				if !slices.Contains(edits, c.Crate) {
					edits = append(edits, c.Crate)
				}
			default:
				// A crate that stays may ask for at least the locked version too, as
				// geo does of geo-types in qdrant. Then Cargo refuses to go back.
				if ok, err := allowsOlder(tx, u, c); err != nil || !ok {
					return nil, false, err
				}
			}
		}
	}
	return edits, true, nil
}

type lockedUser struct {
	name, version string
	fromCratesIO  bool
}

// lockedUsers lists the locked packages that depend on the version a change
// moves away from.
func lockedUsers(tx *sql.Tx, c Change) ([]lockedUser, error) {
	return collect(tx, `
		SELECT parent.name, parent.version, parent.from_crates_io
		FROM package child
		JOIN dependency d ON d.child_id = child.id
		JOIN package parent ON parent.id = d.parent_id
		WHERE child.name = ? AND child.version = ?`, func(rows *sql.Rows) (u lockedUser, err error) {
		return u, rows.Scan(&u.name, &u.version, &u.fromCratesIO)
	}, c.Crate, c.From)
}

// allowsOlder says whether a locked crates.io package that stays accepts the
// release a change moves back to. When its releases are not known, it says yes.
func allowsOlder(tx *sql.Tx, u lockedUser, c Change) (bool, error) {
	reqs, err := collect(tx, `
		SELECT d.req
		FROM release r JOIN release_dependency d ON d.release_id = r.id
		WHERE r.crate = ? AND r.version = ? AND d.crate = ?`, func(rows *sql.Rows) (req string, err error) {
		return req, rows.Scan(&req)
	}, u.name, u.version, c.Crate)
	if err != nil {
		return false, err
	}
	for _, req := range reqs {
		inUse, err := cargover.Matches(req, c.From)
		if err != nil || !inUse {
			continue // another of its requirements, such as one for another target
		}
		if ok, err := cargover.Matches(req, c.To); err != nil || !ok {
			return false, err
		}
	}
	return true, nil
}

func addBuilds(tx *sql.Tx, f *Finding, rust int) error {
	crates := slices.Clone(f.Undeclared)
	if f.BlockedBy != nil && !slices.Contains(crates, *f.BlockedBy) {
		crates = append(crates, *f.BlockedBy)
	}
	for _, crate := range crates {
		note := BuildNote{Crate: crate}
		err := tx.QueryRow(query("builds"), sql.Named("crate", crate.Name), sql.Named("version", crate.Version), sql.Named("rust", rust)).
			Scan(&note.Rust, &note.Passed, &note.Targets)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		} else if err != nil {
			return err
		}
		f.Builds = append(f.Builds, note)
	}
	return nil
}

// LockedRust is a locked release and the Rust version it declares.
type LockedRust struct {
	Crate Crate  `json:"crate"`
	Rust  string `json:"rust"`
}

// NewestLockedRust returns the locked release, among the crates loaded with
// AddReleases, that declares the newest Rust above the given one, or nil. Such a
// release means the project already needs that compiler, so the pin may be too
// old and the answers stricter than they need to be.
func (s *Store) NewestLockedRust(rust string) (*LockedRust, error) {
	rustNumber, err := cargover.RustNumber(rust)
	if err != nil {
		return nil, err
	}
	var found LockedRust
	err = s.db.QueryRow(query("locked_rust"), sql.Named("rust", rustNumber)).Scan(&found.Crate.Name, &found.Crate.Version, &found.Rust)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &found, err
}

func scanCrate(rows *sql.Rows) (c Crate, err error) {
	return c, rows.Scan(&c.Name, &c.Version)
}
