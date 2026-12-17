package store

import (
	"database/sql"
	"fmt"
	"slices"

	"github.com/romunac/cargo-unblock/internal/cargover"
)

// ForcedMoveCrates lists the crates whose releases CheckForcedMoves needs and
// that are not loaded yet: each crate that a fix moves too, and each crate
// that depends on it, whose requirement can rule a release out.
func (s *Store) ForcedMoveCrates(findings []Finding) ([]string, error) {
	var moved []string
	for _, f := range findings {
		for _, m := range f.AlsoMoves {
			moved = append(moved, m.Crate)
		}
	}
	slices.Sort(moved)
	moved = slices.Compact(moved)
	var missing []string
	for _, crate := range moved {
		names, err := collect(s.db, `
			SELECT DISTINCT parent.name
			FROM package child
			JOIN dependency d ON d.child_id = child.id
			JOIN package parent ON parent.id = d.parent_id AND parent.from_crates_io = 1
			WHERE child.name = ?`, func(rows *sql.Rows) (name string, err error) {
			return name, rows.Scan(&name)
		}, crate)
		if err != nil {
			return nil, err
		}
		for _, name := range append(names, crate) {
			var loaded bool
			if err := s.db.QueryRow(`SELECT EXISTS (SELECT 1 FROM release WHERE crate = ?)`, name).Scan(&loaded); err != nil {
				return nil, err
			}
			if !loaded {
				missing = append(missing, name)
			}
		}
	}
	slices.Sort(missing)
	return slices.Compact(missing), nil
}

type forcedRelease struct {
	version    string
	sortKey    string
	rust       string
	rustNumber int // 0 when undeclared
}

// CheckForcedMoves works out, for each crate that a fix moves too, what Cargo
// before 1.84 picks: the newest release that the new requirement and the
// requirements of the crates that stay allow. Crates without loaded releases
// stay unchecked.
func (s *Store) CheckForcedMoves(findings []Finding, rust string) error {
	pin, err := cargover.RustNumber(rust)
	if err != nil {
		return err
	}
	for i := range findings {
		f := &findings[i]
		moving := map[string]bool{}
		for _, c := range f.Changes {
			moving[c.Crate] = true
		}
		for j := range f.AlsoMoves {
			if err := s.checkForcedMove(&f.AlsoMoves[j], moving, pin); err != nil {
				return fmt.Errorf("check what %s %s moves: %w", f.AlsoMoves[j].By.Name, f.AlsoMoves[j].By.Version, err)
			}
		}
	}
	return nil
}

func (s *Store) checkForcedMove(m *ForcedMove, moving map[string]bool, pin int) error {
	releases, err := collect(s.db, `
		SELECT version, sort_key, COALESCE(rust_version, ''), COALESCE(rust_number, 0)
		FROM release
		WHERE crate = ? AND yanked = 0 AND prerelease = 0
		ORDER BY sort_key DESC`, func(rows *sql.Rows) (r forcedRelease, err error) {
		return r, rows.Scan(&r.version, &r.sortKey, &r.rust, &r.rustNumber)
	}, m.Crate)
	if err != nil || len(releases) == 0 {
		return err
	}
	allowed, err := matching(releases, m.Req)
	if err != nil {
		return err
	}
	if len(allowed) == 0 {
		return nil // nothing published meets it: leave it unchecked
	}
	// A crate that stays keeps its requirement, and Cargo keeps the version it
	// uses locked. Cargo locks one release per compatible line, so that only
	// matters when the version is in the line the new requirement asks for.
	users, err := collect(s.db, `
		SELECT parent.name, parent.version, child.version
		FROM package child
		JOIN dependency d ON d.child_id = child.id
		JOIN package parent ON parent.id = d.parent_id
		WHERE child.name = ?
		ORDER BY parent.name, parent.version`, func(rows *sql.Rows) (u [3]string, err error) {
		return u, rows.Scan(&u[0], &u[1], &u[2])
	}, m.Crate)
	if err != nil {
		return err
	}
	held := ""
	for _, u := range users {
		user, uses := Crate{Name: u[0], Version: u[1]}, u[2]
		if moving[user.Name] || !sameLine(uses, allowed) {
			continue
		}
		held = uses
		reqs, err := collect(s.db, `
			SELECT d.req
			FROM release r JOIN release_dependency d ON d.release_id = r.id
			WHERE r.crate = ? AND r.version = ? AND d.crate = ?`, func(rows *sql.Rows) (req string, err error) {
			return req, rows.Scan(&req)
		}, user.Name, user.Version, m.Crate)
		if err != nil {
			return err
		}
		for _, req := range reqs {
			if ok, err := cargover.Matches(req, uses); err != nil || !ok {
				continue // another of its requirements, such as one for another target
			}
			kept, err := matching(allowed, req)
			if err != nil {
				return err
			}
			if len(kept) == 0 {
				m.Checked, m.ClashWith, m.ClashReq = true, &user, req
				return nil
			}
			allowed = kept
		}
	}
	m.Checked = true
	fits := slices.IndexFunc(allowed, func(r forcedRelease) bool { return r.rustNumber <= pin })
	if held != "" {
		// Cargo will not move a version that a crate which stays has locked, so
		// it has to be moved first, to a release that all of them accept.
		if fits < 0 {
			lowest := slices.MinFunc(allowed, func(a, b forcedRelease) int { return a.rustNumber - b.rustNumber })
			m.Picks, m.NeedsRust = lowest.version, lowest.rust
			return nil
		}
		m.MoveFirst = &Change{Crate: m.Crate, From: held, To: allowed[fits].version}
		return nil
	}
	m.Picks = allowed[0].version
	if fits != 0 {
		m.NeedsRust = allowed[0].rust
		if fits > 0 {
			m.Fits = allowed[fits].version
		}
	}
	return nil
}

func matching(releases []forcedRelease, req string) ([]forcedRelease, error) {
	var kept []forcedRelease
	for _, r := range releases {
		ok, err := cargover.Matches(req, r.version)
		if err != nil {
			return nil, err
		}
		if ok {
			kept = append(kept, r)
		}
	}
	return kept, nil
}

// sameLine says whether version is in the compatible line of any release.
func sameLine(version string, releases []forcedRelease) bool {
	for _, r := range releases {
		if ok, err := cargover.Matches("^"+r.version, version); err == nil && ok {
			return true
		}
		if ok, err := cargover.Matches("^"+version, r.version); err == nil && ok {
			return true
		}
	}
	return false
}
