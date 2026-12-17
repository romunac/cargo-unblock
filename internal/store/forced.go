package store

import (
	"database/sql"
	"encoding/json"
	"errors"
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
		for _, m := range slices.Concat(f.AlsoMoves, f.OlderAlsoMoves) {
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
		if err := s.checkMoves(f.Changes, f.AlsoMoves, f.Verdict == Edit, pin); err != nil {
			return err
		}
		if err := s.checkMoves(f.Older, f.OlderAlsoMoves, false, pin); err != nil {
			return err
		}
	}
	return nil
}

// checkMoves checks what one set of changes moves too.
func (s *Store) checkMoves(changes []Change, moves []ForcedMove, edited bool, pin int) error {
	// Crates that move with the fix, or are moved too, keep nothing locked.
	moving := map[string]bool{}
	for _, c := range changes {
		moving[c.Crate] = true
	}
	for _, m := range moves {
		moving[m.Crate] = true
	}
	// Cargo frees what the packages it updates depended on before, and keeps
	// every other locked package where it is.
	roots := make([][2]string, len(changes))
	for k, c := range changes {
		roots[k] = [2]string{c.Crate, c.From}
	}
	rootsJSON, err := json.Marshal(roots)
	if err != nil {
		return err
	}
	below, err := collect(s.db, `
		WITH RECURSIVE down (id) AS (
		  SELECT p.id
		  FROM json_each(?) r
		  JOIN package p ON p.name = json_extract(r.value, '$[0]') AND p.version = json_extract(r.value, '$[1]')
		  UNION
		  SELECT d.child_id FROM down JOIN dependency d ON d.parent_id = down.id
		)
		SELECT p.name || ' ' || p.version FROM down JOIN package p ON p.id = down.id`,
		func(rows *sql.Rows) (key string, err error) { return key, rows.Scan(&key) }, string(rootsJSON))
	if err != nil {
		return err
	}
	freed := map[string]bool{}
	for _, key := range below {
		freed[key] = true
	}
	if edited {
		// After an edit to Cargo.toml, locked versions only guide Cargo,
		// which moves any of them that it has to.
		freed = nil
	}
	for j := range moves {
		if moves[j].Checked {
			continue // from an earlier round
		}
		if err := s.checkForcedMove(&moves[j], moving, freed, pin); err != nil {
			return fmt.Errorf("check what %s %s moves: %w", moves[j].By.Name, moves[j].By.Version, err)
		}
	}
	return nil
}

// checkLinks marks a clash when the release Cargo would add links a native
// library that a version of another line, kept by a crate that stays, links
// too: Cargo builds one package per library, as tikv-jemalloc-sys 0.8 cannot
// join the 0.7 that tikv-jemallocator keeps in qdrant.
func (s *Store) checkLinks(m *ForcedMove, users [][3]string, allowed []forcedRelease, moving map[string]bool) error {
	var links sql.NullString
	err := s.db.QueryRow(`SELECT links FROM release WHERE crate = ? AND version = ?`, m.Crate, allowed[0].version).Scan(&links)
	if err != nil || !links.Valid {
		return err
	}
	for _, u := range users {
		user, uses := Crate{Name: u[0], Version: u[1]}, u[2]
		if moving[user.Name] || sameLine(uses, allowed) {
			continue
		}
		// ring puts its version in the name, so two lines of it can coexist.
		var kept sql.NullString
		err := s.db.QueryRow(`SELECT links FROM release WHERE crate = ? AND version = ?`, m.Crate, uses).Scan(&kept)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		} else if err != nil {
			return err
		}
		if kept == links {
			m.ClashWith, m.ClashReq, m.ClashLinks = &user, uses, links.String
			return nil
		}
	}
	return nil
}

func (s *Store) checkForcedMove(m *ForcedMove, moving, freed map[string]bool, pin int) error {
	releases, err := collect(s.db, `
		SELECT version, COALESCE(rust_version, ''), COALESCE(rust_number, 0)
		FROM release
		WHERE crate = ? AND yanked = 0 AND prerelease = 0
		ORDER BY sort_key DESC`, func(rows *sql.Rows) (r forcedRelease, err error) {
		return r, rows.Scan(&r.version, &r.rust, &r.rustNumber)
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
	// A crate that stays keeps its requirement. Cargo locks one release per
	// compatible line, so that only matters when the version it uses is in the
	// line the new requirement asks for. Unless the update frees that version,
	// Cargo also keeps it where it is.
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
		if freed != nil && !freed[m.Crate+" "+uses] { // nil: everything is free
			held = uses
		}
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
	if err := s.checkLinks(m, users, allowed, moving); err != nil || m.ClashWith != nil {
		return err
	}
	fits := slices.IndexFunc(allowed, func(r forcedRelease) bool { return r.rustNumber <= pin })
	if held != "" {
		// Cargo will not move a version that the update does not free, so it has
		// to be moved first, to a release that every crate using it accepts.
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

// FollowMoves adds what each release that Cargo moves to or adds asks for in
// turn, as defmt 0.3.100 asks for defmt ^1, and wasi 0.14.4 for a wit-bindgen
// that no locked version meets. It says whether it added any, so that their
// releases can be loaded and checked.
func (s *Store) FollowMoves(findings []Finding) (bool, error) {
	added := false
	for i := range findings {
		f := &findings[i]
		for _, list := range []struct {
			changes []Change
			moves   *[]ForcedMove
		}{{f.Changes, &f.AlsoMoves}, {f.Older, &f.OlderAlsoMoves}} {
			more, err := s.followMoves(list.changes, list.moves)
			if err != nil {
				return false, err
			}
			added = added || more
		}
	}
	return added, nil
}

func (s *Store) followMoves(changes []Change, moves *[]ForcedMove) (bool, error) {
	added := false
	known := map[[2]string]bool{}
	for _, c := range changes {
		known[[2]string{c.Crate, ""}] = true
	}
	for _, m := range *moves {
		known[[2]string{m.Crate, m.Req}] = true
	}
	for j := 0; j < len(*moves); j++ {
		m := (*moves)[j]
		noFit := m.NeedsRust != "" && m.Fits == ""
		if !m.Checked || m.ClashWith != nil || noFit || m.followed {
			continue // a release that cannot be used asks for nothing worth checking
		}
		(*moves)[j].followed = true
		by := Crate{Name: m.Crate, Version: m.Picks}
		if m.Fits != "" {
			by.Version = m.Fits // the release the pin leaves
		} else if m.MoveFirst != nil {
			by.Version = m.MoveFirst.To
		}
		forced, err := collect(s.db, query("forced_moves"), func(rows *sql.Rows) (next ForcedMove, err error) {
			next.By = by
			return next, rows.Scan(&next.Crate, &next.Req, &next.New)
		}, sql.Named("crate", by.Name), sql.Named("version", by.Version),
			sql.Named("asker", m.By.Name), sql.Named("asker_version", m.By.Version), sql.Named("asker_req", m.Req))
		if err != nil {
			return false, fmt.Errorf("find what %s %s brings: %w", by.Name, by.Version, err)
		}
		for _, next := range forced {
			if known[[2]string{next.Crate, ""}] || known[[2]string{next.Crate, next.Req}] {
				continue
			}
			known[[2]string{next.Crate, next.Req}] = true
			*moves = append(*moves, next)
			added = true
		}
	}
	return added, nil
}
