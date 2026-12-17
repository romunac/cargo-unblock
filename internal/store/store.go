// Package store holds the locked packages, advisories and releases in SQLite and
// works out, in SQL, why a security fix can or cannot be installed.
package store

import (
	"database/sql"
	"database/sql/driver"
	"embed"
	"fmt"

	"modernc.org/sqlite"

	"github.com/romunac/cargo-unblock/internal/cargover"
	"github.com/romunac/cargo-unblock/internal/lockfile"
)

//go:embed schema.sql
var schema string

//go:embed queries/*.sql
var queryFiles embed.FS

func init() {
	sqlite.MustRegisterDeterministicScalarFunction("req_matches", 2, reqMatches)
}

// reqMatches is the SQL function req_matches(requirement, version).
func reqMatches(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
	req, reqIsText := args[0].(string)
	version, versionIsText := args[1].(string)
	if !reqIsText || !versionIsText {
		return nil, fmt.Errorf("req_matches needs two text arguments, got %T and %T", args[0], args[1])
	}
	matches, err := cargover.Matches(req, version)
	if err != nil {
		return nil, err
	}
	if matches {
		return int64(1), nil
	}
	return int64(0), nil
}

// query returns one of the embedded SQL files. The names are constants in this
// package, so a missing file is a programming error.
func query(name string) string {
	text, err := queryFiles.ReadFile("queries/" + name + ".sql")
	if err != nil {
		panic(err)
	}
	return string(text)
}

// Store is the database for one run.
type Store struct {
	db *sql.DB
}

// Open creates an empty store at path, or in memory for ":memory:".
func Open(path string) (*Store, error) {
	db, err := sql.Open("sqlite", path+"?_pragma=foreign_keys(1)")
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	db.SetMaxOpenConns(1) // each connection to ":memory:" would be its own database
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("create tables: %w", err)
	}
	return &Store{db: db}, nil
}

// Close releases the database.
func (s *Store) Close() error { return s.db.Close() }

// Advisory is one RustSec advisory about one crate.
type Advisory struct {
	ID      string
	Summary string
	Kind    string // empty means a vulnerability
	Crate   string
	Ranges  []Range
}

// Range is a span of affected versions. Fixed is empty when no fix exists.
type Range struct {
	Introduced string
	Fixed      string
}

// Release is one version of a crate on crates.io.
type Release struct {
	Version      string
	RustVersion  string // empty when the release declares none
	Yanked       bool
	Links        string // the native library it links, if any
	Dependencies []Requirement
	// Turns maps a feature to the optional dependencies, by their name in
	// Cargo.toml, that turning it on turns on.
	Turns map[string][]string
}

// Requirement is a release's dependency on another crate.
type Requirement struct {
	Crate    string
	Req      string
	Key      string // the name in Cargo.toml, which differs from Crate when renamed; empty means Crate
	Optional bool   // used only when a feature turns it on
	// ByDefault marks an optional requirement that the default features turn on.
	ByDefault bool
	Features  []string // the features of Crate it asks for
}

// inTransaction runs work and keeps its changes only if it succeeds.
func (s *Store) inTransaction(work func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() // does nothing after a commit
	if err := work(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// AddPackages stores the locked packages. Dependencies are positions in packages.
func (s *Store) AddPackages(packages []lockfile.Package) error {
	return s.inTransaction(func(tx *sql.Tx) error {
		for i, p := range packages {
			key, err := cargover.SortKey(p.Version)
			if err != nil {
				return fmt.Errorf("package %s: %w", p.Name, err)
			}
			if _, err := tx.Exec(`INSERT INTO package (id, name, version, sort_key, from_crates_io) VALUES (?, ?, ?, ?, ?)`,
				i, p.Name, p.Version, key, p.FromCratesIO); err != nil {
				return fmt.Errorf("store package %s: %w", p.Name, err)
			}
		}
		for i, p := range packages {
			for _, child := range p.Dependencies {
				if _, err := tx.Exec(`INSERT OR IGNORE INTO dependency (parent_id, child_id) VALUES (?, ?)`, i, child); err != nil {
					return fmt.Errorf("store dependencies of %s: %w", p.Name, err)
				}
			}
		}
		return nil
	})
}

// AddAdvisories stores advisories. One advisory may appear once per crate.
func (s *Store) AddAdvisories(advisories []Advisory) error {
	return s.inTransaction(func(tx *sql.Tx) error {
		for _, a := range advisories {
			kind := a.Kind
			if kind == "" {
				kind = "vulnerability"
			}
			if _, err := tx.Exec(`INSERT OR IGNORE INTO advisory (id, summary, kind) VALUES (?, ?, ?)`, a.ID, a.Summary, kind); err != nil {
				return fmt.Errorf("store advisory %s: %w", a.ID, err)
			}
			for _, r := range a.Ranges {
				from, err := cargover.SortKey(r.Introduced)
				if err != nil {
					return fmt.Errorf("advisory %s: %w", a.ID, err)
				}
				var fixed, fixedKey any
				if r.Fixed != "" {
					key, err := cargover.SortKey(r.Fixed)
					if err != nil {
						return fmt.Errorf("advisory %s: %w", a.ID, err)
					}
					fixed, fixedKey = r.Fixed, key
				}
				if _, err := tx.Exec(`INSERT INTO affected_range (advisory_id, crate, from_key, fixed, fixed_key) VALUES (?, ?, ?, ?, ?)`,
					a.ID, a.Crate, from, fixed, fixedKey); err != nil {
					return fmt.Errorf("store advisory %s: %w", a.ID, err)
				}
			}
		}
		return nil
	})
}

// AddReleases stores every release of one crate.
func (s *Store) AddReleases(crate string, releases []Release) error {
	return s.inTransaction(func(tx *sql.Tx) error {
		for _, r := range releases {
			key, err := cargover.SortKey(r.Version)
			if err != nil {
				return fmt.Errorf("crate %s: %w", crate, err)
			}
			var rust, rustNumber any
			if r.RustVersion != "" {
				number, err := cargover.RustNumber(r.RustVersion)
				if err != nil {
					return fmt.Errorf("crate %s %s: %w", crate, r.Version, err)
				}
				rust, rustNumber = r.RustVersion, number
			}
			result, err := tx.Exec(`INSERT INTO release (crate, version, sort_key, prerelease, yanked, rust_version, rust_number, links) VALUES (?, ?, ?, ?, ?, ?, ?, NULLIF(?, ''))`,
				crate, r.Version, key, cargover.IsPrerelease(r.Version), r.Yanked, rust, rustNumber, r.Links)
			if err != nil {
				return fmt.Errorf("store %s %s: %w", crate, r.Version, err)
			}
			id, err := result.LastInsertId()
			if err != nil {
				return err
			}
			for _, d := range r.Dependencies {
				key := d.Key
				if key == "" {
					key = d.Crate
				}
				if _, err := tx.Exec(`INSERT OR IGNORE INTO release_dependency (release_id, key, crate, req, optional, by_default) VALUES (?, ?, ?, ?, ?, ?)`,
					id, key, d.Crate, d.Req, d.Optional, d.ByDefault); err != nil {
					return fmt.Errorf("store dependencies of %s %s: %w", crate, r.Version, err)
				}
				for _, feature := range d.Features {
					if _, err := tx.Exec(`INSERT OR IGNORE INTO requirement_feature (release_id, crate, req, feature) VALUES (?, ?, ?, ?)`,
						id, d.Crate, d.Req, feature); err != nil {
						return fmt.Errorf("store features %s %s asks of %s: %w", crate, r.Version, d.Crate, err)
					}
				}
			}
			for feature, keys := range r.Turns {
				for _, key := range keys {
					if _, err := tx.Exec(`INSERT OR IGNORE INTO release_feature (release_id, feature, key) VALUES (?, ?, ?)`,
						id, feature, key); err != nil {
						return fmt.Errorf("store features of %s %s: %w", crate, r.Version, err)
					}
				}
			}
		}
		return nil
	})
}

// Build is one TierWatch build of a crate version.
type Build struct {
	Crate, Version string
	Rust           string // the compiler, such as 1.88
	Target         string
	Passed         bool
}

// AddBuilds stores TierWatch results.
func (s *Store) AddBuilds(builds []Build) error {
	return s.inTransaction(func(tx *sql.Tx) error {
		for _, b := range builds {
			number, err := cargover.RustNumber(b.Rust)
			if err != nil {
				return fmt.Errorf("build of %s: %w", b.Crate, err)
			}
			if _, err := tx.Exec(`INSERT INTO build_check (crate, version, rust, rust_number, target, passed) VALUES (?, ?, ?, ?, ?, ?)`,
				b.Crate, b.Version, b.Rust, number, b.Target, b.Passed); err != nil {
				return fmt.Errorf("store build of %s: %w", b.Crate, err)
			}
		}
		return nil
	})
}

// ChainCrates lists the crates whose releases Explain needs.
func (s *Store) ChainCrates() ([]string, error) {
	return collect(s.db, query("chain_crates"), func(rows *sql.Rows) (name string, err error) {
		return name, rows.Scan(&name)
	})
}

type querier interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

// collect runs a query and reads all of its rows.
func collect[T any](q querier, text string, scan func(*sql.Rows) (T, error), args ...any) ([]T, error) {
	rows, err := q.Query(text, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []T
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return nil, err
		}
		all = append(all, item)
	}
	return all, rows.Err()
}
