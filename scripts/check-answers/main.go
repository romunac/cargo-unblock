// Command check-answers reads a report from cargo unblock --json on standard
// input and checks each answer against the crates.io index, for CI runs on real
// lockfiles. Run it as:
//
//	cargo-unblock --json --lockfile Cargo.lock | go run ./scripts/check-answers -lockfile Cargo.lock
//
// It exits with 1 and lists the problems when an answer names a release that does
// not exist, is yanked or is a pre-release, when an UPDATE or EDIT lists no
// change or needs a newer compiler, or when a BLOCKED answer names a release that
// does not declare the compiler it says.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/romunac/cargo-unblock/internal/cargover"
	"github.com/romunac/cargo-unblock/internal/fetch"
	"github.com/romunac/cargo-unblock/internal/lockfile"
	"github.com/romunac/cargo-unblock/internal/store"
)

type report struct {
	Rust     string          `json:"rust"`
	Findings []store.Finding `json:"findings"`
}

func main() {
	path := flag.String("lockfile", "Cargo.lock", "the Cargo.lock the report was made from")
	flag.Parse()
	problems, err := check(context.Background(), os.Stdin, *path, fetch.NewClient())
	if err != nil {
		fmt.Fprintln(os.Stderr, "check-answers:", err)
		os.Exit(1)
	}
	for _, p := range problems {
		fmt.Println(p)
	}
	if len(problems) > 0 {
		os.Exit(1)
	}
	fmt.Println("every answer agrees with the crates.io index")
}

type key struct{ crate, version string }

func check(ctx context.Context, input io.Reader, path string, client fetch.Client) ([]string, error) {
	var r report
	if err := json.NewDecoder(input).Decode(&r); err != nil {
		return nil, fmt.Errorf("read the report: %w", err)
	}
	pin, err := cargover.RustNumber(r.Rust)
	if err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	packages, err := lockfile.Parse(file)
	if err != nil {
		return nil, err
	}
	locked := map[key]bool{}
	for _, p := range packages {
		locked[key{p.Name, p.Version}] = true
	}

	var crates []string
	for _, f := range r.Findings {
		for _, c := range slices.Concat(f.Changes, f.Older) {
			crates = append(crates, c.Crate)
		}
		if f.BlockedBy != nil {
			crates = append(crates, f.BlockedBy.Name)
		}
	}
	slices.Sort(crates)
	releases, err := client.Releases(ctx, slices.Compact(crates), nil)
	if err != nil {
		return nil, err
	}
	known := map[key]store.Release{}
	for crate, all := range releases {
		for _, release := range all {
			known[key{crate, release.Version}] = release
		}
	}

	var problems []string
	for _, f := range r.Findings {
		where := fmt.Sprintf("%s %s through %s (%s)", f.Vulnerable.Name, f.Vulnerable.Version, f.Chain[0].Name, f.Verdict)
		problem := func(format string, args ...any) {
			problems = append(problems, where+": "+fmt.Sprintf(format, args...))
		}
		for _, c := range slices.Concat(f.Changes, f.Older) {
			to := key{c.Crate, c.To}
			release, ok := known[to]
			switch {
			case !locked[key{c.Crate, c.From}]:
				problem("moves from %s %s, which is not locked", c.Crate, c.From)
			case !ok:
				problem("moves to %s %s, which crates.io does not have", c.Crate, c.To)
			case locked[to]:
				// already built in this project, so trusted as it is
			case release.Yanked:
				problem("moves to %s %s, which is yanked", c.Crate, c.To)
			case cargover.IsPrerelease(c.To):
				problem("moves to %s %s, a pre-release", c.Crate, c.To)
			}
		}
		switch f.Verdict {
		case store.Update, store.Edit:
			if len(f.Changes) == 0 {
				problem("lists no change")
			}
			for _, c := range f.Changes {
				release := known[key{c.Crate, c.To}]
				if needs, err := cargover.RustNumber(release.RustVersion); err == nil && needs > pin && !locked[key{c.Crate, c.To}] {
					problem("%s %s declares Rust %s, newer than %s", c.Crate, c.To, release.RustVersion, r.Rust)
				}
			}
		case store.Blocked:
			if f.BlockedBy == nil {
				problem("names no blocking release")
				break
			}
			declared := known[key{f.BlockedBy.Name, f.BlockedBy.Version}].RustVersion
			if declared != f.NeedsRust {
				problem("%s %s declares Rust %q, not %q", f.BlockedBy.Name, f.BlockedBy.Version, declared, f.NeedsRust)
			}
			if needs, err := cargover.RustNumber(f.NeedsRust); err != nil || needs <= pin {
				problem("is blocked by Rust %s, which is not newer than %s", f.NeedsRust, r.Rust)
			}
		case store.NoFix:
		default:
			return nil, errors.New("unknown verdict " + string(f.Verdict))
		}
	}
	return problems, nil
}
