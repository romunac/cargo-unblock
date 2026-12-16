// Package lockfile reads Cargo.lock files.
package lockfile

import (
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/BurntSushi/toml"
)

// newestFormat is the newest Cargo.lock format this parser was written for.
const newestFormat = 4

const cratesIO = "registry+https://github.com/rust-lang/crates.io-index"
const cratesIOSparse = "sparse+https://index.crates.io/"

// Package is one locked package.
type Package struct {
	Name         string
	Version      string
	Source       string // empty for workspace members and path dependencies
	FromCratesIO bool
	Dependencies []int // positions in the slice Parse returns
}

type rawPackage struct {
	Name         string   `toml:"name"`
	Version      string   `toml:"version"`
	Source       string   `toml:"source"`
	Dependencies []string `toml:"dependencies"`
}

// Parse reads a Cargo.lock and resolves every dependency to a package. It fails
// when the file is malformed, has no packages or uses a newer format.
func Parse(r io.Reader) ([]Package, error) {
	var raw struct {
		Version  int          `toml:"version"`
		Packages []rawPackage `toml:"package"`
	}
	if _, err := toml.NewDecoder(r).Decode(&raw); err != nil {
		return nil, fmt.Errorf("read Cargo.lock: %w", err)
	}
	if raw.Version > newestFormat {
		return nil, fmt.Errorf("Cargo.lock has format %d, newer than the supported %d", raw.Version, newestFormat)
	}
	if len(raw.Packages) == 0 {
		return nil, errors.New("Cargo.lock lists no packages")
	}

	packages := make([]Package, len(raw.Packages))
	byName := map[string][]int{}
	for i, p := range raw.Packages {
		if p.Name == "" || p.Version == "" {
			return nil, fmt.Errorf("package %d in Cargo.lock has no name or version", i+1)
		}
		packages[i] = Package{
			Name: p.Name, Version: p.Version, Source: p.Source,
			FromCratesIO: p.Source == cratesIO || p.Source == cratesIOSparse,
		}
		byName[p.Name] = append(byName[p.Name], i)
	}
	for i, p := range raw.Packages {
		for _, text := range p.Dependencies {
			target, err := resolve(text, packages, byName)
			if err != nil {
				return nil, fmt.Errorf("%s %s: %w", p.Name, p.Version, err)
			}
			packages[i].Dependencies = append(packages[i].Dependencies, target)
		}
	}
	return packages, nil
}

// resolve finds the package a dependency entry means. Cargo writes "name", or
// "name version", or "name version (source)", using the shortest clear form. A local package has no
// source to write, so an entry that also fits a release means the local one.
func resolve(text string, packages []Package, byName map[string][]int) (int, error) {
	fields := strings.Fields(text)
	if len(fields) == 0 {
		return 0, errors.New("empty dependency entry")
	}
	found, matches := 0, 0
	local, locals := 0, 0
	for _, i := range byName[fields[0]] {
		p := packages[i]
		if len(fields) > 1 && p.Version != fields[1] {
			continue
		}
		if len(fields) > 2 && withoutCommit(p.Source) != withoutCommit(strings.Trim(fields[2], "()")) {
			continue
		}
		found = i
		matches++
		if p.Source == "" {
			local = i
			locals++
		}
	}
	if matches > 1 && locals == 1 && len(fields) == 2 {
		return local, nil
	}
	if matches != 1 {
		return 0, fmt.Errorf("dependency %q matches %d packages in Cargo.lock", text, matches)
	}
	return found, nil
}

// withoutCommit drops the "#commit" that git sources have only in some places.
func withoutCommit(source string) string {
	base, _, _ := strings.Cut(source, "#")
	return base
}
