// Package toolchain finds the Rust version a project is pinned to.
package toolchain

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/romunac/cargo-unblock/internal/cargover"
)

// ErrNotPinned means that no file in the project names a Rust version.
var ErrNotPinned = errors.New("no pinned Rust version found")

// Detect reads the Rust version from the files in dir, and says which file it
// came from. A toolchain file counts before rust-version in Cargo.toml, unless it
// names a moving channel such as "stable".
func Detect(dir string) (rust, file string, err error) {
	for _, source := range []struct {
		file string
		read func(string) (string, error)
	}{
		{"rust-toolchain", channel}, // rustup prefers this older name when both exist
		{"rust-toolchain.toml", channel},
		{"Cargo.toml", rustVersion},
	} {
		text, err := os.ReadFile(filepath.Join(dir, source.file))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return "", "", err
		}
		rust, err := source.read(string(text))
		if err != nil {
			return "", "", fmt.Errorf("read %s: %w", source.file, err)
		}
		if _, err := cargover.RustNumber(rust); err == nil {
			return rust, source.file, nil
		}
	}
	return "", "", ErrNotPinned
}

// channel reads a toolchain file: TOML, or in its oldest form just the channel.
func channel(text string) (string, error) {
	name := strings.TrimSpace(text)
	if strings.ContainsAny(name, "[\n") {
		var config struct {
			Toolchain struct {
				Channel string `toml:"channel"`
			} `toml:"toolchain"`
		}
		if _, err := toml.Decode(text, &config); err != nil {
			return "", err
		}
		name = config.Toolchain.Channel
	}
	version, _, _ := strings.Cut(name, "-") // drop a host such as -x86_64-unknown-linux-gnu
	return version, nil
}

func rustVersion(text string) (string, error) {
	type pkg struct {
		RustVersion any `toml:"rust-version"` // a table when inherited from the workspace
	}
	var manifest struct {
		Package   pkg `toml:"package"`
		Workspace struct {
			Package pkg `toml:"package"`
		} `toml:"workspace"`
	}
	if _, err := toml.Decode(text, &manifest); err != nil {
		return "", err
	}
	if own, ok := manifest.Package.RustVersion.(string); ok {
		return own, nil
	}
	shared, _ := manifest.Workspace.Package.RustVersion.(string)
	return shared, nil
}
