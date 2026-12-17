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

// ChannelError means that a toolchain file names a channel that is not a
// version, such as "nightly-2026-01-30", and no other file names a version.
// It wraps ErrNotPinned.
type ChannelError struct {
	File, Channel string
}

func (e *ChannelError) Error() string {
	return fmt.Sprintf("%s names %q, which is not a version number", e.File, e.Channel)
}

func (e *ChannelError) Unwrap() error { return ErrNotPinned }

// Detect reads the Rust version from the files in dir, and says which file it
// came from. A toolchain file counts before rust-version in Cargo.toml, unless it
// names a moving channel such as "stable". When nothing names a version, the
// error is a *ChannelError if a toolchain file names a channel, and ErrNotPinned
// otherwise.
func Detect(dir string) (rust, file string, err error) {
	var named *ChannelError // the first channel that is not a version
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
		version, _, _ := strings.Cut(rust, "-") // drop a host such as -x86_64-unknown-linux-gnu
		if _, err := cargover.RustNumber(version); err == nil {
			return version, source.file, nil
		}
		if named == nil && rust != "" && source.file != "Cargo.toml" {
			named = &ChannelError{File: source.file, Channel: rust}
		}
	}
	if named != nil {
		return "", "", named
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
	return name, nil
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
