package toolchain

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestDetect(t *testing.T) {
	for name, test := range map[string]struct {
		files         map[string]string
		rust, pinFile string // empty when detection should fail
	}{
		"toolchain file wins": {map[string]string{
			"rust-toolchain.toml": "[toolchain]\nchannel = \"1.93.1\"\n",
			"Cargo.toml":          "[package]\nrust-version = \"1.85\"\n"}, "1.93.1", "rust-toolchain.toml"},
		"channel with a host": {map[string]string{
			"rust-toolchain.toml": "[toolchain]\nchannel = \"1.93.1-x86_64-unknown-linux-gnu\"\n"}, "1.93.1", "rust-toolchain.toml"},
		"old plain file": {map[string]string{"rust-toolchain": "1.80.0\n"}, "1.80.0", "rust-toolchain"},
		"old file name, TOML inside": {map[string]string{
			"rust-toolchain": "[toolchain]\nchannel = \"1.80\"\n"}, "1.80", "rust-toolchain"},
		"old file name wins, as in rustup": {map[string]string{
			"rust-toolchain": "1.80.0", "rust-toolchain.toml": "[toolchain]\nchannel = \"1.90\"\n"}, "1.80.0", "rust-toolchain"},
		"stable pins nothing": {map[string]string{
			"rust-toolchain.toml": "[toolchain]\nchannel = \"stable\"\n",
			"Cargo.toml":          "[package]\nrust-version = \"1.89\"\n"}, "1.89", "Cargo.toml"},
		"components only": {map[string]string{
			"rust-toolchain.toml": "[toolchain]\ncomponents = [\"clippy\"]\n",
			"Cargo.toml":          "[package]\nrust-version = \"1.89\"\n"}, "1.89", "Cargo.toml"},
		"workspace": {map[string]string{"Cargo.toml": "[workspace.package]\nrust-version = \"1.85\"\n"}, "1.85", "Cargo.toml"},
		"package inherits from its workspace": {map[string]string{
			"Cargo.toml": "[package]\nrust-version.workspace = true\n[workspace.package]\nrust-version = \"1.85\"\n"}, "1.85", "Cargo.toml"},
		"nothing pinned":   {map[string]string{"Cargo.toml": "[package]\nname = \"x\"\n"}, "", ""},
		"nightly only":     {map[string]string{"rust-toolchain": "nightly-2026-01-01"}, "", ""},
		"no files":         {nil, "", ""},
		"broken toolchain": {map[string]string{"rust-toolchain.toml": "[toolchain", "Cargo.toml": "[package]\nrust-version = \"1.89\"\n"}, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for file, text := range test.files {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			rust, pinFile, err := Detect(dir)
			if rust != test.rust || pinFile != test.pinFile || (err == nil) != (test.rust != "") {
				t.Errorf("Detect = %q, %q, %v; want %q, %q", rust, pinFile, err, test.rust, test.pinFile)
			}
		})
	}
}

func TestDetectNamesTheChannel(t *testing.T) {
	for name, test := range map[string]struct {
		files   map[string]string
		channel string // empty when no channel should be named
	}{
		"nightly in TOML": {map[string]string{
			"rust-toolchain.toml": "[toolchain]\nchannel = \"nightly-2026-01-30\"\n"}, "nightly-2026-01-30"},
		"stable in the old file": {map[string]string{"rust-toolchain": "stable\n"}, "stable"},
		"no toolchain file":      {map[string]string{"Cargo.toml": "[package]\nname = \"x\"\n"}, ""},
		"components only":        {map[string]string{"rust-toolchain.toml": "[toolchain]\ncomponents = [\"clippy\"]\n"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for file, text := range test.files {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, _, err := Detect(dir)
			if !errors.Is(err, ErrNotPinned) {
				t.Fatalf("Detect error = %v, want one that wraps ErrNotPinned", err)
			}
			var named *ChannelError
			got := ""
			if errors.As(err, &named) {
				got = named.Channel
			}
			if got != test.channel {
				t.Errorf("channel named = %q, want %q", got, test.channel)
			}
		})
	}
}
