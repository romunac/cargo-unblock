package lockfile

import (
	"slices"
	"strings"
	"testing"
)

const header = "version = 4\n"
const registry = `source = "registry+https://github.com/rust-lang/crates.io-index"` + "\n"

func pkg(name, version, source string, deps ...string) string {
	s := "[[package]]\nname = \"" + name + "\"\nversion = \"" + version + "\"\n" + source
	if len(deps) > 0 {
		s += "dependencies = [\"" + strings.Join(deps, "\", \"") + "\"]\n"
	}
	return s
}

func TestParseResolvesDependencies(t *testing.T) {
	// "a" exists twice, so Cargo writes its version; "b" once, so it does not.
	got, err := Parse(strings.NewReader(header +
		pkg("app", "0.1.0", "", "a 2.0.0", "b") +
		pkg("a", "1.0.0", registry) +
		pkg("a", "2.0.0", registry) +
		pkg("b", "1.0.0", registry, "a 1.0.0")))
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{2, 3}; !slices.Equal(got[0].Dependencies, want) {
		t.Errorf("app dependencies = %v, want %v", got[0].Dependencies, want)
	}
	if want := []int{1}; !slices.Equal(got[3].Dependencies, want) {
		t.Errorf("b dependencies = %v, want %v", got[3].Dependencies, want)
	}
	if got[0].FromCratesIO || !got[1].FromCratesIO {
		t.Error("only registry packages should be marked as from crates.io")
	}
}

func TestParseUsesSourceWhenNameAndVersionRepeat(t *testing.T) {
	git := `source = "git+https://example.com/a?branch=main#abc"` + "\n"
	got, err := Parse(strings.NewReader(header +
		pkg("app", "0.1.0", "", "a 1.0.0 (git+https://example.com/a?branch=main)") +
		pkg("a", "1.0.0", git) +
		pkg("a", "1.0.0", registry)))
	if err != nil {
		t.Fatal(err)
	}
	if want := []int{1}; !slices.Equal(got[0].Dependencies, want) {
		t.Errorf("dependencies = %v, want %v", got[0].Dependencies, want)
	}
	if got[1].FromCratesIO {
		t.Error("a git package was marked as from crates.io")
	}
}

func TestParseReadsVersion3(t *testing.T) {
	_, err := Parse(strings.NewReader("version = 3\n" + pkg("app", "0.1.0", "")))
	if err != nil {
		t.Fatal(err)
	}
}

func TestParseRejectsBrokenFiles(t *testing.T) {
	tests := map[string]string{
		"not TOML":            "[[package",
		"no packages":         header,
		"future format":       "version = 99\n" + pkg("app", "0.1.0", ""),
		"missing dependency":  header + pkg("app", "0.1.0", "", "ghost"),
		"unclear dependency":  header + pkg("app", "0.1.0", "", "a") + pkg("a", "1.0.0", registry) + pkg("a", "2.0.0", registry),
		"package has no name": header + pkg("", "0.1.0", ""),
	}
	for name, input := range tests {
		if _, err := Parse(strings.NewReader(input)); err == nil {
			t.Errorf("%s: parsed, want an error", name)
		}
	}
}

func TestLocalCopyWithTheSameVersionAsARelease(t *testing.T) {
	// As in tikv: the entry without a source means the local package.
	packages, err := Parse(strings.NewReader(`version = 3
[[package]]
name = "app"
version = "0.1.0"
dependencies = ["list 0.1.3"]
[[package]]
name = "list"
version = "0.1.3"
dependencies = ["list 0.1.3 (registry+https://github.com/rust-lang/crates.io-index)"]
[[package]]
name = "list"
version = "0.1.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
`))
	if err != nil {
		t.Fatal(err)
	}
	if app, local := packages[0].Dependencies[0], packages[1].Dependencies[0]; app != 1 || local != 2 {
		t.Errorf("app depends on %d and the local copy on %d, want 1 and 2", app, local)
	}
}
