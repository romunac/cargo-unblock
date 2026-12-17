package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/romunac/cargo-unblock/internal/fetch"
)

// savedBuilds stands in for TierWatch, which does not build these crates.
const savedBuilds = `{"format":1,"results":[
	{"crate_name":"gix","crate_version":"0.91.0","toolchain":"1.92","target":"a","outcome":{"status":"pass"}},
	{"crate_name":"gix","crate_version":"0.91.0","toolchain":"1.92","target":"b","outcome":{"status":"compile-error"}}]}`

// savedClient serves the index files and the advisory saved in testdata/<project>.
func savedClient(t *testing.T, project, advisoryID string) fetch.Client {
	t.Helper()
	dir, err := filepath.Abs("testdata/" + project) // still right if a test changes folder
	if err != nil {
		t.Fatal(err)
	}
	advisory, err := os.ReadFile(dir + "/" + advisoryID + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var archive bytes.Buffer
	w := zip.NewWriter(&archive)
	f, err := w.Create(advisoryID + ".json")
	if err != nil {
		t.Fatal(err)
	}
	f.Write(advisory)
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/all.zip":
			w.Write(archive.Bytes())
			return
		case "/builds.json":
			w.Write([]byte(savedBuilds))
			return
		}
		http.ServeFile(w, r, dir+"/index/"+path.Base(r.URL.Path))
	}))
	t.Cleanup(server.Close)
	return fetch.Client{HTTP: server.Client(), AdvisoriesURL: server.URL + "/all.zip", IndexURL: server.URL, BuildsURL: server.URL + "/builds.json"}
}

func robigusClient(t *testing.T) fetch.Client { return savedClient(t, "robigus", "RUSTSEC-2026-0576") }

func TestRobigusIsBlockedByGix(t *testing.T) {
	var out, errs bytes.Buffer
	// Cargo passes the subcommand name as the first argument.
	code := run([]string{"unblock", "--rust", "1.93.1", "--lockfile", "testdata/robigus/Cargo.lock"}, robigusClient(t), &out, &errs)
	if code != exitFindings {
		t.Fatalf("exit code %d, want %d; stderr: %s", code, exitFindings, errs.String())
	}
	want := "heapless 0.8.0\n" +
		"  RUSTSEC-2026-0576 (unsound, fixed in 0.9.4): `IndexMap::truncate` could lead to an inconsistent state\n" +
		"  chain     gix 0.90.0 > gix-hash 0.28.1 > faster-hex 0.10.1 > heapless 0.8.0\n" +
		"  BLOCKED   gix 0.91.0 declares Rust 1.95\n" +
		"  smallest  Rust 1.93.1 -> at least 1.95, and gix 0.90.0 -> 0.91.0 in Cargo.toml\n" +
		"  tierwatch gix 0.91.0 built on Rust 1.92 for 1 of 2 targets\n"
	if !strings.Contains(out.String(), want) {
		t.Errorf("output:\n%s\nwant it to contain:\n%s", out.String(), want)
	}
}

func TestRobigusOnANewerCompilerNeedsAnEdit(t *testing.T) {
	var out, errs bytes.Buffer
	run([]string{"--rust", "1.95", "--lockfile", "testdata/robigus/Cargo.lock"}, robigusClient(t), &out, &errs)
	if !strings.Contains(out.String(), "  EDIT      gix 0.90.0 -> 0.91.0 in Cargo.toml\n") {
		t.Errorf("output:\n%s%s", out.String(), errs.String())
	}
}

func TestKrustaIsBlockedByRusqlite(t *testing.T) {
	var out, errs bytes.Buffer
	run([]string{"--rust", "1.85", "--lockfile", "testdata/krusta/Cargo.lock"}, savedClient(t, "krusta", "RUSTSEC-2026-0459"), &out, &errs)
	want := "  chain     rusqlite 0.32.1 > libsqlite3-sys 0.30.1\n" +
		"  BLOCKED   rusqlite 0.41.0 declares Rust 1.89.0\n" +
		"  smallest  Rust 1.85 -> at least 1.89.0, and rusqlite 0.32.1 -> 0.41.0 in Cargo.toml\n"
	if !strings.Contains(out.String(), want) {
		t.Errorf("output:\n%s%s\nwant it to contain:\n%s", out.String(), errs.String(), want)
	}
}

func TestAPinOlderThanTheLockfileIsPointedOut(t *testing.T) {
	var out, errs bytes.Buffer
	run([]string{"--rust", "1.70", "--lockfile", "testdata/robigus/Cargo.lock"}, robigusClient(t), &out, &errs)
	want := "Note: gix 0.90.0 in this lockfile already declares Rust 1.88, newer than 1.70.\n"
	if !strings.Contains(out.String(), want) {
		t.Errorf("output lacks %q:\n%s%s", want, out.String(), errs.String())
	}
	out.Reset()
	run([]string{"--rust", "1.93.1", "--lockfile", "testdata/robigus/Cargo.lock"}, robigusClient(t), &out, &errs)
	if strings.Contains(out.String(), "Note:") {
		t.Errorf("a note although nothing locked needs more than 1.93.1:\n%s", out.String())
	}
	out.Reset()
	run([]string{"--json", "--rust", "1.70", "--lockfile", "testdata/robigus/Cargo.lock"}, robigusClient(t), &out, &errs)
	var got struct {
		LockedNeedsRust struct {
			Crate struct{ Name string }
			Rust  string
		} `json:"locked_needs_rust"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || got.LockedNeedsRust.Crate.Name != "gix" || got.LockedNeedsRust.Rust != "1.88" {
		t.Errorf("locked_needs_rust = %+v (%v)", got.LockedNeedsRust, err)
	}
}

func TestJSON(t *testing.T) {
	var out, errs bytes.Buffer
	code := run([]string{"--json", "--rust", "1.93.1", "--lockfile", "testdata/robigus/Cargo.lock"}, robigusClient(t), &out, &errs)
	if code != exitFindings {
		t.Fatalf("exit code %d, want %d; stderr: %s", code, exitFindings, errs.String())
	}
	var got struct {
		Format   int
		Rust     string
		Findings []struct {
			Verdict   string
			NeedsRust string                         `json:"needs_rust"`
			BlockedBy struct{ Name, Version string } `json:"blocked_by"`
		}
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatalf("%v in:\n%s", err, out.String())
	}
	if got.Format != 1 || got.Rust != "1.93.1" || len(got.Findings) != 1 {
		t.Fatalf("got %+v", got)
	}
	if f := got.Findings[0]; f.Verdict != "BLOCKED" || f.NeedsRust != "1.95" || f.BlockedBy.Name != "gix" {
		t.Errorf("got %+v", f)
	}
}

// project copies a saved lockfile into a new folder with the given other files.
func project(t *testing.T, lockfile string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	text, err := os.ReadFile(lockfile)
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]string{"Cargo.lock": string(text)}
	maps.Copy(all, files)
	for name, text := range all {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "Cargo.lock")
}

func TestRustVersionIsReadFromTheProject(t *testing.T) {
	path := project(t, "testdata/robigus/Cargo.lock", map[string]string{"rust-toolchain.toml": "[toolchain]\nchannel = \"1.93.1\"\n"})
	var out, errs bytes.Buffer
	run([]string{"--lockfile", path}, robigusClient(t), &out, &errs)
	for _, want := range []string{"BLOCKED   gix 0.91.0", "Checked for Rust 1.93.1 (from rust-toolchain.toml)"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s%s", want, out.String(), errs.String())
		}
	}
}

func TestLockfileIsFoundAboveAWorkspaceMember(t *testing.T) {
	path := project(t, "testdata/robigus/Cargo.lock", map[string]string{"rust-toolchain.toml": "[toolchain]\nchannel = \"1.93.1\"\n"})
	member := filepath.Join(filepath.Dir(path), "crates", "member")
	if err := os.MkdirAll(member, 0o700); err != nil {
		t.Fatal(err)
	}
	client := robigusClient(t)
	t.Chdir(member)
	var out, errs bytes.Buffer
	code := run(nil, client, &out, &errs)
	if code != exitFindings || !strings.Contains(out.String(), "BLOCKED   gix 0.91.0") {
		t.Errorf("exit code %d, output:\n%s%s", code, out.String(), errs.String())
	}
	if want := filepath.Join("..", "..", "Cargo.lock"); !strings.Contains(errs.String(), "reading "+want) {
		t.Errorf("stderr does not say it reads %s: %s", want, errs.String())
	}
}

func TestNoLockfileAnywhere(t *testing.T) {
	t.Chdir(t.TempDir())
	if _, err := os.Stat(filepath.Join(os.TempDir(), "Cargo.lock")); err == nil {
		t.Skip("a Cargo.lock above the temporary folder would be found")
	}
	var out, errs bytes.Buffer
	if code := run([]string{"--rust", "1.93"}, fetch.Client{}, &out, &errs); code != exitError || !strings.Contains(errs.String(), "--lockfile PATH") {
		t.Errorf("exit code %d, stderr: %s", code, errs.String())
	}
}

func TestNothingFound(t *testing.T) {
	path := project(t, "testdata/robigus/Cargo.lock", map[string]string{"Cargo.lock": "version = 4\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n"})
	for flag, want := range map[string]string{"--json": `"findings": []`, "--json=false": "No RustSec advisory"} {
		var out, errs bytes.Buffer
		code := run([]string{"--rust", "1.85", flag, "--lockfile", path}, robigusClient(t), &out, &errs)
		if code != exitClean || !strings.Contains(out.String(), want) {
			t.Errorf("%s: exit code %d, output:\n%s%s", flag, code, out.String(), errs.String())
		}
	}
}

func TestIgnoredAdvisoriesAreLeftOutAndListed(t *testing.T) {
	args := []string{"--rust", "1.93.1", "--lockfile", "testdata/robigus/Cargo.lock", "--ignore", "RUSTSEC-2026-0576", "--ignore", "RUSTSEC-2020-0001"}
	var out, errs bytes.Buffer
	code := run(args, robigusClient(t), &out, &errs)
	if code != exitClean {
		t.Errorf("exit code %d, want %d; stderr: %s", code, exitClean, errs.String())
	}
	for _, want := range []string{"No RustSec advisory", "Left out as asked: RUSTSEC-2020-0001, RUSTSEC-2026-0576.\n"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}

	out.Reset()
	run(append([]string{"--json"}, args...), robigusClient(t), &out, &errs)
	var got struct{ Ignored []string }
	if err := json.Unmarshal(out.Bytes(), &got); err != nil || len(got.Ignored) != 2 {
		t.Errorf("ignored = %v (%v) in:\n%s", got.Ignored, err, out.String())
	}

	errs.Reset()
	if code := run([]string{"--ignore", "GHSA-xxxx-yyyy-zzzz"}, fetch.Client{}, &out, &errs); code != exitError || !strings.Contains(errs.String(), "RustSec advisory ID") {
		t.Errorf("a wrong ID: exit code %d, stderr: %s", code, errs.String())
	}
}

func TestCargoAuditIgnoresAreUsed(t *testing.T) {
	path := project(t, "testdata/robigus/Cargo.lock", nil)
	dir := filepath.Join(filepath.Dir(path), ".cargo")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	audit := "[advisories]\nignore = [\"RUSTSEC-2026-0576\", \"GHSA-aaaa-bbbb-cccc\"]\n[output]\nquiet = true\n"
	if err := os.WriteFile(filepath.Join(dir, "audit.toml"), []byte(audit), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errs bytes.Buffer
	code := run([]string{"--rust", "1.93.1", "--lockfile", path}, robigusClient(t), &out, &errs)
	if code != exitClean || !strings.Contains(out.String(), "Left out as .cargo/audit.toml asks: RUSTSEC-2026-0576.\n") {
		t.Errorf("exit code %d, output:\n%s%s", code, out.String(), errs.String())
	}
	if !strings.Contains(errs.String(), `"GHSA-aaaa-bbbb-cccc", which is not a RustSec advisory ID`) {
		t.Errorf("no warning about the GHSA entry: %s", errs.String())
	}

	// An ID given both ways is listed once, as asked on the command line.
	out.Reset()
	run([]string{"--rust", "1.93.1", "--ignore", "RUSTSEC-2026-0576", "--lockfile", path}, robigusClient(t), &out, &errs)
	if strings.Contains(out.String(), "audit.toml asks") || !strings.Contains(out.String(), "Left out as asked: RUSTSEC-2026-0576.\n") {
		t.Errorf("output:\n%s", out.String())
	}

	if err := os.WriteFile(filepath.Join(dir, "audit.toml"), []byte("[advisories\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	errs.Reset()
	if code := run([]string{"--rust", "1.93.1", "--lockfile", path}, robigusClient(t), &out, &errs); code != exitError || !strings.Contains(errs.String(), "audit.toml") {
		t.Errorf("a broken audit.toml: exit code %d, stderr: %s", code, errs.String())
	}
}

func TestOfflineNeedsASavedCopy(t *testing.T) {
	client := robigusClient(t)
	client.CacheDir = t.TempDir()
	args := []string{"--rust", "1.93.1", "--lockfile", "testdata/robigus/Cargo.lock"}
	offline := append([]string{"--offline"}, args...)
	var first, second, errs bytes.Buffer
	if code := run(offline, client, &first, &errs); code != exitError || !strings.Contains(errs.String(), "without --offline") {
		t.Errorf("nothing saved: exit code %d, stderr: %s", code, errs.String())
	}
	run(args, client, &first, &errs)
	client.HTTP = nil // any request would now panic
	if code := run(offline, client, &second, &errs); code != exitFindings || first.String() != second.String() {
		t.Errorf("exit code %d, output:\n%s\nwant:\n%s", code, second.String(), first.String())
	}
}

func TestVerdictsDoNotNeedTierWatch(t *testing.T) {
	client := robigusClient(t)
	client.BuildsURL += "/missing"
	var out, errs bytes.Buffer
	code := run([]string{"--rust", "1.93.1", "--lockfile", "testdata/robigus/Cargo.lock"}, client, &out, &errs)
	if code != exitFindings || !strings.Contains(out.String(), "BLOCKED   gix") || !strings.Contains(errs.String(), "no TierWatch notes") {
		t.Errorf("exit code %d, output:\n%s\nstderr: %s", code, out.String(), errs.String())
	}
}

func TestErrorsExitWithOne(t *testing.T) {
	for name, args := range map[string][]string{
		"no compiler":    {"--lockfile", "testdata/robigus/Cargo.lock"},
		"bad compiler":   {"--rust", "stable", "--lockfile", "testdata/robigus/Cargo.lock"},
		"no lockfile":    {"--rust", "1.93", "--lockfile", "testdata/none.lock"},
		"unknown flag":   {"--nope"},
		"stray argument": {"--rust", "1.93", "extra"},
	} {
		var out, errs bytes.Buffer
		if code := run(args, robigusClient(t), &out, &errs); code != exitError {
			t.Errorf("%s: exit code %d, want %d", name, code, exitError)
		}
		if errs.Len() == 0 {
			t.Errorf("%s: no message on stderr", name)
		}
	}
}

func TestANightlyChannelIsNamed(t *testing.T) {
	dir := t.TempDir()
	lockfile, err := os.ReadFile("testdata/robigus/Cargo.lock")
	if err != nil {
		t.Fatal(err)
	}
	for file, text := range map[string]string{
		"Cargo.lock":          string(lockfile),
		"rust-toolchain.toml": "[toolchain]\nchannel = \"nightly-2026-01-30\"\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out, errs bytes.Buffer
	code := run([]string{"--lockfile", filepath.Join(dir, "Cargo.lock")}, robigusClient(t), &out, &errs)
	if code != exitError || !strings.Contains(errs.String(), `names "nightly-2026-01-30", not a version number`) {
		t.Errorf("exit code %d, stderr: %s", code, errs.String())
	}
}

func TestVersion(t *testing.T) {
	var out, errs bytes.Buffer
	// Needs no lockfile and no network.
	code := run([]string{"unblock", "--version"}, fetch.Client{}, &out, &errs)
	if code != exitClean || !strings.HasPrefix(out.String(), "cargo-unblock ") {
		t.Errorf("exit code %d, output: %s%s", code, out.String(), errs.String())
	}
}

func TestHelp(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"unblock", "-h"}, {"hosts", "--help"}} {
		var out, errs bytes.Buffer
		if code := run(args, fetch.Client{}, &out, &errs); code != exitClean {
			t.Errorf("%v: exit %d, want %d", args, code, exitClean)
		}
		for _, want := range []string{"Usage:", "Exit status:"} {
			if !strings.Contains(errs.String(), want) {
				t.Errorf("%v: help has no %q:\n%s", args, want, errs.String())
			}
		}
	}
	var out, errs bytes.Buffer
	run([]string{"-h"}, fetch.Client{}, &out, &errs)
	if !strings.Contains(errs.String(), "cargo unblock hosts") {
		t.Errorf("help does not mention the hosts command:\n%s", errs.String())
	}
}
