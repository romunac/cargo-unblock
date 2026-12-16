package main

import (
	"archive/zip"
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"strings"
	"testing"

	"github.com/romunac/cargo-unblock/internal/fetch"
)

// savedClient serves the index files and the advisory saved in testdata/<project>.
func savedClient(t *testing.T, project, advisoryID string) fetch.Client {
	t.Helper()
	dir := "testdata/" + project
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
		if r.URL.Path == "/all.zip" {
			w.Write(archive.Bytes())
			return
		}
		http.ServeFile(w, r, dir+"/index/"+path.Base(r.URL.Path))
	}))
	t.Cleanup(server.Close)
	return fetch.Client{HTTP: server.Client(), AdvisoriesURL: server.URL + "/all.zip", IndexURL: server.URL}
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
		"  smallest  Rust 1.93.1 -> at least 1.95, and gix 0.90.0 -> 0.91.0 in Cargo.toml\n"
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
