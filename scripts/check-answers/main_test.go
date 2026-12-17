package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/romunac/cargo-unblock/internal/fetch"
)

func TestCheck(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/3/l/low" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{"vers":"1.0.0","rust_version":"1.60"}` + "\n" +
			`{"vers":"1.0.1","rust_version":"1.90"}` + "\n" +
			`{"vers":"1.0.2","rust_version":"1.60","yanked":true}` + "\n"))
	}))
	t.Cleanup(server.Close)
	client := fetch.Client{HTTP: server.Client(), IndexURL: server.URL}

	lock := filepath.Join(t.TempDir(), "Cargo.lock")
	text := "version = 4\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\"low\"]\n" +
		"[[package]]\nname = \"low\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
	if err := os.WriteFile(lock, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	finding := `{"vulnerable":{"name":"low","version":"1.0.0"},"chain":[{"name":"low","version":"1.0.0"}],`
	report := `{"rust":"1.80","findings":[` +
		finding + `"verdict":"UPDATE","changes":[{"crate":"low","from":"1.0.0","to":"1.0.1"}]},` +
		finding + `"verdict":"EDIT"},` +
		finding + `"verdict":"BLOCKED","needs_rust":"1.95","blocked_by":{"name":"low","version":"1.0.1"},"changes":[{"crate":"low","from":"1.0.0","to":"1.0.1"}]},` +
		finding + `"verdict":"NO FIX","older":[{"crate":"low","from":"1.0.0","to":"1.0.2"}]}]}`

	problems, err := check(context.Background(), strings.NewReader(report), lock, client)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(problems, "\n")
	for _, want := range []string{
		"(UPDATE): low 1.0.1 declares Rust 1.90, newer than 1.80",
		"(EDIT): lists no change",
		`(BLOCKED): low 1.0.1 declares Rust "1.90", not "1.95"`,
		"(NO FIX): moves to low 1.0.2, which is yanked",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("problems lack %q:\n%s", want, got)
		}
	}
	if len(problems) != 4 {
		t.Errorf("got %d problems, want 4:\n%s", len(problems), got)
	}

	clean := `{"rust":"1.95","findings":[` + finding + `"verdict":"UPDATE","changes":[{"crate":"low","from":"1.0.0","to":"1.0.1"}]}]}`
	if problems, err := check(context.Background(), strings.NewReader(clean), lock, client); err != nil || len(problems) > 0 {
		t.Errorf("a correct answer: %v, %v", problems, err)
	}
}
