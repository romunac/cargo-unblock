package fetch

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/romunac/cargo-unblock/internal/store"
)

func TestIndexPath(t *testing.T) {
	for crate, want := range map[string]string{
		"a": "1/a", "nb": "2/nb", "gix": "3/g/gix", "heapless": "he/ap/heapless", "Inflector": "in/fl/inflector",
	} {
		if got := indexPath(crate); got != want {
			t.Errorf("indexPath(%q) = %q, want %q", crate, got, want)
		}
	}
}

func serve(t *testing.T, files map[string][]byte) Client {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := files[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Write(body)
	}))
	t.Cleanup(server.Close)
	return Client{HTTP: server.Client(), AdvisoriesURL: server.URL + "/all.zip", IndexURL: server.URL}
}

func TestReleases(t *testing.T) {
	client := serve(t, map[string][]byte{"/to/p-/top-crate": []byte(
		`{"name":"top-crate","vers":"1.0.0","deps":[` +
			`{"name":"low","req":"^1","kind":"normal"},` +
			`{"name":"renamed","package":"real","req":"^2","kind":"build"},` +
			`{"name":"low","req":"^9","kind":"dev"},` +
			`{"name":"unrelated","req":"^3","kind":"normal"}],"yanked":false,"rust_version":"1.60"}` + "\n" +
			`{"name":"top-crate","vers":"1.1.0","deps":[],"yanked":true,"rust_version":"not-a-version"}` + "\n")})
	got, err := client.Releases(context.Background(), []string{"top-crate"}, []string{"low", "real"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]store.Release{"top-crate": {
		{Version: "1.0.0", RustVersion: "1.60", Dependencies: []store.Requirement{{Crate: "low", Req: "^1"}, {Crate: "real", Req: "^2"}}},
		{Version: "1.1.0", Yanked: true},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestReleasesFailsWhenACrateIsMissing(t *testing.T) {
	if _, err := serve(t, nil).Releases(context.Background(), []string{"ghost"}, nil); err == nil {
		t.Error("succeeded, want an error for a 404")
	}
}

func TestAdvisories(t *testing.T) {
	entries := map[string]string{
		"RUSTSEC-2021-0003.json": `{"id":"RUSTSEC-2021-0003","summary":"bad\u001b[31m","affected":[{"package":{"name":"low","ecosystem":"crates.io"},
			"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.6.14"},{"introduced":"1.0.0"}]}],"database_specific":{"informational":"unsound"}}]}`,
		"RUSTSEC-2021-0004.json": `{"id":"RUSTSEC-2021-0004","withdrawn":"2022-01-01T00:00:00Z","affected":[{"package":{"name":"low","ecosystem":"crates.io"}}]}`,
		"RUSTSEC-2021-0005.json": `{"id":"RUSTSEC-2021-0005","affected":[{"package":{"name":"elsewhere","ecosystem":"crates.io"}}]}`,
		"GHSA-aaaa.json":         `{"id":"GHSA-aaaa","affected":[{"package":{"name":"low","ecosystem":"crates.io"}}]}`,
	}
	var archive bytes.Buffer
	w := zip.NewWriter(&archive)
	for name, body := range entries {
		f, err := w.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		f.Write([]byte(body))
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	got, err := serve(t, map[string][]byte{"/all.zip": archive.Bytes()}).Advisories(context.Background(), map[string]bool{"low": true})
	if err != nil {
		t.Fatal(err)
	}
	want := []store.Advisory{{
		ID: "RUSTSEC-2021-0003", Summary: "bad[31m", Kind: "unsound", Crate: "low",
		Ranges: []store.Range{{Introduced: "0.0.0-0", Fixed: "0.6.14"}, {Introduced: "1.0.0"}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}
