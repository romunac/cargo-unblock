package fetch

import (
	"archive/zip"
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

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
	return Client{HTTP: server.Client(), AdvisoriesURL: server.URL + "/all.zip", IndexURL: server.URL, BuildsURL: server.URL + "/builds.json"}
}

func TestReleases(t *testing.T) {
	client := serve(t, map[string][]byte{"/to/p-/top-crate": []byte(
		`{"name":"top-crate","vers":"1.0.0","deps":[` +
			`{"name":"low","req":"^1","kind":"normal"},` +
			`{"name":"renamed","package":"real","req":"^2","kind":"build"},` +
			`{"name":"low_05","package":"low","req":"^0.5","kind":"normal","optional":true},` +
			`{"name":"low","req":"^9","kind":"dev"},` +
			`{"name":"unrelated","req":"^3","kind":"normal","optional":true},` +
			`{"name":"new","req":"^3","kind":"normal","features":["fast","inner/std","weak?/std","fast"]},` +
			`{"name":"defaulted","req":"^4","kind":"normal","optional":true}],` +
			`"features":{"default":["defaulted"]},"links":"z","yanked":false,"rust_version":"1.60"}` + "\n" +
			`{"name":"top-crate","vers":"1.1.0","deps":[],"yanked":true,"rust_version":"not-a-version"}` + "\n")})
	got, err := client.Releases(context.Background(), []string{"top-crate"}, []string{"low", "real"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]store.Release{"top-crate": {
		{Version: "1.0.0", RustVersion: "1.60", Links: "z", Dependencies: []store.Requirement{
			{Crate: "low", Req: "^1", Key: "low"},
			{Crate: "real", Req: "^2", Key: "renamed"},
			{Crate: "low", Req: "^0.5", Key: "low_05", Optional: true},
			{Crate: "unrelated", Req: "^3", Key: "unrelated", Optional: true}, // a fix could add it
			{Crate: "new", Req: "^3", Key: "new", Features: []string{"fast", "inner", "weak"}},
			{Crate: "defaulted", Req: "^4", Key: "defaulted", Optional: true, ByDefault: true},
		}, Turns: map[string][]string{
			"default": {"defaulted"}, "defaulted": {"defaulted"}, "low_05": {"low_05"}, "unrelated": {"unrelated"},
		}},
		{Version: "1.1.0", Yanked: true},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestOnByDefault(t *testing.T) {
	// The features of faster-hex 0.10.1, with dependencies made up around them.
	features := map[string][]string{"alloc": {"defmt?/alloc"}}
	features2 := map[string][]string{
		"default":  {"std", "serde", "named"},
		"serde":    {"dep:serde", "alloc"},
		"std":      {"alloc", "serde?/std", "strong/std"},
		"defmt-03": {"dep:defmt"},
		"loop":     {"loop"},
		"off":      {"dep:off"},
	}
	got := onByDefault(features, features2)
	for _, dep := range []string{"defmt", "serde", "strong", "named"} {
		if !got[dep] {
			t.Errorf("%s is off, want it on", dep)
		}
	}
	if got["off"] {
		t.Error("off is on, want it off")
	}
	if len(onByDefault(map[string][]string{"default": {"loop"}, "loop": {"default"}}, nil)) != 2 {
		t.Error("a loop of features did not end with both turned on")
	}
}

// As tower-http 0.6: "follow-redirect" turns on tower through "dep:", which
// leaves no feature named tower.
func TestFeatureTurns(t *testing.T) {
	features := map[string][]string{
		"default":         {},
		"follow-redirect": {"futures-util", "dep:tower", "tower/util"},
		"full":            {"follow-redirect", "trace"},
		"trace":           {"tracing?/std"},
	}
	got := featureTurns(features, nil, []string{"futures-util", "tower", "tracing"})
	want := map[string][]string{
		"follow-redirect": {"futures-util", "tower"},
		"full":            {"futures-util", "tower", "tracing"},
		"trace":           {"tracing"},
		"futures-util":    {"futures-util"},
		"tracing":         {"tracing"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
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

	got, downloaded, err := serve(t, map[string][]byte{"/all.zip": archive.Bytes()}).Advisories(context.Background(), map[string]bool{"low": true})
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(downloaded) > time.Minute {
		t.Errorf("downloaded at %v, want now", downloaded)
	}
	want := []store.Advisory{{
		ID: "RUSTSEC-2021-0003", Summary: "bad[31m", Kind: "unsound", Crate: "low",
		Ranges: []store.Range{{Introduced: "0.0.0-0", Fixed: "0.6.14"}, {Introduced: "1.0.0"}},
	}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

func TestBuilds(t *testing.T) {
	client := serve(t, map[string][]byte{"/builds.json": []byte(`{"format":1,"results":[
		{"crate_name":"aes","crate_version":"0.9.4","toolchain":"1.88","target":"a","outcome":{"status":"pass"}},
		{"crate_name":"aes","crate_version":"0.9.4","toolchain":"1.88","target":"b","outcome":{"status":"compile-error"}}]}`)})
	got, err := client.Builds(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []store.Build{
		{Crate: "aes", Version: "0.9.4", Rust: "1.88", Target: "a", Passed: true},
		{Crate: "aes", Version: "0.9.4", Rust: "1.88", Target: "b"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
	if _, err := serve(t, map[string][]byte{"/builds.json": []byte(`{"format":2}`)}).Builds(context.Background()); err == nil {
		t.Error("an unknown format was accepted")
	}
}

func TestCache(t *testing.T) {
	files := map[string][]byte{"/lo/w1/low1": []byte(`{"vers":"1.0.0"}`)}
	client := serve(t, files)
	client.CacheDir = t.TempDir()
	offline := client
	offline.Offline = true
	version := func(c Client) string {
		t.Helper()
		got, err := c.Releases(context.Background(), []string{"low1"}, nil)
		if err != nil {
			return "error"
		}
		return got["low1"][0].Version
	}
	expect := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: got %s, want %s", what, got, want)
		}
	}
	saved := client.cachePath(client.IndexURL + "/lo/w1/low1")

	expect("offline with nothing saved", version(offline), "error")
	expect("first download", version(client), "1.0.0")
	files["/lo/w1/low1"] = []byte(`{"vers":"2.0.0"}`)
	expect("saved copy is recent", version(client), "1.0.0")

	old := time.Now().Add(-2 * cacheLifetime)
	if err := os.Chtimes(saved, old, old); err != nil {
		t.Fatal(err)
	}
	expect("offline accepts an old copy", version(offline), "1.0.0")
	expect("old copy is replaced", version(client), "2.0.0")

	if err := os.WriteFile(saved, []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	expect("offline with a broken copy", version(offline), "error")
	expect("broken copy is replaced", version(client), "2.0.0")

	var warned bytes.Buffer
	client.Warnings = &warned
	delete(files, "/lo/w1/low1")
	if err := os.Chtimes(saved, old, old); err != nil {
		t.Fatal(err)
	}
	expect("old copy when the download fails", version(client), "2.0.0")
	if !strings.Contains(warned.String(), "because the download failed") {
		t.Errorf("no warning about the old copy, got %q", warned.String())
	}
	client.Warnings = nil
	files["/lo/w1/low1"] = []byte(`{"vers":"2.0.0"}`)

	if err := os.Remove(saved); err != nil {
		t.Fatal(err)
	}
	files["/lo/w1/low1"] = []byte("<html>sign in to this network</html>")
	expect("unreadable answer", version(client), "error")
	if left, _ := filepath.Glob(filepath.Join(client.CacheDir, "*")); len(left) > 0 {
		t.Errorf("an unreadable answer was saved: %v", left)
	}
}
