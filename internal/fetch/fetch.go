// Package fetch downloads advisories and crate releases.
package fetch

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/romunac/cargo-unblock/internal/cargover"
	"github.com/romunac/cargo-unblock/internal/store"
)

const (
	advisoriesURL = "https://osv-vulnerabilities.storage.googleapis.com/crates.io/all.zip"
	indexURL      = "https://index.crates.io"
	buildsURL     = "https://romunac.github.io/tierwatch/data/latest.json"

	requestTimeout   = 60 * time.Second
	maxDownloadBytes = 256 << 20
	parallelRequests = 8
	cacheLifetime    = 24 * time.Hour
)

// Client downloads from OSV, the crates.io index and TierWatch.
type Client struct {
	HTTP          *http.Client
	AdvisoriesURL string
	IndexURL      string
	BuildsURL     string
	CacheDir      string    // empty to keep no downloads
	Offline       bool      // use saved downloads of any age and never the network
	Warnings      io.Writer // where to say that an old saved copy stood in for a download; nil for nowhere
}

// warnings serialises warnings, which Releases can print from several goroutines.
var warnings sync.Mutex

func (c Client) warn(format string, args ...any) {
	if c.Warnings == nil {
		return
	}
	warnings.Lock()
	defer warnings.Unlock()
	fmt.Fprintf(c.Warnings, "cargo unblock: "+format+"\n", args...)
}

// NewClient returns a Client for the public services. It saves downloads in the
// user's cache folder, or nowhere if there is no such folder.
func NewClient() Client {
	client := Client{HTTP: &http.Client{Timeout: requestTimeout}, AdvisoriesURL: advisoriesURL, IndexURL: indexURL, BuildsURL: buildsURL}
	if base, err := os.UserCacheDir(); err == nil {
		dir := filepath.Join(base, "cargo-unblock")
		if os.MkdirAll(dir, 0o700) == nil {
			client.CacheDir = dir
		}
	}
	return client
}

func (c Client) cachePath(url string) string {
	return filepath.Join(c.CacheDir, fmt.Sprintf("%x", sha256.Sum256([]byte(url))))
}

// get passes the content at url to parse, from the cache if the saved copy is
// recent enough, and returns when it was downloaded. Content that parse rejects
// is never saved, and a saved copy that it rejects is downloaded again. When the
// download fails, an older saved copy is used instead, with a warning, so that a
// network outage does not stop a run that has worked before.
func (c Client) get(ctx context.Context, url string, parse func([]byte) error) (time.Time, error) {
	var old time.Time // when a saved copy too old to use first was downloaded
	if c.CacheDir != "" {
		info, err := os.Stat(c.cachePath(url))
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return time.Time{}, err
		case c.Offline || time.Since(info.ModTime()) < cacheLifetime:
			body, err := os.ReadFile(c.cachePath(url))
			if err == nil {
				err = parse(body)
			}
			if err == nil || c.Offline {
				return info.ModTime(), err
			}
		default:
			old = info.ModTime()
		}
	}
	if c.Offline {
		return time.Time{}, fmt.Errorf("no saved copy of %s: run once without --offline", url)
	}
	body, err := c.download(ctx, url)
	if err != nil {
		if !old.IsZero() && ctx.Err() == nil {
			if saved, readErr := os.ReadFile(c.cachePath(url)); readErr == nil && parse(saved) == nil {
				c.warn("using the copy of %s saved %s, because the download failed: %v",
					url, old.UTC().Format("2006-01-02 15:04 UTC"), err)
				return old, nil
			}
		}
		return time.Time{}, err
	}
	if err := parse(body); err != nil {
		return time.Time{}, err
	}
	if c.CacheDir != "" {
		if err := save(c.cachePath(url), body); err != nil {
			return time.Time{}, fmt.Errorf("save download: %w", err)
		}
	}
	return time.Now(), nil
}

// save replaces a file in one step, so a run that is stopped halfway, or another
// run at the same time, never leaves part of a download behind.
func save(path string, body []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), "partial-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name()) // fails harmlessly after the rename
	_, err = file.Write(body)
	if err := errors.Join(err, file.Close()); err != nil {
		return err
	}
	return os.Rename(file.Name(), path)
}

func (c Client) download(ctx context.Context, url string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "cargo-unblock")
	response, err := c.HTTP.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: %s", url, response.Status)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxDownloadBytes+1))
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	if len(body) > maxDownloadBytes {
		return nil, fmt.Errorf("GET %s: larger than %d bytes", url, maxDownloadBytes)
	}
	return body, nil
}

type osvRecord struct {
	ID        string `json:"id"`
	Summary   string `json:"summary"`
	Withdrawn string `json:"withdrawn"`
	Affected  []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		DatabaseSpecific struct {
			Informational string `json:"informational"`
		} `json:"database_specific"`
	} `json:"affected"`
}

// Advisories downloads the RustSec advisories about the given crates. The export
// repeats most of them under GHSA IDs, so only RUSTSEC entries are read, the set
// cargo audit uses. Withdrawn advisories are left out. The time is when the
// export was downloaded.
func (c Client) Advisories(ctx context.Context, crates map[string]bool) ([]store.Advisory, time.Time, error) {
	var advisories []store.Advisory
	downloaded, err := c.get(ctx, c.AdvisoriesURL, func(body []byte) (err error) {
		advisories, err = readAdvisories(body, crates)
		return err
	})
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("get advisories: %w", err)
	}
	return advisories, downloaded, nil
}

func readAdvisories(body []byte, crates map[string]bool) ([]store.Advisory, error) {
	archive, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return nil, err
	}
	var all []store.Advisory
	for _, file := range archive.File {
		if !strings.HasPrefix(file.Name, "RUSTSEC-") {
			continue
		}
		record, err := readRecord(file)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", file.Name, err)
		}
		if record.Withdrawn != "" {
			continue
		}
		found, err := advisoriesIn(record, crates)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", file.Name, err)
		}
		all = append(all, found...)
	}
	return all, nil
}

func readRecord(file *zip.File) (osvRecord, error) {
	var record osvRecord
	reader, err := file.Open()
	if err != nil {
		return record, err
	}
	defer reader.Close()
	return record, json.NewDecoder(io.LimitReader(reader, maxDownloadBytes)).Decode(&record)
}

func advisoriesIn(record osvRecord, crates map[string]bool) ([]store.Advisory, error) {
	var all []store.Advisory
	for _, affected := range record.Affected {
		if affected.Package.Ecosystem != "crates.io" || !crates[affected.Package.Name] {
			continue
		}
		advisory := store.Advisory{
			ID: record.ID, Summary: printable(record.Summary),
			Kind: affected.DatabaseSpecific.Informational, Crate: affected.Package.Name,
		}
		for _, r := range affected.Ranges {
			ranges, err := readEvents(r.Events)
			if err != nil {
				return nil, err
			}
			advisory.Ranges = append(advisory.Ranges, ranges...)
		}
		all = append(all, advisory)
	}
	return all, nil
}

// readEvents pairs each "introduced" event with the "fixed" event after it.
func readEvents(events []map[string]string) ([]store.Range, error) {
	var ranges []store.Range
	open := false
	for _, event := range events {
		introduced, isStart := event["introduced"]
		fixed, isFix := event["fixed"]
		switch {
		case isStart && !open:
			if introduced == "0" {
				introduced = "0.0.0-0" // OSV's "from the beginning", as the lowest version
			}
			ranges = append(ranges, store.Range{Introduced: introduced})
			open = true
		case isFix && open:
			ranges[len(ranges)-1].Fixed = fixed
			open = false
		default:
			return nil, fmt.Errorf("unexpected range event %v", event)
		}
	}
	return ranges, nil
}

// printable drops control characters, so text from outside cannot change what
// the terminal shows.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

// Releases downloads every release of the given crates, keeping only their
// requirements on the crates in keep, and those that a fix could add.
func (c Client) Releases(ctx context.Context, crates, keep []string) (map[string][]store.Release, error) {
	kept := map[string]bool{}
	for _, crate := range keep {
		kept[crate] = true
	}
	results := make([][]store.Release, len(crates))
	failures := make([]error, len(crates))
	slots := make(chan struct{}, parallelRequests)
	var group sync.WaitGroup
	for i, crate := range crates {
		group.Add(1)
		go func() {
			defer group.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			results[i], failures[i] = c.crateReleases(ctx, crate, kept)
		}()
	}
	group.Wait()
	if err := errors.Join(failures...); err != nil {
		return nil, err
	}
	all := make(map[string][]store.Release, len(crates))
	for i, crate := range crates {
		all[crate] = results[i]
	}
	return all, nil
}

func (c Client) crateReleases(ctx context.Context, crate string, keep map[string]bool) ([]store.Release, error) {
	var releases []store.Release
	_, err := c.get(ctx, c.IndexURL+"/"+indexPath(crate), func(body []byte) (err error) {
		releases, err = readReleases(body, keep)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("get releases of %s: %w", crate, err)
	}
	return releases, nil
}

func readReleases(body []byte, keep map[string]bool) ([]store.Release, error) {
	var releases []store.Release
	decoder := json.NewDecoder(bytes.NewReader(body))
	for {
		var entry struct {
			Version      string `json:"vers"`
			Yanked       bool   `json:"yanked"`
			RustVersion  string `json:"rust_version"`
			Links        string `json:"links"`
			Dependencies []struct {
				Name     string   `json:"name"`
				Package  string   `json:"package"` // the real name of a renamed dependency
				Req      string   `json:"req"`
				Kind     string   `json:"kind"`
				Optional bool     `json:"optional"`
				Features []string `json:"features"`
			} `json:"deps"`
			Features  map[string][]string `json:"features"`
			Features2 map[string][]string `json:"features2"`
		}
		if err := decoder.Decode(&entry); errors.Is(err, io.EOF) {
			return releases, nil
		} else if err != nil {
			return nil, err
		}
		release := store.Release{Version: entry.Version, Yanked: entry.Yanked, Links: entry.Links}
		if _, err := cargover.RustNumber(entry.RustVersion); err == nil {
			release.RustVersion = entry.RustVersion // anything unreadable counts as undeclared
		}
		byDefault := onByDefault(entry.Features, entry.Features2)
		var optional []string
		for _, d := range entry.Dependencies {
			if d.Optional && d.Kind != "dev" {
				optional = append(optional, d.Name)
			}
		}
		release.Turns = featureTurns(entry.Features, entry.Features2, optional)
		turnable := map[string]bool{}
		for _, keys := range release.Turns {
			for _, key := range keys {
				turnable[key] = true
			}
		}
		for _, d := range entry.Dependencies {
			name := d.Name
			if d.Package != "" {
				name = d.Package
			}
			// A requirement on a crate that is not locked is kept when it is not
			// optional, or some feature turns it on: a fix that brings it adds it
			// to the lockfile when the default features, or the features a
			// dependent asks for, turn it on.
			onByDefault := d.Optional && byDefault[d.Name]
			if d.Kind != "dev" && (keep[name] || !d.Optional || turnable[d.Name]) {
				release.Dependencies = append(release.Dependencies, store.Requirement{
					Crate: name, Req: d.Req, Key: d.Name, Optional: d.Optional, ByDefault: onByDefault,
					Features: askedFeatures(d.Features),
				})
			}
		}
		releases = append(releases, release)
	}
}

// onByDefault lists the dependencies, by their name in Cargo.toml, that the
// default features name. A weak "dep?/feature" counts too: Cargo puts that
// dependency in Cargo.lock even though it builds without it, as faster-hex
// 0.10.1 brings defmt through "alloc" (rust-lang/cargo#10801).
func onByDefault(features, features2 map[string][]string) map[string]bool {
	return turnedOn(features, features2, "default")
}

// turnedOn lists the features and dependencies, by their name in Cargo.toml,
// that turning on start turns on in turn.
func turnedOn(features, features2 map[string][]string, start string) map[string]bool {
	on, seen := map[string]bool{}, map[string]bool{}
	var visit func(feature string)
	visit = func(feature string) {
		if seen[feature] {
			return
		}
		seen[feature] = true
		for _, values := range [][]string{features[feature], features2[feature]} {
			for _, value := range values {
				dep, _, enablesDep := strings.Cut(value, "/")
				switch {
				case strings.HasPrefix(value, "dep:"):
					on[strings.TrimPrefix(value, "dep:")] = true
				case enablesDep:
					dep = strings.TrimSuffix(dep, "?")
					on[dep] = true
					visit(dep)
				default:
					on[value] = true // an optional dependency is a feature of the same name
					visit(value)
				}
			}
		}
	}
	on[start] = true // a feature named after an optional dependency turns it on
	visit(start)
	return on
}

// featureTurns maps each feature, and each optional dependency taken as a
// feature, to the optional dependencies it turns on, so that what a dependent
// asks for can be followed, as reqwest's "stream" turns on tokio-util in
// tower-http. Features that turn on none are left out.
func featureTurns(features, features2 map[string][]string, optional []string) map[string][]string {
	names := map[string]bool{}
	for _, m := range []map[string][]string{features, features2} {
		for name := range m {
			names[name] = true
		}
	}
	hidden := map[string]bool{} // "dep:key" leaves no feature named key
	for _, m := range []map[string][]string{features, features2} {
		for _, values := range m {
			for _, value := range values {
				if key, ok := strings.CutPrefix(value, "dep:"); ok {
					hidden[key] = true
				}
			}
		}
	}
	for _, key := range optional {
		if !hidden[key] {
			names[key] = true
		}
	}
	var turns map[string][]string
	for name := range names {
		on := turnedOn(features, features2, name)
		for _, key := range optional {
			if on[key] {
				if turns == nil {
					turns = map[string][]string{}
				}
				turns[name] = append(turns[name], key)
			}
		}
	}
	return turns
}

// askedFeatures names the features of a dependency that a requirement asks
// for. "dep/feature" and "dep?/feature" name a feature of one of its own
// dependencies, which turns that dependency on.
func askedFeatures(values []string) []string {
	var names []string
	seen := map[string]bool{}
	for _, value := range values {
		name, _, _ := strings.Cut(value, "/")
		name = strings.TrimSuffix(name, "?")
		if name != "" && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names
}

// Builds downloads TierWatch's results: which crate versions really built on
// which compilers and targets.
func (c Client) Builds(ctx context.Context) ([]store.Build, error) {
	var builds []store.Build
	_, err := c.get(ctx, c.BuildsURL, func(body []byte) (err error) {
		builds, err = readBuilds(body)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("get TierWatch results: %w", err)
	}
	return builds, nil
}

func readBuilds(body []byte) ([]store.Build, error) {
	const knownFormat = 1
	var file struct {
		Format  int `json:"format"`
		Results []struct {
			Crate     string `json:"crate_name"`
			Version   string `json:"crate_version"`
			Toolchain string `json:"toolchain"`
			Target    string `json:"target"`
			Outcome   struct {
				Status string `json:"status"`
			} `json:"outcome"`
		} `json:"results"`
	}
	if err := json.Unmarshal(body, &file); err != nil {
		return nil, err
	}
	if file.Format != knownFormat {
		return nil, fmt.Errorf("format %d is not supported, only %d", file.Format, knownFormat)
	}
	builds := make([]store.Build, 0, len(file.Results))
	for _, r := range file.Results {
		builds = append(builds, store.Build{
			Crate: r.Crate, Version: r.Version, Rust: r.Toolchain, Target: r.Target, Passed: r.Outcome.Status == "pass",
		})
	}
	return builds, nil
}

// indexPath is where the crates.io index keeps a crate's file.
func indexPath(crate string) string {
	name := strings.ToLower(crate)
	switch len(name) {
	case 1, 2:
		return fmt.Sprintf("%d/%s", len(name), name)
	case 3:
		return "3/" + name[:1] + "/" + name
	default:
		return name[:2] + "/" + name[2:4] + "/" + name
	}
}
