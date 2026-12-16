// Package fetch downloads advisories and crate releases.
package fetch

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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

	requestTimeout   = 60 * time.Second
	maxDownloadBytes = 256 << 20
	parallelRequests = 8
)

// Client downloads from OSV and the crates.io index.
type Client struct {
	HTTP          *http.Client
	AdvisoriesURL string
	IndexURL      string
}

// NewClient returns a Client for the public services.
func NewClient() Client {
	return Client{HTTP: &http.Client{Timeout: requestTimeout}, AdvisoriesURL: advisoriesURL, IndexURL: indexURL}
}

func (c Client) get(ctx context.Context, url string) ([]byte, error) {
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
// cargo audit uses. Withdrawn advisories are left out.
func (c Client) Advisories(ctx context.Context, crates map[string]bool) ([]store.Advisory, error) {
	body, err := c.get(ctx, c.AdvisoriesURL)
	if err != nil {
		return nil, fmt.Errorf("download advisories: %w", err)
	}
	archive, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		return nil, fmt.Errorf("open advisories: %w", err)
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
// requirements on the crates in keep.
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
	body, err := c.get(ctx, c.IndexURL+"/"+indexPath(crate))
	if err != nil {
		return nil, fmt.Errorf("download releases of %s: %w", crate, err)
	}
	var releases []store.Release
	decoder := json.NewDecoder(bytes.NewReader(body))
	for {
		var entry struct {
			Version      string `json:"vers"`
			Yanked       bool   `json:"yanked"`
			RustVersion  string `json:"rust_version"`
			Dependencies []struct {
				Name    string `json:"name"`
				Package string `json:"package"` // the real name of a renamed dependency
				Req     string `json:"req"`
				Kind    string `json:"kind"`
			} `json:"deps"`
		}
		if err := decoder.Decode(&entry); errors.Is(err, io.EOF) {
			return releases, nil
		} else if err != nil {
			return nil, fmt.Errorf("read releases of %s: %w", crate, err)
		}
		release := store.Release{Version: entry.Version, Yanked: entry.Yanked}
		if _, err := cargover.RustNumber(entry.RustVersion); err == nil {
			release.RustVersion = entry.RustVersion // anything unreadable counts as undeclared
		}
		for _, d := range entry.Dependencies {
			name := d.Name
			if d.Package != "" {
				name = d.Package
			}
			if d.Kind != "dev" && keep[name] {
				release.Dependencies = append(release.Dependencies, store.Requirement{Crate: name, Req: d.Req})
			}
		}
		releases = append(releases, release)
	}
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
