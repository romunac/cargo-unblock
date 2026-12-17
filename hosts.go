package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/romunac/cargo-unblock/internal/fetch"
	"github.com/romunac/cargo-unblock/internal/store"
)

// hostEntry says which lockfile a Servitor host runs. Servitor does not know.
type hostEntry struct {
	ID       string `toml:"id"`
	Lockfile string `toml:"lockfile"`
	Rust     string `toml:"rust"` // empty to read it from the files next to the lockfile
}

var groupTitles = map[store.HostGroup]string{
	store.UpdateNow: "Update now",
	store.Wait:      "Update after the host has recovered",
	store.Stuck:     "Nothing to install yet",
	store.Clean:     "No advisories",
	store.Unchecked: "Not checked, because hosts.toml does not list them",
}

const hostsCaution = `This assumes each host runs what its lockfile says. For the exact change, run
cargo unblock --lockfile PATH on that lockfile.
`

const hostsUsage = `Says which Servitor hosts to update first, from the lockfile each one runs.
Sign in with SERVITOR_URL, SERVITOR_EMAIL and SERVITOR_PASSWORD in the environment.

Usage:
  cargo unblock hosts [options]

Options:
`

// runHosts is "cargo unblock hosts": which Servitor hosts to update first.
func runHosts(args []string, client fetch.Client, out, errs io.Writer) int {
	flags := flag.NewFlagSet("cargo unblock hosts", flag.ContinueOnError)
	flags.SetOutput(errs)
	ignored := ignoreFlag(flags)
	path := flags.String("file", "hosts.toml", "the file that says which Cargo.lock each Servitor host runs")
	flags.Usage = func() {
		fmt.Fprint(flags.Output(), hostsUsage)
		flags.PrintDefaults()
		fmt.Fprint(flags.Output(), usageExit)
	}
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return exitClean
	} else if err != nil {
		return exitError // flag has already printed the reason
	}
	fail := func(err error) int {
		fmt.Fprintln(errs, "cargo unblock hosts:", err)
		return exitError
	}
	if flags.NArg() > 0 {
		return fail(fmt.Errorf("unexpected argument %q", flags.Arg(0)))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	hosts, err := explainHosts(ctx, client, *path, ignored, errs)
	if err != nil {
		return fail(err)
	}
	if err := writeHosts(out, hosts, ignored); err != nil {
		return fail(err)
	}
	for _, h := range hosts {
		if h.Found != "" {
			return exitFindings
		}
	}
	return exitClean
}

func readHosts(path string) ([]hostEntry, error) {
	var file struct {
		Hosts []hostEntry `toml:"host"`
	}
	meta, err := toml.DecodeFile(path, &file)
	if err != nil {
		return nil, err
	}
	if unknown := meta.Undecoded(); len(unknown) > 0 {
		return nil, fmt.Errorf("%s: unknown setting %s", path, unknown[0])
	}
	if len(file.Hosts) == 0 {
		return nil, fmt.Errorf("%s: no [[host]] entries", path)
	}
	seen := map[string]bool{}
	for i := range file.Hosts {
		h := &file.Hosts[i]
		if h.ID == "" || h.Lockfile == "" {
			return nil, fmt.Errorf("%s: host %d needs an id and a lockfile", path, i+1)
		}
		h.ID = strings.ToLower(h.ID) // as Fleet writes them
		if seen[h.ID] {
			return nil, fmt.Errorf("%s: lists host %s twice", path, h.ID)
		}
		seen[h.ID] = true
		if !filepath.IsAbs(h.Lockfile) {
			h.Lockfile = filepath.Join(filepath.Dir(path), h.Lockfile)
		}
	}
	return file.Hosts, nil
}

// servitorLogin comes from the environment only. The address is not read from
// hosts.toml, or a file in someone else's repository could ask for the password.
func servitorLogin() (fetch.ServitorLogin, error) {
	login := fetch.ServitorLogin{URL: os.Getenv("SERVITOR_URL"), Email: os.Getenv("SERVITOR_EMAIL"), Password: os.Getenv("SERVITOR_PASSWORD")}
	if login.URL == "" || login.Email == "" || login.Password == "" {
		return login, errors.New("set SERVITOR_URL, SERVITOR_EMAIL and SERVITOR_PASSWORD in the environment")
	}
	return login, nil
}

func explainHosts(ctx context.Context, client fetch.Client, path string, ignore map[string]bool, warnings io.Writer) ([]store.HostStatus, error) {
	entries, err := readHosts(path)
	if err != nil {
		return nil, err
	}
	login, err := servitorLogin()
	if err != nil {
		return nil, err
	}
	hosts, incidents, err := client.Fleet(ctx, login, warnings)
	if err != nil {
		return nil, err
	}

	mapped := map[string]bool{}
	for _, e := range entries {
		mapped[e.ID] = true
	}
	for i := range hosts {
		hosts[i].Mapped = mapped[hosts[i].ID]
		delete(mapped, hosts[i].ID)
	}
	for id := range mapped {
		hosts = append(hosts, store.Host{ID: id, Health: "not in Servitor", Mapped: true})
	}

	db, err := store.Open(":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if err := db.AddHosts(hosts, incidents); err != nil {
		return nil, err
	}
	type project struct{ lockfile, rust string }
	explained := map[project]result{}
	for _, e := range entries {
		key := project{e.Lockfile, e.Rust}
		found, done := explained[key]
		if !done {
			// The only warning is about TierWatch notes, which are not shown here.
			if found, err = explain(ctx, client, e.Lockfile, e.Rust, ignore, io.Discard); err != nil {
				return nil, fmt.Errorf("%s: %w", e.Lockfile, err)
			}
			explained[key] = found
		}
		if err := db.AddHostFindings(e.ID, found.Findings); err != nil {
			return nil, err
		}
	}
	return db.HostOrder()
}

func writeHosts(out io.Writer, hosts []store.HostStatus, ignored map[string]bool) error {
	var b strings.Builder
	var group store.HostGroup
	for _, h := range hosts {
		if h.Group != group {
			if group != "" {
				b.WriteString("\n")
			}
			group = h.Group
			b.WriteString(groupTitles[group] + "\n")
		}
		b.WriteString("  " + hostLine(h) + "\n")
	}
	b.WriteString("\n")
	if len(ignored) > 0 {
		b.WriteString("Left out as asked: " + strings.Join(slices.Sorted(maps.Keys(ignored)), ", ") + ".\n")
	}
	b.WriteString(hostsCaution)
	_, err := io.WriteString(out, b.String())
	return err
}

func hostLine(h store.HostStatus) string {
	line := h.Name
	if line == "" {
		line = h.ID
	}
	line += " (" + h.Health
	if h.Incidents > 0 {
		line += fmt.Sprintf(", %d unresolved incidents", h.Incidents)
		if h.Incidents == 1 {
			line = strings.TrimSuffix(line, "s")
		}
	}
	if h.Critical > 0 {
		line += fmt.Sprintf(", %d critical", h.Critical)
	}
	line += ")"
	if h.Group == store.Unchecked {
		return line + ", id " + h.ID // to copy into hosts.toml
	}
	if h.Found != "" {
		line += ": " + h.Found
	}
	return line
}
