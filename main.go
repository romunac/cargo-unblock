// Command cargo-unblock explains why a Rust security fix cannot be installed on a
// pinned compiler and names the smallest change that unblocks it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"

	"github.com/BurntSushi/toml"

	"github.com/romunac/cargo-unblock/internal/cargover"
	"github.com/romunac/cargo-unblock/internal/fetch"
	"github.com/romunac/cargo-unblock/internal/lockfile"
	"github.com/romunac/cargo-unblock/internal/store"
	"github.com/romunac/cargo-unblock/internal/toolchain"
)

const (
	exitClean    = 0
	exitError    = 1
	exitFindings = 2
)

const usage = `Explains why a Rust security fix cannot be installed on your pinned compiler,
and names the smallest change that unblocks it.

Usage:
  cargo unblock [options]   check the Cargo.lock in this folder
  cargo unblock hosts       say which Servitor hosts to update first (see hosts -h)

Options:
`

const usageExit = `
Exit status: 0 when nothing is found, 1 on an error, 2 when there are findings.
`

func main() {
	os.Exit(run(os.Args[1:], fetch.NewClient(), os.Stdout, os.Stderr))
}

func run(args []string, client fetch.Client, out, errs io.Writer) int {
	client.Warnings = errs
	if len(args) > 0 && args[0] == "unblock" {
		args = args[1:] // "cargo unblock" runs "cargo-unblock unblock"
	}
	if len(args) > 0 && args[0] == "hosts" {
		return runHosts(args[1:], client, out, errs)
	}
	flags := flag.NewFlagSet("cargo unblock", flag.ContinueOnError)
	flags.SetOutput(errs)
	rust := flags.String("rust", "", "the Rust version you are pinned to, such as 1.93.1 (default: read from rust-toolchain.toml or Cargo.toml)")
	path := flags.String("lockfile", "", "the Cargo.lock to read (default: the one in this folder or the nearest folder above it)")
	asJSON := flags.Bool("json", false, "print JSON instead of text")
	flags.BoolVar(&client.Offline, "offline", false, "use only saved downloads, whatever their age")
	ignored := ignoreFlag(flags)
	showVersion := flags.Bool("version", false, "print the version of this tool")
	flags.Usage = func() {
		fmt.Fprint(flags.Output(), usage)
		flags.PrintDefaults()
		fmt.Fprint(flags.Output(), usageExit)
	}
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return exitClean
	} else if err != nil {
		return exitError // flag has already printed the reason
	}
	fail := func(err error) int {
		fmt.Fprintln(errs, "cargo unblock:", err)
		return exitError
	}
	if flags.NArg() > 0 {
		return fail(fmt.Errorf("unexpected argument %q", flags.Arg(0)))
	}

	if *showVersion {
		fmt.Fprintln(out, "cargo-unblock", version())
		return exitClean
	}

	if *path == "" {
		found, err := findLockfile(".")
		if err != nil {
			return fail(err)
		}
		if found != "Cargo.lock" {
			fmt.Fprintln(errs, "cargo unblock: reading", found)
		}
		*path = found
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	found, err := explain(ctx, client, *path, *rust, ignored, errs)
	if err != nil {
		return fail(err)
	}
	write := writeReport
	if *asJSON {
		write = writeJSON
	}
	if err := write(out, found); err != nil {
		return fail(err)
	}
	if len(found.Findings) > 0 {
		return exitFindings
	}
	return exitClean
}

// version is the Git tag this was built from. Go records it in the binary.
func version() string {
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "unknown"
}

// findLockfile looks for Cargo.lock in dir and then in each folder above it,
// so that the tool works from inside a workspace member as Cargo does.
func findLockfile(dir string) (string, error) {
	path := "Cargo.lock"
	for {
		candidate := filepath.Join(dir, path)
		if _, err := os.Stat(candidate); err == nil {
			return candidate, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		absolute, err := filepath.Abs(candidate)
		if err != nil {
			return "", err
		}
		if parent := filepath.Dir(filepath.Dir(absolute)); parent == filepath.Dir(absolute) {
			return "", errors.New("no Cargo.lock in this folder or any folder above it: run cargo generate-lockfile, or give --lockfile PATH")
		}
		path = filepath.Join("..", path)
	}
}

// pinnedRust returns the Rust version to check for and where it came from.
func pinnedRust(flagValue, lockfilePath string) (rust, from string, err error) {
	if flagValue != "" {
		_, err := cargover.RustNumber(flagValue)
		return flagValue, "--rust", err
	}
	rust, from, err = toolchain.Detect(filepath.Dir(lockfilePath))
	var named *toolchain.ChannelError
	switch {
	case errors.As(err, &named):
		err = fmt.Errorf("%s next to %s names %q, not a version number: say which Rust it stands for, for example --rust 1.93.1",
			named.File, lockfilePath, named.Channel)
	case errors.Is(err, toolchain.ErrNotPinned):
		err = fmt.Errorf("%w next to %s: say which one you use, for example --rust 1.93.1", err, lockfilePath)
	}
	return rust, from, err
}

// advisoryID is the form of the IDs that --ignore accepts.
var advisoryID = regexp.MustCompile(`^RUSTSEC-[0-9]{4}-[0-9]{4,}$`)

// auditToml is where cargo audit keeps a project's settings, next to Cargo.lock.
var auditToml = filepath.Join(".cargo", "audit.toml")

// auditIgnores reads the advisories that the project's cargo audit settings
// ignore, sorted, so that both tools report the same set. A missing file ignores
// nothing. Entries that are not RustSec IDs, such as GHSA aliases, are skipped
// with a warning, because the advisories here are matched by RustSec ID only.
func auditIgnores(dir string, warnings io.Writer) ([]string, error) {
	path := filepath.Join(dir, auditToml)
	var config struct {
		Advisories struct {
			Ignore []string `toml:"ignore"`
		} `toml:"advisories"`
	}
	if _, err := toml.DecodeFile(path, &config); errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var ids []string
	for _, id := range config.Advisories.Ignore {
		if !advisoryID.MatchString(id) {
			fmt.Fprintf(warnings, "cargo unblock: %s ignores %q, which is not a RustSec advisory ID, so it is not used\n", path, id)
			continue
		}
		ids = append(ids, id)
	}
	slices.Sort(ids)
	return slices.Compact(ids), nil
}

// ignoreFlag adds --ignore to flags and returns the IDs it collects.
func ignoreFlag(flags *flag.FlagSet) map[string]bool {
	ignored := map[string]bool{}
	flags.Func("ignore", "leave out an advisory, such as RUSTSEC-2024-0436 (can be repeated)", func(id string) error {
		if !advisoryID.MatchString(id) {
			return fmt.Errorf("%q is not a RustSec advisory ID such as RUSTSEC-2024-0436", id)
		}
		ignored[id] = true
		return nil
	})
	return ignored
}

// explain leaves out the advisories in ignore, and prints a warning to warnings
// when it has to leave something else out.
func explain(ctx context.Context, client fetch.Client, path, rust string, ignore map[string]bool, warnings io.Writer) (result, error) {
	found := result{Format: jsonFormat}
	file, err := os.Open(path)
	if err != nil {
		return found, err
	}
	defer file.Close()
	packages, err := lockfile.Parse(file)
	if err != nil {
		return found, err
	}
	if found.Rust, found.RustFrom, err = pinnedRust(rust, path); err != nil {
		return found, err
	}
	fromFile, err := auditIgnores(filepath.Dir(path), warnings)
	if err != nil {
		return found, err
	}

	db, err := store.Open(":memory:")
	if err != nil {
		return found, err
	}
	defer db.Close()
	if err := db.AddPackages(packages); err != nil {
		return found, err
	}
	locked := map[string]bool{}
	for _, p := range packages {
		if p.FromCratesIO {
			locked[p.Name] = true
		}
	}
	advisories, downloaded, err := client.Advisories(ctx, locked)
	if err != nil {
		return found, err
	}
	found.AdvisoriesDownloaded = downloaded.UTC()
	for id := range ignore {
		found.Ignored = append(found.Ignored, id)
	}
	slices.Sort(found.Ignored)
	for _, id := range fromFile {
		if !ignore[id] {
			found.IgnoredByAuditToml = append(found.IgnoredByAuditToml, id)
		}
	}
	advisories = slices.DeleteFunc(advisories, func(a store.Advisory) bool {
		return ignore[a.ID] || slices.Contains(fromFile, a.ID)
	})
	if err := db.AddAdvisories(advisories); err != nil {
		return found, err
	}
	crates, err := db.ChainCrates()
	if err != nil || len(crates) == 0 {
		return found, err
	}
	// Requirements on every locked crate are kept, not only on the chain, so that
	// a crate off the chain that a fix moves too can be pointed out.
	keep := make([]string, 0, len(locked))
	for name := range locked {
		keep = append(keep, name)
	}
	releases, err := client.Releases(ctx, crates, keep)
	if err != nil {
		return found, err
	}
	for _, crate := range crates {
		if err := db.AddReleases(crate, releases[crate]); err != nil {
			return found, err
		}
	}
	if found.LockedNeedsRust, err = db.NewestLockedRust(found.Rust); err != nil {
		return found, err
	}
	// The verdicts do not depend on TierWatch, so they are given without it too.
	if builds, err := client.Builds(ctx); err != nil {
		fmt.Fprintln(warnings, "cargo unblock: no TierWatch notes:", err)
	} else if err := db.AddBuilds(builds); err != nil {
		return found, err
	}
	if found.Findings, err = db.Explain(found.Rust); err != nil {
		return found, err
	}
	return found, checkForcedMoves(ctx, client, db, found, keep, warnings)
}

// checkForcedMoves loads the releases of the crates off the chain that a fix
// moves too, and of the crates that use them, then works out what Cargo picks.
// Without them the moves stay marked as unchecked.
func checkForcedMoves(ctx context.Context, client fetch.Client, db *store.Store, found result, keep []string, warnings io.Writer) error {
	// A release that a fix moves to or adds can ask for more in turn. Following
	// the features that dependents ask for, rustdesk takes more than nine rounds,
	// so the limit only guards against a loop.
	const rounds = 20
	for round := 0; round < rounds; round++ {
		crates, err := db.ForcedMoveCrates(found.Findings)
		if err != nil {
			return err
		}
		if len(crates) > 0 {
			releases, err := client.Releases(ctx, crates, keep)
			if err != nil {
				fmt.Fprintln(warnings, "cargo unblock: crates that a fix moves too are not checked:", err)
				return nil
			}
			for _, crate := range crates {
				if err := db.AddReleases(crate, releases[crate]); err != nil {
					return err
				}
			}
		}
		if err := db.CheckForcedMoves(found.Findings, found.Rust); err != nil {
			return err
		}
		if more, err := db.FollowMoves(found.Findings); err != nil || !more {
			return err
		}
	}
	return nil
}
