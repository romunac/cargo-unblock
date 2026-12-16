// Command cargo-unblock explains why a Rust security fix cannot be installed on a
// pinned compiler and names the smallest change that unblocks it.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"

	"github.com/romunac/cargo-unblock/internal/cargover"
	"github.com/romunac/cargo-unblock/internal/fetch"
	"github.com/romunac/cargo-unblock/internal/lockfile"
	"github.com/romunac/cargo-unblock/internal/store"
)

const (
	exitClean    = 0
	exitError    = 1
	exitFindings = 2
)

func main() {
	os.Exit(run(os.Args[1:], fetch.NewClient(), os.Stdout, os.Stderr))
}

func run(args []string, client fetch.Client, out, errs io.Writer) int {
	if len(args) > 0 && args[0] == "unblock" {
		args = args[1:] // "cargo unblock" runs "cargo-unblock unblock"
	}
	flags := flag.NewFlagSet("cargo unblock", flag.ContinueOnError)
	flags.SetOutput(errs)
	rust := flags.String("rust", "", "the Rust version you are pinned to, such as 1.93.1 (required)")
	path := flags.String("lockfile", "Cargo.lock", "the Cargo.lock to read")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return exitClean
	} else if err != nil {
		return exitError // flag has already printed the reason
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	findings, err := explain(ctx, client, *path, *rust, flags.Args())
	if err != nil {
		fmt.Fprintln(errs, "cargo unblock:", err)
		return exitError
	}
	if err := writeReport(out, *rust, findings); err != nil {
		fmt.Fprintln(errs, "cargo unblock:", err)
		return exitError
	}
	if len(findings) > 0 {
		return exitFindings
	}
	return exitClean
}

func explain(ctx context.Context, client fetch.Client, path, rust string, extra []string) ([]store.Finding, error) {
	if len(extra) > 0 {
		return nil, fmt.Errorf("unexpected argument %q", extra[0])
	}
	if rust == "" {
		return nil, errors.New("say which compiler you are pinned to, for example --rust 1.93.1")
	}
	if _, err := cargover.RustNumber(rust); err != nil {
		return nil, err
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	packages, err := lockfile.Parse(file)
	if err != nil {
		return nil, err
	}

	db, err := store.Open(":memory:")
	if err != nil {
		return nil, err
	}
	defer db.Close()
	if err := db.AddPackages(packages); err != nil {
		return nil, err
	}
	locked := map[string]bool{}
	for _, p := range packages {
		if p.FromCratesIO {
			locked[p.Name] = true
		}
	}
	advisories, err := client.Advisories(ctx, locked)
	if err != nil {
		return nil, err
	}
	if err := db.AddAdvisories(advisories); err != nil {
		return nil, err
	}
	crates, err := db.ChainCrates()
	if err != nil {
		return nil, err
	}
	releases, err := client.Releases(ctx, crates, crates)
	if err != nil {
		return nil, err
	}
	for _, crate := range crates {
		if err := db.AddReleases(crate, releases[crate]); err != nil {
			return nil, err
		}
	}
	return db.Explain(rust)
}
