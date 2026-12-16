package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/romunac/cargo-unblock/internal/store"
)

const caution = `Only the chain to the vulnerable crate is checked, so another new dependency could need
a newer compiler still. Confirm a change with cargo check on your pinned toolchain.
`

// shownChains limits how many routes to a vulnerable crate one block lists.
const shownChains = 3

// writeReport prints the findings. Direct dependencies that lead to the same
// package and have the same answer share one block.
func writeReport(out io.Writer, rust string, findings []store.Finding) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintln(out, "No RustSec advisory affects the crates.io packages in this lockfile.")
		return err
	}
	type block struct{ head, answer string }
	var order []block
	chains := map[block][]string{}
	for _, f := range findings {
		key := block{head: head(f), answer: answer(f, rust)}
		if _, seen := chains[key]; !seen {
			order = append(order, key)
		}
		chains[key] = append(chains[key], chain(f))
	}
	var b strings.Builder
	for _, key := range order {
		b.WriteString(key.head)
		for i, text := range chains[key] {
			if i == shownChains {
				writeLine(&b, "", fmt.Sprintf("and through %d more direct dependencies", len(chains[key])-shownChains))
				break
			}
			writeLine(&b, "chain", text)
		}
		b.WriteString(key.answer + "\n")
	}
	b.WriteString(caution)
	_, err := io.WriteString(out, b.String())
	return err
}

func name(c store.Crate) string { return c.Name + " " + c.Version }

func writeLine(b *strings.Builder, label, text string) { fmt.Fprintf(b, "  %-9s %s\n", label, text) }

func head(f store.Finding) string {
	var b strings.Builder
	b.WriteString(name(f.Vulnerable) + "\n")
	for _, a := range f.Advisories {
		fixed := "no fixed version"
		if a.FixedIn != "" {
			fixed = "fixed in " + a.FixedIn
		}
		fmt.Fprintf(&b, "  %s (%s, %s): %s\n", a.ID, a.Kind, fixed, a.Summary)
	}
	return b.String()
}

func chain(f store.Finding) string {
	names := make([]string, len(f.Chain))
	for i, c := range f.Chain {
		names[i] = name(c)
	}
	return strings.Join(names, " > ")
}

func answer(f store.Finding, rust string) string {
	var b strings.Builder
	line := func(label, text string) { writeLine(&b, label, text) }
	top := f.Chain[0]
	edit := ""
	for _, c := range f.Changes {
		if f.NeedsEdit && c.Crate == top.Name {
			edit = fmt.Sprintf("%s %s -> %s in Cargo.toml", c.Crate, c.From, c.To)
			break
		}
	}
	switch f.Verdict {
	case store.Update:
		line(string(f.Verdict), updateCommand(f.Changes))
	case store.Edit:
		line(string(f.Verdict), edit)
	case store.Blocked:
		line(string(f.Verdict), fmt.Sprintf("%s declares Rust %s", name(f.BlockedBy), f.NeedsRust))
		smallest := fmt.Sprintf("Rust %s -> at least %s", rust, f.NeedsRust)
		if edit != "" {
			smallest += ", and " + edit
		}
		line("smallest", smallest)
	case store.NoFix:
		if f.StuckAt == f.Vulnerable {
			line(string(f.Verdict), "no unaffected newer release of "+f.Vulnerable.Name+" exists")
		} else {
			line(string(f.Verdict), "no release of "+f.StuckAt.Name+" accepts a fixed version yet")
		}
	}
	for _, c := range f.Undeclared {
		line("check", name(c)+" declares no Rust version, so it may not build on "+rust)
	}
	return b.String()
}

// updateCommand is exact for one crate. For several, Cargo has to pick versions
// that fit each other, so no versions are forced.
func updateCommand(changes []store.Change) string {
	if len(changes) == 1 {
		c := changes[0]
		return fmt.Sprintf("cargo update %s@%s --precise %s", c.Crate, c.From, c.To)
	}
	command := "cargo update"
	for _, c := range changes {
		command += fmt.Sprintf(" %s@%s", c.Crate, c.From)
	}
	return command
}
