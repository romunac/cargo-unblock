package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/romunac/cargo-unblock/internal/store"
)

const caution = `Only the chain to the vulnerable crate is checked, so another new dependency could need
a newer compiler still. Confirm a change with cargo check on your pinned toolchain.
`

// shownChains limits how many routes to a vulnerable crate one block lists.
const shownChains = 3

// result is what one run found. jsonFormat changes when a field is renamed,
// removed or gets another meaning.
type result struct {
	Format               int             `json:"format"`
	Rust                 string          `json:"rust"`
	RustFrom             string          `json:"rust_from"` // "--rust" or the file it was read from
	AdvisoriesDownloaded time.Time       `json:"advisories_downloaded"`
	Findings             []store.Finding `json:"findings"`
}

const jsonFormat = 1

func writeJSON(out io.Writer, r result) error {
	if r.Findings == nil {
		r.Findings = []store.Finding{} // [] and not null
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	encoder.SetEscapeHTML(false)
	return encoder.Encode(r)
}

// writeReport prints the findings. Direct dependencies that lead to the same
// package and have the same answer share one block.
func writeReport(out io.Writer, r result) error {
	source := fmt.Sprintf("Checked for Rust %s (from %s) with advisories downloaded %s.\n",
		r.Rust, r.RustFrom, r.AdvisoriesDownloaded.Format("2006-01-02 15:04 UTC"))
	if len(r.Findings) == 0 {
		_, err := io.WriteString(out, "No RustSec advisory affects the crates.io packages in this lockfile.\n"+source)
		return err
	}
	type block struct{ head, answer string }
	var order []block
	chains := map[block][]string{}
	for _, f := range r.Findings {
		key := block{head: head(f), answer: answer(f, r.Rust)}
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
				more := len(chains[key]) - shownChains
				noun := "dependencies"
				if more == 1 {
					noun = "dependency"
				}
				writeLine(&b, "", fmt.Sprintf("and through %d more direct %s", more, noun))
				break
			}
			writeLine(&b, "chain", text)
		}
		b.WriteString(key.answer + "\n")
	}
	b.WriteString(source + caution)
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
		for i, command := range updateCommands(f.Changes, false) {
			if i == 0 {
				line(string(f.Verdict), command)
			} else {
				line("", command)
			}
		}
	case store.Edit:
		line(string(f.Verdict), edit)
		// Cargo.lock only takes in the edit when Cargo resolves again. Updating
		// the workspace members does that and leaves other locked crates alone.
		line("then", "cargo update --workspace")
		for _, command := range updateCommands(f.Changes, true) {
			line("", command)
		}
	case store.Blocked:
		line(string(f.Verdict), fmt.Sprintf("%s declares Rust %s", name(*f.BlockedBy), f.NeedsRust))
		smallest := fmt.Sprintf("Rust %s -> at least %s", rust, f.NeedsRust)
		if edit != "" {
			smallest += ", and " + edit
		}
		line("smallest", smallest)
	case store.NoFix:
		if *f.StuckAt == f.Vulnerable {
			line(string(f.Verdict), "no unaffected newer release of "+f.Vulnerable.Name+" exists")
		} else {
			line(string(f.Verdict), "no release of "+f.StuckAt.Name+" accepts a fixed version yet")
		}
	}
	if len(f.Older) > 0 {
		moves := make([]string, len(f.Older))
		for i, c := range f.Older {
			moves[i] = fmt.Sprintf("%s %s -> %s", c.Crate, c.From, c.To)
		}
		line("older", "going back avoids it on Rust "+rust+", but loses newer fixes: "+strings.Join(moves, ", "))
	}
	for _, c := range f.Undeclared {
		line("check", name(c)+" declares no Rust version, so it may not build on "+rust)
	}
	for _, n := range f.Builds {
		line("tierwatch", fmt.Sprintf("%s built on Rust %s for %d of %d targets", name(n.Crate), n.Rust, n.Passed, n.Targets))
	}
	return b.String()
}

// updateCommands pins every release that moves, top first, so that the result
// is what was checked. Cargo before 1.84 ignores rust-version when it picks
// versions, so a plain "cargo update a b" could choose releases that need a
// newer compiler.
//
// Each command after the first moves a crate that an earlier one has already
// touched: Cargo had to find a version for the new requirement, by keeping the
// locked one, moving it, or adding the new line next to the old one. So the crate
// is named by the compatible line it moves to, which matches it in every case.
//
// After an edit to Cargo.toml, Cargo picks the newest release the new
// requirement allows, which can need a newer compiler than the one checked. So
// every release that moves is pinned, and named by the line it is in by then.
func updateCommands(changes []store.Change, edited bool) []string {
	commands := make([]string, len(changes))
	for i, c := range changes {
		spec := c.Crate + "@" + c.From
		if line := compatibleLine(c.To); (i > 0 || edited) && line != "" {
			spec = c.Crate + "@" + line
		} else if edited {
			spec = c.Crate // a pre-release has no line, and the edit has moved it from c.From
		}
		commands[i] = fmt.Sprintf("cargo update %s --precise %s", spec, c.To)
	}
	return commands
}

// compatibleLine is the part of a version that Cargo keeps in a caret
// requirement: "1" for 1.4.2, "0.3" for 0.3.7, "0.0.5" for 0.0.5. Build metadata
// is left out. It is empty for pre-releases, which have no line.
func compatibleLine(version string) string {
	version, _, _ = strings.Cut(version, "+")
	parts := strings.Split(version, ".")
	if strings.Contains(version, "-") || len(parts) != 3 {
		return ""
	}
	switch {
	case parts[0] != "0":
		return parts[0]
	case parts[1] != "0":
		return "0." + parts[1]
	default:
		return version
	}
}
