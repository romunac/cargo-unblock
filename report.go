package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/romunac/cargo-unblock/internal/cargover"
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
				writeLine(&b, "", fmt.Sprintf("and through %d more direct dependencies", len(chains[key])-shownChains))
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
		line(string(f.Verdict), updateCommand(f.Changes))
	case store.Edit:
		line(string(f.Verdict), edit)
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
	movesLines(line, f.AlsoMoves, rust)
	movesLines(line, f.OlderAlsoMoves, rust)
	for _, n := range f.Builds {
		line("tierwatch", fmt.Sprintf("%s built on Rust %s for %d of %d targets", name(n.Crate), n.Rust, n.Passed, n.Targets))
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

// forcedMoveLines explains a crate off the chain that a fix moves too. A move
// that Cargo makes without trouble needs no line.
// movesLines gives each crate one line per outcome: several crates can ask for
// native-tls, and one pin settles them all.
func movesLines(line func(label, text string), moves []store.ForcedMove, rust string) {
	seen := map[store.ForcedMove]bool{}
	for _, m := range moves {
		outcome := store.ForcedMove{Crate: m.Crate, Checked: m.Checked, Picks: m.Picks, Fits: m.Fits, NeedsRust: m.NeedsRust}
		if m.MoveFirst != nil {
			outcome.Picks = m.MoveFirst.From + " " + m.MoveFirst.To
		}
		if m.Checked && m.ClashWith == nil && seen[outcome] {
			continue
		}
		seen[outcome] = true
		forcedMoveLines(line, m, rust)
	}
}

func forcedMoveLines(line func(label, text string), m store.ForcedMove, rust string) {
	needs := fmt.Sprintf("%s needs %s %s", name(m.By), m.Crate, m.Req)
	switch {
	case !m.Checked && m.New:
		// Most fixes add a crate or two; without their releases there is nothing to say.
	case !m.Checked:
		line("check", needs+", which no locked "+m.Crate+" meets, so Cargo moves it too, unchecked")
	case m.ClashWith != nil:
		if m.ClashLinks != "" {
			line("check", fmt.Sprintf("%s, but %s keeps %s %s, which links %q too, so Cargo refuses this update",
				needs, name(*m.ClashWith), m.Crate, m.ClashReq, m.ClashLinks))
			break
		}
		line("check", fmt.Sprintf("%s, but %s asks for %s, so Cargo refuses this update", needs, name(*m.ClashWith), m.ClashReq))
	case m.MoveFirst != nil:
		line("check", fmt.Sprintf("%s, and other crates keep %s %s locked, so move it first:", needs, m.Crate, m.MoveFirst.From))
		line("", fmt.Sprintf("cargo update %s@%s --precise %s", m.Crate, m.MoveFirst.From, m.MoveFirst.To))
	case m.NeedsRust != "" && m.Fits != "":
		line("check", fmt.Sprintf("%s: Cargo picks %s, which declares Rust %s, so pin an older one:", needs, m.Picks, m.NeedsRust))
		// The line names the package even when Cargo picks another release, as
		// it can after an edit to Cargo.toml.
		spec := m.Picks
		if l := cargover.CompatibleLine(m.Picks); l != "" {
			spec = l
		}
		line("", fmt.Sprintf("cargo update %s@%s --precise %s", m.Crate, spec, m.Fits))
	case m.NeedsRust != "":
		line("check", fmt.Sprintf("%s, and every such release needs a newer Rust than %s: %s %s declares %s", needs, rust, m.Crate, m.Picks, m.NeedsRust))
	}
}
