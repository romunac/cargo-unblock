package main

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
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
	Ignored              []string        `json:"ignored,omitempty"`               // advisory IDs left out with --ignore
	IgnoredByAuditToml   []string        `json:"ignored_by_audit_toml,omitempty"` // left out by .cargo/audit.toml, and not in Ignored
	Findings             []store.Finding `json:"findings"`
	// A release already in the lockfile that declares a newer Rust than the pinned
	// one, so the pin may be too old. Only crates on a vulnerable chain are checked.
	LockedNeedsRust *store.LockedRust `json:"locked_needs_rust,omitempty"`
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
	if len(r.Ignored) > 0 {
		source += "Left out as asked: " + strings.Join(r.Ignored, ", ") + ".\n"
	}
	if len(r.IgnoredByAuditToml) > 0 {
		source += "Left out as .cargo/audit.toml asks: " + strings.Join(r.IgnoredByAuditToml, ", ") + ".\n"
	}
	if len(r.Findings) == 0 {
		_, err := io.WriteString(out, "No RustSec advisory affects the crates.io packages in this lockfile.\n"+source)
		return err
	}
	type block struct{ head, answer string }
	var order []block
	chains := map[block][]string{}
	verdicts := map[block]store.Verdict{}
	packages := map[store.Crate]bool{}
	for _, f := range r.Findings {
		key := block{head: head(f), answer: answer(f, r.Rust)}
		if _, seen := chains[key]; !seen {
			order = append(order, key)
		}
		chains[key] = append(chains[key], chain(f))
		verdicts[key], packages[f.Vulnerable] = f.Verdict, true
	}
	var b strings.Builder
	for n, key := range order {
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
		if n == len(order)-1 && len(order) > 1 {
			counted := make([]store.Verdict, len(order))
			for i, key := range order {
				counted[i] = verdicts[key]
			}
			b.WriteString(summary(counted, len(packages)))
		}
	}
	b.WriteString(source)
	if l := r.LockedNeedsRust; l != nil {
		fmt.Fprintf(&b, "Note: %s in this lockfile already declares Rust %s, newer than %s.\n"+
			"If the project builds, give your real compiler with --rust: the answers above may ask for more than needed.\n",
			name(l.Crate), l.Rust, r.Rust)
	}
	b.WriteString(caution)
	_, err := io.WriteString(out, b.String())
	return err
}

// summary counts the answers above by verdict. A terminal shows the end of a
// long report first, so this tells at a glance how much is installable.
func summary(verdicts []store.Verdict, packages int) string {
	var parts []string
	for _, verdict := range []store.Verdict{store.Update, store.Edit, store.Blocked, store.NoFix} {
		if n := countOf(verdicts, verdict); n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, verdict))
		}
	}
	return fmt.Sprintf("In all: %d %s, %d answers: %s.\n",
		packages, plural(packages, "vulnerable package", "vulnerable packages"), len(verdicts), strings.Join(parts, ", "))
}

func countOf(verdicts []store.Verdict, verdict store.Verdict) int {
	n := 0
	for _, v := range verdicts {
		if v == verdict {
			n++
		}
	}
	return n
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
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
			if slices.Contains(f.OlderEdit, c.Crate) {
				moves[i] += " if Cargo.toml allows it"
			}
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
