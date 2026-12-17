package main

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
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
		for i, command := range updateCommands(f.Changes) {
			if i == 0 {
				line(string(f.Verdict), command)
			} else {
				line("", command)
			}
		}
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
			if slices.Contains(f.OlderEdit, c.Crate) {
				moves[i] += " if Cargo.toml allows it"
			}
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
// newer compiler. Moving a crate can move the ones below it as well, so after the
// first command each crate is named by its compatible line, which matches it
// both before and after it has moved.
func updateCommands(changes []store.Change) []string {
	commands := make([]string, len(changes))
	for i, c := range changes {
		spec := c.Crate + "@" + c.From
		if line := compatibleLine(c.From); i > 0 && line != "" && sameLine(line, c.To) {
			spec = c.Crate + "@" + line
		}
		commands[i] = fmt.Sprintf("cargo update %s --precise %s", spec, c.To)
	}
	return commands
}

// compatibleLine is the part of a version that Cargo keeps in a caret
// requirement: "1" for 1.4.2, "0.3" for 0.3.7, "0.0.5" for 0.0.5. It is empty
// for pre-releases and versions with build metadata.
func compatibleLine(version string) string {
	if strings.ContainsAny(version, "-+") {
		return ""
	}
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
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

func sameLine(line, version string) bool { return compatibleLine(version) == line }
