// Package cargover implements the version rules Cargo uses: semver ordering,
// version requirements and Rust compiler versions.
//
// Go's semver libraries read requirements differently (Cargo's "1.2" means
// "^1.2"), so the small part needed here is written out.
package cargover

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
)

type version struct {
	major, minor, patch uint64
	pre                 string
}

func parseVersion(s string) (version, error) {
	core, _, _ := strings.Cut(s, "+")
	core, pre, hasPre := strings.Cut(core, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 || (hasPre && !validPre(pre)) {
		return version{}, fmt.Errorf("invalid version %q", s)
	}
	var n [3]uint64
	for i, part := range parts {
		value, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			return version{}, fmt.Errorf("invalid version %q", s)
		}
		n[i] = value
	}
	return version{n[0], n[1], n[2], pre}, nil
}

func validPre(pre string) bool {
	for _, id := range strings.Split(pre, ".") {
		if id == "" {
			return false
		}
	}
	return true
}

// key encodes a version as text whose plain byte order is semver precedence,
// so SQL can compare and sort versions with ordinary operators and indexes.
func (v version) key() string {
	var b strings.Builder
	b.Grow(64)
	writePadded(&b, v.major)
	b.WriteByte('.')
	writePadded(&b, v.minor)
	b.WriteByte('.')
	writePadded(&b, v.patch)
	if v.pre == "" {
		return b.String() + "~" // sorts after "-", so a release follows its pre-releases
	}
	b.WriteByte('-')
	for i, id := range strings.Split(v.pre, ".") {
		if i > 0 {
			b.WriteByte('!') // sorts before every character an identifier may hold
		}
		if n, err := strconv.ParseUint(id, 10, 64); err == nil {
			b.WriteByte('0') // numeric identifiers come before others
			writePadded(&b, n)
		} else {
			b.WriteString("1" + id)
		}
	}
	return b.String()
}

// writePadded writes n with leading zeros to 20 digits, the most a uint64 has.
func writePadded(b *strings.Builder, n uint64) {
	var digits [20]byte
	text := strconv.AppendUint(digits[:0], n, 10)
	for range 20 - len(text) {
		b.WriteByte('0')
	}
	b.Write(text)
}

// SortKey returns text whose byte order is the semver precedence of v. Build
// metadata is ignored. It fails when v is not a full major.minor.patch version.
func SortKey(v string) (string, error) {
	parsed, err := parseVersion(v)
	if err != nil {
		return "", err
	}
	return parsed.key(), nil
}

// IsPrerelease reports whether v carries a pre-release tag.
func IsPrerelease(v string) bool {
	core, _, _ := strings.Cut(v, "+")
	return strings.Contains(core, "-")
}

// Matches reports whether a Cargo version requirement such as "^1.2" or
// ">=1.2, <1.5" accepts v. It fails when either is malformed.
func Matches(req, v string) (bool, error) {
	parsed, err := parseVersion(v)
	if err != nil {
		return false, err
	}
	comparators, err := parseRequirement(req)
	if err != nil {
		return false, err
	}
	key := parsed.key()
	inRange, preAllowed := true, parsed.pre == ""
	for _, c := range comparators {
		inRange = inRange && c.accepts(key)
		if c.base.pre != "" && c.base.major == parsed.major && c.base.minor == parsed.minor && c.base.patch == parsed.patch {
			preAllowed = true
		}
	}
	return inRange && preAllowed, nil
}

// parsedRequirement is a requirement read once, or why it could not be read.
type parsedRequirement struct {
	comparators []comparator
	err         error
}

// requirements holds every requirement read so far. A run matches the same few
// thousand requirements against many versions, and reading them took about a
// third of the time on a large lockfile.
var requirements sync.Map // string -> parsedRequirement

func parseRequirement(req string) ([]comparator, error) {
	if cached, ok := requirements.Load(req); ok {
		r := cached.(parsedRequirement)
		return r.comparators, r.err
	}
	var r parsedRequirement
	for _, text := range strings.Split(req, ",") {
		c, err := parseComparator(strings.TrimSpace(text))
		if err != nil {
			r = parsedRequirement{err: fmt.Errorf("requirement %q: %w", req, err)}
			break
		}
		r.comparators = append(r.comparators, c)
	}
	requirements.Store(req, r)
	return r.comparators, r.err
}

// comparator is one part of a requirement as a half-open range of sort keys.
type comparator struct {
	base         version
	lower, upper string // an empty bound is open
}

func (c comparator) accepts(key string) bool {
	return key >= c.lower && (c.upper == "" || key < c.upper)
}

func parseComparator(s string) (comparator, error) {
	op, rest := "^", s
	for _, candidate := range []string{">=", "<=", ">", "<", "=", "^", "~"} {
		if strings.HasPrefix(s, candidate) {
			op, rest = candidate, strings.TrimSpace(s[len(candidate):])
			break
		}
	}
	base, given, wildcard, err := parsePartial(rest)
	if err != nil {
		return comparator{}, err
	}
	if wildcard && rest == s {
		op = "=" // "1.*" accepts exactly what "=1" does
	}
	if given == 0 {
		return comparator{base: base}, nil
	}

	from := base.key()
	after := base.next(given).key() // first version past everything the given parts cover
	if given == 3 && op != "~" && op != "^" {
		after = from + "\x00" // just past this exact version
	}
	switch op {
	case ">=":
		return comparator{base: base, lower: from}, nil
	case ">":
		return comparator{base: base, lower: after}, nil
	case "<":
		return comparator{base: base, upper: from}, nil
	case "<=":
		return comparator{base: base, upper: after}, nil
	case "=":
		return comparator{base: base, lower: from, upper: after}, nil
	case "~":
		return comparator{base: base, lower: from, upper: base.next(min(given, 2)).key()}, nil
	default:
		return comparator{base: base, lower: from, upper: base.next(caretParts(base, given)).key()}, nil
	}
}

// caretParts says which part a caret requirement holds fixed: the first one
// that is not zero, or the last one given.
func caretParts(v version, given int) int {
	switch {
	case v.major > 0 || given == 1:
		return 1
	case v.minor > 0 || given == 2:
		return 2
	default:
		return 3
	}
}

// next returns the first release after all versions sharing v's first n parts.
func (v version) next(n int) version {
	switch n {
	case 1:
		return version{major: v.major + 1}
	case 2:
		return version{major: v.major, minor: v.minor + 1}
	default:
		return version{major: v.major, minor: v.minor, patch: v.patch + 1}
	}
}

// parsePartial reads a version with one to three parts, or wildcards.
func parsePartial(s string) (v version, given int, wildcard bool, err error) {
	invalid := fmt.Errorf("invalid version %q", s)
	core, _, _ := strings.Cut(s, "+")
	core, pre, hasPre := strings.Cut(core, "-")
	parts := strings.Split(core, ".")
	if len(parts) > 3 || (hasPre && (len(parts) != 3 || !validPre(pre))) {
		return version{}, 0, false, invalid
	}
	var n [3]uint64
	for i, part := range parts {
		if part == "*" || part == "x" || part == "X" {
			wildcard = true
			continue
		}
		value, parseErr := strconv.ParseUint(part, 10, 64)
		if parseErr != nil || wildcard {
			return version{}, 0, false, invalid
		}
		n[i] = value
		given++
	}
	if wildcard && hasPre {
		return version{}, 0, false, invalid
	}
	return version{n[0], n[1], n[2], pre}, given, wildcard, nil
}

// RustNumber turns a compiler version such as "1.93" or "1.93.1" into a number
// that orders the same way. Missing parts count as zero.
func RustNumber(v string) (int, error) {
	const perPart = 1000
	parts := strings.Split(v, ".")
	if len(parts) > 3 {
		return 0, fmt.Errorf("invalid Rust version %q: expected a form like 1.93 or 1.93.1", v)
	}
	number := 0
	for i := range 3 {
		part := 0
		if i < len(parts) {
			value, err := strconv.ParseUint(parts[i], 10, 32)
			if err != nil || value >= perPart {
				return 0, fmt.Errorf("invalid Rust version %q: expected a form like 1.93 or 1.93.1", v)
			}
			part = int(value)
		}
		number = number*perPart + part
	}
	return number, nil
}
