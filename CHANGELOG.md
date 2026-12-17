# Changelog

What changed in each release. Numbers in brackets are pull requests.

## v0.2.0

### Added

- `--ignore ID` leaves out an advisory, and the advisories that `.cargo/audit.toml`
  ignores are left out too, as `cargo audit` does. The report lists what it left out
  (#15, #20).
- With no `--lockfile`, the nearest `Cargo.lock` in this folder or a folder above it is
  read, so the tool works from inside a workspace member (#11).
- When a download fails, an older saved copy is used, with a warning (#8).
- `--help` explains the tool, the `hosts` command and the exit codes (#9).
- Long reports end with a count of answers by verdict (#21).
- A note when a release already in the lockfile declares a newer Rust than the pin (#19).
- When `rust-toolchain.toml` names a channel such as `nightly`, the error says which one
  and asks for `--rust` (#25).
- After an `EDIT`, the report prints the `cargo update` commands that pin each release
  to the one that was checked (#30).
- `check` lines for crates off the chain that a fix moves or adds: whether Cargo would
  refuse the update, which crate to move first, or which release to pin because Cargo
  would pick one that needs a newer Rust (#28, #31, #33). They cover optional crates that
  default features turn on, features a dependent asks for, what a moved crate asks for in
  turn (#35, #39), and going back to an older release (#36).
- A `check` line when a fix would bring a second version of a crate that links the same
  native library, which Cargo refuses (#37).
- JSON: `ignored`, `ignored_by_audit_toml` and `also_moves`. `format` is still 1; no
  field changed its meaning.

### Fixed

- An `EDIT` named no edit when another workspace member already locked the fixed
  release (#7).
- Optional dependencies that the lockfile shows turned off made some answers `BLOCKED`
  by mistake (#14).
- A downgrade within a locked line was offered as an update (#22), and a fix could move
  back through a requirement that accepts older lines (#23).
- A `cargo update` command for several crates now pins every release. Without the pins
  Cargo could pick a release that needs a newer Rust (#26).
- A requirement that a safe locked version already meets is left alone (#27).
- `NO FIX` names the crate where the fix stops when a parent could drop the crate (#29).
- `older` is offered only when Cargo allows it, and says "if Cargo.toml allows it" when
  one of your own crates asks for that crate (#34).
- Servitor host IDs match in any case (#12).
- "1 more direct dependency" instead of "1 more direct dependencies" (#13).

### Faster

- Each version requirement is read once. A large workspace such as zed takes about a
  third less time (#18).

### Project

- CI checks that `go.mod` is tidy, runs the tests with the race detector (#16), and
  checks every answer on real lockfiles against the crates.io index (#24, #32).
- The README says what can stop an `EDIT` (#38).
- This changelog.

## v0.1.1 - 2026-12-17

### Fixed

- Each release to update is listed once (#6).

## v0.1.0 - 2026-12-16

The first release.

- Explains why a RustSec fix cannot be installed on your pinned compiler, with a verdict
  for each: `UPDATE`, `EDIT`, `BLOCKED` or `NO FIX`, and `older`, `check` and
  `tierwatch` lines (#1).
- Reads the pinned Rust from `rust-toolchain.toml` or `rust-version`, saves downloads
  for 24 hours, works `--offline`, and prints `--json` (#2).
- `cargo unblock hosts` lists which Servitor hosts to update first (#4).
- Downloads for Windows, Linux and macOS (#5).
