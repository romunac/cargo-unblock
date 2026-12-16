# cargo-unblock

Explains why a Rust security fix cannot be installed on your pinned compiler, and
names the smallest change that unblocks it.

`cargo audit` tells you which crate is vulnerable. When the fixed release only reaches
you through a dependency that needs a newer Rust, finding that out means tracing the
chain by hand. cargo-unblock does the tracing.

This is the answer for [canonical/robigus issue 20](https://github.com/canonical/robigus/issues/20):

```text
$ cargo unblock --rust 1.93.1
heapless 0.8.0
  RUSTSEC-2026-0576 (unsound, fixed in 0.9.4): `IndexMap::truncate` could lead to an inconsistent state
  chain     gix 0.90.0 > gix-hash 0.28.1 > faster-hex 0.10.1 > heapless 0.8.0
  BLOCKED   gix 0.91.0 declares Rust 1.95
  smallest  Rust 1.93.1 -> at least 1.95, and gix 0.90.0 -> 0.91.0 in Cargo.toml
```

> **Status:** early development. There are no releases yet, so you need Go to build it.

## Use

```sh
go install github.com/romunac/cargo-unblock@latest
cd your-rust-project
cargo unblock --rust 1.85
```

`--rust` is the compiler you are pinned to. `--lockfile` reads a `Cargo.lock` somewhere
else. You need a network connection, but not Rust itself: the tool reads `Cargo.lock`,
the RustSec advisories from [OSV](https://osv.dev) and the crates.io index. It never
changes your project.

| Verdict | Meaning |
| --- | --- |
| `UPDATE` | The printed `cargo update` command should be enough |
| `EDIT` | It fits your compiler, but a direct dependency needs a new version in `Cargo.toml` |
| `BLOCKED` | Every newer release that carries the fix needs a newer compiler. The lowest one is shown |
| `NO FIX` | No release avoids the vulnerable version yet |

The exit code is 0 when nothing is found, 1 on an error and 2 when there are findings.

## Limits

- **The compiler shown is a minimum.** Only the chain to the vulnerable crate is checked,
  so another new dependency could need a newer one. Confirm with `cargo check`.
- **It never suggests going backwards.** An older release of a dependency sometimes avoids
  the vulnerable crate on your current compiler. `BLOCKED` does not rule that out.
- **It relies on declared versions.** A release that declares no `rust-version` is marked
  `check`, because it may not build on your compiler.
- **Optional and platform-only dependencies count as used.** `Cargo.lock` lists them
  whether or not you compile them, so some findings may not affect your build.
- **Only crates.io packages are checked.** Git and path dependencies end a chain.

## How it works

Go downloads, parses and prints. SQL does the reasoning, in an in-memory SQLite database:
[the schema](internal/store/schema.sql) and [the queries](internal/store/queries). A
recursive query walks up from each vulnerable package to your direct dependencies. Then,
from the bottom up, each crate on the chain gets the releases that could carry the fix
and the compiler each one needs.

Run the tests with `go test ./...`. They need no network.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at
your option.
