# cargo-unblock

Explains why a Rust security fix cannot be installed on your pinned compiler, and
names the smallest change that unblocks it.

`cargo audit` tells you which crate is vulnerable. When the fixed release only reaches
you through a dependency that needs a newer Rust, finding that out means tracing the
chain by hand. cargo-unblock does the tracing.

This is the answer for [canonical/robigus issue 20](https://github.com/canonical/robigus/issues/20):

```text
$ cargo unblock
heapless 0.8.0
  RUSTSEC-2026-0576 (unsound, fixed in 0.9.4): `IndexMap::truncate` could lead to an inconsistent state
  chain     gix 0.90.0 > gix-hash 0.28.1 > faster-hex 0.10.1 > heapless 0.8.0
  BLOCKED   gix 0.91.0 declares Rust 1.95
  smallest  Rust 1.93.1 -> at least 1.95, and gix 0.90.0 -> 0.91.0 in Cargo.toml
```

> **Status:** early development.

## Install

Download the file for your computer from the
[latest release](https://github.com/romunac/cargo-unblock/releases/latest), unpack it, and
put the `cargo-unblock` program in a folder on your `PATH`, such as `~/.cargo/bin`.

| Computer | File |
| --- | --- |
| Windows | `cargo-unblock-windows-amd64.tar.gz` |
| Linux | `cargo-unblock-linux-amd64.tar.gz`, or `arm64` |
| Mac | `cargo-unblock-darwin-arm64.tar.gz`, or `amd64` for an Intel Mac |

`SHA256SUMS` has the checksums; `sha256sum --check --ignore-missing SHA256SUMS` compares
them. The programs are not signed, so Windows or macOS may warn you the first time.

With Go installed, this works too: `go install github.com/romunac/cargo-unblock@latest`

## Use

```sh
cd your-rust-project
cargo unblock
```

The tool reads `Cargo.lock`, the RustSec advisories from [OSV](https://osv.dev) and the
crates.io index. It never changes your project, and it does not need Rust itself.

| Option | Meaning |
| --- | --- |
| `--rust 1.85` | The compiler you are pinned to. Without it, the version comes from `rust-toolchain.toml`, or from `rust-version` in `Cargo.toml` if that names none or a moving channel such as `stable` |
| `--lockfile PATH` | The `Cargo.lock` to read. The files above are looked for next to it. Without it, the nearest `Cargo.lock` in this folder or a folder above it is read, so it works from inside a workspace member |
| `--offline` | Use only saved downloads, whatever their age |
| `--ignore ID` | Leave out one advisory, such as `RUSTSEC-2024-0436`. Repeat it for more. The advisories that `ignore` lists in `.cargo/audit.toml` next to the lockfile, as `cargo audit` reads it, are left out too. The report lists what it left out, and why |
| `--json` | Print JSON for other programs. `format` is 1 and changes if a field's meaning does |
| `--version` | Print the version of this tool |

Downloads are saved in your user cache folder and used again for 24 hours. If a download
fails, an older saved copy is used instead, with a warning. Every report says when its
advisories were downloaded.

| Verdict | Meaning |
| --- | --- |
| `UPDATE` | The printed `cargo update` command should be enough |
| `EDIT` | It fits your compiler, but a direct dependency needs a new version in `Cargo.toml`. After the edit, the printed `cargo update` commands take it in and pin each release to the one that was checked |
| `BLOCKED` | Every newer release that carries the fix needs a newer compiler. The lowest one is shown |
| `NO FIX` | No newer release avoids the vulnerable version yet |

Some answers have extra lines:

- `older`: going back to an older, compatible release avoids the problem on your
  compiler. You lose that crate's newer fixes. It is offered only when the crates that
  stay accept the older release, and says "if Cargo.toml allows it" when one of your own
  crates asks for that crate. Releases with other known advisories are
  never offered.
- `check`: a release declares no Rust version, so it may not build on your compiler. Or a
  release asks for a crate off the chain at a version you have not locked, so Cargo moves
  or adds that crate too. That counts optional crates its default features turn on, and
  what a moved or added crate asks for in turn. Going back to an older release gets the
  same lines. Then the line says whether your other crates make Cargo refuse the
  update, which crate to move first, or which release to pin because Cargo would pick one
  that needs a newer Rust. A move that needs none of that gets no line.
- `tierwatch`: how that release really built on your compiler, or the closest older one
  tested, from [TierWatch](https://romunac.github.io/tierwatch/). It covers 50 `no_std`
  crates and never changes the verdict.

When a release already in your lockfile declares a newer Rust than the one checked for,
the report adds a note: the pin is probably older than the compiler you really use, as
happens when `rust-version` in `Cargo.toml` is the oldest supported one.

The exit code is 0 when nothing is found, 1 on an error and 2 when there are findings.

## Which Servitor hosts to update first

If you watch your servers with [Servitor](https://github.com/romunac/Servitor), list which
lockfile each host runs in `hosts.toml`. Servitor does not record that itself.

```toml
[[host]]
id = "aaaaaaaa-0000-4000-8000-000000000001"  # the host's ID in Servitor
lockfile = "api/Cargo.lock"                  # relative to hosts.toml
rust = "1.95"                                # optional, like --rust
```

Set `SERVITOR_URL`, `SERVITOR_EMAIL` and `SERVITOR_PASSWORD` in the environment, then:

```text
$ cargo unblock hosts
Update now
  web-1 (healthy): EDIT heapless 0.8.0

Update after the host has recovered
  db-1 (offline): EDIT heapless 0.8.0

Nothing to install yet
  build-1 (healthy): BLOCKED libsqlite3-sys 0.30.1
```

- A host is put off while it is stale, offline or has an unresolved incident. A missing
  temperature sensor does not count. In each group, hosts with the most vulnerabilities
  come first.
- Hosts that `hosts.toml` leaves out are listed as not checked. `--file PATH` reads another
  file, and `--ignore ID` works as it does for a single lockfile.
- Use a Servitor user with the `read_only_manager` role. The command only reads, and signs
  out when it is done. The address must be `https`, except on localhost.
- It assumes each host runs what its lockfile says. Nothing checks that.

## Limits

- **The compiler shown is a minimum.** Only the chain to the vulnerable crate is checked,
  so another new dependency could need a newer one. Confirm with `cargo check`.
- **It relies on declared versions.** A wrong or missing `rust-version` can make the answer
  wrong.
- **Platform-only dependencies count as used.** `Cargo.lock` lists them whether or not
  you compile them, so some findings may not affect your build. An optional dependency
  of a newer release counts when the locked release has it turned on, as the lockfile
  shows.
- **Only crates.io packages are checked.** Git and path dependencies end a chain.
- **An `EDIT` is a new major version.** Beyond code changes, the new release can drop a
  feature you turn on, as tokenizers 1.0 dropped `onig`, or belong to a family of crates
  that move together, as wasmtime and wasi-common do. Cargo refuses the edit until the
  features and the other crates in `Cargo.toml` match.

## How it works

Go downloads, parses and prints. SQL does the reasoning, in an in-memory SQLite database:
[the schema](internal/store/schema.sql) and [the queries](internal/store/queries). A
recursive query walks up from each vulnerable package to your direct dependencies. Then,
from the bottom up, each crate on the chain gets the releases that could carry the fix
and the compiler each one needs.

Run the tests with `go test ./...`. They need no network.

To publish a release, add it to [CHANGELOG.md](CHANGELOG.md), then push a tag such as
`v0.1.0` on a commit from `main`.
[The workflow](.github/workflows/release.yml) builds the downloads with
[scripts/build-release.sh](scripts/build-release.sh), tries them, and publishes them.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at
your option.
