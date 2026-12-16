# cargo-unblock

Explains why a Rust security fix cannot be installed on your pinned compiler, and
names the smallest change that unblocks it.

`cargo audit` tells you which crate is vulnerable. When the fixed release only reaches
you through a dependency that needs a newer Rust, finding that out means tracing the
chain by hand. cargo-unblock does the tracing.

> **Status:** early development. Nothing to install yet.

## License

Licensed under either of [Apache License 2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at
your option.
