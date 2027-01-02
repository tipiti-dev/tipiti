# Contributing

Contributions are welcome under the [Developer Certificate of Origin](https://developercertificate.org). Sign off each
commit with `git commit -s`. You keep your copyright; the project stays GPL-3.0, and `ampulex-protocol` stays MIT or
Apache-2.0. GPL code cannot move into that crate without its author's agreement.

## Rules

1. Small pull requests, one concern each, that leave `main` ready to release.
2. Every bug fix comes with a test that failed before it.
3. Every cache, queue or buffer has a limit and a test at that limit.
4. Test network failures as carefully as successes.
5. IPv4 and IPv6 behave the same. A rule for only one of them is a bug.
6. A new dependency needs its license, its effect on size and the alternative, in [docs/decisions.md](docs/decisions.md).
7. Never weaken a security rule, a budget or a test to make CI pass. Raising a budget needs a written reason.
8. Check the license before copying code. AGPL code stays out.

## Checks

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets
cargo clippy -p ampulexd -p ampulex-dns --no-default-features --all-targets
cargo test --workspace
cd ui && bun run check && bun test
```

[`cargo nextest run`](https://nexte.st) runs the same tests in a fraction of the time, because it does not wait for one
program of tests after the other.

After changing the API types, update what is generated from them:

```sh
cargo run -p ampulex-protocol --example openapi --features openapi > crates/ampulex-protocol/openapi.json
cd ui && bun run api
```

`bun run services` in `ui` updates the catalog of well-known services. Read the diff and the rules that it leaves out.
`bun run time-zones` updates the table of time zones in the same way.

On Linux, as root, `crates/ampulexd/tests/gateway.sh target/debug/ampulexd` tests transparent mode in network namespaces,
and `backup.sh` beside it a restore between accounts.
`bench/budgets.sh` checks size and memory. Programs that intercept local connections, such as AdGuard for Windows, make
some proxy tests fail at random.

Code that reads untrusted bytes has fuzz targets in `fuzz/`. `fuzz/run.sh 60` runs each for a minute and needs nightly
Rust and `cargo-fuzz`. Turn every input that fails into a regression test. `bench/render-sites.mjs` compares real sites
with and without inspection in Chromium; run it after changes to the proxy or the rewriter. `bench/meta-policies.mjs`
checks in a browser where a `<meta>` policy counts; run it after changes to where the rewriter stops parsing.
