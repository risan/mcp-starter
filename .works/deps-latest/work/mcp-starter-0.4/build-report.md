# mcp-starter 0.4.0 — build

Status: complete
Contract: brief.md
Branch: chore/mcp-starter-0.4 in /home/risan/code/mcp-starter/.claude/worktrees/mcp-starter-0.4 — base main @ e1308555f805639240c189e150ff80e7be353a60
Builder: implementer (Claude Opus)
Tests: `umask 022; cargo test --all-features --no-fail-fast` → 10 test binaries all `ok`, 241 passed, 0 failed (last binary line: `test result: ok. 28 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.96s`; doc-tests `ok. 0 passed; 0 failed; 2 ignored`)

## Steps
- e89881a — AC1, AC2: `cargo upgrade --incompatible` + fresh `cargo update` (no Cargo.lock existed; resolved fresh): jiff 1.1.1, rmcp 3.15.0, rustls 0.23.49 and the rest; `ring::default_provider` and `ServerConfig::builder` replaced by `aws_lc_rs::default_provider()` through `builder_with_provider`; `Timestamp::to_zoned` → `to_zoned_datetime`. Failing first: clippy on the fresh lockfile errored on 3 rustls deprecations and 2 jiff E0599s.
- 2d7eb41 — AC3, AC6: `yanked = "deny"` in `deny.toml` `[advisories]`; `exclude = [".works"]` in `[package]`.
- a12231f — AC5: version 0.4.0, CHANGELOG `## 0.4.0` (jiff 1.x breaking change, provider switch, upgrades), README dependency lines 0.4.0.

## Checks (final, on a12231f)
- `cargo clippy --all-targets --all-features -- -D warnings` → `Finished `dev` profile [unoptimized + debuginfo] target(s) in 4.75s`, no warnings
- `cargo fmt --check` → clean
- `cargo deny check` → `advisories ok, bans ok, licenses ok, sources ok` (4 pre-existing `multiple-versions = "warn"` duplicate warnings: const-oid, syn, wasi, windows-link)
- `cargo upgrade --incompatible --dry-run` → no rows
- `cargo package --list --all-features` → no `.works` path
- `cargo publish --dry-run --all-features` → `Packaged 60 files, 624.6KiB (150.6KiB compressed)`, `warning: aborting upload due to dry run`, no yanked-crate warning
- Resolved: jiff 1.1.1, rustls 0.23.49, rmcp 3.15.0, aws-lc-rs 1.20.0; `ring` is no longer in the tree.

## Deviations
- TLS provider `ring` → `aws-lc-rs` (rustls features `aws_lc_rs`, tokio-rustls `aws_lc_rs`). `ring::default_provider` is deprecated in 0.23.48 with no named successor ("no support for post-quantum algorithms"), and rustls has no non-deprecated way to get a ring provider; aws-lc-rs is rustls's other built-in (and default) provider, with X25519MLKEM768 first. Effects: a C compiler is needed to build (the hs-mcp and jb-mcp Alpine Dockerfiles already install `build-base`); licenses pass the existing allow list. Siblings hs-mcp, jb-mcp and myfitnesspal-mcp depend on rustls with the `ring` feature themselves (hs-mcp and jb-mcp also on `ring` directly): they must move to `aws_lc_rs` too, or they keep the deprecation warnings and, with both features on, rustls's crate-feature default becomes ambiguous for any deprecated `builder()` call made before `install_crypto_provider`.
- Environment: the worktree's `tests/fixtures/*.json` were checked out mode 0664 (umask 002 at checkout), and `fs::copy` keeps that mode, so the store refused them in `mfp_state_compat` (6 failures, unrelated to this change, also on base). Fixed with `chmod go-w tests/fixtures/*` in the worktree; git does not track that bit, so no diff. A fresh clone under umask 022 (CI) is not affected.
- `matchit` stays at 0.8.4 (0.8.6 available): transitive, pinned by axum; not a direct dependency.
