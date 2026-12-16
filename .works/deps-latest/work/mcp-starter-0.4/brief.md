# mcp-starter 0.4.0: newest dependencies, no rustls warnings, no yanked crates

Status: ready
Type: chore
Route: quick-change — dependency upgrades and the code changes they force, in one crate
Next: build

## Request
See `.works/deps-latest/brief.md` (AC1, AC2): "Fix the rustls issue thing. Also upgrade all the
other deps to the latest one, make sure we don't use libraries that are marked do not use."

## Goal
mcp-starter is on the newest release of every direct dependency (jiff 0.2 → 1.x included), lints
clean on a fresh lockfile, holds no yanked crate, and ships as 0.4.0.

## Target
- `mcp-starter/Cargo.toml` — every `[dependencies]` and `[dev-dependencies]` entry.
- The code rustls 0.23.49 deprecates (clippy names it) and the code jiff 1.x breaks.
- `deny.toml` — `[advisories]` gets `yanked = "deny"`.
- `CHANGELOG.md`, `README.md` (the `mcp-starter = "..."` line), version 0.4.0.

## Acceptance criteria
- [ ] AC1 — `cargo upgrade --incompatible --dry-run` lists no change; `Cargo.lock` is freshly
  resolved (`cargo update`), so rustls is 0.23.49 or newer.
- [ ] AC2 — `cargo clippy --all-targets --all-features -- -D warnings` is clean with that lockfile,
  with no `#[allow(deprecated)]` added: deprecated rustls calls are replaced by their successors.
- [ ] AC3 — `cargo deny check` passes, with `yanked = "deny"` set in `deny.toml`'s `[advisories]`.
- [ ] AC4 — `cargo test --all-features` (Docker running, `umask 022`) and `cargo fmt --check` pass.
  No test is deleted or weakened to make an upgrade pass.
- [ ] AC5 — Version 0.4.0 (jiff types are in the public API, so the jiff major bump is breaking).
  CHANGELOG `## 0.4.0` lists the breaking change (services must move to jiff 1.x) and the upgrades;
  the README dependency line says 0.4.0.
- [ ] AC6 — `cargo publish --dry-run --all-features` succeeds with no yanked-crate warning, and the
  package leaves out `.works/` (`exclude` in `Cargo.toml`).

## Must not change
- Behavior: the OAuth flow, the stores, the state-file format (`tests/mfp_state_compat.rs`), the
  Postgres schema (`sql/postgres.sql`), HTTP limits and deadlines.
- The public API, except types that come from an upgraded dependency.

## Out of scope
- Publishing (the orchestrator publishes after merge) and the five services (siblings #2–#6).

## Changes after build
- TLS provider `ring` → `aws-lc-rs` (rustls and tokio-rustls feature `aws_lc_rs`). rustls 0.23.48
  deprecated `crypto::ring::default_provider` with no non-deprecated way to build a ring provider,
  so AC2 (no deprecated rustls calls, no `#[allow(deprecated)]`) can only be met by moving to
  aws-lc-rs, rustls's other built-in provider. Every rustls config this crate builds names the
  provider (`builder_with_provider`); reqwest clients use the process default that
  `http::install_crypto_provider` installs, as before. Certificate verification is unchanged.
  This is a second breaking change for services: one that keeps rustls's `ring` feature on has
  both providers, so rustls's feature default is gone (CHANGELOG `## 0.4.0`). The sibling
  services move to `aws_lc_rs` in their own upgrades.
