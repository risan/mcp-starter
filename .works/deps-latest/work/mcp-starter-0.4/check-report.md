# mcp-starter 0.4.0 — check

Status: fixed
Diff: main...216a54595913317c5bc9108831a95042da36e68c
Contract: brief.md d416229ad5f32ea50fa71f3a8289143d63c0f5f4
Suite: `umask 022; cargo test --all-features --no-fail-fast` → 11 result lines all ok, 241 passed, 0 failed (last: `test result: ok. 0 passed; 0 failed; 2 ignored; 0 measured; 0 filtered out; finished in 0.00s`); `cargo clippy --all-targets --all-features -- -D warnings` → exit 0; `cargo fmt --check` → clean; `cargo deny check` → `advisories ok, bans ok, licenses ok, sources ok`; `cargo upgrade --incompatible --dry-run` → no changes; `cargo publish --dry-run --all-features` → `Packaged 60 files, 625.1KiB (150.7KiB compressed)`, `warning: aborting upload due to dry run`, no yanked warning
Run: nothing runnable (library crate; the TLS paths run in the suite: Postgres over TLS with the test CA on aws-lc-rs)
Verify: 1 round (r1 rerun once), Claude Opus + Codex sol high — "Verdict: no findings"

## Fixed
- 216a545 — CHANGELOG `## 0.4.0`: the rustls provider switch is now marked breaking; it names
  `ClientConfig::builder`'s deprecation too, and says that a service keeping rustls's `ring` feature on
  has both providers, so an early `builder()` call panics, and what to do (move to `aws_lc_rs` and
  `builder_with_provider`, or call `http::install_crypto_provider` first; an already-installed
  provider stays). Found by my review and by the first r1 run (Major).
- Contract: `brief.md` `## Changes after build` records the `ring` → `aws-lc-rs` deviation (needed
  for AC2: rustls has no non-deprecated ring provider).

## Verdict
- AC1–AC6 delivered: newest direct deps (rustls 0.23.49, jiff 1.1.1, rmcp 3.15.0), clippy clean with
  no `#[allow(deprecated)]`, `yanked = "deny"`, tests and fmt pass, 0.4.0 with CHANGELOG and README,
  publish dry run clean with `.works` left out of the package.
- Provider deviation: justified (verified at rustls-0.23.49 src/crypto/ring/mod.rs:32 and the
  0.23.49 deprecation of `ClientConfig::builder`/`ServerConfig::builder`). PgStore, the test Postgres
  connector and the test HTTPS server name aws-lc-rs explicitly. reqwest uses the process default,
  as before (reqwest 0.13.5 `CryptoProvider::get_default()`): `install_crypto_provider` ignores a
  second install, so an earlier installed provider wins, same as 0.3.x. Verification unchanged:
  `SslMode::Require`, caller roots via `with_root_certificates`, reqwest's platform verifier plus
  merged extra roots; no custom verifier.
- jiff 1.x: only the `to_zoned` → `to_zoned_datetime` rename hits this crate; no `Timestamp -
  Timestamp`, no rounding; `mfp_state_compat` (byte-for-byte round trip, nanosecond timestamps)
  passes with fixtures unchanged.
- Optional follow-up (pre-existing gap, not raised by the final round): no test in this crate drives
  `test_support::tls::serve_https` or a TLS rejection with an untrusted root; services exercise
  `serve_https` in their own suites.
- Process note: the first r1 run was flagged `wrote-files` because I committed 216a545 in the worktree
  while it ran, and its answer lacked the parseable finding format; r1 was rerun once on 216a545
  (which includes the fix) with the format stated.
