# Changelog

## 0.4.0

- Breaking: jiff 0.2 → 1.1. `Timestamp`, `SignedDuration` and `civil::Date` in this crate's
  API are jiff 1.x types, so a service must move to jiff 1.x too. jiff 1.0 renamed `Zoned` to
  `ZonedDateTime` and `Timestamp::to_zoned` to `Timestamp::to_zoned_datetime`, and
  `Timestamp - Timestamp` now gives a `SignedDuration`.
- Breaking: TLS uses the `aws-lc-rs` provider instead of `ring`: rustls 0.23.48 deprecated
  `rustls::crypto::ring::default_provider` (no post-quantum key exchange), and 0.23.49 deprecated
  `ClientConfig::builder` and `ServerConfig::builder` in favour of `builder_with_provider`.
  `http::install_crypto_provider`, the Postgres store and the test TLS server now use
  `rustls::crypto::aws_lc_rs::default_provider()`, which offers X25519MLKEM768 first; this crate
  turns on rustls's `aws_lc_rs` feature instead of `ring`. aws-lc-rs builds C code, so a build
  needs a C compiler (Alpine: `build-base`). A service that turns on rustls's `ring` feature
  itself now has both providers on, so rustls can no longer pick a default from its features:
  a `ClientConfig::builder()` or `ServerConfig::builder()` call made before a provider is
  installed panics. Such a service should move to the `aws_lc_rs` feature and
  `builder_with_provider`, or call `http::install_crypto_provider` first. If it installs `ring`
  as the default itself, `install_crypto_provider` keeps that one, and reqwest clients use it.
- Newest dependencies: rmcp 3.15, rustls 0.23.49, hyper 1.13.1, hyper-util 0.1.22, tokio
  1.54.2, tokio-postgres 0.7.19, getrandom 0.4.4, rpassword 7.5.5, serde 1.0.230, serde_json
  1.0.157, sha2 0.11.3, tracing 0.1.45.
- `deny.toml` refuses yanked crates (`yanked = "deny"`), and the published package leaves out
  the `.works/` planning folder.

## 0.3.2

- `oauth::postgres::PgStore`: a registration also deletes clients not used for the refresh
  token lifetime plus a day (61 days), with their consents and grants. No such client holds a
  live refresh token, since every exchange and refresh marks its client used. A client used
  once used to be kept for good.
- When the table is still at 1000 clients after that, the registration deletes the oldest
  never-used client and is accepted. It is refused only when all 1000 were used within the 61
  days. Before, a full table refused every new client, so anyone who registered 1000 clients
  and used each once locked new connectors out.

## 0.3.1

- `mcp_starter::sentry`: `Reporter` writes an error line to stderr and, when built with a
  `SentryDsn`, sends it to Sentry as an error event in a task of its own, so the caller never
  waits. It posts to Sentry's envelope endpoint directly, so the `sentry` crate and its second
  HTTP stack stay out. `Debug` of a `Reporter` or `SentryDsn` never prints the key. At most four
  reports are on the wire at once (the rest are dropped; stderr still gets every line), a 429
  pauses reports for its `Retry-After` seconds (60 when absent), and a DSN with a path prefix
  (`https://key@host/sentry/7`) posts under that prefix.
- `oauth::postgres::PgStore::with_reporter` reports the store's database failures and timeouts
  (fingerprint `database-error`) to a `Reporter`. The default is stderr only, as before.
- The consent pages fold the callback and client id into a closed "Technical details" section,
  so people see the application, its host and their own name first. The upstream consent page
  shows the warning before that section.

## 0.3.0

- `tools::success_result` (and so `run_tool`) also puts the summary line into the structured
  output, under `_summary` (`tools::SUMMARY_KEY`). Claude Code shows the model only the
  structured output, so the summary used to reach it only through clients that show the text.
  The key is added only to an object output that has no `_summary` of its own, and only when
  the summary is not empty. The text content is unchanged.
- Breaking: a structured output now carries a key the tool did not return. A tool that declares an
  output schema must allow an optional `_summary` string, and a client that reads the structured
  output into a closed type must ignore it.

## 0.2.0

The authorization server now serves many people as well as one owner. A single-owner service
changes a few lines; its state file does not change.

New:

- `oauth::GrantStore`, where clients and grants live. The state file (`Store<S>`) implements it;
  `oauth::postgres::PgStore` (feature `postgres`, schema in `oauth::postgres::SCHEMA`) is the
  other implementation.
- `oauth::SignIn::Upstream` for a service that signs people in itself: `OAuth::take_pending`,
  `OAuth::deny`, `OAuth::complete`, a consent page remembered per person and client, a
  `__Host-` cookie that binds a sign-in to its browser.
- `Subject` on every code, token and refresh family. `OAuth::revoke_subject` and
  `OAuth::forget_subject` end a person's grants.
- `tools::request_token` reads the verified `TokenInfo` inside a tool.
- Claude's `https://claude.com/api/mcp/auth_callback` joins the redirect allowlist.

Changed (single-owner services, a few lines):

- `OAuth::new(.., checker, ..)` takes a `SignIn`: pass `SignIn::Password(checker)`.
- `OAuth<S>` is `OAuth<Store<S>>` wherever you name the type (`Serving::oauth` is already so).
  `server::build_router` and `build_router_with` take any `OAuth<St: GrantStore>`.
- `TokenInfo` has a `subject`. In owner mode it is `Subject::owner()`.
- `store::Token` has optional `subject` and `subject_name`, and `store::Client` has an optional
  `consented_subjects`. All three are left out of `state.json` when empty, so a state file
  written before 0.2.0 loads and saves unchanged.
- A struct literal of `Token` or `Client` (in a test, say) needs the new fields.
- `Section` keys, the CLI commands and the HTTP routes are unchanged.
