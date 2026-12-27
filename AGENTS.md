# Oxi Prism (`NDDev-Technocracy-OpenNetwork/oxi-prism`)

Standalone, modular, pure-Rust observability control plane, telemetry bridge, read-only stdio MCP server, and agent-first diagnostics CLI unifying Vector, OpenObserve, OpenTelemetry, and Sentry.

## Workspace Layout

- `crates/oxi-prism-core` — Pure zero-I/O `prism.toml` parser, opaque `inventory.v1.json` parser, module dependency graph, deterministic zero-cost `probe-plan` generator (`ProbeProvider`), `report` summarizer, pure `dashboard` renderer, localized `telegram` digest renderer (`locales/{en,ru}.json`), generic `alert_bridge` state/fingerprinting, `scrub` engine backed by Layer-0 `oxi-telemetry`, offline `doctor`, and strict JSON parser.
- `crates/oxi-prism-adapters` — Hardened async `rustls` + AWS-LC HTTP/TLS adapters (OpenObserve, Sentry, Telegram, probes, alert bridge, journald) and Prism runtime telemetry bridge over `oxi-telemetry` (zero OpenSSL, zero `native-tls`).
- `crates/oxi-prism` — Pure-Rust CLI and daemon binary (`doctor`, `probe-plan`, `report`, `digest`, `correlate`, `incidents`, `deploy-watch`, `alert-bridge`, `dashboard render`, `mcp serve --stdio`, `serve`).
- `examples/minimal/`, `fixtures/inventory/`, `fixtures/openobserve/`, `fixtures/sentry/` — Neutral synthetic examples and test fixtures.
- `deploy/Dockerfile` — Multi-stage non-root distroless container image using exec-form `ENTRYPOINT ["/usr/local/bin/oxi-prism", "serve"]` with zero shell wrappers.

## Commands

- `just fix` — Format Rust sources (`cargo fmt --all`)
- `just check-hygiene` — Offline formatting, forbidden pattern (`unsafe`, `allow`/`expect`, OpenSSL/`native-tls`, non-locale Cyrillic), and workflow checks
- `just check` — Hygiene, Clippy (`--all-targets` and strict `--lib --bins`), `rustdoc` (`-D warnings`), and `cargo-deny`
- `just test` — Workspace unit and integration tests (`cargo test --workspace --locked`)
- `just build` — Release build of `oxi-prism`
- `just verify` — Full local CI suite

## Engineering Rules

Work in a topic branch from `main`. Open signed pull requests against `main`.

1. **Rust 2024 & TLS:** Edition 2024, resolver 3, pinned toolchain in `rust-toolchain.toml`, zero `unsafe`, zero `#[allow(...)]` or `#[expect(...)]`, zero `unwrap()`/`expect()`/`panic!()` in libraries or binaries, and zero `openssl`/`openssl-sys`/`native-tls`.
2. **Hexagonal purity:** `oxi-prism-core` contains zero filesystem, network, process, environment, or clock I/O.
3. **Fail-closed security:** Reject unknown config fields, duplicate JSON keys, duplicate host/probe IDs, secret-looking literals, and unscoped non-loopback `http://` endpoints.
4. **Zero plaintext secrets & zero private artifacts:** Credentials and DSNs come strictly from environment variable references or external runtime files; never commit private hostnames, internal IPs, private registries, or consumer-specific identifiers.
5. **Apache-2.0 & localization hygiene:** Keep all code, comments, docs, and tests in English; localized digest strings belong exclusively in `crates/oxi-prism-core/locales/{en,ru}.json`.
6. **Signed Conventional Commits:** Sign all commits (`git commit -S`) and follow Conventional Commits.
