# Contributing to `oxi-prism`

Thank you for contributing to `oxi-prism`. All contributions are accepted under the **Apache License 2.0** (see [LICENSE](LICENSE) and [NOTICE](NOTICE)).

## Prerequisites

- Stable Rust toolchain pinned in [rust-toolchain.toml](rust-toolchain.toml) (`rustfmt`, `clippy`).
- `just`, `cargo-deny`, `gitleaks`, and `actionlint` for full local CI parity.

## Engineering Rules

1. **Pure Rust 2024 & TLS:** Zero `unsafe`, zero `#[allow(...)]` or `#[expect(...)]`, zero `unwrap()`/`expect()`/`panic!()` in libraries or binaries, and zero OpenSSL/`native-tls` (`rustls` + `aws-lc-rs` only).
2. **Hexagonal purity:** `oxi-prism-core` must perform zero filesystem, network, process, environment, or wall-clock I/O.
3. **Fail-closed security:** Reject unknown config fields, duplicate JSON keys, inline secret literals, and unscoped non-loopback `http://` endpoints.
4. **English & localization hygiene:** Keep all code, comments, docs, tests, issues, and PRs in English; localized digest copy belongs strictly in `crates/oxi-prism-core/locales/{en,ru}.json`.
5. **License & attribution hygiene:** Preserve `LICENSE` and `NOTICE`; verify `cargo deny check licenses sources bans` stays green.
6. **Signed commits & PRs:** Sign commits (`git commit -S`), use Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `ci:`, `chore:`), and keep `just verify` green.
