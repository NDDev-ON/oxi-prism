# Changelog

All notable changes to `oxi-prism` are documented in this file.

## 0.1.0

### Added

- Standalone Apache-2.0 workspace (`oxi-prism-core`, `oxi-prism-adapters`, `oxi-prism`) backed by Layer-0 `oxi-telemetry` with `rustls` + AWS-LC and zero OpenSSL/`native-tls`.
- Declarative `prism.toml` (`schema = 1`) and opaque `inventory.v1.json` validation with fail-closed endpoint security, `shared_infra` / `project_isolated` (`allowed_hosts` + `denied_hosts`) perimeters, and `secrets-default` / `strict` scrubbing.
- Deterministic `doctor`, `probe-plan`, `report`, `dashboard render` (with configurable `dashboard_title`), `correlate`, `incidents`, `deploy-watch` (with `X-Prism-Synthetic: 1` and validated `extra_headers`), `alert-bridge` (with generic structured JSON fingerprinting, declarative `fingerprint_rules`, and `self_units`), localized Telegram `digest` (`locales/{en,ru}.json`), read-only stdio MCP server, and native `serve` daemon.
- Multi-stage non-root distroless `deploy/Dockerfile` and GitHub-hosted CI, CodeQL, and signed Release workflows with SLSA provenance attestation.
