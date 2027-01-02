# oxi-prism

Reusable, modular, pure-Rust observability control plane, CLI, read-only stdio MCP server, and telemetry bridge unifying **Vector**, **OpenObserve**, **OpenTelemetry**, and **Sentry**.

## Design Principles

- **Standalone by construction:** Zero coupling to any consumer repository, secret store, or host filesystem layout. All integration happens strictly through declarative `prism.toml` (`schema = 1`), opaque `inventory.v1.json`, versioned crates, or container images.
- **Modular zero-overhead execution:** Every capability is toggled declaratively in `prism.toml` (`[modules.*]`). Disabled modules register no probes, construct no network clients, invoke no custom `ProbeProvider`s, and incur zero runtime work.
- **Fail-closed configuration & perimeter safety:** `schema = 1` with `deny_unknown_fields`, duplicate host/probe rejection, inline secret-literal rejection, non-loopback plaintext HTTP rejection unless explicitly scoped, and explicit `shared_infra` vs `project_isolated` (`allowed_hosts` / `denied_hosts`) destination perimeters.
- **Composable secret & PII scrubbing:** Built-in `secrets-default` and `strict` profiles backed by Layer-0 `oxi-telemetry` (`default-features = false`), applied uniformly before telemetry export, alert forwarding, and digest rendering.
- **Agent-first interface:** Deterministic `--json` CLI commands (`doctor`, `probe-plan`, `report`, `dashboard render`, `digest`, `correlate`, `incidents`, `deploy-watch`, `alert-bridge`) and a strict read-only stdio MCP server (`prism_schema`, `prism_doctor`, `prism_probe_plan`, `prism_report`, `prism_dashboard_render`, `prism_correlate`, `prism_incidents`) rejecting duplicate JSON keys at any nesting depth.

## Workspace Crates

| Crate | Responsibility |
| --- | --- |
| `crates/oxi-prism-core` | Pure zero-I/O config schema (`prism.toml`), opaque inventory (`inventory.v1.json`), module dependency graph, `ProbeProvider` + deterministic `probe-plan`, `report` summarizer, pure `dashboard` renderer, localized `telegram` digest renderer (`locales/{en,ru}.json`), generic `alert_bridge` state/fingerprinting, `scrub` engine backed by `oxi-telemetry`, offline `doctor`, and strict JSON parser. |
| `crates/oxi-prism-adapters` | Hardened async `rustls` + AWS-LC I/O adapters (OpenObserve, Sentry, Telegram, probes, alert bridge, journald) and Prism OTLP/Sentry telemetry bridge (zero OpenSSL, zero `native-tls`). |
| `crates/oxi-prism` | Pure-Rust CLI and daemon binary (`doctor`, `probe-plan`, `report`, `digest`, `correlate`, `incidents`, `deploy-watch`, `alert-bridge`, `dashboard render`, `mcp serve --stdio`, `serve`). |

## Quickstart

```sh
just verify

cargo run --locked --bin oxi-prism -- doctor \
  --config examples/minimal/prism.toml \
  --inventory examples/minimal/inventory.v1.json \
  --json

cargo run --locked --bin oxi-prism -- probe-plan \
  --config examples/minimal/prism.toml \
  --inventory fixtures/inventory/three-hosts.v1.json \
  --json

cargo run --locked --bin oxi-prism -- mcp serve \
  --config examples/minimal/prism.toml \
  --inventory examples/minimal/inventory.v1.json \
  --stdio
```

## Scrub Profiles and Perimeters

Configure `[scrub]` and `[project.perimeter]` independently in `prism.toml`:

- `profile = "secrets-default"` redacts tokens, passwords, private keys, DSNs, credentials in URLs, email addresses, and IP addresses.
- `profile = "strict"` adds strict PII scrubbing and allowlist projection; on `shared_infra` it forbids non-loopback telemetry destinations.
- `kind = "project_isolated"` requires explicit `project_id`, `region`, and positive `allowed_hosts`, and supports optional `denied_hosts` (exact or subdomain fail-closed deny).

```toml
[project]
id = "demo-service"
environment = "production"

[project.perimeter]
kind = "project_isolated"
project_id = "demo-service"
region = "eu-central"
allowed_hosts = ["otel.demo.example.invalid"]
denied_hosts = ["shared.example.invalid"]

[scrub]
profile = "strict"
```

## Read Issues from Multiple Sentry Projects

One daemon can poll several projects in the same organization with one read token.
Keep the existing `project` when adding projects to an installation with saved state.

```toml
[modules.sentry]
enabled = true
mode = "readonly"

[modules.sentry.api]
enabled = true
org = "demo-org"
project = "backend"
projects = ["frontend", "worker"]
auth_file_env = "PRISM_SENTRY_READ_TOKEN_FILE"

[modules.alert_bridge.sources.sentry]
enabled = true
unresolved_issues = true
```

Enable the bridge and its OpenObserve sink with `stream = "sentry_issues"` to store changes.
The bridge never forwards `sentry.*` rows back to the Sentry sink, and its hourly event budget stays shared.

With only `projects`, the first slug is primary. An explicit `project` takes precedence and
is polled once even if also listed. Entries within `projects` must be unique.
Incomplete reads preserve unseen issues for that project while other projects continue to sync.

## Localized Morning Digest

The daily Telegram digest supports `locale = "en"` (default) and `locale = "ru"` using embedded locale catalogs under `crates/oxi-prism-core/locales/`:

```toml
[modules.telegram]
mode = "digest_only"
locale = "en"
schedule_utc_hhmm = "04:00"
bot_token_file_env = "PRISM_TG_BOT_TOKEN_FILE"
chat_id_file_env = "PRISM_TG_CHAT_ID_FILE"

[modules.telegram.names]
node-01 = "primary server"
node-root-fs = "system disk on primary server"
```

A consumer can also append up to 12 custom OpenObserve queries to the digest:

```toml
[[modules.openobserve.digest_queries]]
title = "Queue backlog"
sql = "SELECT summary AS line FROM daily_stats WHERE day = '{yesterday}' ORDER BY _timestamp DESC"
```

The column `line` of the newest record is rendered after the title. `{yesterday}` expands to the UTC day before the digest. A query that fails or finds no rows renders a localized fallback (`no data` / `check failed`) without blocking the digest. Use `warning = true` to promote active warnings directly below the status line, or `block = true` to render up to six bullet lines.

## Alert Bridge Fingerprinting and Self-Loop Prevention

`alert-bridge` groups recurring structured JSON alerts (`*_ALERT`, `*_FAILURE`, `*_OUTAGE`, `*_ERROR`) deterministically by extracting stable keys in priority order (`kind`, `site`, `event`, `activity_type`, `org`, `base_url`, sorted `failures`). You can also declare explicit grouping rules and custom daemon unit names in `prism.toml`:

```toml
[modules.alert_bridge.sources.host]
enabled = true
journald = true
self_units = ["custom-prism.service", "custom-prism@*.service"]

[[modules.alert_bridge.fingerprint_rules]]
code = "POLICY_DRIFT_ALERT"
keys = ["kind", "org"]
fallback = "policy_drift"
```

## Deploy Watch Synthetic Smoke Headers

Deploy-watch smoke probes always emit `X-Prism-Synthetic: 1` and `X-Prism-Deployment-Id` with zero hub credentials. Optional non-secret headers can be configured under `[modules.deploy_watch.extra_headers]` (auth, cookie, hop-by-hop, and secret-looking values fail closed).

## Dashboard Rendering

`oxi-prism dashboard render` outputs deterministic OpenObserve dashboard JSON without performing live imports. Override the default `"Oxi Prism Overview - <project> (<env>)"` title with `modules.openobserve.dashboard_title`.

## Private CA Trust for OpenObserve and Probes

To connect `modules.openobserve` or `http`, `external_http`, and `tls_cert` probes to HTTPS endpoints signed by a private CA without weakening TLS verification, reference a PEM certificate bundle path through an environment variable:

```toml
[modules.openobserve]
enabled = true
auth_file_env = "PRISM_OPENOBSERVE_AUTH_FILE"
ca_cert_file_env = "PRISM_OPENOBSERVE_CA_FILE"
[modules.openobserve.endpoint]
url = "https://127.0.0.1:5080"

[[probes]]
id = "internal-https"
kind = "http"
target = "https://127.0.0.1:8443/health"
ca_cert_file_env = "PRISM_PROBE_CA_FILE"
```

When `ca_cert_file_env` is omitted, `oxi-prism` trusts the built-in WebPKI roots (`webpki-roots`). When `ca_cert_file_env` is set on `modules.openobserve` or `probes[]`, `oxi-prism` trusts **only** the loaded private CA bundle and fails closed if the variable is missing, non-UTF-8, points to a symlink or world-writable file, or contains invalid or non-certificate PEM blocks.

## Container

`deploy/Dockerfile` builds a multi-stage non-root distroless image with exec-form `ENTRYPOINT ["/usr/local/bin/oxi-prism", "serve"]` and zero shell wrapper scripts:

```sh
docker build -f deploy/Dockerfile -t oxi-prism:local .
```

## License

Licensed under the **Apache License 2.0**. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
