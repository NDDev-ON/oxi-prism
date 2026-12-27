use std::path::{Path, PathBuf};

use oxi_prism_adapters::fs::{load_inventory, load_prism_config};
use oxi_prism_core::strict_json::parse_strict_json;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn collect_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read directory") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if name_str == ".git" || name_str == "target" {
            continue;
        }
        if path.is_dir() {
            collect_files(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

#[test]
fn repository_enforces_generic_oss_hygiene_and_zero_host_local_paths() {
    let root = repo_root();
    assert!(
        !root.join(".cargo/config.toml").exists(),
        ".cargo/config.toml must not exist in public OSS repository"
    );

    let lock_path = root.join("Cargo.lock");
    if lock_path.is_file() {
        let lock_text = std::fs::read_to_string(&lock_path).expect("read Cargo.lock");
        for banned_pkg in [
            r#"name = "openssl""#,
            r#"name = "openssl-sys""#,
            r#"name = "native-tls""#,
            r#"name = "rsa""#,
        ] {
            assert!(
                !lock_text.contains(banned_pkg),
                "Cargo.lock must not resolve forbidden TLS/crypto package '{banned_pkg}'"
            );
        }
    }

    let mut files = Vec::new();
    collect_files(&root, &mut files);

    let skip_paths = [
        Path::new(".github/workflows/ci.yaml"),
        Path::new(".github/workflows/release.yaml"),
        Path::new("scripts/release-notices.py"),
        Path::new("crates/oxi-prism/tests/boundary_and_hygiene.rs"),
    ];

    let mut violations = Vec::new();
    for file in files {
        let rel = file.strip_prefix(&root).unwrap_or(&file);
        if skip_paths.contains(&rel) {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&file) else {
            continue;
        };
        if let Some(found) = find_host_local_path(&content) {
            violations.push(format!(
                "{}: contains host-local filesystem path '{found}'",
                rel.display()
            ));
        }
    }

    assert!(
        violations.is_empty(),
        "Generic OSS hygiene violations found:\n{}",
        violations.join("\n")
    );
}

fn find_host_local_path(content: &str) -> Option<String> {
    for prefix in ["/home/", "/Users/", "/srv/"] {
        let mut rest = content;
        while let Some(idx) = rest.find(prefix) {
            let after = &rest[idx + prefix.len()..];
            let seg_len = after
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                .count();
            if seg_len > 0 {
                return Some(format!("{prefix}{}", &after[..seg_len]));
            }
            rest = after;
        }
    }
    None
}

#[test]
fn zero_cyrillic_characters_exist_outside_russian_locale_catalog() {
    let root = repo_root();
    let mut files = Vec::new();
    collect_files(&root, &mut files);

    let allowed = Path::new("crates/oxi-prism-core/locales/ru.json");
    let mut violations = Vec::new();

    for file in files {
        let rel = file.strip_prefix(&root).unwrap_or(&file);
        if rel == allowed {
            continue;
        }
        let Ok(content) = std::fs::read_to_string(&file) else {
            continue;
        };
        if content
            .chars()
            .any(|c| ('\u{0400}'..='\u{04FF}').contains(&c))
        {
            violations.push(rel.display().to_string());
        }
    }

    assert!(
        violations.is_empty(),
        "Cyrillic characters found outside crates/oxi-prism-core/locales/ru.json:\n{}",
        violations.join("\n")
    );
}

#[test]
fn rust_sources_contain_zero_allow_expect_or_unsafe_keywords() {
    let root = repo_root();
    let mut files = Vec::new();
    collect_files(&root.join("crates"), &mut files);

    let banned_tokens: &[&str] = &[
        concat!("#[", "allow("),
        concat!("#![", "allow("),
        concat!("#[", "expect("),
        concat!("#![", "expect("),
        concat!("#[ ", "allow("),
        concat!("#[ ", "expect("),
        concat!("un", "safe {"),
        concat!("un", "safe fn"),
        concat!("un", "safe impl"),
        concat!("un", "safe trait"),
    ];

    let mut violations = Vec::new();
    for file in files {
        if file.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let content = std::fs::read_to_string(&file).expect("read rs source");
        let rel = file.strip_prefix(&root).unwrap_or(&file);
        for token in banned_tokens {
            if content.contains(token) {
                violations.push(format!(
                    "{}: contains forbidden token '{}'",
                    rel.display(),
                    token
                ));
            }
        }
    }

    assert!(
        violations.is_empty(),
        "Rust hygiene violations found:\n{}",
        violations.join("\n")
    );
}

#[test]
fn dockerfile_is_multistage_non_root_exec_form_with_zero_shell_wrappers() {
    let dockerfile_path = repo_root().join("deploy/Dockerfile");
    let content = std::fs::read_to_string(&dockerfile_path).expect("read deploy/Dockerfile");

    let from_count = content
        .lines()
        .filter(|l| l.trim_start().starts_with("FROM "))
        .count();
    assert!(
        from_count >= 2,
        "deploy/Dockerfile must be multi-stage (found {from_count} FROM lines)"
    );
    for from_line in content
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("FROM "))
    {
        assert!(
            from_line.contains("@sha256:"),
            "every FROM stage in deploy/Dockerfile must pin an exact @sha256 digest: {from_line}"
        );
    }
    assert!(
        content.contains("gcr.io/distroless/cc-debian13:nonroot@sha256:"),
        "deploy/Dockerfile must use pinned distroless cc-debian13:nonroot runtime stage"
    );
    assert!(
        content.contains("AS builder"),
        "deploy/Dockerfile must include a builder stage"
    );
    assert!(
        !content.contains("cargo_credentials") && !content.contains(".cargo/config.toml"),
        "deploy/Dockerfile must not reference private registry credentials or .cargo/config.toml"
    );

    let has_non_root_user = content.lines().any(|line| {
        let trimmed = line.trim();
        trimmed.starts_with("USER ")
            && !trimmed.ends_with(" root")
            && !trimmed.contains("0:0")
            && trimmed != "USER 0"
    });
    assert!(
        has_non_root_user,
        "deploy/Dockerfile must configure a non-root USER"
    );

    assert!(
        content
            .lines()
            .any(|line| line.trim() == r#"ENTRYPOINT ["/usr/local/bin/oxi-prism", "serve"]"#),
        "deploy/Dockerfile must use exec-form ENTRYPOINT [\"/usr/local/bin/oxi-prism\", \"serve\"]"
    );

    let forbidden_shell = &[
        concat!("/bin/", "sh"),
        concat!("/bin/", "bash"),
        concat!("sh ", "-c"),
        "#!/bin/",
    ];
    for needle in forbidden_shell {
        assert!(
            !content.contains(needle),
            "deploy/Dockerfile must not contain shell wrapper reference '{needle}'"
        );
    }
}

#[test]
fn examples_fixtures_locales_and_workflows_validate_strictly() {
    let root = repo_root();

    let cfg = load_prism_config(&root.join("examples/minimal/prism.toml"))
        .expect("examples/minimal/prism.toml must validate");
    assert_eq!(cfg.schema, 1);

    for inv_rel in [
        "examples/minimal/inventory.v1.json",
        "fixtures/inventory/three-hosts.v1.json",
        "fixtures/inventory/module-disabled.v1.json",
    ] {
        let inv = load_inventory(&root.join(inv_rel))
            .unwrap_or_else(|e| panic!("{inv_rel} must validate: {e}"));
        assert_eq!(inv.schema, 1);
    }

    for json_rel in [
        "crates/oxi-prism-core/locales/en.json",
        "crates/oxi-prism-core/locales/ru.json",
        "fixtures/openobserve/healthz.json",
        "fixtures/openobserve/streams.json",
        "fixtures/openobserve/alerts.json",
        "fixtures/openobserve/dashboards.json",
        "fixtures/openobserve/search-logs.json",
        "fixtures/openobserve/prom-query.json",
        "fixtures/openobserve/report-snapshot.expected.json",
        "fixtures/openobserve/deploy-watch-search.json",
        "fixtures/sentry/issues-page-1.json",
        "fixtures/sentry/issues-page-2.json",
        "fixtures/sentry/issue-events.json",
        "fixtures/sentry/stats.json",
    ] {
        let raw = std::fs::read_to_string(root.join(json_rel))
            .unwrap_or_else(|e| panic!("read {json_rel}: {e}"));
        let _ = parse_strict_json(&raw)
            .unwrap_or_else(|e| panic!("{json_rel} must parse without duplicate keys: {e}"));
    }

    for wf_rel in [
        ".github/workflows/ci.yaml",
        ".github/workflows/release.yaml",
        ".github/workflows/retry-unassigned.yaml",
        ".github/workflows/codeql.yaml",
    ] {
        let yaml = std::fs::read_to_string(root.join(wf_rel))
            .unwrap_or_else(|e| panic!("read {wf_rel}: {e}"));
        assert!(
            !yaml.contains("self-hosted"),
            "{wf_rel} must use GitHub-hosted runners only"
        );
        assert_zero_raw_gha_interpolation_in_run_blocks(wf_rel, &yaml);
    }
}

#[test]
fn hexagonal_core_is_pure_and_workspace_enforces_apache_2_0_and_oxi_telemetry() {
    let root = repo_root();

    assert!(
        !root.join(".cargo/config.toml").exists(),
        ".cargo/config.toml must not exist in public OSS repo"
    );
    assert!(
        root.join("LICENSE").is_file() && root.join("NOTICE").is_file(),
        "Apache-2.0 LICENSE and NOTICE files must exist"
    );

    let root_toml =
        std::fs::read_to_string(root.join("Cargo.toml")).expect("read workspace Cargo.toml");
    assert!(
        root_toml.contains(r#"license = "Apache-2.0""#),
        "workspace Cargo.toml must declare license = \"Apache-2.0\""
    );
    assert!(
        root_toml.contains("oxi-telemetry") && root_toml.contains("default-features = false"),
        "workspace Cargo.toml must consume oxi-telemetry with default-features = false"
    );

    let core_toml = std::fs::read_to_string(root.join("crates/oxi-prism-core/Cargo.toml"))
        .expect("read oxi-prism-core Cargo.toml");
    assert!(
        core_toml.contains("oxi-telemetry = { workspace = true, default-features = false }"),
        "oxi-prism-core must depend on oxi-telemetry with default-features = false"
    );
    for forbidden_dep in ["reqwest", "rustls", "tokio", "webpki-roots"] {
        assert!(
            !core_toml.contains(forbidden_dep),
            "oxi-prism-core must not depend on I/O crate '{forbidden_dep}'"
        );
    }

    let mut core_files = Vec::new();
    collect_files(&root.join("crates/oxi-prism-core/src"), &mut core_files);
    let forbidden_io = [
        "std::fs",
        "std::env",
        "std::process",
        "SystemTime::now",
        "TcpStream",
        "TcpListener",
        "reqwest::",
        "rustls::",
    ];
    for file in core_files {
        if file.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        let src = std::fs::read_to_string(&file).expect("read core source");
        for needle in forbidden_io {
            assert!(
                !src.contains(needle),
                "{}: hexagonal core must not contain I/O token '{needle}'",
                file.display()
            );
        }
    }
}

fn assert_zero_raw_gha_interpolation_in_run_blocks(workflow_path: &str, yaml: &str) {
    let mut in_run_block: Option<usize> = None;
    for (idx, line) in yaml.lines().enumerate() {
        let line_no = idx + 1;
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let trimmed = line.trim();

        if let Some(run_indent) = in_run_block {
            if !trimmed.is_empty() && indent <= run_indent {
                in_run_block = None;
            } else {
                assert!(
                    !line.contains("${{"),
                    "{workflow_path}:{line_no}: forbidden raw GitHub Actions interpolation inside run: block"
                );
                continue;
            }
        }

        if let Some(rest) = trimmed.strip_prefix("run:") {
            let rhs = rest.trim();
            if rhs.starts_with('|') || rhs.starts_with('>') {
                in_run_block = Some(indent);
            } else {
                assert!(
                    !rhs.contains("${{"),
                    "{workflow_path}:{line_no}: forbidden raw GitHub Actions interpolation inside single-line run:"
                );
            }
        }
    }
}
