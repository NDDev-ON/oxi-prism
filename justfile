set shell := ["bash", "-euo", "pipefail", "-c"]

[private]
default:
    @just --list

# Format all Rust sources
fix:
    cargo fmt --all

# Offline formatting, forbidden pattern, OpenSSL, localization, and workflow hygiene checks
check-hygiene:
    cargo fmt --all -- --check
    @if grep -rnE '#!?\[\s*(allow|expect)\(' crates/; then echo "FAIL: allow/expect attributes are forbidden" >&2; exit 1; fi
    @if grep -rnE '\bunsafe\b' crates/; then echo "FAIL: forbidden unsafe keyword found" >&2; exit 1; fi
    @if [ -f Cargo.lock ] && grep -qE '^name = "(openssl|openssl-sys|native-tls)"' Cargo.lock; then echo "FAIL: forbidden OpenSSL or native-tls dependency found in Cargo.lock" >&2; exit 1; fi
    @python3 -c 'import os, re, sys; cyr = re.compile(r"[\u0400-\u04FF]"); bad = [os.path.relpath(os.path.join(b, f), ".") for b, ds, fs in os.walk(".") for f in fs if not ds.__setitem__(slice(None), [d for d in ds if d not in (".git", "target")]) and os.path.relpath(os.path.join(b, f), ".") != "crates/oxi-prism-core/locales/ru.json" and cyr.search(open(os.path.join(b, f), encoding="utf-8", errors="ignore").read())]; bad and (print("FAIL: Cyrillic outside locales/ru.json:", bad, file=sys.stderr), sys.exit(1))'
    @if command -v actionlint >/dev/null 2>&1; then actionlint -color=false; fi
    @echo "CHECK_HYGIENE_OK"

# Full Rust static checks
check: check-hygiene
    cargo clippy --workspace --all-targets --locked -- -D warnings
    cargo clippy --workspace --lib --bins --locked -- -D warnings -D clippy::unwrap_used -D clippy::expect_used -D clippy::panic -D clippy::todo -D clippy::unimplemented
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked
    @if command -v cargo-deny >/dev/null 2>&1; then cargo deny check licenses sources bans; fi

# Run all workspace tests
test:
    cargo test --workspace --locked

# Run a single Rust crate test target
[positional-arguments]
test-one package test_name *args:
    cargo test -p {{ package }} --test {{ test_name }} --locked -- "$@"

# Build release CLI/daemon binary
build:
    cargo build --release --locked --bin oxi-prism

# Full verification suite
verify: check test build
