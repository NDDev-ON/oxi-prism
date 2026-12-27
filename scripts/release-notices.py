"""Third-party notices generator for oxi-prism release archives. Run from the workspace root."""

import argparse
import json
import re
import subprocess
import tomllib
from collections import defaultdict
from pathlib import Path

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
TELEMETRY_REPO = "https://github.com/NDDev-Technocracy-OpenNetwork/oxi-telemetry"
BINARY = "oxi-prism"
LOCAL = re.compile(rb"file://|/(home|Users|root|tmp|var/tmp|dev/shm)/|[.]cargo/")


def dependencies(target: str):
    cmd = ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform", target]
    data = json.loads(subprocess.check_output(cmd))
    packages = {p["id"]: p for p in data["packages"]}
    nodes = {n["id"]: n["deps"] for n in data["resolve"]["nodes"]}
    members = set(data["workspace_members"])
    (binary_pkg,) = [i for i in members if packages[i]["name"] == BINARY]
    pending, seen = [binary_pkg], set()
    while pending:
        ident = pending.pop()
        if ident in seen:
            continue
        seen.add(ident)
        pkg = packages[ident]
        if any("proc-macro" in t["kind"] for t in pkg["targets"]):
            continue
        if ident not in members:
            yield pkg
        for dep in nodes[ident]:
            if any(k["kind"] is None for k in dep["dep_kinds"]):
                pending.append(dep["pkg"])


def read_notice(path: Path) -> bytes:
    if path.resolve() != path:
        raise SystemExit(f"Invalid license path: {path}")
    text = path.read_bytes()
    if not text.strip() or LOCAL.search(text):
        raise SystemExit(f"Empty notice or local path in notice: {path.name}")
    return text


def documents(root: Path, pkg: dict, apache: Path, mit: Path):
    licenses = set()
    seen_notices = set()
    if pkg.get("license_file"):
        licenses.add((root / pkg["license_file"]).resolve())
    for f in sorted(root.rglob("*")):
        if not f.is_file():
            continue
        upper = f.name.upper()
        if (
            upper.startswith(("LICENSE", "LICENCE", "UNLICENSE", "COPYING"))
            or f.parent.name.upper() == "LICENSES"
        ):
            licenses.add(f.resolve())
        elif upper.startswith(("COPYRIGHT", "NOTICE", "AUTHORS")):
            resolved = f.resolve()
            if resolved not in seen_notices:
                seen_notices.add(resolved)
                yield str(f.relative_to(root)), read_notice(resolved)
    source = pkg.get("source") or ""
    if source.startswith("git+"):
        for candidate in (root / "NOTICE", root.parent / "NOTICE", root.parents[1] / "NOTICE"):
            if candidate.is_file():
                resolved = candidate.resolve()
                if resolved not in seen_notices:
                    seen_notices.add(resolved)
                    yield "Repository NOTICE", read_notice(resolved)
                break
    if licenses:
        for f in sorted(licenses):
            if f.is_file():
                yield str(f.relative_to(root)), read_notice(f)
        return

    decl = (pkg.get("license") or "").strip()
    if "Apache-2.0" in decl:
        yield "Standard Apache-2.0 text", read_notice(apache)
    elif "MIT" in decl:
        yield "Standard MIT text", read_notice(mit)
    else:
        raise SystemExit(f"Missing license text for {pkg['name']} ({decl})")


def main():
    parser = argparse.ArgumentParser(description="Generate THIRD-PARTY.txt for oxi-prism")
    parser.add_argument("--target", default="x86_64-unknown-linux-gnu")
    args = parser.parse_args()

    lock = tomllib.loads(Path("Cargo.lock").read_text(encoding="utf-8"))
    checksums = {
        (p["name"], p["version"]): p["checksum"]
        for p in lock["package"]
        if p.get("source") == REGISTRY and "checksum" in p
    }
    packages = sorted(dependencies(args.target), key=lambda p: (p["name"], p["version"]))
    apache = Path("LICENSE").resolve()
    (serde,) = [p for p in packages if p["name"] == "serde"]
    mit = Path(serde["manifest_path"]).with_name("LICENSE-MIT").resolve()
    texts = defaultdict(list)

    print(f"{BINARY} ({args.target}), normal Cargo dependencies")
    print("Package, version, declared license, source URL, SHA-256 or Git revision\n")
    for pkg in packages:
        name, version, source = pkg["name"], pkg["version"], pkg.get("source") or ""
        label = f"{name} {version}"
        if source == REGISTRY:
            url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
            ref = checksums[name, version]
        elif source.startswith(f"git+{TELEMETRY_REPO}"):
            ref = source.partition("#")[2]
            if not re.fullmatch(r"[0-9a-f]{40}", ref):
                raise SystemExit(f"Missing Git revision for {label}")
            url = f"{TELEMETRY_REPO}/tree/{ref}"
        else:
            raise SystemExit(f"Unsupported dependency source for {label}: {source}")
        print(label, pkg.get("license") or "See license file", url, ref)
        root = Path(pkg["manifest_path"]).parent.resolve()
        for title, text in documents(root, pkg, apache, mit):
            texts[text].append(f"{label} / {title}")

    for text, titles in texts.items():
        print("\n" + "=" * 72)
        print(*titles, sep="\n")
        print("\n" + text.decode("utf-8", errors="replace"))


if __name__ == "__main__":
    main()
