# SPDX-License-Identifier: MIT
"""Build a reproducible bundle from Git objects, never the working directory."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import zipfile


def git(*args):
    return subprocess.check_output(["git", *args])


def snapshot(ref):
    tree = (git("write-tree") if ref == ":index" else
            git("rev-parse", "--verify", "--end-of-options", ref + "^{tree}"))
    result = {}
    for entry in git("ls-tree", "-rz", tree.strip().decode()).split(b"\0"):
        if not entry:
            continue
        meta, name = entry.decode().split("\t", 1)
        if name not in {"VERSION", "AGENTS.md", "LICENSE", "CHANGELOG.md", "README.md",
                        "PSScriptAnalyzerSettings.psd1"} and not name.startswith(
                            ("scripts/", "modules/", "tools/")):
            continue
        mode, _, oid = meta.split()
        if mode not in {"100644", "100755"} or "\\" in name or ".." in name.split("/"):
            raise ValueError(f"Unsafe bundle entry: {name}")
        result[name] = git("cat-file", "blob", oid)
    return result


def semver(value):
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2}", value):
        raise ValueError("Expected stable MAJOR.MINOR.PATCH")
    return tuple(map(int, value.split(".")))


def inventory(files):
    versions = {"PowerShell-Library": files["VERSION"].decode().strip()}
    for root in ("scripts", "modules"):
        names = {p.split("/")[1] for p in files if p.startswith(root + "/")}
        if not names:
            raise ValueError(f"Missing {root}")
        for name in sorted(names):
            script = root == "scripts"
            main = f"Invoke-{name}.ps1" if script else name + ".psd1"
            prefix = f"{root}/{name}/"
            key = r"\$script:Version" if script else "ModuleVersion"
            pattern = rf"""(?mi)^\s*{key}\s*=\s*['"]([^'"]+)['"]"""
            version, = re.findall(pattern, files[prefix + main].decode())
            if name in versions or prefix + "README.md" not in files:
                raise ValueError(f"Duplicate or undocumented component: {name}")
            versions[name] = version
    notes = files["CHANGELOG.md"].decode()
    for name, version in versions.items():
        semver(version)
        section = notes.split(f"## {name}\n", 1)[-1].split("\n## ", 1)[0]
        if f"## {name}\n" not in notes or not section.strip().startswith(f"### {version} - "):
            raise ValueError(f"Missing latest changelog entry for {name} {version}")
    return versions


def validate(old, new, versions):
    changed = {p for p in old.keys() | new.keys() if old.get(p) != new.get(p)}
    if not changed or "VERSION" not in old:
        return
    previous = inventory(old)
    required = {"PowerShell-Library"}
    for path in changed:
        if path.startswith(("scripts/", "modules/")) and "/tests/" not in path and path.endswith(
                (".ps1", ".psm1", ".psd1")):
            required.add(path.split("/")[1])
    for name in required & previous.keys() & versions.keys():
        major, minor, patch = semver(previous[name])
        current = semver(versions[name])
        if current not in {(major+1, 0, 0), (major, minor+1, 0), (major, minor, patch+1)}:
            raise ValueError(f"Increment {name} from {previous[name]} and update CHANGELOG.md")
    before = semver(previous["PowerShell-Library"])
    after = semver(versions["PowerShell-Library"])
    if previous.keys() - versions.keys() and after[0] == before[0]:
        raise ValueError("Removing components requires a major release")
    if versions.keys() - previous.keys() and after[:2] == before[:2]:
        raise ValueError("New components require a minor or major release")


def build(files, versions):
    digest = lambda data: hashlib.sha256(data).hexdigest()
    package = "PowerShell-Library-" + versions["PowerShell-Library"]
    manifest = {"versions": versions, "sha256": {p: digest(b) for p, b in files.items()}}
    payload = dict(files, **{"MANIFEST.json": (json.dumps(manifest, indent=2, sort_keys=True)+"\n").encode()})
    output = Path("dist")
    output.mkdir(exist_ok=True)
    target = output / (package + ".zip")
    with zipfile.ZipFile(target, "w") as archive:
        for path, content in sorted(payload.items()):
            item = zipfile.ZipInfo(package + "/" + path)
            item.create_system = 3
            item.external_attr = 0o100644 << 16
            archive.writestr(item, content, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    with zipfile.ZipFile(target) as archive:
        for path, content in payload.items():
            if archive.read(package + "/" + path) != content:
                raise ValueError(f"Verification failed: {path}")
    checksum = digest(target.read_bytes()) + "  " + target.name + "\n"
    target.with_suffix(".zip.sha256").write_bytes(checksum.encode())
    print(checksum, end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--ref", default="HEAD")
    parser.add_argument("--base")
    args = parser.parse_args()
    files = snapshot(args.ref)
    versions = inventory(files)
    if args.base:
        validate(snapshot(args.base), files, versions)
    build(files, versions)
