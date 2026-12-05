#!/usr/bin/env python3
"""Confirm each locked registry version and checksum against the live crates.io index."""
import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.request import Request, urlopen


def check_package(item):
    name, versions = item
    if not re.fullmatch(r"[a-z0-9_-]+", name):
        raise ValueError("invalid registry package name")
    prefix = {1: "1", 2: "2", 3: f"3/{name[0]}"}.get(len(name), f"{name[:2]}/{name[2:4]}")
    request = Request(f"https://index.crates.io/{prefix}/{name}", headers={"Cache-Control": "no-cache"})
    with urlopen(request, timeout=30) as response:
        entries = {row["vers"]: row for line in response if (row := json.loads(line))}
    for version, checksum in versions:
        row = entries.get(version)
        if not row or row.get("name", "").lower() != name or row.get("cksum") != checksum:
            raise ValueError(f"{name} {version}: locked checksum or index entry unavailable")
        if row.get("yanked") is not False:
            raise ValueError(f"{name} {version}: yanked or unknown yank status")


def main():
    import tomllib  # Tag runners use Python 3.11 or later.

    packages = {}
    for package in tomllib.loads(Path("Cargo.lock").read_text())["package"]:
        if "source" not in package:
            continue
        if package["source"] != "registry+https://github.com/rust-lang/crates.io-index":
            raise ValueError(f"{package['name']}: unknown dependency source")
        packages.setdefault(package["name"].lower(), []).append((package["version"], package["checksum"]))
    if not packages:
        raise ValueError("empty registry dependency set")
    with ThreadPoolExecutor(max_workers=8) as pool:
        for _ in pool.map(check_package, packages.items()):
            pass
    print(f"Confirmed {sum(map(len, packages.values()))} locked registry versions")


if __name__ == "__main__":
    try:
        main()
    except (OSError, KeyError, ValueError) as error:
        sys.exit(f"Registry check failed: {error}")
