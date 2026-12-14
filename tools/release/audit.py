"""Run the root audit with the maintainer-approved 0.64.0 exception."""

import hashlib
import os
import sys
import tomllib
from pathlib import Path

REVIEWED_LOCK = "404dbedbea01f956aa9b70908d38c6c89fbb2a85f3abbda654b845a98b2c5153"


def audit_args(version, lock_sha256):
    args = ["cargo", "audit", "--deny", "warnings"]
    if version == "0.64.0" and lock_sha256 == REVIEWED_LOCK:
        args.extend(["--ignore", "RUSTSEC-2026-0543"])
    return args


if __name__ == "__main__":
    version = tomllib.loads(Path("Cargo.toml").read_text())["package"]["version"]
    digest = hashlib.sha256(Path("Cargo.lock").read_bytes()).hexdigest()
    args = audit_args(version, digest)
    if "--ignore" in args:
        print(f"Accepted {args[-1]} for agentplane {version}, Cargo.lock {digest}", file=sys.stderr)
    os.execvp("cargo", args)
