"""Run the root audit with the maintainer-approved 0.69.0 exception."""

import hashlib
import os
import sys
import subprocess
import tempfile
import tomllib
from pathlib import Path

REVIEWED_LOCK = "c89eb30834d0f003c2101e2784b32f6ca8973723455985dc56f6a695912a35f1"


def audit_args(version, lock_sha256):
    args = ["cargo", "audit", "--deny", "warnings"]
    if version == "0.69.0" and lock_sha256 == REVIEWED_LOCK:
        args.extend(["--ignore", "RUSTSEC-2026-0543"])
    return args


if __name__ == "__main__":
    version = tomllib.loads(Path("Cargo.toml").read_text())["package"]["version"]
    digest = hashlib.sha256(Path("Cargo.lock").read_bytes()).hexdigest()
    args = audit_args(version, digest)
    if "--ignore" in args:
        print(f"Accepted {args[-1]} for agentplane {version}, Cargo.lock {digest}", file=sys.stderr)
    if sys.argv[1:] == ["--deny"]:
        config = Path("deny.toml").read_text()
        if "--ignore" in args:
            config += f'\nignore = ["{args[-1]}"]\n'
        with tempfile.TemporaryDirectory() as tmp:
            policy = Path(tmp) / "deny.toml"
            policy.write_text(config)
            sys.exit(subprocess.call(["cargo", "deny", "--config", str(policy), "check", "advisories", "sources"]))
    os.execvp("cargo", args)
