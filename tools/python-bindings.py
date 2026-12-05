#!/usr/bin/env python3
"""Build both Python distributions and test each installation outside the checkout."""

import argparse
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

from release.pypi import version_from_tag

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "python"


def crate_version(manifest):
    output = subprocess.check_output(
        [
            "cargo",
            "metadata",
            "--locked",
            "--format-version",
            "1",
            "--no-deps",
            "--manifest-path",
            str(manifest),
        ]
    )
    return next(
        p["version"]
        for p in json.loads(output)["packages"]
        if Path(p["manifest_path"]).resolve() == manifest
    )


def check_members(names):
    private = {
        ".git",
        ".specify",
        ".agents",
        "specs",
        "concepts",
        "target",
        "dist",
        "__pycache__",
    }
    for name in names:
        path = Path(name)
        if (
            private.intersection(path.parts)
            or path.name.startswith((".env", "FEEDBACK_"))
            or path.name.endswith((".whl", ".tar.gz", ".pyc"))
        ):
            raise SystemExit(
                f"Unexpected private or generated file in Python distribution: {name}"
            )


def check_sdist(source):
    with tarfile.open(source) as archive:
        names = archive.getnames()
        check_members(names)
        if any(name.endswith((".so", ".pyd", ".dylib")) for name in names):
            raise SystemExit("Source distribution contains a compiled extension")
        # Both lockfiles must reach consumers byte-for-byte, including the binding
        # lock used by a standalone source installation.
        for name in (
            "Cargo.lock",
            "python/Cargo.lock",
            "src/lib.rs",
            "python/rust/lib.rs",
        ):
            (member,) = (m for m in archive if m.name.partition("/")[2] == name)
            if archive.extractfile(member).read() != (ROOT / name).read_bytes():
                raise SystemExit(
                    f"Source distribution differs from the checkout: {name}"
                )


def qualify(work, interpreter, out_dir, prebuilt_wheel=None):
    version = crate_version(ROOT / "Cargo.toml")
    if crate_version(PACKAGE / "Cargo.toml") != version:
        raise SystemExit("The binding and the runtime declare different versions")
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env.pop("VIRTUAL_ENV", None)
    env["CARGO_TARGET_DIR"] = str(
        Path(env.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
    )

    def run(*args):
        subprocess.run(args, cwd=work, env=env, check=True)

    shutil.copytree(PACKAGE / "tests", work / "tests")
    shutil.copy(PACKAGE / "README.md", work / "expected-readme.md")
    for manifest in ("served-starter.yaml", "summariser.yaml"):
        shutil.copy(ROOT / "examples" / manifest, work / manifest)
    env["EXPECTED_AGENTPLANE_VERSION"] = version_from_tag(f"v{version}")
    dist = work / "dist"
    # Each build uses the declared PEP 517 backend in an isolated environment.
    kinds = ("wheel", "sdist")
    if prebuilt_wheel is not None:
        dist.mkdir()
        shutil.copy2(prebuilt_wheel, dist)
        kinds = ("sdist",)
    for kind in kinds:
        run(
            "uv",
            "build",
            "--no-sources",
            "--python",
            interpreter,
            "--" + kind,
            "--out-dir",
            dist,
            PACKAGE,
        )

    (wheel,) = dist.glob("*.whl")
    (source,) = dist.glob("*.tar.gz")
    if "-cp310-abi3-" not in wheel.name or wheel.name.endswith("-any.whl"):
        raise SystemExit(
            f"Expected a CPython 3.10+ platform ABI wheel, got {wheel.name}"
        )
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        check_members(names)
        extensions = [
            n
            for n in names
            if n.startswith("pyagentplane/") and n.endswith((".so", ".pyd", ".dylib"))
        ]
        if len(extensions) != 1 or not extensions[0].startswith(
            "pyagentplane/_native."
        ):
            raise SystemExit(
                f"Expected exactly one packaged native module, found {extensions}"
            )
        for license_name in ("LICENSE-APACHE", "LICENSE-MIT"):
            (member,) = (
                n for n in names if n.endswith(".dist-info/licenses/" + license_name)
            )
            if archive.read(member) != (ROOT / license_name).read_bytes():
                raise SystemExit(f"Incorrect license contents: {member}")
    check_sdist(source)
    for label, artifact in [("wheel", wheel), ("source", source)]:
        venv = work / label
        run("uv", "venv", "--python", interpreter, venv)
        python = venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        # A fresh build of the tarball catches a missing path dependency or lockfile.
        run("uv", "pip", "install", "--no-cache", "--python", python, artifact)
        run(python, "-I", "-m", "unittest", "discover", "-v", "-s", "tests")
        if label == "wheel":
            run("uv", "pip", "install", "--python", python, "mypy==2.4.1")
            run(python, "-I", "-m", "mypy", "--strict", "tests/typed_consumer.py")

    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out_dir) as staging:
        for artifact in (wheel, source):
            staged = Path(staging) / artifact.name
            shutil.copy2(artifact, staged)
            destination = out_dir / artifact.name
            staged.replace(destination)
            print(f"Qualified {destination}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--python", default="3.10", help="CPython interpreter or version"
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=ROOT / "target/python-bindings-dist",
        help="Directory for the qualified wheel and sdist",
    )
    parser.add_argument(
        "--wheel",
        type=Path,
        help="Qualify an existing wheel alongside a fresh source distribution",
    )
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="agentplane-python-") as directory:
        qualify(
            Path(directory).resolve(), args.python, args.out_dir.resolve(), args.wheel
        )
