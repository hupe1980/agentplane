"""Compare the five qualified artifacts with PyPI's version-specific JSON API."""

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import time
from dataclasses import dataclass
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

PROJECT = "pyagentplane"
TARGETS = {
    "pypi-wheel-linux-x86_64": ("linux", "x86_64"),
    "pypi-wheel-linux-aarch64": ("linux", "aarch64"),
    "pypi-wheel-macos-x86_64": ("macos", "x86_64"),
    "pypi-wheel-macos-arm64": ("macos", "arm64"),
    "pypi-sdist": None,
}
NUMBER = r"(?:0|[1-9][0-9]*)"
PRERELEASE = {"alpha": "a", "a": "a", "beta": "b", "b": "b", "rc": "rc",
              "pre": "rc", "preview": "rc", "c": "rc"}
MAX_RESPONSE = 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


urlopen = build_opener(NoRedirect()).open


class ReleaseError(ValueError):
    """The local or remote evidence cannot establish a safe publication set."""


@dataclass(frozen=True)
class Decision:
    present: tuple[str, ...]
    missing: tuple[str, ...]
    inventory: tuple[tuple[str, str], ...]

    @property
    def complete(self) -> bool:
        return not self.missing


def version_from_tag(tag: str) -> str:
    """Map a public Rust release or Python-compatible prerelease tag to PEP 440."""
    match = re.fullmatch(rf"v({NUMBER}\.{NUMBER}\.{NUMBER})(?:-([A-Za-z][A-Za-z0-9.-]*))?", tag)
    if not match:
        raise ReleaseError(f"unsupported public Python release tag: {tag!r}")
    release, suffix = match.groups()
    if suffix is None:
        return release
    for component in suffix.split("."):
        if not component or (component.isdigit() and not re.fullmatch(NUMBER, component)):
            raise ReleaseError(f"invalid SemVer prerelease component in {tag!r}")
    # Numeric-only suffixes and post-releases reverse SemVer's ordering
    # relative to the final release. Local (+build) versions cannot go to PyPI.
    pre = re.fullmatch(
        r"(?:(alpha|a|beta|b|preview|pre|rc|c)[.-]?([0-9]*))?(?:[.-]?(dev)[.-]?([0-9]*))?",
        suffix.lower(),
    )
    if not pre:
        raise ReleaseError(f"unsupported public Python prerelease tag: {tag!r}")
    label, serial, dev, dev_serial = pre.groups()
    if label:
        release += PRERELEASE[label] + str(int(serial or "0"))
    if dev:
        release += ".dev" + str(int(dev_serial or "0"))
    return release


def platform_matches(tags, system, arch):
    if system == "linux":
        # Maturin may emit the PEP 599 tag, its PEP 600 alias, or both.
        aliases = {f"manylinux2014_{arch}", f"manylinux_2_17_{arch}"}
        return len(tags) == len(set(tags)) and set(tags) <= aliases
    if len(tags) != 1:
        return False
    match = re.fullmatch(rf"macosx_({NUMBER})_({NUMBER})_{arch}", tags[0])
    if not match:
        return False
    major, minor = map(int, match.groups())
    return major >= 11 or (arch == "x86_64" and major == 10 and minor >= 4)


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def qualified(dist, version):
    """Retain the source artifact slot when qualifying every local filename."""
    if dist.is_symlink() or not dist.is_dir() or {p.name for p in dist.iterdir()} != TARGETS.keys():
        raise ReleaseError(f"{dist}: expected the five original artifact directories")
    result = {}
    prefix = f"{PROJECT}-{version}"
    wheel = prefix + "-cp310-abi3-"
    for slot, target in TARGETS.items():
        directory = dist / slot
        if directory.is_symlink() or not directory.is_dir():
            raise ReleaseError(f"{directory}: expected an artifact directory")
        files = list(directory.iterdir())
        if len(files) != 1:
            raise ReleaseError(f"{directory}: expected exactly one file")
        path = files[0]
        if path.is_symlink() or not path.is_file() or path.stat().st_size == 0:
            raise ReleaseError(f"{path}: expected a nonempty regular file")
        if target is None:
            valid = path.name == prefix + ".tar.gz"
        else:
            valid = path.name.startswith(wheel) and path.name.endswith(".whl") and platform_matches(
                path.name[len(wheel):-4].split("."), *target
            )
        if not valid:
            raise ReleaseError(f"{slot}: unexpected filename {path.name!r} for {version}")
        result[path.name] = (path, sha256(path))
    return result


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ReleaseError(f"duplicate JSON key {key!r} in PyPI response")
        result[key] = value
    return result


def invalid_constant(token):
    raise ReleaseError(f"non-JSON constant {token!r} in PyPI response")


def fetch_release(version):
    url = f"https://pypi.org/pypi/{PROJECT}/{version}/json"
    request = Request(url, headers={"Accept": "application/json", "Cache-Control": "no-cache"})
    try:
        with urlopen(request, timeout=10) as response:
            if response.status != 200 or response.geturl() != url:
                raise ReleaseError(f"{url}: unexpected HTTP status or redirect")
            data = response.read(MAX_RESPONSE + 1)
    except HTTPError as error:
        with error:
            if error.code == 404 and error.geturl() == url:
                return None
            raise ReleaseError(f"{url}: HTTP {error.code}") from error
    except (URLError, OSError, HTTPException) as error:
        raise ReleaseError(f"{url}: could not read release evidence: {error}") from error
    if len(data) > MAX_RESPONSE:
        raise ReleaseError(f"{url}: JSON response exceeds 1 MiB")
    try:
        document = json.loads(
            data.decode("utf-8"), object_pairs_hook=unique_keys, parse_constant=invalid_constant
        )
    except (UnicodeError, json.JSONDecodeError, RecursionError) as error:
        raise ReleaseError(f"{url}: invalid JSON response") from error
    if not isinstance(document, dict):
        raise ReleaseError(f"{url}: expected a release object")
    return document


def compare(version, local, document):
    present = set()
    if document is not None:
        if not isinstance(document, dict) or not isinstance(document.get("info"), dict):
            raise ReleaseError("missing PyPI release identity")
        info = document["info"]
        name = info.get("name")
        if not (
            isinstance(name, str) and name.isascii() and name.lower() == PROJECT
            and info.get("version") == version
        ):
            raise ReleaseError("PyPI release identity disagrees with the tagged package")
        if info.get("yanked") is not False:
            raise ReleaseError("PyPI release is yanked or has unknown yank status")
        rows = document.get("urls")
        if not isinstance(rows, list) or not rows:
            raise ReleaseError("PyPI release has no valid file list")
        for row in rows:
            if not isinstance(row, dict):
                raise ReleaseError("malformed PyPI file row")
            filename = row.get("filename")
            if not isinstance(filename, str) or filename not in local or filename in present:
                raise ReleaseError(f"unexpected or duplicate PyPI filename: {filename!r}")
            if row.get("yanked") is not False:
                raise ReleaseError(f"{filename}: yanked or unknown yank status")
            digests = row.get("digests")
            digest = digests.get("sha256") if isinstance(digests, dict) else None
            if not isinstance(digest, str) or digest.lower() != local[filename][1]:
                raise ReleaseError(f"{filename}: PyPI SHA-256 disagrees with qualified bytes")
            present.add(filename)
    inventory = tuple(sorted((name, digest) for name, (_, digest) in local.items()))
    return Decision(tuple(sorted(present)), tuple(sorted(local.keys() - present)), inventory)


def preflight(tag: str, dist: Path, stage: Path, *, fetch=fetch_release) -> Decision:
    version = version_from_tag(tag)
    local = qualified(dist, version)
    if stage.exists() or stage.is_symlink() or stage.resolve().is_relative_to(dist.resolve()):
        raise ReleaseError(f"{stage}: staging requires a new directory outside the qualified set")
    decision = compare(version, local, fetch(version))
    stage.mkdir()
    try:
        for filename in decision.missing:
            source, expected = local[filename]
            destination = stage / filename
            shutil.copyfile(source, destination)
            if sha256(destination) != expected:
                raise ReleaseError(f"{filename}: staged bytes changed after qualification")
    except BaseException:
        shutil.rmtree(stage)
        raise
    return decision


def postflight(tag: str, dist: Path, *, fetch=fetch_release, attempts=8, delay=5, sleep=time.sleep) -> Decision:
    if attempts < 1:
        raise ReleaseError("at least one postflight observation is required")
    version = version_from_tag(tag)
    local = qualified(dist, version)
    for attempt in range(attempts):
        decision = compare(version, local, fetch(version))
        if decision.complete:
            return decision
        if attempt + 1 < attempts:
            sleep(delay)
    raise ReleaseError("PyPI release still missing: " + ", ".join(decision.missing))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("preflight", "postflight"):
        sub = commands.add_parser(command)
        sub.add_argument("--tag", required=True)
        sub.add_argument("--dist", type=Path, required=True)
        if command == "preflight":
            sub.add_argument("--stage", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "preflight":
        decision = preflight(args.tag, args.dist, args.stage)
        if output := os.environ.get("GITHUB_OUTPUT"):
            with open(output, "a", encoding="utf-8") as stream:
                print(f"complete={str(decision.complete).lower()}", file=stream)
                print(f"missing_count={len(decision.missing)}", file=stream)
    else:
        decision = postflight(args.tag, args.dist)
    print(f"{args.tag}: {len(decision.present)} verified on PyPI, {len(decision.missing)} missing")
    for filename, digest in decision.inventory:
        state = "missing" if filename in decision.missing else "verified"
        print(f"  {state} {digest}  {filename}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError) as error:
        sys.exit(f"PyPI release check failed: {error}")
