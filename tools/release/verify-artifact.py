"""Verify one CLI archive without opening it as an archive or executing it."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

REPO = "hupe1980/agentplane"
WORKFLOW = REPO + "/.github/workflows/release.yml"
PREDICATE = "https://slsa.dev/provenance/v1"
TARGETS = ("aarch64-apple-darwin", "x86_64-apple-darwin",
           "aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu")


def gh(*args):
    return subprocess.run(["gh", *args], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          stdin=subprocess.DEVNULL, timeout=60, check=False)


def refusal(attestation, digest):
    """Why `gh` did not verify: evidence that contradicts the archive, or none to be had.

    `gh` exits 1 for both, so this asks two more questions and rejects only on
    an answer. Anything unanswered stays unavailable.
    """
    listed = gh("api", f"repos/{REPO}/attestations/sha256:{digest}?per_page=1")
    if listed.returncode:
        return "unavailable", "no-verified-provenance"
    if not json.loads(listed.stdout)["attestations"]:
        # The repository answered and never attested these bytes.
        return "rejected", "digest-not-attested"
    if gh(*attestation).returncode:
        return "unavailable", "no-verified-provenance"
    # Validly signed for this repository, but not by the expected build.
    return "rejected", "origin-mismatch"


def verify(path, revision, target):
    match = re.fullmatch(r"agentplane-([0-9]+\.[0-9]+\.[0-9]+)-" + re.escape(target) + r"\.tar\.gz", path.name)
    if not match or target not in TARGETS or not re.fullmatch("[0-9a-f]{40}", revision):
        return "rejected", "invalid-input"
    ref = "refs/tags/v" + match[1]
    if not path.is_file() or path.is_symlink():
        return "rejected", "invalid-file"
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    attestation = ["attestation", "verify", str(path.absolute()), "--repo", REPO]
    result = gh(*attestation, "--signer-workflow", WORKFLOW, "--source-digest", revision,
                "--source-ref", ref, "--deny-self-hosted-runners", "--predicate-type", PREDICATE,
                "--format", "json")
    if result.returncode:
        return refusal(attestation, digest)
    claims = json.loads(result.stdout)
    if not isinstance(claims, list):
        return "unavailable", "unsupported-response"
    expected = {"sourceRepositoryURI": "https://github.com/" + REPO,
                "sourceRepositoryIdentifier": "1317362461",
                "sourceRepositoryDigest": revision, "sourceRepositoryRef": ref,
                "buildSignerURI": "https://github.com/" + WORKFLOW + "@" + ref,
                "runnerEnvironment": "github-hosted"}
    verdict = "unavailable", "incomplete-evidence"
    for claim in claims:
        verified = claim["verificationResult"]
        cert = verified["signature"]["certificate"]
        statement = verified["statement"]
        if not expected.keys() <= cert.keys() or statement.get("predicateType") != PREDICATE:
            continue
        if any(cert[k] != v for k, v in expected.items()):
            verdict = "rejected", "origin-mismatch"
            continue
        for subject in statement["subject"]:
            if subject.get("name") == path.name and subject.get("digest", {}).get("sha256") == digest:
                return "verified", digest
            verdict = "rejected", "subject-mismatch"
    return verdict


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--target", required=True)
    args = parser.parse_args()
    try:
        decision, reason = verify(args.archive, args.revision, args.target)
    except (OSError, subprocess.TimeoutExpired, ValueError, KeyError, TypeError, AttributeError):
        decision, reason = "unavailable", "verification-incomplete"
    print(decision, reason)
    sys.exit({"verified": 0, "rejected": 1, "unavailable": 2}[decision])
