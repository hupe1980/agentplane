import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch

verify = runpy.run_path(str(Path(__file__).with_name("verify-artifact.py")))["verify"]
TARGET = "aarch64-apple-darwin"
SHA = "1" * 40


class ArchiveTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.archive = Path(tmp.name) / f"agentplane-1.0.0-{TARGET}.tar.gz"
        self.archive.write_bytes(b"fixture")
        self.subject = {"name": self.archive.name, "digest": {"sha256": hashlib.sha256(b"fixture").hexdigest()}}
        self.cert = {"sourceRepositoryURI": "https://github.com/hupe1980/agentplane",
                     "sourceRepositoryIdentifier": "1317362461", "sourceRepositoryDigest": SHA,
                     "sourceRepositoryRef": "refs/tags/v1.0.0", "runnerEnvironment": "github-hosted",
                     "buildSignerURI": "https://github.com/hupe1980/agentplane/.github/workflows/release.yml@refs/tags/v1.0.0"}

    @staticmethod
    def claim(cert, subject):
        return {"verificationResult": {"signature": {"certificate": cert},
                "statement": {"predicateType": "https://slsa.dev/provenance/v1", "subject": [subject]}}}

    def check_claims(self, *claims):
        answer = subprocess.CompletedProcess([], 0, json.dumps(claims))
        with patch("subprocess.run", return_value=answer) as run:
            decision = verify(self.archive, SHA, TARGET)
            self.assertEqual(run.call_args.kwargs["timeout"], 60)
            self.assertFalse(run.call_args.kwargs.get("shell"))
            return decision

    def test_replacement_checksum_does_not_authenticate_archive(self):
        claim = self.claim(self.cert, self.subject)
        self.assertEqual(self.check_claims(claim)[0], "verified")
        self.archive.write_bytes(b"fixturE")
        self.archive.with_suffix(".sha256").write_text(hashlib.sha256(b"fixturE").hexdigest())
        self.assertEqual(self.check_claims(claim), ("rejected", "subject-mismatch"))

    def test_unrelated_provenance_never_combines(self):
        renamed = dict(self.subject, name="other.tar.gz")
        for field in self.cert:
            self.assertEqual(self.check_claims(self.claim(dict(self.cert, **{field: "other"}), self.subject),
                                               self.claim(self.cert, renamed))[0], "rejected")
        self.assertNotEqual(self.check_claims(self.claim({}, self.subject), self.claim(self.cert, {}))[0], "verified")

    def test_tampering_is_told_from_an_outage(self):
        def decide(*answers):
            runs = [subprocess.CompletedProcess([], code, out) for code, out in answers]
            with patch("subprocess.run", side_effect=runs):
                return verify(self.archive, SHA, TARGET)

        attested = (0, json.dumps({"attestations": [{}]}))
        self.assertEqual(decide((1, ""), (0, '{"attestations": []}')), ("rejected", "digest-not-attested"))
        self.assertEqual(decide((1, ""), attested, (0, "")), ("rejected", "origin-mismatch"))
        self.assertEqual(decide((1, ""), attested, (1, ""))[0], "unavailable")
        self.assertEqual(decide((4, ""), (4, ""))[0], "unavailable")

    def test_unavailable_provenance_never_installs(self):
        with patch("subprocess.run", side_effect=subprocess.TimeoutExpired("gh", 60)) as run:
            self.assertEqual(verify(self.archive.with_name("$(exit 1)"), SHA, TARGET)[0], "rejected")
            run.assert_not_called()
            with self.assertRaises(subprocess.TimeoutExpired):
                verify(self.archive, SHA, TARGET)
