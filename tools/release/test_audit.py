import unittest

from audit import REVIEWED_LOCK, audit_args


class ReleaseAuditTests(unittest.TestCase):
    def test_only_the_reviewed_release_gets_the_chrono_exception(self):
        strict = ["cargo", "audit", "--deny", "warnings"]
        self.assertEqual(audit_args("0.66.0", REVIEWED_LOCK), strict + ["--ignore", "RUSTSEC-2026-0543"])
        for version, digest in [
            ("0.65.0", REVIEWED_LOCK),
            ("0.66.1", REVIEWED_LOCK),
            ("0.66.0-rc.1", REVIEWED_LOCK),
            ("0.66.0", "changed"),
        ]:
            with self.subTest(version=version, digest=digest):
                self.assertEqual(audit_args(version, digest), strict)
