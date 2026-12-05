"""Verify publication recovery against an in-memory PyPI release and retained files."""

import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.error import HTTPError, URLError
from urllib.response import addinfourl

import pypi

VERSION = "1.2.3"
TAG = "v" + VERSION
PREFIX = f"pyagentplane-{VERSION}"
SLOTS = {
    "pypi-sdist": f"{PREFIX}.tar.gz",
    "pypi-wheel-linux-x86_64": f"{PREFIX}-cp310-abi3-manylinux2014_x86_64.manylinux_2_17_x86_64.whl",
    "pypi-wheel-linux-aarch64": f"{PREFIX}-cp310-abi3-manylinux2014_aarch64.manylinux_2_17_aarch64.whl",
    "pypi-wheel-macos-x86_64": f"{PREFIX}-cp310-abi3-macosx_10_12_x86_64.whl",
    "pypi-wheel-macos-arm64": f"{PREFIX}-cp310-abi3-macosx_11_0_arm64.whl",
}


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.dist = self.root / "original"
        self.files = {}
        self.rows = []
        for slot, filename in SLOTS.items():
            path = self.dist / slot / filename
            path.parent.mkdir(parents=True)
            data = (slot + " qualified bytes\n").encode()
            path.write_bytes(data)
            self.files[filename] = data
            self.rows.append(
                {
                    "filename": filename,
                    "digests": {"sha256": hashlib.sha256(data).hexdigest()},
                    "yanked": False,
                }
            )

    def release(self, rows):
        return {
            "info": {"name": "pyagentplane", "version": VERSION, "yanked": False},
            "urls": rows,
        }

    def postflight(self, fetch, attempts=1):
        return pypi.postflight(
            TAG,
            self.dist,
            fetch=fetch,
            attempts=attempts,
            delay=0,
            sleep=lambda _: None,
        )

    def test_interrupted_publish_resumes_with_original_bytes(self):
        remote = None

        def fetch(version):
            self.assertEqual(version, VERSION)
            return remote

        for attempt, present_count in enumerate((0, 2, 4, 5)):
            expected = {row["filename"] for row in self.rows[present_count:]}
            stage = self.root / f"attempt-{attempt}"
            decision = pypi.preflight(TAG, self.dist, stage, fetch=fetch)
            self.assertEqual(set(decision.missing), expected)
            self.assertEqual(set(decision.present), self.files.keys() - expected)
            self.assertEqual(decision.complete, not expected)
            self.assertEqual(
                {p.name: p.read_bytes() for p in stage.iterdir()},
                {name: self.files[name] for name in expected},
            )
            # Only these files became visible before the runner was interrupted.
            remote = self.release(self.rows[: min(present_count + 2, len(self.rows))])

        self.assertTrue(self.postflight(fetch).complete)
        for slot, filename in SLOTS.items():
            self.assertEqual(
                (self.dist / slot / filename).read_bytes(), self.files[filename]
            )

    def test_qualified_filename_identity_and_slot_membership(self):
        slot = "pypi-wheel-linux-aarch64"
        original = self.dist / slot / SLOTS[slot]
        for old, new in [
            (VERSION, "9.9.9"),
            ("pyagentplane", "other"),
            ("cp310", "cp311"),
            ("abi3", "cp310"),
            ("aarch64", "x86_64"),
            ("manylinux_2_17_aarch64", "manylinux_2_17_x86_64"),
            ("manylinux_2_17", "manylinux_2_28"),
        ]:
            with self.subTest(replacement=new):
                renamed = original.with_name(original.name.replace(old, new))
                original.rename(renamed)
                try:
                    with self.assertRaises(pypi.ReleaseError):
                        pypi.preflight(
                            TAG, self.dist, self.root / "stage", fetch=lambda _: None
                        )
                finally:
                    renamed.rename(original)
        with self.assertRaises(pypi.ReleaseError):
            pypi.preflight(
                "v9.9.9", self.dist, self.root / "stage", fetch=lambda _: None
            )
        original.unlink()
        with self.assertRaises(pypi.ReleaseError):
            pypi.preflight(TAG, self.dist, self.root / "stage", fetch=lambda _: None)

    def test_duplicate_or_unqualified_local_assets_stop_the_retry(self):
        for extra in (
            self.dist / "extra",
            self.dist / "pypi-sdist" / "pyagentplane-1.2.2.tar.gz",
        ):
            extra.write_bytes(b"unexpected")
            with self.subTest(extra=extra.name), self.assertRaises(pypi.ReleaseError):
                pypi.preflight(
                    TAG, self.dist, self.root / "stage", fetch=lambda _: None
                )
            extra.unlink()
        stage = self.root / "existing-stage"
        stage.mkdir()
        sentinel = stage / "retained"
        sentinel.write_bytes(b"preserve me")
        with self.assertRaises((pypi.ReleaseError, FileExistsError)):
            pypi.preflight(TAG, self.dist, stage, fetch=lambda _: None)
        self.assertEqual(sentinel.read_bytes(), b"preserve me")

    def test_prerelease_tag_qualifies_its_python_distribution_version(self):
        for slot, filename in SLOTS.items():
            path = self.dist / slot / filename
            path.rename(path.with_name(filename.replace(VERSION, VERSION + "rc1")))
        fetch = Mock(return_value=None)
        decision = pypi.preflight(
            TAG + "-rc.1", self.dist, self.root / "stage", fetch=fetch
        )
        self.assertEqual(len(decision.missing), len(self.files))
        fetch.assert_called_once_with(VERSION + "rc1")

    def test_conflicting_registry_data_never_stages_or_verifies(self):
        row = self.rows[0]
        invalid = [
            self.release([row | {"filename": "other-1.2.3.tar.gz"}]),
            self.release([row, row]),
            self.release([row | {"digests": {"sha256": "0" * 64}}]),
            self.release([row | {"digests": {"md5": "irrelevant"}}]),
            self.release([row | {"yanked": True}]),
            self.release([{k: v for k, v in row.items() if k != "yanked"}]),
            self.release([row | {"yanked": 0}]),
            self.release([]),
        ]
        for changes in ({"version": "2.0.0"}, {"name": "other"}, {"yanked": True}):
            release = self.release(self.rows)
            release["info"].update(changes)
            invalid.append(release)
        for snapshot in invalid:
            with self.subTest(snapshot=snapshot):
                fetch = Mock(return_value=snapshot)
                stage = self.root / "stage"
                with self.assertRaises(pypi.ReleaseError):
                    pypi.preflight(TAG, self.dist, stage, fetch=fetch)
                self.assertFalse(stage.exists())
                fetch.reset_mock()
                with self.assertRaises(pypi.ReleaseError):
                    self.postflight(fetch, attempts=3)
                fetch.assert_called_once_with(VERSION)

    def test_a_rebuild_with_the_same_names_does_not_replace_published_bytes(self):
        slot = "pypi-sdist"
        (self.dist / slot / SLOTS[slot]).write_bytes(b"rebuilt bytes")
        with self.assertRaises(pypi.ReleaseError):
            pypi.preflight(
                TAG,
                self.dist,
                self.root / "stage",
                fetch=lambda _: self.release(self.rows[:1]),
            )
        self.assertFalse((self.root / "stage").exists())

    def test_interrupted_staging_removes_the_partial_handoff(self):
        copies = 0

        def copy_one(source, destination):
            nonlocal copies
            copies += 1
            if copies == 2:
                raise OSError("fixture disk full")
            destination.write_bytes(source.read_bytes())

        stage = self.root / "stage"
        with (
            patch.object(pypi.shutil, "copyfile", side_effect=copy_one),
            self.assertRaises(OSError),
        ):
            pypi.preflight(TAG, self.dist, stage, fetch=lambda _: None)
        self.assertFalse(stage.exists())
        self.assertEqual(
            pypi.preflight(TAG, self.dist, stage, fetch=lambda _: None).missing,
            tuple(sorted(self.files)),
        )

    def test_a_file_changed_after_qualification_cannot_enter_the_handoff(self):
        def fetch(_):
            slot = "pypi-sdist"
            (self.dist / slot / SLOTS[slot]).write_bytes(b"replacement")

        stage = self.root / "stage"
        with self.assertRaises(pypi.ReleaseError):
            pypi.preflight(TAG, self.dist, stage, fetch=fetch)
        self.assertFalse(stage.exists())

    def test_cli_writes_workflow_outputs_only_after_a_preflight_decision(self):
        endpoint = f"https://pypi.org/pypi/pyagentplane/{VERSION}/json"
        for label, rows, expected in (
            ("partial", self.rows[:2], "false"),
            ("complete", self.rows, "true"),
            ("conflict", [self.rows[0] | {"yanked": True}], None),
        ):
            output = self.root / f"{label}-output"
            stage = self.root / label
            reply = addinfourl(
                io.BytesIO(json.dumps(self.release(rows)).encode()), {}, endpoint, 200
            )
            args = [
                "pypi.py",
                "preflight",
                "--tag",
                TAG,
                "--dist",
                str(self.dist),
                "--stage",
                str(stage),
            ]
            with (
                self.subTest(label=label),
                patch.object(sys, "argv", args),
                patch.dict(os.environ, GITHUB_OUTPUT=str(output)),
                patch.object(pypi, "urlopen", return_value=reply),
                redirect_stdout(io.StringIO()),
            ):
                if expected is None:
                    with self.assertRaises(pypi.ReleaseError):
                        pypi.main()
                    self.assertFalse(output.exists())
                    self.assertFalse(stage.exists())
                else:
                    pypi.main()
                    fields = dict(
                        line.split("=", 1) for line in output.read_text().splitlines()
                    )
                    self.assertEqual(fields["complete"], expected)
                    self.assertEqual(
                        int(fields["missing_count"]), len(self.files) - len(rows)
                    )

    def test_postflight_requires_all_files_and_allows_visibility_to_catch_up(self):
        complete = self.release(self.rows)
        decision = pypi.preflight(
            TAG, self.dist, self.root / "stage", fetch=lambda _: complete
        )
        self.assertTrue(decision.complete)
        partial = self.release(self.rows[:-1])
        for snapshot in (None, partial):
            fetch = Mock(return_value=snapshot)
            with self.assertRaises(pypi.ReleaseError):
                self.postflight(fetch, attempts=3)
            self.assertEqual(fetch.call_count, 3)
        fetch = Mock(side_effect=[None, partial, complete])
        self.assertTrue(self.postflight(fetch, attempts=3).complete)
        self.assertEqual(fetch.call_count, 3)

    def test_only_a_version_specific_404_means_absent(self):
        endpoint = f"https://pypi.org/pypi/pyagentplane/{VERSION}/json"
        missing = HTTPError(endpoint, 404, "absent", {}, io.BytesIO())
        with patch.object(pypi, "urlopen", side_effect=missing) as get:
            self.assertIsNone(pypi.fetch_release(VERSION))
            self.assertEqual(get.call_args.args[0].full_url, endpoint)
        for error in (
            HTTPError(endpoint, 403, "forbidden", {}, io.BytesIO()),
            HTTPError(endpoint, 503, "outage", {}, io.BytesIO()),
            HTTPError(endpoint + "/other", 404, "different route", {}, io.BytesIO()),
            URLError("unreachable"),
        ):
            with (
                self.subTest(error=error),
                patch.object(pypi, "urlopen", side_effect=error),
                self.assertRaises((pypi.ReleaseError, OSError)),
            ):
                pypi.fetch_release(VERSION)
        for data in (b"not-json", b"null", b'{"info": {}, "info": {}}'):
            response = addinfourl(io.BytesIO(data), {}, endpoint, 200)
            with (
                self.subTest(data=data),
                patch.object(pypi, "urlopen", return_value=response),
                self.assertRaises(pypi.ReleaseError),
            ):
                pypi.fetch_release(VERSION)
        document = json.dumps(self.release(self.rows)).encode()
        with patch.object(
            pypi,
            "urlopen",
            return_value=addinfourl(io.BytesIO(document), {}, endpoint, 200),
        ):
            self.assertEqual(pypi.fetch_release(VERSION), self.release(self.rows))


if __name__ == "__main__":
    unittest.main()
