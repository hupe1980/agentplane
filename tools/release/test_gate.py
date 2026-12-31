"""Exercise the steps before the first publication in a disposable git checkout."""
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import re
import subprocess
import tempfile
import textwrap
import tomllib
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("registry_check", ROOT / "tools/release/check-index.py")
registry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(registry)


def release_jobs():
    workflow = (ROOT / ".github/workflows/release.yml").read_text()
    return dict(re.findall(r"^  ([a-z0-9-]+):\n(.*?)(?=^  [a-z0-9-]+:|\Z)", workflow, re.M | re.S))


class ReleaseTests(unittest.TestCase):
    def test_published_full_image_matches_the_qualified_features(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text()
        image = workflow.split("- variant: full", 1)[1].splitlines()[1].strip()
        configured = (ROOT / "justfile").read_text().split('FULL_FEATURES := "', 1)[1].split('"', 1)[0]
        self.assertEqual(image, f"features: {configured}")
        manifest = tomllib.loads((ROOT / "Cargo.toml").read_text())
        surfaces = set(manifest["features"][configured])
        self.assertTrue({"a2a", "a2a-server", "mcp-stdio", "mcp-http", "mcp-server-http"} <= surfaces)

    def test_exact_registry_observation(self):
        item = ("itoa", [("1.0", "checksum")])
        row = dict(name="itoa", vers="1.0", cksum="checksum", yanked=False)
        for changes, valid in [({}, True), ({"yanked": True}, False), ({"yanked": None}, False),
                               ({"vers": "2.0"}, False), ({"cksum": "other"}, False)]:
            data = io.BytesIO(json.dumps(row | changes).encode())
            with self.subTest(changes=changes), patch.object(registry, "urlopen", return_value=data):
                if valid:
                    registry.check_package(item)
                else:
                    with self.assertRaises(ValueError):
                        registry.check_package(item)
        with patch.object(registry, "urlopen", side_effect=OSError("offline")), self.assertRaises(OSError):
            registry.check_package(item)

    def test_only_the_immutable_missing_subset_reaches_the_pypi_identity(self):
        jobs = release_jobs()
        build, prepare, publish, verify = (jobs[n] for n in
                                           ("python-distributions", "prepare-pypi", "publish-pypi", "verify-pypi"))
        self.assertIn("needs: python-distributions", jobs["qualify-release"])
        self.assertIn("needs: [release, python-distributions]", prepare)
        for job in (build, prepare, verify):
            self.assertIn("permissions:\n      contents: read", job)
            self.assertNotIn("id-token: write", job)
            self.assertNotIn("secrets.", job)
        for observer in (prepare, verify):
            self.assertIn("digest-mismatch: error", observer)
            self.assertIn("pattern: pypi-*", observer)
            self.assertNotIn("merge-multiple: true", observer)
        self.assertIn('pypi.py preflight --tag "$GITHUB_REF_NAME" --dist qualified --stage pending', prepare)
        self.assertIn("name: pending-python-${{ github.run_attempt }}", prepare)
        self.assertIn("artifact_id: ${{ steps.handoff.outputs.artifact-id }}", prepare)
        self.assertIn("ARTIFACT_ID: ${{ steps.handoff.outputs.artifact-id }}", prepare)
        self.assertIn("if: steps.registry.outputs.complete == 'false'", prepare)
        self.assertIn("if-no-files-found: error", prepare)
        # An absent ID selects every workflow artifact in the downloader.
        guard = next(line.split("run: ", 1)[1].strip("'") for line in prepare.splitlines()
                     if "run:" in line and '"$ARTIFACT_ID"' in line)
        for value in ("", "0", "junk", "100,101", "123"):
            with self.subTest(artifact_id=value):
                code = subprocess.run(["bash", "-c", guard], env={**os.environ, "ARTIFACT_ID": value}).returncode
                self.assertEqual(code == 0, value == "123")

        self.assertIn("needs: prepare-pypi", publish)
        self.assertIn("if: needs.prepare-pypi.outputs.complete == 'false'\n", publish)
        self.assertIn("environment:\n      name: pypi", publish)
        self.assertIn("permissions:\n      id-token: write\n    steps:", publish)
        self.assertIn("digest-mismatch: error", publish)
        self.assertIn("artifact-ids: ${{ needs.prepare-pypi.outputs.artifact_id }}", publish)
        actions = re.findall(r"^ +(?:- )?uses: ([^ ]+)", publish, re.M)
        self.assertEqual(len(actions), 2)
        self.assertRegex(actions[0], r"^actions/download-artifact@[0-9a-f]{40}$")
        self.assertRegex(actions[1], r"^pypa/gh-action-pypi-publish@[0-9a-f]{40}$")
        for forbidden in ("run:", "secrets.", "skip-existing:", "repository-url:"):
            self.assertNotIn(forbidden, publish)
        # A complete release skips publication and still reaches a fresh observer.
        # A failed preflight has neither a writer nor a successful verification.
        self.assertIn("needs: [prepare-pypi, publish-pypi]", verify)
        self.assertIn("if: ${{ !cancelled() && needs.prepare-pypi.result == 'success' }}", verify)
        self.assertIn('pypi.py postflight --tag "$GITHUB_REF_NAME" --dist qualified', verify)

    def test_tag_publication(self):
        jobs = release_jobs()
        qualify, publisher, release = (jobs[n] for n in ("qualify-release", "publish-crate", "release"))
        self.assertIn("needs: python-distributions", qualify)
        self.assertIn("contents: read", qualify)
        self.assertLess(qualify.index("tools/release/check-lock.sh"), qualify.index("just package"))
        self.assertIn("needs: qualify-release", publisher)
        self.assertIn("contents: read", publisher)
        self.assertIn("id-token: write", publisher)
        self.assertRegex(publisher, r"environment:\s+(?:name: )?crates-io\b")
        auth = re.search(r"id: ([\w-]+)\s+uses: rust-lang/crates-io-auth-action@[0-9a-f]{40}\b", publisher)
        self.assertIsNotNone(auth)
        self.assertIn("CARGO_REGISTRY_TOKEN: ${{ steps." + auth[1] + ".outputs.token }}", publisher)
        self.assertEqual(publisher.count("CARGO_REGISTRY_TOKEN:"), 1)
        self.assertNotIn("secrets.", publisher)
        self.assertRegex(publisher, r"actions/checkout@[0-9a-f]{40}\b")
        self.assertIn("persist-credentials: false", publisher)
        self.assertLess(publisher.index("rust-lang/crates-io-auth-action@"), publisher.index("cargo publish --locked"))
        self.assertLess(publisher.index("tools/release/check-lock.sh"), publisher.index("cargo publish --locked"))
        self.assertIn("needs: publish-crate", release)
        self.assertIn("contents: write", release)
        self.assertIn("gh release create", release)
        self.assertIn("GH_REPO: ${{ github.repository }}", release)
        self.assertNotIn("uses:", release)
        self.assertEqual(len(re.findall(r"^\s*(?:- )?run:", release, re.M)), 1)
        self.assertNotIn("cargo publish", release)
        for job in (qualify, release):
            self.assertNotIn("id-token: write", job)
            self.assertNotIn("CARGO_REGISTRY_TOKEN", job)
        for job in (qualify, publisher, release):
            self.assertNotIn("secrets.CARGO_REGISTRY_TOKEN", job)
        for key in ["binaries", "image"]:
            self.assertIn("needs: release", jobs[key].split("    steps:", 1)[0])
        audit = qualify.split("- name: Audit the tagged dependencies\n        run: |\n", 1)[1].split("      - run:", 1)[0]
        publish = publisher.split("- name: Publish the audited crate\n        run: |\n", 1)[1].split("        env:", 1)[0]
        check = "set -eu\n" + textwrap.dedent(audit) + "\njust package"
        for fail in ["audit", "python-bindings-audit", "stale", "unavailable", "registry",
                     "python-registry", "replace", "replace-python", "package", "auth", "pass"]:
            with self.subTest(fail=fail), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                path = root / "tools/release"
                path.mkdir(parents=True)
                shutil.copy2(ROOT / "tools/release/check-lock.sh", path)
                (root / "Cargo.lock").write_text("candidate")
                (root / "python").mkdir()
                (root / "python/Cargo.lock").write_text("binding")
                subprocess.run(["git", "init", "-q"], cwd=root, check=True)
                subprocess.run(["git", "add", "Cargo.lock", "python/Cargo.lock"], cwd=root, check=True)
                subprocess.run(["git", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                                "commit", "-qm", "test"], cwd=root, check=True)
                rev = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=root, text=True).strip()
                db = root / "advisory-db"
                subprocess.run(["git", "clone", "-q", "--local", str(root), str(db)], check=True)
                if fail == "stale":
                    subprocess.run(["git", "-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid",
                                    "commit", "--allow-empty", "-qm", "stale"], cwd=db, check=True)
                upstream = root / "absent" if fail == "unavailable" else root
                subprocess.run(["git", "config", f"url.{upstream}.insteadOf",
                                "https://github.com/RustSec/advisory-db.git"], cwd=root, check=True)
                stubs = {"sha256sum": "exit 0",
                         "just": 'test -z "${CARGO_REGISTRY_TOKEN:-}" || exit 1\n'
                                  'if [ "$1" = "$FAIL" ]; then exit 1; fi\n'
                                  'if [ "$1" = package ] && [ "$FAIL" = replace ]; then echo changed > Cargo.lock; fi\n'
                                  'if [ "$1" = package ] && [ "$FAIL" = replace-python ]; then echo changed > python/Cargo.lock; fi',
                         "python3": 'case "$1" in\n'
                                    'tools/release/check-index.py) test "$FAIL" != registry ;;\n'
                                    '../tools/release/check-index.py) test "$FAIL" != python-registry ;;\n'
                                    '*) exit 1 ;;\nesac',
                         "cargo": 'if [ "$1" = publish ]; then\n'
                                  '  test "$*" = "publish --locked -p agentplane" || exit 1\n'
                                  '  test "${CARGO_REGISTRY_TOKEN:-}" = fixture-oidc-sentinel || exit 1\n'
                                  '  touch published\nfi'}
                for name, body in stubs.items():
                    command = root / name
                    command.write_text("#!/bin/sh\n" + body + "\n")
                    command.chmod(0o755)
                env = {**os.environ, "GITHUB_SHA": rev, "CARGO_HOME": tmp, "PATH": tmp + os.pathsep + os.environ["PATH"],
                       "FAIL": fail}
                env.pop("CARGO_REGISTRY_TOKEN", None)
                result = subprocess.run(["bash", "-c", check], cwd=root, env=env, capture_output=True)
                if result.returncode == 0:
                    token = "" if fail == "auth" else "fixture-oidc-sentinel"
                    result = subprocess.run(["bash", "-ec", textwrap.dedent(publish)], cwd=root,
                                            env=env | {"CARGO_REGISTRY_TOKEN": token}, capture_output=True)
                self.assertEqual(result.returncode == 0, fail == "pass", result.stderr)
                self.assertEqual((root / "published").exists(), fail == "pass")
                self.assertNotIn(b"fixture-oidc-sentinel", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
