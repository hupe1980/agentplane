"""Contract tests for the installed distribution, run from a clean directory."""

import asyncio
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from email import message_from_string
from importlib import machinery, metadata, resources
from pathlib import Path

import pyagentplane as ap
from pyagentplane import _native

MANIFEST = Path("served-starter.yaml")
TICKET = {"text": "printer offline"}
# agentplane digest examples/served-starter.yaml
DIGEST = "eac5d287c6bc52e933f0446abbb332d0352fb67bbfc9d76562c148bcd1f11c9b"


class InstalledTests(unittest.TestCase):
    def setUp(self):
        self.agent = ap.Agent.from_file(MANIFEST)

    def test_native_distribution_and_manifest_identity(self):
        dist = metadata.distribution("pyagentplane")
        self.assertEqual(dist.version, os.environ["EXPECTED_AGENTPLANE_VERSION"])
        self.assertEqual(dist.metadata["Requires-Python"], ">=3.10")
        description = message_from_string(dist.read_text("METADATA")).get_payload()
        self.assertEqual(
            description.strip(), Path("expected-readme.md").read_text().strip()
        )
        self.assertTrue(resources.files(ap).joinpath("py.typed").is_file())
        self.assertTrue(Path(ap.__file__).is_relative_to(Path(sys.prefix)))
        self.assertTrue(Path(_native.__file__).is_relative_to(Path(sys.prefix)))
        self.assertTrue(_native.__file__.endswith(tuple(machinery.EXTENSION_SUFFIXES)))
        self.assertEqual(self.agent.name, "starter")
        self.assertEqual(self.agent.capabilities, ("support.summarise",))
        self.assertEqual(self.agent.digest, DIGEST)
        self.assertEqual(ap.Agent.from_yaml(MANIFEST.read_text()).digest, DIGEST)
        with self.assertRaises(ap.ManifestError):
            ap.Agent.from_yaml("kind: broken")
        with self.assertRaises(ap.ManifestError):
            ap.Agent.from_yaml("#" * (1024 * 1024 + 1))

    def test_run_and_strict_replay_across_interpreters(self):
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "evidence.redb"
            output = subprocess.check_output(
                [
                    sys.executable,
                    "-I",
                    "-c",
                    (
                        "import dataclasses, json, sys; from pyagentplane import Agent, RunResult; "
                        "r = Agent.from_file(sys.argv[1]).run(json.loads(sys.argv[2]), "
                        "capability='support.summarise', store=sys.argv[3]); "
                        "assert isinstance(r, RunResult); print(json.dumps(dataclasses.asdict(r)))"
                    ),
                    str(MANIFEST),
                    json.dumps(TICKET),
                    str(store),
                ]
            )
            run = json.loads(output)
            self.assertEqual(run["status"], "succeeded")
            self.assertIsInstance(run["output"]["summary"], str)
            self.assertEqual(run["output_label"]["sensitivity"], "internal")
            self.assertEqual(run["output_label"]["trust"], "untrusted")
            self.assertIn("python:input", run["output_label"]["provenance"])
            self.assertRegex(run["chain_head"], r"^[a-f0-9]{64}$")
            run_id = run["run_id"]
            original = hashlib.sha256(store.read_bytes()).digest()
            replay = self.agent.replay(run_id, store=store)
            self.assertEqual(
                (replay.verdict, replay.recorded_digest, replay.candidate_digest),
                ("verified", DIGEST, DIGEST),
            )
            changed = ap.Agent.from_yaml(
                MANIFEST.read_text().replace("No speculation.", "Be brief.")
            )
            self.assertEqual(changed.replay(run_id, store=store).verdict, "diverged")
            ephemeral = self.agent.run(TICKET)
            try:
                replay = self.agent.replay(ephemeral.run_id, store=store)
            except ap.ExecutionError:
                pass
            else:
                self.assertEqual(replay.verdict, "cannot_replay")
            missing = Path(directory) / "missing.redb"
            with self.assertRaises(ap.StoreError):
                self.agent.replay(run_id, store=missing)
            self.assertFalse(missing.exists())
            self.assertEqual(hashlib.sha256(store.read_bytes()).digest(), original)

    def test_inputs_refused_before_opening_a_store(self):
        cyclic = []
        cyclic.append(cyclic)
        deep = None
        for _ in range(130):
            deep = [deep]
        cases = [
            {"text": 42},
            {1: "not a string key"},
            object(),
            float("nan"),
            float("inf"),
            2**64,
            -(2**63) - 1,
            "\ud800",
            cyclic,
            deep,
            "x" * (1024 * 1024 + 1),
        ]
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "refused.redb"
            for value in cases:
                with self.subTest(value=type(value)), self.assertRaises(ap.InputError):
                    self.agent.run(value, store=store)
                self.assertFalse(store.exists())
            with self.assertRaises(ap.InputError) as error:
                self.agent.run({"text": ["private-fixture-value"]}, store=store)
            self.assertNotIn("private-fixture-value", str(error.exception))
            self.assertFalse(store.exists())
            with self.assertRaises(ap.AgentPlaneError):
                self.agent.run(TICKET, store=store, capability="unknown.capability")
            self.assertFalse(store.exists())

    def test_live_provider_requires_explicit_opt_in(self):
        live = ap.Agent.from_yaml(
            MANIFEST.read_text().replace("provider: fake", "provider: openai")
        )
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "denied.redb"
            with self.assertRaisesRegex(ap.ExecutionError, "allow_live_providers"):
                live.run(TICKET, store=store)
            self.assertFalse(store.exists())

    def test_refused_egress_preserves_the_failed_runtime_result(self):
        limited = ap.Agent.from_file("summariser.yaml")
        result = limited.run(TICKET)
        self.assertEqual(result.status, "failed")
        self.assertIsNone(result.output)
        self.assertIsNone(result.output_label)
        self.assertTrue(result.reason)

    def test_direct_native_input_cannot_round_a_large_integer(self):
        manifest = Path("summariser.yaml").read_text()  # Accepts any JSON input shape.
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "native.redb"
            with self.assertRaises(_native.InputError):
                _native.run_manifest(manifest, str(2**64), store)
            self.assertFalse(store.exists())
            valid = json.loads(_native.run_manifest(manifest, str(2**64 - 1), store))
            self.assertEqual(
                valid["status"], "failed"
            )  # Admitted, then refused at egress.
            self.assertTrue(store.exists())


class AsyncTests(unittest.IsolatedAsyncioTestCase):
    async def test_event_loop_progress_and_durable_async_replay(self):
        agent = ap.Agent.from_file(MANIFEST)
        with tempfile.TemporaryDirectory() as directory:
            store = Path(directory) / "async.redb"
            job = asyncio.create_task(agent.arun(TICKET, store=store))
            await asyncio.sleep(0)
            self.assertFalse(
                job.done(), "native execution occupied the event-loop turn"
            )
            result = await job
            replay = await agent.areplay(result.run_id, store=store)
            self.assertIsInstance(replay, ap.ReplayResult)
            self.assertEqual(replay.verdict, "verified")

    async def test_cancelling_the_waiter_preserves_submitted_work(self):
        # Hold a submitted worker until its Python waiter has been cancelled.
        loop = asyncio.get_running_loop()
        started = asyncio.Event()
        release = threading.Event()
        finished = loop.create_future()

        class HeldWorker(ThreadPoolExecutor):
            def submit(self, fn, /, *args, **kwargs):
                def held():
                    loop.call_soon_threadsafe(started.set)
                    if not release.wait(10):
                        raise TimeoutError("test never released the submitted worker")
                    return fn(*args, **kwargs)

                future = super().submit(held)
                future.add_done_callback(
                    lambda f: loop.call_soon_threadsafe(finished.set_result, f)
                )
                return future

        with tempfile.TemporaryDirectory() as directory, HeldWorker(1) as pool:
            loop.set_default_executor(pool)
            store = Path(directory) / "cancelled.redb"
            agent = ap.Agent.from_file(MANIFEST)
            task = asyncio.create_task(agent.arun(TICKET, store=store))
            try:
                await asyncio.wait_for(started.wait(), 10)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            finally:
                release.set()
            completed = await asyncio.wait_for(finished, 10)
            result = completed.result()
            self.assertEqual(
                agent.replay(result.run_id, store=store).verdict, "verified"
            )
