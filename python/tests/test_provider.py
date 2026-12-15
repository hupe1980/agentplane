"""Exercise the shipped HTTP driver and then replay with its server offline."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from pyagentplane import Agent, ExecutionError


MANIFEST = """\
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: local-reader, version: "1.0.0" }
spec:
  execution: { kind: completion }
  capabilities: { provides: [summarise] }
  identity: { role: Summarise the ticket }
  model: { provider: chat-completions, model: fixture, reasoning_effort: "none" }
  budgets: { max_tokens: 10000 }
  security: { max_sensitivity_egress: internal }
"""


class ProviderTests(unittest.TestCase):
    def test_explicit_live_request_and_offline_strict_replay(self):
        requests = []

        class Reply(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                requests.append((self.path, body["model"], body.get("reasoning_effort")))
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(
                    b'data: {"choices":[{"index":0,"delta":{"content":"local reply"}}]}\n\n'
                    b'data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}\n\n'
                    b'data: {"choices":[],"usage":{"prompt_tokens":8,"completion_tokens":2}}\n\n'
                    b'data: [DONE]\n\n'
                )

        agent = Agent.from_yaml(MANIFEST)
        with tempfile.TemporaryDirectory() as directory:
            journal = Path(directory) / "provider.redb"
            with ThreadingHTTPServer(("127.0.0.1", 0), Reply) as server:
                listener = threading.Thread(target=server.serve_forever)
                listener.start()
                try:
                    with patch.dict(os.environ, {
                        "CHAT_COMPLETIONS_BASE_URL": f"http://127.0.0.1:{server.server_port}",
                        "CHAT_COMPLETIONS_API_KEY": "fixture-only",
                    }):
                        with self.assertRaises(ExecutionError):
                            agent.run("printer offline", store=journal)
                        self.assertEqual(requests, [])
                        self.assertFalse(journal.exists())
                        run = agent.run("printer offline", store=journal, allow_live_providers=True)
                finally:
                    server.shutdown()
                    listener.join()
            self.assertEqual(requests, [("/v1/chat/completions", "fixture", "none")])
            self.assertEqual(run.status, "succeeded", run.reason)
            self.assertEqual(run.output, {"text": "local reply"})
            self.assertEqual(run.output_label["trust"], "untrusted")
            self.assertIn("python:input", run.output_label["provenance"])

            # The server is closed; opening the live driver would now also fail
            # on its missing endpoint. Strict replay uses the recorded profile.
            with patch.dict(os.environ):
                os.environ.pop("CHAT_COMPLETIONS_BASE_URL", None)
                os.environ.pop("CHAT_COMPLETIONS_API_KEY", None)
                replay = agent.replay(run.run_id, store=journal)
                self.assertEqual(replay.verdict, "verified", replay.diagnostics)
                self.assertEqual(replay.recorded_digest, agent.digest)
                self.assertEqual(replay.candidate_digest, agent.digest)

                changed = Agent.from_yaml(MANIFEST.replace("Summarise the ticket", "Translate the ticket"))
                diverged = changed.replay(run.run_id, store=journal)
                self.assertEqual(diverged.verdict, "diverged", diverged.diagnostics)
                self.assertEqual(diverged.recorded_digest, agent.digest)
                self.assertEqual(diverged.candidate_digest, changed.digest)

                other = Agent.from_yaml(MANIFEST.replace("local-reader", "other-agent"))
                mismatch = other.replay(run.run_id, store=journal)
                self.assertEqual(mismatch.verdict, "cannot_replay", mismatch.diagnostics)
                self.assertEqual(mismatch.recorded_digest, agent.digest)
                self.assertEqual(mismatch.candidate_digest, other.digest)
