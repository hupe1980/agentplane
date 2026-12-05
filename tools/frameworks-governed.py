"""Check the real framework clients against the operator journal and the ticket receiver."""
import json
import os
from pathlib import Path
import subprocess
import sys
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
WORK = Path(sys.argv[1])
IMAGE = sys.argv[2]
COMPOSE = sys.argv[3:]


def operator(path):
    request = Request(f"http://127.0.0.1:9090{path}", headers={
        "Authorization": f"Bearer {os.environ['OPS_TOKEN']}",
    })
    with urlopen(request, timeout=10) as response:
        return json.load(response)


def conclusions():
    return {
        run: outcome
        for outcome in ("failed", "succeeded")
        for run in operator(f"/runs?outcome={outcome}")["runs"]
    }


def created():
    # Read from inside the isolated tool network. The plane cannot answer for the receiver.
    read_count = ("import urllib.request; "
                  "print(urllib.request.urlopen('http://127.0.0.1:8000/count', timeout=5).read().decode())")
    output = subprocess.check_output([*COMPOSE, "exec", "-T", "tickets", "python", "-c", read_count])
    return json.loads(output)["created"]


def check_call(framework, case):
    before, writes = conclusions(), created()
    output = subprocess.check_output([
        WORK / f"venv-{framework}/bin/python", ROOT / f"examples/frameworks/{framework}/governed_call.py", case,
    ], text=True, timeout=90, env={key: value for key, value in os.environ.items()
                                    if key not in ("QUICKSTART_MODEL", "OPS_TOKEN")})
    after = conclusions()
    [run] = after.keys() - before.keys()
    history = operator(f"/runs/{run}/history")
    assert history["run"] == run and not history["truncated"], history
    records = [row["record"] for row in history["records"]]
    [admission] = [row for row in records if row["kind"] == "RunAdmitted"]
    assert admission["admitted_by"] == "framework-1" and admission["capability"] == "tickets.open", admission
    refusals = [row for row in records if row["kind"] == "PolicyDenied"]
    completed = [row for row in records if row["kind"] == "EffectDone"]
    count = created()
    if case == "allowed":
        assert after[run] == "succeeded" and not refusals, records
        [effect] = completed
        assert effect["output"]["id"] == f"T-{count}", effect
        assert count == writes + 1 and f"T-{count}" in output.splitlines(), (count, writes, output)
    else:
        assert after[run] == "failed" and count == writes and not completed, (records, count, writes)
        [denial] = refusals
        action, reason = ("effect:perform", "tickets-no-p0") if case == "policy" else ("effect:egress", "/queue")
        assert denial["action"] == action and reason in denial["reason"], denial
    print(f"    {framework} {case}: {run} {after[run]}, {count} tickets", flush=True)
    return run, after[run]


def main():
    assert not conclusions() and created() == 0, "walk needs a fresh journal and receiver"
    expected = dict(check_call(framework, case)
                    for framework in ("openai-agents", "langgraph")
                    for case in ("allowed", "policy", "sink"))
    assert conclusions() == expected
    receiver_log = subprocess.check_output([*COMPOSE, "logs", "--no-log-prefix", "tickets"], text=True)
    assert receiver_log.count("tools/call create") == 2, receiver_log

    export = WORK / "tickets.jsonl"
    with export.open("wb") as target:
        subprocess.run([*COMPOSE, "exec", "-T", "plane", "/usr/local/bin/agentplane", "export",
                        "--outcome", "succeeded", "--outcome", "failed"],
                       check=True, stdout=target)
    subprocess.run([sys.executable, ROOT / "tools/verify_export.py", export], check=True)
    # Mount only the two inputs. The offline verifier cannot reach a receiver or read a store credential.
    replay = subprocess.run(["docker", "run", "--rm", "--network", "none", "--read-only",
                             "-v", f"{export}:/work/tickets.jsonl:ro",
                             "-v", f"{ROOT}/examples/served-call.yaml:/work/agent.yaml:ro",
                             IMAGE, "replay", "--strict", "--manifest", "/work/agent.yaml",
                             "--from", "/work/tickets.jsonl"], text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=90)
    print(replay.stdout, flush=True)
    replay.check_returncode()
    headlines = [line for line in replay.stdout.splitlines() if line.startswith("run ")]
    wanted = [f"run {run} — verified — the recorded `{outcome}` ending was reproduced"
              for run, outcome in expected.items()]
    assert sorted(headlines) == sorted(wanted), headlines
    assert created() == 2, "replay changed the receiver's ticket count"


if __name__ == "__main__":
    main()
