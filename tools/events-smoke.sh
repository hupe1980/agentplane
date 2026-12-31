#!/usr/bin/env bash
#
# Follow "Start an agent with an event" as written, against the shipped binary.
#
# The manifest, the policy and the sender are read out of the guide, so a guide
# that stops working fails here. The signature is made by openssl: a second
# implementation of what the listener verifies.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

work="$(mktemp -d -t agentplane-events-XXXX)"
pid=""
stop() {
    [ -n "$pid" ] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null || true
    pid=""
}
trap 'stop; rm -rf "$work"' EXIT

echo "── build the binary that serves ──"
cargo build -q --features cli,a2a-server,cedar --bin agentplane
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/debug/agentplane"

python3 - "$work" <<'PY'
import pathlib, re, sys
work = pathlib.Path(sys.argv[1])
guide = pathlib.Path("site/content/docs/events.md").read_text()
for lang, name, first in (
    ("yaml", "digest.yaml", "apiVersion: agentplane"),
    ("cedar", "policy.cedar", "permit("),
    ("sh", "tick.sh", "#!/bin/sh"),
):
    blocks = [b for b in re.findall(rf"```{lang}\n(.*?)```", guide, re.S) if b.startswith(first)]
    if len(blocks) != 1:
        sys.exit(f"FAIL: the guide has {len(blocks)} blocks for {name}")
    (work / name).write_text(blocks[0])
PY

AGENTPLANE_WEBHOOK_SECRET_CLOCK="whsec_$(openssl rand -base64 32)"
export AGENTPLANE_WEBHOOK_SECRET_CLOCK
printf -- '- { token: %s, actor: me, roles: [] }\n' "$(openssl rand -hex 32)" >"$work/tokens.yaml"

# A port reserved by binding and closing can be taken before serve binds it, so
# a serve that could not bind is retried.
up() {
    for attempt in 1 2 3; do
        read -r PEER_PORT HOOK_PORT < <(python3 -c '
import socket
socks = [socket.socket() for _ in range(2)]
for s in socks: s.bind(("127.0.0.1", 0))
print(*(s.getsockname()[1] for s in socks))')
        "$BIN" serve "$work/digest.yaml" --store "$work/plane.redb" \
            --policy "$work/policy.cedar" --tokens "$work/tokens.yaml" \
            --addr "127.0.0.1:$PEER_PORT" --webhook-addr "127.0.0.1:$HOOK_PORT" \
            --webhook clock >"$work/serve.log" 2>&1 &
        pid=$!
        export PLANE="http://127.0.0.1:$HOOK_PORT"
        for _ in $(seq 1 100); do
            python3 -c "import socket; socket.create_connection(('127.0.0.1', $HOOK_PORT), 0.2)" \
                2>/dev/null && return
            kill -0 "$pid" 2>/dev/null || break
            sleep 0.1
        done
        grep -q 'could not bind' "$work/serve.log" && [ "$attempt" -lt 3 ] || break
        stop
    done
    echo "FAIL: serve never came up:"; cat "$work/serve.log"; exit 1
}
tick() { sh "$work/tick.sh" "$1" || { { echo; echo "FAIL: the guide's sender was refused"; cat "$work/serve.log"; } >&2; exit 1; }; }

up
echo "── a retried schedule runs once, across a restart ──"
first="$(tick 2026-01-05)"
case "$first" in
*'"delivery":"started"'*) ;;
*) echo "FAIL: the event started nothing: $first"; exit 1 ;;
esac
[ "$(tick 2026-01-05)" = "$first" ] || { echo "FAIL: a retry was told something else"; exit 1; }
stop
up
[ "$(tick 2026-01-05)" = "$first" ] || { echo "FAIL: a retry after a restart was told something else"; exit 1; }
next="$(tick 2026-01-06)"
[ "$next" != "$first" ] || { echo "FAIL: the next day is the same run"; exit 1; }

echo "── a wrong secret is refused ──"
code="$(AGENTPLANE_WEBHOOK_SECRET_CLOCK="whsec_$(openssl rand -base64 32)" \
    sh "$work/tick.sh" 2026-01-07 2>&1 || true)"
echo "$code" | grep -q 'not signed by a sender accepted here' || {
    echo "FAIL: another secret's signature: $code"; exit 1; }
stop

"$BIN" export --store "$work/plane.redb" >"$work/history.jsonl"
"$BIN" verify "$work/history.jsonl" >"$work/verify.json" 2>&1 || { echo "FAIL: the history does not verify"; cat "$work/verify.json"; exit 1; }
runs="$(python3 - "$work/history.jsonl" <<'PY'
import json, sys
bodies = [json.loads(line).get("body", {}) for line in open(sys.argv[1])]
print(sum(b.get("kind") == "RunAdmitted" for b in bodies),
      sum(b.get("kind") == "RunConcluded" and b.get("outcome") == "succeeded" for b in bodies))
PY
)"
[ "$runs" = "2 2" ] || { echo "FAIL: two days made and finished these runs: $runs"; head -c 3000 "$work/history.jsonl"; exit 1; }
echo "ok: two days, five deliveries, two runs"
