#!/usr/bin/env bash
#
# Drive a served plane with the published AG-UI client.
#
# The wire suite checks every event against the protocol's schema, with a page
# written here. This is the client people install, on a real socket, against the
# shipped binary — so an event the schema allows and the client rejects fails
# here. The client is pinned by `package-lock.json`, and no install script runs.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

work="$(mktemp -d -t agentplane-agui-XXXX)"
pid=""
cleanup() {
    [ -n "$pid" ] && kill "$pid" 2>/dev/null && wait "$pid" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

echo "── build the binary that serves, and install the client ──"
cp tools/agui-client/{package.json,package-lock.json,check.mjs} "$work/"
(cd "$work" && npm ci --ignore-scripts --no-audit --no-fund --silent) &
installing=$!
cargo build -q --features cli,a2a-server,ag-ui,cedar --bin agentplane
wait "$installing"
BIN="${CARGO_TARGET_DIR:-$ROOT/target}/debug/agentplane"

token() { python3 -c 'import secrets; print(secrets.token_hex(32))'; }
ADA_TOKEN="$(token)"
EVE_TOKEN="$(token)"
cat >"$work/tokens.yaml" <<EOF
- { token: $ADA_TOKEN, actor: ada, roles: [customer] }
- { token: $EVE_TOKEN, actor: eve, roles: [customer] }
EOF
cat >"$work/policy.cedar" <<'EOF'
permit(principal, action == Action::"agui:thread.run", resource)
when { context.roles.contains("customer") };

permit(principal, action in [Action::"run:admit", Action::"effect:perform"], resource);
EOF

# A port reserved by binding and closing can be taken before serve binds it, so
# a serve that could not bind is retried.
for attempt in 1 2 3; do
    read -r A2A_PORT AGUI_PORT < <(python3 -c '
import socket
socks = [socket.socket() for _ in range(2)]
for s in socks: s.bind(("127.0.0.1", 0))
print(*(s.getsockname()[1] for s in socks))')
    echo "── serve examples/chat.yaml to web pages on $AGUI_PORT ──"
    "$BIN" serve examples/chat.yaml --addr "127.0.0.1:$A2A_PORT" \
        --agui-addr "127.0.0.1:$AGUI_PORT" --store "$work/plane.redb" \
        --policy "$work/policy.cedar" --tokens "$work/tokens.yaml" \
        >"$work/serve.log" 2>&1 &
    pid=$!
    for _ in $(seq 1 100); do
        python3 -c "import socket; socket.create_connection(('127.0.0.1', $AGUI_PORT), 0.2)" \
            2>/dev/null && break 2
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.1
    done
    grep -q 'could not bind' "$work/serve.log" && [ "$attempt" -lt 3 ] || {
        echo "FAIL: serve never came up:"; cat "$work/serve.log"; exit 1; }
done

AGUI_URL="http://127.0.0.1:$AGUI_PORT/agents/helper" ADA_TOKEN="$ADA_TOKEN" \
    EVE_TOKEN="$EVE_TOKEN" node "$work/check.mjs" || {
    echo "FAIL: the published client and the running plane disagree"
    cat "$work/serve.log"
    exit 1
}
echo "ok: the published client drove a running plane"
