# agentplane Helm chart

Install the chart from this checkout. It runs the `:full` image and exposes the A2A, MCP and operator endpoints of `agentplane serve`.

For PostgreSQL, supply a local connection from each pod to a database or proxy. For a remote database, configure the proxy to verify upstream TLS. Store the local connection URI in a private file named `store-url` with no trailing newline.

```sh
agentplane init --serve plane
kubectl create secret generic agentplane-tokens --from-file=tokens.yaml=plane/tokens.yaml
kubectl create secret generic agentplane-store --from-file=store=store-url
helm install plane deploy/helm/agentplane \
  --set-file manifest=plane/agent.yaml \
  --set-file policy=plane/policy.cedar \
  --set tokens.existingSecret=agentplane-tokens \
  --set storeSecret.existingSecret=agentplane-store
```

The PostgreSQL driver connects over a Unix socket or plaintext TCP and refuses URLs requiring TLS. With a loopback proxy, the local URI can use `127.0.0.1` and `sslmode=disable`. Keep credentials in `storeSecret`. The plain `store` value appears in pod arguments and accepts a redb path or a passwordless PostgreSQL URI.

## What it renders

- **A Deployment** running as UID 65532 with a read-only root filesystem, no
  privilege escalation and every capability dropped. The manifest and policy
  come from a ConfigMap and the token file from your Secret, both mounted
  read-only; a token is never a value and never an environment variable. The
  store's connection string comes from its Secret as `AGENTPLANE_STORE`.
- **Two Services.** One fronts A2A (`8080`) and MCP (`8081`). The operator
  listener (`9090`) — halts, cancellations, reconciliation — is on its own
  Service, always `ClusterIP`, and never on the first. With more than one
  replica the first sets `sessionAffinity: ClientIP`: a `2025-11-25` MCP
  session lives in the memory of the pod that opened it, and any other pod
  answers it `404`. Behind an ingress that hides client addresses, route on the
  `Mcp-Session-Id` header instead.
- **HTTP probes on the Agent Card**, which is served unauthenticated by design;
  the image has no shell for an exec probe.

## The rules it enforces at render time

- **More than one replica needs a Postgres store.** A redb file admits one
  writer process, so `replicas > 1` with any other `store` fails to render. A
  redb plane is rolled with `Recreate`, so the old pod releases the file before
  the new one opens it.
- **The grace period exceeds the drain.** `serve` drains for `drainSeconds` on
  `SIGTERM`; the pod gets ten seconds more, or the kubelet kills runs mid-effect
  and their effects wait for a person.
- **`tokens.existingSecret`, `manifest`, `policy` and one store are
  required** — `storeSecret.existingSecret` or `store`, not both.
- **No password in the pod's args.** A `store` of the form
  `postgres://user:password@…` fails to render.

## What it does not do

It reconciles nothing. A plane holds its declarations from start, an open run
stays pinned to the revision it began under, and a resume under another
revision is quarantined — so the only safe response to a changed manifest or
policy is a new pod: the ConfigMap's checksum is a pod annotation, and changing
either rolls the Deployment.

`serve` reads the token file and the store once, at start, and never reloads
them. The chart hashes both Secrets as the cluster holds them into a pod
annotation, so a rotation followed by `helm upgrade` rolls the Deployment; a
rotation with no upgrade needs `kubectl rollout restart deployment/<name>`.

`url` defaults to the in-cluster Service; set it, and add the external host to
`mcp.allowedHosts`, when callers reach the plane through an ingress. This setting configures the
inbound listener. To connect an outbound tool server, configure the container
with `--mcp NAME=https://host/path` and supply its optional bearer from a
Kubernetes Secret as `AGENTPLANE_MCP_TOKEN_<NAME>`. The chart has no value
for outbound server bindings.
