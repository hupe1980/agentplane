# agentplane Helm chart

Install from the repository root with Helm, kubectl and the agentplane CLI. The chart runs `agentplane serve` using the `<appVersion>-full` image by default.

## Install with PostgreSQL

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

## Storage and replicas

| Backend | Configuration | Rollout |
|---|---|---|
| PostgreSQL | Use `storeSecret.existingSecret` for a connection string with credentials. | Multiple replicas can share the database. |
| redb | Set `store=/data/runs.redb` and `persistence.existingClaim` to an existing PVC. | One replica with `Recreate` so the old pod releases the file first. |

Choose exactly one of `store` and `storeSecret.existingSecret`. Without a persistent volume, redb uses `emptyDir` and the journal is lost when the pod is removed.

## Listeners and rollout

- A2A (8080) and MCP (8081) share a Service. The operator API (9090) has a separate `ClusterIP` Service. Restrict its network access to operators.
- Set `url` to the public A2A address and add the ingress host to `mcp.allowedHosts`. The chart does not configure outbound MCP bindings.
- With multiple replicas the public Service uses `sessionAffinity: ClientIP`. An MCP session belongs to its original pod. If an ingress hides client IPs, route on `Mcp-Session-Id` to avoid 404 responses.
- The pod runs as UID 65532 with a read-only root filesystem and all capabilities dropped. HTTP probes read the public Agent Card. The pod gets `drainSeconds` plus ten seconds to stop.

The process reads configuration and secrets at startup. Changes to the manifest or policy trigger a rollout. After rotating a Secret, run `helm upgrade` with your existing configuration or `kubectl rollout restart deployment/<name>`. Drain open work first because resuming under a different revision can quarantine a run. [Upgrade procedure](https://hupe1980.github.io/agentplane/docs/upgrading/)
