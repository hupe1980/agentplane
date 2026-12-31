+++
title = "Webhooks and schedules"
description = "Start runs from signed webhooks or scheduled jobs. Use event IDs to handle retries and limit starts per sender."
weight = 7

[extra]
search_title = "Start AI agents from webhooks and scheduled jobs"
group = "Start here"
+++

A trigger maps an event type to an agent. The runtime first checks for a run already waiting for the event. Otherwise a matching trigger can start a run. Reuse the same source and event ID on retries so redelivery returns the original run.

## Run a signed webhook locally {#from-an-empty-folder}

Use the full CLI, OpenSSL and curl. Save the following manifest as `digest.yaml`. It allows each sender to start five runs per hour.

```yaml
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: digest, version: "1.0.0" }
spec:
  identity: { role: Write the morning digest for the day you are given. }
  capabilities: { provides: [digest.write] }
  models:
    privileged: { provider: fake, model: echo }
  execution: { kind: completion }
  triggers:
    - event: digest.due
      rate_limit: { count: 5, window_seconds: 3600 }
  security: { max_sensitivity_egress: internal }
  budgets: { max_tokens: 20000 }
```

`policy.cedar` says who may send it, and which agent they may start:

```cedar
permit(
  principal == Subject::"clock",
  action in [Action::"webhook:event.deliver", Action::"webhook:event.start"],
  resource
);

permit(principal, action in [Action::"run:admit", Action::"effect:perform"], resource);
```

In the first terminal, generate a signing secret and a separate bearer token. Start the server on loopback. Make the same signing secret available to the sender in your second terminal through your usual secret manager.

```sh
umask 077
export AGENTPLANE_WEBHOOK_SECRET_CLOCK="whsec_$(openssl rand -base64 32)"
printf -- '- { token: %s, actor: me, roles: [] }\n' "$(openssl rand -hex 32)" > tokens.yaml

agentplane serve digest.yaml --store plane.redb \
  --policy policy.cedar --tokens tokens.yaml \
  --webhook-addr 127.0.0.1:8091 --webhook clock
```

`tick.sh` sends the event for one day, signed:

```sh
#!/bin/sh
set -eu
id="digest-${1:?which day, as YYYY-MM-DD}"
body="{\"type\":\"digest.due\",\"data\":{\"day\":\"$1\"}}"
now=$(date +%s)
key=$(printf %s "${AGENTPLANE_WEBHOOK_SECRET_CLOCK#whsec_}" | openssl base64 -d -A | od -An -v -tx1 | tr -d ' \n')
signature=$(printf %s "$id.$now.$body" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$key" -binary | openssl base64 -A)
curl -sS --fail-with-body --retry 5 --retry-connrefused "${PLANE:-http://127.0.0.1:8091}/webhooks/clock" \
  -H 'content-type: application/json' -H "webhook-id: $id" \
  -H "webhook-timestamp: $now" -H "webhook-signature: v1,$signature" -d "$body"
```

Run it twice, in a second terminal that has the same secret:

```sh
sh tick.sh 2026-01-05   # {"delivery":"started","run":"01…"}
sh tick.sh 2026-01-05   # the same run
```

## On a schedule

Use cron or your platform scheduler to send one event per occurrence. Choose an ID that identifies the scheduled occurrence, so retries use the same ID. This cron entry runs at 06:00 in the scheduler’s time zone. Configure the signing secret in the job environment.

```
0 6 * * *  sh /opt/digest/tick.sh "$(date +\%F)"
```

For Kubernetes, supply a container with the sender’s dependencies, a `digest-tick` ConfigMap containing `tick.sh` and a `digest-webhook` Secret containing `AGENTPLANE_WEBHOOK_SECRET_CLOCK`. Replace the image and service URL below. The webhook listener must be reachable from the job.

```yaml
apiVersion: batch/v1
kind: CronJob
metadata: { name: digest }
spec:
  schedule: "0 6 * * *"
  timeZone: Europe/Berlin
  jobTemplate:
    spec:
      backoffLimit: 5
      template:
        spec:
          restartPolicy: Never
          containers:
            - name: tick
              image: registry.example.com/curl-openssl:1
              command: [sh, -c, 'sh /tick/tick.sh "$(date +%F)"']
              env:
                - { name: PLANE, value: "http://agentplane:8091" }
                - { name: TZ, value: Europe/Berlin }
              envFrom: [{ secretRef: { name: digest-webhook } }]
              volumeMounts: [{ name: tick, mountPath: /tick }]
          volumes: [{ name: tick, configMap: { name: digest-tick } }]
```

A job that can be retried past midnight should be given its day, not ask for it.

## Choose an interface {#which-door}

| Sender | Interface | Event ID | Required policy actions |
|---|---|---|---|
| signs, as [Standard Webhooks](https://www.standardwebhooks.com) describes | `POST /webhooks/{name}` on `--webhook-addr` | `webhook-id` | `webhook:event.deliver` on the event's kind, `webhook:event.start` on the agent |
| holds a token | `POST /events` on `--operator-addr` | the event's `source` and `id` | `api:event.deliver`, `api:event.start` |
| is your own Rust code | `Runtime::deliver` | the event's `source` and `id` | nothing. The caller is trusted |

Send `{"type": …, "data": …}` or a [CloudEvents](https://cloudevents.io) message. For Kafka, SQS or Pub/Sub, use a bridge that posts to `/events` and preserves the original message ID.

## What a sender is told

| HTTP status | Delivery | Meaning |
|---|---|---|
| `200` | `started` | with the run's id, on every delivery of that event |
| `200` | `resumed` | a run was waiting for it, and [waiting work comes first](@/docs/plans-cases.md) |
| `200` | `buffered` | nobody declares or waits for it yet. It is kept, and listed by `GET /dead-letters` if nobody ever does |
| `200` | `duplicate` | it was delivered before |
| `401` | | the name, the signature or the time is wrong. One answer for all three |
| `403` | | the policy refuses the event or the start. An event whose start is refused is kept for a run that waits |
| `422` | | the event's data lacks what `input` points at |
| `429` | | this sender started as many runs as `rate_limit` allows. `Retry-After` says when to come back |
| `503` | | the plane is full, halted or shutting down. `Retry-After` |

Nothing is marked as done until its run is recorded. An instance that dies in
between leaves the start to the sender's next try or to the sweep, and both find
the same run.

## What the event may decide

An event is data. Its input is labelled with the sender, `peer:clock` here, and
is never trusted. So a field that
[requires a trusted source](@/docs/manifest.md#protected-fields) refuses it,
unless the grant names that sender in `allowed_sources`.

A run started this way acts under its agent's own grants and no caller's
delegation. The fields are in [`spec.triggers`](@/docs/manifest.md#triggers).
