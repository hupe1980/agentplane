+++
title = "Conversations"
description = "Keep a conversation in one journaled run. Set message limits and idle timeouts and resume via A2A, HTTP or Rust."
weight = 5

[extra]
search_title = "Build a persistent chat agent in YAML"
group = "Start here"
+++

With `spec.conversation`, the agent waits for the next message in the same run after each answer. A persistent journal lets a server recover the conversation after a restart. The client sends each new message with a unique ID.

## Start a terminal chat {#talk-to-it}

Save this as `helper.yaml`. It allows up to 20 messages with a 30-minute idle timeout.

```yaml
apiVersion: agentplane.hupe1980.github.io/v1alpha1
kind: Agent
metadata: { name: helper, version: "1.0.0" }
spec:
  execution: { kind: completion }
  identity:
    role: "Help a customer with their order"
    constraints: "Short answers. Say so when you do not know."
  model: { provider: fake, model: chat-1 }
  conversation: { idle_seconds: 1800, max_messages: 20 }
  security: { max_sensitivity_egress: internal }
  budgets: { max_tokens: 50000 }
```

```sh
agentplane run helper.yaml --chat --store chat.redb
```

Press Enter to send a message. On Unix, press Ctrl-D on an empty line to finish. The fake provider echoes its input. For live answers, [configure a model and its credentials](@/docs/getting-started.md#model-credentials).

Answers go to stdout and diagnostics to stderr. This command sends two turns and closes the conversation.

```sh
printf 'one\ntwo\n' | agentplane run helper.yaml --chat
```

## Give it tools

Set `execution.kind` to `tool-calling` and [grant the tools](@/docs/manifest.md#spec-tools). The `max_turns` limit applies to each message. User input stays untrusted throughout the conversation. [Approvals](@/docs/manifest.md#spec-oversight) can pause a call or hold the reply until a reviewer decides.

## When it ends

| What happens | The run |
|---|---|
| Nobody writes for `idle_seconds` | succeeds with its last answer |
| The person ends it | succeeds with its last answer |
| `max_messages` or a budget is used up | succeeds with its last answer; a further message is told the conversation is full |
| Somebody [stops the run](@/docs/effects.md#undo-the-work-or-keep-it) | is cancelled |

Budgets count over the whole conversation, not per message. The idle time is
closed by the timer sweep that `agentplane serve` runs; an application that
embeds the crate calls `Runtime::fire_timers` or a `Scheduler`.

## Continue a conversation {#put-it-in-front-of-people}

Only the authenticated caller who started a conversation can read, continue or end it through the conversation API. If a reply is lost, resend the same message ID. The runtime treats that delivery as the same turn. A new message can be refused as busy while the previous turn runs.

| Interface | Continue | End |
|---|---|---|
| A2A | `SendMessage` with the task's `taskId`; the answer is the task's status message | `CancelTask`, which undoes the run's work, or let it go idle |
| [AG-UI](@/docs/web-chat.md), for web pages | the next user message in the thread | let it go idle |
| HTTP API | `POST /runs/{run}/messages` with `{"id": "…", "content": "…"}` | `POST /runs/{run}/end` |
| Rust | `Runtime::say(run, &Message::new(user, id, content))` | `Runtime::end_conversation(run, user)` |

`GET /runs/{run}/messages` and `Runtime::conversation` return what was said and
whose turn it is. The HTTP routes ask the policy for `api:run.message`.

In Rust, identify the caller and enable follow-up messages at admission.

```rust
let started = rt
    .start("helper", Tainted::from_source(question, SourceId::new("web")))
    .terms(RunTerms::default().admitted_by(&user).conversing(first_message_id))
    .run()
    .await?;
let talk = rt.say(started.run_id, &Message::new(&user, message_id, "And the invoice?")).await?;
println!("{:?}", talk.answer());
```

MCP clients, commissioned agents and starts without `conversing(id)` receive a single answer.

## Limitations {#what-it-does-not-do}

A conversation has one caller and requires a text response. The manifest rejects `spec.output.schema` together with `spec.conversation`. For a custom transcript or several event types, [write the loop in Rust](@/docs/cookbook.md#hold-a-conversation-in-one-run).
