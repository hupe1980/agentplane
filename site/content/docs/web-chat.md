+++
title = "Web chat with AG-UI"
description = "Stream a conversation in a browser and reload the thread from the journal with the AG-UI client."
weight = 6

[extra]
search_title = "Stream AI chat in the browser with AG-UI"
group = "Start here"
+++

The [AG-UI](https://docs.ag-ui.com/spec/1.0) listener streams answers and restores a conversation from its thread ID. The browser only needs that ID and the same authenticated user to reconnect.

## Run a local chat page {#from-an-empty-folder}

Use the full CLI, OpenSSL, Node.js with npm and Python 3. In an empty directory, save the [conversation manifest](@/docs/chat.md#talk-to-it) as `helper.yaml`. Save this policy as `policy.cedar`. It lets callers with the `customer` role use the chat listener.

```cedar
permit(principal, action == Action::"agui:thread.run", resource)
when { context.roles.contains("customer") };

permit(principal, action in [Action::"run:admit", Action::"effect:perform"], resource);
```

In the first terminal, create a private token file. Copy the printed token for the local demo and leave the server running.

```sh
umask 077
TOKEN=$(openssl rand -hex 32)
printf -- '- { token: %s, actor: ada, roles: [customer] }\n' "$TOKEN" > tokens.yaml
printf '%s\n' "$TOKEN"
agentplane serve helper.yaml --store chat.redb \
  --policy policy.cedar --tokens tokens.yaml \
  --agui-addr 127.0.0.1:8090 --agui-origin http://127.0.0.1:5173
```

In a second terminal in the same directory, install the browser client. Keep `tokens.yaml` and `chat.redb` outside the directory served by the [local HTTP server](https://docs.python.org/3/library/http.server.html#command-line-interface).

```sh
mkdir web
npm install --ignore-scripts @ag-ui/client@1.0.9 zod@4.6.7 esbuild
```

Save the page as `web/index.html`.

```html
<!doctype html>
<html lang="en">
<meta charset="utf-8">
<title>Support chat</title>
<link rel="icon" href="data:,">
<ol id="log" aria-live="polite"></ol>
<form><label>Message <input required autocomplete="off"></label><button>Send</button></form>
<script type="module" src="./chat.js"></script>
</html>
```

Save the client as `chat.js` alongside `helper.yaml`. It keeps only the thread ID in session storage. Enter the demo token each time the page loads.

```js
import { HttpAgent } from "@ag-ui/client";

const form = document.querySelector("form");
const input = form.querySelector("input");
const log = document.querySelector("#log");
const stored = sessionStorage.getItem("thread");
const agent = new HttpAgent({
  url: "http://127.0.0.1:8090/agents/helper",
  headers: { Authorization: `Bearer ${prompt("Local demo token")}` },
  threadId: stored ?? crypto.randomUUID(),
});

agent.subscribe({
  onMessagesChanged() {
    log.replaceChildren(...agent.messages.map(message => {
      const row = document.createElement("li");
      row.textContent = `${message.role}: ${message.content ?? "Tool call"}`;
      return row;
    }));
  },
});

async function send() {
  input.disabled = true;
  try {
    await agent.runAgent();
  } catch (error) {
    alert(error.message);
  } finally {
    input.disabled = false;
    input.focus();
  }
}

form.onsubmit = event => {
  event.preventDefault();
  if (input.disabled) return;
  sessionStorage.setItem("thread", agent.threadId);
  agent.addMessage({ id: crypto.randomUUID(), role: "user", content: input.value });
  form.reset();
  send();
};

if (stored) send();
```

Bundle the client and serve only the two public files.

```sh
npx esbuild chat.js --bundle --format=esm --outfile=web/chat.js
python3 -m http.server 5173 --bind 127.0.0.1 --directory web
```

Open `http://127.0.0.1:5173`, send a message and reload the tab. After you reenter the token, the page displays the same thread. Open a fresh tab for a new conversation.

For deployment, authenticate users in your application and proxy calls through its backend or issue a short-lived credential accepted by your `Authenticator`. The demo token and development HTTP server are for local testing only.

## What a request does

Send `POST /agents/{agent}` with the client’s request body. The runtime examines the last user message and uses the journal as the authoritative history.

| Last user message | Result |
|---|---|
| New ID | Start a thread or append a turn. |
| Known ID | Return the thread and stream any pending answer. |
| Absent | Read the existing thread by ID. |

A retry with the same message ID starts no new turn. The server scopes each thread to its agent and authenticated caller. A user name supplied in the request body cannot change ownership.

## What the page sees

| Event or content | Visibility |
|---|---|
| Words | as they are written, on the instance that writes them; whole on another one, or when `spec.oversight` holds answers for approval |
| Tool calls | by name, and `done` or `failed` |
| Arguments, results, reasoning | never |
| `CUSTOM` event `agentplane.status` | `{"status": "waiting", "on": "approval"}` — also `time`, `event`, `authority` — then `{"status": "working"}`, and `{"status": "ended", "why": …}` with [the reason](@/docs/chat.md#when-it-ends) |
| `RUN_FINISHED` | the answer is there. The outcome is `cancelled` when somebody stopped the run first |
| `RUN_ERROR` | no answer: `failed`, `busy`, `ended`, or `draining` and `unavailable`, after which the same request works again |

Provisional text can change when a model request is retried or a tool call follows. The client applies the replacement `MESSAGES_SNAPSHOT` automatically.

If an approval is required, a separate reviewer decides on the [worklist](@/docs/operations.md). The stream continues after the decision.

## Before a run starts

| Status | Cause |
|---|---|
| `401` | no credential, or one not accepted here |
| `403` | the policy does not permit `agui:thread.run` on this agent |
| `404` | no such agent, or no such thread for this caller |
| `409` | the agent is still working on the last message, or the thread is over — start one with a new `threadId` |
| `422` | `tools`, `state`, `context` or `resume` carries something. None of them is supported, and ignoring them would look as if they were |
| `429` | a budget, or more than eight open streams for one caller |

## In your own server

```rust
let live = LiveText::new();
let runtime = builder.observe_model_streams(live.clone()).build();
let agui = AgUiServer::new(runtime, authenticator, &[&manifest])?.live(live);
let app = my_routes.nest("/agui", agui.router());
```

Needs the `ag-ui` feature. Every agent served must declare
[`spec.conversation`](@/docs/manifest.md) and provide one capability.
