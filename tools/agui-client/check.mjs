// The published AG-UI client against a running plane: a conversation, a
// reload in the middle of an answer, and somebody else's thread.
import assert from "node:assert/strict";
import { HttpAgent } from "@ag-ui/client";

const { AGUI_URL, ADA_TOKEN, EVE_TOKEN } = process.env;

const open = (token, threadId, initialMessages = []) =>
  new HttpAgent({
    url: AGUI_URL,
    headers: { Authorization: `Bearer ${token}` },
    threadId,
    initialMessages,
  });
const say = (agent, id, content) => agent.addMessage({ id, role: "user", content });
const roles = (agent) => agent.messages.map((m) => m.role).join(" ");

const page = open(ADA_TOKEN, "t-1");
say(page, "m-1", "where is my order?");
await page.runAgent();
assert.equal(roles(page), "user assistant");
assert.match(page.messages[1].content, /where is my order/);
say(page, "m-2", "and the invoice?");
await page.runAgent();
assert.equal(roles(page), "user assistant user assistant");
console.log("ok: two turns through the published client");

const bare = open(ADA_TOKEN, "t-1");
await bare.runAgent();
assert.deepEqual(bare.messages, page.messages);
const stored = open(ADA_TOKEN, "t-1", structuredClone(page.messages));
await stored.runAgent();
assert.deepEqual(stored.messages, page.messages);
console.log("ok: a reload, with stored messages and with none, is the same thread");

const lost = open(ADA_TOKEN, "t-2");
say(lost, "m-1", "are you there?");
lost.runAgent().catch(() => {});
await new Promise((resolve) => setTimeout(resolve, 5));
lost.abortRun();
const back = open(ADA_TOKEN, "t-2", structuredClone(lost.messages.slice(0, 1)));
await back.runAgent();
assert.equal(roles(back), "user assistant");
console.log("ok: a page that left in the middle comes back to the answer");

const quiet = console.error;
console.error = () => {};
await assert.rejects(open(EVE_TOKEN, "t-1").runAgent(), /404/);
await assert.rejects(open("nobody", "t-1").runAgent(), /401/);
console.error = quiet;
console.log("ok: somebody else's thread does not exist");
