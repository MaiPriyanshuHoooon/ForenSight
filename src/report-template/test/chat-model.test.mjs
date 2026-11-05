import { test } from "node:test";
import assert from "node:assert/strict";
import { buildThreads, indexSiblings, buildConversation, bubbleKind, hasHit, peerKey } from "../src/modules/alt-views/chat-model.js";
import { viewsFor } from "../src/modules/alt-views/registry.js";

const fact = (f, extra = {}) => ({ ModuleId: "mobile.ios", SubArtifact: "WhatsApp Messages", Fields: f, ...extra });
const entry = (f, extra) => { const x = fact(f, extra); return { fact: x, ts: Date.parse(f.timestamp_utc) }; };

test("threads group by thread_id, count deleted and hits, sort by last activity", () => {
  const t = buildThreads([
    entry({ thread_id: "a", timestamp_utc: "2026-01-02T00:00:00Z", body: "new", counterpart: "+15550001", counterpart_name: "Amy" }),
    entry({ thread_id: "a", timestamp_utc: "2026-01-01T00:00:00Z", deleted: "true", message_type: "Deleted for everyone" }, { Severity: "Medium" }),
    entry({ thread_id: "b", timestamp_utc: "2026-01-03T00:00:00Z", body: "g", chat_type: "group", chat_name: "Crew" }),
  ]);
  assert.deepEqual(t.map((x) => x.title), ["Crew", "Amy"]);
  assert.equal(t[1].del, 1);
  assert.equal(t[1].hits, 1);
  assert.equal(t[1].preview, "new");
  assert.equal(t[0].group, true);
});

test("conversation interleaves group events and 1:1 calls by time with day dividers", () => {
  const [th] = buildThreads([entry({ thread_id: "a", timestamp_utc: "2026-01-01T10:00:00Z", body: "x", counterpart: "+1 555 000 1" })]);
  const sib = indexSiblings(
    [fact({ thread_id: "a", timestamp_utc: "2026-01-01T09:00:00Z", action: "added" }, { SubArtifact: "WhatsApp Group Events" })],
    [fact({ timestamp_utc: "2026-01-02T09:00:00Z", counterpart: "+15550001" }, { SubArtifact: "WhatsApp Calls" })]);
  const items = buildConversation(th, sib, (ms) => new Date(ms).toISOString().slice(0, 10));
  assert.deepEqual(items.map((i) => i.k), ["d", "e", "m", "d", "c"]);
});

test("bubble kinds and hit detection", () => {
  assert.equal(bubbleKind({ deleted: "true" }), "deleted");
  assert.equal(bubbleKind({ gps_latitude: "1", gps_longitude: "2" }), "location");
  assert.equal(bubbleKind({ attachment_names: "a.jpg" }), "attach");
  assert.equal(bubbleKind({ body: "hi" }), "text");
  assert.equal(hasHit({ Fields: { finding_refs: "F1" } }), true);
  assert.equal(hasHit({ Fields: {} }), false);
  assert.equal(peerKey("+1 (555) 000-0001"), peerKey("15550000001"));
});

test("the chat view is registered for phone Messages and WhatsApp Messages only", () => {
  assert.equal(viewsFor("mobile.ios/whatsapp", "WhatsApp Messages")[0]?.id, "chat");
  assert.equal(viewsFor("mobile.android/comms", "Messages")[0]?.id, "chat");
  assert.equal(viewsFor("macos.artifacts", "Messages").length, 0);
});
