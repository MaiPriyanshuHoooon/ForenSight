import { test } from "node:test";
import assert from "node:assert/strict";
import { bubbleKind, peerKey } from "../src/modules/alt-views/chat-model.js";

test("bubble kinds and peer keys", () => {
  assert.equal(bubbleKind({ deleted: "true" }), "deleted");
  assert.equal(bubbleKind({ gps_latitude: "1", gps_longitude: "2" }), "location");
  assert.equal(bubbleKind({ attachment_names: "a.jpg" }), "attach");
  assert.equal(bubbleKind({ body: "hi" }), "text");
  assert.equal(peerKey("+1 (555) 000-0001"), peerKey("15550000001"));
});
