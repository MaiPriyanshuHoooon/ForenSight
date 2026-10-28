// Communications: both panes share one height and scroll; calls are linked to the Call Log page, not copied.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub, findAll } from "./dom-stub.mjs";

installDomStub();
const { renderCommunications } = await import("../src/modules/phone.js");

const fact = (sub, f) => ({ ModuleId: "mobile.ios", SubArtifact: sub, Fields: { counterpart: "+919800000000", timestamp_utc: "2026-10-28T15:08:18Z", direction: "incoming", ...f } });

test("conversation list and thread pane have the same fixed height and scroll", () => {
  const c = document.createElement("div");
  renderCommunications(c, { facts: [fact("Messages", { thread_id: "1", body: "hi", app: "SMS" })] });
  const panes = findAll(c, "div").filter((d) => /glass-card/.test(d.className ?? "") && /lg:h-\[640px\]/.test(d.className ?? ""));
  assert.equal(panes.length, 2);
  assert.ok(panes.every((p) => /overflow-y-auto/.test(p.className)));
});

test("calls are a link to the Call Log page, not a second table", () => {
  const c = document.createElement("div");
  renderCommunications(c, { facts: [fact("Call Log", { app: "Phone", duration_seconds: "30" })] });
  assert.equal(findAll(c, "table").length, 0);
  const link = findAll(c, "a").find((a) => /Call Log/.test(a.textContent ?? ""));
  assert.ok(link);
  assert.match(String(link.href ?? link.getAttribute("href")), /^#sub-mobile-ios-call-log$/);
});
