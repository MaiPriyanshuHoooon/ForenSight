// XSS tripwire and robustness for all 16 views: target data is attacker-controlled.
import { test } from "node:test";
import assert from "node:assert/strict";
import { VIEWS, PAYLOAD, payloadFact, renderView, FIELD_KEYS, all } from "./alt-harness.mjs";
import { settle } from "./alt-fake-dom.mjs";

const ASYNC = new Set(["chat"]);
const DANGEROUS = new Set(["IMG", "SCRIPT", "IFRAME", "OBJECT", "EMBED", "LINK"]);
const MODULE = (v) => (v.id === "chat" ? "mobile.ios" : "mobile.ios");

function injected(container) {
  const bad = all(container, (n) => DANGEROUS.has(n.tagName) || Object.keys(n.attributes).some((a) => /^on/i.test(a)));
  return bad.map((n) => n.tagName);
}

for (const v of VIEWS) {
  test(`${v.id}: payload in every field renders as text, zero injected elements`, async () => {
    let sawPayloadText = false;
    for (const sub of v.subArtifacts) {
      const allFacts = [];
      for (const valid of [false, true]) for (let i = 0; i < 2; i++) allFacts.push(payloadFact(sub, valid, MODULE(v), i));
      const { container, dispose } = renderView(v, { rows: allFacts, allFacts, subArtifact: sub, moduleId: MODULE(v), renderAll: true });
      if (ASYNC.has(v.id)) await settle(80);
      assert.deepEqual(injected(container), [], `${v.id} / ${sub}`);
      if (container.textContent.includes(PAYLOAD)) sawPayloadText = true;
      dispose?.();
    }
    // day-timeline draws canvas only; every other view must show attacker text as text
    if (v.id !== "day-timeline") assert.ok(sawPayloadText, `${v.id} never displayed the payload as text`);
  });
}

const plausible = (sub, i) => {
  const F = {};
  const day = `2026-0${1 + (i % 9)}-${String(1 + (i % 27)).padStart(2, "0")}`;
  for (const k of FIELD_KEYS) F[k] = /(_utc|_time|timestamp|_at$|date|^day|^start|first_|last_|visited|created|modified|^when$)/i.test(k) ? `${day}T0${i % 10}:${String(i % 60).padStart(2, "0")}:00Z` : `${k}-${i % 400}`;
  F.pid = String(i); F.ppid = String(i > 0 ? Math.floor((i - 1) / 8) : 0); F.thread_id = `t${i % 50}`;
  return { ModuleId: "mobile.ios", SubArtifact: sub, Fields: F };
};

for (const v of VIEWS) {
  test(`${v.id}: renders with empty rows, bare facts, and 5,000 rows without throwing`, { timeout: 60000 }, async () => {
    for (const sub of v.subArtifacts) {
      const variants = [
        [], // no rows
        [{ ModuleId: "mobile.ios", SubArtifact: sub, Fields: {} }, { ModuleId: "mobile.ios", SubArtifact: sub }], // every optional field missing, Fields absent
        Array.from({ length: sub === v.subArtifacts[0] ? 5000 : 50 }, (_, i) => plausible(sub, i)),
      ];
      for (const rows of variants) {
        const { container, dispose } = renderView(v, { rows, subArtifact: sub, moduleId: "mobile.ios" });
        if (ASYNC.has(v.id)) await settle(rows.length > 1000 ? 400 : 60);
        assert.ok(container.children.length >= 0);
        dispose?.();
      }
    }
  });
}
