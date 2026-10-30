import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();
globalThis.window ??= { addEventListener() {}, matchMedia: () => ({ matches: false }) };

const { buildPhoneDataset, pkey, parseMoney, senderLabel } = await import("../src/modules/phone-data.js");
const { graphOf } = await import("../src/modules/phone-network.js");

const f = (sub, Fields, mod = "mobile.ios") => ({ ModuleId: mod, SubArtifact: sub, Fields });
const call = (t, who, o = {}) => f("Call Log", { timestamp_utc: t, direction: "incoming", counterpart: who, counterpart_name: null, duration_seconds: "60", app: "Phone", ...o });
const msg = (t, who, body, o = {}) => f("Messages", { timestamp_utc: t, direction: "incoming", counterpart: who, body, ...o });
const FACTS = [
  f("Contacts", { name: "Asha Rao", phone_numbers: "+91 98765 43210; 080-1234" }),
  call("2026-03-01T02:30:00Z", "09876543210"), // saved by last 10 digits, night
  call("2026-03-01T14:00:00Z", "+919876543210", { app: "WhatsApp", direction: "outgoing", duration_seconds: "120" }),
  call("2026-03-02T03:00:00Z", "+15550001111", { direction: "missed", duration_seconds: "0" }), // unsaved, night
  call("2026-03-03T10:00:00Z", "+15550001111", { app: "Instagram" }),
  msg("2026-03-01T09:00:00Z", "+919876543210", "hello"),
  msg("2026-03-04T09:00:00Z", "VK-HDFCBK-S", "Rs.5,000.00 debited from a/c XX1234 to ZOMATO on 04-03-26 UPI Ref 99"),
  msg("2026-03-04T09:05:00Z", "VK-HDFCBK-S", "Rs.5,000.00 debited from a/c XX1234 to ZOMATO on 04-03-26 UPI Ref 99"), // duplicate within 15 min
  msg("2026-03-05T09:00:00Z", "AX-HDFCBK", "Rs 1,250 credited to your a/c XX1234 by UPI"),
  msg("2026-03-06T09:00:00Z", "VK-HDFCBK-S", "Your OTP is 123456 for a/c login"), // never money
];

test("people are labelled by saved name, else the raw number", () => {
  const ds = buildPhoneDataset(FACTS);
  const asha = ds.PP.find((p) => p.saved), other = ds.PP.find((p) => !p.saved);
  assert.equal(asha.l, "Asha Rao");
  assert.equal(ds.PP.filter((p) => p.name === "Asha Rao").length, 1, "09876543210 and +919876543210 are one person");
  assert.equal(other.l, "+15550001111");
  assert.ok(ds.PP.every((p) => p.l === (p.name || p.raw)));
});

test("channels come from the data and messages are the SMS channel", () => {
  const ds = buildPhoneDataset(FACTS);
  assert.deepEqual(ds.CH, ["Phone", "WhatsApp", "Instagram"]);
  assert.equal(ds.EV.filter((e) => e.m).length, 1);
  assert.equal(ds.EV.find((e) => e.m).ch, ds.SMS);
});

test("night calls: 00:00 to 05:59 local, calls only", () => {
  const ds = buildPhoneDataset(FACTS);
  assert.equal(ds.CALLS.filter((e) => e.hr < 6).length, 2);
  assert.equal(ds.ST.reduce((s, x) => s + x.night, 0), 2);
});

test("money totals: debit once (duplicate dropped), credit once, OTP never", () => {
  const ds = buildPhoneDataset(FACTS);
  const out = ds.TX.filter((x) => x.k === "o"), inn = ds.TX.filter((x) => x.k === "i");
  assert.equal(out.length, 1); assert.equal(out[0].a, 5000); assert.equal(out[0].p, "ZOMATO");
  assert.equal(inn.length, 1); assert.equal(inn[0].a, 1250);
  assert.equal(ds.TX.length, 2);
  assert.equal(out[0].b, "HDFCBK", "money belongs to the sender id, operator prefix and suffix dropped");
});

test("flow and ego draw the same people, channels and call totals", () => {
  const ds = buildPhoneDataset(FACTS), all = () => true;
  const a = graphOf(ds, all, 1, "flow"), b = graphOf(ds, all, 1, "ego");
  const ids = (g) => g.nodes.map((n) => n.id).sort();
  assert.deepEqual(ids(a), ids(b));
  const sumOf = (g, kind) => g.links.filter((l) => l.kind === kind).reduce((s, l) => s + l.n, 0);
  assert.equal(sumOf(a, "cp"), ds.CALLS.length);
  assert.equal(sumOf(a, "cp"), sumOf(b, "cp"));
  assert.equal(sumOf(a, "mc"), sumOf(b, "mc"));
  assert.equal(a.nodes.filter((n) => n.ch != null).length, 3, "each channel is its own node");
  // a filter reaches both layouts alike
  const noWa = (e) => e.ch !== 1;
  assert.deepEqual(ids(graphOf(ds, noWa, 1, "flow")), ids(graphOf(ds, noWa, 1, "ego")));
  assert.equal(graphOf(ds, noWa, 1, "ego").nodes.filter((n) => n.ch != null).length, 2);
});

test("helpers: identity keys, sender labels, amounts", () => {
  assert.equal(pkey("+91 98765-43210"), pkey("09876543210"));
  assert.equal(pkey("VK-HDFCBK"), "S:VK-HDFCBK");
  assert.equal(senderLabel("VK-HDFCBK-S"), "HDFCBK");
  assert.equal(parseMoney("Get 50% cashback offer on your a/c"), null);
  assert.equal(parseMoney("Rs. 99 debited from a/c 1 at SHOP on x").kind, "debit");
});

test("a scan with no calls or messages has no dataset", () => {
  assert.equal(buildPhoneDataset([f("Device", {})]).empty, true);
});

test("every number a card's header stats or legend shows carries hover details", async () => {
  const { stats, legend } = await import("../src/modules/phone-viz-kit.js");
  const tipOf = (n) => n.getAttribute?.("data-tip") ?? n.dataset?.tip;
  const s = stats([[57, "night calls", "v"], [3, "people"]]);
  assert.equal(s.children.length, 4);
  for (const n of s.children) assert.ok(JSON.parse(tipOf(n))[1].length, "stat without a tip");
  const l = legend([["red", "Everyone else", 12], ["blue", "Saved contact"]]);
  assert.deepEqual(JSON.parse(tipOf(l.children[0])), ["Everyone else", [["Count", "12"]]]);
  assert.equal(tipOf(l.children[1]) ?? null, null);
});
