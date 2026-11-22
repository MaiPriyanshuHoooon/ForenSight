// summaryLine: the one plain line a content label shows for a message or note body.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();
const { summaryLine: s } = await import("../src/next/screens/constellation-headline.js");

test("short text passes through; greetings and links are dropped", () => {
  assert.equal(s("sent the tickets for Saturday"), "sent the tickets for Saturday");
  assert.equal(s("Hi Priyanshu,   see https://www.example.com/a/b?x=1 now. Bye"), "see example.com now");
  assert.ok(!s("short text ok").endsWith("\u2026"));
});

test("bank and code messages keep the amount and the number, drop the boilerplate", () => {
  assert.equal(s("Dear Customer, Rs. 5,000 debited from A/c XX1234. Avl bal 10"), "Rs. 5,000 debited from A/c XX1234");
  assert.equal(s("Your OTP is 482913. Do not share it"), "Your OTP is 482913");
});

test("long text keeps the figure that matters; text with none is cut with an ellipsis", () => {
  const long = s("Dear Customer, you have a pending request about the account that was opened last month and it needs your attention before the deadline of Rs 25,000 expires");
  assert.ok(long.includes("25,000"), long);
  const far = s(`Please review the very long description ${"word ".repeat(40)}and pay Rs 99,999`);
  assert.ok(far.endsWith("Rs 99,999") && far.length < 120, far);
  const cutOnly = s("a ".repeat(100).trim());
  assert.ok(cutOnly.endsWith("\u2026") && cutOnly.length <= 91);
});

test("amounts without a symbol, Indian grouping and USD/EUR/GBP/AED prefixes are never the cut part", () => {
  const pad = "word ".repeat(30);
  for (const fig of ["1,23,45,678.90", "25,000", "USD 1,250.50", "AED 4,500", "EUR 99", "GBP 12,000"]) {
    const out = s(`Please review the very long description ${pad}and then pay ${fig}`);
    assert.ok(out.endsWith(fig), out);
    assert.ok(s(`Dear Customer, your statement is ready ${pad}total ${fig} due`).includes(fig));
  }
});
