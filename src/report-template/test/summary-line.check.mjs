// Run: node test/summary-line.check.mjs (self-check for summaryLine; not part of npm test)
import assert from "node:assert/strict";
import { summaryLine as s } from "../src/next/screens/constellation-headline.js";
assert.equal(s("sent the tickets for Saturday"), "sent the tickets for Saturday");
assert.equal(s("Hi Priyanshu,   see https://www.example.com/a/b?x=1 now. Bye"), "see example.com now");
assert.equal(s("Dear Customer, Rs. 5,000 debited from A/c XX1234. Avl bal 10"), "Rs. 5,000 debited from A/c XX1234");
assert.equal(s("Your OTP is 482913. Do not share it"), "Your OTP is 482913");
const long = s("Dear Customer, you have a pending request about the account that was opened last month and it needs your attention before the deadline of Rs 25,000 expires");
assert.ok(long.includes("25,000"), long);
const far = s(`Please review the very long description ${"word ".repeat(40)}and pay Rs 99,999`);
assert.ok(far.endsWith("Rs 99,999") && far.length < 120, far);
const cutOnly = s("a ".repeat(100).trim());
assert.ok(cutOnly.endsWith("…") && cutOnly.length <= 91);
assert.ok(!s("short text ok").endsWith("…"));
console.log("summaryLine ok");
