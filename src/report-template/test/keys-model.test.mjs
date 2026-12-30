// Keys & Secrets model: a phone report keeps wallets, seed phrases, Wi-Fi passwords, private keys and tokens, and drops drive and memory keys.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();
globalThis.window ??= { addEventListener() {}, matchMedia: () => ({ matches: false }) };
const { keysModel, wholeValue } = await import("../src/next/screens/keys.js");

const fact = (SubArtifact, Fields, extra = {}) => ({ ModuleId: "mobile.ios", SubArtifact, Fields, ...extra });
const keychainWallet = fact("Wallet Contents", { app: "Example Wallet", wallet_format: "ios_keychain", keychain_secret: "0xSYNTHETICPRIVATEKEY", decryption_source: "ios_keychain" });

test("a phone report keeps a Wallet Contents row whose secret is a keychain_secret", () => {
  const m = keysModel([keychainWallet], true);
  assert.equal(m.wallets.length, 1);
  assert.equal(m.rows, 1);
});

test("a wallet row with no secret of any kind is not listed", () => {
  const m = keysModel([fact("Wallet Contents", { app: "Example Wallet", wallet_format: "ios_keychain" })], true);
  assert.equal(m.wallets.length, 0);
});

test("a phone report still drops laptop-only key rows and keeps seed phrases and Wi-Fi passwords", () => {
  const m = keysModel([
    keychainWallet,
    fact("Seed Phrases", { seed_phrase: "synthetic words only" }),
    fact("iPhone Wi-Fi Networks", { ssid: "HomeNet", password: "pw" }),
    fact("Android Wi-Fi Networks", { ssid: "NoPw" }),
    fact("BitLocker Recovery Key", { recovery_password_present: "true", volume: "C:" }),
    fact("Recovered Encryption Keys", { key_type: "AES", unlocks: "C:" }),
  ], true);
  assert.equal(m.wallets.length, 2);
  assert.equal(m.passwords.length, 1);
  assert.equal(m.volumes.size, 0);
  assert.equal(m.other.length, 0);
});

test("on a computer report the wallet-file rows were never filtered by the phone rule", () => {
  const m = keysModel([fact("Wallet Contents", { private_keys: "k" }, { ModuleId: "crossplatform.filecategory" })], false);
  assert.equal(m.wallets.length, 1);
});

test("keys and tokens from the personal data matches are listed once per value on computers and phones; weak ones are not", () => {
  const hit = (entityType, matchedValue, confidence, path) => fact("PII Hit", { entityType, matchedValue, confidence, path }, { ModuleId: "analyzers.keywordhash" });
  const jwt = (head) => `${btoa(JSON.stringify(head))}.e30.sig`;
  const facts = [
    hit("API_KEY", "ghp_synthetic", "confirmed: x", "/a"), hit("API_KEY", "ghp_synthetic", "confirmed: x", "/b"),
    hit("CLOUD_ACCESS_KEY", "AKIASYNTHETIC", "weak: failed example"), hit("JWT", jwt({ alg: "HS256" }), null), hit("JWT", jwt({ v: "1" }), null),
    hit("PRIVATE_KEY", "-----BEGIN PRIVATE KEY-----", "confirmed"), hit("EMAIL_ADDRESS", "a@b.c", "confirmed"),
    fact("Android Wi-Fi Networks", { ssid: "NoPw" }),
  ];
  for (const phone of [true, false]) {
    const m = keysModel(facts, phone);
    assert.deepEqual([m.tokens.length, m.tokens[0].all.length, m.privates.length, m.wifiNoPw, m.rows], [2, 2, 1, 1, 3]);
  }
});

// The row title: a keychain item is called a private key only when its shape is one (64 hex, a PEM header or a WIF key); a PIN or password is a Keychain Secret.
const { mount } = await import("../src/next/screens/keys.js");
const labels = (node, out = []) => { const a = node.attributes?.["aria-label"]; if (a?.endsWith(". Open Details.")) out.push(a); (node.children ?? []).forEach((c) => labels(c, out)); return out; };
async function titlesFor(secretValue, extra = {}) {
  const host = document.createElement("div");
  const wallet = fact("Wallet Contents", { app: "Example Wallet", wallet_format: "ios_keychain", keychain_secret: secretValue, ...extra });
  mount(host, { isPhone: true, meta: {}, allFacts: async () => [wallet], openRecord() {} });
  await new Promise((r) => setTimeout(r, 0));
  return labels(host);
}

test("a keychain_secret of 64 hex characters is titled Private Key", async () => {
  assert.deepEqual(await titlesFor("a".repeat(64)), ["Private Key (Example Wallet). Open Details."]);
  assert.deepEqual(await titlesFor("0x" + "B".repeat(64)), ["Private Key (Example Wallet). Open Details."]);
});

test("a PIN-like or password-like keychain_secret is titled Keychain Secret, not Private Key", async () => {
  assert.deepEqual(await titlesFor("482913"), ["Keychain Secret (Example Wallet). Open Details."]);
  assert.deepEqual(await titlesFor("hunter2-synthetic"), ["Keychain Secret (Example Wallet). Open Details."]);
});

test("a real private_keys field is always titled Private Key", async () => {
  const host = document.createElement("div");
  mount(host, { isPhone: true, meta: {}, allFacts: async () => [fact("Wallet Contents", { app: "W", private_keys: "1234" })], openRecord() {} });
  await new Promise((r) => setTimeout(r, 0));
  assert.deepEqual(labels(host), ["Private Key (W). Open Details."]);
});

test("a cut token and a key's header line are completed from the row they were found in", () => {
  const jwt = `eyJ${"a".repeat(300)}.${"b".repeat(40)}.${"c".repeat(43)}`, pem = `-----BEGIN RSA PRIVATE KEY-----\n${"M".repeat(90)}\n-----END RSA PRIVATE KEY-----`;
  const rows = [fact("Messages", { body: `see ${jwt}, ok` }), fact("Document Content", { path: "/a", text: `x\n${pem}\ny` }), fact("Document Content", { path: "/b", text: `x\n${pem.replace(/M/g, "N")}\ny` })];
  const cut = { matchedValue: `${jwt.slice(0, 256)}…`, sourceSubArtifact: "Messages", fieldName: "body" };
  assert.equal(wholeValue(cut, rows), jwt);
  assert.equal(wholeValue({ matchedValue: "-----BEGIN RSA PRIVATE KEY-----", sourceSubArtifact: "Document Content", fieldName: "text", path: "/b", offset: "2" }, rows), pem.replace(/M/g, "N"));
  assert.equal(wholeValue(cut, []), cut.matchedValue); // the source row is not in the report
  assert.equal(wholeValue({ ...cut, fullValue: "whole" }, []), "whole");
});
