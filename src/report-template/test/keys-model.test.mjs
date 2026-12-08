// Keys & Secrets model: a phone report keeps wallet rows (iPhone keychain secrets included), seed phrases and Wi-Fi passwords, and nothing else.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";

installDomStub();
globalThis.window ??= { addEventListener() {}, matchMedia: () => ({ matches: false }) };
const { keysModel } = await import("../src/next/screens/keys.js");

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
