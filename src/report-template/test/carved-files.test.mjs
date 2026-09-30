import test from "node:test";
import assert from "node:assert/strict";
import { isCarvedRecoverySubArtifact, fmtSize } from "../src/modules/carved-files.js";
import { relativeHref } from "../src/modules/ram-manifest.js";

test("only crossplatform.carving Recovered * groups take the carved view", () => {
  assert.equal(isCarvedRecoverySubArtifact("crossplatform.carving", "Recovered Pictures"), true);
  assert.equal(isCarvedRecoverySubArtifact("crossplatform.carving", "Carving Summary"), false);
  assert.equal(isCarvedRecoverySubArtifact("other.module", "Recovered Pictures"), false);
});

test("relativeHref is relative, forward-slashed and encodes each segment", () => {
  assert.equal(relativeHref("carved\\1a_JPEG image.jpg"), "./carved/1a_JPEG%20image.jpg");
  assert.equal(fmtSize("2048"), "2.0 KiB");
  assert.equal(fmtSize("x"), null);
});
