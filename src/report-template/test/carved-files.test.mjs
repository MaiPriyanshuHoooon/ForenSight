import test from "node:test";
import assert from "node:assert/strict";
import { relativeHref } from "../src/modules/ram-manifest.js";

test("relativeHref is relative, forward-slashed and encodes each segment", () => {
  assert.equal(relativeHref("carved\\1a_JPEG image.jpg"), "./carved/1a_JPEG%20image.jpg");
});
