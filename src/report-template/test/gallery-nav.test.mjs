// Pins the lightbox photo order (strip first, then the next card, stop at the ends) and the card strip list.
import test from "node:test";
import assert from "node:assert/strict";
import { installDomStub } from "./dom-stub.mjs";
installDomStub(); globalThis.window ??= { addEventListener() {}, matchMedia: () => ({ matches: false }) };
const { flatPhotos, indexOfPhoto, stepIndex, stepCard, photosOf, coverIndex } = await import("../src/next/views/gallery-nav.js");
const { galleryTiles } = await import("../src/next/screens/gallery-model.js");

const pic = (n) => ({ F: { ThumbnailFile: `thumbs/${n}.jpg` }, file: `${n}.png`, path: `/x/${n}.png` });
const A = { x: pic("a").F, strip: [pic("a"), pic("b"), pic("c")] }, B = { x: pic("d").F, file: "d.png" }, C = { x: pic("e").F, strip: [pic("e"), pic("f")] };

test("order is the open card's photos, then the next card's, in the shown order", () => {
  const flat = flatPhotos([A, B, C]);
  assert.deepEqual(flat.map((z) => z.pic.file), ["a.png", "b.png", "c.png", "d.png", "e.png", "f.png"]);
  assert.equal(indexOfPhoto(flat, C, 1), 5);
  assert.equal(indexOfPhoto(flat, A, 1), 1);
});

test("a card with no strip is one photo, its cover", () => {
  assert.equal(photosOf(B).length, 1);
  assert.equal(photosOf(B)[0].F, B.x);
});

test("stepping stops at both ends", () => {
  assert.equal(stepIndex(6, 0, -1), 0);
  assert.equal(stepIndex(6, 5, 1), 5);
  assert.equal(stepIndex(6, 2, 1), 3);
});

test("the cover index finds the headline picture inside the strip", () => {
  assert.equal(coverIndex({ x: pic("b").F, strip: A.strip }), 1);
});

test("a value seen in three photos lists all three, with their source paths", () => {
  const h = (p, f) => ({ ModuleId: "m", SubArtifact: "PII Hit", Severity: "High", Fields: { entityType: "EMAIL", matchedValue: "a@b.c", path: p, ThumbnailFile: f } });
  const { tiles } = galleryTiles([h("/x/1.png", "thumbs/1.jpg"), h("/x/2.png", "thumbs/2.jpg"), h("/x/3.png", "thumbs/3.jpg")]);
  assert.equal(tiles.length, 1);
  assert.deepEqual(photosOf(tiles[0]).map((e) => e.path), ["/x/1.png", "/x/2.png", "/x/3.png"]);
});

test("arrows jump to the next fact's cover, never through the same fact's other photos", () => {
  const flat = flatPhotos([A, B, C]);
  assert.equal(flat[stepCard(flat, 1, 1)].card, B);   // from A's 2nd photo straight to B
  assert.equal(flat[stepCard(flat, indexOfPhoto(flat, B, 0), 1)].card, C);
  assert.equal(stepCard(flat, indexOfPhoto(flat, C, 1), 1), indexOfPhoto(flat, C, 1));   // stops at the last fact
  assert.equal(flat[stepCard(flat, indexOfPhoto(flat, B, 0), -1)].card, A);
});
