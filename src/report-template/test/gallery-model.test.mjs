// Pins the Gallery model: one tile per matched value, the strip holds every picture it was seen in.
import { installDomStub } from "./dom-stub.mjs";
import test from "node:test";
import assert from "node:assert/strict";
installDomStub(); globalThis.window ??= { addEventListener() {}, matchMedia: () => ({ matches: false }) };
const { galleryTiles } = await import("../src/next/screens/gallery-model.js");

const hit = (F) => ({ ModuleId: "analyzers.keywordhash", SubArtifact: "PII Hit", Severity: "High", Fields: { entityType: "EMAIL", matchedValue: "a@b.c", sourceModuleId: "crossplatform.contentextraction", ...F } });

test("the same value in two pictures is one tile with a two-picture strip", () => {
  const { tiles } = galleryTiles([hit({ path: "/x/one.png", ThumbnailFile: "thumbs/1.jpg" }), hit({ path: "/x/two.png", ThumbnailFile: "thumbs/2.jpg" })]);
  assert.equal(tiles.length, 1);
  assert.equal(tiles[0].strip.length, 2);
  assert.equal(tiles[0].photos, 2);
});

test("a record with only a ThumbnailStrip still makes a tile, covered by its first picture", () => {
  const strip = JSON.stringify([{ path: "thumbs/s1.jpg", file: "s1.png", w: 10, h: 20 }, { path: "thumbs/s2.jpg", file: "s2.png", w: 10, h: 20 }]);
  const { tiles } = galleryTiles([hit({ pathCount: "7", ThumbnailStrip: strip })]);
  assert.equal(tiles.length, 1);
  assert.equal(tiles[0].img, true);
  assert.equal(tiles[0].x.ThumbnailFile, "thumbs/s1.jpg");
  assert.equal(tiles[0].photos, 2);
  assert.equal(tiles[0].places, 7);
});

test("a picture present as headline and in the strip is listed once", () => {
  const strip = JSON.stringify([{ path: "thumbs/1.jpg", file: "one.png", w: 1, h: 1 }]);
  const { tiles } = galleryTiles([hit({ path: "/x/one.png", ThumbnailFile: "thumbs/1.jpg", ThumbnailStrip: strip })]);
  assert.equal(tiles[0].strip.length, 1);
});

test("a fact with no picture is no tile", () => {
  assert.equal(galleryTiles([hit({})]).tiles.length, 0);
});
