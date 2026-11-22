// Pins the Gallery model: one tile per matched value, the strip holds every picture it was seen in.
import { installDomStub } from "./dom-stub.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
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
  const strip = JSON.stringify([{ path: "/x/s1.png", file: "thumbs/s1.jpg", w: 10, h: 20 }, { path: "/x/s2.png", file: "thumbs/s2.jpg", w: 10, h: 20 }]);
  const { tiles } = galleryTiles([hit({ path: "/x/a.png", alsoFoundAt: "/x/b.png; /x/c.png", pathCount: "7", ThumbnailStrip: strip })]);
  assert.equal(tiles.length, 1);
  assert.equal(tiles[0].img, true);
  assert.equal(tiles[0].x.ThumbnailFile, "thumbs/s1.jpg");
  assert.equal(tiles[0].photos, 2);
  assert.equal(tiles[0].places, 1);   // copies belong to their own picture, the cover has none
  assert.equal(tiles[0].strip[0].file, "s1.png");
});

test("a picture present as headline and in the strip is listed once", () => {
  const strip = JSON.stringify([{ path: "/x/one.png", file: "thumbs/1.jpg", w: 1, h: 1 }]);
  const { tiles } = galleryTiles([hit({ path: "/x/one.png", ThumbnailFile: "thumbs/1.jpg", ThumbnailStrip: strip })]);
  assert.equal(tiles[0].strip.length, 1);
});

test("a fact with no picture is no tile", () => {
  assert.equal(galleryTiles([hit({})]).tiles.length, 0);
});

const sample = new URL("./fixtures/thumbnail-strip.sample.json", import.meta.url);
test("a real C# ThumbnailStrip sample builds a strip", { skip: existsSync(sample) ? false : "test/fixtures/thumbnail-strip.sample.json not written yet by the C# side" }, () => {
  const j = JSON.parse(readFileSync(sample, "utf8"));
  const { tiles } = galleryTiles([hit({ ThumbnailStrip: JSON.stringify(j) })]);
  assert.equal(tiles.length, 1);
  assert.equal(tiles[0].strip.length, j.length);
  assert.equal(tiles[0].strip[0].file, j[0].path.split("/").pop());
  assert.match(tiles[0].strip[0].F.ThumbnailFile, /^thumbs\//);
});
