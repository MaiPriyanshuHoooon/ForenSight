// Headless harness: stubs ctx, renders every batch-B view over a synthetic fixture, exposes results on window.__result.
import fixture from "./batch-b-fixture.json";
import { view as recents } from "../src/modules/alt-views/recents.js";
import { view as groupRoster } from "../src/modules/alt-views/group-roster.js";
import { view as reader } from "../src/modules/alt-views/reader.js";
import { view as appShelf } from "../src/modules/alt-views/app-shelf.js";
import { view as deviceShelf } from "../src/modules/alt-views/device-shelf.js";
import { view as startupBoard, columnOf } from "../src/modules/alt-views/startup-board.js";
import { view as calendar } from "../src/modules/alt-views/calendar-heatmap.js";
import { view as hits } from "../src/modules/alt-views/hits-in-context.js";

const errors = [];
window.addEventListener("error", (e) => errors.push(String(e.message)));
window.addEventListener("unhandledrejection", (e) => errors.push(String(e.reason)));

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => "&#" + c.charCodeAt(0) + ";");
// Slicing stand-in for the real virtual list.
const virtualList = (c, items, renderItem) => { items.slice(0, 200).forEach((it, i) => c.append(renderItem(it, i))); };

const opened = [];
const out = document.getElementById("out");
const result = {};
const all = fixture;
for (const v of [recents, groupRoster, reader, appShelf, deviceShelf, startupBoard, calendar, hits]) {
  const sec = document.createElement("section");
  const h = document.createElement("h2"); h.textContent = v.id;
  sec.append(h); out.append(sec);
  for (const sub of v.subArtifacts) {
    const box = document.createElement("div");
    sec.append(box);
    const rows = all.filter((f) => f.SubArtifact === sub);
    if (!rows.length) continue;
    const ctx = { rows, subArtifact: sub, moduleId: rows[0].ModuleId, allFacts: all, openRecord: (f) => opened.push(f.SubArtifact), esc, virtualList };
    try {
      const dispose = v.render(box, ctx);
      result[v.id + "/" + sub] = { nodes: box.querySelectorAll("*").length, text: box.textContent.length };
      // Click the first activatable item to prove the drawer hook fires.
      const it = box.querySelector(".abb-item"); if (it) it.click();
      void dispose;
    } catch (e) { errors.push(v.id + "/" + sub + ": " + e.stack); }
  }
}
// XSS probe: payload in fixture must appear as text, never as an element.
result.injectedElements = document.querySelectorAll("img[src=x], script.pwn, .pwn").length;
result.columns = all.filter((f) => startupBoard.subArtifacts.includes(f.SubArtifact)).map((f) => f.SubArtifact + ":" + columnOf(f));
result.opened = opened.length;
result.errors = errors;
window.__result = result;
document.title = "done";
