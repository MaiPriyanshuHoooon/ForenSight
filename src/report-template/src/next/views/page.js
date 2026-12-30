// Sub-artifact page: title row with description and view switcher, notices, filters. Falls back to the modern table.
import "./views.css";
import "./archetypes.css";
import { el, icon, seg, sevPill } from "./ui.js";
import { fmtN } from "../../modules/dom.js";
import { highestSeverityTier } from "../../modules/theme.js";
import briefs from "../../modules/sub-artifact-briefs.json";
import { mountTable, hasLandTarget } from "./table.js";
import { MERGED_HIT_SUBS } from "../screens/gallery-model.js";
import { archetypeFor } from "./registry.js";
import { withToc } from "./toc.js";
import { HIT_SUBS, hitsOf, imageFactsOf, mountHitsGallery } from "./archetypes/hits-gallery.js";
import { displayName, reasonText } from "../shell/names.js";

const plural = (n) => `${fmtN(n)} ${n === 1 ? "artifact" : "artifacts"}`;
const title = (t) => String(t).replace(/[_-]+/g, " ").replace(/^./, (c) => c.toUpperCase());
const MAX_ROWS = 1_200_000; // rows held at once: past this, loading a part releases the parts before it
const chosen = new Map(); // remembered View/Table choice per sub-artifact for this session

const briefOf = (sub) => (Object.hasOwn(briefs, sub) ? briefs[sub] : null);
const note = (kind, ico, ...kids) => el("div", { class: `vw-note ${kind}`, role: "status" }, [icon(ico, 16), el("div", {}, kids)]);

export function mountSubArtifact(host, app, moduleId, subArtifact) {
  host.replaceChildren();
  const mod = app.modules?.find((m) => m.Id === moduleId);
  const stat = app.index?.get(moduleId)?.get(subArtifact);
  const page = el("div", { class: "vw-page" });
  host.appendChild(page);
  const parts = { destroy: [] };
  let dead = false;

  const head = el("div", { class: "vw-head" }, [
    el("div", {}, [el("div", { class: "vw-crumb" }, mod?.DisplayName ?? moduleId), el("h1", { title: subArtifact }, displayName(subArtifact)), ...(briefOf(subArtifact)?.summary ? [el("p", { class: "vw-sub" }, briefOf(subArtifact).summary)] : [])]),
    el("div", { class: "vw-head-r" }, [el("span", { class: "vw-count" }, stat ? plural(stat.count) : "")]),
  ]);
  const tools = el("div", { class: "vw-viewbar no-print" }); // search and download (or the noise toggle) on one line above the content; hidden when empty
  page.append(head, el("p", { class: "vw-status" }, "Loading artifacts…"));

  const more = app.overflowOf?.(moduleId, subArtifact) ?? [];
  let extra = [], from = 0, next = 0; // loaded on-demand rows, and which parts they came from
  // loads the next part (or every part left), then draws the page again with the added rows
  const loadMore = async (all, base) => {
    let rows = extra.reduce((n, l) => n + l.length, base);
    do {
      if (extra.length && rows + more[next].count > MAX_ROWS) { extra = []; from = next; rows = base; }
      const l = await more[next].load(); if (dead) return;
      extra.push(l); rows += l.length; next++;
    } while (all && next < more.length);
    await draw();
  };

  const draw = async () => {
    let facts;
    try { facts = await app.subFacts(moduleId, subArtifact); }
    catch (err) {
      if (dead) return;
      page.replaceChildren(head, note("bad", "warn", el("b", {}, "Unable to load this artifact type. "), `The report data for ${mod?.DisplayName ?? moduleId} is damaged (${err?.message ?? err}). The full record is in facts.json.`));
      return;
    }
    if (dead) return;
    const base = facts.length;
    if (extra.length) facts = [facts, ...extra].flat();
    parts.destroy.splice(0).forEach((f) => f());
    [...page.children].forEach((n) => { if (n !== head) n.remove(); }); // the head stays in place, so its entrance does not restart
    const right = head.querySelector(".vw-head-r");
    const count = right.querySelector(".vw-count");
    right.replaceChildren(count);
    const mergedSub = moduleId === "analyzers.keywordhash" && MERGED_HIT_SUBS.has(subArtifact);   // merged rows: one per value, the raw hit count is shown beside it
    count.textContent = mergedSub ? `${plural(facts.length)}${stat && stat.count > facts.length ? ` from ${fmtN(stat.count)} matches` : ""}` : `${plural(facts.length)}${stat && stat.count > facts.length ? ` of ${fmtN(stat.count)}` : ""}`;
    if (facts.some((f) => f.Severity != null)) right.prepend(sevPill(highestSeverityTier(facts)));
    if (mod?.NotRun) page.appendChild(note("warn", "warn", el("b", {}, "Not run: "), mod.IncompleteReason ? reasonText(mod).replace(/^./, (x) => x.toLowerCase()) : "nothing was collected for this artifact type."));
    else if (mod?.IncompleteReason) page.appendChild(note("warn", "warn", el("b", {}, "Completed with errors: "), reasonText(mod)));
    const tr = app.truncationOf?.(moduleId, subArtifact);
    if (more.length) page.appendChild(moreNote(facts.length, tr?.Total ?? facts.length, base));
    else if (tr && tr.Total > tr.Carried) page.appendChild(note("warn", "warn", el("b", {}, `Showing ${fmtN(tr.Carried)} of ${fmtN(tr.Total)} artifacts. `), `The other ${fmtN(tr.Total - tr.Carried)} are in facts.json.`));

    if (facts.length === 0) {
      if (!mod?.NotRun) page.appendChild(el("div", { class: "vw-empty" }, [el("p", {}, "No artifacts recorded.")])); // the Not run note above already covers it
      return;
    }

    page.appendChild(tools);
    const stage = el("div", {});
    const arche = await archetypeFor(moduleId, subArtifact, facts).catch(() => null);
    const noiseN = facts.filter((f) => f.Fields?.noise_class).length;
    let showNoise = false;
    const noiseCb = el("input", { type: "checkbox", "aria-label": "Show artifacts excluded as system activity" });
    const noiseToggle = el("label", { class: "vw-noise no-print" }, [noiseCb, `Show ${fmtN(noiseN)} excluded as system activity`]);
    noiseCb.addEventListener("change", () => { showNoise = noiseCb.checked; show("view"); });
    // archetype views get the default (noise-hidden) set; the table applies the same rule itself, with search overriding it
    const ctxOf = () => ({ facts: showNoise || !noiseN ? facts : facts.filter((f) => !f.Fields?.noise_class), subArtifact, moduleId, mod, stat });
    let current = null, galleryFacts = facts;
    const show = async (which) => {
      current?.destroy?.(); stage.replaceChildren(); current = null;
      if (which === "gallery") {
        tools.replaceChildren();
        try { current = mountHitsGallery(stage, app, galleryFacts); } catch (e) { stage.appendChild(note("bad", "warn", el("b", {}, "Unable to draw the gallery. "), String(e?.message ?? e))); }
      } else if (which === "view" && arche) {
        tools.replaceChildren(...(noiseN ? [noiseToggle] : []));
        try { current = arche.mod.mount(stage, app, ctxOf()); }
        catch (e) { stage.appendChild(note("bad", "warn", el("b", {}, "Unable to draw this view. "), String(e?.message ?? e))); current = null; }
      } else current = mountTables(stage, app, subArtifact, facts, tools);
    };
    const isHitSub = HIT_SUBS.has(subArtifact), imgFacts = imageFactsOf(facts);
    const gallery = (isHitSub && hitsOf(facts).length > 0) || imgFacts.length > 0; // every Medium+ hit as a tile; any other sub-artifact carrying pictures gets a Photos gallery
    galleryFacts = isHitSub ? facts : imgFacts;
    if (arche || gallery) {
      const dflt = !isHitSub && imgFacts.length ? "gallery" : arche ? "view" : "table", start = document.documentElement.dataset.printMode === "complete" || hasLandTarget(subArtifact) ? "table" : (chosen.get(subArtifact) ?? dflt); // a complete-record exhibit prints the full table, as main does
      const s = seg([...(arche ? [{ key: "view", label: arche.label }] : []), ...(gallery ? [{ key: "gallery", label: isHitSub ? "Matches Gallery" : "Photos" }] : []), { key: "table", label: "Table" }], start, (k) => { chosen.set(subArtifact, k); show(k); }, "Show As");
      right.appendChild(s.node); // the view switcher sits in the title row
      await show(start);
    } else await show("table");
    const lay = withToc(stage); // right-hand "On this page" index appears when the view draws 3 or more sections
    page.appendChild(lay.node); lay.scan();
    parts.destroy.push(() => current?.destroy?.(), lay.destroy);
  };

  function moreNote(shown, total, base) {
    const done = next >= more.length, left = more.slice(next).reduce((n, p) => n + p.count, 0);
    const btn = (label, all) => el("button", { type: "button", class: "btn", onClick: (e) => {
      box.querySelectorAll("button").forEach((b) => { b.disabled = true; }); e.currentTarget.textContent = "Loading…";
      setTimeout(() => loadMore(all, base).catch((err) => { if (!dead) box.replaceWith(note("bad", "warn", el("b", {}, "Unable to load more artifacts. "), `The full record is in facts.json. ${err?.message ?? err}`)); }), 30); // lets the button repaint first
    } }, label);
    const box = note("", "info", el("b", {}, shown >= total ? `All ${fmtN(total)} artifacts are loaded. ` : `Showing ${fmtN(shown)} of ${fmtN(total)} artifacts. `),
      from > 0 ? "Earlier rows were released to save memory. " : "", shown < total && !done ? "The rest are in this report and load here when needed. " : "", "Timeline and Search use the rows loaded at the start.",
      done ? null : el("div", { class: "vw-more no-print" }, [btn(`Load ${fmtN(more[next].count)} More`, false), total <= MAX_ROWS && more.length - next > 1 ? btn(`Load All ${fmtN(left)}`, true) : null]));
    return box;
  }
  draw();

  return { unmount() { dead = true; parts.destroy.forEach((f) => f()); host.replaceChildren(); } };
}

/** One table, or one per record shape when the sub-artifact mixes shapes (record_type). */
function mountTables(stage, app, subArtifact, facts, tools) {
  const types = [...new Set(facts.map((f) => f.Fields?.record_type).filter((v) => v != null && v !== ""))];
  const split = types.length > 1 && facts.every((f) => f.Fields?.record_type);
  const live = [];
  if (!split) live.push(mountTable(stage, app, { facts, subArtifact, controls: tools }));
  else for (const t of types) {
    const sec = el("section", { class: "vw-sec", style: "margin-bottom:32px" }, [el("h2", { style: "font-size:var(--fs-title3);margin:0 0 12px" }, title(t))]);
    stage.appendChild(sec);
    live.push(mountTable(sec, app, { facts: facts.filter((f) => f.Fields.record_type === t), subArtifact: `${subArtifact} ${t}` }));
  }
  return { destroy: () => live.forEach((t) => t.destroy()) };
}
