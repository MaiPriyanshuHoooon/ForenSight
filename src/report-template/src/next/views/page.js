// Sub-artifact page: header, About brief, notices, View/Table toggle, filters. Falls back to the modern table.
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
const chosen = new Map(); // remembered View/Table choice per sub-artifact for this session

function brief(sub) {
  const b = Object.hasOwn(briefs, sub) ? briefs[sub] : null;
  if (!b) return null;
  return el("div", {}, [el("p", { class: "vw-sub", style: "margin:-8px 0 16px" }, b.summary), el("details", { class: "vw-brief" }, [
    el("summary", {}, [icon("chevR", 14), "About This Artifact Type"]),
    el("div", { class: "vw-brief-body" }, [
      el("div", {}, [el("h4", {}, "Data Recorded"), el("ul", {}, (b.shows ?? []).map((s) => el("li", {}, s)))]),
      el("div", {}, [el("h4", {}, "Investigative Relevance"), el("p", {}, b.matters)]),
    ]),
  ])]);
}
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
    el("div", {}, [el("div", { class: "vw-crumb" }, mod?.DisplayName ?? moduleId), el("h1", { title: subArtifact }, displayName(subArtifact))]),
    el("div", { class: "vw-head-r" }, [el("span", { class: "vw-count" }, stat ? plural(stat.count) : "")]),
  ]);
  const tools = el("div", { class: "vw-tools-line" });
  tools.style.display = "contents";
  const bar = el("div", { class: "vw-viewbar no-print" }, [tools]); // view switcher left, search and download right, just above the content
  page.append(head, el("p", { class: "vw-status" }, "Loading artifacts…"));

  (async () => {
    let facts;
    try { facts = await app.subFacts(moduleId, subArtifact); }
    catch (err) {
      if (dead) return;
      page.replaceChildren(head, note("bad", "warn", el("b", {}, "Unable to load this artifact type. "), `The report data for ${mod?.DisplayName ?? moduleId} is damaged (${err?.message ?? err}). The full record is in facts.json.`));
      return;
    }
    if (dead) return;
    page.replaceChildren(head);
    const right = head.querySelector(".vw-head-r");
    const count = right.querySelector(".vw-count");
    const mergedSub = moduleId === "analyzers.keywordhash" && MERGED_HIT_SUBS.has(subArtifact);   // merged rows: one per value, the raw hit count is shown beside it
    count.textContent = mergedSub ? `${plural(facts.length)}${stat && stat.count > facts.length ? ` from ${fmtN(stat.count)} matches` : ""}` : `${plural(facts.length)}${stat && stat.count > facts.length ? ` of ${fmtN(stat.count)}` : ""}`;
    if (facts.some((f) => f.Severity != null)) right.prepend(sevPill(highestSeverityTier(facts)));
    const b = brief(subArtifact);
    if (b) page.appendChild(b);
    if (mod?.NotRun) page.appendChild(note("warn", "warn", el("b", {}, "Not run: "), mod.IncompleteReason ? reasonText(mod).replace(/^./, (x) => x.toLowerCase()) : "nothing was collected for this artifact type."));
    else if (mod?.IncompleteReason) page.appendChild(note("warn", "warn", el("b", {}, "Completed with errors: "), reasonText(mod)));
    const tr = app.truncationOf?.(moduleId, subArtifact);
    if (tr && tr.Total > tr.Carried) page.appendChild(note("warn", "warn", el("b", {}, `Showing ${fmtN(tr.Carried)} of ${fmtN(tr.Total)} artifacts. `), `The other ${fmtN(tr.Total - tr.Carried)} are in facts.json.`));

    if (facts.length === 0) {
      if (!mod?.NotRun) page.appendChild(el("div", { class: "vw-empty" }, [el("p", {}, "No artifacts recorded.")])); // the Not run note above already covers it
      return;
    }

    page.appendChild(bar);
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
      bar.prepend(s.node);
      await show(start);
    } else await show("table");
    const lay = withToc(stage); // right-hand "On this page" index appears when the view draws 3 or more sections
    page.appendChild(lay.node); lay.scan();
    parts.destroy.push(() => current?.destroy?.(), lay.destroy);
  })();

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
