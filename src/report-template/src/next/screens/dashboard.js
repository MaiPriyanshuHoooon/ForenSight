// Dashboard: Triage Assessment card, Evidence Map, Scan Activity chart, and the count cards.
import { el, fmtN, fmtDuration, fmtInstant } from "../../modules/dom.js";
import { icon } from "../shell/icons.js";
import { cleanText } from "../shell/text.js";
import { tierCounts } from "./critical.js";
import { modulesRan } from "../../modules/data.js";
import { isSuperseded, reasonText, moduleState } from "../shell/names.js";
import { footprintCard } from "../dash/charts.js";
import { countCards } from "../dash/counts.js";
import { buildVerdict } from "../dash/verdict.js";
import { buildCards } from "./correlation-cards.js";
import { phoneDataset, relocalize } from "../../modules/phone-data.js";
import { heroCounts, lookFirst, trio, trio2 } from "../dash/phone.js";
import { buildModel } from "./constellation-model.js";
import { keyDetails } from "../../modules/key-details.js";
import { loading } from "../shell/motion.js";
import "./top.css";

const section = (h, aside) => el("div", { class: "section-h" }, [el("h2", {}, h), aside ? el("span", { class: "aside" }, aside) : null]);
const OS = { MacOS: "macOS", Windows: "Windows", Linux: "Linux" };

/** 1,234 as 1.2k for the Evidence Map tiles. */
const compactN = (n) => (n >= 1e4 ? `${Math.round(n / 1e3)}k` : n >= 1e3 ? `${(n / 1e3).toFixed(1)}k` : String(n));
/** The Evidence Map card: every category as its own link to that category, listing every module with its count. In print it is one line. */
function exploreCard(app) {
  const m = buildModel(app); if (!m.hubs.length) return null;
  const tile = (h) => el("a", { class: "cx-reg", href: `#/constellation/${encodeURIComponent(h.id)}`, "aria-label": `${h.name}: open this category in the Evidence Map` }, [
    el("div", { class: "cx-rn" }, [icon(h.icon), el("b", { title: h.name }, h.short ?? h.name)]),
    el("div", { class: "cx-mods" }, h.modules.map((mo) => el("span", { class: "cx-m" }, [el("i", { class: "cx-dot", style: mo.worst ? `background:var(--sev-${mo.worst})` : "background:transparent" }), el("span", { class: "n", title: mo.name }, mo.name), el("em", { class: "num" }, compactN(mo.total))])))]);
  return el("section", { class: "card cx-card", "aria-label": "Evidence Map" }, [
    el("div", { class: "cx-live" }, [
      el("div", { class: "cx-head" }, [el("h3", { class: "t-headline" }, "Evidence Map"), el("a", { class: "cx-go", href: "#/constellation" }, ["Open", icon("chevron")])]),
      el("div", { class: "cx-prev" }, m.hubs.map(tile))]),
    el("p", { class: "cx-print-note" }, "The interactive Evidence Map is available in the HTML report."),
  ]);
}

/** Key Details: the first questions about a computer, each tile opening its System Summary section. */
function keyCard(app, facts) {
  const os = facts.find((f) => f.SubArtifact === "OS Install Info")?.Fields, day = (v) => (v ? fmtInstant(v).slice(0, 10) : "Not recorded");
  const setup = { id: "identity", label: "System Setup", icon: "laptop", rows: [{ k: "Installed", v: day(os?.install_date_utc) }, { k: "Drive formatted", v: day(os?.system_volume_formatted_utc) }] };
  const tile = (g) => el("a", { class: "cx-reg", href: `#/machine/${g.id}`, "aria-label": `${g.label}: open in System Summary` }, [
    el("div", { class: "cx-rn" }, [icon(g.icon), el("b", {}, g.label), g.total ? el("em", { class: "kd-n" }, fmtN(g.total)) : null]),
    el("div", { class: "cx-mods" }, g.state ? el("span", { class: "cx-m" }, g.state) : g.rows.slice(0, 3).map((r) => el("span", { class: "cx-m" }, [el("span", { class: "n", title: r.k }, r.k), el("em", { class: "kd-v", title: r.v }, r.v)])))]);
  const tiles = [setup, ...keyDetails({ facts, meta: app.meta, modules: app.shown, footprint: app.footprint })];
  return el("section", { class: "card kd-card", "aria-label": "Key Details" }, [
    el("div", { class: "cx-head" }, [el("h3", { class: "t-headline" }, "Key Details"), el("a", { class: "cx-go no-print", href: "#/machine" }, ["Open", icon("chevron")])]),
    el("div", { class: `cx-prev${tiles.length % 3 ? " kd-four" : ""}` }, tiles.map(tile))]);
}

/** The count cards (equal height, filling the row) with a small link to Scan Integrity under them. */
function countsBlock(app, elapsed) {
  const cards = countCards({ meta: app.meta, summary: app.summary, footprint: app.footprint, truncations: app.truncations, elapsed });
  return el("div", { class: "dash-counts" }, [
    el("div", { class: "count-row", style: `--n:${cards.length}` }, cards.map((c) => el("div", { class: "card stat count-card", title: c.title ?? null }, [el("div", { class: "v" }, c.value), el("div", { class: "l" }, c.label)])))]);
}

export function mount(host, app) {
  const meta = app.meta, stops = [];
  const elapsed = fmtDuration(meta.ScanStartUtc, meta.ScanEndUtc);
  const ran = modulesRan(meta);
  const elev = app.footprint.filter((e) => e.Kind === "Elevation").length;
  const body = el("div", { class: app.isPhone ? "" : "dash-stack" });
  host.append(
    el("div", { class: "page-head" }, [el("div", {}, el("h1", {}, "Dashboard")), el("div", { class: "flex gap2" }, [elev > 0 ? el("span", { class: "chip" }, [icon("key"), "Elevated Scan"]) : null, el("span", { class: "chip" }, [icon("shield"), `${fmtN(ran)} ${ran === 1 ? "module" : "modules"} ran`])])]), body);

  // modules that completed with errors or did not run are named here; a module covered by another is informational and not listed
  const warn = app.shown.filter((m) => m.IncompleteReason && !isSuperseded(m));
  const warnCard = warn.length ? el("div", { class: "card wash-warn" }, [el("h3", { class: "t-headline" }, `${warn.length} ${warn.length === 1 ? "Module" : "Modules"} Not Completed`), ...warn.map((m) => el("p", { class: "t-subhead c-2", style: "margin:6px 0 0" }, [el("b", {}, `${m.DisplayName}: `), `${moduleState(m)}. ${reasonText(m)}`]))]) : null;

  if (app.isPhone) {
    body.append(loading("Loading findings…"));
    let gone = false;
    Promise.all([app.allFacts(), app.cardCount()]).then(([facts, nCorr]) => {
      if (gone) return;
      const ds = phoneDataset(facts); if (!ds.empty) { relocalize(ds); ds.PP.forEach((p) => { p.l = cleanText(p.l); }); }
      const { hero } = buildVerdict(app, null, app.truncations, heroCounts(app, facts, nCorr)), look = lookFirst(app, facts, nCorr), fp = app.footprint.length ? footprintCard(app) : null, cards = trio(app, facts, ds), cards2 = trio2(app, facts);
      body.replaceChildren(...[warnCard ? el("div", { style: "margin-bottom:20px" }, warnCard) : null, hero, look.list ? section("Priority Findings", `${fmtN(look.counts.high)} High · ${fmtN(look.counts.medium)} Medium`) : null, look.list, cards.length ? el("div", { class: "dash-trio", style: "margin-top:var(--s10)" }, cards) : null, cards2.length ? el("div", { class: "dash-trio", style: "margin-top:var(--s5)" }, cards2) : null, fp ? el("div", { style: "margin-top:var(--s5)" }, fp) : null, countsBlock(app, elapsed)].filter(Boolean));
    }).catch((e) => body.replaceChildren(el("div", { class: "card" }, [el("h3", {}, "Unable to load findings"), el("p", { class: "mono t-footnote c-3" }, String(e?.message ?? e))])));
    return { unmount() { gone = true; } };
  }
  body.append(loading("Loading Triage Assessment…"));
  let dead = false;
  Promise.all([app.verdict(), app.allFacts()]).then(([vf, facts]) => {
    if (dead) return;
    // the count the Correlation page shows: every linked finding (posture included), unlinked signals excluded
    const linked = buildCards(facts).findings.length;
    const { hero } = buildVerdict(app, vf, app.truncations, { critical: tierCounts(facts, meta.HostOs).critical, findings: linked, os: OS[meta.HostOs], facts });
    const fp = app.footprint.length ? footprintCard(app) : null;
    body.replaceChildren(...[warnCard, hero, keyCard(app, facts), exploreCard(app), fp, countsBlock(app, elapsed)].filter(Boolean));
  }).catch((e) => body.replaceChildren(el("div", { class: "card" }, [el("h3", {}, "Unable to load the Triage Assessment"), el("p", { class: "t-subhead c-2" }, "The report data is damaged. The full record is in facts.json."), el("p", { class: "mono t-footnote c-3" }, String(e?.message ?? e))])));
  return { unmount() { dead = true; stops.forEach((s) => s()); } };
}
