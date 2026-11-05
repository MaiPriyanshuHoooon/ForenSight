// App shelf: this sub-artifact's apps as icon-letter tiles (App Install History: one tile per app with its events inside), grouped by the file-category sub-artifacts that name the same app; the rest is "Other". Shows only its own rows.
import { hiddenChip, el, val, fmtV, pill, sevTone, swatch, bdi, clickable, search, facets, fld, fieldLabelFor, parseT } from "./util.js";

const SHOW = 120;
const SUBS = ["Installed Applications", "App Install History"];
const GROUPS = [
  ["stalkerware", "Stalkerware"], ["darkweb", "Dark-web"], ["vpn", "VPN"], ["crypto", "Crypto wallets"], ["messaging", "Messaging"],
  ["p2p", "P2P"], ["vm", "Virtual machines"], ["gaming", "Gaming"], ["ext", "Browser extensions"], ["other", "Other software"],
];
const SUB_GROUP = { "Known Stalkerware Package": "stalkerware", "Dark-Web Apps": "darkweb", "VPN Apps": "vpn", "Crypto Wallet Apps": "crypto", "Browser Wallet Extensions": "crypto", "Messaging Apps": "messaging", "P2P Apps": "p2p", "Virtual Machine Apps": "vm", "Gaming Apps": "gaming", Extensions: "ext" };

export const nameOf = (f) => val(f, "application", "name", "app", "matched_name", "package", "client", "torrent_name");
// A category sub-artifact decides; an app another category sub-artifact named by the same name follows it; everything else is Other.
export function groupOf(f, byName) {
  return SUB_GROUP[f.SubArtifact] ?? byName.get(nameOf(f).toLowerCase()) ?? "other";
}

const IDS = ["package", "bundle_id"];
// Bundle id -> display name from the report's Installed Applications facts (lookup only); ids with no distinct name are left out.
export function nameIndex(facts) {
  const m = new Map();
  for (const f of facts) {
    if (f.SubArtifact !== "Installed Applications") continue;
    const id = val(f, ...IDS), n = val(f, "application", "name", "app");
    if (id && n && n !== id && !m.has(id)) m.set(id, n);
  }
  return m;
}
// App Install History rows grouped per package, events oldest first, apps newest-activity first; a row with no package stays its own unit.
export function groupEvents(facts, names) {
  const by = new Map(), out = [];
  for (const f of facts) {
    const id = val(f, ...IDS);
    let u = id && by.get(id);
    if (!u) { u = { id, name: (id && names.get(id)) || id || nameOf(f), facts: [] }; out.push(u); if (id) by.set(id, u); }
    u.facts.push(f);
  }
  const t = (f) => { const x = parseT(val(f, "timestamp_utc", "started_utc")); return Number.isNaN(x) ? 0 : x; };
  for (const u of out) { u.facts.sort((a, b) => t(a) - t(b)); u.last = t(u.facts[u.facts.length - 1]); }
  return out.sort((a, b) => b.last - a.last);
}
const initial = (n) => (n.match(/[A-Za-z0-9]/) || ["?"])[0].toUpperCase();

export const view = {
  id: "app-shelf",
  label: "App shelf",
  subArtifacts: SUBS,
  render(container, ctx) {
    const all = ctx.rows;
    const history = ctx.subArtifact === "App Install History";
    const byName = new Map(); // lookup only: a category sub-artifact naming this app pins its group, it never adds rows
    for (const f of ctx.allFacts) if (SUB_GROUP[f.SubArtifact] && f.SubArtifact !== "Extensions") byName.set(nameOf(f).toLowerCase(), SUB_GROUP[f.SubArtifact]);
    const names = history ? nameIndex(ctx.allFacts) : new Map();
    let filter = "";
    const fb = facets(all, [fld("install_type"), fld("installer"), fld("browser"), fld("action")], () => draw());
    const count = el("span", { class: "abb-muted" });
    const miss = el("span");
    const body = el("div");
    container.replaceChildren(el("div", { class: "abb" }, [el("div", { class: "abb-bar" }, [search((q) => { filter = q; draw(); }, "Filter apps"), count, miss]), fb.node, body]));

    const draw = () => {
      body.replaceChildren();
      const buckets = new Map(GROUPS.map(([k]) => [k, []]));
      const kept = [];
      let noName = 0;
      for (const f of all) {
        if (!fb.pass(f)) continue;
        const n = nameOf(f);
        if (!n) { noName++; continue; }
        if (filter && !n.toLowerCase().includes(filter) && !(names.get(n) ?? "").toLowerCase().includes(filter)) continue;
        kept.push(f);
      }
      miss.replaceChildren(...[hiddenChip(noName, "no name", "abb-pill")].filter(Boolean));
      const units = history ? groupEvents(kept, names) : kept.map((f) => ({ id: "", name: nameOf(f), facts: [f] }));
      count.textContent = history ? `${kept.length} events \u00b7 ${units.length} apps` : `${kept.length} entries`;
      for (const u of units) buckets.get(groupOf(u.facts[0], byName)).push(u);
      for (const [key, label] of GROUPS) {
        const list = buckets.get(key);
        if (!list.length) continue;
        const grid = el("div", { class: "abb-grid" });
        const add = (upto) => {
          for (const u of list.slice(grid.childElementCount, upto)) {
            const f = u.facts[0], n = u.name, risk = val(f, "risk_indicator");
            const ico = el("div", { class: "abb-ico", style: `background:${swatch(n)}` }, initial(n));
            const txt = el("div", { class: "abb-txt" }, [el("div", { class: "abb-n abb-wrap" }, bdi(n))]);
            if (u.id && u.id !== n) txt.append(el("div", { class: "abb-muted abb-wrap abb-mono" }, bdi(u.id)));
            let node;
            if (history) {
              txt.append(pill(`${u.facts.length} event${u.facts.length === 1 ? "" : "s"}`, "cyan"));
              const ev = el("ul", { class: "abb-ev" });
              for (const e of u.facts) {
                const when = fmtV(val(e, "timestamp_utc", "started_utc")), v = val(e, "version");
                const line = el("li", { class: "abb-ev-row", title: `${val(e, "action")} ${when}`.trim() }, [
                  el("span", { class: "abb-ev-act" }, bdi(val(e, "action") || "event")),
                  el("span", { class: "abb-muted abb-wrap" }, bdi([v && `v${v}`, when].filter(Boolean).join(" \u00b7 ") || "no time")),
                ]);
                ev.append(clickable(line, ctx, e));
              }
              txt.append(ev);
              node = el("div", { class: "abb-tile", title: u.id || n }, [ico, txt]);
            } else {
              const meta = [val(f, "version"), val(f, "install_type", "action", "browser", "installer"), fmtV(val(f, "installed_on", "install_date", "timestamp_utc", "modified_utc"))].filter(Boolean).join(" | ");
              txt.append(el("div", { class: "abb-muted abb-wrap" }, meta ? bdi(meta) : f.SubArtifact));
              if (f.Severity) txt.append(pill(f.Severity, sevTone(f.Severity)));
              if (risk) txt.append(el("div", { class: "abb-muted abb-wrap" }, [fieldLabelFor("risk_indicator") + ": ", bdi(risk)]));
              node = clickable(el("div", { class: "abb-tile" + (risk ? " flag" : ""), title: `${n}${meta ? " | " + meta : ""}` }, [ico, txt]), ctx, f);
            }
            grid.append(node);
          }
        };
        add(SHOW);
        const sec = el("section", { class: "abb-grp" }, [el("h4", {}, [label, pill(String(list.length))]), grid]);
        if (list.length > SHOW) {
          const more = el("button", { class: "abb-btn abb-more" }, `Show all ${list.length}`);
          more.addEventListener("click", () => { add(list.length); more.remove(); });
          sec.append(more);
        }
        body.append(sec);
      }
      if (!body.childElementCount) body.append(el("div", { class: "abb-empty" }, "No applications."));
    };
    draw();
    return () => container.replaceChildren();
  },
};
