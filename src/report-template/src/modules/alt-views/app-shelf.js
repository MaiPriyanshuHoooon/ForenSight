// App shelf: this sub-artifact's apps as icon-letter tiles, grouped by the file-category sub-artifacts that name the same app; the rest is "Other". Shows only its own rows.
import { el, val, fmtV, pill, sevTone, swatch, bdi, clickable, search, facets, fld, fieldLabelFor } from "./util.js";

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

export const view = {
  id: "app-shelf",
  label: "App shelf",
  subArtifacts: SUBS,
  render(container, ctx) {
    const all = ctx.rows;
    const byName = new Map(); // lookup only: a category sub-artifact naming this app pins its group, it never adds rows
    for (const f of ctx.allFacts) if (SUB_GROUP[f.SubArtifact] && f.SubArtifact !== "Extensions") byName.set(nameOf(f).toLowerCase(), SUB_GROUP[f.SubArtifact]);
    let filter = "";
    const fb = facets(all, [fld("install_type"), fld("installer"), fld("browser"), fld("action")], () => draw());
    const body = el("div");
    container.replaceChildren(el("div", { class: "abb" }, [el("div", { class: "abb-bar" }, [search((q) => { filter = q; draw(); }, "Filter apps"), el("span", { class: "abb-muted" }, `${all.length} entries`)]), fb.node, body]));
    const facts = all;

    const draw = () => {
      body.replaceChildren();
      const buckets = new Map(GROUPS.map(([k]) => [k, []]));
      for (const f of facts) {
        if (!fb.pass(f)) continue;
        const n = nameOf(f);
        if (!n || (filter && !n.toLowerCase().includes(filter))) continue;
        buckets.get(groupOf(f, byName)).push(f);
      }
      for (const [key, label] of GROUPS) {
        const list = buckets.get(key);
        if (!list.length) continue;
        const grid = el("div", { class: "abb-grid" });
        const add = (upto) => {
          for (const f of list.slice(grid.childElementCount, upto)) {
            const n = nameOf(f), risk = val(f, "risk_indicator");
            const ico = el("div", { class: "abb-ico", style: `background:${swatch(n)}` }, (n.match(/[A-Za-z0-9]/) || ["?"])[0].toUpperCase());
            const meta = [val(f, "version"), val(f, "install_type", "action", "browser", "installer"), fmtV(val(f, "installed_on", "install_date", "timestamp_utc", "modified_utc"))].filter(Boolean).join(" | ");
            const txt = el("div", { class: "abb-trunc" }, [el("div", { class: "abb-n abb-trunc" }, bdi(n)), el("div", { class: "abb-muted abb-trunc" }, meta ? bdi(meta) : f.SubArtifact)]);
            if (f.Severity) txt.append(pill(f.Severity, sevTone(f.Severity)));
            if (risk) txt.append(el("div", { class: "abb-muted abb-trunc" }, [fieldLabelFor("risk_indicator") + ": ", bdi(risk)]));
            grid.append(clickable(el("div", { class: "abb-tile" + (risk ? " flag" : ""), title: f.SubArtifact }, [ico, txt]), ctx, f));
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
