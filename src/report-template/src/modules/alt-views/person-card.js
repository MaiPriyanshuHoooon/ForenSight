import { fmtN } from "../dom.js";
import { el, bdi, clickable, vlist, nameWarn } from "./util.js";

const COUNT_SUBS = [["WhatsApp Messages", "WhatsApp message(s)", "chat"], ["Messages", "SMS message(s)", "chat"], ["Call Log", "call(s)", "recents"], ["WhatsApp Calls", "WhatsApp call(s)", "recents"]];
const digits = (v) => String(v ?? "").replace(/\D/g, "").slice(-10);
const indexes = new WeakMap(); // allFacts array -> { sub -> { moduleId, counts: number -> n } }, built once per array

// Counts come from every fact in the report: WhatsApp and SMS live in other report modules than Contacts.
function countIndex(ctx) {
  const all = ctx.allFacts;
  let idx = indexes.get(all);
  if (idx) return idx;
  idx = new Map(COUNT_SUBS.map(([sub]) => [sub, { moduleId: ctx.moduleId, counts: new Map() }]));
  for (const f of all) {
    const e = idx.get(f.SubArtifact);
    if (!e) continue;
    e.moduleId = f.ModuleId;
    const k = digits(f.Fields?.counterpart);
    if (k.length >= 5) e.counts.set(k, (e.counts.get(k) ?? 0) + 1);
  }
  indexes.set(all, idx);
  return idx;
}

const phoneNumbers = (F) => {
  const v = F.phone_numbers ?? F.phone ?? F.counterpart;
  return (Array.isArray(v) ? v : String(v ?? "").split(/[,;|]/)).map((s) => String(s).trim()).filter(Boolean);
};

function toCard(f) {
  const F = f.Fields ?? {};
  const name = F.name || F.counterpart_name || "(unnamed)";
  const nums = phoneNumbers(F);
  const kv = [["Phone", nums.join(", ")], ["Email", Array.isArray(F.emails) ? F.emails.join(", ") : F.emails], ["Organisation", F.organisation]].filter(([, v]) => v);
  return { f, name, kv, nums };
}

export const view = {
  id: "person-card",
  label: "Person cards",
  subArtifacts: ["Contacts"],
  render(container, ctx) {
    const r = el("div", { class: "bc-root" });
    container.replaceChildren(r);
    const cards = ctx.rows.map(toCard);
    const idx = countIndex(ctx); // once per render
    const short = COUNT_SUBS.filter(([s]) => ctx.trimOf?.(s, idx.get(s).moduleId)).map(([s]) => s);
    const q = el("input", { placeholder: "Search people", "aria-label": "Search people" });
    r.appendChild(el("div", { class: "bc-bar" }, [q, el("span", { class: "bc-chip" }, `${cards.length} people`),
      el("span", { class: "bc-chip" }, "activity counts cover every row, joined on the last 10 digits of the number, not filtered; click one to open it"),
      ...short.map((s) => el("span", { class: "bc-chip" }, `${s} was trimmed, counts may be low`))]));
    const holder = el("div");
    r.appendChild(holder);
    const activity = (c) => {
      const out = [];
      for (const [sub, label, viewId] of COUNT_SUBS) {
        const keys = new Set(c.nums.map(digits).filter((k) => k.length >= 5));
        let n = 0, peer = "";
        for (const k of keys) { const v = idx.get(sub).counts.get(k) ?? 0; if (v && !peer) peer = c.nums.find((x) => digits(x) === k); n += v; }
        if (!n) continue;
        const b = el("button", { type: "button", class: "bc-act" }, `${fmtN(n)} ${label}`);
        b.addEventListener("click", (e) => { e.stopPropagation(); ctx.navigate(sub, viewId, { peer }, idx.get(sub).moduleId); });
        out.push(b);
      }
      return out;
    };
    const draw = () => {
      holder.replaceChildren();
      const needle = q.value.toLowerCase();
      const shown = cards.filter((c) => !needle || (c.name + " " + c.kv.map((x) => x[1]).join(" ")).toLowerCase().includes(needle));
      const rowsOf = [];
      for (let i = 0; i < shown.length; i += 3) rowsOf.push(shown.slice(i, i + 3));
      vlist(ctx, holder, rowsOf, (group) => {
        const g = el("div", { class: "bc-grid" });
        g.style.gridTemplateColumns = "repeat(3, 1fr)"; g.style.padding = "5px";
        for (const c of group) {
          const card = el("div", { class: "bc-card" }, el("h4", {}, [bdi(c.name), nameWarn(c.f)]));
          for (const [k, v] of c.kv) card.append(el("div", { class: "bc-kv" }, [el("span", { class: "bc-muted" }, k), bdi(v.slice(0, 60))]));
          const acts = activity(c);
          if (acts.length) card.append(el("div", { class: "bc-acts" }, acts));
          g.appendChild(clickable(card, ctx, c.f));
        }
        return g;
      }, "", 170);
    };
    q.addEventListener("input", draw);
    draw();
    return () => r.remove();
  },
};
