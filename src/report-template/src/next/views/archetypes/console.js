// Console: a log or history read the way it was typed, with commands tokenised and process lines tagged.
import { el, icon, seg, chip, pickChip } from "../ui.js";
import { opener } from "../kit.js";
import { fmtInstant, fmtN, highlight } from "../../../modules/dom.js";

const TEXT = ["command", "message"], WHO = ["shell", "process"], TIME = ["timestamp_utc"];
const pick = (x, keys) => keys.find((k) => x[k] != null && x[k] !== "");
const RISKY = [[/\bsudo\b/, "Elevates"], [/\b(curl|wget)\b/, "Downloads"], [/\brm\s+-[a-z]*r/, "Recursive delete"], [/\bchmod\s+\+?[0-7]*x|\bchmod\s+[0-7]*7/, "Makes executable"], [/\b(base64|openssl\s+enc)\b/, "Encodes"], [/\b(nc|ncat|ssh|scp)\b/, "Network tool"], [/\bsecurity\s+(find|dump)/, "Reads Keychain"]];
export const viable = (facts) => facts.length >= 10 && facts.some((f) => pick(f.Fields ?? {}, TEXT));

function tokens(cmd) {
  const out = []; let first = true;
  for (const part of String(cmd).split(/(\s+|&&|\|\||[|;])/)) {
    if (part === "") continue;
    if (/^\s+$/.test(part)) { out.push(part); continue; }
    if (/^(&&|\|\||[|;])$/.test(part)) { out.push(el("span", { style: "color:var(--label-3)" }, part)); first = true; continue; }
    if (first) { out.push(el("b", { style: "color:var(--label-1)" }, part)); first = false; }
    else if (/^-/.test(part)) out.push(el("span", { style: "color:var(--label-3)" }, part));
    else if (/^["'].*["']?$/.test(part) || part.startsWith("/") || part.startsWith("~")) out.push(el("span", { style: "color:var(--tint-strong)" }, part));
    else out.push(part);
  }
  return out;
}

export function mount(host, app, ctx) {
  const open = opener(app);
  const rows = ctx.facts.map((f, i) => { const x = f.Fields, tk = pick(x, TEXT), wk = pick(x, WHO); return { f, i, text: String(x[tk]), who: wk ? String(x[wk]) : "", t: TIME.find((k) => x[k]) ? x[TIME.find((k) => x[k])] : null, seq: x.sequence != null ? Number(x.sequence) : i, isCmd: tk === "command" }; });
  const whos = new Map(); rows.forEach((r) => whos.set(r.who, (whos.get(r.who) ?? 0) + 1));
  const st = { who: new Set(), q: "", risky: false, newest: true, more: 300 };
  const riskOf = (r) => (r.isCmd ? RISKY.find(([re]) => re.test(r.text))?.[1] : null);
  const q = el("input", { type: "search", class: "vw-input", placeholder: "Search", "aria-label": "Search" });
  q.addEventListener("input", () => { st.q = q.value.trim().toLowerCase(); st.more = 300; draw(); });
  const nRisky = rows.filter(riskOf).length;
  host.appendChild(el("div", { class: "av-bar" }, [...(whos.size > 1 ? [...whos].sort((a, b) => b[1] - a[1]).slice(0, 8).map(([w, n]) => pickChip(w || "(none)", st.who, w, () => { st.more = 300; draw(); }, n)) : []), nRisky ? chip("Notable Commands", false, (on) => { st.risky = on; draw(); }, nRisky) : null,
    seg([{ key: "new", label: "Newest First" }, { key: "old", label: "Oldest First" }], "new", (k) => { st.newest = k === "new"; draw(); }, "Order").node, el("span", { class: "grow" }), el("span", { class: "vw-search" }, [icon("search"), q])].filter(Boolean)));
  const term = el("div", { class: "av-stage", style: "padding:10px;max-height:calc(100vh - 260px);overflow:auto;font-family:var(--font);font-variant-numeric:tabular-nums;font-size:12.5px;background:var(--canvas-raised)" });
  host.appendChild(term);
  function draw() {
    const terms = st.q ? [st.q] : [];
    let list = rows.filter((r) => (!st.who.size || st.who.has(r.who)) && (!st.risky || riskOf(r)) && (!st.q || `${r.text} ${r.who}`.toLowerCase().includes(st.q)));
    list.sort((a, b) => (st.newest ? -1 : 1) * ((a.t && b.t ? a.t.localeCompare(b.t) : 0) || a.seq - b.seq));
    const nodes = list.slice(0, st.more).map((r) => {
      const risk = riskOf(r);
      const row = el("div", { class: "av-row", style: "min-height:28px;align-items:flex-start;font-family:inherit;font-size:inherit;padding:3px 8px", role: "button", tabindex: "0" }, [
        el("span", { style: "color:var(--label-4);width:52px;flex:none;text-align:right" }, r.t ? "" : String(r.seq)), r.t ? el("span", { style: "color:var(--label-3);flex:none" }, fmtInstant(r.t).slice(0, 19)) : null,
        r.who && !r.isCmd ? el("span", { style: "color:var(--tint-strong);flex:none" }, `${r.who}`) : null,
        r.isCmd ? el("span", { style: "color:var(--sev-low);flex:none" }, "$") : null,
        el("span", { style: "flex:1;min-width:0;overflow-wrap:anywhere;white-space:pre-wrap;color:var(--label-2)" }, r.isCmd && !terms.length ? tokens(r.text.slice(0, 600)) : highlight(r.text.slice(0, 600), terms, [], [])),
        risk ? el("span", { class: "vw-flag" }, risk) : null, r.isCmd && r.who && whos.size > 1 ? el("span", { class: "av-meta" }, r.who) : null]);
      const go = () => open(r.f, list.map((z) => z.f), { title: r.text.slice(0, 100), subtitle: r.who });
      row.addEventListener("click", go); row.addEventListener("keydown", (e) => e.key === "Enter" && go());
      return row;
    });
    term.replaceChildren(...nodes, ...(list.length ? [] : [el("div", { class: "av-empty" }, "No commands match these filters.")]), ...(list.length > st.more ? [el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.more += 500; draw(); } }, `Show more (${fmtN(list.length - st.more)} left)`)] : []));
  }
  draw();
  return { destroy() {} };
}
