// Shared DOM helpers for batch-B views; every value is written with textContent, never innerHTML.
import "./alt-views-batch-b.css";

export const el = (tag, cls, text) => {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text != null) n.textContent = text;
  return n;
};

// First non-empty field among the candidate keys, as a string.
export const val = (fact, ...keys) => {
  const F = fact.Fields || {};
  for (const k of keys) {
    const v = F[k];
    if (v != null && v !== "" && v !== "null") return String(v);
  }
  return "";
};

export const tsShort = (s) => (s ? String(s).replace("T", " ").replace(/:\d\d(\.\d+)?Z?$/, "").replace(/Z$/, "") : "");

export const pill = (text, tone) => el("span", "abb-pill" + (tone ? " " + tone : ""), text);

// Makes a node keyboard-activatable and wires it to the record drawer.
export const clickable = (node, fact, ctx) => {
  node.classList.add("abb-item");
  node.tabIndex = 0;
  node.setAttribute("role", "button");
  node.addEventListener("click", () => ctx.openRecord(fact));
  node.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); ctx.openRecord(fact); }
  });
  return node;
};

// Appends text to node with every case-insensitive occurrence of any term wrapped in <mark>.
export function highlight(node, text, terms, maxMarks = 400) {
  const ts = [...new Set((terms || []).filter((t) => t && t.length > 1))];
  if (!ts.length) { node.append(text); return node; }
  const lower = text.toLowerCase();
  const spans = [];
  for (const t of ts) {
    const lt = t.toLowerCase();
    let i = lower.indexOf(lt);
    while (i >= 0 && spans.length < maxMarks * 4) { spans.push([i, i + lt.length]); i = lower.indexOf(lt, i + lt.length); }
  }
  spans.sort((a, b) => a[0] - b[0]);
  let pos = 0, marks = 0;
  for (const [s, e] of spans) {
    if (s < pos) continue;
    if (marks++ >= maxMarks) break;
    if (s > pos) node.append(text.slice(pos, s));
    node.append(el("mark", "", text.slice(s, e)));
    pos = e;
  }
  node.append(text.slice(pos));
  return node;
}

// Rows of the current sub-artifact come from ctx.rows (global filters applied); sibling sub-artifacts from allFacts.
export const gather = (ctx, subs) => {
  const set = new Set(subs);
  const own = ctx.rows.filter((f) => set.has(f.SubArtifact));
  const rest = (ctx.allFacts || []).filter((f) => f.SubArtifact !== ctx.subArtifact && set.has(f.SubArtifact));
  return own.concat(rest);
};

export const search = (ctx, onInput, placeholder) => {
  const q = el("input", "abb-q");
  q.type = "search";
  q.placeholder = placeholder;
  q.setAttribute("aria-label", placeholder);
  q.addEventListener("input", () => onInput(q.value.trim().toLowerCase()));
  return q;
};

export const stableColor = (s) => {
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
  return ["#0891b2", "#2563eb", "#7c3aed", "#059669", "#d97706", "#db2777", "#475569", "#0d9488"][h % 8];
};

export const num = (s) => { const n = Number(s); return Number.isFinite(n) ? n : 0; };
