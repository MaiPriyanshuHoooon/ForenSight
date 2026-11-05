// Chat alternate view (WhatsApp Messages, mobile Messages): thread list + virtualised conversation pane over the table's own filtered rows.
import { el, fmtInstant, displayParts, highlight } from "../dom.js";
import { bdi, sevTone, dur as fmtDur, famChips, fieldValueFor } from "./util.js";
import { buildThreads, indexSiblings, buildConversation, peerKey, CHIPS, isOutbound, isDeleted, isGroup, bubbleKind, senderOf, hasHit, textOf } from "./chat-model.js";

const ROW_H = 66; // thread row height, fixed
const OVER = 700; // px rendered beyond the viewport each side
const BUCKET = 900000; // 15-minute buckets share a display-zone day
const PALETTE = 5;

const hashOf = (s) => { let h = 0; for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) | 0; return Math.abs(h); };
const filled = (v) => v != null && v !== "";
const letter = (s) => (String(s).match(/[\p{L}\p{N}]/u)?.[0] ?? "#").toUpperCase();

function fmtSize(b) {
  const n = Number(b);
  if (!(n > 0)) return "";
  return n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : `${(n / 1048576).toFixed(1)} MB`;
}
const pad = (n) => String(n).padStart(2, "0");
const clock = (ms) => { const p = displayParts(ms); return `${pad(p.hour)}:${pad(p.minute)}`; };

const lastThread = new Map(); // moduleId -> thread key, so a filter change re-opens the same chat

function render(host, ctx) {
  let visible = true, threads = [], shown = [], siblings = null;
  let chip = "all", tq = "", selKey = lastThread.get(ctx.moduleId) ?? null, conv = null, selFact = null, stick = true;
  let findQ = "", matches = [], cur = -1;
  const start = ctx.takeState?.(); // { peer } when another view (a person card) sent the reader here
  const dayCache = new Map();

  // ---- DOM ----
  const tqInput = el("input", { class: "cv-q", type: "search", name: "chat-thread-search", autocomplete: "off", placeholder: "Search chats, numbers, names, text…", "aria-label": "Search chats" });
  const chipBtns = CHIPS.map(([id, label]) => el("button", { type: "button", class: "cv-chip" + (id === chip ? " on" : ""), "aria-pressed": String(id === chip), dataset: { f: id } }, label));
  const tscroll = el("div", { class: "cv-threads", tabindex: "-1" });
  const tr = ctx.truncation;
  const famBox = el("div", { class: "cv-fam" });
  const list = el("div", { class: "cv-list" }, [el("div", { class: "cv-search" }, [tqInput]), el("div", { class: "cv-chips" }, chipBtns), famBox, tscroll]);

  const hav = el("div", { class: "cv-av" });
  const hname = el("b", {});
  const hsub = el("div", { class: "cv-hsub" });
  const fInput = el("input", { class: "cv-q cv-find", type: "search", name: "chat-find", autocomplete: "off", placeholder: "Find in chat…", "aria-label": "Find in this chat" });
  const fCount = el("span", { class: "cv-fcount", "aria-live": "polite" });
  const fPrev = el("button", { type: "button", class: "cv-nav", "aria-label": "Previous match (older)" }, "▲");
  const fNext = el("button", { type: "button", class: "cv-nav", "aria-label": "Next match (newer)" }, "▼");
  const head = el("div", { class: "cv-head" }, [hav, el("div", { class: "cv-who" }, [hname, hsub]), fInput, fCount, fPrev, fNext]);
  const pill = el("div", { class: "cv-pill", "aria-hidden": "true" });
  const inner = el("div", { class: "cv-inner" });
  const stream = el("div", { class: "cv-stream", tabindex: "0", role: "log", "aria-label": "Conversation" }, [inner]);
  const empty = el("div", { class: "cv-empty" });
  const conversation = el("div", { class: "cv-conv" }, [head, tr ? el("div", { class: "cv-trim-conv" }, `This chat may have been trimmed: the report keeps each chat's newest messages${tr.PerSource ? ` (${tr.PerSource})` : ""}. Any older messages are in facts.json / case.sqlite.`) : null, el("div", { class: "cv-swrap" }, [pill, stream, empty])]);
  const root = el("div", { class: "cv" }, [list, conversation]);
  host.appendChild(root);

  // ---- helpers ----
  const dayOf = (ms) => {
    const k = Math.floor(ms / BUCKET);
    let d = dayCache.get(k);
    if (d === undefined) { d = displayParts(ms).day; dayCache.set(k, d); }
    return d;
  };
  const dayLabel = (day) => (day ? new Date(`${day}T00:00:00Z`).toLocaleDateString(undefined, { timeZone: "UTC", weekday: "short", year: "numeric", month: "short", day: "numeric" }) : "Undated");

  // ---- thread list (fixed-height windowing) ----
  function filterThreads() {
    const pred = CHIPS.find((c) => c[0] === chip)[2];
    const q = tq.trim().toLowerCase();
    let bodyHit = null;
    if (q.length >= 2) {
      bodyHit = new Set();
      for (const t of threads) {
        if (t.haystack.includes(q)) { bodyHit.add(t.key); continue; }
        for (const e of t.items) if (e.searchText.includes(q) || e.longFields?.some((c) => String(e.fact.Fields?.[c] ?? "").toLowerCase().includes(q))) { bodyHit.add(t.key); break; }
      }
    }
    shown = threads.filter((t) => pred(t) && (!bodyHit || bodyHit.has(t.key)));
    drawThreads();
  }

  function threadNode(t, i) {
    const c = hashOf(t.title) % PALETTE;
    const meta = [el("span", { class: "cv-tag" }, `${t.n.toLocaleString()} msg`)];
    if (t.group) meta.push(el("span", { class: "cv-tag" }, "group"));
    if (t.warn) meta.push(el("span", { class: "cv-tag cv-tag-del" }, bdi(t.warn)));
    if (t.del) meta.push(el("span", { class: "cv-tag cv-tag-del" }, `${t.del.toLocaleString()} deleted`));
    if (t.hits) meta.push(el("span", { class: "cv-tag cv-tag-hit" }, `${t.hits.toLocaleString()} hit${t.hits > 1 ? "s" : ""}`));
    const node = el("div", { class: "cv-th" + (t.key === selKey ? " on" : ""), role: "button", tabindex: "0", style: `height:${ROW_H}px`, dataset: { i: String(i) } }, [
      el("div", { class: `cv-av cv-bg${c}` }, letter(t.title)),
      el("div", { class: "cv-mid" }, [
        el("div", { class: "cv-n" }, [el("span", { class: "cv-nm" }, bdi(t.title)), el("time", {}, t.lastTs > 0 ? dayOf(t.lastTs) : "")]),
        el("div", { class: "cv-last" }, bdi(t.preview)),
        el("div", { class: "cv-meta" }, meta),
      ]),
    ]);
    return node;
  }

  let tlist = null;
  function drawThreads() {
    if (shown.length === 0) { tlist?.dispose(); tlist = null; tscroll.replaceChildren(el("div", { class: "cv-none" }, threads.length ? "No chats match." : "No messages match the current filters.")); return; }
    if (tlist) { tlist.setItems(shown); return; }
    tscroll.replaceChildren();
    tlist = ctx.virtualList(tscroll, shown, (t, i) => threadNode(t, i), { rowHeight: ROW_H });
  }
  const redrawThreads = () => tlist?.refresh();

  // ---- conversation (variable-height windowing) ----
  function estimate(it, w) {
    if (it.k === "d") return 46;
    if (it.k === "e") return 40;
    if (it.k === "c") return 54;
    const f = it.fact.Fields ?? {};
    const body = f.body ?? "", perLine = Math.max(20, (w * 0.62) / 7.4);
    let lines = 0;
    for (const part of body.split("\n")) lines += Math.max(1, Math.ceil(part.length / perLine));
    const kind = bubbleKind(f);
    return 36 + Math.min(lines, 60) * 20 + (kind === "attach" ? 56 : kind === "location" ? 74 : 0) + (isGroup(f) && !isOutbound(f) ? 18 : 0);
  }

  function ensureOffs() {
    if (!conv.dirty) return;
    const { heights, offs } = conv;
    let y = 0;
    for (let i = 0; i < heights.length; i++) { offs[i] = y; y += heights[i]; }
    offs[heights.length] = y;
    conv.dirty = false;
  }
  function indexAt(y) {
    const { offs } = conv;
    let lo = 0, hi = offs.length - 2;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (offs[mid] <= y) lo = mid; else hi = mid - 1; }
    return lo;
  }

  const SC = (name) => `cv-sc${hashOf(name) % PALETTE}`;

  function bubbleNode(it, idx) {
    const f = it.fact.Fields ?? {};
    const out = isOutbound(f), kind = bubbleKind(f);
    const q = findQ;
    const parts = [];
    if (isGroup(f) && !out) parts.push(el("div", { class: `cv-s ${SC(senderOf(f))}` }, [bdi(senderOf(f) || "Unknown sender"), filled(f.name_warning) ? el("span", { class: "cv-tag cv-tag-del" }, bdi(f.name_warning)) : null]));
    if (kind === "deleted") {
      parts.push(el("div", {}, "This message was deleted"));
      if (filled(f.body)) parts.push(el("div", { class: "cv-body" }, bdi(f.body)));
    } else {
      if (kind === "call") parts.push(el("div", { class: "cv-call" }, [el("span", { class: "cv-ci", "aria-hidden": "true" }, "☎"), el("span", {}, [bdi(fieldValueFor("message_type", f.message_type ?? "Call")), fmtDur(f.duration_seconds) ? ` · ${fmtDur(f.duration_seconds)}` : ""])]));
      if (kind === "attach") {
        const name = f.attachment_names || f.media_title || f.message_type || "Attachment";
        const ext = (String(f.attachment_names ?? "").match(/\.([A-Za-z0-9]{1,5})$/)?.[1] ?? String(f.attachment_type ?? "").split("/").pop() ?? "").slice(0, 4).toUpperCase() || "FILE";
        const sub = [f.message_type, f.attachment_type, fmtSize(f.attachment_size_bytes), fmtDur(f.duration_seconds)].filter(filled).join(" · ");
        parts.push(el("div", { class: "cv-att" }, [el("div", { class: "cv-ic" }, bdi(ext)), el("div", { class: "cv-attt" }, [el("div", { class: "cv-attn" }, bdi(name)), sub ? el("small", {}, bdi(sub)) : null])]));
      }
      if (kind === "location") parts.push(el("div", { class: "cv-loc" }, [el("div", { class: "cv-pin", "aria-hidden": "true" }), el("div", { class: "cv-coords" }, [el("b", {}, "Location"), el("div", { class: "mono" }, bdi(`${f.gps_latitude}, ${f.gps_longitude}`))])]));
      if (filled(f.body)) parts.push(el("div", { class: "cv-body" }, q ? highlight(f.body, [q], [], []) : bdi(f.body)));
    }
    const foot = [];
    if (f.starred === "true") foot.push(el("span", { class: "cv-star", title: "Starred" }, "★"));
    if (f.direction && !["incoming", "outgoing"].includes(f.direction)) foot.push(el("span", { class: "cv-st" }, bdi(fieldValueFor("direction", f.direction))));
    foot.push(el("time", { title: fmtInstant(f.timestamp_utc) }, it.ts ? clock(it.ts) : "--:--"));
    parts.push(el("div", { class: "cv-ft" }, foot));
    if (hasHit(it.fact)) parts.push(el("span", { class: "cv-hit " + sevTone(it.fact.Severity), title: "An analyzer hit or finding cites this message" }, "Hit"));
    const dim = q && !(it._t ??= textOf(f).toLowerCase()).includes(q);
    const cls = `cv-b${kind === "deleted" ? " cv-deleted" : ""}${it.fact === selFact ? " sel" : ""}${dim ? " cv-dim" : ""}${cur >= 0 && matches[cur] === idx ? " cv-cur" : ""}`;
    return el("div", { class: `cv-it cv-row ${out ? "cv-out" : "cv-in"}`, dataset: { i: String(idx) } }, [el("div", { class: cls, role: "button", tabindex: "0" }, parts)]);
  }

  function eventText(f) {
    const who = f.counterpart_name || f.counterpart || (f.from_me === "true" ? "Device owner" : "");
    return [who, f.action || fieldValueFor("message_type", f.message_type), f.affected_members && `→ ${f.affected_members}`, f.new_subject && `“${f.new_subject}”`, f.notice_text].filter(filled).join(" ");
  }

  function sysNode(it, idx) {
    const f = it.fact?.Fields ?? {};
    if (it.k === "d") return el("div", { class: "cv-it cv-day" }, [el("span", {}, dayLabel(it.day))]);
    const sel = it.fact === selFact ? " sel" : "";
    const at = it.ts ? clock(it.ts) : "--:--";
    if (it.k === "e") return el("div", { class: "cv-it cv-sys", dataset: { i: String(idx) } }, [el("span", { class: "cv-sysb" + sel, role: "button", tabindex: "0" }, [bdi(eventText(f)), ` · ${at}`])]);
    const missed = f.direction === "missed" || f.answered === "false";
    const d = fmtDur(f.duration_seconds);
    const what = `${missed ? "Missed " : ""}${f.call_type === "video" ? "video" : "voice"} call${missed || f.direction === "unknown" ? "" : ` · ${fieldValueFor("direction", f.direction)}`}${d ? ` · ${d}` : ""}`;
    return el("div", { class: "cv-it cv-sys", dataset: { i: String(idx) } }, [el("div", { class: `cv-call cv-sysb${missed ? " cv-missed" : ""}${sel}`, role: "button", tabindex: "0" }, [el("span", { class: "cv-ci", "aria-hidden": "true" }, missed ? "✕" : "☎"), el("span", {}, `${what} · ${at}`)])]);
  }

  let lastS = -1, lastE = -1;
  function renderStream(force = false, depth = 0) {
    if (!conv || !visible) return;
    ensureOffs();
    const n = conv.items.length;
    const top = stream.scrollTop, h = stream.clientHeight || 560;
    const s = Math.max(0, indexAt(Math.max(0, top - OVER))), e = Math.min(n, indexAt(top + h + OVER) + 1);
    if (force || s !== lastS || e !== lastE) {
      const next = new Map(), nodes = [];
      for (let i = s; i < e; i++) {
        let node = conv.nodes.get(i);
        if (!node) { const it = conv.items[i]; node = it.k === "m" ? bubbleNode(it, i) : sysNode(it, i); }
        next.set(i, node);
        nodes.push(node);
      }
      conv.nodes = next;
      inner.replaceChildren(...nodes);
      lastS = s; lastE = e;
    }
    inner.style.paddingTop = `${conv.offs[s]}px`;
    inner.style.paddingBottom = `${conv.offs[n] - conv.offs[e]}px`;
    // measure what is on screen, then correct the estimates and keep the reader's place
    const a = indexAt(top), before = conv.offs[a];
    let changed = false;
    for (let i = s; i < e; i++) {
      const node = conv.nodes.get(i);
      const hh = node.offsetHeight;
      if (hh > 0 && Math.abs(hh - conv.heights[i]) > 0.5) { conv.heights[i] = hh; changed = true; }
    }
    if (changed) {
      conv.dirty = true;
      ensureOffs();
      inner.style.paddingTop = `${conv.offs[s]}px`;
      inner.style.paddingBottom = `${conv.offs[n] - conv.offs[e]}px`;
      if (stick) stream.scrollTop = stream.scrollHeight;
      else if (conv.goal != null) stream.scrollTop = conv.offs[conv.goal] - (stream.clientHeight / 3);
      else stream.scrollTop = top + (conv.offs[a] - before);
      if (depth < 4) return renderStream(false, depth + 1);
    }
    pill.textContent = dayLabel(conv.items[conv.items[Math.min(n - 1, a)].di ?? a]?.day);
    pill.classList.toggle("on", n > 0 && stream.scrollTop > 0);
  }

  let raf = 0;
  const schedule = () => { if (!raf) raf = requestAnimationFrame(() => { raf = 0; renderStream(); }); };
  stream.addEventListener("scroll", schedule, { passive: true });
  for (const ev of ["wheel", "touchstart", "pointerdown", "keydown"]) stream.addEventListener(ev, () => { stick = false; conv && (conv.goal = null); }, { passive: true });
  const ro = new ResizeObserver(() => { if (conv && visible) { lastS = -1; schedule(); } });
  ro.observe(stream);

  function openThread(t, { keepFind = false } = {}) {
    selKey = t.key;
    lastThread.set(ctx.moduleId, t.key);
    const items = buildConversation(t, siblings, dayOf);
    const w = stream.clientWidth || 700;
    const heights = new Float64Array(items.length);
    for (let i = 0; i < items.length; i++) heights[i] = estimate(items[i], w);
    conv = { thread: t, items, heights, offs: new Float64Array(items.length + 1), dirty: true, nodes: new Map(), goal: null };
    stick = true; lastS = lastE = -1;
    hav.className = `cv-av cv-bg${hashOf(t.title) % PALETTE}`; hav.textContent = letter(t.title);
    hname.replaceChildren(bdi(t.title), t.warn ? el("span", { class: "cv-tag cv-tag-del" }, bdi(t.warn)) : "");
    hsub.replaceChildren(...[t.subtitle ? bdi(t.subtitle) : null, `${t.n.toLocaleString()} message(s)`, t.del ? `${t.del.toLocaleString()} deleted` : null, t.hits ? `${t.hits.toLocaleString()} with hits` : null].filter(Boolean).flatMap((x, i) => (i ? [" · ", x] : [x])));
    if (!keepFind) { fInput.value = ""; findQ = ""; }
    computeMatches();
    empty.textContent = "";
    stream.scrollTop = 1e9;
    renderStream(true);
    redrawThreads();
  }

  // ---- find in chat ----
  function computeMatches() {
    matches = []; cur = -1;
    if (conv && findQ)
      conv.items.forEach((it, i) => { if (it.k === "m" && (it._t ??= textOf(it.fact.Fields ?? {}).toLowerCase()).includes(findQ)) matches.push(i); });
    cur = matches.length - 1;
    fCount.textContent = findQ ? (matches.length ? `${cur + 1} of ${matches.length}` : "No matches") : "";
  }
  function goMatch(delta) {
    if (!matches.length) return;
    cur = (cur + delta + matches.length) % matches.length;
    fCount.textContent = `${cur + 1} of ${matches.length}`;
    jumpTo(matches[cur]);
  }
  function jumpTo(i) {
    stick = false; conv.goal = i; lastS = -1;
    ensureOffs();
    stream.scrollTop = conv.offs[i] - stream.clientHeight / 3;
    renderStream(true);
    conv.goal = null;
  }
  let findTimer = 0;
  fInput.addEventListener("input", () => {
    clearTimeout(findTimer);
    findTimer = setTimeout(() => { findQ = fInput.value.trim().toLowerCase(); if (!conv) return; conv.nodes.clear(); computeMatches(); if (cur >= 0) jumpTo(matches[cur]); else renderStream(true); }, 150);
  });
  fInput.addEventListener("keydown", (ev) => { if (ev.key === "Enter") { ev.preventDefault(); goMatch(ev.shiftKey ? 1 : -1); } });
  fPrev.addEventListener("click", () => goMatch(-1));
  fNext.addEventListener("click", () => goMatch(1));

  // ---- record detail: the shared drawer ----
  function openDetail(item) { selFact = item.fact; ctx.openRecord(item.fact); if (conv) { conv.nodes.clear(); renderStream(true); } }
  ctx.onRecordClose(() => { selFact = null; if (conv && visible) { conv.nodes.clear(); renderStream(true); } });
  const onPick = (ev) => {
    if (ev.type === "keydown" && ev.key !== "Enter" && ev.key !== " ") return;
    const holder = ev.target.closest?.(".cv-it[data-i]");
    if (!holder || !conv) return;
    if (ev.type === "click" && window.getSelection().toString()) return;
    if (ev.type === "keydown") ev.preventDefault();
    openDetail(conv.items[+holder.dataset.i]);
  };
  inner.addEventListener("click", onPick);
  inner.addEventListener("keydown", onPick);

  // ---- thread list events ----
  const pickThread = (ev) => {
    if (ev.type === "keydown" && ev.key !== "Enter" && ev.key !== " ") return;
    const node = ev.target.closest?.(".cv-th");
    if (!node) return;
    if (ev.type === "keydown") ev.preventDefault();
    openThread(shown[+node.dataset.i]);
  };
  tscroll.addEventListener("click", pickThread);
  tscroll.addEventListener("keydown", pickThread);
  let tqTimer = 0;
  tqInput.addEventListener("input", () => { clearTimeout(tqTimer); tqTimer = setTimeout(() => { tq = tqInput.value; filterThreads(); }, 200); });
  chipBtns.forEach((b) => b.addEventListener("click", () => {
    chip = b.dataset.f;
    chipBtns.forEach((x) => { const on = x === b; x.classList.toggle("on", on); x.setAttribute("aria-pressed", String(on)); });
    filterThreads();
  }));

  // ---- build ----
  host.appendChild(root);
  empty.textContent = "Building chat index…";
  const buildTimer = setTimeout(() => requestAnimationFrame(() => setTimeout(() => {
    if (!visible) return;
    threads = buildThreads(ctx.entries);
    // WhatsApp threads add their group events and calls (same filter, disclosed below the chips); SMS threads take neither.
    const fam = ctx.subArtifact === "WhatsApp Messages" ? ctx.family(["WhatsApp Group Events", "WhatsApp Calls"]) : { rows: [], from: [], trimmed: [], pending: false };
    siblings = indexSiblings(fam.rows.filter((f) => f.SubArtifact === "WhatsApp Group Events"), fam.rows.filter((f) => f.SubArtifact === "WhatsApp Calls"));
    famBox.replaceChildren(...famChips(fam, "cv-tag"));
    filterThreads();
    if (start?.peer) { const pk = peerKey(start.peer); const hit = threads.find((t) => !t.group && t.peerKey === pk); if (hit) selKey = hit.key; }
    const keep = threads.find((t) => t.key === selKey) ?? threads[0];
    if (keep) { empty.textContent = ""; openThread(keep, { keepFind: true }); const i = shown.indexOf(keep); if (i >= 0) tlist?.scrollToIndex(i, "center"); }
    else { empty.textContent = "No messages match the current filters."; hname.replaceChildren(); hsub.replaceChildren(); hav.textContent = ""; }
  }, 0)), 0);

  return () => {
    visible = false; conv = null;
    clearTimeout(buildTimer); clearTimeout(tqTimer); clearTimeout(findTimer); cancelAnimationFrame(raf);
    ro.disconnect();
    tlist?.dispose();
    root.remove();
  };
}

export const view = {
  id: "chat",
  label: "Chat",
  subArtifacts: ["WhatsApp Messages", "Messages"],
  appliesTo: (moduleId) => String(moduleId ?? "").startsWith("mobile."),
  render,
};
