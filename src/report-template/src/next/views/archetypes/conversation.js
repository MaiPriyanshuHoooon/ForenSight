// Conversation: threads on the left, bubbles on the right; calls and group notices from sibling sub-artifacts are merged into the thread.
import { el, icon, seg, chip, fmtBytes } from "../ui.js";
import { opener } from "../kit.js";
import { fmtN, highlight } from "../../../modules/dom.js";
import { peerKey, isOutbound, isDeleted, isGroup, senderOf, bubbleKind } from "../../../modules/alt-views/chat-model.js";
import { fx, msOf, hhmm, dayKey, dayLabel, shortDay, fmtDur, monogram, searchBox, trunc, modulesWith } from "./shared.js";

const MODE = { Messages: "m", "WhatsApp Messages": "m", "Call Log": "c", "WhatsApp Calls": "c", "WhatsApp Group Events": "e" };
const RAIL_PAGE = 120, THREAD_PAGE = 200;
export const viable = (facts) => facts.length >= 5;

const callLabel = (x) => {
  const miss = x.direction === "missed" || (x.direction === "incoming" && x.answered === "false");
  const dir = miss ? "Missed" : x.direction === "outgoing" ? (x.answered === "false" ? "Not answered" : "Outgoing") : "Incoming";
  const kind = x.call_type ? `${x.call_type} call` : /facetime/i.test(x.app ?? "") ? "FaceTime" : "call";
  return { miss, text: `${dir} ${kind}`, detail: x.answered === "true" || Number(x.duration_seconds) > 0 ? `lasted ${fmtDur(x.duration_seconds)}` : (x.call_outcome ?? "") };
};
const JOIN = { "member joined or was added": "joined or was added", "member removed": "was removed", "member left": "left" };
const noticeText = (x) => x.notice_text || (x.new_subject ? `Subject changed to "${x.new_subject}"` : x.affected_members && JOIN[x.action] ? `${x.affected_members} ${JOIN[x.action]}` : x.affected_members ? `${x.action ?? "Group event"}: ${x.affected_members}` : /\(type \d+\)$/.test(x.action ?? "") ? "Other group notice" : (x.action ?? x.message_type ?? "Group event"));
const previewOf = (it) => it.k === "c" ? callLabel(it.x).text : it.k === "e" ? noticeText(it.x) : isDeleted(it.x) ? "Message deleted" : (it.x.body || it.x.message_type || it.x.attachment_names || "");

export function mount(host, app, ctx) {
  const open = opener(app);
  const mode = MODE[ctx.subArtifact] ?? "m";
  const mk = (k) => (f) => ({ k, ts: msOf(f.Fields.timestamp_utc) ?? 0, f, x: f.Fields });
  const threads = new Map();
  const keyOf = (it) => (it.k === "c" || it.x.thread_id == null) ? `p:${peerKey(it.x.counterpart) || it.x.counterpart_name || "?"}` : `t:${it.x.thread_id}`;
  const add = (it, key) => {
    let t = threads.get(key);
    if (!t) threads.set(key, t = { key, items: [], group: false, name: "", chat: "", peer: "", n: { m: 0, c: 0, e: 0 }, last: 0, first: Infinity, del: 0, hit: 0, wa: key.startsWith("t:wa:") });
    t.items.push(it); t.n[it.k]++;
    if (isGroup(it.x)) t.group = true;
    if (!t.chat && it.x.chat_name) t.chat = it.x.chat_name;
    if (!t.name && it.x.counterpart_name) t.name = it.x.counterpart_name;
    if (!t.peer && it.x.counterpart && !isGroup(it.x)) t.peer = it.x.counterpart;
    if (isDeleted(it.x)) t.del++;
    if (it.x.finding_refs) t.hit++;
  };
  for (const f of ctx.facts) { const it = mk(mode)(f); add(it, keyOf(it)); }
  const list = () => [...threads.values()];
  const finish = () => {
    for (const t of list()) {
      t.items.sort((a, b) => a.ts - b.ts);
      const dated = t.items.filter((i) => i.ts);
      t.last = dated.length ? dated[dated.length - 1].ts : 0; t.first = dated.length ? dated[0].ts : 0;
      t.title = t.group ? (t.chat || "No name recorded") : (t.chat || t.name || t.peer || "Unknown contact");
      t.pk = t.group ? "" : peerKey(t.peer);
      t.preview = previewOf(t.items[t.items.length - 1]);
      t.hay = null;
    }
  };
  finish();

  // calls and group notices from the same module join the threads they belong to
  if (mode === "m") {
    const wa = ctx.subArtifact === "WhatsApp Messages";
    const sibs = wa ? [["WhatsApp Calls", "c"], ["WhatsApp Group Events", "e"]] : [["Call Log", "c"]];
    Promise.all(sibs.map(([s]) => Promise.all(modulesWith(app, s).map((m) => app.subFacts(m, s))).then((l) => l.flat()).catch(() => []))).then((res) => {
      const byPeer = new Map(), byKey = new Map(list().map((t) => [t.key, t]));
      for (const t of list()) if (t.pk && t.wa === wa) (byPeer.get(t.pk) ?? byPeer.set(t.pk, []).get(t.pk)).push(t);
      res.forEach((facts, i) => {
        const k = sibs[i][1];
        for (const f of facts) {
          const it = mk(k)(f);
          const t = k === "e" ? byKey.get(`t:${f.Fields.thread_id}`) : byPeer.get(peerKey(f.Fields.counterpart))?.[0];
          if (t) { t.items.push(it); t.n[k]++; }
        }
      });
      finish(); if (!dead) { drawKinds(); drawRail(); drawMain(); }
    });
  }

  const st = { sel: null, dir: "all", kind: "all", del: false, hit: false, q: "", tq: "", rail: RAIL_PAGE, lim: THREAD_PAGE };
  let dead = false;
  const kindOf = (it) => it.k === "c" ? "calls" : it.k === "e" ? "notices" : ["attach", "location"].includes(bubbleKind(it.x)) ? "media" : "text";
  const pass = (it) => {
    if (st.dir !== "all" && (it.k === "e" || (st.dir === "sent") !== (it.k === "c" ? it.x.direction === "outgoing" : isOutbound(it.x)))) return false;
    if (st.kind === "media" ? kindOf(it) !== "media" : st.kind !== "all" && kindOf(it) !== st.kind) return false;
    if (st.del && !isDeleted(it.x)) return false;
    if (st.hit && !it.x.finding_refs) return false;
    return true;
  };
  const hayOf = (t) => t.hay ??= `${t.title} ${t.peer} ${t.name} ${t.items.map((i) => `${i.x.body ?? ""} ${i.x.attachment_names ?? ""}`).join(" ")}`.toLowerCase();

  const rail = el("div", { class: "l cv-rail" }), main = el("div", { class: "cv-main" });
  const filtering = () => st.dir !== "all" || st.kind !== "all" || st.del || st.hit;
  const dirItems = [{ key: "all", label: "All" }, { key: "sent", label: "Sent" }, { key: "recv", label: "Received" }];
  const kindHost = el("span", { class: "cv-kinds" });
  const drawKinds = () => {
    if (mode !== "m") return;
    const any = (k) => list().some((t) => t.n[k]);
    const items = [{ key: "all", label: "All" }, { key: "text", label: "Text" }, { key: "media", label: "Media" }, ...(any("c") ? [{ key: "calls", label: "Calls" }] : []), ...(any("e") ? [{ key: "notices", label: "Notices" }] : [])];
    if (!items.some((i) => i.key === st.kind)) st.kind = "all";
    kindHost.replaceChildren(seg(items, st.kind, (k) => { st.kind = k; redraw(); }, "Kind").node);
  };
  drawKinds();
  host.appendChild(el("div", { class: "av-bar" }, [
    mode === "e" ? null : seg(dirItems, "all", (k) => { st.dir = k; redraw(); }, "Direction").node,
    mode === "m" ? kindHost : null,
    ctx.facts.some(isDeleted) ? chip("Deleted Only", false, (on) => { st.del = on; redraw(); }) : null,
    ctx.facts.some((f) => f.Fields.finding_refs) ? chip("Linked to a Finding", false, (on) => { st.hit = on; redraw(); }) : null,
    el("span", { class: "grow" }), searchBox((q) => { st.q = q; st.rail = RAIL_PAGE; drawRail(); }, "Search"),
  ].filter(Boolean)));
  const stage = el("div", { class: "av-stage cv-stage" }, [rail, main]);
  host.appendChild(stage);

  const visible = () => list().filter((t) => (!st.q || hayOf(t).includes(st.q)) && (!filtering() || t.items.some(pass))).sort((a, b) => b.last - a.last);
  function redraw() { st.lim = THREAD_PAGE; drawRail(); drawMain(); }
  function drawRail() {
    const ts = visible();
    if (!st.sel || !ts.includes(st.sel)) st.sel = ts[0] ?? null;
    const rows = ts.slice(0, st.rail).map((t) => {
      const n = filtering() ? t.items.filter(pass).length : t.items.length;
      const r = el("button", { type: "button", class: `av-row cv-trow ${t === st.sel ? "sel" : ""}` }, [
        monogram(t.title),
        el("div", { class: "cv-tmid" }, [el("div", { class: "cv-ttl" }, [el("b", {}, t.title), t.group ? el("span", { class: "sh-pill" }, "Group") : null]), el("div", { class: "cv-prev" }, t.preview.replace(/\s+/g, " "))]),
        el("div", { class: "cv-tr" }, [el("span", { class: "av-meta" }, t.last ? shortDay(t.last) : ""), el("span", { class: "vw-count-badge" }, fmtN(n))]),
      ]);
      r.addEventListener("click", () => { st.sel = t; st.lim = THREAD_PAGE; st.tq = ""; drawRail(); drawMain(); });
      return r;
    });
    rail.replaceChildren(...[el("div", { class: "av-meta cv-railhead" }, `${fmtN(ts.length)} conversation${ts.length === 1 ? "" : "s"}`), ...rows,
      ts.length > st.rail ? el("button", { type: "button", class: "vw-btn av-more", onClick: () => { st.rail += RAIL_PAGE; drawRail(); } }, `Show more (${fmtN(ts.length - st.rail)})`) : null,
      ts.length ? null : el("div", { class: "av-empty" }, "No conversations match these filters.")].filter(Boolean));
  }

  function bubble(it, t, terms) {
    const x = it.x, out = it.k === "c" ? x.direction === "outgoing" : isOutbound(x);
    const go = () => open(it.f, t.items.map((i) => i.f), { title: it.k === "c" ? callLabel(x).text : it.k === "e" ? "Group notice" : trunc(x.body || x.message_type || "Message", 90), subtitle: `${t.title} · ${fx(it.f, "timestamp_utc") ?? ""}` });
    if (it.k === "c" || it.k === "e") {
      const c = it.k === "c" ? callLabel(x) : null;
      const p = el("button", { type: "button", class: `cv-pill ${c?.miss ? "miss" : ""}` }, [icon(it.k === "c" ? "target" : "warn", 13), el("span", { class: "av-meta" }, it.ts ? hhmm(it.ts) : ""), el("span", {}, it.k === "c" ? `${c.text}${c.detail ? ` · ${c.detail}` : ""}` : noticeText(x))]);
      p.addEventListener("click", go); return el("div", { class: "cv-center" }, [p]);
    }
    const kind = bubbleKind(x), del = kind === "deleted";
    const chosen = x.sender_chosen_name, name = x.counterpart_name, who = chosen && name && chosen !== name ? `${chosen} · ${name}` : (chosen || name || senderOf(x));
    const body = x.body ? String(x.body) : "";
    const attach = x.attachment_names || x.attachment_type || x.media_title || x.attachment_count;
    const b = el("button", { type: "button", class: `cv-b ${out ? "out" : "in"} ${del ? "del" : ""}` }, [
      t.group && !out && who ? el("div", { class: "cv-who" }, who) : null,
      attach && !del ? el("div", { class: "cv-att" }, [icon("file", 16), el("div", {}, [el("div", { class: "cv-attn" }, String(x.attachment_names ?? x.media_title ?? x.attachment_type ?? `${x.attachment_count} attachment${Number(x.attachment_count) === 1 ? "" : "s"}`).split(/[;|]/)[0]), el("div", { class: "av-meta" }, [x.attachment_type, x.attachment_size_bytes ? fmtBytes(Number(x.attachment_size_bytes)) : null, x.duration_seconds ? fmtDur(x.duration_seconds) : null].filter(Boolean).join(" · "))])]) : null,
      kind === "location" && !del ? el("div", { class: "cv-att" }, [icon("target", 16), el("div", {}, `Location ${x.gps_latitude}, ${x.gps_longitude}`)]) : null,
      del ? "Message deleted" : body ? el("div", { class: "cv-text" }, terms.length ? highlight(body, terms, [], []) : body) : (!attach && x.message_type ? el("div", { class: "cv-text" }, x.message_type) : null),
      !del && x.media_title && body !== x.media_title ? el("div", { class: "av-meta" }, x.media_title) : null,
      el("div", { class: "cv-meta" }, [it.ts ? el("span", {}, hhmm(it.ts)) : null, x.read_utc || x.read === "true" ? el("span", {}, "Read") : null, x.finding_refs ? el("span", { class: "vw-flag" }, "Linked to a Finding") : null]),
    ]);
    b.addEventListener("click", go);
    return el("div", { class: `cv-row ${out ? "out" : "in"}` }, [b]);
  }

  function drawMain() {
    const t = st.sel;
    if (!t) { main.replaceChildren(el("div", { class: "av-empty" }, "No messages match these filters.")); return; }
    const terms = st.tq ? [st.tq] : [];
    const items = t.items.filter((i) => pass(i) && (!st.tq || `${i.x.body ?? ""} ${i.x.attachment_names ?? ""} ${i.x.media_title ?? ""}`.toLowerCase().includes(st.tq)));
    const shown = items.slice(Math.max(0, items.length - st.lim));
    const nodes = []; let day = null;
    for (const it of shown) {
      const d = it.ts ? dayKey(it.ts) : "undated";
      if (d !== day) { day = d; nodes.push(el("div", { class: "cv-day" }, el("span", {}, d === "undated" ? "No time recorded" : dayLabel(d)))); }
      nodes.push(bubble(it, t, terms));
    }
    const counts = [t.n.m ? `${fmtN(t.n.m)} message${t.n.m === 1 ? "" : "s"}` : null, t.n.c ? `${fmtN(t.n.c)} call${t.n.c === 1 ? "" : "s"}` : null, t.n.e ? `${fmtN(t.n.e)} notice${t.n.e === 1 ? "" : "s"}` : null].filter(Boolean).join(" · ");
    const q = el("input", { type: "search", class: "vw-input", placeholder: "Find in conversation", "aria-label": "Find in conversation", value: st.tq });
    q.addEventListener("input", () => { st.tq = q.value.trim().toLowerCase(); st.lim = THREAD_PAGE; const pos = q.selectionStart; drawMain(); const n = main.querySelector("input"); n.focus(); n.setSelectionRange(pos, pos); });
    const scroller = el("div", { class: "cv-scroll" }, [
      items.length > shown.length ? el("button", { type: "button", class: "vw-btn av-more", onClick: () => { const h = scroller.scrollHeight; st.lim += 300; drawMain(); const s = main.querySelector(".cv-scroll"); s.scrollTop = s.scrollHeight - h; } }, `Show earlier (${fmtN(items.length - shown.length)})`) : null,
      ...nodes, items.length ? null : el("div", { class: "av-empty" }, "No messages in this conversation match."),
    ].filter(Boolean));
    main.replaceChildren(
      el("div", { class: "cv-head" }, [monogram(t.title), el("div", { class: "cv-hmid" }, [el("h3", { class: "av-title" }, t.title), el("div", { class: "av-meta" }, [t.group ? "Group" : (t.peer && t.peer !== t.title ? t.peer : null), counts, t.first ? `${shortDay(t.first)} to ${shortDay(t.last)}` : null].filter(Boolean).join(" · "))]), el("span", { class: "vw-search" }, [icon("search"), q])]),
      scroller);
    scroller.scrollTop = scroller.scrollHeight;
  }
  drawRail(); drawMain();
  return { destroy() { dead = true; } };
}
