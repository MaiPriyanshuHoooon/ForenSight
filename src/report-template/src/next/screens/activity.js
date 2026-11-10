// User activity: what the person did, from the records only a person leaves (last 7 days, timeline, documents opened, USB sessions, cloud accounts).
import { el, fmtN } from "../../modules/dom.js";
import { buildPerson } from "../../modules/user-activity.js";
import { SYSTEM_ACCT, hm, dkey, dlabel, when, base } from "../../modules/insight-kit.js";
import { sheet } from "../shell/kit.js";
import { tip } from "../shell/kit.js";
import { pageHead, sectionH, empty, card, chipRow, miniTable, plural, h4, kvRows, preBox } from "../shell/ui.js";

const DAY = 864e5;
const KINDS = ["Ran", "Opened", "Web", "USB", "Search", "Login", "Deleted"];
const RANGES = [["all", "All time", Infinity], ["d90", "Last 90 days", 90], ["d30", "Last 30 days", 30], ["d7", "Last 7 days", 7]];
// kind is told apart by a glyph and word, never by a categorical colour
const GLYPH = { Ran: "▶", Opened: "▤", Web: "◍", USB: "⏏", Search: "⌕", Login: "◉", Deleted: "✕" };
const kindTag = (k) => el("span", { class: "tag", style: "color:var(--tint-strong);min-width:78px;display:inline-flex;gap:6px" }, [el("span", { "aria-hidden": "true" }, GLYPH[k]), k]);

export async function mount(host, app) {
  host.append(pageHead("User activity", "What the person did on this machine, from the records only they leave."), el("div", { class: "card flat" }, el("p", { class: "t-subhead c-3" }, "Reading the records.")));
  let facts;
  try { facts = await app.allFacts(); } catch (e) { host.lastChild.replaceChildren(el("p", { class: "t-subhead c-2" }, `The records could not be read: ${e?.message ?? e}`)); return {}; }
  host.lastChild.remove();
  const P = buildPerson(facts);
  if (P.empty) { host.appendChild(card("User activity", null, empty("No user-activity records are in this scan. That can mean the execution, browser and shortcut collectors did not run or found nothing; see Scan integrity for what ran."))); return {}; }
  const S = { acct: "all", kind: "all", range: "all", limit: 100 };
  const okA = (a) => S.acct === "all" || !a || a === S.acct;
  const inR = (t) => { const d = RANGES.find((r) => r[0] === S.range)[2]; return d === Infinity || (t != null && t <= P.ref && t >= P.ref - d * DAY); };
  const weekHost = el("div", {}), tlHost = el("div", {}), docHost = el("div", {}), usbHost = el("div", {}), cloudHost = el("div", {});
  const redraw = () => { S.limit = 100; week(); timeline(); docs(); usb(); };

  const eventSheet = (e) => sheet.open({ title: e.text, sub: `${e.kind}, ${when(e.t)}`, body: [kvRows([["When", when(e.t)], ["What", e.text], ["Account", e.acct || "not recorded"]])] });
  function week() {
    const days = Array.from({ length: 7 }, (_, i) => dkey(P.ref - (6 - i) * DAY)), by = new Map(days.map((d) => [d, []]));
    P.events.filter((e) => okA(e.acct) && e.t <= P.ref).forEach((e) => by.get(dkey(e.t))?.push(e));
    const mx = Math.max(1, ...days.map((d) => by.get(d).length));
    weekHost.replaceChildren(el("div", { class: "strip", style: "height:120px;gap:10px" }, days.map((d) => { const ev = by.get(d);
      return el("button", { type: "button", class: "day", style: "width:auto;flex:1", "data-d": d, onClick: () => sheet.open({ title: dlabel(d), sub: plural(ev.length, "event"), body: ev.length ? el("div", { class: "rows" }, ev.slice(0, 120).map((e) => el("button", { class: "row", type: "button", style: "text-align:left;width:100%", onClick: () => eventSheet(e) }, [el("span", { class: "num t-footnote c-3", style: "width:44px" }, hm(e.t)), kindTag(e.kind), el("span", { class: "grow title", style: "font-weight:450" }, e.text)]))) : el("p", { class: "t-subhead c-3" }, "Nothing recorded on this day.") }) }, [el("b", {}, String(ev.length)), el("i", { style: `width:100%;max-width:56px;height:${Math.max(4, (ev.length / mx) * 56)}px` }), el("span", {}, dlabel(d).slice(0, 10))]); })));
  }
  tip.bind(weekHost, "[data-d]", (t) => { const d = t.dataset.d, ev = P.events.filter((e) => okA(e.acct) && dkey(e.t) === d); return { title: dlabel(d), rows: [["Events", String(ev.length)], ...KINDS.map((k) => [k, ev.filter((e) => e.kind === k).length || null])], note: "Click for the list" }; });

  function timeline() {
    const ev = P.events.filter((e) => (S.kind === "all" || e.kind === S.kind) && okA(e.acct) && inR(e.t) && e.t <= P.ref);
    if (!ev.length) return tlHost.replaceChildren(empty("No activity in this range."));
    let last = "";
    tlHost.replaceChildren(...ev.slice(0, S.limit).flatMap((e) => { const d = dkey(e.t), head = d !== last ? (last = d, [el("div", { class: "ghead", style: "margin-top:12px" }, el("h3", { class: "t-subhead w6" }, dlabel(d)))]) : [];
      return [...head, el("button", { type: "button", class: "row", style: "text-align:left;width:100%", onClick: () => eventSheet(e) }, [el("span", { class: "num t-footnote c-3", style: "width:44px;flex:none" }, hm(e.t)), kindTag(e.kind), el("span", { class: "grow title", style: "font-weight:450;white-space:normal" }, e.text), e.acct ? el("span", { class: "t-footnote c-3" }, e.acct) : null])]; }),
      el("p", { class: "note", style: "margin-top:10px" }, `${plural(ev.length, "event")}${ev.length > S.limit ? `; the newest ${fmtN(S.limit)} are shown` : ""}. Linked findings are on the Correlation page.`), ev.length > S.limit ? el("button", { class: "btn", onClick: () => { S.limit += 300; timeline(); } }, "Show 300 more") : null);
  }
  function docs() {
    const ds = P.docs.filter((d) => okA(d.acct) && inR(d.t));
    if (!P.docs.length) return docHost.replaceChildren(empty("No document-open records (shortcuts, Jump Lists, recent items) are in this scan."));
    docHost.replaceChildren(miniTable([
      { label: "Document", get: (d) => base(d.path).toLowerCase(), cell: (d) => el("b", { class: "w5" }, base(d.path)) },
      { label: "Last opened", get: (d) => d.t, cell: (d) => (d.t ? when(d.t) : "no time recorded") },
      { label: "Account", get: (d) => d.acct, cell: (d) => d.acct || "—" },
      { label: "Where", get: (d) => d.path, cell: (d) => el("span", { class: "mono t-footnote c-3", title: d.path }, d.path.length > 60 ? `…${d.path.slice(-59)}` : d.path) },
      { label: "Source", get: (d) => d.src },
    ], ds, { page: 12, searchText: (d) => `${d.path} ${d.acct} ${d.src}`, empty: "No documents opened in this range.", onRow: (d) => sheet.open({ title: base(d.path), sub: "Document opened", body: [kvRows([["Path", d.path], ["Last opened", d.t ? when(d.t) : "no time recorded"], ["Account", d.acct], ["Source record", d.src], ["Volume", d.vol]])] }) }));
  }
  function usb() {
    if (!P.usb.length) return usbHost.replaceChildren(empty("No USB device history is in this scan."));
    const list = P.usb.filter((u) => !u.first || inR(u.last ?? u.first));
    usbHost.replaceChildren(miniTable([
      { label: "Device", get: (u) => u.dev.toLowerCase(), cell: (u) => el("b", { class: "w5" }, u.dev) },
      { label: "First connected", get: (u) => u.first, cell: (u) => (u.first ? when(u.first) : "no time recorded") },
      { label: "Last removed", get: (u) => u.removed, cell: (u) => (u.removed ? when(u.removed) : "—") },
      { label: "Connections", num: true, get: (u) => u.count, cell: (u) => fmtN(u.count) },
      { label: "Capacity", get: (u) => u.cap ?? "", cell: (u) => u.cap ?? "—" },
    ], list, { page: 10, empty: "No USB device in this range.", onRow: (u) => sheet.open({ title: u.dev, sub: "USB device", body: [kvRows([["Vendor", u.vendor], ["Product", u.product], ["Serial", u.serial], ["Capacity", u.cap], ["Mounted at", u.mount], ["Volume name", u.vol], ["Connections", u.count], ["First connected", u.first ? when(u.first) : "no time recorded"], ["Last removed", u.removed ? when(u.removed) : null]]), P.usb.length && u.times.length ? h4("Every connection time") : null, u.times.length ? preBox(u.times.slice(0, 200).map((t) => when(t))) : null] }) }));
  }
  cloudHost.replaceChildren(P.cloud.length ? el("div", { class: "rows" }, P.cloud.map((x) => el("button", { type: "button", class: "row", style: "text-align:left;width:100%", onClick: () => sheet.open({ title: x.app ?? x.provider ?? "Cloud", sub: "Cloud sync", body: [kvRows(Object.entries(x).filter(([, v]) => v != null && v !== "" && v !== "None").slice(0, 16))] }) }, [el("span", { class: "grow" }, [el("span", { class: "title", style: "display:block" }, x.app ?? x.provider ?? "Cloud service"), el("span", { class: "meta", style: "display:block" }, x.path ?? x.cloud_root ?? x.record_type ?? "")])]))) : empty("No cloud-sync records are in this scan."));

  const acctSel = P.accounts.length > 1 ? el("select", { class: "theme-pick", "aria-label": "Account", onChange: (e) => { S.acct = e.target.value; redraw(); } }, [["all", "All accounts"], ...P.accounts.map((a) => [a, a])].map(([v, t]) => el("option", { value: v }, t))) : null;
  host.append(
    el("div", { class: "filters" }, [chipRow(RANGES.map(([v, t]) => [v, t]), () => S.range, (v) => { S.range = v; redraw(); }), acctSel]),
    card("Last 7 days", `Up to ${dlabel(dkey(P.ref))}. Select a day for its events.`, weekHost),
    sectionH("Timeline", "Newest first"), card("What happened", null, el("div", {}, [el("div", { style: "margin-bottom:12px" }, chipRow([["all", "All kinds"], ...KINDS.filter((k) => P.events.some((e) => e.kind === k)).map((k) => [k, k, P.events.filter((e) => e.kind === k).length])], () => S.kind, (v) => { S.kind = v; timeline(); })), tlHost])),
    sectionH("Documents opened", "From shortcut, Jump List and recent-item records"), card("Documents", null, docHost),
    sectionH("USB sessions"), card("USB devices", "Every device with connection history.", usbHost),
    sectionH("Cloud accounts"), card("Cloud sync", null, cloudHost));
  redraw();
  void SYSTEM_ACCT;
  return {};
}
