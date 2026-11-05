// usage: node scripts/check-phone-report.mjs <report.html> [dark|light] [outDir]
// Headless Chrome for Testing with its OWN profile (never the operator's browser). Counts only: no names, numbers, bodies or URLs are printed.
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
const [, , file, theme = "dark", out = path.join(os.tmpdir(), "phone-shots")] = process.argv;
fs.mkdirSync(out, { recursive: true });
const W = 1440, H = 900;
const CH = process.env.CHROME; if (!CH) { console.error("set CHROME to a Chrome for Testing binary"); process.exit(1); }
const port = 9300 + Math.floor(Math.random() * 500);
const prof = fs.mkdtempSync(path.join(os.tmpdir(), "fs-chrome-"));
const p = spawn(CH, ["--headless=new", "--disable-gpu", "--hide-scrollbars", `--remote-debugging-port=${port}`, `--window-size=${W},${H}`, `--user-data-dir=${prof}`, "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let tabs;
for (let i = 0; i < 50; i++) { try { tabs = await (await fetch(`http://127.0.0.1:${port}/json`)).json(); break; } catch { await sleep(200); } }
const ws = new WebSocket(tabs.find((t) => t.type === "page").webSocketDebuggerUrl);
await new Promise((r) => (ws.onopen = r));
let id = 0; const pend = {}, errs = [];
ws.onmessage = (m) => {
  const d = JSON.parse(m.data);
  if (d.id && pend[d.id]) { pend[d.id](d); delete pend[d.id]; }
  else if (d.method === "Runtime.exceptionThrown") errs.push(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text);
  else if (d.method === "Runtime.consoleAPICalled" && d.params.type === "error") errs.push("console.error " + d.params.args.map((a) => a.value || a.description).join(" "));
};
const send = (method, params = {}) => new Promise((r) => { const i = ++id; pend[i] = r; ws.send(JSON.stringify({ id: i, method, params })); });
const ev = async (e) => { const r = (await send("Runtime.evaluate", { expression: e, returnByValue: true, awaitPromise: true })).result; if (r.exceptionDetails) { errs.push("eval " + String(r.exceptionDetails.exception?.description || r.exceptionDetails.text).slice(0, 200)); return undefined; } return r.result?.value; };
await send("Runtime.enable"); await send("Page.enable");
await send("Emulation.setDeviceMetricsOverride", { width: W, height: H, deviceScaleFactor: 1, mobile: false });
await send("Page.navigate", { url: "file://" + file }); await sleep(3000);
if (theme === "light") await ev(`document.querySelector('[aria-label="Light theme"]').click()`);
const Q = (s) => `document.querySelectorAll(${JSON.stringify(s)}).length`;
const go = async (v) => { await ev(`location.hash='#${v}'`); await sleep(v === "phone-network" ? 4500 : 1500); };
const shot = async (v) => { const s = await send("Page.captureScreenshot", { format: "png" }); fs.writeFileSync(`${out}/${v}-${theme}.png`, Buffer.from(s.result.data, "base64")); };
const click = (sel) => ev(`(()=>{const e=document.querySelector(${JSON.stringify(sel)});if(!e)return false;e.dispatchEvent(new MouseEvent('click',{bubbles:true,cancelable:true}));return true})()`);
const center = (sel) => ev(`(()=>{const e=document.querySelector(${JSON.stringify(sel)});if(!e)return null;e.scrollIntoView({block:'center'});const r=e.getBoundingClientRect();return {x:r.left+r.width/2,y:r.top+r.height/2}})()`);
const move = async (x, y) => { await send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y }); await sleep(120); };
const tipLen = () => ev(`(()=>{const t=document.querySelector('.cor-tip');return t&&t.style.display==='block'?t.innerText.replace(/\\s+/g,' ').length:0})()`);
const hoverTip = async (sel) => { const c = await center(sel); if (!c) return null; await move(c.x - 3, c.y - 3); await move(c.x, c.y); return tipLen(); };
const drawerOpen = () => ev(`(()=>{const d=document.querySelector('.cor-drawer');return !!d&&!d.hidden})()`);
const closeDrawer = () => ev(`document.querySelector('.cor-drawer .cor-x')&&document.querySelector('.cor-drawer .cor-x').click()`);
const eq = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const R = {};
process.on("uncaughtException", (e) => { console.log("FAIL", e.message); errs.slice(0, 8).forEach((x) => console.log(" ", String(x).slice(0, 300))); p.kill(); process.exit(1); });
R.sidebar = await ev(`[...document.querySelectorAll('#sidebar a')].map(a=>a.innerText.trim().replace(/\\s+\\d+$/,'')).slice(0,9)`);
async function tools(v) {
  const n = await ev(Q(`#view-${v} .cw`));
  const with4 = await ev(`[...document.querySelectorAll('#view-${v} .cw')].filter(c=>['in','out','rs','fs'].every(a=>c.querySelector('.cor-gtools [data-a='+a+']'))).length`);
  const flt = await ev(Q(`#view-${v} .cw .flt`));
  const z = await ev(`(()=>{let ok=0,t=0;const num=s=>s?parseFloat(s):null;document.querySelectorAll('#view-${v} .cw').forEach(c=>{if(c.querySelector('canvas'))return;t++;const zi=c.querySelector('.zi'),g=()=>num(zi.style.width)!=null?num(zi.style.width)/100:num(zi.style.getPropertyValue('--tz'))??1;
    const b=a=>c.querySelector('.cor-gtools [data-a='+a+']');b('in').click();const up=g()>1;b('out').click();b('out').click();const dn=g()<1;b('rs').click();const rs=g()===1;if(up&&dn&&rs)ok++});return [ok,t]})()`);
  await ev(`document.querySelector('#view-${v} .cw .cor-gtools [data-a=fs]').click()`); await sleep(700);
  const f1 = await ev(`(()=>{const d=document.querySelector('dialog.cor-overlay-max');return {open:d.open,inside:!!d.querySelector('.cw'),w:Math.round(d.querySelector('.cw').getBoundingClientRect().width)}})()`);
  await shot(v + "-full");
  await ev(`document.querySelector('dialog.cor-overlay-max .cor-x').click()`); await sleep(500);
  const f2 = await ev(`(()=>{const d=document.querySelector('dialog.cor-overlay-max');return {open:d.open,back:!!document.querySelector('#view-${v} .cw')}})()`);
  R[v + "_tools"] = { cards: n, withAllFourButtons: with4, cardsWithFilters: flt, zoomInOutResetOk: z, fullscreenOpened: f1.open && f1.inside, fullscreenWidth: f1.w, closedAndRestored: !f2.open && f2.back };
}
/* a computer report (COMPUTER=1): the phone modules must be absent and the rest must still open */
if (process.env.COMPUTER) {
  const links = await ev(`[...document.querySelectorAll('#sidebar a')].map(a=>a.getAttribute('href'))`);
  const views = ["dashboard", "correlation", "machine-summary", "modules-overview", "critical-hits", "scan-integrity"];
  const opened = {};
  for (const v of views) { await go(v); opened[v] = await ev(`(()=>{const s=document.getElementById('view-${v}');return !!s&&s.getAttribute('aria-hidden')!=='true'&&s.innerText.length>20})()`); }
  await shot("computer-correlation");
  console.log(JSON.stringify({ sidebarLinks: links.length, phoneLinks: links.filter((h) => /phone-/.test(h)).length, phoneSections: await ev(Q("[id^=view-phone-]")), phoneCards: await ev(Q(".pv")), opened }));
  console.log("JS errors:", errs.length); errs.slice(0, 8).forEach((e) => console.log(" ", String(e).slice(0, 240)));
  p.kill(); process.exit(0);
}
/* correlation */
await go("correlation");
R.corr = await ev(`({verdictLine:document.querySelector('#view-correlation .cor-verdict h2')?.innerText.replace(/\\d+/g,'N'),keyVisualCards:${Q("#view-correlation .cgrid3 .cw")},k1_rects:${Q("#view-correlation .cgrid3 .cw:nth-child(1) svg rect")},k2_paths:${Q("#view-correlation .cgrid3 .cw:nth-child(2) svg path")},k3_bars:${Q("#view-correlation .cgrid3 .cw:nth-child(3) svg rect.fo")}})`);
R.corr.verdictNumbers = await ev(`(document.querySelector('#view-correlation .cor-verdict h2')?.innerText.match(/\\d+/g)||[]).join(',')`);
await shot("correlation"); await tools("correlation").catch(() => {});
/* person timeline */
await go("phone-timeline");
R.tl = { bubbles_calls: await ev(`[${Q("#view-phone-timeline .bub")},${Q("#view-phone-timeline .cb")}]`) };
for (const m of ["sms", "call", "both"]) { await click(`#view-phone-timeline [data-c=${m}]`); await sleep(250); R.tl["mode_" + m] = await ev(`[${Q("#view-phone-timeline .bub")},${Q("#view-phone-timeline .cb")}]`); }
R.tl.calendar = { lit_days: await ev(Q("#view-phone-timeline .cal i[data-n]")), insideDetailPane: await ev(`!!document.querySelector('#view-phone-timeline .dtl .calband .cal')`) };
const dayBefore = await ev(Q("#view-phone-timeline .dp"));
await click("#view-phone-timeline .cal i[data-n]"); await sleep(300);
R.tl.dayClick = { before: dayBefore, after: await ev(Q("#view-phone-timeline .dp")), chip: await ev(Q("#view-phone-timeline .cday")) };
await shot("timeline-day"); await click("#view-phone-timeline .cday"); await sleep(250); R.tl.dayClick.restored = (await ev(Q("#view-phone-timeline .dp"))) === dayBefore;
const rows0 = await ev(Q("#view-phone-timeline .row"));
await ev(`(()=>{const i=document.querySelector('#view-phone-timeline [data-f=d0]');i.value='2026-01-01';i.dispatchEvent(new Event('change'))})()`); await sleep(300);
R.tl.filters = { peopleBefore: rows0, afterDateFrom: await ev(Q("#view-phone-timeline .row")), resetShown: await ev(`!document.querySelector('#view-phone-timeline .fr').hidden`) };
await click("#view-phone-timeline .fr"); await sleep(200);
await click('#view-phone-timeline [data-ch="1"]'); await sleep(200); R.tl.filters.afterChannel1Off = await ev(Q("#view-phone-timeline .row")); await click("#view-phone-timeline .fr"); await sleep(200);
await click("#view-phone-timeline [data-sv=u]"); await sleep(200); R.tl.filters.unsavedOnly = await ev(Q("#view-phone-timeline .row")); await click("#view-phone-timeline .fr"); await sleep(200);
R.tl.hover_row_tip_chars = await hoverTip("#view-phone-timeline .row"); await move(5, 5);
R.tl.hover_name_tip_chars = await hoverTip("#view-phone-timeline .strip .nm"); await move(5, 5);
await click("#view-phone-timeline .strip .nm"); await sleep(300); R.tl.click_name_opens_drawer = await drawerOpen(); await shot("timeline-drawer");
R.tl.drawer_has_timeline_link = await ev(`!!document.querySelector('.cor-drawer .cor-open')`); await closeDrawer();
R.tl.hover_avatar_tip_chars = await hoverTip("#view-phone-timeline .mav"); await move(5, 5); await shot("timeline"); await tools("phone-timeline");
/* network */
await go("phone-network");
const sm = async () => JSON.parse(await ev(`JSON.stringify(__phoneNet.summary())`));
const S1 = await sm(); await shot("network-flow");
await ev(`__phoneNet.setMode('ego')`); await sleep(4500); const S2 = await sm(); await shot("network-ego");
const truth = await ev(`(()=>{const d=__phoneDs;return {calls:d.CALLS.length,people:new Set(d.CALLS.map(e=>e.p)).size,channels:new Set(d.CALLS.map(e=>e.ch)).size}})()`);
R.net_equality = { flow: { people: S1.people, channels: S1.channels.length, callsViaPeople: S1.callsViaPeople, callsViaOwner: S1.callsViaOwner, links: S1.links }, ego: { people: S2.people, channels: S2.channels.length, callsViaPeople: S2.callsViaPeople, callsViaOwner: S2.callsViaOwner, links: S2.links }, dataset: truth,
  same_node_ids: eq(S1.ids, S2.ids), same_channel_nodes: eq(S1.channels, S2.channels), same_link_count_and_totals: S1.callsViaPeople === S2.callsViaPeople && S1.callsViaOwner === S2.callsViaOwner && S1.links === S2.links, same_per_person_call_counts: eq(S1.perPerson, S2.perPerson),
  matches_dataset: S1.people === truth.people && S1.callsViaPeople === truth.calls && S1.channels.length === truth.channels, channels_are_own_nodes: S1.ids.filter((i) => i[0] === "c").length === truth.channels };
await click('#view-phone-network [data-ch="1"]'); await sleep(2500);
await ev(`(()=>{const i=document.querySelector('#view-phone-network [data-f=d0]');i.value='2025-06-01';i.dispatchEvent(new Event('change'))})()`); await sleep(2500); const F1b = await sm();
await ev(`__phoneNet.setMode('flow')`); await sleep(3500); const F2 = await sm();
R.net_equality.under_filters = { same_node_ids: eq(F1b.ids, F2.ids), same_per_person_counts: eq(F1b.perPerson, F2.perPerson), totals_ego_flow: [F1b.callsViaPeople, F2.callsViaPeople], channel1_node_gone: F2.channels.length === truth.channels - 1 };
await click("#view-phone-network .fr"); await sleep(2500);
async function dragTest(mode) {
  await ev(`__phoneNet.setMode('${mode}')`); await ev(`document.querySelector('#view-phone-network .g').scrollIntoView({block:'center'})`); await sleep(4500);
  const pos = JSON.parse(await ev(`(()=>{const n=__phoneNet.nodes.filter(n=>n.p!=null).sort((a,b)=>b.o.t-a.o.t)[3];const s=__phoneNet.G.graph2ScreenCoords(n.x,n.y);const r=document.querySelector('#view-phone-network .g').getBoundingClientRect();return JSON.stringify({id:n.id,x:s.x+r.left,y:s.y+r.top})})()`));
  const hit = await ev(`(()=>{const e=document.elementFromPoint(${pos.x},${pos.y});return e?(e.tagName.toLowerCase()+'.'+(e.className||'')+(e.closest('.hd2')?' IN-HEADER':'')):'none'})()`);
  // hover first: force-graph hit-tests on pointermove, so a press in the same instant lands on the background
  await move(pos.x - 3, pos.y - 3); await move(pos.x, pos.y); await sleep(250); await send("Input.dispatchMouseEvent", { type: "mousePressed", x: pos.x, y: pos.y, button: "left", clickCount: 1 });
  for (let i = 1; i <= 12; i++) { await send("Input.dispatchMouseEvent", { type: "mouseMoved", x: pos.x - 12 * i, y: pos.y + 16 * i, button: "left", buttons: 1 }); await sleep(30); }
  await send("Input.dispatchMouseEvent", { type: "mouseReleased", x: pos.x - 144, y: pos.y + 192, button: "left", clickCount: 1 });
  const read = () => ev(`(()=>{const n=__phoneNet.nodes.find(n=>n.id==='${pos.id}');return {x:n.x,y:n.y,fx:n.fx,fy:n.fy,tx:n.tx,ty:n.ty}})()`);
  const a = await read(); await sleep(5500); const b = await read(); const away = Math.hypot(a.x - a.tx, a.y - a.ty), d = Math.hypot(a.x - b.x, a.y - b.y);
  await shot("network-" + mode + "-dragged");
  return { element_under_press: hit, press_xy: [Math.round(pos.x), Math.round(pos.y)], viewport: [W, H], dropped_px_from_layout_slot: Math.round(away), pinned_fx_fy_set: b.fx != null && b.fy != null, moved_in_5s_after_drop_px: +d.toFixed(3), stays_where_dropped: d < 1 && away > 20 && b.fx != null };
}
R.drag_stays = { flow: await dragTest("flow"), ego: await dragTest("ego") };
R.net_interaction = {};
await ev(`__phoneNet.setMode('flow')`); await sleep(3500);
await ev(`document.querySelector('#view-phone-network .mn').value=2;document.querySelector('#view-phone-network .mn').dispatchEvent(new Event('input'))`); await sleep(3500);
R.net_interaction.pinned_after_rebuild_min2 = await ev(`__phoneNet.nodes.filter(n=>n.fx!=null&&n.p!=null).length`);
await ev(`document.querySelector('#view-phone-network .mn').value=1;document.querySelector('#view-phone-network .mn').dispatchEvent(new Event('input'))`); await sleep(3000);
await click("#view-phone-network [data-a=unpin]"); await sleep(500); R.net_interaction.pinned_after_unpin_all = await ev(`__phoneNet.nodes.filter(n=>n.fx!=null&&n.p!=null).length`);
await ev(`document.querySelector('#view-phone-network .g').scrollIntoView({block:'center'})`); await sleep(2500);
const np = JSON.parse(await ev(`(()=>{const n=__phoneNet.nodes.filter(n=>n.p!=null).sort((a,b)=>b.o.t-a.o.t)[0];const s=__phoneNet.G.graph2ScreenCoords(n.x,n.y);const r=document.querySelector('#view-phone-network .g').getBoundingClientRect();return JSON.stringify({x:s.x+r.left,y:s.y+r.top})})()`));
await move(np.x - 30, np.y - 30); await move(np.x, np.y); await sleep(200);
R.net_interaction.hover_node_tip = await ev(`(()=>{const t=document.querySelector('.cor-tip');return !!t&&t.style.display==='block'&&/Talk time/.test(t.innerText)})()`);
await send("Input.dispatchMouseEvent", { type: "mousePressed", x: np.x, y: np.y, button: "left", clickCount: 1 }); await send("Input.dispatchMouseEvent", { type: "mouseReleased", x: np.x, y: np.y, button: "left", clickCount: 1 }); await sleep(400);
R.net_interaction.click_node_opens_drawer = await drawerOpen(); await shot("network-drawer"); await closeDrawer();
const z0 = await ev(`__phoneNet.G.zoom()`); await click("#view-phone-network [data-a=in]"); await sleep(400); const z1 = await ev(`__phoneNet.G.zoom()`); await click("#view-phone-network [data-a=out]"); await click("#view-phone-network [data-a=out]"); await sleep(400); const z2 = await ev(`__phoneNet.G.zoom()`); await click("#view-phone-network [data-a=rs]"); await sleep(500);
R.net_interaction.zoom_in_works = z1 > z0; R.net_interaction.zoom_out_works = z2 < z1;
await ev(`document.querySelector('#view-phone-network .cor-gtools [data-a=fs]').click()`); await sleep(900);
R.net_interaction.fullscreen = { open: await ev(`document.querySelector('dialog.cor-overlay-max').open`), canvasWidth: await ev(`document.querySelector('dialog.cor-overlay-max canvas').clientWidth`) }; await shot("network-full");
await ev(`document.querySelector('dialog.cor-overlay-max .cor-x').click()`); await sleep(600);
R.net_tools = { cards: await ev(Q("#view-phone-network .cw")), withAllFourButtons: await ev(`[...document.querySelectorAll('#view-phone-network .cw')].filter(c=>['in','out','rs','fs'].every(a=>c.querySelector('.cor-gtools [data-a='+a+']'))).length`), filterBars: await ev(Q("#view-phone-network .flt")) };
R.labels = { everyLabelIsSavedNameOrNumber: await ev(`__phoneDs.PP.every(p=>p.l===(p.name||p.raw))&&__phoneDs.PP.filter(p=>p.saved).every(p=>p.l===p.name)&&__phoneDs.PP.filter(p=>!p.saved).every(p=>p.l===p.raw)`) };
/* calls */
await go("phone-calls");
const hasText = (re) => `[...document.querySelectorAll('#view-phone-calls .cw')].find(c=>/${re}/i.test(c.innerText))`;
R.bars = { cards: await ev(Q("#view-phone-calls .cw")), ranked_bars_b1_b2_b3: await ev(`[...document.querySelectorAll('#view-phone-calls .cw')].slice(0,3).map(c=>c.querySelectorAll('rect.bm1').length)`),
  heatmap_rects: await ev(`${hasText("When calls happen")}.querySelectorAll('svg rect').length`), night_by_person_stack_rects: await ev(Q("#view-phone-calls rect.nb")),
  talk_time_columns: await ev(`${hasText("How long calls last")}.querySelectorAll('svg g[data-tt]').length`), top_unsaved_rows: await ev(Q("#view-phone-calls table.tb tbody tr")),
  no_of_N_text: await ev(`!/night calls? of \\d+/i.test(document.getElementById('view-phone-calls').innerText)`), night_headline: await ev(`document.querySelector('#view-phone-calls .cw .chead').innerText.replace(/\\s+/g,' ').replace(/[0-9]+/g,'N')`) };
R.bars.cardsWithFilters = await ev(Q("#view-phone-calls .flt"));
const b1 = await ev(Q("#view-phone-calls .cw:first-of-type rect.bm1"));
await ev(`(()=>{const i=document.querySelector('#view-phone-calls .cw [data-f=d0]');i.value='2026-06-01';i.dispatchEvent(new Event('change'))})()`); await sleep(300);
R.bars.filter_firstCard_bars_before_after_dateFrom = [b1, await ev(Q("#view-phone-calls .cw:first-of-type rect.bm1"))]; await click("#view-phone-calls .cw .fr"); await sleep(200);
await click("#view-phone-calls .cw [data-sv=u]"); await sleep(300); R.bars.filter_firstCard_unsavedOnly = await ev(Q("#view-phone-calls .cw:first-of-type rect.bm1")); await click("#view-phone-calls .cw .fr"); await sleep(200);
R.bars.hover_bar_tip_chars = await hoverTip("#view-phone-calls .hb"); await move(5, 5);
await click("#view-phone-calls .hb"); await sleep(300); R.bars.click_bar_opens_drawer = await drawerOpen(); await closeDrawer();
R.bars.hover_unsaved_row_tip_chars = await hoverTip("#view-phone-calls table.tb tbody tr"); await move(5, 5);
R.bars.hover_legend_name_tip_chars = await hoverTip("#view-phone-calls .leg .lg"); await move(5, 5);
R.bars.hover_heatmap_cell_tip_chars = await hoverTip("#view-phone-calls svg rect[data-tt]"); await move(5, 5);
const sc = (y) => ev(`document.getElementById('content-pane').scrollTo(0,${y})`);
await sc(0); await shot("calls"); await sc(1150); await sleep(200); await shot("calls2"); await sc(1900); await sleep(200); await shot("calls3"); await sc(2700); await sleep(200); await shot("calls4"); await sc(0); await tools("phone-calls");
/* money */
await go("phone-money");
const mc = (re) => `[...document.querySelectorAll('#view-phone-money .cw')].find(c=>/${re}/i.test(c.innerText))`;
R.money = { cards: await ev(Q("#view-phone-money .cw")), line_points_in_out_paths: await ev(`[${Q("#view-phone-money circle.fi")},${Q("#view-phone-money circle.fo")},${Q("#view-phone-money path.si")}+${Q("#view-phone-money path.so")}]`),
  month_table_rows: await ev(`${mc("Month by month")}.querySelectorAll('tbody tr').length`), largest_rows: await ev(`${mc("Largest transactions")}.querySelectorAll('tbody tr').length`),
  by_sender_rows: await ev(`${mc("By sender")}.querySelectorAll('svg g[data-tt]').length`), by_name_rows: await ev(`${mc("By name written")}.querySelectorAll('svg g[data-tt]').length`),
  cardsWithFilters: await ev(Q("#view-phone-money .flt")), headline: await ev(`document.querySelector('#view-phone-money .chead').innerText.replace(/\\s+/g,' ').replace(/[0-9,]+/g,'N').slice(0,100)`),
  labelsMoneyNotPerPerson: await ev(`/not per person/i.test(document.querySelector('#view-phone-money .sub1').innerText)`) };
await click('#view-phone-money [data-s="1"]'); await sleep(300); R.money.own_scale_points = await ev(`[${Q("#view-phone-money circle.fi")},${Q("#view-phone-money circle.fo")}]`); await click('#view-phone-money [data-s="0"]');
const head0 = await ev(`document.querySelector('#view-phone-money .chead').innerText.replace(/\\s+/g,' ')`);
await click("#view-phone-money .cw [data-md=o]"); await sleep(300); const head1 = await ev(`document.querySelector('#view-phone-money .chead').innerText.replace(/\\s+/g,' ')`);
R.money.filter_money_out_off = { totalsChanged: head0 !== head1, outShowsZero: /money out\s*₹0/i.test(head1) }; await click("#view-phone-money .cw .fr"); await sleep(200);
await ev(`(()=>{const i=document.querySelector('#view-phone-money [data-f=amin]');i.value='5000';i.dispatchEvent(new Event('change'))})()`); await sleep(300); R.money.filter_min5000_largestRows = await ev(`${mc("Largest transactions")}.querySelectorAll('tbody tr').length`); await click("#view-phone-money .cw .fr"); await sleep(200);
await sc(0); await shot("money"); await sc(1000); await sleep(200); await shot("money2"); await sc(0); await tools("phone-money");
/* hover audit: every visible name or number inside a phone card must carry a tooltip (paths and counts only, never the text) */
const UNTIPPED = `(()=>{const names=new Set(__phoneDs.PP.map(p=>p.l)),skip='.flt,.cor-gtools,.cctl,.cfoot,.csub,.lbl,.note,.chx,input,select,button,.empty,.wd,.mh,text.tick,.dp,time,.bub';
  const tipped=e=>e.closest('[data-pid],[data-ptip],[data-tt],[data-tip],svg[data-xh]');const out={};
  document.querySelectorAll(VIEWS).forEach(cw=>{const w=document.createTreeWalker(cw,NodeFilter.SHOW_TEXT);let n;while((n=w.nextNode())){const s=n.nodeValue.trim(),e=n.parentElement;
    if(!s||!(/\\d/.test(s)||names.has(s))||e.closest(skip)||tipped(e)||!e.getClientRects().length)continue;
    const k=[e.parentElement?.tagName.toLowerCase()+'.'+(e.parentElement?.getAttribute('class')||'').split(' ')[0],e.tagName.toLowerCase()+'.'+(e.getAttribute('class')||'').split(' ')[0]].join('>');out[k]=(out[k]||0)+1}});return out})()`;
R.hover_audit = {};
for (const v of ["correlation", "phone-timeline", "phone-network", "phone-calls", "phone-money"]) {
  await go(v); await ev(`document.querySelectorAll('#view-${v} details').forEach(d=>d.open=true)`);
  R.hover_audit[v] = await ev(UNTIPPED.replace("VIEWS", JSON.stringify(v === "correlation" ? "#view-correlation .cgrid3 .cw" : `#view-${v} .cw`)));
}
R.hover_shows = {};
for (const [v, sel] of [["phone-calls", ".cw .chead [data-tip]"], ["phone-money", ".cw tbody tr[data-tip]"], ["phone-timeline", ".cb[data-tt]"], ["phone-timeline", ".lcount"], ["correlation", ".cgrid3 svg[data-xh]"]]) {
  await go(v); R.hover_shows[v + " " + sel] = await hoverTip(`#view-${v} ${sel}`); await move(5, 5);
}
R.hover_audit_untipped_total =Object.values(R.hover_audit).reduce((s, o) => s + Object.values(o || {}).reduce((a, b) => a + b, 0), 0);
console.log(JSON.stringify(R, null, 1)); console.log("JS errors:", errs.length); errs.slice(0, 8).forEach((e) => console.log(" ", String(e).slice(0, 240)));
p.kill(); process.exit(0);
