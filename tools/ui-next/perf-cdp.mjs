// Real-time CDP perf run for the report (no virtual time). usage: node tools/ui-next/perf-cdp.mjs <report.html> <label> <out.json>; BRAVE=<browser binary> overrides the default; run each variant 3x interleaved and compare medians (see docs/HANDOFF-ROUND11.md section 1).
import { spawn } from "node:child_process"; import fs from "node:fs"; import os from "node:os";
const [file, label, outFile] = process.argv.slice(2);
const port = 9600 + Math.floor(Math.random() * 300), prof = `${os.tmpdir()}/fs-perf-prof-${port}`;
const br = spawn((process.env.BRAVE ?? "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"), ["--headless=new", `--remote-debugging-port=${port}`, `--user-data-dir=${prof}`, "--no-first-run", "--remote-allow-origins=*", "--window-size=1440,900", "--hide-scrollbars", "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ws, id = 0; const pend = new Map(), R = { label, file }, errs = [];
const send = (method, params = {}) => new Promise((res) => { const i = ++id; pend.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });
for (let i = 0; i < 100; i++) { try { const t = await (await fetch(`http://127.0.0.1:${port}/json`)).json(); const p = t.find((x) => x.type === "page"); if (p) { ws = new WebSocket(p.webSocketDebuggerUrl); break; } } catch {} await sleep(200); }
await new Promise((r) => (ws.onopen = r));
ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id && pend.has(d.id)) { pend.get(d.id)(d.result ?? d.error); pend.delete(d.id); } else if (d.method === "Runtime.exceptionThrown") errs.push(d.params.exceptionDetails.text + " " + (d.params.exceptionDetails.exception?.description ?? "").slice(0, 120)); };
const ev = async (expression) => (await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true })).result?.value;
const task = async () => { const m = (await send("Performance.getMetrics")).metrics; return m.find((x) => x.name === "TaskDuration").value * 1000; };   // cumulative main-thread task ms
const lt = () => ev(`(window.__lt||[]).map(x=>x)`);
await send("Runtime.enable"); await send("Page.enable"); await send("Performance.enable"); await send("HeapProfiler.enable");
await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
await send("Page.addScriptToEvaluateOnNewDocument", { source: `window.__lt=[];window.__fcp=null;try{new PerformanceObserver(l=>{for(const e of l.getEntries())window.__lt.push([Math.round(e.startTime),Math.round(e.duration)])}).observe({type:"longtask",buffered:true});new PerformanceObserver(l=>{for(const e of l.getEntries())if(e.name==="first-contentful-paint")window.__fcp=e.startTime}).observe({type:"paint",buffered:true})}catch(e){}` });
// a measured step: main-thread busy ms, long-task total/max/count during it
async function step(name, fn, settle = 700) {
  const n0 = (await lt()).length, t0 = await task(), w0 = performance.now(); await fn(); await sleep(settle);
  const t1 = await task(), L = (await lt()).slice(n0), o = { busy: Math.round(t1 - t0), wall: Math.round(performance.now() - w0), lt: L.reduce((a, x) => a + x[1], 0), ltMax: Math.max(0, ...L.map((x) => x[1])), ltN: L.length };
  (R.steps ??= {})[name] = o; return o;
}
const rect = (sel, n = 0) => ev(`(()=>{const e=document.querySelectorAll(${JSON.stringify(sel)})[${n}];if(!e)return null;const r=e.getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2,w:r.width,h:r.height}})()`);
const mouse = (type, x, y) => send("Input.dispatchMouseEvent", { type, x, y, button: type === "mouseMoved" ? "none" : "left", buttons: type === "mouseReleased" ? 0 : 1, clickCount: type === "mouseMoved" ? 0 : 1 });
const click = async (sel, n = 0) => { const r = await rect(sel, n); if (!r) { errs.push("missing " + sel); return; } await mouse("mouseMoved", r.x, r.y); await mouse("mousePressed", r.x, r.y); await mouse("mouseReleased", r.x, r.y); };
const waitFor = async (expr, max = 150000) => { const t = performance.now(); while (performance.now() - t < max) { if (await ev(expr)) return performance.now() - t; await sleep(250); } return -1; };

// ---- boot: busy time until the main thread goes quiet (2 s windows under 60 ms), FCP, time until the calendar rail exists
const T0 = performance.now(); await send("Page.navigate", { url: "file://" + file + "#/constellation" });
const railMs = await waitFor(`!!document.querySelector('.cn-ruler:not([hidden]) .yr')`);
let q = 0, last = await task(); while (performance.now() - T0 < 180000) { await sleep(2000); const t = await task(); if (t - last < 60) { if (++q >= 2) break; } else q = 0; last = t; }
R.boot = { railMs: Math.round(railMs), quietAt: Math.round(performance.now() - T0), busy: Math.round(await task()), fcp: Math.round(await ev(`window.__fcp`) ?? -1), ltTotal: (await lt()).reduce((a, x) => a + x[1], 0), nodes: (await send("Memory.getDOMCounters")).nodes };
// ---- idle Constellation (drifting) main-thread load over 6 s
{ const a = await task(), t = performance.now(); await sleep(6000); R.idleCpuPct = +(((await task()) - a) / (performance.now() - t) * 100).toFixed(1); }
{ await mouse("mouseMoved", 700, 450); await sleep(300); const a = await task(), t = performance.now(); await sleep(6000); R.driftCpuPct = +(((await task()) - a) / (performance.now() - t) * 100).toFixed(1); }   // awake drift, 6 s after a nudge
// ---- rail actions
await step("rail open year", () => click(".cn-ruler .yr", 0));
await step("rail day drag", async () => { const a = await rect(".cn-ruler .calb .d", 3), b = await rect(".cn-ruler .calb .d", 40); if (!a || !b) { errs.push("no days"); return; } await mouse("mouseMoved", a.x, a.y); await mouse("mousePressed", a.x, a.y); for (let i = 1; i <= 20; i++) { await mouse("mouseMoved", a.x + (b.x - a.x) * i / 20, a.y + (b.y - a.y) * i / 20); await sleep(16); } await mouse("mouseReleased", b.x, b.y); });
await step("rail all-years", () => click(".cn-ruler .back"));
await step("rail all-time", () => click(".cn-ruler .rh .cn-pill"));
// ---- pan + wheel on the overview canvas (ms of main thread over a 1.5 s drag)
await step("canvas pan 1.5s", async () => { const x = 700, y = 450; await mouse("mouseMoved", x, y); await mouse("mousePressed", x, y); for (let i = 1; i <= 60; i++) { await mouse("mouseMoved", x + i * 4, y + i * 2); await sleep(20); } await mouse("mouseReleased", x + 240, y + 120); }, 600);
// ---- category zoom: the group card in the side panel
await step("category zoom", () => click(".cn-card2 .pl button", 0), 1500);
await step("category zoom out", () => click(".cn-tools .back"), 1200);
// ---- screens: long tasks while they mount
for (const [n, h, w] of [["story", "#/story", 4000], ["correlation", "#/correlation", 4000], ["gallery", "#/gallery", 4000], ["search", "#/search", 2500]]) await step(n, () => ev(`location.hash=${JSON.stringify(h)}`), w);
// gallery: time until the first tile image exists
await ev(`location.hash="#/constellation"`); await sleep(1500);
{ const t0 = performance.now(); await ev(`location.hash="#/gallery"`); R.galleryFirstTileMs = Math.round(await waitFor(`!!document.querySelector('#page img, #page [style*="background-image"], #page .tile, #page .gl-tile')`, 15000)); R.galleryMountMs = Math.round(performance.now() - t0); }
// ---- dashboard leak over 5 visits (GC then count)
const counts = [];
for (let i = 0; i < 5; i++) { await ev(`location.hash="#/dashboard"`); await sleep(2500); await ev(`location.hash="#/machine"`); await sleep(1200); await send("HeapProfiler.collectGarbage"); const c = await send("Memory.getDOMCounters"); counts.push([c.nodes, c.jsEventListeners]); }
R.dashLeak = { counts, nodesPerVisit: Math.round((counts[4][0] - counts[0][0]) / 4), listenersPerVisit: +((counts[4][1] - counts[0][1]) / 4).toFixed(1) };
R.errs = [...new Set(errs)].slice(0, 5);
fs.writeFileSync(outFile, JSON.stringify(R, null, 1)); console.log(label, JSON.stringify({ boot: R.boot, idle: R.idleCpuPct, errs: R.errs }));
br.kill(); await sleep(500); fs.rmSync(prof, { recursive: true, force: true }); process.exit(0);
