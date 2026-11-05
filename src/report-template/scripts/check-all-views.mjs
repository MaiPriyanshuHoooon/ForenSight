// usage: node scripts/check-all-views.mjs <smoke.html>  -- mounts every registered view in the built report (headless Chrome for Testing, own profile); counts only.
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
const file = process.argv[2], meta = JSON.parse(fs.readFileSync(file + ".map.json"));
if (meta.fixture !== "forensight-synthetic-smoke") { console.error("refusing: not a make-smoke-fixture report"); process.exit(1); }
const map = meta.map;
const CH = process.env.CHROME; if (!CH) { console.error("set CHROME to a Chrome for Testing binary"); process.exit(1); }
const port = 9300 + Math.floor(Math.random() * 500);
const p = spawn(CH, ["--headless=new", "--disable-gpu", `--remote-debugging-port=${port}`, "--window-size=1440,900", `--user-data-dir=${fs.mkdtempSync(path.join(os.tmpdir(), "fs-chrome-"))}`, "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let tabs; for (let i = 0; i < 50; i++) { try { tabs = await (await fetch(`http://127.0.0.1:${port}/json`)).json(); break; } catch { await sleep(200); } }
const ws = new WebSocket(tabs.find((t) => t.type === "page").webSocketDebuggerUrl); await new Promise((r) => (ws.onopen = r));
let id = 0; const pend = {}; let errs = [];
ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id && pend[d.id]) { pend[d.id](d); delete pend[d.id]; } else if (d.method === "Runtime.exceptionThrown") errs.push((d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text).split("\n")[0]); else if (d.method === "Runtime.consoleAPICalled" && d.params.type === "error") errs.push("console.error " + d.params.args.map((a) => a.value || a.description).join(" ").slice(0, 160)); };
const send = (method, params = {}) => new Promise((r) => { const i = ++id; pend[i] = r; ws.send(JSON.stringify({ id: i, method, params })); });
const ev = async (e) => { const r = (await send("Runtime.evaluate", { expression: e, returnByValue: true, awaitPromise: true })).result; if (r.exceptionDetails) { errs.push("eval " + String(r.exceptionDetails.exception?.description || r.exceptionDetails.text).slice(0, 200)); return undefined; } return r.result?.value; };
await send("Runtime.enable"); await send("Page.enable");
await send("Page.navigate", { url: "file://" + file });
for (let i = 0; i < 120; i++) { await sleep(500); if (await ev(`document.querySelectorAll('section.view').length`) > 3) break; }
await sleep(1500);
const slug = (s) => s.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
const results = {};
const only = process.argv[3];
for (const [sub, vid] of Object.entries(map)) {
  if (only && vid !== only) continue;
  errs = [];
  const V = `#view-sub-smoke-mod-${slug(sub)}`;
  await ev(`location.hash='#${V.slice(6)}'`); await sleep(900);
  const has = await ev(`!!document.querySelector('${V} .alt-seg button[data-v="${vid}"]')`);
  const r = { toggle: has };
  if (has) {
    await ev(`document.querySelector('${V} .alt-seg button[data-v="${vid}"]').click()`); await sleep(900);
    r.mounted = await ev(`(()=>{const h=document.querySelector('${V} .alt-host');return !!h&&getComputedStyle(h).display!=='none'&&h.querySelector('.alt-body').children.length>0})()`);
    r.tableHidden = await ev(`getComputedStyle(document.querySelector('${V} .alt-table-host')).display==='none'`);
    r.nodes = await ev(`document.querySelectorAll('${V} .alt-body *').length`);
    r.drawer = await ev(`(async()=>{const host=document.querySelector('${V} .alt-host');const sel='${V} .alt-body [data-i],${V} .alt-body [role=button],${V} .alt-body button,${V} .alt-body tr,${V} .alt-body li,${V} .alt-body [tabindex],${V} .alt-body svg *,${V} .alt-body canvas';for(let it=0;it<80;it++){const list=[...document.querySelectorAll(sel)];if(!list.length)return false;const e=list[it%list.length];if(e.tagName==='CANVAS'){const rc=e.getBoundingClientRect();for(let k=1;k<48;k++){e.dispatchEvent(new MouseEvent('click',{bubbles:true,clientX:rc.left+rc.width*k/48,clientY:rc.top+5}));if(host.classList.contains('alt-open'))return true}continue}e.dispatchEvent(new MouseEvent('click',{bubbles:true,cancelable:true}));await new Promise(r=>setTimeout(r,40));if(host.classList.contains('alt-open'))return true}return false})()`);
    await ev(`document.querySelector('${V} .alt-seg button[data-v="table"]').click()`); await sleep(500);
    r.backToTable = await ev(`getComputedStyle(document.querySelector('${V} .alt-table-host')).display!=='none'&&document.querySelectorAll('${V} tbody tr.fact-row').length>0`);
  }
  r.errors = [...new Set(errs)].slice(0, 3);
  results[`${vid} @ ${sub}`] = r;
}
const byView = {};
for (const [k, r] of Object.entries(results)) { const v = k.split(" @ ")[0]; (byView[v] ??= []).push(r); }
const sum = Object.entries(byView).map(([v, rs]) => `${v}: subs=${rs.length} toggle=${rs.every((r) => r.toggle)} mounted=${rs.filter((r) => r.mounted).length}/${rs.length} drawer=${rs.filter((r) => r.drawer).length}/${rs.length} back=${rs.filter((r) => r.backToTable).length}/${rs.length} errors=${rs.reduce((n, r) => n + r.errors.length, 0)}`);
console.log(sum.join("\n"));
for (const [k, r] of Object.entries(results)) if (r.errors.length || !r.mounted || !r.drawer || !r.backToTable) console.log("ISSUE", k, JSON.stringify(r));
p.kill(); process.exit(0);
