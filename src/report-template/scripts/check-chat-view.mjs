// usage: node scripts/check-chat-view.mjs <report.html> [dark|light] [outDir]  -- headless Chrome for Testing with its OWN profile. Counts and timings only.
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
const [, , file, theme = "dark", out = path.join(os.tmpdir(), "chat-shots")] = process.argv;
if (!fs.existsSync(file + ".synthetic")) { console.error("refusing: not a make-chat-fixture report (no .synthetic marker)"); process.exit(1); }
fs.mkdirSync(out, { recursive: true });
const CH = process.env.CHROME; if (!CH) { console.error("set CHROME to a Chrome for Testing binary"); process.exit(1); }
const port = 9300 + Math.floor(Math.random() * 500), prof = fs.mkdtempSync(path.join(os.tmpdir(), "fs-chrome-"));
const p = spawn(CH, ["--headless=new", "--disable-gpu", `--remote-debugging-port=${port}`, "--window-size=1440,900", `--user-data-dir=${prof}`, "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let tabs; for (let i = 0; i < 50; i++) { try { tabs = await (await fetch(`http://127.0.0.1:${port}/json`)).json(); break; } catch { await sleep(200); } }
const ws = new WebSocket(tabs.find((t) => t.type === "page").webSocketDebuggerUrl); await new Promise((r) => (ws.onopen = r));
let id = 0; const pend = {}, errs = [];
ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id && pend[d.id]) { pend[d.id](d); delete pend[d.id]; } else if (d.method === "Runtime.exceptionThrown") errs.push(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text); };
const send = (method, params = {}) => new Promise((r) => { const i = ++id; pend[i] = r; ws.send(JSON.stringify({ id: i, method, params })); });
const ev = async (e) => { const r = (await send("Runtime.evaluate", { expression: e, returnByValue: true, awaitPromise: true })).result; if (r.exceptionDetails) { errs.push("eval " + String(r.exceptionDetails.exception?.description || r.exceptionDetails.text).slice(0, 300)); return undefined; } return r.result?.value; };
await send("Runtime.enable"); await send("Page.enable");
await send("Page.navigate", { url: "file://" + file });
for (let i = 0; i < 120; i++) { await sleep(500); if (await ev(`document.querySelectorAll('section.view').length`) > 3) break; }
await sleep(1500); console.error('boot errors', errs.slice(0, 3));
if (theme === "light") await ev(`document.querySelector('[aria-label="Light theme"]').click()`);
const R = {};
const ids = await ev(`[...document.querySelectorAll('section.view')].map(s=>s.id)`); console.error(ids.filter(x=>/whats|message/.test(x)), ids.length);
const href = '#' + (ids.find(x=>/whatsapp-messages/.test(x))||'').replace('view-','');
R.viewHref = href;
await ev(`location.hash=${JSON.stringify(href)}`); await sleep(2500);
const V = `#view-${href.slice(1)}`;
R.tableRowsBefore = await ev(`document.querySelectorAll('${V} tbody tr.fact-row').length`);
R.toggle = await ev(`[...document.querySelectorAll('${V} .alt-seg button')].map(b=>b.textContent+':'+b.getAttribute('aria-pressed'))`);
const t0 = Date.now();
await ev(`document.querySelector('${V} .alt-seg button[data-v=chat]').click()`);
for (let i = 0; i < 100; i++) { if (await ev(`document.querySelectorAll('${V} .cv-b').length>0`)) break; await sleep(50); }
R.chatVisibleMs = Date.now() - t0;
R.threadRowsInDom = await ev(`document.querySelectorAll('${V} .cv-th').length`);
R.bubblesInDom = await ev(`document.querySelectorAll('${V} .cv-b').length`);
R.trimBanners = await ev(`document.querySelectorAll('${V} .alt-trim').length`);
R.tableRowsInChat = await ev(`document.querySelectorAll('${V} tbody tr.fact-row').length`);
R.atBottom = await ev(`(()=>{const s=document.querySelector('${V} .cv-stream');return Math.round(s.scrollHeight-s.scrollTop-s.clientHeight)})()`);
await ev(`document.querySelector('${V} .alt-host').scrollIntoView({block:'center'})`); await sleep(300);
await send("Page.captureScreenshot", {}).then((s) => fs.writeFileSync(`${out}/chat-${theme}.png`, Buffer.from(s.result.data, "base64")));
// open the biggest chat and scroll
R.bigOpen = await ev(`(()=>{const th=[...document.querySelectorAll('${V} .cv-th')];th[0].click();return document.querySelectorAll('${V} .cv-it').length})()`);
await sleep(300);
R.scroll = await ev(`(async()=>{const s=document.querySelector('${V} .cv-stream');const t=[];let frames=0;
  s.scrollTop=s.scrollHeight/2;await new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)));
  const a=performance.now();let worst=0,last=a;
  for(let i=0;i<120;i++){s.scrollTop-=900;await new Promise(r=>requestAnimationFrame(r));const n=performance.now();worst=Math.max(worst,n-last);last=n;frames++}
  return {frames,avgMs:Math.round((performance.now()-a)/frames*10)/10,worstFrameMs:Math.round(worst),bubbles:document.querySelectorAll('${V} .cv-b').length,pill:document.querySelector('${V} .cv-pill').textContent.length>0}})()`);
// open detail
R.detail = await ev(`(()=>{document.querySelector('${V} .cv-b').click();const d=document.querySelector('${V} .alt-drawer');return {open:document.querySelector('${V} .alt-host').classList.contains('alt-open'),fields:d.querySelectorAll('.grid').length}})()`);
await sleep(300);
await send("Page.captureScreenshot", {}).then((s) => fs.writeFileSync(`${out}/chat-detail-${theme}.png`, Buffer.from(s.result.data, "base64")));
// find
R.find = await ev(`(async()=>{const i=document.querySelector('${V} .cv-find');i.value='lorem';i.dispatchEvent(new Event('input'));await new Promise(r=>setTimeout(r,500));return {count:document.querySelector('${V} .cv-fcount').textContent,marks:document.querySelectorAll('${V} .cv-b mark').length,dim:document.querySelectorAll('${V} .cv-dim').length}})()`);
// chips + search
R.chipCounts = await ev(`(async()=>{const o={};for(const f of ['grp','del','hit','one','all']){document.querySelector('${V} .cv-chip[data-f='+f+']').click();await new Promise(r=>setTimeout(r,150));o[f]=document.querySelectorAll('${V} .cv-th').length}return o})()`);
// events and calls present in group chat?
R.eventsCalls = await ev(`(async()=>{const q=document.querySelector('${V} .cv-q');q.value='Group 2';q.dispatchEvent(new Event('input'));await new Promise(r=>setTimeout(r,600));document.querySelector('${V} .cv-th').click();await new Promise(r=>setTimeout(r,300));let s=document.querySelector('${V} .cv-stream');s.scrollTop=0;await new Promise(r=>setTimeout(r,300));const g=document.querySelectorAll('${V} .cv-sys').length;q.value='Person 1';q.dispatchEvent(new Event('input'));await new Promise(r=>setTimeout(r,600));document.querySelector('${V} .cv-th').click();await new Promise(r=>setTimeout(r,300));s=document.querySelector('${V} .cv-stream');s.scrollTop=s.scrollHeight;await new Promise(r=>setTimeout(r,400));return {groupEvents:g,callsInPerson1:document.querySelectorAll('${V} .cv-call.cv-sysb').length}})()`);
// back to table, then print media
await ev(`document.querySelector('${V} .alt-seg button[data-v=table]').click()`); await sleep(500);
R.tableRowsAfter = await ev(`document.querySelectorAll('${V} tbody tr.fact-row').length`);
await ev(`document.querySelector('${V} .alt-seg button[data-v=chat]').click()`); await sleep(1500);
await send("Emulation.setEmulatedMedia", { media: "print" }); await sleep(300);
R.print = await ev(`({chatHidden:getComputedStyle(document.querySelector('${V} .alt-host')).display, tableShown:getComputedStyle(document.querySelector('${V} .alt-table-host')).display})`);
R.smsToggle = await ev(`(async()=>{location.hash='#sub-mobile-ios-comms-messages';await new Promise(r=>setTimeout(r,2000));const b=document.querySelector('#view-sub-mobile-ios-comms-messages .alt-seg button[data-v=chat]');if(!b)return 'no toggle';b.click();await new Promise(r=>setTimeout(r,800));return document.querySelectorAll('#view-sub-mobile-ios-comms-messages .cv-b').length})()`);
R.errors = errs.slice(0, 6);
console.log(JSON.stringify(R, null, 1));
p.kill(); process.exit(0);
