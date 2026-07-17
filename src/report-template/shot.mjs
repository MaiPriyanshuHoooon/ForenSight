import { chromium } from "playwright-core";
import fs from "node:fs";

const [, , filePath, outPath, actionsJson] = process.argv;
const actions = JSON.parse(actionsJson || "[]");
const CHROME = "/Users/priyanshu/Library/Caches/ms-playwright/chromium-1228/chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing";

const browser = await chromium.launch({ executablePath: CHROME });
const page = await browser.newPage({ viewport: { width: 1440, height: 960 } });
const errors = [];
const requests = [];
page.on("console", (msg) => { if (msg.type() === "error") errors.push(`[console.error] ${msg.text()}`); });
page.on("pageerror", (err) => errors.push(`[pageerror] ${err}`));
page.on("request", (req) => requests.push(req.url()));

await page.goto(`file://${filePath}`);
await page.waitForTimeout(400);

let fullPage = false;
for (const act of actions) {
  if (act.do === "click") { await page.click(act.sel); await page.waitForTimeout(200); }
  else if (act.do === "hash") { await page.evaluate((v) => (location.hash = v), act.value); await page.waitForTimeout(300); }
  else if (act.do === "wait") { await page.waitForTimeout(act.ms); }
  else if (act.do === "eval") { await page.evaluate(act.code); await page.waitForTimeout(150); }
  else if (act.do === "fill") { await page.fill(act.sel, act.value); await page.waitForTimeout(150); }
  else if (act.do === "hover") { await page.hover(act.sel); await page.waitForTimeout(150); }
  else if (act.do === "full") { fullPage = true; }
  else if (act.do === "emulateMedia") { await page.emulateMedia({ media: act.value }); await page.waitForTimeout(150); }
}

await page.screenshot({ path: outPath, fullPage });
await browser.close();

const external = requests.filter((u) => !u.startsWith("file://"));
console.log("CONSOLE_ERRORS:", JSON.stringify(errors));
console.log("EXTERNAL_REQUESTS:", JSON.stringify(external));
