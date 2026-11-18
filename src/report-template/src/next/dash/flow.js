// Where files went: opened files grouped by where they lived and by the kind of place they reached; each row opens its detail.
import { el, fmtN } from "../../modules/dom.js";
import { buildFlow } from "../../modules/data-movement.js";
import { when } from "../../modules/insight-kit.js";
import { sheet } from "../shell/kit.js";
import { icon } from "../shell/icons.js";
import { cleanText } from "../shell/text.js";
import { card, kvRows, preBox } from "../shell/ui.js";

const short = (s) => String(s ?? "").replace(/ \(serial.*/, "");
const noun = (n, one, many = `${one}s`) => `${fmtN(n)} ${n === 1 ? one : many}`;

function srcSheet(s) { sheet.open({ title: s.name, sub: "Your folder", body: [kvRows([["Files seen opened", s.files]]), preBox(s.ex)] }); }
function exitSheet(e) {
  sheet.open({ title: `${e.drive} ${e.vol || "unnamed volume"}`, sub: "Volume", body: [kvRows([["Drive", e.drive], ["Volume name", e.vol], ["Serial", e.ser], ["Files seen opened from it", e.files], ["Last access", e.last ? when(e.last) : "no time recorded"]]),
    el("h4", {}, e.usb.length ? "USB devices with this volume name" : "USB history"), e.usb.length ? preBox(e.usb.map((u) => `${short(u.dev)}${u.serial ? ` (${u.serial})` : ""}`)) : el("p", { class: "t-subhead c-3" }, "No USB history names this volume."), el("h4", {}, "Examples"), preBox(e.ex)] });
}

/** A row: title, one small line, a count and a chevron. */
export const mrow = (title, line, n, onClick, bar) => el("button", { type: "button", class: "mrow", onClick }, [
  el("span", { style: "min-width:0" }, [el("span", { class: "ftitle" }, cleanText(title)), line ? el("span", { class: "fchain" }, cleanText(line)) : null, bar != null ? el("span", { class: "meter" }, el("i", { style: `width:${Math.max(3, Math.round(bar * 100))}%` })) : null]),
  el("b", { class: "num w6" }, fmtN(n)), icon("chevron", "chev")]);
export const group = (label, rows) => rows.length ? el("div", { class: "mgroup" }, [el("div", { class: "mlabel" }, label), ...rows]) : null;

/** The card, or null when the scan holds no opened-file records. */
export function flowCard(app, facts) {
  const D = buildFlow(facts);
  if (!D.sources.length && !D.exits.length) return null;
  const mx = Math.max(1, ...D.sources.map((s) => s.files));
  const from = D.sources.slice().sort((a, b) => b.files - a.files).map((s) => mrow(s.name, `${noun(D.archBy[s.name] ?? 0, "archive")} among them`, s.files, () => srcSheet(s), s.files / mx));
  const ext = D.exits.slice().sort((a, b) => b.files - a.files).map((e) => mrow((e.vol && e.vol !== e.drive ? `${e.drive} ${e.vol}` : e.drive || "Unnamed volume"), e.usb.length ? `Matches USB history: ${short(e.usb[0].dev)}` : "No matching USB history", e.files, () => exitSheet(e)));
  const cloud = D.onedrive ? [mrow("Cloud-sync folder", `${D.cloud.length ? D.cloud.map((c) => c.app ?? c.provider).filter(Boolean).slice(0, 2).join(", ") : "Account not shown here"}`, D.onedrive, () => sheet.open({ title: "Cloud-sync folder", sub: "Cloud", body: [kvRows([["Files seen opened inside it", D.onedrive]]), ...D.cloud.map((c) => kvRows([["App", c.app ?? c.provider], ["Where", c.path ?? c.cloud_root]]))] }))] : [];
  const arch = Object.entries(D.archBy).map(([k, n]) => mrow(`Archives in ${k}`, "Opened by the user; contents were not read", n, () => sheet.open({ title: `Archives in ${k}`, sub: "Archives", body: [kvRows([["Archives seen", n]]), preBox(D.arch.filter((a) => a.folder === k).map((a) => a.t))] })));
  const went = [group("External volumes", ext), group("Cloud-sync folders", cloud), group("Archives that could carry files out", arch)].filter(Boolean);
  const body = el("div", { class: "mcols" }, [
    el("div", {}, group("Came from", from)),
    el("div", {}, went.length ? went : el("p", { class: "t-subhead c-3 flow-none" }, "No file reached a USB volume, cloud folder or archive in the records."))]);
  const info = D.rules.length ? el("span", { class: "info-i", tabindex: "0", role: "img", title: D.rules.join(" · "), "aria-label": `Checks run: ${D.rules.join(" · ")}` }, icon("info")) : null;
  return card("Where files went", `${fmtN(D.total)} opened-file records. Where they lived, and where they reached.`, body, info);
}
