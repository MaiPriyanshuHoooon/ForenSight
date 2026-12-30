// Keys & Secrets: what each key or secret unlocks, as a cross-module view over existing facts (links back to the source row, never a second copy).
import { moduleLabel, displayName } from "../shell/names.js";
import { el, clear, sevPill, fmt, plural, ct, emptyState } from "./evkit.js";
import { severityTier } from "../../modules/theme.js";
import { fmtInstant } from "../../modules/dom.js";
import { icon } from "../shell/icons.js";
import { thumbSrc } from "../views/ui.js";
import { relativeHref } from "../../modules/ram-manifest.js";
import { subRoute } from "../shell/sidebar.js";
import { isMac, volumeLabel } from "../../modules/mac-volumes.js";
import { copyText, loading } from "../shell/motion.js";
import "./keys.css";

const REC = "Recovered Encryption Keys", RECOV = "BitLocker Recovery Key", SEED = "Seed Phrases", SUMMARY = "Memory Key Scan Summary";
const WALLETFILE = new Set(["Wallet Contents", "Browser Wallet Extensions"]);
const walletHasSecret = (F) => has(F.seed_phrase) || has(F.private_keys) || has(F.master_private_key) || has(F.keychain_secret) || has(F.crack_hash);
const WIFI = new Set(["Saved Wi-Fi Networks", "iPhone Wi-Fi Networks", "Android Wi-Fi Networks"]);
const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const volKey = (s) => String(s ?? "").split(" (")[0].trim().replace(/[\\/]+$/, "").toLowerCase() || "/";
const volName = (s) => String(s ?? "").split(" (")[0].trim() || "/";
const has = (v) => v != null && v !== "" && v !== "None";

// PII Hit types that are a key or a token, with the name each value is shown under
const TOKEN = {
  API_KEY: (v) => (/^gh[pousr]_/.test(v) ? "GitHub Token" : /^xox/.test(v) ? "Slack Token" : /^AIza/.test(v) ? "Google API Key" : /^sk-ant-/.test(v) ? "Anthropic API Key" : "API Key"),
  CLOUD_ACCESS_KEY: (v) => (v.startsWith("ASIA") ? "Temporary AWS Access Key ID" : "AWS Access Key ID"),
  JWT: () => "Login Token (JWT)",
  PAYMENT_GATEWAY_KEY: () => "Payment Gateway Key",
  DB_CONNECTION_STRING: () => "Database Login",
};
// a value the scan rated weak is an example, a public key or a failed check; a login token must name its signing method
function isToken(F) {
  if (!Object.hasOwn(TOKEN, F.entityType ?? "") || !has(F.matchedValue) || /^weak/i.test(F.confidence ?? "")) return false;
  if (F.entityType !== "JWT") return true;
  try { return !!JSON.parse(atob(F.matchedValue.split(".")[0].replace(/-/g, "+").replace(/_/g, "/"))).alg; } catch { return false; }
}

/** Groups the facts by what they unlock; phone reports have no drives or memory keys. */
export function keysModel(facts, phone) {
  const m = { volumes: new Map(), wallets: [], passwords: [], privates: [], tokens: [], other: [], summary: null, rows: 0, worst: null, wifiNoPw: 0 };
  const byToken = new Map();
  const state = new Map(), crit = new Map(), vol = (name) => { const k = volKey(name); if (!m.volumes.has(k)) m.volumes.set(k, { name: volName(name), ram: [], disk: [] }); return m.volumes.get(k); };
  for (const f of facts) {
    const F = f.Fields ?? {}, s = f.SubArtifact;
    if (s === "FDE Volume State") state.set(volKey(F.volume), f);
    else if (s === "Active Full-Disk Encryption" && F.volume) crit.set(volKey(F.volume), f);
    else if (phone && !(s === SEED || s === "PII Hit" || WALLETFILE.has(s) || WIFI.has(s))) continue;
    else if (s === REC) { if (/rsa/i.test(F.key_type ?? "")) m.privates.push(f); else if (has(F.unlocks)) vol(F.unlocks).ram.push(f); else m.other.push(f); }
    else if (s === RECOV && F.recovery_password_present === "true") vol(F.volume).disk.push(f);
    else if (s === SEED) m.wallets.push(f);
    else if (s === "Memory Pattern Hits" && /wallet/i.test(F.kind ?? "")) m.wallets.push(f);
    else if (WALLETFILE.has(s) && walletHasSecret(F)) m.wallets.push(f);
    else if (WIFI.has(s)) { if (has(F.password)) m.passwords.push(f); else m.wifiNoPw++; }
    else if (s === "PII Hit" && isToken(F)) { const id = F.fullValue ?? F.matchedValue, t = byToken.get(id); if (t) t.all.push(f); else { const n = { f, all: [f] }; byToken.set(id, n); m.tokens.push(n); } } // one row per value
    else if (s === "PII Hit" && F.entityType === "PRIVATE_KEY") m.privates.push(f);
    else if (s === SUMMARY) m.summary = f;
  }
  for (const [k, v] of m.volumes) { v.state = state.get(k); v.crit = crit.get(k); }
  const otherN = m.other.length || Number(m.summary?.Fields?.unattributed_aes_count) || 0;
  m.otherN = otherN;
  const keyFacts = [...[...m.volumes.values()].flatMap((v) => [...v.ram, ...v.disk]), ...m.wallets, ...m.passwords, ...m.privates, ...m.tokens.map((t) => t.f), ...m.other];
  m.rows = keyFacts.length - m.other.length + (otherN ? 1 : 0); // the unmatched keys are one summary row
  for (const f of keyFacts) { if (!f.Severity) continue; const t = severityTier(f); if (m.worst == null || RANK[t] > RANK[m.worst]) m.worst = t; }
  return m;
}

const printing = () => !!document.documentElement.dataset.printMode;

/** One box per value, all the same size: a long value ends in "…" and opens in full under the pointer. The copy symbol copies the whole value and turns into a drawn tick (or a cross) for 1.4 s. */
function secret(full, label) {
  const text = String(full), said = el("span", { class: "sr", role: "status" }), v = el("span", { class: "ks-v" }, ct(text)); let timer;
  const cp = el("button", { type: "button", class: "ks-cp no-print", "aria-label": `Copy ${label}`, title: "Copy" }, [icon("copy", "ks-cp-i"), icon("check", "ks-cp-ok"), icon("x", "ks-cp-no")]);
  cp.addEventListener("click", () => copyText(text).then((ok) => {
    clearTimeout(timer); cp.dataset.st = ok ? "ok" : "no"; said.textContent = ok ? "Copied" : "Not copied";
    timer = setTimeout(() => { delete cp.dataset.st; said.textContent = ""; }, 1400);
  }));
  const box = el("div", { class: "ks-box", tabindex: "0", role: "group", "aria-label": label }, [v, cp, said]);
  // the full text is added only when the box cannot show all of it
  const open = () => { if (!box.querySelector(".ks-full") && v.scrollWidth > v.clientWidth) box.insertBefore(el("div", { class: "ks-full", "aria-hidden": "true" }, ct(text)), cp); };
  box.addEventListener("pointerenter", open); box.addEventListener("focus", open);
  return box;
}

const PATH_FIELDS = ["path", "file_path", "full_path", "source_file", "original_path", "image_path"];
const IMG = /^(JPG|JPEG|PNG|HEIC|HEIF|GIF|WEBP|BMP|TIF|TIFF)$/;
const extOf = (n) => (/\.([A-Za-z0-9]{1,6})$/.exec(n ?? "")?.[1] ?? "").toUpperCase();
const pathOf = (F) => PATH_FIELDS.map((k) => F[k]).find((v) => has(v));
/** Source rows by path, so a finding's path and alsoFoundAt places reach the row that carries export_file (an attachment uses its container's copy). */
function keptIndex(facts) {
  const by = new Map();
  for (const f of facts) { if (f.ModuleId?.startsWith("analyzers.")) continue; const p = pathOf(f.Fields ?? {}); if (p) (by.get(p) ?? by.set(p, []).get(p)).push(f); }
  const kept = (rows) => { for (const r of rows ?? []) { const F = r.Fields ?? {}; if (has(F.export_file)) return r; const c = by.get(F.container_path)?.find((x) => has(x.Fields?.export_file)); if (c) return c; } return null; };
  return (f) => {
    const F = f.Fields ?? {}, cands = [F.path, ...String(F.alsoFoundAt ?? "").split("; ")].filter(has), seen = new Set();
    for (const raw of cands) for (const c of [raw, /^(.*) \([^()]*\)$/.exec(raw)?.[1]]) { const r = c && kept(by.get(c)); if (r && !seen.has(r)) { seen.add(r); return r; } }
    return null;
  };
}

/** The kept copy: a picture is shown, any other file is a link. */
function keptCopy(src) {
  const F = src.Fields, file = F.export_file, name = file.split(/[\\/]/).pop(), href = relativeHref(file), img = thumbSrc(F) ?? (IMG.test(extOf(name)) ? href : null);
  const link = { href, target: "_blank", rel: "noopener", title: name };
  if (!img) return { link: el("a", { class: "ks-src", ...link }, "Open Kept Copy") };
  const pic = el("a", { class: "ct-tile ks-kept-a", ...link, "aria-label": `Open kept copy ${name}` }, el("div", { class: "ct-pv ks-pv shown has" }, el("img", { src: img, alt: "", loading: "lazy" })));
  pic.querySelector("img").addEventListener("error", () => pic.replaceWith(el("a", { class: "ks-src", ...link }, "Open Kept Copy")), { once: true });
  return { pic };
}

/** The complete value of a match. Reports made before the scan saved it hold only the start, so the rest is read from the row the match was found in. */
export function wholeValue(F, facts) {
  if (has(F.fullValue)) return F.fullValue;
  const v = String(F.matchedValue ?? ""), pem = PEM_HEADER.test(v.trim()), cut = v.endsWith("…");
  if (!pem && !cut) return v;
  const start = cut ? v.slice(0, -1) : v, off = Number(F.offset), len = Number(F.matchLength);
  for (const f of facts) {
    const G = f.Fields ?? {}, t = G[F.fieldName]; if (f.SubArtifact !== F.sourceSubArtifact || typeof t !== "string") continue;
    if (pem) { // every key file starts with the same line, so the file and the position must match too
      if (pathOf(G) !== F.path || !t.startsWith(start, off)) continue;
      const m = /^[\s\S]*?-----END [A-Z0-9 ]+-----/.exec(t.slice(off, off + 65536)); if (m) return m[0];
    } else { const i = t.indexOf(start); if (i >= 0) { const w = len ? t.slice(i, i + len) : /^[\w.-]*[\w-]/.exec(t.slice(i))?.[0] ?? ""; if (w.length > start.length) return w; } }
  }
  return pem ? "" : v;
}

const PEM_HEADER = /^-{3,}\s*BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?\s*-{3,}$/; // a header alone holds no secret material
const MAC_NOTE = "Memory key recovery is not available on macOS, so no encryption keys were recovered from memory.";
const CONF = { Weak: 0, Plausible: 1, Validated: 2, Confirmed: 3 };
// "plausible: BIP-39 checksum (...)" shows as "Plausible"; the full basis is in the record
const confWord = (c) => { const w = String(c ?? "").split(":")[0].trim(); return w.charAt(0).toUpperCase() + w.slice(1); };
const conf = (c0) => { const c = confWord(c0); return c ? el("span", { class: "ks-conf", "data-c": String(CONF[c] ?? 0), title: "How sure the scan is that this key is what it appears to be" }, c) : null; };
const dot = (...p) => p.filter(has).join(" · ");

export function mount(host, app) {
  let alive = true, redraw = null;
  clear(host);
  host.appendChild(loading("Loading keys and secrets…"));
  app.allFacts().then((facts) => { if (alive) build(facts); }).catch((e) => { if (alive) { clear(host); host.appendChild(el("div", { class: "card" }, [el("h3", {}, "Unable to load keys and secrets"), el("p", { class: "t-subhead c-2" }, `The report data is damaged. The full record is in facts.json. ${e?.message ?? ""}`)])); } });

  function build(facts) {
    clear(host);
    const mac = !app.isPhone && isMac(app.meta?.HostOs), m = keysModel(facts, app.isPhone), vols = [...m.volumes.values()], keysIn = (v) => v.ram.length + v.disk.length;
    const n = (v) => (typeof v === "number" ? fmt(v) : v);
    const tile = (v, l, d) => el("div", { class: "card ks-tile" }, [el("div", { class: `v${v ? "" : " zero"}` }, n(v)), el("div", { class: "l" }, l), d ? el("div", { class: "d" }, d) : null]);
    const lead = !m.rows
      ? "Nothing recorded that unlocks a drive, a wallet, a network or an account."
      : `${fmt(m.rows)} ${m.rows === 1 ? "item" : "items"} found, grouped by what each one unlocks. Every value is shown in full.`;
    host.appendChild(el("div", { class: "page-head" }, [el("div", {}, [el("h1", {}, "Keys & Secrets"), el("p", {}, lead)])]));
    const wifiNote = m.wifiNoPw ? `${plural(m.wifiNoPw, "saved Wi-Fi network")} ${m.wifiNoPw === 1 ? "was" : "were"} found without a password.` : "";
    if (!m.rows) {
      const mem = app.isPhone ? "" : mac ? MAC_NOTE + " " : m.summary ? "Memory was scanned for keys and none were recovered. " : "Memory was not scanned for keys: the option was not selected. ";
      host.appendChild(emptyState("No keys or secrets recorded.", `${mem}No saved Wi-Fi password, wallet recovery phrase, private key, API key or login token was found in the other artifacts.${wifiNote ? ` ${wifiNote}` : ""}`));
      return;
    }
    const tiles = [...(app.isPhone ? [] : [tile(vols.length, vols.length === 1 ? "Drive or Container" : "Drives and Containers", vols.length ? `${plural(vols.reduce((a, v) => a + keysIn(v), 0), "key")} found` : "")]),
      tile(m.wallets.length, "Wallet Items"), tile(m.passwords.length, "Saved Passwords"), tile(m.privates.length, "Private Keys"), tile(m.tokens.length, "API Keys and Tokens")];
    host.appendChild(el("div", { class: "stage-grid ks-tiles" }, tiles));

    const src = (f) => el("a", { class: "ks-src", href: subRoute(f.ModuleId, f.SubArtifact) }, `${moduleLabel(f.ModuleId)} › ${displayName(f.SubArtifact)}`);
    const findKept = keptIndex(facts);
    const row = (f, { title, detail, meta, sec, secLabel, noConf, openLink, withKept, noSrc }) => { const sf = withKept ? findKept(f) : null, kt = sf ? keptCopy(sf) : {}; return el("div", { class: "ks-row" }, [
      el("div", { class: "ks-line" }, [el("button", { type: "button", class: "ks-main", "aria-label": `${title}. Open Details.`, onClick: () => app.openRecord(f, { title: f.SubArtifact, siblings: [] }) }, ct(title)),
        el("div", { class: "ks-end" }, [noConf ? null : conf(f.Fields?.confidence), f.Severity ? sevPill(f) : null])]),
      sec != null && sec !== "" ? secret(sec, secLabel ?? title) : null,
      detail ? el("div", { class: "ks-d" }, ct(detail)) : null,
      el("div", { class: "ks-meta" }, [meta ? el("span", {}, ct(meta)) : null, openLink ? el("button", { type: "button", class: "ks-src ks-link", onClick: () => app.openRecord(f, { title: f.SubArtifact, siblings: [] }) }, "Open Record") : null, noSrc ? null : src(f), kt.link]), kt.pic ?? null]); };

    const ramRow = (f) => { const F = f.Fields ?? {};
      return row(f, { title: F.key_type ?? "Encryption key", detail: dot(F.algorithm, has(F.key_bits) ? `${F.key_bits}-bit` : ""), sec: F.key_hex, secLabel: "encryption key",
        meta: dot(F.unlocks_reason, has(F.key_fingerprint) ? `Fingerprint ${F.key_fingerprint}` : "", has(F.dump_offset) ? `Memory offset ${F.dump_offset}` : "", has(F.export_file) ? `Saved as ${F.export_file}` : "") }); };
    const diskRow = (f) => { const F = f.Fields ?? {};
      return row(f, { title: "BitLocker Recovery Key", detail: has(F.key_id) ? `Key ID ${F.key_id}` : "Read from the drive's key protectors", sec: F.recovery_password, secLabel: "recovery key", meta: "Found on the system" }); };
    const volCard = (v) => {
      const st = v.state?.Fields ?? {}, prov = dot(st.os_provider, has(st.encryption_method) ? st.encryption_method : "", has(st.protection_status) ? st.protection_status : "");
      return el("section", { class: "card ks-vol", "aria-label": `Keys for ${v.name}` }, [
        el("div", { class: "ks-vh" }, [el("span", { class: "ks-lock" }, icon("lock")), el("div", { class: "ks-vt" }, [el("div", { class: "t" }, ct(volumeLabel(v.name, app.meta?.HostOs))), el("div", { class: "d" }, [prov || "Encryption state not recorded", " · ", `${fmt(keysIn(v))} ${keysIn(v) === 1 ? "key unlocks" : "keys unlock"} it`].join(""))]), v.crit ? sevPill(v.crit) : null]),
        el("div", {}, [...v.ram.map(ramRow), ...v.disk.map(diskRow)])]);
    };

    const cap = new Set(), group = (id, title, rows, note) => {
      if (!rows.length) return null;
      const lim = cap.has(id) || printing() ? rows.length : 8;
      return el("section", { class: "card gcard", "aria-label": title }, [
        el("div", { class: "ghead" }, [el("h3", { class: "t-title3", style: "margin:0" }, title), el("span", { class: "c-3 t-subhead num" }, fmt(rows.length))]),
        note ? el("p", { class: "t-footnote c-3 ks-note" }, note) : null,
        el("div", {}, rows.slice(0, lim)),
        rows.length > lim ? el("div", { class: "ks-more" }, el("button", { type: "button", class: "btn ghost", onClick: () => { cap.add(id); render(); } }, `Show ${fmt(rows.length - lim)} More`)) : null]);
    };
    const srcLabel = (s) => s === "operator-password" ? "Decrypted with a supplied password" : s === "plaintext" ? "Read as plaintext (wallet had no password)" : "";
    const walletFileRow = (f) => { const F = f.Fields ?? {}, app = F.product_name || F.app || "Wallet";
      if (has(F.seed_phrase))
        return row(f, { title: `Seed Phrase (${app})`, sec: F.seed_phrase, secLabel: "seed phrase",
          meta: dot(srcLabel(F.decryption_source), has(F.path) ? F.path : "") });
      if (has(F.private_keys) || has(F.master_private_key) || has(F.keychain_secret)) {
        // a keychain item can be a PIN, password or token; it is called a private key only when its shape is one
        const kc = !has(F.private_keys) && !has(F.master_private_key), shape = /^(?:0x)?[0-9a-fA-F]{64}$|PRIVATE KEY|^[5KL][1-9A-HJ-NP-Za-km-z]{50,51}$/.test(String(F.keychain_secret ?? "").trim()), key = !kc || shape;
        return row(f, { title: `${key ? "Private Key" : "Keychain Secret"} (${app})`, sec: F.private_keys || F.master_private_key || F.keychain_secret, secLabel: key ? "private key" : "keychain secret",
          meta: dot(srcLabel(F.decryption_source), has(F.path) ? F.path : "") }); }
      return row(f, { title: `Encrypted Wallet (${app})`, detail: "Locked — a crack hash was exported for the lab", sec: F.crack_hash, secLabel: "wallet crack hash",
        meta: dot(has(F.crack_hash_mode) ? `Hashcat ${F.crack_hash_mode}` : "", has(F.crack_hash_file) ? `Saved as ${F.crack_hash_file}` : "", has(F.path) ? F.path : "") });
    };
    const seedRow = (f) => { const F = f.Fields ?? {};
      if (WALLETFILE.has(f.SubArtifact)) return walletFileRow(f);
      const memHit = f.SubArtifact !== SEED;
      return row(f, { withKept: true, noSrc: !memHit, openLink: !memHit, title: memHit ? `Wallet key${F.chain ? ` (${F.chain})` : ""}` : `${has(F.wordCount) ? `${F.wordCount}-word ` : ""}Seed Phrase`, detail: memHit ? String(F.matchedValue ?? "") : "", sec: memHit ? F.value : F.matchedValue, secLabel: memHit ? "wallet key" : "seed phrase",
        meta: dot(has(F.sourceApp) ? `In ${F.sourceApp}` : "", has(F.locationCount) ? `${fmt(F.locationCount)} ${F.locationCount === "1" ? "place" : "places"}` : "", has(F.occurrenceCount) ? `${fmt(F.occurrenceCount)} ${F.occurrenceCount === "1" ? "occurrence" : "occurrences"}` : "", has(F.timestamp_utc) ? fmtInstant(F.timestamp_utc) : "") }); };
    const wifiRow = (f) => { const F = f.Fields ?? {};
      return row(f, { title: F.ssid ?? "Saved network", detail: dot(has(F.security_type) ? F.security_type : "", F.status), sec: F.password, secLabel: "network password", meta: dot(has(F.last_connected_utc) ? `Last connected ${fmtInstant(F.last_connected_utc)}` : "") }); };
    const privRow = (f) => { const F = f.Fields ?? {};
      return f.SubArtifact === REC
        ? row(f, { title: F.key_type ?? "RSA private key", detail: dot(has(F.rsa_modulus_bits) ? `${F.rsa_modulus_bits}-bit` : "", has(F.rsa_public_fingerprint) ? `Public fingerprint ${F.rsa_public_fingerprint}` : ""), sec: F.key_hex, secLabel: "private key", meta: dot(F.unlocks_reason, has(F.export_file) ? `Saved as ${F.export_file}` : "") })
        : row(f, { withKept: true, title: "Private key block", detail: F.path ?? "", sec: wholeValue(F, facts), secLabel: "private key", meta: "Found in a file", openLink: true }); };
    const tokenRow = ({ f, all }) => { const F = f.Fields, places = [...new Set(all.map((x) => x.Fields.path || x.Fields.sourceSubArtifact).filter(has))];
      return row(f, { withKept: true, title: TOKEN[F.entityType](F.matchedValue), detail: places.slice(0, 2).join(", "), sec: wholeValue(F, facts), secLabel: "key or token", openLink: true,
        meta: dot(places.length > 2 ? `${fmt(places.length)} places` : "", F.entityType === "CLOUD_ACCESS_KEY" ? "Names the AWS account; its secret key is stored separately" : "") }); };
    const otherRow = () => { const f = m.other[0] ?? m.summary, F = m.other[0]?.Fields ?? {}, file = has(F.export_file) ? F.export_file : m.summary?.Fields?.unattributed_export_file;
      return row(f, { title: `${fmt(m.otherN)} further ${m.otherN === 1 ? "key" : "keys"} found in memory`, detail: "Not matched to any drive on the selected volume", noConf: true, meta: has(file) ? `Saved as ${file}` : "" }); };

    const list = el("div", { class: "stack gap5" });
    host.appendChild(list);
    if (wifiNote) host.appendChild(el("p", { class: "t-footnote c-3", style: "margin-top:var(--s5)" }, wifiNote));
    if (mac) host.appendChild(el("p", { class: "t-footnote c-3", style: "margin-top:var(--s5)" }, MAC_NOTE));
    function render() {
      clear(list);
      const parts = [
        vols.length && !app.isPhone ? el("section", { class: "ks-group", "aria-label": "Unlocks a Drive or Container" }, [el("div", { class: "ghead" }, [el("h3", { class: "t-title3", style: "margin:0" }, "Unlocks a Drive or Container"), el("span", { class: "c-3 t-subhead num" }, fmt(vols.length))]), el("div", { class: "stack gap4" }, vols.map(volCard))]) : null,
        group("wallets", "Wallets", m.wallets.map(seedRow), "Recovery phrases and wallet keys are shown in full — handle this report as a secret that can move funds."),
        group("passwords", "Network and Device Passwords", m.passwords.map(wifiRow)),
        group("privates", "Private Keys", m.privates.map(privRow)),
        group("tokens", "API Keys and Tokens", m.tokens.map(tokenRow), "Each one can give access to an online account or service. The scan does not test whether it still works."),
        m.otherN ? group("other", "Other Keys in Memory", [otherRow()]) : null,
      ];
      for (const p of parts) if (p) list.appendChild(p);
    }
    render(); redraw = render;
  }
  return { unmount() { alive = false; } };
}
