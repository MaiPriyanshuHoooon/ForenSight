// Network Activity: endpoints map and flagged connections, Wi-Fi networks, external IP, and the other network artifacts.
import { loading } from "../shell/motion.js";
import { el, fmtN, fmtInstant } from "../../modules/dom.js";
import { buildEndpoints, isListen, progOf as rawProg, hostOf, placeOf } from "../../modules/correlation-endpoints.js";
import { CORRELATION_MODULE, parseFinding } from "../../modules/correlation.js";
import { ABSENT } from "../../modules/correlation-ui.js";
import { fieldLabelFor, fieldValueFor, isHiddenField } from "../../modules/field-labels.js";
import { cleanText } from "../shell/text.js";
import { sheet, sevPill, sectionNav, landOn } from "../shell/kit.js";
import { moduleLabel } from "../shell/names.js";
import { buildCards } from "./correlation-cards.js";
import { icon } from "../shell/icons.js";
import { pageHead, empty, plural, h4, kvRows, preBox } from "../shell/ui.js";
import { subRoute } from "../shell/sidebar.js";
import { networkMap } from "./machine-net.js";
import { tipHide } from "./evkit.js";

// raw owner placeholders read as plain names
const progOf = (F) => { const n = rawProg(F); return n === "owner not resolved" ? "Program not identified" : n.replace(/^pid (\d+)$/, "Process $1"); };
const stateWord = (v) => ({ LISTEN: "Listening", LISTENING: "Listening", ESTABLISHED: "Connected" })[String(v).toUpperCase()] ?? v;
const LABEL = { pid: "Process ID", ppid: "Parent Process ID", owner_command: "Program" };
const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const day = (iso) => (iso ? fmtInstant(iso).slice(0, 10) : null);
const sect = (id, title, body) => ({ id, label: title, el: el("section", { class: "sect wide", "aria-label": title }, [el("div", {}, [el("h2", {}, title)]), el("div", {}, body)]) });
const srcLine = (f) => `${f.SubArtifact} · ${moduleLabel(f.ModuleId)}`;
// the other network records, each linking to its own artifact type table; keys name the field that identifies a row
const OTHER = [["Connected Devices (ARP)", "ip", "Connected Devices", ""], ["VPN Apps", "app|profile_name", "VPN Apps", ""], ["Mapped Network Drives", "remote_path|path|drive", "Mapped Network Drives", ""], ["RDP Sessions", "", "RDP Sessions", "Remote Desktop logins"], ["Outgoing RDP Connections", "remote_computer", "Outgoing RDP Connections", "Remote computers this PC connected to"], ["SSH Keys/Trust", "host|artifact", "SSH Keys and Trusted Hosts", ""], ["Docker Daemon Socket", "path", "Docker Control Socket", "Lets a program control Docker"]];
const row = (k, v, sub, onClick) => el("button", { type: "button", class: "kv", onClick }, [el("span", { class: "k" }, k), el("span", { class: "v rowpill" }, [el("span", {}, [v, sub]), icon("chevron", "chev")])]);

export async function mount(host, app, { args = [] } = {}) {
  host.append(pageHead("Network Activity"), loading("Loading network activity…"));
  let facts;
  try { facts = await app.allFacts(); } catch (e) { host.lastChild.textContent = `Unable to load network activity. ${e?.message ?? e}`; return {}; }
  host.lastChild.remove();
  let map = null;
  const cards = buildCards(facts), heading = (fd) => cleanText(cards.byId.get(fd.id)?.d?.title ?? fd.title);
  const byId = new Map(facts.filter((f) => f.ModuleId === CORRELATION_MODULE && f.SubArtifact === "Correlated Finding").map(parseFinding).map((f) => [f.id, f]));
  const E = buildEndpoints(facts);
  const subFacts = (name) => facts.filter((f) => f.SubArtifact === name);
  const toSub = (f) => { sheet.close(true); app.go(subRoute(f.ModuleId, f.SubArtifact)); };
  const hasPage = (f) => f && app.index.get(f.ModuleId)?.has(f.SubArtifact);
  const openAll = (f, label) => (hasPage(f) ? el("button", { type: "button", class: "btn ghost", onClick: () => toSub(f) }, [label, icon("chevron")]) : null);
  const sections = [];

  // ---- endpoints ----
  if (E.conns.length) {
    const flagOf = (f) => { const fl = E.flags.get(f.Fields.remote_address); const fd = String(f.Fields.finding_refs ?? "").split(",").map((r) => byId.get(r)).filter(Boolean).sort((a, b) => RANK[b.tier] - RANK[a.tier])[0]; return fl ? { tier: fl.tier, text: fl.what, fd } : fd ? { tier: fd.tier, text: heading(fd), fd } : null; };
    const openConn = (f) => { tipHide(); const F = f.Fields, m = flagOf(f); sheet.open({ title: `${progOf(F)} → ${isListen(F) ? `listening ${F.local_address ?? ""}` : F.remote_address}`, sub: srcLine(f), body: [
      kvRows([["Flag", m?.text],  ["Place", isListen(F) ? "This PC" : placeOf(hostOf(F.remote_address))], ...Object.entries(F).filter(([k, v]) => !ABSENT(v) && !isHiddenField(k) && k !== "owner_status" && !(k === "remote_address" && isListen(F))).map(([k, v]) => [LABEL[k] ?? fieldLabelFor(k), k === "state" ? stateWord(v) : fieldValueFor(k, v)])])],
      foot: m?.fd ? el("button", { class: "btn primary grow", onClick: () => { sheet.close(true); app.go(`#/correlation/${encodeURIComponent(cards.byId.get(m.fd.id)?.id ?? m.fd.id)}`); } }, "Open Correlated Finding") : null }); };
    const flagged = E.conns.filter((f) => flagOf(f));
    const where = (F) => (isListen(F) ? `Listening on ${F.local_address ?? "this PC"}` : `${F.remote_address} · ${placeOf(hostOf(F.remote_address))}`);
    const tbl = flagged.length ? el("div", { style: "margin-top:var(--s5)" }, [el("h3", { class: "sub-h", style: "margin:0 0 var(--s3)" }, "Flagged Connections"), el("div", { class: "card" }, flagged.map((f) => { const m = flagOf(f);
      return row(el("span", {}, [el("b", { class: "w6", style: "color:var(--label-1)" }, progOf(f.Fields)), el("small", { class: "c-3", style: "display:block;font-size:var(--fs-subhead)" }, where(f.Fields))]), sevPill(m.tier), el("small", {}, m.text), () => openConn(f)); }))]) : null;
    const remotes = new Set(E.conns.filter((f) => !isListen(f.Fields)).map((f) => f.Fields.remote_address)), progs = new Set(E.conns.map((f) => progOf(f.Fields)));
    const stats = [[E.conns.length, "Connections"], [remotes.size, "Remote Addresses"], [progs.size, "Programs"], [flagged.length, "Flagged Connections"]];
    const names = [...new Set(flagged.map((f) => progOf(f.Fields)))];
    if (flagged.length) host.firstChild.replaceWith(pageHead("Network Activity", `${plural(flagged.length, "flagged connection")}: ${names.slice(0, 3).join(", ")}${names.length > 3 ? ` and ${names.length - 3} more` : ""}`));
    sections.push(sect("endpoints", "Connections", el("div", {}, [el("div", { class: "count-row", style: `--n:${stats.length}` }, stats.map(([n, l]) => el("div", { class: "card stat count-card" }, [el("div", { class: "v" }, fmtN(n)), el("div", { class: "l" }, l)]))),
      el("div", { style: "margin-top:var(--s4)" }, (map = networkMap(E, flagOf, openConn))), tbl, el("div", { style: "margin-top:var(--s4)" }, openAll(E.conns[0], `Open All ${fmtN(E.conns.length)} Connections`))])));
  }

  // ---- Wi-Fi ----
  const wifi = subFacts("Saved Wi-Fi Networks"), vis = subFacts("Wi-Fi Networks (Visible)");
  if (wifi.length || vis.length) {
    const seenAt = (f) => f.Fields.last_connected_utc ?? f.Fields.first_seen_utc ?? "";
    const sorted = wifi.slice().sort((a, b) => String(seenAt(b)).localeCompare(String(seenAt(a))));
    const rows = sorted.slice(0, 10).map((f) => { const F = f.Fields, d = day(seenAt(f));
      return row(el("b", { class: "w6", style: "color:var(--label-1)" }, cleanText(F.ssid ?? "Unnamed network")), F.security_type ?? F.network_type ?? "", d ? el("small", {}, `Last connected ${d}`) : null,
        () => sheet.open({ title: cleanText(F.ssid ?? "Network"), sub: srcLine(f), body: [kvRows(Object.entries(F).filter(([k, v]) => !ABSENT(v) && !isHiddenField(k) && !/password/i.test(k)).map(([k, v]) => [fieldLabelFor(k), fieldValueFor(k, v)]))], foot: openAll(f, "Open Saved Wi-Fi Networks") })); });
    if (vis.length) rows.push(row("Networks in range", plural(vis.length, "network"), null, () => { if (hasPage(vis[0])) toSub(vis[0]); }));
    const body = [el("div", {}, rows), wifi.length > 10 ? el("div", { style: "margin-top:var(--s3)" }, openAll(wifi[0], `Open All ${fmtN(wifi.length)} Saved Networks`)) : null].filter(Boolean);
    sections.push(sect("wifi", "Wi-Fi Networks", el("div", { class: "card" }, body)));
  }

  // ---- external IP ----
  const ext = subFacts("External IP");
  if (ext.length) sections.push(sect("external-ip", "External IP", el("div", { class: "card" }, [kvRows(Object.entries(ext[0].Fields).filter(([k, v]) => !ABSENT(v) && !isHiddenField(k)).map(([k, v]) => [fieldLabelFor(k), fieldValueFor(k, v)])), openAll(ext[0], "Open External IP")].filter(Boolean))));

  // ---- other records ----
  const other = OTHER.map(([name, keys, label, what]) => {
    const fs = subFacts(name);
    if (!fs.length) return null;
    const pv = keys ? [...new Set(fs.map((f) => keys.split("|").map((k) => f.Fields[k]).find((v) => !ABSENT(v))).filter(Boolean).map((v) => cleanText(String(v))))].slice(0, 3).join(", ") : "";
    return row(el("span", {}, [el("b", { class: "w6", style: "color:var(--label-1)" }, label), what ? el("small", { class: "c-3", style: "display:block;font-size:var(--fs-subhead)" }, what) : null]), plural(fs.length, "artifact"), pv ? el("small", {}, pv) : null, () => { if (hasPage(fs[0])) toSub(fs[0]); });
  }).filter(Boolean);
  if (other.length) sections.push(sect("other", "Other Network Artifacts", el("div", { class: "card" }, other)));

  if (!sections.length) { host.append(el("div", { class: "card" }, empty("No network activity recorded."))); return {}; }
  host.append(sections.length >= 4 ? sectionNav(sections) : el("div", {}, sections.map((s) => { s.el.id = s.id; return s.el; })));
  if (args[0]) setTimeout(() => landOn(document.getElementById(args[0])), 60);
  return { unmount() { map?._dispose?.(); } };
}
