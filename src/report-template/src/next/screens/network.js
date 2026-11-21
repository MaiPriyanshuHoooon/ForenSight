// Network Activity: endpoints map and flagged connections, Wi-Fi networks, external IP, and the other network artefacts.
import { el, fmtN, fmtInstant } from "../../modules/dom.js";
import { buildEndpoints, isListen, progOf, hostOf, placeOf } from "../../modules/correlation-endpoints.js";
import { CORRELATION_MODULE, parseFinding } from "../../modules/correlation.js";
import { ABSENT } from "../../modules/correlation-ui.js";
import { fieldLabelFor, fieldValueFor, isHiddenField } from "../../modules/field-labels.js";
import { cleanText } from "../shell/text.js";
import { sheet, sevPill, sectionNav, landOn } from "../shell/kit.js";
import { icon } from "../shell/icons.js";
import { pageHead, empty, miniTable, plural, h4, kvRows, preBox } from "../shell/ui.js";
import { subRoute } from "../shell/sidebar.js";
import { networkMap } from "./machine-net.js";

const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const day = (iso) => (iso ? fmtInstant(iso).slice(0, 10) : null);
const sect = (id, title, lead, body) => ({ id, label: title, el: el("section", { class: "sect wide", "aria-label": title }, [el("div", {}, [el("h2", {}, title), lead ? el("p", { class: "lead" }, lead) : null]), el("div", {}, body)]) });
// the other network records, each linking to its own artefact type table; keys name the field that identifies a row
const OTHER = [["Connected Devices (ARP)", "ip", "Devices on the local network."], ["VPN Apps", "app|profile_name", "VPN software and profiles."], ["Mapped Network Drives", "remote_path|path|drive", "Network shares attached to this machine."], ["RDP Sessions", "", "Remote Desktop sessions in the event log."], ["SSH Keys/Trust", "host|artifact", "SSH keys and trusted hosts."], ["Docker Daemon Socket", "path", "The Docker control socket."]];
const row = (k, v, sub, onClick) => el("button", { type: "button", class: "kv", onClick }, [el("span", { class: "k" }, k), el("span", { class: "v rowpill" }, [el("span", {}, [v, sub]), icon("chevron", "chev")])]);

export async function mount(host, app, { args = [] } = {}) {
  host.append(pageHead("Network Activity", "Connections and networks recorded on this machine."), el("p", { class: "t-subhead c-3" }, "Loading network activity…"));
  let facts;
  try { facts = await app.allFacts(); } catch (e) { host.lastChild.textContent = `Unable to load network activity. ${e?.message ?? e}`; return {}; }
  host.lastChild.remove();
  const byId = new Map(facts.filter((f) => f.ModuleId === CORRELATION_MODULE && f.SubArtifact === "Correlated Finding").map(parseFinding).map((f) => [f.id, f]));
  const E = buildEndpoints(facts);
  const subFacts = (name) => facts.filter((f) => f.SubArtifact === name);
  const toSub = (f) => { sheet.close(true); app.go(subRoute(f.ModuleId, f.SubArtifact)); };
  const hasPage = (f) => f && app.index.get(f.ModuleId)?.has(f.SubArtifact);
  const openAll = (f, label) => (hasPage(f) ? el("button", { type: "button", class: "btn ghost", onClick: () => toSub(f) }, [label, icon("chevron")]) : null);
  const sections = [];

  // ---- endpoints ----
  if (E.conns.length) {
    const flagOf = (f) => { const fl = E.flags.get(f.Fields.remote_address); const fd = String(f.Fields.finding_refs ?? "").split(",").map((r) => byId.get(r)).filter(Boolean).sort((a, b) => RANK[b.tier] - RANK[a.tier])[0]; return fl ? { tier: fl.tier, text: fl.what, fd } : fd ? { tier: fd.tier, text: `Correlated finding: ${fd.title}`, fd } : null; };
    const openConn = (f) => { const F = f.Fields, m = flagOf(f); sheet.open({ title: `${progOf(F)} → ${isListen(F) ? `listening ${F.local_address ?? ""}` : F.remote_address}`, sub: "Connection", body: [
      kvRows([["Program", progOf(F)], ["Remote", F.remote_address], ["Local", F.local_address], ["State", F.state], ["Protocol", F.protocol], ["Place", isListen(F) ? "This PC" : placeOf(hostOf(F.remote_address))], ["Flag", m?.text]]), h4("Artefact"), preBox(Object.entries(F).filter(([k, v]) => !ABSENT(v) && !isHiddenField(k)).map(([k, v]) => `${fieldLabelFor(k)}: ${fieldValueFor(k, v)}`))],
      foot: m?.fd ? el("button", { class: "btn primary grow", onClick: () => { sheet.close(true); app.go(`#/correlation/${encodeURIComponent(m.fd.id)}`); } }, "Open Correlated Finding") : null }); };
    const table = el("div", { hidden: "", style: "margin-top:var(--s4)" });
    const flagged = E.conns.filter((f) => flagOf(f));
    const tbl = miniTable([
      { label: "Program", get: (f) => progOf(f.Fields) },
      { label: "Remote", get: (f) => (isListen(f.Fields) ? "listening" : f.Fields.remote_address), cell: (f) => (isListen(f.Fields) ? el("span", { class: "c-3" }, `listening ${f.Fields.local_address ?? ""}`) : el("span", { class: "mono" }, f.Fields.remote_address)) },
      { label: "Place", get: (f) => (isListen(f.Fields) ? "This PC" : placeOf(hostOf(f.Fields.remote_address))) },
      { label: "State", get: (f) => f.Fields.state ?? "", cell: (f) => el("span", { class: "chip chip-sm" }, f.Fields.state ?? "—") },
      { label: "Flag", get: (f) => { const m = flagOf(f); return m ? 4 - RANK[m.tier] : 9; }, cell: (f) => { const m = flagOf(f); return m ? el("span", { style: "display:inline-flex;gap:8px;align-items:center" }, [sevPill(m.tier), el("span", { class: "t-footnote c-3" }, m.text.slice(0, 44))]) : "—"; } },
    ], flagged, { onRow: openConn, searchText: (f) => `${progOf(f.Fields)} ${f.Fields.remote_address} ${f.Fields.local_address}`, empty: "No flagged connections recorded." });
    const label = (o) => (o ? "Hide Flagged Connections" : `Flagged Connections (${flagged.length})`);
    const tb = el("button", { type: "button", class: "btn ghost", "aria-expanded": "false", onClick: () => { const o = table.hidden; table.hidden = !o; tb.setAttribute("aria-expanded", String(o)); tb.firstChild.textContent = label(o); } }, [label(false)]);
    table.appendChild(tbl);
    const remotes = new Set(E.conns.filter((f) => !isListen(f.Fields)).map((f) => f.Fields.remote_address)), progs = new Set(E.conns.map((f) => progOf(f.Fields)));
    const stat = (n, one, many) => el("span", { class: "chip" }, [el("b", { class: "num" }, fmtN(n)), n === 1 ? one : many]);
    const stats = el("div", { class: "acal-notes" }, [stat(E.conns.length, "socket", "sockets"), stat(remotes.size, "remote address", "remote addresses"), stat(progs.size, "program", "programs"), stat(flagged.length, "flagged connection", "flagged connections")]);
    sections.push(sect("endpoints", "Endpoints", "Programs and the addresses they connected to.", el("div", {}, [stats, networkMap(E, flagOf, openConn), el("div", { style: "margin-top:var(--s3);display:flex;gap:var(--s3);flex-wrap:wrap" }, [tb, openAll(E.conns[0], `Open All ${fmtN(E.conns.length)} Connections`)]), table])));
  }

  // ---- Wi-Fi ----
  const wifi = subFacts("Saved Wi-Fi Networks"), vis = subFacts("Wi-Fi Networks (Visible)");
  if (wifi.length || vis.length) {
    const seenAt = (f) => f.Fields.last_connected_utc ?? f.Fields.first_seen_utc ?? "";
    const sorted = wifi.slice().sort((a, b) => String(seenAt(b)).localeCompare(String(seenAt(a))));
    const rows = sorted.slice(0, 8).map((f) => { const F = f.Fields, d = day(seenAt(f));
      return row(el("b", { class: "w6", style: "color:var(--label-1)" }, cleanText(F.ssid ?? "Unnamed network")), F.security_type ?? F.network_type ?? "", d ? el("small", {}, `Last connected ${d}`) : null,
        () => sheet.open({ title: cleanText(F.ssid ?? "Network"), sub: "Saved Wi-Fi network", body: [kvRows(Object.entries(F).filter(([k, v]) => !ABSENT(v) && !isHiddenField(k) && !/password/i.test(k)).map(([k, v]) => [fieldLabelFor(k), fieldValueFor(k, v)]))], foot: openAll(f, "Open Saved Wi-Fi Networks") })); });
    const body = [wifi.length ? el("div", {}, rows) : null, wifi.length > 8 ? el("p", { class: "t-footnote c-3", style: "margin:var(--s3) 0 0" }, `Showing the 8 most recent of ${fmtN(wifi.length)}.`) : null,
      vis.length ? el("p", { class: "t-subhead c-2", style: "margin:var(--s3) 0 0" }, `${plural(vis.length, "network")} in range at the time of the scan.`) : null,
      el("div", { style: "margin-top:var(--s3);display:flex;gap:var(--s3);flex-wrap:wrap" }, [openAll(wifi[0], `Open All ${fmtN(wifi.length)} Saved Networks`), openAll(vis[0], `Open ${fmtN(vis.length)} Visible Networks`)])].filter(Boolean);
    sections.push(sect("wifi", "Wi-Fi Networks", "Saved networks.", el("div", { class: "card" }, body)));
  }

  // ---- external IP ----
  const ext = subFacts("External IP");
  if (ext.length) sections.push(sect("external-ip", "External IP", "Public address seen from the internet.", el("div", { class: "card" }, [kvRows(Object.entries(ext[0].Fields).filter(([k, v]) => !ABSENT(v) && !isHiddenField(k)).map(([k, v]) => [fieldLabelFor(k), fieldValueFor(k, v)])), ext.length > 1 ? el("p", { class: "t-footnote c-3", style: "margin:var(--s3) 0 0" }, `${fmtN(ext.length)} artefacts; the first is shown.`) : null, openAll(ext[0], "Open External IP")].filter(Boolean))));

  // ---- other records ----
  const other = OTHER.map(([name, keys, what]) => {
    const fs = subFacts(name);
    if (!fs.length) return null;
    const pv = keys ? [...new Set(fs.map((f) => keys.split("|").map((k) => f.Fields[k]).find((v) => !ABSENT(v))).filter(Boolean).map((v) => cleanText(String(v))))].slice(0, 3).join(", ") : "";
    return row(el("span", {}, [el("b", { class: "w6", style: "color:var(--label-1)" }, name), el("small", { class: "c-3", style: "display:block;font-size:var(--fs-subhead)" }, what)]), plural(fs.length, "artefact"), pv ? el("small", { class: "one" }, pv) : null, () => { if (hasPage(fs[0])) toSub(fs[0]); });
  }).filter(Boolean);
  if (other.length) sections.push(sect("other", "Other Network Artefacts", "Each opens its own table.", el("div", { class: "card" }, other)));

  if (!sections.length) { host.append(el("div", { class: "card" }, empty("No network activity recorded."))); return {}; }
  host.append(sections.length >= 4 ? sectionNav(sections) : el("div", {}, sections.map((s) => { s.el.id = s.id; return s.el; })));
  if (args[0]) setTimeout(() => landOn(document.getElementById(args[0])), 60);
  return {};
}
