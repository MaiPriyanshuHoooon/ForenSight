// Data movement: where opened files lived, which archives sit between, and which volumes or clouds they reach.
// Sankey by default, node graph behind the segmented toggle; same model, same colours. Recorded links are solid, unrecorded ones dashed and labelled.
import { parseRules } from "./correlation-summary.js";
import { openedFiles, ms } from "./insight-kit.js";

const ARCH = /\.(zip|7z|rar|tar|gz|tgz)$/i;

export function buildFlow(facts) {
  const links = [];
  for (const { F, p: t } of openedFiles(facts)) links.push({ t, vol: F.volume_label, ser: F.volume_serial_number, at: ms(F.accessed_utc) });
  const usb = facts.filter((f) => f.SubArtifact === "USB Device History").map((f) => ({ dev: f.Fields?.physical_device || f.Fields?.device_name || f.Fields?.volume_name, serial: f.Fields?.serial_number, vol: f.Fields?.volume_name })).filter((u) => u.dev);
  const src = new Map(), arch = [], exits = new Map();
  for (const l of links) {
    const um = /^(?:[A-Za-z]:[\\/]Users|\/Users|\/home)[\\/][^\\/]+[\\/]([^\\/]+)[\\/]/i.exec(l.t);
    if (um) {
      const folder = ["Downloads", "Documents", "Desktop"].includes(um[1]) ? um[1] : "Other user folders";
      const s = src.get(folder) ?? src.set(folder, { name: folder, files: 0, ex: [] }).get(folder);
      s.files++; if (s.ex.length < 5) s.ex.push(l.t);
      if (ARCH.test(l.t)) arch.push({ ...l, folder });
    }
    const dm = /^([D-Za-z]):[\\/]/.exec(l.t), nx = /^\/(?:Volumes|mnt|media\/[^/]+|run\/media\/[^/]+)\/([^/]+)\//.exec(l.t);
    if ((dm && dm[1].toUpperCase() !== "C") || (nx && nx[1] !== "Macintosh HD")) {
      const drive = dm ? `${dm[1].toUpperCase()}:` : nx[1], vol = dm ? l.vol : nx[1];
      const k = `${drive}|${l.ser}`, e = exits.get(k) ?? exits.set(k, { drive, vol, ser: l.ser, files: 0, ex: [], last: null }).get(k);
      e.files++; if (e.ex.length < 4) e.ex.push(l.t); if (l.at && l.at > (e.last ?? 0)) e.last = l.at;
    }
  }
  const exitList = [...exits.values()].map((e) => ({ ...e, usb: usb.filter((u) => u.vol && e.vol && u.vol === e.vol) }));
  const archBy = {}; arch.forEach((a) => { archBy[a.folder] = (archBy[a.folder] ?? 0) + 1; });
  const cloud = facts.filter((f) => f.SubArtifact === "Cloud-Sync" && f.Fields?.record_type === "installed item").map((f) => f.Fields);
  const cov = facts.find((f) => f.SubArtifact === "Correlation Coverage" && f.ModuleId === "analyzers.correlation");
  const rules = parseRules(cov).filter((r) => /USBOUT|USBRUN|ARCHIVESTAGE/.test(r.rule_id ?? "")).map((r) => `${r.name ?? "Check"}: ${String(r.status ?? "").split(";")[0]}`);
  return { sources: [...src.values()], arch, archBy, exits: exitList, onedrive: links.filter((l) => /[\\/](OneDrive|Dropbox|Google Drive|iCloud Drive|CloudStorage)[\\/]/i.test(l.t)).length, cloud, usb, rules, total: links.length };
}

