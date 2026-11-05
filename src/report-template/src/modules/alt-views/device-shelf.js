// Device shelf: one card per device with name, type, serial/id and first/last seen.
import { el, val, fmtV, parseT, pill, bdi, clickable, search, famChips, fieldLabelFor } from "./util.js";

const SHOW = 150;
const SUBS = ["USB Device History", "Device Events", "Connected Devices (ARP)", "Mapped Network Drives", "Hardware Footprint", "Bluetooth Devices", "Device", "Trusted ADB Keys"];
const TYPE = { "USB Device History": "USB", "Device Events": "Device event", "Connected Devices (ARP)": "Network host", "Mapped Network Drives": "Mapped drive", "Hardware Footprint": "This machine", "Bluetooth Devices": "Bluetooth", Device: "Evidence device", "Trusted ADB Keys": "ADB trusted key" };

// Candidate field names per card slot; first non-empty wins (names differ per OS collector).
export function card(f) {
  const name = val(f, "name", "device_name", "friendly_name", "product", "model", "model_name", "remote_path", "share", "ip", "key_name", "comment", "description") || f.SubArtifact;
  const id = val(f, "serial", "serial_number", "identifier", "mac", "address", "bd_addr", "drive_letter", "local_path", "fingerprint", "key_hash", "vendor_id");
  const first = val(f, "first_seen_utc", "first_connected_utc", "first_install_utc", "first_utc", "created_utc", "first_seen");
  const last = val(f, "last_seen_utc", "last_connected_utc", "last_arrival_utc", "last_utc", "last_seen", "timestamp_utc", "time_created_utc", "modified_utc");
  const vendor = val(f, "vendor", "manufacturer", "system_manufacturer", "device_kind", "device_type", "type");
  return { name, id, first, last, vendor, type: TYPE[f.SubArtifact] || f.SubArtifact, flag: !!val(f, "risk_indicator") };
}

export const view = {
  id: "device-shelf",
  label: "Device shelf",
  subArtifacts: SUBS,
  render(container, ctx) {
    const fam = ctx.family(SUBS);
    const when = (c) => { const t = parseT(c.last); return Number.isNaN(t) ? -Infinity : t; };
    const cards = fam.rows.map((f) => ({ f, c: card(f) })).sort((a, b) => when(b.c) - when(a.c));
    let filter = "", type = "";
    const bar = el("div", { class: "abb-bar" });
    const grid = el("div", { class: "abb-grid" });
    const body = el("div", { class: "abb-grp" }, grid);
    bar.append(search((q) => { filter = q; draw(); }, "Filter devices"));
    for (const t of [...new Set(cards.map((x) => x.c.type))]) {
      const chip = el("button", { class: "abb-chip", "aria-pressed": "false" }, t);
      chip.addEventListener("click", () => { type = type === t ? "" : t; bar.querySelectorAll(".abb-chip").forEach((c) => c.setAttribute("aria-pressed", String(c.textContent === type))); draw(); });
      bar.append(chip);
    }
    bar.append(...famChips(fam, "abb-pill"));
    container.replaceChildren(el("div", { class: "abb" }, [bar, body]));

    const draw = () => {
      grid.replaceChildren();
      body.querySelectorAll(".abb-more, .abb-empty").forEach((n) => n.remove());
      const list = cards.filter((x) => (!type || x.c.type === type) && (!filter || JSON.stringify(x.c).toLowerCase().includes(filter)));
      if (!list.length) { body.append(el("div", { class: "abb-empty" }, "No devices.")); return; }
      const add = (upto) => {
        for (const { f, c } of list.slice(grid.childElementCount, upto)) {
          const n = el("div", { class: "abb-card" + (c.flag ? " flag" : "") }, [el("div", { class: "abb-n abb-trunc" }, bdi(c.name)), el("div", { class: "abb-muted abb-trunc" }, [c.type, c.vendor && " | ", c.vendor && bdi(c.vendor)])]);
          if (c.id) n.append(el("div", { class: "abb-mono abb-trunc" }, bdi(c.id)));
          const when = [c.first && "first " + fmtV(c.first), c.last && "last " + fmtV(c.last)].filter(Boolean).join(" | ");
          if (when) n.append(el("div", {}, when));
          if (c.flag) n.append(pill(`${fieldLabelFor("risk_indicator")}: ${val(f, "risk_indicator")}`));
          grid.append(clickable(n, ctx, f));
        }
      };
      add(SHOW);
      if (list.length > SHOW) {
        const more = el("button", { class: "abb-btn abb-more" }, `Show all ${list.length}`);
        more.addEventListener("click", () => { add(list.length); more.remove(); });
        body.append(more);
      }
    };
    draw();
    return () => container.replaceChildren();
  },
};
