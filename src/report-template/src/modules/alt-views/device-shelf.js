// Device shelf: one card per device with name, type, serial/id and first/last seen.
import { el, val, tsShort, pill, clickable, gather, search } from "./alt-views-batch-b-util.js";

const SHOW = 150;
const SUBS = ["USB Device History", "Device Events", "Connected Devices (ARP)", "Mapped Network Drives", "Hardware Footprint", "Bluetooth Devices", "Device", "Trusted ADB Keys"];
const TYPE = { "USB Device History": "USB", "Device Events": "Device event", "Connected Devices (ARP)": "Network host", "Mapped Network Drives": "Mapped drive", "Hardware Footprint": "This machine", "Bluetooth Devices": "Bluetooth", "Device": "Evidence device", "Trusted ADB Keys": "ADB trusted key" };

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
    const cards = gather(ctx, SUBS).map((f) => ({ f, c: card(f) })).sort((a, b) => b.c.last.localeCompare(a.c.last));
    const root = el("div", "abb");
    const bar = el("div", "abb-bar");
    let filter = "";
    let type = "";
    const body = el("div", "abb-grp");
    const grid = el("div", "abb-grid");
    const types = [...new Set(cards.map((x) => x.c.type))];
    bar.append(search(ctx, (q) => { filter = q; draw(); }, "Filter devices"));
    for (const t of types) {
      const chip = el("button", "abb-chip", t);
      chip.setAttribute("aria-pressed", "false");
      chip.addEventListener("click", () => { type = type === t ? "" : t; bar.querySelectorAll(".abb-chip").forEach((c) => c.setAttribute("aria-pressed", String(c.textContent === type))); draw(); });
      bar.append(chip);
    }
    body.append(grid);
    root.append(bar, body);
    container.replaceChildren(root);

    const draw = () => {
      grid.replaceChildren();
      body.querySelectorAll(".abb-more, .abb-empty").forEach((n) => n.remove());
      const list = cards.filter((x) => (!type || x.c.type === type) && (!filter || JSON.stringify(x.c).toLowerCase().includes(filter)));
      if (!list.length) { body.append(el("div", "abb-empty", "No devices.")); return; }
      const add = (upto) => {
        for (const { f, c } of list.slice(grid.childElementCount, upto)) {
          const n = el("div", "abb-card" + (c.flag ? " flag" : ""));
          n.append(el("div", "abb-n abb-trunc", c.name));
          const t = el("div", "abb-muted abb-trunc", [c.type, c.vendor].filter(Boolean).join(" | "));
          n.append(t);
          if (c.id) n.append(el("div", "abb-mono abb-trunc", c.id));
          const when = [c.first && "first " + tsShort(c.first), c.last && "last " + tsShort(c.last)].filter(Boolean).join(" | ");
          if (when) n.append(el("div", "", when));
          if (c.flag) n.append(pill(val(f, "risk_indicator"), "rose"));
          grid.append(clickable(n, f, ctx));
        }
      };
      add(SHOW);
      if (list.length > SHOW) {
        const more = el("button", "abb-btn abb-more", `Show all ${list.length}`);
        more.addEventListener("click", () => { add(list.length); more.remove(); });
        body.append(more);
      }
    };
    draw();
    return () => container.replaceChildren();
  },
};
