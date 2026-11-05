// App shelf: installed software as icon-letter tiles grouped by case meaning, not alphabetically.
import { el, val, tsShort, pill, clickable, gather, search, stableColor } from "./alt-views-batch-b-util.js";

const SHOW = 120;
const SUBS = ["Installed Applications", "App Install History", "Known Stalkerware Package", "VPN Apps", "P2P Apps", "Dark-Web Apps", "Crypto Wallet Apps", "Messaging Apps", "Gaming Apps", "Virtual Machine Apps", "Extensions", "Browser Wallet Extensions"];
// Group order = case priority; sub-artifact decides first, name patterns classify the rest of Installed Applications.
const GROUPS = [
  ["stalkerware", "Stalkerware"], ["darkweb", "Dark-web"], ["vpn", "VPN"], ["crypto", "Crypto wallets"], ["encrypt", "Encryption"],
  ["messaging", "Messaging"], ["p2p", "P2P"], ["vm", "Virtual machines"], ["remote", "Remote access"], ["gaming", "Gaming"], ["ext", "Browser extensions"], ["other", "Other software"],
];
const SUB_GROUP = { "Known Stalkerware Package": "stalkerware", "Dark-Web Apps": "darkweb", "VPN Apps": "vpn", "Crypto Wallet Apps": "crypto", "Browser Wallet Extensions": "crypto", "Messaging Apps": "messaging", "P2P Apps": "p2p", "Virtual Machine Apps": "vm", "Gaming Apps": "gaming", "Extensions": "ext" };
const NAME_RULES = [
  ["darkweb", /\btor browser|onionshare|i2p|tails\b/i], ["vpn", /vpn|wireguard|openvpn|proton|nord|mullvad|expressvpn|surfshark/i],
  ["crypto", /wallet|exodus|electrum|metamask|ledger|trezor|bitcoin|monero|atomic/i], ["encrypt", /veracrypt|truecrypt|gpg|gnupg|cryptomator|bitlocker|axcrypt|kleopatra/i],
  ["messaging", /whatsapp|telegram|signal|wire\b|threema|viber|wechat|discord|element|skype|session/i], ["p2p", /torrent|emule|vuze|deluge|transmission|ares|limewire/i],
  ["vm", /virtualbox|vmware|qemu|parallels|hyper-v|utm\b/i], ["remote", /anydesk|teamviewer|vnc|rustdesk|remote desktop|ultraviewer/i], ["gaming", /steam|epic games|gog galaxy|battle\.net|origin\b/i],
];

export const nameOf = (f) => val(f, "application", "name", "app", "matched_name", "package", "client", "torrent_name");
export function groupOf(f, byName) {
  if (SUB_GROUP[f.SubArtifact]) return SUB_GROUP[f.SubArtifact];
  const n = nameOf(f);
  const pinned = byName.get(n.toLowerCase());
  if (pinned) return pinned;
  const hit = NAME_RULES.find(([, re]) => re.test(n));
  return hit ? hit[0] : "other";
}

export const view = {
  id: "app-shelf",
  label: "App shelf",
  subArtifacts: SUBS,
  render(container, ctx) {
    const facts = gather(ctx, SUBS);
    // Names the file-category collectors already pinned to a case group win over name patterns.
    const byName = new Map();
    for (const f of facts) if (SUB_GROUP[f.SubArtifact] && f.SubArtifact !== "Extensions") byName.set(nameOf(f).toLowerCase(), SUB_GROUP[f.SubArtifact]);
    const root = el("div", "abb");
    const bar = el("div", "abb-bar");
    let filter = "";
    const body = el("div");
    bar.append(search(ctx, (q) => { filter = q; draw(); }, "Filter apps"), el("span", "abb-muted", `${facts.length} entries`));
    root.append(bar, body);
    container.replaceChildren(root);

    const draw = () => {
      body.replaceChildren();
      const buckets = new Map(GROUPS.map(([k]) => [k, []]));
      for (const f of facts) {
        const n = nameOf(f);
        if (!n || (filter && !n.toLowerCase().includes(filter))) continue;
        buckets.get(groupOf(f, byName)).push(f);
      }
      for (const [key, label] of GROUPS) {
        const list = buckets.get(key);
        if (!list.length) continue;
        const sec = el("section", "abb-grp");
        const h = el("h4", "", label);
        h.append(pill(String(list.length), key === "stalkerware" ? "rose" : ""));
        const grid = el("div", "abb-grid");
        const add = (upto) => {
          for (const f of list.slice(grid.childElementCount, upto)) {
            const n = nameOf(f);
            const tile = el("div", "abb-tile" + (key === "stalkerware" || val(f, "risk_indicator") ? " flag" : ""));
            const ico = el("div", "abb-ico", (n.match(/[A-Za-z0-9]/) || ["?"])[0].toUpperCase());
            ico.style.background = stableColor(n);
            const txt = el("div", "abb-trunc");
            const meta = [val(f, "version"), val(f, "install_type", "action", "browser", "installer"), tsShort(val(f, "installed_on", "install_date", "timestamp_utc", "modified_utc"))].filter(Boolean).join(" | ");
            txt.append(el("div", "abb-n abb-trunc", n), el("div", "abb-muted abb-trunc", meta || f.SubArtifact));
            tile.append(ico, txt);
            tile.title = f.SubArtifact;
            grid.append(clickable(tile, f, ctx));
          }
        };
        add(SHOW);
        sec.append(h, grid);
        if (list.length > SHOW) {
          const more = el("button", "abb-btn abb-more", `Show all ${list.length}`);
          more.addEventListener("click", () => { add(list.length); more.remove(); });
          sec.append(more);
        }
        body.append(sec);
      }
      if (!body.childElementCount) body.append(el("div", "abb-empty", "No applications."));
    };
    draw();
    return () => container.replaceChildren();
  },
};
