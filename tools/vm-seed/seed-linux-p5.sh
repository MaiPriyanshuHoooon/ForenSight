#!/usr/bin/env bash
# P5 (W2) correlation seed: adds the LINKABLE SEQUENCES the W2 Linux playbooks need, on top of
# seed-linux.sh + seed-linux-extra.sh. Evidence targets and jq checks: docs/decisions/correlation-engine.md §4a.7.
# Every object is created before anything is deleted (inode-reuse trap). Snapshot the VM first, roll back after.
# Do NOT reboot between this script and the sweep: /tmp is tmpfs and the detached processes must stay up.
set -o pipefail

if [[ "${1:-}" != "--yes" ]]; then
  echo "sudo bash seed-linux-p5.sh --yes [--sidecar DIR]   (DISPOSABLE VM only, after seed-linux.sh + seed-linux-extra.sh)"; exit 2
fi
[[ $EUID -eq 0 ]] || { echo "must run as root via sudo (the sudo record is the COR-ROOTCRON anchor)"; exit 2; }

PRIMARY="${SUDO_USER:-}"
[[ -z "$PRIMARY" || "$PRIMARY" == "root" ]] && PRIMARY="$(awk -F: '$3>=1000 && $3<65534 {print $1; exit}' /etc/passwd)"
H="$(getent passwd "$PRIMARY" | cut -d: -f6)"
G="$(id -gn "$PRIMARY")"
SIDECAR="$H/sidecar"
[[ "${2:-}" == "--sidecar" && -n "${3:-}" ]] && SIDECAR="$3"
SKIPPED=()
step() { printf '\n=== %s\n' "$*"; }
ok()   { printf '  [ok]   %s\n' "$*"; }
skip() { printf '  [SKIP] %s\n' "$*"; SKIPPED+=("$*"); }
have() { command -v "$1" >/dev/null 2>&1; }
as_user() { sudo -u "$PRIMARY" -H "$@"; }
hist() { local t; t=$(date +%s); for c in "$@"; do printf '#%s\n%s\n' "$t" "$c" >> "$H/.bash_history"; t=$((t+20)); done; }
# Ubuntu 26.04 coreutils is one multi-call binary that refuses a renamed copy, so the stand-in ELF is a python copy
ELF="$(readlink -f /usr/bin/python3)"; NAP=(-c "import time; time.sleep(14400)")
USB=""; mountpoint -q /media/usb-seed 2>/dev/null && USB=/media/usb-seed

# ------------------------------------------------------------------ CREATE (nothing is deleted here)

step "1. COR-SSHKEY-01: plant a key in authorized_keys, then sign in with it"
if have ssh-keygen && (systemctl is-active --quiet ssh || systemctl is-active --quiet sshd); then
  install -d -m 700 -o "$PRIMARY" -g "$G" "$H/.ssh"
  [[ -f "$H/.ssh/p5_seed_ed25519" ]] || as_user ssh-keygen -q -t ed25519 -N '' -C "p5-planted@seed" -f "$H/.ssh/p5_seed_ed25519"
  grep -qxFf "$H/.ssh/p5_seed_ed25519.pub" "$H/.ssh/authorized_keys" 2>/dev/null || cat "$H/.ssh/p5_seed_ed25519.pub" >> "$H/.ssh/authorized_keys"
  chown "$PRIMARY:$G" "$H/.ssh/authorized_keys"; chmod 600 "$H/.ssh/authorized_keys"
  sleep 2
  as_user ssh -i "$H/.ssh/p5_seed_ed25519" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=no \
    -o ConnectTimeout=5 "$PRIMARY@127.0.0.1" true \
    && ok "Accepted publickey $(ssh-keygen -lf "$H/.ssh/p5_seed_ed25519.pub" | awk '{print $2}') for $PRIMARY from 127.0.0.1" \
    || skip "publickey sign-in failed (sshd refused the planted key)"
else
  skip "sshd not running or ssh-keygen absent: COR-SSHKEY-01 unseeded"
fi

step "2. COR-PWGUESS-01: 6 wrong passwords then the right one, same user, same address"
if ! have sshpass && getent hosts archive.ubuntu.com >/dev/null 2>&1; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -qq sshpass >/dev/null 2>&1
fi
if have sshpass && (systemctl is-active --quiet ssh || systemctl is-active --quiet sshd); then
  id p5guess >/dev/null 2>&1 || useradd -m -s /bin/bash p5guess
  echo 'p5guess:Seed-P5-correct!' | chpasswd
  # PerSourcePenalties (OpenSSH 9.8+) otherwise drops every attempt after the third failure, the success included
  printf 'PasswordAuthentication yes\nKbdInteractiveAuthentication no\nPerSourcePenalties no\n' > /etc/ssh/sshd_config.d/00-p5seed.conf
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null; sleep 1
  o=(-o StrictHostKeyChecking=no -o PreferredAuthentications=password -o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -o ConnectTimeout=5)
  for i in 1 2 3 4 5 6; do sshpass -p "wrong-$i" ssh "${o[@]}" p5guess@127.0.0.1 true >/dev/null 2>&1; done
  sshpass -p 'Seed-P5-correct!' ssh "${o[@]}" p5guess@127.0.0.1 true >/dev/null 2>&1 \
    && ok "6 failed + 1 Accepted password for p5guess from 127.0.0.1" || skip "the final correct-password sign-in failed"
else
  skip "sshpass unavailable (no network) or sshd down: COR-PWGUESS-01 Linux arm unseeded"
fi

step "3. COR-SHELLDLRUN-01: curl -o P, chmod +x P, run P, cron names P"
SRV=$(mktemp -d /var/tmp/p5srv.XXXX); cp "$ELF" "$SRV/p5tool"
( cd "$SRV" && setsid python3 -m http.server 8765 --bind 127.0.0.1 >/dev/null 2>&1 </dev/null & ); sleep 2
P="$H/Downloads/p5tool"; install -d -o "$PRIMARY" -g "$G" "$H/Downloads"
if as_user curl -s -o "$P" http://127.0.0.1:8765/p5tool; then
  as_user chmod +x "$P"
  as_user setsid "$P" "${NAP[@]}" >/dev/null 2>&1 </dev/null &
  hist "curl -s -o $P http://127.0.0.1:8765/p5tool" "chmod +x $P" "$P -c 'import time; time.sleep(14400)' &"
  ( crontab -u "$PRIMARY" -l 2>/dev/null | grep -v p5tool; echo "@reboot $P -c pass" ) | crontab -u "$PRIMARY" -
  chown "$PRIMARY:$G" "$H/.bash_history"
  ok "downloaded, chmod'd, running, history written, @reboot cron names $P"
else
  skip "local download failed: COR-SHELLDLRUN-01 unseeded"
fi

step "4. COR-ROOTCRON-01: (this sudo run is the elevation) root cron naming a /tmp program"
install -d -m 755 /tmp/.p5-sync && cp "$ELF" /tmp/.p5-sync/updater && chmod 755 /tmp/.p5-sync/updater
printf '*/30 * * * * root /tmp/.p5-sync/updater -c pass\n' > /etc/cron.d/p5-sync; chmod 644 /etc/cron.d/p5-sync
ok "/etc/cron.d/p5-sync -> /tmp/.p5-sync/updater"

step "5. hash-set payload in the P2P save path and the Nextcloud root (COR-P2PSHARE-01, COR-CLOUDHIT-01)"
install -d -o "$PRIMARY" -g "$G" "$H/Downloads/torrents" "$H/Nextcloud"
printf 'ForenSight P5 seed payload. Inert fixture, not malware. %s\n' "COR-P2PSHARE/COR-CLOUDHIT" > "$H/Downloads/torrents/case-archive-2026-restricted.rar"
cp "$H/Downloads/torrents/case-archive-2026-restricted.rar" "$H/Nextcloud/handover.bin"
SHA=$(sha256sum "$H/Nextcloud/handover.bin" | cut -d' ' -f1); SZ=$(stat -c %s "$H/Nextcloud/handover.bin")
install -d "$SIDECAR/hashsets/known-bad"
printf '# P5 seed payload (inert). Written by seed-linux-p5.sh.\n%s,%s\n' "$SHA" "$SZ" > "$SIDECAR/hashsets/known-bad/p5-seed.high.txt"
ok "payload $SHA ($SZ B); hashset at $SIDECAR/hashsets/known-bad/p5-seed.high.txt"

step "6. COR-ARCHIVESTAGE-01: zip a document into the cloud-sync root (and onto USB if mounted)"
[[ -f "$H/Documents/settlement-ledger.txt" ]] || { install -d -o "$PRIMARY" -g "$G" "$H/Documents"; echo "ledger" > "$H/Documents/settlement-ledger.txt"; }
if have zip; then as_user zip -q -j "$H/Nextcloud/q3-export.zip" "$H/Documents/settlement-ledger.txt"
else as_user python3 -c 'import sys,zipfile; zipfile.ZipFile(sys.argv[1],"w").write(sys.argv[2],"settlement-ledger.txt")' "$H/Nextcloud/q3-export.zip" "$H/Documents/settlement-ledger.txt"; fi
hist "zip -j $H/Nextcloud/q3-export.zip $H/Documents/settlement-ledger.txt"
[[ -n "$USB" ]] && cp "$H/Nextcloud/q3-export.zip" "$USB/" && ok "copied to $USB"
ok "$H/Nextcloud/q3-export.zip"

step "7. COR-HIDDENVM-01: VirtualBox config naming a VDI disk"
VMD="$H/VirtualBox VMs/vault"; install -d -o "$PRIMARY" -g "$G" "$H/.config/VirtualBox" "$VMD"
cat > "$H/.config/VirtualBox/VirtualBox.xml" <<XML
<?xml version="1.0"?>
<VirtualBox xmlns="http://www.virtualbox.org/" version="1.12-linux">
  <Global><MachineRegistry><MachineEntry uuid="{6f1c2d3e-0000-4000-8000-00000000c5aa}" src="$VMD/vault.vbox"/></MachineRegistry></Global>
</VirtualBox>
XML
printf '<?xml version="1.0"?>\n<VirtualBox xmlns="http://www.virtualbox.org/"><Machine name="vault"/></VirtualBox>\n' > "$VMD/vault.vbox"
python3 - "$VMD/vault.vdi" <<'PY'
import struct, sys
h = bytearray(1 << 20)
h[0:40] = b"<<< Oracle VM VirtualBox Disk Image >>>\n"
struct.pack_into("<I", h, 0x40, 0xBEDA107F)
struct.pack_into("<q", h, 0x170, 8 << 30)
open(sys.argv[1], "wb").write(h)
PY
[[ -n "$USB" ]] && cp "$VMD/vault.vdi" "$USB/vault.vdi"
ok "VirtualBox.xml -> $VMD/vault.vbox + vault.vdi (8 GiB declared)"

chown -R "$PRIMARY:$G" "$H/.ssh" "$H/Downloads" "$H/Nextcloud" "$H/Documents" "$H/.config/VirtualBox" "$H/VirtualBox VMs" "$H/.bash_history" 2>/dev/null

# ------------------------------------------------------------------ DELETE (only after every object exists)

step "8. COR-BROWSERWIPE-01: remove visited sites from the browser history (Chromium, then Firefox)"
wipe() {  # $1 db, $2 table, $3 url column
  python3 - "$1" "$2" "$3" <<'PY'
import sqlite3, sys
db, t, c = sys.argv[1:4]
con = sqlite3.connect(db); cur = con.cursor()
ids = [r[0] for r in cur.execute(f"SELECT id FROM {t} WHERE {c} LIKE '%torproject%' OR {c} LIKE '%duckduckgo%' OR {c} LIKE '%binance%'")]
for i in ids:
    if t == "urls": cur.execute("DELETE FROM visits WHERE url=?", (i,))
    else: cur.execute("DELETE FROM moz_historyvisits WHERE place_id=?", (i,))
    cur.execute(f"DELETE FROM {t} WHERE id=?", (i,))
con.commit(); print(len(ids))
PY
}
CH="$H/snap/chromium/common/chromium/Default/History"
if pgrep -u "$PRIMARY" -x chromium >/dev/null || pgrep -u "$PRIMARY" -x firefox >/dev/null; then
  skip "a browser is running; close it and rerun step 8 by hand"
else
  [[ -f "$CH" ]] && ok "Chromium: $(wipe "$CH" urls url) URL rows removed" || skip "no Chromium History at $CH"
  FX=$(ls "$H"/.mozilla/firefox/*/places.sqlite "$H"/snap/firefox/common/.mozilla/firefox/*/places.sqlite 2>/dev/null | head -1)
  [[ -n "$FX" ]] && ok "Firefox: $(wipe "$FX" moz_places url) URL rows removed" || skip "no Firefox places.sqlite"
fi

step "9. tidy the seed's own scaffolding (not evidence)"
rm -f /etc/ssh/sshd_config.d/00-p5seed.conf && { systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null; }
pkill -f "http.server 8765" 2>/dev/null; rm -rf "$SRV"
ok "sshd password drop-in removed; local web server stopped"

step "SUMMARY"
echo "  sweep with: --sidecar $SIDECAR (copy the Mac sidecar there first if you want keywords/YARA too)"
if [[ ${#SKIPPED[@]} -eq 0 ]]; then echo "  nothing skipped"; else printf '  skipped: %s\n' "${SKIPPED[@]}"; fi
