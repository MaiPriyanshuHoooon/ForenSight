#!/usr/bin/env bash
# The L4 trust-anchor ceremony, automated. docs/manual/20-trust-anchor-ceremony.md is the authority;
# this script is that document made executable so it can run on an air-gapped machine with no Claude.
#
#   ./run-ceremony.sh --preflight     RUN THIS FIRST, WHILE STILL ONLINE. Changes nothing.
#   ./run-ceremony.sh                 The ceremony itself. Run OFFLINE. Mostly irreversible.
#   ./run-ceremony.sh --restore       Decrypt the encrypted key backup again, any time later.
#   ./run-ceremony.sh --install-anchors   Swap the PRODUCTION anchors in, to cut a release. Undo with
#                                         `git checkout src/ForenSight.Modules/Resources/`.
#
# The repository deliberately keeps the DEV anchors and the PRODUCTION pins. That is what lets the
# suite stay green on a dev machine while making `publish -c Release` impossible anywhere except a
# machine holding the real anchors. Tests verify signatures against the EMBEDDED anchor using the
# committed dev bundle, so embedding production anchors in the repo would need the production private
# seed committed to keep them passing -- which must never happen.
#
# Why two modes: the ceremony needs age, qrencode and a warm NuGet cache, and none of them can be
# obtained once the machine is air-gapped. Preflight proves the offline run will not die halfway.
#
# Encryption is `age` (scrypt + ChaCha20-Poly1305, authenticated) rather than `openssl enc`, which
# offers no integrity check and a GPU-cheap KDF. age prompts for the passphrase on its own terminal,
# so it never passes through an environment variable or a command line.

set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO"

# Encrypted key backup lands here. exFAT has no Unix permissions (mounted 'noowners'), so chmod is
# meaningless on it and encryption is not optional — it is the only thing protecting these bytes.
BACKUP_DIR="${CEREMONY_BACKUP_DIR:-/Volumes/exFAT/ForenSight-CEREMONY-KEYS}"
ANCHORS="$REPO/production-anchors"
SNAPSHOT="$REPO/.ceremony-rollback"
SALT_PLACEHOLDER="ForenSight-DEV-fingerprint-salt-v1-REPLACE-AT-PACKAGING"
FINGERPRINT_CS="src/ForenSight.Modules/licensing/DeviceFingerprint.cs"
TARGETS="Directory.Build.targets"
RESOURCES="src/ForenSight.Modules/Resources"
PUBLIC_ARTEFACTS="license-pubkey.bin release-pubkey.bin entitlements.bin forensight-acquirers.manifest forensight-acquirers.manifest.sig"

NO_QR=0
PREFLIGHT=0
RESTORE=0
INSTALL=0
for arg in "$@"; do
  case "$arg" in
    --preflight) PREFLIGHT=1 ;;
    --restore)   RESTORE=1 ;;
    --install-anchors) INSTALL=1 ;;
    --no-qr)     NO_QR=1 ;;
    *) echo "unknown argument: $arg" >&2; exit 2 ;;
  esac
done

red()  { printf '\033[31m%s\033[0m\n' "$*"; }
grn()  { printf '\033[32m%s\033[0m\n' "$*"; }
ylw()  { printf '\033[33m%s\033[0m\n' "$*"; }
bold() { printf '\033[1m%s\033[0m\n' "$*"; }
rule() { printf '%s\n' "------------------------------------------------------------------------"; }
die()  { red "ABORT: $*"; exit 1; }
# shasum on macOS, sha256sum on Linux and Git Bash — which has no shasum, so on the Windows CI runner
# every anchor hash printed blank and the release log recorded nothing about what it installed.
sha()  { if command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1"; else sha256sum "$1"; fi | cut -d' ' -f1; }
# Time Machine exclusion is an xattr on the directory, so rm -rf destroys it — re-apply on every create.
exclude_from_backup() {
  command -v tmutil >/dev/null 2>&1 || return 0
  tmutil addexclusion "$1" 2>/dev/null && echo "  Time Machine: $1 excluded" || true
}

# ---------------------------------------------------------------- checks both modes run ----------

check_environment() {
  local missing=0

  for t in age shasum python3 dotnet; do
    command -v "$t" >/dev/null 2>&1 || { red "  MISSING: $t"; missing=1; }
  done
  if [ "$NO_QR" -eq 0 ] && ! command -v qrencode >/dev/null 2>&1; then
    red "  MISSING: qrencode  ->  brew install qrencode   (or re-run with --no-qr)"
    missing=1
  fi
  [ "$missing" -eq 0 ] || die "install the missing tools WHILE ONLINE, then re-run --preflight."
  grn "  tools present"

  [ -f ForenSight.sln ] || die "not in the repository root (no ForenSight.sln)."
  [ -f "$FINGERPRINT_CS" ] || die "missing $FINGERPRINT_CS"
  [ -f "$TARGETS" ] || die "missing $TARGETS"
  grn "  repository layout OK"

  [ -z "$(git status --porcelain)" ] || die "working tree is dirty. Commit or stash first — you are about to change what 'valid' means, so start from a known state."
  grn "  working tree clean ($(git rev-parse --short HEAD))"

  grep -q "$SALT_PLACEHOLDER" "$FINGERPRINT_CS" \
    || die "the salt has ALREADY been swapped. This ceremony runs ONCE. Re-running would re-key every fingerprint and invalidate every licence already issued. If you are certain you must redo it, restore $FINGERPRINT_CS from git first — and understand that every licence in the field dies."
  grn "  salt is still the placeholder (ceremony has not run)"

  [ -d sidecar/acquirers ] || die "sidecar/acquirers is missing — the acquirer manifest cannot be signed without the binaries it pins."
  local n; n=$(find sidecar/acquirers -type f | wc -l | tr -d ' ')
  [ "$n" -gt 0 ] || die "sidecar/acquirers is empty."
  grn "  sidecar/acquirers: $n binaries to pin"

  [ -d "$BACKUP_DIR" ] || mkdir -p "$BACKUP_DIR" 2>/dev/null || die "cannot create backup directory $BACKUP_DIR — is the external SSD plugged in and mounted?"
  touch "$BACKUP_DIR/.ceremony-write-test" 2>/dev/null || die "backup directory $BACKUP_DIR is not writable."
  rm -f "$BACKUP_DIR/.ceremony-write-test"
  grn "  backup target writable: $BACKUP_DIR"
}

# --------------------------------------------------------------------- install-anchors -----------

if [ "$INSTALL" -eq 1 ]; then
  rule; bold "INSTALL PRODUCTION ANCHORS — for cutting a release"; rule
  # Committed public anchors first, so any clone (and CI) can do this; the ceremony's own output
  # dir is the fallback for the machine that generated them before they were committed.
  SRC="$REPO/assets/release-anchors"
  [ -f "$SRC/license-pubkey.bin" ] || SRC="$ANCHORS"
  [ -d "$SRC" ] || die "no production anchors found in assets/release-anchors or $ANCHORS."
  echo "  source: $SRC"
  for f in $PUBLIC_ARTEFACTS; do
    [ -f "$SRC/$f" ] || die "missing $SRC/$f"
    cp "$SRC/$f" "$RESOURCES/$f"
    echo "  $f  $(sha "$RESOURCES/$f")"
  done
  rule
  grn "Production anchors installed. You can now:  dotnet publish -c Release ..."
  ylw "PUT THE DEV ANCHORS BACK when you are done, or the suite goes red:"
  echo "    git checkout src/ForenSight.Modules/Resources/"
  rule
  exit 0
fi

# ----------------------------------------------------------------------------- restore -----------

if [ "$RESTORE" -eq 1 ]; then
  rule; bold "RESTORE — decrypt the encrypted key backup"; rule
  command -v age >/dev/null 2>&1 || die "age is not installed:  brew install age"
  OUT="${CEREMONY_RESTORE_DIR:-$REPO/restored-anchors}"
  [ -d "$BACKUP_DIR" ] || die "no backup directory at $BACKUP_DIR — is the SSD plugged in? Override with CEREMONY_BACKUP_DIR=..."
  mkdir -p "$OUT"
  exclude_from_backup "$OUT"
  found=0
  for f in production-provisioning.json production-release-provisioning.json; do
    if [ -f "$BACKUP_DIR/$f.age" ]; then
      echo; echo "Decrypting $f — enter the backup passphrase:"
      age -d -o "$OUT/$f" "$BACKUP_DIR/$f.age" || die "decryption of $f failed (wrong passphrase, or the file is damaged)."
      grn "  $OUT/$f    sha256=$(sha "$OUT/$f")"
      found=$((found+1))
    else
      ylw "  not present: $BACKUP_DIR/$f.age"
    fi
  done
  [ "$found" -gt 0 ] || die "nothing to restore in $BACKUP_DIR"
  rule
  grn "Restored $found bundle(s) to $OUT"
  echo "Compare each sha256 above against the value on your paper backup before trusting it."
  ylw "These are PLAINTEXT private seeds. Delete them when you are done."
  rule
  exit 0
fi

# --------------------------------------------------------------------------- preflight ------------

if [ "$PREFLIGHT" -eq 1 ]; then
  rule; bold "CEREMONY PREFLIGHT — read-only. Nothing is modified."; rule
  check_environment

  bold ""; bold "Warming the NuGet cache (needs the network — this is why preflight runs online)"
  dotnet restore ForenSight.sln >/dev/null 2>&1 || die "dotnet restore failed. Fix it now; offline it cannot be fixed."
  grn "  restore OK"
  dotnet build ForenSight.sln -c Debug --no-restore >/dev/null 2>&1 || die "Debug build failed."
  grn "  Debug build OK"
  dotnet build ForenSight.sln -c Release --no-restore >/dev/null 2>&1 || die "Release build failed."
  grn "  Release build OK (the guard fires on publish, not build — that is checked during the ceremony)"

  rule
  grn "PREFLIGHT PASSED."
  echo
  echo "Now, in this order:"
  echo "  1. Turn OFF wifi and unplug ethernet."
  echo "  2. Keep the external SSD plugged in."
  echo "  3. Run:  ./run-ceremony.sh"
  echo
  ylw "Have ready: a strong passphrase for the encrypted key backup. age will ask FOUR times"
  ylw "(twice to encrypt, twice to verify each file decrypts back). Use the same one every time."
  ylw "You cannot recover the key without it, and it must NOT be stored beside the backup."
  rule
  exit 0
fi

# --------------------------------------------------------------------------- the ceremony ---------

rule; bold "THE L4 TRUST-ANCHOR CEREMONY"; rule
echo "This is mostly IRREVERSIBLE. It will:"
echo "  - replace the fingerprint salt, forever (every fingerprint is re-keyed)"
echo "  - generate the production keys that sign every licence you will ever issue"
echo "  - kill every dev licence you currently hold, including the one on the test stick"
echo
ylw "Everything from here runs offline. Nothing in this script opens a socket."
rule

bold "Step 0 — preconditions"
check_environment

if ping -c1 -t2 1.1.1.1 >/dev/null 2>&1; then
  ylw "  WARNING: this machine appears to still have network access."
  ylw "  The ceremony is supposed to run air-gapped. Continue only if you accept that."
else
  grn "  no network reachable (good)"
fi

echo
printf 'Type CEREMONY to proceed, anything else to abort: '
read -r CONFIRM
[ "$CONFIRM" = "CEREMONY" ] || die "not confirmed."

# age collects the passphrase itself, on its own terminal, so it never reaches an env var or argv.
echo
ylw "  age will ask for the backup passphrase FOUR times: twice to encrypt (with confirmation)"
ylw "  and twice to verify each file decrypts back. Use the SAME passphrase every time —"
ylw "  if you fat-finger one, the verify step catches it and the ceremony aborts."

# Snapshot every file the ceremony edits, so a failure restores the repo instead of leaving it half-done.
rm -rf "$SNAPSHOT"; mkdir -p "$SNAPSHOT/resources"
exclude_from_backup "$SNAPSHOT"
cp "$FINGERPRINT_CS" "$SNAPSHOT/" ; cp "$TARGETS" "$SNAPSHOT/"
cp "$RESOURCES"/*.bin "$RESOURCES"/forensight-acquirers.manifest* "$SNAPSHOT/resources/" 2>/dev/null || true
# EXIT, not ERR: die() calls exit, and a failure inside an `if` never raises ERR at all. The first
# ceremony run proved that the hard way — it aborted and rolled back nothing.
CEREMONY_OK=0
rollback() {
  [ "$CEREMONY_OK" -eq 1 ] && return 0
  red ""; red "FAILED — rolling the repository back to its pre-ceremony state."
  cp "$SNAPSHOT/$(basename "$FINGERPRINT_CS")" "$FINGERPRINT_CS" 2>/dev/null || true
  cp "$SNAPSHOT/$(basename "$TARGETS")" "$TARGETS" 2>/dev/null || true
  cp "$SNAPSHOT/resources/"* "$RESOURCES/" 2>/dev/null || true
  red "Repository restored. Any keys already written to $BACKUP_DIR were left alone."
  red "Read the error above before re-running."
}
trap rollback EXIT INT TERM

# --------------------------------------------------------------- step 1: swap the salt ------------
echo; rule; bold "Step 1 — swap the fingerprint salt"
NEW_SALT="$(openssl rand -base64 32)"
python3 - "$FINGERPRINT_CS" "$SALT_PLACEHOLDER" "$NEW_SALT" <<'PY'
import sys, pathlib
path, old, new = sys.argv[1:4]
p = pathlib.Path(path); t = p.read_text()
assert t.count(old) == 1, "expected exactly one salt placeholder, found %d" % t.count(old)
p.write_text(t.replace(old, new))
PY
grn "  salt replaced in $FINGERPRINT_CS"
ylw "  This value is on the paper backup. Lose it and every issued fingerprint stops matching."

# ------------------------------------------------- step 2: generate the production anchors --------
echo; rule; bold "Step 2 — generate the production anchor set"

# Keep the private bundles out of git before they exist, not after.
for pat in "production-anchors/" "production-provisioning.json" "**/production-provisioning.json" "production-release-provisioning.json" "**/production-release-provisioning.json" ".ceremony-rollback/"; do
  grep -qxF "$pat" .gitignore || printf '%s\n' "$pat" >> .gitignore
done
grn "  .gitignore covers the private bundles and this script's rollback snapshot"

rm -rf "$ANCHORS"; mkdir -p "$ANCHORS"
exclude_from_backup "$ANCHORS"
dotnet run --project src/ForenSight.Cli -c Debug --no-restore -- \
  license keygen-dev --out-dir "$ANCHORS" --acquirers-dir "$REPO/sidecar/acquirers" >/dev/null
grn "  keypairs generated into $ANCHORS"

# §17.0(a) split the keys into two files; §17.3 step 2 renames them so they cannot be confused with
# the committed test fixture of the same name, whose private half is public.
mv "$ANCHORS/dev-provisioning.json"          "$ANCHORS/production-provisioning.json"
mv "$ANCHORS/dev-release-provisioning.json"  "$ANCHORS/production-release-provisioning.json"
for f in $PUBLIC_ARTEFACTS production-provisioning.json production-release-provisioning.json; do
  [ -f "$ANCHORS/$f" ] || die "keygen did not produce $f"
done
grn "  licence bundle + release bundle + 5 public artefacts present"

# ------------------------------------------- step 3: back up the private seeds, ENCRYPTED ---------
echo; rule; bold "Step 3 — back up the private key material (encrypted) and make the paper copy"

mkdir -p "$BACKUP_DIR"
for f in production-provisioning.json production-release-provisioning.json; do
  echo; echo "  Encrypting $f — set the backup passphrase:"
  age -p -o "$BACKUP_DIR/$f.age" "$ANCHORS/$f" || die "age could not encrypt $f"
  # An untested backup is a belief, not a backup: decrypt it back and compare byte for byte.
  echo "  Verifying it decrypts back — enter the same passphrase:"
  age -d -o "$SNAPSHOT/verify.tmp" "$BACKUP_DIR/$f.age" || die "the backup of $f would NOT decrypt. Do not continue."
  cmp -s "$ANCHORS/$f" "$SNAPSHOT/verify.tmp" || die "the backup of $f decrypted to DIFFERENT bytes. Do not continue."
  rm -f "$SNAPSHOT/verify.tmp"
  grn "  $f -> $BACKUP_DIR/$f.age  (age/scrypt/ChaCha20-Poly1305, restore-tested)"
done
printf '%s\n' "$NEW_SALT" > "$SNAPSHOT/salt.txt"

# Paper backup: self-contained HTML, no network, QR to remove transcription error.
python3 - "$ANCHORS" "$NEW_SALT" "$NO_QR" <<'PY'
import base64, json, pathlib, subprocess, sys, shutil, datetime
anchors, salt, no_qr = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3] == "1"
import hashlib

def qr(data):
    if no_qr or not shutil.which("qrencode"):
        return None
    png = subprocess.run(["qrencode", "-o", "-", "-s", "5", "-m", "2", data],
                         capture_output=True, check=True).stdout
    return "data:image/png;base64," + base64.b64encode(png).decode()

blocks = []
for label, fname in (("LICENCE KEY", "production-provisioning.json"),
                     ("RELEASE KEY", "production-release-provisioning.json")):
    raw = (anchors / fname).read_text()
    b = json.loads(raw)
    digest = hashlib.sha256(raw.encode()).hexdigest()
    img = qr(raw)
    blocks.append((label, fname, b.get("ed25519_seed_b64", ""), b.get("ed25519_public_b64", ""),
                   b.get("content_key_b64", ""), digest, img))

salt_qr = qr(salt)
rows = ""
for label, fname, seed, pub, ck, digest, img in blocks:
    rows += f"""
<section>
  <h2>{label}</h2>
  <p class="file">{fname}</p>
  <table>
    <tr><th>Ed25519 private seed (base64)</th><td class="mono big">{seed}</td></tr>
    <tr><th>Ed25519 public key (base64)</th><td class="mono">{pub}</td></tr>
    <tr><th>Entitlement content key (base64)</th><td class="mono">{ck or '<em>none — release key seals nothing</em>'}</td></tr>
    <tr><th>SHA-256 of the whole JSON file</th><td class="mono">{digest}</td></tr>
  </table>
  {'<div class="qr"><img src="'+img+'" alt="QR"><p>QR = the complete '+fname+'</p></div>' if img else '<p class="warn">NO QR — qrencode was unavailable. Transcribe the base64 by hand and verify with the SHA-256 above.</p>'}
</section>"""

html = f"""<!doctype html><meta charset="utf-8"><title>ForenSight production keys — PAPER BACKUP</title>
<style>
body{{font:13px/1.5 -apple-system,system-ui,sans-serif;max-width:760px;margin:24px auto;padding:0 16px;color:#111}}
h1{{font-size:20px;border-bottom:3px solid #000;padding-bottom:6px}}
h2{{font-size:15px;margin:0 0 2px}}
section{{border:2px solid #000;padding:14px;margin:18px 0;page-break-inside:avoid}}
table{{border-collapse:collapse;width:100%;margin:8px 0}}
th{{text-align:left;width:34%;vertical-align:top;padding:5px 8px 5px 0;font-weight:600}}
td{{padding:5px 0;border-bottom:1px solid #ddd}}
.mono{{font-family:ui-monospace,Menlo,monospace;word-break:break-all;font-size:11px}}
.big{{font-size:13px;font-weight:700}}
.file{{color:#555;font-size:11px;margin:0 0 8px}}
.qr{{text-align:center;margin-top:10px}} .qr img{{width:200px;height:200px}} .qr p{{font-size:10px;color:#555}}
.warn{{background:#ffe9e9;border-left:4px solid #c00;padding:8px;font-size:12px}}
.danger{{background:#fff3cd;border:2px solid #000;padding:12px;margin:16px 0}}
ol{{padding-left:20px}} li{{margin:4px 0}}
@media print{{body{{margin:0}} .noprint{{display:none}}}}
</style>
<h1>ForenSight — production key material · PAPER BACKUP</h1>
<p>Generated {datetime.datetime.now().strftime('%Y-%m-%d %H:%M')} on the offline signing station.</p>

<div class="danger">
<strong>This sheet can mint a valid ForenSight licence for any device, at any tier, forever.</strong>
Anyone holding it can forge licences your shipped binaries will accept, and there is no revocation.
Treat it exactly as you would a bearer bond. Sealed tamper-evident envelope, second building.
</div>

<section>
  <h2>FINGERPRINT SALT</h2>
  <p class="file">compiled into every binary — src/ForenSight.Modules/licensing/DeviceFingerprint.cs</p>
  <table><tr><th>Salt (base64)</th><td class="mono big">{salt}</td></tr></table>
  {'<div class="qr"><img src="'+salt_qr+'" alt="QR"><p>QR = the salt</p></div>' if salt_qr else ''}
  <p style="font-size:11px;color:#555">Rebuild from a clean checkout without this value and every licence you have
  issued stops matching. It is not a secret (it ships inside the binary) — it is a <em>recovery</em> value.</p>
</section>
{rows}

<section class="noprint">
  <h2>How to restore</h2>
  <ol>
    <li><strong>From the encrypted SSD copy:</strong> <span class="mono">age -d -o production-provisioning.json production-provisioning.json.age</span>
        &nbsp;(or <span class="mono">./run-ceremony.sh --restore</span> if you still have the repository).</li>
    <li><strong>If no copy and no tools survive:</strong> recreate the JSON file by hand from the QR or the base64 fields above.</li>
    <li>Verify: <span class="mono">shasum -a 256 production-provisioning.json</span> must equal the SHA-256 printed above.</li>
    <li>Put the salt back into <span class="mono">DeviceFingerprint.cs</span> and rebuild.</li>
    <li>Re-pin <span class="mono">Directory.Build.targets</span> from the public anchors.</li>
  </ol>
</section>

<section class="noprint">
  <h2>Print checklist</h2>
  <ol>
    <li>Print this page. Confirm every character of the seeds is legible — no clipping at the margins.</li>
    <li>Seal it in a tamper-evident envelope. Store it in a DIFFERENT BUILDING from the encrypted USB copy.</li>
    <li>Do NOT store the backup passphrase with either copy.</li>
    <li>Close this file and delete it from disk. It is as dangerous as the paper.</li>
  </ol>
</section>
"""
(anchors / "paper-backup.html").write_text(html)
print("  paper backup written")
PY
grn "  paper backup: $ANCHORS/paper-backup.html"

# ------------------------------------------------------- step 4: install the public anchors -------
echo; rule; bold "Step 4 — install the public anchors into the build"
for f in $PUBLIC_ARTEFACTS; do
  cp "$ANCHORS/$f" "$RESOURCES/$f"
  echo "  $f  $(sha "$RESOURCES/$f")"
done
grn "  5 public anchors installed into $RESOURCES"

# --------------------------------------------------------- step 5: fill in the allowlist pins -----
echo; rule; bold "Step 5 — pin the production anchors in the release guard"
python3 - "$TARGETS" "$RESOURCES" <<'PY'
import hashlib, pathlib, re, sys
targets, resources = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
t = targets.read_text()

def pin(m):
    block = m.group(0)
    name = re.search(r'Resources/([^"]+)"', block).group(1)
    digest = hashlib.sha256((resources / name).read_bytes()).hexdigest()
    return re.sub(r'ReleaseSha256="[^"]*"', 'ReleaseSha256="%s"' % digest, block)

new, n = re.subn(r'<ForenSightTrustAnchor[^>]*/>', pin, t)
assert n == 5, "expected 5 anchors, patched %d" % n
assert 'ReleaseSha256=""' not in new, "an allowlist pin is still empty"
targets.write_text(new)
print("  5 allowlist pins filled in")
PY
grn "  $TARGETS pinned to the production anchors"

# ------------------------------------------------------------------------- verification -----------
echo; rule; bold "Verification — this is the part that proves the ceremony worked"

echo "  building..."
dotnet build ForenSight.sln -c Debug --no-restore >/dev/null || die "Debug build failed after the ceremony."
grn "  Debug build OK"

# The guard fires on PUBLISH, not build. A Release *build* proves nothing — this is the real check,
# and it must now SUCCEED, where before the ceremony it failed with FSG8001.
echo "  publishing -c Release (was FSG8001 before the ceremony; must now succeed)..."
rm -rf "$SNAPSHOT/pub"
if dotnet publish src/ForenSight.Cli -c Release --no-restore -o "$SNAPSHOT/pub" >"$SNAPSHOT/publish.log" 2>&1; then
  grn "  RELEASE PUBLISH SUCCEEDED — the release guard now accepts these anchors"
else
  red "  Release publish FAILED. Last lines:"; tail -20 "$SNAPSHOT/publish.log"
  die "the release guard rejected the new anchors — the pins and the installed files disagree."
fi
rm -rf "$SNAPSHOT/pub"

echo "  running the test suite..."
if dotnet test tests/ForenSight.Tests -c Debug --no-restore >"$SNAPSHOT/test.log" 2>&1; then
  grn "  $(grep -Eo 'Passed![^-]*- *Failed: *[0-9]+, *Passed: *[0-9]+[^-]*' "$SNAPSHOT/test.log" | tail -1 | tr -s ' ')"
else
  red "  Tests FAILED. Last lines:"; tail -30 "$SNAPSHOT/test.log"
  die "the suite is red after the ceremony."
fi

CEREMONY_OK=1
trap - EXIT INT TERM

# ------------------------------------------------------------------------------ summary -----------
echo; rule; grn "CEREMONY COMPLETE — every step passed."; rule
echo
echo "  Salt               swapped (on the paper backup)"
echo "  Keys               2 keypairs generated (licence + release, stored apart)"
echo "  Encrypted backup   $BACKUP_DIR"
echo "  Paper backup       $ANCHORS/paper-backup.html"
echo "  Public anchors     installed into $RESOURCES"
echo "  Allowlist pins     filled in $TARGETS"
echo "  Release publish    SUCCEEDS (was FSG8001)"
echo "  Test suite         green"
echo
bold "DO THESE NOW, BEFORE YOU GO BACK ONLINE:"
echo "  1. Open $ANCHORS/paper-backup.html and PRINT it. Check nothing is clipped."
echo "  2. Seal the print in a tamper-evident envelope, second building."
echo "  3. Verify the encrypted backup is on the SSD, then eject it cleanly:"
echo "        diskutil eject /Volumes/exFAT"
echo "  4. Write the backup passphrase somewhere that is NOT with either copy."
echo
ylw "  Your existing dev licences are now DEAD, including the test stick's."
ylw "  Re-issue them from the production key: see docs/manual/20-trust-anchor-ceremony.md § 20.6."
echo
bold "  THE WORKING COPY ON THIS LAPTOP (your decision, 2026-09-24)"
echo "  $ANCHORS keeps the PLAINTEXT seeds so you can issue licences without the SSD."
echo "  It is gitignored, so it cannot be committed. Two things that would leak it anyway:"
grn  "    - Time Machine: ALREADY EXCLUDED by this script ($(tmutil isexcluded "$ANCHORS" 2>/dev/null | awk '{print $1}'))."
echo "      The exclusion is an xattr, so it dies if you delete the folder by hand — this"
echo "      script re-applies it on every run. If you move the folder, re-run:"
echo "        tmutil addexclusion <new path>"
ylw  "    - iCloud Desktop & Documents sync: currently OFF. If you turn it on, this key"
ylw  "      syncs to Apple. Move the repo out of ~/Desktop before enabling it."
echo
echo "  Recover it any time from the SSD with:  ./run-ceremony.sh --restore"
echo
rule
bold "*** L4 TRUST-ANCHOR CEREMONY: PROCESS COMPLETED SUCCESSFULLY ***"
rule
