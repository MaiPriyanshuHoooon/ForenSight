#!/usr/bin/env bash
# Release gate: run a REAL scan from a packaged bundle and prove every sidecar capability loaded.
#
# docs/manual/17-release-packaging.md §9.
# Every sidecar capability fails SILENTLY when its data file is absent: a missing ocr/tesseract and
# an image with no writing in it produce byte-identical output. The footprint log is the only thing
# that can tell them apart, because it names every sidecar file it actually loaded, with SHA-256.
set -uo pipefail

usage() {
    cat >&2 <<'EOF'
usage: verify-bundle.sh <bundle-dir> [--fixture <dir>] [--license <file>] [--keep]

  <bundle-dir>   a packaged bundle: the binary plus its sidecar folders side by side
  --fixture      input folder (default: tools/verify-fixture beside this script)
  --license      licence file (default: <bundle-dir>/license.forensight)
  --keep         keep the scan output instead of deleting it
EOF
    exit 2
}

BUNDLE=""
FIXTURE=""
LICENSE=""
KEEP=0
while [ $# -gt 0 ]; do
    case "$1" in
        --fixture) FIXTURE="${2:-}"; shift 2 ;;
        --license) LICENSE="${2:-}"; shift 2 ;;
        --keep) KEEP=1; shift ;;
        -h|--help) usage ;;
        -*) echo "unknown option: $1" >&2; usage ;;
        *) [ -n "$BUNDLE" ] && usage; BUNDLE="$1"; shift ;;
    esac
done
[ -n "$BUNDLE" ] || usage
[ -d "$BUNDLE" ] || { echo "FATAL: not a directory: $BUNDLE" >&2; exit 2; }

HERE="$(cd "$(dirname "$0")" && pwd)"
BUNDLE="$(cd "$BUNDLE" && pwd)"
FIXTURE="${FIXTURE:-$HERE/verify-fixture}"
[ -d "$FIXTURE" ] || { echo "FATAL: fixture folder not found: $FIXTURE" >&2; exit 2; }
FIXTURE="$(cd "$FIXTURE" && pwd)"

# Packaging renames the built binary to the PRODUCT name (§8); accept either spelling.
BINARY=""
# ForenSight/ForenSight.exe is the GUI since 2026-09-25 — never probe it, it would wait for a window.
for candidate in ForenSight-cli ForenSight-cli.exe forensight forensight.exe; do
    if [ -f "$BUNDLE/$candidate" ]; then BINARY="$BUNDLE/$candidate"; break; fi
done
[ -n "$BINARY" ] || { echo "FATAL: no ForenSight/forensight binary in $BUNDLE" >&2; exit 2; }

LICENSE="${LICENSE:-$BUNDLE/license.forensight}"
[ -f "$LICENSE" ] || { echo "FATAL: licence file not found: $LICENSE" >&2; exit 2; }

# Licence notices must travel with the bundle, or once beside the OS folders (docs/manual/22-open-source-compliance.md); a bundle without them is not shippable.
for notice in THIRD-PARTY-NOTICES.md third-party-licenses/README.md third-party-licenses/licence-texts/Apache-2.0.txt third-party-licenses/dotnet/LICENSE.TXT; do
    [ -f "$BUNDLE/$notice" ] || [ -f "$BUNDLE/../$notice" ] || { echo "FAIL: bundle is missing $notice (licence notices must ship in every bundle)" >&2; exit 1; }
done

command -v python3 >/dev/null || { echo "FATAL: python3 is required (report islands are gzip+base64)" >&2; exit 2; }

OUT="$(mktemp -d "${TMPDIR:-/tmp}/forensight-verify-XXXXXX")"
cleanup() { [ "$KEEP" -eq 1 ] || rm -rf "$OUT"; }
trap cleanup EXIT

echo "== ForenSight bundle verification =="
echo "   bundle:  $BUNDLE"
echo "   binary:  $BINARY"
echo "   fixture: $FIXTURE"
echo "   output:  $OUT"
echo

# --sidecar is NOT optional here: without it SidecarBase walks up to any ancestor 'sidecar/' folder,
# so a bundle shipping NO reference data would quietly pass by reading the build tree's copy.
# --hash-all --hash-scope <fixture> confines collection-time hashing to the fixture, which is what
# gives the YARA tier a deterministic candidate (yara-target.sh) on any host.
echo "-- running scan (this takes a minute) ..."
"$BINARY" scan \
    --lab --content-extraction \
    --hash-all --hash-scope "$FIXTURE" \
    -m crossplatform.contentextraction,crossplatform.filecategory,crossplatform.liveioc,crossplatform.ramacquisition \
    --target "$FIXTURE" \
    --sidecar "$BUNDLE" \
    --output "$OUT" \
    --case-number PKG-VERIFY \
    --license "$LICENSE" > "$OUT/scan.log" 2>&1
SCAN_RC=$?
if [ $SCAN_RC -ne 0 ]; then
    echo "FAIL: the scan itself exited $SCAN_RC. Last 20 lines:" >&2
    tail -20 "$OUT/scan.log" >&2
    exit 1
fi

FOOTPRINT="$OUT/PKG-VERIFY/footprint.json"
REPORT="$OUT/PKG-VERIFY/report.html"
for f in "$FOOTPRINT" "$REPORT"; do
    [ -f "$f" ] || { echo "FAIL: the scan produced no $(basename "$f")." >&2; exit 1; }
done

# RAM acquisition is opt-in (--capture-ram, deliberately NOT passed: a real capture is multi-GB), but the
# module's opt-out path PROBES the acquirer — resolves it for this RID, hashes it, and runs that digest
# through the same signed-manifest gate that would refuse to exec it on-scene. So the footprint attests it
# like every other capability. The bundle file check below is kept because it names the missing file.
# macOS ships none by design: no macOS RAM acquirer exists in the approved gateways (§3.5).
case "$(uname -s)" in
    Darwin) ACQUIRER_EXPECT="" ;;
    Linux)  case "$(uname -m)" in aarch64|arm64) ACQUIRER_EXPECT="avml-aarch64" ;; *) ACQUIRER_EXPECT="avml" ;; esac ;;
    *)      case "${PROCESSOR_ARCHITECTURE:-}" in ARM64) ACQUIRER_EXPECT="forenram_arm64.exe" ;; *) ACQUIRER_EXPECT="forenram_x64.exe" ;; esac ;;
esac

python3 - "$FOOTPRINT" "$REPORT" "$BUNDLE" "$ACQUIRER_EXPECT" <<'PYEOF'
import base64, gzip, hashlib, json, os, re, sys

footprint_path, report_path, bundle, acquirer_expect = sys.argv[1:5]

details = "\n".join(e.get("Detail", "") for e in json.load(open(footprint_path, encoding="utf-8")))
SHA = r"sha256=[0-9a-f]{64}"

# label -> (regex over the footprint's Detail lines, what is missing from the bundle when it fails)
CHECKS = [
    ("keyword lists",             r"loaded keyword list '[^']+' — " + SHA,            "keywords/"),
    ("regex lists",               r"loaded regex list '[^']+' — " + SHA,              "keywords-regex/"),
    ("known-bad hashes",          r"loaded known-bad (?:hashset|mmap index) '[^']+' — " + SHA, "hashsets/known-bad/"),
    ("known-good NSRL",           r"loaded known-good (?:hashset|mmap index) '[^']+' — " + SHA, "hashsets/known-good/ (see §4 — NSRL conversion)"),
    ("YARA binary (with SHA-256)", r"loaded YARA binary '[^']+' — " + SHA,             "yara/<per-RID binary>"),
    ("YARA rules (with SHA-256)",  r"loaded YARA rules file '[^']+' — " + SHA,         "yara-rules/rules.yar"),
    ("OCR binary",                r"sidecar tesseract binary '[^']+' " + SHA,          "ocr/<os>-<arch>/tesseract — §3 not done for this OS"),
    ("OCR language list",         r"OCR language set = '[^']+'",                       "ocr/tessdata/*.traineddata"),
    ("OUI vendor table",          r"loaded OUI table '[^']+'",                         "oui/oui.csv"),
]

failures, lines = [], []
for label, pattern, missing in CHECKS:
    hit = re.search(pattern, details)
    if hit:
        lines.append(f"  PASS  {label}")
    else:
        lines.append(f"  FAIL  {label}")
        failures.append(f"{label}: not named in footprint.json — bundle is missing {missing}")

# The report is gzip+base64 inside <script type="application/json"> islands, so grep cannot see it.
html = open(report_path, encoding="utf-8", errors="replace").read()
text = ""
for blob in re.findall(r'<script id="forensight-[^"]*" type="application/json">([^<]*)</script>', html):
    blob = blob.strip()
    if blob:
        try:
            text += gzip.decompress(base64.b64decode(blob)).decode("utf-8", "replace")
        except Exception as exc:  # a corrupt island is a report defect, not a missing capability
            failures.append(f"report island failed to decode: {exc}")

# Each marker must be absent from a report built WITHOUT the capability, or it proves nothing.
# 'ocr.fixture@forensight.invalid' exists only inside the pixels of ocr-target.png; the list names
# exist only on a finding the loaded list produced. Matching the document's own words instead would
# pass on a bundle with no keywords/ at all, because the extracted text is in the report either way.
REPORT_MARKERS = [
    ("extracted text for the test image", "ocr.fixture@forensight.invalid",
     "OCR produced no text — ocr/<os>-<arch>/tesseract is absent or does not run on this OS"),
    # document.pdf is the ONLY fixture that reaches PdfPig; a single-file build with a dead PDF parser (0.9.5) passed without it.
    ("extracted text for the test PDF (PdfPig)", "pdf.fixture@forensight.invalid",
     "PdfPig produced no text — the PDF parser is broken in this build (check footprint.json for 'failed to parse as pdf')"),
    ("PII entity hits for the test document", "CREDIT_CARD",
     "the document's entity hits never reached the report"),
    ("keyword-list hits for the test document", "financial-crime-terms",
     "no keyword-list finding reached the report — keywords/ is absent or empty"),
    ("regex-list hits for the test document", "identity-documents",
     "no regex-list finding reached the report — keywords-regex/ is absent or empty"),
]
for label, marker, why in REPORT_MARKERS:
    if marker in text:
        lines.append(f"  PASS  report shows {label}")
    else:
        lines.append(f"  FAIL  report shows {label}")
        failures.append(f"report: {why}")

PROBE = re.search(r"RAM: acquirer probe [^\n\"]*", details)

if not acquirer_expect:
    lines.append("  n/a   RAM acquirer — macOS ships none by design (no macOS acquirer in the approved gateways)")
    if PROBE is None or "n/a by design" not in PROBE.group(0):
        lines.append("  FAIL  RAM acquirer probe")
        failures.append("RAM acquirer: the scan recorded no acquirer-probe line — crossplatform.ramacquisition "
                        "did not run, so nothing attested the acquirer")
else:
    # Kept alongside the probe: it names the exact missing file, which the probe line cannot.
    path = os.path.join(bundle, "acquirers", acquirer_expect)
    if os.path.isfile(path):
        digest = hashlib.sha256(open(path, "rb").read()).hexdigest()
        lines.append(f"  PASS  RAM acquirer {acquirer_expect} is in the bundle, sha256={digest}")
    else:
        lines.append(f"  FAIL  RAM acquirer {acquirer_expect} is in the bundle")
        failures.append(f"RAM acquirer: acquirers/{acquirer_expect} is not in the bundle")

    # The real gate: the scan itself resolved that binary and the signed manifest cleared it to exec.
    named = re.search(r"probe — '([^']+)'", PROBE.group(0)) if PROBE else None
    if PROBE is None:
        lines.append("  FAIL  RAM acquirer probe")
        failures.append("RAM acquirer: the scan recorded no acquirer-probe line — crossplatform.ramacquisition "
                        "did not run, so nothing attested the acquirer")
    elif named is None or named.group(1) != acquirer_expect:
        got = named.group(1) if named else "(unnamed)"
        lines.append(f"  FAIL  RAM acquirer probe named {got}")
        failures.append(f"RAM acquirer: the scan probed '{got}' but this RID needs '{acquirer_expect}' — "
                        "WRONG ARCHITECTURE or broken path resolution; it cannot exec on this host")
    elif "signed-manifest verification PASSED" in PROBE.group(0):
        sha = re.search(r"sha256=([0-9a-f]{64})", PROBE.group(0))
        lines.append(f"  PASS  RAM acquirer probe — {acquirer_expect} cleared by the signed manifest, "
                     f"sha256={sha.group(1) if sha else '?'}")
    elif "is ABSENT" in PROBE.group(0):
        lines.append(f"  FAIL  RAM acquirer probe — {acquirer_expect} ABSENT at scan time")
        failures.append(f"RAM acquirer: the scan could not resolve acquirers/{acquirer_expect} — it is missing from "
                        "the bundle, or the module's path resolution is broken for this RID")
    else:
        lines.append(f"  FAIL  RAM acquirer probe — {acquirer_expect} SIGNED-MANIFEST VERIFICATION FAILED")
        failures.append("RAM acquirer: SIGNED-MANIFEST VERIFICATION FAILED — this bundle's acquirer would be REFUSED "
                        "at exec time on-scene, so RAM capture is dead in this build (a stale, mismatched or "
                        f"unsigned manifest, or a swapped binary). The scan said: {PROBE.group(0).strip()}")

print("\n".join(lines))
print()
if failures:
    print(f"BUNDLE VERIFICATION FAILED — {len(failures)} capability/capabilities missing:")
    for f in failures:
        print(f"  * {f}")
    print("\nEvery one of these fails SILENTLY at scan time: the scan runs, exits 0 and finds nothing.")
    sys.exit(1)
print("BUNDLE VERIFICATION PASSED — every sidecar capability was named in footprint.json.")
PYEOF
RC=$?

echo
[ $RC -eq 0 ] && echo "== PASS ==" || echo "== FAIL =="
exit $RC
