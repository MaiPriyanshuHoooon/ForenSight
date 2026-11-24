# 17 — Release packaging checklist

**Who this is for:** you, on the day you decide to cut a release and ship a stick or a download to a
customer. Work top to bottom. Nothing here runs on a target machine; all of it happens at HQ.

**Why it exists:** ForenSight is a binary *plus* a data tree, and most of the data tree is neither in
git nor downloadable by the product itself. A build that compiles perfectly and a stick that is
missing `ocr/tesseract` behave identically at the command line — the scan runs, exits 0, and simply
finds no text in any image. Every capability below fails **silently and legitimately** when its data
is absent, because "degrade to empty and disclose" is the correct forensic behaviour. That is
exactly why a packaging mistake is invisible without a checklist.

> **The one rule:** after packaging, run a real scan from the packaged stick and read the footprint
> log. The footprint log names every sidecar file it loaded, with SHA-256. If a capability is not
> named there, it is not in the package, whatever the folder listing says.

---

## 1. Decide the matrix

You ship one bundle **per OS and per CPU architecture**. There is no universal build
(`CLAUDE.md` § tech stack — per-OS self-contained binaries, deliberately).

| Bundle | RID | Needed for |
|---|---|---|
| Windows x64 | `win-x64` | The overwhelming majority of field machines |
| macOS Apple Silicon | `osx-arm64` | M-series Macs |
| macOS Intel | `osx-x64` | Pre-2020 Macs |
| Linux x64 | `linux-x64` | Servers, forensic workstations |

Decide the matrix **before** provisioning, because three of the sidecar components are per-OS and
have to be provisioned *on* that OS.

---

## 2. What is portable and what is not

This is the table that actually prevents a bad stick.

| Sidecar component | Portable across OS? | How to provision |
|---|---|---|
| `keywords/`, `keywords-regex/` | ✅ identical everywhere | `provision-sidecar.py --only lea-regex`, then add case lists |
| `hashsets/known-bad/` | ✅ | `--only bazaar` |
| `hashsets/known-good/` (NSRL) | ✅ | `--nsrl-sqlite <RDS .db files>` — see §4 |
| `oui/oui.csv` | ✅ | `--only oui` |
| `yara-rules/*.yar` | ✅ | `--only yara` |
| `ocr/tessdata/*.traineddata` | ✅ | `--only ocr` (downloads; same bytes on every OS) |
| **`ocr/tesseract`** | ❌ **per OS + arch** | See §3 — this is the one people miss |
| **`yara/<binary>`** | ❌ **per OS + arch** | Static `yara-x` build per RID, manual |
| **`acquirers/`** | ❌ **per OS** | Vendored RAM acquirers + re-signed manifest |
| **`pdf-render/<os>-<arch>/`** | ❌ **per OS + arch** | `tools/pdf-render/build-sidecar.sh <sidecar> <rid>` on each OS — helper + pinned pdfium + `licenses/`. Runs only once its two digests are in the re-signed acquirer manifest (§5a) |
| `templates/triage_profile.json` | ✅ | Author once |

---

## 3. OCR on all three operating systems

This is the item you asked about, and it is the most commonly missed one — a stick with no
`ocr/tesseract` silently produces **zero text from every image and every scanned PDF**. On a real
scan of one user's home that was 487 images, including both sides of an Aadhaar card.

**Full instructions: `docs/manual/18-bundling-tesseract.md`.** The short version:

The tool resolves exactly two paths, built with `Path.Combine` so they are correct on every OS
(`src/ForenSight.Modules/common/OcrSidecarRunner.cs`):

```
<sidecar>/ocr/tesseract          (tesseract.exe on Windows)
<sidecar>/ocr/tessdata/<lang>.traineddata
```

**The language data is portable. The binary is not.** There is no single tesseract build that runs
on all three targets, so the provisioner **copies** one from the machine you run it on:

```bash
# Run this ONCE ON EACH TARGET OS, against that OS's bundle:
python3 tools/provision-sidecar.py --out ./bundle-<rid>/ --only ocr --ocr-langs eng,hin
```

* On **macOS**: `brew install tesseract` first, or pass `--tesseract-binary <path>`.
* On **Windows**: install the UB-Mannheim build, then `--tesseract-binary "C:\Program Files\Tesseract-OCR\tesseract.exe"`.
* On **Linux**: `apt install tesseract-ocr`, or use a static build.

A copied binary is not automatically self-contained — it may still load shared libraries from the
build machine. The provisioner runs the copy and reports whether it stands on its own; §3 of
`18-bundling-tesseract.md` covers gathering the dependent libraries per platform. **Do not trust a
copy you have not run from the packaged folder on a clean machine.**

### Languages

Pick them for the jurisdiction, not for English. `OcrSidecarRunner` auto-detects every
`.traineddata` in the sidecar and passes them all to `-l`, so adding a pack is the whole change.
For India, `eng,hin` is the floor — a bilingual Aadhaar card OCR'd with `eng` alone makes tesseract
read Devanagari as garbled Latin. Add `ben`, `tam`, `tel`, `mar`, `guj`, `kan`, `pan`, `ori`, `asm`,
`urd` as the caseload requires; each is a few MB.

---

## 4. NSRL known-good

Yes — this ships, and yes, it belongs in the package. It is what suppresses the operating system's
own files so an examiner sees the suspect's material instead of Windows'. Without it every scan is
noisier and slower to read.

NIST publishes no hash-only feed, so you download the RDS SQLite yourself and convert:

```bash
python3 tools/provision-sidecar.py --out ./bundle-<rid>/ --skip oui,bazaar,yara \
    --nsrl-sqlite /path/RDS_<base>.db /path/RDS_<delta>.db
```

Base set first, then quarterly deltas; they are merged, deduped and written as one sorted index. The
source `.db` files are opened **read-only** and never modified — NIST signs them.

The output is a single index file, not a text list. It is large; budget the stick capacity for it.

Record the **RDS release version** in the release notes. An examiner asked in court "how do you know
that file was benign?" needs to name the dataset and its date.

---

## 5. Licensing anchors (Gateway #15) — do not skip

The repository ships **development** trust anchors whose private halves are in the repo. A release
build must not carry them.

1. On the offline signing station, regenerate the real anchor set
   (`Planning.md §17` / `docs/decisions/licensing.md §7 Q9`).
2. Replace the files in `src/ForenSight.Modules/Resources/`.
3. **Update the `DevSha256` pins in `Directory.Build.targets`.**

The release guard (`ForenSightReleaseAnchorGuard`) refuses a `publish -c Release` whose embedded
anchor still hashes to a committed dev placeholder — but it is a *hash denylist*, so its one silent
failure mode is pin drift: regenerate the dev anchors, forget the pins, and the guard waves a
forgeable anchor straight through. `ReleaseAnchorGuardPinTests` exists to catch exactly that; it must
be green before you publish.

### 5a. PDF page render helper — sign what you ship

`sidecar/pdf-render/` gives PDF hits a page preview (Gateway #16 §A.1). Until its digests are in the
signed `forensight-acquirers.manifest` it never executes, and every PDF hit stays a snippet card. That is
safe, but it is a missing feature. Run the ceremony in `docs/decisions/critical-hits-thumbnails.md` §A.1.2
after the four slots are built. It re-signs the manifest (production **and** dev) and changes two
`Directory.Build.targets` pins: the manifest's `DevSha256`/`ReleaseSha256` and the `.sig`'s. Rebuilding
the helper changes its digest, so re-run the ceremony and ship the exact bytes that were signed.

---

## 6. Build

```bash
dotnet publish src/ForenSight.Cli/ForenSight.Cli.csproj \
    -c Release -r <rid> --self-contained \
    /p:PublishSingleFile=true
```

Then **code-sign and notarize** — see the note in `MEMORY.md`: sign, never evade. An unsigned
forensic binary trips EDR on the very machines it is meant to run on, and an examiner cannot explain
away an AV alert on their own tooling.

* macOS: Developer ID signature **and** notarization (a stapled ticket, so it validates offline).
* Windows: Authenticode with a timestamp countersignature.
* Linux: detached signature + published checksum.

---

## 7. Third-party attribution

`Planning.md §17` is explicit: **verify each component's licence individually before bundling** — it
is scrutinised in court given the tool's evidentiary role. Fill this in per release rather than
carrying forward an assumption. The versions change; so do the terms.

| Component | Version shipped | Licence | Verified by / date |
|---|---|---|---|
| .NET runtime (self-contained) | | | |
| Avalonia | | | |
| SixLabors.ImageSharp | | ⚠ has commercial-use conditions — check | |
| PdfPig | | | |
| NPOI / OpenMcdf / MimeKit / MsgReader | | | |
| Chart.js (vendored into the report) | | | |
| Inter / JetBrains Mono (embedded fonts) | | | |
| tesseract + its bundled libs (leptonica, libtiff, libjpeg, libpng, libwebp, zstd, lz4, libarchive) | | per-library, all permissive — record each | |
| tessdata language packs | | | |
| yara-x | | | |
| RAM acquirers (`DumpIt*`, `forenram*`, AVML) | | ⚠ check redistribution rights per vendor | |
| PDFium (bblanchon/pdfium-binaries `chromium/8125`) + its bundled libs | 158.0.8125.0 | BSD-3-Clause; distribution MIT; bundled texts in `pdf-render/<slot>/licenses/` (FreeType credit line required) | 2026-11-12, see `THIRD-PARTY-NOTICES.md` §5.7 |
| NSRL RDS | | US Government dataset — record the release | |
| abuse.ch MalwareBazaar | | | |
| IEEE OUI registry | | | |
| YARA Forge rules | | | |

Ship the completed table **inside the package** as `THIRD-PARTY-NOTICES.md`.

---

## 8. Package layout

**Rename the binary here, not in the csproj** (decided 2026-09-06). The CLI project builds as
`forensight(.exe)` — `<AssemblyName>forensight</AssemblyName>` at
`src/ForenSight.Cli/ForenSight.Cli.csproj:10`. On a seized-scene exhibit the artifact in the chain of
custody should carry the PRODUCT name with its usual capitalisation, so the packaging step copies it
out as `ForenSight(.exe)` and signs it under that name. Do not change `<AssemblyName>`: 58 literal
`forensight.exe`/`forensight.dll` references run through the CLI forensic-integrity fixtures (12 of
them locate the binary by that name), the VM seed/verify scripts and this manual, and an assembly
rename buys nothing this copy does not.

> **Corrected 2026-09-23.** This section previously claimed the assembly was named `triage`, and that
> `triage` was kept because it is the verb an operator types. Both halves were wrong — the committed
> value has been `forensight` throughout. The error had propagated into `CLAUDE.md` and into the
> release plan, and a packaging step written from it would look for a file that does not exist. The
> `triage` *verb* is still what the CLI's subcommands read like in documentation (`triage scan …`);
> it just is not the filename.

```
ForenSight-<version>-<rid>/
├─ ForenSight(.exe)              signed, self-contained (built as forensight(.exe); renamed here)
├─ e_sqlite3.dll                 native SQLite — libe_sqlite3.dylib/.so on macOS/Linux
├─ ForenSight.app/               macOS ONLY — holds both files above; ForenSight is then a wrapper
├─ desktop/                      Linux ONLY — forensight.desktop + hicolor icons, shipped not installed
├─ THIRD-PARTY-NOTICES.md        §7, completed
├─ LICENSE / EULA
├─ RELEASE-NOTES.md              versions of every dataset in §2
├─ license.forensight            the customer's signed, USB-bound licence
├─ keywords/  keywords-regex/
├─ hashsets/known-bad/  hashsets/known-good/
├─ yara/  yara-rules/
├─ oui/
├─ ocr/tesseract(.exe)  ocr/tessdata/
├─ acquirers/            + signed manifest
├─ pdf-render/<os>-<arch>/  pdf-render(.exe) + libpdfium/pdfium.dll + licenses/ — pinned in the same manifest
├─ ioc/  encryption/  templates/
└─ manifest.json         written by the provisioner: every file + SHA-256
```

**Ship the whole publish directory, not just the binary.** `PublishSingleFile` bundles managed
assemblies but **not native libraries**, so every publish emits `e_sqlite3` beside the executable.
A package built by copying one filename produced a stick where every scan died on
`TypeInitializationException` at the first store write — reproduced 2026-09-23 by deleting the file.
Do **not** "fix" this with `IncludeNativeLibrariesForSelfExtract`: that makes the binary unpack its
natives into the **target** machine's temp directory at runtime, which is a write to the evidence
machine and violates the read-only pillar. The separate file is the forensically correct form.

### macOS — `ForenSight.app`

A Mach-O binary cannot carry an icon; macOS reads it from a bundle's `Info.plist` +
`Contents/Resources/*.icns`. `tools/brand/make-macos-app.sh <publish-dir> <dest.app> ForenSight`
builds it (`VERSION` and `BUNDLE_ID` override the plist values). The payload lives inside the bundle
**once**, and packaging leaves a two-line wrapper beside it so the CLI is still directly runnable:

```sh
./ForenSight scan --module macos.artifacts --target / --output ./cases ...
```

A symlink would be tidier but does not survive exFAT, which is what these sticks are formatted as.

### Linux — the desktop entry is SHIPPED, never installed

A portable stick cannot write `/usr/share` and must not try. The bundle carries `desktop/`; installing
it is **optional** and changes nothing about the CLI, which runs straight off the medium. To register
the launcher for the current user only:

```sh
mkdir -p ~/.local/share/applications ~/.local/share/icons/hicolor
sed "s|^Exec=.*|Exec=$PWD/ForenSight|" desktop/forensight.desktop > ~/.local/share/applications/forensight.desktop
cp -R desktop/*x* ~/.local/share/icons/hicolor/
```

`tools/brand/install-linux-icons.sh` does the same from a source checkout.

---

## 9. Verify the package, not the build

Copy the bundle to real removable media, take it to a **clean machine of that OS**, and run:

```bash
./ForenSight scan --lab --content-extraction -m all \
    --target <a folder with a known test document and a known test image> \
    --output ./verify --case-number PKG-VERIFY --license ./license.forensight
```

Then read `verify/PKG-VERIFY/footprint.json` and confirm **each** line is present:

| Capability | Footprint must say | If missing |
|---|---|---|
| Keyword lists | *"loaded keyword list … N entries"* | `keywords/` not shipped |
| Regex lists | Entry count per list | `keywords-regex/` not shipped |
| Known-bad hashes | Loaded entry count | `hashsets/known-bad/` not shipped |
| Known-good (NSRL) | Suppression count | §4 not done |
| YARA | Binary **and** rules named with SHA-256 | Per-RID binary missing |
| **OCR** | tesseract binary disclosed by path + SHA-256, and the language list | **§3 not done for this OS** |
| MAC vendor | OUI load entry | `oui/` not shipped |
| RAM acquirer | Acquirer name + version | `acquirers/` or manifest signature |
| PDF page previews | *"cleared to exec"* for both `pdf-render/<slot>/…` files and *"PDF page previews: N of N"* (needs a PDF hit) | *"helper not provisioned"* = slot missing; *"not in signed manifest"* = §5a not done |

Then open `report.html` and confirm the test image produced text and the test document produced its
entity hits. **An empty Document Text table is the exact symptom of a missing `ocr/tesseract`**, and
it looks identical to "there was nothing to find".

`tools/verify-bundle.sh` also reads `tools/verify-fixture/document.pdf` through the PdfPig path and fails if
`pdf.fixture@forensight.invalid` is missing from the report. This is required because the 0.9.5 single-file
macOS build failed EVERY PDF (`TypeInitializationException` in `ReflectionGraphicsStateOperationFactory`) while
the suite and the old `.txt`-only fixture stayed green. Run it against the **published single-file binary**, never
a `dotnet build` output; any `failed to parse as ...` line in `footprint.json` is a release blocker (it now lists
the InnerException chain).

---

## 10. Do not ship

* Development trust anchors (§5).
* `dev-license/`, `dev-provisioning.json`, or any signing private key.
* Real case data of any kind, including in test fixtures.
* Debug builds, `.pdb` files, or anything writing app logs — release builds emit none by design
  (`CLAUDE.md` § non-negotiables).
