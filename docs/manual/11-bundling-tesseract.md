# 11 — Bundling Tesseract for OCR (all three OSes)

**Who this is for:** whoever prepares the ForenSight USB at HQ. Do this **once per operating system
and per CPU architecture**, before the stick ever goes on scene. It needs the internet; nothing here
ever runs on a target machine.

**Why it is needed at all:** OCR is the one capability ForenSight cannot do in pure managed .NET, so
it shells out to a real `tesseract` binary (Gateway #9 §6 Q3 — process isolation, never P/Invoke).
That binary is **not** compiled into the tool and is **not** in this git repository. If it is absent,
the scan does not crash: it records "tesseract/tessdata not provisioned on sidecar" and carries on.
So the failure mode of skipping this page is **silently getting no text out of images or scans.**

> **PDF rasterizer:** none. Do not go looking for pdfium. Scanned PDFs are handled in managed code
> (PdfPig pulls the embedded page image). **Tesseract is the only native binary this module needs.**

---

## 1. What goes where

The tool resolves exactly two paths, and it builds both with `Path.Combine`, so they are correct on
every OS (`src/ForenSight.Modules/common/OcrSidecarRunner.cs`):

```
<sidecar>/ocr/tesseract          (tesseract.exe on Windows)
<sidecar>/ocr/tessdata/eng.traineddata
```

`<sidecar>` is whatever you pass to `--sidecar`; it defaults to the directory the binary itself is
in. On a prepared USB stick that means:

```
E:\ForenSight\                 <- the USB root, --sidecar points here
├─ triage.exe
├─ keywords-regex/             (regex lists)
├─ hashsets/  yara/  oui/      (other sidecar data)
└─ ocr/
   ├─ tesseract.exe            <- the binary the tool spawns
   ├─ tessdata/
   │  └─ eng.traineddata       <- language data (~4 MB)
   └─ (its dependent libraries — see the per-OS section)
```

**In the project vs. on the USB.** `sidecar/` **is in `.gitignore`** — it is operator media, never
committed. Do not commit binaries into this repo. Build the tree with the scripts below and copy it
onto the stick. Keep one directory per platform at HQ (`sidecar-win-x64/`, `sidecar-osx-arm64/`,
`sidecar-linux-x64/`), because a Windows `tesseract.exe` is useless on a Mac and vice versa.

---

## 2. The language data (identical on every OS)

```bash
python3 tools/provision-sidecar.py --out ./sidecar --only ocr
```

This downloads `eng.traineddata` from a **pinned commit** of `tesseract-ocr/tessdata_fast`, writes
it to `ocr/tessdata/`, records its SHA-256 in `manifest.json`, and copies whatever `tesseract` is on
your PATH. Add more languages with `--ocr-langs eng,hin,spa`.

Language data is **never downloaded at runtime** (offline-first). More languages = bigger stick and
slower OCR, so ship what the casework needs.

### Languages are auto-detected from the sidecar — this matters a lot

The tool builds its `-l` argument from **whatever `.traineddata` files it finds in `ocr/tessdata/`**.
Drop `hin.traineddata` in and Hindi is used on the next scan; no rebuild, no flag. `osd` is ignored
(it is a script-detection model, not a language). The set actually used is written to
`footprint.json` on every scan.

**Ship `hin` for Indian casework.** An Aadhaar or PAN card is bilingual — Devanagari beside Latin —
and this is not a cosmetic issue. Measured on a real Aadhaar scan:

| Languages | Confidence | English fields |
|---|---|---|
| `eng` only | 62.2 | `oF fefel/DOB`, `gea/ MALE`, `S/O: Rex fe, teh` |
| `eng+hin` | **78.7** | `जन्म तिथि/DOB`, `पुरुष/MALE`, `S/O: Surender Singh, ... Bahadurgarh, Haryana` |

With English alone, tesseract tries to read Devanagari as Latin and the garbage it produces **also
corrupts the English next to it** — so you lose fields you would otherwise have recovered. Match the
language set to the evidence's scripts.

> No `tessdata/configs/` directory is needed. The tool asks for TSV output with
> `-c tessedit_create_tsv=1` rather than the `tsv` config-file name. Do not add one.

---

## 3. The binary — this is the part that differs per OS

The `--only ocr` step above *copies* your local tesseract and then **tries to run it**. If it prints
a warning, the copy depends on libraries that live outside the USB and **will not run on a target
machine**. That is the normal result on macOS and Linux, and the sections below fix it.

The C# side is identical on all three platforms — it only ever launches `ocr/tesseract[.exe]`. How
that binary finds its own libraries is an OS-loader concern, handled entirely by the layout below.

### 3.1 Windows (x64)

**Download:** the UB-Mannheim installer — <https://github.com/UB-Mannheim/tesseract/wiki>. It is the
de-facto Windows build. Install it on the HQ machine (not the target).

**Then:** copy the contents of the install directory (default
`C:\Program Files\Tesseract-OCR\`) into `ocr\`:

```
ocr\tesseract.exe
ocr\*.dll               <- ALL of them, beside the exe
ocr\tessdata\eng.traineddata
```

**Why this is the easy one:** the Windows loader searches the executable's own directory first, so
DLLs sitting next to `tesseract.exe` are found with no rewriting and no environment variables. Copy
every `.dll` from the install root — leaving one out fails at runtime, not at copy time.

**Verify** (from a machine without Tesseract installed, ideally):

```
E:\ForenSight\ocr\tesseract.exe --list-langs --tessdata-dir E:\ForenSight\ocr\tessdata
```

### 3.2 macOS (arm64 and x86_64 — bundle each separately)

**Download:** `brew install tesseract` on the HQ Mac.

**Then run the bundler** (verified on macOS 15 / arm64 / tesseract 5.5.1):

```bash
python3 tools/bundle-tesseract-macos.py --out ./sidecar/ocr
```

A Homebrew binary hardcodes absolute paths like
`/opt/homebrew/opt/leptonica/lib/libleptonica.6.dylib` into its Mach-O header, so a bare copy dies
with "Library not loaded" on any machine without Homebrew. The script:

1. walks the **full** dependency closure — following `@rpath/` and `@loader_path/` references, not
   just absolute ones (missing those is a runtime failure, not a build failure);
2. skips `/usr/lib` and `/System/Library`, which exist on every Mac;
3. rewrites every load command to `@loader_path` so the tree is position-independent;
4. **re-signs ad hoc** — on Apple Silicon any Mach-O edit invalidates the signature and the loader
   then refuses to run the binary at all;
5. **runs the result from a temp copy with an empty environment**, which is the only check that
   actually proves it stands alone.

Result: `ocr/tesseract` plus `ocr/lib/` with ~15 dylibs. Expect
`VERIFIED: runs from a copied path with an empty environment`. Anything else means do not ship it.

### 3.3 Linux (x64)

**Download:** `sudo apt install tesseract-ocr` (or your distro's equivalent) on the HQ box. Build on
the **oldest** distro you intend to support — glibc is backward compatible, not forward compatible.

**Then** mirror what the macOS script does, using `patchelf`:

```bash
mkdir -p sidecar/ocr/lib
cp "$(which tesseract)" sidecar/ocr/tesseract
ldd sidecar/ocr/tesseract | awk '/=> \//{print $3}' \
  | grep -Ev '/(ld-linux|libc|libm|libdl|libpthread|librt)\.so' \
  | xargs -I{} cp -Lv {} sidecar/ocr/lib/
patchelf --set-rpath '$ORIGIN/lib' sidecar/ocr/tesseract
```

`$ORIGIN` is the ELF equivalent of `@loader_path` — it makes the binary look in its own `lib/`
directory. **Prefer it over `LD_LIBRARY_PATH`:** ForenSight spawns tesseract without setting any
environment variables, so an env-var-based fix would not apply. Keep the single quotes so the shell
does not expand `$ORIGIN`. Leave the core C runtime out of the bundle (the `grep -Ev` above); those
must come from the host or the binary will not load at all.

**Verify with the environment stripped**, which is the real test:

```bash
env -i ./sidecar/ocr/tesseract --list-langs --tessdata-dir ./sidecar/ocr/tessdata
```

An AppImage is a reasonable alternative, but it mounts a FUSE filesystem to run — extra moving parts
on a seized machine, so the flat `$ORIGIN` layout above is preferred.

---

## 4. Final check — run the actual tool, not just the binary

The binary running is necessary but not sufficient. Confirm the *tool* reaches it:

```bash
triage scan --module crossplatform.contentextraction \
  --target ./some-folder-with-a-scan --output ./out \
  --lab --content-extraction --case-number TEST-001 \
  --license dev-license/license.forensight --sidecar ./sidecar
```

Open `out/TEST-001/facts.json` and find the `Document Content` facts. **The field that proves OCR
genuinely worked is `ocr_confidence`.** A number (0–100) means tesseract really ran and its output
was parsed. `null` confidence with empty `text_content` means it did not — check `extraction_error`
and `footprint.json`, which name the exact path that was missing.

| What you see | What it means |
|---|---|
| `ocr_confidence: 38.7`, text present | Working. |
| `extraction_error: "tesseract/tessdata not provisioned on sidecar"` | Wrong `--sidecar`, or `ocr/` is not laid out as in §1. |
| `extraction_error: "tesseract did not emit TSV output…"` | The binary ran but is not a compatible build. Replace it. |
| Empty text, no error, no confidence | Should be impossible now — that was the bug fixed in `9510b0d`. Report it. |

## 5. Licensing

Tesseract is **Apache-2.0** and redistributable; it is already in Planning.md §419's licence table.
Its bundled dependencies are not all Apache-2.0 (leptonica is BSD-2; libarchive BSD-2; libtiff,
libjpeg, libpng, libwebp, zstd, lz4 are permissive) — all redistributable, but the §17 packaging
audit must record each one shipped, with its version and licence, per platform bundle.
