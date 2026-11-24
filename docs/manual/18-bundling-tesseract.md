# 18 — Bundling Tesseract for OCR (all three OSes)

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

**One stick serves every platform.** The binary lives in a per-OS/arch slot; the language data is
shared, because a `.traineddata` file is pure data with no ABI
(`src/ForenSight.Modules/common/OcrSidecarRunner.cs`):

```
<sidecar>/ocr/<os>-<arch>/tesseract      (tesseract.exe on Windows)
<sidecar>/ocr/tessdata/eng.traineddata   shared by all platforms
```

`<os>` is `windows` / `macos` / `linux`; `<arch>` is `x64` / `arm64`. At scan time the tool tries
`ocr/<os>-<arch>/`, then an arch-agnostic `ocr/<os>/`, then the historical flat `ocr/tesseract` — so
a stick prepared before this layout existed keeps working unchanged.

`<sidecar>` is whatever you pass to `--sidecar`; it defaults to the directory the binary itself is
in. On a prepared USB stick that means:

```
E:\ForenSight\                 <- the USB root, --sidecar points here
├─ forensight.exe
├─ keywords-regex/             (regex lists)
├─ hashsets/  yara/  oui/      (other sidecar data)
└─ ocr/
   ├─ tessdata/
   │  └─ eng.traineddata       <- language data (~4 MB), shared
   ├─ windows-x64/
   │  ├─ tesseract.exe         <- the binary the tool spawns on Windows
   │  └─ *.dll                 <- its dependency closure, beside the exe
   ├─ macos-arm64/
   │  ├─ tesseract
   │  └─ lib/*.dylib
   └─ linux-arm64/
      ├─ tesseract
      └─ lib/*.so*
```

**Why per-platform slots and not one file.** A single `ocr/tesseract` cannot hold a Mach-O and an ELF
at once — whichever was provisioned last silently wins. And the loser is *invisible*: a wrong-ABI
binary fails to spawn, which `OcrSidecarRunner` records as a disclosed skip, so the report looks
exactly the same as an image that genuinely contained no text. That is the CLAUDE.md
broken-vs-legitimately-empty trap, which is why the layout separates them by construction.

**In the project vs. on the USB.** `sidecar/` **is in `.gitignore`** — it is operator media, never
committed, and these bundles are 8–60 MB of third-party binaries. What *is* in the repo is the
reproducible way to build them: the three `tools/bundle-tesseract-*.py` scripts below, each of which
verifies its own output. Build the tree at HQ and copy it onto the stick.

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

The `--only ocr` step above *copies* your local tesseract and then **tries to run it**. A bare copy
carries no dependency closure, so it only runs on a machine that already has the same shared
libraries — i.e. not a target. Use the bundlers instead; each one ships the closure and then
**verifies its own output**:

| Target | Script | Runs on | How it verifies |
|---|---|---|---|
| Windows x64 | `tools/bundle-tesseract-windows.py` | **any** host | parses the PE import table across the whole tree |
| macOS arm64/x64 | `tools/bundle-tesseract-macos.py` | **any Mac** | runs it from a relocated copy, empty environment |
| Linux arm64/x64 | `tools/bundle-tesseract-linux.py` | that Linux box | runs it from a relocated copy, empty environment |

The C# side is identical on all three platforms — it only ever launches the binary in this host's
slot. How that binary finds its own libraries is an OS-loader concern, handled by the layout below.

### 3.1 Windows (x64)

**This one needs no Windows machine.** The script fetches prebuilt MSVC binaries and assembles them,
so you can prepare the Windows slot from the Mac or Linux box you are already on:

```bash
python3 tools/bundle-tesseract-windows.py --out ./sidecar/ocr
```

**Source: conda-forge**, not the UB-Mannheim installer. The installer is an NSIS blob that has to be
scraped, carries a GUI, and pins whatever tessdata it likes; conda-forge publishes tesseract and each
dependency as its own versioned package over TLS, and the script prints the **SHA-256 of every
package it downloaded** so the bundle is auditable.

**Why Windows is the easy one:** the loader searches the executable's own directory first, so DLLs
sitting beside `tesseract.exe` are found with no rewriting and no environment variables.

What the script does beyond downloading:

1. resolves the dependency closure **honouring conda's declared version ranges**. Taking the newest
   build of each package instead is not a theoretical problem — it pairs libssh2 (built against
   OpenSSL 3, wanting `libcrypto-3-x64.dll`) with OpenSSL 4, and the DLL is then simply absent;
2. **prunes** to what the PE import graph actually reaches. Conda's `depends` is a build-time
   closure and pulls ICU, krb5 and a CA bundle that nothing in this tree imports — roughly a third
   of the payload;
3. checks `tesseract.exe`'s PE machine type is x64, then walks **every** bundled DLL's imports and
   fails if any is neither bundled nor a known Windows-provided system DLL. The MSVC runtime
   (`vc14_runtime`) **is** included — a seized box may not have the VC++ redistributable, and a
   missing `vcruntime140.dll` reads on the report as "no text in this image". The UCRT is not; it
   ships with Windows 10 and later.

Result: `ocr/windows-x64/tesseract.exe` plus ~30 DLLs (~58 MB).

> **The one check the script cannot do:** it never executes the binary, because it does not run on
> Windows. A structural PE check proves the imports resolve, not that the process starts. Run
> `tesseract.exe --version` on a real Windows host once before the stick goes out.

### 3.2 macOS (arm64 and x86_64 — bundle each separately)

**Download:** `brew install tesseract` on the HQ Mac.

**Then run the bundler** — once per architecture, both from the same Mac:

```bash
python3 tools/bundle-tesseract-macos.py --out ./sidecar/ocr              # this host's arch
python3 tools/bundle-tesseract-macos.py --out ./sidecar/ocr --arch x64   # the Intel slot
```

**One Mac covers both architectures.** Homebrew installs only the host's arch — an Apple Silicon
Mac has no Intel tesseract to copy, and standing up a parallel `/usr/local` Homebrew for one
binary is multi-gigabyte busywork. So `--arch x64` downloads 13 **pinned Homebrew Intel bottles**
(tesseract, leptonica, libarchive and their image and compression libraries — the same formulae as
the arm64 closure) from ghcr.io, checks each manifest and blob digest, and relocates them with the
identical Mach-O logic. Homebrew no longer lists Intel bottles for current versions, which is why
the versions are pinned. **Rosetta 2 then runs the verify step for real** — `arch -x86_64` against a
relocated copy with an empty environment — so the cross-built bundle gets a true execution test,
not a structural one; install it once with `softwareupdate --install-rosetta --agree-to-license`.
Verified 2026-11-24 on Apple Silicon: `macos-x64` tesseract 5.5.3, leptonica 1.87.0, 15 dylibs, no
GPL or LGPL library in the closure (`otool -L`), and a rendered test image read back exactly.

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

Result: `ocr/macos-<arch>/tesseract` plus `ocr/macos-<arch>/lib/` (15 dylibs from Homebrew on
both arm64 and x64). Expect
`VERIFIED: runs from a copied path with an empty environment`. Anything else means do not ship it.

### 3.3 Linux (arm64 and x86_64 — bundle each separately)

**Download:** `sudo apt install tesseract-ocr patchelf` on an HQ box **of that architecture**. Build
on the **oldest** distro you intend to support — glibc is backward compatible, not forward
compatible.

```bash
python3 tools/bundle-tesseract-linux.py --out ./sidecar/ocr
```

The direct Linux analog of the macOS script. A distro tesseract is dynamically linked against ~50
shared objects under `/usr/lib/<triplet>`, so a bare copy dies with "error while loading shared
libraries" the moment it leaves that machine. The script:

1. walks the full `ldd` closure;
2. **leaves the glibc core out** (`libc`, `libm`, `libdl`, `libpthread`, `librt`, the loader). Those
   are ABI-locked to the kernel and loader of the machine that will *run* the binary; shipping our
   own and forcing it via RPATH is how you get a segfault on a target with a different glibc. Every
   Linux target has them, so the host's copies are the correct ones to bind against;
3. sets `RPATH` to `$ORIGIN/lib` on the binary **and on every copied library**, so the tree is
   position-independent — it works from `/media/usb`, from `/tmp`, from anywhere. `$ORIGIN` is the
   ELF equivalent of `@loader_path`. Prefer it over `LD_LIBRARY_PATH`: ForenSight spawns tesseract
   without setting any environment variables, so an env-var fix would never apply;
4. **runs the result from a relocated copy with an empty environment** — the only check that proves
   it stands alone — and confirms it sees the sidecar's languages.

Result: `ocr/linux-<arch>/tesseract` plus `ocr/linux-<arch>/lib/` (~52 objects, ~39 MB). Verified on
Ubuntu 26.04 / aarch64 / tesseract 5.5.0.

An AppImage is a reasonable alternative, but it mounts a FUSE filesystem to run — extra moving parts
on a seized machine, so the flat `$ORIGIN` layout is preferred.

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
| `extraction_error: "tesseract/tessdata not provisioned on sidecar"` | Wrong `--sidecar`, or `ocr/` is not laid out as in §1. The footprint names the exact slot it looked in — check the `<os>-<arch>` directory matches the host. |
| `extraction_error: "tesseract did not emit TSV output…"` | The binary ran but is not a compatible build. Replace it. |
| Empty text, no error, no confidence | Should be impossible now — that was the bug fixed in `9510b0d`. Report it. |

## 5. Licensing

Tesseract is **Apache-2.0** and redistributable; it is already in Planning.md §419's licence table.
Its bundled dependencies are not all Apache-2.0 (leptonica is BSD-2; libarchive BSD-2; libtiff,
libjpeg, libpng, libwebp, zstd, lz4 are permissive) — all redistributable, but the §17 packaging
audit must record each one shipped, with its version and licence, per platform bundle.
