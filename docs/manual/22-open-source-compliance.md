# 22 — Open-source compliance record

**Product:** ForenSight Forensic Triage (proprietary, commercially licensed)
**Record date:** 2026-11-24 (repository at `a45810d7`, product version 0.9.12 per `Directory.Build.props`)
**Owner:** Engineering. This is engineering's release-time record, **not legal advice**. Where the answer
depends on legal interpretation it is marked **confirm with counsel**.

Companion document: `THIRD-PARTY-NOTICES.md` is the per-component inventory that ships to customers. This file
explains the position, records the evidence and gives the release procedure. When the two disagree, fix the
notices file and re-check this one.

---

## 1. The short answer

**Nothing found in the ForenSight executable, the desktop GUI, the HTML report, the Android Collector or the
Windows driver is GPL, AGPL or LGPL code that is linked into ForenSight's own code.** On the evidence below,
no copyleft licence obliges ForenSight to publish its own source.

Copyleft components do exist in the *bundle*. They are separate programs or separate library files that
travel next to ForenSight. They create obligations about **those components** (licence text, source offer,
replaceability), not about ForenSight's source. Three items need action or a legal read before release (§4.5,
§7).

| Question | Answer | Where |
|---|---|---|
| Is any GPL or AGPL code linked into ForenSight's own binary? | No | §4.1, §4.2 |
| Is any LGPL library linked into ForenSight's own binary? | No | §4.1 |
| Is there file-level copyleft (MPL) inside the executable? | Yes: `OpenMcdf` (MPL-2.0), `UTF.Unknown` (MPL-1.1). Used unmodified. Obligation is licence text plus source availability for those two libraries only | §4.3 |
| Are copyleft tools shipped on the sidecar? | Yes, as separate programs or DLLs: GNU libiconv (LGPL), macOS x64 `liblzo2` (GPL-2.0-or-later), and, once provisioned, libimobiledevice tools (LGPL-2.1) and `ideviceinstaller` (GPL-2.0) | §4.4, §4.5 |
| Is any build-time tool copyleft? | `lightningcss` (MPL-2.0) runs only in the report build and none of its code reaches `template.html`. GCC runtime libraries carry the Runtime Library Exception | §3.4, §4.6 |
| Is anything blocking release today? | Missing licence texts in the bundle, `release.yml` does not stage the notices file, and four unverified items (§7) | §7 |

---

## 2. How ForenSight is put together (why linkage matters)

| Layer | What it is | Relationship to ForenSight's own code |
|---|---|---|
| A. Executable | .NET 8 self-contained single-file publish of `ForenSight.Cli` and `ForenSight.Gui`, plus NuGet packages and `libe_sqlite3` beside it | One program. Every NuGet package here is statically combined with ForenSight |
| B. Report | `report.html`, one file with JavaScript, CSS, fonts inlined | One file. Every npm package that is bundled is combined with ForenSight's report code |
| C. Sidecar | Native programs and libraries under `sidecar/` (`ocr/`, `yara/`, `acquirers/`, `pdf-render/`, `mobile/`) and data sets | Separate programs started as child processes with an argument array. Output is read back through stdout or files |
| D. Android Collector | First-party APK pushed to a phone by `adb` | Separate program on a separate device |
| E. Windows driver | First-party `forenram` kernel driver and loader built from `native/winram/` | Built from first-party source against Microsoft headers |

Layer C is a deliberate design choice, recorded in the gateway reviews for YARA (#4), RAM acquisition (#7),
OCR (#9) and phone triage (#26, #27). It is also what keeps copyleft off ForenSight's code.

---

## 3. Inventory

The inventory is regenerated per release (§8). Counts below are from `dotnet list ForenSight.sln package
--include-transitive`, `src/report-template/package-lock.json` and the contents of `sidecar/` on the record date.
Per-package versions and copyright lines are in `THIRD-PARTY-NOTICES.md` §4 to §6 and are not repeated here.

### 3.1 NuGet (ships inside the executable)

73 distinct package-and-version entries in the shipping projects (`ForenSight.Core`, `.Modules`, `.Cli`, `.Gui`). Licences
were read from each package's `.nuspec` in `~/.nuget/packages`.

| Licence | Count (approx.) | Notes |
|---|---|---|
| MIT (SPDX expression) | 57 | Avalonia family, SkiaSharp and HarfBuzzSharp (with native assets), BouncyCastle, MimeKit, MsgReader, Eric Zimmerman parsers (`MFT`, `Prefetch`, `Registry`), System.* and Microsoft.* packages, Newtonsoft.Json, SharpZipLib, ZstdSharp.Port and others |
| Apache-2.0 | 9 | NPOI, PdfPig, SixLabors.ImageSharp 2.1.11, SixLabors.Fonts 1.0.1, Serilog, SQLitePCLRaw (4 packages) |
| MPL (`licenseUrl` only) | 2 | `OpenMcdf` 2.3.0 (MPL-2.0), `UTF.Unknown` 2.5.1 (MPL-1.1) |
| URL or file only, no SPDX expression | 4 | `K4os.Compression.LZ4` (MIT per upstream repo, unverified), `System.Memory` 4.5.3 and 4.5.5 (corefx, MIT), `Avalonia.Angle.Windows.Natives` (licence file in package) |
| **No licence declared** | 1 | **`RtfPipe` 2.0.7677.4303** (open item, §7) |

Package-level reminders that are not copyleft but have conditions:

* **SixLabors.ImageSharp** is Apache-2.0 at 2.1.11 only. From 3.0.0 it is the Six Labors Split License (paid for
  larger commercial users). An upgrade is a licensing decision, not a routine bump (`THIRD-PARTY-NOTICES.md` §2.3).
* **SQLitePCLRaw / e_sqlite3**: wrapper Apache-2.0, SQLite engine public domain.
* **SkiaSharp / HarfBuzzSharp**: wrapper MIT; the packages ship `THIRD-PARTY-NOTICES.txt` for Skia, ANGLE, libwebp,
  HarfBuzz and others that must be reproduced.
* **.NET runtime** (MIT) is embedded by the self-contained publish. Its `LICENSE.TXT` and
  `THIRD-PARTY-NOTICES.TXT` come from the runtime pack and must be carried (§7).

### 3.2 Test-only and debug-only NuGet (does not ship)

`xunit` family (Apache-2.0), `Microsoft.NET.Test.Sdk`, `Microsoft.TestPlatform.*`, `Microsoft.CodeCoverage`,
`Avalonia.Headless` (MIT), `System.Reflection.Metadata` 1.6.0 (test project only), `Avalonia.Diagnostics`
(Debug configuration only, `Condition="'$(Configuration)' == 'Debug'"`), `Microsoft.NET.ILLink.Tasks` (MIT, build task).
The SkiaSharp and HarfBuzzSharp WebAssembly native assets appear in the restore graph and no WebAssembly target is published.

### 3.3 npm, inlined into the report (`template.html`)

| Component group | Licence | Notes |
|---|---|---|
| `chart.js` 4.5.1, `chartjs-chart-treemap` 4.2.0, `@kurkle/color` 0.3.4 | MIT | |
| `force-graph` 1.51.4, `d3-force-3d`, `kapsule`, `accessor-fn`, `canvas-color-tracker`, `float-tooltip`, `index-array-by`, `d3-binarytree`, `d3-octree` | MIT | Present in the built report (imported by `src/report-template/src/next/screens/*.js`). **Were missing from the notices file; added in commit `3224631f`** |
| 16 `d3-*` / `internmap` packages | ISC | Same: added |
| `d3-ease` 3.0.1 | BSD-3-Clause | Same: added. Copyright text must be reproduced |
| `preact`, `lodash-es`, `tinycolor2`, `@tweenjs/tween.js` | MIT | Same: added |
| `bezier-js` 6.1.4 | MIT (declared) | Package ships no LICENSE file. Copyright line unverified (§7) |
| `tailwindcss` 4.3.2 | MIT | Compiled CSS output ships; the tool is build-time |
| Inter 5.3.0 (`@fontsource/inter`, latin `woff2`, base64 in the report) | SIL OFL-1.1 | Licence text kept in `src/report-template/src/fonts/Inter-LICENSE.txt` |

### 3.4 npm, build time only (never shipped)

`vite`, `vite-plugin-singlefile`, `@tailwindcss/vite`, `rolldown` and its platform bindings, `postcss`,
`lightningcss` (**MPL-2.0**, with 11 platform packages), `detect-libc` (Apache-2.0), `source-map-js` (BSD-3-Clause),
`graceful-fs` and `picocolors` (ISC), `tslib` (0BSD) and the rest of the lockfile's `dev` entries.

Why these do not propagate: they transform sources on the build machine. Their code is not in the output. The one
exception worth stating is that `lightningcss` (MPL-2.0) is a file-level copyleft tool, and MPL covers the covered
files, not the output of running them. The check is §8 step 6.

### 3.5 Sidecar programs and libraries (separate processes)

| Component | Version | Licence | Obligation summary | Status |
|---|---|---|---|---|
| Tesseract OCR | 5.5.1 (macOS arm64), 5.5.3 (Linux, built from pinned source), 5.5.x (Windows, conda-forge) | Apache-2.0 | Licence text, NOTICE if any | Text not shipped |
| Leptonica | 1.86.0 to 1.87.0 | BSD-2-Clause | Notice and text | Text not shipped |
| Linux OCR closure (17 `.so` files per arch) | tesseract 5.5.3, leptonica 1.87.0, libtiff 4.7.2 (built `--disable-jbig`), Ubuntu 24.04 leaf libs | Permissive. `libstdc++` and `libgcc_s` are GPL-3.0 **with GCC Runtime Library Exception** | Texts for each | Text not shipped. GPL/LGPL members removed 2026-09-24 |
| macOS arm64 OCR closure (15 `.dylib`) | tesseract 5.5.1 | Permissive (`libb2` CC0/Apache/OpenSSL, unverified) | Texts | Text not shipped |
| **macOS x64 OCR closure (36 `.dylib`)** | not recorded | Mostly permissive. **`libiconv.2` LGPL-2.1+. `liblzo2.2` GPL-2.0-or-later** (provenance unrecorded). `libomp`, `libc++` Apache-2.0 with LLVM exception | See §4.5 | **Gap** |
| **Windows OCR closure (30 DLLs, `windows-x64/`)** | tesseract 5.5.x, leptonica 1.87.0, libcurl 8.22.0 | Mostly permissive. **`iconv.dll` and `charset.dll` are GNU libiconv / libcharset, LGPL-2.1+.** MSVC runtime DLLs are Microsoft redistributables | See §4.4 | **Gap: this closure was absent from the notices file. Added in `3224631f`** |
| tessdata `eng`, `hin` (tessdata_fast @ `65727574…`) | pinned commit | Apache-2.0 | Text | Text not shipped |
| `yara-x-cli` | 1.19.0 (macOS arm64 verified; four other builds unverified) | BSD-3-Clause for yara-x. Statically linked Rust crates not enumerated | Notice, no endorsement, crate list | **Gap** |
| YARA-Forge rules `yara-forge-core.yar` / `rules.yar` | 0.9.1 core, 5,074 rules, 35 sources | Mixed: CC BY-SA 4.0 (1,582 rules), DRL 1.1 (383), Volexity (89), BSD-2 (58), Apache-2.0 (25), CC BY 4.0 (4), MIT (1), remainder unstated | Attribution, preserve comments and metadata, share-alike on derived rule sets, DRL read against pricing | Shipped unmodified as data; DRL read open |
| AVML `avml`, `avml-aarch64` | v0.20.0 | MIT (AVML). Statically linked Rust crates not enumerated | Copyright and licence text | **Gap: neither is in the bundle.** Also embedded in the executable |
| `forenram_x64.exe`, `forenram_arm64.exe` | first-party | First-party, built from `native/winram/` | n/a | See §5 |
| `pdf-render` helper | first-party, built from `tools/pdf-render/` | First-party | n/a | OK |
| PDFium via `bblanchon/pdfium-binaries` | `chromium/8125` (PDFium 158.0.8125.0) | BSD-3-Clause; distribution scripts MIT; bundled libs: Apache-2.0, FreeType (FTL, credit line needed), MIT, Unicode, IJG/BSD/zlib, libpng, BSD | Licence folder copied by `build-sidecar.sh` | Met in the script; FreeType credit line must reach the customer |
| Android `adb` (Platform-Tools) | not yet on sidecar | Apache-2.0 source, but the download is under the Android SDK Terms | Check redistribution terms | Not shipped yet |
| libimobiledevice tools and libplist, libusbmuxd, libimobiledevice-glue | 1.4.0 (planned) | LGPL-2.1 | Text, source offer, replaceability | Not shipped yet |
| `ideviceinstaller` | 1.2.0 (planned) | **GPL-2.0** | Text, source offer | Not shipped yet |

### 3.6 Data sets

| Data set | Terms | Status |
|---|---|---|
| NSRL RDS (NIST) | US Government work, attribution requested | Release version not recorded (evidentiary gap) |
| abuse.ch MalwareBazaar | abuse.ch Terms of Service | Commercial redistribution unverified |
| IEEE OUI registry | IEEE RA | Terms unread |
| BIP-39 English wordlist (embedded) | Believed MIT per the BIP header; not confirmed | Confirm at the pinned commit |
| IANA TLD list (`iana-tlds.txt`, embedded) | IANA published data | Record terms in the notices file |
| Amnesty indicators (4 files) | CC-BY 2.0 | Attribution needed |
| MVT indicators (14 files) | MIT, with upstream publisher terms unverified | Notice needed |
| Echap stalkerware indicators | CC-BY 4.0 | Attribution needed |
| ForenSight keywords, regex lists, demo hash sets | First-party | None |

### 3.7 Fonts, icons, copied code

* **Inter 5.3.0** (report) and **Inter 4.1** (GUI, `Inter-{Regular,Medium,SemiBold,Bold}.ttf`) are SIL OFL-1.1. The
  licence file sits beside both font sets in the repository. The OFL requires the licence and copyright to travel with
  the font; it forbids selling the font on its own. A bundled font must not be sold under the reserved name as a
  stand-alone product, which ForenSight does not do. **SF Pro** is used from macOS, not bundled.
* ForenSight logo and icons are first-party.
* A search of `src/` and `tools/pdf-render/` for "adapted from", "ported from", "Copyright (c)", "SPDX" and
  `github.com` found **no copied third-party source files**. The only code derived from another project is
  `src/ForenSight.Modules/mobile/ios/BackupDecryptor.cs`, a C# re-implementation of the method in
  `iphone_backup_decrypt` (MIT), which follows Apple's published iOS Security Guide. Its attribution is in
  the notices file §5.6. Other "ported from" comments in `src/report-template` refer to ForenSight's own demos.
* GPL projects named in the gateway reviews (for example `tmo1/sms-ie`, GPL-3) are marked "read, never copy".
  Keep that rule (§8 step 4).

### 3.8 Android Collector

`android-collector/app/build.gradle.kts` declares no `implementation` dependencies; the comment states "the agent uses
only the Android framework". The Kotlin Gradle plugin still adds the Kotlin standard library, which is why the shipped
APK contains `kotlin/*.kotlin_builtins` and a 2 MB `classes.dex`. The Kotlin standard library is Apache-2.0
(JetBrains). Build tools (Android Gradle Plugin 8.5.2, Kotlin plugin 1.9.24, Gradle 8.7 wrapper) are Apache-2.0 and
do not ship. The APK is signed with the lab's own key. **Gap:** the APK carries no notice for the Kotlin library; add
the Apache-2.0 attribution to the notices file and the APK's about text (§7).

### 3.9 Windows driver (`native/winram/`)

* Source is first-party (`driver/forenram.c`, 366 lines; `loader/forenram.cpp`; `include/*.h`). The `#include`
  list is Microsoft headers (`ntddk.h`, `wdmsec.h`, `windows.h`, `bcrypt.h`, `sddl.h`) and the C++ standard library.
  No vendored third-party source was found.
* The build uses Visual Studio and the Windows Driver Kit (Kit 10.0.28000.0) by direct `cl` and `link` calls
  (`build.cmd`). The WDK is a build tool under Microsoft's licence terms; the resulting driver is first-party code that
  imports kernel functions. Whether WDK headers or import libraries impose redistribution conditions on the built
  binary is a Microsoft licence question: **confirm with counsel and record the Visual Studio licence held** (the same
  question as the loose VC++ runtime DLLs in §7).
* The driver and loader use ECDSA P-256 keys generated by `genkey.py`. Private key headers are not committed. This is
  a first-party security design, not a third-party component.
* Kernel-driver signing (test certificate today; EV certificate plus Microsoft attestation signing for release) is a
  distribution requirement, not a licence one. See `native/winram/TODO.md`.

### 3.10 Build scripts that fetch things

| Script | Fetches | From | Integrity |
|---|---|---|---|
| `tools/provision-sidecar.py` | MalwareBazaar export, IEEE OUI CSV, YARA-Forge release, tessdata_fast files | abuse.ch, IEEE, GitHub | SHA-256 in `sidecar/manifest.json` |
| `tools/bundle-tesseract-windows.py`, `tools/condaforge.py` | Windows tesseract closure | conda-forge | SHA-256 printed per file |
| `tools/build-tesseract-linux-docker.py`, `tools/tesseract-linux.Dockerfile` | libtiff 4.7.2, Leptonica 1.87.0, Tesseract 5.5.3 sources; Ubuntu 24.04 packages | osgeo.org, GitHub, Ubuntu | Tarball SHA-256 pinned and re-checked |
| `tools/pdf-render/build-sidecar.sh` | PDFium binaries | `bblanchon/pdfium-binaries` | Archive SHA-256 pinned |
| `.github/workflows/release.yml` | `actions/checkout@v4`, `actions/setup-dotnet@v4`, `actions/upload-artifact@v4`, `actions/download-artifact@v4`, `softprops/action-gh-release@v2`; `dmgbuild==1.6.7` (Python, pip) | GitHub, PyPI | Build-time only; none ships |

---

## 4. Copyleft analysis

This section is engineering's reading. It is conservative and not legal advice.

### 4.1 The rule being applied

* **GPL and LGPL obligations are triggered by distributing the covered work** and, for GPL, by distributing a
  *combined work* (one program) that incorporates it. Distribution of a separate program next to ForenSight, which
  ForenSight starts as a child process and talks to through arguments, stdout and files, is treated in the FSF's own
  GPL FAQ as separate programs ("mere aggregation") unless the two exchange complex internal data structures in a way
  that makes them effectively one program. ForenSight passes one file path and reads text back.
* **LGPL** additionally allows a proprietary program to link to an LGPL library if the user can replace the library
  and the licence text and source (or a written offer) are provided.
* **MPL** is file-level: only modified or covered files must stay under MPL. Unmodified use obliges the licence text
  and source availability for those files.
* **Build-time tools** do not propagate their licence to their output, except where the tool copies its own code into
  the output (for example some runtime libraries). The relevant tools here do not.

### 4.2 Evidence: ForenSight does not link any copyleft sidecar program

1. **Every sidecar program is started through one routine.** `src/ForenSight.Modules/common/ProcessRunner.cs:49`
   builds a `ProcessStartInfo` with `UseShellExecute = false` (line 64) and adds every argument through
   `ArgumentList.Add` (lines 70 to 71): no shell, no string concatenation. Callers:
   * OCR: `common/OcrSidecarRunner.cs:339` and `:439`
   * YARA: `analyzers/YaraRunner.cs:59`, `:123`, `:231`
   * RAM acquisition: `common/MemoryAcquirerRunner.cs:482`, `:602`, `:698`
   * Android: `mobile/android/AdbClient.cs:69`, `:92`
   * iPhone: `mobile/ios/IdeviceClient.cs:74` (resolves the tool through `mobile/MobileTools.cs:34`)
   * PDF page render: `common/PdfPageRender.cs`
2. **No native-library import names any sidecar library.** A search of `src/` for `DllImport` and `LibraryImport`
   returned only OS libraries (`libc`, `libSystem`, `kernel32.dll`, `wintrust.dll`, `libproc`, objc) and `e_sqlite3`
   (SQLite, public domain). There is no import of tesseract, leptonica, libtiff, libarchive, libcurl, libiconv, libpdfium,
   yara, libimobiledevice, libplist, libusbmuxd or adb. The grep for those names returned nothing.
3. **The one place pdfium is linked is the helper, not ForenSight.** `tools/pdf-render/Program.cs:95` declares
   `LibraryImport` for pdfium. That is the first-party `pdf-render` helper, a separate executable, started by
   `PdfPageRender.cs`. PDFium itself is BSD-3-Clause, so no copyleft is involved in either case.
4. **No sidecar program is a NuGet reference or a `ProjectReference`.** The only reference list is in the `.csproj`
   files reviewed in §3.1.
5. **Process isolation is a stated architecture rule**, recorded in `docs/decisions/ios-phone-triage.md` §8
   ("Never link them into ForenSight (P/Invoke or static link)") and in `THIRD-PARTY-NOTICES.md` §1.

Conclusion: the GPL/LGPL programs on the sidecar are **separate works**. Their licences apply to them, not to
ForenSight's source. **Confirm with counsel** that the argument-array, stdout-only exchange is accepted as separation
for the licences in §4.4 and §4.5.

### 4.3 MPL components inside the executable

| Component | Licence | Use | Modified? | Why ForenSight's source is not drawn in |
|---|---|---|---|---|
| `OpenMcdf` 2.3.0 | MPL-2.0 | Compound-file (OLE) parsing for Office and MSG | No | MPL covers only OpenMcdf's own files. ForenSight's files that call it stay proprietary |
| `UTF.Unknown` 2.5.1 | MPL-1.1 (transitive, via the mail and document parsers) | Character-set detection | No | Same file-level scope |

Obligations that remain: ship the MPL-2.0 and MPL-1.1 texts; make the source of those two libraries available to a
recipient (a link to the exact upstream release is sufficient practice); if either is ever modified, publish the
modified files under MPL. Neither is modified today. MPL-1.1 and MPL-2.0 are different licences; both texts are needed.

### 4.4 Weak copyleft shipped as separate library files

| Component | Where | Licence | How loaded | Verdict |
|---|---|---|---|---|
| **GNU libiconv / libcharset** | Windows: `sidecar/ocr/windows-x64/iconv.dll`, `charset.dll` (the DLL exports `_libiconv_version`). macOS x64: `sidecar/ocr/macos-x64/lib/libiconv.2.dylib` | LGPL-2.1-or-later | Dynamically loaded by `archive.dll`, `libxml2` (Windows) and `libarchive` / `libxml2` (macOS) **inside the separate `tesseract` process**. Not loaded by ForenSight. Replaceable files in the same folder | **Does not trigger ForenSight source disclosure.** It does oblige the LGPL text, copyright notice and a source offer for the library to accompany it, and the file must stay replaceable. The text and offer are **not yet shipped**: **gap**. Confirm with counsel |
| libimobiledevice, libplist, libusbmuxd, libimobiledevice-glue | Planned `sidecar/mobile/libimobiledevice/<rid>/` | LGPL-2.1 | Tools are separate executables spawned by `IdeviceClient`; libraries are loaded by those tools | Same verdict. Not on the sidecar yet. Ship the text and source offer with the first provisioning |
| `libstdc++`, `libgcc_s` | Linux OCR closure | GPL-3.0 with GCC Runtime Library Exception | Loaded by the separate `tesseract` | The exception permits distribution with non-GPL programs. Ship the text, which the notices file already lists |

LGPL relinking and replaceability: because the library is a standalone `.dll` or `.dylib` placed beside the
executable, a recipient can replace it. Do not ever move these into a single-file bundle or statically link them.

### 4.5 Strong copyleft found, and how it is handled

| Component | Where | Licence | Verdict |
|---|---|---|---|
| **`liblzo2.2.dylib`** | `sidecar/ocr/macos-x64/lib/` (36-file closure). `libarchive.13.dylib` loads it (`otool -L`), and `tesseract` loads `libarchive` | **GPL-2.0-or-later** (LZO is dual GPL / commercial; a Homebrew-provisioned copy is the GPL build). Provenance unrecorded | **ForenSight's source is not affected**: the library is loaded by the separate `tesseract` process, not by ForenSight. But the sidecar bundle would be distributing a GPL library, which requires the GPL text and source (or a three-year written offer). The Apache-2.0 tesseract in the same process becomes part of a combined work that must satisfy the GPL when it is redistributed; Apache-2.0 is compatible with GPL-3.0 and LZO is "or later", but **confirm with counsel**. **Recommended fix: rebuild the macOS x64 closure without `libarchive` and `libcurl` (as was done for Linux on 2026-09-24, `-DDISABLE_ARCHIVE=ON -DDISABLE_CURL=ON`), then delete `liblzo2`.** Until then this is an open blocker for macOS x64 |
| `ideviceinstaller` 1.2.0 | Planned `sidecar/mobile/libimobiledevice/<rid>/` | **GPL-2.0** (the notices file previously called this LGPL; corrected in `3224631f`) | Separate executable, unmodified, spawned only. Does not draw ForenSight in. If it ships, ship the GPL-2.0 text and a source offer. If that burden is unwanted, the gateway's fallback is `go-ios` or removing app-install listing |
| JBIG-KIT `libjbig.so.0` | Was in the Linux OCR closure | GPL | **Removed 2026-09-24** by `--disable-jbig`; both Linux closures re-checked (17 files each). Kept here as history. Ceiling: JBIG-compressed TIFF is not decoded on Linux |
| `UTF.Unknown`, `OpenMcdf` | executable | MPL (weak, file-level) | §4.3 |

No AGPL component was found anywhere. No GPL or LGPL **NuGet** package was found in the 73 shipping packages.

### 4.6 Build-time copyleft

| Tool | Licence | Why it does not propagate |
|---|---|---|
| `lightningcss` (+11 platform packages) | MPL-2.0 | Transforms CSS on the build machine. Its code is not in `template.html`. MPL covers its own files, not its output. Unmodified |
| `dmgbuild` 1.6.7 (release workflow) | MIT | Writes a `.dmg`; nothing from it is embedded |
| MSVC, WDK, Windows SDK | Microsoft terms | Compilers and headers. See §3.9 |
| Gradle, Android Gradle Plugin, Kotlin compiler | Apache-2.0 | Build only (the Kotlin standard library is the exception and is permissive) |
| Docker `ubuntu:24.04` base image | Mixed, distro packages | Only specific leaf libraries are copied out and listed in the notices file |

### 4.7 Network and "SaaS" triggers

ForenSight is not a hosted service and a scan opens no socket (apart from the two disclosed exceptions in
`CLAUDE.md`), so AGPL-style network-use clauses would not be reached even if an AGPL component existed. None does.

### 4.8 Items that need a lawyer

1. Whether process-level separation (argument array, stdout and file exchange) is accepted as "aggregation" for the
   libiconv, `liblzo2` and libimobiledevice licences.
2. The GPL position of the macOS x64 tesseract process while `liblzo2` remains (or confirmation that rebuilding without it is
   enough).
3. Detection Rule License 1.1 (YARA-Forge rules) against the pricing and packaging, and CC BY-SA 4.0 share-alike if a curated rule pack is ever shipped.
4. Redistribution of Microsoft VC++ runtime DLLs, Visual Studio and WDK terms, and Android SDK Platform-Tools terms.
5. abuse.ch and IEEE terms for redistributing derived data.

---

## 5. Obligations summary by licence type

| Licence | Typical components | What ForenSight must do | Status |
|---|---|---|---|
| MIT / ISC / BSD-2 / BSD-3 | Most NuGet and npm packages, Leptonica, yara-x, PDFium, AVML | Reproduce the copyright notice and licence text with the distribution. BSD-3: do not use the authors' names to endorse the product | **Not met** in the bundle (notices file lists names; no `licenses/` folder) |
| Apache-2.0 | NPOI, PdfPig, ImageSharp 2.1.11, Serilog, SQLitePCLRaw, Tesseract, tessdata, OpenSSL 3, LERC, Kotlin stdlib | Ship the licence text, keep notices, reproduce any upstream `NOTICE` file, state changes if modified (none are) | **Not met** (text not shipped) |
| MPL-2.0 / MPL-1.1 | OpenMcdf, UTF.Unknown | Licence text, source availability for those files | Not met |
| LGPL-2.1 | libiconv (Windows, macOS x64), libimobiledevice family | Licence text, source offer, library kept replaceable | Not met (offer not written) |
| GPL-2.0 | `liblzo2` (macOS x64), `ideviceinstaller` | Licence text, source or written offer for that program | Not met / not yet shipped |
| GPL-3.0 with GCC exception | `libstdc++`, `libgcc_s` | Licence text and the exception text | Listed, text not shipped |
| SIL OFL-1.1 | Inter | Licence and copyright travel with the fonts; do not sell fonts alone; reserved font names rules | Met in the repository (file beside fonts). Confirm it reaches the bundle |
| CC BY 4.0 / CC BY 2.0 / CC BY-SA 4.0 | Indicator sets, YARA-Forge rules | Attribution, link to licence, state modifications; share-alike for derived rule sets | Attribution text needed in the bundle |
| Microsoft redistributable | MSVC runtime DLLs | Redistribute only under the Visual Studio terms the company holds | Unverified entitlement |
| Public domain / US Government | SQLite, NSRL | None legally; NIST asks for attribution and no endorsement claim | Record RDS version |

**No-endorsement:** the notices file and the release notes must not use the names of upstream authors or
projects to imply they endorse ForenSight (BSD-3, PDFium, d3-ease).

---

## 6. Gaps found and their status (updated 2026-11-24)

| # | Gap | Severity | Action |
|---|---|---|---|
| 1 | `.github/workflows/release.yml` ("Stage package", lines 243 to 247) copies only the three READMEs. **`THIRD-PARTY-NOTICES.md` and a `licenses/` folder are not staged**, although `docs/manual/17-release-packaging.md` §8 lists the notices file in the package layout | High | **Fixed** (`3e69cc9d`): release.yml stages `THIRD-PARTY-NOTICES.md` and `third-party-licenses/` into every bundle (and into `ForenSight.app/Contents/Resources/` on macOS); `tools/verify-bundle.sh` fails without them. Checked locally by dry run; first real run is the next release tag |
| 2 | There is no `licenses/` directory and no LICENSE or EULA file at the repository root | High | **Licence folder fixed** (`89f241b1`): `third-party-licenses/` holds 171 files with an index. **Still open:** no product EULA or LICENSE file. That is a legal document for counsel to write |
| 3 | `liblzo2.2.dylib` (GPL-2.0-or-later) ships in the macOS x64 OCR closure | High (macOS x64 only) | **Built, not yet swapped in** (`939ffaa5`): the bundler now builds x64 from 13 pinned Homebrew Intel bottles, giving 15 dylibs with no lzo, curl, krb5, openssl, icu or iconv (checked with `otool -L`). The swap is pending a Rosetta run and an OCR test |
| 4 | Windows OCR closure includes GNU libiconv (`iconv.dll`, `charset.dll`, LGPL-2.1+), previously undocumented | Medium | **Notices and LGPL text shipped** in `third-party-licenses/`; the closure is unchanged. Written source offer still needs counsel's wording |
| 5 | The notices file was missing the force-graph and d3 npm tree (about 30 packages, MIT, ISC and BSD-3) | Medium | **Fixed in `3224631f`** |
| 6 | `ideviceinstaller` was listed as LGPL-2.1; it is GPL-2.0 | Low (not yet shipped) | **Fixed in `3224631f`** |
| 7 | Notices file stale: header says product 0.9.0 (now 0.9.12), `System.Reflection.Metadata` was listed as shipping (test project only, removed), the three "native asset" package names were not listed individually, and SQLite native packages were grouped | Low | **Fixed**: header now 0.9.12 |
| 8 | `yara-x` (1.19.0) and AVML (v0.20.0) are Rust programs whose statically linked crates are not enumerated; their `LICENSE` texts are not shipped | Medium | **Fixed** (`5faeb680`): yara-x 1.19.0 (319 crates) and AVML 0.20.0 (160 crates) enumerated from upstream lockfiles, all permissive; texts in `third-party-licenses/rust/` |
| 9 | `RtfPipe` has no licence metadata; `K4os.Compression.LZ4` and `bezier-js` have no licence file in the shipped package | Medium | **Fixed**: RtfPipe MIT (upstream LICENSE, 2018), K4os.Compression.LZ4 MIT (1.3.8 tag), bezier-js MIT (package.json; LICENSE.md added upstream after the tag) |
| 10 | .NET runtime `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` not carried | Medium | **Fixed**: .NET 8.0.29 `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` in `third-party-licenses/dotnet/` |
| 11 | Visual C++ runtime DLLs (Windows OCR) and WDK/Visual Studio use: entitlement not recorded | Medium | **Terms read, decision open**: Microsoft allows redistribution of the VC++ DLLs only to licensed Visual Studio users. Record the licence held, or ship `vc_redist.x64.exe` instead |
| 12 | Kotlin stdlib inside the Collector APK has no notice | Low | **Fixed**: Kotlin 1.9.24 Apache-2.0 licence and NOTICE recorded and shipped |
| 13 | AVML MIT notice not shipped, although the binaries are embedded in the executable and on the sidecar | Low to Medium | **Fixed**: AVML MIT text shipped |
| 14 | Tesseract, Leptonica, tessdata, PDFium FreeType credit, YARA-Forge licence texts not shipped | Medium | **Fixed** for Tesseract, Leptonica and OCR library texts. YARA-Forge DRL-1.1 and the CC data-set texts are still not shipped |
| 15 | Versions unverified: tesseract on `osx-x64` and `win-x64`, yara-x on four of five builds, NSRL RDS release | Low (licensing), Medium (evidentiary) | **Narrowed**: macOS x64 tesseract is 5.5.3 (from the pinned bottle, not run yet); yara-x 1.19.0 was run on macOS arm64 only, and the other builds embed the same crate set. Windows tesseract and the NSRL release are still unrecorded |
| 16 | `ForenSight.Modules.csproj` comment says the Windows acquirer is Magnet DumpIt provisioned by the operator; `sidecar/acquirers/` and the notices file say it is first-party `forenram` | Low (documentation drift) | **Fixed**: the csproj comment now names forenram |
| 17 | BIP-39 wordlist and IANA TLD list terms not recorded | Low | Confirm at the source and record |

Still open before the first customer bundle: gap 2 (product EULA), gap 3 (Rosetta verify and swap of the x64 OCR closure) and gap 11 (VC++ redistribution decision). Android Platform-Tools (adb): its SDK terms restrict redistribution, though clause 3.5 leaves open-source components to their own licences. Counsel to confirm before adb ships, and its `NOTICE.txt` must ship with it.

---

## 7. Open items needing a decision

| Item | Needs |
|---|---|
| macOS x64 OCR closure and `liblzo2` | Engineering rebuild, then counsel confirm |
| LGPL and GPL source offer (libiconv, later libimobiledevice and `ideviceinstaller`) | Counsel to approve the wording of `WRITTEN-SOURCE-OFFER.txt`; engineering to host the matching source or pin exact upstream tarballs with SHA-256 |
| Detection Rule License 1.1 | Counsel |
| Microsoft redistributable and Android SDK terms | Company records of Visual Studio licence; read the SDK terms for Platform-Tools |
| Inter and OFL bundling | Confirm `Inter-LICENSE.txt` is inside the shipped packages |

---

## 8. Release compliance procedure

Run at **every** release, in this order. Record the date, commit and who ran it at the foot of this file or in the
release notes.

1. **Regenerate the inventory.**
   * `dotnet restore ForenSight.sln` then `dotnet list ForenSight.sln package --include-transitive`. Diff the resolved
     list against `THIRD-PARTY-NOTICES.md` §4.
   * Read each new or changed package's `.nuspec` (`~/.nuget/packages/<id>/<version>/`) for the licence expression.
   * `src/report-template/package-lock.json`: list `prod` entries and their `license` field. Confirm what is in the
     built `template.html` rather than trusting `dependencies`.
   * List `sidecar/` and read each program's `--version`. Check `sidecar/manifest.json`.
   * Check `android-collector/app/build.gradle.kts` for new dependencies.
2. **Apply the deny list for strong copyleft linking.** Fail the release if any of these appears in the NuGet graph or
   the npm `prod` set: GPL-*, AGPL-*, LGPL-* (any version), SSPL, "no licence declared", or a licence changed since the
   last release (the ImageSharp 3.x rule). MPL, EPL and CDDL packages are allowed only if listed in §4.3 and unmodified.
3. **Re-verify process isolation.** Run `grep -rnE "DllImport|LibraryImport" src` and confirm no import names a
   sidecar library. Confirm every sidecar spawn goes through `ProcessRunner`. A new native dependency linked in-process
   needs a Gateway Review and a licence review first.
4. **Check no copyleft source was copied.** For any new parser or algorithm, record its origin. GPL, AGPL and
   "custom" (for example MVT's own licence) projects are read for facts only, never copied.
5. **Sidecar licence pass.**
   * For each OCR closure (macOS arm64, macOS x64, Linux x64, Linux arm64, Windows x64): list files, identify any
     GPL, LGPL or AGPL library, and either remove it by rebuild or add its text and source offer.
   * Confirm `liblzo2`, `libjbig`, `libacl`, `libgnutls`, `libnettle`, `libgmp`, `libssh` are absent unless accepted.
   * Re-run `tools/pdf-render/build-sidecar.sh` and confirm `licenses/` is present beside each PDFium library.
   * Record yara-x and AVML crate licence lists.
6. **Check build-time tools.** Confirm no `lightningcss`, `postcss` or other build-tool code appears in
   `template.html` (search the built file for the package names).
7. **Update `THIRD-PARTY-NOTICES.md`.** New versions, new components, corrected licences, the "Product version" header
   and the open-items table (§9). Bump the document revision and date.
8. **Build the `licenses/` folder** at the bundle root: MIT, Apache-2.0, BSD-2, BSD-3, MPL-1.1, MPL-2.0, LGPL-2.1,
   GPL-2.0 (if shipped), GPL-3.0 and the GCC exception, OFL-1.1, CC BY 4.0, CC BY-SA 4.0, DRL-1.1, ICU/Unicode, zlib,
   libpng, the .NET `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT`, the SkiaSharp and HarfBuzzSharp
   `THIRD-PARTY-NOTICES.txt`, PDFium's `licenses/` and the FreeType credit line. List per-component copyright
   lines as `THIRD-PARTY-NOTICES.md` §10 specifies.
9. **Ship it.** Make the staging step in `.github/workflows/release.yml` copy `THIRD-PARTY-NOTICES.md`, `licenses/`
   and `WRITTEN-SOURCE-OFFER.txt` into every package, and add a step that fails the build when any is missing. The
   customer bundle layout in `docs/manual/17-release-packaging.md` §8 already shows the notices file at the root.
10. **LGPL and GPL source offer.** For each LGPL or GPL binary actually shipped, keep the exact source tarball (or
    its pinned URL and SHA-256) for at least three years after the last distribution, and ship `WRITTEN-SOURCE-OFFER.txt`
    naming the component, version and a contact address. Keep the library replaceable (a separate file, never in a
    single-file bundle).
11. **MPL.** Confirm `OpenMcdf` and `UTF.Unknown` are unmodified; keep their texts and upstream source links in the notices.
12. **Fonts and icons.** Confirm `Inter-LICENSE.txt` is inside the report build and the GUI assets, the OFL text is in
    `licenses/`, and no reserved-name font is renamed or sold separately. Check any new icon set's licence.
13. **Android Collector.** Check Gradle dependencies, add Kotlin stdlib attribution, rebuild, update the pinned
    APK SHA-256 in `CollectorSession.PinnedApkSha256`, and keep the lab signing key out of CI.
14. **Windows driver.** Record the Visual Studio and WDK versions used, confirm the driver source has no third-party
    code, and complete signing (EV certificate and attestation signing for release). Test certificates must not ship.
15. **Signing and the trust chain.** Sign the executable, notarise the macOS bundle, Authenticode-sign Windows binaries.
    Sidecar binaries are pinned by SHA-256 in the signed acquirer manifest, so any replaced binary (for example a
    rebuilt OCR library) needs the manifest re-signed. Signing does not change licence obligations.
16. **Release notes.** Record versions of every data set (NSRL release, YARA-Forge version, MalwareBazaar date,
    OUI date, indicator commits) and the licence document revision.
17. **Sign-off.** Engineering lead records the date, commit and result of steps 1 to 16 below. Anything marked
    "confirm with counsel" in §4 and §7 and still open blocks release or is explicitly accepted in writing.

### Sign-off log

| Date | Commit | Run by | Result |
|---|---|---|---|
| 2026-11-24 | `a45810d7` | Engineering (initial record) | Gaps in §6 open |

---

## 9. Who to ask

* **Engineering lead:** keeps this file and `THIRD-PARTY-NOTICES.md` current and runs §8.
* **Company counsel / licensing adviser:** every item marked "confirm with counsel" (§4.8, §7). Engineering must not
  treat this file as a legal opinion.
* **Upstream licence questions** (for example dual-licensed components): the upstream maintainer, in writing, kept with the
  release records.
* **Commercial licences:** if a component cannot be removed and its terms do not fit (the LZO commercial licence, a
  Six Labors licence), the decision belongs to the owner, not to the build.

This record states what was found in the repository on the record date and what each licence asks of ForenSight. It
makes no claim that the product is free of licensing risk; the unverified items above are listed because they are
unverified.
