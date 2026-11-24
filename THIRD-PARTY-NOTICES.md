# ForenSight — Third-Party Software and Data Notices

**Product:** ForenSight Forensic Triage
**Product version this document describes:** 0.9.12 (`Directory.Build.props`, `<Version>`)
**Document revision:** 1 — compiled 2026-09-23, amended 2026-09-24 (§2.2 corrected and closed)
**Status of this revision: PRE-RELEASE DRAFT. It is not yet fit to ship.** §2 lists conditions that
are unresolved and §9 lists facts that are unverified. Each must be closed, and this document
re-issued as revision 2, before any bundle carrying it is given to a customer.

---

## 0. Why this document exists, and how to read it

ForenSight is used to produce evidence. Its outputs are tendered in court, and the tool itself is
therefore subject to challenge — including challenge on the provenance and licensing of the code that
produced the evidence. `Planning.md` §17 requires that every bundled component's licence be verified
**individually** before it is shipped, precisely because a confident but wrong assertion here is worse
than an admitted gap.

This document is written to that standard. Accordingly:

* Every entry states **where the statement was verified from**. A licence identified from a file that
  ships inside the package is marked **VERIFIED**. A licence that is well known but was not read from
  a primary artefact available to the compiler of this document is marked **UNVERIFIED** and is listed
  again in §9 with the exact step needed to close it.
* An **UNVERIFIED** entry is not an assertion that the licence is wrong. It is an assertion that
  nobody has yet read the licence text for the exact version being shipped.
* Versions recorded are the versions **actually resolved by the build**, read from
  `dotnet list package --include-transitive`, from `package-lock.json`, or from the shipped binary
  itself — not the latest published version of the component.

**Definition of "ships".** A component ships if its bytes reach the customer, whether inside the
self-contained executable, inside the single-file HTML report, or on the USB sidecar. Build-time-only
and test-only components do not ship and are listed separately in §10 for completeness.

---

## 1. Bundle composition

A ForenSight bundle is three distinct things, and the licence position differs across them:

| Layer | Contents | Linkage to ForenSight's own proprietary code |
|---|---|---|
| **A. The executable** | A .NET 8 self-contained, single-file publish of `ForenSight.Cli` (and, where shipped, `ForenSight.Gui`), containing the .NET runtime and every managed NuGet dependency | Statically combined — these are one program |
| **B. The report** | `report.html`, one self-contained HTML file with JavaScript, CSS, fonts and images inlined | Statically combined into one file |
| **C. The USB sidecar** | Standalone native executables and their shared libraries (`ocr/`, `yara/`, `acquirers/`), plus data sets (`hashsets/`, `oui/`, `yara-rules/`, `keywords*/`) | **Separate programs.** ForenSight invokes them as child processes with argument arrays and reads their output. No ForenSight code is linked against them. |

The distinction at layer C is load-bearing and is relied on in §2.1. It is a deliberate architectural
property, not a post-hoc characterisation: the gateway reviews for YARA (#4), RAM acquisition (#7) and
OCR/content extraction (#9) each independently chose process isolation over in-process native linking,
and `src/ForenSight.Modules/common/OcrSidecarRunner.cs` implements it.

---

## 2. Conditions, restrictions and open compliance questions — READ FIRST

Everything in this section is a condition that attaches to something ForenSight ships. None of it is
hypothetical. Items marked **BLOCKER** must be resolved before a customer bundle is released.

### 2.1 RESOLVED — the GPL and LGPL libraries are gone from the Linux OCR sidecar

**Status: closed 2026-09-24**, by taking option (a) below and carrying it further than option (a) was
originally scoped. `sidecar/ocr/linux-x64/lib/` now holds **17 files, down from 53**, and
`sidecar/ocr/linux-arm64/lib/` **17 files, down from 52**. **No GPL and no LGPL library remains in
either.** Both closures are rebuilt from pinned upstream source by
`tools/build-tesseract-linux-docker.py` + `tools/tesseract-linux.Dockerfile`; the exact versions and
tarball SHA-256s are recorded in §5.1.

**What the problem was.** The two closures were a copy of an Ubuntu 24.04 `tesseract-ocr` dependency
closure. One member was under the **full GPL**:

> `libjbig.so.0` — **JBIG-KIT 2.1, © 1995–2014 Markus Kuhn, "Licence: GPL"**.
> **VERIFIED** — re-read 2026-09-24 with `strings` from the superseded binary
> `sidecar/.backup-ocr-linux-copyleft-2026-09-24/linux-x64/lib/libjbig.so.0`, which contains the
> literal strings `JBIG-KIT 2.1 -- (c) 1995-2014 Markus Kuhn -- Licence: GPL` and
> `JBIG-KIT 2.1 (T.85 version) -- (c) 1995-2014 Markus Kuhn -- Licence: GPL`.

Distributing a GPL-2.0 binary requires the complete corresponding source or a three-year written offer
(GPL-2.0 §3(a)/§3(b)), and the licence text (§1). None of the three shipped. That was the blocker.

#### The dependency graph this section previously stated was WRONG — do not repeat it

The superseded text claimed that disabling JBIG "also shrinks §5.2 substantially, because several LGPL
entries … arrive only through `libcurl`, which `libarchive` links". **Both halves of that are false.**
Acting on it would have closed the GPL half of the blocker and left every LGPL library standing, while
appearing to have fixed both.

**VERIFIED** — read 2026-09-24 with `readelf -d` from the superseded binaries now under
`sidecar/.backup-ocr-linux-copyleft-2026-09-24/`:

| Binary (superseded) | `DT_NEEDED`, relevant part |
|---|---|
| `libtesseract.so.5` (x64) | `libarchive.so.13`, `libcurl.so.4`, `liblept.so.5`, `libstdc++.so.6`, `libgomp.so.1` |
| `libtesseract.so.5` (arm64) | `libarchive.so.13`, `libcurl.so.4`, `libleptonica.so.6`, `libstdc++.so.6`, `libgomp.so.1` |
| `libtiff.so.6` (both) | `libwebp.so.7`, `libzstd.so.1`, `liblzma.so.5`, `libLerc.so.4`, **`libjbig.so.0`**, `libjpeg.so.8`, `libdeflate.so.0`, `libz.so.1` |
| `libarchive.so.13` (both) | `libnettle.so.8`, `libacl.so.1`, `liblzma.so.5`, `libzstd.so.1`, `liblz4.so.1`, `libbz2.so.1.0`, `libz.so.1`, `libxml2` — **and no `libcurl`** |

The real graph is **three independent branches off `libtesseract`**, not one chain:

* **`libtesseract` → `libtiff` → `libjbig`** — the GPL blocker, and the only thing `--disable-jbig`
  touches.
* **`libtesseract` → `libcurl`, DIRECTLY** — this is where the bulk of the copyleft lived: GnuTLS,
  Nettle, Hogweed, GMP, libtasn1, libidn2, libunistring, libssh, librtmp and keyutils, plus p11-kit,
  OpenLDAP, Kerberos, SASL, nghttp2, PSL, Brotli and OpenSSL.
* **`libtesseract` → `libarchive`, DIRECTLY** — carries Nettle again and `libacl` (LGPL-2.1) on its
  own account, plus libxml2, lz4 and bzip2.

`libcurl` is **not** reached through `libarchive`; `libarchive` does not link it at all. So
`--disable-jbig` on its own would have removed exactly one file.

#### What was actually done

Three build switches. Each was verified by re-reading the built ELF, never by trusting the build log:

1. **libtiff `--disable-jbig`** — removes `libjbig.so.0`. Every other codec is kept, and each is
   requested explicitly at configure time so that a missing one is a hard configure failure rather than
   a silently dropped codec. The rebuilt `libtiff.so.6` still links `libwebp`, `libzstd`, `liblzma`,
   `libLerc`, `libjpeg`, `libdeflate` and `libz`. **The only capability lost is JBIG-encoded TIFF**, a
   fax-era bilevel codec. `.tif`/`.tiff` remain accepted OCR inputs
   (`src/ForenSight.Modules/common/ContentExtraction.cs`), and TIFFs in `none`, `lzw`, `zip`, `jpeg`,
   `lzma` and `zstd` compression were each OCR'd correctly on both RIDs after the change. This is a
   **disclosed ceiling**, not a silent loss.
2. **tesseract `-DDISABLE_CURL=ON`** — the option name is `DISABLE_CURL`, **VERIFIED** at
   `CMakeLists.txt:105` of the tesseract 5.5.3 source tree. Removes the whole curl branch.
3. **tesseract `-DDISABLE_ARCHIVE=ON`** — the option name is `DISABLE_ARCHIVE`, **VERIFIED** at
   `CMakeLists.txt:104` of the same tree. Removes the archive branch.

ForenSight hands tesseract one local image file path and reads its stdout (`OcrSidecarRunner`), so 2
and 3 remove capability the product never invoked. Neither is a disclosed ceiling, because neither was
ever a feature: fetching an image over HTTP is forbidden outright by the offline-first rule, and the
sidecar is never handed an archive.

#### What now ships, and how it was checked

Both closures are **17 files**, identical in membership across the two architectures:

`libLerc.so.4`, `libdeflate.so.0`, `libgcc_s.so.1`, `libgif.so.7`, `libjpeg.so.8`,
`libleptonica.so.6`, `liblzma.so.5`, `libopenjp2.so.7`, `libpng16.so.16`, `libsharpyuv.so.0`,
`libstdc++.so.6`, `libtesseract.so.5.5`, `libtiff.so.6`, `libwebp.so.7`, `libwebpmux.so.3`,
`libz.so.1`, `libzstd.so.1`.

**VERIFIED** on 2026-09-24 for both RIDs, each inside a pristine `ubuntu:24.04` container of the
matching platform with no build dependencies installed:

* the binary runs from a **relocated copy under an empty environment**, which is the only check that
  proves `$ORIGIN/lib` alone resolves the closure and that nothing leaked in from the build host;
* `--list-langs` sees the sidecar's `eng` and `hin`;
* PNG, JPEG and TIFF images carrying known text were OCR'd through **the exact argument array
  `OcrSidecarRunner` builds** — `<abs image path> stdout -l eng+hin --tessdata-dir <tessdata> -c
  tessedit_create_tsv=1` — each returning the 12-column TSV that `OcrSidecarRunner`'s tripwire
  requires, and the correct transcription. TIFF was tested deliberately: a broken TIFF codec returns
  an empty transcription, which this codebase treats as a legitimate forensic outcome and would
  therefore have hidden;
* a sweep for `libjbig`, `libcurl`, `libgnutls`, `libnettle`, `libhogweed`, `libgmp`, `libidn2`,
  `libunistring`, `libssh`, `librtmp`, `libkeyutils`, `libtasn1`, `libacl`, `liblzo2` and `libiconv`
  reports every one **absent** from both `lib/` directories.

All three checks also run as gates inside the Docker build itself, so a future rebuild that loses any
of them fails rather than shipping.

**What this does NOT close.** `libstdc++.so.6` and `libgcc_s.so.1` remain, under **GPL-3.0 WITH GCC
Runtime Library Exception**, which expressly permits proprietary distribution; they were never part of
the blocker. `liblzo2.2.dylib` on **macOS x64** (§9 item 2) is a separate, still-open instance of the
same problem and is untouched by this work. The superseded trees are retained at
`sidecar/.backup-ocr-linux-copyleft-2026-09-24/`, deliberately outside `sidecar/ocr/` so that no
provisioning step walks them onto a stick.

### 2.2 RESOLVED — the PDF parser was an unofficial republish; it is now the upstream package

**Status: closed 2026-09-24.** `src/ForenSight.Modules/ForenSight.Modules.csproj` now references
**`PdfPig` 0.1.16**, the package published by PdfPig's own maintainers. It previously referenced
**`UglyToad.PdfPig` 1.7.0-custom-5**, together with four sibling packages at the same version
(`.Core`, `.Fonts`, `.Tokenization`, `.Tokens`). What follows is kept because the defect is the kind
an opposing expert asks about, and the answer must be on the record.

**Revision 1 of this document stated that `1.7.0-custom-5` "does not exist on nuget.org" and that "a
clean clone on any other machine, including CI, cannot restore this package". Both statements were
wrong** — VERIFIED by `GET https://api.nuget.org/v3-flatcontainer/uglytoad.pdfpig/index.json`, which
returns exactly two published versions, `0.1.9-alpha001-patch1` and `1.7.0-custom-5`. The package is
public and restores on a clean clone with no `nuget.config`; the local copy under `~/nuget-offline`
is byte-identical to the published one, both MD5 `37f3cba47610f50e2b06e177054d2e92`. The
`.nupkg.metadata` "source" field revision 1 relied on
records where **that machine's cache** happened to be filled from; it is not evidence of where the
package is available. Reproducibility was never the defect.

**The actual defect was supply-chain provenance, and it was worse.** `UglyToad.PdfPig` and `PdfPig`
are two different packages by two different publishers:

| | `UglyToad.PdfPig` (removed) | `PdfPig` (now referenced) |
|---|---|---|
| nuget.org owner | `grinay` | `BobLd`, `EliotJones`, `PdfPig` — the upstream maintainers |
| Published versions | 2 | 335 |
| Last updated | 2023-06-05, never since | actively maintained; 0.1.16 is current stable |
| `<license>` | absent | `<license type="expression">Apache-2.0</license>` |
| `<projectUrl>` | absent | `https://github.com/UglyToad/PdfPig` |
| `<description>` | "Package Description" | a real description |
| `<repository commit>` | `6ebcf528e098…` — **not resolvable in the upstream repo** | `a7bb35662bbb…` — resolves, 2026-08-21 |

VERIFIED from the nuget.org search API (`https://azuresearch-usnc.nuget.org/query?q=packageid:…`) for
the ownership, version counts and descriptions; from each package's own `.nuspec` for the licence,
project URL and repository commit; and from the GitHub API for the commits — `a7bb3566` returns HTTP
200 against `UglyToad/PdfPig`, while `6ebcf528` returns HTTP 422, `"No commit found for SHA"`. The
only provenance the removed package carried therefore pointed at a commit that does not exist in the
project it claims to be.

**One field does NOT distinguish them, and must not be cited as though it did: nuget.org reports
`verified: false` for the official `PdfPig` as well.** That flag records prefix reservation, not
publisher authenticity. Ownership, project URL and repository commit are the fields that separate
the two.

So, until now, the parser reading evidentiary PDF exhibits was an unaffiliated third party's
republish of a 2023 snapshot: no licence text, no stated modifications, no upstream security fixes
for over three years, and no way to establish what source produced the binary.

**What was done.** The `UglyToad.PdfPig` reference was replaced with `PdfPig` 0.1.16. The four sibling
packages disappeared from the dependency graph entirely — the official package ships those assemblies
inside itself rather than as separate NuGet packages — so the managed tree is four packages smaller
and gains nothing. VERIFIED by `dotnet list package --include-transitive` before and after: the only
additions or removals are `+ PdfPig 0.1.16` and `− UglyToad.PdfPig{,.Core,.Fonts,.Tokenization,
.Tokens} 1.7.0-custom-5`. The package's `net8.0` dependency group is **empty**: no transitive
packages, no native assets, nothing that touches NativeAOT or the offline pillar, and
`SixLabors.ImageSharp` stays at 2.1.11 (it arrives via NPOI, not PdfPig — §2.3 is not re-opened).

**Licence: Apache-2.0 — VERIFIED**, read from the shipped package's own
`PdfPig.nuspec`, which carries `<license type="expression">Apache-2.0</license>` and
`<licenseUrl>https://licenses.nuget.org/Apache-2.0</licenseUrl>`. This is the same SPDX-expression
evidence relied on for NPOI and ImageSharp elsewhere in this document. The package is
repository-signed by nuget.org (`.signature.p7s`).

**One condition remains, and it is §2.10's, not this section's.** The package ships no `LICENSE` or
`NOTICE` file of its own, so Apache-2.0 §4(a)/(d) is satisfied only once the licence text is carried
into the bundle by the §10 mechanism, alongside NPOI, ImageSharp and the other Apache-2.0 components.

### 2.3 SixLabors.ImageSharp — the Planning.md warning is resolved for 2.1.11, but an upgrade re-opens it

`Planning.md` §17 flags ImageSharp as "has commercial-use conditions — verify". For the version
actually shipped this concern **does not apply**.

* **Shipped version: 2.1.11. Licence: Apache-2.0.** **VERIFIED** from the SPDX licence expression in
  the package's own metadata (`sixlabors.imagesharp.nuspec`: `<license type="expression">Apache-2.0`,
  `<licenseUrl>https://licenses.nuget.org/Apache-2.0`, `<copyright>Copyright © Six Labors`).
* Apache-2.0 imposes no commercial-use restriction and requires no payment at any company size.
* `SixLabors.Fonts 1.0.1`, pulled in transitively, is likewise Apache-2.0 (**VERIFIED**, same method).

**The trap to record.** Six Labors relicensed ImageSharp from Apache-2.0 to the **Six Labors Split
License** at version **3.0.0**. Under that licence, commercial use by an organisation above a stated
revenue threshold requires a **paid commercial licence**. ForenSight is a commercial product. A
routine dependency bump from 2.1.x to 3.x is therefore a **licensing event, not a maintenance
change**, and must not be performed without a commercial-licence decision. ImageSharp 2.1.x remains on
a security-fix branch; 2.1.11 is a patched release on it.

The same applies to `SixLabors.Fonts` 2.x.

### 2.4 MPL-licensed components ship inside the executable

Two managed dependencies are under Mozilla Public Licence terms. MPL is *file-level* copyleft: it does
not reach ForenSight's own source files, but it does require that the source of the covered files be
made available to recipients, and that the licence accompany the distribution.

| Component | Version | Licence | Verification |
|---|---|---|---|
| `OpenMcdf` | 2.3.0 | **MPL-2.0** | **VERIFIED** — `openmcdf.nuspec`, `<licenseUrl>https://opensource.org/licenses/MPL-2.0`, `<copyright>Copyright © 2010-2023, Federico Blaseotto` |
| `UTF.Unknown` | 2.5.1 | **MPL-1.1** | **VERIFIED** — `utf.unknown.nuspec`, `<licenseUrl>` points to `license/MPL-1.1.txt` in the upstream repository |

`UTF.Unknown` arrives transitively (via the mail/document parsers), which makes it easy to miss; it is
listed here deliberately.

**Required:** ship the MPL-2.0 and MPL-1.1 texts in the bundle, and be able to supply the source for
those two libraries on request. Note the versions: MPL-**1.1** and MPL-**2.0** are different licences
and both texts are needed.

### 2.5 Microsoft Visual C++ runtime DLLs ship on Windows — these are not open-source

**Terms read 2026-11-24** (Microsoft Learn, "Redistribute Visual C++ Files", updated 2026-04): "Distribution of the Visual C++ Runtime Redistributable package, merge modules, and individual binaries is limited to licensed Visual Studio users and is subject to Microsoft Software License Terms." The three DLLs are Distributable Code on the Visual Studio 2022 REDIST list. Copying them beside the executable (app-local deployment) is permitted for a licensed Visual Studio user, though Microsoft does not recommend it because it blocks servicing. ForenSight may therefore redistribute them only if the company holds a Visual Studio licence, and must follow that licence's Distributable Code terms. The preferred route is to ship Microsoft's `vc_redist.x64.exe`.

`sidecar/ocr/windows-x64/` contains `msvcp140.dll`, `vcruntime140.dll` and `vcruntime140_1.dll`.
These are Microsoft **Distributable Code**, governed by the Visual Studio licence terms, not by an
open-source licence. Redistribution is permitted, but only under those terms and only by a party
holding the corresponding Visual Studio licence.

**Required:** confirm the company holds a Visual Studio licence whose terms permit this
redistribution, and record which one. Alternatively, ship the Microsoft Visual C++ Redistributable
installer rather than the loose DLLs, which is the route Microsoft's terms most clearly contemplate.
**UNVERIFIED** — nobody has checked which Visual Studio licence, if any, this company holds.

### 2.6 The YARA-Forge rule corpus is a mixed-licence aggregation, and part of it is share-alike

`sidecar/yara-rules/yara-forge-core.yar` and `sidecar/yara-rules/rules.yar` are byte-identical copies
of the YARA-Forge "core" package (**VERIFIED** — `cmp` reports the files identical; both carry the
same generated header). Package identification, read from that header: **YARA-Forge version 0.9.1,
core package, creation date 2026-08-02, 5,074 rules, aggregated from 35 source repositories**,
YARA-QA commit `df60c14fb264b3cc6ea8d4df49b47d628af2a980`.

It is not one licence. Rule-level `license` metadata counted across the shipped file
(**VERIFIED** by direct extraction from the file):

| Licence declared in the rule | Rules |
|---|---|
| **CC BY-SA 4.0** | 1,582 |
| **Detection Rule License 1.1** (incl. `DRL-1.1` and SigmaHQ-hosted variants) | 383 |
| Volexity threat-intel licence (by reference) | 89 |
| BSD 2-Clause | 58 |
| Apache License 2.0 | 25 |
| CC BY 4.0 | 4 |
| MIT | 1 |
| *No rule-level `license` field; a `license_url` only, or neither* | remainder of 5,074 |

Two of these carry conditions that matter to a commercial product:

* **CC BY-SA 4.0** is a **share-alike** licence. ForenSight redistributes the rule file unmodified, as
  a separate data file, which is aggregation rather than adaptation — so ForenSight's own code is not
  drawn in. But attribution is mandatory, and **any modified or derived rule set the company
  distributes must itself be released under CC BY-SA 4.0.** If ForenSight ever ships a curated,
  filtered or merged rule pack derived from this corpus, that pack is share-alike. This is a real
  constraint on a plausible future product decision and is recorded here so it is not discovered late.
* **Detection Rule License 1.1** (Nextron/Neo23x0) permits use and redistribution with attribution but
  **restricts selling the rules themselves**, and requires that the rule's `author` and `reference`
  metadata be preserved. ForenSight sells a tool that uses the rules and preserves their metadata,
  which is the intended posture — but the full DRL-1.1 text must be read against the company's actual
  pricing and packaging by someone qualified to do so. **UNVERIFIED.**

**Required:** ship the CC BY-SA 4.0, CC BY 4.0, DRL-1.1, BSD-2-Clause and Apache-2.0 texts alongside
the rule file; attribute YARA-Forge and the 35 upstream repositories (the shipped `.yar` file already
carries per-repository attribution blocks in its own comments — preserve them and do not strip
comments from the file); and obtain a legal reading of DRL-1.1 against the commercial model.

### 2.7 The RAM acquirers — right to redistribute, not merely to use

| Acquirer | Platform | Origin | Right to redistribute |
|---|---|---|---|
| `avml`, `avml-aarch64` | Linux x64 / arm64 | **Microsoft AVML v0.20.0** — third party | **MIT.** MIT expressly permits redistribution, including in a commercial product, provided the copyright notice and licence text accompany it. Both now ship in `third-party-licenses/`. |
| `forenram_x64.exe`, `forenram_arm64.exe` | Windows x64 / arm64 | **First-party.** Built in this repository from `native/winram/` (WDM kernel driver `driver/forenram.c` plus user-mode loader `loader/forenram.cpp`) | Not a third-party redistribution question. Its own third-party content, if any, is **UNVERIFIED** — see §9. |

AVML v0.20.0 is the release recorded in `docs/PLAN-SHIP-UPDATES-LICENSING-PUBLISHING.md` §"On AVML",
which also records that both binaries' SHA-256 values are pinned in the signed acquirer manifest.
Those pins (**VERIFIED**, from `src/ForenSight.Modules/Resources/forensight-acquirers.manifest`) are:

```
avml            a67010b08af2edf5a04d2f051a133e0d8e30853c308f055b8335e759609d6dc9
avml-aarch64    d3fa9285e94ad4268cb7ed20a62d8bd7b1ac4561e191b8a82654864b4541b3ad
forenram_x64    7829c96678492d7f43a7828c4047abecef3010eca847029cf4411e26038d854b
forenram_arm64  d24f2badffbc5463038981db067bb0bf3fcc1f3f4850c05d15c935d11e620f7e
```

AVML is a Rust program. Its 160 statically linked crates were enumerated on 2026-11-24 from the upstream `Cargo.lock` at `v0.20.0` (all permissive, none GPL-only) and their licence files are in `third-party-licenses/rust/avml-0.20.0-crates.txt`. The shipped binaries embed `0.20.0`; the MIT text is `third-party-licenses/native/avml-LICENSE.txt`. AVML's two ELF files are also embedded as resources in the ForenSight executable (`ForenSight.Modules.csproj`, `Resources\avml`, `Resources\avml-aarch64`), so they reach the customer inside the executable as well as on the sidecar.

The MIT licence attaches to the *binary* as much as to the source: a redistributed MIT binary must be
accompanied by the copyright notice and permission notice. AVML's copy of that notice is not currently
in the bundle.

**Note on WinPmem and DumpIt.** Earlier gateway documents (`docs/decisions/ram-acquisition.md`,
`ram-acquisition-dumpit-amendment.md`) evaluated WinPmem (Apache-2.0) and a DumpIt-class acquirer.
Neither ships. Windows RAM acquisition is `forenram`. No licence obligation arises from them, and they
are named here only so a reader of those documents does not look for them in this one.

### 2.8 Embedded fonts — OFL-1.1 requires the licence to travel with the font files

One typeface family covers every surface, text and values alike (operator rule, 2026-11-13): **Inter** on Windows and
Linux, bundled; **SF Pro** on macOS, taken from the system and **not bundled** (Apple's licence allows it on Apple
platforms only). No IBM Plex, SF Mono or monospace face is used in the report.

* Report (inlined as base64 `data:` URIs into `template.html` at build time): **Inter 5.3.0**, latin subset,
  `src/report-template/src/fonts/inter-{400,500,600,700}.woff2`, declared in `src/report-template/src/fonts.css`.
  Source: the `@fontsource/inter` 5.3.0 npm package (rsms/inter, SIL OFL-1.1, Copyright 2016 The Inter Project
  Authors). The licence text is kept beside the files as `src/report-template/src/fonts/Inter-LICENSE.txt` and is
  reproduced in full in §2.8.1 below.
* Desktop GUI (embedded resources, Windows/Linux only; macOS uses the system font): **Inter 4.1** (rsms/inter, SIL OFL-1.1,
  Copyright (c) The Inter Project Authors) as `src/ForenSight.Gui/Assets/Fonts/Inter-{Regular,Medium,SemiBold,Bold}.ttf`,
  with `Inter-LICENSE.txt` beside them. The GUI no longer ships any IBM Plex file.

OFL-1.1 permits bundling with commercial software without fee, but **requires that the licence and copyright notice
accompany the font files** in every distribution, and forbids selling the fonts on their own. This file travels with the
product and carries the licence text below.

#### 2.8.1 Inter — SIL Open Font License 1.1 (verbatim from `@fontsource/inter` 5.3.0)

```text
Copyright 2016 The Inter Project Authors (https://github.com/rsms/inter) Inter-Italic[opsz,wght].ttf: Copyright 2016 The Inter Project Authors (https://github.com/rsms/inter)

This Font Software is licensed under the SIL Open Font License, Version 1.1.
This license is copied below, and is also available with a FAQ at:
http://scripts.sil.org/OFL


-----------------------------------------------------------
SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007
-----------------------------------------------------------

PREAMBLE
The goals of the Open Font License (OFL) are to stimulate worldwide
development of collaborative font projects, to support the font creation
efforts of academic and linguistic communities, and to provide a free and
open framework in which fonts may be shared and improved in partnership
with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves. The
fonts, including any derivative works, can be bundled, embedded,
redistributed and/or sold with any software provided that any reserved
names are not used by derivative works. The fonts and derivatives,
however, cannot be released under any other type of license. The
requirement for fonts to remain under this license does not apply
to any document created using the fonts or their derivatives.

DEFINITIONS
"Font Software" refers to the set of files released by the Copyright
Holder(s) under this license and clearly marked as such. This may
include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after the
copyright statement(s).

"Original Version" refers to the collection of Font Software components as
distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to, deleting,
or substituting -- in part or in whole -- any of the components of the
Original Version, by changing formats or by porting the Font Software to a
new environment.

"Author" refers to any designer, engineer, programmer, technical
writer or other person who contributed to the Font Software.

PERMISSION & CONDITIONS
Permission is hereby granted, free of charge, to any person obtaining
a copy of the Font Software, to use, study, copy, merge, embed, modify,
redistribute, and sell modified and unmodified copies of the Font
Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,
in Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be bundled,
redistributed and/or sold with any software, provided that each copy
contains the above copyright notice and this license. These can be
included either as stand-alone text files, human-readable headers or
in the appropriate machine-readable metadata fields within text or
binary files as long as those fields can be easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved Font
Name(s) unless explicit written permission is granted by the corresponding
Copyright Holder. This restriction only applies to the primary font name as
presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
Software shall not be used to promote, endorse or advertise any
Modified Version, except to acknowledge the contribution(s) of the
Copyright Holder(s) and the Author(s) or with their explicit written
permission.

5) The Font Software, modified or unmodified, in part or in whole,
must be distributed entirely under this license, and must not be
distributed under any other license. The requirement for fonts to
remain under this license does not apply to any document created
using the Font Software.

TERMINATION
This license becomes null and void if any of the above conditions are
not met.

DISCLAIMER
THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, OR CONSEQUENTIAL
DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
FROM, OUT OF THE USE OR INABILITY TO USE THE FONT SOFTWARE OR FROM
OTHER DEALINGS IN THE FONT SOFTWARE.
```

### 2.9 Data-set terms

| Data set | Terms | Status |
|---|---|---|
| **NSRL RDS** (`sidecar/hashsets/known-good/nsrl-modern-minimal.hashidx`) | A US Government work published by NIST. Not subject to copyright in the United States (17 U.S.C. §105) and freely redistributable. NIST requests attribution and asks that the data not be represented as NIST-endorsed. | **The RDS release version of the file actually shipped is not recorded anywhere in this repository.** This is both a licensing-hygiene gap and an evidentiary one — see §9. |
| **abuse.ch MalwareBazaar** (`sidecar/hashsets/known-bad/abusech-malwarebazaar-sha256.txt`) | Governed by abuse.ch's Terms of Service. The shipped file's own header records the authoritative location: `https://bazaar.abuse.ch/faq/#tos` (**VERIFIED** — read from the file's first line, and from `tools/provision-sidecar.py:113`). | **UNVERIFIED** — the ToS has not been read against commercial redistribution of a derived hash list. See §9. |
| **IEEE OUI registry** (`sidecar/oui/oui.csv`) | Published by the IEEE Registration Authority at `https://standards-oui.ieee.org/oui/oui.csv` (**VERIFIED** — recorded in the file header and at `tools/provision-sidecar.py:37`). The registry is published for public lookup; IEEE asserts terms over its standards documents rather than over the assignment registry. | **UNVERIFIED** — IEEE RA's stated terms for redistributing the registry have not been read. See §9. |
| **YARA Forge rules** | See §2.6. | Mixed; conditions apply |
| **BIP-39 English wordlist** (`src/ForenSight.Modules/Resources/bip39-english.txt`, embedded in the executable) | The canonical wordlist from the `bitcoin/bips` repository, used for recognising seed phrases. | **UNVERIFIED** — licence not established. See §9. |
| `sidecar/keywords/`, `sidecar/keywords-regex/`, `sidecar/crypto-addresses/`, `sidecar/hashsets/known-bad/demo-*`, `forensight-corpus-fixtures*` | First-party. Authored for ForenSight (`sidecar/manifest.json` records `"source": "ForenSight default LEA regex list"`). | No third-party obligation |
| `tessdata` language packs (`eng.traineddata`, `hin.traineddata`) | See §5.4. | Apache-2.0 |
| **Phone spyware indicators, Amnesty** (`sidecar/mobile/indicators/`: `pegasus`, `malware` (2023 Android campaign), `wintego_helios`, `novispy` `.stix2`) | From `github.com/AmnestyTech/investigations`, whose README says the indicators are shared under **CC-BY 2.0** (**VERIFIED** 2026-10-30). Attribution required: credit "Amnesty International Security Lab", link the licence, and state that the files ship unmodified. | Redistributable with attribution |
| **Phone spyware indicators, MVT project** (the other 14 `.stix2` files in `sidecar/mobile/indicators/`) | From `github.com/mvt-project/mvt-indicators`, licence file **MIT** (**VERIFIED** 2026-10-30). Several files restate indicators that Citizen Lab, Kaspersky, Google TAG and others published first. | MIT notice required. **UNVERIFIED:** each file's original publisher terms. See §9 |
| **Stalkerware indicators, Echap** (`sidecar/mobile/indicators/stalkerware.stix2`) | From `github.com/AssoEchap/stalkerware-indicators`, README: "licensed under **CC-BY 4.0**", with no guarantee of accuracy (**VERIFIED** 2026-10-30). Attribution required as above. | Redistributable with attribution |

### 2.10 Licence texts ship in `third-party-licenses/`

Added 2026-11-24: `third-party-licenses/` (index in its `README.md`) holds the full licence texts for every component named in this document that ships. The release workflow copies it and this file into every per-OS bundle, and `tools/verify-bundle.sh` fails a bundle without them. Still to add: the DRL-1.1 and CC BY-SA 4.0 / CC BY 4.0 texts for the rule and indicator data sets (§2.6, §2.9). The paragraph below is the original reasoning. MIT, BSD-2/3,
Apache-2.0, MPL-1.1, MPL-2.0, GPL-2.0, LGPL-2.1, LGPL-3.0, OFL-1.1, CC BY-SA 4.0 and DRL-1.1 all
require their text to accompany the distribution. **Naming a licence in this file does not satisfy
those licences.** §11 specifies the directory that must be built.

---

## 3. The .NET runtime

| Component | Version | Licence | Verification |
|---|---|---|---|
| .NET runtime and base class libraries (`Microsoft.NETCore.App`, `Microsoft.AspNetCore` not used) | **.NET 8** — `<TargetFramework>net8.0</TargetFramework>` in all four shipping projects | **MIT** (the .NET platform is MIT-licensed by the .NET Foundation / Microsoft) | Version **VERIFIED** from the project files. Licence **UNVERIFIED** against the runtime pack actually embedded by the publish — see §9. |

The runtime is redistributed because `docs/manual/17-release-packaging.md` §6 publishes
`--self-contained /p:PublishSingleFile=true`. The runtime pack ships a `LICENSE.TXT` and a
`THIRD-PARTY-NOTICES.TXT`; both must be carried into the bundle (the latter covers the non-Microsoft
code inside the runtime — zlib, Brotli, ICU data, and others).

---

## 4. Managed (NuGet) dependencies that ship

All versions are the **resolved** versions from `dotnet list package --include-transitive` against
`ForenSight.sln`, not the requested ranges. "Verification" states the primary artefact the licence was
read from; `.nuspec` means the package's own metadata in the local NuGet cache, which is the
package-author-declared SPDX expression that NuGet itself serves.

### 4.1 Direct dependencies

| Component | Version | Licence | Copyright | Verification |
|---|---|---|---|---|
| Avalonia | 11.3.18 | MIT | Copyright 2013-2026 © The AvaloniaUI Project | `.nuspec`, SPDX `MIT` |
| Avalonia.Controls.DataGrid | 11.3.13 | MIT | as above | `.nuspec`, SPDX `MIT` |
| Avalonia.Desktop | 11.3.18 | MIT | as above | `.nuspec`, SPDX `MIT` |
| Avalonia.Themes.Fluent | 11.3.18 | MIT | as above | `.nuspec`, SPDX `MIT` |
| BouncyCastle.Cryptography | 2.6.2 | MIT | Copyright (c) 2000-2025 The Legion of the Bouncy Castle Inc. | `LICENSE.md` **inside the package** |
| CommunityToolkit.Mvvm | 8.4.2 | MIT | .NET Foundation | `License.md` inside the package; SPDX `MIT` |
| K4os.Compression.LZ4 | 1.3.8 | MIT | Copyright (c) 2017 Milosz Krajewski | **VERIFIED 2026-11-24**: `.nuspec` has only a `licenseUrl`; the repository `LICENSE` at the `1.3.8` tag is the MIT text. Copy in `third-party-licenses/nuget/` |
| MFT (Eric Zimmerman) | 2026.5.1 | MIT | — | `.nuspec`, SPDX `MIT` |
| Microsoft.Data.Sqlite | 8.0.11 | MIT | Microsoft | `.nuspec`, SPDX `MIT` |
| MimeKit | 4.17.0 | MIT | .NET Foundation and Contributors | `.nuspec`, SPDX `MIT` |
| MsgReader | 5.5.0 | MIT | (c)2013-2023 - Kees van Spelde | `.nuspec`, SPDX `MIT` |
| NPOI | 2.7.1 | **Apache-2.0** | Nissl LLC | `LICENSE` (full Apache-2.0 text) **inside the package** |
| OpenMcdf | 2.3.0 | **MPL-2.0** — see §2.4 | Copyright © 2010-2023, Federico Blaseotto | `.nuspec` `licenseUrl` → `opensource.org/licenses/MPL-2.0` |
| PdfPig | 0.1.16 | **Apache-2.0** — see §2.2 | Copyright © UglyToad | `.nuspec`, SPDX `Apache-2.0` |
| Prefetch (Eric Zimmerman) | 2026.5.2 | MIT | — | `.nuspec`, SPDX `MIT` |
| Registry (Eric Zimmerman) | 2026.5.0 | MIT | — | `.nuspec`, SPDX `MIT` |
| SixLabors.ImageSharp | 2.1.11 | **Apache-2.0** — see §2.3 | Copyright © Six Labors | `.nuspec`, SPDX `Apache-2.0` |
| System.CommandLine | 3.0.0-preview.6.26359.118 | MIT | Microsoft / .NET Foundation | `.nuspec`, SPDX `MIT` |
| ZstdSharp.Port | 0.8.8 | MIT | — | `.nuspec`, SPDX `MIT` |

`Avalonia.Diagnostics` 11.3.18 is referenced only under `Condition="'$(Configuration)' == 'Debug'"` and
does not ship in a Release bundle.

### 4.2 Transitive dependencies that ship

| Component | Version | Licence | Verification |
|---|---|---|---|
| Avalonia.Angle.Windows.Natives | 2.1.25547.20250602 | MIT (ANGLE: BSD-3-Clause, see the SkiaSharp third-party notice) | `LICENSE` file inside the package |
| Avalonia.BuildServices | 11.3.2 | MIT | `.nuspec`, SPDX |
| Avalonia.Controls.ColorPicker | 11.3.18 | MIT | `.nuspec`, SPDX |
| Avalonia.FreeDesktop | 11.3.18 | MIT | `.nuspec`, SPDX |
| Avalonia.Native | 11.3.18 | MIT | `.nuspec`, SPDX |
| Avalonia.Remote.Protocol | 11.3.18 | MIT | `.nuspec`, SPDX |
| Avalonia.Skia | 11.3.18 | MIT | `.nuspec`, SPDX |
| Avalonia.Themes.Simple | 11.3.18 | MIT | `.nuspec`, SPDX |
| Avalonia.Win32 | 11.3.18 | MIT | `.nuspec`, SPDX |
| Avalonia.X11 | 11.3.18 | MIT | `.nuspec`, SPDX |
| Enums.NET | 4.0.1 | MIT | `.nuspec`, SPDX |
| ExtendedNumerics.BigDecimal | 2025.1001.2.129 | MIT | `.nuspec`, SPDX |
| HarfBuzzSharp | 8.3.1.1 | MIT (wrapper); HarfBuzz itself MIT ("Old MIT") | `LICENSE.txt` + `THIRD-PARTY-NOTICES.txt` inside the package |
| HarfBuzzSharp.NativeAssets.{Linux,macOS,Win32} | 8.3.1.1 | MIT + third-party notices | `LICENSE.txt` + `THIRD-PARTY-NOTICES.txt` inside each package |
| MathNet.Numerics.Signed | 5.0.0 | MIT | `.nuspec`, SPDX |
| MicroCom.Runtime | 0.11.0 | MIT | `.nuspec`, SPDX |
| Microsoft.Data.Sqlite.Core | 8.0.11 | MIT | `.nuspec`, SPDX |
| Microsoft.IO.RecyclableMemoryStream | 3.0.0 | MIT | `.nuspec`, SPDX |
| Microsoft.Maui.Graphics | 7.0.96 | MIT | `LICENSE.TXT` inside the package |
| Microsoft.NETCore.Platforms | 5.0.0 | MIT | `LICENSE.TXT` + `THIRD-PARTY-NOTICES.TXT` inside the package |
| Microsoft.Win32.SystemEvents | 6.0.0 | MIT | `.nuspec`, SPDX |
| Newtonsoft.Json | 13.0.3 | MIT | `LICENSE.md` inside the package |
| RtfPipe | 2.0.7677.4303 | MIT | Copyright (c) 2018 Eric Domke | **VERIFIED 2026-11-24 from upstream, not from the package**: the `.nuspec` declares no licence. `github.com/erdomke/RtfPipe` carries an MIT `LICENSE` (commit "Adding MIT License", 2018-08-09), which predates this package build (January 2021). Copy in `third-party-licenses/nuget/` |
| Serilog | 4.3.1 | **Apache-2.0** | `.nuspec`, SPDX `Apache-2.0` |
| SharpZipLib | 1.4.2 | MIT | `.nuspec`, SPDX |
| SixLabors.Fonts | 1.0.1 | **Apache-2.0** — see §2.3 | `.nuspec`, SPDX `Apache-2.0` |
| SkiaSharp | 2.88.9 | MIT (wrapper); Skia BSD-3-Clause and a long list of further components | `LICENSE.txt` + **`THIRD-PARTY-NOTICES.txt`** inside the package — that notice file **must be reproduced in the bundle** |
| SkiaSharp.NativeAssets.{Linux,macOS,Win32,WebAssembly} | 2.88.9 | as above | `LICENSE.txt` + `THIRD-PARTY-NOTICES.txt` inside each package |
| SQLitePCLRaw.bundle_e_sqlite3 | 2.1.6 | **Apache-2.0**; the bundled **SQLite** engine itself is **public domain** | `.nuspec`, SPDX `Apache-2.0` |
| SQLitePCLRaw.core / .lib.e_sqlite3 / .provider.e_sqlite3 | 2.1.6 | Apache-2.0 (the native `e_sqlite3` library inside `.lib.e_sqlite3` is SQLite, public domain) | `.nuspec`, SPDX `Apache-2.0` |
| HarfBuzzSharp.NativeAssets.Linux / .Win32 / .macOS (listed individually; see the grouped row above) | 8.3.1.1 | MIT + third-party notices | `.nuspec`, SPDX `MIT` |
| SkiaSharp.NativeAssets.Linux / .Win32 / .macOS (listed individually; see the grouped row above) | 2.88.9 | MIT (Skia BSD-3-Clause and others, per the package `THIRD-PARTY-NOTICES.txt`) | `.nuspec`, SPDX `MIT` |
| System.Configuration.ConfigurationManager | 6.0.0 | MIT | `.nuspec`, SPDX |
| System.Drawing.Common | 6.0.0 | MIT | `LICENSE.TXT` + `THIRD-PARTY-NOTICES.TXT` inside the package |
| System.IO.Pipelines | 8.0.0 | MIT | `.nuspec`, SPDX |
| System.Memory | 4.5.3 / 4.5.5 | MIT | `LICENSE.TXT` inside the package (`licenseUrl` → dotnet/corefx LICENSE.TXT) |
| System.Runtime.CompilerServices.Unsafe | 5.0.0 | MIT | `.nuspec`, SPDX |
| System.Security.AccessControl | 6.0.0 | MIT | `.nuspec`, SPDX |
| System.Security.Cryptography.Pkcs | 8.0.1 | MIT | `LICENSE.TXT` + `THIRD-PARTY-NOTICES.TXT` inside the package |
| System.Security.Cryptography.ProtectedData | 6.0.0 | MIT | `.nuspec`, SPDX |
| System.Security.Cryptography.Xml | 6.0.1 | MIT | `.nuspec`, SPDX |
| System.Security.Permissions | 6.0.0 | MIT | `.nuspec`, SPDX |
| System.Text.Encoding.CodePages | 5.0.0 (Core) / 9.0.0 | MIT | `LICENSE.TXT` + `THIRD-PARTY-NOTICES.TXT` inside the package |
| System.Windows.Extensions | 6.0.0 | MIT | `.nuspec`, SPDX |
| Tmds.DBus.Protocol | 0.21.3 | MIT | `.nuspec`, SPDX |
| UTF.Unknown | 2.5.1 | **MPL-1.1** — see §2.4 | `.nuspec` `licenseUrl` → upstream `license/MPL-1.1.txt` |

`Microsoft.NET.ILLink.Tasks` 8.0.29 is an auto-referenced SDK build task; it does not ship.

---

## 5. Native components on the USB sidecar

These are complete, standalone programs and their shared-library closures, copied onto the sidecar.
ForenSight starts them as child processes. **File lists below were enumerated from the actual
contents of `sidecar/` on 2026-09-23, not inferred.**

### 5.1 Tesseract OCR

| RID | Executable | Tesseract version | Leptonica version | Files in closure |
|---|---|---|---|---|
| `osx-arm64` | `sidecar/ocr/macos-arm64/tesseract` | **5.5.1** (**VERIFIED** — `tesseract --version` run against the shipped binary) | **1.86.0** | 15 in `lib/` |
| `osx-x64` | `sidecar/ocr/macos-x64/tesseract` | **5.5.3** (Homebrew Intel `sonoma` bottle; version taken from the pinned bottle, **not executed**: Rosetta 2 was not installed on the build Mac) | **1.87.0** | 15 in `lib/` after the 2026-11-24 rebuild (was 36). The rebuilt closure has no GPL or LGPL library; it must pass the `tools/bundle-tesseract-macos.py` Rosetta verify step before it replaces the old closure |
| `linux-x64` | `sidecar/ocr/linux-x64/tesseract` | **5.5.3** (**VERIFIED** — `tesseract --version` run against the shipped binary in a pristine `ubuntu:24.04` `linux/amd64` container) | **1.87.0** | 17 in `lib/` |
| `linux-arm64` | `sidecar/ocr/linux-arm64/tesseract` | **5.5.3** (**VERIFIED** — same, `linux/arm64`) | **1.87.0** | 17 in `lib/` |
| `win-x64` | `sidecar/ocr/windows-x64/tesseract.exe` | **5.5.x** (inferred from the shipped `tesseract55.dll`) | **1.87.0** (from the shipped `leptonica-1.87.0.dll` filename) | 30 DLLs alongside the exe |

**Tesseract itself: Apache-2.0.** **Leptonica: BSD-2-Clause.** Both **UNVERIFIED** against a licence
file — no licence text ships with these binaries. The full component inventory printed by the
`osx-arm64` build, which is the most precise version record available for any RID, is:

```
tesseract 5.5.1
 leptonica-1.86.0
  libgif 5.2.2 : libjpeg 8d (libjpeg-turbo 3.1.2) : libpng 1.6.51 : libtiff 4.7.1 :
  zlib 1.2.12 : libwebp 1.6.0 : libopenjp2 2.5.4
 Found libarchive 3.8.3 zlib/1.2.12 liblzma/5.8.3 bz2lib/1.0.8 liblz4/1.10.0 libzstd/1.5.7
   expat/expat_2.7.1 CommonCrypto/system libb2/system
 Found libcurl/8.7.1 SecureTransport (LibreSSL/3.3.6) zlib/1.2.12 nghttp2/1.67.1
```

**The equivalent version inventory must be captured on each of the other four RIDs and recorded
here.** The per-RID closures are not the same libraries at the same versions, and a licence statement
made about one is not a statement about another.

**The two Linux RIDs are now captured.** Both print the same inventory, **VERIFIED** by running the
shipped binary from a relocated copy with an empty environment inside a pristine `ubuntu:24.04`
container of the matching platform on 2026-09-24. Note the absence of the `Found libarchive` and
`Found libcurl` lines that the `osx-arm64` inventory above carries — tesseract prints those only when
it is linked against them, so their absence is itself evidence that §2.1's two `DISABLE_*` switches
took effect:

```
tesseract 5.5.3
 leptonica-1.87.0
  libgif 5.2.2 : libjpeg 8d (libjpeg-turbo 2.1.5) : libpng 1.6.43 : libtiff 4.7.2 : zlib 1.3 :
  libwebp 1.3.2 : libopenjp2 2.5.0
 Found AVX2 / Found AVX / Found FMA / Found SSE4.1        (linux-x64)
 Found NEON                                               (linux-arm64)
```

**Upstream source provenance for the two Linux RIDs.** Both were built from these exact tarballs by
`tools/build-tesseract-linux-docker.py`. The SHA-256s are pinned in
`tools/tesseract-linux.Dockerfile` and re-checked with `sha256sum -c` on every build, so a build that
fetches anything else fails rather than shipping. **VERIFIED** — computed 2026-09-24 from the
downloaded tarballs:

| Component | Version | Tarball | SHA-256 |
|---|---|---|---|
| libtiff | 4.7.2 | `https://download.osgeo.org/libtiff/tiff-4.7.2.tar.gz` | `672bd7d10aee4606171afb864f3570b83340f6a33e2c186dc0512f7145ffdf6a` |
| Leptonica | 1.87.0 | `https://github.com/DanBloomberg/leptonica/releases/download/1.87.0/leptonica-1.87.0.tar.gz` | `c73363397f96eb1295602bf44d708a994ad42046c791bf03ea0505d829bdb6a7` |
| Tesseract | 5.5.3 | `https://github.com/tesseract-ocr/tesseract/archive/refs/tags/5.5.3.tar.gz` | `9218e62793116d42a9f6d14cd9348518b27f382096eea3d0f2d1a24616bb5884` |

Every other library in the two Linux closures is an unmodified Ubuntu 24.04 binary package, which is
why the base image is pinned to `ubuntu:24.04` — it holds the glibc and ABI the superseded closure was
built against.

### 5.2 The OCR shared-library closures, file by file

Licences below are the licences of the named upstream projects. **Every one of these is UNVERIFIED
against a licence file, because no licence texts ship with any of these binaries.** Where a library has
a dual or exception-bearing licence, that is stated, because it changes the obligation. The one licence
ever read from a shipped artefact here was `libjbig.so.0`'s GPL notice, compiled into the binary; that
binary no longer ships on either Linux RID (§2.1), and the notice is quoted there from the superseded
copy retained under `sidecar/.backup-ocr-linux-copyleft-2026-09-24/`.

**`sidecar/ocr/linux-x64/lib/` and `sidecar/ocr/linux-arm64/lib/` — 17 files each, and the same 17.**
Rebuilt from source 2026-09-24 (§2.1, §5.1). File lists **VERIFIED** — enumerated from the installed
trees and re-listed inside a pristine `ubuntu:24.04` container of each platform.

| File | Upstream project | Licence (upstream) | Class |
|---|---|---|---|
| `libtesseract.so.5.5` | Tesseract 5.5.3 | Apache-2.0 | permissive |
| `libleptonica.so.6` | Leptonica 1.87.0 | BSD-2-Clause | permissive |
| `libtiff.so.6` | libtiff 4.7.2, built `--disable-jbig` | libtiff (BSD-like) | permissive |
| `libjpeg.so.8` | libjpeg-turbo 2.1.5 (Ubuntu 24.04) | IJG / BSD-3-Clause / zlib | permissive |
| `libpng16.so.16` | libpng 1.6.43 (Ubuntu 24.04) | PNG Reference Library License v2 | permissive |
| `libwebp.so.7`, `libwebpmux.so.3`, `libsharpyuv.so.0` | libwebp 1.3.2 (Ubuntu 24.04) | BSD-3-Clause | permissive |
| `libgif.so.7` | giflib 5.2.2 (Ubuntu 24.04) | MIT | permissive |
| `libopenjp2.so.7` | OpenJPEG 2.5.0 (Ubuntu 24.04) | BSD-2-Clause | permissive |
| `libLerc.so.4` | LERC (Esri) (Ubuntu 24.04) | Apache-2.0 | permissive |
| `libdeflate.so.0` | libdeflate (Ubuntu 24.04) | MIT | permissive |
| `libz.so.1` | zlib 1.3 (Ubuntu 24.04) | zlib | permissive |
| `libzstd.so.1` | Zstandard (Ubuntu 24.04) | BSD-3-Clause / GPL-2.0 dual | permissive (elect BSD) |
| `liblzma.so.5` | xz-utils liblzma (Ubuntu 24.04) | 0BSD / public domain | permissive |
| `libstdc++.so.6`, `libgcc_s.so.1` | GCC runtime (Ubuntu 24.04) | **GPL-3.0 WITH GCC Runtime Library Exception** | copyleft with exception permitting proprietary use |

**No GPL and no LGPL library remains on either Linux RID** beyond the two GCC runtime files, whose
Runtime Library Exception expressly permits this use. The versions in the "Upstream project" column for
the three rebuilt libraries are the pinned tarballs in §5.1; for the Ubuntu-provided leaves they are
the versions tesseract's own `--version` inventory prints (§5.1), **VERIFIED** by running the shipped
binary. **Licence texts still do not ship** — §9 item 18, which this work shrinks from 53 libraries to
17 but does not close.

**Removed by the 2026-09-24 rebuild** and no longer distributed (§2.1). **Common to both RIDs, 34
files:** `libacl.so.1`, `libarchive.so.13`, `libbrotlicommon.so.1`, `libbrotlidec.so.1`,
`libbz2.so.1.0`, `libcom_err.so.2`, `libcrypto.so.3`, `libcurl.so.4`, `libffi.so.8`, `libgmp.so.10`,
`libgnutls.so.30`, `libgomp.so.1`, `libgssapi_krb5.so.2`, `libhogweed.so.6`, `libidn2.so.0`,
**`libjbig.so.0`**, `libk5crypto.so.3`, `libkeyutils.so.1`, `libkrb5.so.3`, `libkrb5support.so.0`,
`liblber.so.2`, `libldap.so.2`, `liblz4.so.1`, `libnettle.so.8`, `libnghttp2.so.14`, `libp11-kit.so.0`,
`libpsl.so.5`, `librtmp.so.1`, `libsasl2.so.2`, `libssl.so.3`, `libtasn1.so.6`, `libtesseract.so.5`,
`libunistring.so.5`, and libxml2 (`.so.2` on x64, `.so.16` on arm64). **linux-x64 only, 4 more:**
`libicudata.so.74`, `libicuuc.so.74`, `liblept.so.5`, `libssh.so.4` — 38 removed, 2 added, 53 → 17.
**linux-arm64 only, 2 more:** `libssh2.so.1`, `libxxhash.so.0` — 36 removed, 1 added, 52 → 17.

The additions are the from-source replacements: `libleptonica.so.6` (which also supersedes x64's
`liblept.so.5`) and `libtesseract.so.5.5`, the SONAME tesseract 5.5.3 declares.

**`sidecar/ocr/macos-arm64/lib/` — 15 files.** `libtesseract.5`, `libleptonica.6`, `libtiff.6`,
`libjpeg.8`, `libpng16.16`, `libwebp.7`, `libwebpmux.3`, `libsharpyuv.0`, `libgif`, `libopenjp2.7`,
`libarchive.13`, `liblz4.1`, `liblzma.5`, `libzstd.1`, `libb2.1` (BLAKE2, CC0-1.0 / Apache-2.0 /
OpenSSL, **UNVERIFIED**). All permissive. **No GPL or LGPL component on this RID** — note in particular
that **no `libjbig` is present**. That was the evidence §2.1's option (a) was achievable — this RID
already performed OCR without it — and as of 2026-09-24 both Linux RIDs do the same.

**`sidecar/ocr/macos-x64/lib/` — 36 files.** The macOS arm64 set plus: `libLerc.4`, `libbz2`,
`libc++.1` (LLVM libc++, **Apache-2.0 WITH LLVM-exception**), `libcom_err.3.0`, `libcrypto.3`,
`libssl.3` (OpenSSL, Apache-2.0), `libcurl.4`, `libdeflate.0`, `libgssapi_krb5.2.2`, `libiconv.2`
(GNU libiconv, **LGPL-2.1**), `libicudata.78`, `libicuuc.78`, `libk5crypto.3.1`, `libkrb5.3.3`,
`libkrb5support.1.1`, `liblzo2.2` (LZO, **GPL-2.0-or-later** — **UNVERIFIED, and if confirmed it is a
second instance of §2.1 on macOS x64**), `libnghttp2.14`, `libomp` (LLVM OpenMP, Apache-2.0 WITH
LLVM-exception), `libpsl.5`, `libssh2.1`, `libxml2.16`, `libz.1`.

> **Fix built 2026-11-24, not yet swapped in:** `tools/bundle-tesseract-macos.py --arch x64` now builds from 13 pinned Homebrew Intel bottles (digest-checked), the same 13 formulae as the arm64 closure. The result is 15 dylibs, all x86_64 and ad-hoc signed, with no `liblzo2`, `libcurl`, `libiconv`, `libcrypto`, `libkrb5` or ICU in the closure. `otool -L` over every file shows only the macOS system libraries (`libSystem`, `libc++`, `libz`, `libbz2`, `libexpat`, `libcurl`, `libiconv`, `Accelerate`), which the OS provides and ForenSight does not ship. The old closure stays in `sidecar/ocr/macos-x64/` until the new one (staged beside it) passes the script's Rosetta 2 run and an OCR check; Rosetta was not installed on the build Mac.
>
> **Re-confirmed present 2026-11-24:** `sidecar/ocr/macos-x64/lib/liblzo2.2.dylib` exists and `libarchive.13.dylib` loads it (`otool -L`); `tesseract` loads `libarchive` and `libcurl` directly. Provenance is still unrecorded.
>
> **`liblzo2.2.dylib` must be checked before release.** LZO is dual-licensed: GPL-2.0-or-later for free
> use, or a paid commercial licence from oberhumer.com. It reaches the bundle through `libarchive`.
> If it is the GPL build — which a Homebrew-provisioned copy will be — macOS x64 has the same problem
> as §2.1 and the same two resolutions.

**`sidecar/ocr/windows-x64/` — 30 DLLs plus `tesseract.exe`.** Added 2026-11-24 (this closure was missing).
Fetched from conda-forge by `tools/bundle-tesseract-windows.py`. Licences are those of the named upstream projects
and are **UNVERIFIED** against licence files (none ship); versions beyond `libcurl` 8.22.0 and `leptonica` 1.87.0 are
not recorded.

| File(s) | Upstream project | Licence (upstream) | Class |
|---|---|---|---|
| `tesseract.exe`, `tesseract55.dll`, `leptonica-1.87.0.dll` | Tesseract, Leptonica | Apache-2.0, BSD-2-Clause | permissive |
| `tiff.dll`, `jpeg8.dll`, `libpng16.dll`, `libwebp.dll`, `libwebpmux.dll`, `libsharpyuv`-family, `gif-7.dll`, `openjp2.dll`, `Lerc.dll`, `deflate.dll`, `zlib.dll`, `zstd.dll`, `liblzma.dll`, `libbz2.dll`, `lz4.dll` | libtiff, libjpeg-turbo, libpng, libwebp, giflib, OpenJPEG, LERC, libdeflate, zlib, Zstandard, xz, bzip2, LZ4 | permissive (libtiff BSD-like; libjpeg-turbo IJG/BSD-3/zlib; Zstandard elect BSD-3; xz 0BSD or public domain; LZ4 library BSD-2-Clause) | permissive |
| `archive.dll`, `libcurl.dll`, `libssh2.dll`, `libcrypto-3-x64.dll`, `libxml2.dll`, `psl-5.dll`, `icuuc78.dll`, `icudt78.dll` | libarchive, curl, libssh2, OpenSSL 3, libxml2, libpsl, ICU | BSD-2-Clause, curl licence (MIT-style), BSD-3-Clause, Apache-2.0, MIT, MIT, Unicode-3.0 | permissive |
| **`iconv.dll`, `charset.dll`** | **GNU libiconv / libcharset** (the shipped `iconv.dll` exports `_libiconv_version`) | **LGPL-2.1-or-later** | **weak copyleft** |
| `msvcp140.dll`, `vcruntime140.dll`, `vcruntime140_1.dll` | Microsoft Visual C++ runtime | Microsoft redistributable terms (§2.5) | proprietary redistributable |

`iconv.dll` and `charset.dll` are dynamically loaded by `archive.dll` and `libxml2.dll` inside the separate
`tesseract.exe` process, and are replaceable files in the same folder. The LGPL-2.1 text and a source offer (or
the source) must accompany them. See `docs/manual/22-open-source-compliance.md` §4.

### 5.3 YARA-X

| Component | Version | Licence | Verification |
|---|---|---|---|
| `yara-x-cli` — shipped as `sidecar/yara/yara-macOS-arm64`, `yara-macOS-x86_64`, `yara-linux-x86_64`, `yara-linux-aarch64`, `yara.exe` | **1.19.0** (**VERIFIED** — `yara-macOS-arm64 --version` run against the shipped binary) | **BSD-3-Clause** (VirusTotal / Google) | Licence **UNVERIFIED** — no licence text ships with the binaries. §9 |

`yara-x-cli` is a Rust program. **VERIFIED 2026-11-24:** the crate set for 1.19.0 was read with `cargo tree --locked --target all` against the upstream `Cargo.lock` at tag `v1.19.0` (319 crates, every target OS). Each crate's licence files are reproduced in `third-party-licenses/rust/yara-x-1.19.0-crates.txt`. All are permissive: MIT, Apache-2.0 (many with the LLVM exception), BSD-2/3-Clause, Zlib, Unicode-3.0 and Unlicense. One crate is dual-licensed `MIT OR Apache-2.0 OR LGPL-2.1-or-later` and is taken under MIT. No crate is GPL-only or MPL. The YARA-X licence text is `third-party-licenses/native/yara-x-LICENSE.txt` (BSD-3-Clause, VirusTotal).

**Versions across the five builds (2026-11-24).** Only `yara-macOS-arm64` could run (`yara-x-cli 1.19.0`). The other four embed the same crate versions in their panic paths (for example `regex-1.12.4`, `rayon-1.12.0`, `bstr-1.12.1`, `rayon-core-1.13.0`). The crate sets differ only by platform crates (Windows console crates, `rustix`, and `sha2` / `cranelift-assembler-x64` on two builds). That is strong evidence of one release but not a `--version` run, which still needs each platform.

The five binaries were provisioned at different times (June, August and September 2026 by file
mtime) and their versions have **not** all been confirmed to be 1.19.0. Only `yara-macOS-arm64` could
be executed on the compiling host. **Each must be run with `--version` on its own platform and the
result recorded here.**

### 5.4 Tesseract language data

| File | Source | Licence | Verification |
|---|---|---|---|
| `sidecar/ocr/tessdata/eng.traineddata` | `tesseract-ocr/tessdata_fast` @ commit `65727574dfcd264acbb0c3e07860e4e9e9b22185`; SHA-256 `7d4322bd2a7749724879683fc3912cb542f19906c83bcc1a52132556427170b2` | **Apache-2.0** (the `tessdata_fast` repository) | Source URL and SHA-256 **VERIFIED** from `sidecar/manifest.json`; licence **UNVERIFIED** |
| `sidecar/ocr/tessdata/hin.traineddata` | same commit; SHA-256 `4c73ffc59d497c186b19d1e90f5d721d678ea6b2e277b719bee4e2af12271825` | **Apache-2.0** | as above |

Recording the commit rather than a release tag is good practice and should be retained: it pins the
exact bytes, which is what an examiner challenging an OCR-derived hit would ask for.

### 5.5 RAM acquirers

See §2.7. `avml` / `avml-aarch64` = **Microsoft AVML v0.20.0, MIT**. `forenram_x64.exe` /
`forenram_arm64.exe` = first-party, built from `native/winram/`.

### 5.7 PDF page render helper (Gateway #16 §A.1, built 2026-11-12)

`sidecar/pdf-render/<os>-<arch>/` holds two files. ForenSight starts the helper as a child process, and it runs only after both digests match the signed acquirer manifest. pdfium is never loaded into ForenSight's own process.

| Component | Version | Licence | Verification |
|---|---|---|---|
| `pdf-render` / `pdf-render.exe` | built from `tools/pdf-render/` | first-party | — |
| `libpdfium.dylib` / `libpdfium.so` / `pdfium.dll` — PDFium, prebuilt by **bblanchon/pdfium-binaries** | release tag **`chromium/8125`** (PDFium 158.0.8125.0). Archive SHA-256s are pinned in `tools/pdf-render/build-sidecar.sh`: mac-arm64 `4939bd93…a9e`, mac-x64 `8a519353…b0`, linux-x64 `e1c3ce6e…659`, win-x64 `9a964261…b8b` | PDFium: **BSD-3-Clause** (The PDFium Authors). The binary distribution's build scripts: **MIT** (© 2014-2025 Benoît Blanchon). | **VERIFIED 2026-11-12**: all four archives downloaded, pins matched, and `LICENSE` + `licenses/pdfium.txt` read |

PDFium statically links Chromium third-party code. Its licence texts ship in the archive's `licenses/`. `build-sidecar.sh` copies them, and the distribution's `LICENSE`, to `sidecar/pdf-render/<slot>/licenses/`. **They must travel with the binary.**

| Bundled library | Licence (from the archive's own text) |
|---|---|
| abseil, highway, dragonbox | Apache-2.0 (dragonbox also Boost-1.0) |
| FreeType | FreeType Licence (FTL), taken under its FTL option, which requires the credit line in §10 |
| HarfBuzz | MIT ("Old MIT") |
| ICU | Unicode-3.0 / ICU. Its GPL mentions cover autoconf build scripts carrying the Autoconf exception, not the shipped library. |
| lcms2, fast_float, simdutf | MIT |
| libjpeg-turbo | IJG + BSD-3-Clause + zlib |
| libopenjpeg | BSD-2-Clause |
| libpng, zlib | libpng / zlib |
| agg 2.3 | BSD-style (agg23.txt) |
| llvm-libc | Apache-2.0 WITH LLVM-exception |

There is no GPL/LGPL code in effect, and it would not matter here anyway: this is a separate, unmodified-library process, not a link into ForenSight.

### 5.6 Phone triage tools (Gateways #26 / #27) — NOT YET ON THE SIDECAR

Not shipped yet; listed so they are not forgotten when they are. **UNVERIFIED** until the binaries are
placed and their licence files read.

| Component | Path on the medium | Licence (as reported) | Notes |
|---|---|---|---|
| Android SDK Platform-Tools `adb` | `sidecar/mobile/adb/<rid>/` | Apache-2.0 source (AOSP). **Terms read 2026-11-24:** the Android SDK License Agreement grants a licence that is non-sublicensable and "solely to develop applications for compatible implementations of Android" (3.1), and bars redistribution "except to the extent required by applicable third party licenses" (3.4). Clause 3.5 says components under an open-source licence are governed solely by that licence. The Platform-Tools package carries a `NOTICE.txt` (Apache-2.0 plus other open-source texts), so redistribution would rest on those open-source licences, not on the SDK agreement. Google's text alone does not settle it: counsel should confirm before `adb` ships, and `NOTICE.txt` must ship with it | Started as a child process, unmodified. |
| libimobiledevice tools (`idevice_id`, `ideviceinfo`, `idevicebackup2`, `idevicecrashreport`) and their libraries (libplist, libusbmuxd, libimobiledevice-glue) | `sidecar/mobile/libimobiledevice/<rid>/` | LGPL-2.1 (libimobiledevice, libplist, libusbmuxd, libimobiledevice-glue: confirm each at the pinned release) | Shipped unchanged as separate programs, with their licence texts and source offer. |
| `ideviceinstaller` 1.2.0 | `sidecar/mobile/libimobiledevice/<rid>/` | **GPL-2.0** (separate repository; stated in `docs/decisions/ios-phone-triage.md` §3, not LGPL) | Unmodified separate program, spawned only; GPL-2.0 licence text and source offer required if it ships. |
| ForenSight Collector APK | `sidecar/mobile/forensight-collector.apk` | first-party (`android-collector/`). Contains the Kotlin standard library (Apache-2.0, Copyright 2010-2024 JetBrains s.r.o and respective authors and developers; Kotlin Gradle plugin 1.9.24) compiled into `classes.dex`; no other dependency (`app/build.gradle.kts`). The Apache-2.0 text and the Kotlin `NOTICE` (section 4(d)) are `third-party-licenses/android/kotlin-LICENSE.txt` and `kotlin-NOTICE.txt`, taken from the `v1.9.24` tag. | SHA-256 pinned in `CollectorSession.PinnedApkSha256`. |

**Ported algorithm (not shipped code):** `src/ForenSight.Modules/mobile/ios/BackupDecryptor.cs` is a C#
port of the backup-decryption method implemented by **iphone_backup_decrypt** (jsharkey13, **MIT**),
which itself follows Apple's published iOS Security Guide. No Python code is shipped. iLEAPP (**MIT**) and
ALEAPP (**MIT**) were consulted only for database paths, table/column names and field meanings; no code
from either is included.

---

## 6. The HTML report and the desktop GUI

The report is one self-contained HTML file. Everything below is inlined into
`src/ForenSight.Core/Resources/template.html` at build time; nothing is fetched at runtime and there
are no CDN references anywhere in the shipped product.

| Component | Version | Licence | Copyright | Verification |
|---|---|---|---|---|
| **Chart.js** | **4.5.1** | **MIT** | Copyright (c) 2014-2024 Chart.js Contributors | Version from `package-lock.json`; licence text read from `node_modules/chart.js/LICENSE.md` — **VERIFIED** |
| **chartjs-chart-treemap** | **4.2.0** | **MIT** | Copyright (c) 2019-2021 Jukka Kurkela | Version from `package-lock.json`; licence text read from `node_modules/chartjs-chart-treemap/LICENSE` — **VERIFIED** |
| **@kurkle/color** (transitive dependency of Chart.js, ships) | **0.3.4** | **MIT** | Copyright (c) 2018-2024 Jukka Kurkela | Licence text read from `node_modules/@kurkle/color/LICENSE.md` — **VERIFIED** |
| **Tailwind CSS** (compiled output only; the tool itself is build-time) | **4.3.2** | **MIT** | Tailwind Labs Inc. | `package-lock.json` `license` field — **VERIFIED** |
| **Inter** — `inter-{400,500,600,700}.woff2` (latin) | **5.3.0** (`@fontsource/inter`) | **SIL OFL-1.1** | Copyright 2016 The Inter Project Authors | Files and licence text **VERIFIED** (`src/fonts/Inter-LICENSE.txt`, reproduced in §2.8.1) |
| **force-graph** and its dependency tree (graph visualisation; imported by `src/next/screens/*.js`, confirmed present in the built `template.html`) — `force-graph` 1.51.4, `d3-force-3d` 3.0.6, `kapsule` 1.16.3, `accessor-fn` 1.5.3, `canvas-color-tracker` 1.3.2, `float-tooltip` 1.7.5, `index-array-by` 1.4.2, `d3-binarytree` 1.0.2, `d3-octree` 1.1.0 | as listed | **MIT** | Copyright (c) 2017–2022 Vasco Asturiano | `package-lock.json` `license` field; LICENSE files read from `node_modules` — **VERIFIED**. Added 2026-11-24; previously missing from this document |
| `d3-array` 3.2.4, `d3-color` 3.1.0, `d3-dispatch` 3.0.1, `d3-drag` 3.0.0, `d3-format` 3.1.2, `d3-interpolate` 3.0.1, `d3-quadtree` 3.0.1, `d3-scale` 4.0.2, `d3-scale-chromatic` 3.1.0, `d3-selection` 3.0.0, `d3-time` 3.1.0, `d3-time-format` 4.1.0, `d3-timer` 3.0.1, `d3-transition` 3.0.1, `d3-zoom` 3.0.0, `internmap` 2.0.3 | as listed | **ISC** | Copyright 2010–2026 Mike Bostock (internmap: 2021) | `package-lock.json`; LICENSE files read from `node_modules` — **VERIFIED**. `d3-scale-chromatic` also carries ColorBrewer (Apache-2.0) palettes in its LICENSE file; reproduce that file |
| `d3-ease` 3.0.1 | 3.0.1 | **BSD-3-Clause** | Copyright 2010–2021 Mike Bostock; portions Robert Penner, 2001 | LICENSE read from `node_modules` — **VERIFIED**; the BSD-3 notice must be reproduced |
| `@tweenjs/tween.js` 25.0.0, `preact` 10.29.8, `lodash-es` 4.18.1, `tinycolor2` 1.6.0 | as listed | **MIT** | Tween.js authors (2010–2012); Jason Miller (2015–present); OpenJS Foundation and contributors; Brian Grinstead | LICENSE files read from `node_modules` — **VERIFIED** |
| `bezier-js` 6.1.4 | 6.1.4 | **MIT** | Copyright (c) 2023 Pomax | `package.json` declares MIT (author Pomax). The `v6.1.4` tag (2023-07-16) has no licence file; upstream added `LICENSE.md` (MIT, Copyright (c) 2023 Pomax) on 2023-11-17. **VERIFIED 2026-11-24** from upstream. Copy in `third-party-licenses/npm/` |
| `src/report-template/src/assets/forensight-mark.png` | — | First-party ForenSight artwork | — | — |

The desktop GUI embeds **Inter 4.1** instead (OFL-1.1, licence text shipped beside the TTFs); see §2.8.

**Both Chart.js and chartjs-chart-treemap are confirmed to ship**, not merely to be declared:
`src/report-template/src/main.js` imports from `"chart.js"` and
`src/modules/charts.js` imports `TreemapController, TreemapElement` from `"chartjs-chart-treemap"`,
and the built `template.html` contains the treemap code.

---

Build-time npm packages (Vite, Rolldown, Tailwind oxide, PostCSS, `lightningcss` MPL-2.0, `detect-libc` Apache-2.0, and
the rest of the lockfile's `dev` entries) do not reach the report. `lightningcss` (MPL-2.0) runs only inside the
build and none of its code is in `template.html`. See `docs/manual/22-open-source-compliance.md` §3.4.

---

## 7. First-party components

For completeness, so that a reader can tell what is *not* third-party:

* All C# source under `src/ForenSight.Core`, `src/ForenSight.Modules`, `src/ForenSight.Cli`,
  `src/ForenSight.Gui`.
* All JavaScript and CSS under `src/report-template/src/` other than the npm packages in §6.
* `native/winram/` — the `forenram` Windows RAM acquisition driver and loader.
* The ForenSight logo, icon and `forensight-mark.png`.
* The licensing subsystem's Ed25519 keys, sealed entitlements and signed acquirer manifest under
  `src/ForenSight.Modules/Resources/`.
* The default keyword, regex, crypto-address and demo hash-set files under `sidecar/`, recorded in
  `sidecar/manifest.json` as `"ForenSight default LEA regex list"` and equivalents.

---

## 8. Components that do NOT ship

Listed so that a reader who finds them in the repository or in a dependency graph does not conclude
they were omitted from this document by oversight.

* **Test-only:** xunit 2.9.2 and its satellite packages, `xunit.runner.visualstudio`,
  `Microsoft.NET.Test.Sdk`, `Microsoft.TestPlatform.*` 17.11.1, `Microsoft.CodeCoverage` 17.11.1 — all
  MIT or Microsoft test-platform terms. `tests/ForenSight.Tests` is never published.
* **Build-time only:** Vite 8.1.4 (MIT), `vite-plugin-singlefile` 2.3.3 (MIT), `@tailwindcss/vite`
  4.3.2 (MIT), `Microsoft.NET.ILLink.Tasks` 8.0.29 (MIT), `Microsoft.SourceLink.GitHub` 8.0.0 (MIT).
  Tailwind's *compiled CSS output* does ship and is covered in §6.
* **`Avalonia.Diagnostics` 11.3.18** — Debug-configuration only.
* **`SkiaSharp.NativeAssets.WebAssembly` / `HarfBuzzSharp.NativeAssets.WebAssembly` 2.88.9 / 8.3.1.1**
  — present in the restore graph; no WebAssembly target is published.
* **WinPmem, DumpIt, LiME** — evaluated in the gateway reviews; not bundled. See §2.7.
* **Python** (`tools/provision-sidecar.py`) — an HQ provisioning tool, never shipped to a customer.

---

## 9. Unverified items — every one must be closed before release

Each row states exactly what must be done and by whom, and what artefact closes it.

| # | Item | What is unverified | Action that closes it |
|---|---|---|---|
| 1 | **Visual Studio redistributable entitlement** (§2.5) | Whether this company holds a Visual Studio licence permitting redistribution of `msvcp140.dll` / `vcruntime140*.dll` | Record the licence held, or switch to shipping Microsoft's VC++ Redistributable installer |
| 2 | **`liblzo2.2.dylib`** on macOS x64 (§5.2) | Whether the shipped build is the GPL-2.0 LZO or a commercially licensed one | Inspect the binary and its provenance. If GPL, apply the §2.1 resolutions to the macOS x64 bundle too |
| 3 | **Detection Rule License 1.1** (§2.6) | Whether DRL-1.1's restriction on selling rules is compatible with ForenSight's pricing and packaging | Legal reading of the DRL-1.1 text against the commercial model |
| 4 | **abuse.ch MalwareBazaar ToS** (§2.9) | Whether commercial redistribution of a derived SHA-256 list is permitted, and what attribution is required | Read `https://bazaar.abuse.ch/faq/#tos` and record the clause relied on |
| 5 | **IEEE OUI registry terms** (§2.9) | IEEE RA's stated terms for redistributing `oui.csv` in a commercial product | Read the IEEE RA terms page and record them |
| 6 | **NSRL RDS release version** (§2.9) | Which RDS release produced `nsrl-modern-minimal.hashidx`. It is recorded nowhere in the repository | Record the exact release (e.g. `RDS_2026.09.1_modern_minimal`) both here and in the release notes, per `docs/manual/17-release-packaging.md` §4. **This is an evidentiary requirement, not only a licensing one**: an examiner asked in court how they know a file was benign must be able to name the data set and its date |
| 7 | **BIP-39 English wordlist** (§2.9) | Licence of `src/ForenSight.Modules/Resources/bip39-english.txt` | Establish the licence of the `bitcoin/bips` wordlist and record it, or regenerate the list from a source with clear terms |
| 8 | **Inter version** (§2.8) | Which release of Inter the `.woff2` and `.ttf` files came from | Re-derive from the `@fontsource/inter` package version used, or re-provision from a pinned release and record it. Add the OFL-1.1 text to the bundle regardless |
| 10 | **.NET 8 runtime pack licence and notices** (§3) | The licence and `THIRD-PARTY-NOTICES.TXT` of the runtime pack the publish actually embeds | Read `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` from the `Microsoft.NETCore.App.Runtime.<rid>` pack for the exact SDK used, and copy both into the bundle |
| 11 | **`K4os.Compression.LZ4` 1.3.8** (§4.1) | Package declares only a URL, no SPDX expression | Read the repository `LICENSE` at the 1.3.8 tag and record the result |
| 12 | **`RtfPipe` 2.0.7677.4303** (§4.2) | Package declares **no** licence information of any kind | Read the upstream repository's LICENSE at the matching version. If none can be established, replace or remove the dependency — it is reached only through MsgReader's RTF handling |
| 13 | **Tesseract / Leptonica licence texts** (§5.1) | No licence file ships with any of the five tesseract builds | Obtain `LICENSE` from the tesseract and leptonica releases matching each shipped build and place them in the bundle. **Partly easier since 2026-09-24**: the two Linux RIDs are now built from pinned tarballs whose exact versions and SHA-256s are recorded in §5.1, so the matching licence files are unambiguous |
| 14 | **Tesseract version on two of five RIDs** (§5.1) | `osx-arm64`, `linux-x64` and `linux-arm64` have been executed; `osx-x64` and `win-x64` have not | Run `tesseract --version` from the packaged folder on each remaining target OS and paste the full output into §5.1 |
| 15 | **YARA-X version on four of five builds** (§5.3) | Only `yara-macOS-arm64` was executed | Run `--version` on each platform and record it. Binaries provisioned months apart should not be assumed identical |
| 16 | **YARA-X licence text** (§5.3) | No licence file ships with the binaries | Obtain the BSD-3-Clause `LICENSE` from the yara-x 1.19.0 release |
| 17 | **AVML licence text** (§2.7) | No MIT notice ships with the two AVML binaries | Obtain `LICENSE` from the AVML v0.20.0 release |
| 18 | **Every library in §5.2** | No licence texts ship with any OCR shared library. The licences named there are upstream-project licences, not licences read from the shipped artefacts | Provision each closure together with its licence files — the Debian/Homebrew copyright files for the exact package versions used are the practical source — and place them in the bundle. **Substantially reduced 2026-09-24**: the §2.1 rebuild cut the two Linux closures from 53 and 52 libraries to 17, so this item now covers 17 permissive licences per Linux RID instead of a mixed-copyleft set. It is **not closed** — the texts still do not ship |
| 19 | **`native/winram/` third-party content** (§2.7) | Whether the first-party driver and loader incorporate any third-party code (sample driver code, headers, an embedded crypto routine) | Review `native/winram/driver/`, `loader/` and `include/` for third-party origin and record anything found here |
| 20 | **`libb2` on macOS arm64** (§5.2) | BLAKE2 is variously CC0-1.0, OpenSSL and Apache-2.0 licensed | Determine which applies to the shipped build |
| 21 | **JBIG-KIT removal is a disclosed capability ceiling** (§2.1) | Nothing about the licence position; this records a product ceiling that must reach the operator-facing docs, not only this file | Add "JBIG-encoded TIFF is not decodable by the Linux OCR sidecar" to the OCR module's disclosed ceilings in `docs/manual/10-module-reference.md`, so the ceiling is stated where an investigator reads it |

---

## 10. Licence texts that must accompany the bundle

Naming a licence does not discharge it. The following texts must be present in the shipped package,
and this document must point to them. **They are not present today (§2.10).**

Required directory, to be produced by the packaging step and placed at the bundle root:

```
licenses/
  MIT.txt                       (+ one per-component copyright line — see below)
  Apache-2.0.txt
  BSD-2-Clause.txt
  BSD-3-Clause.txt
  MPL-1.1.txt
  MPL-2.0.txt
  GPL-2.0.txt                   no longer needed for Linux (§2.1 closed); still required if §9
  LGPL-2.1.txt                  item 2 confirms liblzo2 on macOS x64 is the GPL build
  LGPL-3.0.txt
  GCC-Runtime-Library-Exception.txt
  OFL-1.1.txt
  CC-BY-SA-4.0.txt
  CC-BY-4.0.txt
  DRL-1.1.txt
  Unicode-ICU.txt
  zlib.txt
  libpng.txt
  OpenLDAP.txt
  dotnet/LICENSE.TXT            copied from the .NET runtime pack
  dotnet/THIRD-PARTY-NOTICES.TXT
  skiasharp/THIRD-PARTY-NOTICES.txt
  harfbuzzsharp/THIRD-PARTY-NOTICES.txt
  pdfium/                       = sidecar/pdf-render/<slot>/licenses/ (§5.7), plus the FreeType credit:
                                "Portions of this software are copyright © The FreeType Project
                                (www.freetype.org). All rights reserved."
  WRITTEN-SOURCE-OFFER.txt      only if §9 item 2 forces it; §2.1 no longer does
```

**The MIT and BSD licences require the *copyright notice* as well as the permission text.** A single
`MIT.txt` is not sufficient on its own; it must be accompanied by the per-component copyright lines.
Those recorded in §4 are reproduced here for that purpose, and the list must be completed as §9 items
are closed:

```
Copyright 2013-2026 © The AvaloniaUI Project                        (Avalonia)
Copyright (c) 2000-2025 The Legion of the Bouncy Castle Inc.        (BouncyCastle.Cryptography)
Copyright (c) .NET Foundation and Contributors                      (CommunityToolkit.Mvvm, MimeKit)
Copyright (c) Milosz Krajewski                                      (K4os.Compression.LZ4)
Copyright (c) Microsoft Corporation                                 (Microsoft.*, System.*, SkiaSharp,
                                                                     HarfBuzzSharp, AVML)
Copyright (c) 2013-2023 Kees van Spelde                             (MsgReader)
Copyright (c) James Newton-King 2008                                (Newtonsoft.Json)
Copyright (c) 2010-2023 Federico Blaseotto                          (OpenMcdf)
Copyright (c) Tyler Brinkley 2016                                   (Enums.NET)
Copyright (c) 2014-2024 Chart.js Contributors                       (Chart.js)
Copyright (c) 2019-2021 Jukka Kurkela                               (chartjs-chart-treemap)
Copyright (c) 2018-2024 Jukka Kurkela                               (@kurkle/color)
Copyright (c) Tailwind Labs Inc.                                    (Tailwind CSS)
Copyright (c) 2016 The Inter Project Authors                        (Inter — OFL-1.1)
Copyright (c) Nissl LLC                                             (NPOI — Apache-2.0)
Copyright © Six Labors                                              (ImageSharp, SixLabors.Fonts —
                                                                     Apache-2.0)
```

For the **Apache-2.0** components (NPOI, ImageSharp, SixLabors.Fonts, Serilog, SQLitePCLRaw, Tesseract,
tessdata, LERC, OpenSSL 3.x, libomp, libc++, PdfPig): Apache-2.0 §4 requires that
the licence text accompany the distribution, that existing copyright/patent/attribution notices be
retained, and that any `NOTICE` file present in an upstream distribution be reproduced. NPOI's package
ships the full Apache-2.0 text as `LICENSE`; that file must be carried into the bundle.

For **SkiaSharp** and **HarfBuzzSharp**, the packages ship their own `THIRD-PARTY-NOTICES.txt`
covering ANGLE, Skia, libwebp, and others. Those notice files must be reproduced verbatim in the
bundle; summarising them does not satisfy the licences they carry forward.

---

## 11. How this document is maintained

1. It is regenerated **per release**, not carried forward. Versions change and so do terms — §2.3 is
   the worked example of a licence that changes at a version boundary.
2. Every row records the version **actually shipped**, read from the build or from the artefact, never
   the latest published version.
3. The **UNVERIFIED** marker is used honestly. An entry that nobody has checked says so.
4. The document ships **inside the customer bundle**, at the package root, alongside `licenses/`.
5. A CI attribution gate (ship plan §3.5) should fail a release build that produces a bundle without
   this file and without a `licenses/` directory. That gate could not be written until this file
   existed; it can now be written.

---

*Compiled by inspection of the repository at commit `86e59a2`, the resolved NuGet dependency graph,
`src/report-template/package-lock.json`, and the binaries and data files present under `sidecar/` on
2026-09-23. Assertions marked VERIFIED were read from a primary artefact; assertions marked UNVERIFIED
were not, and are listed in §9.*

*Amended 2026-09-24: §2.1 closed and its dependency-graph claim corrected, §5.1 extended with the two
Linux RIDs' version inventory and upstream tarball SHA-256s, §5.2's Linux tables rewritten, and §9
items 13, 14 and 18 updated with item 21 added. The Linux OCR closures were rebuilt from source and
re-enumerated on that date; every other section is unchanged from the 2026-09-23 inspection.*
