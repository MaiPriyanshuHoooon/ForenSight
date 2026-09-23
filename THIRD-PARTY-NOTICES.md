# ForenSight — Third-Party Software and Data Notices

**Product:** ForenSight Forensic Triage
**Product version this document describes:** 0.9.0 (`Directory.Build.props`, `<Version>`)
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

### 2.1 BLOCKER — GPL and LGPL code ships in the Linux OCR sidecar

The Linux OCR closure (`sidecar/ocr/linux-x64/lib/`, 53 files; `sidecar/ocr/linux-arm64/lib/`, 52
files) is a copy of the shared libraries that a Debian/Ubuntu `tesseract-ocr` installation depends on.
That closure contains copyleft-licensed libraries. One is under the **full GPL**, not the LGPL:

> `libjbig.so.0` — **JBIG-KIT 2.1, © 1995–2014 Markus Kuhn, "Licence: GPL"**.
> **VERIFIED** — this string is embedded in the shipped binary itself and was read from
> `sidecar/ocr/linux-x64/lib/libjbig.so.0` and `sidecar/ocr/linux-arm64/lib/libjbig.so.0`.

It is present because `libtiff` is built with JBIG support and `tesseract` links `libtiff`.

Further LGPL-family libraries in the same closure are listed in §5.2.

**Why ForenSight's own source code is not affected.** Tesseract is a separate program. ForenSight
starts it as a child process and reads its stdout; no ForenSight code links against `libjbig`,
`libtiff`, or any other library in that directory. Under the conventional reading of the GPL — and the
Free Software Foundation's own stated position on separate processes communicating at arm's length —
running a GPL program as a subprocess does not make the calling program a derivative work. ForenSight's
proprietary source is therefore not required to be disclosed.

**What is nevertheless required, and is not currently being done.** ForenSight *distributes* these
binaries. Distribution of a GPL-2.0 binary carries obligations independent of any linkage question:

1. The **complete corresponding source code** for `libjbig` (and for every LGPL library in §5.2) must
   accompany the bundle, or a **written offer valid for three years** to supply that source must
   accompany it (GPL-2.0 §3(a)/§3(b)).
2. The **licence text** must accompany the binaries (GPL-2.0 §1).
3. For the LGPL libraries, the recipient must additionally be able to **replace the library** with a
   modified version. Because they are shipped as separate dynamic `.so` files rather than statically
   linked, this is satisfied by construction — but only so long as that remains true.

Neither the source, the written offer, nor the licence texts are present in the bundle today.

**Recommended resolutions, in order of preference:**

* **(a) Remove the dependency.** Rebuild or re-provision `libtiff` with JBIG support disabled
  (`--disable-jbig`). JBIG is a fax-era bilevel codec; the probability that a triage subject's
  evidential images are JBIG-encoded TIFFs is negligible, and the capability is not one ForenSight
  documents or relies on. This deletes the problem rather than managing it, and is the recommended
  course.
* **(b) Comply.** Ship a `licenses/` directory containing GPL-2.0, LGPL-2.1, LGPL-3.0 and the GCC
  Runtime Library Exception texts, plus a written source offer naming a contact and honouring it for
  three years, and retain the exact upstream source tarballs for every version shipped.

Option (a) also shrinks §5.2 substantially, because several LGPL entries (`libgnutls`, `libnettle`,
`libhogweed`, `libgmp`, `libtasn1`, `libidn2`, `libunistring`, `librtmp`, `libssh`, `libldap`,
`libsasl2`, `libkrb5`) arrive only through `libcurl`, which `libarchive` links and which OCR of a local
file never uses. Provisioning `libarchive` without network-transport support would remove that entire
branch. This should be evaluated at the same time.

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
| `avml`, `avml-aarch64` | Linux x64 / arm64 | **Microsoft AVML v0.20.0** — third party | **MIT.** MIT expressly permits redistribution, including in a commercial product, provided the copyright notice and licence text accompany it. Neither currently does. See §9. |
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

The MIT licence attaches to the *binary* as much as to the source: a redistributed MIT binary must be
accompanied by the copyright notice and permission notice. AVML's copy of that notice is not currently
in the bundle.

**Note on WinPmem and DumpIt.** Earlier gateway documents (`docs/gateways/ram-acquisition.md`,
`ram-acquisition-dumpit-amendment.md`) evaluated WinPmem (Apache-2.0) and a DumpIt-class acquirer.
Neither ships. Windows RAM acquisition is `forenram`. No licence obligation arises from them, and they
are named here only so a reader of those documents does not look for them in this one.

### 2.8 Embedded fonts — OFL-1.1 requires the licence to travel with the font files

The fonts actually embedded are **IBM Plex Sans** and **IBM Plex Mono** — *not* Inter and JetBrains
Mono. `UI.md` §2 records the switch at design-system revision v2.1; `docs/manual/14-release-packaging.md`
§7 had not been updated and named the superseded pair. **VERIFIED from the files, not the
documentation:**

* Report (inlined as base64 `data:` URIs into `template.html` at build time):
  `src/report-template/src/fonts/plex-sans-{400,500,600}.woff2`,
  `plex-mono-{400,500,600}.woff2`, declared in `src/report-template/src/fonts.css`.
* Desktop GUI (embedded resources): `src/ForenSight.Gui/Assets/Fonts/IBMPlexSans-{Regular,Medium,SemiBold}.ttf`,
  `IBMPlexMono-{Regular,Medium,SemiBold}.ttf`.

IBM Plex is licensed under the **SIL Open Font License 1.1**. OFL-1.1 permits bundling with commercial
software without fee, but **requires that the licence and copyright notice accompany the font files**
in every distribution, and forbids selling the fonts on their own. The licence text is not currently in
the bundle.

`src/report-template/src/fonts.css` records that the `.woff2` bytes were copied out of the
`@fontsource/ibm-plex-sans` and `@fontsource/ibm-plex-mono` npm packages. Those packages are no longer
present in `package.json` or `package-lock.json`, so the exact IBM Plex **version** shipped cannot be
determined from this repository. **UNVERIFIED** — see §9.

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

### 2.10 No licence texts ship in the bundle today

There is no `licenses/` directory in the repository and none is produced by packaging. MIT, BSD-2/3,
Apache-2.0, MPL-1.1, MPL-2.0, GPL-2.0, LGPL-2.1, LGPL-3.0, OFL-1.1, CC BY-SA 4.0 and DRL-1.1 all
require their text to accompany the distribution. **Naming a licence in this file does not satisfy
those licences.** §11 specifies the directory that must be built.

---

## 3. The .NET runtime

| Component | Version | Licence | Verification |
|---|---|---|---|
| .NET runtime and base class libraries (`Microsoft.NETCore.App`, `Microsoft.AspNetCore` not used) | **.NET 8** — `<TargetFramework>net8.0</TargetFramework>` in all four shipping projects | **MIT** (the .NET platform is MIT-licensed by the .NET Foundation / Microsoft) | Version **VERIFIED** from the project files. Licence **UNVERIFIED** against the runtime pack actually embedded by the publish — see §9. |

The runtime is redistributed because `docs/manual/14-release-packaging.md` §6 publishes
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
| K4os.Compression.LZ4 | 1.3.8 | MIT *(see note)* | Milosz Krajewski | `.nuspec` carries **only** a `licenseUrl` to the repository `LICENSE`, no SPDX expression — **UNVERIFIED**, §9 |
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
| RtfPipe | 2.0.7677.4303 | **UNDECLARED in the package** | `.nuspec` has no `<license>`, no `<licenseUrl>`, no `<copyright>` — **UNVERIFIED**, §9 |
| Serilog | 4.3.1 | **Apache-2.0** | `.nuspec`, SPDX `Apache-2.0` |
| SharpZipLib | 1.4.2 | MIT | `.nuspec`, SPDX |
| SixLabors.Fonts | 1.0.1 | **Apache-2.0** — see §2.3 | `.nuspec`, SPDX `Apache-2.0` |
| SkiaSharp | 2.88.9 | MIT (wrapper); Skia BSD-3-Clause and a long list of further components | `LICENSE.txt` + **`THIRD-PARTY-NOTICES.txt`** inside the package — that notice file **must be reproduced in the bundle** |
| SkiaSharp.NativeAssets.{Linux,macOS,Win32,WebAssembly} | 2.88.9 | as above | `LICENSE.txt` + `THIRD-PARTY-NOTICES.txt` inside each package |
| SQLitePCLRaw.bundle_e_sqlite3 | 2.1.6 | **Apache-2.0**; the bundled **SQLite** engine itself is **public domain** | `.nuspec`, SPDX `Apache-2.0` |
| SQLitePCLRaw.core / .lib.e_sqlite3 / .provider.e_sqlite3 | 2.1.6 | Apache-2.0 | `.nuspec`, SPDX `Apache-2.0` |
| System.Configuration.ConfigurationManager | 6.0.0 | MIT | `.nuspec`, SPDX |
| System.Drawing.Common | 6.0.0 | MIT | `LICENSE.TXT` + `THIRD-PARTY-NOTICES.TXT` inside the package |
| System.IO.Pipelines | 8.0.0 | MIT | `.nuspec`, SPDX |
| System.Memory | 4.5.3 / 4.5.5 | MIT | `LICENSE.TXT` inside the package (`licenseUrl` → dotnet/corefx LICENSE.TXT) |
| System.Reflection.Metadata | 1.6.0 | MIT | `.nuspec`, SPDX |
| System.Runtime.CompilerServices.Unsafe | 5.0.0 | MIT | `.nuspec`, SPDX |
| System.Security.AccessControl | 6.0.0 | MIT | `.nuspec`, SPDX |
| System.Security.Cryptography.Pkcs | 8.0.1 | MIT | `LICENSE.TXT` + `THIRD-PARTY-NOTICES.TXT` inside the package |
| System.Security.Cryptography.ProtectedData | 6.0.0 | MIT | `.nuspec`, SPDX |
| System.Security.Cryptography.Xml | 6.0.1 | MIT | `.nuspec`, SPDX |
| System.Security.Permissions | 6.0.0 | MIT | `.nuspec`, SPDX |
| System.Text.Encoding.CodePages | 5.0.0 / 9.0.0 | MIT | `LICENSE.TXT` + `THIRD-PARTY-NOTICES.TXT` inside the package |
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
| `osx-x64` | `sidecar/ocr/macos-x64/tesseract` | not run (wrong host architecture) — **UNVERIFIED** | — | 36 in `lib/` |
| `linux-x64` | `sidecar/ocr/linux-x64/tesseract` | not run (wrong host OS) — **UNVERIFIED** | — | 53 in `lib/` |
| `linux-arm64` | `sidecar/ocr/linux-arm64/tesseract` | not run (wrong host OS) — **UNVERIFIED** | — | 52 in `lib/` |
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

### 5.2 The OCR shared-library closures, file by file

Licences below are the licences of the named upstream projects. **Every one of these is UNVERIFIED
against a licence file, because no licence texts ship with any of these binaries** — the single
exception is `libjbig.so.0`, whose GPL notice is compiled into the binary and was read from it.
Where a library has a dual or exception-bearing licence, that is stated, because it changes the
obligation.

**`sidecar/ocr/linux-x64/lib/` — 53 files**

| File | Upstream project | Licence (upstream) | Class |
|---|---|---|---|
| `libtesseract.so.5` | Tesseract | Apache-2.0 | permissive |
| `liblept.so.5` | Leptonica | BSD-2-Clause | permissive |
| `libtiff.so.6` | libtiff | libtiff (BSD-like) | permissive |
| `libjpeg.so.8` | libjpeg-turbo | IJG / BSD-3-Clause / zlib | permissive |
| `libpng16.so.16` | libpng | PNG Reference Library License v2 | permissive |
| `libwebp.so.7`, `libwebpmux.so.3`, `libsharpyuv.so.0` | libwebp | BSD-3-Clause | permissive |
| `libgif.so.7` | giflib | MIT | permissive |
| `libopenjp2.so.7` | OpenJPEG | BSD-2-Clause | permissive |
| `libLerc.so.4` | LERC (Esri) | Apache-2.0 | permissive |
| `libdeflate.so.0` | libdeflate | MIT | permissive |
| `libz.so.1` | zlib | zlib | permissive |
| `libzstd.so.1` | Zstandard | BSD-3-Clause / GPL-2.0 dual | permissive (elect BSD) |
| `liblz4.so.1` | LZ4 | BSD-2-Clause (library) | permissive |
| `liblzma.so.5` | xz-utils liblzma | 0BSD / public domain | permissive |
| `libbz2.so.1.0` | bzip2 | bzip2 (BSD-like) | permissive |
| `libbrotlicommon.so.1`, `libbrotlidec.so.1` | Brotli | MIT | permissive |
| `libarchive.so.13` | libarchive | BSD-2-Clause | permissive |
| `libxml2.so.2` | libxml2 | MIT | permissive |
| `libicuuc.so.74`, `libicudata.so.74` | ICU | Unicode License (ICU) | permissive |
| `libexpat` *(linked in, not shipped separately on this RID)* | Expat | MIT | permissive |
| `libcrypto.so.3`, `libssl.so.3` | OpenSSL 3.x | **Apache-2.0** | permissive |
| `libcurl.so.4` | curl | curl (MIT-like) | permissive |
| `libnghttp2.so.14` | nghttp2 | MIT | permissive |
| `libpsl.so.5` | libpsl | MIT | permissive |
| `libssh.so.4` | libssh | **LGPL-2.1** | **weak copyleft** |
| `libkrb5.so.3`, `libk5crypto.so.3`, `libkrb5support.so.0`, `libgssapi_krb5.so.2`, `libcom_err.so.2` | MIT Kerberos 5 | MIT | permissive |
| `libkeyutils.so.1` | keyutils | **LGPL-2.1** | **weak copyleft** |
| `liblber.so.2`, `libldap.so.2` | OpenLDAP | OpenLDAP Public License (BSD-like) | permissive |
| `libsasl2.so.2` | Cyrus SASL | BSD-like (CMU) | permissive |
| `librtmp.so.1` | RTMPDump librtmp | **LGPL-2.1** | **weak copyleft** |
| `libgnutls.so.30` | GnuTLS | **LGPL-2.1-or-later** | **weak copyleft** |
| `libnettle.so.8`, `libhogweed.so.6` | Nettle | **LGPL-3.0-or-later / GPL-2.0-or-later dual** | **copyleft** |
| `libgmp.so.10` | GMP | **LGPL-3.0-or-later / GPL-2.0-or-later dual** | **copyleft** |
| `libtasn1.so.6` | libtasn1 | **LGPL-2.1-or-later** | **weak copyleft** |
| `libidn2.so.0` | libidn2 | **LGPL-3.0-or-later / GPL-2.0-or-later** | **copyleft** |
| `libunistring.so.5` | libunistring | **LGPL-3.0-or-later / GPL-2.0-or-later dual** | **copyleft** |
| `libp11-kit.so.0` | p11-kit | BSD-3-Clause | permissive |
| `libffi.so.8` | libffi | MIT | permissive |
| `libacl.so.1` | acl | **LGPL-2.1-or-later** | **weak copyleft** |
| **`libjbig.so.0`** | **JBIG-KIT 2.1, © 1995–2014 Markus Kuhn** | **GPL** — **VERIFIED from the shipped binary** | **STRONG COPYLEFT — see §2.1** |
| `libstdc++.so.6`, `libgcc_s.so.1`, `libgomp.so.1` | GCC runtime | **GPL-3.0 WITH GCC Runtime Library Exception** | copyleft with exception permitting proprietary use |

**`sidecar/ocr/linux-arm64/lib/` — 52 files.** The same set, with these differences: it additionally
ships `libssh2.so.1` (libssh2, **BSD-3-Clause**) and `libxxhash.so.0` (xxHash, **BSD-2-Clause**), ships
`libxml2.so.16` rather than `.so.2`, ships `libleptonica.so.6` rather than `liblept.so.5`, and does
**not** ship ICU. **`libjbig.so.0` (GPL) is present here too — VERIFIED from the binary.**

**`sidecar/ocr/macos-arm64/lib/` — 15 files.** `libtesseract.5`, `libleptonica.6`, `libtiff.6`,
`libjpeg.8`, `libpng16.16`, `libwebp.7`, `libwebpmux.3`, `libsharpyuv.0`, `libgif`, `libopenjp2.7`,
`libarchive.13`, `liblz4.1`, `liblzma.5`, `libzstd.1`, `libb2.1` (BLAKE2, CC0-1.0 / Apache-2.0 /
OpenSSL, **UNVERIFIED**). All permissive. **No GPL or LGPL component on this RID** — note in particular
that **no `libjbig` is present**, which is direct evidence that §2.1's option (a) is achievable, since
this RID already performs OCR without it.

**`sidecar/ocr/macos-x64/lib/` — 36 files.** The macOS arm64 set plus: `libLerc.4`, `libbz2`,
`libc++.1` (LLVM libc++, **Apache-2.0 WITH LLVM-exception**), `libcom_err.3.0`, `libcrypto.3`,
`libssl.3` (OpenSSL, Apache-2.0), `libcurl.4`, `libdeflate.0`, `libgssapi_krb5.2.2`, `libiconv.2`
(GNU libiconv, **LGPL-2.1**), `libicudata.78`, `libicuuc.78`, `libk5crypto.3.1`, `libkrb5.3.3`,
`libkrb5support.1.1`, `liblzo2.2` (LZO, **GPL-2.0-or-later** — **UNVERIFIED, and if confirmed it is a
second instance of §2.1 on macOS x64**), `libnghttp2.14`, `libomp` (LLVM OpenMP, Apache-2.0 WITH
LLVM-exception), `libpsl.5`, `libssh2.1`, `libxml2.16`, `libz.1`.

> **`liblzo2.2.dylib` must be checked before release.** LZO is dual-licensed: GPL-2.0-or-later for free
> use, or a paid commercial licence from oberhumer.com. It reaches the bundle through `libarchive`.
> If it is the GPL build — which a Homebrew-provisioned copy will be — macOS x64 has the same problem
> as §2.1 and the same two resolutions.

### 5.3 YARA-X

| Component | Version | Licence | Verification |
|---|---|---|---|
| `yara-x-cli` — shipped as `sidecar/yara/yara-macOS-arm64`, `yara-macOS-x86_64`, `yara-linux-x86_64`, `yara-linux-aarch64`, `yara.exe` | **1.19.0** (**VERIFIED** — `yara-macOS-arm64 --version` run against the shipped binary) | **BSD-3-Clause** (VirusTotal / Google) | Licence **UNVERIFIED** — no licence text ships with the binaries. §9 |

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
| **IBM Plex Sans** — `plex-sans-{400,500,600}.woff2` | **unknown — see §2.8** | **SIL OFL-1.1** | Copyright © IBM Corp. | Files **VERIFIED** present and referenced from `src/fonts.css`; version and licence text **UNVERIFIED** |
| **IBM Plex Mono** — `plex-mono-{400,500,600}.woff2` | **unknown — see §2.8** | **SIL OFL-1.1** | Copyright © IBM Corp. | as above |
| `src/report-template/src/assets/forensight-mark.png` | — | First-party ForenSight artwork | — | — |

The desktop GUI embeds the same two type families as TrueType:
`src/ForenSight.Gui/Assets/Fonts/IBMPlex{Sans,Mono}-{Regular,Medium,SemiBold}.ttf`. Same OFL-1.1
obligation; see §2.8.

**Both Chart.js and chartjs-chart-treemap are confirmed to ship**, not merely to be declared:
`src/report-template/src/main.js` imports from `"chart.js"` and
`src/modules/charts.js` imports `TreemapController, TreemapElement` from `"chartjs-chart-treemap"`,
and the built `template.html` contains the treemap code.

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
| 6 | **NSRL RDS release version** (§2.9) | Which RDS release produced `nsrl-modern-minimal.hashidx`. It is recorded nowhere in the repository | Record the exact release (e.g. `RDS_2026.09.1_modern_minimal`) both here and in the release notes, per `docs/manual/14-release-packaging.md` §4. **This is an evidentiary requirement, not only a licensing one**: an examiner asked in court how they know a file was benign must be able to name the data set and its date |
| 7 | **BIP-39 English wordlist** (§2.9) | Licence of `src/ForenSight.Modules/Resources/bip39-english.txt` | Establish the licence of the `bitcoin/bips` wordlist and record it, or regenerate the list from a source with clear terms |
| 8 | **IBM Plex version** (§2.8) | Which release of IBM Plex the `.woff2` and `.ttf` files came from | Re-derive from the `@fontsource` package versions used, or re-provision from a pinned release and record it. Add the OFL-1.1 text to the bundle regardless |
| 10 | **.NET 8 runtime pack licence and notices** (§3) | The licence and `THIRD-PARTY-NOTICES.TXT` of the runtime pack the publish actually embeds | Read `LICENSE.TXT` and `THIRD-PARTY-NOTICES.TXT` from the `Microsoft.NETCore.App.Runtime.<rid>` pack for the exact SDK used, and copy both into the bundle |
| 11 | **`K4os.Compression.LZ4` 1.3.8** (§4.1) | Package declares only a URL, no SPDX expression | Read the repository `LICENSE` at the 1.3.8 tag and record the result |
| 12 | **`RtfPipe` 2.0.7677.4303** (§4.2) | Package declares **no** licence information of any kind | Read the upstream repository's LICENSE at the matching version. If none can be established, replace or remove the dependency — it is reached only through MsgReader's RTF handling |
| 13 | **Tesseract / Leptonica licence texts** (§5.1) | No licence file ships with any of the five tesseract builds | Obtain `LICENSE` from the tesseract and leptonica releases matching each shipped build and place them in the bundle |
| 14 | **Tesseract version on four of five RIDs** (§5.1) | Only `osx-arm64` was executed | Run `tesseract --version` from the packaged folder on each target OS and paste the full output into §5.1 |
| 15 | **YARA-X version on four of five builds** (§5.3) | Only `yara-macOS-arm64` was executed | Run `--version` on each platform and record it. Binaries provisioned months apart should not be assumed identical |
| 16 | **YARA-X licence text** (§5.3) | No licence file ships with the binaries | Obtain the BSD-3-Clause `LICENSE` from the yara-x 1.19.0 release |
| 17 | **AVML licence text** (§2.7) | No MIT notice ships with the two AVML binaries | Obtain `LICENSE` from the AVML v0.20.0 release |
| 18 | **Every library in §5.2** | No licence texts ship with any OCR shared library. The licences named there are upstream-project licences, not licences read from the shipped artefacts | Provision each closure together with its licence files — the Debian/Homebrew copyright files for the exact package versions used are the practical source — and place them in the bundle. **Or** reduce the closure per §2.1 so that far fewer are needed |
| 19 | **`native/winram/` third-party content** (§2.7) | Whether the first-party driver and loader incorporate any third-party code (sample driver code, headers, an embedded crypto routine) | Review `native/winram/driver/`, `loader/` and `include/` for third-party origin and record anything found here |
| 20 | **`libb2` on macOS arm64** (§5.2) | BLAKE2 is variously CC0-1.0, OpenSSL and Apache-2.0 licensed | Determine which applies to the shipped build |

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
  GPL-2.0.txt                   only if §2.1(a) is not taken
  LGPL-2.1.txt                  only if §2.1(a) is not taken
  LGPL-3.0.txt                  only if §2.1(a) is not taken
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
  WRITTEN-SOURCE-OFFER.txt      only if §2.1(a) is not taken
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
Copyright (c) IBM Corp.                                             (IBM Plex Sans / Mono)
Copyright (c) 1995-2014 Markus Kuhn                                 (JBIG-KIT — GPL, see §2.1)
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
