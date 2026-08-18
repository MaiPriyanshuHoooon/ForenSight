# Gateway #7 amendment 3 — Magnet DumpIt for Windows as the Windows acquirer

Amends `ram-acquisition.md`, `ram-acquisition-windows-acquirer-amendment.md` (amendment 1 —
recommended **Option B**: sidecar provisioning + hash pinning, no embedded Windows acquirer) and
`ram-acquisition-leechcore-amendment.md` (amendment 2 — LeechCore/MemProcFS rejected, confirmed
Option B). **Status: awaiting approval. No code.**

## The decision this amendment researches

The user has decided to **drop WinPmem and LeechCore** and use **Magnet DumpIt for Windows** as the
Windows acquirer, provisioned via the USB sidecar (`acquirers/`) — never embedded. Redistribution
terms with Magnet are a separate, later negotiation the user will handle only if embedding is ever
pursued; nothing here requires it, because Option B ships nothing of Magnet's.

This document verifies DumpIt is actually sound, pins down its exact integration contract, and
either confirms or overturns the pick — it does not rubber-stamp it.

---

## 1. Is Magnet DumpIt for Windows actively maintained, and is it still the right tool name?

| Question | Finding | Source |
|---|---|---|
| Current distribution point | **`magnetforensics.com/resources/magnet-dumpit-for-windows/`** — live and listed on the current Free Tools index (`magnetforensics.com/free-tools/`, fetched 2026-08-18) alongside 11 other named free tools including **Magnet RAM Capture** (separate tool, `MRC.exe`) and **Magnet Process Capture** (separate tool). DumpIt is its own entry, not folded into either. | [Free Tools](https://www.magnetforensics.com/free-tools/), [DumpIt for Windows](https://www.magnetforensics.com/resources/magnet-dumpit-for-windows/) |
| Folded into Magnet RESPONSE? | **No — confirmed distinct.** RESPONSE (announced 2023-03-14) is a broader IR-collection tool that says it uses **"built-in Comae RAM capture functionality"** internally — i.e. it embeds the same Comae/DumpIt engine as a component of a bigger collector — but DumpIt for Windows remains separately downloadable and is not deprecated in its favor. | [Magnet RESPONSE blog](https://www.magnetforensics.com/blog/magnet-response-new-free-tool-for-ir-investigations/) |
| Version / release identifier | The free-tool release (post-Comae-acquisition, ARM64-capable rewrite) shipped **2023-01-17**, tagged `Comae-Toolkit-v20230117` in third-party tool-index metadata. **No public changelog with a current version number was found** — the product page carries no visible version string. This is a real gap: confirm the actual file version from the downloaded binary's own Properties → Details tab once it is on the sidecar. | [dfir.training](https://www.dfir.training/dfirtools-cat/magnet-dumpit-for-windows), [MAGNET DumpIt announcement](https://www.magnetforensics.com/blog/magnet-dumpit-for-windows-magnet-dumpit-for-linux-now-available/) |
| Evidence of ongoing maintenance | Still live on the current free-tools page (checked today); still the backend RESPONSE (2023) references; still the tool Eric Zimmerman's actively-maintained `KapeFiles` repo ships **two** modules for (`DumpIt_Memory.mkape` for x86/x64, `DumpIt_Memory_ARM.mkape` for ARM64), both at module version 1.2, author Doug Metz, in the `master` branch. **No evidence of deprecation.** | [KapeFiles/DumpIt_Memory.mkape](https://github.com/EricZimmerman/KapeFiles/blob/master/Modules/Apps/DumpIt_Memory.mkape), [KapeFiles/DumpIt_Memory_ARM.mkape](https://github.com/EricZimmerman/KapeFiles/blob/master/Modules/Apps/DumpIt_Memory_ARM.mkape) |
| Lineage (why two "DumpIt"s exist online) | **Critical disambiguation the research turned up.** Search results and cheat sheets mix two different binaries under the same name: (1) the **legacy Comae/MoonSols DumpIt** (2011–2017, `v1.3.2.20110401` through `v3.0.20171228.1`, signed **`MoonSols SARL`**, x86/x64 only, embeds `win32dd`/`win64dd` driver resources, documented `/O`, `/T RAW`, `/Y` switches) — this is what most blog posts and GitHub mirrors (`h4sh5/DumpIt-mirror`, `gus33000/DumpIt`) actually document; and (2) the **current "MAGNET DumpIt for Windows"** (2023+, x86/x64/**ARM64**, ".dmp"-only per the official product page). ARM64 support did not exist in the legacy driver, so the ARM64-capable build **is** a materially different binary, not just a rebrand. Do not trust a pre-2023 blog's exact switch list as gospel for the current binary — it is directionally right (confirmed independently by KAPE below) but must be re-verified against the actual downloaded exe's `/?` output. | [Hybrid Analysis legacy sample (MoonSols SARL signer)](https://hybrid-analysis.com/sample/384e5f8ce76257bd2a4fa21e8e99741c4cd0794890611bf9db10091b12393fbc/590396c6bb80bb764857beb1), [Magnet DumpIt for Windows product page](https://www.magnetforensics.com/resources/magnet-dumpit-for-windows/) |

**Verdict on Q1:** Actively distributed and cross-referenced by Magnet's own newer tooling and by the DFIR community's most actively-maintained module repo (KapeFiles). Not deprecated. The one real gap is a missing public version/changelog trail — flagged for host verification, not a blocker.

---

## 2. Driver signing and hardened-Windows-11 loadability — the load-bearing question

This is exactly where WinPmem died (Amendment 1). The honest answer here is **we do not have a
confirmed current data point either way**, and that gap must be stated plainly rather than assumed
away.

| Sub-question | Finding | Confidence |
|---|---|---|
| Does DumpIt use a kernel driver at all? | **Yes.** Every source — the official product page ("operates in kernel mode"), the legacy sample's embedded `win32dd`/`win64dd` PE resources, and LeechCore's own wiki (`Device_DumpIt`, driver id `dumpit`, "requires Administrator elevation... elevated mode") — agrees DumpIt reads physical memory via a loaded kernel-mode driver, not a documented Windows API. There is no userspace path (consistent with the base gateway's §0 finding that no such path has existed since XP SP1/Server 2003 SP1). | High |
| Who signs the current (2023+) driver? | **Not confirmed independently.** The legacy 2011–2017 binary was signed `MoonSols SARL` (via GlobalSign CodeSigning CA-G2). Magnet's **other** free memory tool, **Magnet RAM Capture**, ships a driver signed **`Magnet Forensics Inc.`** (`MagnetRAMCapture.sys`, confirmed via a threat-intel writeup, see §4 below) — so Magnet does sign its own drivers under its own corporate cert for at least one sibling tool. It is reasonable but **unconfirmed** that the current DumpIt driver is now signed `Magnet Forensics Inc.` rather than still `MoonSols SARL`/`Comae Technologies` — **this must be read directly off the downloaded binary's embedded driver resource** the same way Amendment 1 did for WinPmem (`winpmem save`, inspect signer + `NotAfter`). | **Unverified — real-host action item** |
| Is it on Microsoft's vulnerable-driver blocklist? | Not found in any blocklist changelog, CVE database, or forum search performed for this amendment. Absence of evidence is not evidence of absence — Microsoft's blocklist is not fully public and updates via Windows Update independent of driver vendor announcements. | **Unverified — real-host action item** |
| Does it load on Windows 11 24H2/25H2 with HVCI/VBS/Smart App Control on? | **No 2025–2026 report found, positive or negative**, despite targeted searches for "DumpIt Windows 11 24H2 HVCI/VBS blocked" and forum/community threads. This is a **genuine unknown**, not a quiet confirmation — the same class of blind spot that let WinPmem ship undetected until Amendment 1's real-host run. | **Unverified — real-host action item, HIGHEST PRIORITY** |
| Does a sibling Magnet-signed driver have a bad reputation with EDR/AV? | **Yes, and this is a new risk this amendment surfaces.** `MagnetRAMCapture.sys` — Magnet Forensics Inc.-signed, validly signed, not expired — was the driver **Lorenz ransomware operators loaded to bypass EDR** and dump credentials from a victim host (first documented case of this specific technique with this specific driver). The driver is dropped next to the executable with a **`.tmp` extension** at runtime. This means: (a) a legitimately-signed Magnet driver has a **documented LOLDriver-style abuse history**, which (b) materially raises the odds that EDR/AV on a real target machine will flag, quarantine, or block a Magnet memory-acquisition driver **specifically because it has been weaponized before** — independent of whether Microsoft's OS-level blocklist catches it. This is a distinct risk from "is it Microsoft-blocklisted" and must be checked separately on the real host (does Defender/any installed EDR alert or block on load). | Confirmed for the **sibling** tool; DumpIt's own driver reputation is unconfirmed but the risk class applies |

**Sources:** [LeechCore wiki — Device_DumpIt](https://github.com/ufrisk/LeechCore/wiki/Device_DumpIt), [Arctic Wolf — Lorenz abuses Magnet RAM Capture](https://arcticwolf.com/resources/blog/lorenz-ransomware-getting-dumped/), [Hybrid Analysis legacy DumpIt sample](https://hybrid-analysis.com/sample/384e5f8ce76257bd2a4fa21e8e99741c4cd0794890611bf9db10091b12393fbc/590396c6bb80bb764857beb1)

**This is the single most important open item in the whole amendment.** Nothing found here says DumpIt is blocked the way WinPmem was proven blocked — but nothing found here says it loads cleanly either. §6 below lists the exact real-host checks needed before this can be called resolved.

---

## 3. Exact CLI contract

Two independent sources converge on the same current syntax, which is the strongest confirmation
available without running the binary ourselves:

| Source | Command | Notes |
|---|---|---|
| KAPE module (x86/x64), actively maintained, `master` branch | `DumpIt.exe /O <destinationDirectory>\memdump.dmp /Q` | Module v1.2, author Doug Metz |
| KAPE module (ARM64), same repo | `DumpIt_arm.exe /O <destinationDirectory>\memdump.dmp /Q` | Same syntax, renamed binary per-arch |
| Legacy Comae-era docs (iblue.team, jaiminton DFIR cheat sheet) | `DumpIt.exe /O <location>` (crash dump, default) or `DumpIt.exe /O <location>\mem.raw /T RAW` (legacy raw) | **Pre-2023 binary** — `/T RAW` is not confirmed present in the current ARM64-capable build; the current product page advertises crash-dump output only |

| Flag | Meaning | Confidence |
|---|---|---|
| `/O <path>` | Output file path (full file path, not just a directory — both KAPE modules pass a filename, `memdump.dmp`) | High — two independently-maintained KAPE modules agree |
| `/Q` | Quiet/non-interactive mode (suppresses the interactive Y/N prompt) | High — same two sources agree |
| `/T RAW` | Legacy raw-format output instead of crash dump | **Unconfirmed on the current binary** — only attested in pre-2023 documentation of the MoonSols/Comae-era exe |
| `/accepteula` | **Does NOT belong to DumpIt.** This flag belongs to the *sibling* tool **Magnet RAM Capture** (`MRC.exe /accepteula /go <path> /silent`, confirmed via the KAPE `MagnetForensics_RAMCapture.mkape` module). An earlier search result conflated the two tools' switches — corrected here. Whether DumpIt has its own EULA-accept flag is unconfirmed; `/Q` may already suppress any such prompt, or a EULA dialog may still require a one-time interactive accept. | **Must be checked on host** |

**Exit codes / stdout-stderr:** not documented anywhere found. Must be captured empirically (`echo %ERRORLEVEL%` after a real run) the same way Amendment 1 did for WinPmem (`could not start service: This driver has been blocked from loading` on stderr, non-zero exit).

**What files it creates, and where — the zero-footprint-relevant part:**

| Artifact | Location | Source confidence |
|---|---|---|
| The memory image itself | Wherever `/O` points; **defaults to the current working directory if `/O` is omitted** | High (iblue.team, jaiminton cheat sheet, both pre- and confirmed-consistent-with post-2023 behavior) |
| A metadata **`.txt`** sidecar | Same directory as the image — contains machine name, UTC acquisition timestamp, and a **SHA-256 of the dump file that DumpIt itself computes** | Medium — attested for the pre-2023 binary; presence/format in the current binary **unconfirmed**, but if true this duplicates our own `ImageHasher.WriteSidecarsAsync` hash and the two must be reconciled or one suppressed, not silently left to disagree |
| The extracted driver | **Unconfirmed exact path for DumpIt specifically.** The sibling tool (Magnet RAM Capture) drops its driver **next to the executable** with a `.tmp` extension at runtime (confirmed, Arctic Wolf). DumpIt's legacy binary embeds `win32dd`/`win64dd` as PE resources and must extract them somewhere to load them — a temp path search turned up only generic "Cannot extract driver" / "Driver is not found" error strings, not a confirmed path. **Must be captured on the real host** (Process Monitor or a before/after `dir` of `%TEMP%` and the exe's own directory across a run) — this directly determines whether DumpIt writes to the *target's* `%TEMP%` (a target-disk write, in tension with our read-only pillar the same way our own extraction discipline already handles for AVML/WinPmem) or only to the sidecar/output working directory we control via CWD. | **Unverified — real-host action item** |
| Driver SCM service | **Unconfirmed whether DumpIt registers a persistent SCM service the way WinPmem's `winpmem` service did (Amendment 1 finding `#7-1`, a phantom service left pointing at a deleted `.sys`).** No source found confirms or denies cleanup behavior for DumpIt specifically. **Assume the same defect until proven otherwise** — the real-host run must include a `sc query` / registry check under `HKLM\SYSTEM\CurrentControlSet\Services` before and after a capture, exactly as Amendment 1 did for WinPmem. | **Unverified — real-host action item, assume-guilty** |

**If the syntax cannot be fully confirmed from docs (it cannot, entirely) — what must be run on the host:** `DumpIt.exe /?` (or launching with no args, since the legacy binary's interactive mode shows a menu) to enumerate every current flag, cross-checked against the `/O ... /Q` contract above.

---

## 4. Output format and what we hash

| Aspect | Finding |
|---|---|
| Default format (current binary) | **Microsoft crash dump (`.dmp`)** — the official product page markets this exclusively ("generates full memory crash dumps... interoperable with WinDbg, Comae Platform"), and both current KAPE modules write to `memdump.dmp`. This is a **change from WinPmem's raw output** in the existing `WindowsSpec()` — the base gateway's Q2 (`ram-acquisition.md` §6) locked "Windows = raw/`.mem` (padded)" against a WinPmem assumption; **that locked answer needs revisiting for DumpIt**, since a crash dump is not a raw padded physical image (it has Microsoft's own header/structure, though it is still directly Volatility/Rekall/WinDbg-consumable and is arguably the more industry-standard format per current DFIR guidance found in this research — several sources say analysts are steered *toward* crash-dump over raw for the extra metadata it carries). |
| Legacy raw mode | Possibly still available via `/T RAW` on the current binary — **unconfirmed**, flagged above. |
| `.json` metadata sidecar | Not found — the metadata sidecar attested for the legacy binary is a **`.txt`** file, not JSON, and its presence on the current binary is itself unconfirmed. |
| What ForenSight should hash | **The persisted `.dmp` file at the `/O` path** — same pattern as today's `MemoryAcquirerRunner` (`ImageHasher.HashFileAsync` over the file the acquirer wrote, after exit, never a second read of anything else). If DumpIt's own `.txt` sidecar with its own SHA-256 turns out to exist on the current binary, **do not treat it as authoritative** — compute and record our own streaming SHA-256/MD5 exactly as we do for AVML/WinPmem today (Q4, LOCKED in the base gateway), and if DumpIt's self-reported hash disagrees, that disagreement itself is a footprint-log-worthy fact, not something to paper over. |

---

## 5. Driver service cleanup

**Unconfirmed, must be assumed defective until the real-host run proves otherwise.** No source
found confirms DumpIt uninstalls its SCM service/unloads its driver on exit. Amendment 1's finding
`#7-1` (WinPmem leaves a phantom `winpmem` service pointing at an already-deleted `.sys`) is the
exact shape of defect to check for. Regardless of what the real-host run finds, `MemoryAcquirerRunner`
must still perform its own explicit `sc.exe delete <service>` / driver-unload cleanup in a `finally`
and disclose load **and** unload timestamps — the same remediation Amendment 1 already mandated
"regardless of which option is chosen." This is not new work; it is the same discipline, now applied
to DumpIt's (currently unknown) service name instead of `winpmem`.

---

## 6. Licence/EULA

| Point | Finding |
|---|---|
| Governing document | Magnet Forensics' End User License Agreement, published at `magnetforensics.com/legal`, currently at version `20251223` (`Magnet-Forensics-EULA-Version-20251223-web.pdf`). Prior versions found dated `20231001`, `20250212`, `20250623` — the EULA is revised regularly. |
| Free-tools clause | The DumpIt download page states plainly: *"By downloading Free Tools software from Magnet Forensics you agree that your use of the software is governed by the End User License Agreement."* Free-for-use is confirmed by this clause and by the tool being listed with a bare "download" call-to-action, no purchase step. |
| Redistribution terms | **Still unresolved, same as Amendment 1 and 2 both already found.** The current EULA PDF is **encrypted** (`AESV3`, confirmed independently in this research pass — `textutil`/automated text extraction returns only encrypted PDF object streams, no readable clauses) and did not yield readable redistribution language via any fetch method tried. This is not a new limitation; it is the third time this exact document has resisted automated reading. **A direct human read of the PDF (it opens fine in a normal PDF viewer — the encryption blocks bulk/automated text extraction, not viewing) or a direct question to Magnet is required**, unchanged from Amendment 1's and 2's open item. |
| Why this is moot for Option B | The distinction the user should register precisely: **"free to use" and "free to redistribute" are different clauses, and Option B (sidecar-provisioned, never embedded) only needs the first one.** ForenSight ships nothing of Magnet's — no binary, no driver, no resource — inside the product or on the USB by default. The operator downloads their own copy directly from Magnet under their own acceptance of the EULA, exactly as they would to use DumpIt standalone; ForenSight only hash-pins and subprocess-invokes what the operator already placed on their own media. This requires **zero permission from Magnet**, unlike embedding, which would require reading and likely negotiating the redistribution clause the encrypted PDF still hides from us. |

---

## 7. Fallback candidates, briefly

| Tool | Signing status | Redistribution |
|---|---|---|
| **Belkasoft Live RAM Capturer** | Free kernel-mode tool with signed 32-bit/64-bit drivers, actively distributed by Belkasoft; no reports found of it being on the Microsoft blocklist. | Free to use; redistribution terms not published as fetchable text — unverified, same status Amendment 1 already recorded. |
| **FTK Imager memory capture** | Loads its own driver via AccessData/Exterro's signing; long-established, court-tested; no specific 2025–2026 HVCI-block reports found in this pass. | Bundled with the free FTK Imager tool, itself EULA-gated; redistribution unverified, not researched further here (out of scope — the user did not ask to swap to it). |
| **Magnet RESPONSE** | Uses the same underlying "Comae RAM capture functionality" as DumpIt internally, so inherits whatever DumpIt's driver situation is — not an independent fallback, it is DumpIt wearing a bigger IR-collection wrapper. | Same free-tools EULA as DumpIt. |

None of these change the recommendation below; they are noted per the task's request in case §2's
open HVCI question resolves badly on the real host.

---

## Standard gateway steps

### Industry standard (step 1)

| Tool | Windows memory approach | What it means for us |
|---|---|---|
| **Magnet OUTRIDER** | Still does not bundle a memory acquirer (unchanged from Amendment 1) — keeps RAM capture in the separate free-tools line, of which DumpIt is the current standalone member. | Choosing DumpIt as the sidecar-provisioned acquirer is **literally what OUTRIDER's own vendor ships as the separate tool** — this is now the closest possible parity, not an approximation of it. |
| **KAPE** | Ships no acquirer; the community-maintained `KapeFiles` repo has **two live, actively-maintained modules that invoke DumpIt** by exactly the `/O ... /Q` contract this amendment documents. | KAPE is the strongest available real-world confirmation of DumpIt's current CLI contract, independent of Magnet's own sparse documentation. |
| **Velociraptor** | Historically ships its own signed driver, hit the same signing/blocklist pressure noted in Amendment 1 — unchanged. | Reinforces: owning a driver is a continuous cost; sidecar-provisioning someone else's court-tested one avoids that cost regardless of which specific tool is chosen. |
| **FTK Imager / EnCase** | Bundle vendor-signed acquirers under a commercial licence — unchanged. | Only viable with a vendor relationship, which is exactly the redistribution step Option B avoids needing. |

### Open-source baseline (step 2)

- **AVML** (Linux) — unaffected by this amendment, MIT, no kernel module on most kernels; unchanged.
- **LeechCore/`Device_DumpIt`** — Ulf Frisk's own tooling documents a `dumpit` backend that literally shells out to `DumpIt.exe /LIVEKD /A MemProcFS.exe` under an elevated launcher — a *third* independent confirmation that DumpIt is treated by the open-source ecosystem as the standard Windows physical-acquisition primitive to wrap, not reinvent (same delegation pattern Amendment 2 already established for WinPmem/AVML).
- **MemProcFS** — unchanged from Amendment 2: analysis-only, belongs to a future Lab-mode gateway, not this one.

### Magnet OUTRIDER cross-reference (step 3 — carries the most weight)

OUTRIDER's own vendor (Magnet) ships **exactly the free tool this amendment recommends** as its
standalone acquisition offering. There is no longer any daylight between "what OUTRIDER's ecosystem
does" and "what ForenSight is proposing to sidecar-provision" — DumpIt for Windows *is* Magnet's
answer to "how does a triage-first tool acquire RAM without embedding a driver of its own," delivered
as a separate, EULA-gated, operator-fetched download. Adopting it via Option B is the single closest
parity move available across all three amendments to this gateway.

---

## Options

### Option A — Embed DumpIt inside ForenSight

Bundle the DumpIt binary (and its driver resources) as an embedded resource, matching the pattern
`WindowsSpec()` currently uses for WinPmem.

- ❌ Requires resolving the still-encrypted, still-unread EULA's redistribution clause — the exact
  blocker Amendment 1 hit for WinPmem's Apache-2.0 claim (which turned out to be *unverifiable*
  provenance, not a real Apache-2.0 grant) and Amendment 2 confirmed applies identically to any
  vendored acquirer.
- ❌ Ties ForenSight's release cadence to Magnet's opaque, versionless free-tool page — no changelog
  to track means no way to know when to re-vendor a fixed build.
- ❌ Repeats the exact provenance mistake that produced Amendment 1 in the first place: shipping a
  third party's signed driver under an unverified licence claim.

### Option B — Sidecar provisioning + hash pinning, DumpIt as the pinned tool (RECOMMENDED — extends Amendment 1's Option B)

No change to the *shape* of the decision Amendment 1 and 2 already locked — only the *tool name*
changes, from WinPmem to DumpIt. The operator downloads DumpIt for Windows directly from Magnet
under their own EULA acceptance, places it under `acquirers/` on the sidecar per the layout below,
and `MemoryAcquirerRunner` hash-pins and subprocess-invokes it exactly as it already does for AVML.

- ✅ **Zero redistribution exposure**, unchanged reasoning from Amendment 1: a pinned hash is a fact
  about a file, not the file.
- ✅ **Zero cost**, and arguably better parity than WinPmem ever offered — many LE labs already hold
  Magnet AXIOM/AXIOM Cyber licences and are already comfortable with Magnet's free-tools line.
- ✅ The provenance question this amendment's §2 leaves open (signer identity, HVCI behavior) is
  **exactly the kind of fact a hash-pinned, host-verified manifest entry is built to record and
  re-check on every run** — Option B does not require the question to be answered today, only
  before the manifest entry is finalized.
- ✅ Reuses 100% of the already-built machinery: `AcquirerSpec`, sidecar fallback, capacity check,
  hash-on-write, purge-in-finally.
- ❌ Still no RAM capture out of the box — unchanged from today's situation, not a regression.
- ❌ §2's HVCI/blocklist/EDR-detection question is **genuinely open** and must be closed by a real
  Windows-host run before this can be called done, not merely "less risky than WinPmem was."

### Option C — Drop kernel-mode acquisition entirely

Unchanged from Amendment 1: keep only the labeled PARTIAL minidump consolation plus Linux AVML.

- ✅ No driver, no licence question, no blocklist risk at all.
- ❌ Abandons full physical RAM capture on Windows permanently — still the worst outcome of the
  three, unchanged.

## Recommended: **Option B, with DumpIt as the pinned tool**

DumpIt is the closest available parity with OUTRIDER's own vendor, is independently attested by two
actively-maintained KAPE modules with a converging CLI contract, costs nothing, and requires zero
redistribution permission under the sidecar model — the same reasoning that made Option B correct for
WinPmem applies undiminished to DumpIt, and DumpIt additionally removes the specific provenance
problem (unverifiable "Apache-2.0" claim over an actually-Binalyze-signed driver) that triggered
Amendment 1 in the first place. **This recommendation is conditional, not unconditional**: §2's HVCI/
Smart-App-Control loadability question and §3–5's file-footprint/service-cleanup questions are
real gaps, not settled facts, and must close via a real-host run before this module can be built.

---

## 8. What the user must download and where to put it

| Item | Value |
|---|---|
| Package to download | **Magnet DumpIt for Windows** (free tool, not Magnet RAM Capture, not Magnet Process Capture — three different downloads on the same page family) |
| Download page | `https://www.magnetforensics.com/resources/magnet-dumpit-for-windows/` |
| Architecture variants | x86, x64, ARM64 — mirror the Linux `LinuxSpec()` pattern: pick the sidecar file by `RuntimeInformation.ProcessArchitecture` of the **process being run on the target machine**, not the dev host |
| Sidecar destination (proposed, mirrors `acquirers/avml`, `acquirers/avml-aarch64`) | `acquirers/DumpIt_x64.exe`, `acquirers/DumpIt_x86.exe`, `acquirers/DumpIt_arm64.exe` |
| SHA-256 pin | **Cannot be computed or written into the signed acquirer manifest until the operator has actually placed a copy on disk** — unlike AVML/WinPmem (embedded, hash known and pinned at build time), DumpIt is never embedded, so its manifest entry can only be populated at *provisioning* time, by the person setting up the sidecar hashing the exact file they downloaded and recording that hash into the signed manifest (`Licensing.AcquirerManifest`) before the sidecar ships. This is a provisioning-workflow gap the future C# architecture plan must design for — it does not exist for the currently-embedded acquirers. |
| EULA | Accepted by the operator directly with Magnet at download time; ForenSight neither displays nor needs to display Magnet's EULA, since it never redistributes the file. |

---

## 9. `WindowsSpec()` shape (spec, not code — mirrors `LinuxSpec()`'s architecture-selection pattern)

Replaces the current WinPmem-based `WindowsSpec()` in `RamAcquisitionModule.cs`. Field-by-field,
against the existing `AcquirerSpec` record:

| Field | Proposed value | Rationale |
|---|---|---|
| `Os` | `HostOs.Windows` | unchanged |
| `Mechanism` | `"Magnet DumpIt for Windows — own signed .sys driver, SCM-loaded (kernel-mode physical read); SIDECAR-PROVISIONED ONLY, never embedded (Amendment 1 Option B) — operator supplies their own EULA-accepted copy"` | Matches the honesty standard Amendment 1 set after the "WinPmem (Apache-2.0)" mislabel — this string must not claim a licence or signer we have not verified for the actual file present |
| `Format` | `"Microsoft crash dump (.dmp)"` | Per §4 — supersedes the base gateway's Q2 "Windows = raw" answer, which was written against WinPmem; needs a formal re-lock, not a silent carry-forward |
| `EmbeddedResourceName` | A deliberately non-existent resource name (e.g. `"ForenSight.Modules.Resources.__no_embedded_dumpit__"`), or an equivalent explicit "not embedded" sentinel — `ResolveAcquirer` already falls through to the sidecar path when the embedded lookup misses, so this requires **no runner code change**, only a spec value that never resolves | Reuses existing fallback machinery exactly as Amendment 1 flagged it already does |
| `SidecarRelativePath` | `Path.Combine("acquirers", ArchSuffixedName)` where `ArchSuffixedName` is `DumpIt_x64.exe` / `DumpIt_x86.exe` / `DumpIt_arm64.exe` selected by `RuntimeInformation.ProcessArchitecture`, mirroring `LinuxSpec()`'s `arm ? "avml-aarch64" : "avml"` selection exactly | Same pattern already proven for Linux; Windows ARM64 devices (Surface Pro X-class) are real evidence now, same reasoning `LinuxSpec()`'s doc comment already gives for Linux |
| `ImageFileName` | `$"memory-{DateTimeOffset.UtcNow:yyyyMMddTHHmmssZ}.dmp"` | `.dmp` extension matches the confirmed current output format, not WinPmem's `.raw` |
| `LoadsKernelCode` | `true` | unchanged — still a driver load, still the module's irreducible footprint |
| `SupportsCompression` | `false` | No compression capability confirmed for DumpIt's crash-dump output; same posture as the current WinPmem spec's raw-format reasoning (hard-refuse on insufficient space rather than claim a compression path that may not exist) |
| `BuildArgs` | `(dest, _) => new[] { "/O", dest, "/Q" }` — **verified against two independently-maintained KAPE modules (§3), not yet against the real binary's own `/?` output** | Cannot be marked "verified against the embedded binary's own help output" the way `LinuxSpec()`/the current `WindowsSpec()` comments are, because there is no embedded binary to interrogate at build time — the comment on this field must say "verified via KAPE cross-reference; PENDING real-host confirmation" until that run happens, exactly the gap §6 below exists to close |

---

## 10. What can only be settled by running it on the real Windows VM

1. **Does the current DumpIt driver load at all** on the test host, with default Windows 11
   settings and with HVCI/VBS/Smart App Control on — the single highest-priority unknown in this
   whole amendment (§2).
2. **Who signs the current driver** and what the certificate's `NotAfter`/issuer chain is — read via
   the same `winpmem save`-style extraction Amendment 1 used, adapted to DumpIt's resource layout.
3. **`DumpIt.exe /?`** (or the interactive menu if no `/?` exists) to enumerate the actual current
   flag set and confirm `/O`/`/Q` plus check for `/T RAW` and any EULA-accept flag.
4. **Exact exit codes and stderr/stdout text** on success, on a blocked-driver failure, and on an
   unelevated run.
5. **Where the driver is extracted to before load** (target `%TEMP%`? next to the exe? the sidecar
   working directory we control?) — determines whether DumpIt itself writes to the target's
   persistent disk the way our own extraction discipline is built to avoid.
6. **Whether a `.txt` metadata sidecar is actually produced** by the current binary, its exact
   filename, and whether its self-reported SHA-256 agrees with our own streaming hash.
7. **Whether an SCM service is registered and whether it is removed on exit** (the WinPmem `#7-1`
   defect, assumed present until disproven).
8. **Whether any installed EDR/AV on the test host flags, quarantines, or blocks the driver** —
   informed by, but distinct from, the Microsoft OS-level blocklist question, given the sibling
   tool's (Magnet RAM Capture's) documented abuse history (§2).
9. **The current file version** (Properties → Details) of the downloaded binary, since no public
   changelog was found to confirm one independently.

None of these can be resolved by further web research — they require the actual binary on the actual
test Windows 11 host, the same discipline Amendment 1 already applied to WinPmem and this project's
own Real-Host Verification Gate requires for every OS-specific collector.

---

> Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
