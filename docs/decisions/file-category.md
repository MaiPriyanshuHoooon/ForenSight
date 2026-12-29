# Gateway Review #3 — File Category Scanner

> **Type:** Planning.md §0.1 Mandatory Gateway Architectural Gate
> **Module:** `File Category Scanner` (parent — Planning.md §7, line 239–240)
> **Status:** ✅ APPROVED by user 2026-07-17 — Option C (Hybrid: embedded JSON catalog w/ Lab-Mode external override + single-pass targeted parallel walk + magic-number confirm on name/path candidates only). §5 decisions are now LOCKED.
> **Scope (§7):** Cryptocurrency wallet files · cloud-sync folders (OneDrive/Dropbox/Google Drive/iCloud/Box) · encryption + anti-forensics traces · dark-web / P2P / VPN / messaging / gaming / virtual-machine app traces. **Filename / path / signature based, fast** — this is a *targeted filesystem-walk categorizer*, not a content analyzer.
> **Nature:** cross-platform parent (`/modules/crossplatform`) driving a shared enumeration engine + a per-OS path/glob catalog, unified behind one registry entry. Collector emits **facts only** — "a file matching catalog rule X exists at path Y with metadata Z." No scoring, no risk verdict (the analyzer layer does that per §6/§6.1). Co-presence correlation ("Tor + a wallet + a VPN + an eraser = elevated risk") is **analyzer territory, not this collector's.**

This review inherits the template and locked decisions of Gateway #1 (`os-artifacts-metrics.md`) and Gateway #2 (`browser-artifacts.md`) — specifically the Windows raw-volume-read discipline for no-`atime` reads, the OUTRIDER normal-vs-admin elevation split, the macOS TCC / Full Disk Access handling, and the "facts only, analyzer scores" separation. Where this module diverges, it says so explicitly.

---

## 0. Framing — why file-category scanning is a different problem shape

Gateways #1 and #2 were **point-read** problems: a known, small set of hives / SQLite DBs at known paths, parsed in place. File Category Scanner is the first **enumeration** problem in the tool — the evidence is not a fixed store, it is "does any file matching one of N categories exist anywhere in the high-value tree, on any mounted volume including removable media." That inverts the dominant risk:

- Gateways #1/#2: risk was *how do we read a locked file without mutating it.*
- Gateway #3: risk is **speed and footprint of the walk itself** — Planning.md §1/§7.1 sets an Outrider-class target of **500 GB in minutes, never a sequential full-disk crawl**. The design lives or dies on enumeration strategy, not on parsing.

Three structural facts drive the whole design:

1. **It is a walk, and the walk is the cost.** The catalog match per file is cheap (string/glob). The expensive part is touching the filesystem. §7.1 is explicit: target high-value locations via `Directory.EnumerateFiles` + aggressive `Parallel.ForEachAsync`; never crawl the whole disk linearly. KAPE reaches the same conclusion from the other side — its target engine prefers a **single regex pass of the filesystem over one pass per file-mask** (Kroll's own 0.9.2 guidance). Our enumeration must be single-pass-per-root and parallel.

2. **Detection is deliberately shallow — filename / path / location, with an optional magic-number confirm.** The scope line says "filename/signature based, fast." This is **not** content analysis. We match on the *name and location* of a file (`wallet.dat` under `%APPDATA%\Bitcoin\`, a `Tor Browser` directory on the Desktop, a `VeraCrypt` install dir) and, only for the handful that already matched, optionally verify the file's **magic-number header** (is `wallet.dat` actually a Berkeley-DB/SQLite file). We never read whole file bodies, never compute entropy, never hash the payload here.

3. **This module has a hard boundary with §9 Encryption — and it must be stated up front.** The parity checklist row "Crypto wallet / encrypted file detection" is shared between this module (§7) and Encryption (§9). The boundary:

   | Question | Owner |
   |---|---|
   | "Does a file named/located like a known wallet or wallet-app exist here?" | **This module** (name/path/location) |
   | "Is VeraCrypt / a Tor Browser / an eraser *installed* here?" (app trace by name) | **This module** |
   | "Is *this arbitrary unclassified blob* an encrypted container?" (Shannon entropy > 7.7, no compressed-magic header) | **§9 Encryption** |
   | "Is this volume BitLocker/FileVault/VeraCrypt full-disk-encrypted?" (FDE) | **§9 Encryption** |
   | "Is the `FileAttributes.Encrypted` / EFS bit set? Is a ZIP's encryption bit set?" | **§9 Encryption** |

   Rule of thumb: **this module answers "what is this file, by name and place" — §9 answers "is this content encrypted, by math."** A wallet file is often itself encrypted, but *finding it by name/location* is File Category; *deciding an unknown blob is a cipher-container by entropy* is §9. We flag this boundary to the report so the two modules' hits reconcile instead of double-counting.

Per §6.1, this module's output is a mix: the *presence* of a cloud-sync folder or a gaming app is **System Context Metrics** (baseline); a Tor Browser plus a wallet plus an anti-forensics eraser co-located is a **Threat Anomaly** — *but only after the analyzer scores the co-presence.* The collector hands over categorized facts and stops.

---

## 1. Industry Standard — how tier-one tools do file-category / app-trace triage

**Magnet OUTRIDER** (primary analog, full treatment in §3). OUTRIDER ships a **preprogrammed, turnkey category catalog** and, on-scene, counts and displays hits per category as it scans. Its "Supported Applications" documentation enumerates exactly the categories in our §7 scope — dark web, P2P, cloud storage, encryption, anti-forensics, gaming, messaging, virtual machine, VPN, and cryptocurrency apps and files — plus a **built-in file collection** for cryptocurrency wallets, keys, and recovery files. It is a *turnkey, list-driven categorizer that runs in minutes from portable media* — a near-exact spec for this module. The heavy reconstruction (parsing a wallet's transaction history, decrypting a container) is AXIOM's job, not OUTRIDER's — same triage-vs-lab split we inherit.

**KAPE (Targets model — the direct architectural prior art).** KAPE's `.tkape` **Targets** are declarative **category → path/glob mappings**: each target has a `Category` field ("Apps", "P2P", "Persistence", …), a `Path` (always a directory, no wildcards), an optional `FileMask` (glob, or `regex:`-prefixed for full-regex matching), and a `Recursive` flag. The `Apps` folder already ships targets for cloud storage (`Dropbox_*`, `OneDrive_*`, `GoogleDrive_*`, `BoxDrive_*`), messaging (`Discord`, `MicrosoftTeams`, `Mattermost`), and VPN (`ProtonVPN`, `OpenVPNClient`, `FortiClientVPN`, `PulseSecure`); a `P2P` folder holds the P2P clients; `Compound` targets chain other targets. **The single most important engineering note KAPE gives us:** a `regex:` FileMask lets *one pass of the filesystem* satisfy many patterns at once, "versus one pass per file mask." That is our enumeration model. (Honest gap worth recording: KAPE's stock `Apps` folder has *no* dedicated Bitcoin/Electrum/Exodus wallet or Tor target — so for the crypto/dark-web categories we are authoring catalog content OUTRIDER has but KAPE does not; KAPE gives us the *format and the walk discipline*, not the crypto list.)

**Velociraptor.** Live-query via VQL `glob()` plugin — e.g. `SELECT Name, Size, Mtime FROM glob(globs='C:/Users/*/AppData/Roaming/.../*.lnk')`. Confirms the mainstream live-triage idiom: express high-value locations as glob patterns, enumerate lazily, return name + size + mtime as facts, score later. Its artifact packs are per-category glob bundles — the same catalog shape, expressed as VQL.

**FTK / EnCase — file signature analysis + file categories.** Both run **File Signature Analysis**: compare a file's **magic-number header** against its extension and flag Match / Alias / **Bad signature** (a `wallet.dat` renamed to `holiday.jpg` fails the check). Both organize the case into **File Categories** (Documents, Graphics, Databases, Executables, …) in their overview. They anchor two things we borrow: (a) the **category** concept as a first-class output, and (b) **magic-number verification** as the antidote to trivial rename/extension evasion — which is exactly our optional Stage-2 confirm. Their imaging/indexing workflow is out of scope; we take the signature-check discipline, not the depth.

**Net industry pattern:** a **declarative per-category catalog of path/glob rules**, walked in a **single parallel filesystem pass**, with an **optional magic-number confirm** to defeat rename evasion, and **per-category hit counts** surfaced live. OUTRIDER is the turnkey embodiment; KAPE is the format prior art; FTK/EnCase supply the signature-verification discipline.

---

## 2. Open-Source Baseline — collection mechanics and catalog prior art

**KAPE Targets (`EricZimmerman/KapeFiles`) as a ready catalog corpus.** The `Targets/` tree is a court-used, community-maintained corpus of category→path/glob definitions we can mine directly for our v1 catalog (cloud-storage roots, messaging/VPN install + profile paths, P2P client dirs). MIT-friendly definitions; we re-express them as our own catalog schema (we do not embed KAPE or ship `.tkape` at runtime — Planning.md §3 rules out external runtime deps; the catalog compiles/embeds into the single-file binary). It is the "what paths matter" reference, exactly as `Registry.dll` was for Gateway #1's hive keys.

**UAC (`tclahr/uac`) — the Unix collection reference.** UAC's YAML artifact definitions resolve to a `find` / `file` / `stat` collector and walk Unix trees for user-app artifacts — chat programs (Slack, Skype), remote-management tools, browser and app caches — respecting order of volatility and **collecting metadata / copying, never parsing in place.** It is our reference for the macOS/Linux walk: enumerate `~/.config`, `~/.local/share`, `~/Library/Application Support`, `/opt`, `/Applications` via a `find`-style targeted pass, `stat` for metadata, no content read. It also documents the macOS reality that `~/Library` paths sit behind **TCC / Full Disk Access** — matching Gateway #1/#2's FDA handling.

**AutoMacTC (macOS).** Reads `~/Library` app-support dirs and `/Applications` bundles directly (plist/dir enumeration) rather than shelling out — the low-footprint macOS path for detecting installed apps (VeraCrypt.app, Tor Browser.app, Signal.app, Exodus) by bundle presence, and reading install/version from `Info.plist` without a `system_profiler` spawn.

**Magic-number / file-signature prior art — `file`/libmagic, TrID, Gary Kessler's File Signatures table.** The canonical open corpora of header magic numbers. Our Stage-2 confirm needs only a *tiny* curated subset — the headers of the file types our catalog actually flags (Berkeley DB `00 00 00 00 62 31 05 00` / SQLite `SQLite format 3\0` for `wallet.dat`-class files, VMDK/VHD/VHDX container magic for VM disks, PST/OST, etc.) — not a general classifier. We hand-curate that subset rather than embedding libmagic (a few dozen signatures vs. a multi-thousand-entry DB we do not need), keeping the binary lean and the check fast.

**Eric Zimmerman tools.** No single EZ tool is a file-category scanner, but the **KapeFiles catalog** (above) and `MFTECmd` are the relevant pieces: `MFTECmd` proves that **enumerating the NTFS `$MFT` directly yields every filename + path + timestamps without opening a single file** — the zero-`atime` enumeration primitive for the Windows fast path (reuse Gateway #1's raw-volume reader to read `$MFT`, match catalog rules against the parsed records, never touch the file API).

**Baseline synthesis:** the open world hands us (a) a ready **path/glob catalog corpus** (KapeFiles) to seed v1, (b) a **`find`/`stat` metadata-only walk** pattern for Unix (UAC/AutoMacTC), (c) a **curated magic-number subset** for Stage-2 (libmagic/Kessler), and (d) an **`$MFT`-enumeration primitive** (MFTECmd/raw-volume) for zero-`atime` Windows walks. We are choosing *how to store the catalog and how to walk*, not inventing detection.

---

## 3. Magnet OUTRIDER cross-reference (highest weight — closest analog)

OUTRIDER is the explicit model (Planning.md §1, §7 "Naming aligns with Outrider's real module structure"), and this module maps almost one-to-one onto OUTRIDER's application-detection feature.

**Category parity.** OUTRIDER's "Supported Applications" documentation lists these detection categories — our v1 catalog is this list, minus Web Browsers (owned by Gateway #2):

| OUTRIDER category | Our v1 category | Notes |
|---|---|---|
| Cryptocurrency apps | Crypto wallet **apps** | install trace: Exodus, Electrum, Wasabi, Atomic, Bitcoin Core app |
| *Built-in file collection (wallets, keys, recovery files)* | Crypto wallet **files** | `wallet.dat`, `*.wallet`, Ethereum `keystore/UTC--*`, seed/recovery files |
| Cloud storage apps | Cloud-sync folders + apps | OneDrive, Dropbox, Google Drive, iCloud, Box |
| Dark web apps | Dark-web apps | Tor Browser, I2P, Freenet |
| Peer-to-Peer (P2P) apps | P2P apps | uTorrent, qBittorrent, BitTorrent, eMule, Shareaza, Ares |
| VPN apps | VPN apps | ProtonVPN, NordVPN, OpenVPN, WireGuard, Mullvad, ExpressVPN |
| Messaging apps | Messaging apps | Signal, Telegram, Discord, WhatsApp desktop, Wickr, Session |
| Encryption apps | Encryption + anti-forensics traces | VeraCrypt, TrueCrypt, Cryptomator, GPG/PGP … |
| Anti-forensic files | *(same category)* | CCleaner, BleachBit, Eraser, `sdelete`, timestomp tooling |
| Gaming apps | Gaming apps | Steam, Epic, Battle.net (lower priority, but OUTRIDER ships it) |
| Virtual Machine apps | Virtual-machine apps + disk files | VMware, VirtualBox, QEMU/Hyper-V; `*.vmdk/*.vhd/*.vhdx/*.vdi` |
| Web Browsers | — | **out of scope — Gateway #2** |

**Built-in file collection = an explicit, opt-in copy-to-export.** OUTRIDER doesn't just flag wallet/key/recovery files, it *collects* them. Under our non-negotiables (§3) the target is read-only and only the **operator's export folder persists** — so we mirror this as an explicit, opt-in "collect matched artifact into the export container" action: **read-only from the source, write only to the export folder, size-capped** (wallet/key/recovery files are tiny). Off by default in Live Triage beyond metadata; flagged as a decision point in §4/§5.

**Turnkey list + live per-category counts = our catalog + progress model.** OUTRIDER's preconfigured categories that "automatically count and display the number of hits during scans" map directly onto our embedded catalog + the UI.md indeterminate progress model. Note the §UI constraint: **hit counts are running counters on a live-updating surface → solid fill, no `backdrop-filter`** (UI.md), and the walk is genuinely indeterminate (file count unknown up front — no fake percentage).

**Normal vs. admin scan = our elevation split (inherited).** OUTRIDER's normal scan is current-user scope; the admin scan reaches all user profiles (and needs Full Disk Access on macOS). Same tiering as Gateways #1/#2: unprivileged → current user's high-value roots; elevated → every user home; privilege used → footprint log.

**Speed posture.** OUTRIDER's minutes-not-hours budget comes from *targeting known app locations*, not crawling the disk. We inherit it literally (§7.1): enumerate the resolved high-value roots, single parallel pass, done.

**Footprint honesty.** Same OS baseline as Gateways #1/#2 (running the `.exe` writes prefetch; a USB insert writes `USBSTOR`). Our module-specific footprint obligations: (a) enumeration must not bump the *files'* `atime`; (b) the optional Stage-2 header read touches only the small candidate set, disclosed; (c) any opt-in collect-to-export is logged with source + destination. All go to the footprint log per §0.2/§4.

**OUTRIDER parity rows this gateway covers → updated in `outrider-parity.md`:**
- **"Crypto wallet / encrypted file detection"** → the File-Category half (wallet/app/cloud/dark-web/AF **detection by name·path·signature**) is architected here; the *encryption/entropy/FDE* half stays with the later §9 gateway. Status → `gateway drafted — awaiting approval`.
- **"Memory-card / external-media intake (DriveInfo)"** → the removable/external-volume intake mechanism (`DriveInfo.GetDrives()` filtered to removable/external) is first architected in this gateway's enumeration design (§4). Cross-cutting §7.1 capability; design defined here.
- **"Ultra-fast scan (500 GB in minutes)"** → the targeted-enumeration + `Parallel.ForEachAsync` single-pass strategy is first concretely defined in this gateway (§4). Cross-cutting §7.1 capability; design defined here.

---

## 4. Architectural Options — catalog storage, matching depth, and the walk

All options are evaluated against the non-negotiables (§3–4): **read-only target access, no `atime`/`mtime`/`ctime` mutation, no logs, ephemeral in-memory state, offline-first, no hardcoded absolute paths (`SpecialFolder` resolution only), argument-array process spawns only (§0.2), runtime OS gating, honest footprint logging.** This module is **user-space only** — no file-category detection needs a kernel driver — so, as in Gateways #1/#2, there is **no kernel-space footprint** to weigh; the axis is *which user-space walk + match mechanism, and what it perturbs.*

Two concerns are constant across all options and stated once:

- **Root resolution + removable-media intake (all options).** Never hardcode paths (§4). Resolve high-value roots via `Environment.GetFolderPath` (`UserProfile`, `ApplicationData`, `LocalApplicationData`, `ProgramFiles`, `MyDocuments`, …). Enumerate mounted volumes via **`DriveInfo.GetDrives()`**, filter to `DriveType.Removable` + external fixed drives, and treat each as an additional scan root (memory-card / external-media intake, §7.1). Elevation split mirrors Gateways #1/#2: unprivileged → current user's roots; elevated → every user home resolved via the OS user list (never string-built `C:\Users\*`). Wrong-OS per-OS catalog sections **return empty and yield cleanly** (runtime gating, §4) — never throw.
- **Catalog schema (all options).** Each catalog rule = `{ category, subcategory/app, os, rootAnchor (a SpecialFolder enum + relative subpath — NOT an absolute path), fileMask/regex, recursive?, matchType (dir-presence | filename | path-anchor | install-registry), signatureId? (optional Stage-2 magic subset) }`. The rule stores a *relative* anchor; the walker resolves it per-OS/per-user at runtime. This is the KAPE `.tkape` model, made OS-portable.

### Option A — Static compiled-in catalog, filename/path-glob match only (no file open)

Catalog hardcoded as C# collections; match purely on directory-entry name + path (from `Directory.EnumerateFiles`/`$MFT`); **never open a matched file's contents.** Per-category targeted enumeration.

- **Footprint:** lowest possible — we read only directory entries, never file bodies, so **no matched file's `atime` is ever touched.** Nothing opened, nothing copied.
- **Speed:** fast; but a naive per-category pass risks *one filesystem walk per category* (12+ passes) — must be folded into a single union pass to hit the 500 GB budget (see Option C).
- **Weakness — evasion + rigidity:** a `wallet.dat` renamed to `notes.txt`, or a portable Tor Browser in a random folder, **evades** name/path matching entirely — no signature confirm to catch it. And a compiled catalog can't be field-updated (new wallet app, new VPN) without a recompile/redeploy — poor fit for fast-moving IOC lists.
- **Verdict:** cleanest footprint and simplest, but brittle to trivial rename evasion and operationally rigid. Good as the *match core*, insufficient as the *whole module*.

### Option B — Embedded JSON catalog, magic-number signature verification on **every** enumerated file

Catalog as an embedded JSON resource (editable pre-build, still shipped inside the single-file binary → offline-first preserved). For **every** file the walk enumerates, read the header bytes and classify by magic number (FTK/EnCase-style signature analysis over the whole tree).

- **Footprint:** worst — opening the header of *every* file to classify it touches a huge number of files' `atime` (on `strictatime` mounts) and defeats the "read-only, no-`atime`" posture broadly.
- **Speed:** fails the target — a header read per file across 500 GB is exactly the sequential-content-touch §7.1 forbids. This is content triage, not category triage.
- **Strength:** maximal evasion resistance (catches every renamed artifact) and a live-updatable catalog.
- **Verdict:** the right *catalog storage* (embedded JSON, updatable) wedded to the wrong *matching depth* (signature-read everything). Over-reads by orders of magnitude. Reject the "signature everything" part; keep the embedded-JSON idea.

### Option C — Hybrid: embedded JSON catalog (+ Lab-Mode external override), single-pass targeted parallel walk, magic-number confirm **only on name/path candidates** (Recommended)

Take Option B's updatable **embedded JSON catalog**, Option A's **metadata-only walk** as the default, and add signature verification as a **cheap second stage gated to the tiny candidate set** — mirroring OUTRIDER's turnkey catalog + FTK's signature confirm + KAPE's single-pass walk.

**Catalog storage.** Ship the catalog as an **embedded JSON resource** compiled into the single-file binary (offline-first, zero external dep). In **Lab Mode** (`--lab`) allow an **external rule-file override/merge** so HQ can drop in updated wallet/VPN/IOC lists without a rebuild. Live Triage uses the embedded catalog only (deterministic, tamper-evident).

**The walk (the load-bearing decision).**
- **Targeted roots only — never a sequential full-disk crawl** (§7.1). Resolve high-value roots via `SpecialFolder` + the removable/external volumes from `DriveInfo`. Each catalog rule contributes its resolved root(s).
- **Single union pass per root, parallel.** Collapse all rules sharing a root into **one enumeration** (KAPE's "one regex pass, not one pass per mask"): `Directory.EnumerateFiles(root, "*", options)` under `Parallel.ForEachAsync`, matching each entry against the pre-compiled union of catalog masks/regexes (`RegexOptions.Compiled`, strict `\b` boundaries per §0.2). No rule triggers its own walk.
- **Read-only, no-`atime` enumeration.** `EnumerationOptions { IgnoreInaccessible = true, RecurseSubdirectories = true, AttributesToSkip = ReparsePoint }` — skip reparse points/symlinks to avoid loops and OneDrive/Box placeholder recursion traps (the KAPE FollowReparsePoint caveat, inverted for safety). Enumeration reads **directory entries only** — names, sizes, timestamps from the directory metadata — and does **not** open file bodies, so matched files' `atime` is untouched. **Windows fast path:** where the no-`atime` guarantee is critical, enumerate the **`$MFT` via Gateway #1's raw-volume reader** (MFTECmd-style) — every filename + path + timestamp with zero file-API contact.
- **Stage-2 magic-number confirm — candidates only.** *Only* files that already matched a name/path rule get a bounded **header read** (first N bytes) against the curated signature subset (§2), to (a) confirm the artifact (`wallet.dat` really is a Berkeley-DB/SQLite file) and (b) catch the reverse — a file *named* innocuously but *located* in a wallet dir. This touches only the handful of Stage-1 candidates, not the tree. On Windows, read those header bytes via the **raw-volume reader** → zero `atime`. On macOS/Linux, a read-only `O_RDONLY` handle (Linux `O_NOATIME` where permitted); residual `atime` touch on `strictatime` mounts is **disclosed in the footprint log** — same honest posture, and same documented Unix limitation, as Gateway #2.

**What v1 ships (categories).** The 11 non-browser OUTRIDER categories in §3's table: crypto wallet **files**, crypto wallet **apps**, cloud-sync folders/apps, dark-web apps, P2P apps, VPN apps, messaging apps, encryption + anti-forensics traces, gaming apps, virtual-machine apps + disk files. Web Browsers excluded (Gateway #2).

**Per-OS high-value paths (expressed as `SpecialFolder` + relative anchor; illustrative, not exhaustive):**
- **Windows:** crypto → `ApplicationData\Bitcoin\wallet.dat`, `ApplicationData\Electrum\wallets\`, `ApplicationData\Exodus\`, `ApplicationData\Ethereum\keystore\`; cloud → `UserProfile\OneDrive`, `UserProfile\Dropbox` + `LocalApplicationData\Dropbox`, `LocalApplicationData\Google\DriveFS`, `UserProfile\iCloudDrive`, `LocalApplicationData\Box`; dark-web → `ApplicationData\Tor Browser`, `Desktop\Tor Browser` (portable); encryption/AF → `ProgramFiles\VeraCrypt`, CCleaner/BleachBit/Eraser install + `ApplicationData` traces; VPN/messaging/gaming/VM → `ProgramFiles*` install dirs + `ApplicationData`/`LocalApplicationData` profile dirs; app-installed variants cross-checked against the `Uninstall` registry key (reuse Gateway #1's hive reader — **never `Win32_Product`**, per Gateway #1).
- **macOS:** `/Applications/*.app` bundle presence (Tor Browser.app, VeraCrypt.app, Signal.app, Exodus.app), `~/Library/Application Support/*` (Exodus, Electrum, Signal, cloud clients), `~/.electrum`, `~/.bitcoin`, `~/Library/Containers`. Behind **TCC / Full Disk Access** for other users' `~/Library` — same FDA prompt + skip-and-log UX as Gateways #1/#2; Safari-style clean empty return on wrong OS.
- **Linux:** `~/.config/*`, `~/.local/share/*`, `~/.electrum`, `~/.bitcoin/wallet.dat`, `/opt`, `/usr/share/applications/*.desktop` (installed-app trace), plus `dpkg`/`rpm` query for installed VPN/VM/messaging packages (argument-array shell-out, §0.2).

**Facts structure (facts only — no severity).** Each hit emits: `category`, `subcategory/app`, `matchedRuleId`, `absolutePath`, `metadata` (size + timestamps read from the directory entry, not from opening the file), `matchType` (dir-presence | filename | path-anchor | signature-confirmed | install-registry), `signatureVerified` (bool/null), `onRemovableMedia` (bool), `sourceVolume`. **No risk score, no severity tier** — the analyzer layer consumes these and applies co-presence correlation and §6.1 promotion to Threat Anomaly. Collector never judges.

**Live Triage vs Lab Mode (§13/§4).**
- **Live Triage (default, on-scene):** embedded catalog · targeted roots + removable media · single parallel metadata-only pass · Stage-2 magic confirm on candidates · emit categorized facts + per-category live counts. Optional opt-in **collect-to-export** of tiny wallet/key/recovery files (read-only source → export folder, size-capped). No entropy, no FDE, no content hashing, no deep parse.
- **Lab Mode (`--lab`, at HQ):** external catalog override/merge · wider/deeper roots · deep structural parse (wallet-file internals, browser-extension wallet LevelDB e.g. MetaMask — noting that extension-resident wallets overlap Gateway #2's territory) · bulk collect-to-export. This is the AXIOM-tier depth OUTRIDER defers, and we defer it identically.

**Known ceiling of the wallet-deep-parse secret-shape guard (`JsonHelpers.LooksLikeSecret`, security-audit rounds 3–4, final):** it catches lowercase xprv/yprv/zprv/tprv/uprv/vprv, bare hex private keys (62+ chars, with or without a `0x` prefix), and real BIP-39 word runs separated by space/tab/hyphen/underscore/comma/CR/LF. It does NOT catch, verified by audit:

1. **SLIP-132 capitalised extended-private-key prefixes** — `Yprv`, `Zprv` (mainnet multisig), `Uprv`, `Vprv` (testnet multisig). The pattern is case-sensitive. These are real, documented prefixes inside the guard's stated scope. One-line fix (`RegexOptions.IgnoreCase`, safe since the pattern matches `prv` not `pub`) — take it the next time `JsonHelpers.cs` is touched.
2. **Mnemonics separated by `.` `/` `;` `|`, or written as a numbered list** (`1 abandon 2 abandon…` / `1. abandon…`) — numbered transcription is a common way people record a seed phrase. One-line fix (split on any non-alphanumeric run).
3. **WIF-encoded private keys** (base58, `5…`/`K…`/`L…`) and base64-encoded keys — deliberately not chased, since that shape is genuinely ambiguous from a legitimate address without decoding it (which this module never does).
4. **Hex keys with internal whitespace grouping** (`deadbeef deadbeef …`) — contrived, not chased.

**Accepted false positive:** a 62–64-hex SHA-256 digest or Ethereum transaction hash is indistinguishable by shape from a raw private key and WILL be redacted. Every redaction is disclosed per-field in the footprint log, so the value is recoverable by re-reading the source; erring toward redaction is the correct direction here.

This guard is a **disclosed safety-net heuristic, not a guarantee.** The PRIMARY control is the field allowlist — this module reads only named public structural fields, so secret material reaches the guard at all only when a malformed or planted wallet file places it under a harvested key name (`address`, `version`, `id`, `xpub`, `name`, `algorithm`, `kdf`, `cipher`, `wallet_type`, `seed_type`, `label`). The guard reduces the chance of an obvious secret shape reaching the report; it does not replace the "never decrypt, never read wallet VALUES beyond documented public fields" discipline the rest of this module already holds to.

**Footprint / integrity summary (Option C):**
- **Read-only / no target write:** enumeration reads directory entries only; Stage-2 opens candidate headers read-only; nothing is written to the target. Opt-in collect writes **only** to the operator's export folder (§3).
- **Timestamps:** metadata-only walk does not touch matched files' `atime`. Windows Stage-2 via raw-volume read → provably no `atime`. macOS/Linux Stage-2 → `atime` avoided on `relatime`/`noatime` (the default), possible touch on `strictatime` — **disclosed in the footprint log**, the documented cost of no Unix raw-volume machinery in v1 (inherited from Gateway #2).
- **Speed (§7.1):** single parallel pass per targeted root; no full-disk sequential crawl; catalog masks pre-compiled into one union regex per root. Meets the 500 GB / minutes budget by construction.
- **Ephemeral:** all facts in the wiped-on-exit in-memory store (§3).
- **Offline-first:** pure local filesystem enumeration; no network anywhere.
- **Injection safety (§0.2):** any `dpkg`/`rpm`/`system_profiler` shell-out uses argument arrays; every matched filename/path is untrusted input, matched with strict `\b`-bounded compiled regex, never concatenated into a shell or SQL string.
- **§9 boundary enforced:** this module never computes entropy, never reads the EFS/`FileAttributes.Encrypted` bit, never probes FDE — those hits belong to §9; we tag our facts so the two modules reconcile instead of double-counting the "crypto wallet / encrypted file" parity row.
- **§6.1 classification:** facts emitted as **System Context Metrics** by default; analyzer promotes co-presence patterns to **Threat Anomalies**. Collector never scores.

**Recommended Option: C (Hybrid catalog + single-pass targeted parallel walk + candidate-only magic confirm).** It is what the closest analog (OUTRIDER) does — a turnkey per-category catalog with live counts — combined with KAPE's single-pass walk discipline (the only way to hit 500 GB in minutes) and FTK/EnCase's signature confirm applied *only* where it is cheap (the candidate set, not the tree). It keeps the default footprint at metadata-only (no matched-file `atime` touch), reuses Gateway #1's raw-volume/`$MFT` reader for the zero-`atime` Windows fast path instead of inventing machinery, keeps the catalog field-updatable behind a Lab-Mode gate for fast-moving IOC lists, and draws a hard, reconciled boundary with §9 Encryption so the shared parity row is covered once, not twice. It is honest about the single residual `atime` exposure (Unix `strictatime` Stage-2 header reads) by disclosing it rather than hiding it.

---

## 5. Recommended decisions (pending approval — not yet locked)

1. **Detection depth is name/path/location first, magic-number confirm second — never content analysis.** Stage 1 = catalog name/path/location match on directory entries (no file open). Stage 2 = bounded magic-number header read **only on Stage-1 candidates**. No entropy, no full-file hashing, no body reads in this module.
2. **Single-pass targeted parallel walk — never a sequential full-disk crawl.** Resolve high-value roots via `SpecialFolder` + `DriveInfo` removable/external volumes; collapse all catalog rules per root into one `Parallel.ForEachAsync` enumeration with a pre-compiled union regex (KAPE single-pass discipline; §7.1 speed target).
3. **Embedded JSON catalog; Lab-Mode external override.** Catalog compiles into the single-file binary (offline-first); `--lab` may merge an external updated rule-file. Live Triage uses the embedded catalog only.
4. **Windows zero-`atime` fast path = `$MFT` / raw-volume read (reuse Gateway #1).** Enumeration and Stage-2 header reads on Windows go through the existing raw-volume reader → provably no `atime`. macOS/Linux use read-only handles; possible `strictatime` `atime` touch on the candidate set is **disclosed in the footprint log**, not hidden (inherited from Gateway #2).
5. **v1 ships the 11 non-browser OUTRIDER categories** (crypto wallet files, crypto wallet apps, cloud-sync, dark-web, P2P, VPN, messaging, encryption + anti-forensics, gaming, virtual-machine apps + disk files). Web Browsers excluded — owned by Gateway #2.
6. **Hard boundary with §9 Encryption, reconciled in the report.** This module = "what is this file, by name and place." §9 = "is this content encrypted, by math" (entropy, EFS/`FileAttributes.Encrypted`, archive encryption bit, FDE). The shared "Crypto wallet / encrypted file detection" parity row is covered here for the *file-category* half; the *encryption* half stays with the §9 gateway.
7. **Facts only — analyzer scores.** Collector emits categorized facts (`category`, `app`, `path`, metadata, `matchType`, `signatureVerified`, `onRemovableMedia`). Co-presence correlation and §6.1 Threat-Anomaly promotion are the analyzer's job, not this collector's.
8. **OUTRIDER-style "built-in file collection" = explicit opt-in collect-to-export.** Matched wallet/key/recovery files may be copied **read-only from source → operator export folder only** (size-capped), off by default in Live Triage beyond metadata. Every collect logged (source + destination) in the footprint log.
9. **Elevation + macOS TCC mirror Gateways #1/#2.** Unprivileged → current user's roots; elevated → all user homes; macOS other-user `~/Library` needs Full Disk Access (same clear prompt + skip-and-log, never crash). Privilege used → footprint log. Per-OS catalog sections return empty + yield cleanly on the wrong OS (runtime gating, §4).

---

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.

---

# Amendment A — the post-walk Intelligence Stage (approved 2026-08-27)

> **Status:** ✅ APPROVED by user 2026-08-27. Amends the §0 framing and the §5 locked decisions
> below; everything not restated here stands unchanged.

## A.1 Why this amendment exists

§0 point 2 of the original review says, verbatim:

> *"Detection is deliberately shallow — filename / path / location, with an optional magic-number
> confirm. … We never read whole file bodies, never compute entropy, never hash the payload here."*

That is no longer true of the shipped module, and this amendment is the record of that change
rather than a quiet drift. The catalog walk itself is **unchanged** — still single-pass, still
targeted, still name/path matching with an optional 32-byte magic confirm. What was added is a
**separate stage that runs after the walk finishes**, on the small set of applications the walk
already found.

The operational argument, which the original review did not anticipate: presence is a weak signal
for most of this catalog. "VeraCrypt is installed" says nothing. "VeraCrypt recorded mounting
`E:\archive.hc`, and that volume is not attached to this host" is a seizure instruction. The
evidence that makes the difference lives in each application's own small configuration and state
files, and reading those is the only way to get it.

## A.2 What the stage reads

`CategoryIntelligence` dispatches to one collector per category. Every one of them reads a **fixed,
named set of configuration/state files** at known locations — never a content sweep, never the
`--target` tree, and never the payload the application manages.

| Category | Files opened | Never opened |
|---|---|---|
| Cloud-Sync | `MobileMeAccounts.plist`, `.dropbox/info.json`, OneDrive `global.ini`, DriveFS account dirs | any synced file body — reading a placeholder would make the OS **download** it |
| P2P Apps | qBittorrent `*.fastresume`, Transmission `*.resume`, uTorrent `resume.dat` | the downloaded content itself |
| Dark-Web Apps | Tor `state`, `torrc` | browsing history (that is Gateway #2's) |
| VPN Apps | `*.ovpn`, `*.conf` | `PrivateKey`, `PresharedKey`, inline `<key>`/`<tls-crypt>` blocks — recognised so they are **skipped and counted** |
| Messaging Apps | directory metadata only (size, mtime) | every message body; `config.json`/`key_datas`/LevelDB are **counted, never opened** |
| Gaming Apps | Steam `loginusers.vdf` | chat logs, game content |
| Encryption & Anti-Forensics | VeraCrypt/TrueCrypt `History.xml`, `Favorite Volumes.xml`, BleachBit/CCleaner `.ini` | any container — nothing is mounted |
| Virtual Machine Apps | `vmInventory`, `VirtualBox.xml` | no VM is started |
| VM Disk Files | first ≤2048 bytes of the disk header | the guest filesystem — explicitly disclosed as **not examined** |

**The §0 point-3 boundary with Gateway #9 (Encryption) is unchanged.** This stage still does not
compute entropy; the §9.2 file-triage that does remains opt-in behind `--encryption-file-triage`.

## A.3 Amendment to §5 — hashing scope

The original §5 #6 scoped collection-time hashing to *"Gateway #3 category-matched candidates"*,
with `--hash-all` as a Lab-Mode escape hatch for a broader set. Two amendments:

1. **The candidate set now includes Downloads, Desktop and mounted removable roots** when the
   loaded known-bad set carries per-entry **sizes**. Rationale: a dropper matches no wallet/VPN/P2P
   rule, so the single most-searched directory in a malware or fraud case was invisible to the hash
   tier. Cost is nil — a sized set rejects a non-candidate from directory metadata alone.
2. **A size-less set does NOT get that widened set unless `--hash-all` is passed.** A size-less
   list cannot prefilter, so every candidate handed to it is opened: measured at 3,688 files and
   6.12 GB on a real host. That is a lab decision, not an on-scene default.

`--hash-all` (Lab-only) therefore means both halves of what §5 #6 intended: it widens the candidate
set for size-less sets **and** lifts the 500 MB per-file cap.

## A.4 Footprint consequences

- Roughly thirty additional read-only opens of small config files per run. On a filesystem that
  records access times these advance `atime` on those specific files; `mtime`/`ctime` are never
  touched. Disclosed in the module's own footprint entry.
- **No new child process, no network egress, no write outside the report folder.** A path read out
  of a suspect config file is checked for locality first (`PathLocality`) and a UNC/URI/mapped-drive
  path is reported but never probed — probing one would authenticate this host to a server the
  suspect chose.
- Every collector distinguishes "found nothing" from "did not look", because for this class of
  artifact those are opposite findings.

---

## Amendment 2026-11-13: no module may scan a drive the operator did not select

**Operator decision (overrides §5 #2 and §7.1 of this review, which approved automatic removable/external-volume intake).**
"No module may scan a drive I didn't select."

- `crossplatform.filecategory` no longer walks mounted external, removable or network volumes (`/Volumes/*`, `/media`, `/mnt`,
  `/run/media`, other Windows drive letters) on its own. A mounted volume is read only when it is the volume that holds `--target`.
- The rule is the shared `MountBoundary` (`src/ForenSight.Modules/common/MountBoundary.cs`): the target's own mount is entered,
  the host's system volume group is entered when the target is the system root, everything else is skipped whole. On Windows any
  drive letter other than the target's is skipped. A `/Volumes` or `/media`-style path stays skipped even when the kernel mount
  table cannot be read (fail closed).
- Every skipped mount is named in the footprint with counts ("N mount point(s) NOT entered ...").
- The same rule now applies to every other module that enumerated volumes: the `--hash-all` sweep, the Encryption/FDE raw
  first-sector read, FSEvents and Spotlight store discovery, and per-volume Trash. USB device HISTORY (plug-in logs, registry,
  bookmarks) is evidence about devices, not a scan of them, and is unchanged.
- To scan an external drive, point `--target` at it. Nothing else in this review changes.

**Refinement (operator, same day): the rule is "no module SCANS a drive the operator did not select"** — no tree walk,
content enumeration, hashing or content extraction of a foreign volume. These reads are EXEMPT and stay, each a fixed path
(never a walk of the drive), disclosed in the footprint:

- (a) Trash `.Trashes/<uid>` on `/Volumes/*` (Finder merges them into the user's Trash);
- (b) FSEvents `.fseventsd` on mounted volumes (the OS's own log of file acts made while the drive was attached);
- (c) Spotlight index presence (`.Spotlight-V100`) on mounted volumes (macOS merges attached-volume indexes into the user's search);
- (d) encryption-state detection of attached drives (device metadata, not content), and USB/device history.

NOT exempt, routed through `MountBoundary`: File Types (`crossplatform.filecategory`), the File Hash high-value / `--hash-all`
sweep, content extraction, and any carving, YARA or other tree walk.

---

## Amendment 2026-12-08 — wallet secrets are extracted and shown, not redacted (operator approved)

**Operator decision (reverses the §5 "never decrypt, never read wallet VALUES" discipline and the
`JsonHelpers.LooksLikeSecret` safety-net above).** The tool's purpose is to surface what it collects.
A seed phrase sitting in a cleartext Electrum wallet was hidden while the same phrase in a Notepad
file was shown — that inconsistency is removed. ForenSight now extracts and displays wallet secrets
in full, on laptop and phone.

**What changes:**

- **Read wallet VALUES, not just public fields.** The wallet deep parse may emit `seed_phrase`,
  `private_keys` and the vault/keystore ciphertext it reads. The field allowlist is no longer a
  secret filter; every value collected is shown.
- **No redaction, no reveal gate.** `JsonHelpers` no longer redacts (`LooksLikeSecret` /
  `RedactedMarker` removed; the length cap and untrusted-JSON scalar guard stay). The PII analyzer
  emits the full seed phrase, not first-and-last word. The report's Keys & Secrets screen shows
  every value in full (Copy kept, Reveal removed). CSV/JSON exports are no longer credential-masked.
  The `--redact-secrets` flag is removed.
- **Decrypt with an operator-supplied password.** New `--wallet-password-file` (candidate passwords,
  one per line) lets the deep parse decrypt MetaMask/browser vaults (PBKDF2 → AES-GCM) and Ethereum
  keystores (scrypt/pbkdf2 → AES-CTR, Keccak-256 MAC) on scene, using crypto primitives already in the
  tree (`Rfc2898DeriveBytes.Pbkdf2`, BouncyCastle `GcmBlockCipher`/`SCrypt`, analyzer-layer Keccak). No
  new dependency, no network, offline-only. The MetaMask GCM uses BouncyCastle (not the BCL `AesGcm`) so
  the 16-byte IV real browser vaults use is handled. Every attacker-controlled KDF/cipher parameter is
  validated before any derivation (IV length, keystore `dklen`, scrypt `N`/`r`/`p` within a memory
  budget, PBKDF2/vault iteration caps), so a planted wallet can neither crash the stage nor exhaust
  memory; a single hostile file degrades to a disclosed row, never a wiped stage.
- **Export a lab-crackable hash when no password unlocks it.** Encrypted MetaMask vaults and Ethereum
  keystores with no matching password write a Hashcat-ready hash to `<output>/wallet-hashes/` (MetaMask
  `-m 26600`; Ethereum keystore `-m 15700` scrypt / `-m 15600` pbkdf2), mirroring the RAM `keys/` export
  pattern. Bitcoin Core `-m 11300` export is not implemented — see ceilings.
- **Runs in Live.** Extraction is no longer Lab-only; cleartext reads, decryption and hash export all
  run on scene (operator decision 2026-12-03).

**Ceilings disclosed, not softened:**

- **Android `/data/data/<pkg>` stays out of reach.** Option C (ADB backup / APK downgrade) remains
  rejected (`android-phone-triage.md`). Android seeds come only from screenshot OCR, Notes and
  Downloads; the sandbox limit is disclosed in `PhoneCoverage` and the module reference.
- **iOS Keychain:** wallet items are decrypted from the backup keybag where the protection class is
  not ThisDeviceOnly; ThisDeviceOnly items (classes 9–11) and Secure-Enclave-bound material are
  `NotDecryptable` and disclosed as such.
- **Electrum encrypted wallets.** A cleartext Electrum wallet's seed/xprv is read on scene; a
  password-protected Electrum wallet (per-field `BIE1` ciphertext, `use_encryption=true`) is disclosed
  as present but not decrypted on scene — on-scene Electrum decryption is not implemented.
- **Exodus `seed.seco`** is inventoried (name, size, mtime) only; its contents are not decrypted on
  scene.
- **Bitcoin Core `wallet.dat`** (both the legacy BerkeleyDB and the SQLite format) is identified and its
  key records counted, but private-key extraction and the `-m 11300` crack-hash export are not
  implemented: key extraction is disclosed as a lab step, not done on scene.
- VeraCrypt RAM encryption, Serpent/Twofish and the other RAM-scan ceilings
  (`ram-analysis-key-recovery.md`) are unchanged.

This is a read-only, offline capability: it never writes to the target and opens no socket. It is a
policy reversal within the existing File Category and RAM gateways, not a new artifact family, so no
new gateway is required — recorded here as the decision of record.

## Amendment, 2026-12-30: files each user keeps

`User File Counts` and `User File List` were added on the operator's request. Options and ceilings: `user-file-list-and-app-history.md`.
