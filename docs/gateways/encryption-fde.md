# Gateway Review #5 — Encryption / Full-Disk-Encryption (FDE) Detection

> **Type:** Planning.md §0.1 Mandatory Gateway Architectural Gate — **HIGH-RISK module** (does not inherit any prior approval; §9 is explicitly gated on its own, alongside §8 RAM acquisition and §15 licensing). Eventual implementer: `heavy-modules` agent.
> **Module:** `Encryption & Crypto Detection` (Planning.md §7 parent "Encryption & Crypto Detection", full spec §9). Covers §9.1 Active Pre-Scan Environment Check + §9.2 High-Speed File-System Triage, plus the §7.1 parity feature **BitLocker recovery-key extraction (Win-only)**.
> **Status:** ✅ **USER-APPROVED 2026-07-19 — Option C.** User delegated the §6 open questions to Fable 5; answers decided and locked same day (see §6 Answers). §5 decisions are **locked**.
> **Scope:** (1) **Drive-level FDE detection** — BitLocker (AES-CBC/XTS) + EFS on Windows, FileVault 2 (AES-XTS, APFS/CoreStorage) on macOS, LUKS/dm-crypt on Linux, and VeraCrypt/TrueCrypt/PGP-WDE cross-platform. (2) **Running-process encryptor detection** — map live processes against an encryption-app signature dictionary (`VeraCrypt.exe`, `TrueCrypt.exe`, `cipher.exe`, …). (3) **File-level encrypted-container detection** — the EFS/`FileAttributes.Encrypted` bit, archive encryption bit (ZIP/RAR/7z, header-only), and **Shannon-entropy** block-sampling of unclassified/renamed large files to flag *Potential Encrypted Container*. (4) **BitLocker recovery-key / protector enumeration** (Windows-only, read-only).
> **Nature:** **collector-type** module (`/modules/{windows,macos,linux,crossplatform}`) — it *reads target state* (volume headers, WMI/`diskutil`/`lsblk` output, process lists, file-attribute bits, first-block bytes) and emits **facts**. It does **not** correlate already-collected facts. Confirmed against the collector discipline of Gateways #1–#3, **with one load-bearing split** (who assigns the "encrypted / Critical" *verdict* — see §0.1): detection is collector work, severity/verdict is analyzer/severity-layer work, exactly the seam Gateway #4 established.
> **Out of scope (hard boundary):** **decryption / key-cracking of any kind** (Elcomsoft/Passware territory — we never attempt to break a passphrase or mount an encrypted volume), FVEK/on-the-fly-key carving from RAM (that is the §8 RAM-acquisition module's payload, not this detector), VeraCrypt **hidden-volume** confirmation (mathematically undecidable from outside — see §6 Q3), and file-by-name/location crypto-app cataloguing (**owned by Gateway #3 File Category** — see §0.3). This module answers *"is this content/volume encrypted, by state and by math"*; it never unlocks anything.

This review inherits the template and locked decisions of Gateways #1–#4 — specifically the **Windows raw-volume-read discipline** for no-`atime` reads (Gateway #1), the **OUTRIDER normal-vs-admin elevation split**, the **macOS TCC / Full Disk Access** handling, the **argument-array-only process spawn** rule (§0.2), and the **"collectors emit facts, analyzers score"** separation (Gateway #4's §0.1 hashing split is the direct precedent for this gateway's §0.1). Where the encryption problem changes the rules, it says so explicitly.

---

## 0. Framing — a detection problem with a real-time, pre-traversal trigger

Gateways #1–#2 were point-reads; #3 was an enumeration walk; #4 was pure in-memory computation. This gateway is a **state-detection problem with a time-critical twist unique to it:** the §9.1 pre-scan check must fire a **Critical scene-warning banner *before* deep traversal begins**, because the operational consequence of "this live machine has an unlocked FDE volume" is *act now* — image RAM before the screen locks, keep the machine powered, seize the disk (Planning.md §9.1). No other module has a finding that must change the investigator's physical behaviour on-scene in the first seconds. That reshapes the risk profile:

- The **detection reads** (WMI/`diskutil`/`lsblk`, raw partition headers, process list, first-block entropy) are ordinary read-only target access — the same footprint discipline as Gateways #1/#3.
- The new risks are: (a) **the mounted-FDE blind spot** — an *unlocked* FDE volume looks like a plain NTFS/APFS filesystem through the file API, so naïve detection misses exactly the most operationally urgent case (§0.1); (b) **entropy false-positives** — random-looking data (compressed media, `.iso`, pre-wiped free space) trips the same signal as a VeraCrypt container, and VeraCrypt is *designed* to be undecidable (§2, §6 Q3); (c) **sensitive-secret handling** — BitLocker recovery-key extraction reads a real key into the report (§0.3, §6 Q2), the same class of concern as Gateway #4's L4 verbatim-PII decision; (d) **entropy scan cost** — block-sampling must ride Gateway #3's existing walk, never add a second full-disk pass (§4).

### 0.1 The load-bearing boundary question: who decides a thing is "encrypted"?

Mirroring Gateway #4's "who computes the hashes" split, encryption detection splits cleanly across the collector/analyzer boundary — and getting it wrong either lets a collector make a severity call (forbidden, §6) or forces the analyzer to touch the target (forbidden, §6).

| Step | Layer | Why |
|---|---|---|
| Query FDE volume state (WMI `Win32_EncryptableVolume` / `diskutil apfs list` / `lsblk -f` + `/etc/crypttab`) | **Collector** (per-OS) | Only collectors touch the target / spawn OS query processes (argument-array, §0.2) |
| Read raw partition header bytes for FDE signatures (`-FVE-FS-`, `LUKS\xba\xbe`) below the mount layer | **Collector** (reuses Gateway #1 raw-volume reader) | Raw device access is collector machinery; sees encryption the mounted view hides |
| Enumerate running processes; match against encryptor signature dictionary | **Collector** (live-system read) | Process-table read is target access |
| Read the EFS/`FileAttributes.Encrypted` bit; parse an archive's encryption bit from header bytes; block-sample first 1–4 KB + compute Shannon entropy | **Collector** (rides Gateway #3's walk) | Byte/attribute access is collection; entropy is arithmetic *over collected bytes*, emitted as a number |
| Map `{FdeState, EntropyValue, HasCompressedMagic, EfsBit, ArchiveEncBit, EncryptorProcess}` → a **verdict + severity** (Critical FDE banner / High EFS hit / Medium *Potential Encrypted Container*) | **Analyzer / severity layer** (reuse Gateway #4's) | Scoring/judgment is analyzer territory (§6.1); collectors never assign a tier |

The collector emits the fact *"volume C: reports ProtectionStatus=1, ConversionStatus=FullyEncrypted, header signature `-FVE-FS-` present"*; the severity layer turns it into the finding *"BitLocker FDE active — Critical scene warning."* This preserves both pillars. **One honest wrinkle vs. Gateway #4:** the §9.1 banner must reach the UI *immediately* (pre-traversal), so the FDE-state facts are emitted first and streamed straight to the live banner — the "analyzer" step here is a **deterministic state→severity lookup**, not a correlation, so it can run inline the moment the fact lands (the same streaming posture as Gateway #4's live hit counters, §13.2). We do **not** invent a heavyweight analyzer for a table lookup; we reuse Gateway #4's severity-assignment layer.

### 0.2 Detection surfaces (input inventory)

| Surface | Mechanism | Layer / reuse | OS |
|---|---|---|---|
| BitLocker FDE state | WMI `Win32_EncryptableVolume` (`ProtectionStatus`, `ConversionStatus`, `EncryptionMethod`) | Collector — WMI/CIM query | Win |
| BitLocker on-disk signature | raw read of partition first sector for `-FVE-FS-` (`eb 58 90 2d 46 56 45 2d 46 53 2d`) | Collector — **reuse Gateway #1 raw-volume reader** | Win |
| BitLocker protectors / recovery key | `manage-bde -protectors -get <vol>` (arg-array) **or** WMI `GetKeyProtectors`/`GetKeyProtectorNumericalPassword` | Collector — opt-in, §6 Q2 | Win |
| EFS-encrypted file | `FileAttributes.Encrypted` bit (directory metadata — no body read) | Collector — rides Gateway #3 walk | Win |
| FileVault 2 state | `fdesetup status`, `diskutil apfs list` (`FileVault: Yes`), `diskutil cs list` (legacy CoreStorage) | Collector — arg-array CLI | mac |
| LUKS/dm-crypt state | `lsblk -f` (`crypto_LUKS`), `/proc/mounts`, `/etc/crypttab`, raw `LUKS\xba\xbe` magic at offset 0 | Collector — read-only files + raw read | Linux |
| Running encryptor | process list vs. signature dict (`VeraCrypt`, `TrueCrypt`, `cipher.exe`, `cryptsetup`, PGP/`gpg-agent`, BestCrypt) | Collector — live-system read | all |
| Archive encryption bit | first header bytes only — ZIP GP-flag bit 0, RAR/7z header flags (no unzip) | Collector — bounded header read, rides Gateway #3 | all |
| Potential encrypted container | block-sample first 1–4 KB → Shannon entropy > 7.7/8 **and** no standard compressed/container magic **and** (size % 512 == 0, ≥ min-size) | Collector — entropy math on sampled bytes, rides Gateway #3 residue | all |

### 0.3 Boundary tables (stated up front, mirrors Gateway #3/#4)

**Boundary with Gateway #3 (File Category) — reconciling the shared parity row:**

| Question | Owner |
|---|---|
| "Is there a `wallet.dat` / VeraCrypt install dir / Tor folder here, by name·path·signature?" | **Gateway #3 File Category** |
| "Is *this arbitrary unclassified blob* an encrypted container, by entropy/size math?" | **This module (§9.2)** |
| "Is this volume BitLocker/FileVault/VeraCrypt/LUKS full-disk-encrypted?" | **This module (§9.1)** |
| "Is the `FileAttributes.Encrypted`/EFS bit set? Is a ZIP's encryption bit set?" | **This module (§9.2)** |

Gateway #3 already deferred all of the right-hand rows to "the later §9 gateway" and tags its facts so the two modules **reconcile instead of double-counting** the "Crypto wallet / encrypted file detection" parity row. This gateway closes that deferral. Rule of thumb (verbatim from Gateway #3): *File Category answers "what is this file, by name and place"; §9 answers "is this content encrypted, by math."*

**Boundary with §8 (RAM acquisition) and §15 — what this module does NOT do:**

| Question | Owner |
|---|---|
| "Detect that FDE is active / a container exists" | **This module** |
| "Carve the FVEK / on-the-fly encryption key out of RAM" | **§8 RAM acquisition** (this module's Critical banner *recommends* it; it does not perform it) |
| "Crack the passphrase / mount / decrypt the volume" | **Out of scope entirely** (Elcomsoft/Passware — never attempted) |
| "Read the existing BitLocker *recovery key* the OS already holds (no cracking)" | **This module, opt-in** (§6 Q2 — a read, not a break) |

Per §6.1: every FDE/container finding is a **Threat/Context promotion** — the collector emits neutral state; the severity layer flags it. The **Critical** tier *is* used by this module (unlike Gateway #4, which reserved Critical for CSAM): active FDE on a live scene is the archetypal Critical operational alert. This does not collide with Gateway #4's reservation — Critical-CSAM and Critical-FDE are distinct finding classes routed to the same UI tier (§6 Q4 confirms the labelling with the user).

---

## 1. Industry Standard — how tier-one tools detect encryption on-scene

**Magnet OUTRIDER / Magnet Encrypted Disk Detector (EDD)** (primary analog, full treatment in §3). Magnet ships a **dedicated free on-scene tool, EDD**, that is almost a line-for-line spec of §9.1: it checks the local physical drives for **TrueCrypt, PGP, VeraCrypt, Check Point, SafeBoot, and BitLocker** encrypted volumes by reading **MBR / first-sector signatures**, falls back to OEM-ID / volume-label + BitLocker checks when no MBR signature is found, **additionally enumerates running encryption-related processes**, and runs **entirely read-only**. This is exactly our §9.1 (signature + process-dictionary + read-only) — EDD is the reference implementation to match.

**KAPE.** Not an encryption *detector* — but its Targets collect the BitLocker metadata / `$MFT` / registry that downstream tools inspect, and the community `.tkape`/`.mkape` split reinforces the collect-then-judge staging our collector/severity split uses. Relevance: precedent, not matcher.

**Velociraptor.** Live-query FDE state via VQL — `Windows.Detection.BitLockerKeys`, WMI over `Win32_EncryptableVolume`, and artifact packs that read `manage-bde`/`fdesetup` output. Confirms the mainstream pattern: **query the OS FDE provider live**, don't reimplement the crypto — precisely our §9.1 OS-API path.

**FTK / FTK Imager.** Detects encrypted volumes at add-evidence time (prompts for BitLocker/credentials), and **Encrypted Disk Detector is bundled into IR workflows** for the on-scene pre-check. Its "flag encrypted, hand to a decryption product" split matches our detect-never-decrypt boundary (§0.3).

**EnCase.** Encryption plugin ecosystem (via OpenText/partner modules for BitLocker/FileVault/etc.) that **detects and then defers decryption to a keyed module** — same detect-here / decrypt-elsewhere separation.

**Elcomsoft (Encrypted Disk Hunter / Forensic Disk Decryptor).** The specialist benchmark for *coverage*: **Encrypted Disk Hunter** detects TrueCrypt/VeraCrypt, BitLocker, PGP WDE, FileVault 2, BestCrypt, and LUKS on a **live** system (the mounted-but-unlocked case, §0.1); **Forensic Disk Decryptor** is the (out-of-scope-for-us) decryption half. Their split validates ours exactly: **detection is a distinct, read-only, live-system step; decryption is a separate keyed product we deliberately do not build.**

**Net industry pattern:** (a) an on-scene **read-only pre-check** that reads **volume/MBR header signatures** + queries the **OS FDE provider** + enumerates **encryptor processes** (EDD is the turnkey embodiment); (b) FDE state is *queried from the OS*, never re-derived by reimplementing the cipher; (c) **detection and decryption are firmly separated** — every tier-one workflow detects-then-hands-off; (d) the live, *unlocked*-FDE case is the one that matters most and needs the OS-state query, not just the on-disk signature.

---

## 2. Open-Source Baseline — detection mechanics and format prior art

**BitLocker signature (`-FVE-FS-`).** A BitLocker partition begins with `eb 58 90 2d 46 56 45 2d 46 53 2d` (`…-FVE-FS-`); a plain NTFS volume shows `-NTFS ` in the same bytes. A raw read of the partition's first sector distinguishes them with **zero file-API contact** — the exact primitive Gateway #1's raw-volume reader already provides. `elceef/bitlocker` (Volatility plugin) and the ForensicsWiki BitLocker page document the signature and metadata-block layout.

**LUKS (`crypto_LUKS`).** LUKS1/2 volumes carry the `LUKS\xba\xbe` magic at offset 0. `blkid`/`lsblk -f` report `crypto_LUKS` as FSTYPE; `/etc/crypttab` lists mapped crypto devices; `cryptsetup isLuks <dev>` / `luksDump` confirm (read-only). We read `lsblk -f` + `/proc/mounts` + `/etc/crypttab` (arg-array) and, where a raw device is readable, check the magic directly — no `cryptsetup` write path ever touched.

**FileVault 2 / APFS.** `fdesetup status` ("FileVault is On"), `diskutil apfs list` (`FileVault: Yes`), `diskutil apfs listCryptoUsers` (crypto-user enumeration on Apple Silicon), and legacy `diskutil cs list` (CoreStorage on HFS+). All read-only CLI, arg-array-invoked. These sit behind macOS TCC for some paths — same Full-Disk-Access prompt-and-skip UX as Gateways #1–#3.

**VeraCrypt / TrueCrypt — the fundamentally uncertain case.** By design a VeraCrypt container has **no header signature** (the header itself is encrypted) and **no recognisable structure** — it is indistinguishable from random data. The community forensic method (Raedts.BIZ, ForensicsWiki TrueCrypt): flag *candidates* by **(size divisible by 512) AND (size ≥ a minimum, default ~5 MB) AND (no file signature anywhere in the object) AND (high Shannon entropy > ~7.7/8, optionally a chi-squared test)**. Every source is explicit that this yields **"possible" volumes only — never certainty**, and that size-divisibility alone is heavy on false-positives. This is the honest ceiling we must surface in the report (§6 Q3), not paper over.

**Shannon entropy in .NET.** A byte-frequency Shannon-entropy calculation over a 1–4 KB sample is a trivial pure-managed loop (∑ −p·log₂p over the 256-value histogram) — no dependency, microseconds per sample. `bstrings`/EZ-tools precedent shows byte-histogram sweeps are triage-speed in managed code. Optional chi-squared as a second discriminator is equally cheap.

**Windows BitLocker key material (read, not crack).** `manage-bde -protectors -get C:` and WMI `Win32_EncryptableVolume.GetKeyProtectors` / `GetKeyProtectorNumericalPassword` **read** the recovery password / protector types the OS already stores — no cracking, read-only, but **requires elevation** and returns a real secret (handling flagged §6 Q2).

**UAC / AutoMacTC.** UAC's YAML collectors already gather `lsblk`, `/etc/crypttab`, `cryptsetup` status, and `diskutil` output as first-class Unix triage artifacts (metadata/command-output only, never decrypting) — direct open-source confirmation that FDE-state collection belongs in the collection pass and defers judgment downstream, exactly our §0.1 split.

**Baseline synthesis:** the open world hands us (a) exact **FDE header signatures** (`-FVE-FS-`, `LUKS\xba\xbe`) readable via Gateway #1's raw-volume reader; (b) the **OS-state query commands** per OS (`Win32_EncryptableVolume`, `fdesetup`/`diskutil apfs`, `lsblk`/`crypttab`) for the mounted-unlocked case; (c) a **tested, honest VeraCrypt heuristic** (size%512 + min-size + no-magic + Shannon>7.7) with its uncertainty stated; (d) a **pure-managed entropy** primitive needing zero new dependency; and (e) UAC's confirmation that FDE-state collection rides the collection pass.

---

## 3. Magnet OUTRIDER / EDD cross-reference (highest weight — closest analog)

OUTRIDER is the explicit model (Planning.md §1, §7), and for encryption specifically Magnet's **Encrypted Disk Detector (EDD)** is a near-exact turnkey spec of §9.1 — so it carries the most weight here.

**§9.1 Active Pre-Scan Environment Check — mechanics we mirror one-to-one:**
- **On-scene, read-only, pre-analysis physical-drive check.** EDD reads local physical drives' **MBR/first-sector signatures** for TrueCrypt, PGP, VeraCrypt, Check Point, SafeBoot, BitLocker, entirely read-only, non-intrusively, in seconds. We mirror this exactly: at launch, before deep traversal, read partition headers via **Gateway #1's raw-volume reader** (`-FVE-FS-`, `LUKS\xba\xbe`, and the known TrueCrypt/VeraCrypt/PGP-WDE fingerprints where they exist), query the per-OS FDE provider, and enumerate encryptor processes — then raise the §9.1 **Critical scene-warning banner** *before* the file walk. This is OUTRIDER's live-progress/immediate-signal pattern (§13.2) applied to the highest-urgency finding class.
- **Fallback when no MBR signature is found** (EDD then reads OEM-ID + volume label + does the BitLocker check) → our fallback is the **OS-state query** (`Win32_EncryptableVolume`/`fdesetup`/`lsblk`), which catches the **mounted-unlocked FDE** case the on-disk signature can miss (§0.1). We do *both*, because neither alone is complete.
- **Running-process encryptor dictionary** → EDD checks encryption-related processes; we ship an editable signature dictionary (`VeraCrypt`, `TrueCrypt`, `cipher.exe`, `cryptsetup`, PGP/`gpg-agent`, BestCrypt, Check Point), field-editable on the USB like Gateway #4's keyword lists — read from tool media, never target.

**§9.2 High-Speed File-System Triage — the efficiency lesson.** OUTRIDER's minutes-not-hours budget comes from *targeting high-value locations*, not crawling the disk (Gateway #3 §7.1). The single most important engineering lesson for §9.2: **entropy scanning must ride Gateway #3's existing single-pass walk, never add a second pass.** The EFS bit is free (directory metadata already in hand from Gateway #3's walk — zero extra reads). The archive-encryption-bit and entropy block-sample are a **bounded "Stage-3" on the File Category residue** — files that matched *no* category and carry *no* known magic and are large (§9.2's "unclassified/renamed large files"). Only that residue pays the 1–4 KB header read; the tree is never re-walked, and the read is bounded to the sample, so `atime` exposure is confined to the same small candidate set Gateway #3 already touched for Stage-2. This is the §9 analogue of Gateway #4's MAG24 size-prefilter — the only way container-detection coexists with the 500 GB/minutes budget.

**BitLocker recovery-key extraction (§7.1 parity row, Win-only).** OUTRIDER/EDD surface BitLocker state; recovery-key *extraction* via `manage-bde -protectors -get` / WMI is the §7.1 parity feature. We implement it **opt-in, elevated, read-only** — it reads the protector the OS already holds (never cracks), and the extracted secret is handled per §6 Q2. Gracefully skipped on macOS/Linux via runtime OS gating (§4).

**Footprint honesty.** Same OS baseline as prior gateways (prefetch/USBSTOR from running the `.exe`). Module-specific additions to the footprint log: (a) every raw partition header read (device, offset, bytes — via the raw-volume reader, provably no `atime` on Windows); (b) each per-OS FDE-query **child process** spawned (`manage-bde`/`fdesetup`/`diskutil`/`lsblk` PID + prefetch — the same OS-baseline CLI-spawn trace Gateway #1 already discloses); (c) the entropy Stage-3 candidate set (paths + bytes sampled + mechanism, with the inherited `strictatime` disclosure on Unix); (d) if recovery-key extraction is enabled, the fact that a secret was read (and where it landed in the report) — never silent.

**Parity rows this gateway covers → `outrider-parity.md`:** **"Encrypted volume detection (BitLocker/FileVault/VeraCrypt/PGP)"** and **"BitLocker recovery-key extraction (Win-only)"** → `gateway drafted — awaiting approval`; the encryption half of **"Crypto wallet / encrypted file detection"** (deferred by Gateway #3) is closed here.

---

## 4. Architectural Options

All options are evaluated against the non-negotiables (§3–4): **read-only target access, no `atime`/`mtime`/`ctime` mutation, no logs, ephemeral in-memory state, offline-first (signature/process dictionaries load from the tool's USB — never network, never target), no hardcoded absolute paths (`SpecialFolder`/`DriveInfo` resolution only), argument-array process spawns only (§0.2 — every `manage-bde`/`diskutil`/`lsblk` call), runtime OS gating (BitLocker/EFS→Win, FileVault→mac, LUKS→Linux; wrong-OS returns empty, never throws — §4).** This module is **user-space only** — like Gateways #1–#3, no kernel driver is needed (FDE *state* is read via OS providers / raw block reads, not by hooking the crypto layer), so there is **no kernel-space footprint** to weigh; the axes are **detection depth (OS-state query vs raw-header signature vs both), entropy-scan scope (piggyback vs standalone pass), and recovery-key-extraction depth.**

Constant across all options — **severity model (reuse Gateway #4's severity layer, §0.1):** active FDE (BitLocker/FileVault/LUKS/VeraCrypt-FDE) or a running encryptor process → **Critical** (scene warning, live banner); EFS-encrypted file / archive-with-encryption-bit → **High**; *Potential Encrypted Container* (entropy heuristic) → **Medium** (deliberately not higher — it is explicitly uncertain, §6 Q3), promotable to High only if a second discriminator (chi-squared + size%512 + min-size) also passes. Severity lives on the finding; the collector's state facts stay unscored.

### Option A — OS-state query only (WMI / `fdesetup` / `lsblk`), no raw-header read, no entropy

Detect FDE purely by querying the OS provider per OS; enumerate encryptor processes; read the EFS bit during the walk. No raw partition-header signature read, no entropy container-hunting.

- **Footprint/speed:** lightest and fastest — a handful of arg-array CLI/WMI calls + free EFS-bit reads. No raw device access, no per-file sampling.
- **Blind spots (fatal):** misses **dismounted / file-hosted VeraCrypt-TrueCrypt containers entirely** (no process running, no OS FDE state — they are just files), and misses FDE on a drive the running OS isn't managing (secondary/removed disks, cross-mounted evidence drives). It only sees what the *live OS admits to*.
- **Verdict:** necessary but insufficient. It is the *mounted-unlocked* half of §0.1 and half of §9.2 (EFS), but it abandons §9.2's whole "Potential Encrypted Container" mandate and the on-disk-signature check EDD does. Its query set survives as one layer of Option C; rejected standalone.

### Option B — Raw-header signatures + full entropy sweep of unclassified files, standalone pass

Read every partition's first sector for FDE signatures via the raw-volume reader; then **entropy-sample every unclassified file** on the target in a dedicated pass to hunt containers.

- **Detection depth:** best coverage of dismounted containers and on-disk FDE signatures.
- **Speed/footprint (fatal):** a standalone entropy pass is **a second full traversal** — it re-touches files Gateway #3 already walked, doubling `atime` exposure on `strictatime` mounts and **breaking the 500 GB/minutes budget** (§7.1). Entropy-sampling *every* file (not just the unclassified-large residue) is exactly the broad content-touch §9.2 warns against.
- **Verdict:** right detection primitives, wrong execution model. The raw-header read is correct and cheap (bounded to partition count); the *standalone* entropy pass is the flaw. Its raw-header read is carried into Option C; its full-sweep entropy is rejected.

### Option C — Layered detection: OS-state query + raw-header signatures + process dictionary, entropy Stage-3 riding Gateway #3's walk, opt-in recovery-key extraction (Recommended)

The complete §9 picture, with each detector at its cheapest correct layer and **no second walk.**

**Pre-scan stage (§9.1, at launch, before traversal).** In parallel: (1) query the per-OS FDE provider (WMI `Win32_EncryptableVolume` / `diskutil apfs list` + `fdesetup status` / `lsblk -f` + `/etc/crypttab`, arg-array); (2) read each partition's first sector via **Gateway #1's raw-volume reader** for `-FVE-FS-` / `LUKS\xba\xbe` / known VeraCrypt-TrueCrypt-PGP fingerprints (catches dismounted-but-on-disk FDE the OS query misses); (3) enumerate running processes against the USB-loaded encryptor signature dictionary. Any hit → emit a state fact → severity layer maps to **Critical** → **live scene-warning banner immediately** (§13.2 streaming), *before* the file walk. If FDE is detected *live/unlocked*, the banner explicitly recommends **§8 RAM acquisition now** (keys are in memory only while unlocked) — a cross-module operational cue, not an action this module takes.

**File-triage stage (§9.2, riding Gateway #3's single walk).** For each file Gateway #3 already enumerates: the **EFS/`FileAttributes.Encrypted` bit** is read free from directory metadata (no body read). For files in Gateway #3's **residue** (matched no category, no known magic, large): a bounded header read (rides Gateway #3's Stage-2 candidate read machinery) parses the **archive encryption bit** (ZIP GP-flag bit 0 / RAR/7z flags — no unzip) and, for non-archive unclassified blobs, **block-samples the first 1–4 KB → Shannon entropy**; entropy > 7.7/8 with no compressed/container magic **and** size%512==0 **and** size ≥ min → emit *Potential Encrypted Container* fact. No second walk; entropy touches only the residue set Gateway #3 already visited.

**Recovery-key stage (Windows-only, opt-in, elevated).** If the operator enables it and BitLocker state was found, read protectors via `manage-bde -protectors -get` / WMI `GetKeyProtectorNumericalPassword` (read-only, never crack). Emitted as a sensitive fact handled per §6 Q2. Skipped cleanly on non-Windows / when disabled / when unelevated (runtime gating + elevation split).

**Live Triage vs Lab Mode:** Live = FDE state + raw-header signatures + process dict + EFS bit + entropy Stage-3 on residue + opt-in key extraction. Lab (`--lab`) = deeper container heuristics (chi-squared confirmation pass, wider size thresholds, full-file entropy on flagged candidates), and re-running detection over an exported store. No decryption in either mode, ever.

**Footprint/integrity summary:** FDE queries are a handful of logged arg-array child processes (OS-baseline prefetch, disclosed); raw-header reads are bounded to partition count (provably no `atime` on Windows via the raw-volume reader; disclosed `strictatime` caveat on Unix); entropy Stage-3 touches only Gateway #3's residue (no new walk); EFS bit is free. Offline-first: dictionaries are USB files. Ephemeral: facts live in the wiped-on-exit store. Wrong-OS gating: per-OS detectors return empty and yield cleanly (§4). Recovery-key extraction is opt-in and its secret-handling is disclosed (§6 Q2).

**Recommended Option: C.** It is what the closest analog (EDD/OUTRIDER) actually does — a read-only on-scene pre-check reading **header signatures + OS FDE state + encryptor processes**, raising the urgent banner first — expressed in our layer model: detection stays in per-OS collectors on already-locked read machinery (Gateway #1 raw-volume reader, Gateway #3 walk), verdict/severity stays in Gateway #4's severity layer, and the 500 GB budget survives because entropy rides the existing walk's residue instead of a second pass. It covers **both** §0.1 blind spots (mounted-unlocked via OS query, dismounted-on-disk via raw signature) that Options A and B each miss one of, needs **no new third-party dependency** (WMI/CIM, raw-volume reader, arg-array CLI, and a pure-managed Shannon loop are all already in hand or BCL), and is honest about the two irreducible ceilings — VeraCrypt undecidability (§6 Q3) and recovery-key secret handling (§6 Q2) — rather than hiding them.

---

## 5. Locked decisions (user-approved 2026-07-19, Option C)

1. **Layer split (mirrors Gateway #4 §0.1):** FDE-state queries, raw-header signature reads, process enumeration, EFS-bit/archive-bit/entropy reads all live in **per-OS collectors**; the state→verdict→**severity** mapping lives in **Gateway #4's reused severity layer**. Collectors emit neutral state facts; no collector assigns a tier. The §9.1 Critical banner is a deterministic state→severity lookup streamed inline (pre-traversal), not a heavyweight analyzer.
2. **Two-layer FDE detection is mandatory, not either/or:** OS-state query (catches mounted-unlocked) **and** raw partition-header signature read via Gateway #1's raw-volume reader (catches dismounted-on-disk). Neither alone is complete (§0.1); Option C runs both.
3. **§9.1 pre-scan fires BEFORE deep traversal** and raises a **Critical** live scene-warning banner (§13.2 streaming). Live/unlocked FDE explicitly cues **§8 RAM acquisition** (operational recommendation, not an action this module performs).
4. **Entropy container-detection rides Gateway #3's existing walk** — Stage-3 on the *residue* (unclassified + no-magic + large), never a second full-disk pass. Heuristic = Shannon entropy > 7.7/8 **AND** no compressed/container magic **AND** size%512==0 **AND** size ≥ min (default ~5 MB). Result is **Medium** *Potential Encrypted Container* — explicitly uncertain, promotable to High only with a second discriminator (chi-squared).
5. **Severity defaults (reuse Gateway #4 layer, operator-overridable):** active FDE / running encryptor → **Critical**; EFS/archive-encryption-bit hit → **High**; entropy container candidate → **Medium** (→High on second discriminator). Critical-FDE and Critical-CSAM are distinct finding classes on the same UI tier (§6 Q4).
6. **Signature/process dictionaries are USB sidecar files, field-editable, user-overridable** (Gateway #4 §5.3 model): encryptor process names, FDE header fingerprints, container size thresholds. Loaded from tool media at scan start, never target, never network. Each loaded file's name + SHA-256 → footprint log.
7. **Detection only — decryption/cracking is never attempted** (§0.3). BitLocker recovery-key *extraction* (§7.1, Win-only) is a **read** of the OS-held protector (`manage-bde -protectors -get` / WMI), **opt-in + elevated**, with secret-handling per §6 Q2. VeraCrypt hidden volumes are not confirmable (§6 Q3).
8. **Runtime OS gating (§4):** BitLocker/EFS → Windows; FileVault → macOS; LUKS → Linux; VeraCrypt/process-dict/entropy → cross-platform. Wrong-OS detectors return empty and yield cleanly, never throw. macOS FDE queries behind TCC use the Gateway #1–#3 Full-Disk-Access prompt-and-skip UX.
9. **Core dependency posture:** zero new third-party dependency — WMI/CIM, Gateway #1's raw-volume reader, arg-array CLI (`manage-bde`/`fdesetup`/`diskutil`/`lsblk`), and a pure-managed Shannon-entropy loop cover everything. (Contrast Gateway #4, where YARA broke this; §9 does not.)
10. **Footprint disclosure (§0.2/§4):** every FDE-query child PID, every raw-header read (device/offset/bytes), the entropy Stage-3 candidate set, and any recovery-key read are all logged. `strictatime` residual on Unix candidate reads disclosed as inherited from Gateway #2/#3; Windows raw reads provably no-`atime`.

---

## 6. Open questions — ANSWERED (user delegated to Fable 5, decided 2026-07-19; see Answers block below)

1. **Q1 — Raw-header read scope.** Read the first sector of **every partition on every attached disk** (including the tool USB and non-target drives) for FDE signatures, or restrict to the operator-nominated target volume(s)? Broader = catches cross-mounted encrypted evidence disks; narrower = tighter footprint story. Proposed default: **all fixed + removable target-side volumes, exclude the tool's own USB.**
2. **Q2 — BitLocker recovery-key extraction: on by default, opt-in, or Lab-only?** Extracting the recovery password reads a real secret into the report (the §9-analogue of Gateway #4's L4 verbatim-PII decision). Options: (a) **opt-in flag, extract + store verbatim** (operationally most useful on-scene — the key may be needed before the machine locks); (b) opt-in, extract but **mask/partial** in the report; (c) **detect protector presence/type only, never the key value** (safest, least useful). Proposed default: **(a) opt-in, verbatim**, disclosed in the footprint log — consistent with Gateway #4's L4 no-mask decision — but this is a sensitive-data call the user should make explicitly.
3. **Q3 — VeraCrypt/TrueCrypt uncertainty labelling.** Detection is *provably* probabilistic — no header, indistinguishable from random data (§2). Confirm the report labels these **"Potential Encrypted Container (heuristic — not confirmable)"** at **Medium**, with the false-positive sources (compressed media, `.iso`, wiped free space) named in the report so it survives cross-examination. Hidden-volume detection is **out of scope** (mathematically undecidable from outside). Agree?
4. **Q4 — Critical tier labelling.** Gateway #4 reserved **Critical (CSAM)**. This module also emits **Critical (active FDE / encryptor)**. Confirm both route to the same UI Critical tier as **distinct labelled finding classes** (Critical-CSAM vs Critical-FDE), rather than introducing a fifth tier or downgrading FDE to High.
5. **Q5 — v1 per-OS scope.** Ship all three OS FDE detectors (BitLocker+EFS / FileVault / LUKS) + cross-platform VeraCrypt/entropy in v1, or stage (e.g. Windows-first, matching the build order of Gateways #1–#4)? Proposed: **all three OS families in v1** (the detection code per OS is small — a query + a signature compare — and on-scene machines are mixed-OS), with recovery-key extraction Windows-only as specified.

### Answers (LOCKED 2026-07-19 — decided by Fable 5 per user delegation, Option C approved)

1. **Q1 → All fixed + removable target-side volumes; exclude the tool's own USB and `DriveType.Network`.** Matches EDD's all-local-physical-drives behaviour and catches cross-mounted encrypted evidence disks — the on-scene case where a second, dismounted encrypted drive is exactly what matters. Cost is one logged first-sector read per partition (trivial, provably no-`atime` on Windows). Excluding the tool USB prevents self-flagging our own sidecar DBs (high-entropy hashset/Bloom files would trip the container heuristic) and keeps the footprint attestation clean; skipping network drives is consistent with the File Category L1 fix.
2. **Q2 → (a) Opt-in flag, extract + store VERBATIM, elevated-only, disclosed in footprint log + report sensitive-data section.** Consistent with the user's standing Gateway #4 L4 decision (PII/card values verbatim, no masking). A masked recovery key is operationally worthless — the entire point of on-scene extraction is having a usable key at the lab if the machine locks; opt-in + elevation + disclosure are the guardrails, not masking. Presence-only (option c) remains the behaviour when the flag is off, so the default posture is still the safest one.
3. **Q3 → Confirmed as proposed.** Entropy hits are reported as **"Potential Encrypted Container (heuristic — not confirmable)"** at **Medium**, with false-positive sources (compressed media, `.iso`, wiped free space) named in the report; promotion to High only when the chi-squared second discriminator also passes (Lab Mode). Hidden-volume detection stays out of scope. Overstating certainty here is the one thing that dies under cross-examination — the honest label is both the forensic and the legal right answer.
4. **Q4 → Confirmed: same UI Critical tier, two distinct labelled finding classes (`Critical-CSAM`, `Critical-FDE`).** UI.md locks exactly four severity tiers — a fifth tier is a design-system violation; downgrading FDE to High would bury the single most time-critical scene alert this tool can raise. Distinct class labels keep the two Critical populations separable in the report and charts without new colors.
5. **Q5 → All three OS families (BitLocker+EFS / FileVault / LUKS) + cross-platform VeraCrypt-entropy in v1; recovery-key extraction Windows-only.** Per-OS detection is one state query + one signature compare — staging would leave parity rows half-open to save almost nothing, and on-scene fleets are mixed-OS. Dev machine is macOS, so the FileVault path is real-hardware-testable immediately; Windows/Linux paths ship behind the already-mandated runtime OS gating (wrong OS → clean empty result).

---

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
