# Gateway Review #29 — RAM dump analysis: encryption key recovery and pattern scan

> **Type:** Planning.md §0.1 Mandatory Gateway Architectural Gate. New artifact family.
> **Parent:** Gateway #7 `ram-acquisition.md` §6 Q7 ("capture in Live, parse in Lab / a future §8-analysis gateway"). This is that gateway, narrowed to key recovery and pattern scan.
> **Module:** a new stage and new sub-artifacts of the existing `crossplatform.ramacquisition` (recommended), plus a new report screen **Keys & Secrets**.
> **Status:** ✅ **APPROVED 2026-12-02.** Option B, answers locked in §10a.
> **Sourcing:** web-checked items cite a source (§9). Items resting on training knowledge that the build must re-verify are marked **[verify]**.

## 0. Settled by the operator (not re-argued here)

| Decision | Consequence for this design |
|---|---|
| v1 scope (a): key recovery from the captured dump on Windows and Linux: BitLocker FVEK, VeraCrypt/TrueCrypt master keys, LUKS/dm-crypt master keys, generic AES-128/256 key schedules (aeskeyfind-style self-validating), RSA private keys (DER/PKCS) | One managed engine, five recognisers, one read of the dump |
| v1 scope (b): pattern scan of the dump reusing the existing analyzers: BIP-39 seeds, wallet private keys, URLs, emails, PII, operator keywords, YARA | Collector extracts candidate strings once; `KeywordHashAnalyzer` / `PiiEngine` / `YaraRunner` judge them as they judge any fact |
| Available in **Live**, opt-in checkbox under RAM capture ("Scan memory for encryption keys"); Lab may enable it by default | New `CollectionContext` flag mirrored into Lab, same pattern as `--recover-filevault-snapshots` |
| macOS: disclose as not possible | §0.2 |
| Structure parsing (Volatility-style processes, sockets, injected code) is **out of v1** | Future separate gateway (§7) |
| **Operator addition (2026-12-02):** recovered keys are a dedicated sub-artifact **"Recovered Encryption Keys"** under RAM capture, feeding a new top-level report screen **"Keys & Secrets"** in the sidebar findings group beside Critical Findings / Malware Detection, on laptop and phone reports. The screen also shows **Seed Phrases** (becoming its own sub-artifact under the keyword/PII analyzer, another agent's work). Headline USP, on a par with Evidence Gap and Network Activity | §5 (fact shape) and §6 (screen) |

### 0.1 What exists today (read from the code, 2026-12-02)

- `crossplatform.ramacquisition` (`src/ForenSight.Modules/crossplatform/RamAcquisitionModule.cs`) runs only with `CaptureRamOptIn` (CLI `--capture-ram`, GUI "RAM Capture" checkbox in `ModuleSelectionViewModel`). `LoadFor` = `VolatileFirst | BulkOutput` on Windows/Linux, `None` on macOS.
- **Windows:** ForenRam (first-party WDM driver, amendment 4) writes **raw, file offset = physical address, holes zero-filled**, `memory-<utc>.raw`, never compressed. It hashes **in-stream**; `MemoryAcquirerRunner` re-reads the file only when that digest is missing or mismatched. So on Windows the image is **normally never read back by ForenSight**.
- **Linux:** embedded AVML (x86-64 + aarch64) writes **LiME** (`memory-<utc>.lime`), **snappy-compressed only when the capacity check auto-enables compression**. `ImageHasher.HashFileAsync` then reads the persisted file **once**, sequentially, SHA-256 + MD5 pipelined. That pass is the natural host for the scan.
- One fact today: `RAM Capture Manifest` (`SystemContextMetric`): path, relative path, format, byte count, SHA-256/MD5, degraded flag. It is already in `FactFilePaths` (Scan set), `CorrelationTable` (Diag) and `HashExport`.
- `ModuleLoad.VolatileFirst` means **"runs first and alone, before any sibling touches the host"** (`ICollectorModule.cs:77`). A scan placed naively inside `CollectAsync` would hold every sibling module for the whole scan. §4 deals with this.
- Reusable pieces: `PiiEngine` already has `SeedPhrase`, `PrivateKeyBlock`, `BitcoinAddress`, `EthereumAddress` and wallet kinds; `KeywordMatcher` compiles the sidecar keyword/regex lists; `YaraRunner` spawns the bundled yara-x CLI by argument array; `CryptoWatchlist` checks addresses; `SelfIdentity` knows ForenSight's own process; `RawVolume` / `ReadOnlyOpen` give read-only sector access; `EncryptionDetectionModule` already identifies BitLocker/LUKS/VeraCrypt volumes and reads their headers.

### 0.2 macOS: what capture does today, and why keys are impossible

- **Current support:** no physical RAM image on any Mac. The module's macOS deliverable is the §8.2 **logical volatile-state collection** ("Live Memory": `vm_stat`, `memory_pressure`, targeted `vmmap`, swap usage, process and socket tables) plus an honest "physical RAM image not supported on this platform" manifest row. No kext is attempted.
- **Why key recovery cannot follow:** on Apple Silicon and T2 Macs the FileVault volume keys are wrapped by the Secure Enclave and used by the inline AES engine in the storage path. They are not present in application-processor RAM, so even a physical image would not contain them. On older Intel Macs without T2 the keys would be in RAM, but no capture path exists there either.
- **Disclosure line (footprint, macOS):** "Encryption keys were not searched for: macOS gives no physical memory image, and on Apple Silicon and T2 Macs the FileVault keys never leave the Secure Enclave." The checkbox is hidden on macOS, as RAM capture's physical path already is.

---

## 1. Industry standard: tier-one tools

| Tool | Memory key recovery | Pattern scan of the dump | How it is run |
|---|---|---|---|
| **Magnet OUTRIDER** | **None.** v2.0 added RAM capture with Magnet RAM Capture before the scan starts; no analysis of the image on-scene. Its encryption feature is detection (BitLocker on live systems since 1.3), not key recovery | None on the RAM image | Checkbox, Live only. See §3 |
| **Magnet AXIOM / AXIOM Cyber** | No first-party key carving from RAM **[verify]**; AXIOM processes memory images with an integrated Volatility engine for processes, network and artifacts, and accepts **user-supplied** BitLocker keys/recovery passwords to decrypt images | Yes, at the lab: keyword search and artifact carving across a memory image | Lab tool, hours not minutes |
| **Elcomsoft Forensic Disk Decryptor (EFDD)** | Yes: BitLocker (incl. To Go and TPM), PGP, TrueCrypt, VeraCrypt from memory dumps and hibernation files. LUKS is documented as **password-hash extraction only** in the help pages; newer marketing claims LUKS/LUKS2 key access (unconfirmed). **VeraCrypt 1.24+ keys are found only in dumps EFDD captured itself** | No | Lab tool, ships its own imager |
| **Passware Kit Forensic** | Yes: memory analysis for BitLocker, TrueCrypt, VeraCrypt, FileVault 2 (Intel pre-T2), PGP, and more **[verify the current list]**; can mount with the recovered key | No | Lab tool |
| **Volatility 3** | `windows.truecrypt.Passphrase` finds **cached TrueCrypt passphrases** only (caching is off by default). BitLocker FVEK recovery is a **community plugin** (elceef's Volatility 2 `bitlocker`, breppo's Volatility-BitLocker), using pool-tag scanning (`FVEc`, `Cngb`, `None`) **[verify per Windows build]** | `yarascan` (needs symbols/profiles for process context) | Python, Volatility Software Licence 1.0 |
| **MemProcFS** | Built-in `misc/bitlocker` (`m_misc_bitlocker.c`), "loosely based on the bitlocker volatility plugin"; writes `.fvek` files for dislocker. Works well on Windows 7 and 10/11; **Windows 8 and early 10 can yield multiple wrong keys** | YARA (forensic mode) | Native, **AGPL-3.0** (some plugins GPLv3); Windows parsing wants PDB symbols, fetched online by default |
| **Velociraptor** | No key recovery. Acquires memory (WinPmem/AVML) and can YARA-scan live process memory or a file | `Windows.Detection.Yara.*` on process memory or files | Agent, AGPL-3.0 |
| **KAPE** | No. Orchestrates acquirers; analysis is left to modules wrapping other tools | No | Orchestrator |
| **FTK / EnCase** | No built-in AES schedule search **[verify]**; both decrypt BitLocker/VeraCrypt when **given** keys or passwords; EnCase can ingest memory images for string/keyword search | Keyword search across the raw image | Lab suites |

**Pattern:** (a) nobody in the on-scene triage class (OUTRIDER, KAPE, Velociraptor) recovers keys from RAM; it is a lab capability sold separately (EFDD, Passware) or a power-user plugin (Volatility, MemProcFS). (b) Every serious key finder is **attributed** (BitLocker via pool tags, VeraCrypt via driver structures, LUKS via headers), not a bare AES search, because a bare search on a live Windows box returns dozens of TLS and CNG session keys. (c) Commercial tools **prove** a key by mounting with it. Doing (a) on-scene in under three minutes, with (b) attribution and (c) proof, is the gap ForenSight can fill.

---

## 2. Open-source baseline and licences

ForenSight is proprietary. GPL/LGPL/AGPL code is never linked; at most spawned. Python was rejected for packaging. So every row below is **prior art to reimplement in C#**, not a dependency.

| Project | What it contributes | Licence | Usable how |
|---|---|---|---|
| **aeskeyfind** (Heninger, Feldman; "Lest We Remember", USENIX Sec '08) | The algorithm: at each offset, treat 16/32 bytes as a key, expand the schedule, compare with the following 176/240 bytes, allow bit errors for decayed RAM; entropy pre-check | Upstream tarball licence **unconfirmed**; the Debian man page is GPL-2+ (docs only) **[verify]** | **Algorithm only**, clean-room C#. The idea is published research |
| **rsakeyfind** (Heninger, Halderman) | Finds BER/DER RSA private keys (`30 82 .. .. 02 01 00 02 82 ..`) | As above **[verify]** | Algorithm only |
| **findaes** (Kornblum) | Faster AES-schedule finder | **[verify]** | Algorithm only |
| **Volatility 3** | `windows.truecrypt` structure offsets; `yarascan` | VSL 1.0 | Reference only. Python runtime rejected |
| **elceef/bitlocker**, **breppo/Volatility-BitLocker** | Pool tags and FVEK layouts per Windows version | **[verify]** | Layout reference only |
| **MemProcFS** | `m_misc_bitlocker.c`; `.fvek` output format | AGPL-3.0 | Reference only. Never linked; spawning it also drags in symbol downloads (breaks offline-first) |
| **dislocker** | Consumes `.fvek` (2-byte method + key) for read-only mount at the lab | GPL-2 | Not shipped. The **export format** targets it |
| **cryptsetup** | LUKS1/LUKS2 header and master-key digest layout; `--master-key-file` / plain-mode open | GPL-2 | Format reference; the export targets it |
| **yara-x** | Already bundled and spawned by `YaraRunner` | BSD-3 | Reuse as is |
| **BIP-39 wordlist / test vectors** | Already used by `PiiEngine.SeedPhrase` | MIT | Reuse |

**Baseline conclusion:** the algorithms are small and published (an AES schedule check is a few XORs per word; a DER RSA check is a length-prefixed parse plus `p*q == n`); the attribution data (pool tags, header layouts) is documented in public plugins. A first-party C# engine is smaller than any wrapper around these tools would be, and it is the only route that keeps licences clean, offline-first, and one read of the dump.

---

## 3. Magnet OUTRIDER cross-reference (carries the most weight)

- **OUTRIDER captures RAM and stops.** v2.0 added "capture the live system's RAM using the Magnet RAM Capture tool before a scan starts". The image is carried to the lab for AXIOM. Nothing on-scene reads it.
- **OUTRIDER's encryption feature is detection only.** It runs an encryption check before the drive scan (BitLocker live detection improved in 1.3). It does not recover keys; the free Magnet Encrypted Disk Detector is also detection only.
- **Consequence:** an investigator using OUTRIDER on a machine with a mounted VeraCrypt container learns "encryption present" and leaves with a RAM image that may hold the key, but no key. If that image is lost, or the lab's tool cannot find the key (EFDD's VeraCrypt 1.24+ limit is a real example), the container is gone.
- **Parity:** no OUTRIDER row is closed or lost; this goes **past** parity. When approved, `outrider-parity.md` gets a new row "RAM key recovery and pattern scan → no OUTRIDER equivalent (EFDD/Passware lab territory)". Not edited in this commit.
- **What we copy from OUTRIDER:** the checkbox model (explicit opt-in under RAM capture, never silent), and the headline-banner treatment of encryption state. **What we do not copy:** deferring all value to the lab.

---

## 4. Architectural options

All options share: dump stays on the operator's external media; nothing is written to the target; collectors emit `Severity = null`; the dump is opened through `ReadOnlyOpen`; work is spread with `context.CapWorkers(...)`, never a bare constant.

### Option A — Spawn external engines from the sidecar (MemProcFS / Volatility 3 / aeskeyfind builds)

- **How:** provision binaries in `sidecar/memory-tools/`, spawn each against the dump by argument array, parse output into facts.
- **Footprint:** none on the target beyond what capture already did (tools read the dump on external media). But MemProcFS wants Microsoft symbols, fetched online by default: an offline symbol cache must be provisioned or its BitLocker module degrades. Volatility 3 needs a Python runtime on the stick.
- **Speed:** each tool reads the whole dump separately: three tools = three full reads = 3× the I/O budget (§4.4). Outside the Live budget on any USB drive.
- **Licences:** spawning AGPL/GPL is legally possible but puts copyleft tools in the evidentiary chain with source-offer obligations; aeskeyfind's licence is unconfirmed.
- **Coverage:** LUKS, generic AES, RSA and pattern scan would each need a different tool; none attributes keys to the target's own volumes.
- **Verdict: rejected.** Fails "read once", fails Live budget, weak on attribution, licence friction.

### Option B — First-party C# engine as a post-capture stage of `crossplatform.ramacquisition`, one pass over the persisted image **(Recommended)**

- **How:** after the image is written and hashed, one streaming pass over the file feeds every recogniser in parallel per chunk. On Linux the pass **is** the existing `ImageHasher` read (the scanner subscribes to the same buffers), so the scan adds **zero extra I/O**. On Windows, where ForenRam hashed in-stream, the scan is the **one and only** read-back.
- **Scheduling:** capture stays `VolatileFirst` (alone, first). The scan must not hold siblings for two minutes, so the module returns its manifest fact as soon as capture and hashing finish, and the scan continues as a **post-volatile stage** that ScanRunner awaits before analysis begins. This needs one small Core seam (a module can hand ScanRunner a continuation task that runs beside siblings). Memory is already captured at that point, so siblings disturbing RAM no longer matters. Recorded as a build item; the alternative (a separate module id) is rejected below because it needs an entitlements reseal and breaks the operator's "sub-artifact under RAM capture" decision.
- **Footprint:** zero new target writes. Reads only the dump (external media) and, for key **proof**, a few sectors of target volumes inside `MountBoundary` (§4.3).
- **Speed:** I/O-bound; CPU work is vectorised and parallel (§4.4). 16 GB in 1–3 min on a USB 3 SSD.
- **Coverage:** all five v1 recognisers plus string extraction for the pattern scan, with attribution and proof.
- **Licences:** none added; all code first-party; yara-x reused.

### Option C — Option B's engine, scanning the image while it is being captured (tail the growing file)

- **How:** follow the writer (`ReportImageGrowthAsync` already watches growth) and scan each chunk as it lands, while it is still in the page cache.
- **Speed:** best wall time (scan overlaps capture; near-zero extra).
- **Forensic cost:** the scanner's buffers and CPU run **on the target during capture**, so pages not yet captured are disturbed by ForenSight's own activity (more "smear" in the image). That breaks the reason capture is `VolatileFirst`. Compressed LiME cannot be tailed.
- **Verdict:** offer later as an explicit opt-in ("faster, less clean image") if Option B's timings disappoint; not the default.

### Recommended Option: **B**

It is the only option that reads the dump once, keeps the image as clean as Gateway #7 made it, fits the Live budget, and attributes and proves keys rather than listing anonymous AES schedules. It needs no new module id, so no entitlements reseal (unless Q11 asks for LE-only gating).

### 4.1 Engine design (Option B)

**Chunking:** fixed 64 MiB chunks read sequentially; overlap of 4 KiB between chunks so no schedule, DER header or string straddling a boundary is lost; chunks dispatched to `context.CapWorkers(Environment.ProcessorCount)` workers; all-zero pages skipped with a vectorised check (ForenRam fills holes with zeros, so large regions vanish for free). LiME: parse range headers (`0x4C694D45`, start, end) to map file offset → physical address; compressed LiME: a first-party snappy frame decoder (~150 lines; avoids a new dependency).

**Recognisers (each self-validating):**

| Recogniser | Method | Validation (false-positive control) |
|---|---|---|
| AES-128/192/256 schedule | At 4-byte-aligned offsets, check the FIPS-197 recurrence: for words not at a round boundary `w[i] == w[i-Nk] ^ w[i-1]`, one XOR-compare per word, vectorised with `Vector256`; candidates that pass then get the full expansion compared exactly | Live dumps have no decay, so **exact match** of the full 176/208/240-byte schedule (no bit-error tolerance; chance match ≈ 2^-1000). Reject keys with fewer than 8 distinct bytes or Shannon entropy < 3.5 bits/byte (zeroed or patterned memory). Dedupe on key bytes; keep up to 16 offsets per key |
| XTS pairing | Two schedules within 1 KiB of each other → candidate XTS key pair (BitLocker XTS, VeraCrypt, dm-crypt `aes-xts-plain64`) | Pairing alone is a hint; proof comes from §4.3 |
| BitLocker FVEK | AES/XTS candidate preceded within 64 bytes by a pool tag `FVEc` / `Cngb` / `None` and the known FVEK struct shape per Windows build | Win 8 / early 10 multi-key ambiguity (MemProcFS note) disclosed; proof by trial decrypt |
| VeraCrypt/TrueCrypt master key | XTS pair inside a structure matching the driver's `CRYPTO_INFO` layout **[verify per version]** | Proof by trial decrypt. **Ceilings:** AES only (Serpent, Twofish, Camellia, Kuznyechik and cascades are not found); VeraCrypt "RAM encryption" (1.24+, off by default) defeats it; system-encryption purge-on-new-device may BSOD the host at capture time (a Gateway #7 concern, disclosed there too) |
| LUKS / dm-crypt master key | XTS pair or single schedule | **Definitive:** compare against every LUKS header in `MountBoundary`: LUKS1 `PBKDF2(key, mk-digest-salt, iterations) == mk-digest`; LUKS2 digest from the JSON area. A match is a mathematical proof |
| RSA private key | DER `SEQUENCE { INTEGER 0, n, e, d, p, q, ... }` (PKCS#1 and PKCS#8) and CNG `RSA2`/`RSA3` blobs | `p * q == n` with `BigInteger` (exact). Dedupe on modulus; emit the public-key fingerprint (SHA-256 of SubjectPublicKeyInfo) as a join key |
| Strings for the pattern scan | Printable ASCII and UTF-16LE runs ≥ 8 chars | Not judged here (§4.2) |

### 4.2 Pattern scan (reuse, not reimplementation)

- The collector does **not** run regexes over 16 GB. It extracts printable runs, then applies cheap **anchors** to keep only runs worth judging: keyword lists via `SearchValues<string>` (vectorised multi-string search), BIP-39 runs (≥ 12 consecutive wordlist words, `HashSet` lookup), wallet key shapes (WIF Base58 `5/K/L` 51–52 chars, 64-hex with context), `-----BEGIN` blocks, `@` for emails, `://` for URLs, digit runs for PII shapes.
- Surviving runs are emitted as **"Memory Pattern Hits"** facts: one row per distinct value (§2c: `occurrences`, first offsets, encoding), with a bounded context snippet. `KeywordHashAnalyzer`, `PiiEngine`, `CryptoWatchlist` then judge and score them exactly as they judge any fact field. That analyzer-side change lives in `analyzers/` (another agent is editing there now), so it is sequenced after that work lands.
- **YARA:** one spawn of the bundled yara-x against the dump file with rules from a dedicated `sidecar/yara-memory/` folder (memory rules differ from file rules); per-run timeout scaled to dump size; no process context in v1 (that needs structure parsing). Absent rules = disclosed skip.
- **"Only in memory" flag (proposed, high signal):** the analyzer marks a URL/email/keyword hit `also_on_disk = false` when no disk-collected fact holds the same value. A URL that exists only in RAM is private browsing, Tor, or a deleted trace. The report shows memory-only values first.
- **Live vs Lab split (Q5):** Live = keys + seeds + wallet keys + keywords + private-key blocks. URLs, emails, general PII and YARA = on by default in Lab, available in Live only if the operator also ticks them (a live Windows dump holds hundreds of thousands of OS-internal URLs).

### 4.3 Proving a key: trial decryption, read-only

- For each attributed candidate, read **one or two sectors** of the matching volume's **ciphertext** through `RawVolume` (Windows: `\\.\PhysicalDriveN` at the partition offset, because `\\.\C:` returns plaintext; Linux: the dm-crypt backing device, not `/dev/mapper/*`), decrypt in memory, and check for a filesystem signature (NTFS `NTFS    `, FAT/exFAT, ext superblock magic, APFS/HFS+ not applicable).
- LUKS uses the header digest instead (no data decryption at all).
- Nothing is mounted, nothing written; the decrypted bytes are discarded. This is **proof**, not decryption of evidence; but Gateway #5 §0.3 says "decryption is never attempted", so the operator must approve this explicitly (Q4).
- **Only volumes inside `MountBoundary` are tried** (the "scan only the selected volume" rule). A key whose volume was not selected stays "Attributed, not proven" with the reason.

### 4.4 Performance budget (Live target: 1–3 min on a 16 GB dump)

| Destination drive | Sequential read | 16 GB read | Fits budget? |
|---|---|---|---|
| USB 3.2 NVMe SSD (10 Gbps) | ~900 MB/s | ~18 s | Yes |
| USB 3 SATA SSD | ~420 MB/s | ~40 s | Yes |
| USB 3 HDD | ~120 MB/s | ~2.3 min | Yes, just |
| USB 2 stick | ~30 MB/s | ~9 min | **No**: pre-flight warns with the estimate; operator can untick |

- CPU: the AES recurrence check is a few XOR-compares per 4 bytes; vectorised it runs at several GB/s per core, so 4 workers stay ahead of any USB drive. String anchoring with `SearchValues` is similar. On Linux the hash pass already reads the file, so the scan costs only CPU.
- A pre-flight estimate (`dump bytes / measured read rate of the first 256 MiB`) is shown in the live progress and written to the footprint; no fake percentages (UI.md).
- Linux compressed LiME: snappy decode is ~1 GB/s per core; still I/O-bound.

### 4.5 Self-echo and noise control

- **ForenSight's own memory is in the dump.** Capture runs first and alone, so little is loaded yet, but three things remain and must be suppressed, with counts disclosed:
  1. **Licence-derived keys.** Licensing Q8 holds an AES-256-GCM key HKDF-derived from the licence in process memory. The AES finder **will** find its schedule. Printing it would leak licence key material into a report. Fix: licensing exposes SHA-256 fingerprints of keys it derived this run (never the keys); the engine drops matches. **Security change: touches `licensing/`.**
  2. **Loaded wordlists and keyword lists.** The BIP-39 wordlist in our heap is an alphabetical run of wordlist words that passes the 4-bit checksum 1 time in 16: reject runs whose word indices are strictly increasing. A keyword hit whose surrounding 64 bytes equal the loaded list file's bytes is dropped.
  3. Strings inside the image region that maps ForenSight's own binary path (`SelfIdentity`) are dropped.
- **Unattributed AES keys** (TLS sessions, CNG, browser caches) are machinery, not user acts (Forensic Relevance §1a): they collapse into **one summary row** with a count, and every key goes to the export file. Edge case (§1c d): a key for a container that is dismounted now but seized later shows up as "unattributed"; the export keeps it, so the lab can try it.
- Every drop is counted per sub-artifact in the footprint, including a rule that dropped zero rows.

---

## 5. Fact shapes (operator addition)

All facts: module `crossplatform.ramacquisition`, `Severity = null` at collection.

### 5.1 `Recovered Encryption Keys` (one row per distinct key)

| Field | Example | Notes |
|---|---|---|
| `key_type` | BitLocker volume key / VeraCrypt master key / TrueCrypt master key / LUKS master key / dm-crypt key / AES key (unattributed) / RSA private key | Plain-language label |
| `algorithm` | AES-XTS-128, AES-XTS-256, AES-CBC-128 with Elephant diffuser, AES-256, RSA | |
| `key_bits` | 256 | For XTS, the data-key size (512-bit pair shown as "AES-XTS-256") |
| `key_hex` | (verbatim) | Masked on screen (§6.3) |
| `key_fingerprint` | `sha256:3f1a…c09e` (first 16 hex) | Safe identifier: shown unmasked, used for dedupe and joins |
| `unlocks` | `C: (BitLocker, volume GUID {…})`, `/dev/nvme0n1p3 (LUKS2, UUID …)`, `D:\vault.hc (VeraCrypt container)` | Null when unresolvable |
| `unlocks_reason` | "Volume header digest matches", "First sector decrypts to an NTFS boot sector", "Pool tag Cngb beside the key", "No matching volume on the selected drive" | Plain words |
| `confidence` | Weak / Plausible / Validated / Confirmed | Reuses `HitRater`'s confidence vocabulary: Weak = schedule only; Plausible = attributed by structure/tag; Validated = self-check (RSA `p*q=n`); Confirmed = unlocks proven (§4.3) |
| `dump_offset` | `0x1F3A20040` | First occurrence; physical address on Windows raw; LiME offsets mapped to physical |
| `occurrences` / `other_offsets` | 3 / `0x…; 0x…` | Capped at 16 |
| `dump_sha256` | from the manifest | Ties the key to the exact image |
| `dump_relative_path` | `memory-20261202T101500Z.raw` | |
| `export_file` | `keys/bitlocker-C-3f1a.fvek` | Relative to `--output` (§6.4) |
| `rsa_modulus_bits`, `rsa_public_fingerprint` | 2048, `sha256:…` | RSA only; join key to SSH/cert facts |
| `record_count` | 1 | §2c |

### 5.2 `Memory Pattern Hits` (one row per distinct value)

`value`, `kind` (keyword list name / URL / email / seed phrase / wallet key / PII kind), `encoding` (ASCII, UTF-16), `context_snippet` (bounded), `dump_offset`, `occurrences`, `other_offsets`, `dump_sha256`. Analyzer-added: `also_on_disk`, rating, severity. Seed phrases found here flow into the **Seed Phrases** sub-artifact the other agent is building, with `source = memory`.

### 5.3 `Memory Key Scan Summary` (one row per run, diagnostic)

Bytes scanned, zero bytes skipped, read rate, wall time, workers, recogniser counts, unattributed AES count, self-echo drops per rule, volumes tried for proof, ceilings hit (VeraCrypt non-AES, VeraCrypt RAM encryption suspected, YARA skipped).

---

## 6. Report: the **Keys & Secrets** screen (operator addition)

### 6.1 Placement

`screenList()` in `src/report-template/src/next/shell/sidebar.js`: `findings` becomes Critical Findings, Malware Detection, **Keys & Secrets** (icon `key`), Search. Laptop and phone reports both. The phone report already uses the `key` icon for Financial Activity; the build picks a distinct icon (`lock`) or the operator rules (Q12). Count pip = rows, sevdot = worst tier, as the other findings entries.

### 6.2 Grouping: by what the secret unlocks

The screen is a **cross-module view over existing facts** (like Critical Findings), never a second copy of them. Each row links back to its source sub-artifact.

| Group (in order) | Contents | Laptop | Phone |
|---|---|---|---|
| **Unlocks a drive or container** | One card per volume/container: header = the volume (`C:`, `/dev/nvme0n1p3`, `D:\vault.hc`) with its encryption state from the Encryption module; inside, every key that unlocks it: RAM-recovered FVEK/master key, **BitLocker Recovery Key** found by the Encryption module (same volume GUID), confidence, export file | Yes | No (no RAM) |
| **Wallets** | Seed Phrases (disk, messages, memory), wallet private keys (memory, disk), with chain and watchlist result | Yes | Yes |
| **Network and device passwords** | Saved Wi-Fi Passwords (macOS keychain, Windows), iPhone Wi-Fi passwords, Android Wi-Fi networks with a stored key | Yes | Yes |
| **Private keys** | RSA private keys from RAM (validated), private-key blocks found by PII on disk, each with its public fingerprint and any matching SSH key or certificate | Yes | Rare |
| **Other keys in memory** | One collapsed row: "N further AES keys were found in memory and not matched to any drive", with the export file | Yes | No |

An empty group is hidden; an empty screen says what was looked for and why nothing showed (e.g. "Memory was not scanned for keys: the option was not ticked"), so "nothing" is never ambiguous.

### 6.3 Masking and reveal

> **Superseded 2026-12-08** (see `file-category.md` amendment of that date). ForenSight now shows
> every secret in full, everywhere: on screen, in print, and in the CSV/JSON exports. There is no
> mask, no Reveal control, and the `--redact-secrets` flag was removed. The text below records the
> original design.

- ~~On screen, every secret value (`key_hex`, passwords, seed words, private-key blocks) is **masked by default**: fingerprint plus first and last 4 characters (seeds: first and last word). A per-row **Reveal** control shows the value; **Copy** copies it.~~ Now shown in full; **Copy** remains.
- `key_hex`, `private_key`, `seed_phrase` are rendered with `textContent` only (unchanged — untrusted text is never `innerHTML`).
- `facts.json`, `case.sqlite` and the data inside `report.html` keep values **verbatim**, matching the approved BitLocker recovery-key precedent (Gateway #5 Q2: a masked key is operationally worthless). The Q9 `--redact-secrets` export variant was built, then removed on the 2026-12-08 decision.

### 6.4 Export of key material

- Written **only** into the operator's report folder: `<output>/keys/`. Never the target, never temp on the target.
- Formats that open evidence at the lab without retyping: BitLocker `.fvek` (2-byte method + key, the dislocker format); LUKS/dm-crypt raw binary master key (for `cryptsetup --master-key-file`); VeraCrypt/TrueCrypt raw XTS key pair plus a text note on how to open read-only (dm-crypt plain mode, data offset); RSA as PEM; `unattributed-aes-keys.txt` (hex, one per line, with offsets).
- Each file is hashed into the scan's hash export, is listed in the footprint, and is resolved in `FactFilePaths`.
- The footprint states plainly: "This report folder now holds keys that decrypt evidence. Handle it as you would the evidence itself."

### 6.5 Severity (analyzer layer only)

Proposal for the analyzer (Q8): Confirmed key that unlocks a selected volume/container → **High**; Plausible/attributed → **Medium**; unattributed summary → **Low**; RSA private key → **Medium**, **High** when it matches a collected public key or certificate. Critical stays reserved for `CriticalFde`/`CriticalIoc` (the encrypted volume itself already carries `CriticalFde`). Seeds keep `PiiEngine`'s existing rating.

---

## 7. Out of scope (future gateways)

- **Structure parsing** (process list, sockets, injected code, per-process YARA): needs symbol tables or kernel profiles; separate gateway. It would also let keys be attributed to processes (e.g. "held by `veracrypt.exe`").
- Serpent/Twofish/Camellia/cascade VeraCrypt keys; VeraCrypt RAM-encryption bypass (EFDD's capture-time method).
- Running the same engine over `hiberfil.sys` / `pagefile.sys` exports (page-and-hibernation amendment): a natural follow-on, needs Xpress decompression; Q10.
- Password-hash extraction for brute force (EFDD territory); mounting anything.

---

## 8. Global standards and non-negotiables check

| Standard | How this design meets it |
|---|---|
| Read-only target | Reads the dump on external media and a few ciphertext sectors via `RawVolume`/`ReadOnlyOpen`; writes only to `--output` |
| No timestamp mutation | Raw sector reads; dump opened `ReadOnlyOpen` |
| Ephemeral / no logs | Keys live in facts in the wiped-on-exit store and the operator's report folder only |
| Offline-first | No symbols, no lookups; first-party code; no network exception added |
| Scan only the selected volume | Trial decryption limited to `MountBoundary` (Q6) |
| No shell concatenation | yara-x spawn reuses `YaraRunner`'s argument arrays |
| Runtime OS gating | macOS: disclosed, empty; wrong OS returns empty |
| Parallel scan | Chunks dispatched with `context.CapWorkers(...)`; Core seam so the scan runs beside siblings, not ahead of them |
| Performance | One streaming read; fused with the hash pass on Linux |
| Noise reduction | §4.5; per-sub-artifact drop counts in the footprint |
| "About this artifact" briefs | New entries: `Recovered Encryption Keys`, `Memory Pattern Hits`, `Memory Key Scan Summary`; `template.html` rebuilt |
| Correlation projection | All three listed in `CorrelationTable.cs` as not-an-act: a key or string in RAM has no time of act (memory holds no timestamps); RSA public fingerprint offered as a join key |
| Content identity | Not applicable (no file bodies on the target are read); the dump's SHA-256 comes from the manifest |
| Collected-file paths | Keys and hits resolve to the dump file (Scan set beside `RAM Capture Manifest`); exported key files hashed |
| Wording | "artifact", Title Case labels, no "probed", no Gateway numbers in the report, neutral third person |
| Footprint honesty | No new target footprint; self-echo drops, ceilings, export of secrets and USB-2 slowness all disclosed |
| Licensing | No new module id → no `entitlements.bin` reseal. **Exception:** if Q11 makes key recovery LE-only, it needs either a new module id (reseal + pin update) or an entitlement flag (licensing change). The self-key fingerprint seam (§4.5) touches `licensing/` and is reviewed as a security change |

---

## 9. Real-host verification plan

| Host | Seed (new `tools/vm-seed/` scripts) | Ground truth | Pass condition |
|---|---|---|---|
| **Windows VM** (ARM64 test VM; x64 still unverified for ForenRam, so x64 key recovery stays "unverified" until it is) | `seed-windows-memkeys.ps1`: BitLocker on a secondary VHDX data volume (recovery password protector), a mounted VeraCrypt AES file container, a second container in Serpent (ceiling check), a BIP-39 **test-vector** phrase in an open Notepad window, a test RSA key loaded in `ssh-agent`, a keyword from the sidecar list typed into Notepad | FVEK: trial decrypt proves it; cross-checked once by running MemProcFS **on the VM only** (verification aid, never shipped). VeraCrypt: trial decrypt. Recovery password: `manage-bde -protectors -get` | BitLocker key Confirmed and matched to the volume GUID; VeraCrypt AES Confirmed; Serpent container disclosed as not searchable; seed and keyword hits present; no licence key and no wordlist self-hit in output |
| **Linux VM** | `seed-linux-memkeys.sh`: LUKS2 and LUKS1 on loop-device files, opened; a dm-crypt plain mapping; same seed/keyword/RSA plants. Captures both uncompressed and compressed LiME | `cryptsetup luksDump --dump-volume-key` (LUKS2) / `--dump-master-key` (LUKS1) | Each master key Confirmed by header digest; compressed and uncompressed runs give identical key sets |
| **Mac (dev host)** | None | — | Checkbox absent; footprint shows the macOS disclosure line; engine throughput measured offline against VM dumps copied to the external SSD (`/Volumes/exFAT`, deleted afterwards) to check the §4.4 budget |

Also: a tripwire test asserts every raw-device path used for proof resolves on the host it runs on (skips cleanly elsewhere); the integrity suite asserts the scan writes nothing outside `--output` and opens no socket. Run via `tools/vm-seed/verify-windows-module.sh` / `verify-linux-module.sh`.

---

## 10. Approval questions

1. **Option:** approve **Option B** (first-party C# engine, post-capture stage of `crossplatform.ramacquisition`, one read of the dump, Core seam so siblings are not held)? Option C (scan while capturing) deferred as a later opt-in?
2. **Flag names:** CLI `--scan-memory-keys` (requires `--capture-ram`; implied by `--lab` when `--capture-ram` is set); GUI checkbox "Scan memory for encryption keys" nested under RAM Capture. Agree?
3. **Recognisers v1:** AES schedules (4-byte aligned, exact match), BitLocker FVEK, VeraCrypt/TrueCrypt **AES only**, LUKS1/LUKS2, dm-crypt, RSA (DER + CNG blobs). Serpent/Twofish/cascades disclosed as not searched. Agree?
4. **Trial decryption to prove a key** (one or two ciphertext sectors decrypted in memory, nothing mounted, nothing written): approve this as an exception to Gateway #5's "decryption is never attempted"? Without it, BitLocker and VeraCrypt keys top out at "Plausible".
5. **Pattern scan in Live:** keys + seeds + wallet keys + keywords + private-key blocks in Live; URLs, emails, general PII and YARA on by default in Lab, separately tickable in Live. Agree, or everything in Live?
6. **Proof only on selected volumes:** limit trial decryption to `MountBoundary` (other volumes' keys stay "not proven, volume not selected")? Or allow reading the first sectors of all attached volumes, as Gateway #5 Q1 does for detection?
7. **Unattributed AES keys:** one summary row + export file (recommended), or one row each?
8. **Severity:** Confirmed unlocking key High, attributed Medium, unattributed Low, RSA Medium/High on a match; Critical not used. Agree?
9. **Secrets at rest:** verbatim in `facts.json` / `case.sqlite` / report data (BitLocker precedent), masked on screen with Reveal, always masked in print. Also add a `--redact-secrets` option for reports shared beyond the case team?
10. **Key export files** in `<output>/keys/` (`.fvek`, raw LUKS key, VeraCrypt key pair, PEM, unattributed list): approve? And should the same engine later scan `hiberfil.sys`/`pagefile.sys` exports (separate amendment)?
11. **Entitlement:** is RAM key recovery available to every licence that has RAM capture, or LE-only? LE-only means a module-id split or a licensing change plus `entitlements.bin` reseal.
12. **Screen name and contents:** "Keys & Secrets" in the findings group, laptop and phone, grouped as §6.2 (drives/containers, wallets, network and device passwords, private keys, other keys in memory), pulling in the existing BitLocker Recovery Key, Saved Wi-Fi Passwords, iPhone Wi-Fi passwords, Android Wi-Fi keys, Seed Phrases and private-key blocks by reference. Approve the name, the groups, and the inclusion of the existing on-disk secrets? Icon: `lock` (phone already uses `key` for Financial Activity)?
13. **Self-key suppression:** approve licensing exposing per-run fingerprints (never keys) of the keys it derives, so the engine can drop ForenSight's own key material from reports? (Security change in `licensing/`.)

## 10a. Approval (2026-12-02)

> **Status: ✅ APPROVED.** Operator approved Option B and the recommended answer to every question.

1. Option B; Option C deferred as a later opt-in.
2. `--scan-memory-keys` (requires `--capture-ram`, implied by `--lab`); GUI checkbox under RAM Capture.
3. Recognisers v1 as listed (AES, BitLocker FVEK, VeraCrypt/TrueCrypt AES only, LUKS1/2, dm-crypt, RSA).
4. Trial decryption in memory approved as an exception to Gateway #5.
5. Live: keys, seeds, wallet keys, keywords, private-key blocks; URLs, emails, general PII and YARA default in Lab, tickable in Live.
6. Proof only on selected volumes (`MountBoundary`).
7. Unattributed AES keys: one summary row plus export file.
8. Severity as proposed; Critical not used.
9. Secrets verbatim at rest, masked on screen with Reveal, masked in print; add `--redact-secrets`.
10. Key export files approved; hibernation/pagefile scan is a later amendment.
11. Every licence with RAM capture. Not LE-only; no `entitlements.bin` reseal.
12. "Keys & Secrets" screen, §6.2 groups, existing on-disk secrets by reference, icon `lock`.
13. Licensing exposes per-run key fingerprints (never keys) for self-key suppression.

## 11. Build estimate (after approval)

| Work | Sessions |
|---|---|
| Engine: chunked reader, LiME + snappy, AES recurrence finder, XTS pairing, RSA DER/CNG, self-echo filters | 2 |
| Attribution and proof: BitLocker pool tags, VeraCrypt structures, LUKS digests, raw-sector trial decryption | 1.5 |
| Pattern scan collector side + yara-x on the dump; Core continuation seam; CLI/GUI flag; footprint lines | 1 |
| Analyzer side (memory-only flag, severity) — after the other agent's `analyzers/` work lands | 0.5 |
| Keys & Secrets screen (laptop + phone), briefs, masking/reveal, export files, `template.html` rebuild | 1.5 |
| Tests (synthetic dumps with planted schedules/keys), VM seed scripts, real-host verification on both VMs, docs (module reference, feature list + evidence, data formats) | 1.5 |
| **Total** | **≈ 8 sessions** |

## 12. Sources

- [Magnet OUTRIDER 2.0 release notes](https://docs.magnetforensics.com/docs/release-notes/outrider/update_outrider_2.0.0.html), [1.4.0 notes](https://docs.magnetforensics.com/docs/release-notes/outrider/update_outrider_1.4.0.html), [OUTRIDER 2.0 deep dive](https://www.magnetforensics.com/blog/magnet-outrider-2-0-scan-speed-comparison-feature-deep-dive-more/)
- [EFDD introduction](https://www.elcomsoft.com/help/en/efdd/introduction-efdd.html), [EFDD product page](https://Elcomsoft.com/efdd.html), [Breaking VeraCrypt: on-the-fly keys](https://blog.elcomsoft.com/2021/06/breaking-veracrypt-obtaining-and-extracting-on-the-fly-encryption-keys/)
- [VeraCrypt RAM Encryption](https://veracrypt.fr/en/VeraCrypt%20RAM%20Encryption.html)
- [MemProcFS FS_BitLocker](https://github.com/ufrisk/MemProcFS/wiki/FS_BitLocker), [MemProcFS repository (AGPL-3.0)](https://github.com/ufrisk/MemProcFS), [elceef/bitlocker](https://github.com/elceef/bitlocker), [dislocker](https://github.com/aorimn/dislocker)
- [Volatility 3 windows.truecrypt](https://volatility3.readthedocs.io/en/latest/volatility3.plugins.windows.truecrypt.html)
- [Princeton CITP cold-boot tools (aeskeyfind, rsakeyfind)](https://citp.princeton.edu/?p=97), [aeskeyfind README (Debian)](https://sources.debian.org/src/aeskeyfind/1:1.0-5/README/)

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
