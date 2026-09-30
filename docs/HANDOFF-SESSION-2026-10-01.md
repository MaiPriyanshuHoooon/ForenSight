# Handoff — 2026-10-01: carving precision overhaul (tier-one standard)

Written for the next session (a fresh Claude Code chat) picking this up cold. Read `CLAUDE.md` first, then
`docs/HANDOFF-SESSION-2026-09-30.md` §6 (the real-host measurements this plan rests on).

## 0. State at hand-off

**Committed + pushed on `main` (no tag):** `5af3b88` licensing (one USB stick = one fingerprint on every OS,
MSFT30 strip, fail-closed audit fixes, GUI import no longer freezes, dates as local time + offset),
`7cdade9` + `57d7bca` Licensing tab shows exactly the file the operator picked (no "(copied to …)" text; the
canonical `license.forensight` copy still happens silently so the next launch finds it).

**Uncommitted:** `src/ForenSight.Modules/common/DeviceLength.cs` — Windows asks `IOCTL_DISK_GET_LENGTH_INFO`
first (.NET `Stream.Length` on a volume handle returned the whole DISK, 256,060,514,304, not `C:`
254,620,467,200 → phantom 1.44 GB "volume slack"). Tests 98/98 on the Mac. Needs one real-Windows carve run
(operator approved): footprint must read "length via Windows ioctl (IOCTL_DISK_GET_LENGTH_INFO)" and
254,620,467,200. Output on the T7, never on C: (see §2 rule 1). Then commit. `tools/apfs-v5.out` — never commit.

**On the T7 right now (operator is trying the new Licensing path display):** `E:\ForenSight\win-x64-fixtest\`
= Debug GUI (dev trust anchor) + `license-dev-T7.forensight` (dev LAB, `9ffae37b…`) +
`license.REAL-backup.forensight` (copy of the real licence, hash `BCD33474…`). Importing ANY file overwrites
`E:\ForenSight\license.forensight`. **Cleanup when the operator is done** (over SSH, §1): copy
`license.REAL-backup.forensight` back over `E:\ForenSight\license.forensight`, verify hash `BCD33474…`, stop
any process running from `win-x64-fixtest`, delete the folder, confirm no `license-dev*` remains.


**IN FLIGHT at hand-off — carving flag rename (§2.2 rule 9).** An agent was mid-way through it when the chat
ended, so the working tree may hold a PARTIAL change. First thing: `git status` + `git diff --stat`. If the
rename is incomplete or broken, finish it with the brief "Carving flag rename" in §4 (it is self-contained);
then targeted tests, full suite once, commit + push. `DeviceLength.cs` is a separate uncommitted change —
don't mix it into that commit.

## 1. Access

- **Windows laptop** (Manisha's; operator-authorised; Manisha OK'd carving its C:): `172.20.10.2` on the
  phone hotspot, account `manisha malik`, key login, elevated. The space in the name breaks `ssh -l`/`scp`:
  write a config `Host win / HostName 172.20.10.2 / User "manisha malik" / BatchMode yes / LogLevel ERROR`
  and use `ssh -F <cfg> win`. cmd.exe mangles quoted PowerShell → send
  `powershell -NoProfile -EncodedCommand <base64 UTF-16LE>`. `-ExecutionPolicy Bypass` is refused by the
  auto-mode classifier — don't use it or route around it. The T7 is `E:` when attached there.
- **Linux VM** `priyanshu@172.16.247.129` (Ubuntu 26.04 **arm64**); `tools/vm-seed/verify-linux-module.sh`
  (it ends with `open report.html` — skip that step; memory `no-driving-user-apps`). Its dev licence was
  re-issued 2026-09-30 (VM NVMe serial changed → `ed8b2d6f…`).
- **Mac**: no passwordless sudo — give the operator a paste-ready `sudo` command for raw-device runs.
- **Dev signing**: `license issue --request <json> --provisioning tests/ForenSight.Tests/Resources/dev-provisioning.json
  --ledger <scratch>/dev-ledger.csv --yes` (keep dev rows out of the real ledger). Debug builds accept only
  dev-signed licences.

## 2. THE OPERATOR'S STANDARD FOR CARVING — read this before touching the module

Operator, verbatim intent: *"Carving thousands of files having no real evidence — showing false positives is
a disaster. It's not impressive."* and *"If carving is recovering real content, I must have seen at least one
image of my family in those thousands."* The goal is what a tier-one tool shows an investigator: **a short
list of real, openable, user-relevant recovered files — or an honest statement that nothing recoverable
exists.** Precision over recall. A carve the examiner cannot open, or that is an OS/app icon, is noise and
must not reach `carved/`, facts.json or the report.

### 2.1 What tier-one tools actually do (researched 2026-09-30 — verify/extend in Step 1)

| Practice | Who | Source |
|---|---|---|
| Signature hit is only a CANDIDATE; one or more format validations must pass before it is reported | Magnet AXIOM | [Magnet — Why false positives are important](https://www.magnetforensics.com/blog/false-positives-forensic-tools/) |
| Unallocated hits covered by a known deleted file's cluster runs are deduplicated — the $MFT-backed deleted file is shown, not a carve | Magnet AXIOM (NTFS/FAT) | same |
| Carved results lack names/dates/paths → parsing is preferred wherever metadata exists | Magnet AXIOM | [AXIOM — Parsing and carving](https://docs.magnetforensics.com/docs/artifacts/html-axiom/Content/artifacts/parsing-carving.htm) |
| Ignore header signatures not aligned to a **cluster** boundary (flag "c"); filter carved results by sector alignment — non-aligned hits are "more frequently garbage" | X-Ways Forensics | [X-Ways file type definitions](https://documentation.help/WinHex-X-Ways/filetypedefinitions.htm), [X-Ways forum 20.6](https://www.x-ways.net/winhex/forum/messages/1/5379.html), [X-Ways manual](http://www.x-ways.net/winhex/manual.pdf) |
| Discard a header hit when its footer is never found (flag "F") | X-Ways Forensics | same |
| Images below a minimum size are rejected (48×48 absolute floor; ~80×80 recommended) | X-Ways (picture analysis) | [X-Ways forum 17.9](https://www.x-ways.net/winhex/forum/messages/1/4448.html) |
| Full-structure validation per format: JPEG decoded with libjpeg to its footer; OLE sized from its FAT; ZIP footer found but integrity not checked (a known PhotoRec weakness) | PhotoRec | [PhotoRec Data Carving](https://www.cgsecurity.org/wiki/PhotoRec_Data_Carving) |
| Multi-tier "fast object validation": cheap checks discard most candidates, full decoders confirm the rest (JPEG, OLE, ZIP validators) | Garfinkel, DFRWS 2007 | [NPS copy](https://calhoun.nps.edu/server/api/core/bitstreams/22c52db8-a881-475e-9a66-7709b50176fb/content) |
| Known-file hash sets (NIST NSRL) remove OS/application files so only unknown/user files remain | Autopsy, Cyber Triage, FTK, X-Ways | [Autopsy hash lookup](https://sleuthkit.org/autopsy/docs/user-docs/4.3/hash_db_page.html), [DFIR Science — efficient NSRL](https://dfir.science/2022/02/A-more-efficient-NSRL-for-digital-forensics) |

### 2.2 Rules to implement (operator-approved 2026-09-30; refine with Step 1 research)

1. **Self-carve guard → REFUSE** when `--output` is on the carve surface's device/volume (compare devices,
   not paths: st_dev on Unix, volume GUID / disk extents on Windows, System/Data firmlinks on macOS).
   Proved: 1,220 / 4,098 Linux carves (30 %) came from the run's own output blocks; it also overwrites the
   evidence being recovered.
2. **Cluster alignment.** A header in free space must sit on a cluster boundary of the volume (the allocation
   map already knows the cluster size). Non-aligned = dropped (X-Ways "c").
3. **Validate, don't match.** Every format needs a structural validator that decodes the object, or the
   format is not carved: gzip → inflate fully + CRC32 + ISIZE; PNG → every chunk CRC + IHDR sanity + IEND;
   JPEG → decode to EOI (markers + Huffman scan) with sane SOF dims; BMP → header size/dims/bpp/offset
   consistent with length; ZIP → central directory + local headers agree; PDF → header, xref/trailer or
   `%%EOF` reached; SQLite → header, page size power of two, b-tree page types; GIF/TIFF/WAV/7z/RAR/MP4 →
   their own container structure. Footer never found → drop (X-Ways "F"). Decompression-bomb caps on every
   decoder. Measured need: Linux gzip 1,499/1,591 invalid, BMP 367/379 garbage; Mac gzip 1,698/1,698 invalid.
4. **Relevance filter (CLAUDE.md §1a — "if the person had been asleep, would this exist?").** Drop images
   under 80×80 (X-Ways' recommended floor) and square icon sizes (16/24/32/48/64/96/128/256) — Windows run:
   5,409 of 6,209 PNGs were ≤256 px icons. Drop carves whose hash is in a known-good set (reuse
   `analyzers/HashsetLoader.cs` / `HashSetStore.cs` + `sidecar/hashsets/`; NSRL-style). Use
   classify-then-drop (CLAUDE.md §2a) so an analyzer-scored hit (known-bad hash, PII) still survives.
5. **Prefer the named deleted file.** Where a deleted $MFT / ext4 / APFS record's runs cover the carve
   offset, report the deleted file (with name/path/dates) and suppress the anonymous carve (AXIOM dedupe).
   `analyzers.carvedname` already correlates — make it suppress, not just annotate.
6. **Encrypted surface detection.** Sample free-extent entropy; ciphertext (Apple-silicon APFS returns
   ciphertext from raw `rdisk`, BitLocker without unlock, FileVault) → one disclosure "surface is encrypted —
   carving cannot recover content", zero carves. Mac run: 1,698/1,698 hits were random.
7. **Cap on what matters.** The 5 GB cap filled with icons/garbage at 39 % of `C:` — after rules 2–6 the cap
   should count only kept objects; disclose per-format **found → validated → relevant → kept** counts with
   drop reasons in the footprint (100 % of removals disclosed, CLAUDE.md §2a).
8. **Report shape.** Group carved results the way an investigator reads them: pictures (with thumbnail),
   documents, archives, databases, media — each row openable. Nothing unopenable is ever listed.

9. **Scope (operator decision 2026-09-30, being implemented this session — check it landed):**
   `--carve-unallocated` = free space only (the default carve); `--carve-whole-disk` = allocated + free
   (explicit opt-in, turns carving on by itself); `--carve-free-space-only` removed. Carving allocated space
   only re-finds live files without names/dates. Recommended additions for the overhaul: file slack, volume
   slack, and targeted carving of pagefile/hiberfil/swapfile and SQLite freelist pages.

### 2.3 Answers already given to the operator (don't re-litigate)

- The Windows PNGs were real bytes, not made up or test output — but machinery: 3,211 ≤64 px, 2,198 at
  65–256 px (256×256, 32×32, 16×16, 48×48 icons from deleted installer/update/browser/icon caches); all 717
  JPGs < 200 KB (thumbnails/web cache).
- No family photos because: existing photos are allocated (correctly excluded by `--carve-free-space-only`);
  deleted ones on an SSD are TRIM'd and read back as zeros. Every tool has this limit on SSDs. Carving pays
  off on HDDs, USB sticks/SD cards, disk images, external media.
- Unencrypted APFS (Intel Mac without FileVault, or an unencrypted external APFS such as the T7's "APFS"
  volume) returns plaintext and CAN be carved.

## 3. Work plan

1. **Research (web, required — operator asked twice).** Confirm and extend §2.1: AXIOM (validation, dedupe,
   picture handling, what the Carved view shows), X-Ways (flags c/F/min size, "uncover embedded", duplicate
   filter), EnCase/FTK (Data Carver options, known-file filtering), PhotoRec per-format checks
   (`file_*.c` in testdisk source), bulk_extractor, Garfinkel 2007. Cite every URL. Write
   `docs/PLAN-CARVING-PRECISION.md`: per-tool findings, then 2–3 design options with a recommendation.
2. **Plan** (Fable 5, memory `delegation-workflow`) appended to that doc: files, validators, alignment gate,
   entropy gate, self-carve guard, relevance filter, dedupe, footprint count table, report grouping, tests.
3. **Build → test → review → audit** (briefs §4); orchestrator runs the full suite once.
4. **Real-host gate — pass = every listed file opens, and the operator sees real recovered content:**
   - Seed first (memory `seed-inode-reuse-invalidates-ground-truth`): copy a handful of real photos/PDFs to
     the T7's unencrypted APFS volume and to a USB/exFAT volume, then delete them; carve; they must come back
     and nothing else noisy.
   - Linux VM ext4, laptop NTFS C: (output on the T7; also verifies the DeviceLength fix), Mac internal (must
     report "encrypted surface", zero carves).
5. Update `docs/MODULE-INTELLIGENCE-PASS.md` carving notes and `docs/CROSS-OS-PARITY-CHECKLIST.md`; commit + push
   `main`, no tag.

**Also open:** Linux licence on real USB (pass the T7 into the VM via Fusion → USB, run `license request` from a
linux-arm64 build on the T7 → expect `9ffae37b…`). Laptop leftovers the operator asked to KEEP:
`C:\ForenSight-verify\` (bin, dev licence, carve-out).

## 4. Agent briefs (paste-ready)

Workflow: research → planner (Fable 5) → collector-dev → test-engineer → code-reviewer → security-auditor;
agents run targeted tests only; one-line code comments; commit + push, no tag.

- **Carving flag rename (core-backend):** "Read CLAUDE.md. Operator decision: `--carve-unallocated` = carve
  FREE SPACE ONLY (the default carve); NEW `--carve-whole-disk` = allocated + unallocated, turns carving on by
  itself, same Lab gating; REMOVE `--carve-free-space-only` (no alias). Map unreadable → free-space carve
  falls back to full surface, disclosed. `--no-carve` vetoes both. Replace CollectionContext.CarveFreeSpaceOnly
  with CarveWholeDisk (default false); thread through ScanRunner (both overloads), ScanSettings rows,
  CarvingModule scope + every footprint string naming a flag, PageHibernationExportCollector (mirrors the
  gate), CLI Program.cs, scan-templates.json (carveFreeSpaceOnly → carveWholeDisk, keep each template's
  intended scope, sweep templates default to free space), GUI (ModuleSelectionViewModel, ScanSession,
  MainWindowViewModel, LiveScanViewModel: toggles 'Recover deleted files from free space' and 'Carve the whole
  disk (allocated + free space)'), every test using the old names, and docs/manual + FEATURES-* +
  FEATURE-MATRIX + dist/README-CLI.txt + site/forensight-guide.html + course/00-orientation.md + gateways
  (dated amendment line). Don't edit dated HANDOFF/ANALYSIS/PLAN/PROGRESS docs. One-line comments, targeted
  tests only, don't touch DeviceLength.cs or tools/apfs-v5.out, don't rebuild apps, don't commit. Report
  files, each template's scope, GUI toggle behaviour, test results."
- **Research (general-purpose):** "Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight. Read CLAUDE.md and
  docs/HANDOFF-SESSION-2026-10-01.md §2–§3. Web-research how Magnet AXIOM/OUTRIDER, X-Ways, EnCase, FTK,
  PhotoRec (read testdisk's src/file_*.c validators), bulk_extractor and Garfinkel 2007 keep carving output to
  real, openable, relevant files: per-format validation, cluster alignment, footer requirement, minimum
  image size, known-file hash filtering, dedupe against deleted-file records, encrypted-surface handling, and
  how results are presented. Cite every URL. Write docs/PLAN-CARVING-PRECISION.md with a findings table and
  2–3 design options + a recommendation for src/ForenSight.Modules/crossplatform/CarvingModule.cs. No code."
- **Planner (Fable 5):** "Read CLAUDE.md, the handoff §2, docs/PLAN-CARVING-PRECISION.md, and CarvingModule.cs +
  its format table + common/AllocationMap*.cs + analyzers/CarvedName* in full. Append an implementation plan
  covering §2.2 rules 1–8: files, validator per format, gates, footprint count table, report grouping, tests."
- **collector-dev:** "Implement the plan in docs/PLAN-CARVING-PRECISION.md. Collectors keep Severity = null.
  Targeted tests only. Don't commit. Report files changed and deviations."
- **test-engineer:** "Synthetic fixtures only: per format, a valid file carves; truncated / corrupt / magic-only
  / non-aligned / icon-sized / known-hash fixtures are dropped with the right disclosed reason; a random-bytes
  surface → encrypted-surface disclosure and 0 carves; output-on-target → refusal. Forensic-integrity suite
  stays green."
- **code-reviewer / security-auditor:** correctness + over-engineering; zero-footprint, no write to the target,
  decoder bomb caps on every validator, disclosure completeness.
