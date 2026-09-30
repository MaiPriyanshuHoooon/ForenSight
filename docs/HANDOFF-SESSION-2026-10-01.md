# Handoff — 2026-10-01: carving false-positive overhaul + licensing commit

Written for the next session (a fresh Claude Code chat) picking this up cold. Read `CLAUDE.md` first, then
`docs/HANDOFF-SESSION-2026-09-30.md` §6 (the real-host measurements this plan rests on).

## 0. Access

- **Windows laptop** (Manisha's, operator-authorised; Manisha OK'd carving its C:): `172.20.10.2` on the phone
  hotspot, account `manisha malik`, key login works, session is elevated. The space in the name breaks
  `ssh -l`/`scp`; use a config file: `Host win / HostName 172.20.10.2 / User "manisha malik" / BatchMode yes /
  LogLevel ERROR` then `ssh -F <cfg> win`. cmd.exe mangles quoted PowerShell — send
  `powershell -NoProfile -EncodedCommand <base64 UTF-16LE>`. `-ExecutionPolicy Bypass` is refused by the
  auto-mode classifier: don't use it or route around it.
- **Linux VM** `priyanshu@172.16.247.129` (Ubuntu 26.04 **arm64**), `tools/vm-seed/verify-linux-module.sh`.
- **Mac**: no passwordless sudo — hand the operator a paste-ready `sudo` command for raw-device runs.
- **T7** (`S6XPNS0T722830R`, fingerprint `9ffae37b…`): exFAT partition + an unencrypted-looking "APFS" volume.

## 1. Operator decisions made 2026-09-30 (all APPROVED — implement)

1. **Self-carve guard → REFUSE.** When `--output` resolves to the same device/volume as the carve surface,
   carving refuses (hard, disclosed failure naming both), because it (a) re-carves its own output — proved
   on Linux: 1,220 / 4,098 carves (30 %) sourced from the run's own output blocks via `filefrag` — and (b)
   overwrites the unallocated evidence it is recovering. The footprint line "written ONLY to --output,
   never the target" must stay true. Compare devices, not paths (st_dev on Unix; volume GUID / disk extents on
   Windows; firmlinks on macOS — see CLAUDE.md System/Data split).
2. **Windows device length** — fixed, uncommitted, `DeviceLength.Probe` asks `IOCTL_DISK_GET_LENGTH_INFO`
   first on Windows (.NET `Stream.Length` on a volume handle returned the whole disk: 256,060,514,304 vs `C:`
   254,620,467,200 → phantom 1.44 GB "volume slack"). Operator approved a short carve re-run on the laptop
   to verify: footprint must read "length via Windows ioctl" and 254,620,467,200. Output must NOT be on C:
   once guard #1 exists — use the T7 or a second volume.
3. **Validate before emitting.** No unvalidated carve may reach `carved/` or facts.json when a validator is
   possible. Measured: Linux gzip 1,499/1,591 invalid, BMP 367/379 unrecognised; Mac gzip 1,698/1,698 invalid.
4. **Encrypted-surface detection.** Sample the free surface's entropy; if it is ciphertext, disclose
   "surface is encrypted — carving cannot recover content" and emit nothing, instead of random signature hits.

## 2. The operator's standard for carving (verbatim intent)

"Carving thousands of files having no real evidence — showing false positives is a disaster." Output must be
**real recovered user content, or nothing**. Precision over recall. Every emitted carve must survive a
full-structure validation (decode, not just magic bytes). Noise that is real but irrelevant (see §3) must
also be filtered per the Forensic Relevance Standard (CLAUDE.md §1a — "if the person had been asleep, would
this row still exist?").

## 3. What the 2026-09-30 carves actually contained (answer given to the operator)

- **Windows C: (12,123 carves)** — the PNGs are REAL bytes from free space, not made up and not test output,
  but they are machinery: of 6,209 PNGs, 3,211 are ≤64 px and 2,198 are 65–256 px; top sizes 256×256, 32×32,
  16×16, 48×48 — app/installer icons and UI assets from deleted update/installer/browser/icon caches. Only 97
  are >1024 px. All 717 JPGs are <200 KB (thumbnails / web cache, not camera photos). The 5 GB output cap
  was exhausted by this noise at 39 % of the surface, so the remaining 61 % was never looked at.
- **Why no family photos**: on an SSD, deleted files are TRIM'd and read back as zeros within minutes-hours;
  photos that were never deleted are allocated and (correctly) excluded by `--carve-free-space-only`.
  Carving an internal SSD recovers little by physics — every tool has this limit. Carving pays off on HDDs,
  USB sticks/SD cards (often no TRIM), disk images, and unallocated space of external media.
- **Mac**: Apple-silicon APFS encrypts file content in the FS layer; raw `rdisk` reads of free space are
  ciphertext. An **unencrypted** APFS volume (Intel Mac without FileVault, or an unencrypted external APFS
  such as the T7's "APFS" volume) returns plaintext and CAN be carved — subject to TRIM on SSDs. Verify this
  on the T7's APFS volume after the overhaul (seed: copy a few photos there, delete them, carve).

## 4. Work plan for the new session

**Step 1 — research (web, required; the operator asked for it explicitly).** How tier-one and open-source
carvers suppress false positives: Magnet AXIOM/OUTRIDER, X-Ways, EnCase, FTK, PhotoRec (per-format
`file_check_*` / `header_check_*` validation, minimum sizes, block-alignment), Scalpel/Foremost (why they
are noisy), bulk_extractor, the DFRWS 2006/2007 carving challenges and "Garfinkel, Carving contiguous and
fragmented files with fast object validation" (2007). Also: entropy-based encrypted/compressed-surface
detection, sector-alignment of headers (real files start on a cluster boundary on NTFS/ext4/APFS/FAT —
a header at a non-aligned offset in free space is almost never a file start), and icon/thumbnail/cache
suppression. Cite URLs. Record in `docs/PLAN-CARVING-PRECISION.md` (new) with a recommended design.

**Step 2 — plan** (Fable 5 per `delegation-workflow`) from that research: per-format validators (gzip:
inflate fully + CRC32/ISIZE; PNG: all chunk CRCs + IEND; JPEG: full decode to EOI; BMP: header sanity +
size/dims/bpp consistency; ZIP: central directory; PDF: xref/trailer; SQLite: header + page size + b-tree
page types), cluster-alignment requirement, entropy gate, relevance filter (drop icon-sized images /
known cache shapes — classify-then-drop per CLAUDE.md §2a so a scored hit can survive), self-carve guard,
and a disclosed per-format "found / validated / dropped (reason)" count table in the footprint.

**Step 3 — build → test → review → audit** (briefs below), then real-host gate on all three: Linux VM ext4,
laptop NTFS (output on T7), T7 APFS volume + T7 exFAT (unencrypted, the case where carving should shine),
Mac internal (must now report "encrypted surface" and emit ~0). Pass = every emitted file opens/decodes, and
the operator sees real recovered content.

**Also pending:**
- **Licensing commit** — uncommitted fix (MSFT30 strip, audit's 4 fail-closed fixes, GUI async) is verified on
  real Windows (T7 → `9ffae37b…`, internal → `c4eda39e…`, GUI responsive). Last gate: operator plugs T7 into
  the laptop, runs `E:\ForenSight\win-x64-fixtest\Gui\ForenSight.Gui.exe`, imports
  `win-x64-fixtest\license-dev-T7.forensight` → expect Valid. Then commit + push `main` (no tag), delete
  `win-x64-fixtest` + the dev licence from the T7. Real licence backup:
  `ForenSight\license.production-backup-2026-09-30.forensight` — import overwrites `license.forensight`;
  restore it from the backup after the test.
- **Linux licence on real USB**: pass the T7 through to the VM (Fusion → USB), run `license request` from a
  linux-arm64 build on the T7 → expect `9ffae37b…`.
- Leftovers on the laptop (operator said keep): `C:\ForenSight-verify\` (bin, dev licence, carve-out).
- `tools/apfs-v5.out` — never commit.

## 5. Agent briefs (paste-ready)

Workflow: planner (Fable 5) → collector-dev → test-engineer → code-reviewer → security-auditor; orchestrator runs
the full suite once at the end; agents run targeted tests only; one-line code comments; commit + push, no tag.

- **Research (general-purpose):** "Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight. Read CLAUDE.md and
  docs/HANDOFF-SESSION-2026-10-01.md §1–§4. Web-research how Magnet AXIOM/OUTRIDER, X-Ways, EnCase, FTK,
  PhotoRec, Scalpel/Foremost and bulk_extractor suppress carving false positives (per-format validation,
  cluster alignment, min sizes, entropy, cache/icon suppression), plus Garfinkel 2007 fast object validation.
  Cite every URL. Write docs/PLAN-CARVING-PRECISION.md: findings table per tool, then 2–3 design options with a
  recommendation for src/ForenSight.Modules/crossplatform/CarvingModule.cs. No code."
- **Planner (Fable 5):** "Read CLAUDE.md, the handoff and docs/PLAN-CARVING-PRECISION.md. Read CarvingModule.cs
  and its format table fully. Produce an implementation plan (files, validators per format, alignment gate,
  entropy gate, self-carve guard, relevance filter, footprint count table, tests) appended to that doc."
- **collector-dev:** "Implement docs/PLAN-CARVING-PRECISION.md's plan. Collectors keep Severity = null. Targeted
  tests only. Don't commit. Report files changed and any deviations."
- **test-engineer:** "Synthetic fixtures only: for each format, a valid file carves; a truncated / corrupt /
  magic-only fixture is dropped with the right reason; random-bytes surface → encrypted-surface disclosure,
  0 carves; output-on-target → refusal. Forensic-integrity suite must stay green."
- **code-reviewer / security-auditor:** standard briefs — correctness + over-engineering; zero-footprint, no
  write to target, validator decompression-bomb caps, disclosure completeness.
