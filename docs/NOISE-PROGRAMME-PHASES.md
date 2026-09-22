# Noise programme — THE LIVE TASK LIST

This is where the work is up to. `docs/HANDOFF-NOISE-PROGRAMME.md` is the METHOD and the standing
rules; this file is the state. Governing rules: `CLAUDE.md` §1a/§1b/§2a/§2b/§2c.

**Tick items off here as they are done, and add any task discovered along the way.** This is the file
to re-read after a `/clear`.

Legend: `[ ]` not started · `[~]` in progress · `[x]` done · `[!]` blocked or declined (reason given)

Per-OS the sequence is identical: sweep → measure → reason → propose → FP-check → build → re-verify →
commit. A rule ships only with a measured non-zero count from a real sweep, a false-positive check,
and real-host verification.

---

## Phase L — Linux  (VM `172.16.247.129`, Ubuntu 26.04 aarch64)

- [x] **L0** Reach the VM; elevated `full-forensic-sweep --lab`.
- [x] **L1** Measure the baseline; rank sub-artifacts by volume.
- [x] **L2** Reason per sub-artifact: machinery vs. person.
- [x] **L3** Propose native-signal rules, each with a measured count.
- [x] **L4** False-positive check every rule (user content / cloud / browser / shell history).
- [x] **L5** Build the rules. **ALL DONE + real-host verified.**
  - [x] **L5-R4** systemd units — dpkg `.list` ownership + `.md5sums` integrity. **337 → 48.** `2bc79c2`
  - [x] **L5-R1** `ext4 Journal (Deleted)` — `5,483 → 2,460`; `path_confidence=none` rows now **0**, replaced by one summary row naming 4,254 inodes, span 2026-08-13→09-13, 124 dirs / 1,204 files / 2,926 symlinks. `5f786b7`
  - [x] **L5-R3** container `File Hash` — `1,341 → 3`; empty files **0**. `5f786b7`
  - [x] **L5-R2** `Carved File` — `1,354 → 1,289`; unvalidated-at-cap **0**; bytes written **5.48 GB → 1.82 GB**. `5f786b7`
  - [x] **L5-F4** double-store fixed cross-OS (`e603b1c`). **Real host: Process Snapshot 139 rows / 139 pids; Network Connections 17 / 17.**
  - [x] **L5-F7 / D5** kernel threads — `pid==2 || ppid==2` AND no exe link AND no cmdline; both halves required so a real process is never dropped. **Real host: 143 excluded, Process Snapshot 564 → 139, all pids distinct.** The disclosure states that a malicious kernel-module thread is indistinguishable here.
- [x] **L6** Re-swept the VM 2026-09-13. **16,321 → 11,848 facts (27.4%).** Every rule confirmed fired; no rule removed zero.
- [x] **L7a** Committed `2bc79c2` + `5f786b7`.
- [x] **L7b** `docs/MODULE-INTELLIGENCE-PASS.md` updated 2026-09-18 — added the "Phase 1 §1a pass"
  superseding note. The section above it claimed Linux had no filterable noise left and told future
  sessions not to look; two host-verified rounds (−27.4%, then −42.0%) falsified that, and it had been
  measured against an exhibit whose two largest artifacts were truncated by log rotation.
- [x] **L8** Fable round two over `full-sweep-defects-20260913T174407Z` (15,413) → `docs/ANALYSIS-LINUX-NOISE-R2.md`. **Every count re-verified by the orchestrator.** Corrections forced by premise checks: L-DPKG-STAGING 347 → **330** (17 at 10:52Z have no dpkg transaction — kept); L-ACCT-HUMAN gains an `/etc/shells` survival test; L-PODMAN-SCAFFOLD re-worded (`/etc`,`/run` are ancestors of OCI mount destinations, not destinations). 85.4% of auditd and 65.4% of journald auth are the Mac's own SSH sessions — measurement artifact, no rule.
- [x] **L9** Built and merged (`db2c5cf`). All defects + rules shipped EXCEPT L-CARVE-DUP.
  - [!] **L-CARVE-DUP NOT BUILT — premise failed.** `CarvingModule` publishes each hit immediately (deliberate, for live progress on long carves) and `ScanRunner` de-dup cannot retract an already-published fact, so a collapsed row would ADD to the originals instead of replacing them. Needs buffering-to-end or a retract API. 100 rows of 1,289 — deferred, not hidden.
- [x] **L10 RE-SWEPT AND VERIFIED ON THE REAL VM**, 2026-09-16, `vm-results/linux/verify/full-forensic-sweep-20260916T171929Z/` — **15,413 → 8,937 facts (−42.0%)**.

| Sub-artifact | Before | After | Note |
|---|---:|---:|---|
| Audit Log (auditd) | 4,920 | **1,190** | −75.8%; projected ~1,146 |
| Auth / Logons (journald) | 3,270 | 2,709 | no rule — journal vacuumed older entries (Aug-16 620 → 311). **Unclassified rows 53 → 6, `login_failure` 2 → 20** (D-J2 recall) |
| ext4 Journal (Deleted) | 2,482 | **712** | −71.3%; `name_only` 2,382 → 44, bursts aggregated |
| System Journal (journald) | 782 | **355** | −54.6%; projected 453 |
| Podman Container Changes | 138 | **12** | −91.3%; projected 12–18 |
| Accounts (passwd/group) | 135 | **14** | exactly as projected |
| Package History (dpkg/apt) | 92 | 360 | **increase = recall**: 231 new dpkg entries from today's real package activity |

  - **Defect fixes confirmed on the real host:** auditd `Failed` 1,139 → 42 with 1,130 Success (**D-A1: 885 successful SSH logins no longer mislabelled**); sentinel `session_id` 1,960 → **0** (D-A4); 1,170 rows now carry `duration_seconds`; `event_type` now plain (`login` 937, `elevation` 150); AVC 306 → 41 shapes.
  - **SURVIVAL GATE PASSED** (re-seeded 2026-09-16, `crossplatform.deletedfiles-20260916T173125Z`): all **4/4** `FORENSIGHT-PATH-DEL-173108-L1..L4` recovered as their own rows with correct full paths; **0/4** LIVE negative controls wrongly reported deleted; all **200** deleted htree fixtures survive by name inside one 200-row burst.
  - **Why the first survival check looked empty:** the VM's **512 MB ext4 journal had rolled over**. Named rows in the new sweep span only 09-13 (54) and 09-16 (551); the 11-Sep fixtures were overwritten by today's package activity (231 dpkg entries, an 855-file `libudev`/`libply` burst). Host state, not filtering — proved by re-seeding.
- [x] **L11 `--carve-free-space-only` MEASURED ON THE REAL VM**, 2026-09-18. **It was never measurable on the
  sweep**: `AllocationMap` recognises FAT16/FAT32/exFAT only, so on the VM's ext4 root the flag fails open to
  the full surface by design — the sweep would have measured nothing. Measured instead on a 64 MB FAT32
  loopback (8 allocated JPEGs interleaved with 8 deleted 300 KB PDFs), carved twice:
  - Map read as **FAT32 (129,022 clusters, 512-byte cluster)**; **8 free extents totalling 63,596,032 B =
    94.8% of the surface**; the allocated 5.2% skipped, and the footprint says so in full.
  - **Zero recall loss:** both runs returned the same 8 PDFs at the same offsets with identical SHA-256 and
    `validated=true` at the full 307,215 bytes. Free-space-only is safe on a surface it recognises.
  - Incidental confirmation: `FormatStructure.JpegSkeleton` correctly rejected all 8 synthetic false SOI
    headers (SOI + APP0 then raw bytes, no SOS) — the fixture was invalid, the walker was right.
  - [x] **D-A1** 885 successful SSH logins report `outcome=Failed` · [x] **D-A4** sentinel ses/auid on 1,960 rows · [x] **D-A5** ambient filter before per-process split (20 + 7) · [x] **D-A6** NUL-prefixed lines (2)
  - [x] **D-J2** 28 invalid-user SSH attempts + 3 `su` unclassified · [x] **D-J1** 13 sudo `[...]` continuation fragments
  - [x] **D-C1** content extraction indexes the sidecar + output root (46 hits)
  - [x] **L-AUD-SESSION** 4,920 → 1,672 · [x] **L-AUD-CRON** → 1,521 · [x] **L-AUD-DENIAL** → 1,168
  - [x] **L-JNL-CRON** System Journal 782 → 453 · [!] **L-CARVE-DUP** 1,289 → 1,189 — declined, see L9
  - [x] **L-DPKG-STAGING** −330 (dpkg-corroborated) · [x] **L-DEL-BURST** name-only bursts → one row, every name kept
  - [x] **L-PODMAN-SCAFFOLD** 138 → 12–18 (OCI spec) · [x] **L-ACCT-HUMAN** 135 → 14 (+ `/etc/shells` guard)

  *(All of the above shipped in the `db2c5cf` L9 merge and were host-verified in L10 — the boxes were stale,
  ticked 2026-09-18 against `git log db2c5cf~12..db2c5cf`, not re-run.)*
- [x] **L12 YARA now RUNS ON LINUX — first rule evaluation ever on this OS**, 2026-09-18. Root cause was
  **the binary's NAME, not a missing binary.** The operator's real USB sidecar has carried all four
  yara-x 1.19.0 builds since August (`yara.exe` PE32+ · `yara-linux-x86_64` ELF static-pie ·
  `yara-macOS-arm64` · `yara-macOS-x86_64`). The repo-side `sidecar/yara/yr` was **byte-identical to
  `yara-macOS-arm64`** (`cf46b1b0…`) — the macOS build under a generic name — and
  `KeywordHashAnalyzerModule.ResolveYaraBinary` tries `yr` **first, on every OS**, before any
  architecture-specific name. Pushing that sidecar to the VM is how a Mach-O reached Linux.
  - **No code change.** The resolver is already correct against a properly-named sidecar; a magic-byte
    architecture check was considered and **rejected as code to detect a problem a rename prevents**.
  - Local `sidecar/yara/yr` renamed to `yara-macOS-arm64`; the VM's shadowing `yr` deleted.
  - `docs/manual/07-sidecar-provisioning.md` was the *cause* — it literally said `cp yr sidecar/yara/`.
    Rewritten: rename-on-copy, why, and a per-target release-asset table.
  - **aarch64 was the one genuine gap** — VirusTotal publishes no aarch64 Linux asset. Built from source
    on the VM (`cargo build --release -p yara-x-cli`, v1.19.0 tag) → ELF aarch64, `yara-x-cli 1.19.0`,
    the exact version `YaraRunner` §20 says the NDJSON parser was verified against. Installed as
    `~/sidecar/yara/yara-linux-aarch64`, sha256 `191518b3…`. 1.3 GB build tree removed.
  - **Real-host proof, not "empty is allowed":** 7.4 MB `rules.yar` compiled in 3.2 s, and the exact
    invocation `YaraRunner` issues (`scan -C -m --output-format=ndjson`) against EICAR returned a real
    hit — `TRELLIX_ARC_Malw_Eicar` — in precisely the `{"path":…,"rules":[…]}` shape `ParseOutput` expects.
  - **Windows YARA was never a missing binary either**: `yara.exe` has been on the sidecar all along and
    was simply never pushed to the laptop — the same provisioning gap as **W-OCR-PROVISION**. Push it at
    W11 and YARA runs there too. Real x86_64 Linux targets were always covered by `yara-linux-x86_64`.

- [x] **L13 CONFIRMATION SWEEP — real VM, 2026-09-18**, `vm-results/linux/verify/full-forensic-sweep-20260918T020656Z/`.
  Not a noise round: this verifies that the epoch-guard fix (`31198f3`+`a1ab5d9`) did not silently empty
  any collector, and that YARA evaluates rules end-to-end. **8,843 facts** vs L10's 8,937 (−1.1%).
  - **No sub-artifact disappeared.** Every one of the five collectors the epoch guards rewrote is
    producing facts: `Auth / Logons (journald)` 2,761 · `Audit Log (auditd)` 1,271 ·
    `Package History (dpkg/apt)` 481 · `Installed Applications` 90 · `Persistence (Live Snapshot)` 37.
    This is the check that matters — a parsing change is exactly what turns a working collector into a
    silently-empty one, and the suite cannot tell those apart.
  - Remaining drift is host activity, as before: ext4 deleted 712 → 437, auditd 1,190 → 1,271,
    `System Journal` 355 → **355 exactly**.
  - **Emitted timestamps kept their original `+00:00` shape** (verified in the deletion-burst row), so
    the schema change an early draft of the guard introduced did not reach a real sweep.
  - **YARA RAN END-TO-END FOR THE FIRST TIME ON LINUX.** Footprint: binary `yara-linux-aarch64` loaded
    (sha256 `191518b3…`, the build from L12), `rules.yar` loaded, `compile` spawned, then
    `scan -C -m --output-format=ndjson` spawned per candidate. **No wrong-architecture error.**
    **0 rule matches** on the 3 candidates that reached the tier (`evil.sh` in three container overlays)
    — now a legitimate forensic result, where before it was a silent skip. Note how few candidates reach
    YARA: tiers 1–2 (known-good suppression, known-bad hashing) resolve almost everything first, which is
    by design but means the tier's real-world value is still barely exercised. Worth a seeded
    rule-matching fixture before release, so "YARA found nothing" is known to be trustworthy.
  - **Harness contamination, disclosed:** the 2,398-entry deletion burst at 01:55Z is this session's own
    `rm -rf /var/tmp/yara-x` (the 1.3 GB build tree from L12), correctly aggregated into ONE row per §2c.
  - **Runner defect (minor):** `rsync` could not pull the root-owned `memory-*.lime` RAM image
    ("Permission denied"); its `.md5`/`.sha256` came through. The runner exits 0 regardless, so a failed
    pull is invisible — `verify-linux-module.sh` should either sudo-chown the output before rsync or fail
    loudly. Same class as L-FINDING-3.

### L1 note
`Auth / Logons (journald)` needs NO rule — see the "Declined" section below.

### Linux defects to decide on separately (not noise rules)
- [x] **L-FINDING-1 / D1** rotated logs — `audit.log` and `syslog` now read their `.1` sibling, parsed per file so `source_file` stays exact, and older plain/gzipped rotations are counted in the footprint. **Real host: auditd 491 → 4,920; 4,309 rows from `audit.log.1`.** Ceiling still in force: 20,000 lines per file (the `.1` hit it — oldest lines of that file dropped, contiguity with the active file kept) and `.gz` rotations are not decompressed.
- [x] **L-FINDING-2** carving disk use — cap-blobs no longer written (5.48 GB → 1.82 GB, `5f786b7`); the Linux runner's scan output moved from the 1.7 GB `/tmp` tmpfs to disk-backed `/var/tmp`.
- [x] **L-FINDING-3 / D4** both runners' fact counters now parse a JSON array AND JSON Lines, and exit non-zero on an unreadable file. Checked against a real file of each shape (11,570 and 11,848).
- [x] **L-FINDING-5 / D2** YARA wrong-architecture failure is now named as such, with the host architecture, and says outright that no rules ran so a clean result is not 'no malware'. **Real host confirmed.** The binary itself is still wrong-arch — provisioning an arm64 `yr` remains open.
- [x] **L-FINDING-6 / D3** one out-of-range Firefox cookie expiry now nulls that field only. **Real host: 23 such cookies, Cookies 152 → 198** — *correction 2026-09-14: 198 = 99 distinct × 2, the browser double-store (D-DOUBLE-BROWSER, W10).* Open: ~17 other `FromUnixTimeSeconds` calls in the tree are equally unguarded (install log, TCC, deleted-file and torrent parsers); none has crashed on a real host yet.

### Windows defects found in the W1 sweep
- [x] **W-FINDING-1 — FIXED in `6ab0ab6`, verified in the W9 footprint** (W8 §1.3). Original note: the deleted-record footprint text was STALE and FALSE. It says stamped rows are *"KEPT IN FULL … Nothing here is removed from facts.json"* — but §2a (operator decision 2026-09-13) removes noise from both outputs and `ScanRunner.DropSystemNoise` does exactly that. Measured: 338,049 deleted records found → 334,243 suppressed as servicing/framework noise → 3,806 collected → **2,850 stamped and then dropped** → ~947 in the report. The disclosure describes behaviour the code no longer has.
- [ ] **W-FINDING-2** 2,829 of 3,806 deleted records (74%) carry NO resolved path because the parent record was reused; unlocated records are kept only when the NAME looks like a user document/script/archive. A file deleted from a folder that was itself later deleted falls straight through that test. This is a RECALL problem, not a noise one.
- [x] **W-FINDING-3 — NOT A DEFECT, verified and closed.** The operator asked that a module which ran but found nothing still appear (saying so inside), while a module never selected stays hidden. **That is already exactly what ships**: `resolveModules` (`src/report-template/src/modules/data.js:125`) builds the sidebar from `ScanMetadata.ModulesRun` rather than from which modules produced facts, and `facts-table.js:515` renders "No facts collected for this sub-artifact." inside an empty one. The gaps in the W1 report were a module-SELECTION error on our side, not a report bug — and `windows.eventlogs` was additionally, correctly, skipped as superseded by `windows.eventlogs.lab` (disclosed in the footprint; running both doubles every event-log fact). Nothing built: the requirement was already met.

---

## Phase W — Windows  (REAL laptop `LAPTOP-VBA4PEFR`, Win 11 26200, AMD64, 7.8 GB RAM)

**HOST ADDRESS IS NOT STABLE — verify by MAC, not by IP.** On 2026-09-21 the iPhone hotspot had swapped assignments: the laptop was at **172.20.10.2** and the MAC had taken 172.20.10.3, so pinging the recorded address answered instantly from the Mac's own interface and every port read as refused. The laptop's MAC is `3c:21:9c:17:70:96`; find it with a ping sweep of 172.20.10.0/28 then `arp -a`. An ARP entry marked `permanent` is a local interface, i.e. this Mac, not the target.

Not a VM. Read-only discipline matters more here, and everything put on the machine gets cleaned up.

- [x] **W0** Reach the host over SSH (key auth, `Admin=True`, full token).
- [x] **W0a** Publish + copy a self-contained `win-x64` build (no .NET on the host).
- [x] **W0b** Mint a dev licence bound to this host's fingerprint. *(operator ran it — classifier blocks remote `license issue-dev`)*
- [x] **W0c** Copy `forenram_x64.exe`; on-host SHA-256 verified against the pinned digest in the signed manifest.
- [x] **W-RAM** **Verify RAM capture on x64** — the reason this machine was brought up; the VM is arm64, so only `forenram_arm64.exe` had ever run. **DONE**, `64c5352` — see `native/winram/TODO.md` "x64 verification".
  - [x] acquirer selection + signed-manifest integrity
  - [x] full capture — 11,551,113,216 B in 1 m 46 s
  - [x] Defender: no detection, real-time protection left ON
  - [x] recorded SHA-256 reproduced; Prefetch trace confirmed to actually occur
  - [x] provisioning seed deleted; a second capture (`RAM-X64-002`) is deliberately KEPT on the host for the operator's Volatility analysis
- [x] **W1** Elevated baseline sweep; measured. **137,970 facts** — see the W1 table below.
- [x] **W2** Reasoned by Fable, numbers independently re-verified → `docs/ANALYSIS-WINDOWS-NOISE.md`.
- [x] **W3** Five rules proposed, measured sequentially, zero false positives. `7fb46c6`
  - [x] **W-VENDORROOT** 30,154 · **W-VSCODE** 11,963 · **W-PATHLESS-ATTR** 7,252 · **W-NCI** 6,378 · **W-SIDECAR** 579+517
  - [!] **owner SID from `$Secure`/`$SDS` — NOT MEASURABLE this round.** Neither top artifact emits an owner field, so there is nothing to test without writing the collector first. **W-VENDORROOT already removed the 30,154-row block it was aimed at.** Before spending engineering time: run `Get-Acl` on 5–10 Program Files files vs 5–10 of her own documents. On a single-admin laptop it may separate nothing.
  - [ ] Authenticode signer filtering on Amcache/Shimcache — `CLAUDE.md` §1 requires it; `RunKeysCollector`/`ScheduledTasksCollector` already do it. Amcache 1,344 rows, Shimcache 667.
- [x] **W4** FP-check — **zero** user-content/browser-evidence hits on all five (apparent hits hand-checked: a Visual Studio folder named `Desktop`, Defender scan logs, Git `history.tcl`, Windows SDK headers).
- [x] **W5** Built + committed `7fb46c6`.
- [x] **W6 VERIFIED on the real host**, 2026-09-13, `C:\ForenSight\out\W3\W3-VERIFY`. **File Activity Timeline 94,421 → 51,737** (projected 51,725 — within 12 rows). **$UsnJrnl 30,256 → 19,349** (projected 16,109; higher because this is a later sweep of a machine in continued use, not a rule failure — re-check the marginal counts if it matters). Total 102,947 facts.
- [x] **W7** Full-module sweep done in the same run: **Document Content 12,340**, **PII Hit 7,641**, **Regex Hit 64** now present. `Process Snapshot 426` / `Network Connections 112` are STILL DOUBLED in this exhibit because the binary predates `e603b1c` — re-push the binary and re-sweep to clear it.
- [x] **W8** Fable round two over `w9-verify-real` (89,850) → `docs/ANALYSIS-WINDOWS-NOISE-R2.md`. **Every count re-verified by the orchestrator.** W-DIGESTNAME DECLINED (filename-only; its `cache2` premise was wrong) and replaced by **W-FFLOCAL** (Firefox local-profile dir, 20,148 timeline / 164 journal). W-INSTALLROOT gains a user-root guard; W-BULKCREATE limited to non-user roots. **D-DOUBLE-BROWSER found to be CROSS-OS** (Linux Cookies 198 = 99×2). 216 rows are harness.
- [x] **W10** Build — LANDED. Verified in the W11 survival gate (D-DOUBLE-BROWSER hit its predicted
  numbers exactly: History 4,668 -> 2,334, Cookies 3,838 -> 1,919). Boxes below were never re-ticked.
  - [ ] **D-DOUBLE-BROWSER** (cross-OS) Cookies 1,919×2 · History 2,334×2 · Extensions 68×2; Linux 99×2 / 31×2 / 13×2 / 4×2 / 10×2
  - [ ] **D-IPV6** 6,426 of 6,502 IP hits · [ ] **D-BURST-COUNT** (W-FINDING-4) 27,029 claimed vs 951 · [ ] **D-OCRFAIL** 8,211 rows
  - [ ] **D-RDP** 784 LOCAL console rows → "Interactive Sessions", actor from EventXML, 204 episodes · [ ] **D-MACHEX** 146 false MACs
  - [ ] **D-DELETED-DISCLOSURE** split disclosure + unlocated summary row · [ ] stale §2a comments
  - [ ] **W-FFLOCAL** · [ ] **W-REWRITE** · [ ] **W-BROWSERINT** · [ ] **W-INSTALLROOT** (guarded) · [ ] **W-BULKCREATE** (non-user roots)
  - [ ] Document Content: W-VENDORROOT, W-INSTALLROOT, `\windows\logs\`
  - [ ] Amcache/Shimcache Authenticode fields (measurement prerequisite)
- [x] **W11** Re-publish, push, re-sweep attached, survival gate — **PASSED**, -41.7%. See the W11 section below.
  - [x] **W-OCR-PROVISION** DONE — verified 2026-09-21 in the W11 footprint on the host: `sidecar\ocr\windows-x64\tesseract.exe` (sha256 `dbb075af...`) was hashed, logged and spawned against real user images in `C:\Users\Manisha Malik\Pictures\...`, language set `eng+hin` from the provisioned tessdata. Original note: OCR NEVER RAN on W9: all 8,211 images failed `tesseract/tessdata not provisioned` because the laptop's `C:\ForenSight\sidecar` has no `ocr\` folder (harness setup gap — the repo has `sidecar/ocr/windows-x64` 56 MB + `sidecar/ocr/tessdata` 5 MB, the layout `OcrSidecarRunner` expects). Push both before W11, confirm `tesseract.exe --version` runs on the host, and confirm the footprint discloses the tesseract spawn/Prefetch trace. Check the Linux VM's sidecar the same way before L10.
  - [x] **W-YARA-PROVISION** DONE — verified 2026-09-21 in the W11 footprint: `sidecar\yara\yara.exe` (sha256 `d6a7b3e1...`) and `rules.yar` (sha256 `8e53dcb2...`) loaded, `compile` spawned, then `scan -C -m --output-format=ndjson` per candidate against real binaries (`smss.exe`, `lsass.exe`, `services.exe`, ...). YARA has now evaluated rules on Windows. Original note: same gap, same push. `yara.exe` (PE32+ x86-64, yara-x 1.19.0) has been on
    the operator's sidecar since August and was never copied to the laptop, so YARA has never evaluated a
    rule on Windows either. Push `yara.exe` **under that exact name** (never as `yr` — see L12) plus
    `yara-rules/rules.yar`, then confirm on the host with the same proof Linux got: `yara.exe compile`
    succeeds, and `scan -C -m --output-format=ndjson` over an EICAR file returns a real rule hit. A clean
    YARA result on a host where no rules ran is not "no malware".
- [x] **W-FINDING-5 — DONE, host-verified 2026-09-21.** See the RECALL TRACK entry for the full
  result. Live/Lab split added after the operator asked whether it belonged in rapid triage: LIVE
  walks 2,000 entries, LAB 10,000, and the summary row names which cap applied and that a sample
  cannot prove a site ABSENT. Verified on the host: LIVE 91 sites / 2,000 entries, LAB 143 / 10,000.
- [x] **W9** Re-pushed `8a00295` (contains `e603b1c`) and re-swept ATTACHED, 2026-09-13, `vm-results/windows/verify/w9-verify-real/` — **89,850 facts**. **Double-store gone on the real host: Process Snapshot 208 rows / 208 pids; Network Connections 78 rows, one 8-key shape** (was 464/160 in W1). Cookies 276 → 3,838 (D3 expiry fix, recall).
  - `$UsnJrnl` 19,349 (W3) → **2,815** is HOST ACTIVITY, not a regression: a PnP/driver servicing event at 14:39Z rewrote `Windows\INF\setupapi.dev.log` and `System32\drivers`, and 27,575 ops collapsed into 30 disclosed burst rows (W1: 2,871 → 47).
  - **W-FINDING-4 (defect, to confirm in W8):** a burst row's `files_changed` counts OPERATIONS, not distinct files — "6,098 files changed" over a `file_names` list that is `setupapi.dev.log` repeated.
  - `NTFS $MFT (Deleted)` 947 → **23**, and **20 of the 23 are harness contamination** — the `._*` AppleDouble files from untarring a Mac-made archive, deleted by the orchestrator. Next push: `COPYFILE_DISABLE=1 tar`. Whether the rest is MFT reuse or recall loss goes to W8 (see W-FINDING-2).
- [ ] **W-CLEANUP** remove `C:\ForenSight` — **the RAM dump under `out\ram\RAM-X64-002` is being kept on purpose until the operator has run Volatility over it**; everything else goes. Remove (binary, licence, **`prov/dev-provisioning.json` — holds the Ed25519 private seed**, sidecar, outputs).

---

## Phase W — ROUND THREE, 2026-09-21. The modules rounds one and two never looked at.

Full analysis and every measured count: `docs/ANALYSIS-WINDOWS-NOISE-R3.md`.
Handoff: `docs/HANDOFF-SESSION-2026-09-21b.md`.

**Started because the OPERATOR read the report and found vendor packages in Document Content.** Rounds
one and two reasoned about `File Activity Timeline` and `$UsnJrnl` because they were 90% of the
exhibit; the other eleven sub-artifacts were never reasoned about at all (§2b: reason per sub-module).

### The finding that matters more than any rule here

**Four features were correctly implemented and had NEVER ONCE RUN.** The logic was right in every
case; something upstream meant it never saw real data, and this codebase's degrade-to-empty rule made
all four look exactly like "nothing to report". A green suite said nothing about any of them.

- [x] **R3-D1 — `W-VENDORROOT` on Document Content was INERT.** `ContentExtractionModule` published
  every fact during its walk, then filtered; `ScanRunner` de-dups by REFERENCE and both filters return
  new instances, so the stamped copy was dropped and the unstamped original shipped. Measured on W11:
  5,454 stamped, **1,019 vendor-root rows shipped anyway (72% of the artifact)**, and **286 paths
  present TWICE — once stamped, once not, 100% of all duplicated paths**. Same mechanism as
  L-CARVE-DUP and L-FINDING-4. `913994c`
- [x] **R3-D2 — D-RDP's actor extraction and the §2c episode merge were DEAD CODE.** `EvtxParser`
  never followed a nested BinXML fragment in a substitution slot, which is how manifest-based
  `UserData` arrives, so all 796 `Interactive Sessions` rows carried ZERO `data_*` fields. `user_sid`
  stayed `S-1-5-18` — the WRITER, the exact §1b trap — while the real `<User>`, `<SessionID>` and
  `<Address>` sat unparsed inside `raw_xml`. `ed6f3ad`
- [x] **R3-2 — the Amcache/Shimcache signer filter §1 has always required.** Round two built the
  Authenticode fields as a measurement prerequisite and shipped no rule; this is the rule. Needs BOTH
  `Trusted` AND a vendor payload root — the signer describes the OBJECT, while the path alone must
  never decide an EXECUTION artifact. **Real host: Amcache 1,215 dropped.** Unsigned (383), Untrusted
  (25), unreadable-signature (390), `\Users` (190) and pathless rows all survive. `ed6f3ad`
- [x] **D-RESCUE-VENDOR — the §2a rescue was being fed the vendor's own copyright notices.** After the
  publish fix, 93 of 425 stamped rows still shipped, rescued by 178 Medium PII hits. Reading the hits
  rather than the count (the M-FINDING-2 lesson): **every one was an EMAIL ADDRESS IN A COPYRIGHT
  HEADER** — `kenw@sybase.com`, Unicode Inc. 1999, in antiword's ISO-8859 tables; the Vim maintainers
  in `vim91/doc`. A vendor-payload stamp is now non-rescuable, on §1's own wording that these hits
  count *"inside user files and non-system directories"*. Suspect-writable buckets still rescue
  normally, pinned by its own test. `ed6f3ad`

**Verified on the real host (W15, `--target 'C:\Program Files\Git'`):** Document Content rows under a
vendor root **1,019 → 93 → 0**; duplicated paths **286 → 0**.

### Other defects fixed this round

- [x] **OCR text was MOJIBAKE.** `ProcessRunner` never set `StandardOutputEncoding`, so .NET decoded
  every sidecar's UTF-8 with the console's OEM code page. We shipped `eng+hin` OCR whose Devanagari
  could not survive being read (`5ΓÇ£ αÑ»αÑ¼`). Silent evidence corruption, on yara-x's NDJSON too. `913994c`
- [x] **§4C empty-column suppression did not exist.** Columns empty on every row of a view shipped
  anyway. Entirely-empty only — a hash on one row in a thousand is the row an examiner wants. `913994c`
- [x] **§4A raw field names as headers** — `sha256` / `source_doc_sha256` read as duplicates and are
  not: one hashes the file, the other what was extracted out of it. `913994c`
- [x] **`extraction_method` now outranks `format` in the capped facet bar** (operator request).
  Field-declaration order was silently deciding which cuts an investigator got. `913994c`
- [x] **~1,300 of the operator's own photos vanished as textless.** Now one summary row per
  (user folder, format) per §2c, so the work is visible. `913994c`
- [x] **R3-8 — the content walk was OCR-ing the application-payload tree and then deleting the rows.**
  MEASURED on W11: **7,586 tesseract spawns produced 91 surviving image rows**, and 81.2% of those
  spawns were outside the user's own folders (AppData 3,833, Program Files 843, Program Files (x86)
  759, Windows 626). A full-volume sweep was projecting **ELEVEN HOURS**. On Windows this costs no
  recall at all — those rows are already dropped non-rescuably. Deliberately a SECOND predicate, not
  an addition to `IsStockSystemPath`, which is shared with `PrefetchCollector` where a Program Files
  reference is real signal. `4dffccd`
- [x] **M-FINDING-1 CLOSED — the macOS System volume under `/Volumes`.** Open since the morning.
  Identified by volume identity, never a `/Volumes/` denylist; a plain `File.Exists` stat, no child
  process. **Real-host verified on this Mac and pinned by a tripwire**: `/Volumes` held `Macintosh HD`
  (marker present, now correctly excluded and no longer user space) alongside APFS, Sample and exFAT,
  all three still user data. `c34d276`

### Declined / recorded as results, not gaps

- [!] **R3-3 — no noise rule on `Browsing History` (2,334) or `Cookies` (1,919).** §1 names browser
  history and cookies verbatim as KEEP, and a URL a person visited passes §1a's own test. The one
  candidate considered — suppressing cookies by host against a tracker list — is a hand-built denylist
  that rots, and a tracking cookie still proves the site was visited.
- [!] **R3-4 — `Process Snapshot` (203), `Log Integrity` (227), `Event Record` (28) are CLEAN.**
  Checked and left alone per §2b.
- [!] **R3-5 — `--include-system-deletions` stays OFF.** Operator considered it and kept
  USER-DELETED-ONLY as the default for `crossplatform.deletedfiles`.

### Open after round three

- [~] **R3-6 — correlate carved offsets against deleted `$MFT` cluster runs.** OPERATOR-APPROVED.
  The one route by which a carved body regains a filename (a filename lives in the `$MFT`, not in the
  file's bytes — carving cannot recover one). Shares its read with W-FINDING-2 item 1.
  **MEASURED 2026-09-21 — the gate condition returned 0 of 281, and the 0 is meaningless.** Neither
  side of the join had data in it: the carve reached 160,104,448 bytes of a 256,060,514,304-byte
  surface (**0.0625%**), and only **7 of 856** shipped deleted records carry `content_clusters` at all,
  all of them past 244 MB. Two defects, both below. Full working in
  `docs/ANALYSIS-WINDOWS-NOISE-R3.md`. **NOT declined and NOT refuted — blocked on W-CARVE-BUDGET**,
  and the measurement must be re-taken on a sweep where carving has actually seen the disk.
  - **Architecture is settled by cause 2:** R3-6 is an **ANALYZER**, not a collector change.
    `ScanRunner` runs analyzers over the full snapshot BEFORE `DropSystemNoise`, so an analyzer sees
    all 2,304 addressable deleted records and all 281 carved objects, with no cross-module coupling,
    and a scored correlation additionally rescues the deleted row through the Medium+ survival clause.
- [ ] **W-CARVE-BUDGET — the carve budget is billed for candidates the module then discards, so the
  carve stops early and says nothing.** Found while measuring R3-6, 2026-09-21. `SignatureCarver
  .CarveRange` does `(total += len) >= maxTotalBytes`, and for a footer-less format `len` is a GUESS
  of the whole size cap — the comment eight lines below says so itself. Measured on W11: 78 GZIP ×
  50,000,000 + 7 × 7-Zip × 200,000,000 = **5,300,000,000** (the exact footprint figure for dropped
  carves) + 100,197,809 kept = **5,400,197,809** against the 5,368,709,120 cap. **85 three-byte magic
  matches ate 98.1% of the carve budget** and the run ended at 0.06% of the volume.
  **And it is undisclosed:** `CarvingModule` computes `cappedOut` from POST-DROP counts (281 facts,
  100 MB written), so both cap tests are false exactly when the bug bites and the *"RUN STOPPED AT A
  CAP … absence of a result beyond it means nothing"* line never prints. Fifth instance of this
  session's theme, and the worst: a feature that ran on 0.06% of its input and reported success.
- [ ] **CARVING OPTIMISATION — planned, NOT STARTED, deferred 2026-09-22.** See
  `docs/PLAN-CARVING-OPTIMISATION.md`. Covers unallocated-only carving, per-format min-size, format
  selection and NSRL filtering. **It carries one measured premise correction worth knowing before
  anyone starts:** the 5 GiB budget is NOT spent by tiny browser-cache files. 30,798 objects under
  4 KB hold 0.9% of the carved bytes, while 1,750 Bitmap/SQLite/ZIP objects hold 92%. R3-7 below is
  step 2 of that plan's recommended order.
- [ ] **R3-7 — `--carve-free-space-only` is a NO-OP on NTFS/ext4/APFS** and the operator is not told
  their flag did nothing. `AllocationMap` reads FAT16/FAT32/exFAT only and fails open to the full
  surface. `docs/PLAN-ALLOCATION-MAP-NTFS-EXT4.md` is NOT STARTED and deliberately keeps full surface
  as the default (free-space-only never scans file slack).
- [ ] **W17 verification sweep** — the four changes above that no real host has exercised yet: the
  vendor-payload walk scope and its elapsed time, R3-1's `user_account`/`session_id` and the 796 → ~207
  merge, R3-2 on Shimcache, and D's USN parent-resolution counters. See the handoff for exactly what
  to read.

---

## Phase W — ROUND FOUR, 2026-09-21. The §1a pass Windows never had.

Triggered by the operator's question: *"is the filtering of system noise majorly done for each
module, specially the heavy lab ones?"* Measured, not asserted. **Answer was no.** Rounds 1–3 cut OS
churn; what survived was third-party application machinery and build output INSIDE user directories,
which a path-shaped round cannot see. Full working in `docs/ANALYSIS-WINDOWS-NOISE-R3.md`.

- [x] **R4-1 Timeline rules — `noise-rules.json`, no new code.** Replayed through the real
  `NoiseClassifier` over the real W11 exhibit: `win-build-intermediates` **5,485**, `win-oem-preload`
  **3,131**, `win-zoom-avatar-cache` **2,761**, `win-nuitka-cache` **1,890**, `win-embedded-webview`
  **1,692**, `win-pycache` **176**, `win-panther` **70**, `win-nortonlifelock-silent` **30**.
  **File Activity Timeline 25,741 → 10,902 (−57.6%).** Every rule non-zero — release gate holds.
- [x] **U1 / `W-USN-ACL`** — pathless AND `SecurityChange`-only AND never deleted/renamed anywhere in
  the journal. 4,162 candidates, 663 spared, **net 3,499 (−29% of `$UsnJrnl`)**. Narrows
  `ANALYSIS-WINDOWS-NOISE.md` §3 on an ORDERING argument (journals trim oldest-first, so a surviving
  ACL stamp implies any later delete also survives), not a judgement call.
- [!] **The wider USN rule — DECLINED on measured evidence.** Dropping every addressable pathless row
  (7,299) was the obvious move. **3,136 of the 3,137 non-SecurityChange ones belong to an object the
  journal records being deleted**, so they are the earlier chapters of deletions the operator's
  spare-deletes decision protects. It would keep "file X was deleted" and discard "file X was created
  and written". Not a gap — a result.
- [!] **USN path recovery — DECLINED, already measured at ZERO.** `afae127` resolves USN parents
  against deleted directories; W18 gave **0** paths recovered and **1,005** chains refused. Pushing
  harder fabricates paths. Content hashing does not apply: a USN record has no content.
- [!] **Unpacked installer payload (2,785 Timeline rows) — NOT ruled on.** `W-BULKCREATE` records the
  operator's call that under a user content root each file's own MACB timestamps ARE the evidence, so
  burst collapse is barred; and no native signal distinguishes "unpacked installer" from a folder of
  user files. Heuristic-only, so declined per §2b.
- [x] **The Zoom trap, recorded because it nearly shipped.** A blanket `Zoom` rule would have deleted
  `zoomus.enc.db` — the chat store §1 names as KEEP — and three `@xmpp.zoom.us` account directories.
  Rules are scoped to `ConfAvatar` and `EBWebView`; the chat store is asserted on the KEEP side of
  `TimelineRound4NoiseTests`. Same discipline on `.build` vs `.dist`.
- [x] **R4 REAL-HOST VERIFIED — W20, 2026-09-21, 3.5 min, exit 0.** 33,604 facts.
  **File Activity Timeline 25,741 → 10,923 (−57.6%)**, against a replay projection of 10,902 — 21
  rows apart. Collected totals 80,105 (W11) vs 79,800 (W20) confirm the runs are comparable.
  - **Every bucket gone:** `.build` 0, Nuitka cache 0, OEM 0, Panther 0. What remains is each
    bucket's own container DIRECTORY record (the globs need a child) plus §2a rescues.
  - **256 shipped Timeline rows carry a noise stamp — all 256 have an analyzer finding on the same
    path.** The Medium+ floor working as designed, not a leak. Footprint: 281 rescues overall.
  - **Keep side by name:** `.dist` 1,566 · Zoom chat store 4 · Pictures 1,491 · Downloads 4,686 ·
    Desktop 433 · Documents 173.
  - **SURVIVAL GATE PASSED, identical to W18:** JumpList 882 · LNK 617 · ShellBags 384.
  - **`W-USN-ACL` fired 2,736** — non-zero, release gate holds. Also firing: `W-SIDECAR` 34,840,
    `W-NCI` 4,721, `W-PATHLESS-ATTR` 4,597, `W-VENDORROOT` 1,689, `W-APPXPKG` 432.
  - **`$UsnJrnl` totals are NOT comparable across the two sweeps** — W20 collected 22,948 operations
    against W11's 13,753 because the journal grew with eight days of use and this session's own
    pushes. The rule's own count is the measurement, not the shipped total.

**Projected combined: exhibit 52,692 → ~33,958 (−35.6%); Timeline+USN share 71.8% → 57.3%.**

---

## Phase M — macOS  (this host)

- [ ] **M0** Re-sweep; confirm rounds 4–5 held on the real host.
  - Launched 2026-09-21 as 9 modules (`crossplatform.ramacquisition` and `crossplatform.carving`
    EXCLUDED — M0 measures noise; an 8 GB dump and a multi-hour carve add nothing to that).
    Output and log on the external SSD (`/Volumes/APFS`), so ForenSight writes nothing to the
    target's own disk. `-m` is a COMMA-SEPARATED list in ONE flag, not a repeated flag — `scan`
    declares it `Option<string?>`, so nine `--module` flags would have silently run one module.
  - **`--target /Users/priyanshu`, deliberately NOT `/`** — see M-FINDING-1 directly below.
- [x] **M0 RESULT (2026-09-21).** 18 min wall, 573,745 items examined, exit 0.
  **300,262 facts collected → 256,577 dropped as system noise → 43,685 shipped. 85.4% removed.**
  1,857 analyzer hits. Severity: 1,286 Medium, 321 Low, 252 High, 1 CriticalFde.

  | dropped | sub-artifact | kept | % dropped |
  |---|---|---|---|
  | 252,374 | `macos.artifacts.lab` / macOS FSEvents | 15,348 | 94.3% |
  | 4,132 | `crossplatform.contentextraction` / Document Content | 1,016 | 80.3% |
  | 71 | `crossplatform.liveioc` / Binary Integrity | 378 | 15.8% |

  **The scored-floor rescue FIRED — 14 times.** This is the answer to the open question left by
  the Linux sweep, where it measured ZERO and the honest reading was "it may protect a case that
  does not occur". It occurs. The rescued rows are FSEvents and Document Content rows under
  `~/Library/Caches`, `~/Library/Containers/com.microsoft.Word/…/uls`, and
  `private/var/folders/…/mobileassetd`, each named by a keywordhash finding — exactly the
  suspect-writable buckets §2a says to CLASSIFY rather than hard-exclude, precisely so a scored
  hit inside them can still surface. Reading the rescue detail is what exposed M-FINDING-2.

  Still to reason about in M2: **FSEvents is 35% of the entire shipped output** (15,348 of 43,685)
  even after 94.3% of it was removed, and browser artifacts are another 32% (13,983).
  `crossplatform.deletedfiles` returned only 16 facts (14 Trash, 1 Recoverability Disclosure,
  1 APFS Recovery Volume) — reached real data, so not the broken-vs-empty ambiguity, but thin.

- [x] **M0-R DONE 2026-09-22, exit 0 — the first whole-disk macOS baseline.** `--target /`,
  M-FINDING-1 fixed (`c34d276`). **861,308 items examined → 57,326 facts, 9,667 hits**
  (M0: 573,745 / 43,685 / 1,857). Output `/Volumes/APFS/forensight-m0/M0R-TARGET-ROOT/2026-MAC-M0R`.
  Full delta in `docs/ANALYSIS-MACOS-NOISE-M2.md` §M0-R.
  - **⚠ M-FINDING-4 — the Solana "checksum" is a LENGTH TEST. FIXED + tested 2026-09-22.**
    `PiiPatterns.cs:213` used `Base58Is32Bytes` in BOTH the admission and the promotion slot, so
    **all 314 Solana-kind hits shipped at High**, most of them Google `ved=`/OAuth URL fragments out
    of document text. The comment claimed the 32-byte decode *"keeps this from matching every
    base58-shaped cache key on the disk"*; **measured, 95.06% of RANDOM 43-char base58 strings pass
    it** (43 × log58/log256 ≈ 31.5 B). Violates UI.md's *"Medium→High promotion is always a
    checksum, never a heuristic."*
    - **⚠ FIRST READING WAS WRONG, corrected before anything was built on it.** It said "2,279 of
      2,584 High findings (88.2%)" — **overstated by 7×**. The report labels Bitcoin, Ethereum, Tron
      and Solana all as `CRYPTO`, so filtering on that label counts four chains. By `matchKind`:
      Ethereum 1,306 · Bitcoin 610 · **Solana 314** · Tron 49. The other three have real checksums and
      their detectors claim the span first — the Solana pattern never matched them.
    - **The operator rejected the first fix (downgrade to Medium) and was right twice over:** the URL
      junk should be EXCLUDED not downgraded, and a genuine Solana address is a crypto address and
      belongs at High — no checksum must not cost it the severity other chains get.
    - **The real test: a Solana address IS a compressed ed25519 public key, so its 32 bytes must
      decompress to a point ON the curve** (RFC 8032 §5.1.3; quadratic residue by Euler's criterion —
      one modexp, no square root). Ground-truthed first against System Program, SPL Token, Wrapped
      SOL, USDC, Serum — all pass.
    - **⚠ AND THE OBVIOUS APPLICATION OF IT WAS WRONG — it cost a round, exactly as the playbook
      warns.** The first build used the curve test as BOTH admission and promotion. **A Program
      Derived Address is OFF-curve by construction, and every Wormhole-wrapped token mint is a PDA.**
      Measured 2×2 over the 314 hits:

      |                    | on-curve | off-curve |
      |--------------------|---------:|----------:|
      | in URL context     |        5 |         9 |
      | **not in URL**     |  **224** |    **76** |

      Read by ROW: all 14 URL-context hits are junk; **all 300 non-URL hits are real Solana
      addresses** — the 76 off-curve are Wormhole USDC `A9mUU4qv…`, Wormhole WBTC `7vfCXTUX…` etc.
      The URL guard alone separates junk from real perfectly; the curve test as an admission gate
      would have **deleted 76 real mints to catch 5 extra junk rows**. Same shape as M-FINDING-2:
      one predicate asked to answer two different questions.
    - **WHAT SHIPPED — two slots, two questions.** `Accept: Base58Is32Bytes` +
      `AcceptInContext: NotEmbeddedInUrl` decide *is it reported*; `Checksum: Ed25519IsOnCurve`
      decides *can it be promoted to High*. Off-curve + non-URL ⇒ reported at **Medium** — present
      and findable, not promoted, because it cannot be proven offline. Nothing real is lost.
    - **MEASURED: 314 → 300 reported (224 High / 76 Medium). 14 removed (4.5%), every one a URL
      fragment. High-severity PII 2,584 → 2,494.**
    - **✅ REAL-HOST VERIFIED — M5, 2026-09-22**, `crossplatform.contentextraction` over the
      BraveWallet tree, two scans differing only in that one line:
      **644 rows / 83 distinct / all High** (wrong rule) → **770 rows / 98 distinct / 644 High +
      126 Medium** (corrected). **15 distinct REAL addresses recovered.**
      - **Non-vacuity stated precisely:** this scan does NOT prove the junk removal — the Google URL
        fragments are not in that tree. That is proven by `PiiSolanaCurveTests` (fixtures are the
        verbatim values *with their surrounding URL text*) and by the M0-R replay. The scan proves
        the PDA recovery, the severity split, and no regression.
    - **Ceiling disclosed:** an off-curve address cannot be proven offline, so it sits at Medium
      rather than High. Real and unprovable — the tool says so instead of guessing.
    - Tests: `PiiSolanaCurveTests` **16 tests**, KEEP side asserted for both on-curve and off-curve
      real addresses. **Full suite 3,374 passed / 0 failed.**
  - **Not fixed, recorded: MAC_ADDRESS 23 → 1,386.** All from `text_content`, all
    `checksumValid=False` so correctly Medium. `43-40-38-34-32-30` is a DAW preset list;
    `3c:21:9c:17:70:96` is a real MAC in a shell transcript the user wrote — arguably a correct hit.
    Open question: should `text_content` be eligible for network-identifier patterns at all?
  - [x] **M2-4 — BUILT + REAL-HOST VERIFIED 2026-09-22. Spotlight OS catalogue, −1,308 rows.**
    The per-user CoreSpotlight index (`~/Library/Metadata/CoreSpotlight`) contributed 1,870 rows the
    home-directory sweep never reached, and **100% carry a `com.apple.*` bundle id.**
    - **The obvious rule was a trap, the third time this programme hit that shape.** Dropping on the
      bundle id deletes **353 contacts, 204 calendar events and 35 notes/shortcuts rows** — the
      user's own address book and diary, filed under Apple's name because an Apple daemon
      (`contactsd`, `CalendarUI`) writes the index. §1b in one line: **the bundle id names the
      WRITER, the content type names the OBJECT.**
    - Keyed on `kMDItemContentType`, hard-excluded at collection beside the existing
      `_kMDItemOwnerUserID` rule: `com.apple.systempreference.prefpane` (715, the stock System
      Settings pane list) and `public.item` (598, duetexpertd's Siri suggested-action entries whose
      payload is an app menu-item id — `…menuitemcom.apple.Terminal`).
    - **`public.item` is a GENERIC UTI and was checked for exclusivity before being listed: all 598
      rows belong to duetexpertd, none to any user-facing producer.** A generic UTI shared with one
      would not have been safe.
    - **✅ REAL-HOST VERIFIED — `-m macos.artifacts.lab` on this Mac. Spotlight 1,984 → 671 (−66.2%).**
      Both excluded types **0**. Footprint discloses **1,308 hard-excluded**.
      **SURVIVAL GATE EXACT TO THE ROW: `public.contact` 353/353 · `public.calendar-event` 204/204 ·
      `com.apple.notes.spotlightrecord` 17/17**; window-tab 20 → 26 (live data grew, no rule touches it).
    - Tests: `SpotlightOsCatalogueTests` (15) — the survival list is asserted content-type by
      content-type with its measured count, plus a guard that the exclusion set stays at exactly 2.
  - [x] **M2-5 — BUILT + costed 2026-09-22. Spotlight `other_properties`, −37.5% and 11 new columns.**
    Full working in `docs/ANALYSIS-MACOS-NOISE-M2.md` §M2-5.
    - **The 4.96 MB in the original proposal is PRE-M2-4 and is no longer the number.** M2-4 shipped
      after that text was written and removes 1,313 of the 1,870 rows. Re-measured on the 671 that
      survive: **812,523 chars, mean 1,210, 338 distinct keys** — 84% of the dump was already gone as
      a side effect. The long tail was System Settings' localized keyword dictionary and
      duetexpertd's menu-hierarchy payload, both inside rows M2-4 drops.
    - **The proposal named three keys and measuring said that would bury the evidence.** 83% of the
      survivors are the user's own contacts (353) and calendar events (204), and their whole payload
      — name, phone number, nickname, appointment start/end/calendar — was inside the dump. Promoting
      only title/displayName/keywords promotes the labels and leaves every phone number in the string.
    - **Promoted (§4B), measured PER ROW over the 671 survivors:** `title` **613 (91%)** ·
      `content_created_utc` 373 · `contact_alternate_names` 353 · `contact_phone_numbers` 345 ·
      `event_start_utc`/`event_end_utc`/`event_calendar` 204 each · `description` 38 · `keywords` 6 ·
      `contact_organizations` 3 · `contact_email_addresses` 1. All eleven prettify correctly through
      the report's existing `field-labels.js` fallback — no front-end change.
    - **⚠ Two first-draft numbers were wrong and are corrected above.** `title` 653 / `description` 43
      counted PER SOURCE KEY, double-counting the 40 rows carrying both `kMDItemDisplayName` and
      `kMDItemTitle`; per row it is 613 and 38. And dropping `kMDItemAppEntityTitle` was said to cost
      "218 rows' only title" — those 218 carry `kMDItemTitle`, which is promoted anyway, so measured it
      is the only title on **exactly one row**. The fallback still earns its place (one real row, zero
      cost) but the magnitude was overstated 218×.
    - **An EMPTY value never claims a column** — a measured recall loss, not tidiness:
      `kMDItemDescription` is present but empty on a row whose `_kMDItemSnippet` holds real text, so
      first-match-wins took the empty one and dropped the populated one. Guarded for all 14 sources.
    - **Dropped (§4A/§4C), each on its own basis:** the 16-key Start/End date decomposition (the
      derived-arithmetic family §10.7 already dropped for ContentCreation/Modification and never
      extended); `kMDItemRole` (present on 353 rows, EMPTY on all 353); `_kMDItemAppEntityPriority`
      ("0" on all 577); `kMDItemAppEntityTitle` (== promoted `kMDItemDisplayName` on **359/359**);
      `kMDItemRelatedUniqueIdentifier` (== `com_apple_mobilecal_calendarItemIdentifier` on
      **204/204** AND zero rows carry it without that key — the union, not just the intersection);
      index/ML/thumbnail bookkeeping.
    - **⚠ THE BLANKET BLOB MARKER WAS REJECTED BY MEASURING — the fourth time this shape bit this
      round.** Replacing `0x62706C697374…` with "(binary value, N bytes)" is the obvious §4B fix.
      **Measured: 26 of the 77 blob values on this host are >85% printable**, and two carry real
      evidence — `com_apple_shortcuts_tool_invocation_summary` yields the shortcut's own
      human-readable summary (`${operation} Alternative Pointer Actions`) and
      `com_apple_shortcuts_tool_invocation` yields its target bundle id. A structured decoder does not
      help: the payloads mix bare bplist, NSKeyedArchiver and LZ4 `bvxn`, and **the preview is capped
      at 128 bytes upstream**, so plistlib rejects all four shapes. **Shipped: printable-run
      extraction — what `strings(1)` does** — which works on a truncated head, recovers both, and
      reduces the NSKeyedArchiver payloads to their own scaffolding, shorter and more honest than the
      hex. No run of 4+ chars ⇒ an explicit undecoded marker with the true declared length.
    - **Three things CHECKED AND NOT DONE.** (1) `_kMDItemExternalID` vs
      `_kMDItemAppEntityInstanceIdentifier` look like the same UUID and are identical on the contact
      rows — but match on only **354 of 577 (61%)**, so both KEPT. (2) `kMDItemIsShared`,
      `kMDItemEventIsCancelled`, `kMDItemIsAllDay` are 100% constant on this host and were **KEPT** —
      §4C's ~99%-constant test is a per-HOST measurement, and a shared note is communication. (3)
      `kMDItemAccountHandles` mixes real phone numbers with localized UI strings, so it has no single
      meaning to name a column after; left visible and unclaimed.
    - **Separator collision fixed — a schema defect, not cosmetics.** Pairs joined on `" | "`, the
      same separator the parser uses for a MULTI-VALUED property's own elements, so
      `kMDItemAlternateNames=Nitu | Bhaiya` read as a property called `Bhaiya`. That is where "45,914
      distinct keys" came from; there are **338**. Pairs now join on `" · "`.
    - **Result: 812,523 → 508,668 chars (−37.4%), mean 1,210 → 758, 11 new evidence columns.** The
      character count is the lesser half.
    - Tests: `SpotlightOtherPropertiesTests` (17), survival-first.
    - **✅ REAL-HOST VERIFIED 2026-09-22 — M6B whole-disk sweep (38,377 facts, exit 0) plus a
      targeted `-m macos.artifacts.lab` confirmation run. Every projected number landed EXACTLY.**

      | check | projected | measured on the host |
      |---|---:|---:|
      | Spotlight rows | 671 | **673** (live data grew by 2) |
      | `other_properties` mean chars | 758 | **756** |
      | `title` populated | 613 | **613** |
      | `content_created_utc` | 373 | **373** |
      | `contact_alternate_names` / `contact_phone_numbers` | 353 / 345 | **353 / 345** |
      | `event_start_utc` / `event_end_utc` / `event_calendar` | 204 each | **204 each** |
      | `description` / `keywords` / `contact_organizations` / `contact_email_addresses` | 38 / 6 / 3 / 1 | **38 / 6 / 3 / 1** |
      | undecoded hex bplists in Spotlight output | 0 | **0** |
      | `" | "` between PAIRS (the separator collision) | 0 | **0** |
      | every dropped key still present | 0 | **0** |

      - **SURVIVAL GATE EXACT TO THE ROW on both runs: `public.contact` 353/353 ·
        `public.calendar-event` 204/204 · `com.apple.notes.spotlightrecord` 17/17.** Both excluded
        content types 0.
      - **The blob rule is proven non-vacuous, which is the point of it:** 25 rows now carry recovered
        text, and the value a blanket marker would have deleted reads
        `com_apple_shortcuts_tool_invocation_summary=bplist00 | \formatString_ | ${operation} Wi-Fi | …`.
      - **All 11 columns confirmed inside the report payload** (gzip+base64 island, decoded to check)
        at the same counts, so this is verified through to what an examiner actually opens.
      - **⚠ THE SWEEP CAUGHT A DEFECT REVIEW HAD NOT.** The empty-value guard left **35 bare `key=`
        pairs** in `other_properties` — a source present but empty was correctly refused a column and
        then fell back into the dump as `kMDItemTitle=`, which answers nothing (§4C). Measured, those
        three promoted sources were **the ONLY empty-valued pairs in the entire artifact**, i.e. every
        one existed because promotion had declined it. Fixed (a promoted source is claimed out of the
        dump whether or not it has a value) and **re-verified on the host: 0 empty pairs of 10,526**.
      - One `0x62706C697374` remains in `facts.json` and it is CORRECT: it is inside the extracted
        text of `docs/HANDOFF-SESSION-2026-09-22.md`, which discusses hex bplists. Not a Spotlight
        blob — the Spotlight artifact is clean at zero.
  - **M2-1 and M2-2 RE-VERIFIED on the new sweep** — own-output `vm-results` 5,305 → **5,312** (+7
    files written between sweeps), Office `SolutionPackages` 4,588 → **4,588** identical. Stable
    across two independent sweeps 24 h apart.
  - **M-FINDING-1 was NOT exercised by this run, and the run must not be read as verifying it.**
    `/Volumes/Macintosh HD` is a SYMLINK to `/` on this host today (not the real mount of 2026-09-21),
    and the content walk sets `AttributesToSkip = FileAttributes.ReparsePoint`, so the second copy is
    skipped before the volume-identity check is reached.
  - Document Content +1,824 is the expected and ONLY intended effect of the target change — it is the
    sole module reading `--target`. App Usage −184 / Browsing History −51 / Search Terms −9 are
    consistent with 24 h of live use; no rule was touched that could cause them. Stated, not verified.
  - **Noise rescues 148 → 1,096** (Document Content 1 → 439). The §2a floor working, but fed largely
    by the M-FINDING-4 false positives — **re-measure after that fix**, do not reason about it now.
  - **Only `crossplatform.contentextraction` reads `--target`** — verified by grep; every other
    module is a fixed-location collector. So M0-R moves Document Content and nothing else. FSEvents
    and browser numbers below are unaffected by it and did not wait on it.
  - **This host cannot exercise M-FINDING-1 today.** `/Volumes/Macintosh HD` is currently a SYMLINK
    to `/` (not the real mount it was on 2026-09-21), and the content walk sets
    `AttributesToSkip = FileAttributes.ReparsePoint`, so the second copy is skipped before the
    volume-identity check is reached. The fix is correct; today's run does not verify it. Say so.

- [x] **M1 MEASURED 2026-09-22 — 2.33 GB of NSRL suppresses 163 facts (0.37%).** Never measured on
  any OS before. Full working in `docs/ANALYSIS-MACOS-NOISE-M2.md` §M1.
  - 72,877,109 entries loaded. `analyzers.keywordhash` 161 + `analyzers.liveioc` 2 = **163**.
  - **The set is not underperforming — it is under-fed.** Only **748 of 43,685 facts (1.71%) carry a
    hash at all**, and NSRL hit **21.8%** of those. 91.8% of the exhibit is event/log records with no
    file to hash (FSEvents 15,348, Browsing History 6,559, App Usage 5,642) — the same "a journal
    entry is not a file" reasoning `$UsnJrnl` already carries.
  - **Architectural:** NSRL is a PASSIVE consumer. `HashsetLoader.KnownBadSizeIndexResult` is
    known-BAD only, so nothing is hashed *because* the known-good set exists.
  - **The overlap nobody had put side by side:** NSRL's best-measured coverage is macOS `/usr/lib`
    **61.4%** and `C:\Windows\System32` **33.0%** — and BOTH are already hard-excluded by
    `SystemPathExclusions`. The 2.33 GB set is clearing trees a string prefix removed for free.
    `/Applications` (48.1%) is NOT excluded, which is where its real value sits.
  - **RECOMMENDED: keep as shipped, disclose the 163.** Feeding it the 5,072 high-value candidates
    trades on-scene speed for a 0.37% suppression; a hand-scoped smaller set rots (§2b).
  - [x] **DONE 2026-09-22 — the stale line is fixed in both files.** `PRIORITY-BUILD.md` and
    `CAPABILITY-GAPS.md` reported NSRL **coverage** (33.0% of `System32`, 61.4% of `/usr/lib`) where
    a reader takes it for **suppression** (0.37%) — the two differ by roughly two orders of magnitude — 61.4% vs 0.37% is 166x, 33.0% vs 0.37% is 89x, and nothing in either file said the
    two were different quantities. Both now state the distinction in terms, give the measured 163,
    and say why the set is under-fed rather than underperforming.

- [x] **M2 REASONED 2026-09-22.** The two artifacts that are 67% of the shipped exhibit.
  `docs/ANALYSIS-MACOS-NOISE-M2.md`.
- [x] **M3 PROPOSED.** Two rules and one decline, each with a measured count:
  - [x] **M2-1 — BUILT + tested + FP-checked, 2026-09-22. FSEvents own report output, 5,312 rows.**
    `SystemPathExclusions.IsOwnReportOutput` existed with exactly two call sites and
    `FsEventsCollector` named it in a comment without ever calling it — sixth "built and never ran".
    - **Why it could not just be reused:** an FSEvents path is stored VOLUME-RELATIVE (`Users/x/…`,
      no leading slash — a property of the on-disk format) while the helper takes an ABSOLUTE path
      and asks the filesystem. Handed the raw path it resolves against the process working directory
      and silently never fires — indistinguishable from "no output folder here". Composition against
      the row's own `volume` verified on the host first:
      `/System/Volumes/Data/Users/.../vm-results/.../facts.json` resolves.
    - Applied per DISTINCT `(volume, path)` in the aggregation loop, not per raw record — at most one
      test per shipped row instead of one per 267,722 records, on top of the helper's own memoisation.
    - **FP-CHECK, MEASURED ON THE REAL HOST, not assumed: all 37 directories on this Mac holding BOTH
      `facts.json` and `report.html` are ForenSight output. ZERO false positives.** Both markers are
      required, and the one-marker cases are asserted on the keep side.
    - **✅ REAL-HOST VERIFIED (mechanism): `-m macos.artifacts.lab` on this Mac — 6 rows excluded,
      the disclosure fired, and 0 `vm-results` rows survived.** Run was UNELEVATED, so
      `/System/Volumes/Data/.fseventsd` returned UnauthorizedAccessException and only 121 FSEvents
      rows were reachable. **Mechanism proven, magnitude (5,312) still pending an ELEVATED sweep.**
    - Ceiling disclosed in the footprint: FSEvents is historical, `File.Exists` answers about NOW, so
      a since-DELETED output folder is not recognised and its rows are kept. Fails toward KEEP.
    - Tests: `FsEventsOwnOutputTests` (9), including a non-vacuity test pinning that the RAW
      volume-relative path does NOT resolve — if that ever goes true, the composition was removed.
  - [x] **M2-2 — BUILT 2026-09-22. `mac-office-solution-packages` in `noise-rules.json`, no new code.**
    `**/Group Containers/UBF8T346G9.Office/SolutionPackages/**`. 4,588 rows, identical on both sweeps.
    Scoped to `SolutionPackages`, NOT the Office container — Office AutoRecovery under a group
    container IS a user document. Probe before shipping: AutoRecovery 0 · OfficeFileCache 0 ·
    Recent/Drafts/User Content 0 · all 91 document-extension rows are vendor LICENSE/robots/build
    .txt inside `PackageResources`. The other 10 Office rows stay visible (§2b — too few to rule on).
    - [ ] NOT YET HOST-VERIFIED — needs the elevated sweep.
  - [!] **M2-3 — Browser (13,983 rows, 32%) — DECLINED, measured, not a gap.** Consistent with
    `ANALYSIS-WINDOWS-NOISE-R3.md` §3 (§1 names browser data as KEEP) and confirmed on its own macOS
    evidence: top hosts are a person's browsing (google 2,618, youtube 1,778, github 156, amazon 106,
    reddit 73, leetcode 43, an EPF portal 40, chess.com 14); **Search Terms is 2,081 DISTINCT terms
    across 2,088 rows — 99.7% unique**, each a string a person typed; 2,208 History rows are already
    §2c-grouped. Collapsing SSO/redirect chains was considered and rejected — the browser does not
    record the chain, so it would have to be inferred from timing (a heuristic, §2b).
- [x] **M4 FP-check — the Zoom-trap check on M2-2, DONE and it is why the rule is scoped.**
  Probed the Office container before proposing: `AutoRecovery` **0**, `OfficeFileCache` **0**,
  `Recent`/`Drafts`/`User Content` **0**; all 91 document-extension rows are `*.LICENSE.txt`,
  `robots.txt`, `build.txt` inside `PackageResources`; all 5 `Outlook` rows are `outlook_strings*.js`.
  A blanket `UBF8T346G9.Office` rule would have been the Zoom mistake — Office AutoRecovery under a
  group container IS a user document, and only this host's absence of one hid that.
  - [ ] M2-1 still needs its own FP-check (a suspect folder holding BOTH `facts.json` and
    `report.html`).
- [x] **M5** Build — all five items built (M-FINDING-4, M2-1, M2-2, M2-4, M2-5).
- [ ] **M6B** Re-verify on the real host — **ONE elevated sweep closes every outstanding item.**
  The per-phase sweep was dropped deliberately: five rules verified in one run instead of five runs.
  ```bash
  RUN=M6B CASE=2026-MAC-M6B sudo -E "tools/run-m0r.sh"
  ```
  Compare against `/Volumes/APFS/forensight-m0/M0R-TARGET-ROOT/2026-MAC-M0R` (51,299 facts) and check
  BY NAME:
  | # | what is unverified | the check |
  |---|---|---|
  | M2-1 | magnitude — mechanism proven on an unelevated run that reached only 121 FSEvents rows; the log-derived half (`4eb57ed`) has had **no** host run | `vm-results` FSEvents rows → **~0** (was 3,507) |
  | M2-2 | **never host-verified at all** | `UBF8T346G9.Office/SolutionPackages` → **~4** container records |
  | M2-4 | verified in isolation, not in a full sweep | Spotlight −66.2%; `ARY3BdwAXgAkAEAmAHAAaABmA6qAQQwLjEyuAEDyAEA` → **GONE** |
  | M2-5 | **never host-verified** | `other_properties` mean 1,210 → **~757**; `title`/`contact_phone_numbers`/`event_start_utc` columns populated; **no `0x62706C697374` anywhere in `facts.json`**; no `" | "` between pairs |
  | M-FINDING-4 | the two M6 gap-fixes (the URL field-name guard) are unit-tested, not swept | Solana `EPjFWdd5…` and `A9mUU4qv…` present; High-PII down, not up |
  | M-FINDING-1 | **never exercised on any run** | `/Volumes/Macintosh HD` is a symlink to `/` today, so the double-walk cannot occur — expected to stay UNVERIFIED, and must be reported as such |
  - **SURVIVAL GATE, exact to the row:** contacts 353 · calendar 204 · notes 17.

### ⚠️ THIS HOST'S SPOTLIGHT INDEX IS NOT REPRESENTATIVE — operator, 2026-09-22. Read before quoting any Spotlight count.

**The boot-volume Spotlight store is effectively absent on this Mac, and Spotlight work is PAUSED for
that reason.** Two causes, both stated by the operator and both confirmed:

1. **The index was reset earlier** (`mdutil -E`-class erase), so the store is rebuilding from empty.
2. **The Data volume is 94% full — 13 GiB free of 228 GiB.** macOS deprioritises and throttles
   indexing under low free space, so it is not refilling.

**Measured on M6B: of 673 Spotlight rows, ZERO came from `/System/Volumes/Data/.Spotlight-V100`.**
395 + 277 came from the per-user CoreSpotlight index under `~/Library/Metadata`, and 1 from the
external APFS drive. This explains an anomaly the M0-R sweep had also shown (1 volume-store row) and
which had been noted but not accounted for.

**What this does and does not invalidate:**

- **M2-5 stands.** Its target population IS the per-user CoreSpotlight index — that is where contacts,
  calendar events, notes and reminders are indexed — and 672 of 673 rows came from there. The survival
  gate (contacts 353, calendar 204, notes 17) is real user data and was exact on two runs.
- **What is NOT re-measured is the `other_properties` treatment as it applies to VOLUME-STORE rows** —
  file records with real paths, `kMDItemWhereFroms` and `kMDItemPhysicalSize`. The drop set was
  reasoned to be safe for those (no dropped key is a path, name or provenance field) but it was
  measured against CoreSpotlight rows only. Say so rather than implying whole-artifact coverage.
- **The `_kMDItemOwnerUserID` < 500 ownership rule cannot be exercised on this host at all.** Its
  headline measurement — 32,351 of 49,992 rows, 65%, "the biggest single win this programme has
  produced" — came from a populated boot-volume store that no longer exists here. Nothing suggests it
  regressed; there is simply no data to re-confirm it against. **A future re-measurement needs either
  free space and a rebuilt index, or a different Mac.**
- **Any future Spotlight round is blocked on the same thing.** Do not plan a new Spotlight rule against
  this host's index.

### M6B RESULT — 2026-09-22, exit 0, 38,377 facts / 9,789 hits. THREE of six items closed.

**The sweep ran UNELEVATED, and that is the whole story of what it could and could not settle.** The
session that ran it had no way to supply a sudo password, so `--target /` was walked as the user. The
consequence is measurable and it is not subtle: **`macOS FSEvents` collapsed 11,585 → 132 rows**,
because `/System/Volumes/Data/.fseventsd` returns `UnauthorizedAccessException` without root.

| item | verdict | evidence |
|---|---|---|
| **M2-5** | ✅ **VERIFIED** | every projected number exact; survival gate exact on two independent runs; see its entry above. Also caught a real defect — 35 bare `key=` pairs — fixed and re-verified at 0 |
| **M2-4** | ✅ **VERIFIED in a full sweep** (previously isolation only) | Spotlight 1,984 → 673, both excluded content types 0, survival gate exact |
| **M-FINDING-4** | ✅ **VERIFIED** | 297 Solana hits, **220 High / 77 Medium** — the two-slot split is live. `EPjFWdd5…` and `A9mUU4qv…` (a Wormhole PDA, off-curve, the one the curve-as-admission rule would have deleted) both PRESENT. High-severity PII 2,496 → 2,483, i.e. down, which is the direction the fix predicts |
| **M2-1** | ❌ **STILL UNVERIFIED — and this is the trap the gate exists to catch** | `vm-results` FSEvents rows read **0**, which is the expected result. It is also exactly what a collector that reached no data at all produces. With FSEvents down to 132 of 11,585 rows, **0 cannot distinguish "the rule worked" from "the artifact was unreachable"** — CLAUDE.md's own founding example. Reported as unverified, not as pass |
| **M2-2** | ❌ **STILL UNVERIFIED**, same reason | its 4 `SolutionPackages` rows were FSEvents rows. Its non-FSEvents half is consistent (PII Hit 61 → 58, Document Content 29 → 30) but that half was never what the rule targeted |
| **M-FINDING-1** | ❌ **NOT EXERCISED**, and cannot be on this host today | `/Volumes/Macintosh HD` is a symlink to `/`, and the content walk sets `AttributesToSkip = ReparsePoint`, so the double-walk is skipped before the volume-identity check is reached. The fix is correct by inspection; no run has tested it. Unchanged from the previous session |

### M6C — THE ELEVATED SWEEP. 2026-09-22, exit 0. M2-1 and M2-2 CLOSED.

Run by the operator: `RUN=M6C CASE=2026-MAC-M6C sudo -E tools/run-m0r.sh`.
**967,634 items examined → 47,420 facts, 9,849 hits, 29 min** (M6B unelevated: 48,701 / 38,377).

**THE GATE WAS CHECKED FIRST, and it passes: `macOS FSEvents` 132 → 8,694 rows.** Only then are the
two rules' counts readable at all — that ordering is the whole point and M6B is the worked example of
why.

| | M0-R | M6B (unelev) | **M6C (elevated)** |
|---|---:|---:|---:|
| macOS FSEvents rows | 11,585 | 132 | **8,694** |
| `vm-results` FSEvents rows | 3,507 | 0 *(meaningless)* | **14** |

- [x] **M2-1 ✅ VERIFIED AT MAGNITUDE — and the half that had never run is the dominant one.** The
  footprint discloses it directly: *"5,603 aggregated row(s) covering 7,757 raw record(s) were excluded
  as THIS TOOL'S OWN REPORT OUTPUT … **Of those, 3,780 were identified from THE LOG ITSELF** (119
  directory/directories in which FSEvents recorded both marker files)"*, plus
  `forensight-own-scratch=298,152` raw records hard-excluded. The log-derived half (`4eb57ed`) was the
  one item with **no** host run of any kind, and it contributes **67%** of the exclusions — exactly as
  the previous session predicted when it called the disclosed ceiling "the dominant case".
  - **The 14 survivors were chased rather than waved through, and every one is correct behaviour.**
    Four are `.DS_Store` in `vm-results/` and its `linux`/`macos`/`windows` PARENT directories; ten are
    parent directories or a bare `…/facts.json` path in a directory where FSEvents never recorded
    `report.html`. **The rule requires BOTH markers and fails toward KEEP** — its disclosed ceiling,
    behaving as documented. 3,507 → 14 is a 99.6% reduction with the artifact fully reachable.
- [x] **M2-2 ✅ VERIFIED AT MAGNITUDE.** Footprint: `mac-office-solution-packages=**4,756**`
  hard-excluded (projection 4,588; the tree grew 168 rows between sweeps). First host verification of
  this rule — it had been built and unit-tested only.
- [ ] **M-FINDING-1 — STILL NOT EXERCISED, re-confirmed on M6C.** `/Volumes/Macintosh HD` is still a
  symlink to `/`, and **Document Content rows under a second view of the boot volume: 0.** The
  double-walk cannot occur on this host, so the sweep does not test the fix. Unchanged; say so.
- **Survival gate on M6C, exact to the row:** `public.contact` 353/353 · `public.calendar-event`
  204/204 · `com.apple.notes.spotlightrecord` 17/17. Third independent run to hit these exactly.

**Phase M's macOS filtering work is now complete and host-verified, with one item (M-FINDING-1) that
this host is physically unable to exercise.**

### M6C also surfaced a NEW finding, in the analyzer layer — see §"Phase 4" below

`PiiExemptFields` was missing two fields, producing **87 false PII findings of which 20 shipped at
HIGH**. Not a macOS issue; recorded as Phase 4 (analyzer) work.

- [x] **M7** Doc pass + commit — done 2026-09-22 (`cc9b5f4`, `d4964b5`, `f3fda56`).

---

## Phase 4 — cross-platform analyzers. FIRST ITEM FOUND AND BUILT 2026-09-22.

Opened while chasing the standing macOS question *"should `text_content` be eligible for
network-identifier patterns at all?"*. **The answer is that it is the wrong question** — blanket
excluding `text_content` would delete the real MAC address a person typed into a shell transcript,
which the previous session had already flagged as arguably a correct hit. But the investigation
surfaced something better.

### P4-1 — `PiiExemptFields` was missing two fields: 87 false findings, 20 of them HIGH. BUILT + HOST-VERIFIED.

Measured on the elevated M6C exhibit. This is the mechanism that already exempts `usn`,
`mft_entry_number`, `record_number`, `source_log_files` and `liveness_checked_at` for exactly this
failure — a field holding a machine-generated number matched as a human identifier.

| field | what it actually is | findings | at **HIGH** |
|---|---|---:|---:|
| `item_id` | `MacSpotlightCollector`'s Spotlight **inode number** in decimal (sole emitter, grep-verified). A 19-digit number that often starts with `4` is the Visa shape, and **13 of 78 passed Luhn** → promoted | 78 | **13** |
| `source_doc_sha256` | the **SHA-256** `ContentExtraction.StampSourceDocSha256` puts on every fact sharing a path. One finding was `pii:BitcoinAddress` on `bc1d52ac781e7c12dc3cbce1194ba87d7e` — a digest whose first three characters are bech32's `bc1` | 9 | **7** |

**Why they slipped, which is the part worth remembering:** `sha256` was *already* exempt — the name
`source_doc_sha256` simply does not match it. And `item_id` arrived with a module (Spotlight, Gateway
#22) added after the set was written. **Neither is a reasoning failure; both are a set that does not
know when a new field of a class it already handles appears.**

**This is the same severity-integrity class as M-FINDING-4's Solana bug** — a weak checksum used as the
Medium→High promotion gate. Luhn over 15–19 digits passes by chance often enough that an inode number
reaches High. An examiner triaging by severity saw **thirteen "credit cards" that were inode numbers.**

**✅ REAL-HOST VERIFIED** — `-m macos.artifacts.lab` before and after, same host, same module:
**`item_id` findings 78 → 0, and the module's High-severity count 13 → 0** (508 Medium + 5 Low remain).
**SURVIVAL: `contact_phone_numbers` still 336** — the real phone numbers are untouched.
`source_doc_sha256`'s 9 findings were measured present on M6C and the exemption is asserted at the same
enforcement site in the same set; its removal is **unit-tested, not swept** (Spotlight does not emit
that field, so the targeted run cannot exercise it). Confirm on the next full sweep.

### P4-2 — `hex_preview` DECLINED, and the keep-side counter-example is why

`hex_preview` contributed **89** more findings on the same sweep and looked like the identical fix.
**It is not, and this was the fourth time in one session that the obvious rule was wrong.**
`hex_preview` is a `hexdump -C` rendering, which carries an **ASCII gutter** beside the hex — and that
gutter holds genuinely recovered text. One of the 89 is real:

```
000000a0  ...                                              |:"mallikpriyansh|
000000b0  75 30 33 40 67 6d 61 69 6c 2e 63 6f 6d 22 2c 22  |u03@gmail.com","|
```

A person's email address **recovered from a binary file, split across two hexdump lines** — precisely
what carving exists to find. A blanket exemption deletes it. The other three checked are junk
(`Z@P.....Zu` from the gutter's padding dots; `4651812684784` is an `android_id`, as its own gutter
says). **The junk needs a narrower rule** — do not match across the hex/gutter boundary, do not match
the gutter's padding — reasoned on its own. Pinned by a test so nobody "completes" the fix by adding it.

### P4-3 — the three network-identifier populations, MEASURED, not yet ruled on

| kind | findings | what the top values actually are |
|---|---:|---|
| `pii:MacAddress` | 1,388 | **1,329 (95.7%) from `~/Library/Logs`**, 151 distinct values, the top five each appearing **147 times across 147 distinct files**. `36-56-47-df-ce-80` is THIS MACHINE'S OWN `bridge0`/`en1`, written by a vendor licence manager (`lm.log`) enumerating local interfaces at every launch. §1a: it would exist had nobody touched the Mac; §2 names licence-check telemetry as noise |
| `pii:IpAddress` | 789 | `1.27.0.12` ×122 and `1.26.0.10` ×59 are **VERSION NUMBERS** — `UserAgent: NGL Client/1.27.0.12 (MAC/12.0.1)`, Adobe's licensing client. Dotted-quad shape, not an address. The real ones (`192.168.79.39`, `172.16.247.x`) are LAN/VM addresses and ARE evidence |
| `pii:Imei` | 126, **all High** | only **4** have "IMEI" anywhere in context, and all 4 are ForenSight's own report text on this dev host. **20 sit inside a 40+ char hex run** in `text_content` — RTF colour tables, where `…74323d22646b322220616363656e74…` yields `322220616363656`, which decodes to ASCII `2" acce` |

**Not built, deliberately.** The `pii:Imei` hex-run case is the **token-boundary rule
`MODULE-INTELLIGENCE-PASS.md` already schedules for Phase 4** ("identifier shapes inside
content-addressed filenames — a token-boundary rule for Phase 4"), and it is the right home for the
`hex_preview` decline above too. The MAC and IP cases need their own measured proposals; note for both
that **the obvious rule is already known to be wrong** — a blanket `text_content` exclusion deletes the
shell-transcript MAC and every LAN address a suspect typed into a document.

**One incidental confirmation that M2-5 worked:** `contact_phone_numbers` carries **336** Phone
findings. Before M2-5 those sat inside `other_properties` (158 there). Promoting them into a named
column made them findable under a plain field name — a recall gain M2-5 did not predict.

**M2+M3 projected: exhibit 43,685 → 33,792 (−22.6%); FSEvents 35.1% → 14.2% of output.**
Replay counts over the M0 exhibit, NOT a sweep — the Real-Host Verification Gate still applies.

### Side tasks picked up during this round
- [x] **x64 RAM capture verified** and the "NOT yet verified on x64" caveat removed everywhere. `64c5352`
- [x] **DumpIt acquirer removed** from the sidecar — ForenRam replaced it and it was already unreachable. `e84efc2`
- [x] **CLI published as `forensight.exe`**, not `triage.exe` — the exe name is what lands in a target's Prefetch and EDR alerts. `bff5dfd`

## W11 SURVIVAL GATE — PASSED, with one artifact the rules cannot reach. 2026-09-21.

Full-template sweep on `LAPTOP-VBA4PEFR`, elevated, `--lab --content-extraction
--encryption-file-triage`. **136,881 facts collected → 84,189 dropped → 52,692 shipped.**
Common subset (minus Carved File 281 and the 1 RAM Capture Manifest) = **52,410 vs W9's 89,850,
−41.7%.**

**The gate is about what SURVIVED, and it passes exactly.** The three sub-artifacts R2 ruled
"user interaction by definition — no rule" are unchanged to the row:

| | W9 | W11 |
|---|---:|---:|
| `JumpList (AutomaticDestinations)` | 877 | **877** |
| `LNK Files` | 617 | **617** |
| `ShellBags` | 381 | **381** |

41.7% of the output removed without disturbing a single user-interaction row.

**Predicted reductions landed to the exact number** — R2 computed the real counts behind
D-DOUBLE-BROWSER and both are hit precisely: Browsing History 4,668 → **2,334** (predicted 2,334),
Cookies 3,838 → **1,919** (predicted 1,919). Document Content −10,560, PII Hit −6,455, Timeline
−26,027 (−50.3%).

`Prefetch` 515 → 368 (−147) is NOT a rule: Prefetch appears nowhere in the drop disclosure's
per-sub-artifact list. Windows caps Prefetch at 1,024 entries and ages them out; eight days of
different use is the cause. `NTFS $MFT (Deleted)` 23 → **856** is a large recall GAIN.

### ⚠ W-FINDING-6 — `$UsnJrnl` is 87.6% PATHLESS, so path-keyed rules cannot touch it

The one artifact that moved the wrong way: **$UsnJrnl 2,815 → 12,060 (+9,245, 4.3×)** while every
other artifact shrank. It is not the harness — only 48 of 12,060 rows mention `C:\ForenSight`, the
RAM dump or the output folder, so the sweep's own 11 GB write is NOT what inflated it.

**Measured cause: 10,565 of 12,060 rows (87.6%) have a completely EMPTY `path` field.** They carry
`file_name` alone — `LOCK`, `LOG`, `cache.lock`, `content.bin`, `000003.log`. Of the 1,495 rows that
DO resolve a path, 1,192 are `Program Files*` stock-application self-update churn (Edge, EdgeWebView,
Copilot 153.0.4234.x) and 76+63 are Appx package manifests — i.e. what the artifact grew on between
2026-09-13 and 2026-09-21 was a Microsoft update cycle, which §2 names explicitly as noise.

Three consequences, and the first is the one that matters:

1. **CORRECTED, same day, before anything was built on it.** The first version of this finding said
   no rule could fire on a pathless row. That is FALSE and the footprint says so: **W-PATHLESS-ATTR
   suppressed 8,217 pathless operations** this run — those with no resolved path AND no substantive
   change type. A previous round had already reasoned this exact bucket. The true statement is
   narrower: the pathless rows that REMAIN are the ones carrying a real change type (3,233 FileDelete,
   1,565 FileCreate, 4,162 SecurityChange), which W-PATHLESS-ATTR deliberately keeps. The artifact
   grew because the volume saw a Microsoft update cycle, not because the filter is unreachable.
2. The scored-floor rescue is also path-keyed, so these rows can never be rescued either. That limit
   is already stated honestly in the drop disclosure; this measures how much of one artifact it covers.
3. §4C requires every surviving column to answer "Where is the evidence?". A bare `LOCK` with no
   directory does not, and 10,565 rows are in that shape.

**The fix is not another rule.** USN records carry a `ParentFileReferenceNumber`, not a path — a
path only exists once that parent is resolved against the MFT. 12,028 of the rows already carry
`mft_entry_number`, so the input is there. Resolving parents into real paths would make the existing
rules work AND satisfy §4C, in one change. Same shape as the Linux jbd2 name-resolution work; note
its lesson applies here too — an MFT entry can be REUSED, so a parent resolved from a later state
can name the wrong directory for an earlier record. Sequence it after the recall track.

## W12 — parent-reference burst grouping, MEASURED on the real host. 2026-09-21.

`-m windows.artifacts.lab` on `LAPTOP-VBA4PEFR` with `ac0202c` deployed. **The journal window MOVED
between W11 and W12** (two hours of churn: an 11 GB RAM dump, 281 carved files, DLL copies), so raw
row counts are not comparable — normalise on operations.

| | W11 | W12 |
|---|---:|---:|
| journal records | 43,984 | 68,821 |
| file operations | 25,976 | **38,610** (+48.6%) |
| absorbed by folder-churn collapse | 1,348 ops → 34 rows | **12,579 ops → 104 rows** |
| rows shipped | 12,060 | **11,954** |
| **rows per operation** | **46.4%** | **31.0%** |

**W12 saw half again as much filesystem activity and still shipped fewer rows.** Output density fell
46.4% → 31.0%, a **33% relative reduction**; against W11's own journal that projects to roughly 8,000
rows rather than 12,060. Burst absorption rose **9.3×** (1,348 → 12,579 operations), which is the
mechanism — those are the Appx/Edge staging folders that had no resolvable name and were previously
skipped outright.

The mass-deletion caveat held on the real host: deletions and renames are still never collapsed.

W-FINDING-7's fix is live and reads correctly: *"547,472 byte(s) of the 34,201,592 read (1.60 %) did
not parse as USN records … this was 68,434 realignment step(s), NOT 68,434 lost records"*. Compare
against the sentence it replaced, which would have printed "68,434 corrupt/unrecognized record
span(s)" next to 68,821 parsed records — i.e. an apparent 99% loss, for a real 1.6%.

**Closed by W13 below.**

## W13 — the operator's update-churn decision, BUILT and VERIFIED on the real host. 2026-09-21.

`-m windows.artifacts.lab` on `LAPTOP-VBA4PEFR`, elevated, exit 0. Closes the standing decision carried
into this session. **The decision was made twice**: first to drop the churn including its deletions and
renames, then reversed the same day to protect them. The reversal is what shipped.

**The finding that changed the shape of the task: most of this was never a name problem.** Round one
built **W-VENDORROOT** (*"the path's first component is Program Files, Program Files (x86) or
ProgramData"* — Windows' own reserved vendor-payload roots) and wired it into the **File Activity
Timeline only**. It was never applied to `$UsnJrnl`. That was not a deliberate exclusion: in W1 the
journal window held almost nothing under those roots, so the rule was not worth it there and was never
re-measured. On the W12 exhibit the position is reversed — **1,228 of the 1,559 path-resolved rows
(78.8%) sit under a vendor root, 1,186 of them Edge / EdgeCore / EdgeWebView / EdgeUpdate / Copilot.**
That is the "routine Windows/Store/Edge update churn" the decision named, and reaching it needs no
filename and carries no new ceiling.

| Rule | Basis | Reached | Spared (delete/rename) | Dropped |
|---|---|---:|---:|---:|
| **W-VENDORROOT** on `$UsnJrnl` | existing rule, path's first component | 1,228 | 243 | **985** |
| **W-APPXPKG** (new) | the six names Microsoft's Appx/MSIX format reserves | 472 | 280 | **192** |

W-APPXPKG's vocabulary is the fixed spec set and nothing wider: `AppxBlockMap.xml` 138 ·
`AppxManifest.xml` 122 · `Package.appx` 108 · `AppxSignature.p7x` 47 · `AppxMetadata` 34 ·
`AppxBundleManifest.xml` 23. FP evidence available from this artifact: **all 6 rows carrying one of
those names whose path DID resolve sat under `Program Files (x86)\Microsoft\{Edge,Copilot}\Application`.**

### Three decisions inside the build, each recorded because each could have gone the other way

1. **Deletions and renames are SPARED by both rules** (operator, reversing the earlier call the same
   day). An update *writing* files is churn; the record of something being *removed or renamed* is what
   this artifact uniquely preserves once the MFT record is reused.
2. **Both rules had to move from the record loop into `FilterOperations`.** They were first written as
   per-record checks. That is WRONG once deletions are exempt: NTFS writes a record every time the
   reason mask changes during one act, so a single record of a deletion may carry only `Close`. Judging
   records individually would have dropped pieces of the very deletions the exemption protects. They
   now decide on the CONSOLIDATED operation's union reason mask.
3. **W-APPXPKG is confined to rows with NO resolved path.** Caught while writing its test, which had
   asserted that `Users\suspect\Downloads\AppxManifest.xml` would be dropped — a real recall loss the
   decision never asked for. With a location in hand there is always a better signal than the name, and
   W-VENDORROOT already covers the vendor case. Costs nothing measured (all 6 path-resolved instances
   were vendor payload) and removes an FP class.

### W13 result — the rules removed what they were aimed at and nothing else

| | W12 (before) | W13 (after) |
|---|---:|---:|
| vendor-root rows shipped | 1,228 | **240** |
| — of which delete/rename | 243 | **240 (100%)** |
| pathless Appx rows shipped | 472 | **309** |
| — of which delete/rename | 280 | **309 (100%)** |
| `File Activity Timeline` | 25,701 | 25,706 (+5, host drift) |
| `NTFS $UsnJrnl` | 11,954 | 11,365 |

**Every surviving row under both rules is a deletion or a rename — non-delete churn went to zero in
both buckets.** Disclosed counts on the real host: **W-VENDORROOT 2,117 operation(s), W-APPXPKG 184
operation(s)** — both non-zero, so the release gate holds. (Those are operation counts before burst
collapse and on a later journal window, so they are larger than the row figures above; the two are not
the same unit and the disclosure says which it is.)

Timeline +5 is the control that matters for regression: the existing W-VENDORROOT behaviour on the
File Activity Timeline is unchanged.

**What this run does NOT verify:** it is USN-scoped (`windows.artifacts.lab`), so `JumpList`, `LNK` and
`ShellBags` were not produced and the W11 survival gate is not re-exercised. The change is confined to
`UsnJrnlCollector` plus one predicate used only there, so those three are untouched by construction —
but that is an argument, not a measurement. Re-confirm at the next full-template sweep.

## B — footprint disclosure sweep (the W-FINDING-7 / M-FINDING-2 / M-FINDING-3 class). 2026-09-21.

Nobody had swept the remaining footprint strings for the defect class those three share: **the code is
right and the sentence describing it is wrong.** Done here over all **720** `Footprint.Record` sites.

Method: extract every disclosure block, pair each interpolated counter with the noun it is rendered
against, and read the counter's increment site to see whether the units agree; separately, grep for
sentences that assert another component's behaviour. Two defects, both fixed; the rest verified clean.

- [x] **B-FINDING-1 — `MftDeletedCollector`: asserted malware-pipeline coverage the pipeline cannot
  provide, and offered a survival clause that is impossible for half the rows it covers.** The string
  said stamped deleted records *"are still COLLECTED, so the malware pipeline reaches every one of
  them"*, removed *"unless an analyzer scored it Medium or above"*. Verified in code: the collector
  writes **no `sha256` and no `md5` field at all** (0 occurrences in the file), `HashMatcher.MatchFact`
  returns NoMatch when both are absent, and YARA candidacy additionally requires a non-empty path — so
  hash matching and YARA can never reach these rows. Keyword/regex/PII over their text fields *can*
  (a file NAME can produce a finding; its content cannot). Worse, for `verdict=Hide` rows the path is
  null by definition and the §2a rescue is path-keyed, so **both survival routes are closed and the
  removal is unconditional**, not "unless". Same shape as M-FINDING-3. Rewritten to state exactly what
  reaches these rows, which clause is live for which verdict, and that W-FINDING-2 item 1 (hash the
  addressable content) is what would close it.
- [x] **B-FINDING-2 — `FsEventsCollector`: a page-abandonment counter rendered as record spans, with a
  recovery promise the code does not keep.** The string said *"N corrupt/unrecognized page or record
  span(s) were skipped across all files — every record successfully parsed before and after each one is
  kept."* `FsEventsParser` increments that counter once per **page abandoned part-way through**, and
  each increment is followed by a `break` out of the page loop, after which the walk resumes at the
  **next page**. So intact records sitting after the fault *within the same page* are never parsed —
  "after" was false, and an FSEvents page holds many records, so N is a floor and not a total. Rewritten
  to say page count, what is actually lost, and that N is a floor. **Impact on the measured sweep: zero
  — the entry does not appear in the M0 footprint, so the counter was 0 on that host.** A latent
  disclosure defect, fixed before it could mislead, not a measured data loss.

**Verified clean, checked and left alone** (CLAUDE.md: say so and move on):
- `JournaldCollector` "every object parsed before and after each one is kept" — the `break` exits a
  **switch case**, not the loop, so one increment is genuinely one object and the sentence is true.
- `VssEnumerationCollector` corrupt catalog slots — `corrupt++` then `pos += EntrySize`; the walk
  continues, so "before and after" holds.
- `MftTimelineCollector` skipped FILE records — per-record `catch` inside the record loop; unit correct.
- `FsEventsCollector`'s *"already parsed properly by another module"* — this is M-FINDING-3's fix, and
  it is now TRUE: `MacSpotlightCollector` collects `~/Library/Metadata/CoreSpotlight` as of `2bd4171`,
  which is the `home-prefix:Library/Metadata/CoreSpotlight/=15416` rule that sentence covers.
- `LinuxPodmanLabCollector`'s lower-layer hashing claim — cross-references a rule in the same module,
  states its measured basis, verifiable in place.

## ⚠ W-FINDING-7 — the corrupt-span disclosure stated a step count in a sentence that reads as records. FIXED 2026-09-21.

The W11 footprint said: *"147,759 corrupt/unrecognized record span(s) were skipped during the walk"*,
against 223,136 records parsed. Read plainly, that is a two-thirds data loss on a premium artifact,
and it is what I first concluded from it.

**It is not a record count.** `WalkBuffer` increments `skipped` once per **8-byte realignment step**
across a non-record region (`skipped++; pos += 8;`), which is the journal's own record alignment. The
true figure:

```
147,759 steps x 8 bytes = 1,182,072 bytes = 1.13 MiB of 33.04 MiB read = 3.4%
```

Consistent with the wrap boundary and the partial record at the start of a cluster-aligned raw read —
neither is corruption of live data. **Nothing was lost; the sentence was wrong, by a factor of ~50.**

Now reported in BYTES with a percentage, and says in terms that it is a realignment-step count and must
not be read as records. Third disclosure defect this programme has found (M-FINDING-2's Medium+ floor,
M-FINDING-3's false FSEvents coverage claim, this) and they share one shape: **the code was right and
the sentence describing it was not.** In a tool whose footprint IS part of the evidentiary record, a
number is read by someone deciding whether to trust the artifact — so its UNIT must be the one the
sentence implies. Worth a sweep of the other footprint strings for the same class.

## ⚠ W-FINDING-8 — why $UsnJrnl paths do not resolve: the parent index holds ALLOCATED records only

Opened while acting on the approved decision to fix path resolution rather than filter by name. The
conclusion is partly negative and is recorded as such.

`ResolvePath` → `WindowsRawVolumeReader.ResolveDirectory` already does the right thing: it walks
`ParentFileReferenceNumber` up to the root, memoised, cycle-bounded, with the root pre-seeded as `""`.
The logic is sound. It fails because of what is IN the index, not how it walks it:

- `_entryIndex` is built from `mft.FileRecords.Values`, and `MftTimelineCollector`'s own disclosure
  names those as **"allocated FILE records"**. Deleted directories are therefore absent.
- The USN journal **outlives the records it names**. The 87.6% pathless rows are dominated by Appx /
  Edge / Copilot update staging — directories created, written, and then deleted wholesale. By scan
  time the parent is gone, so no amount of walking will name it.

**So most of this is INHERENT, not a bug**, and the collector already handles it correctly by keeping
the record unlocated rather than dropping it. My first framing of W-FINDING-6 ("something is making it
fail, fix that") was too confident and is corrected here.

**The improvable part:** a deleted parent directory's FILE record often still exists unallocated —
`crossplatform.deletedfiles` reads exactly those (856 rows this run). Adding unallocated directory
records to the parent-resolution index would resolve a share of the 87.6%. **It carries a known trap:**
an unallocated record's slot may have been REUSED, so its name can belong to a different object than
the one the journal meant. That is the same failure this repo already documented for ext4 (resolve by
transaction sequence, not arrival order) and for slack records (live records outrank carves). Any
implementation must validate the **sequence number** in the file reference, exactly as `Consolidate`
already does when grouping. NOT BUILT — needs its own measurement of how many parents it actually
recovers before it is worth the reuse risk.

## ⚠ M-FINDING-2 — a Low finding was exempting noise rows the disclosure promised only Medium+ could save. FIXED 2026-09-21.

Found by reading the M0 rescue detail rather than the rescue COUNT — the count (14) looked like a
plain success after Linux's zero.

`DropSystemNoise` built its exemption set from `Scored()`:

```csharp
static bool Scored(Fact f) =>
    f.Severity is not null and not Severity.Low || f.Classification == FactClassification.ThreatAnomaly;
```

That predicate answers **two different questions**, and only one of them is the §2a floor:

1. *May this fact be dropped?* — no, if it is an analyzer finding. The `ThreatAnomaly` arm is
   correct here and must stay: an analyzer's output ships whatever its severity.
2. *Does this fact EXEMPT a stamped collector row sharing its path?* — CLAUDE.md §2a is explicit:
   **"scored Medium or above, and every Critical finding"**. The footprint disclosure repeated that
   promise word for word.

Because every analyzer finding is `ThreatAnomaly`, question 2 was silently answered at the **Low**
bar. Measured on M0: **14 rescues, 11 driven by a Low keywordhash hit; 21 of 507 exempted paths had
no Medium+ scorer at all.** Four rescues in five were outside the bar the report claimed.

The direction is over-keeping, which is the safe direction for recall — but the defect is not the
extra rows, it is that **the footprint an investigator reads to learn what was removed and why was
overstating its own threshold.** In a tool whose disclosures are the evidentiary record, a
disclosure that does not match the code is the bug.

Fixed by splitting the predicate — `RescueBar()` is severity-only, `Scored()` keeps its
`ThreatAnomaly` arm for survival. Findings still never drop; M0's rescues go 14 → 3, all Medium+.
Pinned by `A_low_severity_finding_does_not_rescue_the_row_it_names`.

**Generalisation worth carrying:** this is the same shape as §1b. One predicate was asked to mean
two things, and the looser meaning won silently. When a helper is reused in a second place, re-ask
what it MEANS there, not just whether it compiles.

## ⚠ M-FINDING-1 — system-path exclusions are defeated whenever the System volume is also mounted under `/Volumes`. 2026-09-21.

Found while choosing `--target` for M0, BEFORE the sweep ran — so this cost no wasted hours, but it
would have silently poisoned the entire macOS baseline had `--target /` been used.

`SystemPathExclusions` matches on an **absolute path prefix**, ordinal:

```csharp
HostOs.MacOS => MacPrefixes.Any(p => path.StartsWith(p, StringComparison.Ordinal)),
// MacPrefixes = "/System/", "/usr/share/", "/usr/lib/", "/usr/libexec/", "/Library/Caches/", ...
```

On this host — and on a normal Mac, this is the ordinary state, not a quirk — the System volume is
ALSO mounted at `/Volumes/Macintosh HD`. Verified: it is a real mount with a populated `System/`,
not the unmounted stub `DriveInfo.GetDrives()` reports. Therefore a walk of `/` reaches every
system file by a SECOND path, and:

1. `/Volumes/Macintosh HD/System/Library/…` does not start with `/System/`, so **none of the
   exclusions fire on the second copy**. The stock OS tree this programme exists to remove is walked
   in full.
2. Worse, `IsUserDataRoot` counts `path.StartsWith("/Volumes/")` as **user data** — correct for an
   examiner's external evidence drive, and exactly wrong for the machine's own system volume
   appearing there. The re-walked OS tree is filed as evidence of user activity.

Net effect of `--target /` on macOS: the system volume walked twice, exclusions applied to one copy
only, and the unexcluded copy promoted to user data. For a NOISE BASELINE that is not a minor
inflation — it inverts the measurement.

**Not fixed yet; M0 sidesteps it by targeting the home directory.** The fix is not a `/Volumes/`
denylist — external evidence drives legitimately mount there and must stay user data. It has to
resolve the volume actually holding a path (the `stat -f %Sd` → `diskutil info` route
`MacDeletedCollector.ResolveTargetAsync` already uses) and treat a path on the System/Data volume as
that volume regardless of which mount point reached it. Same root cause as the firmlink trap in
CLAUDE.md: on macOS, a path is not an identity — the volume is.

Note the shape, because it is the third time this programme has hit it: a rule keyed on a string that
merely *looks* like the thing it means. §1b says a filter must describe the OBJECT or the ACTOR.
`"/System/"` is neither — it is a guess about where the object lives.

## ⚠ FINDING-SCORED-FLOOR — the §2a safety net has NEVER fired. Cross-OS, architectural. 2026-09-18.

**Found while scoping W-FINDING-2. It is bigger than W-FINDING-2 and it must be decided before that
work is specified, because it changes what that fix has to do.**

`ScanRunner.DropSystemNoise` removes every `noise_class`-stamped fact unless `Scored(f)` holds:

```csharp
static bool Scored(Fact f) =>
    f.Severity is not null and not Severity.Low || f.Classification == FactClassification.ThreatAnomaly;
```

The comment above that call states the policy this floor exists to make defensible: *"anything an
analyzer actually SCORED (Medium and above, and every Critical) survives wherever it sat, so a planted
artifact that any rule recognised is never dropped for its address alone."*

**That floor cannot fire for a collector-produced fact, by construction:**

- Collectors emit `Severity = null` without exception — a hard `CLAUDE.md` rule, enforced in tests.
- `FactClassification.ThreatAnomaly` is set **only** by the four analyzers, and only on findings they
  construct themselves.
- **No analyzer ever writes a severity back onto a source fact.** `grep -rn "with { Severity" src/`
  returns **zero** matches. Analyzers build NEW `Fact`s (`BuildHashFinding`, `BuildYaraFinding`, …)
  and leave the source row untouched.

**Measured on the real Linux sweep** (`full-forensic-sweep-20260918T020656Z`, 8,843 facts): of the 900
facts for which `Scored()` is true, **893 came from `analyzers.keywordhash`, 6 from `analyzers.liveioc`,
1 from `analyzers.posture` — and ZERO from any collector module.**

**So every stamped fact is dropped unconditionally, on every OS.** The exemption that justifies removing
noise rather than hiding it has never saved a single row. A YARA hit or a known-bad hash on a file in a
suspect-writable path produces a *finding* that survives, while the **source row it describes — name,
timestamps, size, record number — is deleted from both outputs.**

**Why a fix was not trivial:** `Fact` is `record Fact(ModuleId, SubArtifact, Classification, Fields,
Severity?)` — **there is no fact identity**. A finding references its source only by
`sourceModuleId` + `sourceSubArtifact` + `path` (+ `md5`/`sha256`).

- [x] **FIXED, operator chose option 1 — `adc4d68`.** `DropSystemNoise` now also keeps a stamped row when
  a **scored fact names the same path**. Deliberately NOT narrowed by module/sub-artifact: several
  modules legitimately describe one object (timeline, deleted, content walk), and over-keeping is the
  safe direction when the alternative is deleting an artifact a rule already recognised.
  - **The guard that makes it safe: an empty path never matches.** Without it, one pathless finding
    would exempt every pathless stamped row and quietly disable the whole noise drop — and an unlocated
    deleted record is exactly that shape. Pinned by its own test.
  - **Verified by mutation:** disabling the rescue turns the two rescue-asserting tests red while the two
    drop-asserting tests stay green. Full suite 3,204 passed.
  - Rescues are counted and disclosed in the footprint, and the drop disclosure now states the limit
    plainly instead of promising blanket protection.
  - [x] **MEASURED ON THE REAL VM 2026-09-20** (`full-forensic-sweep-20260920T181215Z`, 8,195 facts).
    **THE RESCUE FIRED ZERO TIMES.** No "were KEPT because an analyzer scored a finding against the same
    path" entry appears in the footprint, because the count was 0. Reported as a null result per §2a,
    not absorbed silently.
    - **Why zero here, and it is structural rather than a bug:** on this host the two things simply do
      not overlap. What gets stamped and dropped is `ext4 Journal (Deleted)` 9,887 (deleted inodes,
      overwhelmingly with no resolved path — the one shape the path rescue can never reach) and
      `Document Content` 556 (system-tree documents). What gets scored is PII hits on **user** files,
      which are not stamped in the first place. Only **54 distinct paths** are named by any scored fact
      in the whole run, and none of them is a stamped row.
    - **One stamped row did survive, but NOT via the rescue:** an `analyzers.keywordhash :: PII Hit`
      that is itself `ThreatAnomaly`, so plain `Scored()` kept it. Counted here so the zero is not
      confused with "one row was saved".
    - **This does not make the fix wrong** — the structural defect was real and is closed. But its value
      is unproven, and the honest expectation is that it matters more on **Windows**, where stamped rows
      include user-space paths (`AppData`, temp, vendor roots) that a hash or YARA finding can also name.
      **Re-read this line on the W11 sweep**; if it is zero there too, the rescue is protecting a case
      that does not occur in practice and that is worth knowing before it is relied on in court.
    - Baseline for comparison: the pre-fix 2026-09-18 sweep dropped 11,449 rows (ext4 deleted 10,892 ·
      Document Content 556 · Binary Integrity 1). Differences between the two sweeps are host activity.
  - **Known residual, by design:** a stamped row with **no resolved path** still cannot be rescued. That
    is W-FINDING-2's territory, below — options 2 (a stable `Fact` id) and 3 (analyzer re-emits its
    source promoted, the `ProcessLineage.Apply` pattern — blocked on the double-store/de-dup story,
    L-FINDING-4) remain available if pathless coverage is ever needed.

## RECALL TRACK — operator priority, 2026-09-18. Deleted-file recovery is a PREMIUM feature.

Operator's call, and it outranks any remaining noise work: **"recall is worse than noise"** — the
deleted-files feature is the one being sold, so it has to be right. These are not noise rules and they
do not wait for macOS.

- [ ] **W-FINDING-2 — READ THE CODE 2026-09-18; the hole is NARROWER and more precise than this entry
  used to say.** 2,829 of 3,806 Windows deleted records (74%) carry no resolved path. Two of the three
  sub-items already shipped, and `MftDeletedCollector.ResolvePaths` is genuinely careful — it routes
  rather than drops (`isAddressable` → stamped and kept, never destroyed by a noise decision), and
  unlocated `Drop` records already survive as one summary row per (parent_record, extension class)
  naming every file (`b36e6d2`). **So names are not being silently lost.** What IS lost is this:

  **The single remaining defect: `Hide` is a synonym for `Drop` on this artifact, and the code still
  reasons as though it is not.** An unlocated record classified `Hide` is stamped
  `noise_class=system-noise` and kept — then `ScanRunner.DropSystemNoise` removes it unless an analyzer
  scored it **Medium or above**. But a deleted record **carries no hash field**, so `KeywordHashAnalyzer`
  can never match it, nothing can ever promote it, and the removal is unconditional in practice. The
  stamp's own reason text promises "the malware pipeline can examine it" — a promise the pipeline cannot
  keep for a row with nothing to match on.

  **Why that matters commercially: IMAGES are in the `Hide` set.** So a deleted photo whose parent
  chain did not resolve is removed from both outputs. On a suspect's machine, deleted images are among
  the highest-value evidence there is.

  **And the measurement that justified putting images there cannot answer the question it was used to
  answer.** The comment records: of 133 unlocated images "on a machine nobody had deleted a picture on",
  every one was shipped app art. That measures the false-POSITIVE rate on a stock host; it says nothing
  about the false-NEGATIVE cost on a real case, because the sample contained no deleted user photos by
  construction. Same class of error as measuring Linux noise against a log file that had rotated away —
  **the sample could not contain the thing being looked for.**

  **Fix, in order:**
  1. **Item 2 — hash the addressable content at collection** (`resident_content_base64`, or the first
     cluster run) into `sha256`. This is the unblocking change: it is what makes the Medium+ survival
     clause non-empty for this artifact, and every other improvement here depends on it.
  2. **Then re-decide the image classification under §2a semantics.** The `Hide` verdict was chosen when
     `Hide` meant "shown behind a toggle"; §2a (2026-09-13) redefined it as "removed". A decision made
     under the old meaning was never revisited under the new one.
  3. Correct the stamp's reason text, which currently describes the pre-§2a behaviour.
- [x] **W-FINDING-5 — DONE and REAL-HOST VERIFIED, 2026-09-21.** Firefox `cache2` is now parsed.
  `FirefoxCache2Key` + a `Cache (Metadata)` tier on `FirefoxBrowserCollector`, aggregated per site
  (§2c — one page view writes dozens of entries).
  - **Format established EMPIRICALLY against 8 random real entries**, not from documentation: metadata
    offset in the last 4 bytes (BE), then a per-chunk hash array of 2 bytes per 262,144-byte chunk,
    then a 4-byte header hash, then 8 BE uint32s, then the key. The chunk-hash array is the detail a
    first attempt missed — it produced plausible-looking garbage (fetchCount 196,608, timestamps in
    1985 and 2058) rather than failing.
  - Key shape: a comma-terminated tag list, then `:`, then the URI. Every tag value that could hold a
    colon is percent-encoded, so the FIRST colon is the separator — true on all 8. `partitionKey` is
    decoded into `loaded_under_sites`: the TOP-LEVEL site the resource was loaded under, which says
    which page the person was on rather than which CDN served a sprite.
  - **REAL HOST, W19: 0 → 144 rows (143 sites + summary), and 10,000 of 10,000 entries parsed with
    ZERO unreadable.** youtube.com 1,518 entries / 1,768 fetches, bing.com 851, mail.google.com 333,
    myherbalife.com and chatgpt.com visible as partition keys. The profile holds 19,499 entries
    totalling 1.06 GB; the walk stops at the 10,000 `RowCap` and DISCLOSES that it sampled.
  - **THE GATE EARNED ITS KEEP.** The first deployed build returned **0 Firefox cache rows** — the
    Windows cache lives under `AppData\Local` while `places.sqlite` lives under `AppData\Roaming`,
    and the derivation counted four `..` where its own comment named five hops, so it looked under
    `AppData\Roaming\Local`. Zero rows is indistinguishable from "this profile has no cache". Fixed
    by naming the ancestor (`AncestorNamed(profileDir, "Roaming")`) instead of counting.
- [ ] **W-FINDING-5 (residual) — the 10,000-entry cap samples a 19,499-entry cache.** Honest and
  disclosed, but a full walk would need ~3 min on this host. Decide at packaging time.
  The 20,079 hash-named timeline rows were that cache's only trace in the exhibit, and W-FFLOCAL now
  removes them — so this gap must close, not just be logged beside the rule that hid its shadow.
- [ ] **Order:** land these with the Windows W11 verification, before Phase M (macOS) starts.

### Release gate — MUST hold before publishing any OS package
Every defect this programme finds ships with a regression test that asserts **at the enforcement
site**, so the build fails rather than the package shipping. Standing list, to re-verify per OS at
packaging time:

- [x] sidebar/module order is the registry's, not the CLI argument order — `ModuleOrderIsCanonicalTests`
- [x] dpkg usr-merge lookup (the off-by-one that inverted the filter) — `DpkgFileOwnershipTests`
- [x] the RAM mechanism string names BOTH architectures and cannot regress to one — `RamAcquisitionModuleTests`
- [x] a module that RAN but found nothing still appears (and says so); one never selected does not — already the shipped behaviour, verified 2026-09-13, see W-FINDING-3
- [ ] every noise rule's disclosed count is non-zero on a real sweep of that OS
- [ ] footprint disclosures match SHIPPED behaviour (see the stale deleted-record text, below)
- [x] **`ForensicIntegrity` temp-dir assertion — FIXED 2026-09-18. Was fragile by design — not a product defect, but a real
  test bug worth fixing.** Diagnosed across three wrong answers on 2026-09-18; the history matters
  because two of them were confidently asserted.
  - **Not a product leak, on all evidence.** ForenSight is not writing outside its output directory.
    Idle runs of the whole suite pass 123/123, twice consecutively.
  - **Wrong answer #1 — "the suite is flaky, this blocks publishing."** Measured while a build agent ran
    its own `dotnet test` concurrently. Contaminated evidence.
  - **Wrong answer #2 — "already serialized, nothing to do."** The in-process serialization *is* correct
    and already shipped (`[Collection("CliIntegrity")]` +
    `[CollectionDefinition(..., DisableParallelization = true)]`) — but concluding from that that
    nothing was wrong was an over-correction.
  - **The actual defect.** Each fixture snapshots the **shared OS temp dir** before and after, and
    asserts it gained *nothing*. On a live desktop that can never be reliable: the failing entry on the
    post-merge run was **`BlobRegistryFiles-aT8aDMP9`**, a macOS/WebKit system temp dir created by an
    unrelated process. Any program on the machine — a browser, Spotlight, the OS itself — can fail this
    assertion at any time. Concurrent `dotnet test` runs are one instance of a general problem, not the
    problem.
  - **FIXED and verified, `528482a`.** New `tests/…/ForensicIntegrity/CliTempScope.cs` gives each spawned
    CLI a private `TMPDIR`/`TEMP`/`TMP`; all 11 fixtures now watch that directory instead of the shared
    one. `Path.GetTempPath()` reads those vars, so the child's temp writes land where nothing else on the
    machine writes. No allowlist of ignorable names was added and no assertion was weakened — this is
    **stronger** than before, because a stray ForenSight write can no longer hide among third-party noise.
  - **Proven NOT VACUOUS, which was the real risk.** Scoping an assertion can silently make it
    always-pass. A deliberate stray write was injected into `ScanRunner.RunAsync` and **every fixture
    caught it by name** (`forensight-STRAY-WRITE-PROOF.txt`), then the mutation was reverted.
  - **Verification:** 3 consecutive clean integrity runs (123/123 each), plus one green run **while
    `BlobRegistryFiles-*` dirs were being created mid-run** — the exact condition that used to fail.
    Full suite 3,199 passed. Failure messages now name the directory actually watched.
  - **Method lesson, worth more than the fix:** "flaky" measured on a busy machine is not evidence, and
    "passes when idle" is not proof of correctness either. Both were asserted here before the actual
    failing entry was read. **Read the failure message before theorising about it.**

### Cross-OS, once all three are done
- [ ] Update `docs/MODULE-INTELLIGENCE-PASS.md` — mark Phase 3 (macOS) and the Linux/Windows §1a passes complete.
- [ ] Refresh `docs/HANDOFF-NOISE-PROGRAMME.md` §2 with the final per-OS numbers.
- [ ] Note in `docs/NOISE-REDUCTION-PLAYBOOK.md` what this round cost a round to learn.

---

### W1 result — baseline, 2026-09-13, elevated, real Windows 11 x64 laptop
`vm-results/windows/verify/w1-baseline-real/` — **137,970 facts** (the arm64 VM's last sweep was 21,560)

| # | Sub-artifact | Rows | % |
|---|---|---:|---:|
| 1 | `File Activity Timeline` | 94,421 | **68.4%** |
| 2 | `NTFS $UsnJrnl` | 30,256 | **21.9%** |
| 3 | `Browsing History` | 4,662 | 3.4% |
| 4 | `Amcache` | 1,344 | 1.0% |
| 5 | `NTFS $MFT (Deleted)` | 947 | 0.7% |
| 6 | `JumpList (AutomaticDestinations)` | 866 | 0.6% |
| 7 | `RDP Sessions` | 781 | 0.6% |
| 8 | `Shimcache` | 667 | 0.5% |
| 9 | `LNK Files` | 615 | 0.4% |
| 10 | `Prefetch` | 469 | 0.3% |

**The top two are 90.3% of the exhibit** — a sharper concentration than the VM, on 6.4× the volume.
Both are file-activity artifacts with no owner column, which is exactly what the `$Secure`/`$SDS`
owner-SID idea targets. The rest of the artifact is a long tail nothing needs to be done to.

**Confirmed here, not just on Linux: L-FINDING-4 is CROSS-OS.** `Process Snapshot` 464 rows for 232
distinct pids, `Network Connections` 160 rows for 78 distinct sockets — exactly doubled, with the same
10-key/12-key split between the published copy and the enriched one. The fix belongs in shared code.

---

### L1 result — baseline, 2026-09-13, elevated `full-forensic-sweep --lab`
`vm-results/linux/verify/full-sweep-baseline-20260913T111010Z/` — **16,321 facts**

| # | Sub-artifact | Rows | % |
|---|---|---:|---:|
| 1 | `ext4 Journal (Deleted)` | 5,483 | 34% |
| 2 | `Auth / Logons (journald)` | 3,748 | 23% |
| 3 | `Carved File` | 1,354 | 8% |
| 4 | `File Hash` (containers.lab) | 1,341 | 8% |
| 5 | `System Journal (journald)` | 776 | 5% |
| 6 | `PII Hit` | 756 | 5% |
| 7 | `Process Snapshot` | 562 | 3% |
| 8 | `Persistence (systemd units)` | 337 | 2% |
| 9 | `Audit Log (auditd)` | 282 | 2% |

Top four = **73%** of the exhibit.

**The handoff's shape is stale.** It records auditd 4,348 + journald auth 3,480 = 68%. auditd is now
282 — not a regression: `/var/log/audit/audit.log` rotated to `audit.log.1` (8.4 MB) on 2026-09-12 and
the collector reads only the current file. Disclosed ceiling, see **L-FINDING-1**.

### Findings raised by this sweep (not noise work — log them, decide separately)

- **L-FINDING-1 — rotated logs are never read.** `LinuxAuditCollector` hardcodes
  `/var/log/audit/audit.log`; `audit.log.1` holds 8.4 MB / ~90% of this host's audit history.
  Disclosed by `LinuxTextLogReader` ("rotated .1/.gz siblings not walked this round") but it is a
  large evidentiary hole for a triage tool. `LinuxOsMetricsCollector` already reads `dpkg.log.1`, so
  the precedent for reading `.1` exists in-tree.
- **L-FINDING-2 — carving writes gigabytes to the output folder.** `--target /` as a raw surface
  produced **5.2 GB** of carved files (a 200 MB "7-Zip archive", a 134 MB ZIP, several 50 MB GZIPs,
  4-byte JPEGs). It filled the VM's 1.7 GB `/tmp` and aborted the first run outright, losing the
  footprint log. Header-match carving with no validated footer is emitting size-cap blobs.
- **L-FINDING-3 — `verify-linux-module.sh` cannot count facts.** Its inline Python parses
  `facts.json` as JSON Lines; the file is a JSON array on some runs, so the gate's own per-artifact
  count silently prints "could not read" — the exact class of silent failure the gate exists to catch.

---

## Phase W — Windows (first pass through §1a)
- [!] **W0** BLOCKED — host `172.20.10.3` (`manisha malik`) answers ARP but every TCP port is filtered. See **W-BLOCKER-1**.
- [ ] **W1** Elevated sweep; baseline.
- [ ] **W2..W7** as Linux.
- Lead candidate: owner SID from `$Secure`/`$SDS` on the timeline (§1b-legal: owner names the object).
- Also unbuilt: Authenticode signer filtering on Amcache/Shimcache.

## Phase M — macOS (confirm rounds 4–5, then measure NSRL)
- [ ] **M0** Re-sweep this host; confirm rounds 4–5 held.
- [ ] **M1** Measure what the NSRL known-good hashset actually suppresses.


---

## L3 — proposed rules, each measured on the 2026-09-13 sweep

| # | Artifact | Native signal (what it describes) | Drops | of | FP check |
|---|---|---|---:|---:|---|
| **R1** | `ext4 Journal (Deleted)` | the collector's own `path_confidence == "none"` — it recovered no name at all | **4,189** | 5,483 (76%) | 0 dropped rows carry a name or path; 0 match any user marker in any field. Safe by construction — a row with no name cannot name a user object, so §1a's "only surviving evidence" exception cannot apply. Replace with ONE summary row (count + time range) so bulk-deletion/anti-forensics survives. |
| **R2** | `Carved File` | the carver's own `validated == false` **AND** size exactly equal to its per-format cap — a header found, no footer, ran to the wall | **65** | 1,354 | Frees **3.66 GB** of the 5.48 GB written. The 11 unvalidated carves NOT at a cap are kept (a truncated real file). |
| **R3** | container `File Hash` | podman/docker's own storage metadata: the layer is an image (lower, read-only) layer | **1,233** | 1,341 (92%) | All 1,233 are the SAME BusyBox binary (`15724c3b…`) re-hashed as ~411 applet links × 3 storage roots. The module ALREADY excludes this exact layer from `Podman Image Baseline` and says so in the footprint — `File Hash` just never got the rule. Plus 60 empty files (`size == 0`), whose hash can never match anything. |
| **R4** | `Persistence (systemd units)` | dpkg's own `/var/lib/dpkg/info/*.list` (path ownership) + `*.md5sums` (content integrity) | **323** | 337 (96%) | Keeps all 14 that are unowned or modified — including the seeded `forensight-seed.service`. 0 modified units on this host. User units (`~/.config/systemd/user`) are never dpkg-owned, so kept by construction. |

**R4 implementation traps, measured:** `/lib` is a symlink to `/usr/lib`, and dpkg records the
usr-merged path — so look up the literal path AND its usrmerge twin, never blind `realpath`.
`realpath('/lib/systemd/system/sudo.service')` returns **`/dev/null`** on this host: that unit is
MASKED. A masked unit is an admin act — keep it and say so, never let realpath silently void the check.

### Declined / no rule needed

- **`Auth / Logons (journald)` (3,748) — ALREADY CLEAN, no rule.** §2c merging works (2,910 sudo PAM
  records merged; `session_state` = "Opened → Executed → Closed"), 11,437 machine-generated PAM
  session events are already dropped at collection, and the 1,456 sudo rows carry real command lines —
  the "attacker playbook". Its volume here is **our own harness**: 2,215 of its rows are publickey SSH
  logins from `172.16.247.1`, i.e. this Mac's `push`/`rsync`/`verify` sessions. That is a measurement
  artifact, not product noise. A real remote login is exactly what must never be filtered.
- **uid filtering on either auth artifact** — stays declined, per §1b. Nothing in this sweep changes it.

---

## Defects this sweep surfaced (bugs, not noise rules)

- **L-FINDING-4 — every `Process Snapshot` and `Network Connection` is stored TWICE.**
  562 rows for 281 processes; 30 rows for 15 sockets. Root cause is one line:
  `SubArtifactRunner.RunAsync` calls `context.PublishFacts(result)` and relies on ScanRunner
  de-duplicating **by reference**; `ProcessLineage.Apply` and `LiveNetworkEnrichment.ApplyAsync` then
  return `fact with { Fields = … }` — a NEW instance — so both copies survive. Exactly the two
  rewritten sub-artifacts are doubled and no others, which confirms the mechanism.
- **L-FINDING-5 — YARA never ran on Linux.** `Win32Exception … Exec format error` starting
  `sidecar/yara/yr`: the bundled binary is the wrong architecture for this aarch64 host. Zero rules
  evaluated, disclosed only as a footprint line.
- **L-FINDING-6 — `Cookies (Metadata)` crashed.**
  `ArgumentOutOfRangeException: Valid values are between -62135596800 and 253402300799 (Parameter 'seconds')`
  — an out-of-range cookie expiry aborts the whole sub-artifact.
- **L-FINDING-7 — 144 kernel threads in `Process Snapshot`.** `ppid == 2` (child of `kthreadd`) is the
  kernel's own taxonomy for "not a process a person started"; all 144 carry no image and no cmdline.
  Object-property signal, §1b-legal. Small, but it is half the artifact once R4's duplication is fixed.
- **The `ext4del-*` NoiseClassifier rules are the method's own counter-example.** Seven hand-built path
  denylists (`ext4del-dpkg`, `ext4del-usr-share`, `ext4del-usr-lib`, `ext4del-snap`, `ext4del-gdm`, …)
  caught ~330 of 5,483 rows, because **77% of the artifact has no path to match against**. R1's native
  signal reaches 4,189. Keep the path rules for the named rows; do not extend them.

---

## W-BLOCKER-1 — the Windows host is unreachable (2026-09-13)

`172.20.10.3`, user `manisha malik`. Both machines are on the iPhone hotspot; this Mac is `172.20.10.2`.

- ARP resolves — `172.20.10.3 at 3c:21:9c:17:70:96` — so the host is **up and on the same L2 segment**.
- ICMP: 2/2 packets lost. TCP 22, 445, 3389, 5985: **all filtered** (timeout, not refused).

Everything filtered while ARP answers points at Windows Defender Firewall's inbound block, not at
routing or at the hotspot. What is needed on the Windows box, in an **Administrator** PowerShell:

```powershell
Get-Service sshd                                    # is it installed and Running?
Start-Service sshd ; Set-Service sshd -StartupType Automatic
New-NetFirewallRule -Name sshd -DisplayName 'OpenSSH Server (sshd)' `
  -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22
Get-NetConnectionProfile                            # must be Private, not Public
```

A hotspot link usually registers as **Public**, where the inbound rule does not apply — that alone
would produce exactly this signature. Also worth confirming: the username has a space
(`manisha malik`), so the SSH user may actually be the profile folder name.

---

## WINDOWS — WHAT IS AND IS NOT DONE (status as of 2026-09-21, end of session)

**The NOISE programme for Windows is complete and host-verified.** Rounds 1–4 all measured, built and
re-swept on the real laptop; the survival gate passed unchanged at every round.

**Four fixes from this session have NEVER RUN ON THE WINDOWS HOST**, and none of them is a noise rule
— they are the recall/correctness work. W20 ran `windows.artifacts,windows.artifacts.lab` only, so
the carving, deleted-file and content-extraction modules were not exercised:

- [ ] **W-CARVE-BUDGET — unit-tested and mutation-checked, NOT host-verified.** This is the one that
  matters most: the carve reached 0.0625% of a 256 GB volume and reported success. A sweep including
  `crossplatform.carving` must confirm the budget fix and the new coverage disclosure.
- [ ] **R3-6 gate measurement — still unanswered.** The analyzer is built, tested and replayed, but
  its "how many of the carved objects does a deleted record cover" measurement needs a sweep where
  carving has actually seen the disk. Blocked on the line above.
- [ ] **W-FINDING-2 content hashing — NOT host-verified.** `crossplatform.deletedfiles` was not in
  W20. The per-bucket hash tally in the footprint has never been read on a real host.
- [ ] **R3-9 OCR screening — verified on macOS only.** Never run on the Windows host.

Also still open, unchanged:

- [ ] **R3-7** — `--carve-free-space-only` is a no-op on NTFS/ext4/APFS and the operator is not told.
- [ ] **RELEASE BLOCKER: `license-pubkey.bin` is the committed DEV placeholder**, so
  `dotnet publish -c Release` refuses (FSG8001). Nothing ships until it is regenerated on the
  offline signing station.
- [ ] **W-CLEANUP** — operator said DO NOT clean (2026-09-21). `C:\ForenSight` stays, including
  `prov/dev-provisioning.json` which holds the Ed25519 private seed. Revisit before the machine is
  released.
