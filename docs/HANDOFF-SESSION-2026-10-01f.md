# Handoff — 2026-10-01f: carving-precision merged to main; what is left

Written for the next session, starting cold. Read `CLAUDE.md` first. The full measurements for this
work are in `docs/HANDOFF-SESSION-2026-10-01e.md` §1 and in the 2026-10-01 sections of
`WINDOWS-VM-PROGRESS.md`, `LINUX-VM-PROGRESS.md` and `MODULE-INTELLIGENCE-PASS.md`.

## 0. State

- **`main` = `02bfdd7`**, the merge of `carving-precision`, pushed. No tag (CI budget: only a release tag runs CI).
- **Full suite:** 3,937 passed, 3 failed, of 3,940. All 3 failures are environmental (see §2 #1). The targeted slices are green.
- **Nothing is in flight.** No agents are running and nothing is uncommitted. The laptop, the T7 and the VM test leftovers have all been cleaned up.

### What landed this session

| Area | Change |
|---|---|
| Deleted files (NTFS) | $UsnJrnl join: journal-resolved paths (`path_source`) and `deleted_utc` from FILE_DELETE, which now needs a name match. Content State gains `zeroed (TRIM or wiped)` and `partially zeroed (TRIM likely)`; partially-zeroed rows keep their hash. The cap path no longer leaks `_` fields. The shared USN walker (`UsnJrnlCollector.Walk`) realigns on the stream grid and rejects unaligned records, and a hostile $J degrades to MFT-only. |
| Analyzers (security) | Deleted-file rows are never path-based YARA candidates, because their path names an object that no longer exists. YARA argv puts `--` before the candidate. |
| Carving | The JPEG validator skips up to 64 KiB of pad bytes before EOI; this fixed a false "corrupt". New drops: **"Siri asset catalog (macOS)"** (inflated payload prefix `0A 05 43 41 54 50 42 12`) and **"rotated system log / man page"** (FNAME on an explicit list AND contents = text). The zeros footprint no longer says "100.0%" or "absence expected" when objects were kept. |

### Real-host results (all passed)

- Windows C7 100/100.
- T7 exFAT avatar check.
- Linux: 6/6 guard refusals and 7/7 seeds.
- Mac: the DMG and internal-output cases refused, and T7 APFS seeds 7/7.
- The Siri rule was checked on the 144 real catalogs and the rotated-log rule on the 17 real `dmesg.0` files.
- **The plan's assumption that Mac internal free space is ciphertext was false** on this Apple-silicon Mac. It is readable plaintext.

## 0a. Released v0.9.6 (pre-release), 2026-10-01

https://github.com/MaiPriyanshuHoooon/ForenSight/releases/tag/v0.9.6, tag at `7bc5267`, all 6 platforms green on the third CI run. Runs 1 and 2 failed on CI-only test portability (Windows fake-sysfs colons, admin runner, x64 float JPEG fixture, relatime, ext4 uninit groups, parallel headless GUI classes on osx-x64); all fixed in tests. D1 stays deferred and disclosed (operator decision). Follow-up: a ContainerLogRules regex timeout still drops a line with no counter or disclosure.

## 1. Decisions waiting on the operator

| # | Decision | Notes |
|---|---|---|
| D1 | **Licence gate without PowerShell.** Read the controller serial through `IOCTL_STORAGE_QUERY_PROPERTY` instead of spawning PowerShell. | Deferred 2026-10-01. Today the PowerShell child churns MFT records (it reused a just-deleted folder's record within seconds) and writes AMSI probe files. It is a §15 security change and needs its own review. |
| D2 | *(Optional; the operator leans toward skipping it.)* Full Mac internal-disk carve. | Only 10% was swept, and everything found there (148 objects) was Siri catalogs, now dropped. The rest of the disk is better covered by the macOS relevance pass (§2 #6). |

## 2. Remaining work, in order

| # | Task | Detail |
|---|---|---|
| 1 | ✅ **DONE `fa32243`** (new flake seen once: `LicensePickerAndRefusalTests.Request_card_fields_come_from_the_same_device_read_as_the_status_card`, timing under suite load, undiagnosed). ~~Make the 3 flaky tests honest~~ | (a) `MultiCollectorCliIntegrityTests.Default_parallel_run…` compares a parallel scan with a sequential one. A VMware `.vmdk` on the attached T7 grew between the two scans. Either exclude files whose mtime changes during the test, or skip when a live VM disk is present; don't weaken the comparison for everything else. (b) `ApfsRealDeviceTests` got `diskutil info /dev/disk6` → "Could not find disk", a race against a disk that went away. Make it re-enumerate or skip cleanly. (c) `LevelDbFuzzTests…batch_buffer_fails_closed` hit its 5 s bound under full-suite load and passed alone (19/19). Raise the bound or mark it serial. First re-run the suite with the VM shut down to confirm. |
| 2 | ✅ **DONE 2026-10-01 (run C9, binary from `C:\ForenSight-verify\bin`, output on D: = disk 0): 100/100 seeds, 100 `MFT + $UsnJrnl`, 100 `deleted_utc`; Content State 46 partially zeroed / 38 zeroed / 9 resident / 6 free-cluster / 1 overwritten; resident 9/9 and free-cluster 6/6 match the seed hash; YARA footprint line present (3,470 deleted rows not offered).** ~~Real-host re-verify on Windows~~ | `partially zeroed (TRIM likely)`, the YARA deleted-row exclusion footprint line, and the journal fixes, all on the laptop's C:. Recipe in §3. |
| 3 | ✅ **DONE `75ca4ad`: 5 were our Nikon seed rejected for a libjpeg-tolerated coefficient overrun (validator bug, fixed; seed now kept), 20 were `FF D8 FF D9` stubs (now "not this format"), 1 truncated fragment. Re-carve: 0 corrupt.** ~~26 "corrupt" JPEGs on the Linux VM carve~~ | They were not investigated after the pad fix, and most are probably genuine fragments. Re-carve and break the reasons down; if one is a valid baseline JPEG, it's another validator bug. |
| 3b | Windows C: carve after the fixes (2026-10-01, `d83c41e`): **160 s for 100% of free space (was 14 min)**; JPEG 209 kept, 17 corrupt, 85 truncated, 72 unsupported. ✅ **Investigated:** a free-space header scan (FSCTL_GET_VOLUME_BITMAP, 466 headers = carver's count) and every Corrupt verdict was also rejected by libjpeg (none passes `djpeg -strict`; lenient decoding reports premature end / bad Huffman code / extraneous bytes). No validator bug. | |
| 4 | Small carving gaps | (a) Man pages with dotted stems (`systemd.service.5`) are not dropped, because the pattern is deliberately strict so that `notes.txt.1` survives. If wanted, add an explicit stem list. (b) Two no-FNAME text gzips with a NUL in the first 4 KiB survive the web-cache rule (a gnupg `.info` page and a CUPS `access_log`). The `contents` = "text" check looks at only 512 bytes while the web-cache check looks at 4 KiB, so the two disagree. Low priority. |
| 5 | Optional performance work | `UsnJournalLookup.TryLoad` makes a second full $MFT index parse (there is a `ponytail:` comment on it). It is under 1 s on the laptop; only take $J's runs from the collector's own walk if a large volume measures slow. |
| 5b | ✅ **DONE — re-measured 2026-10-01: 100% of Mac free space (36.8 GB, 461,610 extents) in ≈50 s at ≈20% CPU, vs 0.4% in 150 s before; scan completed, 2 objects kept.** Carving read amplification on fragmented free space: ROOT CAUSE CONFIRMED** (`perf-engineer`) | Measured on the Mac internal disk on 2026-10-01 with `/Volumes/exFAT/fs-speed/measure.py`. **Free space is 36.96 GB in 461,808 extents (about 80 KB average). Carver CPU is about 5%, so it is I/O-bound. It swept 0.4% in 150 s. The raw disk reads 4K/64K/1M at 179/262/855 MB/s, with 73 µs per random 4 KB read.** The cause is `SignatureCarver.Carve`, which calls `CarveRange` once per extent. `CarveRange` allocates a fresh `byte[8 MB]` (`SignatureCarver.cs:231`) and `Fill`s a full 8 MB window regardless of the range end, so every 80 KB extent costs an 8 MB read. That is about 3.7 TB read for 37 GB of free space (about 100×), plus 461k LOH allocations. Fix: (1) allocate the window once per `Carve` call and pass it in; (2) cap each fill at `min(buf.Length, rangeEnd + maxHeader - windowStart)`. Validators read through `vsource` directly, so they are unaffected. Optionally coalesce extents separated by small gaps; check this against the "never carve allocated clusters" rule first. Add a benchmark test with many tiny extents, asserting total bytes read ≈ Σ extent lengths. Then re-run `measure.py` (it is on the T7) with a new binary. Expect minutes instead of about 3 h. The Linux VM (43 GB free) and T7 exFAT (913 extents) were fast only because their free space is in few extents. Windows C: (14 min) probably pays part of this cost as well. |
| 6 | **Next programme phase** | Per `CLAUDE.md`: the Forensic Relevance pass, Phase 3 (macOS). Read `docs/MODULE-INTELLIGENCE-PASS.md` and `docs/NOISE-REDUCTION-PLAYBOOK.md` first. Then the finishing tasks (memory: packaging and branding, signed cross-OS packages). |

## 3. Access recipes

**Hosts.**

- **Windows laptop.** `ssh -F <scratch>/ssh_config win`, with this config:
  ```
  Host win
    HostName 172.20.10.2
    User "manisha malik"
    BatchMode yes
    LogLevel ERROR
    ConnectTimeout 5
  ```
  It is on the phone hotspot; if the IP changes, ask the operator for `ipconfig`. The T7 is **E:** on Windows.
- **Linux VM.** `ssh priyanshu@172.16.247.129` (aarch64, passwordless sudo). Swap is `/swap.img` on the surface, so `/dev/shm` output is refused while swap is on. Run `sudo swapoff -a` for a carve, then `swapon -a` afterwards.
- **Mac.** The T7 mounts as `/Volumes/exFAT` (disk4s3) and `/Volumes/APFS` (container **disk5**). There is no passwordless sudo, so give the operator a script to run. Note that the VMware Ubuntu VM lives on the T7's APFS volume.

**Licences.** They are fingerprint-bound to the medium the binary runs from.

- For the T7, run the binary FROM the T7. Copy `license-dev-t7.forensight` (LAB, expires 2026-10-14) from
  `/private/tmp/claude-501/-Users-priyanshu-Desktop-Forensic-Tool-ForenSight/acf301cf-9c64-494e-bb56-92fdcae2c409/scratchpad/`.
- For the VM, use `vm-dev-lab.forensight` from `…/2f090d72-aa71-483f-8e28-5f279cf8ea56/scratchpad/`.
- Scratch can vanish. If it has, re-mint with `license issue --request <json> --provisioning tests/ForenSight.Tests/Resources/dev-provisioning.json --licensee … --tier LAB --days 14 --ledger <scratch>/dev-ledger.csv --yes`.

**Deploy.** Run the publish with `run_in_background`; it can take up to 10 min.

```
dotnet publish src/ForenSight.Cli -c Debug -r <win-x64|linux-arm64|osx-arm64> --self-contained -p:PublishSingleFile=true -o <scratch>/<rid>
```

**Gotchas that cost time this session:**

- **zsh** reads `$V:carvetest` as a history modifier. Write `"${V}:carvetest/"`.
- **PowerShell over SSH:** write the script with a quoted heredoc, encode it with `iconv -t UTF-16LE | base64`, and pass it to `powershell -NoProfile -EncodedCommand`. Never set `$ErrorActionPreference='Stop'`, because the binary writes `Licence OK` to stderr.
- **Carved gzip FNAME field** is `name_inside_file`, not `original_name`. (`original_name` is the NTFS name-merge field.)
- **`facts.json` is JSON Lines.** The sub-artifact key is `SubArtifact`.
- **Run nothing on Windows between a seed delete and the scan.** Prefetch files grab freed MFT records.
- **Don't copy seed files into `/dev/shm` on the memory-tight VM.** Its pages swap out into `/swap.img` and leave partial copies there that look like recovered seeds.

## 4. Agent briefs (paste-ready)

**Flaky tests (§2 #1), `test-engineer`:**

> Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight, branch main. Read CLAUDE.md and docs/HANDOFF-SESSION-2026-10-01f.md §2 #1. Make three tests deterministic without weakening what they assert: MultiCollectorCliIntegrityTests.Default_parallel_run_and_parallel_modules_1_collect_the_same_facts_for_non_volatile_modules (a live VM .vmdk on an attached volume grew between the parallel and sequential scans), ApfsRealDeviceTests.Raw_container_device_length_and_allocation_map_match_a_real_attached_apfs_container (diskutil raced a disappearing /dev/diskN), and LevelDbFuzzTests.ReadLogFile_value_length_exceeding_the_batch_buffer_fails_closed (5 s bound hit under full-suite load). One-line comments. Run the three classes plus the full suite twice. Don't commit. Report root cause per test and the changes.

**Windows re-verify (§2 #2): main session only.** It needs the laptop, so don't delegate it. Follow §3 and the C7 recipe in handoff e §3.
