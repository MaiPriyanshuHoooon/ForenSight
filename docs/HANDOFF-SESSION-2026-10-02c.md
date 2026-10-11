# Handoff — 2026-10-02 (c): RAM + Lab speed work built and reviewed; Windows run, then tag

Read `docs/HANDOFF-SESSION-2026-10-02b.md` for the method and baselines, and
`docs/HANDOFF-SESSION-2026-10-02.md` §6 for access recipes. This document picks up where (b) stopped.

**Operator's order for what is left:**
1. One Windows verification run **with RAM**. There is no "Live without RAM" run.
2. **No new full Lab run.** The Lab work below was planned from the existing `windows_lab_test_01` footprint.
3. Run CI's test filter on the Windows laptop and on the Linux VM.
4. Re-sign the production acquirer manifest. This needs the operator's approval.
5. Push and tag.

## 1. State

Branch `main`. Four LOCAL commits, **NOT pushed**; the operator said no push until the Windows run passes.

| Commit | What |
|---|---|
| `99b1fd1` | RAM: ForenRam hashes inside the loader while writing (operator-approved, DumpIt-style). Rebuilt `forenram_x64.exe` pinned in the DEV acquirer manifest, dev anchor pins updated |
| `e04974d` | Report: decorative brief bullet → CSS dot (the mask-glyph tripwire test counted it). Not a credential leak |
| `983fc8d` | GUI: amber warnings under "whole filesystem" and "Carve the whole disk"; test pins carving default = free space only |
| `bdf1390` | Scratch off the target onto the output drive, plus all Lab speed work (§3) |

- **Full suite on macOS:** 3983/3983 green at `bdf1390`, Release.
- **Gate status:** every change went through test and code review. The operator chose **no security audit** for the RAM change. The other changes have not had a security audit either.

## 2. RAM capture (Brief R) — what changed

### Windows loader (`native/winram/loader/forenram.cpp`, `Dump`)

- **Pipeline:** a reader thread issues the driver IOCTLs into a ring of 8 × 1 MiB `VirtualAlloc` buffers. One writer thread writes. SHA-256 and MD5 each run on their own BCrypt thread.
- **Hashing the holes:** the gaps between physical ranges are hashed as zeros, in file order, so the digest equals a hash of the file.
- **Output file:**
  - Opened `CREATE_NEW | FILE_FLAG_NO_BUFFERING`. `WRITE_THROUGH` was dropped as a likely regression.
  - `FlushFileBuffers` runs before the size check.
  - Size must equal `imageSize`, else exit 1.
- **Zero-length ranges** are dropped.
- **Worker failure:** a throw in any worker aborts all threads cleanly. `_set_abort_behavior` stops a WER report on the target.
- **New stdout lines:**
  - `forenram: hash sha256=… md5=… bytes=N`
  - `forenram: timing read_busy=… write_busy=… sha256_busy=… md5_busy=… wall=… read_mib_s=… write_mib_s=…`
- **Driver unchanged.** `FORENRAM_MAX_READ` is still 1 MiB.

### C# side (`MemoryAcquirerRunner`)

- **When the loader's hash is used:** on Windows only, and only when `bytes == FileInfo.Length`. The image is then NOT re-read.
- **Fallback:** anything else falls back to the full `ImageHasher` re-read, and the footprint says why.
- **Footprint:** records the in-stream entry and the loader's `wrote` and `timing` lines (the read/write split).
- **Accepted trust model:** only the length is cross-checked. The loader is trusted because the signed manifest pins its digest. The test `Wrong_digest_with_correct_length_is_trusted_without_a_reread_by_design` documents this.

### Built and pinned already

- **x64 loader:** built on the laptop with MSVC `/W4 /WX`, clean on the first compile.
  - Laptop location: `E:\ForenSight\winram-build\out\forenram.exe`.
  - Mac location: `sidecar/acquirers/forenram_x64.exe`. **`sidecar/` is NOT in git.**
  - SHA-256 `d1f54e3520ff4684f610e8a7877483387a5f54a40d0e14bb9bd1da8bb50b1abb`.
  - The embedded signed driver was extracted from the previous exe and reused (sha256 `33ebce64…`), so there was no driver rebuild or re-sign.
- **Build tooling:**
  - Build script: `E:\ForenSight\winram-build\b.cmd`.
  - The laptop has VS 18 BuildTools x64 and `signtool`, but NO WDK km headers and NO test-signing cert. It can rebuild the loader, not the driver.
- **arm64 loader NOT rebuilt.** The laptop has no ARM64 compiler.
  - The old arm64 exe stays pinned and still works; it simply re-hashes after capture.
  - Rebuild it on the ARM64 build VM (`native/winram/build.cmd arm64`) if ARM64 Windows ships with this tag.

### Linux

Unchanged; it still does a full re-hash after AVML finishes. A tail-hash was investigated and declined. AVML v0.20.0 `Snapshot::create()` falls back `/dev/crash` → `/proc/kcore` → `/dev/mem`, and each attempt reopens the destination with `truncate(true)`. A source that fails mid-copy therefore makes the next one rewrite the image from offset 0, so a tail-hasher could certify stale bytes. Two options remain open for the operator: pin `--source`, or keep the re-hash. Status quo is the re-hash, which costs about 5–8 s of 35 s.

## 3. Lab speed + scratch work (`bdf1390`)

**Measured basis.** In `windows_lab_test_01` (37 min) the operator had ticked BOTH "whole filesystem" (`--all-filesystem-records`) and "Carve the whole disk".

- **Whole filesystem:** this is why there were 209k WinSxS facts and 800k facts in total. With the flag off, WinSxS is already excluded by collection scope.
- **Whole disk carve:** it carved 254 GB of allocated space.
- **Defaults are correct:** both options are off by default, and Lab carving is free space only. They now carry warnings. **Do not tick either for the verification run.**

### What changed — grep the new footprint for each line

- **Analysis/report** (`ScanRunner`, `EphemeralFactStore`):
  - Fact store read once instead of twice (the old second read was the likely ~220 s). The output is byte-identical, proven by a test.
  - Parallel deserialise.
  - facts.json is hashed while it is written; the byte count is checked against the file length, with a disclosed read-back fallback.
  - facts.json escaping is relaxed for facts.json only; report.html is unchanged.
  - One timing line per stage: `… — N fact(s) in X s`.
- **OCR:**
  - Results are reused for byte-identical images.
  - The screen goes to tesseract via **stdin**. It falls back to a file if Windows tesseract can't read PNG from stdin; grep `unable to read PNG from stdin`.
  - Each image is hashed once.
  - Summary line: `OCR timing:`. This is the first measurement of the `OMP_THREAD_LIMIT=1` fix, which had been in place but never measured.
- **YARA:** 4 lanes. One file timing out no longer aborts the pass. Grep `YARA timing:`.
- **Carving:** each kept body ≤8 MB is read once. Grep `Carving timing:` (phase split).
- **Browser Lab recovery:** one page buffer per file. Grep `Browser timing:`, `Sub-artifact timing:` and the per-store recovery-scan lines.
- **Scratch:**
  - **Location:** every scan scratch dir is now `<output>/.forensight-scratch`; nothing goes to the target's `%TEMP%` any more. Spawned yara and tesseract get `TMP`/`TEMP`/`TMPDIR` pointed there.
  - **Purge:** at run end, on success, cancel and failure, with one retry; a failure is disclosed.
  - **Content index:** built in `:memory:` and serialised via a direct `sqlite3_serialize` P/Invoke into `e_sqlite3`, so no plaintext file is ever written. **Verify it on Windows:** a failure degrades with "Content-search index NOT EXPORTED".
  - **Self-suppression:** only names THIS run created are suppressed (`CollectionContext.ScratchNamesCreated`).

### Deferred, by decision

- **OCR recall levers** (screen threshold, eng-only screen, smaller proxy): the operator's call.
- **Diagnostics kept until the Windows run reads them:**
  - the dual OCR screen path;
  - the per-(module, sub-artifact) facts.json byte line;
  - the RAM timing footprint line (marked `ponytail:`).
- **`src/ForenSight.Gui/SelfElevation.cs:73`** writes `forensight-elevate.log` to `Path.GetTempPath()`. This is an existing issue outside this change; it needs its own fix and a security audit. **Fixed 2026-10-11:** output now goes to `/dev/null`; no log is written.

## 4. Windows verification run (next session, step 1)

The laptop is `ssh -F <scratch>/ssh_config win`; see handoff 10-02 §6 for the config. **Check AC power first:** `powershell (Get-CimInstance Win32_Battery).BatteryStatus` must be **2**. It was 1 (battery) once this session.

1. **Publish** both apps, per handoff 10-02 §6: Debug `-p:Optimize=true`, win-x64, self-contained single-file. Copy the WHOLE folders to `E:\ForenSight\dev-x64` and `E:\ForenSight\dev-gui`.
2. **Copy the new loader to the T7 sidecar.** Back up the old one first:
   `copy E:\ForenSight\sidecar\acquirers\forenram_x64.exe E:\ForenSight\sidecar\acquirers\forenram_x64.exe.pre-0997` then copy `E:\ForenSight\winram-build\out\forenram.exe` over `E:\ForenSight\sidecar\acquirers\forenram_x64.exe`.
   - Verify with `certutil -hashfile … SHA256` = `d1f54e35…1abb`. The dev build refuses any other digest.
   - Check which sidecar the CLI resolves; it sits beside the exe or under `E:\ForenSight\sidecar`.
3. **Live run with RAM:** `--capture-ram`, no `--all-filesystem-records`, case `windows_live_ram_0997`. Compare against `perf-09` / `windows_live_optimize_test`.
   - In the footprint:
     - the `forenram: hash` in-stream entry;
     - the `timing` line, showing whether `write_busy ≈ wall`;
     - RAM total, against 142 s baseline for 10.76 GiB (~70 s write + 42 s hash).
   - `certutil -hashfile <image> SHA256` and `MD5` must equal the `.sha256` / `.md5` sidecars.
   - `sc query forenram` must report the service does not exist.
   - Defender must show no detection: `Get-MpThreatDetection`.
   - `E:\…\<case>\.forensight-scratch` must be gone after the run.
   - The footprint must name no `C:\Users\…\AppData\Local\Temp` scratch paths.
   - **If `write_mib_s` is below the old ~157 MB/s:** NO_BUFFERING plus a single synchronous writer is the suspect. The agent's analysis says overlapped writes won't help on extending writes; measure before changing anything.
4. **Lab measurement.** The operator said no new FULL Lab run, but the Lab speed changes are unmeasured on the real laptop.
   - Ask whether to do one Lab run with carving set to free space only and whole filesystem off.
   - Optionally skip Document Text and carving with the GUI's skip button, once their timing lines have shown enough.
   - Read every new timing line, and compare against `windows_lab_test_01`: analysis+report 690 s; Document Text 1,022 s+; Carving 365 s+; Browser 141 s.
5. **Timing script:** parse `footprint.json`, which is a JSON array of `{TimestampUtc, Kind, ModuleId, Detail}`. Timestamps carry 7 fractional digits, so trim to 6 before `fromisoformat`. Pair the `Collector 'X' started` and `finished` lines, and print every line matching `timing:| — .* in [0-9.]+ s|finished in`.
6. **GUI checklist** from handoff 10-02b §5, plus:
   - the new amber warnings appear when "whole filesystem" or "Carve the whole disk" is ticked;
   - the "About this artifact" bullets show as cyan dots.

### Result of the Windows run (2026-10-02, `windows_live_ram_0997`): PASSED

- Total 143 s (was 210 s). RAM 100 s (was 142 s): `write_busy=92.9s` of `wall=99.8s`, `write_mib_s=85.8`; the hashes overlap the write and the re-read is gone.
- certutil SHA-256/MD5 match the sidecars, facts.json `shasum` matches the in-stream hash, `sc query forenram` → 1060, no Defender detection, `.forensight-scratch` purged, no `AppData\Local\Temp` paths in the footprint.
- **Buffered writer tried and REJECTED** (`windows_live_ram_0997b`): dropping `FILE_FLAG_NO_BUFFERING` gave `write_mib_s=73.1`, RAM 117 s. That is slower, and it also pushes the image through the target's file cache. Reverted to `d1f54e35`. The write is bound by the T7 itself, not by the flag; the old ~157 MB/s figure does not reproduce. Do not retry this.
- The fact-count drop against `windows_live_optimize_test` (17,417 → 9,256) is configuration, not regression: that GUI run had whole-filesystem + `--hide-unknown-deleted` ticked. The Amcache/Shimcache drop is the R3-2 signed-vendor rule firing (0 → 791/55 stamped).
- No Lab run, per the operator.

## 5. Before the tag

1. **Cross-OS suite**, per the memory rule "pre-tag-cross-os-suite": run CI's filter `dotnet test tests/ForenSight.Tests -c Release --filter "RequiresBoundMedia!=true&RequiresRealHost!=true"` on the Windows laptop AND the Linux VM (`ssh priyanshu@172.16.247.129`). In v0.9.6 the Mac was green and that hid 16 failures.
2. **Production acquirer manifest re-sign.** ASK THE OPERATOR FIRST: it uses the real release key, and auto-mode flagged the anchor-pin edit as a security-test change. Without it, a Release build refuses the new `forenram_x64.exe`, because `assets/release-anchors/forensight-acquirers.manifest` still pins `7829c966…`.
   - **Re-sign:** `dotnet run --project src/ForenSight.Cli -c Release -- license resign-acquirers --provisioning production-anchors/production-release-provisioning.json --acquirers-dir sidecar/acquirers --out-dir assets/release-anchors`. Mirror the output into `production-anchors/`.
   - **Then update `Directory.Build.targets`:**
     - the manifest's `ReleaseSha256` must equal its `DevSha256` (`9829708a…`; identical content by construction);
     - the `.sig`'s `ReleaseSha256` becomes the new production sig hash.
   - **Re-run** `ReleaseAnchorGuardPinTests`.
   - `run-ceremony.sh --install-anchors` in CI copies from `assets/release-anchors`. Read it first to confirm nothing else needs changing.
3. **Push `main`, then tag.** The last tag is `v0.9.6`, so this one is `v0.9.7` unless the operator says otherwise. The memory rule "ci-budget-tag-only" says the tag build is the ONLY CI run, and it is paid. Update release notes and the CHANGELOG if the repo keeps them; check how v0.9.6 did it.

## 6. Paste-ready briefs

**Brief W2 — Windows verification with RAM.**
> Read docs/HANDOFF-SESSION-2026-10-02c.md §4. Laptop must be on AC (BatteryStatus 2). Publish CLI + GUI to
> E:\ForenSight\dev-x64 / dev-gui, install the new forenram_x64.exe (d1f54e35…) into the T7 sidecar, run ONE
> Live scan with --capture-ram (no --all-filesystem-records). Verify: in-stream hash entry + timing split,
> certutil SHA256/MD5 match the sidecars, `sc query forenram` gone, no Defender hit, .forensight-scratch purged,
> no target-%TEMP% scratch paths. Report RAM write/hash split vs 142 s baseline and per-module timings + fact
> parity vs windows_live_optimize_test. Then ask the operator about one Lab run (free-space carving only) to
> read the new OCR/YARA/Carving/Browser/stage timing lines vs windows_lab_test_01.

**Brief T — tag.**
> Read docs/HANDOFF-SESSION-2026-10-02c.md §5. Run CI's test filter on the Windows laptop and Linux VM; fix any
> OS-specific failure through the owning dev agent. With operator approval, re-sign the production acquirer
> manifest and update the ReleaseSha256 pins; re-run ReleaseAnchorGuardPinTests. Then push main and tag v0.9.7.
