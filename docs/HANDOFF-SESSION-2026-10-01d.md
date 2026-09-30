# Handoff — 2026-10-01d: carving real-host gate in progress (deleted-files cleanup committed)

Written for the next session, starting cold. Read these first:

- `CLAUDE.md`
- `docs/HANDOFF-SESSION-2026-10-01c.md` §0–§2 (what came before, and the gate list)
- `docs/HANDOFF-SESSION-2026-10-01.md` §1 (host access) and §2 (the operator's carving standard)

## 0. State: branch `carving-precision` (pushed; `main` untouched)

| Commit | What |
|---|---|
| `bc0c2e4` | Audit re-check fix round. A `carved/` link is refused. The run is nested when `footprint.json` or `carved/` already exists. On Windows, a null, virtual (14/15) or Storage Spaces (16) bus type is refused. The catches were widened to everything except cancellation. On Linux, an unreadable `/proc/swaps` with tmpfs output is refused. The budget floor applies when the length is unknown. A zero-length target is guarded. The macOS footprint role label is corrected. Absent bodies are removed from `index.db`. |
| `7b1764c` | Operator decision: two new drops. A transparent picture at an exact MSIX tile or splash size is dropped as "app tile/logo". A letter tile (square ≤ 256 px, one saturated colour ≥ 85%) is dropped as "contact monogram", with its offset, dimensions, colour and sha256 kept in the footprint (up to 500 listed). |
| `b280eda` | Operator decision: three more drops and one new field. A gzip with no FNAME whose payload is text or empty is dropped as "web response / script cache". A ZIP with a root `manifest.json` or `*.wms` and no executable is dropped as "application component package". A WAV under 3 s is dropped as "UI sound". Every kept ZIP gets `executables_inside`, labelled "Executables Inside" in the report. |

| `01a66f7` | Deleted-files cleanup (the four §4 changes, operator-approved). **Summary rows** moved to the footprint, with counts that reconcile and names capped at 2,000. **Orphans** read `Path unknown (parent record N)\<name>`, with `path_status` set; the YARA candidate selector, `--hide-unknown-deleted`, `--deleted-scope` and the carve `original_path` all guard on it. **Licence notices** are dropped when unlocated or under AppData, Program Files or ProgramData. **`content_state`** is new; an "overwritten" record's hash is suppressed, because it would be another file's bytes. A "hashed (allocation map unavailable)" state was added. |

Full suite at `01a66f7`: 3898/3900. The two failures, `ContainerLogRulesTests` and `FactStoreBatchInsertTests`, are known load flakes and pass alone (56/56). The other load flakes this session were `LiveScanRunningNowTests` and `FragmentedCarveTests.Jpeg_validator_terminates…`. npm tests: 62/62. **The working tree is clean; nothing is in flight.**

### Deleted-files notes from its agent (check at the real host)

- **Allocation map.** Confirm the footprint's Content State line says the allocation was read from the raw volume's `$Bitmap`, not "could not be read". If the map couldn't be read, no row can be marked overwritten, and every hashed row becomes "hashed (allocation map unavailable)".
- **Expected on the laptop's C:.** Expect about 1,287 unlocated records disclosed in the footprint with no rows emitted, and about 60 licence notices dropped. `win10rt.7z` should still appear as an orphan. Some rows should read "overwritten", and the count of suppressed hashes should be non-zero.
- **Carve naming.** `CarvedNameAnalyzer` should still name carves: rule 5 must still show a named carve.
- **Undecided (ask the operator).** The report table sorts newest-first, so orphans that share a parent are adjacent only in `facts.json`. Making the report sort by parent is a separate change. `path_status` reads "resolved" on almost every row of a healthy volume; the operator may want it dropped per §4C.

## 1. Real-host gate results so far (Windows laptop, Debug build run from the T7)

Every run's output is in `E:\ForenSight-precision\` on the T7. The logs are in `logs\`.

| Check | Result |
|---|---|
| Output on `C:` while carving `C:` | REFUSED by the pre-flight; no output directory was created ✅ |
| Junction `D:\fs-guard-junction` → `C:\ForenSight-verify` used as `--output` | REFUSED: resolved to C:'s volume GUID ✅. The junction has been removed. |
| `\\.\HarddiskVolume5` (C:'s real device) and `\\?\GLOBALROOT\Device\HarddiskVolume5` | REFUSED ✅ |
| Mounted VHDX output (backing file on the T7, carving `\\.\PhysicalDrive2`) | REFUSED with "PhysicalDrive3: virtual disk". The bus type came back **non-null**, which **verifies offset 28** ✅. The VHD has been detached and deleted. |
| `\\.\C:`, `\\.\Volume{e0856b59-…}`, `\\.\PhysicalDrive1` | ACCEPTED (stopped after 30 s) ✅ |
| Device length | footprint reads `254,620,467,200 bytes (length via Windows ioctl (IOCTL_DISK_GET_LENGTH_INFO))` ✅ |
| **C: carve `win-c`** (`bc0c2e4`, 14 min) | 6,641 baseline facts → **354 kept**. PNGs ≤ 256 px: **1,313 of 1,323 dropped = 99.2%** (pass bar ≥ 95%) ✅. All 354 bodies open, and every sha256 matches. |
| **C: + deletedfiles `win-c2`** | Rule 5 works: of 5 naming rows, 1 carve was named, 1 system-file carve was removed with its body pruned (disclosed), and 3 carry "not attributed" ✅ |
| **C: carve `win-c3`** (`7b1764c`) | Kept PNGs 136 → 44 (293 app-tile drops, duplicates included). 41 monograms removed and listed. **227 kept** in total ✅ |
| Report picture grid on a real `carved/` folder | **The operator opened it: the images load**, and they called it professional ✅ |
| Rules in `b280eda` (gzip, ZIP, WAV, executables) | **NOT yet run on the real host.** Expected: 9 gzip → 1 (the JFIF one), 8 ZIP → 1 (Ares, with `executables_inside = source/AresInst.cmd, source/wlanBroker.exe`), and 1 WAV → 0. |

Open observations (not failures, not yet investigated):

- `\\.\PhysicalDrive1` kept 502 JPEGs within the first 0.2%, whereas `\\.\C:` kept 16 over the same span. This is probably the EFI boot logos plus a whole-disk scope for a PhysicalDrive target. Check the scope line in that run's footprint before claiming it.
- There is no known-good hashset on the sidecar, so hash filtering was not applied (disclosed).
- 90.1% of C:'s free space reads as zeros (TRIM).

## 2. Operator decisions this session (don't re-litigate)

- **Filter out completely:** MSIX app-logo PNGs, web-cache gzip, application component ZIPs, UI WAVs under 3 s.
- **Monogram letter tiles:** keep out of picture review, but keep their metadata (the footprint listing).
- **Keep:** user and cached pictures (WhatsApp, web), user PDFs, and the suspicious P2P ZIP, isolated through `executables_inside`. Keep browser content cache that is an image.
- "Secondary / noise" means **removed, with the counts disclosed in the footprint** (CLAUDE.md §2a). There is no hidden tier.
- **Deleted files:** the four changes in §4 are approved.
- **The operator explicitly approved seeding 100 files on the laptop's C: and deleting them** (§3).
- **The T7 stays on the Windows laptop** until the Windows steps are done. Then it moves to the Mac.

## 3. Remaining work, in order

1. ~~Finish and commit the deleted-files change~~ done, `01a66f7`.
2. **Publish and deploy `01a66f7`** (commands in §5). The binary on the T7 is still `7b1764c`. Then run the **100-file test** on the laptop:
   - The bundle is **already on the T7**: `E:\ForenSight-precision\seed100.zip` (100 files, 6.5 MB).
   - The sha256 manifest is on the Mac at `<scratchpad>/seed100/manifest.sha256`, which is session scratch and may be gone. Regenerate it by hashing the zip's contents after unzipping locally, or hash the files on the laptop BEFORE deleting them. That second option is preferred.
   - The bundle holds 30 `IMG_2026xxxx.jpg` with Samsung EXIF, 15 `Screenshot NN.png`, 15 `Invoice_*.pdf`, 15 `Notes_NN.docx`, 15 `todo_NN.txt` and 10 `backup_NN.zip`. Of the txt files, 200, 400 and 600 B are MFT-resident, and 3,000 and 9,000 B are not.
   - **Procedure (one SSH command, then scan immediately):**
     1. Expand the zip to `C:\Users\Manisha Malik\Documents\ForenSight-seed-100\`.
     2. `Get-FileHash` every file into `E:\ForenSight-precision\seed100-hashes.csv`.
     3. `Remove-Item -Recurse` the folder (a permanent delete, not the Recycle Bin).
     4. Run `scan -m crossplatform.carving,crossplatform.deletedfiles --lab --carve-unallocated -t C: -o E:\ForenSight-precision\win-c4 --case-number PRECISION-C4 …` right away, before Windows reuses the MFT records.
   - **Measure:** how many of the 100 come back as deleted-file rows with name, path and dates. Expect most of them. Also measure their `content_state`: only the resident txt files should be intact, because TRIM zeroes the rest. Count how many seed sha256 values appear among the carves (expect about 0 on this SSD). Also check the `b280eda` expectations in §1 on this same run.
3. **T7 exFAT seed check** (the avatar check, plan §4.6 step 2):
   - Seeds are on the Mac at `<scratchpad>/seeds/`, which may be gone. Regenerate them if so: a 256² JPEG avatar, a 192² RGB PNG, a 256² RGBA PNG, a 4000×3000 JPEG with Canon EXIF, a PDF and a docx.
   - Copy them to `E:\seed-avatar\`, hash them, delete them, then carve `E:` with `--output C:\ForenSight-verify\carve-t7`.
   - Must be: the avatar, the 192 PNG, the camera JPEG (with its camera field), the PDF and the docx **kept**; the 256 RGBA PNG **dropped**.
   - Also note whether exFAT on USB is TRIMmed.
   - `E:` has about 75 GB free, and its free space also holds bodies deleted by this session's test runs. Expect those to reappear.
4. **Linux VM** (`priyanshu@172.16.247.129`; it was off all session — the operator will start it):
   - Output goes to `/dev/shm`.
   - Seed per plan §4.6 step 1 and run measurement 1 (the gzip names). Note that the new gzip rule drops no-FNAME text gzips only, and rotated logs carry an FNAME.
   - The guard must refuse: an output mount point with a space in its name, a symlinked `--output`, a loop-device output whose backing file is on the surface, and tmpfs output with swap on the surface.
   - `//dev/...` must be guarded.
5. **Mac, with the T7 moved over:**
   - The internal disk must read "encrypted" with 0 carves. Give the operator this paste-ready command:
     `sudo ./triage scan --module crossplatform.carving --lab --carve-unallocated --target /dev/rdisk3 --output /Volumes/T7/carve-mac --case-number <n> --license <l>`
   - A DMG as output must be refused (confirm diskutil prints `Protocol: Disk Image`).
   - Output on the target must be refused.
   - Seed the T7's APFS volume, delete, carve, and check the seeds come back.
6. Update `docs/MODULE-INTELLIGENCE-PASS.md`, `docs/CROSS-OS-PARITY-CHECKLIST.md` and `docs/WINDOWS-VM-PROGRESS.md` with §1's numbers. Then merge `carving-precision` into `main` and push. **No tag.**

## 4. Brief used for the deleted-files cleanup (DONE in `01a66f7`; kept here for reference)

> Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight, branch `carving-precision`. Read CLAUDE.md in full (esp. §1a, §2a, §2c, §4), docs/MODULE-INTELLIGENCE-PASS.md (deleted-files notes), `crossplatform/MftDeletedCollector.cs` and `DeletedFileRecoveryModule.cs` (module `crossplatform.deletedfiles`). No gateway is needed: this is a noise and intelligence change.
>
> Measured on the real laptop C: (lab, user-deleted-only): `NTFS $MFT (Deleted)` had 693 rows.
> - 623 (90%) were `summary_type = unlocated_deletion_dropped` rows, which render blank. They stood for 1,287 dropped records: Store XAML folders `Controls` and `theme-dark`, `KB…` dirs, `.css`.
> - 63 were unlocated kept rows. 60 of them were third-party licence notices (`*.js.LICENSE_<hash>.txt`, `LICENSE-skia.txt`, `Third Party Notices.txt`), kept only because .txt counts as a user-document type.
> - 7 had a full path.
>
> Approved changes (tier-one practice: Autopsy `$OrphanFiles`, X-Ways "Path unknown" grouped by lost parent, NIST CFTT recoverability):
> 1. **Move the summary rows to the footprint**: totals, per-extension-class counts, and the names (cap the listing and state the cap). The counts must reconcile.
> 2. **Orphans:** `path = "Path unknown (parent record <N>)"` plus the name instead of a blank. Rows sharing a lost parent sort adjacently. Only add a status field if it isn't ~99% constant (§4C).
> 3. **Drop licence notices** (case-insensitive): `*.LICENSE*.txt`, `LICENSE`, `LICENSE.txt`, `LICENSE-*.txt`, `*_LICENSE.txt`, `*_license.txt`, `LICENCE*`, `NOTICE`, `NOTICE.txt`, `Third Party Notices*.txt`, `ThirdPartyNotices*.txt`, `COPYING`. Apply to unlocated records, and to located records under AppData / Program Files / ProgramData only; keep them under a user's own folders. Count them in the footprint.
> 4. **Add a `content_state` field** ("Content State" in the report field labels; rebuild template.html per CLAUDE.md; npm test). Values:
>    - "intact (hashed)"
>    - "resident in the MFT record"
>    - "overwritten — clusters now allocated to another file" if any data-run cluster is now allocated in $Bitmap. Reuse `common/AllocationMap.Ntfs.cs` and read it once per volume. This value wins over intact; decide whether to suppress that hash, and report the decision.
>    - "empty (zero length)"
>    - "not recoverable (sparse)"
>    - "too large to hash (>64 MB)"
>
> Severity stays null. Keep `content_clusters` and every field `analyzers/CarvedNameAnalyzer.cs` reads, and run its tests. Update the tests that asserted summary rows, and add regression tests for 1–4. Follow the one-line-comment rule. Run targeted slices only (Deleted|Mft|CarvedName|ForensicIntegrity, plus npm test). Don't run the full suite, and don't commit. Report files changed, tests with counts, deviations, and what the real-host run must check.

## 5. Access and working recipes (learned this session)

- **Laptop:** `172.20.10.2`, on the phone hotspot. Sleep on AC is already set to Never, but it dropped off once.
  - SSH config: `Host win / HostName 172.20.10.2 / User "manisha malik" / BatchMode yes / LogLevel ERROR / ConnectTimeout 5`.
  - Run PowerShell as `powershell -NoProfile -EncodedCommand <base64 UTF-16LE>`, prefixed with `$ProgressPreference='SilentlyContinue';`. Also strip the `#< CLIXML` / `<Objs` lines.
  - **Gotcha that cost a false result:** building the PowerShell in a bash **double-quoted** string turns `\\` into `\`, so `\\.\HarddiskVolume5` arrived as `\.\HarddiskVolume5`. Write the PowerShell to a file with a **quoted heredoc** (`<<'EOF'`) and `cat` it in.
  - Long runs: launch the SSH command with `run_in_background`. A run launched this way survived a network drop.
- **On the T7 (`E:`):**
  - `E:\ForenSight-precision\bin\forensight.exe`: the Debug win-x64 single-file build of `7b1764c`. It needs **re-publishing** for `b280eda` and the deleted-files work.
  - `E:\ForenSight-precision\license-dev.forensight`: dev LAB, bound to the T7 (`9ffae37b…`), expires 2026-10-14. The binary runs FROM the T7, so nothing but OS execution traces touches C:.
  - Publish: `dotnet publish src/ForenSight.Cli -c Debug -r win-x64 --self-contained -p:PublishSingleFile=true -o <scratch>/win-x64`, then `scp -F <cfg> <scratch>/win-x64/forensight.exe "win:E:/ForenSight-precision/bin/"`.
  - Dev licences are minted with `license issue --request <json> --provisioning tests/ForenSight.Tests/Resources/dev-provisioning.json --licensee … --tier LAB --days 14 --ledger <scratch>/dev-ledger.csv --yes`. Keep them out of the real ledger.
  - Guard runner pattern: `Start-Process` with an arg array, `WaitForExit(60s)`, then `Stop-Process` if it is still running. A refusal case that is wrongly accepted is then killed before it writes much.
- **Volume map on the laptop:**
  - `C:` = `\Device\HarddiskVolume5` = `Volume{e0856b59-9b27-4eab-9dfc-06a1a232f928}` on disk 1 (NVMe).
  - `D:` = disk 0 (NTFS, a separate SSD).
  - `E:` = the T7 exFAT, disk 2, `Volume{329f6b2c-…}`. The T7's partition 2 is APFS and is invisible on Windows.
- **Cleanup when the gate is done:** `E:\ForenSight-precision\` (bin, logs, win-c*, g*, seed100.zip, request.json), `C:\ForenSight-verify\guard-*` if any exists, and the seed folders.
