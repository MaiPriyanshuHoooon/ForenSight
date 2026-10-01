# Handoff — 2026-10-01e: deleted-files $UsnJrnl join built, real-host rerun pending

Written for the next session, starting cold. Read these first:

- `CLAUDE.md`
- `docs/HANDOFF-SESSION-2026-10-01d.md`: §1 (gate results), §2 (operator decisions), §3 (remaining steps 3–6), §5 (access recipes)

## 0. State: branch `carving-precision`

- **Commit `WIP deletedfiles`** (the commit that carries this file) holds everything below. It passes targeted tests only:
  - the Deleted, Mft, Usn, CarvedName, ForensicIntegrity and UserDeletion slices, 627/627;
  - `npm test`, 63/63.
- **Still to run on it:** code-reviewer, then security-auditor, then the full test suite.
- **Not yet real-host verified.** The laptop dropped off the hotspot before the build could be copied.

### What changed this session (all in `crossplatform.deletedfiles`)

| # | Change | Why (measured on the laptop) |
|---|---|---|
| 1 | **DONE** (C7 passed, see §1)  `ResolveDirectory` accepts a parent record that is **not in use** with sequence = recorded + 1. It handles wrap: 0xFFFF becomes 1. An in-use parent with a different sequence is still rejected. | NTFS bumps the sequence when a record is **freed**, not only when it is reused. So every file inside a deleted folder came out unlocated. The false code comment has been corrected. |
| 2 | **DONE** (review, security audit, full suite 3,937/3,940 (the 3 failures are environmental: the VM disk on the T7 growing mid-test, a disk that disappeared, and a fuzz timeout under load that passes alone); committed 5291d89)  Content State. A body whose read-back is **all zero bytes** becomes `zeroed (TRIM or wiped)` and its hash is suppressed. `intact (hashed)` is renamed to `hashed from free clusters (unverified)` (operator decision). | Run C4: 42/42 non-resident seed rows said "intact" and none matched its seed hash. 27 were zeros; 15 were other bytes. |
| 3 | **DONE** (DEFERRED by the operator 2026-10-01; the PowerShell child stays)  The stale footprint sentence "a deleted record carries NO hash field" was rewritten. | The walk has hashed content for a while now. |
| 4 | **DONE** (closed: all 3 are cached JPEGs and correctly kept, see §1)  **New `crossplatform/UsnJournalLookup.cs`.** It streams `$Extend\$UsnJrnl:$J` once, the last 512 MB at most, through the existing raw reader and the existing `UsnJrnlCollector.ParseRecord`. It builds two maps: (record, seq) → directory name and parent, and (record, seq) → FILE_DELETE time. `ResolveDirectory` falls back to the journal at any level of the chain. **New field `path_source`** holds "MFT" or "MFT + $UsnJrnl" and is labelled "Path Source" in the report. **`deleted_utc` is filled from the journal's FILE_DELETE record.** It matches the MFT's current sequence − 1 first, then the current sequence. The field is absent when there is no match. The Recycle Bin `$I` time still wins. If the journal can't be read, the collector falls back to MFT-only and says so in the footprint. | Raw read of MFT record 19109 (the deleted `files` folder): the seeds recorded parent sequence 20. About a minute later the record was at sequence 26 and held a deleted `__PSScriptPolicyTest_*.ps1`. **The licence gate's own PowerShell child** (and Prefetch) recycles a just-freed folder record within seconds, so the MFT alone can never name the parent. This is the tier-one approach: MFTECmd J-mode, ANJP and TriForce do the same. |

Caveats from the dev agent:
- `path_source` may turn out to be about 99% "MFT" on a real sweep. If so, revisit it under the §4C rule on constant columns.
- When the record/fact cap is hit, `ReadMft` returns before `ResolvePaths` runs, which leaves the transient `_record_sequence` field on those rows. That is pre-existing behaviour and was not fixed.
- `TryLoad` calls `WindowsRawVolumeReader.TryOpen`, which does its own `$MFT` index parse. Check how much time that adds on a big volume.

## 1. Real-host results this session (laptop C:, runs on the T7 under `E:\ForenSight-precision\`)

| Run | Build | Result |
|---|---|---|
| **C4**: carving + deletedfiles, seed folder `Documents\ForenSight-seed-100` deleted 33 s before the scan | `0635847` | **Deleted:** 51/100 seeds returned, all as `Path unknown (parent record 13294)`. All 30 JPG and 15 PNG were missing, because an unlocated image gets the verdict Hide and is dropped. `deleted_utc` was empty on 641/641 rows. **Carving:** 0 seed hashes among the carves, as expected under TRIM (89.7% of free space is zeros). ZIP 1 kept (Ares, `executables_inside` = `source/AresInst.cmd, source/wlanBroker.exe`) ✅. WAV 0 kept (2 UI sounds dropped) ✅. Monograms: 37 removed and listed ✅. **gzip kept 3, expected 1**: 2 of them are named as Firefox `cache2\entries\…` bodies (still open, see §2). PNG 1,754 headers → 47 kept. JPEG 407 → 216. |
| C5: deletedfiles only | fixes 1–3 | Record 13294 had been reused by `C:\Windows\Prefetch\FIND.EXE-460402AC.pf`, created by a `find` I ran. Honestly unlocated. |
| **C6**: deletedfiles only, fresh `Documents\ForenSight-seed-100b`, delete and scan in a single command | fixes 1–3 | **55/55 non-image seeds** returned. Content State: 19 zeroed, 27 hashed from free clusters (26 match the seed), 9 resident. Still unlocated under parent 19109 (the reuse described above). Images 0/45. |
| **C7**: deletedfiles only, `seed-100c`, $UsnJrnl build (`400af45`) | `400af45` | **PASS.** **100/100 seeds** returned, **all 45 JPG/PNG included**. All 100 have the path `Users\Manisha Malik\Documents\ForenSight-seed-100c\files\<name>`, `path_source` = "MFT + $UsnJrnl", and a `deleted_utc` within 0.1 s of the delete (journal FILE_DELETE). The five seed names that appear twice are the C6 `seed-100b` leftovers, **now resolved to their `seed-100b` paths** (C6 could not locate them). Content State: 70 zeroed, 9 resident (all match the seed), 2 overwritten, and 24 hashed from free clusters. **None of the 24 match their seed**, and every one has a distinct hash. A raw re-read afterwards found 3 of them now all zeros and 1 reused by a PNG. The likely cause is TRIM still in progress when the scan read the clusters, but this was not proven. The zero-check has no side effects on the hash buffer (`HashNonResident`), so this is not a code regression. The "(unverified)" label covers it. Footprint journal line: 287,701 records, span 2026-09-30 04:24 → 2026-10-01 05:06 UTC, 5,307 directories, 46,775 deletes. Collector wall time 7.4 s in total (walk 6.8 s), so the journal load is under 1 s. Volume-wide `path_source`: 565 MFT, 149 journal, 7 none. That is **not constant**, so the column stays (§4C). Path split: 665 MFT / 327 journal / 2,995 unlocated. |
| **T7**: carving of `E:` (exFAT), avatar seeds, output on C: | `400af45` | **PASS.** Kept with exact hashes: the avatar (256²), the camera JPEG (`camera` = Canon EOS 80D), the 192 PNG, the docx and the PDF. The 256² RGBA PNG was dropped as an icon. **The T7 exFAT is not TRIMmed for these files**: all 5 kept seeds came back intact. 81.6% of its free space reads as zeros, which is consistent with space never written. The 25 gzips kept are **macOS FSEvents pages** (`1SLD`/`3SLD`) that the Mac wrote to the T7's `.fseventsd`. They are real activity records; at most a `contents` label "macOS FSEvents log" would help. The run took 224 s for 75 GB of free space. |
| **Demo** (seed, delete, scan; `seed-demo`) | `71e3ab9` | 100/100 located, all via "MFT + $UsnJrnl", `deleted_utc` set on all 100. 47 of the 53 "hashed from free clusters" bodies did not match their seed. **A raw re-hash gave the same digest the collector reported**, so the read is correct. The bodies are **partially TRIMmed** (they start with zeros; 27–33% of bytes are non-zero). → New state `partially zeroed (TRIM likely)`: set when any whole cluster is all zero, and **the hash is kept** (deleted executables legitimately contain zero clusters). Built in the commit after this one; targeted slice 630/630. **Not real-host verified (the operator chose to skip it).** |
| **C4 gzip re-check** | — | **The 3 kept are correct, so §2 #4 is closed with no change.** All three payloads are gzip-wrapped 256×256 JFIF JPEGs. The two Firefox `cache2` bodies are cached images (map/heat tiles), so the operator's rule "keep browser cache that is an image" keeps them. The earlier expectation of 1 was a miscount. |

The C4 hash CSV is `E:\ForenSight-precision\seed100-hashes.csv`; the C6 one is `seed100b-hashes.csv`.

## 2. Remaining work, in order

| # | Task | Area | Detail |
|---|---|---|---|
| 1 | **DONE** (C7 passed, see §1)  **Real-host rerun of the $UsnJrnl build** | Deleted files | Recipe in §3. Pass bar: seeds resolve to `Users\Manisha Malik\Documents\ForenSight-seed-100c\files\<name>` with `path_source` = "MFT + $UsnJrnl". **The 45 JPG/PNG appear.** `deleted_utc` is within seconds of the delete. The footprint has the journal line (record count, time span, map sizes) and the resolved-via-MFT / resolved-via-journal / unlocated split. Also note the journal load time. |
| 2 | **DONE** (review, security audit, full suite 3,937/3,940 (the 3 failures are environmental: the VM disk on the T7 growing mid-test, a disk that disappeared, and a fuzz timeout under load that passes alone); committed 5291d89)  Code review → security audit → full suite → commit and push | Deleted files | Send review fixes back to the same collector-dev agent (it will be gone: relaunch with the brief in §4). |
| 3 | **DONE** (DEFERRED by the operator 2026-10-01; the PowerShell child stays)  Decide: licence gate without PowerShell | Licensing (§15) | Read the controller serial via `IOCTL_STORAGE_QUERY_PROPERTY` instead of a PowerShell child. That removes our own MFT churn and the AMSI probe writes. It is a security change, so it needs its own review. **The operator has not decided yet.** |
| 4 | **DONE** (closed: all 3 are cached JPEGs and correctly kept, see §1)  gzip: 3 kept vs 1 expected | Carving | Two are Firefox cache2 bodies. Decide whether they are web cache (drop) or cached images (keep: the operator said "keep browser content cache that is an image"). Check their payload type. |
| 5 | **DONE** (T7 passed, see §1)  T7 exFAT seed check | Carving | Handoff d §3 step 3: avatar, 192 PNG, camera JPEG, PDF and docx **kept**; the 256 RGBA PNG **dropped**. Is exFAT on USB TRIMmed? |
| 6 | **DONE** (6/6 guard refusals; seeds 7/7 after the JPEG pad fix; rotated-log drop verified 17/17 on the real gzips)  Linux VM | Carving | Handoff d §3 step 4: gzip-name measurement, plus the 4 output-guard refusals and the `//dev/...` guard. The operator starts the VM. |
| 7 | **DONE** (B/C refused, D 7/7 after the JPEG fix; A: the internal disk is NOT ciphertext, Siri catalogs dropped (144/144))  Mac with the T7 moved over | Carving | Handoff d §3 step 5: internal disk reads "encrypted" with 0 carves; DMG output refused; output on the target refused; APFS seed round-trip. |
| 8 | **DONE** (docs updated; merged to main)  Docs, then merge to `main` | Both | Put §1's numbers here and in handoff d into `MODULE-INTELLIGENCE-PASS.md`, `CROSS-OS-PARITY-CHECKLIST.md` and `WINDOWS-VM-PROGRESS.md`. Merge `carving-precision` → `main` and push. **No tag.** |
| 9 | **DONE** (laptop part: removed E:\ForenSight-precision, E:\seed-avatar and C:\ForenSight-verify\carve-t7; no guard-* existed. The older C:\ForenSight-verify\{bin,bin-devlen,carve-out,…} from earlier sessions were left in place)  Cleanup | — | Remove `E:\ForenSight-precision\` and any `C:\ForenSight-verify\guard-*` on the laptop. The seed folders are already deleted. |

## 3. Recipes

**SSH.** The config lived in session scratch, so recreate it:

```
Host win
  HostName 172.20.10.2
  User "manisha malik"
  BatchMode yes
  LogLevel ERROR
  ConnectTimeout 5
```

Save it as `<scratch>/ssh_config` and pass `-F <scratch>/ssh_config` on every `ssh`/`scp`. If the laptop's IP has changed, ask the operator for `ipconfig`.

**Deploy:**

```
dotnet publish src/ForenSight.Cli -c Debug -r win-x64 --self-contained -p:PublishSingleFile=true -o <scratch>/win-x64
scp -F <cfg> <scratch>/win-x64/forensight.exe "win:E:/ForenSight-precision/bin/"
```

Run the publish with `run_in_background`, because it can exceed 10 minutes.

**PowerShell over SSH:**
1. Write the script with a quoted heredoc (`<<'EOF'`).
2. Encode it: `ENC=$(iconv -f UTF-8 -t UTF-16LE f.ps1 | base64)`.
3. Run `ssh -F <cfg> win "powershell -NoProfile -EncodedCommand $ENC"`, piped through `grep -v -E '^#< CLIXML|<Objs'`.

**Two gotchas:**
- **Never set `$ErrorActionPreference='Stop'`.** The binary prints `Licence OK` to stderr, and PowerShell 5 then aborts the script (that cost one run).
- Run **nothing** on the laptop between the delete and the scan. Any process launch creates a Prefetch file that can take the freed folder record.

**Seed, delete and scan, all in one command (run it with `run_in_background`):**

```powershell
$ProgressPreference='SilentlyContinue'
$root='E:\ForenSight-precision'; $seed='C:\Users\Manisha Malik\Documents\ForenSight-seed-100c'
if ((Test-Path $seed) -or (Test-Path "$root\win-c7")) { "exists, abort"; exit 1 }
Expand-Archive -Path "$root\seed100.zip" -DestinationPath $seed
Get-ChildItem $seed -Recurse -File | ForEach-Object { $h=Get-FileHash $_.FullName -Algorithm SHA256; [pscustomobject]@{Name=$_.Name;Path=$_.FullName;Length=$_.Length;SHA256=$h.Hash.ToLower()} } | Export-Csv "$root\seed100c-hashes.csv" -NoTypeInformation
Remove-Item -Recurse -Force $seed
$t=Get-Date -Format o
& "$root\bin\forensight.exe" scan -m crossplatform.deletedfiles --lab -t C: -o "$root\win-c7" --case-number PRECISION-C7 --license "$root\license-dev.forensight" 2>&1 | Out-File -Encoding utf8 "$root\logs\win-c7-console.txt"
"deleted $t exit $LASTEXITCODE"
```

**Read back:**
1. `scp` `win-c7/PRECISION-C7/{facts.json,footprint.json}` and `seed100c-hashes.csv`.
2. `facts.json` is **JSON Lines** (one fact per line). `footprint.json` is a JSON array of `{ModuleId, Detail}`.
3. Seed rows are the `NTFS $MFT (Deleted)` facts whose `Fields.file_name` is a seed name.
4. Compare `Fields.sha256` with the CSV, and check `path`, `path_source`, `deleted_utc` and `content_state`.

**Raw MFT record reader** (a diagnostic; this is how the reuse was proved). On `C:`, `fsutil fsinfo ntfsinfo C:` gives Mft Start Lcn 0xC0000, 4096 bytes per cluster and 1024-byte records. Open `\\.\C:` read-only, seek to `lcn*4096 + n*1024`, and read the header:
- sequence is at 0x10;
- flags are at 0x16;
- the `$FILE_NAME` attribute (0x30) holds the parent ref (low 48 bits = record, top 16 bits = sequence) and the name at +66.

Don't parse "Bytes Per Cluster" out of fsutil's output: it prints `4096  (4 KB)`.

**Live file on a record:** `fsutil file queryFileNameById C:\ 0x<seq:4 hex><record:12 hex>`. Loop the sequence from 1 to 64.

## 4. Brief to relaunch the dev agent for review fixes

> Repo /Users/priyanshu/Desktop/Forensic Tool/ForenSight, branch `carving-precision`. Read CLAUDE.md (§1a, §2a, §4) and `docs/HANDOFF-SESSION-2026-10-01e.md` §0–§1. You own `crossplatform/MftDeletedCollector.cs` and `crossplatform/UsnJournalLookup.cs` (the $UsnJrnl path and deletion-time join), plus their tests `MftParentChainTests`, `DeletedDisclosureSplitTests` and `UsnJournalPathRecoveryTests`. Apply the review findings below. Keep the sequence rule (not in use + seq+1), the zeroed Content State, the (record, seq) journal match and the degrade-and-disclose fallback. One-line code comments only; footprint strings stay complete. Severity stays null. Targeted slices only: Deleted|Mft|Usn|CarvedName|ForensicIntegrity|UserDeletion, plus `npm test` if the template changes. Don't commit. Report files changed, test counts and deviations.
>
> FINDINGS: <paste>
