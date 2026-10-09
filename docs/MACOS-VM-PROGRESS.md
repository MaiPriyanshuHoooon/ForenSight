# macOS — progress tracker

One line per task. Mirrors `LINUX-VM-PROGRESS.md` and `WINDOWS-VM-PROGRESS.md`. Bugs found go to
`WHATS-LEFT.md`. Started 2026-09-06.

**Status marks:** `[ ]` not started · `[~]` in progress · `[x]` done and proven · `[!]` failed, logged in `WHATS-LEFT.md`

**A task is only `[x]` when it produced real facts on the real host.** Empty-with-no-explanation is
`[!]`, not `[x]` — on macOS that rule has now caught the same collector twice (see FSEvents below).

## The host

| | |
|---|---|
| Machine | MacBook Air, **Apple Silicon (arm64)** — the developer's own daily-driver Mac, not a VM |
| OS | **macOS 26.2 (25C56)** |
| Volumes | APFS, **FileVault ON** (`fdesetup status` → "FileVault is On.") |
| Licence | `priyanshu-dev`, tier FULL, LE-verified — verified working elevated on this host |
| Elevation | Interactive `sudo` — **an agent cannot supply the password.** Every sweep is run by the operator by hand; no unattended runner exists for macOS, unlike Linux's `verify-linux-module.sh`. |
| Results | `vm-results/macos/` — gitignored, root-owned, local only |

### Environment facts that shape every result — checked, not assumed

- **The System/Data volume split is the single biggest source of silent-empty collectors.** Since
  Catalina `/` is the read-only System volume and user data lives on a separate Data volume. Some
  paths are firmlinked back onto `/` and some are not. Verified on this host:
  `.fseventsd`, `.Spotlight-V100` and `.DocumentRevisions-V100` are **absent at `/`** and present
  only at `/System/Volumes/Data/`; `/Users`, `/var/log/install.log`, `/Library/LaunchAgents`, the
  TCC db and the cron tabs are firmlinked and resolve at both.
- **The high-value macOS artifacts are elevation-only.** `/System/Volumes/Data/.fseventsd` is
  `0700 root:wheel` and its log files are `0600 root:wheel`; `.Spotlight-V100`, `/usr/lib/cron/tabs`,
  `/private/var/db/SystemKey` and `com.apple.wifi.known-networks.plist` are likewise root-only. An
  unelevated run returns nothing from any of them, and **that is correct behaviour, not the bug.**
- **`emond` is gone.** `/etc/emond.d/rules` does not exist — Apple removed emond in macOS 14. The
  collector's probe correctly degrades to empty.
- **QuickLook's thumbnail cache is a kernel-enforced DataVault**, unreadable live even as root with
  Full Disk Access. `QuickLookThumbnailCollector` is therefore a *consumer* of `MacDeletedCollector`'s
  opt-in snapshot mount-and-diff tier, gated behind `--recover-filevault-snapshots`. It emitted zero
  facts and zero disclosures on both sweeps because that flag was never set — expected, not a defect,
  but it means **QuickLook remains entirely unverified on real hardware.** Its gateway already marks
  the schema `[TK]`.

## Baseline — the first real-Mac sweep ever taken

- [x] `vm-results/macos/baseline-20260906T160425Z/MACBASE-20260906/` — elevated
      `full-forensic-sweep --lab --target /`, 2026-09-06. **162,067 facts, 388 MB `facts.json`,
      63 MB `report.html`.** All 11 macOS-registered modules ran.

**Real-Host Verification Gate — path assertion, DONE 2026-09-06.** Every macOS collector candidate
path was tested on this host. **No collector is path-broken.** Three absences, all legitimate and
correctly handled: `/etc/emond.d/rules` (removed in macOS 14), `~/Library/Cookies/Cookies.binarycookies`
(legacy non-sandboxed path; the container path exists and is used), `~/.bash_history` (this user runs
zsh; `.zsh_history` and `.python_history` both resolve). Every registered collector was cross-checked
for a caller and confirmed reachable; `SafariBrowserCollector` specifically produced 7,131 of the
15,261 browser rows, so it is confirmed against real data.

## Round one — 2026-09-07, plan `PLAN-SYSTEM-NOISE-FILTERING.md` §10

Nine steps, defects ordered before filtering. Planned by Fable 5 against the baseline, built by
Sonnet (`collector-dev`), verified by the main session. Suite **2,551 → 2,614 passing, 0 failed.**

### Before → after, measured on the real host

Baseline `baseline-20260906T160425Z` → verification `verify-20260906T203641Z`
(elevated `full-forensic-sweep --lab --target /`, same host, 10 hours apart).

| | Before | After |
|---|---:|---:|
| **Total facts** | **162,067** | **305,765** |
| `facts.json` | 388 MB | 334 MB |
| **macOS FSEvents** | **0** | **199,290** |
| Spotlight Store | 100,874 | 50,006 |
| Spotlight bytes | 275.7 MB | 91.7 MB |
| `other_properties` column | 192.3 MB | 40.4 MB |
| OS Install Log | 5,000 (a cap) | 257 |
| Document Content (visible) | 12,705 | 8,294 |

**The total went UP, and that is the round's headline.** FSEvents had returned zero facts on every
real Mac since it was written; fixing it added 199,290. Every other number went down. Report size
fell 14% despite adding 199,290 facts, because Spotlight's duplication and its raw-dump column were
both removed.

### The steps

- [x] **1. FSEvents DLS3** (`2cb26e4`) — **0 → 199,290 facts, all `dls_version: DLS3`.**
- [x] **2. APFS raw character device** (`47cfd7d`) — disclosure-honesty fix; no recovery-rate claim.
- [x] **3. Quarantine `sender_name` prune** (`299747c`) — one dead column, no row-count change.
- [x] **4. Spotlight generation merge** (`3c8842c`) — 100,874 → 50,006; every row `record_count: 2`.
- [x] **5. Spotlight `item_id` decimal** (`78af23c`) — cosmetic; D3 stays declined.
- [x] **6. Install Log content ruleset before the cap** (`4a67cf9`) — 5,000 → 257.
- [x] **7. Spotlight `other_properties`** (`204f820`) — 192.3 MB → 40.4 MB (−79%).
- [x] **8. 13 vendor-path noise rules** (`d28f30c`) — Document Content visible 12,705 → 8,294.
- [x] **9. App Usage schema prune** (`9d05aaf`) — `stream`/`value`/`duration` dropped.

### FSEvents — the defect this round exists for

**This is the SECOND time this one file has silently returned zero facts on a real Mac.** First the
path was wrong (`/.fseventsd`, absent on every Catalina+ Mac, committed `806e86d` 2026-07-30) — that
bug founded the Real-Host Verification Gate. This round the paths were right, gzip succeeded, 21 log
files were opened, and the parser rejected every page: it accepted only `1SLD`/`2SLD` and macOS 13+
writes **DLS3**. Both times: green tests, honest disclosure, no exception, no facts.

Resolved by root-probing three live files rather than by inference. Magic is `3SLD`; the **page
header is unchanged** (12 bytes: magic 4 / unknown 4 / pageSize uint32 LE at offset 8); the **record
trailer is 24 bytes**, DLS2's 20 plus 4 reserved. Confirmed three ways across three records — every
next path begins exactly 24 bytes past the previous NUL, the event ids come out monotonic and inside
the file's own range (73,940,190 → 73,940,193 → 73,948,741 against a file named `…0468e04b` =
73,948,747), and the node ids cluster in a tight plausible inode band.

Two things deliberately NOT done, both of which would have re-created the failure:
- **Flag bit `0x00800000` is left unnamed.** It is present on real rows and has no entry in
  `FsEventFlag`; it renders as `unknown_0x00800000` alongside the decoded names, with the raw hex
  always preserved. Naming it from a three-record sample would be a guess dressed as a fact.
- **The 4 reserved bytes are skipped, not validated as zero.** They read zero on every record
  sampled, but rejecting a record when they are non-zero would reintroduce exactly the
  silent-zero-facts failure being fixed.

A **fact-count tripwire test** now covers this: on macOS, if `/System/Volumes/Data/.fseventsd`
resolves and holds readable files, the parse must yield at least one record — skipping cleanly when
unelevated or on another OS. The existing synthetic-fixture tests passed throughout the entire period
this collector returned nothing, and so did all three review gates, twice. A fixture cannot catch
this class; a fact-count assertion can.

### Survival gate — PASSED

Replayed over the new `facts.json`, by name and count:

| | Before | After | Lost |
|---|---:|---:|---|
| User documents (all, under a real user content root) | 3,215 | 3,215 | **[]** |
| User documents **still visible** | 2,403 | 2,403 | **[]** |
| Privacy Grants (TCC) | 304 | 304 | **[]** |
| Browsing History (urls) | 6,372 | 6,250 | host drift — see below |
| Shell Command History | 1,128 | 1,120 | host drift — see below |

**The 13 new noise rules were independently replayed by the main session against the real baseline.**
Aggregate reconciled exactly with the plan's projection — 4,413 newly hidden, 8,292 visible (the
sweep produced 8,294; two rows of host drift). Anchored against the user's real content roots
(`~/Desktop`, `~/Documents`, `~/Downloads`, `~/Dropbox`, `~/Movies`, `~/Music`, `~/Pictures`,
`~/Library/Mobile Documents`), the rules hide **zero** rows. An initial check appeared to show 2,506
false positives; that was the *check* being wrong, not the rules — the marker `/documents/` matched
`Data/Documents/` inside sandboxed app containers, which is a container's own folder and not
`~/Documents`.

**The two artifacts that moved are host drift, proven, not filtering.** No browser or shell-history
code was touched this round (`git diff --name-only ddca178..HEAD` confirms it), and the two sweeps ran
10 hours apart on a live daily-driver machine. Browsing History carries `noise_class: None` on all
7,324 rows, so no rule reached it, and 9 URLs are *new*. Shell history is conclusive: the **new** rows
are literally this session's own probe and sweep commands, the **lost** rows are the oldest entries,
and the first command in the file slid from a `create_final_package.sh` heredoc to `python --version`
— zsh `HISTSIZE` rolling forward. Spotlight's 50,437 → 50,006 is the same drift (`mds` reindexes
continuously; `.store.db`'s mtime moved between the two runs).

### What round one did NOT fix — carried forward

- **FSEvents is now the largest artifact and needs its own filtering pass.** 199,290 facts, of which
  84,154 are already classified `system-churn` and **115,136 remain visible**. Composition of the
  visible set: **90,040 under `~/Library`** (application-support churn — `.plist-lock` files,
  preference writes), 8,982 `System/Library/AssetsV2`, 5,964 `private/var/db`, 2,786
  `opt/homebrew/var`. Only 344 are under `~/Pictures`. Per §2a this is **classify-and-hide, not
  hard-exclude** — `~/Library` is suspect-writable.
- **Spotlight parent-chain reconstruction stays DECLINED** (§10.3). `path_complete` is False on every
  row and the gateway §4 premise is falsified, not merely unproven: `item_id` spans 1..178,956,371
  while `parent_id` spans 0..1,750,730, with 4 of 50,435 overlapping. The honest "NOT RECONSTRUCTED"
  disclosure is correct behaviour and must stay. **This blocks the Xcode-toolchain `content_type`
  filter** (73% of Spotlight), which needs a location signal that does not exist.
- ~~**`other_properties`' remaining 144-key tail** (~40 MB) is not a complete column-intelligence
  treatment. Named candidates are recorded in §10.7.~~ **CLOSED by M2-5, 2026-09-22** — see
  `docs/ANALYSIS-MACOS-NOISE-M2.md` §M2-5. Eleven human columns promoted out of the dump
  (`title` on 653 of 671 rows, plus contact phone/nickname and event start/end/calendar), 28 further
  keys dropped on measured bases, hex blobs replaced by printable-run extraction, and the `" | "`
  separator collision that made 338 real keys look like 45,914 fixed. Note the ~40 MB figure is long
  superseded: after the uid rule and M2-4 the column is **507,961 characters**.
- **D5's actual recoverability** once `/dev/rdiskN` is used is unverified — FileVault may still block
  a useful read. The round claims a disclosure fix only.
- **QuickLook** remains unexercised (see "Environment facts" above).

### Two corrections the round made to its own briefing

Recorded because this file is only as trustworthy as its willingness to say so:

- **OS Install Log DOES disclose both truncations** by name and exact count, in `footprint.json`, via
  the `ContainerLogRules` idiom. The main session's briefing claimed there was no disclosure; that
  was wrong — it had grepped the footprint for FSEvents and QuickLook but never for "OS Install Log".
  The real defect was narrower: no content rule ran before either cap, so **10 of the 5,000 kept rows
  contained an install verb at all**, and 840 of them were one repeated `"Package Authoring: error
  running install"`. Now 257 rows, genuinely install events, spanning back to 2025-09-17 instead of
  11 days.
- **`Downloads Without Source URL` was never a defect.** The collector's own author had already
  traced it on a different Mac and written the result in a comment: the quarantine URL columns are
  genuinely NULL in the database (AirDrop is the largest contributor). This round's independent
  recount on this host agreed almost exactly. Only `sender_name` — 100% null on both hosts — was
  prunable.

## Round four (Spotlight) — 2026-10-09, plan `PLAN-SYSTEM-NOISE-FILTERING.md` §12

Sweep: `reports/spotlight-r4/2026-CF-0910`, elevated, `macos.artifacts.lab --lab --target /`,
10m12s. Baseline: `reports/lab-timing-2/2026-CF-0907` (pre-fix, post-perf), 7m00s.

### Before → after, measured on the real host

| | 0907 | 0910 |
|---|---|---|
| Spotlight facts collected | 223,322 | 383,734 |
| Spotlight facts after the noise drop | 223,322 | 105,448 (278,286 dropped) |
| Spotlight rows with a complete path | 12 | 78,912 of 93,752 file rows (84.2%) |
| Rows under `~/`, `~/Desktop`, `~/Downloads` | — | 74,207 / 12,717 / 1,736 |
| `where_froms` rows | 33 | 303 |
| Total facts before / after drop | 826,156 / 367,994 | 989,082 / 252,855 |
| facts.json | 499.8 MB | 268.0 MB |
| Spotlight tier / read-back / Keyword Hits | 60.2 s / 87.7 s / 49.7 s | 146.2 s / 121.0 s / 211.4 s |

Footprint, Data-volume store: 558,200 headers walked in `store.db`; 372,045 kept, 186,068 set aside as
system-owned, 87 truncated (86 on an implausible file name, 1 on a zero property-id step); 3 of 4,754
blocks failed to decompress; 92 block walks ended on a zero or oversized record length. Per-user
CoreSpotlight stores: 1 truncated record per store (previously 86% / 33% dropped).

### Survival gate — PASSED

Replay: `tools/spotlight-survival-replay.py` (python3, statistics only). The drop happens before
`facts.json` is written, so baseline rows were matched by `item_id` and their paths re-derived from
the baseline's own parent chains, anchored on 0910's reconstructed paths.

- 156,943 baseline rows absent. 106,923 resolve to a path, **all explained by a named S rule**
  (top: S2 Cache_Data 69,906; S2 Service Worker 15,017; S3 extension code 4,880; S1 node_modules
  4,001). 50,020 do not resolve; all are package trees under one ancestor (`tensorflow/include`,
  `PyQt6/Qt6/qml`, `pandas/tests`, `.pyc`).
- Documents, Downloads, Music, Movies, Pictures: `lost: []`. Desktop: 1,463 lost, all S1/S7.
  User scripts outside package trees: 508 lost, all S3/S5-Ableton.
- `where_froms`: 1 of 33 lost — `NI Resources/image/lores/lores.meta`, whose baseline value was
  misdecoded binary, not a URL.

### P5 — values checked against the host

300 user-owned reconstructed paths against `mdls`: content type 300/300, last-used 104/104 where mdls
has one, Kind 272/300 (see defect). Size against `lstat` on 2,000: 1,993/1,995 (2 changed since
indexing). `mdls -plist` returns `kMDItemFSSize = 0` for every file — not usable as a size oracle.

### Defects found by the sweep, not by review

- **Kind = `NSStringPboardType` / `NSRTFPboardType` on 6,446 rows** (public.json 5,752,
  public.plain-text 543, C++ 80, shell 40). `mdls` says "Plain Text Document". OPEN.
- **+3 min wall time.** OPEN — the 278k classified rows are scanned by every analyzer before the drop.

### Decisions

- S1 applies inside user-content roots too (user, 2026-10-09).
- Unscoped build-output/runtime rules widened to Spotlight as S9 (user, 2026-10-09). Android `res/*`
  NOT widened — hits are user project source (`strings.xml`, `google_maps_api.xml`).
- **Store layout probe P1 — answered (user, 2026-10-09).** `store.db` (77,975,552 bytes) and `.store.db`
  are distinct files: `cmp` reports `differ: char 5`, i.e. inside the header, so they are two real
  generations, matching the parser's model (558,200 vs 557,960 records walked). Note `store.db`'s mtime
  was 19:49, inside the scan window (19:46–19:57): `mds` rewrote its own store mid-read. ForenSight opens
  it read-only; the consequence is that a live store can change under the parse, so the two generations
  are not a point-in-time snapshot.
