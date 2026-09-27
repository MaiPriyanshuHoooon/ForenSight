# Handoff — 2026-09-26 (ceremony executed, GUI-first packaging, first release candidate)

Supersedes `docs/HANDOFF-SESSION-2026-09-24.md`. 27 commits, `30766e4..182376d`, all on `main`.

Read this first, then `docs/PLAN-SHIP-UPDATES-LICENSING-PUBLISHING.md` Part 5.

---

## 1. The big one: L4 IS DONE. The trust anchors are real.

The §17 ceremony ran on 2026-09-24. `docs/manual/17-trust-anchor-ceremony.md` §17.0 records it.

| | |
|---|---|
| Production keypairs | Generated. Licence key and release key, split per §17.0(a) |
| Private seeds | `production-anchors/production-provisioning.json` + `…-release-…json`, **gitignored** |
| Encrypted backup | `/Volumes/exFAT/ForenSight-CEREMONY-KEYS/*.age` (age, scrypt + ChaCha20-Poly1305) |
| Paper backup | `production-anchors/paper-backup.html` — **operator has not confirmed printing it** |
| Fingerprint salt | Swapped, forever. `/3Eg84CSLOPUPWOulXClYdHPNznSbwdFhAiFRIXCl/4=` |
| Issuance ledger | `production-anchors/issuance-ledger.csv` — one row so far, the test stick |

**Recover the seeds with `./run-ceremony.sh --restore`.** It prompts for the passphrase, which only
the operator has.

### The anchor arrangement — understand this before touching Resources/

**The repository embeds the DEV anchors. `Directory.Build.targets` pins the PRODUCTION hashes.**

That is deliberate and it is load-bearing. The test suite signs licences with the committed dev
bundle and verifies them against whatever anchor is embedded, so embedding the production anchors
would require committing the production private seed to keep 61 tests passing. It must never happen.

```
src/ForenSight.Modules/Resources/   DEV anchors, committed        <- tests need these
assets/release-anchors/             PRODUCTION public halves      <- committed, no secret
Directory.Build.targets             PRODUCTION ReleaseSha256 pins
```

A release build swaps them in and puts them back:

```bash
./run-ceremony.sh --install-anchors       # production in
dotnet publish ... -c Release             # guard's allowlist now matches
git checkout src/ForenSight.Modules/Resources/    # dev back, or the suite goes red
```

**I broke this once** (`fd628bf`) with a careless `git add -A` while production anchors were staged,
and `main` sat 61 tests red until `b468ac2`. `ReleaseAnchorGuardPinTests` now asserts the repo holds
the dev anchors and prints the restoring command when it does not. If that test fails, you left a
release staged.

---

## 2. What the product looks like now

**ForenSight is a GUI tool first** (operator decision, 2026-09-25). This changed the packaging.

```
ForenSight/
  README.txt  README-LICENSE-ACTIVATION.txt  README-CLI.txt
  license.forensight     sidecar/     cases/
  osx-arm64/   ForenSight.app          cli/ForenSight-cli
  osx-x64/     ForenSight.app          cli/ForenSight-cli
  win-x64/     ForenSight.exe + dlls   cli/ForenSight-cli.exe
  linux-x64/   ForenSight + .so        cli/ForenSight-cli   desktop/
```

- `ForenSight` / `ForenSight.exe` / `ForenSight.app` is the **GUI**.
- `ForenSight-cli` is the CLI, every command intact, tucked into `cli/`.
- The rename avoided a case-insensitive collision on exFAT and NTFS.

**Native libraries stay beside their binary.** A `lib/` subfolder was tried and **breaks the
product** — .NET resolves natives only from the executable's own directory. Measured:
`DllNotFoundException` on Skia, `TypeInitializationException` on SQLite. That is why `cli/` carries
its own `e_sqlite3` copy. Do not "tidy" this.

### Elevation — the application asks for itself

No separate launcher. `191a941`.

| | mechanism |
|---|---|
| Windows | `app.manifest` `requestedExecutionLevel=requireAdministrator` — UAC before any managed code. What Magnet OUTRIDER does |
| macOS | `SelfElevation.cs` → `osascript … with administrator privileges` |
| Linux | `SelfElevation.cs` → `pkexec` |

Both non-Windows paths carry `HOME` **and** `SUDO_USER`: under root, .NET resolves Desktop through
the effective user and a finished scan lands in `/var/root/Desktop`, which the operator cannot list.
`OperatorPaths.cs` recovers the operator from exactly those two variables.

Cancelling is allowed — the app continues unprivileged with the Modules-screen warning.
`FORENSIGHT_NO_ELEVATE=1` opts out. The elevated child's output goes to
`$TMPDIR/forensight-elevate.log` (on macOS that is `/var/folders/…`, **not** `/tmp`).

> **The bug worth remembering:** the first version used `nohup`, which needs a controlling terminal
> to detach from. `do shell script` has none, so it exited with *"can't detach from console"* and the
> app never started — a Dock flash and nothing else. `</dev/null >log 2>&1 &` is the fix. Keeping
> that log is what made it diagnosable; the version before wrote to `/dev/null`.

---

## 3. Release pipeline — first candidate is building

`v0.9.0` is tagged at `8bc76b8`. Check
<https://github.com/MaiPriyanshuHoooon/ForenSight/actions>.

**CI had never once succeeded before this session.** `tests/ForenSight.Tests/Resources/dev-provisioning.json`
was gitignored but referenced by the test csproj, so every job died at `MSB3030`. The operator
committed the dev fixtures in `8bc76b8` — they are **test data, not the production key**, their
public halves are already the committed dev anchor, and a Release publish carrying them is refused
twice over.

Verified against a clean clone before triggering: test 3500/0 → `--install-anchors` → Release publish
with no `FSG8001`.

The workflow now: tests (dev anchors) → installs production anchors → publishes CLI **and** GUI per
RID → macOS `.app` + `.dmg` → Linux `desktop/` → ships the three READMEs.

---

## 4. Decisions the operator made this session

| | |
|---|---|
| **Full bundle** is the default download, not thin | Offline-first field tool; setup friction beats 2.35 GB of transfer |
| **N-1** version retention | Current plus one previous |
| **Update server**: static HTTPS, two plain files, after P4 | No application server |
| **D1 split**, **D2 closed**, **D7 closed** | See Part 5 |

**The full-bundle choice created two obligations nobody has discharged:**
1. **The NSRL RDS release that produced `nsrl-modern-minimal.hashidx` is recorded nowhere.** It is
   the answer to *"how did you know this file was benign"* in court.
2. Shipping NSRL ourselves **is redistribution** of a US Government dataset. `Planning.md` §17 needs
   answering in `THIRD-PARTY-NOTICES.md` rather than sidestepped.

---

## 5. What is left

### Phase 1 — before a customer

| | | |
|---|---|---|
| **P4** | Code signing | **THE BLOCKER.** Unsigned `.app`/`.dmg` → Gatekeeper refuses; Windows → SmartScreen. Apple enrolment is the slow part. Operator deferring deliberately |
| **L0** | `SerialReaderLinux` on real x86-64 Linux | Needs hardware |
| — | NSRL RDS version + redistribution | See §4 |
| — | `THIRD-PARTY-NOTICES.md` rev 2 | 20 UNVERIFIED items; licence texts do not ship |
| — | **EULA** | **Does not exist anywhere.** Operator aware, deferring. A lawyer's document |

### Phase 2 — after P4

`update check` / `update stage`, the no-socket test (**do not ship `check` without it**), the static
host, the GUI's update button.

### Open

**D3** — `update apply` never prunes; a drive accumulates every version (~120 MB each). Needs
`--keep N`, defaulting to N-1.

---

## 6. Things that will bite you

- **Never `git add -A` while production anchors are installed.** See §1.
- **The suite has a parallelism flake.** `ContainerLogRulesTests` fails occasionally under the full
  suite and passes in isolation. Proven by revert-and-retry twice. A single red run is not
  necessarily a regression — re-run before believing it.
- **Disk space.** Publishing 8 self-contained binaries fills the boot volume. Stage on the SSD.
- **exFAT writes AppleDouble `._*` files.** `COPYFILE_DISABLE=1`, and sweep with `find … -name "._*" -delete`.
- **`Path.GetTempPath()` on macOS is `$TMPDIR`**, not `/tmp`.
- **Icons cannot exist everywhere.** Windows carries them in the PE (both binaries). macOS needs an
  `.app`. A plain Unix executable has nowhere to store one, so the macOS and Linux CLI binaries and
  the Linux GUI *file* show a generic icon. The Linux *window* carries it via `_NET_WM_ICON`, and
  `desktop/install-icons.sh` adds the menu entry.
- **The Linux GUI needs host libraries we deliberately do not ship** — `libX11`, `libfontconfig`,
  `libICE`, `libSM`. Bundling them breaks the systems they would rescue. A headless box now gets a
  message naming the missing library and pointing at the CLI, not a stack trace.

---

## 7. Verification standard this session held to

Every claim below was verified by running the real thing, not by a passing test:

- Production licence round trip on the real stick: old dev licence **refused** (`InvalidSignature`),
  request names the **Samsung PSSD T7** not the laptop, issued licence `Valid (RUNNABLE)`, GUI runs,
  real scan produced facts and a report.
- Release guard **both ways**: fails `FSG8001` with dev anchors, succeeds with correct pins.
- Splash stall measured (`166ms` + `202ms` on the UI thread) and re-measured after (UI thread free
  `677ms → 5246ms`). The registry build was the obvious suspect and was **not** the cause — 7ms.
- macOS `.dmg` mounted and its CLI run from inside it.
- Linux headless behaviour tested in a container, progressively.

**What stayed unverified, stated plainly:** the Windows and Linux GUIs have never run on their own
OS — that is what the CI run is for. `pkexec` has never raised a real prompt on a real Linux desktop.
The macOS auth dialog was confirmed by the operator, not by me.

---

## 8. Addendum, later the same day — CI green, v0.9.1 tagged

`v0.9.0` never produced a build. Run `36211528397` is the **first run in this repository's history to
pass on all four RIDs**; `v0.9.1` was tagged from it (`e2f46d5`). `v0.9.0` is left at `8bc76b8` —
a published tag is never rewritten.

### What the 94 licence failures were hiding

The licence failure was not one bug but a lid on a dozen. Each was invisible from the Mac:

| # | Bug | Kind |
|---|---|---|
| 1 | Licence minting needs a controller serial; a CI VM has none | environment — excluded, disclosed |
| 2 | Bare `dist/` in .gitignore swallowed `docs/dist/` — shipped READMEs in no clone | packaging |
| 3 | Windows `autocrlf` put `\r` on every raw-string fixture line | tests — `.gitattributes` |
| 4 | `forensight-acquirers.manifest` is TEXT; one LF away from breaking Ed25519 on Windows | **latent** — pinned `-text` |
| 5 | `/`-joined constants in `Path.Combine` (containers, QuickLook) | portability |
| 6 | `OsMetricsModule` macOS/Linux arms ignored the runtime OS (§4) | **product** |
| 7 | Three tests asserted host state runners lack (Docker absent, inode 0, mount history) | tests |
| 8 | `DocumentRoots.LabelFor` missed macOS paths on a Windows host | **product** |
| 9 | Seven modules each rebuilt the full `$MFT` index — up to 7× per scan | **product — the hang** |
| 10 | Browser scratch-dir check raced parallel tests | tests |
| 11 | Git Bash rewrote `/p:` into a second project (MSB1008) | CI |
| 12 | Git Bash has no `shasum`; the anchor-hash record printed blank | CI |

### #9 is the one to remember

`WindowsRawVolumeReader` builds its path index from every FILE record on the volume, one unbuffered
device read per record, and every `TryOpen` site built its own. On the 269k-record VM that hid; on a
runner's `C:` it hung the suite. **A seized developer workstation looks like the runner, not the
VM.** Now: 1 MiB read-ahead on `OpenMftStream`, and the index memoised on
`CollectionContext.ScanMemo` — **per scan, never per process**, because a GUI session runs several
scans and a cached index can name clusters a file has since moved off.

Still true: each build is minutes on a big volume. The real fix is resolving a path by walking
`$I30` directory indexes — O(path depth), not O(files on volume). Substantial change to
forensic-critical code; deserves its own review. **Not started.**

### GUI fixes from the operator's real stick (`755d90a`)

- **Licence** defaulted to beside the binary — four levels below `ForenSight/` on macOS. Import then
  copied it down there, which is why the "wrong" path kept reading Valid. `ToolBundle.ResolveRoot`
  finds the bundle by what it contains; old sticks still work.
- **Reports** defaulted to the Desktop — on scene, the machine under investigation. Now
  `ForenSight/cases`, else `ForenSight/`.
- **CLI launcher** — `cli/ForenSight-CLI.command`, double-clickable, verified in the CI artifact.

### What CI does NOT verify — 102 tests

`RequiresBoundMedia` (101: CLI integrity fixtures, `No_gateway15_module_spawns_a_child_process`) and
`RequiresRealHost` (1: FavoriteVolumes tripwire). Every run prints the count as a notice. **The full
local run before a tag is now the only place these execute.** §13.4 of the manual says so.

### Open, found this session

- **OpenMcdf 2.3.0 carries two known moderate advisories** (NU1902 in every Windows build log,
  GHSA-5qwm-7pvp-w988, GHSA-jxpf-xq2m-q525). It parses attacker-controlled OLE files. Assess.
- **No `global.json`.** Windows CI built with SDK 10.0.401 though the workflow asks for 8.0.x.
- **`ubuntu-latest` becomes Ubuntu 26 on 2026-10-19** — a Linux run may break that day for reasons
  unrelated to the code.
- `actions/checkout@v4` / `setup-dotnet@v4` target the deprecated Node 20.
- Windows job is ~16 min (others 3–6), all of it the nine real-volume classes now in
  `[Collection("RealWindowsVolume")]` building their own index serially. The `$I30` fix above is
  what shortens it.

---

## 9. Addendum — v0.9.2 / v0.9.3, six RIDs, full bundle, stick updated (2026-09-27)

**v0.9.3 is the current release.** Six RIDs (win-arm64 and linux-arm64 added, built and tested on
native ARM runners); macOS ships `.dmg` only; plus **`ForenSight-0.9.3.zip`**, laid out exactly like a
drive (six OS folders, one copy of each README, empty `cases/`, no sidecar, no licence).

**The operator's stick is on 0.9.3**, updated from that zip after a checksum check. Licence,
`.forensight-hwm`, `sidecar/` (217 files) and `cases/` byte-identical before and after. The new CLI
reads the existing licence `Valid (RUNNABLE)` — tool files replace freely; the licence binds the drive.

### Fixed this round

- **"Damaged", no Open Anyway** — the SDK ad-hoc signs the bare binary, then the .app was built around it
  and never re-sealed. `make-macos-app.sh` now `codesign --force --deep --sign -`. Verified on the CI DMG.
- **Designed DMG window** (`tools/brand/dmg-settings.py`, dmgbuild 1.6.7): Applications for local
  analysis, USB for field triage, and the licence-per-drive consequence on the art.
- **Linux elevation silently failed on Wayland** — XWayland refuses root clients. GParted's supported
  fix: `xhost +SI:localuser:root` around pkexec, revoked in a `finally`. **Still unverified on a real
  Linux desktop.**
- **Stray licence inside the .app became the "root"** — measured on the real stick; v0.9.1's resolver
  would have survived the update. Now tiered markers, never inside a `.app`.
- `license issue` told the vendor "beside the binary". Fixed.
- A GIF test timed itself with a stopwatch; now counts frames. Every other wall-clock bound measured at
  ≥5x headroom on win-x64.

### Operator-facing

- README §2 "First run" covers macOS Open Anyway, Windows Unblock/SmartScreen/UAC, and Linux (exec bit,
  remount, pkexec + Wayland), and says why not AppImage/Snap/Flatpak (researched).
- **Issuing a licence**: `ForenSight-cli license issue --request … --provisioning
  production-anchors/production-provisioning.json --ledger production-anchors/issuance-ledger.csv
  --licensee … --out license.forensight`. Flow verified end to end with the dev key.

### Open

- ⚠ **The production private seed is plaintext on the networked dev Mac**
  (`production-anchors/production-provisioning.json`). The tool's own help says it never should be.
  Operator's call; not touched.
- **The dev Mac's boot disk has ~2 GB free.** Stage large work on the SSD.
- The `$I30` directory-walk path lookup (the real fix for Windows index cost) — not started.
- OpenMcdf 2.3.0 advisories; no `global.json`; ubuntu-latest → 26 on 2026-10-19.

---

## 10. Addendum — operator's 0.9.3 stick test (2026-09-27)

- **"Malformed / unauthorized" licence at launch, Valid via Browse** — measured, not guessed: the TCC
  `SystemPolicyRemovableVolumes` grant for `dev.forensight.gui` was pinned to an OLD build's cdhash;
  0.9.3 (`b15e…`) had none, so macOS silently denied the read. Browse works because an open-panel pick is
  user intent. Ad-hoc signing changes the cdhash every build, so **every update re-breaks this until a
  Developer ID signature** (designated requirement = team + bundle id) — part of the packaging phase.
  Fixed now: new `LicenseStatus.Unreadable` (fails closed; only `Valid` runs) with the macOS fix in the
  message, instead of `Malformed`; `NSRemovableVolumesUsageDescription` in the plist; status pill wraps.
  Reset the stale grant on this Mac with `tccutil`.
- **Spotlight/first launch ran the repo's month-old `artifacts/macos/ForenSight.app`** — deleted,
  LaunchServices entries unregistered. `make-macos-app.sh` now defaults to `artifacts/macos.noindex/`.
- **DMG white on resize** — background is now a 3072×1920 pt canvas (layout top-left, gradient fades to
  base), 0.8 MB. Finder never reflows DMG icons; that part is inherent. Built locally with dmgbuild 1.6.7;
  Finder rendering itself not viewed (no driving apps) — `/Volumes/exFAT/dmgtest/t.dmg` for the operator.
- **`issue-license.command`** (repo root) — double-click; native pickers → the real `license issue`
  (its summary and typed 'yes' unchanged), production key + ledger from `production-anchors/`.
- **hwm, answered honestly**: deleting `.forensight-hwm` and rolling the clock back is not detected.
  But even with it present, rollback only FLAGS the report — the licence stays Valid (detect-not-prevent).
  Proposed, NOT built (security change, operator's call): clock < `issue_utc` ⇒ certain rollback (stateless).

### v0.9.4 (same day)

- **`ClockBeforeIssue`** — operator approved: clock more than 48 h before `issue_utc` is REFUSED (the one
  rollback provable without state). Within-term rollback is still detect-only; deleting the hwm defeats
  even that — stated in the gate's residual-threat text and manual §9.9.
- **Licence picker showed only "ForenSight reports" on Desktop**: the GUI runs as root, so the panel's
  Desktop is `/var/root/Desktop`. Picker now starts in `OperatorPaths.Desktop`. Browse removed; one
  **Import licence…**. With no bundle (Applications install) the licence home is `~/ForenSight`, not
  `/Applications`. (A root-created `~/ForenSight` is root-owned — readable, fine.)
- **LE-verified unlocks nothing today**: `LeOnlyModules` is empty in `DevProvisioning.DefaultTable`.
- **Spotlight/Launchpad didn't list the 0.9.3 install**: unresolved. This shell's `mdfind` returns nothing
  for ANY /Applications app (sandboxed), so Spotlight can only be verified by the operator.
