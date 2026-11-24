# Chapter 12 — Testing & verification

For a week in summer 2026, `FsEventsCollector` returned zero facts on every modern Mac. It read
`/.fseventsd`, a path that hasn't existed at `/` since macOS Catalina moved it onto the Data volume.
The collector didn't crash. It returned "nothing found", which is a perfectly legitimate forensic
result, and it passed the test-engineer, the code-reviewer and the security-auditor. Every gate was
green, and the collector was broken. This chapter is about why that happens (a forensic tool that
"degrades to empty and discloses" makes a broken collector look exactly like a correct one on an
empty machine) and about the layered verification ForenSight built in response: synthetic xUnit
fixtures, a forensic-integrity suite, equivalence tests, tripwires, the Real-Host Verification Gate,
VMs, and a CI matrix on native ARM and x64 runners that costs real money per run.

## Learning goals

After this chapter you can:

- Write xUnit tests with `[Fact]`, `[Theory]`, class and collection fixtures, and traits, and filter
  them with `dotnet test --filter`.
- Build synthetic fixtures for forensic parsers and explain why real case data never goes in a test.
- Write integrity assertions (no writes, no MAC-time change, no stray files) that are independent of
  the code under test.
- Use **equivalence tests** (fast path vs reference path) to make an optimisation safe, including a
  test double that enforces a real device's constraints.
- Explain the Real-Host Verification Gate, write a tripwire test, and say which tests can't run in CI
  and why.
- Run a VM verification loop (seed, push, license, scan, reconcile) and compare runs at
  `--parallel-modules 1` vs `4`.
- Reason about CI cost and diagnose and fix flaky tests.

## Prerequisites

- [Chapter 2 — Architecture](02-architecture.md): collectors, `ScanRunner`, the CLI.
- [Chapter 4 — macOS & Linux internals](04-macos-linux-internals.md): the System/Data volume split.
- [Chapter 9 — Performance engineering](09-performance-engineering.md): the `$I30` walk, bulk `$MFT` reads.
- [Chapter 10 — Concurrency & correctness](10-concurrency-and-correctness.md): determinism, races.
- [Chapter 11 — Forensic integrity & security](11-forensic-integrity-and-security.md): the properties the integrity suite protects.

---

## 1. Theory, from basic to advanced

### 1.1 What a test is for

A test is an executable claim: "given this input, the code produces this output." It buys you two
things. **Regression protection**: when you change code, a broken claim fails loudly. And
**specification**: a well-named test documents a behaviour better than a comment, because it can't go
stale without failing.

A test proves nothing about inputs it didn't try. Edsger Dijkstra's line applies: "testing shows the
presence, not the absence of bugs." A forensic tool adds a second limit that this chapter keeps
coming back to: **a test also proves nothing about an environment it didn't run in.**

### 1.2 The test pyramid, and why forensics bends it

Mike Cohn's *test pyramid* (popularised by Martin Fowler's "Practical Test Pyramid") says to have
many fast, isolated **unit tests**, fewer **integration tests** that exercise several components
together, and a small number of slow **end-to-end tests** through the real UI or binary.

```
            /\        end-to-end: real binary, real OS    (few, slow, high confidence)
           /  \
          /----\      integration: several components    (some)
         /      \
        /--------\    unit: one function, synthetic input (many, fast)
```

ForenSight has all three layers, plus one the pyramid doesn't draw: **real-host verification**,
which sits *outside* the automated suite entirely, because what it checks (does this path exist on a
real macOS 15 install?) can't be simulated. The pyramid assumes the environment is a stable,
mockable detail. For a tool whose whole job is reading OS-specific locations, the environment *is*
the specification.

### 1.3 xUnit basics

ForenSight uses **xUnit.net 2.9** (`tests/ForenSight.Tests/ForenSight.Tests.csproj:13`). The key
concepts:

- `[Fact]`: a test with no parameters. It passes if it doesn't throw.
- `[Theory]` + `[InlineData(...)]`: one test method run once per data row.
- **Constructor/Dispose per test.** xUnit creates a *new instance* of the test class for every test,
  so instance fields aren't shared. Setup goes in the constructor and teardown in `Dispose`.
- **Class fixture** (`IClassFixture<T>`): an object created once and shared by every test in one
  class. ForenSight's CLI integrity tests use this: one expensive `triage scan` run, many assertions
  about it.
- **Collection fixture / `[Collection("name")]`**: tests in the same collection never run in
  parallel with each other. By default xUnit runs *different test classes* in parallel. A
  `[CollectionDefinition("X", DisableParallelization = true)]` also stops the collection from running
  alongside anything else.
- `IAsyncLifetime`: async `InitializeAsync`/`DisposeAsync` for fixtures that need to `await`.
- **Traits** (`[Trait("Key", "Value")]`): metadata you can filter on:
  `dotnet test --filter "RequiresBoundMedia!=true&RequiresRealHost!=true"`. Filters support `=`,
  `!=`, `~` (contains), `&`, `|` and parentheses.

A subtle xUnit point that matters later: a test that **returns early** passes. There's no built-in
"skipped at runtime" in xUnit 2 short of a third-party package. ForenSight's OS-gated tests use
`if (!OperatingSystem.IsMacOS()) return;`, so on the wrong OS they report green. That's convenient,
and it's also exactly the "empty looks like success" trap in another form. Section 3 shows how the
CI version guards against it.

### 1.4 Synthetic fixtures, never real case data

A **fixture** is the input a test runs against. For a forensic parser that means bytes: a registry
hive, an `$MFT` record, an EVTX chunk, a LevelDB log. There are three places those bytes can come
from:

1. **Real case data**: never. It's evidence, possibly contraband, always personal data, and
   committing it to a repo is a chain-of-custody and privacy breach.
2. **Real-but-public samples** (test corpora from projects like python-docx or Apache POI): fine for
   validation, with provenance recorded (`_PROVENANCE.tsv` in ForenSight's corpus).
3. **Synthetic**: bytes built by the test itself, field by field, from the format spec.

Synthetic fixtures are the default because they're small, deterministic, and can express edge cases
real data rarely contains (a record split across a chunk boundary, a sequence number one past the
expected value). Their weakness is fundamental, and it's the thesis of this chapter:

> **A synthetic fixture encodes the test author's understanding of the format. If that
> understanding is wrong, the parser and the fixture are wrong the same way, and the test passes.**

`tools/vm-seed/README.md` says this about its seed scripts: "Hand-writing a `.pf` or an Amcache hive
would only re-test a parser that fixtures already cover — and if the parser holds a wrong assumption,
a fake file built from that same assumption returns a false PASS. So the scripts run binaries, log
in and fail to log in, install services, churn the filesystem, and let the OS write the artifact."

### 1.5 Property tests, invariants and integrity assertions

Most tests check a *value* ("the parsed file name is `evidence.txt`"). An **invariant** or
**property** test checks something that must hold for *any* input ("the scan never changes a target
file's mtime"). Integrity tests are property tests. Two design rules make them trustworthy:

- **Measure with an independent instrument.** If you check timestamps with the same .NET API the tool
  uses, a shared bug hides itself. ForenSight's `FileStat` shells out to the platform's own `stat`
  binary.
- **Guard against vacuous truth.** "No target file changed" is trivially true if the scan crashed
  before reading anything, so the first assertion in every integrity class is "the scan exited 0".

### 1.6 Equivalence (differential) testing

When you replace a slow, well-tested implementation with a fast one, the strongest test isn't "the
fast one returns X". It's "**the fast one returns exactly what the slow one returns**", on the same
input. This is *differential testing*. The slow path becomes an **oracle** (a trusted source of
correct answers). It's powerful because you don't have to know the right answer. You only have to
trust the reference.

Equivalence tests work best when:

- the reference is independent (different algorithm, not a refactor of the same code);
- the comparison is complete (whole multisets of output, not a count);
- the inputs include the shapes where the fast path is *different* (a record split across a chunk
  boundary, a fragmented run);
- the test environment enforces the constraints the real device enforces, which is where **test
  doubles** come in. A stream that throws on an unaligned read will catch an alignment bug that a
  forgiving `MemoryStream` hides.

### 1.7 Tripwires and "silent zero"

A **tripwire test** asserts a *minimum* against the real environment: "if the real FSEvents directory
exists and contains a readable file, parsing it must yield at least one record." It doesn't know the
right count. It only knows zero is wrong *when data demonstrably exists*. The careful part is the
skip logic: a tripwire must **skip** (not fail) when the environment legitimately has nothing
(wrong OS, not elevated, directory empty), and **fail** only on "resolved real data but decoded
nothing". Get that wrong one way and it's flaky. Get it wrong the other way and it's useless.

### 1.8 Flaky tests

A **flaky** test passes and fails on the same code. The usual causes, roughly in the order
ForenSight hit them:

1. **Shared mutable environment**: two tests using the same temp directory, port or global.
2. **Timing assertions**: "this took < 3 s" measures the machine, not the code.
3. **Ordering assumptions under concurrency**: "A's log line comes before B's" when nothing forces it.
4. **Resource starvation**: tests that are fine alone but time out together.
5. **Environment state**: a test that depends on what happens to be on the host.

The fix is almost never "retry". It's to **assert the property you actually mean**. Replace "count
went up by 1" with "the set of new entries is exactly {mine}". Replace "fast" with "decoded one frame,
not 40". Replace "A before B" with "wait until B has *recorded* its finish, then check". Retries hide
real races, and in a concurrent scanner a real race is a real bug.

### 1.9 Validation in the forensic sense

In forensics, "validation" has a specific meaning: showing a tool produces correct results for a
defined purpose, with known limits, before relying on it in a case. NIST's CFTT programme does this
per tool version. ISO/IEC 17025 lab accreditation requires validated methods. The Daubert factors ask
about testing and error rates. Two properties of forensic validation differ from ordinary QA:

- **Negative controls matter as much as positives.** A tool that reports everything as a credit card
  is 100% sensitive and useless. `docs/manual/15-validation-and-testing.md` §13.5 pairs every
  capability with things it must *not* report.
- **Ground truth must be independent.** "The tool found 397 prefetch files" means nothing until you
  count the `.pf` files on disk another way.

---
## 2. In ForenSight: the practical story

### 2.1 The bug that passed three gates

`FsEventsCollector` was committed on 2026-07-30 (`806e86d`). Its candidate path was `/.fseventsd`.
On any Mac since Catalina, `/` is the read-only **System** volume, and `.fseventsd`,
`.Spotlight-V100` and `.DocumentRevisions-V100` exist only on the **Data** volume at
`/System/Volumes/Data/...`. They are *not* firmlinked back to `/`, unlike `/Users` or
`/Library/LaunchAgents`. So:

- `Directory.Exists("/.fseventsd")` → false.
- The collector correctly "degraded to empty and disclosed".
- The synthetic tests built their own `fseventsd`-shaped directory in a temp folder and pointed the
  parser at it, so they passed.
- The reviewer read correct-looking code. The auditor found no writes.

`CLAUDE.md` calls this class of bug "invisible by construction". The fix wasn't only the path. It
was a new gate. Then the same collector did it **again**: a later round found it fail-closed
rejecting the **DLS3** page format that macOS 13+ writes (commit `2cb26e4`). Two silent zeros, one
collector, fully green suite both times. The tripwire in §3.5 exists because of both.

### 2.2 The Real-Host Verification Gate

`CLAUDE.md` and `docs/manual/15-validation-and-testing.md` §13.2 make it a rule. Before any
OS-specific collector is reported as done:

1. **Run it on the real host** via the CLI (elevated if needed) and paste the actual output.
2. **Prove it reached real data**, or that its empty result is *verifiably* legitimate. "It returned
   empty and empty is allowed" is not verification.
3. **Assert every candidate path resolves on the host.** All paths failing `Exists` means broken, not
   empty. Prefer a tripwire test.
4. **Never trust an API to enumerate OS locations.** Verified example: `DriveInfo.GetDrives()` on
   macOS omits `/System/Volumes/Data` *and* reports an unmounted `/Volumes/Macintosh HD`.
5. **If you can't run it on the real host, say so** and state exactly what is unverified.

The VM progress trackers turn rule 2 into a pass criterion: "**A task is only `[x]` when it produced
real facts on the real host and the count reconciled against a native tool.** Empty-with-no-
explanation is `[!]`, not `[x]`." (`docs/WINDOWS-VM-PROGRESS.md`, `docs/LINUX-VM-PROGRESS.md`.)

Reconciliation examples from those logs:

| Artifact | ForenSight | Native tool | Result |
|---|---|---|---|
| Windows Prefetch | 397 facts | 397 `.pf` on disk | exact, zero parse errors |
| Linux Installed Applications (before noise filtering) | 1,515 | `dpkg-query` `ii` 1,515 | exact (+3 non-installed correctly excluded) |
| Linux USB Device History | 8 | `lsusb` 8 | device for device |
| Windows installed apps (osm-1) | 39 | 33 HKLM 64-bit + 5 WOW6432Node + 1 HKCU | exact |
| Windows services | 589 | `sc query` 577 | difference fully explained: +24 per-user templates, −11 empty-ImagePath drivers, −1 our own leftover `winpmem` |

Note the last row. "Close enough" wasn't accepted. The 12-row difference was explained row class by
row class, and one of those rows was a **footprint finding**: ForenSight's own RAM driver service
left behind.

### 2.3 What only the real host found

A sample of bugs that every automated gate passed and a real machine caught:

- **Windows raw reader resolved zero paths** from a 269k-record `$MFT`, so every OS-locked hive fell
  back to a file API that can't open them. Shimcache, Run Keys and Mounted Devices were empty. Two
  causes: a library's `GetFullParentPath` needed a directory map the constructor never built, and a
  `\\.\C:` handle rejects any read that isn't sector-aligned. Raw fallbacks went **383 → 3**, and the
  remaining 3 are profiles that genuinely don't exist.
- **Time zone reported as `4294966966`**: a *signed* registry value read unsigned (India is `-330`).
- **Hardware/BIOS row blank**: those values are published to the *live* registry at boot and never
  flushed to the on-disk hive.
- **`cpu_type` blank on every ARM64 Linux host**: `model name` in `/proc/cpuinfo` is x86-only. Now
  resolved per architecture, with a tripwire that fails if a real Linux host yields a blank name.
- **A camera JPEG embedded in both seed scripts had 4,605 base64 characters**, one past a multiple of
  4, so the photo had **never** been written on any VM. The seed was broken, not the parser. A
  tripwire now decodes the blob.
- **The content-hash regression (2026-09-28)**: after `4daa144` parallelised non-resident hashing,
  the VM's tally went from "5,270 read back off the platter, 0 failed" to "2,622 read back, 2,648
  failed". Files like `appsglobals.txt` (80,787 B) and `settingsglobals.txt` (14,750 B), neither a
  multiple of 512, asked for an unaligned tail read. The raw handle rejected it, and `RawVolume`'s
  catch-and-degrade turned that into a silent "read failed". Fixed in `141ee16`, pinned by the
  alignment-enforcing stream in §3.4.

And from validating against the reference corpus (`docs/manual/15-validation-and-testing.md` §13.7),
on a build whose full suite was green:

- **Byte counters reported as phone numbers**: `8589934592` (8 GiB) in five differently named fields.
  Fixed with a *suffix* rule (`_bytes`, `_size`, `_count`…), not a longer denylist.
- **300 card findings** from `0000 0000 0000 0000`-style runs, because human grouping short-circuited
  the plausibility check. An issuer prefix is now always required.
- **39,225 findings from one sidecar regex** that matched every eight-letter word under forced
  `IgnoreCase`. The corrected list produced 56.

### 2.4 The VMs

Two VMs run under VMware Fusion on the Apple Silicon dev Mac. Both are **ARM64**:

| | Windows | Linux |
|---|---|---|
| OS | Windows 11 ARM | Ubuntu 26.04 LTS, aarch64 |
| Access | key-based SSH; PowerShell is the remote shell | key-based SSH; passwordless sudo via `/etc/sudoers.d/forensight-vm` |
| Push | `tools/vm-seed/push-to-vm.sh` (tar over ssh; no rsync on Windows) | `tools/vm-seed/push-to-linux-vm.sh` (rsync `--delete`) |
| Seed | `seed-windows.ps1` (+ `-extra`) | `seed-linux.sh` (+ containers, ext4 recovery, fs recovery) |
| Verify | `verify-windows-module.sh` | `verify-linux-module.sh` |

The loop (`tools/vm-seed/README.md`): snapshot → seed → reboot (Shimcache only flushes on shutdown)
→ **second** snapshot → build on the Mac → push → scan → paste output back → fix on the Mac →
repeat. Scanning from the second snapshot means "every re-run then starts from identical evidence".

The VMs caught environment facts that would have looked like product bugs:

- **.NET under `sudo` on ARM64 Linux** needs `/etc/dotnet/install_location_arm64`, the
  *arch-suffixed* file. Without it every elevated run dies with "You must install .NET", "which looks
  like a broken build, not a missing env file".
- **Ubuntu 26.04 ships `sudo-rs`**, the Rust rewrite, not classic sudo, which changes what the
  self-execution footprint looks like in `auth.log`.
- **PowerShell over ssh stdin** (`powershell -Command -`) "silently runs nothing — it exits 0". Send
  `-EncodedCommand`, or scp a `.ps1` and run `-File`.
- **Killing a stalled Windows run**: kill the PowerShell host too, or it keeps "2.6 GB of the VM's
  4 GB" of buffered stdout.

The first run of the whole suite on the Windows VM was itself a finding: **1,084 passed / 16
failed**, all test-side OS assumptions (fixtures holding files locked, tests assuming a Mac-only
fallback), fixed to 1,103/1,103. A suite that has only ever run on one OS is a one-OS suite, however
cross-platform the product claims to be.

### 2.5 Licensing on a VM: the request → sign flow

Licences bind to the storage-controller serial of the medium the tool runs from
([Chapter 13](13-licensing-and-cryptography.md)). A licence minted on the Mac is refused on the VM,
correctly. In development, you mint on the VM itself with the dev provisioning bundle
(`license keygen-dev`, then `license issue-dev ... --tier LAB`). Production splits across two
machines:

```
customer medium                        vendor signing station (offline)
───────────────                        ────────────────────────────────
triage license request --out req.json
          │  (email)
          └──────────────────────────► triage license issue --request req.json
                                              --provisioning <private seed> --licensee ... --out lic
          ◄────────────────────────── signed licence (email/USB)
```

`license request` (`src/ForenSight.Cli/Program.cs:958-977`) warns that the licence binds to "the
medium THIS BINARY IS RUNNING FROM", because that is "the single largest support-ticket category".
`license issue` treats the request as "UNTRUSTED email input — it supplies the fingerprint and a
description to eyeball, and nothing else". Tier and expiry come from the vendor's flags. The private
seed never touches a networked machine.

### 2.6 GUI probes

The GUI needs a real-host check too. `tools/vm-seed/gui-probe/` holds the scripts:

- **Windows**: `schtasks /create /it /rl highest` runs the GUI elevated *in the console session*, so
  no UAC prompt blocks screenshots. `shot.ps1` screenshots, `ui.ps1` maximises, and `click.ps1 -Name
  <prefix>` clicks a control by its UI Automation name with real mouse events. `prof.ps1` times runs,
  and `gaps.py` finds long silent gaps between `footprint.json` timestamps. That's how the ~60–90 s
  pause after "opened RAW volume handle" was located.
- **Linux**: `gui.sh` grants root the Wayland/Xwayland display (`xhost +SI:localuser:root`), launches
  the elevated GUI with `setsid`, and screenshots with `shot.py`.

(These drive the *VM's* apps, never the operator's own machine. See the memory rule "Never drive the
user's apps".)

### 2.7 Parallel vs sequential, per sub-artifact

Parallel collection (0.9.5) came with a hard acceptance rule from `docs/PLAN-PARALLEL-SCAN.md` §7:
what's collected must not depend on the cap. On all three hosts the same quick-triage scan ran at
`--parallel-modules 1` and at `4`, and fact counts were compared **per sub-artifact**, not in total
(a total can match while two sub-artifacts swap errors). From `docs/CROSS-OS-PARITY-CHECKLIST.md`,
2026-09-28:

| Host | Cap 1 | Cap 4 | Auto cap chosen from | Only differences |
|---|---|---|---|---|
| macOS (NVMe) | 20 s | 15 s | `diskutil … SolidState = True` | none (23,574 facts both) |
| Windows 11 ARM VM | 80 s | 63 s | `PhysicalDrive0: IncursSeekPenalty = False` | Prefetch/BAM (our own runs), 1 deleted `$MFT` record |
| Ubuntu ARM VM | 30 s | 22 s | `/sys/block/nvme0n1/queue/rotational = 0` | journald auth +2 per run (our own sudo) |

Every difference is **explained**, and each one is ForenSight observing *itself*: the previous run's
Prefetch entry, the previous run's sudo lines. That's the footprint of Chapter 11 turning up as data
in the next scan. It's expected, and it's why "identical" has to mean "identical except for
explained live-changing rows".

### 2.8 CI: native ARM and x64, and what CI can't run

`.github/workflows/release.yml` builds six runtime identifiers on six runners, each on its **native**
CPU:

| RID | Runner |
|---|---|
| `win-x64` | `windows-latest` |
| `win-arm64` | `windows-11-arm` |
| `linux-arm64` | `ubuntu-24.04-arm` |
| `osx-arm64` | `macos-latest` |
| `osx-x64` | `macos-15-intel` |
| `linux-x64` | `ubuntu-latest` |

"ARM on NATIVE ARM runners, so the suite runs on the CPU it ships for rather than a cross-compile
nobody executed" (`release.yml:64-66`). `fail-fast: false`, because "one RID failing must not hide
whether the others built". `timeout-minutes: 90`, because "a Windows test run that was merely slow and
one that had hung were indistinguishable from outside for 43 minutes".

Two traits are excluded in CI, and both exclusions are **counted and printed** (`release.yml:128-132`)
"so a growing exclusion is visible rather than silent":

- **`RequiresBoundMedia`**: tests that mint a licence bound to *this host's* controller serial. A
  GitHub runner's virtual disk publishes no serial, so minting hard-fails, correctly. The manual
  counts **101 tests in 14 classes**, and says the full run on real hardware before a tag "is not a
  formality — it is the only place those 101 tests ever execute".
- **`RequiresRealHost`**: tripwires that need real user history. "A fresh runner has no mount history
  and no user activity." Measured: "the macOS FavoriteVolumes tripwire passed on the arm64 image and
  failed on the x64 one, on host state alone."

### 2.9 Why the walk equivalence test moved onto the Windows runners

0.9.5 added a fast path: resolve a single path by walking NTFS `$I30` directory indexes instead of
building a full `$MFT` index (osmetrics went from 97 s to about 20 s on the VM). The safety net is
an equivalence test that asks both routes for the same real paths and requires the same MFT entry.

It deliberately carries **no** `RequiresRealHost` trait: "it needs only a real NTFS C:, so it runs on
the x64 and ARM Windows CI runners". A GitHub Windows runner is an elevated Windows machine with a
busy, real `C:\Windows`, which is a better test than a fresh VM.

It paid off at once. On both Windows runners the test failed on `C:\Windows\System32\config\SOFTWARE`
(commit `2f76e12`). On a busy system, `System32`'s directory index spills `$INDEX_ROOT`,
`$INDEX_ALLOCATION` and `$BITMAP` into extension records reached through its **`$ATTRIBUTE_LIST`**.
The walk refused that shape as a structural failure (safe, since it falls back), but the debug hook
collapsed "structural failure" and "not found" into the same `null`, so the test couldn't tell a
safe fallback from a wrong answer. "A fresh VM's smaller directories never hit this shape, which is
why it passed there." The fix did both jobs: the walk now follows `$ATTRIBUTE_LIST`, and the test
distinguishes outcomes (§3.3).

### 2.10 What CI costs, and the single-run policy

The repo is private, so Actions minutes are billed. The free minutes ran out on 2026-09-27 and the
operator set a **$10 budget**. The project's own measurement: a full 6-RID release run costs
**~$1.10–1.60**, about 195 included-minute equivalents, because of runner multipliers (**macOS 10×,
Windows 2×** relative to Linux). GitHub now publishes per-runner prices rather than multipliers, but
the ratios are similar (third-party summaries of the 2026 list give roughly $0.006/min Linux x64,
$0.010 Windows, $0.062 macOS).

At that price, the policy became: **no branch check runs. The version tag build is the single CI
run.** Branches are verified with the full local suite plus real-host VM runs. Before pushing a tag
you make sure the local suite is green, because "a failed tag build costs another ~$1.50". That's
why the flaky-test fixes in §2.11 mattered financially, not just aesthetically: a flake on the tag
build means paying for the whole matrix again.

### 2.11 Flaky tests we fixed, and how

| Symptom | Real cause | Fix (commit) |
|---|---|---|
| `MultiFrameGif_OnlyDecodesTheFirstFrame` "took 6,837ms" on win-x64 | A stopwatch measured the loaded runner; the "< 3 s" bound was a proxy for "decodes one frame" | Assert the property: fixture has 40 frames, the decoder yields exactly 1 (`e1c2260`) |
| Browser "creates no scratch directory" expected 1, got 0 | Counted `forensight-browser-scratch-*` across shared temp; another test's dir disappeared between snapshots | Assert no **new** directory appeared, a set difference (`ac04319`) |
| Real-Windows-volume tests hung on CI | Nine classes each built the real `$MFT` index in parallel and starved each other | `[Collection("RealWindowsVolume")]`: serial among themselves, parallel with the rest (`5bba616`) |
| CLI integrity snapshots flaked on sibling temp dirs | Six out-of-process fixtures ran in parallel in one temp dir; a blanket `forensight-` filter hid it *and* hid real leaks | One `CliIntegrity` collection with `DisableParallelization = true`, blanket filter removed |
| vmmap ordering test could hang | Unbounded wait on a concurrency condition | Bounded wait so a regression fails instead of hanging (`0bceddf`) |
| Footprint-order test failed on win-x64 | "second fake signalled before its 'finished' line was recorded" | Wait until the finish is **recorded**, then assert (`3a08807`) |

The `e1c2260` commit adds a useful survey: every other wall-clock bound in the suite was checked
against real win-x64 durations and keeps at least 5× headroom, and "each guards a DoS bound where
time IS the property". A timing assertion is fine when time is the thing you're testing, and wrong
when it stands in for something else.

The CLI-integrity row is worth dwelling on. The filter that "fixed" the flake was
`forensight-*`, which also filtered out **the tool's own scratch directories**, "exactly the
zero-footprint leak the assertion must catch" (`CliIntegrityCollection.cs:5-18`). A flake fix that
widens a filter can quietly blind the test.

---
## 3. In the code

### 3.1 A synthetic fixture and an independent instrument

`tests/ForenSight.Tests/ForensicIntegrity/CliScanIntegrityFixture.cs:54-91` builds the target, snapshots
it, runs the **real CLI as a child process**, and snapshots again:

```csharp
public async Task InitializeAsync()
{
    TargetDir = Path.Combine(_scratchRoot, "target");
    OutputDir = CaseOutput.Folder(_scratchRoot, "output");
    Directory.CreateDirectory(TargetDir);
    Directory.CreateDirectory(OutputDir);

    // Synthetic fixture files only — no real case data (test-engineer mandate).
    ...
    await File.WriteAllTextAsync(evidenceTxt, "synthetic fixture content, not real evidence\n");
    await File.WriteAllTextAsync(notesMd, "# synthetic notes\nline two\n");
    await File.WriteAllBytesAsync(dataBin, new byte[] { 0x01, 0x02, 0x03, 0x04, 0x05 });

    SyntheticFiles = new[] { evidenceTxt, notesMd, dataBin };

    // Let filesystem timestamp granularity settle before the "before" snapshot so the
    // scan itself (not fixture creation) is what the "after" snapshot is measured against.
    await Task.Delay(1100);

    TargetBefore = CaptureTargetSnapshot();
    _licensePath = await DevLicense.IssueAsync(Path.Combine(_scratchRoot, "test.forensight"));
    ...
    (ExitCode, StdOut, StdErr) = await RunCliAsync(triageDllPath);

    TargetAfter = CaptureTargetSnapshot();
    OuterTempAfter = SnapshotTopLevel(_cliTempScope.Path);
    WorkingDirAfter = SnapshotTopLevel(WorkingDir);
}
```

Details that matter:

- **`Task.Delay(1100)`**: some file systems store timestamps at 1-second (or coarser) granularity.
  Without the pause, the fixture's own writes and the scan could land in the same second and a
  mutation would be invisible.
- **Three snapshots, not one**: the target (no writes, no timestamp changes), the OS temp area (no
  stray files), and the CLI's working directory (no log or crash file next to the binary).
- **Out of process**: in-process tests share the test runner's state. A real child process is what
  ships.
- **The licence is minted for this host**, which is why the class carries `RequiresBoundMedia`.

The instrument, `FileStat.cs:14-37`:

```csharp
public sealed record FileStat(long SizeBytes, long AtimeEpoch, long MtimeEpoch, long CtimeEpoch)
{
    public static FileStat Capture(string path)
    {
        if (OperatingSystem.IsMacOS())
        {
            // BSD stat: %z size, %a atime, %m mtime, %c ctime (all epoch seconds).
            var parts = RunStat("/usr/bin/stat", "-f", "%z|%a|%m|%c", path).Split('|');
            return Parse(parts);
        }

        if (OperatingSystem.IsLinux())
        {
            // GNU stat: %s size, %X atime, %Y mtime, %Z ctime (all epoch seconds).
            var parts = RunStat("/usr/bin/stat", "-c", "%s|%X|%Y|%Z", path).Split('|');
            return Parse(parts);
        }
        ...
```

Its header comment explains the choice: .NET's `CreationTime` "is NOT the same thing as Unix ctime",
and there is no BCL property for ctime at all. The test measures with the OS's own `stat`, not the
API the product uses, so a shared misunderstanding can't hide a mutation. It's a `record`, so
`Assert.Equal(before, after)` compares all four fields at once. And yes, `RunStat` uses
`ArgumentList` (`:55-56`): the test infrastructure follows the product's injection rule too.

### 3.2 Integrity assertions

`CliScanIntegrityTests.cs:18-23, 51-74`:

```csharp
[Collection("CliIntegrity")]
// Needs a licence bound to THIS host's storage-controller serial (§15). A VM publishes none,
// so these are excluded on CI and run on real hardware before a tag. See release.yml "Test".
[Trait("RequiresBoundMedia", "true")]
public sealed class CliScanIntegrityTests : IClassFixture<CliScanIntegrityFixture>
{
    ...
    [Fact]
    public void Scan_does_not_mutate_target_file_timestamps()
    {
        foreach (var path in _fixture.TargetBefore.Keys)
        {
            var before = _fixture.TargetBefore[path];
            var after = _fixture.TargetAfter[path];

            Assert.True(before.MtimeEpoch == after.MtimeEpoch, $"{path}: mtime changed.");
            Assert.True(before.CtimeEpoch == after.CtimeEpoch, $"{path}: ctime changed.");
            Assert.True(before.AtimeEpoch == after.AtimeEpoch, $"{path}: atime changed.");
        }
    }
```

The comment above the atime assertion (`:58-66`) is a model of honest test design. It explains that
atime is asserted strictly *here* because this collector "is verified to never open/read the target
files at all", and warns: "If this ever starts failing because a future osmetrics change starts
reading target files, that is a real regression to catch, not a flaky mount-option artifact —
investigate before loosening this assertion." The test says in advance what a failure would mean.

The companion test (`:76-99`) pins the **exact** output set:

```csharp
var outputEntries = Directory.GetFiles(_fixture.OutputDir).Select(Path.GetFileName).ToHashSet();
Assert.Equal(new HashSet<string?> { "facts.json", "footprint.json", "report.html" }, outputEntries);
```

An allow-list, not a deny-list. A new stray file of any name fails it.

The first `[Fact]`, `Cli_scan_completes_successfully`, guards against vacuous truth: "if the scan
itself failed, every other assertion in this class would be vacuously true for the wrong reason."

An in-process example with an injection seam, `ActiveNetworkSweepIntegrityTests.cs:21-58`: it runs
the sweep with the opt-in off, on in Lab mode, and on with a **forced** enumerator and a **forced
probe sender** targeting `192.0.2.10/.11`. That's TEST-NET-1 (RFC 5737), an address block reserved
for documentation that never routes, and the sender is a stub, so no datagram leaves the machine.
Then it asserts the target marker's `FileStat` is unchanged and the output folder is empty. The seam
(`forcedProbeSender`) is what lets a *network* feature be integrity-tested without a network.

A gap worth knowing about: `CLAUDE.md` says "a test asserting the scan path opens no socket belongs
in the forensic-integrity suite". Opt-in network paths are tested individually
(`ExternalIpProbeTests`, the sweep test above), but I didn't find a whole-scan "no socket was
opened" assertion in `tests/`. If you build the HQ update check, write that test first.

### 3.3 Equivalence: walk vs full index, on a real volume

`tests/ForenSight.Tests/Functional/WindowsRawVolumeReaderDirectoryWalkTests.cs:877-944`, trimmed:

```csharp
// No RequiresRealHost trait: it needs only a real NTFS C:, so it runs on the x64 and ARM Windows CI runners.
[Fact]
public void RealHost_DirectoryWalk_ResolvesTheSameMftEntryAsTheFullIndex()
{
    if (!OperatingSystem.IsWindows())
        return;
    ...
    using var reader = WindowsRawVolumeReader.TryOpen("test", context);
    // CI Windows runners are elevated NTFS hosts, so a skip there would hide the x64/arm64 check.
    Assert.False(reader is null && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") == "true",
        "CI Windows runner could not open a raw handle on C: — the walk/full-index equivalence went unverified");
    if (reader is null)
        return; // not elevated, or not NTFS, on this host — nothing to verify here
    ...
    foreach (var path in candidates)
    {
        var walk = reader.DebugResolveViaWalkOnly(path);
        var viaFullIndex = reader.DebugResolveViaFullIndexOnly("test", context, path);

        if (walk.Outcome == WindowsRawVolumeReader.DirectoryWalkOutcome.StructuralFailure)
        {
            structuralFallbacks.Add($"'{path}': {walk.Reason}");
            continue;
        }
        ...
        Assert.True(viaWalk is not null,
            $"the directory-index walk did NOT resolve '{path}' (outcome: {walk.Outcome}) while the full $MFT index did — a correctness bug, not a safe fallback");
        Assert.Equal(viaFullIndex!.EntryNumber, viaWalk!.EntryNumber);
    }

    Assert.True(comparedAny || structuralFallbacks.Count > 0,
        "none of the candidate real-host paths resolved by either route, ... — cannot verify anything on this host");

    if (Environment.GetEnvironmentVariable("FORENSIGHT_REQUIRE_WALK") == "1")
        Assert.True(structuralFallbacks.Count == 0, ...);
}
```

Four techniques in one test:

1. **Oracle**: the full `$MFT` index is "untouched, exhaustively tested ground truth".
2. **Anti-silent-skip on CI**: an early `return` would pass green. On CI (`GITHUB_ACTIONS=true`) a
   runner that can't open the raw volume is a *failure*, because there the skip would hide the check.
   That's the answer to the "return early passes" weakness from §1.3.
3. **Outcome, not nullable**: `StructuralFailure` (safe fallback, recorded) and `NotFound` or a wrong
   entry (a correctness bug) are asserted separately. Collapsing them "is exactly what let this bug
   ship past CI once already".
4. **Non-vacuous**: `comparedAny || structuralFallbacks.Count > 0` fails if nothing was compared.
   An opt-in stricter mode (`FORENSIGHT_REQUIRE_WALK=1`) is there for a coverage run.

### 3.4 Equivalence: chunked vs per-record, with a stream that behaves like a disk

`MftBulkReadTests.cs` pins the bulk `$MFT` reader against a per-record reference:
`ChunkedWalk_MatchesPerRecordReference_OnAContiguousRun` (`:88`),
`…_WhenAChunkSizeSplitsARecordAcrossTheBoundary` (`:151`),
`…_AcrossTwoFragmentedRuns_WithASharedScanCounter` (`:173`), and
`ChunkedWalk_ParallelParsePath_IsDeterministic_AcrossRepeatedRuns` (`:119`). The names spell out the
shapes where a chunked reader goes wrong: a record straddling a chunk boundary, fragmented runs, and
non-determinism under a parallel parse.

A `MemoryStream` is too forgiving, though: it happily serves a 14,750-byte read at any offset. A
real `\\.\C:` handle does not. So `MftBulkReadBenchmarkTests.cs:406-428` adds a test double:

```csharp
private sealed class SectorAlignmentEnforcingStream : Stream
{
    private readonly Stream _inner;
    private const int SectorSize = 512;
    ...
    public override int Read(byte[] buffer, int offset, int count)
    {
        if (_inner.Position % SectorSize != 0)
            throw new IOException($"unaligned read OFFSET {_inner.Position} (not a multiple of {SectorSize}) " +
                "— a real raw volume handle fails this with ERROR_INVALID_PARAMETER");
        if (count % SectorSize != 0)
            throw new IOException($"unaligned read LENGTH {count} (not a multiple of {SectorSize}) " +
                "— a real raw volume handle fails this with ERROR_INVALID_PARAMETER");
        return _inner.Read(buffer, offset, count);
    }
    ...
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
}
```

Its doc comment makes a point that's easy to miss: it throws `IOException` *because that's what the
production code catches and degrades on*. So the double exercises "the SAME failure path the real bug
took", which surfaces as a missing hash, not a synthetic exception no real host would throw. The
fixture then uses the **real-host file sizes** (80,787 and 14,750 bytes). The commit message records
the proof that the test works: "reverted the fix locally, confirmed the new odd-size tests fail". A
regression test you haven't seen fail hasn't been shown to test anything.

`SignatureCarverTests.cs:339` has the same idea for carving (`BlockAlignedOnlyStream`).

### 3.5 Tripwires: candidate paths and "at least one record"

`MacArtifactsLabTests.cs:407-431` asserts the Data-volume path *resolves*:

```csharp
[Fact]
public void CandidateDirectories_resolves_the_boot_volumes_real_data_split_location_on_this_host()
{
    if (!OperatingSystem.IsMacOS())
        return;
    ...
    var candidates = FsEventsCollector.CandidateDirectories("macos.artifacts.lab", ctx);

    Assert.Contains("/.fseventsd", candidates); // kept, not replaced — still correct pre-Catalina/non-split

    var dataSplitCandidates = candidates
        .Where(c => c != "/.fseventsd" && !c.StartsWith("/Volumes/", StringComparison.Ordinal))
        .ToList();
    Assert.NotEmpty(dataSplitCandidates);
    Assert.Contains(dataSplitCandidates, Directory.Exists);
}
```

The exclusion of `/Volumes/*` is subtle and correct. A mounted disk image can have its own
`.fseventsd`, and if the assertion were "any candidate exists", that coincidence would let the real
bug (the boot volume's Data path never resolved) pass.

`:445-489` is the fact-count tripwire, with its careful skip ladder:

```csharp
[Fact]
public async Task Collect_yields_at_least_one_record_against_real_readable_fseventsd_files_on_this_host()
{
    if (!OperatingSystem.IsMacOS())
        return;

    const string dir = "/System/Volumes/Data/.fseventsd";
    if (!Directory.Exists(dir))
        return; // legitimately absent on this host's mount layout

    List<string> files;
    try { files = Directory.EnumerateFiles(dir).Take(1).ToList(); }
    catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
    { return; } // unelevated — directory listing itself denied, expected, not a bug
    if (files.Count == 0)
        return; // exists but empty — legitimate

    try { using var probe = new FileStream(files[0], FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete); }
    catch (Exception ex) when (ex is UnauthorizedAccessException or IOException)
    { return; } // files are mode 0600 root:wheel — unelevated denial is expected, not this bug

    ...
    var facts = await FsEventsCollector.Collect("macos.artifacts.lab", ctx);
    Assert.NotEmpty(facts);
}
```

Every `return` is a *named* legitimate reason for no data: wrong OS, absent, unreadable listing,
empty, unreadable file. Only "real readable data existed and we decoded nothing" fails. This is the
only way to write "empty is suspicious" without making it flaky.

Tripwires that depend on *user history* rather than OS layout get the `RequiresRealHost` trait, for
example `ReportNoiseReductionTests.cs:174-185`, which asserts a FavoriteVolumes list exists under the
user's `Library` and parses to real targets. That's true on a developer's Mac and false on a fresh CI
image.

### 3.6 Parallel vs sequential, in the suite

`MultiCollectorCliIntegrityTests.cs:124-152` runs the same `--module all` scan twice, at the default
cap and at `--parallel-modules 1`, and compares:

```csharp
static List<string> Stable(string jsonl)
{
    using var doc = FactsJsonl.Parse(jsonl);
    return doc.RootElement.EnumerateArray()
        .Where(f => f.GetProperty("ModuleId").GetString() is "crossplatform.browser" or "crossplatform.filecategory")
        .Select(f => f.GetProperty("ModuleId").GetString() + "|" + f.GetProperty("SubArtifact").GetString() + "|" +
                     string.Join(";", f.GetProperty("Fields").EnumerateObject()
                         .Where(p => p.Name is not ("accessed_utc" or "modified_utc"))
                         .OrderBy(p => p.Name, StringComparer.Ordinal)
                         .Select(p => p.Name + "=" + p.Value)))
        .OrderBy(x => x, StringComparer.Ordinal)
        .ToList();
}

var parallel = Stable(_f.FactsJsonAll);
Assert.NotEmpty(parallel); // the seeded vmdk guarantees at least one row, so equality is not vacuous
var sequential = Stable(_f.FactsJsonAllSequential);
var onlyParallel = parallel.Except(sequential).ToList();
var onlySequential = sequential.Except(parallel).ToList();
Assert.True(onlyParallel.Count == 0 && onlySequential.Count == 0 && parallel.Count == sequential.Count, ...);
```

How to compare two scans properly:

- **Canonicalise each fact** to `module|sub-artifact|sorted fields`, so field order and output order
  don't matter.
- **Exclude what legitimately changes between runs, and say why**: live host-state modules
  (osmetrics, encryption), and `accessed_utc`/`modified_utc` on live files.
- **Compare as multisets**: both set differences *and* the counts, so a duplicated row is caught.
- **Print the differences**, not just "not equal". A failing equivalence test should tell you which
  rows moved.
- **Guard against vacuity** with a seeded row that must exist.

### 3.7 The CI test step

`.github/workflows/release.yml:123-132`:

```yaml
- name: Test
  shell: bash
  run: |
    # normal verbosity prints every test with its duration, so a slow runner names its slow tests.
    # blame-hang turns a hang into a named test and a dump instead of a silent stall.
    dotnet test tests/ForenSight.Tests -c Release --filter "RequiresBoundMedia!=true&RequiresRealHost!=true" \
      --logger "console;verbosity=normal" --blame-hang --blame-hang-timeout 10m
    echo "::notice::excluded $(dotnet test tests/ForenSight.Tests -c Release --no-build \
      --list-tests --filter "RequiresBoundMedia=true|RequiresRealHost=true" 2>/dev/null \
      | grep -c '^    ') host-bound test(s) — a CI VM has no storage serial to bind to and no real user history"
```

- **`--filter`** uses the traits from §1.3.
- **`--blame-hang --blame-hang-timeout 10m`** makes the runner collect a dump and *name* the hung test
  instead of sitting until the job timeout. That's how the `RealWindowsVolume` starvation was
  identified.
- **`verbosity=normal`** prints each test's duration, so a slow runner shows which tests are slow.
- **The `::notice::` line** lists the excluded tests and counts them into the job summary. An
  exclusion that silently grows is a coverage loss nobody sees.
- The step runs **before** "Install production trust anchors", because the suite signs licences with
  the committed dev bundle and needs the dev anchors in place.

### 3.8 Serialising what must not overlap

`ForensicIntegrity/CliIntegrityCollection.cs:20-21`:

```csharp
[CollectionDefinition("CliIntegrity", DisableParallelization = true)]
public sealed class CliIntegrityCollection;
```

Two lines. Every out-of-process integrity fixture joins this collection, so they run one at a time
and not in parallel with anything else. They're snapshotting a shared OS temp directory, and any
concurrent writer there is noise. The same mechanism, `[Collection("RealWindowsVolume")]` on nine
classes, keeps real-`$MFT` index builds from starving each other on CI. The general rule: **tests
that measure the environment must not share it with tests that change it.**

### 3.9 Waiting for a recorded fact, not a signal

The last flaky fix, `3a08807`, in `Functional/ScanRunnerConcurrencyTests.cs:108-121`:

```csharp
var first = new Fake("t.first", body: async (self, ctx, _) =>
{
    await bDone.Task.WaitAsync(Bound);
    // Wait for the scheduler to record t.second's finish, so the footprint order below is deterministic.
    var deadline = DateTime.UtcNow + Bound;
    while (!ctx.Footprint.Snapshot().Any(e => e.Detail.StartsWith("Collector 'Fake t.second' finished", StringComparison.Ordinal)))
    {
        if (DateTime.UtcNow > deadline) throw new TimeoutException("t.second never recorded its finish");
        await Task.Delay(10);
    }
    return new[] { One(self.Id, 1), One(self.Id, 2) };
});
```

The test wants "module 2 finished before module 1". The old version waited on `bDone`, a signal the
second fake sets *inside its body*. But the "finished" footprint line is written by the *scheduler*
after the body returns. On a loaded win-x64 runner, module 1 could wake and finish before the
scheduler got around to recording module 2's end. The fix waits for the **observable fact the
assertion is about** (the recorded line), with a bounded deadline, so a real regression fails
instead of hanging. Wait for what you assert, not for a proxy that usually comes first.

---

## 4. Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| xUnit.net | The .NET test framework ForenSight uses (v2.9) | `tests/ForenSight.Tests` |
| `[Fact]` / `[Theory]` | A test with no inputs / a test run once per data row | Every test file |
| Class fixture | One object shared by every test in a class (`IClassFixture<T>`) | One CLI scan, many assertions |
| Collection | A group of test classes that never run in parallel with each other | `CliIntegrity`, `RealWindowsVolume` |
| Trait | Key/value metadata on a test, used to filter runs | `RequiresBoundMedia`, `RequiresRealHost` |
| Synthetic fixture | Test input built by the test from the format spec, never real data | Every parser test |
| Test double | A stand-in object that imitates a real dependency | `SectorAlignmentEnforcingStream`, `forcedProbeSender` |
| Invariant / property test | Asserts something that must hold for any input | "No MAC time changes" |
| Vacuous truth | An assertion that passes because nothing was checked | Guarded by "scan exited 0", `comparedAny` |
| Oracle | A trusted reference whose answer the new code must match | Full `$MFT` index vs `$I30` walk |
| Equivalence (differential) test | Fast path and reference path must produce identical output | Walk vs index; chunked vs per-record; parallel vs sequential |
| Tripwire | Real-host test that fails only when real data existed but nothing was decoded | FSEvents, `cpu_type`, FavoriteVolumes |
| Silent zero | A broken collector returning "nothing found", indistinguishable from a legitimately empty one | The FsEvents bug |
| Real-Host Verification Gate | Rule: run the real binary on a real host and prove it reached real data before calling a collector done | `CLAUDE.md`, manual §13.2 |
| Reconciliation | Checking a count against an independent native tool | 397 = 397 `.pf`, 1,515 = `dpkg-query` |
| Negative control | Input the tool must *not* report | Corpus `_EXPECTED.md` |
| Runtime identifier (RID) | .NET's OS-plus-CPU target name | `win-arm64`, `osx-x64`… |
| Native runner | CI machine whose CPU matches the build target | `windows-11-arm`, `ubuntu-24.04-arm` |
| Flaky test | Passes and fails on the same code | §2.11 |
| `--blame-hang` | `dotnet test` option that dumps and names a hung test | `release.yml:128-129` |

---

## 5. What we could have done differently

**Built the Real-Host Gate in from day one.** The gate came *after* the FsEvents bug shipped for a
week. Had every OS-specific collector been born with a candidate-path tripwire, that bug would have
failed the first time the suite ran on a Catalina-or-later Mac. The cost is small: one test per
collector. If you start a tool like this again, make "a tripwire exists" part of the definition of
done.

**Self-hosted runners on real hardware.** 101 tests only run on real hardware because GitHub's VMs
publish no storage serial. A self-hosted runner (a spare Mac mini, a small Windows ARM box with a
real USB stick attached) would run them on every tag, cost nothing per minute, and turn "the full
run on real hardware before a tag" from a manual discipline into an automatic check. The trade-off is
maintenance and security: a self-hosted runner on a private repo is fine, but it must never serve a
public one. Velociraptor and other large DFIR projects lean on broad CI matrices. KAPE's targets are
largely community-validated in the field. ForenSight sits in between.

**A reusable forensic image corpus.** The seed scripts are excellent because they make the OS write
real artifacts. But each VM is a snapshot on one laptop. Publishing a set of seeded disk images with
ground truth (the way NIST's CFReDS project provides reference data sets) would make results
reproducible by someone else, which is the Daubert "can be tested" factor in practical form.

**Fewer early-return tests.** `if (!OperatingSystem.IsMacOS()) return;` reports green on Linux and
Windows. xUnit v3 adds `Assert.Skip` and dynamic skip reasons (and v2 has the `Xunit.SkippableFact`
package), which would make the test report say "skipped: wrong OS" instead of "passed". That's
honest reporting in the same spirit as the product's disclosures. The CI-only guard in §3.3 is a
good pattern for the tests where a skip on CI would be a real gap.

**Coverage-guided fuzzing and mutation testing.** Hand-written hostile inputs (`LevelDbFuzzTests`)
cover the cases someone thought of. SharpFuzz would find the others. **Mutation testing** (Stryker.NET
changes the code in small ways and checks that some test fails) would measure whether the integrity
assertions actually bite. That's what "reverted the fix locally, confirmed the test fails" does by
hand for a single change.

**Pay for less CI, run it smarter.** The single-tag-run policy is a cost response, and it pushes risk
to release time. Alternatives: run only `linux-x64` (cheapest) on every push and the full matrix on
tags; cache NuGet restores; split the long Windows raw-volume tests into a job that runs only when
`windows/` changes. Or make the repo public, where standard runners are free. For a forensic product
with private signing infrastructure that may not be acceptable, but the signing keys are already kept
out of CI entirely (`release.yml:5-7`), so it's a business decision, not a security one.

**Structured footprint for assertions.** Tests like `3a08807` match footprint lines by
`StartsWith("Collector 'Fake t.second' finished")`. Rewording a disclosure breaks tests. A structured
event kind (`ModuleFinished`, with the id as a field) alongside the prose would make tests robust and
keep the human text free to improve.

---

## 6. Common mistakes & how we caught them

| Mistake | How it was caught | Fix |
|---|---|---|
| `/.fseventsd` hardcoded; empty on every modern Mac for a week | Real-host run after three green gates | Data-volume candidates + candidate-path and fact-count tripwires |
| DLS3 page format rejected fail-closed (second silent zero) | Real-host tripwire round | DLS3 support (`2cb26e4`) |
| Walk/full-index test collapsed "fallback" and "wrong" into `null` | Failed on both Windows CI runners (`$ATTRIBUTE_LIST`) | Return outcome + reason; follow `$ATTRIBUTE_LIST` (`2f76e12`) |
| Unaligned tail reads failed silently (5,270 → 2,622 hashes) | Real-host VM run of `4daa144` | Cluster-aligned reads; `SectorAlignmentEnforcingStream` (`141ee16`) |
| Stopwatch bound failed on a loaded runner | win-x64 CI, v0.9.3 | Assert frame count (`e1c2260`) |
| Shared-temp count assertion raced parallel tests | Intermittent CI failure | Set difference of new entries (`ac04319`) |
| Blanket `forensight-` filter hid real scratch leaks | Review of the flake fix | Serial `CliIntegrity` collection, filter removed |
| Nine real-`$MFT` classes starved each other | CI hang, named by `--blame-hang` | `RealWindowsVolume` collection (`5bba616`) |
| Footprint-order assertion raced the scheduler | win-x64 CI | Wait for the recorded line (`3a08807`) |
| Seed JPEG never written (4,605 base64 chars) | Missing EXIF facts on VM, traced to the seed | Repaired seeds + decode tripwire |
| Mac-only assumptions in tests (16 failures on first Windows run) | Running the suite on the Windows VM | Tests assert the invariant they meant |
| Integrity checked with `dotnet run`; SDK telemetry looked like a leak | Linux census | Census the published binary |
| PDF atime "changed" with no scan running | Real-host atime check | GNOME indexer; test with a hidden-folder file |
| Sidecar regex produced 39,225 findings | Corpus validation run | Validate sidecars against real noise; corrected list gave 56 |

---

## 7. Self-check

1. What's the difference between `IClassFixture<T>` and `[Collection]` in xUnit?
   <details><summary>Answer</summary>A class fixture shares one object across the tests of one class. A collection groups several classes so they never run in parallel with each other (and, with a collection fixture, share one object). ForenSight uses both: one CLI run per class, and a CliIntegrity collection so fixtures don't overlap.</details>

2. Why does a test that `return`s early on the wrong OS pass, and why is that dangerous here?
   <details><summary>Answer</summary>xUnit treats a test that doesn't throw as passing. On the wrong OS, or in a CI environment where the check can't run, the report shows green for something that was never verified: the silent-zero problem again.</details>

3. Why is real case data never used in a test fixture?
   <details><summary>Answer</summary>It's evidence, possibly contraband and always personal data. Committing it breaches chain of custody and privacy. Synthetic or provenance-recorded public samples are used instead.</details>

4. What is the fundamental weakness of synthetic fixtures?
   <details><summary>Answer</summary>They encode the author's understanding of the format. If that understanding is wrong, the parser and the fixture agree on the wrong thing and the test passes.</details>

5. Why does `FileStat` shell out to `stat` instead of using `File.GetLastAccessTimeUtc`?
   <details><summary>Answer</summary>To measure with an instrument independent of the API the product uses, and because .NET has no property for Unix ctime ("CreationTime" isn't ctime).</details>

6. Why does the integrity fixture wait 1,100 ms before its first snapshot?
   <details><summary>Answer</summary>Timestamp granularity can be one second or coarser. Without the pause, fixture creation and the scan could share a timestamp and a mutation would be invisible.</details>

7. Explain the FsEvents bug in two sentences, and why no gate caught it.
   <details><summary>Answer</summary>The collector read /.fseventsd, which since Catalina exists only on the Data volume, so it returned empty on every modern Mac. Empty is a legitimate result, synthetic tests built their own directory, and review saw correct-looking code, so a broken collector looked exactly like a correct one on an empty host.</details>

8. In the FSEvents fact-count tripwire, list the conditions that make it skip, and the one condition that makes it fail.
   <details><summary>Answer</summary>Skips: not macOS; directory absent; listing denied; directory empty; first file unreadable. Fails: a readable real file existed and the collector returned zero facts.</details>

9. Why exclude `/Volumes/*` from the candidate-path tripwire's assertion?
   <details><summary>Answer</summary>A mounted disk image can have its own .fseventsd, which would satisfy "some candidate exists" even if the boot volume's Data-split path was never resolved: the actual bug.</details>

10. What made the walk/full-index equivalence test fail on CI but pass on the VM, and what two changes did the fix make?
    <details><summary>Answer</summary>Busy runners' System32 directories spill their $I30 attributes behind an $ATTRIBUTE_LIST, which the walk treated as a structural failure, and the debug hook collapsed that into the same null as NotFound. The fix made the walk follow $ATTRIBUTE_LIST and made the test distinguish StructuralFailure from a wrong/missing answer.</details>

11. Why does `SectorAlignmentEnforcingStream` throw `IOException` specifically?
    <details><summary>Answer</summary>Because production's RawVolume catches IOException and degrades to a failed read, so the double reproduces the real bug's path (a missing hash), not an exception no real host would throw.</details>

12. When comparing a `--parallel-modules 1` run with a cap-4 run, why compare per sub-artifact and as multisets?
    <details><summary>Answer</summary>Totals can match while errors cancel out across sub-artifacts. Multisets with counts catch missing, extra and duplicated rows; canonicalised fields remove order effects.</details>

13. Name the two CI-excluded traits and why each can't run on a GitHub runner.
    <details><summary>Answer</summary>RequiresBoundMedia: the licence must bind to a storage-controller serial and a runner's virtual disk publishes none. RequiresRealHost: tripwires need real user history (mounts, favourites) that a fresh image lacks.</details>

14. Why does the CI test step print a count of excluded tests?
    <details><summary>Answer</summary>So a growing exclusion shows up in the job summary instead of silently shrinking coverage.</details>

15. The footprint-order test was fixed by waiting for a footprint line rather than a `TaskCompletionSource`. State the general principle.
    <details><summary>Answer</summary>Wait for the observable fact your assertion is about, with a bounded deadline, not for a proxy signal that usually, but not always, precedes it.</details>

---

## 8. Hands-on exercises

1. **Run the suite the way CI does.** `dotnet test tests/ForenSight.Tests -c Release --filter
   "RequiresBoundMedia!=true&RequiresRealHost!=true" --blame-hang --blame-hang-timeout 10m`, then
   `--list-tests --filter "RequiresBoundMedia=true|RequiresRealHost=true"` to see what CI never runs.
   How many are there on your machine?
2. **Watch a tripwire bite.** In a scratch branch, change `FsEventsCollector`'s Data-volume candidate
   back to `/.fseventsd` only, and run `MacArtifactsLabTests` on a Mac, first unelevated and then with
   `sudo`. Which tests fail, which skip, and why? Revert.
3. **Write an alignment double.** Make a copy of `SectorAlignmentEnforcingStream` with a 4,096-byte
   sector (common on modern NVMe) and run the odd-size hashing tests against it. Do they still pass?
   What does that tell you about the production read shape?
4. **Reproduce a flake.** Revert `ac04319`'s set-difference fix locally and run the browser scratch
   test together with the rest of the suite several times (`dotnet test --filter
   FullyQualifiedName~Browser`). Explain the failure in terms of shared state, then restore the fix.
5. **Compare caps yourself.** On a VM snapshot, run the same quick-triage scan with
   `--parallel-modules 1` and `4`, then write a short script that groups each `facts.json` by
   `(ModuleId, SubArtifact)` and diffs the counts. Explain every difference as either live state or
   ForenSight's own footprint.
6. **Reconcile one artifact.** Pick a Linux or Windows artifact from `docs/*-VM-PROGRESS.md` that
   isn't yet `[x]`, run it on the VM, and reconcile its count against a native tool (`sc query`,
   `dpkg-query`, `lsusb`, `Get-ChildItem`). Write the result in the tracker's format.

---

## 9. Further reading

- [xUnit.net: Sharing context between tests](https://xunit.net/docs/shared-context): class fixtures, collection fixtures and how parallelisation interacts with them.
- [Microsoft Learn: Run selected unit tests](https://learn.microsoft.com/en-us/dotnet/core/testing/selective-unit-tests): the `--filter` syntax used in `release.yml`, including traits and boolean operators.
- [Microsoft Learn: `dotnet test` (VSTest)](https://learn.microsoft.com/en-us/dotnet/core/tools/dotnet-test-vstest): `--blame-hang`, `--list-tests` and the loggers.
- [Martin Fowler / Ham Vocke, "The Practical Test Pyramid"](https://martinfowler.com/articles/practical-test-pyramid.html): the layering this chapter bends, and why.
- [NIST Computer Forensics Tool Testing (CFTT)](https://www.nist.gov/itl/ssd/software-quality-group/computer-forensics-tool-testing-program-cftt): how forensic tools are validated independently, with published test specifications.
- [NIST CFReDS (Computer Forensic Reference Data Sets)](https://cfreds.nist.gov/): reference images with known ground truth, the model for a shareable validation corpus.
- [Daubert Standard, Cornell LII](https://www.law.cornell.edu/wex/daubert_standard): why "has it been tested" and "what is its error rate" are legal questions for a forensic tool.
- [GitHub Docs: About GitHub-hosted runners](https://docs.github.com/en/actions/using-github-hosted-runners/using-github-hosted-runners/about-github-hosted-runners): runner images including ARM64, and what state a fresh runner has.
- [GitHub Docs: About billing for GitHub Actions](https://docs.github.com/en/billing/managing-billing-for-your-products/managing-billing-for-github-actions/about-billing-for-github-actions): how private-repo minutes are priced per runner type.
- [SharpFuzz](https://github.com/Metalnem/sharpfuzz): coverage-guided fuzzing for .NET parsers.
- [Stryker.NET](https://stryker-mutator.io/docs/stryker-net/introduction/): mutation testing, to measure whether your assertions actually fail when the code is wrong.
