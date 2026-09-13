# Handoff — the native-signal noise programme

**Written 2026-09-13.** Read this before touching any collector's filtering. It is the current state
of the noise-reduction programme and, more importantly, the METHOD the operator wants used.

> ## ⇒ THE LIVE TASK LIST IS `docs/NOISE-PROGRAMME-PHASES.md`
> Every task for all three OSes, its state, and every measured result live there. **Read it second,
> right after this file, and tick items off in it as they are done.** This file is the METHOD and the
> standing rules; that file is WHERE THE WORK IS UP TO. Do not track progress anywhere else.

## 0. The method — this is the point, not the individual rules

**Filter on a signal the OS already maintains about the object or the actor. Do not hand-build path
denylists.** A denylist rots, is distro/vendor-specific, and can be defeated by renaming. A native
signal cannot.

The result that proved it: on macOS, `_kMDItemOwnerUserID < 500` removed **65% of the Spotlight
artifact (32,351 of 49,992 rows) in one rule**, and SUBSUMED a content-type filter that two rounds of
work had failed to justify — all 24,287 Xcode-toolchain rows sit inside the root-owned set. No
denylist was written. See `51c489b`.

The governing rules now live in `CLAUDE.md` and MUST be read in full:

| § | Rule |
|---|---|
| **§1a** | The test is **DIRECT USER INTERACTION**, not a user-controlled path. *"If the person had been asleep, would this row still exist?"* If yes, it is machinery. Carries one exception — a daemon record that is the ONLY surviving evidence a user object existed IS evidence. |
| **§1b** | A signal must describe the **OBJECT acted on** or the **ACTOR who acted** — **never the WRITER** of the record. Read the worked example; it is the trap that nearly deleted every `sudo` command on Linux. |
| **§2a** | System noise is **REMOVED** from `facts.json` AND `report.html`. Never hidden behind a toggle. |
| **§2b** | Reason per sub-artifact. Prefer a native signal over a denylist. |
| **§2c** | One act = one row. |

## 1. The standing discipline (non-negotiable, this repo's own rule)

1. **Every rule ships with a MEASURED non-zero count from a real sweep.** A rule that removes zero
   rows is deleted from the plan, not shipped hopefully. One was deleted this way already.
2. **Every rule ships with a false-positive check** against Desktop/Documents/Downloads/Pictures/
   Movies/Music/.ssh, cloud user content, browser evidence files (Cookies/History/Bookmarks/Login
   Data), and shell histories. Report the count.
3. **Real-Host Verification Gate applies in full** (`CLAUDE.md`). A filtering change is exactly what
   turns a working collector into a silently-empty one, and green tests cannot tell those apart.
4. **Never filter on something a suspect controls** (extension, filename) as the SOLE basis.
5. **The report cap is ABSOLUTE** — 5,000 per sub-artifact, findings included. `ReportBudget.Apply` is
   the single chokepoint. Findings get first claim (Critical→High→Medium, newest first).

## 2. Where each OS stands

### macOS — five rounds done, verified on the real host
| Artifact | Before | After |
|---|---:|---:|
| Spotlight Store | 49,992 | 17,634 |
| macOS FSEvents | 44,368 | 6,721 |
| PII Hit | 11,769 | ~0 |

Also fixed this round: Spotlight parent-chain reconstruction (was 0 of 100,874 — a four-varint prefix
was being read as three; proved against a purpose-built APFS store with byte-exact ground truth,
125/125 paths correct), a masked liveness bug that would have reported every indexed file as deleted,
and a PII exemption that had been put in the wrong list.

**Open for macOS:** re-sweep to confirm rounds 4-5 on the real host. Nobody has measured what the
2.33 GB NSRL known-good hashset actually suppresses — it IS provisioned and wired, contrary to
`docs/PRIORITY-BUILD.md`'s stale line.

### Linux — one round, NEVER been through §1a
`vm-results/linux/verify/full-forensic-sweep-20260906T103015Z/facts.json` — 11,570 facts.
`Audit Log (auditd)` 4,348 + `Auth / Logons (journald)` 3,480 = **68% of the exhibit**.

**DECLINED on measured evidence — do not retry without reading §1b:** filtering either by uid.
journald `uid` is the WRITER (sshd/sudo run as root while a person acts). auditd `login_uid` is unset
during the very login events it would filter.

**Candidate native signals not yet tried on Linux:** file uid/gid for file-scanning modules (the
direct macOS analogue, and safe there because it names the object); package-manager ownership of a
path read from dpkg's on-disk `.list` files (`LinuxOsMetricsCollector` already reads dpkg this way for
one artifact — generalise it, do NOT shell out).

### Windows — one round, NEVER been through §1a
`vm-results/windows/verify/windows.artifacts.lab-20260908T143137Z/facts.json` — 21,560 facts, almost
entirely `NTFS $UsnJrnl` 11,953 + `File Activity Timeline` 9,597.

**The single best idea on the table:** the timeline carries NO owner field today (verified). Reading
the **owner SID from `$Secure`/`$SDS`** is the direct Windows analogue of the macOS win, and §1b
permits it because a file's owner SID describes the OBJECT. `WindowsPrincipals.cs` already has a
well-known-SID table, used for logon events but never for file ownership. Also unbuilt: Authenticode
signer filtering on Amcache/Shimcache, which `CLAUDE.md` §1 explicitly requires and which
`RunKeysCollector`/`ScheduledTasksCollector` already use.

## 3. Research already done — read, don't repeat

- `docs/RESEARCH-NOISE-EXCLUSION-TIER1.md` — KAPE, OUTRIDER, Velociraptor, UAC, AutoMacTC, mac_apt,
  plaso, NSRL, with citations. **Read its CORRECTIONS section at the bottom first** — two of its five
  recommendations did not survive verification.
- `docs/PLAN-SYSTEM-NOISE-FILTERING.md` §11 — the per-artifact user-interaction plan.
- `docs/MODULE-INTELLIGENCE-PASS.md` — the live checklist.

## 4. The scan commands

**Linux and Windows** run on their own machines. `tools/vm-seed/verify-linux-module.sh` and
`verify-windows-module.sh` are the existing runners. For a direct full sweep, elevated:

```bash
# Linux (on the VM, as root)
sudo ./triage scan --module <ids> --target / --output ~/forensight-out \
  --case-number <CASE> --license ./license.forensight --lab

# macOS (on this host)
cd "/Users/priyanshu/Desktop/Forensic Tool/ForenSight" && \
sudo /usr/local/share/dotnet/dotnet src/ForenSight.Cli/bin/Release/net8.0/triage.dll scan \
  --module macos.artifacts.lab --target / --output ~/Desktop/ForenSight-Reports/<name> \
  --case-number <CASE> --license ./dev-license/license.forensight --lab
```

`--case-number` and `--license` are required and have no default. `--target` is NOT a search root —
most modules read fixed OS locations.

## 5. Traps this programme has already paid for

- **A green test suite proves nothing about a collector.** Two defects shipped through tests here: a
  PII exemption placed in a list that only suppresses EMAIL, and a test asserting on a hand-picked
  value that could not have triggered the bug it guarded. Assert at the ENFORCEMENT site.
- **Filter at EMISSION, never while building a lookup map.** `/Users` is itself root-owned; applying
  the Spotlight ownership filter while building the ancestor map would have severed the path chain of
  every user file beneath it. There is a regression test for exactly that.
- **A cap that is being HIT is a truncation artifact, not evidence.** Spotlight resolved only 9,909 of
  49,992 paths because a 50,000-record parse cap was cutting off ancestors. Any location rule built on
  that would have been filtering on where the cap happened to fall.
- **Check overlap before believing a projected count.** A planned rule measured at 635 rows removed
  312 once earlier rules ran first.
- **Do not accept a subagent's numbers.** Verify against the real files.
