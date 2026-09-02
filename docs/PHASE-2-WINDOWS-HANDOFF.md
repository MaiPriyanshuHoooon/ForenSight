# Phase 2 — Windows: start here

**Read this first, then `CLAUDE.md` §"The Forensic Relevance Standard" (§2, §2a, §2b, §2c, §3, §4),
then `docs/MODULE-INTELLIGENCE-PASS.md` for the checklist and what Phase 1 already did.**

## What this work is

We are walking every module, one OS at a time, applying the Forensic Relevance Standard in
`CLAUDE.md`: surface user intent and attacker execution, aggressively filter ambient OS noise, give
columns plain-language names, add derived intelligence, and drop columns that are empty or constant.

**No Gateway Review is needed.** These are approved modules being refined, not new artifact families.

Order: **Linux ✅ done → Windows (this phase) → macOS → cross-platform/analyzers.**

## Phase 1 result, for calibration

Full Lab sweep on a real Ubuntu 26.04 host, before and after:

| | Before | After |
|---|---:|---:|
| **Total facts** | **65,361** | **18,379** (−72%) |
| System Journal (journald) | 18,315 | 933 |
| Auth / Logons (journald) | 15,446 | 6,199 |
| Audit Log (auditd) | 12,130 | 6,329 |
| Auth/Sudo Log | 5,435 | 0 (deduped into journald) |
| Document Content | 4,825 | 236 |
| Installed Applications | 1,570 | 88 |
| **OCR runs** | **1,348** | **50** |

Evidence was re-verified on the host after every change and never lost.

## The Windows baseline — measured, not guessed

`/Volumes/exFAT/windows-test-2026-09-01/facts.json` (Windows 11 Pro ARM64, 2026-09-01).
**683,569 facts across 55 sub-artifacts — 37× the post-pass Linux number.**

| Facts | Sub-artifact | Share |
|---:|---|---:|
| 310,672 | `windows.artifacts.lab` :: File Activity Timeline | 45% |
| 200,000 | `crossplatform.deletedfiles` :: NTFS $MFT (Deleted) | 29% |
| 165,837 | `windows.artifacts.lab` :: NTFS $UsnJrnl | 24% |
| 3,493 | `windows.eventlogs.lab` :: Event Record | |
| 1,032 | `crossplatform.liveioc` :: Persistence (Live Snapshot) | |
| 825 | `analyzers.keywordhash` :: PII Hit | |
| 332 | `windows.artifacts` :: Shimcache | |
| 274 | `windows.artifacts` :: Amcache | |
| 268 | `windows.artifacts` :: Prefetch | |
| 238 | `windows.artifacts` :: Scheduled Tasks | |

**Three sub-artifacts carry 676,509 of 683,569 — 99%.** That is the whole phase. Everything below
~1,000 is probably signal already; check it, don't grind on it.

Note `NTFS $MFT (Deleted)` sits at **exactly 200,000** — that is a cap, so the true volume is higher
and the artifact is truncated. Find the cap before assuming 200,000 is the real number.

## Suggested order

1. **File Activity Timeline** (310,672) — the largest single artifact in the product.
2. **NTFS $MFT (Deleted)** (200,000, capped).
3. **NTFS $UsnJrnl** (165,837).
4. **Event Record** (3,493) — Windows' journald equivalent; expect the same producer/message split.
5. **Persistence (Live Snapshot)** (1,032), then Shimcache / Amcache / Prefetch / Scheduled Tasks —
   these are the highest-value user-execution artifacts and are probably already close.

Ask of each: *would an investigator call this one event or several, and does this row answer
who/what/when/where/why-suspicious?*

## What Phase 1 learned that will apply again

- **Duplication between artifacts is the biggest single win.** journald and auth.log carried the same
  events in two formats (−15,446); the Lab journal repeated the Live auth collector's records
  (−15,446 more). On Windows, check whether **File Activity Timeline, $MFT and $UsnJrnl overlap** —
  three views of NTFS metadata is exactly that shape. Measure the overlap before touching anything.
- **Aggregate multi-record events** (`CLAUDE.md` §2c). auditd split one login across 3–10 rows.
  $UsnJrnl is the same shape: many reason-flag records per file operation.
- **Stock-OS path exclusions already exist** — `SystemPathExclusions` in `Modules/common/`, with a
  Windows branch already written (`\windows\winsxs\`, `\windows\system32\`, `\windows\installer\`,
  `\programdata\package cache\`, …). Extend that; do not start a new list.
- **The report drops constant and all-empty columns generically now.** Don't hardcode column lists;
  if a column is constant it already disappears and is stated once under the table.
- **A field reporting what it exists to report is not a finding** — the PII engine now has a pairwise
  field/type exemption (`FieldDeclaredKind` in `KeywordHashAnalyzerModule`). Windows will need
  entries for its own address/hash-bearing fields.
- **Reason per artifact; do not pattern-match.** The Installed Applications rule kept pre-installed
  apps that ship a desktop entry, because a stock browser the suspect used is still evidence.

## The verification gate — non-negotiable

`CLAUDE.md` §"Real-Host Verification Gate": a filtering change is exactly the kind that turns a
working collector into a silently empty one, and **a passing test suite cannot tell those apart.**

Every finding in this pass that mattered came from reading real output, not from tests:

- auditd's `res=success'` trailing quote meant **every** outcome was null — tests green.
- The sudo PAM triplet shares a **pid**, not a user — keying on user merged 156 rows instead of 1,379.
- A `SYSCALL` record supports an ambient event rather than rescuing it — the first fix kept all 1,301
  AppArmor profile loads, tests green.
- `audit_key` contamination survived the first fix because the file is read as UTF-8 and the control
  byte is already U+FFFD by then.

**So: run it on the real host, read the actual rows, and prove the evidence survived.**

### Runner

```bash
tools/vm-seed/verify-linux-module.sh <module-id|template> [extra triage args]
```

Pushes → rebuilds on the VM → runs elevated against the real host → prints per-sub-artifact fact
counts → opens the report. Deletes the previous report for that module so stale browser tabs cannot
be mistaken for current output. Accepts a comma-separated module list, or a template name
(`full-forensic-sweep`, `quick-triage`, `usb-device-focus`).

**This script is Linux-only.** Windows needs an equivalent — `tools/vm-seed/push-to-vm.sh` already
exists for it (tar-over-ssh; the VM has no rsync). Write `verify-windows-module.sh` first, modelled
on the Linux one, and keep the fact-count print and the stale-report cleanup.

### The VMs

| | |
|---|---|
| **Linux** | Ubuntu 26.04 arm64, VMware Fusion. `priyanshu@172.16.247.129`, key SSH, passwordless sudo. Repo at `/home/priyanshu/ForenSight`, licence at `dev-license/license.forensight`. |
| **Windows** | Windows 11 Pro ARM64 10.0.26100, 4 GB RAM. `Priyanshu@172.16.247.128`, key SSH, Administrators. **No .NET** — it runs the published self-contained binary only, so publish and copy rather than `dotnet run`. See `docs/WINDOWS-VM-PROGRESS.md`. |

The Windows VM's documented IP (`172.16.247.128`) is on the same NAT subnet as Linux's. DHCP may have
moved it — sweep `172.16.247.0/24` and check ARP if SSH times out. A running `vmware-vmx` process is
**not** proof the guest is on the network; the guest MAC needs an ARP entry.

## Working rules for this pass

- **One module per commit**, with the real-host numbers in the message.
- Update `docs/MODULE-INTELLIGENCE-PASS.md` in the same commit.
- Show the generated report after each change (the runner opens it).
- Standing permission to commit tested work; never push.
- Mark a module `✓ CLEAN` and move on if it already meets the Standard — do not modify for a diff.
- Facts dropped at collection must be **counted and disclosed** in the footprint log, naming what was
  skipped and how to get it back. Never silent.

## Commits from Phase 1, for reference

`541aadf` installed applications · `cd06afc` journald auth dedup · `357e250` journald/syslog message
rules · `3232c1f` auditd + sudo aggregation · `a04a858` audit schema order · `f76f1f1` content
extraction exclusions · `c94409a` Document Text split · `1a8aa28` report column order ·
`d1452d0` constant-column drop · `133817c` PII pairwise exemption · `dff56cf` audit ambient +
Podman split
