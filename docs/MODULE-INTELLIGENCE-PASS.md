# Module Intelligence Pass — live checklist

**If you are a new session: read this file, then read `CLAUDE.md` §"The Forensic Relevance
Standard".** That section is the governing spec for every entry below — the filtering rules, the
exclusion rules, the column-intelligence rules. This file only tracks *what has been done to which
module*. It does not restate the rules.

**Started:** 2026-09-02 · **Order:** Linux → Windows → macOS → cross-platform

## How this pass runs

For each module, in order:

1. **Read** the collector and the sub-artifact it emits. Check `docs/FEATURES-LIVE-TRIAGE.md` /
   `docs/FEATURES-LAB-MODE.md` for its documented behaviour first — do not re-derive it.
2. **Audit against the Standard** — noise it collects that it should not; columns that are cryptic,
   empty, or constant; intelligence it could synthesise and doesn't.
3. **Decide.** A module that already meets the Standard is marked `CLEAN` with one line of evidence
   and left alone. Do not modify for the sake of a diff.
4. **Modify** — filtering, schema, derived columns. Collectors still emit `Severity = null`;
   a `Risk Indicator` is a decoded fact, never a score.
5. **Verify on the real host** where the module is OS-specific — the `CLAUDE.md` Real-Host
   Verification Gate applies in full. A filtering change is exactly the kind that turns a working
   collector into a silently-empty one, and green tests cannot tell those apart.
6. **Test, then commit.** One commit per module. Update this file's row in the same commit.

**No Gateway Review is required** — these are approved modules being refined, not new artifact
families. A genuinely new artifact family still needs its gateway.

**Exclusion policy is hybrid** — see `CLAUDE.md` §2a. Hard-exclude at collection for pure OS
operational noise; classify-and-hide (Gateway #19 `noise_class`) for user-reachable paths where a
suspect could have planted something. Record which one each module got, and why, in its row.

## Status key

| Mark | Meaning |
|---|---|
| ☐ | Not yet reviewed |
| ◐ | Reviewed, changes in progress |
| ☑ | Done — modified, verified, committed |
| ✓ CLEAN | Reviewed, already meets the Standard, deliberately unchanged |

---

## Baseline measurement — real Linux host

`vm-results/linux/full-lab-sweep-report.html` (Ubuntu arm64 VM, Lab sweep, 2026-08-17) is the
evidence base for Phase 1. **36,803 facts.** Volume by sub-artifact:

| Facts | Sub-artifact | Read |
|---:|---|---|
| 10,312 | `analyzers.keywordhash` :: PII Hit | almost certainly hitting system files |
| 5,000 | `linux.artifacts` :: Package History (dpkg/apt) | **pinned at its cap — truncated** |
| 5,000 | `linux.artifacts.lab` :: System Journal (journald) | **pinned at its cap — truncated** |
| 5,000 | `linux.artifacts.lab` :: System Log (syslog/messages) | **pinned at its cap — truncated** |
| 3,557 | `crossplatform.deletedfiles` :: ext4 Journal (Deleted) | |
| 2,522 | `linux.artifacts` :: Auth/Sudo Log | |
| 2,442 | `linux.artifacts` :: Auth / Logons (journald) | |
| 1,515 | `crossplatform.osmetrics` :: Installed Applications | the whole distro |

Eight sub-artifacts carry **~90% of all facts**, and three of them hit their fact cap — the ambient
noise is voluminous enough to crowd out real evidence before the cap is reached. Everything below
~360 facts is plausibly signal already and is a lower priority for this pass.

**`Installed Applications` audit (1,515 rows, all distro-shipped).** Sample: `3cpio`,
`accountsservice`, `acl`, `adduser`, `adwaita-icon-theme`, `alsa-base` — Ubuntu base system, every
one. Violations found:

- `status` — **100% constant** (`install ok installed`). Rule 4C: drop.
- `source` — **100% constant** (`/var/lib/dpkg/status`). Rule 4C: drop; it is already in the
  footprint disclosure, which is where provenance belongs.
- No install time at all. dpkg's `status` file carries none — but `/var/log/dpkg.log` does, and it
  is *already collected* by `LinuxPackageHistoryCollector`.
- No user-intent signal, though the OS maintains one: **`/var/lib/apt/extended_states`** records
  `Auto-Installed: 1` for every package pulled in as a dependency. Packages *not* marked auto are
  exactly the ones a human asked for (`apt-mark showmanual`).

**Decided rule for this artifact** (the worked example in `CLAUDE.md` §2b): keep user-installed
packages, **also** keep pre-installed ones that ship a `/usr/share/applications` desktop entry —
a stock Firefox the suspect browsed in is evidence — and hard-exclude the rest (auto-installed with
no desktop entry: libraries, fonts, icon themes, kernel modules).

---

## Phase 1 — Linux

### `linux.artifacts` — Linux Live

| | Sub-artifact | Collector | Notes |
|---|---|---|---|
| ☐ | Auth/Logons | `LinuxAuthCollector` | wtmp/btmp/utmp, lastlog, auth.log/secure |
| ☐ | Shell History | `LinuxShellHistoryCollector` | bash/zsh/python history |
| ☐ | Persistence | `LinuxPersistenceCollector` | systemd units, cron, rc.local, XDG autostart |
| ☐ | SSH | `LinuxSshCollector` | authorized_keys, known_hosts, identity files |
| ☐ | Package History | `LinuxPackageHistoryCollector` | **known offender — reports distro-shipped packages as installed applications** |
| ☐ | Recent/Mount | `LinuxRecentMountCollector` | recently-used.xbel, fstab, passwd/group |

### `linux.artifacts.lab` — Linux Lab

| | Sub-artifact | Collector | Notes |
|---|---|---|---|
| ☐ | journald | `JournaldCollector` | highest noise risk — ambient system logging |
| ☐ | syslog/messages | `LinuxSyslogCollector` | same |
| ☐ | audit.log | `LinuxAuditCollector` | keep user-attributed events, drop kernel background |

### `linux.containers` / `linux.containers.lab`

| | Sub-artifact | Collector | Notes |
|---|---|---|---|
| ☐ | Docker | `LinuxDockerCollector` | log lines already ruleset-scoped (Gateway #21 amendment) |
| ☐ | Podman (rootful) | `LinuxPodmanCollector` | |
| ☐ | Podman (rootful, full layers) | `LinuxPodmanLabCollector` | |

### Linux paths inside cross-platform modules

| | Where | File | Notes |
|---|---|---|---|
| ☐ | Deleted-file recovery | `LinuxDeletedCollector`, `BtrfsDeletedCollector`, `XfsDeletedCollector` | |
| ☐ | Trash | `RecycleTrashCollector` | Linux branch only |
| ☐ | Live IOC | `LinuxLiveIocCollector` | |
| ◐ | OS metrics — Installed Applications | `LinuxOsMetricsCollector` | **DONE, awaiting real-host verification.** Hard-excludes distro plumbing; adds `install_type` + `installed_on`; drops 2 constant columns |
| ☐ | OS metrics — remaining sub-artifacts | `LinuxOsMetricsCollector` | OS Install Info, Hardware Footprint, USB Device History, Saved Wi-Fi |

---

## Phase 2 — Windows

Not started. Modules: `windows.artifacts`, `windows.artifacts.lab`, `windows.eventlogs`,
`windows.eventlogs.lab`, plus the Windows branches of the cross-platform collectors
(`MftDeletedCollector`, Recycle Bin, Live IOC, OS metrics). Expand this section when Phase 1 closes.

## Phase 3 — macOS

Not started. Modules: `macos.artifacts`, `macos.artifacts.lab`, plus the macOS branches of the
cross-platform collectors (`MacDeletedCollector`, Trash, Live IOC, OS metrics).

## Phase 4 — cross-platform and analyzers

Not started. `crossplatform.browserartifacts`, `crossplatform.filecategory`,
`crossplatform.contentextraction`, `crossplatform.carving`, `crossplatform.encryption`,
`crossplatform.liveioc`, `crossplatform.osmetrics`, `crossplatform.ram`, and the five analyzers.

---

## Blocked — real-host verification

The `CLAUDE.md` Real-Host Verification Gate requires every OS-specific collector to be run on the
real OS before it is reported as done. **Development is happening on macOS, so no Linux change in
this pass has been run on a Linux host.** Each is marked ◐ until it has been.

What must be checked on a real Linux box, per change:

- `crossplatform.osmetrics` :: Installed Applications — run `triage scan --module
  crossplatform.osmetrics`, confirm the package count drops from ~1,500 to ~100-200 **and that the
  survivors are the right ones**: every app in the desktop launcher present, no bare libraries.
  Specifically assert `/var/lib/apt/extended_states` and `/var/lib/dpkg/info/*.list` both resolve —
  if they do not, the filter silently excludes nothing and the bug is invisible. Confirm
  `installed_on` is populated for recently-installed packages.

## Completed

| Module / sub-artifact | Change | Commit |
|---|---|---|
| `crossplatform.osmetrics` :: Installed Applications | Hard-excluded auto-installed packages with no desktop entry (1,515 → ~150 expected). Added `install_type` (User-installed / Pre-installed (launchable)) and `installed_on` from dpkg.log. Renamed `name` → `application`. Dropped `status` and `source`, both 100% constant. | *pending* |
