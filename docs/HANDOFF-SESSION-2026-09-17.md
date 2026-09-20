# Session handoff — 2026-09-17

**Read `docs/NOISE-PROGRAMME-PHASES.md` first — it is the live task list.** This file is only what
that list cannot carry: exact state at handoff and the next action per track.

**Operator constraint: the Windows laptop is unavailable until ~2026-09-21.** No Windows sweep is
possible before then. Everything else can proceed.

## State — everything is committed and pushed

| Branch | Head | State |
|---|---|---|
| `main` | `be2e816` | Linux round two merged and **verified on the real VM** |
| `worktree-agent-ad4813536d2d11b06` | `467508c` | Linux builder — merged into main, nothing outstanding |
| `worktree-agent-a57a36d4580be8831` | `651a2e0` | Windows builder — **7 steps done, step 8 is an UNTESTED wip commit** |

## Linux — round two DONE, verified

`vm-results/linux/verify/full-forensic-sweep-20260916T171929Z/` — **15,413 → 8,937 facts (−42%)**.
auditd 4,920 → 1,190 · ext4 deleted 2,482 → 712 · system journal 782 → 355 · podman 138 → 12 ·
accounts 135 → 14. Defects confirmed on the host: **885 successful SSH logins no longer report
Failed**, sentinel session ids 1,960 → 0, `login_failure` 2 → 20 (D-J2 recall).

**Survival gate passed** after re-seeding (`crossplatform.deletedfiles-20260916T173125Z`): 4/4 planted
deleted files recovered with full paths, 0/4 live controls wrongly reported deleted, all 200 htree
fixtures kept by name inside one burst row. The first check looked empty only because the VM's 512 MB
ext4 journal had **rolled over** — named rows now span 09-13 and 09-16 only.

**Open on Linux (small):** L-CARVE-DUP declined with reason (carving publishes each hit immediately;
a collapsed row would add to the originals — needs buffering or a retract API) · `--carve-free-space-only`
still unmeasured · **the shipped `sidecar/yara/yr` is a macOS binary, so YARA has never run on Linux or
Windows** · `docs/MODULE-INTELLIGENCE-PASS.md` Phase 3 entry not updated.

## Windows — round two build HALF DONE, no sweep possible yet

Analysis is complete and verified: `docs/ANALYSIS-WINDOWS-NOISE-R2.md` (read its
**"Orchestrator verification and decisions"** table — it OVERRIDES the body: W-DIGESTNAME declined,
W-FFLOCAL replaces it, W-INSTALLROOT needs the user-root guard, W-BULKCREATE is non-user roots only).

**Done and committed (7 defect steps):** browser double-store (cross-OS: Windows Cookies 1,919×2,
Linux 99×2) · compressed-IPv6 false hits (6,426 of 6,502 IP hits) · USN burst counts (27,029 claimed
vs 951 distinct) · OCR-not-provisioned rows (8,211 → one per root) · RDP Sessions relabelled and
merged (784 → 204 episodes) · MountedDevices UTF-16LE decode (146 false MACs) · deleted-record
Hide/Drop disclosure + unlocated summary row.

**Not done (7 rule steps):** `651a2e0` is an **untested wip** of W-FFLOCAL — build it, test it, prove
the guard test fails without it, then amend. Then W-REWRITE · W-BROWSERINT · W-INSTALLROOT (guarded) ·
W-BULKCREATE (non-user roots) · Document Content rules (W-VENDORROOT, W-INSTALLROOT, `\windows\logs\`) ·
Amcache/Shimcache Authenticode fields (fields only, no filtering).

**W11, when the laptop is back:** merge the branch → re-publish `win-x64` (Debug, self-contained) →
push with **`COPYFILE_DISABLE=1 tar`** (last push left 20 `._*` files that became deleted-file rows) →
**push `sidecar/ocr/windows-x64` + `sidecar/ocr/tessdata`, which were never on the laptop, so OCR has
never run there** → re-sweep **attached** (a detached process dies with the SSH session) → survival
gate per §6 of the analysis → W-CLEANUP (keep `out\ram\RAM-X64-002`, the operator's Volatility dump).

## macOS — Phase M not started, and it needs only this Mac

The obvious next track while Windows is unavailable: re-sweep this Mac, confirm rounds 4–5 held, then
**measure what the 2.33 GB NSRL known-good hashset actually suppresses — nobody ever has.**

## Machine + environment notes

- Linux VM `ssh priyanshu@172.16.247.129`, passwordless sudo, repo at `~/ForenSight`, sidecar at
  `~/sidecar` (has OCR arm64 + tessdata). Push with `tools/vm-seed/push-to-linux-vm.sh`; sweep with
  `tools/vm-seed/verify-linux-module.sh full-forensic-sweep --lab --content-extraction --encryption-file-triage --sidecar /home/priyanshu/sidecar`.
- Windows laptop `ssh -l "manisha malik" <ip>`, `C:\ForenSight`. **The IP moves** — 172.20.10.3 was the
  laptop, then became this Mac (2026-09-21); it was at 172.20.10.2 then. Identify it by MAC
  `3c:21:9c:17:70:96` via a /28 ping sweep + `arp -a`. Default shell is `cmd.exe`, but **use
  `powershell -NoProfile -Command` for anything non-trivial**: chaining cmd with `&` and `2>nul` over
  ssh silently swallowed a `dir` and made an intact `C:\ForenSight` look deleted.
- **This Mac's disk was 100% full.** Freed 6.8 GB by deleting two old `.lime` RAM test images from
  `vm-results/linux/verify/` (hashes kept). ~7 GB free at handoff — watch it before any sweep.
- Two tests fail for environmental reasons, not regressions: the Spotlight parser tests read this
  Mac's live index, and `RamAcquisitionCliIntegrityTests` trips on other processes' temp entries under
  concurrent load. Suite otherwise 3,074 passed.
- **Operator rules in force:** agents may use their own branches and push them; the orchestrator
  verifies every number itself, merges to `main` and pushes. Never force-push. A subagent will (rightly)
  refuse a push instruction that arrives from another agent.
