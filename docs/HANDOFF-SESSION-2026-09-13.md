# Session handoff — 2026-09-13

Written because the previous session ran out of context. **Read `docs/NOISE-PROGRAMME-PHASES.md`
first — it is the live task list and the authority on what is done.** This file is only what that
list cannot carry: the machine access, the traps, and the work in flight at the moment of handoff.

## The three-role split the operator wants

| Role | Model | Does |
|---|---|---|
| Orchestrator | **Opus 5** (you) | drives, verifies every number itself, commits |
| Reasoning / planning | **Fable** | reads a real sweep, proposes rules with measured counts. Writes no code |
| Coding | **Sonnet** | implements approved rules. Does not decide what to build |

Linux and Windows are **separate parallel tracks** and get separate agents.

**Do not trust a subagent's numbers.** Verified failures this session: one agent reported "0 failed"
when the suite was not green, and stashed the working tree mid-run; a Fable agent's counts were close
but not exact. Always recompute against the files yourself before committing.

## Machine access

**Linux VM** — `ssh priyanshu@172.16.247.129`, passwordless sudo, .NET 8 installed, repo at
`~/ForenSight`. Push with `tools/vm-seed/push-to-linux-vm.sh`, build there, scan with output under
**`/home/priyanshu/...`, never `/tmp`** — `/tmp` is a 1.7 GB tmpfs and carving filled it, killing a
run and losing its footprint log.

**Windows** — a REAL personal laptop, not a VM. `ssh -l "manisha malik" 172.20.10.3` (note the space
in the username; key auth is installed, session is `Admin=True`). Windows 11 x64 build 26200, 7.8 GB
RAM. Tool lives at `C:\ForenSight` (`bin\`, `sidecar\`, `license.forensight`).

**THE WINDOWS TRAP THAT COST THREE RUNS:** Windows OpenSSH puts each session in a job object, so a
detached child (`Start-Process`, `nohup`) is **killed when the SSH connection closes**. Every scan
must run **attached**, in a held-open foreground SSH command. It always died at "Collecting: OS
Artifacts" with empty logs and no output, which looks like a crash and is not.

Other Windows notes: default shell is `cmd.exe`, so wrap anything PowerShell in
`powershell -NoProfile -Command "..."`. The laptop sleeps — `powercfg /change standby-timeout-ac 0`.
No .NET on it: publish `-c Debug -r win-x64 --self-contained` (Release trips the anchor guard) and
`tar` it over. `license issue-dev` on a remote host is blocked by the permission classifier — the
operator must run that one command themselves.

## Work IN FLIGHT at handoff — verify before trusting

Two background agents were still running. **Check `git status` for uncommitted changes and verify
them before committing anything.**

1. **Sonnet, five Linux defects** (D1–D5 in the phases doc). Had already edited
   `LinuxAuditCollector.cs`, `LinuxSyslogCollector.cs`, `LinuxTextLogReader.cs`, `YaraRunner.cs`,
   `BrowserSqliteAcquisition.cs`, `FirefoxBrowserCollector.cs` and a test. **Nothing verified, nothing
   committed.** Re-run the suite, then re-sweep the VM and confirm each fix actually fired — D1 in
   particular should make `Audit Log (auditd)` jump from ~491 to thousands once `audit.log.1` is read.
2. **Fable, Linux round-two reasoning** over `vm-results/linux/verify/full-sweep-verify-test/`
   (11,848 facts). It writes no files — its analysis comes back as text; write it to
   `docs/ANALYSIS-LINUX-NOISE-ROUND2.md` yourself, after re-verifying its counts.

## Traps this session paid for — do not re-learn these

- **A test that cannot fail is worse than no test.** Prove every guard test catches its bug by
  reverting the fix and watching it fail. Done for the double-store fix (567 duplicated pids).
- **The ForensicIntegrity suite fails spuriously under load** — those tests scan the shared OS temp
  dir for new entries, so any concurrent `dotnet`/MSBuild trips them. Re-run that filter ALONE before
  calling anything a regression. Alone it is 123/123.
- **`facts.json` is sometimes a JSON array and sometimes JSON Lines.** Parse both.
- **Overlap is real.** Measure rules sequentially; a rule measured at 635 rows removed 312 once
  earlier rules ran.
- **Filter on a signal the OS maintains about the OBJECT or the ACTOR — never the WRITER, never a
  path denylist** (CLAUDE.md §1b). Proved again this session: the declined SDK extension denylist
  would have reached 25,701 rows; the native `W-VENDORROOT` signal reached 30,154 and needs no
  maintenance.

## What is verified, on real hosts

- **Linux round one**: 16,321 → 11,848 facts. Carving output 5.48 GB → 1.82 GB.
- **Windows round one**: File Activity Timeline 94,421 → **51,737** (projected 51,725); $UsnJrnl
  30,256 → 19,349. Document Content, PII and Regex hits now present.
- **x64 RAM capture** proven end to end (`64c5352`); a dump is deliberately left at
  `C:\ForenSight\out\ram\RAM-X64-002\` for the operator's Volatility work — **do not delete it.**

## Next, in order

1. Verify + commit the Linux defect fixes; re-sweep the VM.
2. Write up and act on Fable's Linux round-two analysis.
3. **W9** — re-push the Windows binary (it predates `e603b1c`, so `Process Snapshot 426` /
   `Network Connections 112` are still doubled in the current exhibit) and re-sweep.
4. **W8** — Fable round two over the Windows sweep.
5. **Phase M (macOS)** has not started: re-sweep, then measure what the 2.33 GB NSRL known-good
   hashset actually suppresses. Nobody has ever measured it.
6. **W-CLEANUP** — remove `C:\ForenSight` from the operator's laptop when done (keep the RAM dump
   until they say otherwise). The Ed25519 provisioning seed has already been deleted.
