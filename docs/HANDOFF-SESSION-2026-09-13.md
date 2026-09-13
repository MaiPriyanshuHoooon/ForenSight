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

## State at handoff (updated after the Linux defects closed)

**Working tree clean.** Latest commits: `35f9fac` `bd559f9` `d81b5e2` `25f7a33` `f1eb3c1` `d2688e7`.
Full suite **3,024 passed, 0 failed** (run alone — see the ForensicIntegrity trap below).

**Linux defects D1–D5: DONE and real-host verified** on `vm-results/linux/verify/full-sweep-defects-20260913T174407Z/`
(15,413 facts): auditd 491 → 4,920 from reading `audit.log.1`; YARA wrong-arch now disclosed loudly;
one bad cookie expiry no longer loses the profile (152 → 198); runner counters parse both JSON shapes;
143 kernel threads dropped (Process Snapshot 564 → 139, one row per pid).

**In flight:** a Fable agent was reasoning over that 15,413-fact sweep for Linux round two (L8). If
its result is not in `docs/`, it was lost with the session — **re-run it**. auditd (4,920) is now the
largest artifact and has never been through §1a at this volume; much of auditd and journald auth is
the operator's own Mac SSHing in (`172.16.247.1`) — quantify it, never filter real remote logins.

**Windows — resume at W9.** The laptop's latest exhibit (`C:\ForenSight\out\W3\W3-VERIFY`, 102,947
facts) was produced by a binary that PREDATES `e603b1c`, so its Process Snapshot/Network Connections
are still doubled, and it predates the D2/D3 fixes. Next: re-publish `win-x64`, push, re-sweep
**attached**, pull `facts.json` + `footprint.json` to `vm-results/windows/verify/`, then Fable round
two (W8). The host stopped answering at `172.20.10.3` at handoff — the phone hotspot may have handed
it a new address: `arp -a | grep 172.20.10` from the Mac, and look for MAC `3c:21:9c:17:70:96`.

**Known open items** (all in the phases doc): arm64 `yr` for the Linux sidecar; ~17 other unguarded
`FromUnixTimeSeconds` calls; audit/syslog 20,000-line per-file cap; `.gz` rotations not decompressed;
W-FINDING-2 (74% of Windows deleted records unplaceable — a recall problem); Phase M (macOS) not started.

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
