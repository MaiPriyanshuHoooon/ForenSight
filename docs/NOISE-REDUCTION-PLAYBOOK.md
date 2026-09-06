# The noise-reduction playbook — how the Windows pass was actually run

**Written 2026-09-06, from the Windows pass.** That pass took the report an examiner reads from
**683,569 facts → 22,376 visible rows → 6,091**, with zero user evidence lost, across three rounds.
This file is the process, so the Linux and macOS passes are a repeat rather than a re-invention.

**Read with:** `CLAUDE.md` "The Forensic Relevance Standard" (§2, §2a, §2b, §2c, §4) — that is the
*doctrine*. This is the *procedure*. `docs/PLAN-SYSTEM-NOISE-FILTERING.md` is the worked example:
§§3–5 round one, §6 round two, §7 round three.

---

## 0. Who does what

| Role | Who | Deliverable |
|---|---|---|
| **Plan** | **Fable 5**, one background agent | A new numbered section appended to `docs/PLAN-SYSTEM-NOISE-FILTERING.md`, measured against a real sweep |
| **Build** | **Sonnet** (`collector-dev`), one background agent | One commit per step, tests, docs updated |
| **Verify + decide** | The main session | Real-host sweep, survival gate, the calls a subagent must not make alone |

This split is deliberate. The planner has no stake in the plan being easy to build, and the builder
has no stake in the plan being right — so the builder is *required* to push back, and did: on the
Windows pass it rejected two of the plan's own proposals outright (see §4).

Neither agent runs the VM script. One sweep at a time, owned by the main session, or results get
deleted underneath you.

---

## 1. Get a real baseline first. Never plan against a fixture.

```bash
export DOTNET_SYSTEM_NET_DISABLEIPV6=1          # or every dotnet command hangs on NuGet restore
tools/vm-seed/verify-linux-module.sh full-forensic-sweep --lab
```

**Preserve it before anything else** — the verify runner deletes `verify/full-forensic-sweep-*`
before it pulls, and `vm-results/` is gitignored, so a baseline lives exactly one sweep unless you
move it:

```bash
cp -R vm-results/<os>/verify/full-forensic-sweep-<stamp> vm-results/<os>/baseline-<stamp>
```

Every number in the plan, in every commit message and in every code comment comes from
`python3` over that `facts.json`. A number nobody computed is a number nobody can defend.

---

## 2. The planning prompt — what made Fable 5's output usable

Give it, verbatim: the doctrine sections of `CLAUDE.md`; the existing plan §§3–7; the baseline path
and its fact count; the current visible/hidden split per artifact; and the list of files whose
mechanisms it must reuse rather than duplicate. Then demand, **per artifact**:

1. **Measured composition** — what the rows actually are, broken down by whatever discriminates
   (path prefix, event id, field value), with counts, and show the python.
2. **Which mechanism, and why** — hard-exclude / classify-and-hide / aggregate, decided by §2a's
   dividing question: *could a suspect have put something here?*
3. **What must SURVIVE, named, with its count.** The rows the rule could wrongly eat. This is the
   most important paragraph in each proposal and the one to read first.
4. **Projected before/after, computed by replaying the proposed rule over `facts.json`** — not an
   estimate.

And tell it explicitly: **do not write implementation code**, and flag anything that is a *defect*
rather than noise. On Windows that last instruction is what surfaced the OpenSSH misclassification
and the Shimcache parser bug — the two most valuable findings of the round, neither of them a
filtering change.

---

## 3. The build prompt — what made Sonnet's output safe

Beyond the obvious (build clean, suite green and not lower than baseline, one commit per step):

- **Name the riskiest steps and gate them behind a premise check.** "Before writing any code for
  step N, trace the field it rests on and answer whether X can be true for a malicious row." Then:
  *if the premise does not hold, do not build it as written — report and propose the correction.*
- **Require the survival assertion in every test.** "The most important assertion is what survives."
- **Forbid the VM script** and say why.
- **State the pre-existing failures** so the agent does not chase them (`npm test` has one).
- Remind it: any `noise-rules.json` rule touching a user-reachable path needs `"sub"` scoping.

---

## 4. The rules the Windows pass learned the hard way

Each of these cost a round to discover. Apply them from step one on Linux and macOS.

**Reject the obvious rule when the data says so.** Three times the textbook answer was wrong:
- *Hide logons by TYPE* (standard DFIR advice) — on the real host all 1,076 type-3 rows were the
  human's own SSH sessions. The test is the PRINCIPAL, not the type.
- *Flag rare executables* (SANS LFO) — 291 of 487 distinct binaries appeared exactly once, so
  rarity fires on 60% of them and means nothing without a fleet baseline. Stack CORROBORATION.
- *Keep only manually-installed packages* — a pre-installed app the suspect USED is evidence
  (`CLAUDE.md` §2b).

**Prefer a signal the OS already maintains** over a hand-built list. apt's auto-installed marker,
freedesktop desktop entries, Windows' own Logon ID, `ScriptBlockId`/`MessageNumber`. A denylist of
names rots and is distro-specific. Two drafts of a bare-language-code regex were thrown out on
Windows after matching the registry hives `SAM`/`BBI` and then the word `go`.

**Aggregate before you filter (§2c).** Merging is free evidence: 866 PowerShell fragments became 102
readable scripts, 3,314 logon rows became 517 shapes. Ask *would an investigator call this one event
or several?*

**A count going down is the easy half.** Every round ends with a survival gate, not a total.

**Two of the plan's own proposals were wrong.** Both were caught by the premise check, and both
would have hidden real evidence:
- A rule resting on `binary_path_outside_system_dirs == False` — that field tests only the *whole*
  `\Windows` tree, so a service at `C:\Windows\Temp\evil.exe` reads `False`.
- A `\Microsoft\` task-name check that was a plain `StartsWith`, which
  `\Microsoft\Windows \Defender\evil` (trailing space) satisfies.

**Declining is a valid outcome.** `.mof` (WMI persistence) and `.dat` (`wallet.dat`) were both
proposed as noise extensions and both refused. A step not built for a stated reason beats a step
built and quietly wrong.

**Never classify a parser defect as noise.** 194 Shimcache rows held an undecoded blob in the path
column. Hiding them would have buried a decoding bug; they got fixed instead.

---

## 5. The survival gate — the step that decides the round

Before anything is called done, replay the new `facts.json` in python and prove, **by name and
count**, that each of these is still present *and still visible*:

- **Seeded attack artifacts** — every planted binary, task, service and account.
- **User documents** in each metadata walk. Compare the *set* before and after, not the count:
  `lost: []` is the assertion. Chase every row that changed, and be able to name why.
- **The negative-space evidence** — failed logons, unlocated deleted records, encrypted containers.
- **Anything a rule you just wrote could have eaten**, named in the plan's own §"what must survive".

If the host cannot exercise a constraint — the Windows host had zero 4625 failed logons — say so
plainly and point at the unit test that covers it instead. **A sweep cannot verify a rule against
data the host does not contain**, and reading it as if it could is the exact failure the Real-Host
Verification Gate exists to stop.

---

## 6. Record it

- `docs/PLAN-SYSTEM-NOISE-FILTERING.md` — mark each step BUILT with its measured result.
- `docs/<OS>-VM-PROGRESS.md` — one entry per round: sweep path, before/after table, the survival
  gate, every defect found, and every proposal declined with its reason.
- `docs/MODULE-INTELLIGENCE-PASS.md` — the per-module checklist.
- Commit messages carry the measured before/after and the *why*, not the what.

---

## 7. What is different about Linux and macOS

- **Steps 6 and 7 are already OS-agnostic** (`ProcessLineage`, `FrequencyStacker`) — do not rebuild.
- `NoiseClassifier`, `noise-rules.json` (with `os` and `sub` scoping), `MetadataNoiseRules` and the
  `ServicingArtifactFilter.Tally` disclosure pattern are all cross-OS. Extend, do not fork.
- **The Linux round-one equivalents are steps 1–5 only.** The installed-applications case
  (`CLAUDE.md` §2b) and the auditd/sudo aggregation case (§2c) are already documented from Linux and
  are the template for the rest of it.
- **macOS has never been measured on a real Mac.** Phase 3 starts with a baseline sweep and nothing
  else — and see `CLAUDE.md`'s System/Data volume split before trusting a single path.
