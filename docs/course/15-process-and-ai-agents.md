# 15 — Working with AI agents & engineering process

ForenSight has 702 commits between its first commit on 2026-07-15 ("Planning") and the `v0.9.5` tag
on 2026-09-28. It has 19 collector modules, 5 analyzers, a GUI, a CLI, an HTML report, offline
licensing, and an xUnit suite of over 3,500 tests. It was built by **one developer orchestrating AI
agents**. The main Claude Code session planned, dispatched, verified and merged. Specialist
subagents designed, coded, tested, reviewed and audited. Here is one day of that loop, 2026-09-28.
A reviewer found that a new NTFS directory walk would read **freed index blocks**. A security audit
found that cancelling a scan left a **child process running**. A second review found that sorting
facts by module-id **prefix** let completion order leak into `facts.json`. Then a real Windows VM
run found a regression that every test had passed: 2,648 of 5,270 file hashes failing because of
unaligned reads. None of those were caught by the agent that wrote the code. This chapter is about the
process that caught them: what it was, why each step exists, what it cost, and what you should copy
or change on your next project.



## Learning goals

After this chapter you can:

- Explain the Gateway Rule, and why "no code until the design is approved" works especially well with AI agents.
- Describe the agent roster and why roles are split by *judgment* versus *production*, and by model cost.
- Run the loop: plan → build → test → review → audit → real-host verify → commit. Say what each stage catches that the others miss.
- Use worktree/branch isolation to run agents in parallel without them destroying each other's work.
- Write a handoff document that lets a brand-new session relaunch every agent with no lost context.
- Recognise the failure modes of AI-built software: confident "done", tests that cannot fail, and plans against fixtures. Know the countermeasures.
- Apply a reusable playbook to your next project.

## Prerequisites

- [Chapter 0 — Orientation](00-orientation.md) for the project timeline.
- [Chapter 12 — Testing & verification](12-testing-and-verification.md), especially the Real-Host Verification Gate.
- It helps to have read one gateway document in `docs/decisions/` end to end (for example `docs/decisions/licensing.md`).

---

## Theory, basic → advanced

### 1. What an "agent" is here

In Claude Code, the **main session** is a conversation with a model that can use tools: read and
write files, run shell commands, search the web. A **subagent** is a separate conversation launched by
the main session with its own prompt, its own model and its own tool set. It works on its own and
returns one report. Subagents are defined as Markdown files in `.claude/agents/`, each with YAML
frontmatter (`name`, `description`, `model`, `tools`) and a body that serves as the agent's
standing instructions.

Three properties shape everything that follows:

1. **A subagent starts cold.** It knows only its prompt, its definition file and `CLAUDE.md`. Anything else it must re-read. That costs tokens, but it also means the agent has no attachment to earlier decisions.
2. **A subagent's report is not evidence.** "All tests pass, verified on the host" is a *claim*. The orchestrator has to reproduce anything that matters.
3. **A subagent lives inside its session.** When the chat ends, it is gone. You can *resume* it within a session (`SendMessage` keeps its context), but across sessions you can only *relaunch* it from a written brief.

### 2. Why governance matters more with agents

A human developer who does not understand a requirement usually asks. A language model usually
*proceeds*, confidently, and produces something plausible. The cheapest place to catch a wrong
design is before any code exists. The project's founding document, `Planning.md`, says so in its
first rule (§0.1, "The Mandatory Gateway Architectural Gate"):

> You are strictly **FORBIDDEN** from generating implementation code blocks, scripts, or final
> execution workflows out-of-the-box. For **every** module or requested feature, strictly follow
> this loop:

1. Analyse the industry standard (Magnet OUTRIDER, KAPE, Velociraptor, FTK, EnCase).
2. Analyse the open-source baseline (UAC, AutoMacTC, AVML, WinPmem, EZ tools).
3. Cross-reference **Magnet OUTRIDER** specifically. It is the closest analog and carries the most weight.
4. Propose 2-3 options with one explicit "Recommended Option".
5. Stop, and append a fixed phrase asking for approval.

This is an *architecture decision record* process: the same idea as ADRs or RFCs in large
engineering organisations, made mandatory. It forces the research to happen before the typing, and
it gives the human one clear decision point per module. It also produces a durable artifact. There are 41
review files in `docs/decisions/`, including amendments and **declined** proposals (browser/network
temporal correlation, and snapshot creation for QuickLook thumbnails). Any later session can check
whether a question has already been settled.

### 3. Separate the maker from the checker

The oldest idea in quality engineering is that the person who made something should not be the one
who signs it off. With agents, this is cheap to do properly, because every checker is a fresh context
with no stake in the code:

| Stage | Question it answers | Why the author can't answer it |
|---|---|---|
| **Test** | Does it do what the spec says, on synthetic data? | Authors test the path they wrote |
| **Review** | Is it correct and simple? Is anything re-implemented that already exists? | Authors cannot see their own assumptions |
| **Audit** | Does it write to the target, mutate a timestamp, leak, or inject? | Needs an adversarial mindset |
| **Real-host verify** | Does it reach real data on a real OS? | Needs a machine, not a model |

### 4. Parallelism without collisions

Two agents editing the same working tree will overwrite each other's files, or commit each other's
half-finished changes. **Git worktrees** give each agent its own checkout of the same repository, on
its own branch, sharing one `.git` object store. The orchestrator merges the branches in a planned
order. This is how the 0.9.5 work ran: branches `wip/ntfs-dir-walk`, `wip/parallel-scan`,
`wip/vmmap-parallel`, `wip/mft-bulk-read` and `wip/integrity-fixes` were merged into
`release/0.9.5`, and `release/0.9.5` fast-forwarded to `main`. The remote still carries two
`worktree-agent-*` branches from the harness's automatic isolation.

### 5. Context is a budget

Every file an agent reads costs tokens and fills its context. Every report it returns fills the
orchestrator's context. Long sessions degrade, because early details get compressed or lost. So the
workflow periodically **checkpoints to disk** and starts a fresh session: a handoff document, then
`/clear`. It also splits models by task class for cost. In the project's directive of 2026-07-30
(`docs/agent-map.md`), design goes to the planner model, *all coding* to Sonnet, and *testing,
review and audit* to Opus, because "the Opus *gates* are where the real value landed (they caught 5
blocking defects Sonnet-class coding would have shipped)".

### 6. The advanced failure modes

These are the ways agent-built software fails, roughly in order of how expensive they were here:

- **Correct-but-empty is indistinguishable from broken.** A forensic collector that degrades to "nothing found" on any error passes every test when it reads the wrong path. `FsEventsCollector` read `/.fseventsd` (`806e86d`, 2026-07-30), a path that does not exist on any Catalina-or-later Mac. It returned zero facts on every modern Mac for a week and passed test-engineer, code-reviewer and security-auditor.
- **Tests that cannot fail.** A test double more forgiving than reality, such as a stream that accepts any read offset, passes code that real hardware rejects.
- **Planning against fixtures.** A plan whose numbers come from a synthetic dataset optimises for the fixture.
- **Instructions that drift.** The same fact recorded in three documents goes out of date in two of them. Examples here: the assembly named `triage` versus `forensight`, and a manual claiming a self-hash that the gateway refined away.
- **Silent scope narrowing.** An agent that cannot test something on the VM quietly drops it. The project's memory rule: *"Do not narrow a feature to what the VM can prove. Narrowing scope is the user's call."*

---

## In ForenSight: the practical story

### The roster

`.claude/agents/` holds twelve definitions. The model in each file's frontmatter, and its job:

| Agent | Frontmatter model | Job |
|---|---|---|
| `gateway-researcher` | opus (planner runs used `model: fable`) | §0.1 gateway reviews: industry → OSS → OUTRIDER → options → stop |
| `core-backend` | opus | registry, store, `ScanRunner`, CLI plumbing |
| `collector-dev` | sonnet | per-OS collectors, facts only |
| `analyzer-dev` | sonnet | scoring, PII, hashes |
| `heavy-modules` | opus | the separately gated high-risk modules (RAM, encryption, licensing) |
| `desktop-gui` | sonnet | Avalonia screens |
| `report-frontend` | sonnet | Vite single-file report |
| `perf-engineer` | sonnet | benchmarks, parallelism |
| `test-engineer` | sonnet | xUnit + forensic-integrity tests |
| `code-reviewer` | opus | correctness + over-engineering |
| `security-auditor` | opus | writes, timestamps, injection, leaks, footprint |
| `git-ops` | haiku | commit/push only on instruction |

Note the drift, because it is instructive. `docs/agent-map.md`'s authoritative directive says *all
coding on Sonnet and testing on Opus*, while several frontmatter files still say otherwise
(`core-backend` and `heavy-modules` are opus; `test-engineer` is sonnet). The orchestrator passes
`model:` on each spawn, so the directive wins in practice. The files are stale. A single source of
truth for "which model does what" would have avoided the question.

The auditor's definition is a good example of how much of the project's constraints live in agent
prompts (`.claude/agents/security-auditor.md:9-16`): read-only guarantee, timestamp integrity,
footprint completeness, argument-array process spawns, no logging or network egress, graceful TCC
failures. And, most importantly: *"Integrity/footprint violations are always blocking."*

### The loop, as actually run

```mermaid
flowchart LR
  P[Plan<br/>gateway-researcher / Plan agent] --> H{Operator approves?}
  H -- no --> P
  H -- yes --> B[Build<br/>dev agent on its own branch]
  B --> R0[Show real report to operator]
  R0 --> T[Test<br/>test-engineer]
  T --> CR[Review<br/>code-reviewer]
  CR --> SA[Audit<br/>security-auditor]
  SA -- findings --> B
  SA --> V[Real-host verify<br/>main session, VM / Mac]
  V -- regression --> B
  V --> C[Commit + push<br/>merge to main]
```

A few rules made this loop work:

- **Fixes go back to the same dev agent**, resumed with `SendMessage` so it keeps its context. The user corrected the orchestrator on 2026-09-08 after it handed audit fixes to the planner model: *"fable is just for planning."*
- **Show the real output before the gates.** The build-report-review cadence (memory, 2026-07-30): generate a real scan report and show it to the operator *before* test, review and audit, so a human sees actual facts rather than a description of them.
- **Batch gates across OS tiers**, when one feature spans three OSes. This was accepted with a known trade-off in `docs/agent-map.md`: "later tiers get built on an ungated foundation". The mitigation is that the orchestrator runs `build` plus the full `dotnet test` after every tier.
- **Commit and push on completion** (standing permission since 2026-08-15, pushing since 2026-09-14). Parallel agents commit to their own branches. The orchestrator verifies and merges. There is never a force-push.

### What the gates caught on 2026-09-28

This is one day, from the commit messages. Every item passed the authoring agent's own tests.

| Found by | Defect | Fix |
|---|---|---|
| code-reviewer (brief in handoff 2026-09-27 §4.2) | The `$I30` directory walk read INDX blocks the `$BITMAP` marks as **free**. Stale entries from deleted files could resolve a path to the wrong record. | `26ca6b8`: honour `$BITMAP:$I30`, verify each candidate's `$FILE_NAME` parent, enforce 48-bit references |
| code-reviewer | The walk hand-rolled its own update-sequence **fixup** instead of sharing one. NTFS fixups repeat every **512 bytes** regardless of the physical sector size, and a second copy of that rule is a second chance to get it wrong. | `26ca6b8`: one shared `NtfsFixup` (`src/ForenSight.Modules/common/NtfsFixup.cs:12`) with a fixed 512-byte stride |
| code-reviewer (parallel scan) | `OrderByModule` ranked by id **prefix**, so `windows.artifacts.lab` sorted with `windows.artifacts`. Completion order leaked into `facts.json`, which breaks determinism. | `1e74489`: exact id match only |
| security-auditor | `ProcessRunner` killed a child only on its own timeout. An operator **Cancel/Skip** left the child running, including a RAM acquirer. | `48b9878`: kill the entire tree on any cancellation, and record it in the footprint first |
| security-auditor | Five readers opened target files with a plain `FileStream`, **updating atime** under Linux `relatime`. A disclosure also claimed atime was preserved on macOS, which was false. | `79fa267`: `ReadOnlyOpen` with `O_NOATIME`, and a corrected macOS disclosure |
| **real-host VM run** | A parallel-hashing optimisation (`4daa144`) issued **unaligned tail reads** on the raw volume. Result: "2,622 read back, 2,648 failed", silently. | `141ee16`: whole-cluster aligned reads, plus a test double that *enforces* alignment |
| **real-host CI** (Windows x64 + ARM runners) | A busy `System32` directory spills its index attributes into an `$ATTRIBUTE_LIST`, a shape the fresh VM never had | `2f76e12` |
| CI win-x64 | A footprint-order test raced the scheduler | `3a08807` (and the `v0.9.5` tag moved; see [Chapter 14](14-build-packaging-release.md)) |

Look at the pattern. Review caught **logic** errors against a specification (NTFS on-disk format,
determinism). The audit caught **integrity** errors (a process outliving its cancel, atime). Only
**real hardware** caught the I/O errors, because the test doubles were more forgiving than a Windows
raw volume handle. Each layer caught a different class of defect, and none of them was redundant.

The performance result made the effort worthwhile. On the Windows VM, `osmetrics` went from 97 s to
about 20 s, and a one-file Document Text run from 66 s to 12 s, with identical facts
(`docs/CROSS-OS-PARITY-CHECKLIST.md`, 2026-09-28).

### The Real-Host Verification Gate: the rule that cost the most to learn

`CLAUDE.md` makes it mandatory for every OS-specific collector: run it on the real host, prove it
reached real data, and assert that every candidate path resolves. Its history:

- **FSEvents** (above): a week of silent zeros on every modern Mac.
- **Licensing serial readers** (`f73f458`): on all three OSes, a licence "bound to the stick" was really bound to the laptop, because each reader fell back to another disk ([Chapter 13](13-licensing-and-cryptography.md)).
- **The whole-volume index hang**: the full `$MFT` index was rebuilt up to seven times per scan. It was invisible on a 269k-record VM, and it hung the suite on a CI runner. *"A seized developer workstation looks like the runner, not the VM."*

The Windows noise pass turned this into a procedure (`docs/NOISE-REDUCTION-PLAYBOOK.md`):

- *"Get a real baseline first. Never plan against a fixture."* Every number in a plan comes from `python3` over a real sweep's `facts.json`: "A number nobody computed is a number nobody can defend."
- **The survival gate** (§5). Before a round is done, prove *by name and count* that every seeded attack artifact, user document and piece of negative-space evidence is still present. Compare *sets*, not counts: `lost: []`.
- **Role split** (§0). Fable 5 plans, Sonnet builds, and the main session owns the VM sweep, *"one sweep at a time … or results get deleted underneath you"*. The builder is *required* to push back, and on the Windows pass it "rejected two of the plan's own proposals outright".

### Handoffs that carry agent briefs

There are nine `docs/HANDOFF-SESSION-*.md` files (2026-09-13 through 2026-09-27), plus three topic
handoffs (noise programme, scan-pipeline performance, x64 RAM testing). The format settled into:

1. **Where things stand**, verified at handoff: latest release, what is on `main`, what is on which branch, and which of it is *unverified*.
2. **Measured numbers** motivating the next work, for example the 2026-09-27 table of per-module scan times that motivated 0.9.5.
3. **What to do next, in order**, with pass criteria (e.g. "Pass = no ~60-90 s gap after 'opened RAW volume handle'").
4. **Paste-ready agent briefs**: the full prompt and `subagent_type` for every agent to relaunch.
5. **How to verify on the real hosts**: SSH targets, GUI probe scripts, licence status.
6. **Traps this session hit**, e.g. *"`git stash` on a clean tree saves nothing, and the following `git stash pop` applied an old, unrelated stash."*

Section 4 exists because of a specific frustration. On 2026-09-27 the user found that agents
"died" when he moved to a new chat. The memory rule that followed: *"agents cannot be transferred
between sessions; the only way to 'keep' them is to re-launch them from a written brief."* Brief 4.2
in the 2026-09-27 handoff is the one that produced the freed-INDX-block finding above. It names the
branch, the files, the on-disk format details to check, and the exact failure modes to hunt for
("a clean miss can never hide a file the full index would find"), and it ends with "do not commit".

### Rate limits, credits and resuming

Agents consume a model budget, and budgets run out. On 2026-09-27 the planner model **was out of
credits**, so the parallel-scan design (`docs/PLAN-PARALLEL-SCAN.md`) was written by the default Plan
agent instead. The handoff says so, so nobody later wonders why the planner changed. The practical
rules:

- When an agent stops mid-task because of a limit, **resume the same agent** (`SendMessage`) once the limit resets, and it continues with its context. Relaunching from scratch costs a full re-read.
- Anything an agent produced should be **committed to its branch** before the session is at risk. Uncommitted work in a dead session is lost.
- Keep briefs on disk, so a lost session is an inconvenience rather than a loss.

### The CI budget rule

The GitHub Actions free tier ran out on 2026-09-27. A full six-RID run costs about $1.10-1.60, and
the budget is $10. So branches are verified locally, with the full suite plus real-host VM runs, and
**the version tag build is the only full CI run** ([Chapter 14](14-build-packaging-release.md)). This
is a process decision driven by money. It shifts more weight onto local discipline: a red tag build
costs another run.

### Retrospective: what worked

- **The Gateway Rule.** It front-loaded research and gave a written record of every decision, including what was declined and why. The licensing gateway alone refined away a broken requirement (the naive self-hash) before any code was written.
- **Separate gate agents with fresh context.** They repeatedly caught defects the author could not see (see the table above, and the "5 blocking defects" in the Gateway #15 round).
- **Measured baselines.** The 0.9.5 performance work started from a measured table of where 155 s, 183 s and 65 s went, not from intuition. The one proposal that measurement did not justify (`getattrlistbulk`, whose walk "measured ~3 s and hides behind the 14-19 s critical path") was **declined**.
- **Honest disclosure everywhere.** The footprint log, "unverified-on-host" labels, and stated licensing limits. This made the agents' outputs *checkable*, because every claim carried its evidence.
- **Everything on disk.** `CLAUDE.md`, playbooks, handoffs and memory files. A cold agent or a new session could get up to speed without the orchestrator's memory.

### Retrospective: what cost time

- **Real hosts came late.** FSEvents, the serial readers and the index hang would all have been found in minutes by one real run. Unit tests on synthetic fixtures gave false confidence for weeks.
- **CI came late.** The first successful CI run was on 2026-09-26. A dozen clean-clone and Windows-only bugs were waiting ([Chapter 14](14-build-packaging-release.md)).
- **Forgiving test doubles.** The alignment regression (`141ee16`) shipped past the suite because no double enforced what a raw volume handle enforces. After the fact, `SectorAlignmentEnforcingStream` was added. The commit notes it *"reverted the fix locally, confirmed the new odd-size tests fail … exactly as the real host did"*. That is the right way to prove a test can fail.
- **Documentation drift.** Facts stated in several places went stale in some of them: the `triage` assembly name (corrected on 2026-09-23), manual claims about the licence self-hash and the denylist guard, and agent frontmatter models.
- **Operational discipline versus automation.** A `git add -A` with production anchors installed turned `main` red for 61 tests, and it was pushed without running the suite. A guard test now catches it, but the root cause was skipping a check "just this once".
- **Context loss across sessions**, before handoffs carried briefs.

### Retrospective: what you'd do differently

1. **Real host on day one.** Before the first collector is "done", have a VM for each target OS, a seed script, and a verify runner. Make the Real-Host Gate part of the definition of done from the first module, not after the first silent failure.
2. **Alignment- and permission-enforcing test doubles from the start.** Build doubles that are *stricter* than production: raw-volume streams that reject unaligned I/O, file systems that deny reads like TCC does, clocks that jump backwards. A double should fail loudly on anything the real thing would reject.
3. **Measure before designing.** Every plan starts from a real baseline file and names the numbers it expects to move. The 0.9.5 perf work did this well. Earlier modules often did not.
4. **One cheap CI job from commit one**, on a clean clone. Full matrix on tags only.
5. **A single source of truth for each fact**, with other documents linking to it rather than restating it. Grep the manual whenever a decision changes.
6. **Hardware-backed keys and automated guards before the first release**, rather than runbook rules that depend on discipline.

---

## In the code

Process lives mostly in documents, but some of it is enforced in code. Here are three examples of
turning a lesson into a guard.

**A test double stricter than production.**
`tests/ForenSight.Tests/Functional/MftBulkReadBenchmarkTests.cs:406-430`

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
```

It encodes a real-host fact (Windows raw handles need sector-aligned offset *and* length) where
every future test inherits it. `CanWrite => false` and a throwing `Write` enforce read-only at the
same time.

**Determinism as a one-line rule.** `src/ForenSight.Core/ScanRunner.cs:633-642`

```csharp
/// <summary>Stable re-sort of the store's completion-ordered facts into registry order (collectors,
/// then analyzers). Exact id match only — a prefix rule would rank "x.lab" with "x" and let completion
/// order leak back in; anything unrecognised goes last, relative order kept.</summary>
internal static IReadOnlyList<Fact> OrderByModule(IReadOnlyList<Fact> facts, IReadOnlyList<string> moduleOrder)
{
    var rank = new Dictionary<string, int>(StringComparer.Ordinal);
    for (var i = 0; i < moduleOrder.Count; i++)
        rank.TryAdd(moduleOrder[i], i);
    return facts.OrderBy(f => rank.TryGetValue(f.ModuleId, out var r) ? r : moduleOrder.Count).ToList();
}
```

LINQ's `OrderBy` is a **stable** sort, so facts within one module keep their order. The comment
records *why* the prefix version was wrong, so the next agent will not "simplify" it back.

**Every cancellation kills the tree, and says so first.**
`src/ForenSight.Modules/common/ProcessRunner.cs:91-107`

```csharp
catch (OperationCanceledException)
{
    // Any cancellation path (caller token, timeout, or a read hitting the capture cap)
    // must kill the child tree — an orphaned elevated child (e.g. a RAM acquirer) is a
    // forensic-integrity bug, not just a leaked handle. Record BEFORE the kill since the
    // kill is the real action on the host.
    var reason = ct.IsCancellationRequested
        ? "operator cancel/skip"
        : capExceeded ? ... : $"timed out after {timeout}";
    footprint.Record(FootprintKind.CliChild, moduleId,
        $"{subArtifact}: forcibly killed pid {proc.Id} (entire process tree) — {reason}.");
    TryKill(proc);
    await TryWaitForExitAsync(proc);
```

The old code caught `OperationCanceledException` only `when (!ct.IsCancellationRequested)`, so the
operator's own cancel skipped the kill entirely. Only an auditor asking *"what is still running after
Skip?"* found it. `TryKill` (`ProcessRunner.cs:147-150`) uses `Kill(entireProcessTree: true)`.

**The agent definition as enforced context.** Each file under `.claude/agents/` is loaded into every
spawn of that agent, so a constraint written there is applied every time. That is more reliable than
a reminder in a prompt the orchestrator might forget. Constraints that must hold across *all* agents
live in `CLAUDE.md`, which every agent reads.

---

## Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| Orchestrator | The main session that plans, dispatches, verifies and merges | the Claude Code main chat |
| Subagent | A separately launched model conversation with its own role and tools | `.claude/agents/*.md` |
| Gateway Review | A mandatory design review before any code for a module | `Planning.md` §0.1, `docs/decisions/` |
| ADR | Architecture decision record: a written decision with options and reasons | what each gateway is |
| Maker/checker | Whoever builds something is not who approves it | dev agent vs test/review/audit |
| Worktree | A second working directory on its own branch, sharing one repository | `wip/*`, `worktree-agent-*` |
| Handoff | An on-disk checkpoint to resume in a fresh session | `docs/HANDOFF-SESSION-*.md` |
| Agent brief | A paste-ready prompt to relaunch an agent | handoff §4 |
| Resume vs relaunch | Continue an agent with its context vs start fresh from a brief | `SendMessage` vs Agent tool |
| Real-Host Verification Gate | Run on real hardware and prove real data was reached | `CLAUDE.md` |
| Survival gate | Prove named evidence still survives a filtering change | `NOISE-REDUCTION-PLAYBOOK.md` §5 |
| Baseline | A preserved real measurement that plans are compared against | `vm-results/<os>/baseline-*` |
| Stricter test double | A fake that rejects anything the real thing would reject | `SectorAlignmentEnforcingStream` |
| Determinism | Same input → byte-identical output, whatever the scheduling | `OrderByModule` |
| Scope narrowing | Quietly dropping what cannot be tested | forbidden by memory rule |

---

## What we could have done differently

**Fewer, broader agents.** Twelve roles is a lot. Most of the value came from three distinctions:
planner vs builder, author vs checker, and model vs real host. A leaner setup would be one planner,
one builder per language area, one reviewer that also audits, and the human doing real-host
verification. The trade-off is less specialised prompts. The security auditor's forensic checklist
genuinely caught things a generic reviewer did not.

**Human pair-programming on the riskiest modules.** For the raw NTFS reader and licensing, a human
reading every line alongside the agent might have caught the alignment and fallback bugs earlier than
any gate did. Agents are fast. Deep format knowledge still benefits from a second human mind.

**Industry comparison.** Large organisations run this same shape with humans: design docs or RFCs,
code owners, security review, staging environments, and release trains. Google's code-review culture
and its SRE postmortem practice are the canonical references. What changes with agents is the cost:
a review that would take a human colleague an hour costs a few minutes and some tokens. So you can
afford to review *everything*, which most teams cannot. What does *not* change is that someone must
own the real-world verification.

**What you'd pick next time.** Keep the Gateway Rule and the maker/checker split exactly. Move the
real-host gate and a clean-clone CI job to week one. Write stricter test doubles as part of every
format parser. Keep one table of truth for agent roles and models.

---

## Common mistakes & how we caught them

1. **"Done" without a real run.** FSEvents (`806e86d`), and the serial readers (`f73f458`). Caught by the user or by running on real hardware. Now mandatory per `CLAUDE.md`.
2. **Handing fixes to the wrong agent.** Review findings sent to the planner. Caught by the user on 2026-09-08. Fixes now go back to the authoring agent via `SendMessage`.
3. **Agents lost across chats.** 2026-09-27. Handoffs now carry briefs.
4. **Two sweeps at once**, where the verify runner deleted results "underneath you". Now one sweep at a time, owned by the main session.
5. **Casual git operations.** `git add -A` with anchors installed (`fd628bf`). `git stash pop` applying an unrelated month-old stash (handoff 2026-09-27 §6). Lesson: an orchestrator must treat git state as shared and precious.
6. **Warm-cache benchmarks.** *"A warm page cache makes an old build look as fast as a new one — compare cold or not at all."* Recorded as a trap in the 2026-09-27 handoff.
7. **Test data that the product filters out.** *"Noise classification drops no-signal documents and `/private/tmp` staging from `facts.json` — test targets must carry a real hit and live outside temp."*
8. **Driving the user's apps to make test data.** A standing rule forbids opening browser tabs or scripting apps on the operator's machine. Build fixtures instead, or ask first.

---

## Self-check

1. What does the Gateway Rule forbid, and what are its five steps?
<details><summary>Answer</summary>Writing implementation code for a module before approval. Steps: industry standard, open-source baseline, OUTRIDER cross-reference, 2-3 options with a recommendation, stop with the fixed approval phrase.</details>

2. Why is the Gateway Rule especially useful with AI agents?
<details><summary>Answer</summary>Models proceed confidently rather than asking. Forcing research and a human decision before code catches wrong designs at the cheapest point.</details>

3. Why is a subagent's "verified" not evidence?
<details><summary>Answer</summary>It is a claim in a report. The orchestrator must reproduce anything that matters, especially real-host results.</details>

4. What is the difference between resuming and relaunching an agent?
<details><summary>Answer</summary>Resuming (SendMessage) continues the same agent with its context, within a session. Relaunching starts a new agent from a written brief, which is the only option across sessions.</details>

5. Why do fixes go back to the same dev agent?
<details><summary>Answer</summary>It keeps the context of what it built and why, and the planner's role is design only.</details>

6. Which defect classes did review, audit and real hardware each catch on 2026-09-28?
<details><summary>Answer</summary>Review: logic and format errors (freed INDX blocks, 512-byte fixup stride, prefix sort). Audit: integrity errors (orphaned child on cancel, atime updates). Real host: I/O errors (unaligned reads) and unusual on-disk shapes (<code>$ATTRIBUTE_LIST</code> directories).</details>

7. Why can a forensic collector be broken and still pass every test?
<details><summary>Answer</summary>It degrades to empty on error, and empty is a legitimate result. Synthetic tests build their own paths, so they never exercise the real OS path.</details>

8. What makes a test double "stricter than production", and why do you want that?
<details><summary>Answer</summary>It rejects everything the real system would reject (such as unaligned raw reads). Code that passes it will pass on real hardware, and a regression fails loudly instead of degrading silently.</details>

9. What does the survival gate assert, and why compare sets rather than counts?
<details><summary>Answer</summary>That named seeded artifacts, user documents and negative-space evidence are still present (<code>lost: []</code>). Counts can match while different items were swapped in and out.</details>

10. Why do parallel agents use separate branches or worktrees?
<details><summary>Answer</summary>So they cannot overwrite or commit each other's half-finished changes. The orchestrator merges in a planned order.</details>

11. What six things does a good handoff contain?
<details><summary>Answer</summary>Verified current state, measured numbers, ordered next steps with pass criteria, paste-ready agent briefs, real-host verification instructions, and traps hit.</details>

12. Why is the tag build the only full CI run, and what does that require of you?
<details><summary>Answer</summary>Actions minutes are paid (about $1.10-1.60 per full run, $10 budget). The full local suite and real-host runs must be green before tagging.</details>

13. Name three things you would move earlier on your next project.
<details><summary>Answer</summary>Real-host verification, a clean-clone CI job, and stricter test doubles. Also measured baselines before any plan.</details>

---

## Hands-on exercises

1. **Read a gateway end to end.** Take `docs/decisions/licensing.md`. Mark each of the five §0.1 steps in it, then list the decisions in §7 that changed the original `Planning.md` §15 requirement.
2. **Write a brief.** Choose an open item in `docs/WHATS-LEFT.md` (e.g. lic-1). Write a paste-ready brief for `collector-dev`: scope, files, constraints, pass criteria, and "do not commit". Compare it with handoff 2026-09-27 §4.2.
3. **Build a stricter double.** Write a `Stream` wrapper that throws if any read happens after `Dispose`, or if `Position` goes backwards. Find one test in the suite it would strengthen.
4. **Prove a test can fail.** Pick any recent fix commit (e.g. `1e74489`'s `OrderByModule` change). Locally revert just the fix, run its test, watch it fail, then restore it. If it does not fail, you have found a test that cannot fail.
5. **Handoff drill.** At the end of your next working session on this repo, write a handoff in the format above. Start a fresh session with only that file and see what you had to re-discover.

---

## A reusable playbook for your next project

Copy this into your next repository's `CLAUDE.md` or equivalent and adapt it.

**Before any code**

1. Write a governing spec with hard constraints, stated as testable rules ("never writes to the target", not "be careful").
2. Adopt a design gate: research → options → recommendation → **stop for human approval**. Keep every review, approved or declined, in one folder.
3. Stand up the real environment: VMs or devices for every target, a seed script, and a verify runner that pulls real output back.
4. Add one cheap CI job that builds and tests a clean clone on every push.

**For each feature**

5. Plan from a **measured baseline**: a real output file, numbers computed by script.
6. Build on a **dedicated branch/worktree** with a dev agent. Require it to leave one runnable check behind.
7. Look at the real output yourself before any gate.
8. Gate with fresh-context checkers: test, then review, then audit. Send findings back to the author.
9. **Verify on real hardware.** Prove it reached real data, and that every path it relies on exists.
10. For filtering or refactoring work, run a **survival gate**: named evidence, set comparison, `lost: []`.
11. Commit with a message that states what was *proven*, then push. Merge in a planned order.

**Test design**

12. Make test doubles **stricter** than production (alignment, permissions, time).
13. After fixing a bug, revert the fix locally and confirm the new test fails.
14. Tag tests that need real hardware with traits, run them locally, and print how many CI skipped.

**Continuity and cost**

15. Keep a handoff file with state, numbers, ordered next steps and **paste-ready agent briefs**. Update it before every `/clear`.
16. Split models by task class: an expensive model for judgment (design, review, audit), a cheaper one for production code.
17. Budget CI: cheap checks on push, the full matrix on release tags.
18. Keep one source of truth per fact, and grep the docs whenever a decision changes.

**Integrity**

19. Disclose everything the tool cannot do, in the product itself.
20. Never let an agent narrow scope silently. "Unverified on host" is an honest state; silently untested is not.

---

## Further reading

- [Claude Code docs — Create custom subagents](https://code.claude.com/docs/en/sub-agents): the frontmatter fields (`model`, `tools`, `isolation`) and how subagents are invoked.
- [Anthropic — Building effective agents](https://www.anthropic.com/engineering/building-effective-agents): orchestrator-workers and evaluator-optimizer patterns, which is what this project's loop is.
- [git-worktree documentation](https://git-scm.com/docs/git-worktree): how multiple working trees share one repository.
- [Michael Nygard — Documenting Architecture Decisions](https://cognitect.com/blog/2011/11/15/documenting-architecture-decisions): the original ADR post; gateways are ADRs with a mandatory research step.
- [Google Engineering Practices — Code Review](https://google.github.io/eng-practices/review/): what a reviewer should look for, and the reviewer's standard.
- [Google SRE Book — Postmortem Culture](https://sre.google/sre-book/postmortem-culture/): blameless write-ups, the model for this chapter's "common mistakes" sections.
- [Martin Fowler — Test Double](https://martinfowler.com/bliki/TestDouble.html): the vocabulary of fakes, stubs and mocks, and when each lies to you.
- [GitHub Docs — Actions runner pricing](https://docs.github.com/en/billing/reference/actions-runner-pricing): the numbers behind the CI budget rule.
