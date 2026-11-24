# Gateway #21 amendment — the container-log fact volume

**Status:** PROPOSED, awaiting operator decision. **No code written.**
**Amends:** `linux-container-artifacts.md` §7 **Q1**, approved 2026-08-22 as
*"Live = metadata + upper-layer inventory + log tail, Lab = full layers, **full logs**, whiteouts,
hashing."*
**Prompted by:** `docs/HANDOFF-NOISE-AND-SCOPE.md` §3.2 — the one Linux artifact family never examined
against the actor-action axis.

Q1's "full logs" is an explicit, approved answer. Narrowing it is a reversal, not a fix, so it stops
here rather than being coded.

---

## 1. What the measurement actually says — and why it proves less than it looks like

`linux.containers.lab` produced **21,359 `Docker Container Log` facts** on the 2026-08-31 Ubuntu sweep,
which after `9baabd6` makes it the largest single bucket left on Linux (total 57,221).

Re-measured on the live VM, 2026-09-02, every one of those lines is **synthetic**:

| Container | Image | Lines | Bytes | Content |
|---|---|---:|---:|---|
| `fs-bigLog` | busybox | 20,001 | 2,307,104 | `LOGLINE-<n> padding-padding-padding-padding`, n = 0…19999 |
| `fs-running` | busybox | 1,411 | 112,715 | `heartbeat`, repeated |
| `fs-stopped` | busybox | 1 | 79 | `stopping` |
| `fs-mounts` | busybox | 1 | 80 | `bind-data` |
| `fs-whiteout` | busybox | 0 | 0 | — |

These are this project's own load-test fixtures. **The host carries no real container log data at all**,
so no content-shaped rule can be tuned or validated here — the §4 environment trap ("do not tune rules
against those") applies in full.

What the measurement does establish is the **shape of the exposure**, and it is worse in production than
on the VM: Docker's default `json-file` driver has **no rotation limit unless one is configured**, so a
single long-lived nginx or application container can hold millions of lines. 21,359 is a floor, not a
ceiling.

## 2. Why the actor-action axis does not transfer

Every dismissal rule shipped so far keys on a **structural** property the record itself carries:

| Family | The key |
|---|---|
| Windows event logs | event ID (4624 / 4688 / 4720 / 7045) |
| journald | `_COMM` / `SYSLOG_IDENTIFIER` — what produced the record |
| syslog | the producer field of the RFC3164/5424/3339 frame |
| NTFS walks | the file's own vendor identity, then the declared collection scope |

A container log line has **no such field**. `{"log":"…","stream":"stdout","time":"…"}` — the payload is
an arbitrary string chosen by whatever the image runs. There is no producer, no severity that means
anything, no event id. `heartbeat` and `POST /admin/upload.php 200` are structurally identical.

So the honest reading is: **the axis is not "which lines".** Applied to the family as a whole, the
actor-action test says the evidence of what a person did is the container's **identity and lifecycle** —
image pulled and run, created/started/finished times, exit code, bind mounts (a bind of `/` or `/etc` is
the classic escape), privileged/host-network flags, registry credentials, and the writable layer's file
changes and whiteouts. Every one of those is already collected, and every one is **bounded** — five
containers produced five facts. The unbounded artifact is the log body, and it is the one artifact in
the family that is application output rather than a record of an action.

## 3. The cost of the obvious fix, which is why this is not a code review

The obvious move is a bounded tail, and it is what the open-source baseline does — **UAC collects
`docker logs --tail`**, and this tool's own Live tier already takes 500 lines. Two problems:

1. **It contradicts Q1 as approved.** "Lab = full logs" was answered explicitly.
2. **It silently removes search coverage.** The analyzers — keyword, PII, IoC, known-hash — run over
   *collected facts*. A capped log means a keyword hit on line 3 of a 20,000-line log is not missed by
   the report, it is missed by the **engine**. Nothing else reaches into `/var/lib/docker`:
   `crossplatform.contentextraction` walks `--target`, and a root-owned runtime store is not it. A cap
   here is therefore not a presentation decision, it is a collection one — which is exactly why it needs
   the same operator sign-off the NTFS scope got.

Repetition-collapsing was considered and rejected as a general answer: `heartbeat` × 1,411 collapses to
one fact with a count and loses nothing, but a real access log's lines are all distinct and collapse by
zero. It fixes the synthetic case and not the production one.

## 4. The options

**Option A — leave Q1 as approved.** Full logs in Lab. Accept that a busy container can dominate the
Lab fact count, and rely on the report cap (5,000/sub-artifact) to keep the exhibit renderable while
`facts.json` stays complete. *No code.* Costs nothing forensically; costs report weight and memory on a
host with a chatty container.

**Option B — bounded tail in Lab, with the ceiling disclosed and reversible.** Lab drops from 500,000
lines/container to a bounded tail (proposed 5,000), disclosing per container the total line count, the
byte size, that truncation is at the **start** (the `$UsnJrnl` posture), and the `source_file` so the
full log is locatable on the seized image. `--all-container-logs` restores the full parse. *Accepts the
§3.2 search-coverage loss knowingly.*

**Option C — full read, bounded emission.** Read every line so the analyzers see the whole body, but
emit a fact only for a line that a loaded rule matched, plus a bounded tail for context. Preserves
search coverage exactly and cuts the fact count to findings + tail. **Costs an architectural change this
codebase deliberately forbids**: collectors extract facts and never judge, and this would put keyword/PII
matching inside a collector. It would need the matcher injected as a delegate, the way Core takes
`NoiseClassifierDelegate` — buildable, but a real change to the collector/analyzer boundary, and it
should be its own gateway rather than an amendment.

**Recommended: Option B**, with Option A as the acceptable status quo. B matches UAC's baseline and this
tool's own Live posture, keeps the reversal one flag away, and the search-coverage loss it accepts is
bounded and stated — where A's cost is unbounded and arrives on the examiner's machine as a report that
will not open. C is the right long-term answer and the wrong thing to smuggle in as an amendment.

## 5. What is NOT in question

- Container identity, lifecycle, mounts, privilege flags, env **key names**, volumes, upper-layer
  inventory and whiteouts stay exactly as approved. They are the actor evidence and they are bounded.
- `Q2` (no `/var/run/docker.sock`) is untouched.
- Nothing here is dismissed by **location**. Any narrowing under B is a disclosed cap on one artifact,
  counted per container, reversible from the CLI — the same shape as `$UsnJrnl`'s tail bound.

---

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
