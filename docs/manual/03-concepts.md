# 3 — Concepts

Six ideas. Everything else in ForenSight follows from them.

---

## 3.1 Facts

A **fact** is one structured observation. It is the only unit of data in the system.

```jsonc
{
  "ModuleId":       "crossplatform.osmetrics",
  "SubArtifact":    "USB Device History",
  "Classification": "SystemContextMetric",
  "Fields":         { "vendor": "SanDisk", "serial": "4C530001…", "last_seen": "2026-03-11T09:42:17Z" },
  "Severity":       null
}
```

| Field | Meaning |
|---|---|
| `ModuleId` | Which module produced it |
| `SubArtifact` | The named evidence type — this drives the report's navigation |
| `Classification` | `SystemContextMetric` (baseline) or `ThreatAnomaly` (a scored finding) |
| `Fields` | Free-form ordered key/values. Values may be null |
| `Severity` | **`null` for every collector-produced fact, without exception** |

That last row is the load-bearing one. See §3.3.

---

## 3.2 Modules and sub-modules

A **module** is one registry entry — one CLI id, one GUI checkbox. A **sub-module** (called a
*sub-artifact* everywhere in the code and the report) is one named evidence type inside it.

```
crossplatform.osmetrics                    ← module: one id, one checkbox
├── OS Install Info                        ← sub-artifact
├── User Accounts
├── Installed Applications
└── USB Device History
```

The report's three-level navigation is generated **from the data**, not from a hardcoded list. A
module that starts emitting a new sub-artifact name appears in the report automatically.

### Collectors versus analyzers

| | Collector | Analyzer |
|---|---|---|
| Reads | The target system | Facts already collected, plus local sidecar files |
| Emits | Neutral facts | Facts **with a severity** |
| Knows about the OS | Yes — runtime-gated | No — entirely OS-agnostic |
| Touches the target | Yes | **Never** |

---

## 3.3 The collector/analyzer split

**A collector never assigns a severity. An analyzer never touches the target.**

This is the most important rule in the codebase, and it is not stylistic.

`crossplatform.encryption` reports *"FileVault is active on disk1s2"*. That is an observation, and
it is true regardless of what anyone thinks it means. `analyzers.encryption` separately decides that
active full-disk encryption is **Critical-FDE**. Two consequences follow:

1. **The scoring rules are an auditable artefact separate from the evidence.** You can change the
   severity map, re-run the analyzers over `facts.json`, and get new findings **without re-touching
   the disk**.
2. **A defence expert can challenge the scoring without challenging the collection.** Arguing that a
   severity is wrong does not put the underlying observation in question.

If a collector could score, those two properties would be gone.

---

## 3.4 Severity

Four tiers, fixed. Never add a fifth.

| Tier | Meaning |
|---|---|
| **Low** | Contextual |
| **Medium** | Notable — a keyword hit, an unverified PII shape |
| **High** | Confirmed — a checksum-validated identifier, a known-bad hash, a YARA hit |
| **Critical** | Immediate operator attention |

Critical carries **three distinct finding classes on the same tier** — they render in the same colour
but stay separable in the report and its charts:

| Class | Emitted by | For |
|---|---|---|
| `CriticalCsam` | The separately gated CSAM module | Reserved. No other analyzer may emit it |
| `CriticalFde` | `analyzers.encryption` | Active FDE, or a running encryptor, on-scene |
| `CriticalIoc` | `analyzers.liveioc` | A **live** indicator — known-bad image running, or an ESTABLISHED C2 socket |

The Medium→High promotion is always a **checksum**, never a heuristic: Luhn for cards, Base58Check
and bech32 for Bitcoin, EIP-55 for Ethereum. A shape match alone is Medium. That is the difference
between *"this looks like a card number"* and *"this is a card number"*, and the report keeps them
apart.

---

## 3.5 Live Triage versus Lab Mode

| | Live Triage (default) | Lab Mode (`--lab`) |
|---|---|---|
| Where | On-scene | At HQ |
| Budget | Minutes | Hours |
| File bodies | Metadata, headers, bounded samples | Full parsing, OCR |
| Deleted data | Surviving metadata | Carving raw bytes |
| Databases | Live records | Freelists, WAL frames, journals |

Lab Mode is **additive** — it runs everything Live Triage runs, then more.

The heaviest capabilities are **double-gated**: `--lab` plus a second explicit flag. `--lab` is a
mode an operator sets once for a class of work; it must not silently imply "OCR every image" or
"write a database of evidence content to disk". Each of those is its own decision.

---

## 3.6 The footprint log

`footprint.json` records **every side effect the run caused, and every capability it declined to
use**. It is a deliverable, not a debug file.

| Recorded | Example |
|---|---|
| Child processes | `system_profiler SPHardwareDataType` (argument array, never a shell string) |
| Elevation | Raw device read on `/dev/disk0` |
| Network emissions | 254 UDP datagrams on `192.168.1.0/24` for the ARP sweep |
| Promoted reads | *"promoted `wallet.dat` (65,536 bytes) to a full-content read for MD5/SHA-256"* |
| Skipped tiers | *"YARA tier skipped — no binary/rules under the sidecar"* |
| **Deliberate non-actions** | *"external IP was deliberately not sought"* |
| Unavoidable traces | The Windows Prefetch entry created by running the executable |

That second-to-last row matters more than it looks. Recording that the tool **chose not** to make a
network request is what lets an examiner state under oath that no egress occurred — rather than
merely observing that no egress was logged.

### Why an empty result is ambiguous without it

This codebase's correctness rule is *degrade to empty and disclose, never throw*. A useful rule with
one dangerous consequence: **a broken collector and a correct-but-empty collector look identical.**
No exception, no failed test, just "nothing found" — which is a legitimate forensic result.

The footprint log is what tells them apart. A module that found nothing says so; a module that
*could not look* says that instead, and names the reason.

---

## 3.7 The case folder

Everything a run writes lands in `<--output>/<case-number>/`. The case number names a directory; it
is not merely stamped in the report header.

- Two cases into one `--output` never collide.
- Re-running a case nests under `run-<UTC-timestamp>` instead of overwriting, and discloses it.
- The case number is validated as a **path segment**: no `/ \ : * ? " < > |`, no control characters,
  not `.` or `..`, no trailing dot, not a Windows reserved device name (`CON`, `LPT1`, …). The same
  rule is enforced identically by the CLI and the GUI, from one implementation.
