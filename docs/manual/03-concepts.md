# 3 — Concepts

Six ideas. Everything else in ForenSight follows from them.

---

## 3.1 Artifacts

An **artifact** is one structured observation: one collected row. It is the only unit of data in the system. The code and the `facts.json` file name call it a *fact*.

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
| `SubArtifact` | The artifact type (the named evidence kind). It drives the report's navigation |
| `Classification` | `SystemContextMetric` (baseline) or `ThreatAnomaly` (a scored finding) |
| `Fields` | Free-form ordered key/values. Values may be null |
| `Severity` | `null` for every artifact a module collects, without exception |

The last row governs the scoring model. See section 3.3.

---

## 3.2 Modules and sub-modules

A **module** is one registry entry: one CLI id, one GUI checkbox. An **artifact type** (called a
*sub-artifact* in the code and in `facts.json`) is one named evidence kind inside it.

```
crossplatform.osmetrics                    ← module: one id, one checkbox
├── OS Install Info                        ← artifact type
├── User Accounts
├── Installed Applications
└── USB Device History
```

The report's navigation is generated from the data, not from a hardcoded list. A
module that emits a new artifact type appears in the report automatically.

### Modules versus analysers

| | Module (collector) | Analyser |
|---|---|---|
| Reads | The target system | Artifacts already collected, plus local sidecar files |
| Emits | Neutral artifacts | Findings: artifacts **with a severity** |
| Knows about the OS | Yes — runtime-gated | No — entirely OS-agnostic |
| Touches the target | Yes | **Never** |

---

## 3.3 The module and analyser split

**A module never assigns a severity. An analyser never touches the target.**

This rule governs the whole design.

`crossplatform.encryption` records *"FileVault is active on disk1s2"*. That is an observation.
`analyzers.encryption` separately scores active full-disk encryption as **Critical-FDE**. Two consequences follow:

1. **The scoring rules are auditable separately from the evidence.** The severity map can change,
   the analysers can re-run over `facts.json`, and new findings result **without re-reading
   the disk**.
2. **A defence expert can challenge the scoring without challenging the collection.** A dispute over
   a severity does not put the underlying observation in question.

If a module could score, neither property would hold.

---

## 3.4 Severity

Four tiers, fixed. Never add a fifth.

| Tier | Meaning |
|---|---|
| **Low** | Contextual |
| **Medium** | Notable: a keyword match, an unverified personal-data pattern |
| **High** | Confirmed: a checksum-validated identifier, a known-bad hash match, a YARA match |
| **Critical** | Immediate operator attention |

Critical carries **two finding classes on the same tier**. They render in the same colour
but stay separable in the report and its charts:

| Class | Emitted by | For |
|---|---|---|
| `CriticalFde` | `analyzers.encryption` | Active FDE, or a running encryptor, on-scene |
| `CriticalIoc` | `analyzers.liveioc` | A live indicator match: a known-bad image running, or an ESTABLISHED socket to a known-bad endpoint |

The Medium→High promotion is always a **checksum**, never a heuristic: Luhn for cards, Base58Check
and bech32 for Bitcoin, EIP-55 for Ethereum. A pattern match alone is Medium. The report keeps
"matches the shape of a card number" apart from "passes the card-number checksum".

---

## 3.5 Live Triage versus Lab Mode

| | Live Triage (default) | Lab Mode (`--lab`) |
|---|---|---|
| Where | On scene | At HQ |
| Budget | Minutes | Hours |
| File bodies | Metadata, headers, bounded samples | Full parsing, OCR |
| Deleted data | Surviving metadata | Carving raw bytes |
| Databases | Live records | Freelists, WAL frames, journals |

Lab Mode is **additive** — it runs everything Live Triage runs, then more.

The heaviest capabilities are **double-gated**: `--lab` plus a second explicit flag. `--lab` is a
mode set once for a class of work. It does not imply OCR of every image or
writing a database of evidence content to disk. Each is a separate operator decision.

---

## 3.6 The Scan Activity Log

The **Scan Activity Log** (the file `footprint.json`) records every side effect the run caused and every capability it left unused. It is a deliverable, not a debug file.

| Recorded | Example |
|---|---|
| Child processes | `system_profiler SPHardwareDataType` (argument array, never a shell string) |
| Elevation | Raw device read on `/dev/disk0` |
| Network emissions | 254 UDP datagrams on `192.168.1.0/24` for the ARP sweep |
| Promoted reads | *"promoted `wallet.dat` (65,536 bytes) to a full-content read for MD5/SHA-256"* |
| Skipped tiers | *"YARA tier skipped — no binary/rules under the sidecar"* |
| Capabilities not used | *"external IP lookup not made"* |
| Unavoidable traces | The Windows Prefetch entry created by running the executable |

The record of capabilities not used matters. A recorded decision not to make a
network request lets an examiner state under oath that no egress occurred, rather than
stating only that none was logged.

### Why an empty result is ambiguous without it

A module that cannot read its source returns no artifacts and records why, instead of failing.
The consequence is that a module that failed to read and a module that read and found nothing both show no artifacts.

The Scan Activity Log separates the two. A module that found nothing says so. A module that
could not read its source says that instead, and names the reason.

---

## 3.7 The case folder

Everything a run writes lands in `<--output>/<case-number>/`. The case number names a directory; it
is not merely stamped in the report header.

- Two cases into one `--output` never collide.
- Re-running a case nests under `run-<UTC-timestamp>` instead of overwriting, and discloses it.
- The case number is validated as a **path segment**: no `/ \ : * ? " < > |`, no control characters,
  not `.` or `..`, no trailing dot, not a Windows reserved device name (`CON`, `LPT1`, …). The same
  rule is enforced identically by the CLI and the GUI, from one implementation.
