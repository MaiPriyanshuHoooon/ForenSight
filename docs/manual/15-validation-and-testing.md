# 15 — Validation and testing

---

## 15.1 The problem this document exists to solve

> **A passing test suite does not mean a collector works.**

ForenSight's correctness rule is *degrade to empty and disclose, never throw*. It has one dangerous
consequence:

**A broken collector and a correct-but-empty collector are indistinguishable.** No exception, no
failed test, just "nothing found" — which is a legitimate forensic result. And because synthetic
fixtures build their own directories, they never touch the real OS path, so they pass either way.

**This class of bug is invisible by construction.**

### It has already happened

`FsEventsCollector` read `/.fseventsd` — a path that **does not exist on any Catalina-or-later Mac**,
because the store lives on the Data volume and is not firmlinked to `/`. It returned zero facts on
every modern Mac for a week, silently, having passed test-engineer, code-reviewer and
security-auditor review.

Every gate was green. The collector was broken.

---

## 15.2 The real-host verification gate

**Required before any OS-specific collector is reported as working.**

1. **Run it on the real host** via the CLI, elevated if the artifact needs it. Paste the actual
   output. *Not a unit test — the real binary against the real machine.*
2. **Prove it reached real data**, or that its empty result is *verifiably* legitimate.
   **"It returned empty and empty is allowed" is not verification — that is exactly what the bug
   looks like.**
3. **Assert every candidate path actually resolves on the host.** A collector whose paths **all**
   fail `Directory.Exists`/`File.Exists` is **broken**, not empty. Prefer a tripwire test that fails
   when no candidate path resolves on the matching OS, and skips cleanly on other OSes.
4. **Never trust an API to enumerate OS locations without checking it on the host.** Verified
   example: `DriveInfo.GetDrives()` on macOS omits `/System/Volumes/Data` **and** reports an
   unmounted `/Volumes/Macintosh HD`. It matches neither the mount table nor reality.
5. **If you cannot run it on the real host** — no sudo, wrong OS — **say so plainly** and state
   exactly what remains unverified. Do not report it as working.

---

## 15.3 macOS: the System/Data volume split

Since Catalina, `/` is the read-only **System** volume and user data lives on a separate **Data**
volume. Some paths are firmlinked back onto `/` and some are not. Verified on a real host:

| Path | At `/` | On the Data volume |
|---|---|---|
| `.fseventsd`, `.Spotlight-V100`, `.DocumentRevisions-V100` | ❌ **missing** | ✅ exists |
| `/Users`, `/var/log/install.log`, `/Library/LaunchAgents`, TCC db, cron | ✅ firmlinked | ✅ |

**Never assume a macOS artifact is reachable under `/`.**

`Path.GetRelativePath` also breaks here: a firmlinked `/Users/x` relative to `/System/Volumes/Data`
yields `../../../Users/x` — which escapes the volume — even though both paths are **the same inode**.

Resolve the volume actually holding a path with `stat -f %Sd` → `diskutil info` (see
`MacDeletedCollector.ResolveTargetAsync`). The exception is Gateway #15 modules, which are barred
from spawning child processes — enforced by
`OsArtifactsCliIntegrityTests.No_gateway15_module_spawns_a_child_process`. There, name the fixed OS
location explicitly.

---

## 15.4 The automated suites

```bash
dotnet test tests/ForenSight.Tests -c Release
```

**Current status: 3,500 tests, 0 failures.**

### What CI runs, and what only you can run

The release workflow runs the suite with `--filter "RequiresBoundMedia!=true"`, excluding the 101
tests in the 14 classes carrying `[Trait("RequiresBoundMedia", "true")]`.

Those classes mint a licence bound to the host's storage-controller serial, because the
out-of-process CLI recomputes the same fingerprint and the two must match. A GitHub runner is a VM
whose virtual disk publishes no controller serial, so the read returns `Unreadable` and minting
hard-fails. That is correct behaviour, not a defect: gateway Q5 forbids substituting another
medium's serial, and the fallback that once did exactly that was the lic-2 bug — a licence
"bound to the stick" that was really bound to the Mac.

**So CI cannot verify the CLI integrity fixtures, and the full run on real hardware before a tag is
not a formality — it is the only place those 101 tests ever execute.** Among them is
`No_gateway15_module_spawns_a_child_process`, which reads a real run's footprint and therefore
cannot be rescued from the exclusion. The workflow prints the excluded count so a growing exclusion
is visible rather than silent.


### Functional tests

Per-module parsing and logic, against **synthetic** artifacts. Never real case data.

### Forensic-integrity tests

The suite that protects the four guarantees:

| Assertion | Protects |
|---|---|
| A module never writes to its test volume | Read-only |
| A module never changes a test file's `atime`/`mtime`/`ctime` | No timestamp mutation |
| A module emits no log files | No telemetry |
| The output folder contains exactly the expected files | No stray artifacts |
| No Gateway #15 module spawns a child process | Footprint budget |
| A cancelled scan still writes a partial footprint | Disclosure survives failure |
| `facts.json`'s reported hash matches the bytes on disk | Provenance |
| The case number cannot escape `--output` | Path safety |

### CLI integrity fixtures

Twelve fixtures run the **real binary** end-to-end as a child process and inspect what actually
landed on disk — the closest automated approximation of a real run.

---

## 15.5 Validating for your own environment

A laboratory adopting the tool should validate independently. The repository ships a corpus for
exactly this.

### The reference corpus

`~/Desktop/ForenSight-Test-Corpus/` — **25 folders, 205 files**, one folder per sub-module
capability, each with at least five resources and an `_EXPECTED.md` stating:

- what the sub-module does
- the **ground truth** a correct scan must find
- the **negative controls** it must *not* report, and why
- every file in the folder

Real documents come from the py-pdf, python-docx, python-pptx, mammoth, calibre, Apache POI,
tesseract-ocr and msg-extractor test corpora — `_PROVENANCE.tsv` records every download URL.
Identifiers are published reference values: card-network test PANs, the Bitcoin genesis address, the
BIP-173 bech32 examples, the Ethereum Foundation donation address, the EIP-55 specification examples,
and the EICAR test string. **Nothing is live account data and nothing is malware.**

### Negative controls are the point

Positive-only validation proves a tool is sensitive, not that it is *correct*. The corpus therefore
pairs each capability with things it must stay silent about:

| Folder | Must **not** report |
|---|---|
| PII — Phone | 7/8/9-digit runs, 12-digit runs, build numbers, IPv4, epoch timestamps, all-same-digit filler |
| PII — Email | `icon@2x.png`, `logo@3x.jpg`, `defaults@version.plist` |
| PII — UPI | `root@localhost`, `postgres@db`, `www-data@nginx` |
| PII — Card | Luhn-valid runs with no issuer prefix; 19-digit process arguments |
| Encrypted container | A same-size, same-alignment, **low-entropy** file |
| Volume header | A plain NTFS boot sector; a FAT32 boot sector |

### A validation run

```bash
export FORENSIGHT_FILECATEGORY_CATALOG_OVERRIDE="$PWD/sidecar/filecategory-corpus-override.json"

triage scan --module all --lab \
  --target "$HOME/Desktop/ForenSight-Test-Corpus" \
  --output "$HOME/Desktop/ForenSight-Sample-Reports" \
  --case-number "VALIDATION-001" \
  --license ./dev-license/license.forensight --sidecar "$PWD/sidecar" \
  --content-extraction --encryption-file-triage --capture-ram --screenshot \
  --export-index --index-passphrase "validation"
```

Then check each folder's `_EXPECTED.md` against the report — both directions.

### Carving is validated separately

`--target` must be the **image**, not the folder:

```bash
triage scan --module crossplatform.carving --lab --carve-whole-disk \
  --target "$HOME/Desktop/ForenSight-Test-Corpus/24_crossplatform.carving__Carved-File/unallocated-surface.raw" \
  --output "$HOME/Desktop/ForenSight-Sample-Reports" \
  --case-number "VALIDATION-CARVE" \
  --license ./dev-license/license.forensight --sidecar "$PWD/sidecar"
```

`_GROUND-TRUTH.json` lists every embedded object's offset, length and SHA-256. Compare against the
hashes in `--output/.../carved/` — an **exact-match** check, not an eyeball.
`--carve-whole-disk` is used because the ground truth covers the whole surface; the default
`--carve-unallocated` would scan free space only (this surface has no filesystem, so it would fall back
to the whole disk anyway, and say so).

---

## 15.6 What the shipped sample reports do and do not prove

Both sample scans ran on macOS with Full Disk Access granted and **without root**.

| | Live Triage | Lab Mode |
|---|---|---|
| Facts | 42,592 | 43,251 |
| Findings | 78 | 483 |
| Safari facts (FDA-gated) | 10,063 | 10,065 |
| `Document Content` | 0 | 150 |
| `Hash Match` | 0 | 6 / 6 planted |
| `YARA Hit` | 0 | 4 (EICAR, rule `TRELLIX_ARC_Malw_Eicar`) |

### Verified

- Content extraction, PII (all six kinds), keyword, regex, hash matching and YARA on real files
- File Category against wallets, VM disks and application presence
- Encryption triage against genuinely encrypted archives and high-entropy containers
- Safari, TCC and `knowledgeC.db` acquisition with FDA
- The case-folder layout and the refusal to overwrite a completed exhibit

### Not verified, stated plainly

- **FSEvents** — `/System/Volumes/Data/.fseventsd` is `root:wheel` mode `700`. The scans were
  unelevated. **Full Disk Access does not help**: it grants TCC exemptions, not POSIX overrides.
  `macos.artifacts.lab` returned empty and disclosed the reason per volume.
- **Carving** — `--target` was a directory, not a raw surface.
- **All Windows and Linux modules** — the host is macOS. They were runtime-gated and returned empty
  cleanly, which is correct behaviour on the wrong platform, and is **not** evidence they work.

---

## 15.7 Two bugs the corpus found that the test suite did not

Both were surfaced by running a real scan against real data on a real host, on a build whose full
suite was green. They are the argument for §15.2 in miniature.

### Byte counters reported as telephone numbers

Five distinct fields — `received_bytes`, `total_bytes`, `physical_ram_bytes`,
`pages_occupied_by_compressor_bytes`, `file-backed_pages_bytes` — each reported `8589934592`, eight
gibibytes, as a phone number.

The exact-name denylist could not keep up, because a new counter name appears with every new
collector. **The fix was a suffix rule** — `_bytes`, `_size`, `_count`, `_offset`, `_port`, `_ms`,
`_url`, `_uri`, `_path`, `_hash`, `_digest` — which is a property of the *name*, not a list of
names. `_id` is deliberately excluded: `caller_id` really is a phone number.

### Human-grouped digit runs reported as payment cards

`0000 0000 0000 0000` through `0005 0005 0005 0005` produced **300 card findings**.

The plausibility check short-circuited to true the moment a value contained a space or a dash, on the
reasoning that human grouping is how anyone writes a card number. **Grouping says the writer
separated some digits; it says nothing about whether a bank issued them.** An issuer prefix is now
required always, and the IIN table was widened (JCB, Diners, UnionPay, RuPay) so that requiring one
costs no real network.

The same investigation found American Express was **structurally invisible** — it is written 4-6-5,
which the 4-4-4-n pattern could never match. It now has its own pattern.

### And one provisioning bug, in the sidecar rather than the tool

An over-broad regex list produced **39,225 findings** from a single pattern, because regex lists
compile with `RegexOptions.IgnoreCase` **forced** and `\b[A-Z]{6}[A-Z0-9]{2}\b` therefore matches
every eight-letter word. The corrected list produced **56**.

The lesson generalises: **validate a sidecar list against real noise before deploying it**, not only
against the values you want it to match.
