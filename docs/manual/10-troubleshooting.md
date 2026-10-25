# 10 — Troubleshooting

---

## 10.1 Start here: empty is not automatically wrong

**A module that returns nothing may be working perfectly.** ForenSight's correctness rule is
*degrade to empty and disclose, never throw* — so a broken collector and a correct-but-empty
collector produce identical findings sections.

**Always read `footprint.json` before concluding an artefact was absent.**

```bash
python3 -c "
import json,sys
for e in json.load(open(sys.argv[1])):
    d = e.get('Detail') or ''
    if any(k in d for k in ('skipped','failed','not present','denied','Skipped')):
        print('-', d[:220])
" footprint.json
```

Two very different messages:

```
macOS FSEvents: listing '/System/Volumes/Data/.fseventsd' failed
  (UnauthorizedAccessException) — likely needs Full Disk Access (TCC) or elevation.
```
→ **could not look.**

```
Keyword/Hash: 10 file(s) were unresolved by the hash tiers and would have been YARA
  candidates, but no yara binary/rules were found under the sidecar — tier skipped.
```
→ **not provisioned.**

Neither is "found nothing".

### macOS: a path under `/AppTranslocation/` anywhere in the GUI

A freshly downloaded build is unsigned and carries Apple's quarantine flag, so Gatekeeper launches
`ForenSight.app` from a hidden read-only copy under
`/private/var/folders/…/T/AppTranslocation/<id>/d/ForenSight.app`, not from your drive. That copy
holds the app alone: `license.forensight`, `sidecar/` and `cases/` are not beside it. You get
"No reference data found" for the sidecar and, on 0.9.9, a licence refusal of `SerialUnreadable`
with a fingerprint of `UNREADABLE (via macOS df)`. Quit ForenSight, clear the flag once per download,
and relaunch:

```bash
xattr -dr com.apple.quarantine /Volumes/<drive>/ForenSight
```

---

## 10.2 Permissions

### macOS: Full Disk Access versus root

They are **different** and not interchangeable.

| Blocked artefact | Needs |
|---|---|
| Safari, `TCC.db`, `knowledgeC.db`, other users' folders, `~/Library/Mail` | **Full Disk Access** |
| FSEvents, raw device reads, RAM state | **root** |

Grant FDA: System Settings → Privacy & Security → Full Disk Access → **+** → add your terminal or
IDE → toggle on → **quit and reopen that app completely** (⌘Q). The permission applies only to a
freshly launched process, which is the most common reason "I granted it and nothing changed".

Verify it took effect:

```bash
ls ~/Library/Safari/History.db   # readable ⇒ FDA active
```

**FDA will not fix FSEvents.** `/System/Volumes/Data/.fseventsd` is mode `700` owned by `root:wheel`;
FDA grants TCC exemptions, not POSIX overrides:

```bash
ls -ld /System/Volumes/Data/.fseventsd
# drwx------  root  wheel
```

### Windows

Run **as Administrator** for `$MFT`, `$UsnJrnl`, deleted-file recovery, registry hive files and RAM
capture. Unelevated, those modules disclose and return empty.

### Linux

Run as **root** for `/var/log/audit`, raw block devices, other users' homes and LiME.

---

## 10.3 A module returned no facts

| Check | How |
|---|---|
| Is it entitled? | `triage license status` → `entitled modules` |
| Is it supported here? | `triage list-modules` |
| Is it Lab-only? | `crossplatform.carving`, `crossplatform.contentextraction`, `*.artifacts.lab` need `--lab` |
| Does it need a second flag? | Content extraction needs `--content-extraction`; carving needs `--carve-unallocated` (free space) or `--carve-whole-disk` (everything) |
| Does it read `--target` at all? | **Most modules do not** — see below |
| Permissions? | §10.2 |
| Does the artefact exist? | Verify by hand at its documented location |

### The `--target` misunderstanding

The most common cause of "it did not scan my folder":

| Module | Reads |
|---|---|
| `crossplatform.contentextraction` | **Walks `--target`** |
| `crossplatform.carving` | `--target` as a raw surface |
| `crossplatform.filecategory` | **Catalog locations — never `--target`** |
| Everything else | Fixed OS locations, live state |

To make File Category examine a location the catalog does not know about, use the **Lab-Mode catalog
override**:

```bash
export FORENSIGHT_FILECATEGORY_CATALOG_OVERRIDE=/path/to/override.json
triage scan --lab ...
```

Rules are **unioned onto** the embedded set. Lab Mode only; ignored in Live Triage. 8 MB cap. A
malformed override logs the exception and falls back to the embedded catalog.

---

## 10.4 Too many findings

Almost always an over-broad **sidecar regex**, not the tool.

**Diagnose:**

```bash
python3 -c "
import json,collections,sys
f=[x for x in (json.loads(l) for l in open(sys.argv[1]) if l.strip()) if x.get('Severity')]
print('findings:',len(f))
for k,v in collections.Counter(x['SubArtifact'] for x in f).most_common(): print(f'{v:7d}  {k}')
print()
for k,v in collections.Counter(x['Fields'].get('matchedValue') for x in f).most_common(12):
    print(f'{v:7d}  {k!r}')
" facts.json
```

If the top matched values are ordinary English words, you have this bug:

**`RegexOptions.IgnoreCase` is forced on regex lists.** `\b[A-Z]{6}[A-Z0-9]{2}\b` matches every
eight-letter word. On a real scan that single pattern produced **39,225 findings** — `Messages`,
`metadata`, `Contents`. Wrap case-sensitive patterns in `(?-i:…)` and anchor ambiguous ones on a
label. The corrected list produced **56**.

### Other volume controls

| Symptom | Control |
|---|---|
| Long historic tail | `--since <days>` — tags stale, hides behind a toggle, **drops nothing** |
| Huge report file | `--report-fact-cap <n>` (default 5000). Medium-and-above are exempt |
| Known-good noise | Provision `hashsets/known-good/` — hits suppress |

---

## 10.5 Hash matching finds nothing

**Check the file format first.** The loader splits on a **comma**, not whitespace:

```
646645027c1f…ca084  fixture-01.txt      ← WRONG — parses as NOTHING, silently
646645027c1f…ca084,2710                  ← correct
646645027c1f…ca084                       ← correct
```

With no comma the whole line — hash *and* filename — is tested as hex, fails, and the entry is
dropped. Verify by the **loaded entry count in the footprint**, not the line count in the file.

Then check the chain:

1. Is a known-bad set present? **No hashset ⇒ no hashing at all.** The promotion is demand-driven
2. Did File Category match the files? Hashing only reaches category-matched candidates
3. Do the digests still match? Regenerating the corpus changes them

```bash
shasum -a 256 /path/to/file | cut -d' ' -f1
grep -i "$(shasum -a 256 /path/to/file | cut -d' ' -f1)" sidecar/hashsets/known-bad/*.txt
```

---

## 10.6 YARA finds nothing

| Check | Requirement |
|---|---|
| Lab Mode | YARA is Lab-only |
| Binary | `sidecar/yara/` — `yr`, `yara`, or the platform-suffixed name |
| Rules filename | **`sidecar/yara-rules/rules.yar` — exactly.** Any other name is not found |
| Extension | Candidates are bounded: `.exe .dll .so .dylib .scr .bat .cmd .ps1 .sh .py .js .vbs .jar .zip .7z .rar .doc .docx .xls .xlsx .pdf .rtf` — **`.txt` is not** |
| Size | ≤ 64 MB |
| Residue only | Files already known-good-suppressed or known-bad-matched never reach YARA |
| macOS quarantine | `xattr -d com.apple.quarantine sidecar/yara/yr` |

Note also that yara-x scans **container bytes** and does not decompress archive members — a string
inside a deflated ZIP is not present in the bytes being scanned.

---

## 10.7 Content extraction finds nothing

| Check | Requirement |
|---|---|
| Both flags | `--lab` **and** `--content-extraction` |
| `--target` | Must point at the documents. This module is the one that walks it |
| Extension | Must be in the supported set |
| Container validity | A `.doc` that is not valid OLE2 is skipped with a footprint entry naming the exception |
| OCR only | Needs the vendored `tesseract`/`pdfium` sidecar. Absent ⇒ Tier-1 parsing still runs |

---

## 10.8 The scan failed

Everything goes to stderr; exit code 1. **Nothing else is written** — an unhandled exception would
let the OS crash reporter write a file onto the target.

A **partial `footprint.json`** may still exist. It discloses every side effect up to the moment the
run stopped and marks the run incomplete. **Retain it with the case.**

```
scan cancelled before completion — no report was generated for this run.
PARTIAL footprint log written to <path> — it discloses every side effect ForenSight had
caused up to the moment this run stopped…
```

The tool searches for it recursively, because the run may have died inside a case folder or a
run-stamp folder.

---

## 10.9 Report will not open

| Symptom | Cause | Fix |
|---|---|---|
| Browser hangs or refuses | Report too large | `--report-fact-cap 1000`. A full-system scan once produced a 177 MB report no browser could open |
| Blank page | Corrupt output | Check the exit code and the footprint |
| Missing styling | — | Should be impossible: everything is inlined. Report as a bug |

---

## 10.10 Case-number rejected

Validated as a **path segment**, identically by CLI and GUI from one implementation:

| Rejected | Why |
|---|---|
| `/ \ : * ? " < > \|` | Illegal in a path segment on some supported host |
| Control characters | Illegal, and invisible in the UI |
| `.` or `..` | Would resolve the case folder to `--output` itself or its **parent** — a write outside `--output` |
| Trailing `.` | Windows silently strips it, so the folder no longer matches what was typed |
| `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9` | Reserved device names; a folder cannot be created |

---

## 10.11 Diagnostic one-liners

```bash
# module and sub-artifact inventory
python3 -c "
import json,collections,sys
f=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]; b=collections.defaultdict(collections.Counter)
for x in f: b[x['ModuleId']][x['SubArtifact']]+=1
for m in sorted(b):
    print(f'{m}  ({sum(b[m].values())})')
    for s,n in b[m].most_common(): print(f'    {n:7d}  {s}')
" facts.json

# findings by severity
python3 -c "
import json,collections,sys
print(collections.Counter(json.loads(l).get('Severity') for l in open(sys.argv[1]) if l.strip()))
" facts.json

# everything the run skipped
python3 -c "
import json,sys
for e in json.load(open(sys.argv[1])):
    d=e.get('Detail') or ''
    if 'skip' in d.lower() or 'fail' in d.lower(): print('-',d[:200])
" footprint.json

# verify the exhibit's provenance claim
shasum -a 256 facts.json
```
