# 7 — Sidecar provisioning

The **sidecar** is the tool medium's data tree: keyword lists, hashsets, YARA rules, indicator lists
and thresholds. Analysers read it and never read the target or the network.

`--sidecar <path>`, defaulting to the binary's own directory.

**Every folder is optional.** A missing folder disables that tier, and the Scan Activity Log records the skip. It is
not an error. An absent folder and a malformed file both produce
"nothing found", so verify provisioning and do not assume it.

```
sidecar/
├── keywords/            *.txt   one term per line
├── keywords-regex/      *.txt   one pattern per line
├── hashsets/
│   ├── known-bad/       *.txt or *.hashidx
│   └── known-good/      *.txt or *.hashidx
├── yara/                the yara-x binary
├── yara-rules/          rules.yar   ← this exact filename
├── encryption/          encryptor dictionary + thresholds
├── ioc/                 C2 IPs, domains, filename patterns
├── correlation/         HQ correlation rule packs (*.json), ships empty
├── acquirers/           vendored RAM acquirers + signed manifest
├── oui/                 oui.csv
└── templates/           triage_profile.json
```

The Scan Activity Log records every file loaded by name and SHA-256. Chain-of-custody
reproducibility needs the exact list that ran.

---

## 7.1 `keywords/`

Plain text, one term per line.

| Filename | Mode |
|---|---|
| `name.txt` | Whole-word (`\b…\b`) |
| `name.substr.txt` | Substring |

```
hawala
burner phone
proceeds of crime
mule account
```

All terms in one file compile into a single alternation regex, so a 5,000-word list costs one
pass and not 5,000. Severity: Medium.

---

## 7.2 `keywords-regex/`

One .NET regex per line. Compiled individually, because user patterns can carry capture groups
or backreferences that do not combine safely under alternation. Each carries a hard match timeout; a
timeout gives "no match" for that one pattern and the rest of the list still runs.

### Warning: `RegexOptions.IgnoreCase` is forced

This is the most common provisioning mistake. It shows as a very large number of matches.

A pattern written to match a SWIFT/BIC code:

```regex
\b[A-Z]{6}[A-Z0-9]{2}\b
```

matches every eight-letter word, because `[A-Z]` under `IgnoreCase` matches lowercase too. On a
real scan of a developer Mac this one pattern produced 39,225 findings, including `Messages`, `metadata`,
`Contents`, `sourceid`, `installd`.

Wrap case-sensitive patterns in `(?-i:…)`:

```regex
(?-i:\b[A-Z]{5}[0-9]{4}[A-Z]\b)
(?-i:\b(?:BIC|SWIFT)\s*[:=]?\s*[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?\b)
```

The second pattern also shows that a bare eight-letter uppercase token cannot be identified as
a BIC. Anchor the pattern on the label. The corrected list produced 56 findings on the same scan.

### Validating a list before deployment

Test the list against ordinary text as well as against the strings it should match:

```python
import re
pats = [l.strip() for l in open("identity-documents.txt") if l.strip()]
cs   = [re.compile(p, re.IGNORECASE) for p in pats]   # matches the loader exactly

noise = ["Messages","metadata","Contents","installd","LaunchAgent",
         "https://example.com/watch?v=12345678901234567"]
truth = ["ABCDE1234F","AB 12 34 56 C","123-45-6789","BIC: DEUTDEFF500"]

for n in noise:
    hits = [m.group(0) for c in cs for m in c.finditer(n)]
    print(("FAIL " if hits else "ok   ") + repr(n), hits or "")
for t in truth:
    hits = [m.group(0) for c in cs for m in c.finditer(t)]
    print(("ok   " if hits else "MISS ") + repr(t), hits or "")
```

---

## 7.3 `hashsets/`

The folder sets the kind (`known-good/` or `known-bad/`). No manifest is used.

### Format

One hash per line. An optional size may follow after a comma:

```
646645027c1facd8058d8c1270deb3defb7b8dff61de811c67ec2b55955ca084
f0f0c1e6bf282646204e958c2a1967759d4c0bc1cbe6c0276a6393f1552db1cb,2710
# comments and blank lines are ignored
```

MD5 and SHA-256 are both accepted; the algorithm is detected from the length.

### Warning: the parser splits on a comma, not on whitespace

```
646645027c1f…ca084  known-bad-fixture-01.txt      ← wrong: parses as nothing
646645027c1f…ca084,2710                            ← correct
646645027c1f…ca084                                 ← correct
```

With no comma, the entire line (hash and filename) is tested as hex, fails, and the entry is
dropped without a message. A hashset that does not work is usually this. Verify by counting
loaded entries in the Scan Activity Log, not by counting lines in the file.

### Severity

From a filename suffix on known-bad sets:

| Filename | Severity |
|---|---|
| `name.txt` | High (default) |
| `name.high.txt` / `.medium.txt` / `.low.txt` | As named |

Known-good sets never score. A match suppresses the finding and is counted.

### NSRL-scale sets

Text sets are capped (whole-file bytes and entry count) as a safeguard against corrupt or hostile files. Sets at NSRL scale use a binary `.hashidx` index, which the text loader skips
and which is memory-mapped without an entry cap.

### The size prefilter, and what happens without it

A known-bad set carrying per-entry sizes lets File Category prefilter: only files whose size
matches a size in the set are promoted to a full-content hash.

A set without sizes has nothing to prefilter on, so File Category hashes every
category-matched candidate, bounded by the same per-file size cap. The Scan Activity Log records this:

> *"a size-less known-bad hashset was loaded (no per-entry sizes to prefilter on) — falling back to
> hashing every category-matched candidate file"*

Include sizes where possible. They reduce the work from thousands of files to dozens.

### No hashset at all

No hashing happens. File Category hashes only when a known-bad set is loaded. If `File Hash` artifacts are expected and none appear, check for a known-bad set first.

---

## 7.4 `yara/` and `yara-rules/`

Two requirements apply, and both filenames matter.

| Item | Location | Accepted names |
|---|---|---|
| Binary | `sidecar/yara/` | `yara-macOS-arm64` / `yara-macOS-x86_64` / `yara-linux-aarch64` / `yara-linux-x86_64` / `yara.exe` (use these). Bare `yr` / `yara` / `yr.exe` are still accepted, for one binary on a single-platform stick only |
| Rules | `sidecar/yara-rules/` | `rules.yar` (exactly this name) |

A rules file under any other name is not found. For example, `yara-forge-core.yar`
in the right folder is not loaded.

> **Name the binary for its architecture. Do not use the bare name `yr`.** The release archives all
> unpack to a file called `yr`. Copying it unrenamed produces a sidecar whose binary does not
> state its CPU, and the resolver tries `yr` first on every OS, before any
> architecture-specific name. A medium carrying a correctly named `yara-linux-x86_64` and a leftover
> macOS `yr` uses the `yr` on Linux, fails with `Exec format error` and evaluates no rules.
>
> This happened: a macOS `yr` reached a Linux test machine and YARA did not run there for weeks.
> The Scan Activity Log records the skip, but a skipped YARA scan is not a result: no matches from a
> host where no rules ran does not show that no malware is present. Rename the binary on every copy.

```bash
# macOS Apple Silicon, checked against yara-x 1.19.0. Rename on copy: the archive's file is `yr`.
curl -fsSL -o yx.tar.gz \
  https://github.com/VirusTotal/yara-x/releases/download/v1.19.0/yara-x-v1.19.0-aarch64-apple-darwin.tar.gz
tar xzf yx.tar.gz && mkdir -p sidecar/yara
cp yr sidecar/yara/yara-macOS-arm64 && chmod +x sidecar/yara/yara-macOS-arm64
xattr -d com.apple.quarantine sidecar/yara/yara-macOS-arm64 2>/dev/null

cp <ruleset>.yar sidecar/yara-rules/rules.yar
```

Release assets per target, all from the same `v1.19.0` tag — provision the one matching the host the
scan will run on, not the machine building the medium:

| Sidecar name | yara-x release asset |
|---|---|
| `yara-macOS-arm64` | `yara-x-v1.19.0-aarch64-apple-darwin.tar.gz` |
| `yara-macOS-x86_64` | `yara-x-v1.19.0-x86_64-apple-darwin.tar.gz` |
| `yara-linux-x86_64` | `yara-x-v1.19.0-x86_64-unknown-linux-gnu.tar.gz` |
| `yara-linux-aarch64` | no published asset — build from source (`cargo build --release -p yara-x-cli`) |
| `yara.exe` | `yara-x-v1.19.0-x86_64-pc-windows-msvc.zip` |

The tier is Lab-only and runs only on residue: files neither suppressed as known-good nor
matched as known-bad, bounded by extension and a 64 MB size cap. An absent binary or rules file is a normal
skip. The Scan Activity Log records it and states how many candidates would have been scanned.

### Verifying it works

Use the EICAR test string, the published industry anti-malware test file. It is not malware:

```
X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
```

Save it as `.exe`, `.js`, `.ps1` or `.doc` (not `.txt`, which is outside the candidate extension
set) and scan in Lab Mode. The host's own anti-malware may quarantine the file; that does not affect the test.

---

## 7.5 `encryption/`

Encryptor-process signature dictionary and entropy thresholds.

```ini
# thresholds
min_entropy = 7.7
min_size_bytes = 5242880
```

Defaults: entropy `7.7`, minimum size 5 MiB. The container heuristic also requires
`size % 512 == 0` and no recognised container magic — that conjunction is what keeps it from
flagging every compressed file on the disk.

---

## 7.6 `ioc/`

Command-and-control IP addresses, domains and filename patterns for `analyzers.liveioc`. It also reuses the same
`hashsets/known-bad` and `known-good` folders as the file engine, because a hash matches whether it is found on disk or as a running process image. No separate
`ioc/hashsets/` tree exists.

---

## 7.7 `acquirers/`

Vendored RAM acquirers plus a **signed manifest**. ForenSight verifies the manifest before it runs any acquirer, so a swapped binary is refused. Re-sign after any change:

```bash
triage license resign-acquirers --provisioning ./dev-provisioning.json
```

---

## 7.8 `templates/triage_profile.json`

A USB-side scan-template override, in the same schema as the embedded catalog. Searched first,
before the embedded catalog, so a lab can supply its own presets without a rebuild.

```jsonc
{
  "templates": [
    {
      "id": "lab-standard",
      "label": "Lab standard sweep",
      "moduleIds": ["crossplatform.osmetrics", "crossplatform.browser", "crossplatform.liveioc"],
      "lab": false,
      "flags": { "encryptionFileTriage": true },
      "keywordRules": []
    }
  ]
}
```

`flags` is a generic name-to-value list, so a new opt-in flag needs a
catalog edit and no code change. Unknown or missing keys default to off.

---

## 7.9 `correlation/`

HQ correlation rule packs. Drop `*.json` files in `sidecar/correlation/` and the correlation stage loads them as extra playbooks, with no new build.
This folder ships empty on purpose: the build carries no live pack.

A pack only combines acts the engine already projects. It holds no code, no severity and no new
projections. A pack finding is never above High and is never Critical (`docs/decisions/correlation-engine.md` §3.6).

### Rules of the road

- Every id starts `HQ-` (letters, digits, `-`, `_`, `.`; at most 64 characters) and is unique across all files.
- Caps: 64 files, 256 KB per file, 50 playbooks per file, 8 steps per playbook (and at least 2).
- A file with anything unknown (property, field, operator, act kind, regex construct) or any cap breach is
  rejected whole and a line saying why goes to the footprint log. Nothing from it is half-loaded.
- Each loaded file is disclosed in the footprint log with its SHA-256 and playbook count. Each finding it
  produces carries `rule_source = "hq-pack:<file>@<first 8 hex of the file's SHA-256>"`, and the Correlation
  Coverage record lists the rule with its source.
- Turning built-in playbooks off turns packs off too.
- Files that do not end in `.json` are ignored.

### File shape

```json
{
  "playbooks": [
    {
      "id": "HQ-HIDDENVM-01",
      "name": "Virtual machine with its disk files",
      "group": "Hiding",
      "other_explanations": ["Ordinary local virtualization for development or testing."],
      "note": "optional: what the link does and does not prove",
      "shared_key": "Path",
      "episodic": false,
      "require_signal": false,
      "min_steps": 0,
      "steps": [
        {
          "name": "Virtual machine registered",
          "kinds": ["FileSeen"],
          "where": [ { "field": "tag", "op": "equals", "value": "vminv" } ]
        },
        {
          "name": "Disk file in the machine's folder",
          "kinds": ["FileSeen"],
          "where": [ { "field": "tag", "op": "equals", "value": "vmdisk" } ],
          "on": "Path",
          "allow_undated": true,
          "path_rel": "InsidePrev"
        }
      ]
    }
  ]
}
```

Playbook properties: `id`, `name`, `group`, `other_explanations` (1 to 8 strings) are required. `note`,
`shared_key`, `episodic`, `require_signal`, `min_steps` are optional.
`group` is one of `Matches, Hiding, Accounts, Internet, Crypto, Removable, Execution`.

Step 0 (the anchor) takes only `name`, `kinds`, `where`, `allow_undated`. Later steps also take:
`on`, `also` (join slots), `optional`, `within`, `window_minutes`, `distinct`, `from_target`, `unordered`,
`from` (index of an earlier step), `other_volume`, `no_prior`, `path_rel` (`None, FolderOfPrev, InsidePrev`;
needs `on = Path`), `burst_min`, `burst_window_minutes`, `burst_ref` (index of an earlier step).

- `kinds`: 1 to 8 of `Downloaded, Executed, FileSeen, Persisted, Installed, Connected, Listening, LoggedOn,
  LogonFailed, ExplicitLogon, Session, AccountCreated, AccountChanged, GroupChanged, LogCleared,
  ContainerMounted, Opened, DeviceConnected, Deleted, Command, Browsed, Flagged`.
- `on`, `also`, `shared_key`: `Path, Sha1, Vol, Endpoint, Pid, Sid, Name, Group, Actor, Parent, Target,
  NameSize, Fingerprint, User`.

### Conditions (`where`)

`where` is a list of 1 to 16 conditions, all of which must hold (AND). Each is `{field, op, value | values}`.

| Field | Ops |
|---|---|
| `tag`, `family`, `signal`, `path`, `name`, `account`, `endpoint`, `sha1`, `vol`, `pid`, `sid`, `group`, `actor`, `parent`, `user`, `target` | `equals`, `in` (`values`), `contains`, `exists` (`value` true/false, default true), `regex` |
| `traits` | `contains` with one of `Removable, NotTrusted, HasEnd, EndClamped, Risk, NetLogon, JustCreated` |
| `ticks`, `path_depth` | `gt`, `lt` with a whole number |

`equals`, `in` and `contains` ignore case. `regex` is compiled non-backtracking and culture-invariant, at most
256 characters, with a 1 second match timeout (a timeout counts as no match). Lookarounds and backreferences
are not supported and reject the file; write `(?i)` yourself for a case-insensitive match.
`path` is the engine's normalised path key (lower case, forward slashes), not the raw record text.

---

## 7.10 Provisioning checklist

| Goal | Provision | Verify in the Scan Activity Log |
|---|---|---|
| Keyword matches | `keywords/*.txt` | *"loaded keyword list … N entries"* |
| Pattern matches | `keywords-regex/*.txt` **with `(?-i:)`** | Entry count, then the number of findings |
| Hash matches | `hashsets/known-bad/*.txt`, comma format | Loaded entry count, not the line count |
| Known-good suppression | `hashsets/known-good/*.txt` | Suppression count |
| YARA matches | `yara/<binary>` **and** `yara-rules/rules.yar` | Both recorded by name and SHA-256 |
| RAM capture | `acquirers/` + valid signed manifest | Acquirer name and version |
| MAC vendor lookup | `oui/oui.csv` | Load entry |
| HQ correlation rules | `correlation/*.json` | Pack file name, SHA-256 and rule count |
| Custom templates | `templates/triage_profile.json` | Resolved template id |
| OCR of images and scanned PDFs | `ocr/tesseract(.exe)` **per OS+arch** and `ocr/tessdata/*.traineddata` | tesseract binary named with SHA-256, plus the detected language list |

> The OCR row gives no visible error. With no `ocr/tesseract` the scan still succeeds and
> exits 0. Every image records *"tesseract/tessdata not provisioned on sidecar"* and
> produces no text, which looks the same as images that contain no text. See
> `docs/manual/18-bundling-tesseract.md`, and `docs/manual/17-release-packaging.md` for the
> release checklist that covers this and every other per-OS component.
