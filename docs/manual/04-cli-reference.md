# 4 — CLI reference

Every capability is reachable headlessly. The GUI is a thin shell over this same registry — there are
no divergent code paths.

```
triage <command> [options]
```

| Command | Purpose |
|---|---|
| [`list-modules`](#41-list-modules) | List modules applicable to this host OS |
| [`scan`](#42-scan) | Run modules against a target and write a report |
| [`filter`](#43-filter) | Filter a completed scan's facts — no re-scan |
| [`search`](#44-search) | Query a persisted content index — no re-scan |
| [`license status`](#45-license-status) | Inspect licence validity and entitlements |
| [`license request`](#45a-license-request) | Write a licence request for **this** medium, to email to the vendor |
| [`license issue`](#45b-license-issue) | **VENDOR** — sign a licence from a customer's request, and record it |
| [`license keygen-dev`](#46-license-devlab-commands) | **DEV/LAB** — generate a dev keypair |
| [`license issue-dev`](#46-license-devlab-commands) | **DEV/LAB** — mint a host-bound licence |
| [`license resign-acquirers`](#46-license-devlab-commands) | **DEV/LAB** — re-sign the acquirer manifest |

---

## 4.1 `list-modules`

```bash
triage list-modules
```

Prints the detected host OS and every module the registry exposes for it, with each module's
supported-OS set. Modules for other platforms are filtered out — the registry does the OS gating so
no caller has to.

---

## 4.2 `scan`

### Required

| Option | Description |
|---|---|
| `-m, --module <id>` | Module id, a comma-separated list, or `all`. `all` is standalone — it cannot be combined with explicit ids. Mutually exclusive with `--template` |
| `--template <id>` | A named template, or a path to a single-template JSON file. Mutually exclusive with `-m` |
| `-t, --target <path>` | Target path or volume, read-only |
| `-o, --output <dir>` | Report output directory — **the only path written to** |
| `--case-number <id>` | Chain-of-custody identifier. Names the folder the report lands in. Cannot contain characters illegal in a file name |
| `--license <path>` | The signed licence. **Required** — any failure refuses the scan entirely |

Supply exactly one of `-m` or `--template`.

### Phone scans

| Option | Description |
|---|---|
| `--phone-data <list>` | With `--device` only. A comma list of the data categories to collect — the report's own phone groups. iPhone: `os` (OS Artifacts), `browser` (Browser Data), `comms` (Messages & Calls), `whatsapp`, `photos`, `notes`. Android: `os`, `comms`, `photos` (Android has no WhatsApp category: its app sandbox keeps those databases from a non-root reader, so `whatsapp` is refused for an Android phone). Omitted = all. `none` collects the Device row only (no backup, no Collector app). An unknown id is refused before anything is written (exit 1). The Device row is always collected. Unselected data is disclosed in the footprint as "not selected by the operator", never as absent from the phone. **iPhone:** every category, `os` included, takes the encrypted backup. The backup is the core of an iPhone scan, and Accounts, Wi-Fi networks and configuration profiles exist only inside it. Parsers for unselected categories are skipped. The backup is skipped only when no category is selected at all, which the GUI allows and the CLI allows with `--phone-data none`. The Device row's `backup_status` then reads "not taken — no selected category needs it". **Android:** the Collector app always streams every artifact, so rows from unselected categories are dropped on the host and kept only in the saved raw stream. With no category selected (GUI, or `--phone-data none`), the app is not installed. The Sysdiagnose and Android Syslogs modules are separate modules, chosen with `-m`, and are not gated by this flag. Example: `--phone-data os,whatsapp,comms` |

### Mode

| Option | Description |
|---|---|
| `-l, --lab` | Lab Mode — unlock heavy analysis. Default is fast Live Triage |
| `--sidecar <dir>` | Base directory holding `keywords/`, `keywords-regex/`, `hashsets/`, `yara/`, `yara-rules/`, `encryption/`. Always local tool media — never the target, never the network. Default: the binary's own directory |
| `--parallel-modules <n>` | How many collector modules run at once. Default **4**. `1` runs them one at a time in registry order, as before parallel collection existed — except that a physical `--capture-ram` image is always taken first, at every cap (order of volatility). Two whole-volume walks (deleted files, carving, content extraction, the `*.artifacts.lab` tiers) never overlap, two bulk writers to `--output` never overlap, and the RAM image is taken alone. **When omitted**, the disk behind `--target` is probed read-only — Linux `/sys/block/<disk>/queue/rotational`, Windows `IOCTL_STORAGE_QUERY_PROPERTY` seek-penalty, macOS `diskutil info` `SolidState` — and a **rotational (HDD) disk gets 1**; an SSD or an undetectable media type gets 4. The cap used and why is one footprint line and a row in the report's scan settings. Above 1, the footprint also notes that live process/socket tables may list ForenSight's own child processes from sibling modules (every one PID-logged) |
| `--workers <n>` | Worker threads each module may use for its inner work: file hashing, YARA scanning (`yr -p` and the per-file lanes) and `$MFT` deleted-file content hashing. It is also an upper limit on loops that already scale with the core count (content extraction, file categories, journald, unified logs, Authenticode, `$MFT` record parsing, PII matching). A cost control: lower it to keep the machine responsive, raise it on a many-core workstation. `1` to `64`; larger values are lowered to 64. **When omitted**: logical cores minus one, capped at 16, or **2** when the same read-only media probe as `--parallel-modules` says the target disk is rotational (HDD). The probe runs once per scan and feeds both settings. The value used and why is one footprint line and a row in the report's scan settings |

### Opt-in capabilities

Each is **off by default**. Each is disclosed in the footprint whether used or not.

| Option | Effect | Cost you are accepting |
|---|---|---|
| `--encryption-file-triage` | EFS bit + archive-encryption bit + Shannon entropy on the File Category walk | Bounded 4 KB first-block reads |
| `--bitlocker-recovery-key` | Read the BitLocker recovery key/protectors the OS holds | **Reads a real secret.** Windows, elevated, disclosed in report + footprint |
| `--active-network-sweep` | Active subnet discovery — one UDP datagram per candidate host on eligible /24-or-narrower interfaces, then re-read the ARP cache | **Emits packets other machines on the segment can see.** Skipped in Lab Mode |
| `--external-ip` | One HTTPS GET to `api.ipify.org` for the target's public IP | **The only outbound request the tool ever makes.** On a seized machine this is egress you cannot recall, visible in the suspect's own network logs |
| `--screenshot` | Capture the desktop, written to `--output` | macOS-implemented in v1; Windows/Linux accept the flag and disclose it as inert |
| `--capture-ram` | Capture physical memory | **Loads a kernel driver (Windows) or module (Linux)** — fully disclosed. Slow, multi-GB. Image written **only** to `--output`/external media. macOS: logical volatile state only — Apple Silicon has no physical image |
| `--content-extraction` | Parse document/image bodies + OCR | **Requires `--lab`.** Lab Mode alone does not enable it |
| `--no-ocr` | Skip OCR inside content extraction | **Only meaningful with `--lab --content-extraction`** (otherwise a stderr note, and the report marks it inert). Documents, e-mails and text-layer PDFs are still read in full; images and scanned/image-only PDF pages are not read for text and the OCR sidecar is never started. OCR is the slowest part of a Lab scan. The footprint log states how many images and scanned PDFs were skipped; each scanned PDF is kept as a row. The GUI's "Read text in images and scanned PDFs (OCR)" checkbox on the Document Text card sets the same switch |
| `--content-scope <dir>` | Repeatable. Read documents only from these folders instead of the whole `--target` | **Requires `--content-extraction`.** A cost control, not a relevance filter: everything else is not read, and the footprint log says so. The GUI's "Search in" dropdown on the Document Text card sets it |
| `--deleted-scope <dir>` | Repeatable. Report only deleted files whose ORIGINAL location was under these folders | A reporting filter, not a speed control: recovery still reads the whole volume. Files with no recorded original location are kept (they cannot be shown to be outside); the footprint counts both. The GUI's "Show deleted files that were in" dropdown on the Deleted Files card sets it |
| `--hide-unknown-deleted` | Drop deleted-file records no recovery tier could resolve an original folder for | OFF by default — on a busy Windows volume these can run to thousands of rows. Independent of `--deleted-scope`: a *known* location outside the chosen folders is still dropped by that filter instead. Recovery still reads the whole volume; the hidden count is disclosed in the footprint log. The GUI's checkbox on the Deleted Files card sets it |
| `--carve-unallocated` | Recover deleted files from **free space**: signature-carve only the unallocated clusters the allocation map names, into `--output/carved/`, each body hashed | **Requires `--lab`.** Slow and false-positive-heavy. File slack and allocated space are **not** scanned. If the allocation map cannot be read, the carve falls back to the whole disk and the footprint says so |
| `--carve-whole-disk` | Carve the **whole disk** — allocated space, file slack and volume slack as well as free space | **Requires `--lab`.** Turns carving on by itself (`--carve-unallocated` is not needed too). Much slower, and re-finds files that still exist by name |
| `--no-carve` | Turn carving **off** (both `--carve-unallocated` and `--carve-whole-disk`) even when the chosen `--template` asks for it | The only flag that can VETO a template — every other merges by OR. `full-forensic-sweep` forces carving, which on a large volume is a multi-hour pass over every unallocated cluster; without this the only way to decline was to abandon the template and hand-list its modules. The footprint records the refusal, so an empty Carved File section is never mistaken for a carve that found nothing. **RAM capture has no such override** — it is bounded by the size of RAM and cannot be collected after the fact |
| `--recover-filevault-snapshots` | Mount a local Time Machine snapshot **read-only** and diff it | macOS. Runs **only** when the zero-footprint raw tier — which always runs first — recovered nothing. A reversible, non-disk-persistent mount-table mutation, fully disclosed. **Not** implied by `--lab` |

### Opt-outs — collection scope and noise

Each of these **widens** what is collected. The default in every case narrows to what evidences an
actor's action, and every narrowing states its exact counts in the footprint log, so nothing is ever
hidden silently.

| Option | Effect | Default behaviour it turns off |
|---|---|---|
| `--all-filesystem-records` | Enumerate every record on the volume in the three NTFS walks (`$MFT` timeline, `$MFT` deleted-record walk, `$UsnJrnl`) | Gateway #24 §7 collection scope. On an **operating-system volume** (one carrying `\Windows\System32`) the walks collect everything except the `\Windows` vendor payload — component store, driver store, servicing and update caches — keeping the `\Windows` subtrees that record actions (`Prefetch`, `System32\config`, `System32\winevt`, `System32\Tasks`, `INF`, `appcompat`, `System32\sru`, `System32\spool`, `System32\wbem\Repository`, and the rest). A volume with **no** `\Windows\System32` is a data volume and is walked in full either way. The roots actually walked are listed verbatim in the footprint; a record whose path could not be resolved is always kept |
| `--all-container-logs` | Collect every line of every container's stdout/stderr, uncapped | The security-indicator ruleset (Gateway #21 amendment, 2026-09-02, which supersedes §7 Q1 "Lab = full logs"). By default a container log line is collected only when it matches one of nine enumerated rules — `secret-exposure`, `auth-failure`, `privilege-escalation`, `container-escape`, `shell-execution`, `web-attack`, `persistence`, `exfiltration`, `error-fault` — and the rule that matched is recorded on the fact as `matched_rule`. Matching lines are then capped at 5,000 per container, oldest dropped first. Every log also yields a `Container Log Summary` fact naming the file's absolute path on the target, its size, its total line count and exactly what was dropped. **The limitation:** the keyword/PII/hash analyzers run over collected facts, so an unmatched line is never offered to them. Container identity, lifecycle, image, bind mounts, privilege/network posture, volumes, the writable upper layer and its whiteouts are collected in full either way |
| `--keep-servicing-artifacts` | Report Windows component-store artifacts (`.cat`/`.manifest`/`.mum`/`.mui`/`.cdf-ms`, and vendor component identities) in the three NTFS walks | Suppression by what the file provably **is**. Measured: 99.97% of the deleted-record walk, consuming its whole cap before it reached a user document |
| `--all-event-ids` | Collect every record from every Windows event channel in the Lab tier | The high-value event-ID target set. Log-clearing (1102/104) and every finding-mapped ID are collected either way |
| `--all-log-records` | Collect every line from the Linux journald, syslog and package-history walks | The actor-action target set, keyed on what **produced** the record — never on severity, because a kernel warning is high priority and evidence of nothing while `session opened for user root` is info-level and is what an investigation reads. The journal/audit tamper trail is kept unconditionally |

### Report volume

| Option | Description |
|---|---|
| `--since <days>` | Exclude artefacts older than N days. Excluded artefacts are removed from `facts.json` and `report.html`. An artefact is kept when an analyser scored a finding of Medium or above against its path, or a correlated finding cites it. Off by default, because an age limit would hide older artefacts that possession cases depend on |
| `--report-fact-cap <n>` | Facts per sub-artifact inlined into `report.html`. Default 5000; `0` = unlimited. The cap exists because a full-system scan produced a **177 MB report no browser could open**. The cap is **ABSOLUTE, findings included**: facts scored Medium or above, and every Critical finding, get **FIRST CLAIM** on it (most severe, newest first within a tier), so they are trimmed last and least — but a table whose findings alone exceed the cap still trims, from its least severe/oldest end. `facts.json` is never capped |

### Report time zone and case database

| Option | Description |
|---|---|
| `--timezone <IANA id>` | The zone `report.html` opens in, e.g. `Asia/Kolkata`, `Europe/London`, `UTC`. Default: the system time zone of the machine running ForenSight (in live triage, the examined machine), read from `TZ` or the name of the `/etc/localtime` link (Windows: the configured zone, mapped through CLDR). If neither names a known zone the report defaults to UTC and the footprint says the system zone could not be resolved. Offsets shown come from tz data embedded in ForenSight; no host zone file is opened. Unknown ids are refused before anything is written (exit 1). **Display only** — the report has a one-click UTC switch, and `facts.json`, `case.sqlite` and every export keep the collected UTC values |
| `--no-db` | Skip the case database. By default the run's final fact list (the same facts as `facts.json`, after system-noise removal) is also written as `case.sqlite` beside `report.html`, inside `--output` only |

Every run ends by writing `SHA256SUMS.txt` in the output folder: the SHA-256 of every other file in it (`report.html`, `facts.json`, `footprint.json`, `case.sqlite`, carved and extracted files), sorted by path, not listing itself. Entries it cannot hash or does not enter (links, pipes/sockets/devices, other mounted devices) are listed as `UNREADABLE  <path>  (<reason>)` lines; `shasum -c` reports them as improperly formatted lines. A manifest that cannot be written is a warning on stderr, never a failed scan. Verify a folder with `shasum -a 256 -c SHA256SUMS.txt` (macOS) or `sha256sum -c SHA256SUMS.txt` (Linux), run from inside it.

Before the manifest, the run writes a `hashes/` folder: one `hashes/<module-id>.csv` per module that hashed at least one object during the scan, plus a `README.txt`. Each row is one object and its digests — columns `Sub-Artifact`, `Object Hashed`, `File Path`, `File Size (bytes)`, `MD5`, `SHA-256`, `Record / Container`, plus `SHA-1` on `windows.artifacts.csv` (the Amcache SHA-1 Windows recorded over the first 31,457,280 bytes of a file, labelled as not computed by ForenSight) and `Known-Bad Match` on the carving and hash-match analyzer files. It is built from the final fact list (the same facts as `facts.json`), so nothing on the target is read again to write it. Digests that are not ForenSight's own hash of a file or byte object (SSH key fingerprints, the YARA ruleset digest) are left out and counted in the footprint. A run that hashed nothing writes no `hashes/` folder. `SHA256SUMS.txt` lists every file in it.

### Content index

| Option | Description |
|---|---|
| `--export-index` | Export `content-index.fts.db` beside `report.html`. **Requires `--lab`.** Encryption is always on — supply one of the two below |
| `--index-passphrase <p>` | Argon2id. Portable: any reviewer with the passphrase opens it anywhere. Mutually exclusive with `--index-license-bound` |
| `--index-license-bound` | HKDF over the licence + this medium's controller serial. Stricter: unreadable off the creating stick |
| `--index-soft-cap-mb <n>` | Soft cap on total indexed text before a footprint warning. Default 1024. No hard cap; indexing continues past it |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Completed; report written |
| `1` | Failed or cancelled. Everything goes to stderr — **nothing else is written**, because an unhandled exception would let the OS crash reporter write a file onto the target |

On failure, a **partial `footprint.json`** may still exist. It discloses every side effect caused up
to the moment the run stopped, and its final entry marks the run incomplete. **Retain it with the
case** — an interrupted scan still owes a disclosure record.

---

## 4.3 `filter`

```bash
triage filter --facts <path>/facts.json --term "hawala"
triage filter --facts <path>/facts.json --smart "<rule>"
```

Re-opens a completed scan's facts and filters by term. Post-scan metadata filtering, no re-scan, no
target access.

---

## 4.4 `search`

```bash
triage search --index <path>/content-index.fts.db --query "ledger"
```

Re-opens a persisted content index. Requires the same key material used at export — either the
passphrase or the licence + originating medium.

---

## 4.5 `license status`

```bash
triage license status --license ./license.forensight
```

Prints the host device fingerprint and how it was derived, licence validity, licensee, feature tier,
issue/expiry dates, bound fingerprint, clock-rollback detection, entitled module
list, and the scheme's own honest limitations.

---

## 4.5a `license request`

```bash
ForenSight license request --out forensight-request.json
```

**Run it from the medium ForenSight will live on.** The licence binds to the storage device the
binary is running from at that moment — a request made from a laptop's internal disk produces a
licence that only works on that laptop. The command prints the resolved medium, the device
fingerprint and what the binding means *before* it writes the file.

| Option | Meaning |
|---|---|
| `--out <path>` | **Required.** Where to write the request JSON |

If the controller serial is unreadable the command **refuses to write anything** and exits non-zero.
No placeholder, no fallback to another disk. See [09 §9.6](09-licensing.md).

---

## 4.5b `license issue`

**Vendor / signing station only.** The production twin of `issue-dev`: same signing path, but the
fingerprint comes from the customer's request file instead of this host. Full procedure in
[16 — The signing station](16-signing-station.md).

```bash
triage license issue --request ./forensight-request.json --out ./license.forensight \
  --provisioning ./dev-provisioning.json --licensee "Delhi Police Cyber Cell" \
  --tier LAB --days 365 --ledger ./issuance-ledger.csv
```

| Option | Meaning |
|---|---|
| `--request <path>` | **Required.** The customer's request JSON. Treated as untrusted input — validated field by field, never coerced |
| `--out <path>` | **Required.** Where to write the signed licence |
| `--provisioning <path>` | **Required.** The bundle holding the Ed25519 private seed. Signing-station only |
| `--licensee <name>` | **Required.** Recorded in the signed licence and the ledger |
| `--tier <LIVE\|LAB>` | Default `LAB`. LIVE = on-scene triage incl. RAM capture; LAB = LIVE + every Lab-mode module |
| `--days <n>` | Default 365. Must be 1–3650 — there is no revocation |
| `--ledger <path>` | Append-only issuance CSV. Default: `issuance-ledger.csv` beside `--out` |
| `--yes` | Skip the confirmation prompt. Scripted stations only |

The request supplies **only** the fingerprint and a description to eyeball. Tier, expiry and the LE
flag come from these flags and never from the file. The command prints exactly what is about to be
signed and waits for `yes` before writing.

---

## 4.6 `license` DEV/LAB commands

**Not for production.** These generate development keys, not lab keys.

| Command | Purpose |
|---|---|
| `keygen-dev --output <dir>` | Generate a dev Ed25519 keypair, sealed entitlement blob and signed acquirer manifest |
| `issue-dev --provisioning <bundle> --output <lic> [--tier LAB] [--licensee <n>] [--days <n>]` | Mint a licence bound to **this host's** live fingerprint |
| `resign-acquirers --provisioning <bundle>` | Re-sign the acquirer manifest with the existing key. Does not touch licences |

`dev-provisioning.json` holds private key material. **Keep it off-repo.**

---

## 4.7 Argument safety

**No process is ever spawned with a concatenated shell string.** Every child process — `manage-bde`,
`system_profiler`, `lsof`, `yr`, a RAM acquirer — is invoked with an **argument array**. There is no
shell in the path, so there is no shell-injection vector from a filename or a path on the target.

Gateway #15 modules go further and are barred from spawning a child process at all, enforced by the
test `OsArtifactsCliIntegrityTests.No_gateway15_module_spawns_a_child_process`.
