# Gateway Review #2 — Browser Artifacts

> **Type:** Planning.md §0.1 Mandatory Gateway Architectural Gate
> **Module:** `Browser Artifacts` (parent, cross-platform — Planning.md §7)
> **Status:** ✅ APPROVED by user 2026-07-17 — Option C (Hybrid, per-OS access tier + artifact-typed routing). §5 decisions are now LOCKED. Approval rider: Chromium-family scope expanded to include **Opera, Opera GX, and Vivaldi** (same format, additional profile roots — see §4 profile discovery).
> **Scope (§7, expanded):** Chrome/Chromium-family (Chrome, Edge, Brave, Opera, Opera GX, Vivaldi), Firefox, and Safari on Windows/macOS/Linux — history · downloads · cookies (metadata, decryption only as an explicit deferred option) · autofill + login *metadata* · extensions · sessions/open-tabs · bookmarks · cache metadata · keyword/URL/title text surfaced as facts for later regex/keyword analyzers. **Deleted/incognito history is generally unrecoverable — flag it, never silently omit** (§7).
> **Nature:** cross-platform parent (`/modules/crossplatform`) fanning out to per-browser + per-OS sub-collectors, unified behind one registry entry. Collector emits **facts only** — no scoring, no keyword judgement (analyzers do that per §6).

This review inherits the template and the locked decisions set by Gateway #1 (`os-artifacts-metrics.md`) — specifically the Windows raw-volume-read discipline for locked files, the OUTRIDER normal-vs-admin elevation split, and the "macOS CLI shell-out for v1" posture. Where this module diverges from those, it says so explicitly.

---

## 0. Framing — why browser artifacts are their own animal

OS Artifacts (Gateway #1) was almost entirely small hive reads and cheap point queries. Browser Artifacts is different in one structural way that drives the entire design: **the primary evidence stores are live SQLite databases that a running browser holds open in WAL mode.** Chrome's `History`, `Cookies`, `Web Data`, `Login Data`; Firefox's `places.sqlite`, `cookies.sqlite`, `formhistory.sqlite`; Safari's `History.db` — every one of them is a SQLite file that, on a live target with the browser running, has a companion `-wal` (write-ahead log) and `-shm` (shared-memory index) sitting next to it, and is locked against the naive file API.

That creates three collisions with the non-negotiables (§3–4) that this whole review exists to resolve:

1. **Locked-file access.** Opening a browser-held SQLite DB through the standard file API either fails (lock) or, worse, if opened read-write, causes SQLite to **checkpoint the WAL and write to the target** — a footprint and integrity violation. Gateway #1 already chose raw-volume reads for locked Windows hives; we must decide the browser-DB equivalent on all three OS.
2. **SQLite's own side-effects.** Even a "read-only" open of a WAL-mode DB can, in the wrong mode, create or truncate `-wal`/`-shm` files on the target. We must open in a mode that provably cannot create those files on the on-target path.
3. **Timestamp mutation.** Touching `History` through the file API bumps its `atime`; parsing the profile directory can bump directory `atime`. §4 forbids this.

Beyond the DBs, the module also touches **non-SQLite** stores that each need their own reader: Chrome `Bookmarks` / `Preferences` / `Secure Preferences` / `Local State` (JSON), Chrome `Sessions/*` (SNSS binary), Firefox `sessionstore.jsonlz4` (LZ4-compressed JSON), Firefox `logins.json` + `key4.db` (NSS), Safari `Cookies.binarycookies` (binary), Safari `Downloads.plist` / `Bookmarks.plist` / `LastSession.plist` (plist), and cache directories (Chrome Simple Cache / block-file; Firefox `cache2/`) where we take **metadata only**, never carve blobs on-scene.

Per §6.1, output is a mix: browsing history, downloads, and bookmarks are **System Context Metrics** (baseline activity); a download from a known-bad host, an extension sideloaded from outside the store, a URL matching a keyword list — those become **Threat Anomalies** *only after the analyzer layer scores them*. This module hands over facts (URL, timestamp, title, download target path, extension ID, cookie host+name) and stops.

**Decryption stance up front:** cookie *values* and saved-login *passwords* are DPAPI-wrapped (Windows), Keychain-wrapped (macOS), or NSS/`key4.db`-protected (Firefox). On-scene we collect them as **metadata only** — host, name, path, timestamps, "value present/encrypted: yes" — and defer any actual decryption to an explicit, separately-gated Lab-Mode option (§4, Option-C decryption sub-decision). This keeps Live Triage fast, avoids DPAPI/Keychain prompts on-scene, and keeps the sharpest privacy/legal surface behind an explicit switch.

---

## 1. Industry Standard — how tier-one tools triage browser artifacts on-scene

**Magnet OUTRIDER** (primary analog, full treatment in §3). OUTRIDER's on-scene job is fast *triage and detection* — it surfaces browsing-history hits against its keyword/URL lists and flags illicit-content indicators, running from portable media in minutes. Deep, exhaustive browser reconstruction (full cache carving, timeline correlation, deleted-record recovery, decryption) is the job of its heavyweight sibling **Magnet AXIOM**, not OUTRIDER. That division — *triage collects and flags live; the lab tool reconstructs* — is exactly our Live-Triage-vs-Lab split (§13/§4), and OUTRIDER is the closest fit to what this module should do on-scene.

**Magnet AXIOM (lab reference, not the on-scene target).** AXIOM is the "do everything" browser tool: it parses Chrome/Chromium (history, cache, cookies, current session, top sites, logins, favicons, downloads, search terms, sync data), Firefox (`places.sqlite`, bookmarks, downloads), and 12+ Chromium-based browsers, recovers records from WAL and unallocated space, and decrypts protected stores. It anchors the **ceiling** of what browser artifacts contain — useful as a coverage checklist for what facts *exist* — but its imaging/carving workflow is deliberately **out of scope** for on-scene triage. We borrow its artifact taxonomy, not its depth.

**KAPE.** Two-stage, and directly instructive. KAPE **Targets** (`.tkape`) — `Chrome`, `Chromium`, `Edge`, `Firefox`, `BrowserCache`, etc. — *copy the artifact files* (the SQLite DBs **plus their `-wal` and `-shm` companions**, JSON, session files) using KAPE's **raw NTFS handle**, which copies locked, browser-held files without going through the file API or tripping the lock. KAPE **Modules** (`.mkape`) then run a parser (e.g. Zimmerman's `SQLECmd`, Hindsight) *against the copies*, offline. The takeaways for us are two: (a) **you must copy the `-wal`/`-shm` alongside the main DB or you lose the most recent, un-checkpointed records**; (b) raw-file collection sidesteps both the lock and the timestamp problem. This is the spine of our recommended option.

**Velociraptor.** Live-query philosophy via VQL. Its browser artifacts (`Windows.Applications.Chrome.History`, `.Cookies`, `.Extensions`, Firefox equivalents) read the live profile by **copying the SQLite file to a temp location and opening the copy** (or using SQLite in read-only/immutable mode) precisely to avoid locking and mutating the live DB. It confirms the mainstream live-triage technique: never open the on-target DB read-write — copy-then-parse, or immutable-open.

**FTK Imager / EnCase.** Heavyweight imaging. Relevant only for the **raw volume/sector read** discipline (mount `\\.\PhysicalDrive` read-only, pull the profile files out of the file system without the OS file API), which is the mechanism Gateway #1 already locked for Windows locked files. We reuse the discipline, not the imaging workflow.

**Net industry pattern:** two camps again — **raw-copy-then-parse** (KAPE/FTK/EnCase) and **live-immutable-query** (Velociraptor). And a clean triage-vs-lab division of labour (OUTRIDER vs AXIOM). The consistent, non-negotiable rule every one of them follows: **never open the browser's live DB read-write; either copy it (with its WAL/SHM) or open it immutable/read-only.**

---

## 2. Open-Source Baseline — collection mechanics

**Hindsight (`obsidianforensics/hindsight`).** The reference open-source Chromium/Firefox browser parser. It parses history/URLs, download history, cache records, bookmarks, autofill, saved-password *records*, preferences, extensions, HTTP cookies, and LevelDB/Local Storage, then correlates into a unified timeline. Its collection discipline is the model: it operates on a **copy** of the profile and opens SQLite stores without mutating the source. It documents the WAL problem explicitly — records live in the `-wal` may be absent from the main DB until checkpointed, so you either copy the WAL or let SQLite replay it against a copy. Hindsight is a design reference; we re-implement the collection in C# rather than embed a Python tool (Planning.md §3 rules Python out of the shipped product).

**Eric Zimmerman's tools — `SQLECmd` + `WxTCmd`/`JLECmd` family.** `SQLECmd` runs curated SQL maps against known forensic SQLite DBs (Chrome `History`/`Cookies`/`Login Data`, Firefox `places.sqlite`/`cookies.sqlite`, and more), producing normalized CSV/facts. It is a **.NET** tool built on the same SQLite stack we would use, and its SQL maps are a court-referenced source of *which tables/columns matter* (Chrome `urls`, `visits`, `downloads`, `keyword_search_terms`; Firefox `moz_places`, `moz_historyvisits`, `moz_annos`, `moz_bookmarks`). It runs against files, offline — zero live-API footprint. This is our direct-line parser reference for the SQLite side, consistent with Gateway #1's use of `Registry.dll`.

**UAC (`tclahr/uac`) — the Unix collection reference.** UAC's browser artifact definitions (YAML → `file`/`find`/`stat` collectors) simply **copy** the browser profile files (`places.sqlite*`, `cookies.sqlite*`, `History*`, `Cookies*`, `sessionstore.jsonlz4`, Safari `History.db*`) off macOS/Linux, respecting order of volatility, and hash them — parsing happens later. It is the reference for "copy the file triad (main + `-wal` + `-shm`), don't parse in place" on the Unix side, and for volatility-ordered, portable-media, no-install collection. It also documents that on macOS the Safari/`~/Library` paths sit behind **TCC / Full Disk Access** and will simply be unreadable without it — matching Gateway #1's macOS FDA handling.

**plaso / dfVFS (log2timeline).** The exhaustive open-source timeline engine; its `chrome_*`, `firefox_*`, `safari_*` parsers enumerate the full column-level fact set and, via **dfVFS**, read artifacts through a raw file-system layer rather than the OS file API — the open-source analog to our raw-volume read. Reference for completeness of the fact schema and for the raw-read approach; too heavy to embed, but validates the target column set.

**Dissect (Fox-IT).** Modern Python IR framework that reads browser artifacts through its own **read-only volume/file-system abstraction** (`target-query -f browser.history`), never mounting or writing the source. Another confirmation that the professional baseline reads browser stores through a read-only FS layer and copies/immutable-opens the SQLite DBs.

**Baseline synthesis:** every serious open-source tool converges on the same two mechanics — **(1)** get the SQLite DB *plus its `-wal`/`-shm`* without mutating or locking the live file (copy via raw FS, or immutable-open), and **(2)** parse offline with a known column map. We have license-compatible .NET building blocks for both: `Microsoft.Data.Sqlite`/`System.Data.SQLite` for parsing, the Gateway #1 raw-volume reader for Windows locked files, and `System.Text.Json`/plist/LZ4 readers for the non-SQLite stores. We are choosing *how to acquire the locked DB per OS*, not inventing a parser.

---

## 3. Magnet OUTRIDER cross-reference (highest weight — closest analog)

OUTRIDER is the explicit model (Planning.md §1, §7). For browser artifacts the most important thing OUTRIDER tells us is **what it deliberately does NOT do on-scene**, because that defines our Live-Triage ceiling.

**What OUTRIDER collects on-scene.** OUTRIDER's on-scene browser posture is *triage-grade*: it reads browsing **history** and surfaces **keyword/URL hits** against its imported term lists (including CSAM-indicator keyword sets), and pulls the high-value activity facts (history, downloads) fast, from portable media, in its "under six minutes" budget. It is optimized to answer "does this machine's browsing touch our indicators?" — a detection question — not "reconstruct every tab this user ever opened."

**What OUTRIDER defers to AXIOM.** Full browser reconstruction — exhaustive cache carving, cookie/password **decryption**, deleted-record recovery from WAL/unallocated, cross-artifact timeline correlation, sync-data and LevelDB deep-dives — is AXIOM's job. OUTRIDER flags; AXIOM reconstructs. This maps cleanly onto our split:

| Our facet | OUTRIDER (on-scene / our Live Triage) | AXIOM (lab / our Lab Mode) |
|---|---|---|
| History, downloads, bookmarks | ✅ collect + surface | ✅ (deeper, deleted-record recovery) |
| Keyword/URL/title hits | ✅ flag against lists (our analyzer layer) | ✅ |
| Cookies, autofill, logins | metadata / indicator level | full parse + **decryption** |
| Cache | metadata / indicator level | full carve of cached objects |
| Sessions/tabs, extensions | light | full |
| WAL/unallocated deleted-record recovery | no | ✅ |

**Elevation / normal-vs-admin split — same as Gateway #1.** OUTRIDER's normal scan is current-user scope; the **admin-level scan** reaches *all* user profiles, and on macOS requires **Full Disk Access**. For browser artifacts this is exactly our profile-discovery tier: unprivileged → the **current user's** browser profiles only; elevated → **every user's** profiles under all profile roots. On macOS, reading `~/Library/Safari` and other users' `~/Library` needs FDA (TCC), mirroring Gateway #1's decision to run what we can and clearly flag what was skipped for lack of privilege, writing the privilege actually used into the footprint log.

**Speed posture.** OUTRIDER's minutes-not-hours budget is possible because it targets known profile paths and reads small SQLite DBs — no full-disk crawl. Our module inherits that: enumerate the known per-browser profile roots via `SpecialFolder` resolution, read the handful of DBs, done. Nothing here justifies disk enumeration.

**Footprint honesty.** Same inheritance as Gateway #1: on Windows, merely running our `.exe` writes prefetch and any USB insert writes `USBSTOR` — OS-baseline, not ours. Our added obligations specific to browsers: (a) never open a live browser DB read-write (would checkpoint the WAL = a write to the target); (b) never let SQLite create `-wal`/`-shm` on the target; (c) log every raw-volume handle open and every profile we copied-into-memory. All go into the footprint log per §0.2/§4.

---

## 4. Architectural Options — how WE acquire and parse browser stores across all three OS

All options are evaluated against the non-negotiables (§3–4): **read-only target access, no `atime`/`mtime`/`ctime` mutation, no `-wal`/`-shm` creation on the target, no logs, ephemeral in-memory state, offline-first, argument-array process spawns only (§0.2), honest footprint logging.** This module is **user-space only** on every OS — no browser artifact requires a kernel driver, so (as in Gateway #1) there is **no kernel-space footprint** to weigh; the axis is purely *which user-space acquisition mechanism, and what does it perturb.*

Two concerns are constant across all three options and stated once here:

- **Profile discovery (all options).** Resolve profile roots via `Environment.GetFolderPath` — never hardcode paths (§4). Chrome-family: `LocalApplicationData` → `Google/Chrome/User Data`, `Microsoft/Edge/User Data`, `BraveSoftware/Brave-Browser/User Data`, `Vivaldi/User Data` (Windows; Opera/Opera GX live under `RoamingApplicationData` → `Opera Software/Opera Stable` / `Opera GX Stable` and have no `User Data` nesting); `ApplicationSupport` under `~/Library/Application Support/...` incl. `com.operasoftware.Opera`, `com.operasoftware.OperaGX`, `Vivaldi` (macOS); `~/.config/google-chrome`, `~/.config/microsoft-edge`, `~/.config/BraveSoftware/...`, `~/.config/opera`, `~/.config/vivaldi` (Linux). Within each `User Data` root, enumerate `Default` + `Profile *` sub-profiles. Firefox: parse `profiles.ini` under `AppData/Roaming/Mozilla/Firefox` (Windows) / `~/Library/Application Support/Firefox` (macOS) / `~/.mozilla/firefox` (Linux) to resolve every profile dir. Safari: `~/Library/Safari` (macOS only). **Elevation split mirrors Gateway #1:** unprivileged → current user's profile roots only; elevated → iterate every user home (`C:\Users\*`, `/Users/*`, `/home/*` resolved via the OS user list, not string-built) and collect all users' profiles. Privilege used → footprint log.
- **Non-SQLite stores (all options).** Bookmarks/Preferences/Local State (JSON), Firefox `sessionstore.jsonlz4` (Mozilla LZ4), Chrome `Sessions/*` (SNSS), Safari plists and `Cookies.binarycookies` (binary), cache directories (metadata only). These are parsed **in-process** from an immutable/copied byte stream — no shell-out needed (this is a *file-parsing* task, distinct from Gateway #1's live-CLI shell-outs). The acquisition mechanism (copy vs immutable-open vs raw-volume) is the same as for the SQLite DBs; only the parser differs.

### Option A — Read-in-place, immutable / read-only open (no copy)

Open each live SQLite DB directly on the target path using a **strictly non-mutating connection string** — SQLite URI `file:<path>?immutable=1` (or `mode=ro&nolock=1&immutable=1`). `immutable=1` tells SQLite the file cannot and will not change: it takes **no locks**, performs **no WAL checkpoint**, and **creates no `-wal`/`-shm` files** on the target. Parse in place, stream facts to the in-memory store. Non-SQLite stores read via a read-only `FileStream` (`FileShare.ReadWrite`, no write access) into a memory buffer.

- **Footprint:** lowest — no copy, no temp, no extra files. Nothing written to the target.
- **Read-only / timestamps:** `immutable=1` guarantees no write and no `-wal`/`-shm` creation. **Caveat:** opening the file *through the file API* to read it can still bump `atime` on some filesystems (relatime/strictatime); on Windows opening with `FILE_FLAG_BACKUP_SEMANTICS` and not requesting `FILE_READ_ATTRIBUTES`-triggering access mitigates but does not fully guarantee no `atime` touch on all mounts. This is the option's real weakness against §4.
- **The WAL blind spot (correctness cost):** `immutable=1` reads **only the main DB file** and *ignores the `-wal`*. On a live target with the browser running, the most recent history/cookies/downloads rows are still in the `-wal`, un-checkpointed — so this option **silently misses the freshest records**, exactly the data an on-scene investigator most wants. That is a serious triage gap, not a cosmetic one.
- **Locked-file reality on Windows:** even immutable-open goes through the file API; a browser holding an exclusive lock can still refuse the open. Immutable helps with WAL DBs but is not a guaranteed answer to a hard lock.
- **Verdict:** simplest and lowest-footprint, but the WAL blind spot and the residual `atime`/lock exposure make it unsafe as the *primary* path. Good as a **fast path only when the browser is closed** (no `-wal` present).

### Option B — Byte-copy the DB triad into memory, open the copy

For each SQLite DB, copy the **triad** — main DB + `-wal` + `-shm` — into memory (a `MemoryStream` / temp-scoped in-memory SQLite, never the target disk), then open the **in-memory copy** read-write so SQLite legitimately **replays/checkpoints the WAL against the copy**, yielding the freshest records including un-checkpointed rows. The on-target files are only ever *read*; the read-write open happens against memory. Non-SQLite stores copied into memory buffers the same way.

- **Footprint:** minimal on the target (reads only); the copy lives in the ephemeral in-memory store wiped on exit (§3). No `-wal`/`-shm` ever created on the target — the checkpoint happens in memory.
- **Read-only / timestamps:** target files opened read-only. Same residual `atime` caveat as Option A **if the copy is pulled through the standard file API** — this is the crux that Option C fixes per-OS.
- **Correctness:** best — captures WAL-pending records (parity with KAPE/Hindsight/Velociraptor). Solves Option A's blind spot.
- **The catch — how do you copy a *locked* file?** On a running Windows box the browser may hold the main DB locked against the file API, so a plain `File.Copy` fails. You then need either (a) a raw-volume read to pull the bytes under the lock (Gateway #1's mechanism), or (b) `FileShare.ReadWrite` + backup-semantics handle, which works for WAL-mode DBs Chrome opens shareably but is not guaranteed for every store. So Option B **on its own** doesn't fully answer the lock — it needs a per-OS acquisition primitive underneath it. That is precisely what Option C adds.
- **Verdict:** correct on data completeness, but "copy the file" is under-specified against a live lock and against the `atime` guarantee. Needs a per-OS acquisition layer to be safe — which is Option C.

### Option C — Hybrid: per-OS acquisition tier + artifact-typed routing (Recommended)

Combine the *right acquisition primitive per OS* (answering the lock + `atime` guarantee) with the *right open mode per DB state* (answering the WAL completeness), and route non-decryptable secrets to metadata-only.

**Acquisition primitive, per OS (this is the load-bearing decision):**

- **Windows — raw-volume read (inherit Gateway #1's locked decision).** Read the browser DB triad (`History` + `History-wal` + `History-shm`, etc.) **directly off the NTFS volume, bypassing the file API entirely**, exactly as Gateway #1 locked for `SYSTEM`/`SAM` hives. This is the only mechanism that is *simultaneously* immune to the browser's file lock **and** guaranteed not to touch `atime` (it never opens the file through the OS). The extracted bytes go straight into the in-memory copy; SQLite then checkpoints the WAL **in memory** (Option B mechanics on top of a raw-read acquisition). Reuse the Gateway #1 raw-volume reader — no new machinery.
- **macOS / Linux — copy-into-memory via read-only handle (we lack raw-volume machinery in v1).** We have no raw-volume reader on Unix (Gateway #1 did not build one; building one now is out of scope). So acquire via a **read-only `FileStream` opened `FileShare.ReadWrite`** and copy the triad into memory. To defend the `atime` guarantee without raw-volume machinery: open with `O_RDONLY` and, where the platform supports it, avoid updating access time (Linux `O_NOATIME` when we own the file / are root; macOS has no `O_NOATIME`, so we accept and **log** a possible `atime` touch on `strictatime` mounts — most macOS/Linux volumes are `relatime`/`noatime` by default, making this low-impact, but we disclose it rather than hide it per §4). Browsers on macOS/Linux open these SQLite DBs in shared WAL mode, so a read-only shared handle succeeds without needing a raw read. This is the honest, documented limitation of not having Unix raw-volume machinery — flagged for the footprint log, consistent with Gateway #1's "macOS CLI shell-out for v1, native reads deferred" pragmatism.
- **All OS — closed-browser fast path.** If no `-wal` companion exists (browser not running / cleanly checkpointed), fall back to **Option A immutable-open** — cheapest, and with no WAL there's nothing to miss.

**Open mode, per DB state:** `-wal` present → copy triad into memory, open the copy, let SQLite checkpoint in memory (freshest data). `-wal` absent → immutable-open in place. **The on-target path is NEVER opened read-write, under any branch** — that is the invariant that guarantees no target write and no `-wal`/`-shm` creation on the target.

**Artifact-typed routing of the fact set:**

- **Freely-readable facts → collected in full:** history (URLs, titles, visit timestamps, visit counts), downloads (source URL, target path, timestamps, byte size, danger flag), bookmarks, keyword_search_terms, extensions (ID, name, version, install type, from-store vs sideloaded), sessions/open-tabs, top sites, favicon *references*, cache **metadata** (URL, size, timestamps — never carved blob content on-scene).
- **Encrypted secrets → metadata only, decryption deferred:** cookie *values* (collect host, name, path, expiry, secure/httponly flags, "encrypted value present: y/n" — **not** the plaintext), saved logins (collect origin URL, username field, "password blob present: y/n" — **not** the password), autofill (collect field names + whether a value exists, not necessarily the value). Actual DPAPI/Keychain/NSS `key4.db` decryption is a **separate, explicitly-gated Lab-Mode sub-option** (see decryption sub-decision below), never run on-scene by default.
- **Deleted/incognito → explicitly reported as a gap.** Deleted history and incognito sessions are generally unrecoverable without WAL/unallocated carving (AXIOM/lab territory). Per §7 we **surface a "not collected / generally unrecoverable" note in the report**, never silently omit the category.

**Safari (macOS only) — TCC / Full Disk Access, consistent with Gateway #1.** Safari stores (`~/Library/Safari/History.db` [+`-wal`/`-shm`], `Downloads.plist`, `Bookmarks.plist`, `LastSession.plist`, `~/Library/Cookies/Cookies.binarycookies`, `TopSites.plist`, `CloudTabs.db`) sit behind **TCC Full Disk Access**. Without FDA the reads fail with `EPERM` — we **intercept and surface the same clear "grant Full Disk Access in System Settings" non-technical prompt** as Gateway #1 / Planning.md §4, never crash, and log the skip. Runtime OS gating (§4): the Safari sub-collector **returns an empty result set and yields cleanly on Windows/Linux** — no throw, no blind execution. Parsing `History.db` (SQLite), `Cookies.binarycookies` (binary), and the plists is done **in-process** from copied byte buffers — no shell-out required for file parsing (distinct from Gateway #1's *live-state* CLI shell-outs; there is no live-state query here, so the "macOS CLI shell-out for v1" decision doesn't apply to Safari file reads — we note this divergence explicitly). Where a store is only reachable through a TCC-mediated API rather than a file read, we mirror Gateway #1's FDA-prompt UX.

**Live Triage vs Lab Mode split (§13/§4):**

- **Live Triage (default, on-scene):** profile discovery → acquire + parse the SQLite DBs and JSON/plist/session stores → emit history/downloads/bookmarks/extensions/tabs facts + cookie/login **metadata** → cache **metadata** only. Cheap, minutes-budget, matches OUTRIDER's on-scene posture. **No decryption, no cache-blob carving, no deleted-record recovery.**
- **Lab Mode (`--lab`, at HQ):** unlocks the heavy, explicitly-gated work — cookie/login **decryption** (DPAPI via the target's `Local State` AES key, Keychain, Firefox NSS `key4.db`), cache-object carving, LevelDB/Local Storage + sync-data deep parse, WAL/unallocated deleted-record recovery, cross-artifact timeline correlation. This is the AXIOM-tier work OUTRIDER defers, and we defer it identically.

**Footprint / integrity summary (Option C):**
- **Read-only / no target write:** invariant enforced — on-target path never opened read-write; WAL checkpoint always in memory; no `-wal`/`-shm` created on target.
- **Timestamps:** Windows raw-volume read → provably no `atime` touch (Gateway #1 guarantee). macOS/Linux read-only handle → `atime` avoided on `relatime`/`noatime` (the default), possible touch on `strictatime` — **disclosed in the footprint log**, honest per §4, and the documented cost of not having Unix raw-volume machinery in v1.
- **Ephemeral:** all copies/parsed facts in the wiped-on-exit in-memory store (§3).
- **Offline-first:** no network at all — everything is local file reads (no external-IP-style egress exists in this module).
- **Injection safety (§0.2):** no shell-outs on the SQLite/JSON/plist path (in-process parsers). Any parsed URL/title/filename treated as untrusted input — strict `\b`-bounded regex is the *analyzer's* job; the collector stores raw text safely as parameterized values, never concatenating them into SQL or shell.
- **Elevation:** current-user profiles unprivileged; all-users requires admin/root (and FDA on macOS); privilege used → footprint log; unprivileged scan degrades gracefully, flags skipped profiles (§4).
- **§6.1 classification:** facts emitted as **System Context Metrics** by default (browsing baseline); the analyzer layer later promotes specific rows to **Threat Anomalies** (keyword/URL hit, download from bad host, sideloaded extension). Collector never scores.

**Recommended Option: C (Hybrid, per-OS acquisition tier + artifact-typed routing).** It is what every reference tool actually does (KAPE/Hindsight/Velociraptor: never open the live DB read-write; copy-with-WAL or immutable-open), it directly reuses Gateway #1's locked raw-volume-read decision for Windows locked files instead of inventing new machinery, it captures the WAL-pending records that Option A silently drops, it keeps the sharpest privacy/legal surface (cookie/login decryption) behind an explicit Lab-Mode gate, it handles Safari's TCC constraint with the exact FDA-prompt UX Gateway #1 already established, and it is honest about the one place we can't fully guarantee `atime` on Unix (no raw-volume machinery in v1) by disclosing it in the footprint log rather than hiding it.

---

## 5. Recommended decisions (pending approval — not yet locked)

1. **Never open a live browser DB read-write.** Invariant across all branches. WAL checkpoint, when needed, happens against an **in-memory copy** only; the on-target path is opened read-only or immutable, never read-write. Guarantees no target write and no `-wal`/`-shm` creation on the target.
2. **Locked-DB acquisition is per-OS.** Windows → **raw-volume NTFS read** (reuse Gateway #1's locked-file reader) for the main DB + `-wal` + `-shm`. macOS/Linux → **read-only shared handle copy-into-memory** (no raw-volume machinery in v1); possible `atime` touch on `strictatime` mounts is **disclosed in the footprint log**, not hidden.
3. **WAL completeness by DB state.** `-wal` present → copy triad into memory + checkpoint in memory (freshest records). `-wal` absent → `immutable=1` open in place (fast path). Missing the WAL is treated as a correctness defect, not an acceptable simplification.
4. **Cookie/login/autofill values = metadata only on-scene.** Collect presence + host/name/origin/timestamps, **not** plaintext. Actual DPAPI/Keychain/NSS decryption is a **separate Lab-Mode option** and, given its legal/privacy weight, should itself get an explicit approval gate before implementation.
5. **Deleted/incognito history → reported as an explicit "generally unrecoverable / not collected on-scene" note (§7),** never silently omitted; WAL/unallocated recovery is deferred to Lab Mode.
6. **Safari is macOS-only, TCC-gated.** FDA-failure → the same clear "grant Full Disk Access" non-technical prompt as Gateway #1, log the skip, never crash. Safari sub-collector returns empty + yields cleanly on Windows/Linux (runtime OS gating, §4). File parsing is **in-process** (SQLite/binarycookies/plist) — no shell-out; noted as a deliberate divergence from Gateway #1's "macOS CLI shell-out for v1," which applied to *live-state* queries this module doesn't make.
7. **Profile discovery via `SpecialFolder` resolution, elevation-split like Gateway #1.** Unprivileged → current user's Chrome/Edge/Brave/Firefox/Safari profiles. Elevated → all users' profiles across resolved user homes. Privilege used → footprint log; no hardcoded absolute paths.
8. **Live Triage default = metadata + parse; Lab Mode (`--lab`) = decryption + cache carving + deleted-record recovery + deep parse.** Mirrors OUTRIDER-on-scene vs AXIOM-in-lab.

---

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.

---

## Amendment 2026-11-04 — closed-browser fast path retired (operator approved)

Decision 3's "`-wal` absent → `immutable=1` open in place" is **superseded**. Every guarded SQLite store
(browser and OS) is now opened once as a vetted regular file (`UnlockedFileReader.OpenRegular`:
`O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC`, `fstat` S_ISREG), **copied through that same handle into scratch**,
and SQLite opens only the copy (commit `4a7c564`).

- **Why:** opening in place lets SQLite reopen the target *by name* after the handle was vetted, so a
  file swapped in between (FIFO, symlink) reached SQLite — a TOCTOU race found in the 58fe1d2 audit.
  `SQLITE_OPEN_NOFOLLOW` cannot be passed through Microsoft.Data.Sqlite, and `/dev/fd/<n>` resolves
  back to the original name on Linux, so the copy is the only fix that closes it.
- **Fallback (disclosed):** no scratch area, a main DB over the 4 GB copy cap, or a failed copy →
  macOS opens the store immutable through the already-vetted descriptor (`/dev/fd/N`, same inode);
  Linux and Windows REFUSE the store, because SQLite resolves `/proc/self/fd/N` back to the path name.
  The target path is never reopened by name. Either outcome is recorded in the footprint log.
- **Cost:** measured on the Mac (median of 3, before vs after): crossplatform.browser 8.56 s → 8.65 s,
  macos.artifacts 30.51 s → 30.53 s — within run-to-run noise.
- Invariant 1 (never open a target store read-write) is unchanged; scratch copies are deleted when the
  connection closes.
