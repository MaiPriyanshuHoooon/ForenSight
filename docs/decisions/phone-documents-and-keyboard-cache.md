# Gateway Review #30 — Phone documents and keyboard learned words

> **Type:** Planning.md §0.1 Mandatory Gateway Architectural Gate. Two new phone artifact families.
> **Parents:** Gateway #27 `ios-phone-triage.md` (encrypted backup route; its RFU d3/d4 amendment of 2026-10-29 already named "the keyboard learned-words file", to be checked present in a real backup before it is built) and Gateway #26 `android-phone-triage.md` (agent + ADB route). Gateway #9 `doc-ocr-content-extraction.md` supplies the text parsers. Gateway #29 `ram-analysis-key-recovery.md` supplies the **Keys & Secrets** screen the seed phrases land on.
> **Module:** new sub-artifacts of the existing `mobile.ios` and `mobile.android` modules (recommended). No new module id.
> **Status:** ✅ **APPROVED 2026-12-02.** Option A; answers locked in §10a (Q7 changed by the operator).
> **Sourcing:** web-checked items cite a source (§12). Items resting on training knowledge or untested on a real backup are marked **[verify]**.

## 0. The request, and what exists today

**Operator request:** find seed phrases, and other user text, that a person stores on a phone, the way `crossplatform.contentextraction` finds them on a laptop. Two families:

1. **Phone Documents:** the text of documents the person saved on the phone. iPhone: the Files app's local storage ("On My iPhone"), plus app `Documents/` folders. Android: shared storage `Download/` and `Documents/`.
2. **Keyboard Learned Words (iPhone):** the words the iPhone keyboard has learned from the person's typing. Android's Gboard equivalent is app-private and out of reach without root (§0.3).

### 0.1 What exists today (read from the code, 2026-12-02)

- **iPhone:** `IosPhoneModule` (`mobile.ios`, `LoadFor` = `BulkOutput`) takes an encrypted backup into `<output>/phone/ios-backup/`, opens it with `IosBackup`, and reads every file **through `Manifest.db`, never by walking names** (Gateway #27 §8.1). `IosBackup.List(domain, prefix)` lists relative paths in a domain without decrypting anything; `IosBackup.Extract(domain, path)` streams one decrypted copy into the run's scratch folder, hashing as it goes, and adds an evidence-manifest line. Parsers run side by side with `context.CapWorkers(...)`.
- **Android:** `AndroidPhoneModule` (`mobile.android`, `LoadFor` = `None`) talks to the phone only through `AdbClient` (argument arrays; every value placed in an `adb shell` string is a constant or passes `IsSafeShellToken`; one footprint line per spawn). The Collector app streams a MediaStore listing (`Media`), not file bodies.
- **Sibling in flight (working tree, 2026-12-02): `Screenshot Text`.** `mobile/ScreenshotOcr.cs` already does, for screenshots, exactly the shape this review needs for documents: iPhone screenshots are `Extract`ed from `CameraRollDomain` into scratch; Android screenshots are copied with `adb pull <phone path> <scratch file>` (a read; nothing written to the phone) and the scratch copy is deleted after; one row per item with a text field (`ocr_text`) that the analyzers read; Lab Mode turns it on, Live needs `--ocr-screenshots`, `--no-ocr` always wins. **This review reuses that pattern rather than inventing a second one.**
- **Text parsers:** `common/ContentExtraction.ExtractAsync(moduleId, path, context, scratchDir, depth, containerPath, ct)` turns PDF, DOCX/XLSX/PPTX, DOC/XLS/PPT, RTF, TXT/CSV/MD/JSON/XML, EML/MSG (and images, with OCR) into a `text_content` fact, with the hostile-input caps (200 MB input, 50 MB for whole-file OLE2 formats, 20,000 characters of text, 200 PDF pages, 120 s per-file deadline one layer up) and the `ContentIdentity` SHA-256. It takes any local path, so a scratch copy works unchanged.
- **Analyzer:** `KeywordHashAnalyzerModule` already reads every string field of every fact, phone facts included, and `FoldSeedPhrases` folds every checksum-valid BIP-39 hit into one **Seed Phrases** row per phrase (it already counts `mobile.*` sources). The Keys & Secrets screen (Gateway #29 §6.2, "Wallets") shows them. **Nothing on the analyzer side is needed for seeds in documents.**
- **Not built:** nothing reads `Library/Keyboard/`, the Files app's storage or Android shared storage today (`grep` over `src/`).

### 0.2 Where these files live

| Family | Phone | Location | Source |
|---|---|---|---|
| Phone Documents | iPhone | Backup domain `AppDomainGroup-group.com.apple.FileProvider.LocalStorage`, under `File Provider Storage/` (what the Files app shows as "On My iPhone"), including its `.Trash` folder | iMazing; Magnet (Vance) blog. Presence in an **encrypted iTunes/Finder backup** is **[verify]** on the kept backup (§9 step 0) |
| | iPhone | `AppDomain-<bundle id>/Documents/` (apps that share their documents with the Files app) | Gateway #27 backup layout |
| | iPhone | iCloud Drive (`CloudDocs`) | **Not in a backup when the file is iCloud-only.** Disclosed, not read |
| | Android | `/storage/emulated/0/Download/`, `/storage/emulated/0/Documents/` (shared storage) | Readable by the `adb shell` user on Android 11+ scoped storage **[verify per OEM]** |
| Keyboard Learned Words | iPhone | `Library/Keyboard/<lang>-dynamic.lm/dynamic-lexicon.dat` (iOS 9 and later); `Library/Keyboard/dynamic-text.dat` / `<lang>-dynamic-text.dat` (older iOS); `LocalDictionary` (words the person added) | iLEAPP `keyboard.py` (tested on full file system images iOS 12.4 to 17.6.1); forensic texts. Domain is `HomeDomain` or `KeyboardDomain` depending on version **[verify]**; presence in a backup **[verify]** |
| | iPhone (related, same folder) | `AutocorrectionRejections.db` (iOS 17.1+: text "originally typed by the user" and the correction, with times), `VulgarWordUsage.db`, `user_model_database.sqlite`, `app_usage_database.plist` | iLEAPP `keyboard.py` |

### 0.3 Android keyboards: out of reach, stated plainly

- **Gboard** keeps a keystroke training cache (`trainingcache2.db`, `trainingcache3.db`, `trainingcachev2.db`: typed text with the app and field), a clipboard history (`gboard_clipboard.db`) and its learned words inside `/data/data/com.google.android.inputmethod.latin/`. ALEAPP parses all three, **from rooted or full file system extractions only**.
- That folder is app-private. Gateway #26 §6 already records that Android's sandbox blocks every non-root reader, the Collector app included. `adb backup` is deprecated and Gateway #26 rejected the downgrade route (Option C).
- The system **user dictionary** (`content://user_dictionary/words`) is, since Android 6, readable only by the default keyboard and spell checker **[verify]**; ALEAPP's `userDict.py` found an empty table on every one of its nine Android 13 to 16 test images, because modern keyboards keep their own store.
- **Disclosure line (Android coverage note, appended):** "Keyboard learned words and typed-text caches (Gboard, Samsung Keyboard) sit in the keyboard app's private storage, which Android does not open to a non-root USB reader. They were not read; their absence here is a limit of the method."

---

## 1. Industry standard: tier-one tools

| Tool | Phone documents | Keyboard learned words / typed-text cache | How it is run |
|---|---|---|---|
| **Magnet OUTRIDER** | **None advertised.** iOS (4.0): iMessage, SMS, MMS media, contacts, device and account info, calls, browser history, third-party apps, from decrypted and encrypted backups. Android (3.5): accounts, SMS/MMS, third-party apps, recent apps, device ID, contacts, calls, agentless. The only document-content feature is keyword scraping of **NCMEC CyberTip PDFs** | **None advertised** | On-scene, minutes. See §3 |
| **Magnet AXIOM** | Yes, at the lab: parses every file in an image or backup, with keyword search over document content | Parses iOS keyboard caches from full file system images **[verify the artifact name and whether backups are supported]** | Lab tool, hours |
| **Cellebrite (UFED / Physical Analyzer)** | Yes, at the lab, from advanced logical or full file system extractions; documents indexed for keyword search | Decodes iOS keyboard caches and Android keyboard databases from full file system extractions **[verify]** | Lab tool |
| **Elcomsoft iOS Forensic Toolkit** | Backup and full file system | The forensic texts list `HomeDomain/Library/Keyboard/*` among full-file-system locations; backup coverage not stated | Lab tool |
| **KAPE** | No phone support. Its targets collect iTunes backups from a Windows host, not their content | No | Computer orchestrator |
| **Velociraptor** | No phone support | No | Computer agent |

**Pattern:** (a) document text on a phone is a **lab** feature everywhere: on-scene tools (OUTRIDER) stop at messages, calls and apps. (b) Keyboard caches are a **full-file-system** artifact in every source checked; no source confirms them in an encrypted backup. (c) Nobody in the triage class searches phone documents for seed phrases on-scene. Doing it inside the existing phone scan, with the laptop's parsers and analyzer, is new ground; doing the keyboard part depends entirely on §9 step 0.

---

## 2. Open-source baseline and licences

ForenSight is proprietary; nothing below is linked or shipped. Every row is reference for a C# port.

| Project | What it contributes | Licence | Use |
|---|---|---|---|
| **iLEAPP** `keyboard.py` | Paths (`*/mobile/Library/Keyboard/*-dynamic.lm/dynamic-lexicon.dat`); method: "printable strings longer than two characters", dropping the format tag `DynamicDictionary-9`; states plainly that "the file's format is not parsed, and what the presence of a string in the file means is not established". Also `AutocorrectionRejections.db`, `VulgarWordUsage.db`, `user_model_database.sqlite` readers. All sample data is from full file system images | MIT | Port the paths and the honest wording; our extractor decodes UTF-8 (iLEAPP's ASCII-printable filter drops Hindi, Tamil and other non-Latin words) |
| **iLEAPP** `filesApp.py` | iCloud Drive `CloudDocs` `client.db` / `server.db` listings (names, sizes, times, "Recently Deleted"); **no reader for `FileProvider.LocalStorage` bodies** | MIT | Reference; iCloud-only items are disclosed, not read (§0.2) |
| **iLEAPP** `keyboardInputContexts.py` | Keyboard language per app chat (`UITextInputContextIdentifiers.plist`) | MIT | Out of v1; noted for a later amendment |
| **ALEAPP** `gboard.py`, `userDict.py`, `downloads.py` | Gboard training cache and clipboard (root only); user dictionary (empty on modern phones); the DownloadManager database `downloads.db` (app-private, root only) | MIT | Confirms §0.3; `downloads.db` (download URLs) stays out of reach |
| **iphone_backup_decrypt** | Already ported as `BackupDecryptor` | MIT | Reused |
| **PdfPig, OpenXML, NPOI, MimeKit, MsgReader** | Already inside `ContentExtraction` | as Gateway #9 | Reused unchanged |

**Baseline conclusion:** the document half needs **no new parser**: it is backup listing + `Extract` + `ContentExtraction.ExtractAsync`, all built. The keyboard half needs one small reader (string runs from an undocumented binary file, the iLEAPP method, decoded as UTF-8) and, if present in backups, two SQLite readers in the existing `IosParsers` registry shape.

---

## 3. Magnet OUTRIDER cross-reference (carries the most weight)

- **OUTRIDER reads no phone documents and no keyboard data.** Its phone artifact lists (3.5 Android, 4.0 iOS) are messages, calls, contacts, accounts, apps, browser history. Its keyword option on Android scans the data it collected, not document bodies; its only PDF text feature reads NCMEC CyberTip reports, not files on the device.
- **What we copy:** the transport rules. iPhone through the encrypted backup it already takes (OUTRIDER 4.0 does the same); Android "nothing cached on device" (Gateway #26 §2), which `adb pull` to the examiner's scratch folder keeps.
- **What goes past parity:** an on-scene answer to "is a recovery phrase written down on this phone?". A suspect who keeps a phrase in `Download/seed.txt` or a PDF in "On My iPhone" passes an OUTRIDER phone scan unseen.
- **Parity:** no OUTRIDER row is closed or lost. On approval, `outrider-parity.md` gains one row: "Phone document text and keyboard learned words → no OUTRIDER equivalent (AXIOM/Cellebrite lab territory)". Not edited in this commit.

---

## 4. Architectural options

All options share: read-only towards the phone; text extracted from **copies in the run's scratch folder** (under `--output`), deleted at the end of the run; collectors emit `Severity = null`; the existing analyzer judges the text; work spread with `context.CapWorkers(...)`.

### Option A — Extend `mobile.ios` and `mobile.android` with a shared `PhoneDocuments` step, plus an iPhone keyboard parser **(Recommended)**

- **How:** one shared helper (`mobile/PhoneDocuments.cs`, the `ScreenshotOcr` shape): it takes `(local copy, phone path, location, times, source)` items and runs `ContentExtraction.ExtractAsync` on each in parallel, then re-labels each fact with the phone's own path and location and the sub-artifact `Phone Documents`.
  - **iPhone:** `IosBackup.List` over the LocalStorage domain (`File Provider Storage/`) and, per Q4, over `AppDomain-*/Documents/`; `Extract` each candidate to scratch; times (`modified_utc`, `created_utc`) and size from the `Manifest.db` file record the decryptor already reads.
  - **Android:** one `adb shell find /storage/emulated/0/Download /storage/emulated/0/Documents -type f` with **constant** paths (output parsed as untrusted text; names with control characters or `..` refused, as `IsScreenshotPath` does), one `stat` per batch for size and time, then `adb pull <phone path> <scratch file>` per candidate with the phone path as one argument.
  - **Keyboard (iPhone only):** a `Keyboard Learned Words` reader beside the other backup parsers: `List` `Library/Keyboard/` in `HomeDomain` and `KeyboardDomain` (found by name pattern, never a fixed domain, as `IosSysdiagnose` finds files), one row per language file (§5.2). `AutocorrectionRejections.db` joins `IosParsers.Registry` as a normal SQLite parser **only if step 0 finds it in a backup**.
- **Footprint:** iPhone: none new (the backup is already taken). Android: read-only `find`, `stat` and `pull` commands, each in the footprint log; reading a file through adb can update its last-accessed time on the phone (same disclosure as Screenshot Text).
- **Speed:** iPhone: decrypting from the backup already on the output drive, about 200 to 400 MB/s, so 1 GB of documents is seconds; Android: USB pull 20 to 40 MB/s **[verify]**, so the Live cap (§4.1) of 1 GB is under a minute.
- **Licensing:** no new module id, so **no `entitlements.bin` reseal**.
- **Fits:** "one artifact = one module", the phone category selector (`--phone-data`), the Screenshot Text precedent, and the backup-only-through-`Manifest.db` rule.

### Option B — New module ids `mobile.ios.documents` / `mobile.android.documents`

- **How:** separate modules that run after the phone modules and open the same backup (or pull the same folders).
- **Cost:** each would re-open the backup (a second password path, a second `Manifest.db` decrypt) or need a new hand-off seam from the phone module; two more module ids need `entitlements.bin` resealed and its pin updated; the operator's "no module redundancy" rule is broken (two modules per phone).
- **Benefit:** a separate entitlement line if documents should be sold separately. Nobody has asked for that.
- **Verdict: rejected.**

### Option C — Export documents to `<output>/phone/documents/` and run the laptop `crossplatform.contentextraction` over that folder

- **How:** the phone modules only copy the files out; the operator runs a second, Lab-Mode scan with `--lab --content-extraction --target <output>/phone/documents`.
- **Cost:** two scans and two reports; Lab-only (the laptop module is Lab-only by Gateway #9), so nothing on-scene; phone paths, locations and backup provenance lost (rows show examiner-disk paths); `FactFilePaths` resolves them as laptop files; plaintext copies of decrypted phone documents persist in the case folder. No keyboard coverage at all.
- **Benefit:** zero new code on the document side.
- **Verdict: rejected as the design.** Its one good idea (keep the copies) is Q7.

### Recommended Option: **A**

It reuses every built piece (backup listing and decryption, adb, the laptop parsers, the Screenshot Text pattern, the seed-phrase fold) and adds one helper and one small reader. It needs no new module id and no reseal, and its results reach the Keys & Secrets screen with no analyzer change.

### 4.1 Live vs Lab, caps and workers

| | Live (default) | Lab |
|---|---|---|
| Phone Documents, text-layer formats (PDF text, Office, RTF, TXT/CSV/MD, EML/MSG) | **On** when the new **Files** category is selected (Q2), with caps: 50 MB per file, 1 GB and 2,000 files in total per phone, newest first; past a cap, a file gets a metadata-only row marked "not read: Live cap" | On; the shared 200 MB per-file cap; no total cap |
| Image-only PDFs and pictures in these folders (OCR) | Off unless `--ocr-screenshots` is given (Q3: renamed or widened) | On; `--no-ocr` still wins |
| iPhone app `Documents/` folders | Off (Q4) | On, document formats only (§6) |
| Keyboard Learned Words | On (OS Artifacts category) | On |

- Extraction parallelism: `context.CapWorkers(Math.Min(items, Environment.ProcessorCount))`, as `ScreenshotOcr`. Android pulls: `context.CapWorkers(2)` (the phone's flash and the single USB link set the pace; more pulls only queue).
- `LoadFor` stays `BulkOutput` (iPhone) and `None` (Android). The per-file 120 s deadline from `ContentExtractionModule` is copied into the helper so one hostile OLE2 file cannot hold the phone module (Gateway #9 HIGH-1 residual).
- Content identity: `ExtractAsync` already takes the SHA-256 from `ContentIdentity`; a file present in both `Download/` and `Documents/` is read once and its second row is a `same_content_as` copy row (`ContentExtraction.BuildCopyFact`).

---

## 5. Fact shapes

All rows: module `mobile.ios` or `mobile.android`, `Severity = null`. Field names follow `docs/manual/12-data-formats.md` §12.2.

### 5.1 `Phone Documents` (one row per file; a byte-identical repeat is a copy row)

| Field | Example | Notes |
|---|---|---|
| `file_name` | `wallet backup.pdf` | |
| `path` | `On My iPhone/Downloads/wallet backup.pdf`; `/storage/emulated/0/Download/seed.txt` | The phone's path, never the scratch path |
| `location` | On My iPhone / On My iPhone (Recently Deleted) / App documents: `com.readdle.PDFExpert5` / Download / Documents / Download (trashed) | Plain words; trashed and Recently Deleted flagged here (§6 edge cases) |
| `backup_file` | `AppDomainGroup-group.com.apple.FileProvider.LocalStorage/File Provider Storage/Downloads/wallet backup.pdf` | iPhone only; ties the row to the evidence manifest |
| `format` | pdf, docx, text, … | From `ContentExtraction` |
| `size_bytes`, `modified_utc`, `created_utc` | | iPhone: `Manifest.db` file record; Android: `stat` (`created_utc` null) |
| `text_content` | (capped at 20,000 characters) | The field the analyzer reads; null when the format is not read |
| `extraction_method`, `page_count`, `truncated`, `extraction_error`, `content_class` | | As `Document Content` (password-protected and ciphertext bodies are flagged, not printed) |
| `not_read_reason` | "format not read for text (Pages document)", "not read: Live cap of 1 GB reached" | Metadata-only rows |
| `sha256` | | `ContentIdentity` |
| `same_content_as` | | Copy rows only |
| `source` | "iPhone backup (decrypted copy)" / "adb pull (copy read from the phone)" | |

### 5.2 `Keyboard Learned Words` (one row per language lexicon file)

| Field | Example | Notes |
|---|---|---|
| `keyboard_language` | `en_GB`, `hi_IN` | From the folder name `<lang>-dynamic.lm` |
| `word_count` | 412 | Distinct words after §6 filtering |
| `learned_words` | `ankit, bitget, koramangala, …` | Every learned word, comma-separated, **in the file's storage order** (capped at 10,000 words; disclosed if hit) |
| `word_order_note` | "Storage order inside the keyboard file, not the order or time the words were typed." | Fixed text, so a reader never mistakes the list for a sentence |
| `bip39_word_count` | 14 | Learned words that are in the English BIP-39 wordlist (the `PiiPatterns` copy, not a second one) |
| `bip39_words` | `abandon, couch, zebra, …` | Alphabetical, so no order is implied |
| `file_modified_utc` | | `Manifest.db` record: the last time the keyboard rewrote this file. An upper bound for the newest learned word, never a time for any one word |
| `source_file`, `file_sha256`, `file_size_bytes` | `HomeDomain/Library/Keyboard/en_GB-dynamic.lm/dynamic-lexicon.dat` | |

An empty lexicon file still gets a row (`word_count` 0) with its `file_modified_utc`: a keyboard dictionary reset is an edge case worth seeing (§6).

### 5.3 What is truly recoverable from the keyboard, and how it is presented

- **Recoverable:** a set of words the keyboard learned, per language, and the time the file was last rewritten. On older iOS the forensic literature puts it at about 600 words per language **[verify on current iOS]**.
- **Not recoverable:** sentences, word order as typed, which app a word was typed in, or when any word was typed. The file's format is undocumented; iLEAPP, the best open reference, deliberately reads only string runs and says the meaning of a string's presence "is not established". ForenSight adopts the same position in the brief.
- **Seed phrase reconstruction: not possible.** A BIP-39 phrase is 12 to 24 words in a fixed order with a checksum; the lexicon keeps neither the order nor the grouping, and 12 words chosen from a learned set cannot be ordered (12! ≈ 479 million orders, for each choice of 12). Most BIP-39 words are ordinary English ("about", "again", "window") that any user's keyboard may learn, and wallet apps usually turn off autocorrect and learning on their phrase fields **[verify]**, so even the presence of BIP-39 words is weak evidence.
- **Honest presentation:** the report says "**N BIP-39 words learned by the keyboard**" with the list, never "seed phrase". On the Keys & Secrets screen (Gateway #29 §6.2, "Wallets") it appears as one supporting line under the phone's seed-phrase results, worded: "The keyboard has learned N words from the BIP-39 recovery-phrase wordlist. This shows the words were typed on this phone at some time; it does not recover a phrase or its order." Shown only when N ≥ 12 (below that, the row stays in the artifact table only).
- **Analyzer guard (one small analyzer change):** `learned_words` and `bip39_words` are comma-separated lists of wordlist words, so the seed-phrase detector could fire on a run of 12 by chance (the 4-bit checksum passes 1 time in 16). The seed-phrase kind (only) is skipped for the `Keyboard Learned Words` sub-artifact; keyword lists and every other PII kind still run, because a learned name, handle or e-mail address is exactly what an operator's keyword list is for.

---

## 6. Forensic Relevance Standard, §1c per sub-artifact

### 6.1 `Phone Documents`

- **(a) Examiner's on-scene questions:** Is a recovery phrase, private key or password list written down on this phone? Which documents did the person download or save (IDs, bank statements, contracts, victim details)? Are any locked or encrypted?
- **(b) Kept:** every file in "On My iPhone" (including its Recently Deleted folder), Android `Download/` and `Documents/` (including MediaStore's `.trashed-*` and `.pending-*` files); text for every format `ContentExtraction` reads. Every non-media file gets a row even when its text is not read, because a saved or downloaded file is an act (`.kdbx`, `.hc`, `.apk`, `.zip` in `Download/` matter as names).
- **(c) Removed (hard-exclude at collection, counted per rule in the footprint):** zero-byte files; `.nomedia` and `.DS_Store` markers and AppleDouble `._*` files (filesystem bookkeeping, no person made them); pictures, video and audio in these folders (already rows of `Photos` / `Media`, and Screenshot Text reads screenshots; no duplicate rows); in app `Documents/` folders only (Lab), app machinery formats: `.json`, `.xml`, `.plist`, `.log`, `.db`, `.sqlite`, `.ini`, `.cfg`, `.conf` (an app's own state files; §1a "would the row exist if the person were asleep? yes"). The same formats inside "On My iPhone" and `Download/` are **kept**: there a person put them.
- **(d) Edge cases, and how the rules keep them:** a deleted document (iOS Files Recently Deleted, Android `.trashed-*`) is kept and flagged in `location`; a password-protected PDF or Office file is kept with `content_class`, so the examiner knows a locked document exists; a wallet keystore exported as `.json` into `Download/` is kept (the machinery-format rule applies only to app containers); a phrase in a file with an unusual extension (`notes.dat`) gets a row by name, and Q6 decides whether small unknown files are sniffed for text.

### 6.2 `Keyboard Learned Words`

- **(a) Questions:** Which names, handles, places, code words or crypto terms did this person type often enough for the keyboard to learn? Were BIP-39 words typed on this phone? Was the keyboard dictionary reset?
- **(b) Kept:** every learned word in every language file; `LocalDictionary` words the person added by hand.
- **(c) Removed:** the file's own format strings (`DynamicDictionary-9` and any other fixed tag found identical across test files), runs shorter than 3 characters, runs with no letter (binary noise decoded as text). These are parts of the file format, not words anyone typed.
- **(d) Edge case:** a reset dictionary leaves an empty or near-empty file with a recent modified time; the row is kept with `word_count` 0 and its time, so a deliberate reset is visible rather than looking like "no keyboard data". Passwords typed in fields that are not marked secure can be learned; they are kept (the analyzer's credential rules judge them).

### 6.3 Android keyboard

Not collected (§0.3); disclosed in the coverage note so "no keyboard data" on an Android report is never read as "nothing was typed".

---

## 7. Read-only and footprint disclosure

| Where | What happens | Footprint line (Scan Activity Log) |
|---|---|---|
| iPhone | Nothing new on the phone: the files come from the backup already taken | "iPhone: Phone Documents — N files listed in On My iPhone (M in Recently Deleted) and K in app document folders; R read for text, C copies of an earlier file, U not read (by reason); decrypted copies existed only in this run's scratch folder and were deleted when the run ended — deleted, not overwritten." Plus "iCloud Drive files that are stored only in iCloud are not in a backup and were not read." |
| iPhone keyboard | Read from the backup | "iPhone: Keyboard Learned Words — L language files, W words; dropped by rule: format strings X, short runs Y, non-letter runs Z." If step 0 shows the files are not in backups: "The keyboard's learned words are not included in an iPhone backup; they are read only from a full file system extraction, which this scan does not make." |
| Android | `adb shell find` and `stat` (read), `adb pull` per file (read) | Every adb command (existing `AdbClient` log), then "Android Phone: Phone Documents — …; copying a file with adb reads it on the phone, which can update that file's last-accessed time there; nothing is written to the phone." |
| Examiner's computer | Scratch copies under `--output`, deleted at the end of the run (Q7) | Existing scratch disclosure |

- **No new network use.** No new spawn type: `adb` only, through `ProcessRunner` argument arrays. The two shared-storage paths are constants; phone-supplied names are evidence and are refused if they hold control characters or `..` (the `IsScreenshotPath` rule).
- **Symlinks:** the Android `find` uses `-type f` (no links); pulled files go into a fresh scratch folder named by GUID, so the phone never chooses a name on the examiner's disk (stronger than the backup's §8.1 residual risk).
- **Hostile documents:** every existing `ContentExtraction` cap applies; the 120 s per-file deadline is applied in the helper.

---

## 8. Global standards and non-negotiables check

| Standard | How this design meets it |
|---|---|
| Read-only target | iPhone: backup only. Android: read-only adb commands, disclosed atime caveat |
| No timestamp mutation | Backup copies are read through `UnlockedFileReader`; the phone-side atime caveat is disclosed |
| Ephemeral state | Plaintext copies in run scratch, deleted on exit (Q7) |
| Offline-first | No lookups; no new network exception |
| Scan only the selected volume | Only the phone named by `--device` |
| No shell concatenation | Argument arrays; constant shell paths; phone names never placed in a shell string |
| Runtime OS gating | Phone modules already gate on the target kind; empty and disclosed otherwise |
| Parallel scan | `context.CapWorkers(...)` for extraction; `CapWorkers(2)` for pulls; `LoadFor` unchanged |
| Performance | One listing query per domain; each file read once; `ContentIdentity` dedupes copies; Live caps (§4.1) |
| Noise reduction | §6, with per-rule drop counts in the footprint, including rules that removed zero rows |
| "About this artifact" briefs | New entries `Phone Documents` and `Keyboard Learned Words` in `sub-artifact-briefs.json` (the keyboard brief carries the §5.3 "not a sentence, not a phrase" wording); `template.html` rebuilt |
| Correlation projection | `Phone Documents`: projected as a file-seen act on `path` and `sha256` (the `Document Content` projection, with `modified_utc` as a bound time when present; Q8). `Keyboard Learned Words`: not-an-act ("a set of learned words with no time per word") |
| Content identity | Yes: digest from `ContentIdentity`, one read per content |
| Collected-file paths | Both listed under the `Phone` group of `FactFilePaths.NoLiveFile` (a phone path is not a file on this computer) |
| Phone categories | `Phone Documents` → new `files` category "Files" (iOS and Android; Q2); `Keyboard Learned Words` → `os`. `report-groups.json` kept in step (an existing test enforces it) |
| Analyzer | One change: `Phone Documents` treated like `Document Content` where the analyzer prefers a user document as the shown source (`UserTextPath`); seed-phrase kind skipped for `Keyboard Learned Words` (§5.3) |
| Wording | "artifact"; Title Case labels; no gateway numbers or "probed" in the report; neutral third person |
| Licensing | No new module id, so no `entitlements.bin` reseal |

---

## 9. Real-host verification plan

**Step 0 (before any keyboard code; a gate, not a test):** on the kept encrypted backup `/Volumes/exFAT/ForenSight/cases/ios_test2` (the Gateway #28 method: a local, never-committed probe calling `IosBackup.Open` + `List`, scratch on the exFAT SSD, deleted after), print **counts and relative paths only, no content**, for: `Library/Keyboard/` in every domain; `File Provider Storage/` in the LocalStorage domain; `Documents/` per `AppDomain-*`. Outcomes:
- Keyboard files present → build §5.2.
- Absent → the keyboard half is **declined for this method** and recorded here as an amendment; the report states "full file system only" (§7). No code is written for it.
- `AutocorrectionRejections.db` present → it joins as a normal parser (Q5).

| Host | Seed (operator, on test phones only; ForenSight never seeds a phone) | Ground truth | Pass condition |
|---|---|---|---|
| **iPhone** (test phone, current iOS) | In Files, "On My iPhone": a `.txt` and a born-digital `.pdf` holding a BIP-39 **test-vector** phrase, a `.docx` with a sidecar keyword, a password-protected PDF, one file moved to Recently Deleted; an app that shares documents (e.g. a PDF reader) holding a `.pdf`. Type a few uncommon made-up words and a set of BIP-39 words in Notes over a day, so the keyboard learns them. Fresh encrypted backup | File list made by the operator; the typed word list | Every seeded file has a row with the phone path; the phrase folds into one Seed Phrases row listing every place; the protected PDF is flagged; the deleted file is flagged; the learned made-up words appear in `learned_words`; `bip39_word_count` counts the typed BIP-39 words; **no Seed Phrases row comes from the keyboard row** |
| **Android** (≥ 2 OEMs, Android 13+) | Same files placed in `Download/` and `Documents/` (copied by the operator), one deleted through the Files app (trashed), a duplicate in both folders | `adb shell find` run by hand | Same as iPhone for documents; the duplicate is read once with a copy row; the trashed file is flagged; no write to the phone (the footprint lists only `find`, `stat`, `pull`); coverage note states the keyboard limit |
| **CI** | Synthetic: a small encrypted test backup built by the test (existing decryptor test approach) holding LocalStorage files and a synthetic `dynamic-lexicon.dat`; the fake `adb` replaying `find`/`stat`/`pull` | Fixtures | Rows, caps, drop counts, copy rows, the seed-phrase skip for the keyboard row |

Also: an env-gated tripwire test asserts on the kept backup that every candidate domain/prefix the collector queries returns at least one file (skips cleanly when the backup is absent), so a wrong domain name fails loudly instead of returning a quiet empty (the `FsEventsCollector` lesson). Counts recorded in `docs/MOBILE-DEVICE-PROGRESS.md`. Until both phones are run, both sub-artifacts stay "unverified on hardware".

---

### 9a. Step 0 outcome (2026-12-02): keyboard learned words are not in the backup

Probe on the kept encrypted backup `ios_test2` (counts and relative paths only, no content; scratch deleted):

| Query | Result |
|---|---|
| `Library/Keyboard/` in `HomeDomain` and every other domain except one | 0 files |
| `Library/Keyboard/` in `KeyboardDomain` | 5 files: `LocalDictionary`, `TextEffectPhrases_en.dat`, `emoji_adaptation.db`, `langlikelihood.dat`, `user_model_database.sqlite`. **No `*-dynamic.lm/dynamic-lexicon.dat`, no `dynamic-text.dat`, no `AutocorrectionRejections.db`** |
| `File Provider Storage/` in `AppDomainGroup-group.com.apple.FileProvider.LocalStorage` | 4 files (this phone holds only media there); domain name confirmed. The `AppDomainPlugin-*` FileProvider domains hold 0 files under that prefix |
| `Documents/` per `AppDomain-*` | present in about 100 app domains (largest 10,188, 3,660, 724 and 458 files) |

**Decision:** the learned-words lexicon, the artifact §5.2 is built on, is absent, so the **Keyboard Learned Words half is declined for this method and no code is written for it** (§9 rule). The report coverage line states: "The keyboard's learned words are not included in an iPhone backup; they are read only from a full file system extraction, which this scan does not make." `LocalDictionary` is present but is a Q5 optional store (words added by hand); it is **not built** until the operator asks for it as an amendment. Q9 (Keys & Secrets line) and the keyboard analyzer guard fall with it.

## 10. Open questions, each with a recommended answer

1. **Option:** approve Option A (shared `PhoneDocuments` step and an iPhone keyboard reader inside `mobile.ios` / `mobile.android`, no new module id)?
   **Recommended: yes.**
2. **Operator control for documents:** a new phone data category **"Files"** (`--phone-data files`, a GUI tick box beside the others, selected by default), or a new flag?
   **Recommended: the new "Files" category, on by default in Live and Lab.** No new flag, and it fits how operators already choose what a phone scan reads.
3. **OCR inside phone documents** (image-only PDFs, pictures saved into `Download/`): which switch turns it on in Live?
   **Recommended: the existing `--ocr-screenshots`, renamed in its help text and GUI label to "Read text in screenshots and scanned documents"; Lab on by default; `--no-ocr` always wins.** One OCR switch for phones, not two.
4. **iPhone app `Documents/` folders:** in Live, or Lab only?
   **Recommended: Lab only, document formats only (§6.1 c).** On a real phone they hold mostly app machinery; "On My iPhone" is where a person saves files on purpose, and it is in Live.
5. **Further keyboard stores** (`AutocorrectionRejections.db`: typed text and corrections with times, iOS 17.1+; `LocalDictionary`; text replacements): include in v1?
   **Recommended: include each one only if step 0 finds it in a real backup; `VulgarWordUsage.db`, `user_model_database.sqlite` and `app_usage_database.plist` are out of v1** (no established meaning for their values; iLEAPP says so).
6. **Files with an unknown extension** in "On My iPhone", `Download/` and `Documents/`: sniff small ones for text?
   **Recommended: yes, files up to 1 MB are classified with the existing `ContentSanitizer`, and read as plain text only when they are text.** A phrase saved as `notes.dat` is a real hiding pattern; 1 MB keeps the cost trivial.
7. **Keep the document copies?** Delete scratch copies at the end of the run (as Screenshot Text does), or keep them in `<output>/phone/documents/` as evidence?
   **Recommended: delete in Live; in Lab, keep them in `<output>/phone/documents/` with SHA-256 in the hash export and the evidence manifest.** The iPhone backup already preserves the originals; Android has no other copy, and the lab will want the files.
8. **Correlation:** project `Phone Documents` as an act ("document saved", bound by `modified_utc`), or as file-seen with no act time like the laptop's `Document Content`?
   **Recommended: file-seen, with `modified_utc` as a bound where present.** iPhone backup times and Android `stat` times are file times, not proof of when the person acted; the laptop rule applies.
9. **Keyboard on the Keys & Secrets screen:** show the "N BIP-39 words learned by the keyboard" line, and at what threshold?
   **Recommended: yes, in the Wallets group, only when N ≥ 12, worded as §5.3, never as a phrase; no severity of its own beyond Low.**
10. **Severity for document seed phrases and secrets:** any change?
    **Recommended: none.** `PiiEngine`, `HitRater` and the seed-phrase fold already rate them the same wherever they come from.
11. **Android keyboard:** accept "not collected, disclosed" for Gboard and other keyboards, with no root route?
    **Recommended: yes.** A root route is a full-file-system acquisition, which Gateway #26 placed outside phone triage.

---

## 10a. Approved answers (operator, 2026-12-02)

Option A approved. Q1 to Q6 and Q8 to Q11 approved as recommended in §10.

**Q7, changed by the operator:** keep only the copies that matter, in Live and Lab alike, on both phones.

- Copies stay in the run's scratch folder until analysis has finished, because only the analyzers know which file held what.
- After analysis, a copy is **kept** in `<output>/phone/documents/` (hashed, listed in the evidence manifest, `export_file` set on its row) when its row fed a **Keys & Secrets** item (seed phrase, wallet or private key, password or other secret) or an **operator keyword or regex list** hit. Every other copy is deleted.
- The footprint discloses the count: "N document copies kept because they held keys, secrets or keyword matches; M deleted after reading (deleted, not overwritten)."
- Core must not reference Modules, so the keep decision runs as a post-analysis step handed in as a delegate, the same seam style as `NoiseClassifierDelegate`.
- Every row keeps its name, phone path, times, SHA-256 and extracted text whether or not its copy is kept.

## 10b. Laptop extension of the Q7 rule (operator, 2026-12-02)

The operator extended the keep-only-files-with-a-find rule to laptops (Windows, macOS, Linux).

- Laptop files are read where they sit; no copies exist. So this is a new step after analysis: copy out each **regular file on the selected volume** whose row fed a **Keys & Secrets** item or an **operator keyword or regex list** hit, into `<output>/files-with-finds/`, keeping the original folder path under it.
- On by default in Live Triage and Lab Mode. Caps: 50 MB per file and 1 GB in total, files with Keys & Secrets items first; past a cap a file is named in the footprint as "not copied: limit".
- Same seam as the phone retention step (a post-analysis delegate; Core does not reference Modules). Read with `ReadOnlyOpen` (`O_NOATIME` on Linux); never follows links; never reads outside `MountBoundary`, network shares, cloud-only placeholders or this scan's own output.
- Each copy is SHA-256 hashed while copying (checked against the digest `ContentIdentity` already took, when one exists), listed in the evidence manifest, and `export_file` is set on its rows.
- Footprint: "N files with keys, secrets or keyword matches were copied to files-with-finds/ (M MB); K not copied (by reason). Reading a file to copy it can update its last-access time on macOS and Windows." The same disclosure posture as `--hash-collected`.
- Edge case kept: a hit found only inside an archive or document container copies the container file, since that is the file on disk.

## 11. Build estimate (after approval)

| Work | Sessions |
|---|---|
| Step 0 presence probe on the kept backup; amend this review with the result | 0.25 |
| `PhoneDocuments` helper; iPhone listing/extract; Android `find`/`stat`/`pull`; caps, copy rows, drop counts, footprint lines; "Files" category in Core, CLI, GUI and `report-groups.json` | 1.5 |
| `Keyboard Learned Words` reader (UTF-8 runs, BIP-39 count, empty-file row); optional SQLite parsers per Q5 | 0.5 |
| Analyzer: `UserTextPath` for `Phone Documents`; seed-phrase skip for the keyboard row; Keys & Secrets line | 0.5 |
| Briefs, `CorrelationTable`, `FactFilePaths`, `template.html` rebuild; docs (module reference, data formats, feature list and evidence) | 0.5 |
| Tests (synthetic backup and lexicon, fake adb), real-host runs on an iPhone and two Android phones | 1 |
| **Total** | **≈ 4 sessions** |

## 12. Sources

- [iLEAPP `keyboard.py`](https://github.com/abrignoni/iLEAPP/blob/main/scripts/artifacts/keyboard.py), [iLEAPP `filesApp.py`](https://github.com/abrignoni/iLEAPP/blob/main/scripts/artifacts/filesApp.py), [iLEAPP `keyboardInputContexts.py`](https://github.com/abrignoni/iLEAPP/blob/main/scripts/artifacts/keyboardInputContexts.py) (MIT)
- [ALEAPP `gboard.py`](https://github.com/abrignoni/ALEAPP/blob/main/scripts/artifacts/gboard.py), [ALEAPP `userDict.py`](https://github.com/abrignoni/ALEAPP/blob/main/scripts/artifacts/userDict.py), [ALEAPP `downloads.py`](https://github.com/abrignoni/ALEAPP/blob/main/scripts/artifacts/downloads.py) (MIT)
- [Magnet: Exploring the Files App in iOS](https://www.magnetforensics.com/blog/exploring-the-files-app-in-ios/), [Magnet: Tracking Bundle IDs for Containers and Shared Containers](https://www.magnetforensics.com/blog/ios-tracking-bundle-ids-for-containers-shared-containers-and-plugins/)
- [iMazing: iOS forensics and e-Discovery (Files "On My iPhone" = the LocalStorage app group)](https://imazing.com/guides/use-imazing-for-ios-forensics-and-e-discovery)
- [Magnet OUTRIDER 4.0: iOS support](https://www.magnetforensics.com/blog/introducing-magnet-outrider-4-0-now-with-ios-support/), [Magnet OUTRIDER 3.5: Android triage](https://www.magnetforensics.com/blog/introducing-magnet-outrider-3-5-android-triage-beta/)
- [Practical Mobile Forensics (keyboard cache, about 600 words per language)](https://www.oreilly.com/library/view/practical-mobile-forensics/9781788839198/8c9b36f9-54ef-4ab7-bfd0-51b223ad0e5f.xhtml)
- [Kevin Pagano: Gboard and Clipboard History](https://stark4n6.github.io/2023-05-02-gboard-and-clipboard-history), [Gboard help: learned words](https://support.google.com/gboard/answer/9058584)
- [Elcomsoft: full file system and keychain acquisition](https://blog.elcomsoft.com/?p=9799)

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
