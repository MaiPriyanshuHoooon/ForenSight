# Gateway Review #9 Amendment — Entity Extraction, Provenance & Content Scoping

> **Type:** Planning.md §0.1 Mandatory Gateway Architectural Gate — **amendment** to `doc-ocr-content-extraction.md` (Gateway #9, approved 2026-07-25).
> **Trigger:** a real 2,812-file macOS Desktop scan (Lab Mode, `--content-extraction`, 3m17s) exposed four defects downstream of the approved module: (1) PII/keyword hits carry no source file path, (2) hits are raw regex matches with no semantic type/context, (3) plaintext/config/source-repo files are extracted wholesale and dominate the corpus with noise, (4) OCR on chat/social screenshots yields near-nothing useful. This document analyzes industry practice, proposes a fix, and stops for approval per §0.1 — **no code is written here.**
> **Scope of this amendment:** the **analyzer** layer only (`analyzers/KeywordHashAnalyzerModule.cs`, `PiiEngine.cs`) plus **one line of collector metadata already available** (the `path` field the collector already emits — an analyzer *reading* an existing fact field is not new target access). It does **not** reopen Gateway #9's collector-side decisions (format set, OCR tiering, caps) except where §4 below proposes new caps on collection scope.

---

## 0. Root-cause framing — three of the four problems are ONE bug

Read against the actual code (`KeywordHashAnalyzerModule.cs`, verified):

```csharp
private Fact BuildFinding(Fact source, string fieldName, string matchKind, string listName, string matchedValue, Severity severity) =>
    new(Id, matchKind == "keyword" ? "Keyword Hit" : "Regex Hit", FactClassification.ThreatAnomaly,
        new Dictionary<string, string?>
        {
            ["sourceModuleId"] = source.ModuleId,
            ["sourceSubArtifact"] = source.SubArtifact,
            ["matchKind"] = matchKind,
            ["listName"] = listName,
            ["fieldName"] = fieldName,
            ["matchedValue"] = Truncate(matchedValue),
            ["sourceRecoveredFrom"] = RecoveredProvenance(source),
        },
        severity);
```

`BuildPiiFinding` is identical in shape. Neither copies `source.Fields["path"]` into the finding — even though **`source` (the `Fact` being matched) already carries `path` as a field**, because `ContentExtractionModule` (and nearly every other collector) puts it there. Compare `BuildHashFinding`, three functions down, which *does*:

```csharp
["path"] = source.Fields.GetValueOrDefault("path"),
```

So the fix for defect #1 is not a new capability — it is a **missing line in two existing functions**, the same line a sibling function three lines away already has. This is not content-extraction-specific: every "Keyword Hit" and "PII Hit" finding from *every* module that carries a `path` field (browser artifacts, filesystem artifacts, deleted-file recovery, RAM string hits — anything) has been path-less since Gateway #4 shipped. Content extraction just made it visible, because it is the first module whose typical hit count (1,339 in one run) makes "which file was this in" the first question an investigator asks.

**This reframes the brief.** Defect #1 is a one-line analyzer bug, fixable with zero schema change, zero taxonomy design, and no architectural option — it should not wait on this amendment's approval. Defects #2–#4 are the real design questions this document exists to answer. I recommend treating #1 as an immediate hot-fix (ponytail: add `["path"] = source.Fields.GetValueOrDefault("path")` and `["sourceRecoveredFrom"]`'s neighbor in `BuildFinding` and `BuildPiiFinding`) independent of whichever option below is approved for #2–#4, since every option in §5 still needs path-bearing hits to be useful.

---

## 1. Industry Standard — how tier-one tools present extracted content and entities

**Magnet AXIOM.** AXIOM's "Connections" graph correlates *any* parsed or carved artifact by its attributes, and every artifact carries **source linking** back to "the exact location... in the File System or Registry Explorer" — clicking a hit jumps to its origin (Magnet Forensics, [Connections Q&A](https://www.magnetforensics.com/blog/axiom-connections-qa-part-1/); [Getting Started — Artifacts](https://www.magnetforensics.com/resources/getting-started-with-magnet-axiom-examine-artifacts/)). AXIOM also threads chat artifacts from the same conversation into a **conversation view** rather than presenting them as bare string hits. The pattern that matters for us: **a hit is worthless without a click-through to where it came from**, and a hit inside a structured artifact (a chat) is worthless without the surrounding turn/sender context. Our current "PII Hit" fact is the anti-pattern: a bare matched string with no path and no surrounding context.

**Cellebrite Physical Analyzer.** Ships OCR explicitly as a bridge from unstructured image evidence to structured artifacts: "OCR is a tool used to extract text from images categorized as documents, whether it is a screenshot of a conversation or a scanned image of a document" (Cellebrite, [OCR glossary](https://cellebrite.com/en/glossary/ocr-optical-character-recognition-investigative-analytics/)). Its **Chat Capture** feature exists specifically because many chat apps have no forensic database format Physical Analyzer can parse directly — it screenshots the UI and OCRs it, then makes the *result* "searchable" as a chat artifact, not as a raw text blob (Cellebrite, [Chat Capture](https://cellebrite.com/en/series/beg-dfir/episode-12-ibeg-to-dfir-exploring-cellebrite-physical-analyzers-chat-capture-feature/)). The lesson for our screenshot problem (§6): Cellebrite's answer to "OCR a chat screenshot" is not "dump the OCR text" — it is "recognize this is a chat, extract sender/message/timestamp shapes from the OCR'd text, and file it as a chat record."

**Autopsy (Sleuth Kit).** Its keyword-search hits are stored with **byte offset + a fixed-width context snippet ("5 characters before and 5 characters after the actual string")** and the data unit/cluster the string was found in (Sleuth Kit, [Informer #8](http://www.sleuthkit.org/informer/sleuthkit-informer-8.txt); [Keyword Search Help](http://www.sleuthkit.org/autopsy/help/srch_mode.html)). This is the direct open-source precedent for "a hit record needs an offset and a context window," not just the matched substring — exactly what our proposed schema in §3 adds.

**FTK/EnCase/Nuix.** All three build a full-text index and report hits with a document-relative locator (page/paragraph or byte offset) plus a snippet; index-then-search is the universal shape (already established in the base Gateway #9 document, §1). None of them present a bare matched string with no locator — that would be a non-shippable UX in a court-facing tool.

**Net industry pattern:** every tier-one tool's minimum hit record is **{matched value, source artifact/file, locator within it, surrounding context}**. None of them stop at the matched string alone. This validates defect #1 as the correct top priority and defect #2 (typed entities with context) as the natural next step, not a nice-to-have.

**Microsoft Purview Sensitive Information Types (SITs) — the confidence-tiering precedent that matters most for defect #2/Q3.** Purview's own India Aadhaar detector is not a bare regex: its published definition is "85% confident... if within a proximity of 300 characters: the pattern matches, **a keyword is found nearby**, and **the checksum passes**" versus "75% confident... pattern matches and checksum passes [no keyword]" (Microsoft Learn, [India Aadhaar entity definition](https://learn.microsoft.com/en-us/purview/sit-defn-india-unique-identification-number)). This is a directly reusable, published, three-factor confidence model — **pattern-only < pattern+checksum < pattern+checksum+keyword-proximity** — that maps onto fields we can compute today with zero new dependencies (regex already gives pattern; Verhoeff gives checksum §3.3; a keyword-proximity window over `text_content` is a few lines). I recommend adopting this exact three-tier confidence model rather than inventing our own.

Sources: [Magnet Connections Q&A](https://www.magnetforensics.com/blog/axiom-connections-qa-part-1/) · [AXIOM Artifacts guide](https://www.magnetforensics.com/resources/getting-started-with-magnet-axiom-examine-artifacts/) · [Cellebrite OCR glossary](https://cellebrite.com/en/glossary/ocr-optical-character-recognition-investigative-analytics/) · [Cellebrite Chat Capture](https://cellebrite.com/en/series/beg-dfir/episode-12-ibeg-to-dfir-exploring-cellebrite-physical-analyzers-chat-capture-feature/) · [Sleuthkit Informer #8](http://www.sleuthkit.org/informer/sleuthkit-informer-8.txt) · [Autopsy Keyword Search Help](http://www.sleuthkit.org/autopsy/help/srch_mode.html) · [Microsoft Purview Aadhaar SIT](https://learn.microsoft.com/en-us/purview/sit-defn-india-unique-identification-number)

---

## 2. Open-source / published-taxonomy baseline — reuse before inventing

Per house style and the brief's hard constraint, the taxonomy should **align to a published one**, not be invented from scratch.

**Microsoft Presidio** — Apache-2.0, C#-portable-in-spirit (its recognizer model is checksum/regex/context, not ML-required) — is the most cited open PII-entity taxonomy: entity identifiers like `EMAIL_ADDRESS`, `PHONE_NUMBER`, `CREDIT_CARD`, `CRYPTO` (BTC address), `PERSON`, `LOCATION`, `IBAN_CODE`, `US_SSN`, `IN_PAN`, `IN_AADHAAR`, `IN_VEHICLE_REGISTRATION` (Presidio ships India-specific recognizers today — `microsoft/presidio` repo, [supported entities](https://deepwiki.com/microsoft/presidio/4-supported-entities); [adding recognizers](https://microsoft.github.io/presidio/analyzer/adding_recognizers/)). Presidio's own detection method taxonomy — "regex / rule-based / checksum / context-enhanced" — is exactly our house style (`PiiEngine` is regex+checksum+context already); its entity **names** are the ones I recommend adopting verbatim where we already detect the same shape, so a future integration or cross-tool comparison needs no relabeling.

**Google Cloud DLP infoTypes** — the deepest published catalog (200+ types), explicitly including India-specific government-ID infoTypes (`INDIA_AADHAAR_INDIVIDUAL_NUMBER`, `INDIA_PAN_INDIVIDUAL_NUMBER` per NashTech's DLP survey and Google's own [infoTypes reference](https://docs.cloud.google.com/sensitive-data-protection/docs/infotypes-reference)) grouped under categories `PII` / `GOVERNMENT_ID` / `SPII` / `CREDIT_CARD_DATA`. I recommend borrowing the **category grouping** (government-ID vs. financial vs. contact vs. credential) over the exact type-string spelling, since Google's strings are proprietary API identifiers, not a public standard.

**Microsoft Purview SITs** — as cited in §1, ships a full India entity set (Aadhaar, PAN, plus UK/US equivalents) with **published confidence-tier logic** we should copy structurally (pattern / pattern+checksum / pattern+checksum+keyword).

**Recommendation: align entity *names* to Presidio (open-source, permissively licensed, already has `IN_PAN`/`IN_AADHAAR`), align *confidence tiering* to the Purview three-factor model, and align *category grouping* to DLP's category buckets** for the report's grouping/filtering UI. None of these are dependencies we ship — they are naming/design references only, consistent with the offline/no-ML constraint (§4).

Sources: [Presidio supported entities](https://deepwiki.com/microsoft/presidio/4-supported-entities) · [Presidio adding recognizers](https://microsoft.github.io/presidio/analyzer/adding_recognizers/) · [Google DLP infoTypes reference](https://docs.cloud.google.com/sensitive-data-protection/docs/infotypes-reference) · [NashTech DLP infoType overview](https://blog.nashtechglobal.com/cloud-data-loss-prevention-dlp-infotype-detector/) · [Microsoft Purview Aadhaar SIT](https://learn.microsoft.com/en-us/purview/sit-defn-india-unique-identification-number) · [Microsoft Purview PAN SIT](https://learn.microsoft.com/en-us/purview/sit-defn-india-permanent-account-number)

---

## 3. Proposed entity taxonomy and fact schema

### 3.1 Taxonomy — mapped to what already exists, new types called out explicitly

| Our type (finding's `matchKind`) | Presidio analog | Detected by (already exists?) | New work needed |
|---|---|---|---|
| `pii:Email` | `EMAIL_ADDRESS` | `PiiEngine` — **exists** | none |
| `pii:Phone` | `PHONE_NUMBER` | `PiiEngine` — **exists** | none |
| `pii:UpiId` | *(none — India-specific, not in Presidio)* | `PiiEngine` — **exists** | none |
| `pii:CreditCard` | `CREDIT_CARD` | `PiiEngine` + Luhn — **exists** | none |
| `pii:BitcoinAddress` / `pii:EthereumAddress` | `CRYPTO` | `PiiEngine` + Base58Check/Bech32/EIP-55 — **exists** | none |
| `regex:identity-documents` (PAN, Aadhaar, NI, SSN, IBAN, SWIFT, Indian passport) | `IN_PAN`, `IN_AADHAAR`, `UK_NHS`≈NI, `US_SSN`, `IBAN_CODE` | sidecar regex list — **exists**, shape-only | **checksum validation** (§3.3) is new |
| `regex:financial-accounts` (IFSC, labelled bank a/c) | *(no direct Presidio analog — `IN_PAN`-adjacent)* | sidecar regex list — **exists**, shape-only | none required, checksum N/A (IFSC has no check digit) |
| `regex:credentials-secrets.high` | *(no Presidio analog — closer to `IN_AADHAAR`-class secrets or a custom recognizer)* | sidecar regex list — **exists** | none |
| `keyword:financial-crime-terms` | n/a (keyword list, not an entity) | sidecar keyword list — **exists** | none |
| **`entity:PersonName`** (from screenshot OCR — §6) | `PERSON` | **NOT DETECTED TODAY** | new — heuristic only (§6), no NER model shippable (§4) |
| **`entity:Username`/`Handle`** (`@handle`, chat display name) | *(no direct Presidio analog)* | **NOT DETECTED TODAY** | new — small regex/heuristic addition |
| **`entity:VehicleRegistration`** (brief mentions "vehicle numbers") | `IN_VEHICLE_REGISTRATION` | **NOT DETECTED TODAY** | new regex, India plate format (`^[A-Z]{2}[ -]?[0-9]{1,2}[ -]?[A-Z]{1,3}[ -]?[0-9]{4}$`) |
| **`entity:GstIn`** | *(no Presidio analog)* | **NOT DETECTED TODAY** | new regex — 15-char GSTIN has its own check-digit scheme (different from Verhoeff), flagged as a possible future checksum, not required for v1 |
| **`entity:DrivingLicence`/`VoterId`** | *(no Presidio analog; state-issued formats vary widely)* | **NOT DETECTED TODAY** | **not recommended for v1** — DL/Voter-ID formats vary by Indian state with no single national regex; a bad pattern here would be pure false-positive noise. Flag as a Q for the user rather than build blind. |

**Nothing here proposes a parallel PII/keyword mechanism.** Every "exists" row is a call-site that already runs; the amendment's job is (a) carry `path`+context+offset alongside the existing match (§3.2), (b) add checksum validation where a real check digit exists (§3.3), (c) add a small number of net-new regex entities the sidecar-list mechanism already supports (drop a `.txt` file — zero new code path), and (d) a genuinely new, narrow heuristic for screenshot people/handles (§6) that cannot reuse PII/regex matching because it targets *unstructured proper nouns*, not a shaped pattern.

### 3.2 Fact schema — precise fields per hit record

Extending `BuildFinding`/`BuildPiiFinding`'s existing `Dictionary<string,string?>` shape (no new `Fact` type, no store-schema migration — `Fact` is already schemaless key/value):

```
sourceModuleId        (exists)
sourceSubArtifact      (exists)
matchKind              (exists — "pii:Email", "regex:identity-documents", etc.)
listName               (exists, regex/keyword lists only)
fieldName              (exists — which field of the source fact, e.g. "text_content")
matchedValue           (exists — capped to 256 chars)
checksumValid          (exists — bool)
sourceRecoveredFrom    (exists)

path                   NEW — source.Fields.GetValueOrDefault("path"). THE defect-#1 fix (§0).
offset                 NEW — the PiiHit.Offset / KeywordHit.Offset int, ALREADY COMPUTED and
                       discarded today (verified: both hit structs carry Offset, BuildFinding/
                       BuildPiiFinding never read it). Zero new computation, just wire it through.
contextSnippet         NEW — ±N chars around the match from the SAME text field already in hand
                       (Autopsy's "5 chars before/after" precedent, widened — see Q1). Bounded
                       length, capped independently of matchedValue's 256-char cap.
extractionMethod       NEW — copied from source.Fields["extraction_method"] when present (e.g.
                       "ocr-tesseract" vs "pdfpig") — lets the report badge a hit as OCR-derived
                       without a join back to the source fact.
probabilisticTranscription  NEW — bool, true iff extractionMethod starts with "ocr". This is the
                       Gateway #9 §6 Q9-mandated "probabilistic transcription" caveat, currently
                       specified but NOT ACTUALLY ATTACHED to individual hits anywhere in code
                       (verified: no such field exists on "PII Hit"/"Keyword Hit"/"Regex Hit"
                       today) — this closes that gap as a side effect.
confidenceTier         NEW, identity-document types only — "pattern-only" / "pattern+checksum" /
                       "pattern+checksum+keyword" per the Purview three-tier model (§1). Existing
                       PII types keep their current Medium/High severity-only signal; this field
                       is additive, not a severity replacement (see Q3 — do NOT let confidence
                       silently downgrade severity without an explicit decision).
```

**No new Fact subtype, no new SubArtifact families beyond the three that already exist** ("PII Hit"/"Keyword Hit"/"Regex Hit"). This is a field-list addition to functions that already run, which is why I do not think this half of the amendment needs the full weight of a fresh architectural-options debate — it is close to a bug-fix. §5's options are about the genuinely new decisions: clutter-file scoping and screenshot handling.

### 3.3 Checksum validation — is it worth it for Aadhaar (and what about the others)?

**Yes, and it is nearly free.** Verhoeff is ~15 lines of table-lookup arithmetic (three fixed 10×10/8×10 tables — multiplication, permutation, inverse — processing the 12 digits right-to-left; a valid number reduces the running checksum to 0). No library, no dependency, same shape as the `Checksums.Luhn`/`Checksums.Base58CheckBitcoin` static methods already in `analyzers/Checksums.cs`. Given the brief's own numbers — 1,057 Medium "PII Hit" findings in one scan, and the codebase's own change history shows *exactly this pattern* already burned the team twice (54,457 false phone hits from a Windows build number; 5 false Bitcoin hits from MD5 hashes) — a checksum that's this cheap to add and this effective at cutting false positives (Verhoeff "reduces false positives by over 90% when separating real Aadhaar numbers from random 12-digit sequences" per [CrewCheck's writeup](https://crewcheck.in/learn/data-types/aadhaar-detection)) is a clear yes.

**PAN** already has effectively no false-positive problem from shape alone (`[A-Z]{5}[0-9]{4}[A-Z]` is specific — 5 letters + 4 digits + 1 letter is not a shape random text produces often), and PAN's 10th character is *not* a public checksum (India's Income Tax Department has never published the PAN check-digit algorithm) — so there is nothing to validate there; leave PAN as pattern-only, which is already what Purview does for jurisdictions with no public check algorithm.

**IFSC** has no check digit at all (RBI assigns them directly) — pattern-only is correct and already what `financial-accounts.txt` does.

**GSTIN** has a published check-digit scheme (mod-36-ish, distinct from Verhoeff) but GSTIN is not in the current sidecar lists at all — if the user wants GSTIN added (it's in the brief's requested list), it should ship pattern-only in v1 with the checksum as a clearly-flagged fast-follow, not blocking.

**Recommendation:** implement Verhoeff for the Aadhaar regex only, wire it through as `checksumValid` on that specific `regex:identity-documents` hit (today, `checksumValid` is hardcoded to a static string only for hash-verdict facts and `PiiHit`s — regex-list hits from `CompiledRegexList.FindMatches` don't carry a checksum concept at all today, verified: `KeywordHit` has no `ChecksumValid` field). This needs a small **new plumbing path**: either (a) extend `KeywordHit`/`BuildFinding` to accept an optional checksum validator per regex list entry (a scheme where `identity-documents.txt`'s Aadhaar line specifically gets a Verhoeff post-check), or (b) pull Aadhaar out of the generic regex-list mechanism into a `PiiEngine`-style dedicated matcher (like `BitcoinAddress`/`EthereumAddress` already are) so it gets `PiiHit`'s existing `ChecksumValid` field for free. **Option (b) is the smaller diff and the more consistent one** — Aadhaar behaves exactly like a Bitcoin address already does in this codebase (a shape match with a real checksum that promotes Medium→High), so it should go through the same code path, not a new one bolted onto the generic regex-list loader. This is a concrete design decision to lock in §5.

---

## 4. Which files are worth extracting at all — the plaintext-clutter fix

### 4.1 The tension, stated precisely

The brief requires reconciling two things that pull opposite ways:
- **Gateway #19** (noise reduction) rejected excluding a whole category (e.g. `node_modules/`, `.git/`) **at collection time**, because a dependency directory is a documented real-world hiding place for planted evidence — collection-time exclusion creates a permanent blind spot no later analysis stage can undo.
- **This brief's problem #3**: `.json`/`.md`/`.csv`/`.xml`/`.txt` extracted wholesale currently means source-repo and app-config noise dominates the 2,812-file corpus (verified: 1,881 of 2,812 files were plaintext, and separately 1,369 of 2,812 were already noise-classified by the existing system-churn classifier — these are large overlapping populations).

The reconciling principle Gateway #19 itself already uses elsewhere in this codebase (per CLAUDE.md's "classify/summarize, never silently discard" rule, and `ContentExtractionModule.DropTextlessFacts`'s own doc comment: "the same 'classify/summarise, never silently discard' posture Gateway #19 takes with noise") is: **never refuse to open a file by category** — always **extract, then classify the fact's prominence**, so a planted needle in `node_modules/` is still found, just not given the same visual weight as a needle on the Desktop. Collection-time extension *exclusion* (never opening `.json` at all) reintroduces exactly the blind spot Gateway #19 rejected — a legal document renamed `.json` or a `.txt` ransom note would be silently invisible. So none of the options below propose skipping a format outright; they differ in **how aggressively low-signal instances of it get deprioritized**, not in whether the bytes get read.

### 4.2 Four options for the user (as requested — this section stays a menu, not a decision)

**Option 1 — Status quo, do nothing.** Keep extracting every plaintext/config/source extension unconditionally.
- *Tradeoff:* Zero engineering, zero risk of a new blind spot. But the noise problem persists exactly as measured (1,881/2,812 plaintext facts, most of them source-repo/app-config bodies with zero PII value), and the analyzer still has to walk all of it, which is wasted CPU as well as wasted investigator attention.

**Option 2 — Extract everything (no change to what gets read), but suppress the FACT, not the file, when the source path matches a well-known low-value directory shape (`node_modules/`, `.git/`, `vendor/`, `site-packages/`, `Pods/`, build-output dirs) AND the extracted text triggers zero PII/keyword/regex hits.** This is a **post-hoc** filter applied after extraction+matching, mirroring `DropTextlessFacts`'s own pattern (extract everything, disclose-and-drop the ones that add no evidentiary value). A file in `node_modules/` that DOES contain a hit is never suppressed — only the ones that are pure noise by outcome, not by category, survive the cut. This is the option that most cleanly satisfies "never blind by category, only by demonstrated irrelevance."
- *Tradeoff:* Needs the analyzer (or a thin extraction-side pass, if kept a collector concern — see the boundary note below) to know "this fact produced zero downstream hits," which means either running the match pass before deciding to keep the `text_content` fact (an ordering change: currently extraction happens, then a completely separate analyzer pass runs later) or accepting that BOTH the raw fact and a "suppressed, zero hits" summary line persist. The cleanest version: keep the `text_content` fact (never drop it — Gateway #19's own "no category blind spot" logic argues the RAW FACT must survive for later re-analysis, e.g. Gateway #10's re-run capability), but tag it with a `low_signal_directory: true` marker the **report** groups/collapses by default rather than showing inline. This pushes the actual UX decision to presentation, not collection — the safest place per the collector/analyzer split.

**Option 3 — Extract everything, but cap `text_content` FACT SIZE more aggressively for plaintext/config/source formats specifically (not documents), and rely on the existing per-file 20,000-char cap plus a NEW, separate, much lower cap for `format=="text"`.** E.g. a `.json`/`.md`/`.csv`/`.xml`/`.txt` file still gets opened, hashed, and its first N chars (a few KB) scanned for hits, but the fact never carries a full 20KB dump of, say, a 40KB `package-lock.json`. This shrinks report bloat (the brief notes the report is already 16MB) without touching which files are opened.
- *Tradeoff:* A hit deep inside a huge JSON/log file past the truncation point is missed for the STORED excerpt, but not for MATCHING — if matching runs over the full read (not the truncated stored copy), no coverage is lost, only the amount of raw text embedded in the report. This is the cheapest, lowest-risk option and does not touch the noise-vs-signal judgment call at all — it is a size/report-bloat fix, not a triage-prioritization fix. It can be combined with either Option 2 or Option 4.

**Option 4 — Add a coarse per-format "evidentiary tier" the report groups by (not a filter): "Documents & Communications" (PDF/DOCX/RTF/EML/MSG/images) shown expanded by default, "Structured/Config Data" (JSON/XML/CSV/INI/config) collapsed by default but fully present and searchable.** This is a pure **presentation** change — the report-frontend layer groups already-collected, already-matched facts differently; no collector or analyzer logic changes, no risk of a blind spot because nothing is dropped or resized, only default-collapsed in the UI. Cheapest of all in engineering terms since it touches only `report-frontend`, and the most conservative for forensic completeness since the underlying fact set is byte-identical to today.
- *Tradeoff:* Doesn't reduce report size or scan time at all (Options 2/3's actual engineering payoff); it only reduces what the investigator's eye has to scan through by default. If report bloat (16MB) is the real pain point, this option alone doesn't touch it.

**My read, not a decision:** Option 4 is the safest and cheapest and should probably ship regardless of what else is chosen (it's a pure report-UX win with zero forensic-completeness risk). Option 2 is the one that actually addresses "1,881 plaintext extractions, most of them noise" at the root, and it composes cleanly with Gateway #19's precedent. Option 3 solves the report-size complaint specifically and is nearly free. Option 1 does nothing and I would not recommend it alone. These are **not mutually exclusive** — 2+3+4 together is a coherent answer, but the user should pick the combination since each has a real engineering cost to weigh (per the brief's instruction, I'm laying out the options, not choosing one for you).

---

## 5. Architectural options for the entity/provenance fix (§0, §3)

**Constant across all options:** stays entirely in the analyzer layer (`KeywordHashAnalyzerModule.cs`, `PiiEngine.cs`) — reading an existing fact's `path`/`extraction_method` fields is not new target access (the collector already read those bytes; the analyzer only reads the *already-collected fact*, same as it already reads `matchedValue` from the same fact today). No collector change. No new store schema (still `Dictionary<string,string?>`). No masking-policy change (Gateway #9 §6 Q9 stays locked — report renders everything cleartext, only CSV/JSON exports mask credential-shaped fields, and nothing here touches that).

### Option A — Minimal: path + offset + snippet only, no confidence tiering, no new entity types

Add `path`, `offset`, `contextSnippet`, `extractionMethod`, `probabilisticTranscription` to `BuildFinding`/`BuildPiiFinding`. Leave the entity taxonomy, checksum tiering, and new regex entities (vehicle reg, GSTIN, etc.) for a later round.
- **Footprint/speed:** trivial — a few dictionary-key additions per already-executing hit-construction call. No new regex compilation, no new passes over `context.Facts`.
- **Risk:** lowest possible; this is barely more than the defect-#1 hot-fix plus offset/snippet wiring.
- **Verdict:** closes the single most serious defect (§0) completely, and partially addresses #2 (context, at least) but leaves entity typing/taxonomy and checksum precision untouched.

### Option B — Full taxonomy: Option A + Aadhaar-via-PiiEngine (Verhoeff) + confidence tiering + new regex entities (vehicle reg; GSTIN pattern-only) (Recommended)

Everything in Option A, plus:
- Move Aadhaar out of the generic `identity-documents.txt` regex list into a dedicated `PiiEngine.PiiKind.AadhaarNumber` matcher with Verhoeff validation (§3.3), giving it the same `ChecksumValid`-driven Medium→High promotion Bitcoin/Ethereum/CreditCard already get — **zero new mechanism**, just a new `PiiKind` case following the existing pattern exactly.
- Add the Purview-style `confidenceTier` field for identity-document-class hits (pattern / pattern+checksum / pattern+checksum+keyword), computed from a bounded keyword-proximity check over the same `contextSnippet` window Option A already materializes — no separate text scan needed, it reuses the snippet.
- Add `VehicleRegistration` (new regex, no checksum available) and `GstIn` (new regex, checksum deferred per §3.3) as new sidecar-list entries — literally new `.txt` files under `sidecar/keywords-regex/`, zero new code path, following the exact convention `financial-accounts.txt`/`identity-documents.txt` already establish.
- Explicitly **does not** add DrivingLicence/VoterId (flagged as a Q, §7) — no defensible national regex exists.
- **Footprint/speed:** one new `PiiKind` branch (same cost class as the five that exist today — negligible), two new tiny regex lists (near-zero cost, same loader that already runs), one small proximity-window keyword check per identity-document hit only (bounded, only runs on the already-narrow identity-document candidate set, not every fact).
- **Risk:** low — every new piece follows an established in-codebase pattern exactly (new `PiiKind`, new sidecar `.txt`, new field on an existing dictionary). The only genuinely new logic is the ~15-line Verhoeff table lookup and the keyword-proximity window, both small and independently unit-testable.
- **Verdict:** closes defects #1 and #2 completely, materially reduces the false-positive load the brief flags (1,057 Medium PII hits) via Verhoeff + confidence tiering, and extends coverage to two of the brief's requested Indian identifiers without inventing new mechanism. **Recommended** — it is the smallest diff that actually satisfies the brief's stated problems #1 and #2, using only patterns this codebase already has three-to-five working examples of.

### Option C — Option B + a lightweight offline NER pass for `PERSON`/`ORG` entities in extracted text generally (not just screenshots)

Adds a dictionary/gazetteer-based person-name heuristic (e.g. a common-first-name list + capitalized-bigram heuristic, NOT a trained ML model) applied to every `text_content` fact, not just OCR'd screenshots, to surface `entity:PersonName` mentions anywhere in document text.
- **Footprint/speed:** the heaviest option — a gazetteer lookup or capitalization heuristic run over every character of every extracted document, not just the narrow identity-document candidate set Option B touches. On a 1,881-plaintext-file corpus this is a real CPU cost increase.
- **Packaging:** stays offline/dependency-free ONLY if built as a pure heuristic (capitalized-word-pair + a bundled common-name list, both static data, both NativeAOT-clean) — a real NER model (spaCy-class) is explicitly rejected by the brief's own constraint (no ML runtime, no black-box court liability) and would also blow the single-file-binary/no-network budget this codebase has rejected twice already (Tika in the base gateway, §2; Python entirely, Planning.md §14).
- **Precision:** a name heuristic without an ML model is genuinely weak — "Two Capitalized Words" fires on "New York," "United States," "Microsoft Word," and every proper-noun bigram in ordinary prose. This is very likely to produce a worse false-positive ratio than the checksum-driven identity-document types in Option B, on a population (all document text) far larger than Option B's narrow identity-document candidate set.
- **Verdict:** **not recommended for this amendment.** It answers a question the brief only asked narrowly for screenshots (§6), at a much higher false-positive and CPU cost, applied far more broadly than needed. If a person-name capability is wanted, scope it to the screenshot case specifically (§6's own narrower heuristic) rather than every document in the corpus.

**Recommended Option: B.** It resolves both stated defects (#1 path-provenance, #2 semantic typing+context+confidence) using exclusively patterns this codebase has already built and tested working versions of (new `PiiKind`, new sidecar regex file, a field addition to an existing dictionary), stays fully inside the analyzer layer with no new target access, and directly attacks the false-positive volume the brief itself flags as the underlying complaint behind "no semantic schema." Option C's broader NER ambition is deferred as a distinct, separately-gated future capability if the user wants it, scoped down to the screenshot use case where the brief actually asked for it (§6).

---

## 6. Screenshot / social-media handling

**What's actually happening today (per the brief's own example):** an Instagram screenshot OCR'd to "liked by <name>" plus "gibberish numbers" — almost certainly UI chrome (follower/like counts, timestamps rendered as raw digit strings) that our Phone/Card regex misfires against exactly the way `PiiEngine`'s own code comments describe having happened before (build numbers, byte counters — see `IsVersionShaped`/`NonPhoneCardFieldSuffixes` in `PiiEngine.cs`, all of which exist because of past instances of this same failure mode). This is not a new problem class; it's the same "shape without context" false-positive the PII engine already fights, just now sourced from OCR noise instead of a structured field.

**What Cellebrite's Chat Capture precedent (§1) implies is the right target shape:** not "dump OCR text," but recognize a small number of **UI-chrome patterns common to chat/social screenshots** and extract *those specifically*, discarding the rest as chrome rather than presenting it as a PII candidate:
- **A person/handle name near "Liked by", "Sent to", "Message", a `@handle` shape, or positioned as the first line of an OCR block** — a narrow, high-precision heuristic (NOT a general NER pass — this is exactly the scoped-down version of Option C's ambition, applied only where the brief actually asked for it).
- **Timestamps in common chat-UI shapes** ("2:34 PM", "Yesterday", "Aug 29") — useful for correlating a screenshot's visible conversation moment against filesystem/EXIF metadata already collected elsewhere, but only as a `context` field, not a PII entity.
- **Suppress raw digit strings positioned where "like/follower/view count" UI chrome typically renders** — this requires either (a) a position heuristic (OCR engines can return bounding boxes; Tesseract's TSV output mode does), which is a **real new capability** (today's sidecar invocation only asks for plain text, verified: `OcrSidecarRunner.cs` calls `tesseract <in> <out> -l <lang>` with no `tsv`/`hocr` output mode), or (b) accept the noise and rely on Option B's tightened phone/card plausibility checks to reject most of it, which the engine substantially already does (`IsPlaceholderDigitRun`, length gates) — meaning some of this problem may already be smaller than the one example in the brief suggests once Option B's changes land.
- **`entity:Username`/`Handle`** (`@` followed by a handle-shaped token, distinct from an email or UPI ID by NOT having a domain suffix) is a small, safe regex addition — genuinely new, but tiny and precise, unlike a general name-NER pass.

**Recommendation:** ship the **narrow username/handle regex** now (fits Option B's "new regex entity" pattern exactly, zero new mechanism). Treat **bounding-box-aware OCR (TSV/hOCR mode)** as a **separate, explicitly flagged future capability** — it is a real change to `OcrSidecarRunner`'s CLI invocation and output parsing (new capability, not covered by "reuse before adding"), valuable specifically for screenshot UI-chrome suppression, and deserving its own small gateway note rather than folding it silently into this amendment. Do **not** attempt a general person-name NER pass for screenshots (or anything else) per Option C's rejection above — a fixed "Liked by / Sent to" keyword-adjacency heuristic over plain OCR text captures the brief's own example without it, at negligible cost.

---

## 7. Open questions for the user to lock

- **Q1 — context snippet width.** Autopsy's own convention is ±5 chars (very tight); I'd recommend something more usable for an investigator, e.g. ±80 chars, bounded independently of `matchedValue`'s 256-char cap. Confirm a number.
- **Q2 — Aadhaar re-homing (§3.3, §5 Option B).** Confirm moving Aadhaar out of the generic `identity-documents.txt` regex list into a dedicated `PiiEngine.PiiKind` with Verhoeff validation — this changes which code path emits an Aadhaar hit (still a `matchKind` the report can filter on identically) and is the one piece of this amendment that touches an existing sidecar list's contents, not just adds a field.
- **Q3 — does `confidenceTier` ever suppress a finding, or is it purely informational?** My default assumption is **purely informational** (shown as a badge, never used to drop a hit outright) — Gateway #4's "Known-Good Suppression: counted, never silently dropped" precedent argues against a silent confidence-based drop. Confirm, since a "low confidence = hide it" rule would be a real forensic-completeness risk (the exact thing Gateway #19 already pushed back on for file categories).
- **Q4 — plaintext-clutter option (§4.2): which of Options 1–4 (or combination)?** This is the one genuinely open, user-facing product decision in this whole document.
- **Q5 — GSTIN/VehicleRegistration: ship pattern-only now, or wait for a checksum?** My recommendation is ship pattern-only now (both are cheap sidecar `.txt` additions) and track GSTIN's checksum as a fast-follow — confirm.
- **Q6 — DrivingLicence/VoterId: explicitly out of scope for lack of a defensible national pattern, or does the user have a narrower target (e.g. one state's format) worth attempting?**
- **Q7 — OCR TSV/bounding-box mode (§6): worth a dedicated follow-up gateway now, or defer indefinitely?** This is the one piece of §6 that is a genuine new capability, not a same-pattern extension, and I'd rather it get its own explicit approval than ride in on this amendment.

---

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
