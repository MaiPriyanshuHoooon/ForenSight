# macOS noise analysis, M2 — the two artifacts that are 67% of the shipped output

**Source:** `/Volumes/APFS/forensight-m0/M0-BASELINE` — the M0 sweep, this Mac, 2026-09-21, elevated,
9 modules, `--lab --content-extraction --encryption-file-triage`, `--target /Users/priyanshu`.
**43,685 shipped facts.** Every count below was computed with `python3` over that `facts.json`.
Nothing here is estimated.

Neither artifact below reads `--target` — both are fixed-location collectors — so every number here
is unaffected by the `--target /` re-sweep (M0-R) and does not wait on it.

---

## 1. macOS FSEvents — 15,348 rows, 35.1% of the entire shipped exhibit

Already the most heavily filtered artifact in the tool: 252,374 of 267,722 collected rows were
removed at M0, **94.3%**. What survived is still the largest single artifact in the report, so the
question is what the remaining 15,348 actually are.

### Measured composition

Paths are volume-relative, as FSEvents stores them (`volume` = `/System/Volumes/Data`).

| rows | % of artifact | bucket |
|---:|---:|---|
| 13,598 | 88.6% | `Users/` |
| 1,486 | 9.7% | `private/` |
| 264 | 1.7% | everything else |

Two sub-buckets are **85.8%** of the artifact on their own:

| rows | % | path |
|---:|---:|---|
| 7,477 | 48.7% | `Users/priyanshu/Library` |
| 5,699 | 37.1% | `Users/priyanshu/Desktop` |

Both sit inside a home directory, which is why no path-shaped round could see them — the same shape
as the Windows round-four finding. §1a's test is the one that applies: *does this record an act a
PERSON performed?*

### M2-1 — ForenSight's own report output, 5,305 rows (34.6% of the artifact)

`Users/priyanshu/Desktop` is 5,699 rows, and 5,677 of those are one directory: this repository.
Inside it:

| rows | path |
|---:|---|
| **5,305** | `vm-results/linux` — **previous ForenSight sweep output** |
| 168 | `.claude/worktrees` |
| 98 | `tests/ForenSight.Tests` |
| 49 | `src/ForenSight.Modules` |
| 372 | (total non-output: source, docs, tests — the developer's own work) |

`vm-results/linux/*/` carry both `facts.json` and `report.html` — verified on disk. That is exactly
the signature `SystemPathExclusions.IsOwnReportOutput` was written to recognise, and its own comment
already states the reasoning: *"A previous run's output folder is not evidence about the target — on
the measured host a 5.2 GB carve output under the operator's home contributed 743 files, the tool
reading itself back."* Here it is the same class at **7× that count**.

**The defect: `IsOwnReportOutput` is never called on an FSEvents row.** Grepped across the tree, it
has exactly two call sites — `HighValueHashTargets.cs:72` and its own file's `IsStockSystemPath`.
`FsEventsCollector` names it in a comment (line 188, explaining that its own `OwnScratchPath` regex
covers the *transient scratch* that has no `facts.json`) and never invokes it. The output-folder half
of that division of labour was never wired up here.

Two things make this an FSEvents-specific wiring job rather than a one-line reuse, and both must be
handled in the build:

1. **FSEvents paths are volume-relative.** `IsOwnReportOutput` does `File.Exists(dir + "/facts.json")`,
   which against `Users/priyanshu/...` resolves relative to the process CWD, not the volume. The row
   carries `volume`, so the absolute path must be composed before the check.
2. **FSEvents is a historical log; `File.Exists` answers about now.** A ForenSight output folder that
   has since been deleted will not be recognised. That is a disclosed ceiling, and it fails toward
   KEEPING the row, which is the safe direction.

**Honest limit on this rule's value, stated because the release gate will otherwise read it wrong:**
5,305 rows is what a *development* machine produces. On a suspect's Mac this rule fires only where
ForenSight has run before — a second triage pass, or an examiner's output folder on a mounted drive.
It is correctness (the tool must not report itself as evidence), not a 34.6% saving anyone should
expect on a real case.

**What must survive, named and counted:** all 372 repo rows that are not output — `src` 49,
`tests` 98, `docs`, `sidecar`, and every `.DS_Store`; `Users/priyanshu/Dropbox` 25;
`Users/priyanshu/Downloads` 10; `Users/priyanshu/Pictures` 2; `Users/priyanshu/.Trash` 4.

### M2-2 — Microsoft Office `SolutionPackages` vendor payload, 4,588 rows (29.9% of the artifact)

`Users/priyanshu/Library/Group Containers` is 4,610 rows, and 4,598 are `UBF8T346G9.Office`. Of
those, **4,588 are one subtree: `SolutionPackages`.**

Its contents, sampled directly:

```
UBF8T346G9.Office/SolutionPackages/<md5>/PackageResources/fluidhost/static/js/*.chunk.js
UBF8T346G9.Office/SolutionPackages/<md5>/PackageResources/OfflineFiles/*.js
                                        .../*.chunk.js.LICENSE.txt, robots.txt, build.txt
```

This is Microsoft's own web-addin payload, downloaded and cached by Office into the user's group
container. §1a names the class verbatim: *application auto-update, licence checks and telemetry
writing under a user profile*. It is the `W-VENDORROOT` case Windows already rules on, appearing on
macOS under a path no prefix rule reaches.

**The Zoom-trap check, run before proposing and the reason the rule is scoped to `SolutionPackages`
rather than to Office:**

| probe | rows found |
|---|---:|
| `AutoRecovery` | **0** |
| `OfficeFileCache` | **0** |
| `Recent` / `Drafts` / `User Content` | **0** |
| document extensions (`.doc*`, `.xls*`, `.ppt*`, `.pdf`, `.rtf`, `.txt`, `.csv`) | 91 — **all** `*.LICENSE.txt`, `robots.txt`, `build.txt` inside `PackageResources` |
| `Outlook` | 5 — all `outlook_strings*.js` addin bundles |

There is no user document in this subtree. A blanket `UBF8T346G9.Office` rule would have been the
Zoom mistake — Office AutoRecovery under a group container **is** a user document, and the only
reason none is at risk here is that this host has none. Scoping to `SolutionPackages` makes the rule
safe on a host that does.

The other 10 Office rows are `lck*` lock files, `PropertyStore-1.0.plist` and
`MicrosoftRegistrationDB`. §1a names lock files as machinery, but 10 rows do not earn a rule (§2b:
if it is already clean enough, say so and move on).

**What must survive, named:** every Office row outside `SolutionPackages` (10), every
`Library/Mobile Documents` row (773 — that is iCloud Drive, user material),
`Library/Containers` 204, `Library/Safari` 40, `Library/Mail` 34, `Library/Messages` 3,
`Library/Keychains` 2, `Library/Contacts` 1.

### Combined, and what it leaves

| | rows |
|---:|---|
| FSEvents now | 15,348 |
| M2-1 own report output | −5,305 |
| M2-2 Office SolutionPackages | −4,588 |
| **projected** | **5,455 (−64.5%)** |

FSEvents' share of the shipped exhibit falls from **35.1% to 14.2%**.

**NOT YET HOST-VERIFIED.** These are replay counts over the M0 exhibit, not a sweep. The Real-Host
Verification Gate still applies, and M2-1 in particular must be proved to fire through the
volume-relative path composition rather than being assumed to.

---

## 2. Browser artifacts — 13,983 rows, 32.0% of the exhibit — **NO RULE, and that is the finding**

Flagged as a thing to reason about because of its size. Reasoned about, and the answer is that its
size is the artifact working correctly.

| rows | sub-artifact |
|---:|---|
| 6,559 | Browsing History |
| 2,689 | Cookies (Metadata) |
| 2,088 | Search Terms |
| 958 | Cache (Metadata) |
| 908 | Open Tabs / Sessions |
| 414 | Downloads |
| 367 | the remaining nine sub-artifacts |

**`ANALYSIS-WINDOWS-NOISE-R3.md` §3 already declined a rule on History and Cookies**, on CLAUDE.md
§1's explicit wording — *"browser profile data (history, cookies, downloads, stored credentials)"* is
named verbatim as KEEP. That is doctrine about the artifact, not about Windows, so it carries. The
macOS measurement agrees with it on its own evidence:

- **Top hosts are a human browsing profile**, not machinery: `www.google.com` 2,618 ·
  `www.youtube.com` 1,778 · `github.com` 156 · `www.amazon.in` 106 · `www.reddit.com` 73 ·
  `leetcode.com` 43 · `unifiedportal-mem.epfindia.gov.in` 40 · `tryhackme.com` 26 ·
  `stake.ac` 17 · `www.chess.com` 14. Every one is a site a person chose to open.
- **Search Terms is 2,081 distinct terms across 2,088 rows** — 99.7% unique. Each row is a literal
  string a person typed. Under §1a's own test, if the person had been asleep not one of them exists.
  This is the highest-intent artifact in the whole exhibit.
- **2,208 of 6,559 History rows are already §2c-grouped** (`url_count` / `other_urls`), so the
  aggregation pass has already run here.

**DECLINED, recorded as a result, not a gap.** The one candidate considered was collapsing SSO and
redirect chains (`accounts.youtube.com/accounts/SetSID?...`) into the navigation that caused them —
rejected because it is a §2c aggregation of a *chain the browser does not record as a chain*, so it
would have to be inferred from timing, which is a heuristic (§2b), and because the redirect row still
evidences the account that was signed in.

Browser being 32% of a macOS triage exhibit is the correct shape for an artifact §1 lists first.

---

## Summary of M2

| Proposal | Artifact | Mechanism | Rows |
|---|---|---|---|
| **M2-1** | FSEvents | wire up existing `IsOwnReportOutput`, volume-relative | **−5,305** |
| **M2-2** | FSEvents | `noise-rules.json`, scoped to `SolutionPackages` | **−4,588** |
| **M2-3** | Browser (all 14 sub-artifacts) | **DECLINED** — §1 names these as KEEP, measured | 0 |

**Projected: exhibit 43,685 → 33,792 (−22.6%); FSEvents+browser share 67.1% → 57.7%.**

M2-1 is a defect (a built mechanism that was never wired to this collector), M2-2 is a data rule with
no new code. Neither needs a Gateway Review — both are modifications to modules whose gateways are
approved.

---

# M1 — what the 2.33 GB NSRL known-good hashset actually suppresses

**Never measured on any OS before this.** Measured on the M0 exhibit, from the run's own footprint
disclosures plus `python3` over `facts.json`.

## The number

| | |
|---|---:|
| NSRL index | `nsrl-modern-minimal.hashidx`, **2,332,329,664 bytes** |
| entries loaded | **72,877,109** |
| facts suppressed — `analyzers.keywordhash` | **161** |
| facts suppressed — `analyzers.liveioc` (process image / persistence target) | **2** |
| **total suppressed** | **163** |
| as a share of shipped facts (43,685) | **0.37%** |
| as a share of collected facts (300,262) | **0.054%** |

**2.33 GB of sidecar removed 163 rows.**

## Why — and the set is NOT the problem

A known-good set can only fire on a fact that already carries a hash. That population is tiny:

| population | rows | % of exhibit |
|---|---:|---:|
| shipped facts | 43,685 | 100% |
| **carrying a sha256/md5/sha1** | **748** | **1.71%** |
| unhashed — event/log record with no file to hash | 40,109 | 91.8% |
| unhashed — names a file that could have been hashed | 2,828 | 6.5% |

**Against the 748 facts it can actually see, NSRL suppressed 163 — a 21.8% hit rate.** That is a
set performing well. The three sub-artifacts that carry hashes at all are `Binary Integrity` (378),
`Document Content` (319) and `File Hash` (51).

The limit is structural, not a defect: **91.8% of a macOS triage exhibit is event and log records** —
FSEvents 15,348, Browsing History 6,559, App Usage 5,642, Cookies 2,689, Search Terms 2,088, Shell
History 1,151. None of these is a file. The same reasoning `ANALYSIS-WINDOWS-NOISE-R3.md` gives for
`$UsnJrnl` applies verbatim: *a journal entry is not a file — there is no content to hash.*

## The architectural finding — NSRL is a PASSIVE consumer

Nothing is hashed *because* the known-good set exists. Grepped: the size-prefilter type is
`HashsetLoader.KnownBadSizeIndexResult` — **known-bad only**. Collection-time hashing is driven
entirely by known-BAD sets (`File Categories: operator-loaded known-bad hashset(s) enabled
collection-time hashing`). The known-good index is consulted at analysis time, on whatever hashes
some other mechanism already computed.

That is a defensible design — known-good suppression should not buy itself extra I/O on-scene — and
it fully explains the 163. It is stated here because the number is otherwise unreadable.

## The overlap nobody had put side by side

`CAPABILITY-GAPS.md` records NSRL's coverage, measured by independent probe:

| tree | NSRL coverage |
|---|---:|
| macOS `/usr/lib` | **61.4%** |
| macOS `/Applications` | 48.1% |
| `C:\Windows\System32` | 33.0% |

**`/usr/lib/` is in `SystemPathExclusions.MacPrefixes`. `\windows\system32\` is in
`WindowsFragments`.** Both trees where NSRL scores best are already hard-excluded by path, for free,
before a byte is hashed. The 2.33 GB set is being asked to identify known-good files in the exact
directories a string prefix already removed at zero cost.

This is not an argument that NSRL is worthless — `/Applications` at 48.1% is **not** path-excluded,
and a planted binary under a user directory is precisely what a known-good set clears away so the
unknown residue stands out. It is an argument that its marginal value over the path rules is far
smaller than the raw coverage percentages suggest, and that nobody had checked.

## What this does and does not settle

**Settled:** the suppression figure, for the first time, on any OS — 163 facts, 0.37% of the exhibit,
21.8% of the hashable population.

**An operator decision, not a technical one, and deliberately left to the operator:** whether 2.33 GB
of USB media and its load cost is worth 163 rows on a macOS triage. Three options exist and the
measurement does not pick between them:

1. **Keep as shipped.** The set works on what it sees; 2.33 GB is cheap on a modern stick.
2. **Feed it more** — hand the known-good index the same high-value-directory candidate list the
   known-bad size-prefilter already builds (the footprint shows **5,072 candidates** from that sweep
   on this run). This costs real on-scene I/O, which is exactly what the current design avoids.
3. **Ship a smaller set** scoped to trees the path rules do not already exclude — `/Applications`,
   user directories — rather than the full Modern Minimal.

**RECOMMENDED: option 1, unchanged, with the 163 disclosed.** Option 2 trades on-scene speed (the
tool's central promise) for a suppression that measured 0.37%, and option 3 is a hand-built scope
that rots — §2b prefers the native signal, and the path rules already are one.

## Doc correction required

`docs/PRIORITY-BUILD.md:71-73` and `docs/CAPABILITY-GAPS.md:650` report NSRL **coverage** (what share
of a system directory the set knows). That is not the same quantity as **suppression** (what share of
a report it removes), and the two differ by two orders of magnitude here — 61.4% against 0.37%.
Neither document is wrong; they answer a different question, and nothing said so. Both should point
at this measurement.

---

# M0-R — the first whole-disk macOS baseline. 2026-09-22, `--target /`, exit 0.

Launched by the operator under sudo, `tools/run-m0r.sh`, same 9 modules and flags as M0 — only
`--target` differs. Output `/Volumes/APFS/forensight-m0/M0R-TARGET-ROOT/2026-MAC-M0R`.

| | M0 (`--target /Users/priyanshu`) | M0-R (`--target /`) |
|---|---:|---:|
| items examined | 573,745 | **861,308** |
| facts shipped | 43,685 | **57,326** |
| analyzer hits | 1,857 | **9,667** |

**What M-FINDING-1 this run did and did not verify.** `/Volumes/Macintosh HD` is a SYMLINK to `/` on
this host today, not the real mount it was on 2026-09-21, and the content walk sets
`AttributesToSkip = FileAttributes.ReparsePoint` — so the second copy was skipped before the
volume-identity check was reached. **The fix is correct; this run does not exercise it.** Recorded
rather than claimed, per the Real-Host Verification Gate.

## Per-sub-artifact delta

| M0 | M0-R | delta | sub-artifact |
|---:|---:|---:|---|
| 1,310 | 8,908 | **+7,598** | `analyzers.keywordhash` / PII Hit |
| 15,348 | 17,704 | +2,356 | `macos.artifacts.lab` / macOS FSEvents |
| 1 | 1,871 | **+1,870** | `macos.artifacts.lab` / Spotlight Store |
| 1,016 | 2,840 | +1,824 | `crossplatform.contentextraction` / Document Content |
| 148 | 353 | +205 | Regex Hit |
| 5,642 | 5,458 | −184 | `macos.artifacts` / App Usage |
| 6,559 | 6,508 | −51 | Browsing History |

Document Content +1,824 is the expected and only *intended* effect of the target change — it is the
one module that reads `--target`. The four small decreases (App Usage, Browsing History, Search
Terms, Network Connections) are consistent with 24 hours of ordinary use on a live machine between
the two sweeps — browser history is pruned, app-usage rows rotate — and **no rule was touched that
could cause them.** Stated as the likely cause, not verified.

## ⚠ M-FINDING-4 — the Solana "checksum" is a length test, and it promoted every Solana hit to HIGH

**CORRECTION, same session, before anything was built on it.** The first reading of this finding said
*"2,279 of 2,584 High-severity findings are Google URL fragments."* **That is wrong and overstated the
defect by a factor of seven.** The report labels Bitcoin, Ethereum, Tron and Solana alike as entity
type `CRYPTO`, so filtering the exhibit on that label counts all four chains; running the ed25519
curve test across that set rejected the Bitcoin and Ethereum addresses too — correctly, they are not
ed25519 points — which made the Solana rule look responsible for removals it never touched. The
Solana pattern never matched those spans at all: the bespoke Bitcoin/Ethereum detectors run first and
claim them, which is the suppression the engine already documents. Split by `matchKind`:

| High-severity CRYPTO | rows | real checksum? |
|---|---:|---|
| `pii:EthereumAddress` | 1,306 | ✅ EIP-55 |
| `pii:BitcoinAddress` | 610 | ✅ Base58Check |
| **`pii:SolanaAddress`** | **314** | ❌ **the defect** |
| `pii:TronAddress` | 49 | ✅ Base58Check |

**The defect is real. Its scale is 314 rows, not 2,279.**

### The defect

`PiiPatterns.cs:213` used the same function in both the admission and the promotion slot:

```csharp
new(PiiKind.SolanaAddress, Rx(@"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b"),
    Checksum: Checksums.Base58Is32Bytes, Accept: Checksums.Base58Is32Bytes),
```

Its comment claimed the 32-byte decode *"is what keeps this from matching every base58-shaped cache
key and content hash on the disk."* **Measured, it does not.** Decoding random base58 strings:

| length | share decoding to exactly 32 bytes |
|---:|---:|
| 32 | 0.00% |
| 40 | 0.00% |
| **43** | **95.06%** |
| 44 | 28.16% |

A 43-character base58 run decodes to 32 bytes **19 times out of 20 by arithmetic** — 43 ×
log(58)/log(256) ≈ 31.5 bytes. It is the length test restated in other units, with essentially no
discriminating power at the length the pattern matches. Wired into `Checksum:`, it set
`ChecksumValid = true`, so **all 314 Solana-kind hits shipped at High.** Samples, verbatim:

```
2ahUKEwipvfP16tT3AhVFaGwGHboRAKEQ9QF6BAgNEAE   ← a Google 'ved=' URL parameter
mYYxrSEMb4Kcs5FeLffMJB5DVHjdWfDut8rif1shesA    ← accounts.google.com/signin/oauth/consent?as=…
```

`UI.md` is explicit: *"Medium→High promotion is always a checksum, never a heuristic."*

### The fix — two slots, two different questions

The first proposal was to move the length test out of `Checksum:` so Solana hits stay Medium. **The
operator rejected that and was right on both counts:** the URL fragments should be *excluded*, not
merely downgraded, and a genuine Solana address is a crypto address and belongs at High whatever its
chain — Solana lacking a checksum must not cost it the severity Bitcoin and Ethereum get.

There IS a real deterministic test: **a Solana address is a compressed ed25519 public key, so its 32
bytes must decompress to a point ON the ed25519 curve.** Roughly half of all 32-byte values are not.
RFC 8032 §5.1.3 — x² = (y²−1)/(dy²+1) mod p must be a quadratic residue, decided by Euler's criterion
in one modular exponentiation, so no square-root routine is needed. Ground-truthed before use against
System Program, SPL Token Program, Wrapped SOL, USDC and Serum DEX — all pass.

### ⚠ And the obvious application of it was WRONG. It cost a round, exactly as the playbook warns.

The first build used `Ed25519IsOnCurve` as **both** the admission and the promotion test: not a curve
point ⇒ not reported. That looked clean and it destroys real evidence.

**A Program Derived Address is OFF-curve by construction, and every Wormhole-wrapped token mint is a
PDA.** Measured 2×2 over the 314 Solana-kind hits on the real sweep:

| | on-curve | off-curve |
|---|---:|---:|
| **in URL context** | 5 | 9 |
| **not in URL** | **224** | **76** |

Read it by row, not by column. **All 14 URL-context hits are junk. All 300 non-URL hits are real
Solana addresses** — the 76 off-curve ones are Wormhole USDC `A9mUU4qv…`, Wormhole WBTC
`7vfCXTUX…`, `EPeUFDgH…` and 28 more, sitting in `solana-contract-map.json`.

So the **URL-context guard alone separates junk from real perfectly on this data**, and the curve test
does not: as an admission gate it would have deleted **76 real mints to catch 5 extra junk rows**.

This is the playbook's own rule — *reject the obvious rule when the data says so* — and the §1b rule
restated: the curve test describes a property of the OBJECT, but "is this reportable at all" and "can
this be proven" are different questions, and one predicate was being asked to answer both. Same shape
as M-FINDING-2.

### What shipped

```csharp
new(PiiKind.SolanaAddress, Rx(@"\b[1-9A-HJ-NP-Za-km-z]{32,44}\b"),
    Checksum: Checksums.Ed25519IsOnCurve,      // promotion: provable curve point -> High
    Accept:   Checksums.Base58Is32Bytes,       // admission: length only
    AcceptInContext: NotEmbeddedInUrl),        // admission: not inside URL text
```

- **Admission** — length AND not embedded in URL text. Scoped to query strings and percent-encoding,
  so an address in a block-explorer path (`solscan.io/account/<addr>`) is still reported.
- **Promotion** — a real ed25519 curve point ⇒ **High**, which is UI.md's rule honoured with a genuine
  deterministic property rather than a length test wearing a checksum's name.
- An off-curve, non-URL hit is **reported at Medium**: present and findable, not promoted, because its
  authenticity cannot be proven offline. Nothing real is lost.

### REAL-HOST VERIFIED — M5, 2026-09-22, `crossplatform.contentextraction` over the BraveWallet tree

Two scans of the same tree with the same binary, differing only in that one line:

| | curve-as-admission (wrong) | **corrected** |
|---|---:|---:|
| Solana rows | 644 | **770** |
| distinct addresses | 83 | **98** |
| severity | 644 High | **644 High / 126 Medium** |

**15 distinct real addresses recovered** by the correction — `A9mUU4qv…` (Wormhole USDC),
`7vfCXTUX…` (Wormhole WBTC), `27G8MtK7…`, `7kbnvuGB…`, `4ThReWAb…` and ten more. Every one a genuine
Solana mint the first build would have silently deleted.

**Non-vacuity, stated precisely.** This scan does **not** prove the junk removal — the Google URL
fragments are not in the BraveWallet tree. What proves that is (a) `PiiSolanaCurveTests`, whose
fixtures are the verbatim values *with the URL text they were found in*, and (b) the replay over the
M0-R exhibit: 14 of 314 removed, all 14 junk. What this scan proves is the **PDA recovery, the
severity split, and that nothing regressed** on real data.

### Measured effect, corrected

| | rows |
|---|---:|
| Solana-kind hits before | **314**, all at High |
| after — reported | **300** (224 High · 76 Medium) |
| **removed** | **14 (4.5%)**, every one a URL fragment |
| High-severity PII | **2,584 → 2,494** |

### Ceiling, disclosed

An off-curve address cannot be proven to be a Solana address offline, so it is reported at Medium
rather than High. That is the honest limit: a PDA is real and unprovable, and the tool says so
instead of guessing either way.

### Not fixed, recorded: MAC_ADDRESS 23 → 1,386

Same shape, different cause: all 1,386 come from `text_content`, all carry `checksumValid=False` so
they correctly stay Medium, and the samples are prose — `43-40-38-34-32-30` is a DAW preset list,
while `3c:21:9c:17:70:96` is a real MAC quoted in a shell transcript the user wrote, which is
arguably a correct hit. **No rule proposed**, pending a decision on whether `text_content` should be
eligible for network-identifier patterns at all.

## M2-4 — Spotlight `CoreSpotlight`: 1,870 rows M0 never reached, and the obvious rule is wrong

`Spotlight Store` went 1 → 1,871. Not a parser change — the footprint shows both runs parsing the
same stores identically (419 records on exFAT, all 419 hard-excluded as system-owned in both; 13 vs
21 records on the APFS volume). The 1,870 new rows come from a location M0 never enumerated:

| rows | store |
|---:|---|
| 1,623 | `~/Library/Metadata/CoreSpotlight/Priority/index.spotlightV3` |
| 247 | `~/Library/Metadata/CoreSpotlight/NSFileProtectionCompleteUntilFirstUserAuthentication/index.spotlightV3` |

**100% of the 1,870 carry a `com.apple.*` bundle id.** The obvious rule — drop on that — is the Zoom
trap again, and this time it would cost user evidence:

| rows | `_kMDItemBundleID` | `content_type` | verdict |
|---:|---|---|---|
| 715 | `com.apple.systempreferences` | `com.apple.systempreference.prefpane` | **DROP** — the stock System Settings pane catalogue |
| 513 | `com.apple.duetexpertd` | `public.item` | **DROP** — Siri/proactive-suggestion machinery |
| 353 | `com.apple.contactsd` | **`public.contact`** | **KEEP — the user's contacts** |
| 204 | `com.apple.CalendarUI` | **`public.calendar-event`** | **KEEP — the user's calendar** |
| 39+18 | `com.apple.shortcuts`, `com.apple.Notes` | notes / shortcuts | **KEEP — user-authored** |

A bundle-id rule deletes 575 rows of contacts, calendar events and notes — material §1 names as
high-priority user identity and communications. **The correct key is `content_type`, which describes
the OBJECT (§1b), not the daemon that wrote the record.**

**Proposed: drop `com.apple.systempreference.prefpane` and `duetexpertd`'s `public.item` — 1,228 rows.
Keep 642.**

**What must survive, named and counted:** `public.contact` 353, `public.calendar-event` 204,
`com.apple.notes.spotlightrecord` 17, the Notes category bucket 18, `com.apple.shortcuts.contextual-action`
13, `com.apple.window-tab` 3.

## M2-5 — Spotlight `other_properties` is a 4.96 MB raw dump (§4A + §4B)

Every CoreSpotlight row carries one `other_properties` string holding the whole property list:

| | |
|---|---:|
| total across 1,870 rows | **4,961,920 characters** |
| mean per row | 2,653 |
| max | 16,891 |
| rows carrying an **undecoded hex bplist blob** | 42 |

It ships raw OS field names verbatim (`_kMDItemGroupId`, `_kMDItemExternalID`,
`_kMDItemNeedsEmbeddings`, `kMDItemPhysicalSize`), which §4A forbids, and undecoded
`0x62706C697374…` binary plists, which §4B forbids in the same terms auditd's hex `PROCTITLE` was
ruled on. The useful fields are already in there — `kMDItemTitle`, `kMDItemDisplayName`,
`kMDItemKeywords` — buried in the dump.

**Proposed: promote the handful of human-meaningful keys to named columns and drop the rest**, the
same treatment R3-1 gave `Interactive Sessions`' `raw_xml`. Aggregation/decoding, not suppression.
Not costed here — needs its own measurement pass.

### M2-5 COSTED AND BUILT 2026-09-22 — and the measurement changed the proposal

**First: the 4.96 MB figure above is pre-M2-4 and is no longer the number.** M2-4 shipped after this
section was written, and 1,313 of the 1,870 rows it describes are gone. Re-measured on the 671 rows
that actually survive:

| | pre-M2-4 (as proposed against) | post-M2-4 (the real target) |
|---|---:|---:|
| rows | 1,870 | **671** |
| `other_properties` | 4,961,920 chars (4.96 MB) | **812,523 chars (0.77 MB)** |
| mean per row | 2,653 | **1,210** |
| max | 16,891 | **2,628** |
| distinct keys | 45,914 *(see the separator defect)* | **338** |

84% of the dump was already removed as a side effect of M2-4 — the long tail was System Settings'
localized keyword dictionary inside the 715 prefpane rows, and duetexpertd's menu-hierarchy payload
inside the 598 `public.item` rows.

#### The proposal named three keys. Measuring said that would have buried the evidence.

83% of the surviving rows are the user's own **contacts (353)** and **calendar events (204)**, and
their entire evidentiary payload was inside the dump: a person's name, phone number and nickname; an
appointment's start, end and calendar. Promoting only `kMDItemTitle`/`kMDItemDisplayName`/
`kMDItemKeywords` — the three the proposal named — would have promoted the labels and left **every
phone number and every appointment** in the raw string. A verbatim row from the sweep:

```
kMDItemDisplayName=Nitu Bhaiya · kMDItemAlternateNames=Nitu | Bhaiya · kMDItemPhoneNumbers=987-378-5818
```

**Promoted (§4B), measured PER ROW over the 671 survivors:** `title` **613 (91%)** ·
`content_created_utc` 373 · `contact_alternate_names` 353 · `contact_phone_numbers` 345 ·
`event_start_utc` / `event_end_utc` / `event_calendar` 204 each · `description` 38 · `keywords` 6 ·
`contact_organizations` 3 · `contact_email_addresses` 1. All eleven prettify correctly through the
report's existing `field-labels.js` fallback, so no front-end change was needed.

**⚠ Two numbers in the first draft of this section were wrong and are corrected here, because the
correction is the interesting part.** The first said `title` 653 and `description` 43: those counted
PER SOURCE KEY, so the 40 rows carrying both `kMDItemDisplayName` and `kMDItemTitle` were counted
twice. Per row it is **613** and **38**. The second said dropping `kMDItemAppEntityTitle` "would have
taken 218 rows' only title" — those 218 rows carry `kMDItemTitle`, which is promoted anyway, so
measured it is the only title on **exactly one row** ("Mentos Zindagi"). The fallback is still right —
it rescues a real row and costs nothing — but the magnitude was overstated 218×.

#### Dropped (§4A/§4C), each on its own measured basis — not a blanket rule

- **The 16-key START/END date decomposition** (204 rows each) — the exact derived-arithmetic family
  already dropped for ContentCreation/ContentModification in §10.7, which simply never extended to
  the calendar pair. `kMDItemStartDate`/`kMDItemEndDate` themselves are promoted, not dropped.
- **Empty or constant:** `kMDItemRole` — present on 353 rows, **empty on all 353**;
  `_kMDItemAppEntityPriority` — `"0"` on all 577.
- **Exact duplicates of a surviving column:** `kMDItemAppEntityTitle` == the promoted
  `kMDItemDisplayName` on **359/359**; `kMDItemRelatedUniqueIdentifier` ==
  `com_apple_mobilecal_calendarItemIdentifier` on **204/204**.
- **Index/ML/thumbnail bookkeeping:** text-index existence, length and schema version; embedding and
  keyphrase versions and serials; updater counters; thumbnail data/symbol/provider; cached view data.

#### Three things that were CHECKED AND NOT DONE

1. **The other UUID pair was kept.** `_kMDItemExternalID` vs `_kMDItemAppEntityInstanceIdentifier`
   look like the same value and are identical on the contact rows — but match on only **354 of 577
   (61%)**. Dropping either loses 223 rows of identity. Identical sample values proved nothing.
2. **`kMDItemIsShared`, `kMDItemEventIsCancelled` and `kMDItemIsAllDay` were kept** although each is
   100% constant on this host. §4C's ~99%-constant test is a per-HOST measurement; a shared note is
   communication and a cancelled event is a changed plan, so the non-default value is real evidence
   and a rule built on this Mac's constancy would delete it on the next one.
3. **`kMDItemAccountHandles` was neither promoted nor dropped.** Measured, its values are a mix of
   real phone numbers (`+919315037437`) and localized UI strings (`datos de contactoes`), so there is
   no single meaning to name a column after. It stays visible and unclaimed rather than guessed at.

#### §4B blobs — the blanket marker was REJECTED by measuring, the fourth time this shape bit

42 rows carry `0x62706C697374…` values. The obvious fix is to replace them with a
`(binary value, N bytes)` marker. **Measured across all 77 blob values on this host: 26 are >85%
printable**, and two keys carry real evidence:

- `com_apple_shortcuts_tool_invocation_summary` → `formatString`, `${operation} Alternative Pointer
  Actions` — the shortcut's **own human-readable summary**.
- `com_apple_shortcuts_tool_invocation` → an LZ4 `bvxn` frame naming the target bundle
  (`com.apple.UniversalAccess.` + a UUID).

A marker would have deleted both. A structured decoder does not help either: the payloads are a mix
of bare bplist, NSKeyedArchiver and LZ4 frames, and **the preview is capped at 128 bytes upstream**,
so `plistlib` rejects all four shapes. **What shipped is printable-run extraction — what
`strings(1)` does** — which works on a truncated head, recovers the two evidential cases, and reduces
the NSKeyedArchiver payloads to their own scaffolding (`$version`, `$archiver`, `$top`), which is
both shorter and more honest than the hex it replaces. A blob yielding no run of 4+ characters is
reported as an explicit undecoded marker carrying its true declared length, never silently emptied.

#### The separator collision — a schema defect, not cosmetics

`other_properties` joined its `key=value` pairs with `" | "`. The parser uses **the same separator**
for a multi-valued property's own elements (`DecodeStringRegion`), so `kMDItemAlternateNames=Nitu |
Bhaiya` reads as a second property called `Bhaiya`. That is where the "45,914 distinct keys" above
comes from: there are **338**. Pairs now join on `" · "`, which the parser never emits.

#### M2-5 result

| | before | after |
|---|---:|---:|
| `other_properties` across the 671 surviving rows | 812,523 chars | **508,668 chars (−37.4%)** |
| mean per row | 1,210 | **758** |
| named columns carrying user evidence | 0 | **11** |

The character count is the lesser half. The point is §4B: a contact's phone number and an
appointment's start time are now columns an examiner can sort, not substrings of a 1.2 KB dump.

Tests: `SpotlightOtherPropertiesTests` (15), survival-first — the promotions, both rejected rules,
and the two keys that were checked and kept are each pinned with their measured count.

## M2-1 and M2-2 re-verified on the new sweep

| rule | M0 | M0-R |
|---|---:|---:|
| M2-1 own report output (`vm-results`) | 5,305 | **5,312** |
| M2-2 Office `SolutionPackages` | 4,588 | **4,588** |

Both hold. M2-2 is identical to the row; M2-1's +7 is seven new files written into the output tree
between sweeps. **The rules are stable across two independent sweeps 24 hours apart.**

## Noise rescues grew with the PII storm

| | M0 | M0-R |
|---|---:|---:|
| shipped rows carrying a `noise_class` stamp (i.e. rescued by the §2a floor) | 148 | **1,096** |
| …PII Hit | 134 | 654 |
| …Document Content | 1 | **439** |

Document Content rescues went 1 → 439. The §2a Medium+ floor is working as designed — but what is
feeding it is substantially the same false-positive population as M-FINDING-4, so **this number
should be re-measured after that fix**, not reasoned about now.

## Revised M5 build queue

| step | what | rows |
|---|---|---:|
| **M-FINDING-4** | Solana: `Checksum:` → `Accept:` only | High 2,584 → 305 |
| **M2-1** | wire `IsOwnReportOutput` into FSEvents, volume-relative | −5,312 |
| **M2-2** | `noise-rules.json`, Office `SolutionPackages` | −4,588 |
| **M2-4** | Spotlight `content_type` rule | −1,228 |
| **M2-5** | Spotlight `other_properties` decode | not costed |

**Projected exhibit: 57,326 → 46,198 (−19.4%)**, plus the severity correction, which removes nothing
and fixes what an investigator sees first.
