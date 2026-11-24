# Chapter 6 — Analyzers: scoring, PII, hashes and YARA

**Why this chapter matters.** On the September 2026 macOS whole-disk sweep, ForenSight reported
**314 Solana wallet addresses, every one of them at High severity**. Most were Google `ved=`
tracking parameters and OAuth fragments read out of document text. The regex was fine. The bug was
that the "checksum" used to promote a hit from Medium to High was really a *length test*: 95.06% of
random 43-character base58 strings pass it. After the fix, 224 High and 76 Medium survived, and they
were real: USDC, USDT, Wrapped SOL (`docs/MODULE-INTELLIGENCE-PASS.md`, M-FINDING-4). Around the same
time, a profile of a 155-second Mac scan showed **77 seconds** spent hashing the same 2.33 GB NSRL
file twice, just to print its fingerprint in the footprint log
(`docs/HANDOFF-SESSION-2026-09-27.md`). This chapter is about the layer where those two stories
live: the analyzers, the only code in ForenSight allowed to say "this matters". You will learn how
they find personal identifiers with regular expressions, why a checksum and not a heuristic is what
earns High, how 72.9 million known-good hashes are looked up without loading them, how YARA fits in,
and how severity is kept honest.

## Learning goals

After this chapter you can:

- Explain the collector/analyzer split and why severity may only be set by an analyzer.
- Describe the four severity tiers and the two Critical finding classes (`CriticalFde`,
  `CriticalIoc`) and who may emit each.
- Explain how a backtracking regex engine works, what catastrophic backtracking is, and how
  timeouts, bounded quantifiers and prefilters contain it.
- Compute Luhn, Base58Check, bech32 and EIP-55 by hand on a real example, and state what each one
  actually proves (and what it does not).
- Explain known-good vs known-bad hash matching (NSRL vs MalwareBazaar), the "Ignore then Alert"
  order, and the three storage tiers for hash sets, including the Bloom filter in front.
- Explain the `SidecarDigests` fix and why it overlaps work instead of removing it.
- Place YARA, the smart-match thesaurus, carved-name correlation and machine posture in the pipeline.

## Prerequisites

- [Chapter 2 — Architecture](02-architecture.md): facts, the store, collectors vs analyzers.
- [Chapter 5 — Signal vs noise](05-signal-vs-noise.md): the Medium+ rescue floor and why false
  positives are expensive. This chapter is Chapter 5 applied to *findings* instead of rows.
- Useful but optional: [Chapter 11 — Forensic integrity & security](11-forensic-integrity-and-security.md)
  for why every regex runs with a timeout on hostile input.

---

## 1. Theory, basic to advanced

### 1.1 What an analyzer is

A **collector** reads the target and emits facts, with `Severity = null`, always. An **analyzer**
reads only the facts already in the in-memory store (and reference files on the tool's own USB
"sidecar"), never the target, and emits *new* facts called **findings**, with
`Classification = ThreatAnomaly` and a severity. This split has three benefits:

1. **Testability.** An analyzer is a pure function over facts. You can test it with hand-built
   facts; no disk or OS needed.
2. **OS-agnosticism.** A card number in a Windows document and in a Linux one is the same card
   number. Analyzers live once, in `src/ForenSight.Modules/analyzers`.
3. **Auditability.** Every judgement in the report was made in one layer, by named rules, and can be
   traced to the source fact it describes.

ForenSight registers six analyzers, in order, in `src/ForenSight.Modules/ModuleRegistration.cs:41-51`:

| Analyzer | Id | What it does |
|---|---|---|
| `KeywordHashAnalyzerModule` | `analyzers.keywordhash` | Keywords, regex lists, built-in PII engine, hash matching, YARA |
| `EncryptionSeverityAnalyzer` | `analyzers.encryption` | Active full-disk encryption / running encryptor → `CriticalFde` |
| `LiveIocAnalyzer` | `analyzers.liveioc` | Known-bad running process or ESTABLISHED C2 socket → `CriticalIoc` |
| `OsArtifactRiskAnalyzer` | `analyzers.osartifacts` | Scores OS artifacts (persistence in evasion paths, etc.) |
| `CarvedNameAnalyzer` | `analyzers.carvedname` | Gives carved files their names back from deleted `$MFT` records |
| `CorrelationPosture` (inside the correlation engine) | `COR-POSTURE-01` | Counts the machine-wide concealment signals into one finding; replaced the `MachinePostureAnalyzer` analyzer |

### 1.2 Severity: four tiers, two Critical classes

`src/ForenSight.Core/Fact.cs:39-46`:

```csharp
public enum Severity
{
    Low = 0,
    Medium,
    High,
    CriticalFde,
    CriticalIoc,
}
```

Five enum values, but **four tiers** in the UI (`UI.md` §1 forbids a fifth). `CriticalFde` and
`CriticalIoc` are two *finding classes* on the same Critical tier: same colour, kept separable in
tables and charts. Why separate them? They demand different actions on scene:

- **`CriticalFde`**: the disk is encrypted and currently unlocked, or an encryptor is running. If you
  pull the power, you may lose access to everything. Capture keys and memory first.
  Emitted only by `EncryptionSeverityAnalyzer`.
- **`CriticalIoc`**: a *live* indicator of compromise: a known-bad executable is **currently
  running**, or a socket to a known-bad endpoint is **ESTABLISHED**. Image RAM now. Emitted only by
  `LiveIocAnalyzer`; a dormant, on-disk-only match stays High.

The rule for moving between Medium and High is the most important one in this chapter:

> **Medium → High is always a checksum, never a heuristic.** A shape match alone stays Medium.

A *heuristic* is a rule of thumb ("12 digits near the word 'Aadhaar'"). A *checksum* is a
deterministic mathematical property the real identifier must have. Heuristics are tunable and argue
well in a meeting; checksums are what hold up in court, because you can recompute them.

### 1.3 Regular expressions from zero

A **regular expression** (regex) is a small language for describing text shapes. `\d{4}` means "four
digits"; `[ -]?` means "optionally a space or dash"; `\b` means "a word boundary". The card-shape
pattern in ForenSight is:

```
\b\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{1,7}\b
```

Read it as: a word boundary, four digits, optional separator, four digits, optional separator, four
digits, optional separator, one to seven digits, word boundary. That admits 13–19 digit numbers
written in groups of four.

**Lookarounds** assert what is (or is not) next to the match without consuming it. `(?<!\d)` is a
*negative lookbehind*: "the previous character is not a digit". ForenSight uses them heavily, because
`\b` has a subtle flaw: before a `+` or `(`, there is no word/non-word transition, so `\b\+91` never
matches at the start of a string. The phone pattern's comment in `PiiEngine.cs` records that this made
two whole prefix groups dead code, "verified empirically", until `(?<!\d)`/`(?!\d)` replaced `\b`.

### 1.4 How a backtracking engine matches

.NET's default regex engine, like Perl, Python, Java and JavaScript, is a **backtracking** engine. It
walks the pattern and the text together; when the pattern offers a choice (a quantifier like `+`, an
alternation `a|b`), it takes one branch and remembers the others. If the match fails later, it
**backtracks** to the last remembered choice and tries the next.

For most patterns this is fast. But consider `^(a+)+$` against `aaaaaaaaaaaaaaaaaaaaaaaaaaaa!`. The
inner `a+` and the outer `+` can split the run of `a`s in every possible way: one group of 28, two
groups of 27+1 or 1+27, and so on. The final `!` makes every split fail at `$`, so the engine tries
**all 2^27 of them** before giving up. Add one more `a` and the time doubles. This is **catastrophic
backtracking**. When the text is attacker-controlled, it is a denial-of-service vulnerability called
**ReDoS**.

The shape to fear: *nested quantifiers where the inner and outer can match the same text*, and
alternations whose branches overlap (`(a|aa)+`).

### 1.5 Four defences

1. **Write patterns without ambiguity.** Bounded quantifiers (`{1,64}` instead of `+`), no nesting of
   overlapping quantifiers. ForenSight's `PiiEngine.cs` states it above the email pattern: *"Every
   pattern below is a single bounded pass with no nested/ambiguous quantifiers — the MatchTimeout is
   defense in depth, not a crutch for a known-bad shape."*
2. **Timeouts.** .NET lets you pass a `TimeSpan` to the `Regex` constructor; if a match exceeds it,
   `RegexMatchTimeoutException` is thrown. Every PII and keyword regex in ForenSight carries a 1-second
   timeout (`PiiEngine.cs:35`, `PiiPatterns.cs:43`, `KeywordMatcher.cs:24`); behaviour rules use 250 ms.
3. **A linear-time engine.** Russ Cox's 2007 essay shows that Thompson's NFA simulation matches in
   time linear in the input with no backtracking at all; Google's RE2 is built on it, and .NET 7 added
   `RegexOptions.NonBacktracking`. The catch: linear engines cannot support backreferences or
   lookarounds, and ForenSight's PII patterns depend on lookarounds (`(?<!\d)`, `(?<![0-9A-Fa-f])`) for
   precision. So the project uses the backtracking engine with bounded patterns and timeouts.
4. **Don't run the regex at all.** A **prefilter** is a cheap substring test before the regex:
   `PiiPattern.Prefilter`. A pattern that can only match text containing `-----BEGIN`, `rzp_` or
   `.onion` checks for that string with one `IndexOf` first. This engine visits every string field of
   every fact (200,000+ on a full-system scan), so skipping most of them outright matters.

### 1.6 False positives: the real problem with PII regex

ReDoS is the dramatic failure; false positives are the everyday one. Digits are everywhere in a
computer: journal offsets, inode numbers, build numbers, 32-bit error codes, GUIDs, version strings.
A pattern that describes the *shape* of a phone number cannot, by construction, tell it apart from a
number that merely has the same shape. The measured examples in this codebase are the best teaching
material in the chapter (see §3). Three general tools fight them:

- **Validation**: a checksum the real identifier satisfies and random digits usually do not.
- **Context**: where the value sits (which field, what is next to it). ForenSight uses field
  exemptions (`PiiExemptFields`), "human text only" gating, and adjacency tests.
- **Base rate awareness** (Chapter 5): a check that rejects 90% of random digits still leaves 10%,
  and if random digit runs outnumber real identifiers 10,000 to 1, most of what passes is still junk.

### 1.7 Checksums: what each one proves

A **check digit** or **checksum** is redundancy added to an identifier so that errors are detectable.
It was designed to catch *typos*, not to prove authenticity, and the strength differs wildly. The
single question to ask of any checksum used for promotion: **what fraction of random, correctly
shaped strings pass it by chance?** That number is the false-High rate for junk input.

| Algorithm | Used by | Random pass rate |
|---|---|---|
| Luhn (mod 10) | Card numbers, IMEI, SIM ICCID | 1 in 10 |
| Verhoeff | Aadhaar | 1 in 10 |
| ISO 13616 mod 97 | IBAN | about 1 in 97 |
| Base58Check (double SHA-256, 4 bytes) | Legacy Bitcoin, Tron | 1 in 2^32 |
| bech32 (BCH code, 30 bits) | SegWit Bitcoin `bc1…` | about 1 in 2^30 |
| EIP-55 (Keccak-256 case bits) | Ethereum mixed-case | ~15 check bits on average; 0.0247% per the spec |
| ed25519 on-curve test | Solana (no checksum exists) | about 1 in 2 |

Keep that last column in mind. It explains every severity bug in §5.

### 1.8 Hash matching: known-good and known-bad

A **cryptographic hash** (MD5, SHA-256) maps a file's bytes to a short fixed-size digest. Change one
bit and the digest changes completely; two different files essentially never share a SHA-256. So a
digest works as a content fingerprint.

Forensic tools use two kinds of hash set:

- **Known-good** (a "known file filter", KFF): digests of files shipped by software vendors. NIST's
  **National Software Reference Library (NSRL)** publishes the Reference Data Set (RDS), now in SQLite
  form only, quarterly. A match means "this is a stock file; ignore it". The Modern Minimal set the
  project uses holds about **72.9 million** distinct SHA-256 values.
- **Known-bad**: digests of malware. abuse.ch's **MalwareBazaar** publishes its sample hashes; the
  project's provisioned list holds **1,115,916** SHA-256 values (69 MB of text).

The order matters, and it comes from FTK's "Ignore then Alert" discipline: check known-good **first**,
so a vendor file is suppressed (counted, never silently dropped) before it can raise an alarm; check
known-bad next; and only the unresolved **residue** goes on to slower content scanning (YARA). If the
MD5 and SHA-256 of one file disagree (one says good, the other bad), that is a **conflict** and is
reported High for a human to adjudicate.

### 1.9 Advanced: looking up 72.9 million hashes in a few MB of RAM

Loading 72.9 million 32-byte digests into a .NET `HashSet<string>` would need tens of gigabytes
(each entry is a 64-character UTF-16 string plus object and bucket overhead). The standard alternatives:

- **Sorted array + binary search.** Store the digests as raw 32-byte records, sorted. Any lookup is
  at most log2(72.9M) ≈ 27 comparisons. Total size is exactly 72.9M × 32 bytes ≈ 2.33 GB, which is the
  size of the provisioned `.hashidx` file.
- **Memory mapping.** Instead of reading 2.33 GB into the heap, ask the OS to map the file into the
  process's address space. Pages are loaded from the USB only when touched, and binary search touches
  about 27 of them per lookup. The OS page cache handles the rest.
- **Bloom filter in front.** A **Bloom filter** is a bit array plus *k* hash functions. To add an
  item, set the *k* bits it hashes to. To query, check those *k* bits: if any is 0, the item is
  **definitely absent**; if all are 1, it is *probably* present and you confirm against the real data.
  With the optimal sizing m = −n·ln(p)/(ln 2)² bits for n items and false-positive rate p, a 1% filter
  costs about 9.6 bits per item. Because almost every file on a disk is *not* known-bad, almost every
  query stops at the filter.
- **Double hashing.** A Bloom filter needs *k* independent hash functions. Kirsch and Mitzenmacher
  proved that two are enough: g_i(x) = h1(x) + i·h2(x) keeps the same asymptotic false-positive rate.
  And when the key is already a cryptographic digest, you do not need to hash it again: slices of the
  digest are already uniformly random.

### 1.10 YARA

**YARA** is a rule language for describing malware by content: strings, byte patterns and conditions
("contains these three strings and the file is a PE under 1 MB"). **YARA-X** is VirusTotal's Rust
rewrite, now powering VirusTotal's own hunting services. YARA is far slower than a hash lookup, since
it reads file content, so it runs last, on residue only, and in ForenSight only in Lab Mode.

---

## 2. The checksums, worked by hand

Every example below was recomputed while writing this chapter.

### 2.1 Luhn (cards, IMEI, SIM ICCID)

Rule: starting from the **rightmost** digit, double every second digit; if doubling gives more than
9, subtract 9; add everything up; the number is valid if the total is a multiple of 10.

Take the standard test card `4111 1111 1111 1111` (16 digits). Counting from the right, positions
1, 3, 5, …, 15 are doubled. Position 15 is the leading `4`, which doubles to 8. The other seven
doubled positions are `1`s, which double to 2: 7 × 2 = 14. The eight undoubled positions are `1`s: 8.
Total = 8 + 14 + 8 = **30**, a multiple of 10. Valid. Change the last digit to `2` and the total is 31:
invalid.

What Luhn proves: the number was not mistyped by one digit or by most adjacent swaps. What it does
not prove: that anyone issued it. **One random digit string in ten passes.** That is why the engine
also requires a card to be human-grouped or to carry a real network prefix and length
(`IsPlausibleCard`), rejects runs of one repeated digit, and rejects anything that is a fragment of a
GUID. `Checksums.Luhn` (`src/ForenSight.Modules/analyzers/Checksums.cs:16`) also fails closed on
anything outside 13–19 digits.

**Verhoeff** (`Checksums.cs:82`), used for Aadhaar, is the same idea built on the dihedral group D5,
using a multiplication table and a permutation table instead of doubling. Unlike Luhn it catches
*all* adjacent transpositions, which matters because OCR of a scanned card often swaps a digit pair.
It still passes about one random number in ten.

### 2.2 Base58Check (legacy Bitcoin, Tron)

Base58 is Bitcoin's text encoding: 58 characters, deliberately omitting `0`, `O`, `I` and `l` so
humans cannot confuse them. A Base58Check address is `version byte ‖ payload ‖ checksum`, where the
checksum is the **first 4 bytes of SHA-256(SHA-256(version ‖ payload))**.

The Bitcoin genesis address `1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa` decodes to 25 bytes:

```
00                                         version (P2PKH, mainnet)
62e907b15cbf27d5425399ebf6f0fb50ebb88f18   payload: 20-byte public-key hash
c29b7d93                                   checksum
```

SHA-256 applied twice to the first 21 bytes begins `c29b7d93`. Match: valid. The leading `1` in the
text is how Base58 writes a leading zero byte, which is why `Base58Decode` (`Checksums.cs:119`) counts
leading `1`s separately. A random correctly shaped string passes with probability 2^-32, about one in
4.3 billion. When this passes, a real person or program created that address. That is a checksum
worth promoting on. Tron uses the same scheme with version byte `0x41`, which is why Tron addresses
start with `T`, and why the same validator applies unchanged.

### 2.3 bech32 (SegWit Bitcoin, `bc1…`)

bech32 (BIP-173) splits an address at its **last** `1`: the human-readable part (`bc`) and the data
part. Each data character is a 5-bit value from the alphabet `qpzry9x8gf2tvdw0s3jn54khce6mua7l`. The
last six characters are a checksum from a BCH error-correcting code over GF(32). Verification feeds the
*expanded* HRP (high bits of each character, a zero, then low bits) followed by the data values through
a function called `polymod`; the address is valid if the result is exactly **1**.

For BIP-173's own example `bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4`, polymod returns `0x1`: valid.
Change the final `4` to `5` and polymod returns something else: invalid. The code guarantees detection
of any error affecting up to four characters, and random strings pass at about 2^-30.
`Bech32Checksum` also rejects mixed case, which the spec forbids (`Checksums.cs:299-322`; `Polymod`
at 339).

**bech32m (BIP-350).** Taproot addresses (`bc1p…`, witness version 1+) use a variant, bech32m, whose
polymod must equal the constant **`0x2bc830a3`** instead of 1. The real BIP-350 example
`bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297` returns exactly `0x2bc830a3` from the
same `polymod`. ForenSight's validator only accepts 1, so as written a genuine Taproot address is
detected (the bech32 regex matches it, and `CryptoWatchlist.cs` even labels it "Bitcoin (Taproot,
P2TR)") but can never be promoted to High. See §7.

### 2.4 EIP-55 (Ethereum)

An Ethereum address is 20 bytes written as 40 hex characters after `0x`. Hex is case-insensitive, so
EIP-55 hides a checksum in the **capitalisation**: hash the lowercase hex string (as ASCII text) with
**Keccak-256**; for each letter `a`–`f` at position *i*, write it uppercase if the *i*-th hex nibble of
the hash is 8 or more, lowercase otherwise. Digits have no case and carry nothing.

Worked on the spec's example `0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed`. The Keccak-256 of the
lowercase string `5aaeb6053f…` begins `d385650ce8…`:

| position | char | hash nibble | nibble ≥ 8? | written |
|---:|---|---|---|---|
| 0 | `5` | d | (digit) | `5` |
| 1 | `a` | 3 | no | `a` |
| 2 | `a` | 8 | yes | `A` |
| 3 | `e` | 5 | no | `e` |
| 4 | `b` | 6 | no | `b` |

`5aAeb…`, exactly as written. The address has on average about 15 letters, so about 15 check bits;
the spec puts the chance of a mistyped address passing at 0.0247%. Crucially, an address written
**all lowercase or all uppercase carries no checksum at all**, so `Checksums.Eip55` (`Checksums.cs:359`)
returns false for those and the hit stays Medium. Note the hash is *Keccak-256*, the pre-standard
variant, not NIST SHA3-256 (they differ in padding), which is why the project carries its own
`Keccak256.cs` rather than using .NET's SHA3.

### 2.5 Solana: when there is no checksum

A Solana address is a raw 32-byte ed25519 public key in Base58, with no version byte and no checksum.
The original code promoted any 32–44 character Base58 string that **decoded to 32 bytes**. But 43
Base58 characters carry 43 × log2(58) ≈ 251.9 bits ≈ 31.5 bytes, so almost any 43-character string
decodes to 32 bytes. Measured: **95.06%** of random 43-character Base58 strings passed. It was a
length test in other units.

The replacement, `Ed25519IsOnCurve` (`Checksums.cs:201`), uses a real property: a public key is a
compressed curve point, so decompressing it must succeed. Per RFC 8032 §5.1.3, take y from the low
255 bits, compute x² = (y² − 1)/(d·y² + 1) mod p (p = 2^255 − 19), and check with Euler's criterion
that x² is a quadratic residue: x²^((p−1)/2) ≡ 1. Roughly half of all 32-byte values are not on the
curve. That is a deterministic property (so it satisfies the "checksum, not heuristic" rule) but a
**weak** one: about one random string in two still passes. Section 3.3 shows why it is used only for
promotion, and how it still took 314 High hits to 224 real ones.

---

## 3. In ForenSight: the practical story

### 3.1 The PII engine meets real data

The PII engine is split in two. `PiiEngine.cs` holds five detectors that need bespoke cross-pattern
logic (email/UPI de-duplication, the three-pattern phone race, card plausibility, Aadhaar overlap);
`PiiPatterns.cs` holds everything that is "one regex, optionally one validator" as a data table, so
thirty identifier types do not mean thirty copies of the same match/validate/emit code. Almost every
rule in both files carries a measured reason. The highlights:

- **Journal offsets as phone numbers.** On a Windows 11 Lab sweep, **97,398 of 97,522** PII findings
  (99.87%) were the `usn` field matched as a phone number. A USN is a record's byte offset in
  `$UsnJrnl`, so it counts monotonically through the ten-digit range. Fixed by exempting NTFS
  bookkeeping fields (`0e6f8a5`).
- **Distro maintainer as PII.** All 1,515 Ubuntu packages carry `ubuntu-devel-discuss@lists.ubuntu.com`
  as maintainer: 1,515 Medium findings, one per package. Software-provenance fields (`publisher`,
  `vendor`, `maintainer`, `signer`) are exempt from the built-in engine, but **operator-supplied**
  keyword and regex lists still search them, because an investigator who deliberately searches for a
  vendor must find it.
- **Hashes as Bitcoin addresses.** A legacy Bitcoin address is `[13]` followed by 25–34 Base58
  characters. About 1.7% of MD5 digests (those starting with 1 or 3 and containing no `0`) have exactly
  that shape. Carving a 6 GB memory image produced 5 such findings, every one the fact's own `md5`.
  Hash fields are exempt because ForenSight computed them; they cannot be the suspect's data.
- **The exemption set that did not know about new fields (P4-1).** `sha256` was exempt, but
  `source_doc_sha256` is not the same string, and a digest starting with `bc1…` became a High Bitcoin
  finding. Spotlight's `item_id` (an inode, often 19 digits starting with 4, the Visa shape) produced
  78 card findings, **13 at High** because they passed Luhn by chance. 87 false findings, 20 of them
  High. "Neither is a reasoning failure; both are a set that does not know when a new field of a class
  it already handles appears."
- **GUIDs as cards.** The first 18 characters of `54849625-5478-4994-a5ba-3e3b0328c30d` match the card
  shape and pass Luhn; a real `windows.eventlogs` scan produced 5,001 false findings from one repeated
  `provider_guid`. Fixed by value, not field name: any phone or card candidate inside a GUID-shaped run
  is rejected, protecting every present and future GUID field.
- **32-bit integers as phone numbers.** Thirty bare ten-digit "phones" on the Windows host were
  HRESULTs and counters like `2147519003`, which parses as a structurally valid Dallas number. Shape
  cannot separate them: the 32-bit band 2.09e9–4.25e9 overlaps NANP area codes 209–429. The bare
  pattern was narrowed to start with 6–9 (Indian mobile ranges, above almost all of the 32-bit band),
  and the code states the ceiling: an unseparated US number in area codes 200–599 is not matched by
  that one pattern (any separator or country code still matches via the other two).
- **Version strings as IP addresses.** A content sweep of the repository's own source tree produced
  443 "IP_ADDRESS" findings, all version quads like `2.0.0.0`. The rule now requires an octet ≥ 100 or a
  network word nearby, and rejects a quad immediately after a single `/` or a version label
  (`…/Versions/151.1.93.136/…`), while keeping `http://45.93.20.61:5466/api/h` (after `//`). The
  principle recorded in `PiiPatterns.cs`: **adjacency beats proximity**. A word touching the match
  describes it; a word sixty characters away merely co-occurs.
- **MACs from licence managers.** 1,334 of 1,388 MAC findings on a macOS sweep were vendor licence
  logs enumerating the machine's own interfaces at every launch (the same five values across 147
  files). A MAC introduced by an interface name (`en1:`) is now not reported. That is §1a from
  Chapter 5, applied to a finding.

UPI IDs (India's payment handles, `name@bank`) show the same idea on the positive side. The shape
`something@something` matches every `root@localhost` in every log, so the domain part must be a
payment-service handle NPCI actually assigned (`ybl`, `okaxis`, `paytm`, …, a list in
`PiiEngine.cs:150`), and a UPI candidate that overlaps an already-counted email is not reported twice.

### 3.2 Severity, as implemented

`KeywordHashAnalyzerModule.SeverityFor` (`src/ForenSight.Modules/analyzers/KeywordHashAnalyzerModule.cs:739`):

```csharp
private static Severity SeverityFor(PiiHit hit, string sourceText)
{
    if (hit.Kind == PiiKind.IndianAadhaar)
    {
        if (!hit.ChecksumValid) return Severity.Low; // never dropped — still reported, just deprioritized
        return HasProximityContext(hit, sourceText) ? Severity.High : Severity.Medium;
    }
    return hit.ChecksumValid || CredentialKinds.Contains(hit.Kind) ? Severity.High : Severity.Medium;
}
```

Three things to notice. First, a failing checksum **never drops** a hit: OCR misreads digits often
enough that a failed check is frequently a real card. Second, Aadhaar alone needs checksum *and*
context for High, because its 12-digit shape collides with order numbers and timestamps and Verhoeff
still passes 1 in 10; without a checksum it drops to Low, which makes it eligible for the noise rules
(Chapter 5). Third, credential kinds (private-key blocks, cloud access keys, JWTs, seed phrases,
payment-gateway keys, `CredentialKinds` at line 158) are High on shape alone: a `-----BEGIN RSA
PRIVATE KEY-----` block has no checksum, but its shape is specific and its exposure is always serious.
The confidence badge (`pattern`, `pattern+checksum`, `pattern+checksum+context`) is informational only
and never filters.

### 3.3 The Solana 2×2 that settled it

When the Solana bug was found, the obvious fix was to use the curve test as the *admission* gate. The
measurement said no. Over the 314 hits:

```
                   on-curve   off-curve
in URL context            5           9     <- all 14 are junk
not in URL              224          76     <- all 300 are real
```

The 76 off-curve, non-URL hits were real: **Program Derived Addresses**, which are off-curve by
construction, including every Wormhole-wrapped token mint. Using the curve test to admit would have
deleted 76 real mints to catch 5 more junk rows. So the pattern now has two separate slots
(`PiiPatterns.cs:316-318`): **Accept** = decodes to 32 bytes and is *not inside a URL* ("is this
reported at all?"), and **Checksum** = on the curve ("can it be High?"). Result: 224 High, 76 Medium,
high-severity PII 2,584 → 2,494. One predicate was being asked two questions, the same shape of bug
as M-FINDING-2 in Chapter 5.

### 3.4 Hash sets at scale, and what they actually removed

The known-bad list (1,115,916 entries) is under the 2 million cutoff, so it lives in memory. NSRL
(72,877,109 entries in a 2,332,329,664-byte `.hashidx`) is memory-mapped straight from the USB. Both
were loaded and verified on a real Mac on 2026-09-07 with seeded fixtures: a `dropper.exe` on the
known-bad list produced a High Hash Match finding, and a `stock-tool.dll` on the known-good list was
suppressed and counted (`docs/PLAN-MALWARE-DETECTION-PIPELINE.md` §7).

Then came the humbling number (M1, 2026-09-22): **2.33 GB of NSRL suppressed 163 facts, 0.37% of the
exhibit.** NSRL *covers* 33.0% of `System32` and 61.4% of `/usr/lib`, but coverage is what it
recognises, suppression is what it removes, and they differ by two orders of magnitude. The reason:
only 1.71% of facts carry a hash at all, and the best-covered trees are already hard-excluded by path
before the matcher sees them. NSRL is not failing; it is under-fed. The docs had been inviting readers
to confuse the two numbers, and were corrected.

### 3.5 The 77 seconds: SidecarDigests

Chain of custody requires the footprint log to record every reference file an analyzer loaded, with
its own SHA-256, so a run can be reproduced (gateway §5 #3). That meant hashing the 2.33 GB NSRL index
from the USB. Two analyzers load hash sets, and each hashed it. On the operator's Mac Live Triage of
155 seconds, analyzers took about 90 seconds, and **77 seconds of that was hashing NSRL twice**.

The fix, `src/ForenSight.Core/SidecarDigests.cs`, does two things:

1. **Once per scan.** A `ConcurrentDictionary<string, Lazy<Task<string>>>` keyed on the full path
   means the first caller starts the hash and every later caller awaits the same task. `Lazy` ensures
   the factory runs exactly once even if two threads race to `GetOrAdd`.
2. **Start early, in the background.** `ScanRunner.cs:265` calls `SidecarDigests.StartFor(sidecar)`
   right after creating the output folder, before any collector runs. Collection reads the *target*
   disk; the hash reads the *tool* drive, a different device, so the two overlap instead of queueing.
   By the time the analyzers ask, the digest is usually ready.

Note what did *not* change: the file is still hashed in full on every scan. "Per scan, never per
process: the digest is an integrity record of THIS run's inputs." Caching it across scans would be
faster and would weaken the claim, because a changed sidecar would go unnoticed. The handoff honestly
records that the cold-cache speed-up was not yet measured, because a warm page cache makes an old build
look as fast as a new one.

### 3.6 YARA that never ran

For weeks YARA was a disclosed no-op on Linux and Windows, and nobody noticed because "no YARA hits"
looks exactly like "no malware". Root cause on Linux (L12): the sidecar's generic `yr` binary was
byte-identical to the **macOS arm64** build, and the resolver tries `yr` first on every OS, so a
Mach-O was being handed to Linux. The fix was a rename plus a rewritten provisioning manual (which had
literally said `cp yr sidecar/yara/`); a magic-byte architecture check was considered and rejected as
"code to detect a problem a rename prevents". On Windows, `yara.exe` had simply never been copied to
the test laptop. After both, the footprint showed real `compile` and `scan` spawns against real
binaries. The lesson the phases file records: **a clean YARA result on a host where no rules ran is
not "no malware."**

---

## 4. In the code

### 4.1 The hash verdict

`src/ForenSight.Modules/analyzers/HashMatcher.cs:88`:

```csharp
public HashMatchResult Match(string hexHash)
{
    byte[] bytes;
    try { bytes = Convert.FromHexString(hexHash); }
    catch (FormatException)
    {
        return new HashMatchResult(HashMatchOutcome.NoMatch, null, null); // fail closed, never throw
    }
    foreach (var (set, store) in _knownGood)
        if (store.Contains(bytes))
            return new HashMatchResult(HashMatchOutcome.Suppressed, set.Name, null);
    foreach (var (set, store) in _knownBad)
        if (store.Contains(bytes))
            return new HashMatchResult(HashMatchOutcome.KnownBad, set.Name, set.DefaultSeverity);
    return new HashMatchResult(HashMatchOutcome.NoMatch, null, null);
}
```

Known-good loops first regardless of load order. A malformed hash string fails closed. `MatchFact`
(line 126) then evaluates **both** MD5 and SHA-256 if present, never short-circuiting: agreement
credits the SHA-256 set, and disagreement returns a High `Conflict` with no set name, "so a human
examiner adjudicates rather than the engine picking a side".

### 4.2 Choosing a storage tier

`src/ForenSight.Modules/analyzers/HashSetStore.cs` has three stores behind one interface,
`IHashSetStore.Contains(ReadOnlySpan<byte>)`:

| Tier | Class | When | How |
|---|---|---|---|
| Small | `InMemoryHashSetStore` | text set ≤ 2,000,000 entries (`InMemoryThreshold`, line 319) | `HashSet<string>` of hex; O(1) |
| Large text | `MappedSortedHashSetStore` | text set > 2M | sort once, write raw records into an *anonymous* memory map (paging-file backed, nothing written to any disk), Bloom filter in front, binary search |
| Provisioned | `MappedFileHashSetStore` | `.hashidx` file | read-only map of a pre-sorted file on the USB, 32-byte header, 65,536-slot prefix table, binary search |

The 1.1 million MalwareBazaar hashes land in the small tier: roughly a million short strings, a few
hundred MB at most, instant lookups. NSRL at 72.9M could not be loaded as text at all (the text loader
caps at 5,000,000 entries and 256 MB per file), which is why the `.hashidx` format exists: it is sorted
at HQ by `tools/provision-sidecar.py`, so the field laptop does no sorting and no parsing.

### 4.3 The Bloom filter

`src/ForenSight.Modules/analyzers/BloomFilter.cs:19-54`:

```csharp
public BloomFilter(int expectedItems, double falsePositiveRate = 0.01)
{
    var bitCount = (int)Math.Ceiling(-(expectedItems * Math.Log(falsePositiveRate)) / (Math.Log(2) * Math.Log(2)));
    _bitCount = Math.Max(64, bitCount);
    _hashCount = Math.Max(1, (int)Math.Round(_bitCount / (double)expectedItems * Math.Log(2)));
    ...
}
private int IndexFor(uint h1, uint h2, int i) => (int)((h1 + (uint)i * h2) % (uint)_bitCount);
private static (uint H1, uint H2) Seeds(ReadOnlySpan<byte> key)
{
    var h1 = BitConverter.ToUInt32(key[..4]);
    var h2 = BitConverter.ToUInt32(key.Slice(4, 4)) | 1u; // force odd
    return (h1, h2);
}
```

The constructor is the textbook sizing: m = −n ln p / (ln 2)² bits and k = (m/n) ln 2 hash functions
(for p = 1%, about 9.6 bits and 7 functions per item). `IndexFor` is Kirsch–Mitzenmacher double
hashing. `Seeds` does not hash at all: the key is already a SHA-256 or MD5, so its first 8 bytes are
already uniform. `| 1u` forces the stride odd so it cannot degenerate into hitting only even bits.

### 4.4 YARA via the CLI, safely

`src/ForenSight.Modules/analyzers/YaraRunner.cs` shells out to the yara-x CLI through `ProcessRunner`
with an **argument list**, never a shell string (Chapter 11). It compiles the rules once to a temp
file on the *host* (never the target, never `--output`), then scans one candidate per invocation,
because yara-x treats every positional argument except the last as a rules file. Output is parsed as
**NDJSON**, because the default text output echoes rule metadata unescaped in brackets, so a `]` in a
rule's description would end the bracket early and the rest would be misread as the file path: "silent
misattribution of a hit to the wrong path, in evidence". YARA is Lab-only:
`KeywordHashAnalyzerModule.cs:431` skips the tier with a disclosed reason when `!context.LabMode`.
Candidates are only residue (neither known-good nor known-bad), of a scannable extension, under 64 MB.

### 4.5 ReDoS containment that actually contains

`src/ForenSight.Modules/analyzers/PiiEngine.cs:1049`:

```csharp
internal static List<Match> SafeMatches(Regex pattern, string text)
{
    var result = new List<Match>();
    try
    {
        foreach (Match m in pattern.Matches(text))
        {
            if (result.Count >= MaxHitsPerKindPerText) break;
            result.Add(m);
        }
    }
    catch (RegexMatchTimeoutException)
    {
        // ReDoS containment (§0.2) — treat as zero matches, never throw out of the engine.
    }
    return result;
}
```

Why not a neat `yield return` iterator? Because `Regex.Matches` is **lazy**: matching, and therefore
the timeout exception, happens while you enumerate, not when you call `Matches`. A `try` around only
the `Matches()` call catches nothing. `KeywordMatcher.cs:54-58` records exactly this trap. The cap of
50 hits per kind per text (`MaxHitsPerKindPerText`) bounds work on a pathological document.

### 4.6 Smart match (Gateway #13)

`src/ForenSight.Core/SmartMatch.cs` expands a search query offline and deterministically: a tiny
suffix stemmer (`photos` → `photo`) plus a curated thesaurus of 32 synonym groups
(`src/report-template/src/modules/thesaurus.json`), e.g. `wallet` → crypto, bitcoin, btc, ledger,
seed, metamask. Short synonyms (≤ 4 characters, like `eth`, `btc`, `ip`) only match as whole words, so
`eth` cannot fire inside `ethernet`. It is *not* an embedding model on purpose: every expansion is a
version-controlled rule, so every smart hit can be explained in court, and the same JSON file drives
the report's JavaScript search so CLI and report never disagree.

### 4.7 Carved names and machine posture

`CarvedNameAnalyzer` gives a carved file (found by byte signature, so it has no name) its name back
from a deleted `$MFT` record whose data runs cover the carve offset. It must be an analyzer, not a
collector step, because the deleted records it needs are stamped as noise and removed *after*
analysis; analyzers see the full snapshot. Because `$MFT` slots are reused (a sequence-blind resolver
once produced 1,005 confidently wrong paths), a name is attached only if four tests pass: the offset is
inside a run, it is exactly a run's first byte, the size fits, and exactly one record claims it.
Otherwise the file stays unnamed. The cluster size is derived from the data (`allocated_bytes / total
clusters`), never assumed.

`COR-POSTURE-01` (`CorrelationPosture.cs`, run by the correlation engine) turns many individually
innocent facts (Tor installed, bridges configured, a free-space wiper, an encrypted container on
absent media) into one weighted finding: Medium by default, High only at a weighted count of 9 or
more when a contributing record is already High, never Critical. It separates **concealment**
(scored) from **off-host evidence** (cloud drives, external VMs: urgent to collect but not
suspicious, so each becomes an unscored `Off-host Evidence` fact), and it states which modules did
not run (`not_examined`), so a low score is not read as a clean bill of health.

---

## 5. Common mistakes and how we caught them

1. **A length test in the checksum slot (M-FINDING-4).** Base58-decodes-to-32-bytes promoted all 314
   Solana hits to High. Caught by measuring the pass rate on random strings (95.06%). Lesson: before
   wiring any validator into promotion, compute its random pass rate.
2. **Luhn is too weak to promote a 19-digit machine number.** 13 of 78 Spotlight inode "cards" passed
   by chance and became High. Caught on the elevated M6C sweep; fixed by exempting the field.
3. **Renaming a field re-broke an exemption.** `usn` → `first_usn`/`last_usn` silently un-exempted
   the journal offsets in the same session they were fixed. Caught only on the real host.
4. **An iterator swallowed nothing.** A `try` around a lazy `Matches()` call does not catch the
   timeout; documented in `KeywordMatcher.cs`.
5. **The same digest hashed twice.** Two analyzers each hashed the 2.33 GB NSRL index for disclosure.
   Caught by a timing profile, not a test: 77 s of 155 s.
6. **Coverage mistaken for suppression.** Docs quoted NSRL covering 61.4% of `/usr/lib`; it removed
   0.37% of facts. Caught by measuring M1 for the first time on any OS.
7. **A wrong binary under a generic name.** YARA never ran on Linux because `yr` was a macOS build.
   Caught by asking for proof (a real rule hit on EICAR), not by trusting a clean result.
8. **An obvious fix that would have deleted evidence.** Using the ed25519 curve test for admission
   would have removed 76 real token mints. Caught by the 2×2 table.

---

## 6. Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| Analyzer | Code that scores facts already collected; never touches the target | `src/ForenSight.Modules/analyzers` |
| Finding | A new fact an analyzer creates, with `ThreatAnomaly` and a severity | Every PII, hash, YARA, IOC result |
| Severity tier | Low / Medium / High / Critical | `Fact.cs:39` |
| `CriticalFde` / `CriticalIoc` | Two Critical classes: unlocked encryption / live compromise | `EncryptionSeverityAnalyzer`, `LiveIocAnalyzer` |
| Promotion | Moving a PII hit Medium → High | Only on a checksum (`SeverityFor`) |
| Regex | A pattern language for text shapes | `PiiEngine.cs`, `PiiPatterns.cs` |
| Lookaround | Assert what is beside a match without consuming it | `(?<!\d)` in phone/IMEI patterns |
| Backtracking | The engine retrying earlier choices after a failure | .NET default regex engine |
| Catastrophic backtracking / ReDoS | Exponential retries on crafted input; a DoS | Contained by bounded patterns + 1 s timeouts |
| Prefilter | A cheap substring test before the regex | `PiiPattern.Prefilter` |
| Check digit / checksum | Redundancy that detects errors | Luhn, Verhoeff, mod 97, Base58Check, bech32, EIP-55 |
| Random pass rate | Chance a junk string passes the check | The number to compute before promoting on a check |
| Known-good / KFF | Hashes of vendor files, used to ignore them | NSRL `.hashidx` |
| Known-bad | Hashes of malware | MalwareBazaar list |
| Ignore-then-Alert | Check known-good before known-bad | `HashMatcher.Match` |
| Hash conflict | MD5 and SHA-256 give opposite verdicts | `HashMatcher.MatchFact` → High |
| Memory map | OS maps a file into memory, loading pages on demand | `MappedFileHashSetStore` |
| Bloom filter | Bit array answering "definitely not" or "maybe" | `BloomFilter.cs` |
| Double hashing | Simulate k hash functions from two | `IndexFor` |
| Sidecar | Reference data on the tool's own drive | `sidecar/hashsets`, `sidecar/yara` |
| `SidecarDigests` | Hash each sidecar file once per scan, in the background | `SidecarDigests.cs`, `ScanRunner.cs:265` |
| YARA / YARA-X | Content rule language and its Rust engine | `YaraRunner.cs`, Lab only |
| NDJSON | One JSON object per line | YARA output parsing |
| Smart match | Offline stem + thesaurus query expansion | `SmartMatch.cs`, Gateway #13 |
| PDA | Solana program-derived address, off-curve by design | Why the curve test cannot admit |

---

## 7. What we could have done differently

**Support bech32m.** As shown in §2.3, a Taproot address returns `0x2bc830a3` from polymod and so
fails `Bech32Checksum`. It is still reported (Medium) and labelled Taproot, but a genuine `bc1p`
address can never reach High. The fix is small: accept 1 for witness version 0 and `0x2bc830a3` for
versions 1–16, as BIP-350 specifies. This is exactly the kind of thing an external spec review catches
and an internal test suite (which only tests the addresses its authors thought of) does not.

**Disclose regex timeouts.** `SafeMatches` turns a timeout into "zero matches" silently. That is the
right *behaviour* (a hostile document must not hang the scan) but every other degradation in this
codebase is counted in the footprint log. A per-pattern timeout counter would make "we could not scan
this field" visible instead of indistinguishable from "nothing there", which is the Real-Host
Verification Gate's own argument applied to analyzers.

**Make exemptions follow meaning, not names.** Three separate bugs (`usn` rename,
`source_doc_sha256`, `item_id`) came from a field-name set that did not know about new fields. An
alternative: have collectors tag fields with a semantic type (`machine-id`, `digest`, `user-text`) at
emission, and have the PII engine run only on `user-text`. That moves the knowledge to the one place
that knows what a field is. It costs a schema change across every collector.

**Use a linear-time engine where possible.** Patterns with no lookarounds could run under
`RegexOptions.NonBacktracking` for guaranteed linear time; only the lookaround-dependent ones need the
backtracking engine with a timeout. The project chose one engine everywhere for simplicity.

**Promote on stronger evidence where a check is weak.** Luhn and Verhoeff each pass 1 in 10; the
ed25519 test passes 1 in 2. The Aadhaar rule already requires checksum *plus* context for High. The
same could apply to cards and IMEIs in machine-generated text. The UI rule says promotion is "always a
checksum"; it does not say a checksum is always enough.

**Hash sets: feed them, or drop them from Live.** NSRL costs a 2.33 GB read per scan for 0.37% of
facts. Options: keep it Lab-only; or widen what is hashed so it has more to suppress; or skip the
full-file disclosure hash and verify a signed manifest of the index instead (hash once at HQ, sign,
check the signature on scene, which is how the RAM acquirer manifest already works). The last keeps
chain of custody with a tiny cost.

**Industry comparison.** FTK and EnCase popularised KFF with Ignore/Alert categories; Autopsy uses
NSRL the same way. Magnet OUTRIDER's documented approach is known-*bad* only (VICS/CAID and custom
lists) with a file-size prefilter, and ForenSight copies that prefilter (MAG24) for its known-bad path.
Velociraptor runs YARA through VQL across a fleet; KAPE leaves it to modules. ForenSight's distinctive
choices are the checksum-only promotion rule and the per-rule measured reasons in code.

---

## 8. Self-check

1. Why may only analyzers set severity?
   <details><summary>Answer</summary>So every judgement lives in one auditable, OS-agnostic, testable layer; collectors only record facts, which keeps them reproducible and simple.</details>
2. What is the difference between `CriticalFde` and `CriticalIoc`, and why is a dormant known-bad file not `CriticalIoc`?
   <details><summary>Answer</summary>FDE: unlocked encryption or running encryptor (don't pull power). IOC: known-bad process currently running or ESTABLISHED C2 socket (image RAM now). A dormant on-disk match is serious but not live, so it stays High.</details>
3. Compute the Luhn total for 4111 1111 1111 1111.
   <details><summary>Answer</summary>8 (doubled 4) + 7×2 (doubled 1s) + 8×1 = 30, valid.</details>
4. Why is Base58Check a much stronger promotion signal than Luhn?
   <details><summary>Answer</summary>Random pass rate 2^-32 versus 1/10.</details>
5. What does an all-lowercase Ethereum address tell you under EIP-55?
   <details><summary>Answer</summary>Nothing: it carries no checksum, so it cannot be promoted and stays Medium.</details>
6. Why did "decodes to 32 bytes" fail as a Solana validator?
   <details><summary>Answer</summary>43 base58 chars ≈ 31.5 bytes, so 95.06% of random strings pass; it is a length test.</details>
7. Why is the ed25519 curve test used for promotion but not admission?
   <details><summary>Answer</summary>PDAs (e.g. Wormhole mints) are off-curve by construction; admitting only on-curve would delete 76 real addresses. The URL-context guard is what separates junk.</details>
8. Show a regex with catastrophic backtracking and explain why.
   <details><summary>Answer</summary>`^(a+)+$` on many a's followed by `!`: the nested quantifiers can split the run exponentially many ways and all fail at `$`.</details>
9. Why can't ForenSight simply switch every PII pattern to `RegexOptions.NonBacktracking`?
   <details><summary>Answer</summary>Linear-time engines don't support lookarounds, which the PII patterns use for precision.</details>
10. Why must a try/catch around `Regex.Matches` enclose the enumeration?
    <details><summary>Answer</summary>Matches is lazy; matching and the timeout happen during enumeration.</details>
11. Why is known-good checked before known-bad, and what happens if MD5 and SHA-256 disagree?
    <details><summary>Answer</summary>Ignore-then-Alert: suppress vendor files first, then alert; disagreement is a High conflict for a human to decide.</details>
12. How does a Bloom filter speed up a hash-set lookup, and what can it never say?
    <details><summary>Answer</summary>Any unset bit means definitely absent, so most lookups stop without touching the mapped index. It can never say "definitely present"; positives are confirmed by binary search.</details>
13. What exactly did `SidecarDigests` change, and what did it deliberately not change?
    <details><summary>Answer</summary>Each sidecar file is hashed once per scan and starts at scan start in the background, overlapping collection. It still hashes in full every scan, because the digest attests this run's inputs.</details>
14. NSRL covers 61.4% of `/usr/lib`. Why did it suppress only 0.37% of facts?
    <details><summary>Answer</summary>Few facts carry hashes (1.71%), and the best-covered trees are hard-excluded by path before matching; coverage ≠ suppression.</details>
15. Why does `CarvedNameAnalyzer` refuse a name when two deleted records cover the offset?
    <details><summary>Answer</summary>MFT slots and extents are reused; two claimants means ambiguity, and a wrong name in evidence is worse than no name.</details>

---

## 9. Hands-on exercises

1. **Random pass rates.** Write a Python script that generates 100,000 random strings of each shape
   (16 digits; 34-char Base58 starting with `1`; 43-char Base58) and measures how many pass Luhn,
   Base58Check and decode-to-32-bytes. Compare to the table in §1.7 and the 95.06% figure.
2. **bech32m.** Run BIP-350's test vectors through a copy of `Polymod` and confirm which return
   `0x2bc830a3`. Write (in a scratch branch, not committed) the change to `Bech32Checksum` and a test
   using the Taproot vector from §2.3.
3. **ReDoS lab.** In a scratch console app, time `new Regex(@"^(a+)+$", RegexOptions.None,
   TimeSpan.FromSeconds(1))` on 20, 25 and 30 `a`s followed by `!`. Then try `RegexOptions.NonBacktracking`.
   Then run the same inputs through the card pattern from `PiiEngine.cs:369` and explain why it is safe.
4. **False-positive hunt.** Take a `facts.json` from a VM sweep and group PII findings by
   `sourceField`. For the top five fields, decide from §3.1's categories whether each is a machine
   number, a digest, provenance, or real user text.
5. **Bloom maths.** For the 1,115,916 known-bad hashes at p = 1%, compute m and k from the formulas
   in `BloomFilter.cs` and the memory in MB. Compare with holding the same hashes as hex strings.

---

## 10. Further reading

- [Russ Cox, "Regular Expression Matching Can Be Simple And Fast"](https://swtch.com/~rsc/regexp/regexp1.html) — why backtracking blows up and how Thompson NFAs avoid it.
- [Microsoft Learn, "Backtracking in .NET regular expressions"](https://learn.microsoft.com/en-us/dotnet/standard/base-types/backtracking-in-regular-expressions) and [Best practices for regular expressions in .NET](https://learn.microsoft.com/en-us/dotnet/standard/base-types/best-practices-regex) — timeouts, NonBacktracking and their limits, from the engine's authors.
- [OWASP, Regular expression Denial of Service (ReDoS)](https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS) — evil-regex shapes and the attack model.
- [BIP-173 (bech32)](https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki) and [BIP-350 (bech32m)](https://github.com/bitcoin/bips/blob/master/bip-0350.mediawiki) — the specs, with test vectors.
- [ERC-55: Mixed-case checksum address encoding](https://eips.ethereum.org/EIPS/eip-55) — the algorithm and its error-detection maths.
- [Bitcoin Wiki, Base58Check encoding](https://en.bitcoin.it/wiki/Base58Check_encoding) — step-by-step version/payload/checksum layout.
- [RFC 8032, Edwards-Curve Digital Signature Algorithm](https://www.rfc-editor.org/rfc/rfc8032) — §5.1.3 is the point decoding `Ed25519IsOnCurve` implements.
- [NIST NSRL](https://www.nist.gov/itl/csd/secure-systems-and-applications/national-software-reference-library-nsrl) and [Current RDS hash sets](https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl/nsrl-download/current-rds) — the known-good corpus and its release cadence.
- [MalwareBazaar export](https://bazaar.abuse.ch/export/) — where the known-bad list comes from.
- [Kirsch & Mitzenmacher, "Less Hashing, Same Performance: Building a Better Bloom Filter"](https://www.eecs.harvard.edu/~michaelm/postscripts/esa2006a.pdf) — the double-hashing result `BloomFilter.cs` relies on.
- [YARA-X documentation](https://virustotal.github.io/yara-x/) — the engine and CLI ForenSight shells out to.
- In this repo: `docs/PLAN-MALWARE-DETECTION-PIPELINE.md`, `docs/decisions/keyword-hash.md`, `docs/decisions/nsrl-yara-scale-plan.md`.
