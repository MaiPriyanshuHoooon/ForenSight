# 11 — Findings and severity

A **finding** is an artifact or correlated finding that an analyser scored with a severity. This chapter states how the tiers are assigned: the four tiers (11.1), how correlated findings are rated (11.2), and the two-axis rating of keyword, pattern and personal-data hits (11.3 to 11.9). Collectors never score; only analysers do (see chapter 3, section 3.3).

## 11.1 The four tiers

Four tiers, fixed. Never add a fifth.

| Tier | Meaning |
|---|---|
| **Low** | Contextual |
| **Medium** | Notable: a keyword match, a personal-data pattern that is plausible but not strongly validated |
| **High** | Confirmed: a strongly validated identifier, a known-bad hash match, a YARA match |
| **Critical** | Immediate operator attention |

Critical carries **two finding classes on the same tier**. They render in the same colour but stay separable in the report and its charts:

| Class | Emitted by | For |
|---|---|---|
| `CriticalFde` (Critical-FDE) | `analyzers.encryption` | Active full-disk encryption, or a running encryptor, on-scene |
| `CriticalIoc` (Critical-IoC) | `analyzers.liveioc` | A live indicator match: a known-bad image running, or an ESTABLISHED socket to a known-bad endpoint |

A pattern match alone is never High. Whether a personal-data or keyword hit reaches High depends on two things together: how many independent checks it passed (a checksum, an issuer range, a label word nearby) and how sensitive the kind of value is. A card-shaped number that fails Luhn is Low. One that passes Luhn, has a real issuer prefix and length, and sits beside a label word in a user's own file is High. Bitcoin addresses are validated on Base58Check or bech32 and Ethereum addresses on EIP-55 mixed case; an all-lowercase Ethereum address carries no checksum information and is Weak. No PII or list hit is ever Critical. The full tables are in 11.3 to 11.7.

## 11.2 Correlated findings

A correlated finding joins artifacts from different sources that name the same file, account, device or address, and shows them as numbered steps. Its severity follows the strength of its links:

- **Medium by default.**
- **High** when any step is already High or above, or when every link between steps is an exact identity (same file, same hash).
- A link that is only the same account close in time (side by side) never raises a finding above Medium.
- A finding is never Critical. The concealment-signals finding (`COR-POSTURE-01`) is capped at High.
- Every rule appears in the Correlation Coverage record whether or not it fired, as evaluated with a match, evaluated with no match, or not evaluable.

The Triage Assessment (SEIZE, REVIEW ON SCENE, LOW PRIORITY) does not read hit severity; it scores distinct indicators from its own predicates (see 11.8). Rule design is recorded in `docs/decisions/correlation-engine.md` and `docs/decisions/triage-verdict.md`.

## 11.3 Hit severity: two axes (confidence x sensitivity)

Operator request 2026-11-12. Code: `src/ForenSight.Modules/analyzers/HitRater.cs`. Tests: `tests/ForenSight.Tests/Functional/HitSeverityRulesTests.cs` (one assertion per row below). Replay harness: `HitSeverityReplayTests.cs` (opt-in env, see section 11.9).

A hit's severity answers two questions. **How sure are we the pattern is real?** (confidence, from the checks it passed) and **how bad is it if it is real?** (inherent sensitivity). Collectors still emit `Severity = null`; only analyzers rate. Every hit records `confidence` (the checks it passed, e.g. `confirmed: Luhn + IIN + length + context`) and `severity_basis` (`<sensitivity> · <confidence> · user document | not in a user file`). Four tiers only; Critical stays reserved for `CriticalFde` / `CriticalIoc`, so no PII or list hit is ever Critical.

### Confidence: points to grade

Each hit scores points from independent checks. A failed hard check (a veto) makes it **Weak** regardless of points.

| Points | Grade | Meaning |
|---|---|---|
| veto, or 0 | Weak | shape only, or a check failed (fake, placeholder, wrong checksum) |
| 1 | Plausible | one real check passed, nothing corroborating |
| 2 | Validated | strong validation, or validation plus one corroboration |
| 3+ | Confirmed | validated and corroborated |

Strength of a check: a checksum with a false-positive rate near 1 in 10 (Luhn, Verhoeff, Solana on-curve, BIP-39 on 12-15 words) is 1 point alone. A strong one (Base58Check, bech32, EIP-55 mixed case, mod-97 plus country shape, mod-36 plus embedded PAN) is 2. Corroboration is a label or context word next to the value (whole-word match, the match itself excluded), a credential-store file name, or for national IDs also identity-document words (name, DOB, father, address, issued...).

#### Per-kind checks

| Kind | Vetoes (Weak) | Points |
|---|---|---|
| Phone | repeated digits (2 or fewer distinct), sequential run, date or version shape, unknown calling code, length wrong for the country, number-plan range invalid (NANP area or exchange starting 0/1 or N11, fictional 555-01xx, UK first digit 0/4/6) | `+CC` form with valid code, length and plan: 2. National form with valid plan (Indian 5-5 or bare 6-9, NANP 3-3-4): 1. Label word or phone-like field name: +1 |
| Email | bad syntax, TLD not real, placeholder or example domain or local part (example, test, user, someone, john.doe, xxx...), vendor or package address (noreply, notifications, bounce, github noreply, sentry, ses), machine-generated local part (20+ hex or 9+ digits) | syntax and real TLD: 1. Consumer mailbox provider: +1. Label word: +1 |
| Card | Luhn fails, sequential, known public test card | Luhn: 1. IIN and exact length for the scheme: +1. Label word or expiry date nearby: +1 |
| Aadhaar | Verhoeff fails | Verhoeff: 1. Label word: +1. Identity words or printed 4-4-4 grouping: +1 |
| PAN, UK NINO, US SSN | documented test numbers (078-05-1120, 123-45-6789, QQ123456C...) | structure: 1 (Passport 0). Label word: +1. Identity words: +1 |
| GSTIN | mod-36 fails | mod-36 plus embedded PAN: 2. Label: +1 |
| EIN, VAT, TIN | none | labelled format: 1. Identity words: +1 |
| IBAN | mod-97 fails | mod-97 and country shape: 2. Label: +1 |
| Bank account | repeated digits | labelled number: 1. Bank context: +1. IFSC alongside: +1 |
| CVV | none | labelled code: 1. Card number, expiry or card word nearby: +1 |
| UPI id | masked (xxx), or a sequential or repeated mobile-number VPA | NPCI-assigned handle: 1. Local part is a mobile number: +1. Label word: +1 |
| Payment link | none | `upi://pay` with a payee VPA: 2, other payment host: 1. Label: +1 |
| Bitcoin, Tron | checksum fails | Base58Check or bech32: 2. Label: +1 |
| Ethereum | none (single-case hex is just Weak, 0 points) | EIP-55 mixed case: 2. Label: +1 |
| Solana | none | on-curve: 1. Label: +1 |
| Monero | none | prefix and exact length: 1. Label: +1 |
| Seed phrase | BIP-39 checksum fails | 18+ words: 2. 12-15 words or a chance-valid window: 1. Wallet context: +1 |
| Onion | v3 checksum fails (SHA3-256, when the platform has it) | v3 valid: 2. v2 (retired): 1. Label: +1 |
| Social, Telegram handle | none | platform URL form: 1. Label: +1 |
| IP address | non-routable (private, loopback, link-local, documentation, CGNAT, multicast) | routable: 1. Label: +1 (never above Low) |
| MAC | multicast or locally administered | valid unicast: 2. Label: +1 |
| GPS | coarse (under 4 decimals), out of range, 0,0 | in range with 4+ decimals: 2. Label: +1 |
| IMEI, ICCID | Luhn fails | Luhn: 1. TAC body prefix (IMEI): +1. Label: +1 |
| IFSC, SWIFT | none | structure: 1. Label: +1 |
| Private key | none | PEM header: 1. Full key body and END marker: +1. Key-store file name or word: +1 |
| AWS access key | placeholder token, `...EXAMPLE`, 3 or fewer distinct chars, entropy under 3.0 | prefix and length: 1. Entropy: +1. A 40-char secret nearby or AWS word or credential file: +1 |
| API key (known prefix or `key=value`) | placeholder or test value, prose-like or low-variety value | issuer prefix or labelled assignment: 1. Random-looking (length 16+, 10+ distinct chars, entropy 3.3+, not hyphenated words): +1. Credential context: +1 |
| DB credential | placeholder or default password (password, root, admin, changeme, `${VAR}`), under 6 chars | inline password: 1. Non-placeholder: +1. Real host (not localhost, db): +1 |
| Payment gateway key | `pk_` and `rzp_` (publishable or key id, public by design) | `sk_` or `rk_` with prefix: 1. Live-mode random body: +1 (a `_test_` key stops at 1). Context: +1 |
| JWT | header or payload not JSON, jwt.io sample | decodes as JSON: 1. Claims (`exp`, `iss`): +1. Auth word: +1 |
| Keyword (operator list) | none | whole-word term: 2. Substring mode: 1. 3+ distinct terms of the list in the same file: +1 |
| Regex (operator list) | none | pattern matched: 1. Label before the value (no, number, id, licence, plate...): +1 |
| Credential regex (`password=`, `secret=`, `token=`) | placeholder, variable or code reference (`getpass()`), prose value, under 6 chars, a URL query parameter (`?pwd=`) | key=value assignment: 1. Password-like value (2+ character classes, 12+ chars or random): +1. Config file or line-start context: +1 |

## 11.4 Inherent sensitivity and the tier table

Secrets above financial identifiers above national IDs above contact details above technical identifiers. Table for a hit in a **user's own file** (rows sensitivity, columns grade):

| Sensitivity | Weak | Plausible | Validated | Confirmed | Kinds |
|---|---|---|---|---|---|
| Secret | Low | Medium | High | High | private key, AWS key, API key, DB credential, payment gateway key, seed phrase, JWT, credential regex |
| Financial | Low | Low | Medium | High | card, CVV, IBAN, bank account, UPI, payment link, Bitcoin, Ethereum, Solana, Tron, Monero |
| National ID | Low | Low | Medium | High | Aadhaar, PAN, passport, SSN, NINO, GSTIN, EIN, VAT, TIN |
| Contact | Low | Low | Medium | Medium | email, phone, social and Telegram handle, onion address |
| Technical | Low | Low | Low | Medium | IP, MAC, GPS, IMEI, ICCID, IFSC, SWIFT |

Caps: JWT, GSTIN, EIN, VAT and TIN never exceed Medium (short-lived token, public registry ids). Technical never exceeds Medium and an IP never exceeds Low in practice. Contact never exceeds Medium.

## 11.5 Where the hit sits

- **User's own file** (`UserFilePaths.IsUserFile`, phone content, or a typed search term): the table as written.
- **Not in a user file** (browser store, app data, system or vendor file): one tier down, floor Low.
- **Known public value** (token contract, genesis address, documented test card, embedded or sidecar list): Low, Weak.
- **One value, many places:** a value seen in several files, records or fields is one hit per (value, kind, list, module, sub-artifact). Each occurrence is rated on its own (its own user-file flag); the strongest sets the headline (severity, then confidence, then a user file over a non-user one), and every place stays on it (`alsoFoundAt`, `records`, `occurrences`, `scoredAt`).
- **Machinery digits** (`HitRater.NoiseReason`): a hit that is a number list, counter or id rather than a person's data is rated Low, Weak, stamped as system noise and dropped with a per-sub-artifact count in the footprint. Examiner question: is this a card, device or place a person recorded? Removed: card digits that are the fraction of a decimal (`value="16.4605..."`) or an id after `/` or `=` with no card label; a 15-digit run with no IMEI/MEID/ESN label and no valid device-type prefix (a nanosecond counter in a log); a coordinate pair near 0,0 or followed or preceded by more comma-separated numbers (an embedding vector). Kept: a labelled card, a labelled IMEI, a `[lon,lat]` or `latitude: x, y` pair. Edge case where a boring row is evidence: a coordinate list in a GeoJSON file is bracket-delimited per pair and is kept; a card written as `card=4111...` carries its label and is kept. A documented test card in a user document is Low (known public value), never dropped, so the examiner still sees it was there.
- **IDE and agent tool folders** (`.antigravity`, `.gemini`, `.cursor`, `.windsurf`, `.codeium`) count as tool caches like `.vscode`: an author e-mail in an extension licence is not a user document. A key or token found there is still rated, one tier down.
- **Case-linked** findings are decided elsewhere and unchanged: watchlist, hash set, YARA, operator `.high` list floors. This layer only records `confidence` and `severity_basis` on them.

## 11.6 Operator lists (keyword and regex)

The list's own severity is the sensitivity ceiling. Confidence steps it down by `max(0, 2 - grade)` tiers (a High list at Plausible is Medium, at Weak is Low), then the location rule applies. The one step up: a whole-word keyword hit in a user file with 3 or more distinct terms of that list in the same file goes up one tier, never above High (`CoOccurrenceTier`). Credential regexes use the Secret row, capped at the list severity. A `.low` list stays Low.

## 11.7 Case-linked and structural findings (severity unchanged, reason recorded)

| Finding | Tier | `confidence` |
|---|---|---|
| Hash Match | list severity (High default) | `confirmed: exact SHA-256 match`; `validated: exact MD5 match (MD5 can collide)` |
| Hash Match (Conflict) | High | `plausible: same file on a known-bad and a known-good set` |
| Crypto Address Watchlist Hit | High | `confirmed: exact address + checksum` |
| YARA Hit | High | `validated: rule matched the file content` |
| Known-Bad Process Image | CriticalIoc if running, else High | `confirmed: exact image match + running` / `validated: at rest` |
| C2 Endpoint Match | CriticalIoc if ESTABLISHED, else High | `confirmed: ESTABLISHED socket` / `validated: connection attempt, far end not proven` |
| Active FDE, On-Disk FDE, Running Encryptor | CriticalFde | `confirmed: OS status or signature read directly` |
| EFS file, Encrypted Archive | High | `confirmed: flag or header read from the file` |
| Encrypted Container (corroborated) | High | `validated: signature plus tool history` |
| Potential Encrypted Container | Medium (ceiling for a heuristic) | `plausible: entropy heuristic only` |

These analyzers already tier by evidence (confirmed state High or Critical, heuristic Medium, `signals >= 2`), so the rule here is "a heuristic never exceeds Medium". The stamp is added in `AnalysisPostPass` (`HitRater.Stamp`) and never changes a severity.

## 11.8 What this cannot do, and how the verdict stays safe

- The triage verdict does not read PII or keyword severity. It scores distinct indicators from its own predicates (`CorrelationVerdict`: `fin-number` needs `checksumValid` and a user document, `keyword` needs typed or user-file text), capped per lens. Raising or lowering a hit's severity cannot change the score. `CriticalIoc` (read directly) is untouched.
- Correlation reads severity in two places: `HighPlus` (a High constituent keeps a finding High) and `Sig.Analyzer` (a Medium-or-above hit becomes a signal). More High hits can raise a correlated finding's tier (measured below) but never its count or the verdict.
- Ceilings, stated not hidden: the TLD and calling-code sets are hand-listed subsets; a fictional number outside the checked ranges still passes as Plausible; context words are English plus the existing transliterations; checksum confidence says well-formed, not that the value belongs to the suspect.

## 11.9 Replay (re-analysis without re-collecting)

`HitSeverityReplayTests` re-rates the saved PII, keyword and regex hits of a `facts.json` from their stored fields (value, context snippet, path) with the current rules, then replays `AnalysisPostPass` on both versions and prints the distribution and verdict. Env: `FS_HITRATE_FACTS`, `FS_HITRATE_OUT`, `FS_HITRATE_OS` (`MacOS` or `Windows`), optional `FS_HITRATE_KIND`. It uses the 160-char saved snippet as context, so a label word more than 80 characters from a value is invisible to it; a live re-scan sees the whole field.

### Replay results (2026-11-12, `HitSeverityReplayTests`, current rules; raw output in `/Volumes/exFAT/ForenSight-runs/2026-11-12-hit-severity/<name>/rerate.txt`)

| Dataset | Hit type | Before (L/M/H) | After (L/M/H) | Verdict before / after |
|---|---|---|---|---|
| Windows seeded VM (`reports/p2-sweep/VM-run2`) | PII | 2 / 295 / 178 | 281 / 129 / 65 | SEIZE 77 / SEIZE 77 |
| | Keyword | 0 / 56 / 0 | 0 / 10 / 46 | |
| | Regex | 0 / 8 / 0 | 8 / 0 / 0 | |
| Real laptop (`reports/p2-sweep/LAPTOP`) | PII | 208 / 281 / 8 | 497 / 0 / 0 | LOW 0 / LOW 0 |
| | Regex | 0 / 1 / 2 | 3 / 0 / 0 | |
| 2026-11-05 mac sweep (carries the seeded test corpus, not a clean laptop) | PII | 890 / 9050 / 3763 | 12615 / 1031 / 57 | SEIZE 48 / SEIZE 48 |
| | Keyword | 0 / 463 / 0 | 135 / 126 / 202 | |
| | Regex | 0 / 477 / 96 | 516 / 47 / 10 | |
| Linux VM (`p5/vmout/FINAL`) | PII | 1 / 504 / 321 | 450 / 252 / 124 | SEIZE 62 / SEIZE 62 |
| 2026-11-10 mac ladder2 | PII | 5701 / 133 / 6 | 5169 / 615 / 56 | REVIEW 40 / REVIEW 40 |

Calibration holds: the seeded Windows VM reads SEIZE and the real laptop reads LOW PRIORITY, both unchanged (the verdict does not read hit severity, section 11.8).

Correlation tiers (Low / Medium / High): Windows VM 1/23/8 to 1/20/11 (3 findings gain High); Linux VM 1/18/3 to 1/12/9 (6 cloud-sync "flagged file" findings gain High, all on seeded files with confirmed financial hits); mac 2026-11-05 1/49/0 to 1/13/0 and p5 mac 1/48/1 to 1/11/1 (Medium findings fall away because the Medium hits that fed them dropped to Low, no High change); laptop unchanged at 1/0/0. No finding count or verdict moved up.

**Operator decision (2026-11-12):** all five calibration choices above were accepted as written: contact capped at Medium, PII never Critical, confirmed Aadhaar/PAN may reach High, financial hits need a label word for High, 3+ distinct keyword terms lift a tier.
