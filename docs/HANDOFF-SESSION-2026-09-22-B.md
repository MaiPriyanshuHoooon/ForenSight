# Handoff — 2026-09-22 (session B). macOS Phase M: M5 and M7 complete, M6 partially.

Committed and pushed: `cc9b5f4` (M2-5 code), `d4964b5` (M7 docs). Working tree clean apart from the
four untracked `.docx` proposals that predate both sessions.

**Read `docs/NOISE-PROGRAMME-PHASES.md` §"Phase M" first — it is the live state.** Full M2-5 working
is `docs/ANALYSIS-MACOS-NOISE-M2.md` §M2-5.

---

## Where the programme is

| phase | state |
|---|---|
| M0-R · M1 · M2 · M3 · M4 | ✅ (previous session) |
| **M5** | ✅ **all five items built** — M2-5 landed this session |
| **M6** | ⚠️ **three of six host-verified. One elevated sweep closes the rest.** |
| **M7** | ✅ **doc pass done** — and it found four stale claims, not the one on the list |

**One thing only is outstanding for macOS: an ELEVATED sweep for the two FSEvents rules.**

---

## ⚠️ START HERE — the one command left, and how to read its result

```bash
RUN=M6C CASE=2026-MAC-M6C sudo -E "/Users/priyanshu/Desktop/Forensic Tool/ForenSight/tools/run-m0r.sh"
```

**The M6B sweep this session ran UNELEVATED** — the session could not supply a sudo password. It
completed cleanly (exit 0, 38,377 facts, 9,789 hits, 30 min) and verified three items, but
`/System/Volumes/Data/.fseventsd` needs root, so **`macOS FSEvents` collapsed 11,585 → 132 rows.**

**Read the result with this rule, because it is the exact trap the Real-Host Verification Gate
exists for:**

> `vm-results` FSEvents rows read **0** on M6B. That is the expected result for M2-1 working. It is
> also precisely what a collector that reached no data produces. **A 0 means nothing unless FSEvents
> itself is back in the thousands.** Check the FSEvents total FIRST; only then read the rule's count.

| item | expect on M6C |
|---|---|
| **M2-1** (FSEvents own report output) | FSEvents total ~11,500, and `vm-results` rows ~**0** within it |
| **M2-2** (Office `SolutionPackages`) | its 4 FSEvents rows → **0** |
| **M-FINDING-1** | **will not be exercised** — `/Volumes/Macintosh HD` is a symlink to `/` and the content walk skips reparse points, so the double-walk cannot occur. Say so; do not report it verified |

Survival gate on M6C, exact to the row: **contacts 353 · calendar 204 · notes 17.**
Compare against `/Volumes/APFS/forensight-m0/M6B/2026-MAC-M6B` (this session's 38,377-fact exhibit)
and `/Volumes/APFS/forensight-m0/M0R-TARGET-ROOT/2026-MAC-M0R` (51,299, elevated).

---

## What was verified this session

| item | verdict | evidence |
|---|---|---|
| **M2-5** | ✅ VERIFIED | every projected count landed EXACTLY; survival gate exact on two independent runs; all 11 new columns confirmed inside the report's gzip+base64 payload |
| **M2-4** | ✅ VERIFIED in a full sweep (was isolation only) | Spotlight 1,984 → 673; both excluded content types 0 |
| **M-FINDING-4** | ✅ VERIFIED | 297 Solana hits, **220 High / 77 Medium** — the two-slot split is live. `EPjFWdd5…` present, and so is `A9mUU4qv…`, the off-curve Wormhole PDA that curve-as-admission would have deleted. High-severity PII 2,496 → 2,483 |
| **M2-1 · M2-2** | ❌ still unverified | see above — confounded by elevation, not by the rules |
| **M-FINDING-1** | ❌ not exercised | unchanged; cannot be on this host |

---

## M2-5 — what shipped, and why it is not what was proposed

**The proposal's own headline figure was stale.** "4.96 MB across 1,870 rows" was measured before
M2-4 shipped; M2-4 removes 1,313 of those rows. The real target was **812,523 chars across 671
rows**, i.e. 84% was already gone — the long tail was System Settings' localized keyword dictionary
and duetexpertd's menu payload, both inside rows M2-4 drops.

**The proposal said "promote three keys, drop the rest". That would have buried the evidence.** 83%
of surviving rows are the user's own contacts (353) and calendar events (204), and their whole
payload — name, phone number, nickname, appointment start/end/calendar — was inside the dump.
Promoting only title/displayName/keywords promotes the labels and leaves every phone number in the
string.

**Eleven columns, verified on the host to the number:** `title` 613/671 (91%) ·
`content_created_utc` 373 · `contact_alternate_names` 353 · `contact_phone_numbers` 345 ·
`event_start_utc`/`event_end_utc`/`event_calendar` 204 each · `description` 38 · `keywords` 6 ·
`contact_organizations` 3 · `contact_email_addresses` 1. Result: **-37.4%, mean 1,210 → 756.**

### Three rules measurement rejected — two of them mine, mid-build

1. **A blanket `(binary value)` marker for hex blobs.** 26 of 77 blob values on this host are >85%
   printable and two carry real evidence. Ships printable-run extraction (`strings(1)`), which works
   on the 128-byte truncated head where a plist parser cannot. Proven non-vacuous: 25 rows carry
   recovered text, e.g. `${operation} Wi-Fi`.
2. **Dropping `kMDItemAppEntityTitle` as an exact duplicate.** Identical on **359/359** rows carrying
   both — measured on the intersection, ruled on the union. It is a `title` fallback now.
3. **First-match-wins promotion.** An empty `kMDItemDescription` shadowed a populated
   `_kMDItemSnippet`. One guard, all 14 sources.

### And the sweep caught a fourth, which review had not

The empty-value guard left **35 bare `key=` pairs** in `other_properties`. Measured, those three
promoted sources were **the only empty-valued pairs in the entire artifact** — every one existed
because promotion had declined it. Fixed and re-verified on the host: **0 of 10,526 pairs.**

### A claim of mine that was overstated 218× and corrected before the commit

I wrote that dropping `kMDItemAppEntityTitle` "would lose 218 rows' only title". Those 218 rows carry
`kMDItemTitle`, which is promoted anyway — it is the only title on **exactly one row**. The fallback
still earns its place (one real row, zero cost); the claim did not. Corrected in code comments, tests
and all three docs. Same shape as the previous session's `entityType=CRYPTO` 7× correction.

---

## M7 — the doc pass found four stale claims, not the one on the list

1. **NSRL: coverage is not suppression.** `PRIORITY-BUILD.md` and `CAPABILITY-GAPS.md` reported
   COVERAGE (33.0% of `System32`, 61.4% of `/usr/lib`) where a reader takes it for the tool's effect
   (0.37%). The two differ by roughly two orders of magnitude — 61.4% vs 0.37% is 166x, 33.0% vs 0.37% is 89x, and nothing said the two were different quantities. This was the one item
   on the list. **Fixed.**
2. **Spotlight paths and liveness were documented as IMPOSSIBLE in five places and have worked since
   2026-09-13.** `FEATURES-LAB-MODE.md`, `FEATURE-MATRIX.md`, `CAPABILITY-GAPS.md`, `WHATS-LEFT.md`,
   `PRIORITY-BUILD.md` **and the shipped `docs/site/forensight-guide.html`** all still cited "0 of
   100,006 parent ids matched". **The product was under-claiming a capability it has, in the guide a
   user reads.** All six corrected.
3. `MACOS-VM-PROGRESS.md`'s open `other_properties` item — closed by M2-5.
4. `MODULE-INTELLIGENCE-PASS.md`'s "Phase 3 — macOS / Not started" stub — flagged stale (the table
   under it is Linux's, so it is not simply deletable).

### The lesson recorded with #2, because it is the transferable part

> Two independent measurements, on two different real hosts, at two different times, **AGREED** — and
> the conclusion drawn from them was still false, because both were reading the same mis-parsed
> bytes. **Agreement between measurements of the same DERIVED field is not corroboration.** What
> caught it was comparison against EXTERNAL ground truth: a filesystem whose paths were known before
> the tool ran. `PLAN-SYSTEM-NOISE-FILTERING.md`'s DECLINE is marked *overtaken* rather than
> rewritten, so the reasoning stays visible.

---

## Still open, not macOS

- `license-pubkey.bin` is the DEV placeholder — **nothing publishes** until that is resolved.
- `docs/PLAN-CARVING-OPTIMISATION.md` is planned and **deliberately deferred — do not touch carving.**
- Do **not** clean `C:\ForenSight` on the Windows laptop.

## Open questions carried forward, not answered

- **`MAC_ADDRESS` went 23 → 1,386** on the whole-disk sweep, all from `text_content`, all correctly
  Medium. One is a DAW preset list; one is a real MAC the user typed into a shell transcript, which is
  arguably a correct hit. **Should `text_content` be eligible for network-identifier patterns at all?**
- **Spotlight `kMDItemAccountHandles`** mixes real phone numbers with localized UI strings, so it has
  no single meaning to name a column after. Left visible and unclaimed rather than guessed at.
- **Why was M6B 5× slower than M0-R?** 20,140 documents in ~30 min unelevated vs 20,137 in 13 min
  elevated. Most likely permission-denied retries in the content walk. Not investigated; if M6C is
  fast again, that confirms it and it is a non-issue.

## Suite and build

`dotnet build ForenSight.sln -c Release` clean. **Suite 3,423 passed / 0 failed** (baseline 3,403;
+20 from `SpotlightOtherPropertiesTests` (17) and the three §10.7 assertions M2-5 relocated).
`FactStoreBatchInsertTests.A_live_poll_is_served_while_AddRange_is_still_writing` failed **once**
under parallel load and passes in isolation — flaky, unrelated, not introduced here.
