# Build Plan — NSRL Known-Good at Scale + YARA Content Tier

> **Type:** Build plan inside an already-approved remit (Gateway #4, `docs/decisions/keyword-hash.md`,
> approved 2026-07-18). No new Gateway Review — §4A ("hash-first, YARA-last") and §5 #7 (tiered
> hashset store) already cover this. This document answers CAPABILITY-GAPS.md P1 / PRIORITY-BUILD.md
> X1: how to actually provision, size, and verify NSRL at scale, and how it interacts with the
> already-Lab-gated YARA tier.
> **Status note:** CAPABILITY-GAPS.md marks P1 "⛔ PARKED by user directive, 2026-08-07 — do not
> start without an explicit go-ahead." This document is the plan requested; **Phase 1 (the actual
> NSRL download + provisioning run) should not start until that parked status is explicitly lifted**,
> independent of this plan's existence.

---

## 1. What already exists and works (verified by reading source, not assumed)

This is materially further along than CAPABILITY-GAPS.md's "H1 mmap store" framing suggests — the
mmap store is not a future step, it is shipped and wired in today.

| Piece | File | State |
|---|---|---|
| `.hashidx` binary format (`FSHIDX01`, 32B header, sorted fixed-width records) | `src/ForenSight.Modules/analyzers/HashSetStore.cs:145-259` (`MappedFileHashSetStore`) | **Built.** Read-only `MemoryMappedFile.CreateFromFile`, explicit little-endian header, binary search, rejects malformed/truncated files rather than misreading them. |
| Wiring into the hash-matching pipeline | `src/ForenSight.Modules/analyzers/HashMatcher.cs:39-75` (`HashMatcher.Load`) | **Built.** Scans `hashsets/known-good/*.hashidx` and `hashsets/known-bad/*.hashidx`, calls `MappedFileHashSetStore.TryOpen`, folds a hit into the same known-good/known-bad lists the text-loader tier uses. `known-good/` **does not exist on disk today** — this is the actual gap, not the code. |
| Known-good-first precedence, cross-algorithm conflict handling (A2) | `HashMatcher.cs:96-140` | **Built and locked** (gateway §5 #12). |
| Ignore-then-Alert funnel wiring | `src/ForenSight.Modules/analyzers/KeywordHashAnalyzerModule.cs:83-118` | **Built.** Suppression checked before known-bad; unresolved residue only becomes a YARA candidate. |
| YARA CLI shell-out, arg-array, process isolation | `src/ForenSight.Modules/analyzers/YaraRunner.cs` | **Built.** Degrades to zero hits, footprint-logged, on any missing binary/rules/timeout/`Win32Exception`. |
| YARA is Lab-gated | `KeywordHashAnalyzerModule.cs:153-165` | **Built and already correct** — `if (yaraCandidates.Count > 0 && !context.LabMode)` skips with a disclosed reason; NSRL/known-bad hash matching has no such gate, i.e. **NSRL already runs in Live today**, code-side. |
| RDSv3 SQLite → `.hashidx` streaming extractor | `tools/provision-sidecar.py:122-188` (`build_hashidx`, `provision_nsrl`) | **Written, never run.** Streams `SELECT DISTINCT sha256 FROM FILE` in 200K-row batches so the 72.9M-row set never becomes a single Python list; sorts and writes the `.hashidx` at HQ. |
| known-bad denylist | `sidecar/hashsets/known-bad/abusech-malwarebazaar-sha256.txt` | **Provisioned** — 69 MB, 1,115,916 hashes (CAPABILITY-GAPS.md P1). |
| known-good | `sidecar/hashsets/known-good/` | **Does not exist.** This is the entire measured gap for X1. |
| YARA Forge rules | `sidecar/yara-rules/yara-forge-core.yar` | **Provisioned** — 7.4 MB. |
| `yara`/`yara-x` binary | `sidecar/yara/` (per `SidecarPaths.YaraBinaryDir`) | **Does not exist for any OS.** Full gap for the YARA tier. |

**Conclusion:** X1's "build" is not new C#. It is: run `provision_nsrl()` against a real NSRL SQLite,
drop the resulting `.hashidx` in `sidecar/hashsets/known-good/`, and prove on a real host that
`HashMatcher.Load` actually opens it and suppresses. The YARA tier additionally needs a vendored
per-OS binary, which does not exist and is a separate, smaller provisioning task.

---

## 2. The measured gap

- `HashsetLoader` (text/CSV tier) caps at 5,000,000 entries / 256 MB **per file** — RDS Modern
  Minimal is **14.6× over** the entry cap alone. It was never meant to serve this; `.hashidx` was
  built specifically to bypass it, and does.
- `known-good/` has zero files, so `HashMatcher.HasAnySets` for known-good is always false today —
  every scan runs with **zero known-good suppression**, silently (not a bug: `AnySetLoaded`/
  `HasAnySets` correctly report "no set loaded," but the practical effect is that ForenSight ships
  today with the known-bad tier only, which is half of gateway §4A's funnel).
- No `yara`/`yara-x` binary is shipped for any of the three RIDs (`win-x64`, `osx-arm64`/`osx-x64`,
  `linux-x64`), so the YARA tier is a permanent, disclosed no-op regardless of Lab Mode.
- **New finding from reading the loader path, not in CAPABILITY-GAPS.md:** `SidecarPaths.DisclosureLoad`
  (`SidecarPaths.cs:53-66`) re-hashes the **entire** loaded file with `SHA256.HashData(stream)` on
  **every scan**, to produce the chain-of-custody disclosure line. For a 69 MB known-bad file this is
  free. For a 2.33 GB known-good `.hashidx` it is not — see §4 sizing and §7 Phase 3.

---

## 3. Research findings

### 3.1 NSRL RDS — current reality (2026)

NIST publishes RDSv3 in **SQLite only** now — "The NSRL has completed the transition away from the
RDS 2.XX text file format, and will only be publishing the RDSv3 SQLite database format moving
forward," with a `RDSv3_to_RDSv2_text_files.pdf` conversion note for anyone who still wants text,
confirming there is no first-party hash-only CSV distribution any more.
[NIST — Current RDS Hash Sets](https://www.nist.gov/itl/csd/secure-systems-and-applications/national-software-reference-library-nsrl/nsrl-download-0)

- **Current release:** RDS 2026.06.1 (June 1, 2026), on a **quarterly cadence** (2026.06.1 →
  2026.03.1 → 2025.12.1 → 2025.09.1 → 2025.06.1) — the program is active and funded, not stale.
  [NIST — Current RDS Hash Sets](https://www.nist.gov/itl/ssd/software-quality-group/national-software-reference-library-nsrl/nsrl-download/current-rds)
- **Sets published:** Modern (full + **minimal**), Legacy (full + minimal), Android (full + minimal),
  iOS (full + minimal). "Modern Minimal" — what this repo already targets — exists specifically
  because of user demand to shrink the distribution to old-RDS-2.XX-equivalent content (i.e. just the
  distinct hash rows, not every file-observation metadata row).
  [NIST — Current RDS Hash Sets](https://www.nist.gov/itl/csd/secure-systems-and-applications/national-software-reference-library-nsrl/nsrl-download-0)
- **Exact row count:** the download page defers exact sizes to the per-release `README.txt` and does
  not expose them to an automated fetch; this plan could not independently re-confirm the
  **72,877,109** distinct-SHA-256 figure this repo's own gateway/priority docs already cite for RDS
  2026.06.1 Modern Minimal. **Treat that number as unverified until Phase 1 re-derives it from the
  actual downloaded SQLite** (`SELECT COUNT(DISTINCT sha256) FROM FILE`) — `provision_nsrl()` already
  prints the running distinct count live, so this is a byproduct of running it, not extra work.
- **Full Modern download is large regardless of Minimal's exact figure** — one third-party account
  put the *full* (non-minimal) Modern archive at ~124 GB compressed / ~425 GB inflated SQLite;
  Modern Minimal itself was separately described (2022-era figure) at "about 90 GB" uncompressed.
  [OffSeq — zero-copy SQLite carver for NIST's 425GB NSRL database](https://radar.offseq.com/threat/engineering-a-zero-copy-sqlite-carver-for-nists-425gb-nsrl-database-on-free-tier-ci-and-the-two-50364341605e68bf)
  **This is why `build_hashidx`/`provision_nsrl` streaming in 200K-row batches (never materializing
  the SQLite as a Python list) is the right shape already chosen** — the *download+extract* side is
  tens-of-GB regardless of exact figure; only the *distilled* `.hashidx` (distinct SHA-256 bytes
  only, no path/product/OS metadata) is small enough to ship.
- **Licence:** NSRL is a U.S. Government work — public domain, redistributable. This repo's own
  gateway doc already states this correctly (§4B); nothing new to verify here.

### 3.2 CIRCL hashlookup Bloom filter — complement or alternative?

CIRCL (Luxembourg's CERT) publishes a downloadable **Bloom filter**, not raw hashes, specifically for
offline consumption:

- **Size:** ~700 MB, updated monthly.
- **Content:** SHA-1 values (not SHA-256) covering **all NSRL RDS sets** (current/modern/android/
  iOS/legacy, plus an internal SHA-256 mapping) **plus** common Windows 10/11 builds, several Linux
  distros, CDNJS, and the Snap public repository — i.e. a broader known-good corpus than raw NSRL
  alone.
- **Measured parameters (published):** capacity 296,893,697 / elements present 296,890,922 / false
  positive probability **1.00×10⁻⁴** / 5,691,486,835 bits / 14 hash functions. Consumed via the DCSO
  `bloom` CLI/library, `pyhashlookup`, and `hashlookup-forensic-analyser`.
  [CIRCL — hashlookup](https://www.circl.lu/services/hashlookup/)

**Assessment:** CIRCL's filter is a genuinely useful **complement**, not a substitute, for two
reasons that both matter to this tool specifically:
1. It is **SHA-1**, and this codebase's hash pipeline is MD5/SHA256 only by design (gateway §10.1
   scope) — consuming it would mean adding a third hash algorithm end-to-end (collector computation,
   fact schema, `HashMatcher`) for one dataset, a real cost this plan does not recommend paying now.
2. It is **Bloom-only, no exact records, and no per-entry attribution** — a hit says "probably in
   the corpus," never *which* NSRL/Windows-build/Linux-distro file it is. That is a forensic
   defensibility regression from what `MappedFileHashSetStore` already gives (`SetName` per finding,
   per §5 #12's conflict-annotation design, all built on named per-set entries).

Recommendation: **not adopted this round.** It is the right shape to revisit if/when the SHA-1
question gets a real answer (a full second hash pipeline is its own decision, not a rider on X1).
It is, however, useful precedent for §5's search-algorithm decision below — it is the field's proof
that a Bloom filter is the standard way to make an NSRL-scale set field-portable.

### 3.3 What tier-one/lab tools store on disk for NSRL-scale lookup

- **FTK KFF** stores hashes as **library indexes** local to the KFF Server — "a dedicated index for
  the hashes imported from the NSRL library," separate indexes per source, imported from `.tsv/.csv/
  .hke/.hdi/.hdb/.hash/.nsrl/.db/.kff`. This is the tagged-multi-index model this repo's `LoadedHashset`
  (`{name, kind, algo, defaultSeverity}`) already mirrors.
  [Exterro — KFF Installation Guide](https://d1kpmuwb7gvu1i.cloudfront.net/8.x/8.0.0/Doc/Exterro-Known_File_Filter-KFF-Installation_Guide.pdf)
- **Autopsy/Sleuth Kit** ships two on-disk shapes: an **index-only `.idx`** format (Sleuth Kit's own
  sorted-index generator, built once from the NSRL text/DB source) and a **SQLite `.kdb`** for
  operator-created sets. The `.idx` path is functionally the same idea as this repo's `.hashidx`:
  pre-sort once offline, then do fast lookups against a static on-disk index rather than a live RAM
  set. [Autopsy — Hash Lookup Module docs](https://www.sleuthkit.org/autopsy/docs/user-docs/4.6.0/hash_db_page.html)
- **Neither tool loads NSRL into RAM.** CAPABILITY-GAPS.md's claim ("FTK's KFF, X-Ways, Autopsy and
  EnCase all consume NSRL, and none of them load it into RAM — they all use an indexed on-disk
  format") is confirmed by both sources above, not contradicted.
- **Magnet OUTRIDER specifically does not appear to consume NSRL known-good at all.** OUTRIDER's
  documented hash tier is **MD5 + MAG24 against VICS/CAID** (LE known-bad CSAM sets) — a
  known-*bad*-only, on-scene-speed design; NSRL/de-NISTing shows up in Magnet's **AXIOM** (the lab
  product), not OUTRIDER.
  [Magnet Forensics — MAG24 hashing and matching in OUTRIDER](https://www.magnetforensics.com/blog/mag24-hashing-and-matching-for-triage-with-vics-and-caid-in-magnet-outrider/)
  **This is an honest gap in the cross-reference, not a reason to change course** — see §6's Live-vs-
  Lab discussion for why this repo's choice to run NSRL in Live still holds despite OUTRIDER itself
  not doing it.

### 3.4 YARA today: `yara-x` vs libyara 4.x

- YARA's own creator declared classic (C/`libyara`) YARA in **maintenance mode only** as of 2024 —
  "don't expect new large features or modules" — with all new development going into **YARA-X**, a
  Rust rewrite, aiming for ~99% rule-level compatibility.
  [VirusTotal blog — "YARA is dead, long live YARA-X"](https://blog.virustotal.com/2024/05/yara-is-dead-long-live-yara-x.html)
- **YARA-X reached stable 1.0 in June 2025** and is the actively developed, recommended choice today.
  Current latest tag: **v1.19.0**.
  [Andrea Fortuna — Threat hunting with YARA-X](https://andreafortuna.org/2026/04/22/threat-hunting-yara-x/)
- **Static, self-contained per-OS CLI binaries are published directly by VirusTotal** — no build
  step required, which is a materially better fit for this tool's per-RID sidecar model than the
  original plan's "compile per RID yourself" note in `provision-sidecar.py`'s docstring:
  - `yara-x-v1.19.0-x86_64-pc-windows-msvc.zip` → `win-x64`
  - `yara-x-v1.19.0-x86_64-apple-darwin.tar.gz` → `osx-x64`
  - `yara-x-v1.19.0-aarch64-apple-darwin.tar.gz` → `osx-arm64`
  - `yara-x-v1.19.0-x86_64-unknown-linux-gnu.tar.gz` → `linux-x64`
  - (an `aarch64-unknown-linux-gnu` build also ships, unused by this repo's RID matrix)
  [GitHub API — VirusTotal/yara-x latest release assets](https://api.github.com/repos/VirusTotal/yara-x/releases/latest)
- **CLI shape / output-format risk to `YaraRunner.ParseOutput`:** `yara-x scan` supports `--recursive`
  (classic `-r`), `--print-meta`/`-m` (classic `-m`), and **`--output-format {text,ndjson,json}`**
  (text is default). This plan could not confirm byte-for-byte that yara-x's default *text* line
  shape is identical to classic yara's `rule [meta] path` — the docs describe the flags but not a
  worked example. [YARA-X — CLI Commands](https://virustotal.github.io/yara-x/docs/cli/commands/)
  **Given that risk, `--output-format ndjson` is very likely the better integration target than
  reusing `YaraRunner`'s current regex against text output** — ndjson gives one JSON object per hit
  with an explicit `path` field, which is immune to the exact whitespace/bracket shape a regex has to
  guess at, and it structurally closes M1 (the `\n`-in-filename spoofing gap already recorded in
  gateway §6) for free, since a JSON string field cannot inject a fake second output line the way a
  crafted filename can inject a fake text line. **This means `YaraRunner` needs a real code change
  (a new `ParseNdjsonOutput`, or at minimum a live-verified confirmation that text output is
  unchanged) before the YARA binary is wired in — not a drop-in binary swap.**
- **Licence:** YARA-X is Apache-2.0 (classic YARA/libyara is BSD-3-Clause, as this repo's gateway
  already states) — both are commercially redistributable; Apache-2.0 additionally carries an
  explicit patent grant, a strict improvement for a shipped product.
- **YARA Forge current release:** tag **20260628**. The **core** package (the one already vendored)
  currently reports **7,164 rules** after filtering, with per-rule licences **preserved from source**
  — e.g. Elastic-licensed rules are explicitly "disabled due to license restrictions" during curation,
  confirming the gateway's existing "per-source attribution, verified at build" posture is the right
  one, not something this round needs to redo.
  [YARA Forge](https://yarahq.github.io/) · [YARAHQ/yara-forge releases](https://github.com/YARAHQ/yara-forge/releases)

---

## 4. Sizing + compression decision

**Raw index arithmetic (n = 72,877,109 SHA-256, pending Phase-1 re-derivation per §3.1):**

```
32-byte header + n × 32 bytes  =  32 + 72,877,109 × 32
                                =  32 + 2,332,067,488
                                =  2,332,067,520 bytes
                                ≈  2.33 GB
```

This matches the figure already used in this repo's docs — consistent, not new.

**Download → extract → ship chain, stated honestly:** the NIST-side download/extract is tens of GB
regardless of exact minimal-set size (§3.1) — that cost is paid **once, at HQ, offline**, never
on-scene, and `provision_nsrl()` already streams it so it never fully materializes in Python memory.
The number that actually matters for the USB budget is the **shipped** artifact: 2.33 GB.

**Is 2.33 GB acceptable on the tool USB? Yes, without qualification.** Forensic field kits ship on
64 GB–1 TB media as a matter of course (a USB stick under 32 GB is no longer commercially typical);
2.33 GB is under 4% of even a conservative 64 GB drive, alongside a 69 MB known-bad set and a 7.4 MB
rules file. There is no capacity pressure here — the only pressure is compression's *own* cost
(honest FP risk), addressed next.

**Compression options, evaluated:**

| Option | Shipped size | Arithmetic | Forensic verdict |
|---|---|---|---|
| **(a) Raw, full 32-byte records** | 2.33 GB | — | **Exact match. Zero false-suppression risk by construction.** |
| (b) 12-byte prefix | 72,877,109 × 12 + 32B ≈ **875 MB** | FP ≈ n / 2⁹⁶ = 72,877,109 / 7.9228×10²⁸ ≈ **9.2×10⁻²²** | Cryptographically negligible, but see verdict below. |
| (b) 8-byte prefix | 72,877,109 × 8 + 32B ≈ **583 MB** | FP ≈ n / 2⁶⁴ = 72,877,109 / 1.8447×10¹⁹ ≈ **3.95×10⁻¹²** (~1 in 253 billion) | Still cryptographically negligible, but see verdict below. |
| (b) 4-byte prefix (for contrast, not proposed) | ≈ 292 MB | FP ≈ n / 2³² = 72,877,109 / 4.295×10⁹ ≈ **1.7×10⁻²** | **Unacceptable** — ~1.7% chance any given lookup falsely suppresses. Included only to show where truncation actually breaks. |
| (c) Bloom filter only, no records | ~87 MB at 1% FP (as given); tunable down to ~393 MB at 1×10⁻⁹ FP (`m = -n·ln(p)/ln(2)²`) | FP is the *design* parameter, not a derived negligible tail — 1% FP = **1 in 100** false suppressions | **Rejected outright** — see below. |
| (d) Smaller NSRL subset | n/a | — | Not applicable — Modern Minimal is already NIST's smallest official set; a further custom cherry-pick has no citable provenance an examiner can point to in court. |

**Decision: (a), ship raw, full 32-byte records. No truncation.**

The arithmetic for (b) looks tempting — even 8-byte truncation is astronomically unlikely to cause a
real collision. But the framing in the task brief is the correct one to hold onto: a known-good false
positive here means **suppressing evidence that should have been reviewed**, not a cache miss. There
is no capacity reason to accept *any* non-zero risk of that when the zero-risk option costs under
$0.05 of USB flash at retail (~2.3 GB out of a multi-hundred-GB drive) and the existing `.hashidx`
format already stores full-width records with no code change required. Truncation would also require
a format change — `MappedFileHashSetStore.TryOpen` currently only accepts `width ∈ {16, 32}` (§
`HashSetStore.cs:198`) — spending engineering effort to *add* a new, riskier width when the
zero-effort, zero-risk option is "ship what the format already supports" is exactly backwards.

**Option (c) is rejected, not merely deprioritized.** A Bloom filter's false-positive rate is a
first-class *design parameter*, not a vanishing tail the way byte-truncation's birthday-bound is —
at the stated 1% FP, roughly 1 in 100 candidate files would be silently and wrongly suppressed, and
unlike (a) or (b) there is no way to name *which* NSRL entry it "matched" for the report (Bloom
membership carries no identity). This also loses the per-set `SetName` attribution the current
`HashMatcher`/`LoadedHashset` design already relies on for every other tier. Tuning the FP rate down
to something forensically comparable to (b)'s 8-byte-prefix bound (~10⁻¹²) pushes the Bloom filter to
~700+ MB — larger than the 8-byte-prefix option while still carrying strictly worse properties (no
exact confirmation, no attribution). There is no FP/size point where Bloom-only beats raw-record
truncation on this axis, so it is not a real contender for *storage*. It remains a real contender for
*search acceleration in front of the raw index* — a different question, addressed in §5.

---

## 5. Search-algorithm decision

**Current state:** `MappedFileHashSetStore.Contains` does plain binary search, ~⌈log₂(72,877,109)⌉ =
**27 probes** worst case, no Bloom filter in front (unlike the anonymous-mapped tier, which has one).
A `ponytail:` comment at `HashSetStore.cs:236` already flags the two candidate upgrades: a Bloom
filter, or a 64K-slot first-two-bytes offset table (~256 KB) cutting ~27 probes to ~10.

**Direct answer to "at what volume does a Bloom filter pay off, given page-cache locality":** the
premise needs a correction before the threshold makes sense. Binary-search page-cache locality is
real for the **top handful of levels only**, and only after enough queries have visited them —
the root and second-level nodes are the same for every query (so they warm after single-digit-count
queries), but by level 10 there are up to 2¹⁰ = 1,024 *distinct* candidate offsets, spread across
roughly 72,877,109 × 32 / 4,096 ≈ **569,353 distinct 4 KB pages** in the mapped file. A session needs
on the order of *thousands* of lookups before level 10 is reliably warm, not merely "the upper ~10
levels are hot" as a given. Below that query count, most probes — including the early, supposedly-hot
ones on a cold-started process — are genuine random reads against USB-class media.

That reframes the real threshold: it isn't about warming the tree, it's about **how many lookups this
tier actually receives**, because every one of those genuine misses (which, per §6, is the majority
case for the residue that reaches YARA) pays the full ~27-probe cost with no shortcut. At a
conservative 0.15–1 ms per cold random 4 KB read on USB 3.x flash, 27 probes cost roughly 4–27 ms per
**definite miss** (binary search must exhaust the range to prove absence). At the "a few hundred
lookups per scan" volume the existing `ponytail:` comment assumes (a scope built for the *known-bad*
tier alone, before NSRL suppression existed), that is at most a few seconds — not worth building
anything for, and the existing comment's conclusion was correct **for that scope**.

**But adding NSRL changes the scope, not just the dataset.** `HashMatcher.Match` evaluates
known-good **and** known-bad for every hashed fact (§5 #12, A2) — so the moment `known-good/` is
populated, every file that previously only paid the known-bad lookup now also pays a known-good
lookup, and Gateway #3's category-matched candidate set (installed binaries, executables, scripts —
not "a few hundred," realistically low-thousands to tens-of-thousands on a populated Windows volume:
`System32` alone commonly holds several thousand PE files) is the honest new lookup volume. At
10,000 lookups × even the cheaper 10-probe offset-table path, that is still 10,000 × ~4–10 probes'
worth of I/O — seconds, not the sub-second the original comment assumed.

**Recommendation: build the 64K-slot first-two-bytes offset table now; defer the Bloom filter.**

- The offset table is **built once, offline, in `build_hashidx`** (a `provision-sidecar.py` change,
  not a hot-path cost) and shipped inside the `.hashidx` file as a new header section — ~256 KB,
  fixed, zero runtime construction cost, zero extra RAM beyond the mapped bytes themselves. It cuts
  27 probes to ~10 for **every** lookup, hit or miss, with no new dependency and no load-time
  penalty. This is the "shortest diff that actually moves the number" answer, and it is already the
  lower-risk of the two options the code itself flagged.
- The Bloom filter's real advantage — eliminating I/O entirely for the miss-dominant case — is
  larger in principle (misses do zero probes instead of ~10), but the brief's own caveat is the
  reason to defer it: at 72.9M entries and 1% FP it is **~87 MB of RAM that must be built at load
  time unless precomputed and shipped**, and "precomputed and shipped" means extending the
  `.hashidx` format a second time, plus keeping the Python provisioner's Bloom construction bit-for-
  bit identical to the C# reader's (a real correctness surface — two independent implementations of
  the same hash-to-bit-index math, versus the offset table's simple, easy-to-verify-by-construction
  binary ranges).
- **This is a "build cheap now, escalate if measured" call, not a rejection.** Phase 4's real-host
  run should log wall-clock time spent in `MappedFileHashSetStore.Contains` across a real scan. If
  that number is materially eating into the "500 GB in minutes" budget *after* the offset table
  ships, the Bloom filter is the next lever to pull — shipped precomputed from day one of that follow-
  up, per the brief's own framing, not built at load.

**Format consequence:** this requires bumping the magic from `FSHIDX01` to `FSHIDX02` (per the
existing comment at `HashSetStore.cs:147-148`: "Bump the version on any layout change so an old index
file is refused rather than misread") — an old-format index must be refused, not silently
misinterpreted as having an offset table it doesn't.

---

## 6. The Ignore-then-Alert funnel — why NSRL and YARA complement each other

**Exact ordering, as already implemented in `KeywordHashAnalyzerModule.AnalyzeAsync`:**

```
walk (Gateway #3)
  → size prefilter (MAG24-style, known-bad sizes only — known-good is a lookup, not a prefilter input)
  → hash computed for size-matched / category-matched candidates
  → known-good suppress (NSRL)      — HashMatcher, known-good list checked FIRST
  → known-bad match (abuse.ch)      — HashMatcher, known-bad list checked second
  → YARA on residue only            — Lab Mode only, scannable-class + size-capped, ≤200/batch
```

**Quantifying the complement:** an academic NSRL-coverage study found roughly **32% of a typical
hard drive's files** match NSRL — a whole-drive figure, from older data, and the same study notes
coverage varies and "did not provide much coverage" in some of its test cases, so it should be read
as a ballpark, not a guarantee.
[ScienceDirect — Testing the National Software Reference Library](https://www.sciencedirect.com/science/article/pii/S1742287612000345)
This repo has no first-party measurement yet — but it does not need a new one to get it: **the code
already counts `suppressedCount` and logs it to the footprint log** (`KeywordHashAnalyzerModule.cs:
138-142`), so the *real* percentage, on the *actual* category-matched candidate set (not a whole-
drive figure), falls out automatically the first time Phase 4 runs on a real Windows volume. That
is the number to cite in the report going forward, not the 32% literature figure.

**Why this specifically protects the YARA tier, not just "makes triage faster":** the YARA candidate
list is capped at `MaxYaraCandidatesPerBatch = 200` per run (`KeywordHashAnalyzerModule.cs:37`), and
facts arrive in walk order, not "suspiciousness" order. Without NSRL suppression, that fixed 200-slot
budget is filled by whatever unresolved files the walk happens to hit first — which, on an
un-suppressed volume, is disproportionately ordinary signed Windows/application binaries that simply
haven't been hash-matched against anything. Every ordinary `System32` DLL that consumes one of those
200 slots is one fewer slot available for a genuinely novel binary — and `yaraCandidatesDropped` is
already tracked and disclosed for exactly this overflow case. NSRL suppression does not just save
wall-clock; it is what keeps the fixed, expensive-tier budget pointed at files actually worth an
expensive tier.

---

## 7. Ordered, phased build plan

Each phase states its done-when criterion and its real-host verification step per CLAUDE.md's
Real-Host Verification Gate — "it returned empty and empty is allowed" is explicitly not sufficient
proof anywhere below.

### Phase 0 — Confirm the go-ahead
CAPABILITY-GAPS.md P1 is marked parked pending explicit user sign-off. Before any download or
provisioning work starts, get that sign-off recorded (a one-line note in CAPABILITY-GAPS.md is
enough — this plan does not unpark it by existing).
**Done when:** the parked status is explicitly lifted by the user, in writing.

### Phase 1 — Acquire and provision the real NSRL Modern Minimal SQLite
Download RDS 2026.06.1 Modern Minimal from NIST (§3.1), run
`python3 tools/provision-sidecar.py --skip oui,bazaar,yara --nsrl-sqlite <path-to-RDSv3.db>`.
Record the printed distinct-count, digest, and file size — this is where the 72,877,109 figure
either gets confirmed or corrected against real 2026.06.1 data, not assumed.
**Done when:** `sidecar/hashsets/known-good/nsrl-modern-minimal.hashidx` exists, its printed entry
count and SHA-256 are recorded, and its size matches the §4 arithmetic for whatever the real n turns
out to be.
**Real-host verification:** this phase's own printed output *is* the verification — a SQLite read
either produces a real distinct count or the script errors out (`sys.exit`), there is no silent-empty
path here to distrust.

### Phase 2 — Prove `HashMatcher` actually loads and suppresses with the real index
Run the CLI against a real Windows target (or a Windows disk image) that will genuinely contain
NSRL-known files:
```
triage scan --module analyzers.keywordhash --target <real-windows-target> --output ./out
```
Inspect the footprint log for the `Keyword/Hash: known-good mmap index 'nsrl-modern-minimal' —
sha256=..., N entries` disclosure line (proves the file was opened, not just present) and for
`Keyword/Hash: known-good suppression matched <k> fact(s)` with **k > 0** (proves it actually matched
something real, not just "loaded and never fired" — a store that opens but never suppresses is
exactly the invisible-bug shape CLAUDE.md warns about: no exception, a plausible-looking log line,
zero real work done).
**Done when:** `k > 0` on a real host, and at least one suppressed hash is manually spot-checked
(pick a known Windows system DLL's SHA-256, confirm it appears in the shipped `.hashidx` via a
throwaway binary-search script, confirm the scan run suppressed exactly that fact).
**Tripwire test shape:** a xUnit test that asserts `MappedFileHashSetStore.TryOpen` against the real
shipped `sidecar/hashsets/known-good/*.hashidx` (not a synthetic fixture) resolves and reports
`Count > 0`, skipped cleanly if the file is absent (so CI without the multi-GB sidecar doesn't fail)
but **failing loudly if the file is present and `Count == 0` or `TryOpen` returns null** — mirroring
the FSEvents lesson: a real file that fails to parse must never look identical to "no file was
shipped."

### Phase 3 — Fix the disclosure-hash cost found in §2
`SidecarPaths.DisclosureLoad` re-reads and re-hashes the *entire* known-good `.hashidx` on every
single scan (§2). Measure it first — at conservative USB 3.x throughput this is an estimated 6–23
seconds of pure I/O per scan for a 2.33 GB file, which is a real, avoidable tax on a tool whose whole
pitch is "500 GB in minutes." Options: cache the provisioning-time digest in a small sidecar
manifest file the loader trusts (fastest, reintroduces a tiny "trust the manifest" surface); or
accept it as a one-time-per-scan cost and disclose the measured number honestly in the report. This
plan does not pick one — it is a build-time decision for whoever picks up the code, flagged here so
it is not found the hard way after Phase 1 ships a 2+ GB file into a re-hash-every-run code path.
**Done when:** the actual measured per-scan cost (not an estimate) is in the footprint log or this
doc's numbers are corrected against reality.
**Real-host verification:** wall-clock timing around `DisclosureLoad`'s call for the known-good index,
on the same real host as Phase 2.

### Phase 4 — Ship the search-algorithm improvement (§5)
Add the 64K-slot first-two-bytes offset table to `build_hashidx` (provisioning-side) and
`MappedFileHashSetStore` (reader-side), bump the format to `FSHIDX02`, keep `FSHIDX01` readable
(existing known-bad `.hashidx` files, if any exist, should not need re-provisioning) or explicitly
require re-provisioning if backward compatibility is judged not worth the complexity — a call for
whoever implements this, not fixed here.
**Done when:** a real known-good `.hashidx` built with the new format loads, and a probe-count
assertion (test-only instrumentation, not shipped) shows ~10 probes instead of ~27 for a representative
sample of hit and miss lookups.
**Real-host verification:** re-run Phase 2's scan, confirm identical suppression results (same `k`),
confirm wall-clock time in the hash-matching tier dropped.

### Phase 5 — YARA binary provisioning (separate, smaller effort)
Add `provision_yarax(out, tag)` to `provision-sidecar.py` per §3.4's four asset URLs, extract to
`sidecar/yara/<yara-x or yara-x.exe>`. **Before wiring it into `YaraRunner`**, resolve the output-
format risk flagged in §3.4: either confirm (on a real host, with a real yara-x binary, against a
real rule + test file) that its default text output is byte-shape-compatible with
`YaraRunner.HitLine`'s regex, or switch to `--output-format ndjson` and write a
`ParseNdjsonOutput` that reads a `path` field directly — which also closes the already-recorded M1
spoofing gap (§6 of the gateway doc) as a side effect, since a JSON string field cannot forge a
second line the way a crafted filename can.
**Done when:** a real `yara-x` binary, invoked exactly as `YaraRunner.ScanAsync` invokes it, against
a known-malicious test file (an EICAR-class or a rule-authored synthetic, never real malware) and a
known-benign file, produces exactly one hit and zero false hits, on a real host, in `--lab` mode.
**Real-host verification:** `triage scan --module analyzers.keywordhash --target <dir-with-planted-
test-file> --output ./out --lab`, inspect `report.html` / the findings table for exactly the expected
YARA hit, confirm the footprint log's `Keyword/Hash: loaded YARA binary` / `YARA rules file`
disclosure lines carry real SHA-256 values (not the "sidecar absent" skip message).

### Phase 6 — Report + footprint currency stamp
`provision-sidecar.py`'s `main()` already builds a `manifest` list (§2) but never writes it anywhere
— dataset currency stamps (name, source snapshot date, SHA-256, entry count) exist only as console
output today, lost the moment the terminal scrolls. Write it to a `sidecar/PROVENANCE.json` (or
similar) that a future report-generation pass can fold into the HTML report's data-provenance
section, per gateway §4B's "point-in-time snapshots, versioned with an embedded currency stamp,
surfaced in the report" requirement. Out of scope for this plan to design in full — the report
template's data-injection shape (Planning.md/UI.md) is a `report-frontend` concern — but flagged here
because §4B already promises it and nothing today delivers it.
**Done when:** a real provisioning run produces a `PROVENANCE.json` a human can read without
re-running the script, and it is at minimum available to be surfaced (even if the report wiring
itself is a separate ticket).

---

## 8. Risks and honest ceilings

- **The 72,877,109 figure is unverified by this plan** — it is what this repo's existing docs already
  say, and Phase 1 is the first point it gets checked against real 2026.06.1 data. If it is wrong,
  every size number in §4 scales linearly with it; the arithmetic method, not the specific number, is
  the durable part of this plan.
- **X1 is parked.** This plan does not change that. Phase 0 exists so nobody skips straight to
  downloading a multi-GB government database because a plan document existed.
- **DisclosureLoad's full-file re-hash (§2, Phase 3) is a real, currently-shipped cost that gets
  materially worse the moment a 2.33 GB known-good file exists** — this is not hypothetical, it is
  the exact code path every scan already runs for the known-bad file today, just at a size where it
  didn't matter (69 MB is sub-second).
- **The offset-table format change is a breaking `.hashidx` version bump.** Any already-provisioned
  `.hashidx` (currently: none, since `known-good/` is empty) would need re-provisioning, or the reader
  needs to support both `FSHIDX01` and `FSHIDX02` — a real decision left to Phase 4's implementer.
- **YARA-X's default text output compatibility with `YaraRunner.ParseOutput` is unconfirmed.**
  §3.4 and Phase 5 both flag this as a "verify on a real binary before wiring in" item, not an assumed
  drop-in. Shipping the binary without checking this first would repeat the exact "looks wired, isn't"
  bug class CLAUDE.md's Real-Host Verification Gate exists to catch — a `yara-x` invocation that runs
  successfully but whose output the regex silently fails to parse would produce **zero hits, footprint-
  logged as a normal empty result**, indistinguishable from "genuinely no malware found."
  Recommend `--output-format ndjson` from the start rather than gambling on text-format parity.
  [YARA-X — CLI Commands](https://virustotal.github.io/yara-x/docs/cli/commands/)
- **CIRCL hashlookup (§3.2) is deliberately not adopted.** If SHA-1 coverage or CIRCL's broader
  corpus (Windows builds, Linux distros, CDNJS, Snap — not just NSRL) is later judged worth having,
  that is a new decision with its own hash-pipeline cost, not a footnote to this plan.
- **The Bloom filter is deferred, not rejected outright, for search speed (§5).** If Phase 4's offset
  table turns out insufficient once real lookup volumes are measured, the next lever is a
  precomputed-and-shipped Bloom filter section — explicitly the fallback already designed for, not a
  surprise follow-up.
- **§6's 32% NSRL-coverage figure is old, whole-drive, and explicitly caveated by its own source as
  inconsistent** — it is cited only as the best available public number, not as a claim about this
  tool's actual suppression rate. The actual number is a Phase-2 byproduct, already instrumented.
