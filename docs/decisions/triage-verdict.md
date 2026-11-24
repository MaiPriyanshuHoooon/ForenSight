# Gateway Review — Laptop Triage Verdict + Insight Layer (amendment to `correlation-engine.md`)

> **Type:** Planning.md §0.1 Gateway Review, written as an amendment to `docs/decisions/correlation-engine.md`.
> **Status: ✅ APPROVED by Priyanshu, 2026-11-05, Option C with the recommendations below.** See §10 for his rulings on the open questions.
> **What it amends:**
> - `correlation-engine.md` §3.6 ("No numeric score") and §3.7 (the label "Investigative lead · not an evaluative opinion"), for ONE new fact only.
> - `correlation-engine.md` §4c, where the verdict's Concealment lens absorbs `COR-POSTURE-01`'s signals.
> - The retirement reasoning in `machine-posture.md` (superseded). That reasoning is honoured, not reversed: see §4 and §6.4.
>
> **Source plan:** `~/.claude/plans/okayy-so-now-we-memoized-cloud.md`, Step 2.
> **Nature:** an OS-agnostic analyzer stage inside the existing correlation post-pass.
> - It reads facts already in the store and emits one summary fact.
> - It has zero target access and zero footprint on the target.
> - It adds no new module id, so the entitlement does not need resealing.

---

## 0. What is settled, and what this review settles

**Settled by Priyanshu (2026-11-05). Not re-opened here.**
- **A worded, action-first verdict:** `SEIZE` / `REVIEW ON SCENE` / `LOW PRIORITY`.
- **A numeric 0–100 triage score**, shown as a gauge with five lens bars, each capped at 20:
  - Compromise
  - Concealment & anti-forensics
  - Data movement
  - Money & crypto
  - Content of interest
- **"Why" reason lines** that click through to the evidence.
- **"What to do now"** on-scene actions.
- **Confidence**, measured as the number of independent modules behind the reasons.
- **Where it appears:**
  - the report Dashboard;
  - new **Verdict & Story** and **User Activity** pages;
  - the GUI scan-end card.
- **Purpose:** tell the officer whether this machine is worth seizing.

**What this review settles: HOW the verdict stays defensible.** Concretely:
- the indicator classes and the full points table;
- the tier rule and the overrides;
- the lens states;
- the eight findings from the mockup run;
- the wording rules;
- the output fact and the data-contract change;
- calibration acceptance;
- the Global-standards obligations.

**The defensibility contract**, which every later section serves:
1. **Deterministic.** The same facts give the same verdict, score and reasons, byte for byte. No ML, no LLM, no randomness, no wall-clock input other than the scan's own reference time.
2. **Traceable.** Every point names the indicator that earned it, and every indicator names the records behind it. Hovering the number shows all of them. Nothing is hidden.
3. **One source of truth.** C# computes the verdict once. The report, the GUI card, `facts.json` and `case.sqlite` all show that one fact. The browser **never re-scores**.
4. **Honest about absence.** What was not examined is stated next to the verdict. A lens that was not examined is "Not assessed", never 0. A low score is never presented as a clean bill of health.

---

## 1. Industry standard: how tier-one tools answer "is this device worth taking?"

| Tool | What it gives the on-scene user | Score or verdict? | What we take |
|---|---|---|---|
| **Magnet OUTRIDER** (closest analog; §3) | Category hit counts that update live during the scan: apps of interest (encryption, dark web, P2P, cloud, anti-forensics, VMs, VPN, crypto), keyword hits, hash/CSAM hits. Since 3.2 there is also a **"Critical Hits"** category, built from a preset list. After the scan: review the matches, export, view the summary report. | **No published numeric score and no worded verdict.** Magnet's material says the scan helps "develop a risk profile of the target user" and "limit the number of seized devices". The risk judgement is left to the officer reading the categories. | The *purpose* (fewer, better seizures) and the shape (categories with counts, plus a curated "critical" surface). The verdict goes one step further than OUTRIDER, so the burden of proof is on us (§3). |
| **KAPE** | Collection (Targets) plus processing (Modules: EZ tools, Hayabusa…). Output is CSV/timeline folders. | None. KAPE never scores a machine. | Nothing for scoring. It confirms that collection tools stay out of judgement. |
| **Velociraptor** | Hunts return rows per endpoint. The analyst sorts and filters in notebooks. Hayabusa/Sigma artifacts carry rule levels. | Per-rule level only. There is no machine score unless an analyst writes VQL to aggregate one. | Rule-level severity, aggregated by the analyst. The aggregation rule must be explicit, which ours is (§6.4). |
| **FTK** | KFF hash library: each set is marked **Alert** or **Ignore**. Known-bad hits surface as "flagged" items. | Per-item alert class. No device score. | **A hash-set hit is a hard indicator** with an explicit class. That is our "H" class (§6.1). |
| **EnCase** | Evidence Processor and EnScripts. Hash libraries are tagged notable or known. Results are bookmarked. | Per-item tags. No device score. | Same as FTK. |
| **Cellebrite** (Inspector, Digital Collector, Pathfinder) | Device triage is described as deciding "whether devices are relevant to an investigation". Pathfinder adds ML/AI categorisation. | Public material shows **no deterministic per-device score**. The categorisation that exists is ML. | A cautionary example: ML categorisation is exactly what `correlation-engine.md` §3.5 rejects for courtroom reproducibility. |
| **Microsoft Defender XDR / Splunk RBA** (already researched in `correlation-engine.md` §1) | Device risk level, and risk-based alerting per entity. | Defender: the device risk level is the **highest** alert severity, not a sum. Splunk RBA: summed risk with a threshold, plus a **distinct-sources** requirement. | Two lessons. A summed score needs a breadth gate (several sources). And a max-tier rule is easier to defend than a sum. We use both: the sum is for display, the gate is for the tier. |

Sources:
- [OUTRIDER 3.2: Critical Hits](https://www.magnetforensics.com/blog/magnet-outrider-3-2-find-critical-hits-with-ease/)
- [Clearing the way with OUTRIDER](https://www.magnetforensics.com/blog/clearing-the-way-with-magnet-outrider/)
- [About Magnet OUTRIDER](https://docs.magnetforensics.com/docs/outrider/html/Content/en-us/outrider/magnet-outrider.htm)
- [Cellebrite Pathfinder (Help Net Security)](https://www.helpnetsecurity.com/2021/05/20/cellebrite-pathfinder/)
- [Cellebrite Inspector triage](https://cellebrite.com/en/new-triage-capabilities-in-inspector)
- [OUTRIDER 3.0 for macOS (Forensic Focus)](https://www.forensicfocus.com/articles/magnet-outrider-3-0-triage-for-macos/)

**`[TK]` — honest gap.** No hands-on OUTRIDER results screen or sample HTML report was available for this review. Earlier gateways (`live-ioc.md`, `critical-hits-thumbnails.md`, `filesystem-system-artifacts-fsevents-live-amendment.md`) carry the same tag. The claim "OUTRIDER shows no numeric verdict" therefore rests on Magnet's public material, which nowhere describes one. A sample report would settle it.

---

## 2. Open-source baseline

| Tool | How it ranks | The lesson |
|---|---|---|
| **Nextron THOR** (the most directly relevant) | Scores 0–100: Notice ≥40, Warning ≥60, Alert >80. Sub-scores accumulate with **diminishing weight**: `100·(1−Π(1−sᵢ/100/2ⁱ))`. Since 8.27.2, an Alert needs **at least one sub-score >75**, because "multiple low scoring reasons had led to … 'Alert' level … although not a single hard match was included". Only the top reasons are shown by default. | **This is exactly the failure our draft weights hit on the Mac (§4).** THOR's fix, "the top tier needs a hard match", is the template for our tier gate (§6.4). We keep THOR's idea and not its formula: a plain capped sum is easier to read aloud in court than a geometric product. |
| **Hayabusa / Chainsaw (Sigma levels)** | Per-rule level: informational → critical. The Results Summary counts unique detections per level and lists the top computers by unique high/critical detections. | **Count unique rules, not events.** That is our "distinct indicators, never rows" rule. |
| **Sigma correlation / Splunk RBA** | `value_count` / distinct-source thresholds. | The breadth gate: strong reasons in **two lenses**, not one loud lens. |
| **Velociraptor hunts** | Per-rule level. The analyst aggregates. | No built-in machine score exists to copy. |
| **UAC, AutoMacTC, AVML, WinPmem, EZ tools** | Collection and parsing only. | None of them scores. That confirms scoring is an analyzer-layer act, never a collector's job (CLAUDE.md architecture). |

Sources:
- [THOR manual: scoring](https://thor-manual.nextron-systems.com/en/latest/usage/other-topics.html)
- [Hayabusa](https://github.com/Yamato-Security/hayabusa)
- [Hayabusa rules](https://github.com/Yamato-Security/hayabusa-rules)
- Sigma and Splunk sources as cited in `correlation-engine.md` §1.

---

## 3. Magnet OUTRIDER cross-reference (weighted heaviest)

**What OUTRIDER does on scene:**
- runs from USB;
- scans fast;
- counts hits live per category of interest;
- surfaces a curated **Critical Hits** category, whose items are "duped" copies that also stay in their parent category;
- writes a summary report, including a partial one if the scan is cancelled.

Its stated goal is the one Priyanshu set: **fewer devices seized, and the right ones prioritised.**

**What OUTRIDER deliberately does not do** (as far as public material shows): it does not reduce the categories to one number or one recommended action. A Tor install, a VPN and a CSAM hash hit sit side by side as counts, and the officer weighs them.

**What follows for us:**
1. **The verdict is beyond OUTRIDER parity**, as correlation already is (`correlation-engine.md` §1). OUTRIDER sets the speed and UX bar but gives no scoring precedent, so every weight we choose must defend itself (§6.2 gives a reason per row).
2. **We keep OUTRIDER's honest primitive underneath.** The five lens bars ARE the category counts, made into distinct indicators. "Critical Hits" maps onto the hard-indicator class (H, §6.1). An officer who distrusts the verdict still has OUTRIDER's view one click down.
3. **Presence of an app is OUTRIDER's main signal, and our weakest one.** OUTRIDER flags "apps of interest" because on scene that is what it can see. We can see more: acts linked by named playbooks. So presence scores 1–2 points, and **presence alone can never reach SEIZE** (§6.4). OUTRIDER never had to make this call, because it never produced a verdict.
4. **Duplicate items must not double-count.** OUTRIDER's Critical Hits are duplicates of parent-category items. For a list that is harmless; for a score it would not be. Our rule is that one indicator lives in exactly **one** lens (finding 5, §4).

**Parity row:** a new row, "On-scene triage verdict / risk profile", goes into `outrider-parity.md` as *gateway drafted — awaiting approval*. It is marked beyond parity.

---

## 4. What the mockup run measured, and the eight findings resolved

I re-ran the mockup's draft weights (`reports/insight-mockups/scripts/extract.js`, copied to the scratchpad, not modified) over every saved laptop sweep.

| Sweep | Draft weights | Calibration target | Result |
|---|---|---|---|
| Seeded Windows VM (`full-forensic-sweep-20261021T123629Z`) | **SEIZE 85**, Strong (9 modules) | SEIZE | pass |
| Priyanshu's real laptop (`p2-sweep/LAPTOP`) | **LOW 3** (cloud-sync +3) | LOW PRIORITY | pass |
| Mac live sweep (`live_mac_test`, 2026-10-25) | **SEIZE 42**: Concealment 14 + Money 18, two lenses ≥12 | not SEIZE | **FAIL** |
| Mac lab sweep (`lab_mac_test`, 2026-10-25) | **SEIZE 52** | not SEIZE | **FAIL** |
| Linux VM (`full-forensic-sweep-20260920T181215Z`) | REVIEW 44 | not SEIZE | pass |

**Why the Mac fails.** The dev Mac's points are almost all **presence**:
- a Tor profile folder;
- VeraCrypt container history;
- two VPN profiles;
- Electrum;
- qBittorrent;
- two VMware VMs. `COR-HIDDENVM-01` fires on "a VM with its disk files", whose own other-explanation reads "Ordinary local virtualization for development or testing".

There is also one watchlist hit: the Bitcoin genesis address inside a test archive. Draft weights gave each presence item 2–5 points, and the "two lenses ≥ 12" rule turned breadth of installed software into SEIZE. **This is the machine-posture failure again** ("called a clean dev Mac ELEVATED"), and THOR's 8.27.2 bug. Any verdict that ships must fail this way never.

### The eight findings

| # | Finding | Measured evidence | Resolution |
|---|---|---|---|
| 1 | `SQLITE3.EXE` `COR-CHAIN-01` rated High by a name-only join | VM: the chain has 6 stages and 74 records. The SQLITE3 Prefetch step has `link_type: record` and `join_key: None`. Its other steps (p2-invoice-viewer, winupdate, tor, bleachbit, the C2 match, the Hash Match) all share **`parent: powershell.exe`**, a system-tree hub that is kept as a bridge because it carries a signal ("hidden execution"; `BuildChains` never cuts a signal-carrying item). The title names the earliest record, SQLITE3, which no identifier ties to the rest. | **Generic layers never score.** `COR-CHAIN-01`, `COR-SIGNALS-01` and `COR-UNLINKED-01` add 0 points and are never reason lines. Their constituent signals already score through their own indicators; the chains feed the Story page. This also removes a whole class of double-counting. **Separate defect, filed against `correlation-engine.md`, not fixed here:** a signal-carrying hub in a stock system tree should not bridge unrelated children, and a chain must not be titled after a record with no join value. |
| 2 | C2 match in `SYN_SENT`, not `ESTABLISHED` | VM: `203.0.113.50:443`, `state: SYN_SENT`, Severity High (LiveIoc promotes only ESTABLISHED to CriticalIoc, `LiveIocAnalyzer.cs:379-384`). | **8 points, hard class (H), no override.** A connection attempt to an operator-listed address proves the program tried; it does not prove the far end answered. ESTABLISHED stays the only C2 state that forces SEIZE (as CriticalIoc). The SYN_SENT match still produces the "isolate the network" action. The VM reaches SEIZE without it (§7). |
| 3 | Laptop IMEI "checksum-valid" High PII was an ITR acknowledgement number | Laptop: 3 IMEI hits, all `ACK682893890170825.pdf`-style ITR receipts (Luhn passes about 1 in 10 random 15-digit runs). Also High: a JWT in a URL, and `sk-sk-ui-strings-json_…` (an API-key shape in a file name). | **Only strong-checksum financial kinds may score, and only from user-file content, once, 3 points.** In: card (Luhn + PiiEngine's IIN/length gate), IBAN (mod-97), Bitcoin (Base58Check / bech32), Ethereum (EIP-55 mixed case only; `Checksums.Eip55` already refuses single-case), Tron (Base58Check). **Never scores:** Aadhaar (Verhoeff, 1-in-10, and identity data present on most Indian PCs), IMEI and SIM ICCID (Luhn, 1-in-10), GSTIN (business identity; mod-36), PAN, UPI, phone, email, Solana (on-curve test, not a checksum), Monero (no checksum), and every secret shape (JWT, API key, cloud key). They all stay in the report's PII tables. |
| 4 | High regex hit inside a browsing-history URL (a Zoom `pwd=`) | Laptop: `credentials-secrets` regex on `us06web.zoom.us/j/…?pwd=…`, `fieldName: url`. | **Keyword and regex hits score only from (a) the text of user files** (`sourceSubArtifact = Document Content` and `fieldName = text_content`) **or (b) operator keyword-list or regex-list hits in `Search Terms`** (`fieldName = term`, what the person typed). URLs, page titles, file names, USN journal names and command lines never score. Those strings are written by sites and software as much as by people. They stay listed. |
| 5 | Hash Match counted in both Compromise (8) and Content (10) | Draft table: `hash` and `hashset` both matched `Hash Match`. | **One lens per indicator, decided by sub-artifact.** `Hash Match` (a file at rest matched an operator set) → Content, 10. `Known-Bad Process Image` (a listed image is or was a process) → Compromise, 10. `YARA Hit` → Compromise, 8. A single file can still appear in both lenses, but only through two *different* acts: it was matched AND it ran. Each act is separately evidenced. |
| 6 | "Partly assessed" lens state when content extraction did not run | The laptop and the Mac live sweep have no `Document Content` facts. Keyword hits there cover names and search terms only. | **Three lens states:** Assessed / Partly assessed / Not assessed (§6.5). Each indicator declares its prerequisites (module ran, list loaded); the lens state comes from them. A partly assessed lens shows its score with a hatched bar and names what is missing. |
| 7 | Fact in the existing `analyzers.correlation` island, or a new block | — | **A fact in the existing island** (§6.9). No new module id, so no entitlement reseal (memory: `production-entitlements-reseal`), no new payload section, and the keep-cited / budget / determinism machinery is reused unchanged. The data contract gains one sub-artifact entry. |
| 8 | Banned-words exception for verdict text | The banned list is "suggests, indicates, consistent with, supports, malicious, suspect, possessed, exfiltrated, deliberately, because, in order to" (`CorrelationLayersTests.cs:60`). | **No banned-word exception is needed.** The verdict strings in §6.8 contain none of them (note that "indicators" does not contain "indicates"). The exception the verdict really needs is narrower, and it is not about words: (a) §3.6's "no numeric score" is lifted **for the `Triage Verdict` fact only**; (b) that fact carries its own label instead of "not an evaluative opinion" (§6.8). The banned-words test *extends* to every verdict string, with a verdict-only addition: `clean, safe, innocent, guilty, likely, probability, criminal`. A LOW PRIORITY card must never read "clean". |

---

## 5. Options

### Option A — Worded verdict with no number (stay inside §3.6)
The tier is decided by counting strong indicators per lens; the five lenses are shown as found / not found / not assessed.
- **For:** closest to the approved correlation stance. Nothing to calibrate except counts.
- **Against:** it contradicts Priyanshu's settled decision (a 0–100 score with lens bars). Listed for completeness only.
- **Cost:** smallest.

### Option B — Weighted capped sum (the mockup's draft)
Distinct indicators with points, capped at 20 per lens. Tier from total ≥ 50, or two lenses ≥ 12, or CriticalIoc.
- **For:** simple, and already mocked up.
- **Against (measured):** it **fails calibration on both Mac sweeps** (SEIZE 42 and 52). The tier can be reached by presence alone, it double-counts hashes, and it scores name-only chains and checksum-weak PII. It is the retired posture analyzer's failure, re-created.
- **Cost:** small. Indefensible as is.

### Option C — Classed indicators + capped lens score + hard-reason tier gate ✅ **Recommended**
Every indicator gets a class:
- **H** — hard: a list or identity match;
- **A** — act: a named playbook that linked a person's or program's act;
- **P** — presence: installed or configured;
- **X** — heuristic or volume-capped.

The 0–100 score is the Option-B shape with corrected weights, and it is **display and ranking only**. **The tier comes from a THOR-style gate:** SEIZE needs strong reasons (H, or A worth ≥5) in **at least two lenses**, AND either a score ≥ 50 or at least three strong reasons. Presence can lift a machine to REVIEW through breadth, and never to SEIZE.
- **For:**
  - It passes every calibration target with margin (§7), including a "no operator lists loaded" sensitivity run.
  - Every point has a stated reason (§6.2).
  - It honours both the posture decision ("off-host is never scored") and THOR's lesson ("no top tier without a hard match").
  - It reuses the posture `Spec` pattern and supersession table unchanged.
- **Against:**
  - Two numbers (score and tier) can look inconsistent. Mac lab scores 43 and stays REVIEW, while a list-less VM scores 45 and reaches SEIZE. The card must say why, in one line: "SEIZE needs strong reasons in two areas" (§6.4).
- **Cost:** about the same as B. One extra integer per indicator (its class).

Kernel/user-space, footprint, speed:
- All three options are pure in-memory passes over facts already collected: user space, zero target access, O(facts × indicators) with ~35 precompiled predicates. That is under 100 ms at 1M facts, by analogy with posture.
- No option changes the footprint.

---

## 6. The Recommended design (Option C)

### 6.1 Indicator classes

| Class | Meaning | Can carry SEIZE? |
|---|---|---|
| **H — hard** | A match against an operator- or vendor-supplied list, or a running known-bad image: C2 list, known-bad image, YARA, hash set, crypto watchlist | yes |
| **A — act** | A named correlation playbook fired: a person or program *did* something, linked by records (`correlation-engine.md` §3.4b) | yes, if worth ≥5 points |
| **P — presence** | Something is installed, configured or present. No act is linked | never (breadth may give REVIEW) |
| **X — heuristic / volume** | A single-record heuristic, or a class that scores once no matter how many rows | never |

**Strong reason** = an H indicator, or an A indicator worth ≥5 points.

### 6.2 The full points table

The rules for the table:
- One row is one **indicator**. It scores once, however many records repeat it (THOR/Hayabusa "unique rules, not events").
- The `superseded by` column means the weaker form is dropped when the stronger is present. This is the posture `SupersededBy` rule, so one artifact never scores twice.
- Every correlation playbook and every analyzer sub-artifact that can reach the verdict is listed, including the ones that score 0, each with its reason.

**Compromise** (cap 20)

| Indicator | Fed by | Class | Pts | Why this weight |
|---|---|---|---|---|
| C2 connection, ESTABLISHED | `C2 Endpoint Match` with Severity `CriticalIoc`; `COR-C2ORIGIN-01` | H | 10 | A live session to a listed address. Also an override (§6.4) |
| C2 connection attempt (not ESTABLISHED) | `C2 Endpoint Match` High; `COR-C2ORIGIN-01` | H | 8 | The program tried to reach a listed address. The far end is not proven (finding 2). Superseded by the ESTABLISHED row |
| Known-bad process image | `Known-Bad Process Image` (CriticalIoc when running) | H | 10 | A listed binary was a process; running = override |
| YARA match | `YARA Hit` | H | 8 | Rule-set match on a file. Lower than a hash: a rule matches a family, not one exact file |
| Program arrived and ran / dropper | `COR-DROPPER-01`, `COR-DLRUN-01`, `COR-RAT-01`, `COR-SHELLDLRUN-01`, `COR-DOCPROG-01`, `COR-GATEKEEPER-01` | A | 6 | A linked arrive→run sequence on one item |
| Account misuse | `COR-ACCTABUSE-01`, `COR-PWGUESS-01`, `COR-REMOTERUN-01`, `COR-ACCTREVIVE-01`, `COR-EXPLICITCRED-01`, `COR-SSHKEY-01` | A | 5 | Linked account acts. Each playbook's own other-explanations stay on the finding |
| Auto-start from a user-writable folder | `COR-SVCUSER-01`, `COR-TASKUSER-01`, `COR-ROOTCRON-01`, `Persistence Path Evasion` | A | 5 | Persistence outside the stock trees |
| Binary/command heuristic | `Binary Integrity Heuristic`, `Suspicious Command Behaviour` | X | 2 | The analyzer's own note: "a pattern worth a look, not a confirmed match" |
| Generic chain / several signals / unlinked | `COR-CHAIN-01`, `COR-SIGNALS-01`, `COR-UNLINKED-01` | — | **0** | Finding 1: they aggregate signals that already score, and chain growth is not an identity proof. Shown on the Story page |
| Conflicting list verdict | `Hash Match (Conflict)`, `Known-Bad Image (Conflict)` | — | 0 | The lists disagree, so it is listed for the examiner |
| Executable downloaded | `Executable Download` (osartifacts) | — | 0 | Downloading a program is ordinary; the act that matters is scored by DROPPER/DLRUN |
| Unusual hours | `Unusual-Hours Activity`, quiet-hour marks | — | 0 | §3.6: the unusual hour never feeds severity, so it never feeds the score either |
| Privacy grant | `Privacy Grant Risk` | — | 0 | A permission state, not an act. No precision has been measured yet. Revisit in the macOS intelligence pass |
| Duplicate MAC | `Duplicate MAC Address` | — | 0 | Network state |

**Concealment & anti-forensics** (cap 20; absorbs `COR-POSTURE-01`'s signals, read from the same collector records with the same specs)

| Indicator | Fed by | Class | Pts | Superseded by | Why |
|---|---|---|---|---|---|
| Event log cleared | `COR-COVER-01` | A | 6 | — | A log-clear record linked to an account |
| Recovery points deleted | `COR-VSSDEL-01` | A | 6 | — | Shadow-copy deletion command plus record |
| History or download removed | `COR-BROWSERWIPE-01`, `COR-DLDEL-01` | A | 4 | — | A missing record corroborated by a recovered one |
| Wiper set to overwrite free space | posture `wiper-freespace` | A | 3 | — | Configuring this is a choice; installing it is not |
| Wiper present | posture `wiper` | P | 1 | wiper-freespace | — |
| Anonymity tool ran, or Tor with bridges | `COR-ANON-01`; posture `tor` | A | 3 | — | ANON needs a run plus a corroborating step (§3.4b) |
| Tor present | `Dark-Web Apps`; posture `tor-present` | P | 1 | anon | — |
| Encrypted container used | `COR-ENCHIDE-01` | A | 4 | — | Mount/use history linked to the tool |
| Container history / container on absent media | posture `container`, `container-offhost`; `Encrypted Container (corroborated…)` | P | 2 | enc-used | Posture weighted these 2–3; containers are common for lawful privacy |
| Encryption tool installed | `Encryption & Anti-Forensics` installed item | P | 1 | container | — |
| VPN configured (one or several) | `VPN Apps`; posture `vpn`, `vpn-multi` | P | 1 | — | Ubiquitous |
| VM with its disk files | `COR-HIDDENVM-01` | — | **0** | — | Its own other-explanation is "ordinary local virtualization". On the dev Mac it was two VMware test VMs. The VM still shows on the Story page and in Off-host Evidence when its disks are elsewhere |
| Potential encrypted container (heuristic) | `Potential Encrypted Container (heuristic — not confirmable)` | — | 0 | — | Entropy guess, not confirmable |
| EFS-encrypted file | `EFS Encrypted File` | — | 0 | — | Ordinary Windows feature |

**Data movement** (cap 20)

| Indicator | Fed by | Class | Pts | Superseded by | Why |
|---|---|---|---|---|---|
| Same file on removable media and in a user folder | `COR-USBOUT-01` | A | 8 | — | The strongest copy-out evidence collected |
| Program run from a removable volume | `COR-USBRUN-01` | A | 5 | — | — |
| Archive inside a cloud-sync folder | `COR-ARCHIVESTAGE-01` | A | 4 | — | Staging pattern. Its other-explanation is "a normal backup" |
| Torrent uploaded more than downloaded | posture `torrent-seeding` | A | 3 | — | Distribution, not just download |
| Torrent activity recorded | posture `torrent` | A | 2 | seeding | — |
| P2P client installed | `P2P Apps` installed item | P | 1 | torrent | — |
| Cloud-sync folder / off-host evidence | `Cloud-Sync`, `Off-host Evidence` | — | **0** | — | `machine-posture.md` decision 3: off-host is never scored, because scoring it rated a clean Mac ELEVATED. It becomes an **action line** instead ("note the account for a legal request") |

**Money & crypto** (cap 20)

| Indicator | Fed by | Class | Pts | Superseded by | Why |
|---|---|---|---|---|---|
| Address on a loaded watchlist | `Crypto Address Watchlist Hit` | H | 10 | — | An operator list match |
| Wallet in use (seed or xpub parsed) | `COR-WALLET-01` | A | 5 | — | The playbook already rejects never-used installs |
| Wallet app or files present | `Crypto Wallet Files`, `Crypto Wallet Apps`, `Wallet Contents` | P | 2 | wallet-used | — |
| Strong-checksum financial number in a user file | `PII Hit` with the kinds of finding 3, `checksumValid=True`, user-file content only | X | 3 | — | Once. Breadth, not volume. (Measured: 289 laptop PII rows → 0 points.) |
| Any other PII | Aadhaar, IMEI, ICCID, GSTIN, PAN, UPI, phone, email, secrets… | — | **0** | — | Finding 3 |

**Content of interest** (cap 20)

| Indicator | Fed by | Class | Pts | Why |
|---|---|---|---|---|
| File matches an operator hash set | `Hash Match` | H | 10 | Exact-file identity. FTK KFF "Alert" equivalent |
| Flagged file arrived, opened or shared | `COR-FLAGIN-01`, `COR-FLAGOPEN-01`, `COR-P2PSHARE-01`, `COR-CLOUDHIT-01` | A | 6 | An act on a list-matched file |
| Keyword/regex hit in user-file text or typed search terms | `Keyword Hit`, `Regex Hit` (finding 4 scope) | X | 4 | Once |
| Encrypted archive | `Encrypted Archive` | P | 2 | — |

**Handling flags (0 points, by decision):** `Active Full-Disk Encryption`, `On-Disk FDE Signature`, `Running Encryptor Process` (`CriticalFde`). These drive the "do not power off" action and a banner. They never add points.

**Out of scope:**
- `mobile.*` facts: a phone verdict is skipped for now (plan).
- Noise-stamped facts that `DropSystemNoise` will remove: an indicator must point at a record that survives into the output.
- Stale (`--since`) facts, vendor payloads and merged-into-carve facts: these mirror `correlation-engine.md` §3.8.
- The legacy `Machine Posture` fact found in pre-retirement sweeps.

**Table versioning.** The points table is C# data, in the posture `Spec` style. Its canonical serialisation is SHA-256-hashed into the verdict fact (`points_table_sha256`) and the footprint, so a report states exactly which weights produced it. Changing a weight is a reviewed code change that must re-pass §7. It is never runtime config, and HQ rule packs (`§4b`) cannot touch it.

### 6.3 Lens score

- `lens raw` = the sum of the surviving indicators' points.
- `lens score` = `min(20, raw)`.
- `score` = the sum of the lens scores (0–100).
- A capped lens shows "raw 38, capped at 20" on hover, so nothing is hidden.
- **Tier thresholds use absolute points and are never rescaled.** A machine with an unassessed lens is not graded "out of 80". Rescaling would inflate everything else.

### 6.4 Tier rule and overrides

```
SEIZE           if  any CriticalIoc fact                                    (override)
                or  strong reasons span ≥ 2 lenses  AND  (score ≥ 50  OR  ≥ 3 strong reasons)
REVIEW ON SCENE if  score ≥ 20
                or  ≥ 1 strong reason
                or  ≥ 4 distinct indicators of any class spanning ≥ 2 lenses   (co-presence breadth, Gateway #3 §0)
LOW PRIORITY    otherwise
```

- **CriticalIoc → SEIZE.** This covers a running known-bad image, or an ESTABLISHED socket to a known-bad endpoint. The reason line names it first, and the gauge needle is not needed to explain it.
- **CriticalFde → handling flag, no points.** The card shows a "Do not power off — full-disk encryption is active on `<volume>`" banner at whatever tier, and the first action line.
- **Why two conditions for SEIZE.** The two-lens condition is the THOR lesson: one loud area cannot make SEIZE, and presence can never make it. "≥3 strong" keeps a machine with linked attacker acts but no operator lists loaded at SEIZE. Measured: the list-less VM has 4 strong reasons across 2 lenses (§7).
- **The one-line explanation the card shows** whenever score and tier look inconsistent: "SEIZE needs strong reasons in two areas", or "Score 43, but only one area has strong reasons".
- **Co-presence breadth to REVIEW** keeps Gateway #3's principle: "Tor + a wallet + a VPN + an eraser" together is worth a look on scene, even with no act linked. It is capped at REVIEW.

### 6.5 Lens states: "Not assessed ≠ 0"

Each indicator declares its prerequisites:
- the module(s) that must have run;
- the operator list that must have been loaded (C2/IoC list, hash set, YARA rules, crypto watchlist, keyword list).

The verdict reads list presence through the same `SidecarPaths` loaders the analyzers use. These are read-only on operator media, as posture already does for `CryptoWatchlist`.

| State | When | Display |
|---|---|---|
| **Assessed** | Every indicator's prerequisites held | A solid bar with its score |
| **Partly assessed** | Some prerequisites held | A hatched bar with its score, and a note naming the gap. Example: "Content of interest: partly assessed — document text was not read (`--content-extraction` not set), so keyword hits cover file names and typed searches only." Likewise "no hash set loaded" or "no C2 list loaded" |
| **Not assessed** | No prerequisite held | "—" with the reason. It contributes nothing to the score and is never drawn as 0 |

**Two sentences are fixed and always shown under a LOW PRIORITY verdict:**
- "A low score is not evidence of innocence. It describes only what was examined."
- The "Not examined" list: modules not run or failed, trimmed tables, lists not loaded, and RAM not captured.

### 6.6 Reasons and confidence

- **Reasons.** There are 3–5 lines:
  - picked by class (H, then A, then X, then P), then by points, then by rule id;
  - at most 2 per lens, and one per indicator.
  - Each reason carries its `reason_id`, the finding id(s) it rests on (for `goToFinding`), and up to 3 cited source records.
  - The text is a deterministic template filled from fields, never generated.
- **Confidence** applies to SEIZE and REVIEW. It counts the **distinct collector modules** behind the strong reasons (behind all reasons when there is none).
  - `analyzers.*` ids never count: an analyzer is not an independent source. The mockup counted them, which inflated the VM to 9.
  - The tiers are Strong ≥4, Moderate 2–3, Weak ≤1.
  - Measured: VM 6 (Strong), Mac lab 5, Linux 3, Mac live 1 (Weak).
  - LOW PRIORITY shows the coverage line instead of a confidence word.

### 6.7 "What to do now" (deterministic templates, in this fixed order)

| Trigger | Action line |
|---|---|
| CriticalIoc C2 / known-bad image running | "A live connection to a listed address is open (`<addr>`, `<program>`). Isolate the network before anything else. Do not browse from this machine." |
| C2 match not ESTABLISHED | "A connection attempt to a listed address was recorded (`<addr>`). Keep the machine off the network." |
| CriticalFde | "Full-disk encryption is active on `<volume>`. Do not power off. Capture RAM and the recovery key first." |
| Encrypted container used or present | "`<tool>` present. Look for containers on external media and image them too." |
| Off-host Evidence (VM, container, cloud) | "`<item>` is not on this disk (`<location>`). Seize or request it before leaving." |
| Cloud-sync present | "`<provider>` sync present. Note the account for a legal request." |
| USB serials recorded | "`<n>` USB device serial(s) recorded. Find and seize the device(s), starting with `<device>`." |
| Wallet / watchlist | "Record the wallet addresses and capture the wallet files. Do not transact." |
| User-folder persistence | "Programs auto-start from user folders. Preserve them before power-down." |
| RAM not captured (any tier ≥ REVIEW) | "RAM was not captured. Run `--capture-ram` before shutdown if the machine stays on." |

**Action lines are handling guidance and never score.** Each line links to its source record or finding.

### 6.8 Wording and labels

**Verdict text, fixed strings:**
- `SEIZE — strong indicators in what was checked`
- `REVIEW ON SCENE — some indicators in what was checked`
- `LOW PRIORITY — no strong indicators in what was checked`

The plan's draft "nothing notable" is replaced: a LOW machine may still list Tor or a VPN, and "nothing notable" would contradict its own reason lines.

- **Label on the fact and the card:** "Triage recommendation for handling this device · not an evaluative opinion of any person". It replaces, for this fact only, the correlation label "Investigative lead · not an evaluative opinion".
- **Banned-words test:** it is extended over every verdict string (fixed text, templates, footprint lines), and adds `clean, safe, innocent, guilty, likely, probability, criminal` for verdict strings only. There is no exemption from the existing list.
- **Colour (UI.md conflict, open question Q1).** UI.md §1 says the severity colours "map to the same color everywhere … never reused for anything else". The plan's rose / amber / emerald verdict would reuse them, and emerald (`--success-emerald`, "Clean / verified / no findings") on LOW PRIORITY would visually say *clean*, which the wording forbids. **Proposed:** map the verdict onto the four tiers as a UI.md amendment, never emerald:
  - SEIZE → High rose;
  - SEIZE by CriticalIoc override → Critical red;
  - REVIEW → Medium amber;
  - LOW PRIORITY → Low slate.

### 6.9 Output fact and data contract (finding 7)

**One fact:**
- `ModuleId = analyzers.correlation`.
- `SubArtifact = "Triage Verdict"`.
- `Classification = SystemContextMetric`.
- **`Severity = null`.** The verdict is a recommendation, not a finding, and must not enter severity charts or Critical Hits.

| Field | Content |
|---|---|
| `verdict` | `SEIZE` / `REVIEW` / `LOW` |
| `verdict_text` | One of the three fixed strings |
| `override` | `critical_ioc` or empty |
| `score` | 0–100 |
| `lenses` | JSON `[{key, name, state: assessed\|partial\|unassessed, state_note, score, raw, capped, indicators:[{id, label, class, pts, rows, superseded_by?, finding_ids[], cited[]}]}]` |
| `reasons` | JSON `[{reason_id, lens, class, pts, text, finding_ids[], modules[]}]`, 3–5 entries |
| `tier_explanation` | The one-line gate explanation (§6.4) |
| `actions` | JSON `[{level: act\|info, text, reason_id?, source_ref?}]` |
| `handling_flags` | JSON: FDE volumes active, a running encryptor |
| `confidence`, `confidence_modules` | Strong/Moderate/Weak/empty; comma-joined collector ids |
| `not_examined` | JSON list of plain-language lines |
| `caveat` | "A low score is not evidence of innocence. It describes only what was examined." |
| `points_table_sha256` | §6.2 versioning |
| `label` | §6.8 |
| `finding_id` | `TRIAGE-VERDICT-01#1` |

**Rest of the contract:**
- **Citations.** The verdict reuses the existing `finding_refs` mechanism. Up to 3 sample records per scoring indicator get `TRIAGE-VERDICT-01#<indicator-id>` appended. The keep-cited predicates (`ScanRunner` noise drop, `ReportBudget.IsFloor`) keep them, and Filter Search finds them. `CorrelationEngine.StripRefs` / the forged-ref guard must accept `TRIAGE-VERDICT-01#…` ids that the verdict fact declares.
- **Placement.** The verdict runs at the end of `CorrelationEngine.Finish`, after posture and every playbook. It is the only place that sees collector facts **and** analyzer findings: `ScanRunner` gives analyzers collector facts only, and `machine-posture.md` §3 is the bug that taught this.
- **Switch.** It follows the built-in-playbooks switch. With playbooks off, no verdict is emitted, and the Coverage fact plus the report say "No verdict: correlation rules were switched off for this scan". A verdict without its act indicators would understate silently.
- **On failure.** The correlation stage's try/catch already degrades to "no correlation output, disclosed" (`AnalysisPostPass.cs:31-40`). The report then shows "No verdict produced (correlation did not complete)", never a blank or a browser-computed substitute.
- **Coverage.** `Correlation Coverage.rules` gains `TRIAGE-VERDICT-01` with status `evaluated, <tier> <score>`.
- **Footprint line:** `Triage verdict: <tier>, score <n>/100, lenses <…>, points table sha256 <…>`.
- **Determinism.** Indicators are evaluated in table order, citations are ordered by text then index (the posture precedent), and the JSON is written with `Utf8JsonWriter` in fixed key order. The byte-identical `facts.json` claim holds.
- **`docs/manual/12-data-formats.md`** gains a `Triage Verdict` bullet under "Correlation sub-artifacts". There is no new payload section.

### 6.10 Where it renders: one fact, three surfaces

- **Dashboard hero card:**
  - the verdict line, the gauge and the five lens bars (state-aware);
  - the top 3 reasons, which click through to `goToFinding` / Filter Search;
  - the "do now" lines;
  - the not-examined line.
- **Verdict & Story page** (new sidebar entry):
  - the full card;
  - every indicator with its points;
  - `machine-conclusions.js` becomes its "Why" section and is moved there, not copied;
  - the Story swimlane, which is where generic chains live.
- **User Activity page:** front-end only, built from existing islands (programs, sites, searches, documents, USB, accounts, hours). It scores nothing.
- **GUI scan-end card** (`ResultHandoffView`): it reads the `Triage Verdict` fact from the run's facts and **never recomputes**.
- **Print:** flat fills, every reason expanded.

### 6.11 Global-standards obligations

| Standard | Obligation |
|---|---|
| Correlation projection | `Triage Verdict` → `CorrelationTable.NotAnAct`: "the correlation engine's own summary; records no act". The tripwire test then passes |
| "About this artifact" brief | A new `sub-artifact-briefs.json` entry (summary / shows / matters; "matters" must carry the low-score caveat), then a `template.html` rebuild |
| Noise reduction | Not applicable to a one-row summary. The verdict *consumes* only facts that survive `DropSystemNoise` |
| Parallel scan / performance | Single pass over the facts, inside the existing post-pass. Measure the post-pass delta on the VM and Mac-lab replays and record it beside the correlation timing. Budget: < 2% of correlation time |
| Real-host verification | The verdict reads facts, not OS paths, so the gate is the replay calibration in §7 plus the one final real sweep |
| Banned words | §6.8 extension |
| Entitlement | No new module id, so no reseal |

### 6.12 Operator list flags (as built)

- **Seize-on-match** is a file-name token, in the same style as the severity suffix, so there is no manifest format to invent: `<name>[.low|.medium|.high].seize.<ext>`.
  - Hash sets (`hashsets/known-bad/csam-set.seize.txt`, `.hashidx` too), keyword lists (`keywords/<name>[.substr].seize.txt`), regex lists (`keywords-regex/<name>[.high].seize.txt`) and crypto watchlists (`crypto-addresses/<name>[.high].seize.txt`).
  - The loaders strip `.seize`, so the list name in every hit is unchanged. Default off: no token, no override.
  - A hit from a flagged list (keyword and regex hits only in user-file text or typed searches, finding 4) forces SEIZE. The fact says `override = seize_on_match`, and the tier line and first reason name the list. It is disclosed like CriticalIoc.
  - The flag is recorded by each loader from the list file name (`.seize` in any position among the suffix tokens, e.g. `name.seize.high.txt` or `name.high.seize.txt`) and stamped as `seize_on_match=true` on every hit from that list. The verdict reads the stamp and never opens the sidecar. A flagged file that loads nothing, or sits where a flag has no meaning (known-good sets, C2 and filename indicators, YARA rules), is disclosed in the footprint and forces nothing.
- **YARA lens** is declared per rule in its `meta` block: `forensight_lens = "compromise|concealment|data|money|content"`. Absent or unknown means Compromise. The hit carries it as `meta.forensight_lens`, and the verdict scores it as indicator `yara` (Compromise) or `yara@<lens>`. One rule file can mix lenses.
- **COR-CHAIN-01 hub fix:** a stock-tree launcher (powershell, explorer, cmd) was kept as a bridge whenever it carried a signal, so unrelated children joined one chain. A parent link to a stock-tree path is now never an edge; same-file links (path, hash, volume, endpoint) are unchanged.

---

## 7. Calibration acceptance (hard gate, measured on this draft)

The Option C table and tier rule were run over every saved laptop sweep with a scratch copy of the mockup scorer:

| Sweep | Score | Lenses (C / Hide / Data / Money / Content) | Strong reasons | Tier | Target | Margin |
|---|---|---|---|---|---|---|
| Seeded Windows VM (run 2) | **77** | 20 / 20 / 2 / 15 / 20 | 8 across 4 lenses | **SEIZE** | SEIZE | ✅ wide |
| Seeded Windows VM (run 1) | 74 | 20 / 17 / 2 / 15 / 20 | 8 | **SEIZE** | SEIZE | ✅ |
| Seeded VM, **no operator lists loaded** (sensitivity) | 45 | 18 / 20 / 2 / 5 / 0 | 4 across 2 lenses | **SEIZE** | SEIZE | ✅ via the "≥3 strong" branch |
| Priyanshu's real laptop | **0** | 0 / 0 / 0 / 0 / 0 (Content partly assessed) | none | **LOW PRIORITY** | LOW | ✅ (289 PII rows → 0) |
| Real laptop + USB | 0 | — | none | LOW PRIORITY | LOW | ✅ |
| Mac live sweep | 26 | 2 / 9 / 3 / 12 / 0 | 1 (watchlist) | REVIEW | not SEIZE | ✅ |
| Mac lab sweep | 43 | 2 / 13 / 3 / 15 / 10 | 2 (watchlist, flagged file opened) | REVIEW | not SEIZE | ✅ (score 7 below 50, one strong short of 3) |
| Linux VM | 32 | 7 / 3 / 3 / 15 / 4 | 2 | REVIEW | not SEIZE | ✅ |

**Caveats, stated plainly:**
- **The Linux sweep (2026-09-20) predates the correlation engine.** It has no playbook findings, so its act-class points are understated. A post-correlation Linux sweep must be re-run before the gate is declared passed for Linux. That is the one-final-sweep item.
- **The Mac sweeps are a developer machine carrying seeded test artifacts:** a BleachBit free-space config, Tor bridges, torrent seeding, the genesis address on the demo watchlist, and flagged files opened. REVIEW is the correct outcome for that content. SEIZE would not be.
- **The mockup data under `reports/insight-mockups/data/` was built with the draft weights.** It must be regenerated from the approved table. The laptop card then reads 0, not 3/12.

**Build-time tests** (test-engineer, synthetic facts only):
- one per tier;
- the CriticalIoc override;
- FDE adds flag only and 0 points;
- "Not assessed ≠ 0" and the partial state;
- presence-only can never SEIZE;
- co-presence breadth reaches REVIEW;
- supersession;
- one lens per indicator;
- name-only chains score 0;
- the finding-3 PII allow-list, including an IMEI-shaped ITR number that must score 0;
- finding-4 field scope;
- determinism under shuffled input;
- the banned-word extension;
- `points_table_sha256` stability.

**Replay calibration** of the rows above becomes a `[Trait("Category","Calibration")]` test that skips cleanly when the sweep folders are absent. A weight change that breaks a row is a failing build, not a footnote.

---

## 8. Non-negotiables check

| Constraint | How it holds |
|---|---|
| Read-only target access | Pure pass over in-memory facts. Sidecar lists are read from operator media through the existing loaders |
| No timestamp mutation | No file is opened on the target |
| No logs | One footprint line, written into the report folder's footprint only |
| Ephemeral state | One fact in the in-memory store. It persists only via the operator-chosen output, like every fact |
| Offline-first | No network path. The scan-path no-socket test is unchanged |
| Severity stays in analyzers | The verdict is an analyzer-layer fact with `Severity = null`. Collectors are untouched |
| Honest footprint | No new OS-level footprint. The verdict's own disclosure is its not-examined list |

---

## 9. Open questions for Priyanshu

1. **Verdict colour vs UI.md §1.** Approve the tier mapping in §6.8 as a UI.md amendment: SEIZE rose (red on IoC override), REVIEW amber, LOW slate, never emerald. Or keep the verdict chip neutral cyan and show colour only on the lens bars.
2. **SEIZE thresholds.** Approve "strong reasons in ≥2 lenses AND (score ≥50 OR ≥3 strong)". The Mac-lab margin is 7 points and 1 strong reason.
3. **A per-list "seize on match" flag.** Today a single hash-set match (e.g. a CSAM set) on an otherwise quiet machine gives REVIEW, not SEIZE. Should an operator list be markable `seize_on_match` in the sidecar manifest, as an opt-in, disclosed override like CriticalIoc? Recommended: yes, default off. Without it the verdict cannot express OUTRIDER's core CSAM use case.
4. **Co-presence breadth to REVIEW** (≥4 distinct indicators across ≥2 lenses). Keep it, or let presence-only machines stay LOW PRIORITY?
5. **YARA in Compromise.** YARA sits in Compromise because rule sets are conventionally malware families. If HQ ships content-category YARA rules, should a rule file be able to declare its lens? The default stays Compromise.
6. **The verdict when playbooks are switched off.** The draft emits no verdict, disclosed. The alternative is a verdict with every act indicator marked "Not assessed".
7. **The `COR-CHAIN-01` hub defect** (finding 1). Fix it in the same build batch (correlation-engine scope, already-approved gateway), or file it to `WHATS-LEFT.md`? The verdict is safe either way, because chains score 0.
8. **The Linux re-sweep.** It is needed before the calibration gate is called passed for Linux, since the saved sweep predates correlation. Fold it into the one final sweep?

---

> "Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch."


## 10. Operator rulings (2026-11-05)

Priyanshu approved Option C and the recommended answer to every open question, with two changes:

- **Q1, colour: the verdict colours are rose, amber and EMERALD.** This overrides the slate proposal: LOW PRIORITY uses `--success-emerald`.
  - The wording still says "nothing notable in what was checked" and "a low score is not evidence of innocence", and the Not-examined line stays beside it.
  - This is a UI.md §1 amendment: the verdict card may reuse the High/Medium/emerald tokens for the three tiers, and red only when a Critical is present.
- **Q6: the correlation engine is always on in shipped builds.** Keep the recommended fallback (emit the verdict, with the act lenses marked "Not assessed") only as a defensive path.
- **Q2–Q5, Q7, Q8: as recommended.**
  - The SEIZE thresholds are approved.
  - A seize-on-match flag on operator lists, off by default.
  - The presence-breadth rule lifts to REVIEW.
  - A YARA rule file may declare its lens; the default is Compromise.
  - The `COR-CHAIN-01` hub defect is fixed in this build batch.
  - The Linux re-sweep is folded into the one final sweep.
- **UI:** professional, uncongested and glanceable. Apply the `apple-design` skill (`~/.claude/skills/apple-design/SKILL.md`), with UI.md tokens and IBM Plex fonts taking precedence where the two conflict.

**Amendment 2026-11-20 (wording pass, fixed strings).** The card is named Triage Assessment in prose; JSON keys are unchanged. `verdict_text` keeps its tier word: "SEIZE — strong indicator matches in what was examined", "REVIEW ON SCENE — some indicator matches in what was examined", "LOW PRIORITY — no strong indicator matches in what was examined". The label is "Handling recommendation for this device · not a conclusion about any person". Area names: Compromise, Data Hiding and Removal, Data Movement, Money and Cryptocurrency, Content Matches. Actions use plain imperatives, for example "Disconnect from the network. Do not browse from this device." and "Do not move funds from the wallets." The footprint line starts "Triage Assessment:". The points table and its SHA-256 are unchanged because labels are not hashed.
