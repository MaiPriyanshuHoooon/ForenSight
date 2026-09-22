# Remaining work — resumable task board

**Snapshot taken 2026-09-22, after the macOS noise pass closed.**

**This file is an INDEX, not a source of truth.** Every row points at the document that carries the
real detail and the measured numbers. `docs/WHATS-LEFT.md` and `docs/PRIORITY-BUILD.md` remain the
authoritative backlogs; this page exists so the *ordering* and the *blockers* are visible on one
screen when picking work back up. If a row here disagrees with the doc it points at, the doc wins.

---

## 1. The noise / intelligence programme — 4 phases, Phase 4 is the last

There is no Phase 5. Checklist: `docs/MODULE-INTELLIGENCE-PASS.md`. Procedure:
`docs/NOISE-REDUCTION-PLAYBOOK.md`. Doctrine: `CLAUDE.md` §"The Forensic Relevance Standard".

| # | Phase | State | Measured result |
|---|---|---|---|
| 1 | **Linux** | ✅ done, host-verified | 65,361 → 18,379 facts (**−72%**) |
| 2 | **Windows** | ✅ done, host-verified | 683,569 → 22,376 → **6,091 visible rows**; W11 gate 136,881 → 52,692 |
| 3 | **macOS** | ✅ done, host-verified 2026-09-22 | 300,262 → **~45,800** (**−85%**) |
| 4 | **Cross-platform modules + the 5 analyzers** | 🔄 **started — 3 items done** | see §2 |

**Survival gate held on every macOS run** (three independent sweeps): `public.contact` 353/353 ·
`public.calendar-event` 204/204 · `com.apple.notes.spotlightrecord` 17/17.

---

## 2. Phase 4 — what is done and what is left

Recorded in `docs/NOISE-PROGRAMME-PHASES.md` §"Phase 4".

### Done 2026-09-22

| id | item | result |
|---|---|---|
| **P4-1** | `item_id` (Spotlight inode) and `source_doc_sha256` were missing from `PiiExemptFields` | **87 findings removed, 20 of them HIGH.** Host-verified: `item_id` 78 → 0, module High count 13 → 0 |
| **P4-2** | `hex_preview` | **DECLINED** — its `hexdump -C` ASCII gutter holds real recovered text (a person's email split across two dump lines). Pinned by a test so nobody "completes" it |
| **P4-3** | IMEI decimal-fraction boundary, MAC self-interface enumeration, IPv4 version labels | **~1,670 findings removed.** In `~/Library/Logs`: PII 1,764 → 229 (**−87%**), MAC 1,329 → 4, IP 215 → 6, IMEI 1 → 0 |

### ⚠ Left over from P4-3 — do this first, it is cheap and it is already live

- [ ] **Re-measure P4-3 on Linux and Windows.** All three rules live in the **shared** PII engine, so
  they are changing Linux and Windows output **right now**, and only macOS was measured.
  `MODULE-INTELLIGENCE-PASS.md` §"Phase 4" had already warned that a token-boundary rule there
  "belongs here, measured across all three".
  - **Linux `pii:IpAddress` was 5,857 of 5,857 hits**, mostly `sshd-session` / `Auth / Logons` where a
    source IP **is** the evidence. Expectation is ~zero change — *expectation is not measurement*.
  - **Linux MACs**: the interface list covers `eth`/`enp`/`ens`/`wlan`/`wlp`/`br`/`docker`/`veth`, so a
    NetworkManager or journald interface enumeration **will** now be suppressed. Intended, unmeasured.
  - **Windows**: the 73-hit residue is hex-glued identifier shapes, which the IMEI hex boundary now
    rejects. Some should disappear; how many is unknown.
  - **Check the survival side, not the total.** A source IP in a Linux auth log is the highest-value
    artifact that pass produces.

### Phase 4 modules not yet examined

`crossplatform.browserartifacts` · `crossplatform.filecategory` · `crossplatform.contentextraction` ·
`crossplatform.encryption` · `crossplatform.liveioc` · `crossplatform.osmetrics` ·
`crossplatform.ram` · and the five analyzers.
**`crossplatform.carving` is deliberately deferred — see §4.**

### Carried forward into Phase 4 (from `MODULE-INTELLIGENCE-PASS.md` §"Phase 4")

- [ ] **`linux.containers` (live)** — `Docker Container Log` 1,000 facts, `Podman Upper Layer` 144.
  Container stdout has no inherent structure, so the actor-action test does not transfer. **Decide the
  axis before coding**; do not pattern-match §2b.
- [ ] **Linux `pii:IpAddress`** — likely correct, not noise. Measure before changing.
- [ ] **Windows PII residue (73 hits)** — partly addressed by P4-3; re-measure.
- [ ] **`launch_dir` is misnamed on Windows** (holds a registry key path or the literal
  "Task Scheduler") but is a real directory on Linux/macOS. Cross-platform schema change — measure all
  three before touching it.

---

## 3. After Phase 4 — and one item already outranks it

### 🔴 The operator's own priority, recorded 2026-09-18

> **"recall is worse than noise"** — the deleted-files feature is the one being sold, so it has to be
> right. *These are not noise rules and they do not wait.*
> — `docs/NOISE-PROGRAMME-PHASES.md` §"RECALL TRACK"

| Priority | Work | State | Where the detail is |
|---|---|---|---|
| **1** | **Recall track — `W-FINDING-2`.** 2,829 of 3,806 Windows deleted records (74%) carry no resolved path. **The live defect:** `Hide` is effectively `Drop` on this artifact — a deleted record carries **no hash field**, so no analyzer can score it above the §2a Medium floor, making the removal unconditional in practice | ❌ open | `NOISE-PROGRAMME-PHASES.md` §"RECALL TRACK" |
| **2** | **`$UsnJrnl` path resolution — `W-FINDING-6` / `W-FINDING-8`.** 87.6% of rows are pathless; needs `ParentFileReferenceNumber` resolved against the MFT. Fixes the existing rules AND satisfies §4C in one change. ⚠ An MFT entry can be REUSED — the ext4 `jbd2` lesson applies | ❌ open | `NOISE-PROGRAMME-PHASES.md` §W-FINDING-6/8 |
| **3** | **Malware-detection pipeline** — path-exclude → magic-byte extension-confirm → KFF hash → YARA. **Stages 3–4 exist and are correctly ordered; stages 1–2 are new.** ⚠ Must NEVER share an exclusion list with the noise pipeline — merging recreates the `System32` blind spot | ❌ designed, not built | `docs/PLAN-MALWARE-DETECTION-PIPELINE.md` |
| **4** | **Gateway #18 "Encrypted-Content Sweep"** | ⏸️ **awaiting operator approval** | `docs/gateways/` |
| **5** | **Two more gateways needed** — a Windows RAM acquirer, and macOS Unified Logs | ❌ not designed | `docs/PRIORITY-BUILD.md` |
| **6** | **Memory capture — 3 of 5 sub-items** — Linux LiME `.ko` module-load fallback (disclosed opt-in, never silently attempted), Windows partial dump, reading dumps back | ❌ open | `WHATS-LEFT.md` #7-3 – #7-7 |

---

## 4. Deliberately deferred — do not touch without saying so

- **`crossplatform.carving`** — `docs/PLAN-CARVING-OPTIMISATION.md` is planned and **deliberately
  deferred**.
- **`C:\ForenSight` on the Windows laptop** — do **not** clean it.

---

## 5. 🚫 Release blockers — these stop shipping regardless of output quality

| Blocker | State |
|---|---|
| **`license-pubkey.bin` is the DEV placeholder.** **Nothing publishes** until a real key is minted and the dev seed stays off-repo (`dev-provisioning.json` is gitignored and must remain so) | 🚫 blocking |
| **pkg-3 — signed installers and AV compatibility.** The macOS `.app` bundle is **unsigned**, so Gatekeeper warns on any other Mac. Icon + splash are verified on **macOS only**: Windows `<ApplicationIcon>` in the PE and Linux `_NET_WM_ICON` / `install-linux-icons.sh` have **never been run on their VMs**. Sign, do not evade | ❌ open |
| **pkg-1 — half the offline databases are not bundled.** Not coding: downloading, licence-checking, packaging | ❌ open |

---

## 6. Paused or unverifiable — state the reason, do not silently retry

| Item | Why | What would unblock it |
|---|---|---|
| **All Spotlight work** | The Data volume is **94% full (13 GiB free)** and the index was reset, so macOS is not rebuilding it. **Measured: ZERO of 673 Spotlight rows came from the boot-volume store.** M2-5 still stands (its target is the per-user CoreSpotlight index, 672 of 673 rows) | Free space + a rebuilt index, or a different Mac. **Do not plan a new Spotlight rule against this host** |
| **The `_kMDItemOwnerUserID` < 500 rule** | Its headline measurement (32,351 of 49,992 rows, 65% — "the biggest single win this programme has produced") came from a populated boot-volume store that no longer exists here. Nothing suggests it regressed; there is simply nothing to re-confirm against | same as above |
| **`M-FINDING-1`** (system-path exclusions defeated when the System volume is also mounted under `/Volumes`) | `/Volumes/Macintosh HD` is a **symlink to `/`** on this host, and the content walk skips reparse points, so the double-walk cannot occur. Re-confirmed on M6C: **0** double-walked rows. The fix (`c34d276`) is correct by inspection; **no run has tested it** | A Mac where the System volume is genuinely mounted twice |

---

## 7. Open questions recorded, not answered

- **Should `text_content` be eligible for network-identifier patterns at all?** Asked twice, and the
  answer is that **it is the wrong question** — a blanket exclusion deletes the real MAC a person typed
  into a shell transcript and every LAN address in a document. P4-3 answered it with per-pattern
  discriminators instead. **Two residual FP classes remain, measured and left alone:** a dot-separated
  timestamp still reads as a quad (`2025-09-17 19.24.33.112`), and a quad inside a longer opaque token
  (`-1.0.1.1-fXqMEQ`) does too. Both rare, neither a version label.
- **Spotlight `kMDItemAccountHandles`** mixes real phone numbers with localized UI strings, so it has
  no single meaning to name a column after. Left visible and unclaimed rather than guessed at.
- **Why was the unelevated M6B sweep 5× slower than the elevated M0-R?** 20,140 documents in ~30 min
  vs 20,137 in 13 min. Most likely permission-denied retries in the content walk. Not investigated; if
  a future elevated sweep is fast again, that confirms it and it is a non-issue.

---

## 8. The five rules this programme cost a round each to learn — read before proposing anything

1. **The obvious rule is wrong more often than not.** It was wrong **five times in the macOS pass
   alone**: downgrading Solana hits, the curve test as an admission gate, dropping Spotlight's OS
   catalogue on the `com.apple.*` bundle id, a blanket marker for hex blobs, and an
   "exact duplicate" column that was only duplicate *on the intersection*.
2. **Measure the UNION, not the intersection.** `kMDItemAppEntityTitle` matched `kMDItemDisplayName`
   on **359/359** rows carrying both — and appeared on 218 rows carrying only it.
3. **A filtering signal must describe the OBJECT or the ACTOR, never the WRITER** (`CLAUDE.md` §1b).
4. **Agreement between two measurements of the same DERIVED field is not corroboration.** Two real
   hosts, two dates, both agreed Spotlight's parent chain was unresolvable — both were reading the same
   mis-parsed bytes. Only **external ground truth** caught it.
5. **A `0` is not a pass.** M6B's `vm-results` count read 0 because FSEvents was unreachable
   unelevated, not because the rule worked. **Check the artifact is populated before reading a rule's
   count.**
