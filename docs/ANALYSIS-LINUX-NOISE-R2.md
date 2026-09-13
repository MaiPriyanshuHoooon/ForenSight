# Linux noise analysis — round two (L8), post-defect sweep

**Source:** `vm-results/linux/verify/full-sweep-defects-20260913T174407Z/` — Ubuntu 26.04 aarch64 VM
`priyanshu-VMware20-1`, elevated `--lab`, 2026-09-13. **15,413 facts.** Reasoned by Fable over the real
`facts.json` + `footprint.json`. The python for each number is in §9.

## Orchestrator verification — read this first

Every count below was **independently recomputed by the main session** against `facts.json` on
2026-09-14 before anything was built. All reproduced exactly: 4,202 harness rows · 885 D-A1 · 1,960
D-A4 · 11 + 9 D-A5 · 2 D-A6 · 4,920 → 1,672 L-AUD-SESSION (1,212 instances + 460 singles) · 12,404 raw
lines conserved · 153 cron instances (root 103, evidence2 50) · 394 denials → 41 shapes · 2,139
journald harness rows · 53 / 28 / 13 D-J2/D-J1 · 1,342 carver + 400 htree ext4 rows · 347 dpkg-named
rows · 336 CRON → 7 · 100 carve duplicates · Accounts 3 users / 11 groups.

Premise checks run by the orchestrator, and the corrections they forced:

| Proposal | Check | Result |
|---|---|---|
| L-AUD-SESSION | do the two genuine failed logins stay standalone? | ✅ `USER_AUTH, USER_LOGIN` on `/dev/tty1` (09-11 20:55Z) and `USER_LOGIN, USER_ACCT` on `sshd` (09-11 22:41Z) both remain single rows; 0 instances hold a failed `USER_LOGIN` with no `USER_START` |
| **L-DPKG-STAGING** | is every dpkg-named deletion inside a dpkg transaction? | ⚠️ **CORRECTED 347 → 330.** The 330 deletions at `2026-09-06T08:31Z` match the dpkg.log transaction at 14:01 IST. The **17 at `10:52Z`** (`pam_nologin.so.dpkg-tmp`, `libgcrypt.so.20.7.0.dpkg-tmp`, …) have NO transaction in `Package History` — the corroborated rule KEEPS them. Ship with corroboration; the measured marginal count is **330**. |
| **L-ACCT-HUMAN** | could a backdoor account survive? | ⚠️ **AMENDED.** As proposed, `useradd -r -s /bin/bash backdoor` (uid < 1000, login shell) would be dropped. Add a survival test: **keep any account whose shell is listed in `/etc/shells`** (the OS's own list of valid login shells — an OBJECT property). On this host the only login-shell accounts are uid 0 / 1000 / 1001, so the count is unchanged (3 users). |
| **L-PODMAN-SCAFFOLD** | are the 8 entries OCI mount destinations? | ⚠️ **AMENDED wording.** Checked `config.json` for 6 containers on the VM: `/etc/hosts`, `/etc/resolv.conf`, `/etc/hostname`, `/run/.containerenv`, `/sys`, `/proc` ARE `mounts[].destination` in every one (`/bind`, `/data` also in the 2 seeded ones). `/etc` and `/run` are NOT destinations — they are **ancestor directories of destinations**. Rule: drop an upper-layer entry that is a mount destination, or a directory entry that is an ancestor of one; a real write such as `/etc/passwd` keeps its own row. |
| L-DEL-BURST | does the verify gate count seeded ext4 rows? | ✅ `verify-linux-module.sh` has no ext4 row-count expectation. Aggregation (names kept) is safe. |
| D-E1 | should the runner clean outputs before the sweep? | ❌ **DECLINED.** Deleting the previous run's outputs is itself what creates the deleted inodes on the same ext4 volume — cleaning earlier moves them, it does not remove them. A measurement artifact; stated, not fixed. |
| optional L-JNL-PKEXEC / CONTAINERD / ANACRON / PODMAN | — | **Not built this round** — 13–72 rows each; revisit if they matter after the main rules. |

---

`Audit Log (auditd)` 4,920 (31.9%) + `Auth / Logons (journald)` 3,270 (21.2%) + `ext4 Journal (Deleted)`
2,482 (16.1%) = **69.2% of the exhibit.** Then `Carved File` 1,289 · `System Journal (journald)` 782 ·
`PII Hit` 756 · `Cookies` 198 · `Cache` 194 · `Keyword Hit` 144 · `Podman Container Changes` 138 ·
`Accounts` 135 · `Binary Integrity` 121.

**The headline of this round is different from Windows.** The Linux exhibit is not dominated by
system-noise *rows* that need removing; it is dominated by **one act spread across several rows (§2c)**
and by **parser defects**, two of which hide seeded attacker evidence. Almost every proposal here is an
aggregation or a fix, not a filter — and the two filters proposed are small.

## 0. What already runs — calibrate against this

| Artifact | Already suppressed before `facts.json` | In `facts.json` |
|---|---:|---:|
| Audit Log (auditd) | **6,050** ambient events dropped at collection (SERVICE_*, BPF, NETFILTER_CFG, CRED_REFR, AppArmor STATUS); ms-level record merge + pid-chained login merge (§2c) | **4,920** |
| Auth / Logons (journald) | sudo PAM triplet merged into the command; 11,437 machine PAM sessions dropped (round one) | **3,270** |
| ext4 Journal (Deleted) | 7,159 inodes recovered; **4,244 `path_confidence=none`** collapsed into ONE summary row (L5-R1); seven `ext4del-*` path rules classify-drop pathed rows | **2,482** |
| System Journal (journald) | **479,963 of 500,000** records dismissed at collection by producer; **19,255** delegated to Auth/Logons | **782** |
| Carved File | **65** cap-blobs (3.66 GB) dropped before write (L5-R2) | **1,289** |

Two facts about the auditd source that frame every number below:

- `audit.log.1` has **30,029 lines, capped at 20,000** (newest kept). The artifact's span is therefore
  **2026-09-02 03:02 → 09-13 17:44**; journald auth reaches back to **08-16**. That, not a parser
  difference, is why auditd shows 148 sudo elevations where journald shows 1,062 — within auditd's own
  span journald has **97** sudo rows and **886** SSH logins, against auditd's 148 and **887**.
- **Every `addr=` value in the whole artifact is `172.16.247.1`** (6,200 occurrences across raw lines;
  the rest are `?`). There is no other remote address anywhere in this auditd log.

## 1. The §1a picture, quantified

### Audit Log (auditd) — 4,920

**The harness.** 3,441 rows carry `remote_addr=172.16.247.1` directly. Attributing by *session* (every
row whose real `ses` also appears on a row with that address) gives **4,202 of 4,920 (85.4%)** —
**887 SSH sessions, all 887 from the Mac.** This is a MEASUREMENT artifact of the VM workflow
(`push`/`rsync`/`verify` over SSH), **not a rule**: a real remote login is exactly what must never be
filtered. Read every auditd count below knowing 85% of the rows are the operator logging in.

**What one SSH session looks like today — four rows for one act.** Traced end-to-end on `ses=113`:

| # | `record_types` | pid | `ses` shown | `outcome` shown | what it is |
|---|---|---|---|---|---|
| 1 | `USER_LOGIN, USER_ACCT, USER_START` | 9579 | **4294967295** | **Failed** | PAM: account check, session open (`USER_START` carries `ses=113`, `auid=1000`) |
| 2 | `LOGIN, SYSCALL, PROCTITLE` | 9579 | 113 | Success | kernel assigns auid/ses (`/proc/self/loginuid` write) |
| 3 | `CRED_ACQ` | 9617 | 113 | Success | the unprivileged child's `setcred` |
| 4 | `USER_END, CRED_DISP` | 9579 | 113 | Success | logout, 50 s later |

**884 of the 887 SSH sessions have exactly this 4-row shape.** Row 1's `outcome=Failed` and
`ses=4294967295` are both defects (D-A1, D-A4 below), not noise. A sudo inside the session adds
2–3 more rows (`USER_ACCT, CRED_REFR` / `USER_START` / `USER_END`), split by a 1 ms boundary (D-A2).

**Composition by actor process** (`executable`): `sshd-session` 3,545 · `cron` 471 · `sudo` (sudo-rs,
`/usr/lib/cargo/bin/sudo`) 354 · `fusermount3` 178 · `systemd-executor` 90 · `cupsd` 88 ·
`gdm-session-worker` 55 · `systemd-detect-virt` 28 · `dbus-daemon` 18 · `auditctl` 14 · `apparmor_parser` 11.
The seeded account `evidence2` appears on **240 rows**: 151 cron PAM sessions, 65 AppArmor denials,
24 login-uid assignments — every one a shadow of the seeded cron job (see System Journal below).

### Auth / Logons (journald) — 3,270

**2,139 rows (65.4%) carry `remote=172.16.247.1:<port>`** — all 2,137 `login_success` rows plus two.
The 1,062 `sudo` rows carry no remote field; they sit inside those same sessions by construction but
that cannot be proven row-by-row. Round one's DECLINE stands: the artifact is clean of machinery. What
round one missed is a **recall defect** (D-J2): 28 seeded invalid-user SSH attempts and 3 `su` switches
into `evidence2` are present but unclassified — `event_type`, `user` and `remote` all empty.

### ext4 Journal (Deleted) — 2,482

1 summary row + 2,481 named rows: `name_only` 2,382 · `complete_live_matched` 93 · `name_ambiguous` 6.
Of the 2,481: **1,342 are ForenSight's own previous carve outputs** (`<hash>_PNG_image.png`, deleted by
the verify runner's cleanup between sweeps) and **400 are the seeded htree fixture** (`h<n>_<m>.txt`,
all deleted 2026-09-11 22:47) — together 70% of the artifact is the workflow itself. That is a
measurement artifact; on a real target neither exists. What remains is dpkg atomic-write staging
copies + dpkg control files (330 corroborated, a rule), 44 rows with a resolved `/home` path (kept),
and a long tail of service state.

## 2. Proposed rules — measured SEQUENTIALLY, in the order to apply them

Overlap is real; these are marginal counts. Mechanism per rule; collector + method named; FP checked
against user content (`/home/*/{Desktop,Documents,Downloads,Pictures,.ssh}`), browser evidence, shell
histories and the seeded `evidence*`/`forensight-seed`/`FORENSIGHT-*` artifacts.

### 2.1 Audit Log (auditd) — 4,920 → ~1,146 (−76.7%), NOTHING removed that is not already ambient

| Step | Rule | Signal — what it describes | Rows | FP |
|---|---|---|---:|---:|
| **L-AUD-SESSION** | **§2c: one PAM session = one row.** Group on the auditd-assigned `ses` (real, not the sentinel) + the actor `exe` + source file; open at the first record, close at `USER_END`/`CRED_DISP`/`USER_LOGOUT` (a later record for the same key opens a NEW instance — `ses` counters restart at boot; 254 `(file, ses)` pairs carry more than one `LOGIN`, max 7). Pre-`LOGIN` records still carry the unset sentinel by construction (§1b/§8.1 trap) — bind them by the existing pid-chain to the `USER_START` that carries the real `ses`. Sudo/pkexec elevations are their own instances (different `exe`), never folded into the login. | **4,920 → 1,672** (1,212 instances + 460 standalone) | **0** — 12,404 raw lines in, 12,404 out; both genuine failed logins stay standalone (§3) |
| **L-AUD-CRON** | **§2c: cron PAM sessions → one row per account** with `run_count`, `first_run`, `last_run`, `median_interval` (cadence is the intelligence: a beacon reads as a cadence) and every raw line. auditd's cron record carries NO command — the command is in the System Journal `CRON` line and the job in `Persistence (cron)`; this artifact only attests *that* cron opened a session for an account. Keyed on the ACTOR (`acct`), the field auditd fills from the crontab owner. | 153 instances → **2** rows (`root` 103 runs, 09-02 03:04 → 09-13 17:31, median 780 s; `evidence2` 50 runs, 03:16 → 09-13 14:30, median 1,380 s) → **1,521** | **0** — the seeded `evidence2` job survives as its own row, more legible than 151 |
| **L-AUD-DENIAL** | **§2c: AppArmor/seccomp/TRUSTED_APP → one row per distinct denial shape** `(record type, apparmor verdict, operation, profile, denied object name, comm, mask, account)` with `count`, `first`, `last`, all raw lines. The profile names the confined OBJECT, `comm` the ACTOR, `name` the object denied — all auditd's own fields. Nothing is removed: a denial of a user-launched process stays, once, with its count. | 394 → **41** shapes (32 without account) → **1,168** | **0** — 5 shapes name `evidence2` (its `fusermount3`/`unprivileged_userns` denials), all kept |
| **D-A5 fix** | (defect, not a rule — see §7) the 11 `apparmor="STATUS"` and 9 `SERVICE_START/STOP` rows the ambient filter already intends to drop | → **1,148** | — |
| **D-A6 fix** | the 2 NUL-prefixed lines become 2 `DAEMON_START` records, which are ambient | → **~1,146** | — |

**Mechanism:** all §2c aggregation inside `src/ForenSight.Modules/linux/LinuxAuditCollector.cs` —
`RegroupSessionEvents` becomes the instance model above (keep the pid-chain for the pre-`LOGIN` bind;
replace the `(phase, pid, ses)` logout key and the single-record-only chaining); `L-AUD-CRON` and
`L-AUD-DENIAL` are a second pass over the instances/standalones before `ToConsolidatedFact`. Disclose
each in the footprint with its count. No `noise-rules.json` entry — there is no path to glob.

**What the session row should carry (§4B):** `session_start`, `session_end`, `duration`, `remote_addr`,
`user_account`, `outcome` (see D-A1), `elevations` (count of sudo/pkexec instances sharing the `ses`),
`record_count`, `raw_line`. Drop nothing else.

**All sudo-related counts are real evidence and are KEPT as rows:** 148 sudo elevation instances
(median duration 0 s, max 604 s) and 3 pkexec. They carry no command here — sudo-rs on this host writes
no `USER_CMD` record (0 rows contain `cmd=`); the command line is in journald's 1,062 sudo rows.

### 2.2 ext4 Journal (Deleted) — 2,482 → ~184

| Step | Rule | Signal | Rows | FP |
|---|---|---|---:|---:|
| **L-DPKG-STAGING** | `file_name` ends `.dpkg-tmp` / `.dpkg-new` / `.dpkg-old` / `.dpkg-dist` (dpkg's own atomic-write naming, `dpkg(1)`) or is a dpkg control file (`.md5sums .list .preinst .postinst .prerm .postrm .triggers .shlibs .symbols .conffiles .templates .config`, the `dpkg-deb(1)` control-member names) **AND** the deletion falls within ±120 s of a dpkg.log transaction. The name describes what the OBJECT **is** (§1a *"atomic-write staging … the write, not the document"*, the analogue of W-SIDECAR); the transaction corroborates the ACTOR, so a suspect naming a file `secret.dpkg-tmp` outside any package operation is not eaten. **dpkg.log is written in LOCAL time** (IST here) — 14:01:22 IST is 08:31 UTC; a trap for the builder. | **330** corroborated (orchestrator-corrected from 347; the 17 at 10:52Z have no transaction and are KEPT) → **2,152** | **0** — none under `/home`, none matching a seed name |
| **L-DEL-BURST** | **§2c: a deletion burst is one act.** `name_only` rows (no path, `size_bytes=0` on 2,449 of 2,482, `recoverable=false` on 2,481 — nothing here can ever be scored) whose `deleted_time_utc` chain with gaps ≤ 5 s and reach ≥ 20 rows → ONE row per burst carrying `count`, `first`/`last`, the dir/file/symlink split and **every name**. Same construction as L5-R1's summary row, but for named inodes. Deletion bursts may only ever be AGGREGATED, never removed. | Fable measured 2,045 `name_only` → **5** burst rows (1,288 · 511 · 82 · 57 · 35) + 72 singles after the 347-row staging rule; with the corrected 330 the 17 kept staging rows fall into this pass — re-measure on the build | names kept — the 400 seeded `h<n>_<m>.txt` land inside the 511-row burst (they WERE one `rm -rf`); `FORENSIGHT-PATH-DEL-224725-L3.txt` and all 44 `/home` pathed rows stay individual |

**Mechanism:** both inside `src/ForenSight.Modules/crossplatform/LinuxDeletedCollector.cs` at the
emission point that already builds the L5-R1 summary (the bulk-deletion summary builder).
`NoiseClassifier` cannot do L-DPKG-STAGING: its `PathFields` deliberately exclude `file_name`, and a
`name_only` row has no path field to glob. Hard-exclude at collection is justified for the staging rule
because a name-only, size-0, unrecoverable row can never be rescued by a score — disclose the count.
L-DEL-BURST removes nothing.

### 2.3 System Journal (journald) — 782 → 453

Groups are disjoint by `syslog_identifier`, so marginal = standalone here.

| Rule | Signal | Rows | FP |
|---|---|---:|---:|
| **L-JNL-CRON** | **§2c: `CRON … (acct) CMD (command)` → one row per `(account, command)`** with `run_count`, `first`, `last`, `median_interval`, all raw lines. The account and command are cron's own fields. | 336 → **7** → **453** | **0** — `(root) CMD (/tmp/.systemd-helper 3)` becomes ONE row saying *145 runs, 08-16 19:21 → 09-13 14:30, every ~17 min* — the seeded persistence, finally legible; `(evidence2) CMD (/usr/bin/env true)` 111 → 1 |
| optional L-JNL-PKEXEC | `pam_unix(polkit-1:session): session opened … by priyanshu` (24) is the PAM shadow of the 37 `Executing command [COMMAND=…]` lines | 61 → 37 | 0 — *not built this round* |
| optional L-JNL-CONTAINERD | 13 byte-identical `failed to load cni during init` errors → 1 with count | 13 → 1 | 0 — *not built this round* |
| optional L-JNL-ANACRON | `Job 'X' started` / `Updated timestamp` / `terminated` per job run → 1 row per run | 64 → ~12 | 0 — *not built this round* |
| optional L-JNL-PODMAN | `container create/init/start <id>` are the three records of one `podman run` | 275 → ~203 | 0 — *not built this round* |

**Mechanism:** `src/ForenSight.Modules/linux/JournaldCollector.cs` `Collect`, after the producer filter
— a §2c pass keyed on parsed `(account, command)` from the CRON message. The CRON `uid`/`user_account`
column reads `root` on all 336 rows (it is the WRITER, cron itself); the actor is the `(acct)` inside the
message — §1b: key on the message's account, never on the row's uid.

### 2.4 Carved File — 1,289 → 1,189

| Rule | Signal | Rows | FP |
|---|---|---:|---:|
| **L-CARVE-DUP** | **§2c: identical bytes carved at several offsets is one object.** 80 sha256 groups hold 100 duplicate rows (PNG 45 groups, BMP 32). One row, every offset in a `duplicate_offsets` field. | **−100** → **1,189** | **0** — same hash, same bytes |

**Not a rule, a measurement to run:** this sweep carved the **full surface** (footprint: *"SCOPE: full
surface"*), so every allocated PNG icon on the volume was carved as if recovered — 357 PNG and 70 BMP
under 1 KB. `--carve-free-space-only` already EXISTS (`CarvingModule.cs`, allocation map read from the
filesystem — the OBJECT's own allocation state, §1b-legal) and nobody has measured what it removes.
Run a sweep with it before proposing anything else here.

### 2.5 Podman Container Changes — 138 → 12–18

| Rule | Signal | Rows | FP |
|---|---|---:|---:|
| **L-PODMAN-SCAFFOLD** | Every one of the 15 upper layers carries the same 8 entries: `/etc/hosts`, `/etc/resolv.conf`, `/etc/hostname`, `/run/.containerenv` (0-byte bind-mount placeholders) and the dirs `/etc`, `/run`, `/sys`, `/proc`. **Native signal: the container's own OCI spec** (`overlay-containers/<id>/userdata/config.json`, `mounts[].destination`). Drop an upper-layer entry whose path IS a mount destination in its own spec, or a DIRECTORY entry that is an ancestor of one (orchestrator-verified: `/etc` and `/run` are ancestors, not destinations). A write inside the container to `/etc/hosts` lands in the bind-mounted file, never in the layer; a real `/etc/passwd` write keeps its own row. | 8 × 15 = **120** (+6 if `/bind`, `/data` are volume mounts in the seeded containers — they are) → **12–18** | **0** — `/tmp/evil.sh` ×3 and `/tmp`, `/bin`, `/var` for those containers survive |

**Mechanism:** hard-exclude at collection in `src/ForenSight.Modules/linux/LinuxPodmanLabCollector.cs`
where the diff is walked, with the count disclosed. **If a container has no readable `config.json`,
drop nothing for it** — never fall back to a name list.

### 2.6 Accounts (passwd/group) — 135 → 14

| Rule | Signal | Rows | FP |
|---|---|---:|---:|
| **L-ACCT-HUMAN** | Keep a user when `uid == 0`, or `UID_MIN ≤ uid ≤ UID_MAX` from `/etc/login.defs` (the OS's own human/system boundary; here 1000–60000, which also excludes `nobody` 65534 and snapd's 524288/584788), or `home_dir` under `/home`, **or its shell is listed in `/etc/shells`** (orchestrator amendment — keeps a `useradd -r -s /bin/bash` backdoor). Keep a group when it has members or `GID_MIN ≤ gid ≤ GID_MAX`. All are properties of the OBJECT (the account). If `login.defs` is unreadable, drop nothing. | users 52 → **3** (`root`, `priyanshu`, `evidence2`), groups 83 → **11** (`adm cdrom sudo dip plugdev users scanner lpadmin lxd priyanshu evidence2`) → **14** | **0** — seeded `evidence2` survives as user and group |

**Mechanism:** in the collector that emits `Accounts (passwd/group)`, with a disclosed count.

### 2.7 Clean — no rule

- **PII Hit 756:** 514 in Desktop/Documents/Downloads/Pictures, 240 elsewhere under `/home` (218 are
  the seeded `Dropbox/` and `OneDrive/` copies of the same documents — evidence), 1 `/var`, 1 pathless.
  **Zero rows inside distro/system files.** Clean.
- **Cookies 198 · Cache 194 · Keyword Hit 144 · Browsing History 62:** browser evidence, clean.
- **Binary Integrity 121:** 115 ELF images of running processes + 6 shell profiles. dpkg `.md5sums`
  integrity would mark the stock, unmodified ones, but that cannot be measured from this file and the
  hash-match analyzer must still see the row. Leave for a round that wires `DpkgFileOwnership` into it.

## 3. What must SURVIVE — named, with counts

- **The two genuine failed logins in auditd:** `USER_AUTH, USER_LOGIN` (priyanshu, `/dev/tty1`) and
  `USER_LOGIN, USER_ACCT` (priyanshu, `sshd`, a connection that never opened a session). Both stay
  **standalone rows with `outcome=Failed`**, and are the only login rows that should say Failed once
  D-A1 is fixed.
- **Every console login:** 11 `gdm-session-worker` instances + 28 standalone `/dev/tty*` rows.
- **Every audit-configuration act:** 20 rows carrying `CONFIG_CHANGE` (auditctl) and 2 `USYS_CONFIG` —
  an admin changing the audit rules is the anti-forensics tell; standalone, untouched.
- **Every sudo/pkexec elevation:** 148 + 3 instances, one row each.
- **`evidence2`:** 1 cron row (50 runs), 5 denial shapes, 4 other instances in auditd; the
  `(evidence2) CMD (/usr/bin/env true)` row in the System Journal; user + group in Accounts;
  `/home/evidence2/...` PII, Document Content and Podman rows untouched.
- **`/tmp/.systemd-helper`:** the 145-run CRON aggregate row, and the 3 `Persistence (cron)` entries.
- **`/tmp/evil.sh` ×3** in Podman Container Changes.
- **ext4:** all 44 `/home`-pathed rows, `FORENSIGHT-PATH-DEL-224725-L3.txt` as its own row, the L5-R1
  summary row, the 17 uncorroborated `.dpkg-tmp` rows at 10:52Z; the 400 seeded `h<n>_<m>.txt` names
  inside the 511-row burst (every name carried).
- **AppArmor denials:** all 41 shapes, with counts — including the 3 `userns_create` rows for
  `ubuntu-insights`.
- **Raw evidentiary record:** 12,404 auditd raw lines before and after.

## 4. Assessed and NOT built this round

- **Allocation-aware carving** — flag exists, unmeasured (§2.4). Measure first.
- **dpkg ownership on Binary Integrity** — right signal, unmeasurable here (§2.7).
- **A `Risk Indicator` on auditd sessions** ("first login from this address", "outside working
  hours") — everything here is one address and one operator; nothing to calibrate against.
- **Self-exclusion of the tool's own files from content extraction** — *adopted as a small fix, see
  §7 D-C1.* 46 hits are the sidecar and repo copied into `/home/priyanshu/{sidecar,gui,ForenSight}` for
  the runner: Keyword 22/144, Regex 7/9, Document Content 11/72, PII 6/756.

## 5. Declined

- **uid/auid filtering on either auth artifact** — stays declined per CLAUDE.md §1b. Confirmed again:
  the CRON rows' `uid=0` is cron (the writer); the actor is inside the message.
- **Removing cron PAM sessions from auditd as "would exist while asleep".** They would — but the seeded
  attacker job is exactly what produces them, and auditd may be the only surviving trace if syslog is
  wiped. Aggregate (L-AUD-CRON), never remove.
- **Removing AppArmor denials for dpkg-owned profiles (snapd, cups, fusermount3).** A denial is a
  blocked act; the confined program being stock does not make the denied object uninteresting.
  Aggregate, never remove.
- **A hand-built denylist of auditd `comm` names** (`cupsd`, `snap-update-ns`, `ubuntu-insights`…).
  Rots, and L-AUD-DENIAL subsumes it.
- **Filtering `Podman Container Changes` by a fixed filename list** without the OCI spec (§2.5).
- **Any rule keyed on `172.16.247.1`.** Measurement artifact; the product must never learn an address.
- **D-E1 runner clean-up** — see the verification table at the top.

## 6. §2c and §4 findings

- **§2c is the whole story on Linux.** SSH session 4 → 1, sudo elevation 2–3 → 1, cron 3 → 1 per run
  and 153 → 2 per account, denials 394 → 41, CRON journal 336 → 7, carve duplicates 100 → 0.
- **§4 columns — the report already handles the structural cases:** `facts-table.js` drops all-empty
  columns from the display and states constant columns once. So auditd's `audit_key` (100% empty — no
  `-k` watch rules on this host) and `working_directory`, ext4's `extents` / `links_count` /
  `recoverable` / `source`, Cache's `documents`/`media`/`archives`, Binary Integrity's
  `double_extension` need **no collector change**. Do not prune them from the schema — on a host with
  `auditctl -w` rules `audit_key` and `file_path` are the point.
- **§4A decode, collector-side (auditd):** `syscall` is a raw number on 1,447 rows while auditd's own
  enriched `SYSCALL=write` name is already parsed — emit `write (64)`. `event_type` shows a raw auditd
  type name on **1,576 rows** (`CRED_ACQ` 886, `AVC` 306, `USER_END` 150, `SECCOMP` 50…) because
  `SessionPhase` only relabels multi-type rows; after L-AUD-SESSION most vanish, the rest need plain
  labels (`AppArmor denial`, `seccomp violation`). `login_uid`/`session_id` show the u32 sentinel
  `4294967295` on 2,176 rows — see D-A4.
- **§4B derived fields worth adding:** session `duration` and `elevations`; cron `median_interval`;
  denial `count`/`first`/`last`.

## 7. Defects — bugs, not noise (the most valuable findings of this round)

| # | Where | What | Measured | Fix site |
|---|---|---|---:|---|
| **D-A1** | auditd | **885 SUCCESSFUL logins report `outcome=Failed`.** OpenSSH's `audit-linux.c` writes `USER_LOGIN … res=failed` for the client's initial `none` auth probe on EVERY connection (`terminal=sshd`, OpenSSH's spelling; PAM uses `ssh`) and writes nothing on success. `Pick("res")` takes the first record in log order, so the probe's `failed` shadows `USER_ACCT`/`USER_START`'s `success`. | **885** of 1,139 Failed rows carry a `USER_START` | `LinuxAuditCollector.ToConsolidatedFact` — Success if the group reached `USER_START`/`LOGIN res=1`; Failed only when a `USER_LOGIN`/`USER_AUTH` failure has no session open in the same instance |
| **D-A4** | auditd | `session_id` and `login_uid` show `4294967295` on rows whose own `USER_START` carries the real value — `Pick` returns the first non-empty, and the sentinel is non-empty. | **1,960** of 2,176 sentinel rows | same method — prefer a non-sentinel value across siblings; render the remaining sentinel as *"not yet assigned"* |
| **D-A2** | auditd | A sudo elevation is split across rows by a 1 ms boundary: `RegroupSessionEvents` chains only `group.Count == 1` records. | **55** of 65 standalone `USER_START` rows | subsumed by L-AUD-SESSION |
| **D-A5** | auditd | **`IsAmbientKernelEvent` runs on the MILLISECOND group BEFORE `SplitByProcess`.** An ambient record that shares a millisecond with a real event passes as part of that group, is then split into its own row, and survives. Also fuses `CONFIG_CHANGE` (no pid) onto an unrelated `AVC`. | **20** survivors; **7** `AVC+CONFIG_CHANGE` fusions | `ParseLines` — split by process first, then judge each group |
| **D-A6** | auditd | Two lines begin with a run of NUL bytes (auditd's zero-filled block after an unclean shutdown) followed by a real `type=DAEMON_START` record; `LineRe` is anchored at `^` and both become event-less raw rows. | **2** | `ParseLines` — trim leading `\0`/`U+FFFD` before matching |
| **D-J2** | journald auth | **Seeded invalid-user SSH attempts are unclassified.** `FailedRe` matches only `Failed password for …`; with publickey-only auth OpenSSH writes `Invalid user <u> from <ip> port <p>` and `Connection closed by invalid user <u> <ip> port <p> [preauth]`. 28 such rows plus 3 `Connection closed by authenticating user priyanshu` carry `event_type`, `user`, `remote` = empty. The artifact reports **2** `login_failure` in total. Also unclassified: 3 `su: (to evidence2) root on none`. | **28 + 3 + 3** of the 53 event-less rows | `LinuxAuthCollector` failure regex — add the `Invalid user` / `Connection closed by (invalid\|authenticating) user` and `su: (to X) Y on Z` patterns |
| **D-J1** | journald auth | sudo wraps a command longer than `syslog_maxlen` into several lines, each continuation prefixed `[...] `. 13 fragments are emitted as event-less rows and the head row's `COMMAND=` is truncated. | **13** | `LinuxAuthCollector` — join consecutive same-pid sudo lines while the next starts with `[...] ` |
| **D-C1** | content extraction | `ContentExtractionModule` has no exclusion for the resolved sidecar root or the `--output` folder, so the keyword list is indexed against itself. On-scene the examiner's USB carrying both IS mounted on the target. | **46** hits (Keyword 22, Regex 7, Document Content 11, PII 6) | skip the resolved sidecar root and the output root in the walker, disclosed |

D-A1 and D-J2 are the ones to fix first: one labels almost every real login as failed, the other hides
the seeded brute-force entirely. Neither is a noise question.

## 8. Reading the totals honestly

Projected `facts.json` for THIS sweep after everything in §2 (rules + defect fixes): auditd ~1,146 ·
journald auth 3,270 (+31 classified, 13 joined) · ext4 ~184 · Carved 1,189 · System Journal 453 · Podman
12–18 · Accounts 14 — **15,413 → ~10,100**. The honest number is smaller still, because on a real target
none of the harness would exist: no 887 sessions from the Mac, no 1,342 carve outputs, no 400 fixture
files, no 46 sidecar self-hits.

## 9. The python (re-run every number)

```python
import json, re, collections, datetime
P='vm-results/linux/verify/full-sweep-defects-20260913T174407Z/facts.json'
t=open(P).read()
try: F=json.loads(t)
except json.JSONDecodeError: F=[json.loads(l) for l in t.splitlines() if l.strip()]
C=collections.Counter; sub=lambda n:[f for f in F if f['SubArtifact']==n]
A=sub('Audit Log (auditd)'); UNSET='4294967295'
def recs(f):                                   # re-parse the raw lines of one auditd row
    out=[]
    for l in f['Fields']['raw_line'].split('\n'):
        m=re.match(r'^type=(\S+) msg=audit\((\d+\.\d+):(\d+)\):(.*)$',l)
        if not m: out.append(('?',None,None,{},l)); continue
        body=m.group(4).split('\x1d')[0].split('�')[0]
        kv={k:v.strip('"').rstrip("'") for k,v in re.findall(r'(\S+?)=("[^"]*"|\S*)',body)}
        out.append((m.group(1),float(m.group(2)),m.group(3),kv,l))
    return out
real=lambda v:v not in (None,'',UNSET)
real_ses=lambda f:next((kv['ses'] for t,ts,s,kv,l in recs(f) if real(kv.get('ses'))),None)

# §1 harness share by session
hs={(f['Fields']['source_file'],real_ses(f)) for f in A if f['Fields']['remote_addr']=='172.16.247.1' and real_ses(f)}
print(sum(1 for f in A if (f['Fields']['source_file'],real_ses(f)) in hs))            # 4202

# D-A1 / D-A4 / D-A5 / D-A6
print(sum(1 for f in A if f['Fields']['outcome']=='Failed' and 'USER_START' in (f['Fields']['record_types'] or '')))  # 885
print(sum(1 for f in A if f['Fields']['session_id']==UNSET and real_ses(f)))          # 1960
print(sum(1 for f in A if 'apparmor="STATUS"' in f['Fields']['raw_line']), sum(1 for f in A if f['Fields']['event_type'] in ('SERVICE_START','SERVICE_STOP')))  # 11, 9
print(sum(1 for f in A if not f['Fields']['event_id']))                                  # 2

# L-AUD-SESSION replay (open/close instance model)
LIFE={'USER_LOGIN','USER_AUTH','USER_ACCT','CRED_ACQ','CRED_REFR','USER_START','LOGIN','SYSCALL','PROCTITLE','USER_END','CRED_DISP','USER_LOGOUT'}
CLOSE={'USER_END','CRED_DISP','USER_LOGOUT'}; rows=[]; open_={}
for i,f in enumerate(A):
    R=recs(f); types={t for t,*_ in R}; ses=real_ses(f); exe=f['Fields']['executable'] or ''
    if not f['Fields']['event_id'] or not types<=LIFE or ses is None: rows.append(('single',i)); continue
    key=(f['Fields']['source_file'],ses,exe); g=open_.get(key)
    if g is None: g={'key':key,'rows':[]}; open_[key]=g; rows.append(('inst',g))
    g['rows'].append(i)
    if types&CLOSE: del open_[key]
print(len(rows))                                                                         # 1672
cron=[r for r in rows if r[0]=='inst' and r[1]['key'][2]=='/usr/sbin/cron']; print(len(cron), C(A[r[1]['rows'][0]]['Fields']['user_account'] for r in cron))  # 153 {root:103, evidence2:50}
def shape(f):
    for t,ts,s,kv,l in recs(f):
        if t in('AVC','USER_AVC'): return (t,kv.get('apparmor'),kv.get('operation'),kv.get('profile') or kv.get('label'),kv.get('name'),kv.get('comm'),kv.get('denied_mask') or kv.get('mask'),f['Fields']['user_account'])
        if t=='SECCOMP': return (t,kv.get('comm'),kv.get('exe'),kv.get('syscall'),f['Fields']['user_account'])
        if t=='TRUSTED_APP': return (t,re.search(r'"event":"([^"]+)"',l).group(1),f['Fields']['user_account'])
avc=[A[r[1]] for r in rows if r[0]=='single' and A[r[1]]['Fields']['event_type'] in ('AVC','SECCOMP','USER_AVC','TRUSTED_APP')]
print(len(avc), len(C(shape(f) for f in avc)))                                          # 394, 41

# journald auth
J=sub('Auth / Logons (journald)')
print(sum(1 for f in J if (f['Fields'].get('remote') or '').startswith('172.16.247.1')))  # 2139
bad=[f for f in J if not f['Fields']['event_type']]; print(len(bad), sum('nvalid user' in f['Fields']['raw_line'] for f in bad), sum(f['Fields']['raw_line'].startswith('[...]') for f in bad))  # 53, 28, 13

# ext4
E=sub('ext4 Journal (Deleted)'); En=[f for f in E if 'file_name' in f['Fields']]; nm=lambda f:f['Fields'].get('file_name') or ''
carver=re.compile(r'^[0-9a-f]{7,8}_[A-Za-z0-9-]+_[a-z]+\.[a-z0-9]+$'); dpkg=re.compile(r'\.dpkg-(tmp|new|old|dist)$')
ctrl=re.compile(r'\.(md5sums|list|preinst|postinst|prerm|postrm|triggers|shlibs|symbols|conffiles|templates|config)$')
print(sum(1 for f in En if carver.match(nm(f))), sum(1 for f in En if re.match(r'^h\d+_\d+\.txt$',nm(f))))   # 1342, 400
dp=[f for f in En if dpkg.search(nm(f)) or ctrl.search(nm(f))]; print(len(dp))                                 # 347
print(C(f['Fields']['deleted_time_utc'][:16] for f in dp))                     # 08:31Z 330 (dpkg txn) · 10:52Z 17 (no txn)

# System Journal CRON
S=sub('System Journal (journald)'); cr=[f for f in S if f['Fields']['syslog_identifier']=='CRON']
print(len(cr), len(C((re.sub(r'\s+\d+\)$',' N)',f['Fields']['message'])) for f in cr)))                          # 336, 7

# Carved duplicates · Podman scaffold · Accounts
Cv=sub('Carved File'); d=C(f['Fields']['sha256'] for f in Cv); print(sum(v-1 for v in d.values() if v>1))        # 100
Pc=sub('Podman Container Changes'); print(C(re.sub(r'.*/diff','',f['Fields']['path']) for f in Pc).most_common(9))  # 8 entries × 15
Ac=sub('Accounts (passwd/group)'); u=[f for f in Ac if f['Fields']['record']=='user']; g=[f for f in Ac if f['Fields']['record']=='group']
print(sum(1 for f in u if f['Fields']['uid']=='0' or 1000<=int(f['Fields']['uid'])<=60000 or (f['Fields']['home_dir'] or '').startswith('/home')),
      sum(1 for f in g if f['Fields'].get('members') or 1000<=int(f['Fields']['gid'])<=60000))                  # 3, 11
```
