# Gateway Review — macOS System Keychain: non-interactive Wi-Fi password recovery

> **Scope:** recovering saved Wi-Fi PSKs on macOS without raising a per-item authorization dialog on
> the target machine. Windows (`netsh wlan show profile key=clear`) and Linux
> (`/etc/NetworkManager/system-connections/*.nmconnection`) are already non-interactive and in scope
> of the approved OS-Artifacts gateway — **this review is macOS-only.**

## 0. Why this needs its own review

`docs/decisions/os-artifacts-metrics.md` §5 approved reading Wi-Fi passwords *via the `security` CLI*.
This proposes something materially different: **decrypting a credential store's file format directly.**
That is a new capability class, not a tweak to an approved one, so Planning.md §0.1 applies.

## 1. The measured problem

Real host, 2026-08-24, elevated (root), 64 saved networks:

| Observation | Value |
|---|---|
| Networks with connection history | 63 |
| Passwords recovered | **0** |
| Keychain authorization dialogs raised on the target | 25 (the cap; uncapped it is 64) |
| Failure mode of each attempt | `TimeoutException` after 5 s |

Three findings, all independent:

1. **`/usr/bin/security` is not in the Keychain item's ACL**, so `-w` hands the request to SecurityAgent
   and a human must authorize *each item*. This is not a permissions problem root can solve.
2. **The System keychain has no user-typeable password.** It is unlocked at boot from
   `/private/var/db/SystemKey`. The operator entered correct admin credentials and was still refused —
   there is no credential that satisfies that dialog.
3. **Any timeout loses.** A dialog waiting on a human outlives any bounded child-process timeout, so
   even a cooperative operator gets `TimeoutException` unless the timeout is raised past human
   reaction time — which then blocks the scan for minutes.

Beyond usability this is a **forensic footprint** problem: 64 modal dialogs is a large, visible,
operator-driven interaction with the evidence machine.

## 2. Industry standard — tier-one tools

| Tool | Approach on macOS |
|---|---|
| **Magnet AXIOM / OUTRIDER** | Lists *Wi-Fi Saved Passwords* as a named artifact; macOS collection requires Full Disk Access. Keychain material is acquired and processed as a **file artifact**, not by driving `security` per item. |
| **Cellebrite Digital Collector** (ex-BlackBag MacQuisition) | Images/collects keychain files for offline processing in Inspector. |
| **Elcomsoft Password Digger / Phone Breaker** | Explicitly parses `System.keychain` / `login.keychain-db` **offline**, decrypting with the master key. |
| **FTK / EnCase** | Image-first, then parse the keychain container via plugin. |
| **KAPE** | Windows-only; no macOS path. |
| **Velociraptor** | Collects files by glob; no built-in keychain decryptor. |

**The pattern is unanimous: nobody drives `security` item-by-item.** Every tier-one product treats the
keychain as a *file format to parse*, because that is the only approach that is non-interactive,
scriptable, and repeatable — the three properties an evidence tool needs.

## 3. Open-source baseline

| Project | Relevance |
|---|---|
| **chainbreaker** (n0fate) | The canonical reference. Reads `/private/var/db/SystemKey`, derives the master key, walks the keychain's table/record structure, decrypts generic-password items (3DES-CBC). Documents the format end to end. |
| **mac_apt** (Yogesh Khatri) | Has a KEYCHAIN plugin built on the same format knowledge — a DFIR-tool-shaped precedent, not just a research script. |
| **AutoMacTC**, **UAC** | Collect keychain files; do **not** decrypt. |
| **keychaindump** (juuso) | Scrapes `securityd` process memory for the master key. **Rejected outright** — reading another live process's memory is far more invasive than reading two files, and is not defensible on an evidence machine. |

## 4. Magnet OUTRIDER cross-reference

OUTRIDER is the closest analog and carries the most weight here (§0.1 step 3). It exposes *Wi-Fi Saved
Passwords* on macOS behind Full Disk Access + admin, and produces its intel unattended "in under six
minutes." **An unattended run of that length cannot include 64 human-authorized dialogs.** Magnet does
not publish the mechanism, so this is inference from observable behaviour rather than a documented
fact — but it is only consistent with file-level parsing, which is also what its lab-side sibling
(AXIOM) demonstrably does.

**Parity gap:** ForenSight currently claims this artifact and delivers **zero** of it on macOS.

## 5. Architectural options

### Option A — Keep the `security` shell-out, raise the timeout
Raise `KeychainTimeout` 5 s → 60 s so a human can click *Allow*.

- ✅ ~1 line; no new format code.
- ❌ Still one dialog per network; still capped; still unusable at 64.
- ❌ Blocks the scan on human reaction time; a 64-network host could stall for an hour.
- ❌ Fails the operator's actual requirement and leaves the OUTRIDER parity gap open.

### Option B — Parse `System.keychain` directly against `SystemKey` *(Recommended)*
In-process, read-only reads of two fixed OS paths: `/private/var/db/SystemKey` (master key) and
`/Library/Keychains/System.keychain` (the store). Derive the key, walk the record tables, decrypt the
generic-password items whose service is the AirPort network password, emit the PSK onto the existing
`password` column.

- ✅ **Zero dialogs.** Non-interactive, so the 25-cap disappears — all 64 networks in one pass.
- ✅ Two read-only file reads replace 64 child processes: a **smaller** footprint, not a larger one.
- ✅ Matches what every tier-one tool does; closes the parity gap.
- ✅ Same evidence path as the rest of the module (bounded read → parse → fact), directly unit-testable
  against a synthetic keychain fixture, no elevation needed to test the parser.
- ❌ Real implementation cost: Apple's keychain container format + 3DES-CBC unwrap, ~400–600 LOC.
- ❌ Root required to read `SystemKey` (unchanged — root was already required).
- ⚠️ **Unverified:** behaviour on Apple Silicon with FileVault enabled. `SystemKey` is expected to be
  present and sufficient, but I have not confirmed it on this host and will not claim otherwise.

### Option C — Preserve the keychain files, decrypt in Lab Mode
Copy `System.keychain` + `SystemKey` into the output folder on-scene; decrypt at HQ.

- ✅ Cleanest chain of custody; smallest on-scene footprint.
- ❌ **Does not show passwords in the on-scene report**, which is the stated requirement.
- ❌ Writes real credential material to the output folder as a side effect.
- → Best as a **later Lab-Mode addition on top of B**, not instead of it.

## 6. Recommendation — Option B

With these guardrails, none of which are negotiable:

1. **Root required.** Degrade to an empty column and disclose, exactly as today.
2. **Amended by owner decision: saved Wi-Fi passwords are collected by default on every elevated scan, Live Triage included.** `--wifi-passwords` is accepted as a compatibility no-op and the GUI control is removed. The footprint still discloses the clear-text read; an unprivileged scan records that it was not read. (Originally: opt-in, no default scan reads a credential store.)
3. **Strictly read-only.** Two `FileStream` opens, `FileAccess.Read`, bounded. Never a write, never a
   `security -T` ACL modification, never another process's memory.
4. **Exports keep masking** the `password` field; the on-screen report keeps showing cleartext, per
   locked product policy.
5. **Footprint discloses** both paths read, the item count decrypted, and the count that failed — plus
   the Apple-Silicon/FileVault verification status, stated as unverified until run on such a host.
6. **Scope limited to AirPort network passwords.** The keychain also holds application passwords,
   certificates and private keys; this module decrypts **only** Wi-Fi PSK items and nothing else.

Guardrail 6 is the important one. A general keychain dumper is a materially larger capability than
"show the Wi-Fi passwords in the report", and expanding into it would need its own review.
