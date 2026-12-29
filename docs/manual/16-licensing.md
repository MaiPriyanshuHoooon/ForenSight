# 16 — Licensing

ForenSight uses **USB-bound offline licensing**. A licence is cryptographically bound to the storage
medium holding the binary and verified with no network connection.

---

## 16.1 The model

```
Device fingerprint  =  SHA-256( salt ‖ storage-media controller serial )
Licence file        =  entitlements + expiry + bound fingerprint, signed Ed25519
Verification        =  signature check against an embedded public key, offline
```

Plus a **signed acquirer manifest**, verified before any memory acquirer runs. There is **no binary
self-hash at launch**: a signed executable cannot carry its own hash, so the executable's tamper evidence
is left to operating-system code signing.

---

## 16.2 The gate fails closed

**A scan refuses to run without a valid licence.** There is no degraded free tier and no unlicensed
mode.

This is enforced at two independent sites: the CLI refuses at launch, and `ScanRunner` refuses again
before it creates `--output`. A missing gate is **not** "no enforcement" — it is a refusal. A caller
that forgets the argument runs **nothing**, never everything.

The shipped program contains no "allow everything" gate. The automated tests use one that exists only in
the test project (`UnenforcedLicenseGate`), so it never reaches a released build.

---

## 16.3 Checking status

```bash
triage license status --license ./license.forensight
```

```
Host device fingerprint : 3169bd4e…  (via macOS ioreg IOBlockStorageDevice, bsd_name disk3)
Licence status          : Valid  (RUNNABLE)
  licensee              : example-lab
  feature tier          : LAB
  issued / expires      : 2026-08-01Z  /  2027-08-01Z
  bound fingerprint     : 3169bd4e…
  clock rollback        : no
  entitled modules      : crossplatform.browser, crossplatform.carving, …
```

---

## 16.4 Fingerprint derivation

| OS | Source |
|---|---|
| Windows | Storage-controller serial via the storage device interface |
| macOS | `ioreg` `IOBlockStorageDevice`, resolved from the `bsd_name` of the volume holding the binary |
| Linux | `/sys/block/<dev>/device/serial` or the udev equivalent |

The binding is to **the physical medium holding the tool binary** — never to another disk. A USB
stick, an external SSD and an internal disk all bind the same way. **One licence, one medium.**

---

## 16.5 Feature tiers

| Tier | Modules |
|---|---|
| **LIVE** | Every Live-triage module — OS metrics, file categorisation, browser, encryption, live IOC, deleted files, Windows/macOS/Linux artifacts, Windows event logs, Linux containers — **plus RAM capture**, because memory is volatile and exists only on scene |
| **LAB** | Everything in LIVE, plus the Lab-mode modules: content extraction/OCR, carving, and every `*.lab` deep parser |

Licences issued before 0.9.5 name `FULL` (= LAB) or `STANDARD` (= LIVE); both still resolve. Only
LIVE and LAB can be issued. A LIVE or LAB licence needs ForenSight 0.9.5 or later — older builds carry
the old table and would unlock nothing. There is no LE-verified flag (removed in 0.9.5).

A template naming a module the licence does not entitle is **skipped and disclosed** — never a hard
failure of the whole run.

---

## 16.6 Getting a licence — the request round trip

Offline, by email, in two commands. The vendor side and the ledger are in
[19 — The signing station](19-signing-station.md).

**Run this FROM THE DEVICE FORENSIGHT WILL LIVE ON.** The licence binds to the storage medium the
binary is running from at that moment. Run it from a laptop's internal disk and the licence binds to
the laptop, and the USB stick is refused on every machine. The command prints the medium it
resolved to, and what that means, before it writes anything — read it.

```bash
# On the customer's USB stick / external SSD:
ForenSight license request --out forensight-request.txt
```

The file holds a salted SHA-256 fingerprint, a human-readable medium description, the host OS, the
tool version and a timestamp. **No raw serial and nothing secret** — the drive's actual serial number
is not in it and cannot be recovered from it. Send it to the vendor: upload it to their request form, or email it.

If the controller serial cannot be read, the command **refuses to write a request** and says so.
It never substitutes another disk's serial or a placeholder: doing that would mint a licence bound to
the wrong device.

The vendor returns a `license.forensight`. Drop it in the **ForenSight folder** on the same medium —
beside the OS folders, not inside one — and confirm with `license status` (section 16.3). The GUI looks
there first; a licence an older build copied beside the binary is still found. Done — it never needs a network again.

There is deliberately **no nonce** in the request. Offline issuance has no replay channel: a request
is unsigned, so anyone who could replay one could equally mint a fresh nonce, and re-issuing against
the same fingerprint only ever produces a licence for the medium the customer already holds. An
unused field in a signature-adjacent format is a liability, not a control.

---

## 16.7 Development licences

**Not lab keys. Not for production.**

```bash
# 1 — generate a dev keypair, sealed entitlement blob and signed acquirer manifest
triage license keygen-dev --output ./dev-provisioning

# 2 — mint a licence bound to THIS host's live fingerprint
triage license issue-dev \
  --provisioning ./dev-provisioning/dev-provisioning.json \
  --output ./dev-license/license.forensight \
  --tier LAB --licensee "dev" --days 365
```

`dev-provisioning.json` holds the Ed25519 private seed and content key. It is git-ignored and must
stay off-repo. The **public** artifacts under `Modules/Resources` (public key, sealed entitlements,
signed manifest) are safe to commit.

A dev licence is bound to one machine's controller fingerprint, so it is useless anywhere else — but
it must still never be committed.

---

## 16.8 Acquirer manifest

RAM acquirers under `sidecar/acquirers/` are covered by a **signed manifest**, verified before any
acquirer executes. A swapped or tampered acquirer is refused rather than run — which matters, since
these are the binaries that load a kernel driver into the target.

```bash
triage license resign-acquirers --provisioning ./dev-provisioning.json
```

---

## 16.9 Stated limitations

Reproduced from the licence status output, because a security claim that is not qualified is a
security claim that will be over-read:

> A **licensed** attacker can memory-dump their own valid install. A clock set earlier than the
> licence's issue date (beyond 48 h of skew) is **refused**; a rollback within the licence term is only
> **detected, not prevented** — and not detected at all if `.forensight-hwm` is deleted. A serial spoofed with a known-legitimate value remains possible. This scheme stops
> casual copying, licence reuse across devices, and running a swapped acquirer — **not a determined
> reverse-engineer. It is never marketed as tamper-proof.**

---

## 16.10 Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Licence status: Invalid (fingerprint mismatch)` | Binary moved to a different medium | Re-issue for the new medium |
| `Licence status: Invalid (expired)` | Past expiry | Re-issue |
| `Licence status: Invalid (ClockBeforeIssue)` | Clock is more than 48 h earlier than the licence's issue date | Set the correct date and time |
| `Licence status: Invalid (Unreadable)` | The OS refused to read the file (macOS: Removable Volumes permission) | Import the licence again, or allow ForenSight in Privacy & Security |
| `clock rollback: YES` | System clock moved backwards since last run | Correct the clock; rollback is detected, not prevented |
| Module missing from `list-modules` | Not entitled, or unsupported on this host | Check `entitled modules` and the module's supported-OS set |
| `scan failed: Licence gate rejected the run` | Invalid licence | `license status` names the exact failure reason |
