# 9 — Licensing

ForenSight uses **USB-bound offline licensing**. A licence is cryptographically bound to the storage
medium holding the binary and verified with no network connection.

---

## 9.1 The model

```
Device fingerprint  =  SHA-256( salt ‖ storage-media controller serial )
Licence file        =  entitlements + expiry + bound fingerprint, signed Ed25519
Verification        =  signature check against an embedded public key, offline
```

Plus **binary self-integrity**: the executable hashes itself at launch and compares against the
signed value.

---

## 9.2 The gate fails closed

**A scan refuses to run without a valid licence.** There is no degraded free tier and no unlicensed
mode.

This is enforced at two independent sites: the CLI refuses at launch, and `ScanRunner` refuses again
before it creates `--output`. A missing gate is **not** "no enforcement" — it is a refusal. A caller
that forgets the argument runs **nothing**, never everything.

The in-process test harness opts out explicitly with a greppable `UnenforcedLicenseGate.Instance`
sentinel. There is deliberately no silent default that runs modules.

---

## 9.3 Checking status

```bash
triage license status --license ./license.forensight
```

```
Host device fingerprint : 3169bd4e…  (via macOS ioreg IOBlockStorageDevice, bsd_name disk3)
Licence status          : Valid  (RUNNABLE)
  licensee              : example-lab
  feature tier          : FULL
  LE-verified           : True
  issued / expires      : 2026-08-01Z  /  2027-08-01Z
  bound fingerprint     : 3169bd4e…
  clock rollback        : no
  entitled modules      : crossplatform.browser, crossplatform.carving, …
```

---

## 9.4 Fingerprint derivation

| OS | Source |
|---|---|
| Windows | Storage-controller serial via the storage device interface |
| macOS | `ioreg` `IOBlockStorageDevice`, resolved from the `bsd_name` of the volume holding the binary |
| Linux | `/sys/block/<dev>/device/serial` or the udev equivalent |

The binding is to **the physical medium holding the tool binary** — never to another disk. A USB
stick, an external SSD and an internal disk all bind the same way. **One licence, one medium.**

---

## 9.5 Feature tiers

| Tier | Modules |
|---|---|
| STANDARD | Live-tier modules |
| FULL | Everything, including `*.lab` modules and carving |

Plus an **LE-verified** flag, which unlocks the sealed `le_only_modules` set. That set is currently
empty — nothing ships LE-gated — but the flag is part of the signed licence format and the registry
gate reads it.

A template naming a module the licence does not entitle is **skipped and disclosed** — never a hard
failure of the whole run.

---

## 9.6 Development licences

**Not lab keys. Not for production.**

```bash
# 1 — generate a dev keypair, sealed entitlement blob and signed acquirer manifest
triage license keygen-dev --output ./dev-provisioning

# 2 — mint a licence bound to THIS host's live fingerprint
triage license issue-dev \
  --provisioning ./dev-provisioning/dev-provisioning.json \
  --output ./dev-license/license.forensight \
  --tier FULL --le-verified --licensee "dev" --days 365
```

`dev-provisioning.json` holds the Ed25519 private seed and content key. It is git-ignored and must
stay off-repo. The **public** artefacts under `Modules/Resources` (public key, sealed entitlements,
signed manifest) are safe to commit.

A dev licence is bound to one machine's controller fingerprint, so it is useless anywhere else — but
it must still never be committed.

---

## 9.7 Acquirer manifest

RAM acquirers under `sidecar/acquirers/` are covered by a **signed manifest**, verified before any
acquirer executes. A swapped or tampered acquirer is refused rather than run — which matters, since
these are the binaries that load a kernel driver into the target.

```bash
triage license resign-acquirers --provisioning ./dev-provisioning.json
```

---

## 9.8 Stated limitations

Reproduced from the licence status output, because a security claim that is not qualified is a
security claim that will be over-read:

> A **licensed** attacker can memory-dump their own valid install. Clock rollback is **detected, not
> prevented**. A serial spoofed with a known-legitimate value remains possible. This scheme stops
> casual copying, licence reuse across devices, and running a swapped acquirer — **not a determined
> reverse-engineer. It is never marketed as tamper-proof.**

---

## 9.9 Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `Licence status: Invalid (fingerprint mismatch)` | Binary moved to a different medium | Re-issue for the new medium |
| `Licence status: Invalid (expired)` | Past expiry | Re-issue |
| `clock rollback: YES` | System clock moved backwards since last run | Correct the clock; rollback is detected, not prevented |
| Module missing from `list-modules` | Not entitled, or unsupported on this host | Check `entitled modules` and the module's supported-OS set |
| `scan failed: Licence gate rejected the run` | Invalid licence | `license status` names the exact failure reason |
