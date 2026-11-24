# 13 — Licensing & cryptography

ForenSight will not run a single module without a valid licence. That sounds like ordinary product
plumbing until you look at the constraints it has to satisfy together. The tool runs **offline**, on
a seized machine, from a USB stick or external SSD. It must never write to the target. It must work
in a basement with no signal, and it must make no network call during a scan. On top of that, the
licence has to stop a copy of the stick from working on a second stick. On 2026-09-24 the project ran
its one-time **trust-anchor ceremony**: it generated the production keys whose public halves every
shipped binary now embeds. Two days later, a careless `git add -A` committed those production anchors
into the repository, and `main` sat **61 tests red** until commit `b468ac2` restored the dev anchors.
On 2026-09-28 the Linux VM got its licence through the full customer round trip. The VM wrote a
request file, the Mac signed it, and the licence came back as a file, so the signing key never left
the Mac. This chapter explains every piece of that system from first principles: why each piece is
there, what it actually protects, and what it cannot protect.

---

## Learning goals

After this chapter you can:

- Explain the difference between a **digital signature**, a **hash** and **encryption**, and say which one ForenSight uses for each job.
- Describe how Ed25519 signs and verifies a message, why its nonce is deterministic, and why that matters.
- Trace a licence from `license request` on the customer's medium to `Valid (RUNNABLE)` in `license status`, naming every check in the order the code performs it.
- Explain "crypto-load-bearing entitlements". The tier→module table is AES-256-GCM-sealed, so no single boolean exists for an attacker to patch.
- Explain why the gate **fails closed** at two sites, and why tests opt out through one greppable sentinel.
- Distinguish dev anchors from production anchors, and explain how the `FSG8001` release guard stops a forgeable build from shipping.
- State honestly what offline licensing can and cannot stop, and why "tamper-proof" is a claim you must never make.

## Prerequisites

- [Chapter 2 — Architecture](02-architecture.md): the module registry, `ScanRunner`, and the rule that `Core` never references `Modules`.
- [Chapter 11 — Forensic integrity & security](11-forensic-integrity-and-security.md): the read-only pillar, footprint disclosure, and treating input as hostile.
- [Chapter 12 — Testing & verification](12-testing-and-verification.md): the Real-Host Verification Gate. It is how the licensing serial readers were proven wrong twice.

---

## Theory, basic → advanced

### 1. Three primitives people confuse

| Primitive | Input → output | Gives you | Does NOT give you |
|---|---|---|---|
| **Hash** (SHA-256) | any bytes → 32 bytes | a fingerprint: any change to the input changes the output unpredictably | secrecy, or proof of *who* produced it |
| **Encryption** (AES-256-GCM) | key + plaintext → ciphertext | confidentiality (with GCM: also integrity under that key) | proof to a third party of who wrote it, because anyone with the key can write |
| **Digital signature** (Ed25519) | private key + message → signature; public key + message + signature → yes/no | authenticity and integrity, checkable by anyone holding the *public* key | secrecy: the message itself is readable |

The most common beginner mistake is saying "we encrypt the licence". ForenSight's licence payload is
**not encrypted**. It is base64-encoded JSON, and anyone can decode it and read the licensee, tier and
expiry. What stops a customer from editing `expiry_utc` is the **signature**. Change a single bit and
verification fails. Encryption *is* used in the scheme, but for a different job: hiding the
tier→module table inside the binary (section 6).

A hash is not a signature, either. Suppose you ship a file with its SHA-256 printed next to it, as the
release's `SHA256SUMS.txt` does. That proves the file was not corrupted in transit. It does not prove
the vendor published it, because an attacker who can swap the file can also swap the checksum
printed beside it. Signing the checksum list with a key the verifier already trusts is what closes
that gap.

### 2. Asymmetric cryptography in one picture

```
            vendor (signing station)                     field binary (every customer)
            ------------------------                     -----------------------------
private seed (32 bytes, NEVER leaves) ──┐        public key (32 bytes, embedded, public)
                                        │                         │
licence payload bytes ──► Sign ──► signature (64 B) ──► Verify(pub, payload, sig) ──► true / false
```

The whole licensing scheme rests on one asymmetry. **The field only verifies; only the station
signs.** You can ship the public key to every customer, print it on a billboard or commit it to git,
and nobody can forge a licence with it. Everything in `docs/manual/19-signing-station.md` exists to
protect the other half.

### 3. Elliptic curves and Ed25519, from the ground up

**Discrete-log hardness.** Pick a mathematical group in which you can "multiply" a point `B` by an
integer `a` quickly, to get `A = a·B`, but in which recovering `a` from `A` and `B` is infeasible.
Elliptic curves over finite fields are such groups. `a` is the private key and `A` is the public key.

**Curve25519 / edwards25519.** Daniel J. Bernstein designed the curve over the prime field
`p = 2^255 − 19`. The Edwards form used for signing is `−x² + y² = 1 + d·x²·y²`. The base point `B`
generates a subgroup of prime order `ℓ ≈ 2^252`. The formulas are **complete**: one addition formula
works for every pair of points, with no special cases for doubling or the identity. That removes a
whole class of implementation bugs and timing side-channels.

**Signing (RFC 8032, PureEdDSA):**

1. The private key is a 32-byte random **seed**. Compute `h = SHA-512(seed)`. The low 32 bytes, "clamped" (a few bits forced), become the scalar `a`. The high 32 bytes become a secret `prefix`.
2. Public key: `A = a·B`, encoded in 32 bytes.
3. To sign message `M`: compute `r = SHA-512(prefix ‖ M) mod ℓ` and `R = r·B`.
4. `k = SHA-512(R ‖ A ‖ M) mod ℓ`; `S = (r + k·a) mod ℓ`.
5. The signature is `R ‖ S`: **64 bytes**.

**Verifying:** recompute `k` and check `S·B == R + k·A`. The check works because
`S·B = (r + k·a)·B = r·B + k·(a·B) = R + k·A`.

**Why the deterministic nonce matters.** In older schemes such as ECDSA, `r` must be fresh and
secret for every signature. Reuse it once and the private key falls out of two signatures with
simple algebra. That is exactly how Sony's PlayStation 3 signing key was recovered in 2010: the same
"random" value was used for every signature. Ed25519 derives `r` from a hash of the secret prefix
and the message, so the same message always gets the same `r`, and different messages get
unrelated ones. **No random number generator is needed at signing time, and a bad one cannot leak
the key.** For a signing station that runs rarely and air-gapped, that is a real advantage.

**Why Ed25519 over RSA-4096.** `Planning.md` §15.1 allowed either. The gateway
(`docs/decisions/licensing.md` §2) chose Ed25519. Its public keys are 32 bytes (an RSA-4096 key is
512), its signatures are 64 bytes, and it verifies fast. It also has none of RSA's padding
foot-guns, such as PKCS#1 v1.5 versus PSS, or Bleichenbacher-style oracles. And it matches the
proven offline pattern of **minisign / OpenBSD signify**: hold a public key, verify a detached
signature, no network, no PKI.

**Advanced: malleability and canonical encodings.** A signature scheme is *malleable* if you can
turn one valid signature into a different valid signature for the same message. RFC 8032 requires
verifiers to reject `S ≥ ℓ`, which closes the obvious malleability. Libraries still differ on edge
cases: small-order points, and whether verification uses the "cofactored" or "cofactorless"
equation. For a licence file this barely matters, because nobody keys anything on the signature
bytes. It *does* matter in blockchains and in consensus systems, where two implementations must agree
bit-for-bit on validity. The lesson generalises: **know which properties your protocol relies on.**
ForenSight relies only on unforgeability.

### 4. Sign exact bytes, not a data structure

JSON has no canonical form. The same object can be written with different key orders, whitespace
or number formats. If you sign "the JSON object", the verifier has to re-serialise it and hope to
reproduce the signer's bytes exactly. Libraries have shipped signature bypasses through exactly that
gap. ForenSight sidesteps the problem entirely. The licence file carries `payload_b64`, the **exact
bytes** that were signed, next to `signature_b64`. The verifier checks the signature over those
decoded bytes *first*, and only then parses them. There is nothing to canonicalise.

### 5. Key derivation and authenticated encryption

**HKDF (RFC 5869)** turns "input keying material" plus a salt into strong keys, and binds each key
to a purpose through an `info` label. Two keys derived from the same inputs under different `info`
labels are cryptographically independent. That is **key separation**: never use one key for two
jobs.

**AES-256-GCM** is an *AEAD*, authenticated encryption with associated data. It needs a 96-bit nonce
that is never reused under the same key, and it produces ciphertext plus a 128-bit tag. Decryption
with the wrong key, or of a tampered blob, fails the tag check. It does not return garbage. That
"fail loudly" property is what makes it usable as a *gate*.

### 6. The anti-patch idea: make the check load-bearing

A naive licence check looks like this:

```
if (!VerifyLicence()) exit();
RunModules();
```

A cracker opens the binary, finds the conditional jump, and flips it. One byte later there is no
licence check. The standard escalation is obfuscation, packers, anti-debug tricks and self-modifying
code. The gateway **rejected all of those** (Q8): *"malware-pattern tradecraft that trips EDR on
evidence workstations and damages court defensibility; a forensic tool must not resist inspection."*

The approach it chose instead is to make the licence a **key** rather than a *permission*:

```mermaid
flowchart LR
  L[Signed licence: key_material + wrapped content key] --> K
  F[Live controller serial → SHA-256 fingerprint] --> K
  K[HKDF → KEK] --> U[AES-GCM unwrap → content key]
  U --> T[AES-GCM open embedded entitlements.bin]
  T --> M[tier → module list]
```

The table that says which modules a tier unlocks ships **encrypted** inside the binary. The only way
to decrypt it is to derive the key from two inputs: secret bytes in a genuine licence, and the live
fingerprint of the medium. Patch out the jump and you reach code that has no module list to run.
Copy the licence to a different stick and the fingerprint changes, the key changes, and the GCM tag
fails. There is no boolean anywhere to flip.

This raises the bar. It does not make the scheme unbreakable, and section 9 explains why.

### 7. Binding to hardware: what a fingerprint is

A licence has to be tied to *something* the customer cannot trivially duplicate. There are three
classic options, all compared in the gateway §4:

| Option | Survives a clone of the stick? | Cost |
|---|---|---|
| A. Volume/filesystem ID (volume serial, partition GUID, FS UUID) | **No.** `dd` copies it | free, trivial to spoof |
| B. **Storage-controller serial** (the USB device's or disk's hardware serial) | **Yes.** It lives in the device's firmware, not on the filesystem | per-OS reader, some cheap sticks report none |
| C. Dedicated dongle (CodeMeter, Sentinel HASP) | yes, plus a secure clock | a second physical item, an SDK, cost |

ForenSight chose **B**. The fingerprint is `SHA-256(serial ‖ salt)`. The raw serial never leaves the
machine, is never stored, and is never logged. Only the hash appears in the licence request, the
licence and the ledger. The **salt** is a packaging constant, and the code says openly that it is
*not* a secret that provides security. It stops every ForenSight build in the world from computing
the same fingerprint for the same hardware, and it can never change after the first licence is
issued (section 8).

### 8. Trust anchors, rotation, and ceremonies

A **trust anchor** is the thing a verifier trusts without further proof. Here that is the embedded
public key(s) plus the sealed entitlement blob. Every guarantee flows from the anchor, so
generating one is a **ceremony**: a scripted, witnessed, one-time procedure. The best-known public
example is the DNSSEC root **Key Signing Key ceremony**. It uses hardware security modules,
multiple independent crypto officers, and recorded video. ForenSight's version is a single operator
with a script (`run-ceremony.sh`), but it follows the same principles:

- Generate keys **offline**.
- **Back them up before doing anything else**, in media that do not share a failure mode.
- Record what was done.
- Make the mistakes that cannot be undone *hard to make*.

Some things are **irreversible** (`docs/manual/20-trust-anchor-ceremony.md` §17.1):

1. **Lose the private seed**, and no existing customer can ever be renewed. A new key produces licences that the field's binaries reject.
2. **Change the salt**, and every fingerprint changes. Every licence in the field stops matching at once.
3. **Regenerate anchors**, and every licence already signed stops verifying.

There is **no revocation**. An offline verifier cannot ask anyone whether a licence has been
withdrawn. Expiry is the only lever, which is why the licence term is annual.

### 9. The limits of software licensing (the honest part)

A licence check runs on hardware the user controls, so the user can ultimately observe and alter
everything it does. Ross Anderson's *Security Engineering* and decades of DRM history make the same
point. Copy protection is **economics, not mathematics**: it raises the cost of cheating above the
cost of paying. Specifically:

- A **licensed** user can attach a debugger to their own valid run and dump the decrypted entitlement table or content key from memory.
- Without a secure hardware clock, the system clock is whatever the operator sets it to. A dongle has a clock; a USB stick does not.
- The serial is read through OS APIs. An attacker who knows a *legitimate* bound serial could fake it, for example with a USB bridge that reports a chosen serial, or by hooking the API.

So the product states its limits verbatim, in the gate itself (see "In the code") and in
`docs/manual/16-licensing.md` §9.9. It is **never** marketed as tamper-proof. For a forensic tool
that is more than modesty. An expert witness who overstated their own tool's security under
cross-examination would damage the case.

---

## In ForenSight: the practical story

### The gateway (2026-07-25)

Licensing was a high-risk module with its own Gateway Review (#8, `docs/decisions/licensing.md`). The
reference point was Magnet OUTRIDER, which moved from a physical dongle to a "bring your own device"
model in which the licence binds to the USB the tool runs from. **Option B** was approved, with nine
locked decisions (§7). Q1 is the controller-serial fingerprint. Q2 is Ed25519, with the key only on
an offline station. Q4 is clock rollback *detected, not prevented*. Q5 makes an unreadable serial a
hard failure, never a silent downgrade. Q7 is strict: **zero feature access on any licence failure**.
Q8 was hardened at the operator's request into the crypto-load-bearing design.

One decision **refined the original spec away**. `Planning.md` §15.2 asked for a launch-time
self-hash: "the binary reads its own file, computes a checksum, compares to a pre-calculated
marker". The gateway research found two reasons this cannot work as written:

- **It is circular.** You cannot compile the hash of a file into that same file.
- **Signing breaks it.** On macOS, `codesign` rewrites the Mach-O *after* build by embedding an `LC_CODE_SIGNATURE` blob, so a whole-file hash cannot match any constant baked in before signing.

Q3 therefore locked **OS code-signing as the primary tamper layer** (Authenticode, Developer ID
plus notarization). A signature-region-excluding self-hash is allowed as optional defence-in-depth.
The integrity check that *is* enforced today covers the **RAM acquirers**: the binaries that load a
kernel driver on the target (section "Acquirer manifest" below). Grep `src/` for
`Environment.ProcessPath` and you find only the GUI's self-elevation. There is no whole-binary
self-hash, and some docs lag behind that decision (see "Common mistakes").

### The serial readers were wrong twice before they were right

The fingerprint is only as good as the reader that fetches the serial. Commit `f73f458`
(2026-08-16, "lic-2") records what went wrong on each OS:

> Windows never looked at the tool's own volume and took the first `Win32_DiskDrive` row; macOS
> looked, missed (`SPUSBDataType` is empty on modern macOS) and fell back to the host's sole storage
> serial; Linux only read the SCSI serial attribute a USB bridge never publishes.

In other words, a licence "bound to the stick" was really bound to **the laptop's internal disk**.
The unit tests passed the whole time, because a fixture that feeds a parser a serial cannot tell you
whether the reader picked the right disk. Only running the tool from a real external SSD revealed
it. The fix was the same on all three OSes: resolve the volume holding
`AppContext.BaseDirectory`, walk to *that* physical device, and **delete every fallback**. A reader
that cannot resolve the right device returns `Unreadable`. It never substitutes another disk's serial.
That rule is now written into `license request`, which refuses to write a request rather than guess.

The Linux reader was later verified on the VM's internal NVMe (`docs/LINUX-VM-PROGRESS.md`). It read
`/sys/block/nvme0n1/device/serial` = `VMware NVME_0000`, and the fingerprint was "reconciled
byte-for-byte by recomputing SHA-256(serial ‖ salt) independently". The USB-bridge ancestor walk
has still never run against a real stick. Hence the explicit ceremony note (§17.8, L0): *"do not issue
a Linux licence to a customer until that verification happens."*

### Negative paths, proven on the VM

On 2026-08-17 the Linux VM was given **surgically tampered** licences. These were not corrupted
files. Each tamper re-encoded a well-formed licence, so the refusal had to come from the
cryptography rather than from a parse failure:

| Tamper | Result |
|---|---|
| no `--license` | `Missing` |
| licensee rewritten inside the signed payload | `InvalidSignature` |
| expiry back-dated inside the payload | `InvalidSignature`. The signature is checked *before* expiry, which is the right order |
| one bit flipped in the signature | `InvalidSignature` |
| genuinely signed but expired (`issue-dev --days -1`) | `Expired` |

In every case the process exited with code 2, and **no output directory was created at all**. There
was no `facts.json`, no `footprint.json` and no `report.html`. That is Q7 holding on a real host.

### The request → sign → install round trip

The customer flow was built in `d09c01c` (2026-09-23): request, issue, ledger.

```mermaid
sequenceDiagram
  participant C as Customer medium (USB/SSD)
  participant V as Vendor signing station
  C->>C: ForenSight license request --out forensight-request.json
  Note over C: salted fingerprint, medium description, host OS, version, time. No raw serial, nothing secret
  C->>V: email / removable media (request file only)
  V->>V: triage license issue --request … --tier LAB --days 365 --ledger …
  Note over V: validates request as untrusted input; prints summary; waits for typed "yes"; appends ledger row
  V->>C: license.forensight
  C->>C: drop in ForenSight folder; license status → Valid (RUNNABLE)
```

A few design points are worth studying:

- **The request carries no authority.** Tier, expiry and licensee come from the vendor's CLI flags, never from the file. A request cannot choose its own entitlements.
- **The request carries no secret.** It is already a salted hash, so the raw serial never leaves the site.
- **There is deliberately no nonce.** Offline issuance has no replay channel. A request is unsigned, so anyone who could replay one could equally invent a fresh nonce, and re-issuing against the same fingerprint only produces a licence for a medium the customer already holds. The source comment is worth quoting: *"An unused field in a signature-adjacent format is a liability: the next reader mistakes it for a security control."*
- **The `medium` string is a sanity check, not a defence.** It lets the vendor notice "APPLE SSD AP0256Q, internal" from a customer who said they were setting up a stick, which means they ran the command from their laptop, and bounce it *before* issuing.

This is exactly the flow used on **2026-09-28** to license the Linux VM. The VM ran
`license request`. The request file travelled to the Mac. The Mac, which holds the private seed,
ran `license issue`. The signed licence file travelled back. Only public, non-secret files crossed
the boundary, and the signing key never left the Mac. That is the property the station runbook
insists on, and the round trip is what makes it cheap to keep.

### Dev anchors vs production anchors

The repository must *always* embed the **dev** anchors. The test suite mints licences with a
committed dev provisioning bundle and verifies them against whatever anchor is embedded. The
production private seed must never enter the repository, so if production anchors were embedded,
every licence test would fail. So:

```
src/ForenSight.Modules/Resources/   DEV anchors, committed          <- tests need these
assets/release-anchors/             PRODUCTION public halves        <- committed, no secret
Directory.Build.targets             pins the PRODUCTION hashes      <- Release publish refuses anything else
```

`./run-ceremony.sh --install-anchors` swaps the production public halves in to cut a release, and
`git checkout src/ForenSight.Modules/Resources/` swaps them back. CI does the same swap *after* the
test step and *before* publishing (see [Chapter 14](14-build-packaging-release.md)).

**The accident.** Commit `fd628bf` ran `git add -A` while the production anchors were installed to
stage a build. The commit message of the fix, `b468ac2`, is admirably blunt: *"main has been 61
tests red since, and I pushed it without running the suite."* The guard test,
`ReleaseAnchorGuardPinTests`, had accepted *either* state. It now asserts that the repository holds
the dev anchors, and its failure message prints the restoring command.

**The ceremony itself** ran on 2026-09-24 (`0565adc`). The two code prerequisites landed first in
`4df6e33`:

- **(a) Split the licence key from the release key.** A leaked licence key costs revenue. A leaked **release** key lets someone ship a malicious "update" to law-enforcement agencies, which is a supply-chain attack. Those two keys must never share a fate.
- **(b) Convert the release guard from a denylist to an allowlist.** The denylist "is this one of the four known-bad dev hashes?" waves through any freshly regenerated dev key. The allowlist asks "is this *the* production anchor?"

The backups follow operator decision Q3. There is one `age`-encrypted USB, and one **paper** copy
(base64 seed, a QR code of the same bytes, its SHA-256, and the salt), kept in two buildings. The
reasoning: two USB sticks bought together, written the same day and stored the same way share a
failure mode, and paper and flash share none.

The handoff for 2026-09-26 records one gap between runbook and reality, candidly. The production
seed sat **in plaintext on the networked dev Mac**, in a gitignored folder, as "operator's call, still
open". The runbook says the station is air-gapped. The code enforces what it can: CI never holds the
seed, and publishing refuses the wrong anchor. Where the private file lives is operational
discipline, and no code can enforce it.

### Tiers: LIVE / LAB, with legacy aliases

Commit `5f3c454` (2026-09-27) replaced BASIC/STANDARD/FULL with two tiers that match the product's
two modes:

- **LIVE** covers every Live-triage module, **including RAM capture**, because memory is volatile and exists only on scene.
- **LAB** is LIVE plus content extraction/OCR, carving and every `*.lab` parser.

Licences issued before 0.9.5 name `FULL` or `STANDARD`. Those names stay in the sealed table as
aliases (`FULL` → LAB, `STANDARD` → LIVE), so no issued licence broke. Only LIVE and LAB can be
issued. The "LE-verified" flag from Q6 was removed. Re-sealing the entitlement table used a narrow
command, `ResealEntitlementsDev`, rather than `keygen-dev`, because the latter mints a new keypair and
would have invalidated every licence in the field. The same logic produced `resign-acquirers`
(section "In the code").

### Clock rollback: from "flag" to "refuse where provable"

The gateway locked clock rollback as *detect, not prevent*. On every real scan, a high-water mark
(`.forensight-hwm`) beside the licence records the latest time seen. If the clock ever reads earlier
than that mark, the report is flagged. On 2026-09-27 the operator asked the honest question, and the
handoff answers it honestly: *"deleting `.forensight-hwm` and rolling the clock back is not
detected. But even with it present, rollback only FLAGS the report — the licence stays Valid."*

The improvement shipped in v0.9.4 (`c43fbdd`) is the one rollback that **can be proven without
stored state**. A clock that reads earlier than the moment the licence was *signed* cannot be
honest. Beyond a 48-hour skew allowance for time zones and vendor/customer clock disagreement, the
gate now refuses with `ClockBeforeIssue`. This was verified on the Windows and Linux VMs: clock set
back 5 days → `ClockBeforeIssue` (`docs/CROSS-OS-PARITY-CHECKLIST.md` row 4).

### Unreadable is not Malformed

A macOS user's stick licence showed **"Malformed"** at launch but **Valid** when picked through the
file browser. Measuring it, rather than guessing, found the cause. The TCC grant for Removable
Volumes was pinned to an *older* ad-hoc-signed build's code hash. The new build had no grant, so
macOS silently denied the read, and the code reported a permissions denial as a corrupt file.
Commit `d3bc13a` added `LicenseStatus.Unreadable`. It still fails closed, but its message names the
real fix (Privacy & Security, or `tccutil reset`). The underlying cause, a code hash that changes on
every ad-hoc-signed build, only goes away with a Developer ID signature. That is part of the packaging
phase in [Chapter 14](14-build-packaging-release.md).

---

## In the code

### The Ed25519 wrapper: verify never throws

`src/ForenSight.Modules/licensing/Ed25519Signing.cs:24-39`

```csharp
public static bool Verify(byte[] publicKey, byte[] message, byte[] signature)
{
    if (publicKey.Length != PublicKeyLen || signature.Length != SignatureLen)
        return false;
    try
    {
        var verifier = new Ed25519Signer();
        verifier.Init(forSigning: false, new Ed25519PublicKeyParameters(publicKey, 0));
        verifier.BlockUpdate(message, 0, message.Length);
        return verifier.VerifySignature(signature);
    }
    catch (Exception)
    {
        return false;
    }
}
```

- .NET 8's `System.Security.Cryptography` has **no Ed25519**, so the project uses BouncyCastle, which is pure managed code. The class comment (lines 7-11) explains the choice: no libsodium native library to break single-file publishing, and "We do NOT hand-roll the curve."
- The length checks come first, so a truncated signature is a clean `false`, never an exception from deep inside the library.
- `catch (Exception) → false` looks lazy, but it is deliberate. A verifier must have exactly two outcomes. Any exception path is a potential "fail open" if a caller forgets to catch it.

### The licence file: sign exact bytes

`src/ForenSight.Modules/licensing/LicenseModel.cs:23-28` and `:66-72`

```csharp
internal sealed record LicenseFile(
    [property: JsonPropertyName("payload_b64")] string PayloadB64,
    [property: JsonPropertyName("signature_b64")] string SignatureB64);
...
public static string WriteLicenseFile(LicensePayload payload, byte[] privateSeed)
{
    var payloadBytes = PayloadBytes(payload);
    var sig = Ed25519Signing.Sign(privateSeed, payloadBytes);
    var file = new LicenseFile(Convert.ToBase64String(payloadBytes), Convert.ToBase64String(sig));
    ...
```

The payload (`LicenseModel.cs:14-21`) holds licensee, tier, issue/expiry, bound fingerprint, and the
two Q8 crypto fields: `key_material_b64` (32 random bytes per licence) and
`wrapped_content_key_b64`. It contains no plaintext serial.

### The gate, in order

`src/ForenSight.Modules/licensing/LicenseGate.cs:88-202` is the heart of the system. Read it in
order, because **order is part of the security**:

| Step | Lines | Check | Failure status |
|---|---|---|---|
| 0 | 97-101 | trust anchor embedded? | `Malformed` ("unverifiable build") |
| 1 | 103-106 | licence file exists? | `Missing` |
| 2 | 108-116 | OS let us read it? | `Unreadable` |
| 3 | 118-131 | JSON + base64 well-formed? | `Malformed` |
| 4 | 133-137 | **Ed25519 signature verifies** | `InvalidSignature` |
| 5 | 143-153 | controller serial readable? | `SerialUnreadable` |
| 6 | 158-164 | live fingerprint == bound fingerprint | `SerialMismatch` |
| 7 | 167 | rollback high-water mark (detect) | (flag only) |
| 8 | 174-177 | clock ≥ issue − 48 h | `ClockBeforeIssue` |
| 9 | 178-181 | clock ≤ expiry | `Expired` |
| 10 | 184-189 | entitlement table decrypts | `EntitlementDecryptFailed` |

The comment at line 133 states the key rule: *"Authenticity FIRST — a bad signature means nothing in
the payload can be trusted."* Checking expiry before the signature would mean acting on an
attacker-supplied date. Step 6 is interesting too. After a mismatch, the payload is carried into the
failure (line 164) so that the operator can *see* which fingerprint the licence was bound to. That is
safe because the signature has already verified, so the payload is authentic.

Step 8 in full (`LicenseGate.cs:174-177`):

```csharp
if (now < payload.IssueUtc - IssueClockSkewAllowance)
    return Fatal(LicenseStatus.ClockBeforeIssue,
        $"The system clock ({now:u}) is earlier than the moment this licence was issued ({payload.IssueUtc:u}). " +
        "Set this computer's date and time correctly and try again.", disclosures, payload, fingerprintBytes, rollback);
```

`IssueClockSkewAllowance` is 48 hours (`LicenseGate.cs:57`). The comment at line 56 explains why:
time-zone misconfiguration alone can shift UTC by about 14 hours.

### The crypto-load-bearing entitlement decrypt

`src/ForenSight.Modules/licensing/LicenseGate.cs:243-256`

```csharp
var kek = LicenseCrypto.DeriveKek(fingerprintBytes, keyMaterial);
var contentKey = LicenseCrypto.Open(kek, wrapped);
if (contentKey is null)
{
    reason = "wrapped content key failed GCM auth (wrong serial-derived key)";
    return null;
}

var tableBytes = LicenseCrypto.Open(contentKey, anchor.EntitlementsBlob);
if (tableBytes is null)
{
    reason = "embedded entitlement blob failed GCM auth (swapped blob or wrong content key)";
    return null;
}
```

There are two layers of GCM. First, the licence's wrapped content key is opened under a KEK derived
from **both** the live fingerprint and the licence's key material. Second, the embedded table is
opened under that content key. The KEK derivation (`LicenseCrypto.cs:43-45`) is plain HKDF-SHA256:

```csharp
public static byte[] DeriveKek(byte[] fingerprint, byte[] keyMaterial) =>
    HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm: fingerprint, outputLength: KeyLen,
        salt: keyMaterial, info: System.Text.Encoding.ASCII.GetBytes(KekInfo));
```

Right above it, `DeriveIndexKey` (`LicenseCrypto.cs:33-35`) uses *the same inputs* with a *different*
`info` label, `ForenSight-content-index-v1`. That is key separation in practice. The Lab-mode content
index can be sealed to the same stick and licence without ever reusing the entitlement key.

`LicenseCrypto.Open` (`LicenseCrypto.cs:65-87`) returns `null` on any authentication failure. It
never returns partial plaintext, and the caller turns `null` into a hard refusal.

### Re-verification at every dispatch

`src/ForenSight.Modules/licensing/LicenseGate.cs:206-212`

```csharp
public bool ReVerifyEntitled(string moduleId)
{
    if (!Decision.IsValid || _payload is null || _fingerprintBytes is null || _anchor is null)
        return false;
    var allowed = DecryptEntitlements(_payload, _fingerprintBytes, _anchor, out _);
    return allowed is not null && allowed.Contains(moduleId);
}
```

The gate does *not* cache an "entitled" set. It caches the raw inputs and re-runs the whole AES-GCM
decrypt for every module it dispatches. `ScanRunner` calls it from the dispatcher thread; see the
comment at `src/ForenSight.Core/ScanRunner.cs:659-664`. The serial is read once, deliberately: on
macOS a per-module re-read would spawn a process for every module.

### Fail closed, twice

The CLI refuses first. `src/ForenSight.Cli/Program.cs:567-576`:

```csharp
var gate = await ForenSight.Modules.Licensing.LicenseService.CreateGateAsync(license, footprint, cancellationToken, scanTargetPath: target);
var decision = gate.Decision;
if (!decision.IsValid)
{
    Console.Error.WriteLine($"LICENCE REFUSED [{decision.Status}]: {decision.FailureReason}");
    ...
    return 2;
}
```

Then `ScanRunner` refuses again, before it creates `--output`.
`src/ForenSight.Core/ScanRunner.cs:186-197`:

```csharp
if (licenseGate is null)
    throw new InvalidOperationException(
        "ScanRunner requires an explicit licence gate. Pass a verified ILicenseGate, or " +
        "UnenforcedLicenseGate.Instance for the in-process test harness. A missing gate fails " +
        "CLOSED — no module runs (strict).");

if (licenseGate.Decision is { IsValid: false })
    throw new InvalidOperationException(...);
```

Why two sites? The GUI is a second caller of `ScanRunner`, and any future caller could forget the CLI's
check. The first version treated a `null` gate as "no enforcement". Gateway fix M2 turned that around:
a **null means refuse**. The tests then need a way to run modules without a real licence, and that
way must be impossible to use by accident. `src/ForenSight.Core/Licensing.cs:118-132`:

```csharp
public sealed class UnenforcedLicenseGate : ILicenseGate, IModuleEntitlement
{
    public static readonly UnenforcedLicenseGate Instance = new();
    private UnenforcedLicenseGate() { }
    ...
    public bool ReVerifyEntitled(string moduleId) => true;
    public bool Allows(string moduleId) => true;
}
```

The private constructor forces everyone through `Instance`, so `grep -rn UnenforcedLicenseGate src/`
lists every production reference. There are none outside comments and error messages. Choosing "no
enforcement" is a **visible, greppable act**. Note also that `ILicenseGate` lives in `Core`, which has
no crypto, while the implementation lives in `Modules`. That keeps the rule from
[Chapter 2](02-architecture.md) intact: `Core` never references `Modules`.

### The high-water mark must never land on evidence

`src/ForenSight.Modules/licensing/LicenseGate.cs:303-330` is a good example of the read-only pillar
from [Chapter 11](11-forensic-integrity-and-security.md) applied inside licensing:

- If the licence directory resolves **under the scan target**, the write is skipped and disclosed (lines 307-315). An operator who points `--license` at a file on the seized disk must not cause a write to it.
- The mark is only advanced during a real scan (line 324). The passive `license status` command and the GUI's Licensing tab never write. The comment names the bug this closed ("H1"): `status --license /Volumes/EVIDENCE/…` would have dropped `.forensight-hwm` onto seized media.

### The signed acquirer manifest

`src/ForenSight.Modules/licensing/AcquirerManifest.cs:54-85` guards the most dangerous thing
ForenSight does, which is executing a memory acquirer that loads a kernel driver on the target. The
extracted binary's SHA-256 must match an entry in a manifest, and the manifest's Ed25519 signature
must verify against the embedded **release** key (line 59, `LicenseAnchor.ReleasePublicKeyResource`).
Every failure branch refuses to execute: missing manifest, bad signature, unlisted acquirer, digest
mismatch. Only four names can ever be pinned (`LicenseService.cs:19-20`): `avml`, `avml-aarch64`,
`forenram_x64.exe`, `forenram_arm64.exe`.

Updating an acquirer needs a new manifest, not new keys. `LicenseService.ResignAcquirerManifest`
(`LicenseService.cs:97-113`) re-signs with the *existing* bundle. Its comment states the dilemma it
removed: without it, the only options were "invalidate the field's licences" or "ship an acquirer
the manifest refuses to exec".

### The request is untrusted input

`src/ForenSight.Modules/licensing/LicenseRequest.cs:59-80` validates a file that arrived by email
before any byte of it reaches the signing path. It checks the exact schema string, requires the
fingerprint to be 64 lowercase hex characters, caps every field at 256 characters, and **refuses**
control characters rather than stripping them. The ledger writer goes one step further
(`LicenseRequest.cs:163-169`):

```csharp
private static string Csv(string value)
{
    var v = new string(value.Where(c => !char.IsControl(c)).ToArray());
    if (v.Length > 0 && v[0] is '=' or '+' or '-' or '@')
        v = "'" + v;
    return '"' + v.Replace("\"", "\"\"") + '"';
}
```

This is **CSV / formula injection** defence. The ledger is opened in Excel or LibreOffice, and a
customer-supplied "medium" of `=HYPERLINK(...)` would otherwise execute there. The ledger is also
written in `FileMode.Append` (`LicenseRequest.cs:153`), so no code path can rewrite an earlier row.

### The release guard

`Directory.Build.targets` declares each trust-anchor file with two pins. `DevSha256` is a
**denylist** (matching it is an error). `ReleaseSha256` is an **allowlist** (*not* matching it is an
error). A target runs `BeforeTargets="PrepareForPublish"` only for `Configuration == Release`, hashes
the files with MSBuild's `GetFileHash`, and emits `FSG8001` on either condition. A comment records a
lesson learned the hard way: `BeforeTargets="Publish"` fires **after** the files have been copied to
`-o`, so the forgeable binary was already on disk by the time the build failed. Only the target and
comments are worth reading. The hash values themselves are just public-key fingerprints, not
secrets, but there is nothing to learn from them.

`tests/ForenSight.Tests/ForensicIntegrity/ReleaseAnchorGuardPinTests.cs:22` and `:61` keep the pins
honest. Every anchor must be exactly the pinned dev placeholder in the repository, and no release pin
may ever allowlist a dev anchor.

---

## Terms

| Term | Plain-English meaning | Where it shows up in ForenSight |
|---|---|---|
| Hash (SHA-256) | A fixed-size fingerprint of data; changes completely if one bit changes | device fingerprint, acquirer pinning, anchor pins, `SHA256SUMS.txt` |
| Digital signature | Proof, checkable with a public key, that the private-key holder approved exact bytes | licence files, acquirer manifest, update bundles |
| Ed25519 | A fast elliptic-curve signature scheme (RFC 8032): 32-byte keys, 64-byte signatures | `Ed25519Signing.cs` |
| Deterministic nonce | The per-signature secret derived from a hash, not an RNG, so it cannot repeat by accident | inherent in Ed25519 |
| Detached signature | A signature stored beside, not inside, the data it signs | `forensight-acquirers.manifest.sig` |
| AEAD / AES-256-GCM | Encryption that also detects tampering: the wrong key means failure, not garbage | sealed `entitlements.bin`, wrapped content key |
| HKDF | A standard way to derive purpose-labelled keys from input material | KEK and content-index key (`LicenseCrypto.cs`) |
| KEK | Key-encryption key: a key whose only job is to wrap another key | derived from fingerprint + licence key material |
| Key separation | Never use one key for two purposes; derive distinct keys with distinct labels | `KekInfo` vs `IndexKeyInfo` |
| Salt | Non-secret extra input that makes a hash specific to this product | `DeviceFingerprint` packaging constant |
| Controller serial | The hardware serial reported by the storage device's firmware | per-OS `SerialReader*.cs` |
| Trust anchor | What the verifier trusts without proof: embedded public keys + sealed table | `Modules/Resources/*.bin` |
| Key ceremony | One-time scripted procedure to generate and back up root keys | `docs/manual/20-trust-anchor-ceremony.md`, `run-ceremony.sh` |
| Fail closed | On any doubt, refuse, never run | CLI + `ScanRunner` gate |
| Sentinel | A named special value; here, the only way to opt out of enforcement | `UnenforcedLicenseGate.Instance` |
| High-water mark | The latest time ever seen, stored to detect a clock moved backwards | `.forensight-hwm` |
| Revocation | Withdrawing a credential before it expires; impossible offline | absent by design; expiry is the lever |
| Allowlist / denylist | Accept only known-good / reject known-bad | `ReleaseSha256` / `DevSha256` pins |
| CSV injection | Spreadsheet formulas smuggled in data fields | ledger `Csv()` apostrophe prefix |

---

## What we could have done differently

**A physical dongle (Option C).** CodeMeter or Sentinel HASP would give a secure clock and a
tamper-resistant key store, and they are what EnCase- and FTK-class suites traditionally ship. They
also mean a second item to lose on scene, a vendor SDK, per-unit cost, and drivers on the evidence
machine. OUTRIDER itself moved *away* from dongles. For a one-stick field tool, the gateway's call
still looks right. **Next time:** the same choice, but document the clock gap from day one instead
of discovering the hwm-deletion hole in a question from the operator.

**Online activation.** A one-time online activation at HQ, which Planning §15.4 permits for renewal,
would allow revocation lists and a trusted time. It was not built. The offline round trip is simpler
and works for labs that forbid any network. **Next time:** consider a *signed revocation list*
shipped inside update bundles. That gives revocation without any network call in the field.

**Hardware-backed private key.** The runbook describes an air-gapped station, while in practice the
seed sat on the dev Mac. A $50 hardware token (a YubiKey with Ed25519 PIV/OpenPGP support, or an
HSM) would make the key **non-exportable**. The seed could then never leak as a file, whatever the
machine's network state. The trade-off is backup: a non-exportable key cannot be copied to paper, so
you need a second token provisioned from the same ceremony. **Next time:** put the licence key on a
token from the start.

**RSA or ECDSA instead of Ed25519.** RSA-4096 is FIPS-familiar and built into .NET, which would have
avoided the BouncyCastle dependency. ECDSA P-256 is also built into .NET, but needs a good RNG at
signing time (or RFC 6979 deterministic nonces). Ed25519 was the better engineering choice; the only
real cost is one managed dependency.

**Self-hash.** The original spec's naive self-hash would have given false confidence and broken the
moment the binary was signed. Refining it out was right. The better answer, code signing, is still
deferred until certificates are bought.

**Industry comparison.** KAPE and Velociraptor are free or open-source and have no licence gate at
all. Their integrity story is published hashes and signed binaries. EZ Tools are signed and free.
Commercial suites (AXIOM/OUTRIDER, Cellebrite, EnCase) combine signed binaries, online or
dongle-based licensing, and reputation. ForenSight sits in between, and it is unusually candid about
its limits.

---

## Common mistakes & how we caught them

1. **Readers that fell back to another disk's serial** (`f73f458`). This was caught only by running from a real external SSD and comparing fingerprints. Lesson: any fallback in an identity function is a silent mis-binding.
2. **Production anchors committed** (`fd628bf` → `b468ac2`, 61 red tests). A `git add -A` while a release was staged. It was caught late because the suite was not run before pushing, and the guard test accepted both states. Fix: the test now demands dev anchors, and the handoff rule is *"Never `git add -A` while production anchors are installed."*
3. **Release guard fired too late.** `BeforeTargets="Publish"` ran after the copy to `-o`, which was verified on 2026-08-06. Moved to `PrepareForPublish`.
4. **Denylist guard** waved through a freshly regenerated dev key. It became an allowlist in `4df6e33`.
5. **A permissions denial reported as "Malformed"** (`d3bc13a`). A wrong status sends the operator to re-issue a licence that is fine.
6. **The high-water mark could be written to evidence** by `license status` (H1). It was caught by the security audit. The write is now scan-only and refuses under the target.
7. **Line endings.** `forensight-acquirers.manifest` is a *text* file that is signed. On the Windows CI runner, git's `autocrlf` would have added `\r` and broken Ed25519 verification. That was found in the v0.9.1 CI triage (handoff 2026-09-26 §8, item 4) and pinned `-text` in `.gitattributes`. **Signed files must be byte-exact; treat them as binary.**
8. **Docs drift.** `docs/manual/16-licensing.md` §9.1 still says the executable "hashes itself at launch", and `docs/manual/17-release-packaging.md` §5 still describes a denylist-only guard. Both were superseded by gateway Q3 and `4df6e33`. Lesson: when a security decision changes, grep the manual for the old claim.

---

## Self-check

1. Is the licence payload encrypted? What stops a customer editing the expiry?
<details><summary>Answer</summary>No. It is base64 JSON that anyone can read. The Ed25519 signature over the exact payload bytes fails if any bit changes, giving <code>InvalidSignature</code>.</details>

2. Why can the public key be committed to git and embedded in every binary?
<details><summary>Answer</summary>A public key can only verify. Forging a signature requires the private seed, which stays on the signing station.</details>

3. What is an Ed25519 signature made of, and how long is it?
<details><summary>Answer</summary><code>R ‖ S</code>: a curve point R = r·B and a scalar S = r + H(R‖A‖M)·a mod ℓ. 32 + 32 = 64 bytes.</details>

4. Why is a deterministic nonce safer than a random one?
<details><summary>Answer</summary>Reusing a random nonce leaks the private key (as with Sony's PS3 ECDSA). Deriving r from the secret prefix and the message removes dependence on the RNG at signing time.</details>

5. Why does the gate verify the signature before checking expiry?
<details><summary>Answer</summary>Until the signature verifies, nothing in the payload is trustworthy. Acting on an unverified expiry means acting on attacker-supplied data.</details>

6. What two inputs does the entitlement KEK depend on, and what happens if the licence is copied to another stick?
<details><summary>Answer</summary>The live controller-serial fingerprint (as HKDF input keying material) and the licence's 32 random key-material bytes (as salt). A different stick gives a different fingerprint, a different KEK, a GCM tag failure, and <code>SerialMismatch</code> (or <code>EntitlementDecryptFailed</code> if the fingerprint check were patched out).</details>

7. Why is there no `if (licensed)` boolean to patch?
<details><summary>Answer</summary>The tier→module table is AES-GCM-sealed in the binary. Only the key derived from a genuine licence plus the right medium opens it, and it is re-derived at every module dispatch.</details>

8. Name the two sites that refuse an invalid licence, and explain why a null gate refuses instead of running everything.
<details><summary>Answer</summary>The CLI at launch (<code>Program.cs:567</code>) and <code>ScanRunner</code> before creating output (<code>ScanRunner.cs:186-197</code>). A forgotten argument must fail closed. Opting out requires the deliberate <code>UnenforcedLicenseGate.Instance</code>.</details>

9. Which rollback is refused, and which is only detected?
<details><summary>Answer</summary>A clock more than 48 h before the licence's issue time is refused (<code>ClockBeforeIssue</code>), provable without state. A rollback within the term is only flagged against <code>.forensight-hwm</code>, and not at all if that file is deleted.</details>

10. Why does the repository embed dev anchors while `Directory.Build.targets` pins production hashes?
<details><summary>Answer</summary>Tests sign with the committed dev bundle and verify against the embedded anchor, so they need dev anchors. Release publishing must carry production anchors, and the pins make any other anchor fail <code>FSG8001</code>.</details>

11. Why was the release key split from the licence key?
<details><summary>Answer</summary>They fail differently. A leaked licence key costs revenue. A leaked release key lets an attacker sign malicious updates or acquirers for law-enforcement machines. The dangerous key should almost never be used.</details>

12. Why does `license request` have no nonce?
<details><summary>Answer</summary>There is no replay threat offline. The request is unsigned, and re-issuing only produces a licence for a medium the customer already holds. An unused field would be mistaken for a control.</details>

13. Why is a naive whole-file self-hash broken on macOS?
<details><summary>Answer</summary>It is circular (you cannot embed a file's own hash), and <code>codesign</code> modifies the Mach-O after build by embedding <code>LC_CODE_SIGNATURE</code>, so no pre-baked constant can match.</details>

14. What three attacks does the scheme admit it cannot stop?
<details><summary>Answer</summary>A licensed attacker memory-dumping their own valid run; clock rollback within the term (detected at best); spoofing a known-legitimate serial.</details>

---

## Hands-on exercises

Use a dev licence only, never on evidence, and never open provisioning bundles or key files.

1. **Read the gate top to bottom.** In `LicenseGate.CreateAsync`, write the status each numbered step can return, then compare with the table above. Which step would you move if you wanted `license status` to show the bound fingerprint on an expired licence? (Hint: look at what `Fatal` receives after line 164.)
2. **Tamper test, the right way.** On a VM with a dev licence, write a small script that base64-decodes `payload_b64`, changes the licensee, re-encodes it into a *well-formed* file, and runs `license status`. Confirm `InvalidSignature` and exit code 2, then flip one bit of `signature_b64` instead.
3. **Find every opt-out.** Run `grep -rn "UnenforcedLicenseGate" src tests | wc -l` and explain why every `src/` hit is a comment or a message, never a call.
4. **Key separation experiment.** In a scratch xUnit test (not committed), call `LicenseCrypto.DeriveKek` and `DeriveIndexKey` with identical inputs and assert that the outputs differ. Then explain what would go wrong if they were the same.
5. **Guard both ways.** Run `dotnet publish src/ForenSight.Cli -c Release -r osx-arm64 --self-contained -o /tmp/x` on a clean checkout and read the `FSG8001` message. Then run the same with `-c Debug` and note which condition applied.
6. **CSV injection.** Write a request whose `medium` begins with `=` (validation permits it), issue a dev licence into a scratch ledger, and open the CSV in a spreadsheet to see the apostrophe at work.

---

## Further reading

- [RFC 8032 — Edwards-Curve Digital Signature Algorithm (EdDSA)](https://www.rfc-editor.org/rfc/rfc8032.html): the Ed25519 spec, including the exact sign/verify steps and test vectors.
- [Bernstein et al., "High-speed high-security signatures" (2011)](https://ed25519.cr.yp.to/ed25519-20110926.pdf): the original Ed25519 paper; read §1 for the design goals (deterministic nonces, no secret branches).
- [RFC 5869 — HKDF](https://www.rfc-editor.org/rfc/rfc5869): short and clear, and explains salt versus info.
- [NIST SP 800-38D — GCM](https://csrc.nist.gov/pubs/sp/800/38/d/final): the authoritative AES-GCM definition, including the nonce-uniqueness requirement.
- [minisign](https://jedisct1.github.io/minisign/): the offline Ed25519 detached-signature tool whose pattern ForenSight's licence check follows.
- [IANA — Root KSK ceremonies](https://www.iana.org/dnssec/ceremonies): scripts and records of the world's most scrutinised key ceremony; compare with `run-ceremony.sh`.
- [Ross Anderson, *Security Engineering*, 3rd ed.](https://www.cl.cam.ac.uk/~rja14/book.html): the chapters on copyright/DRM and tamper resistance explain why software licensing is economics.
- [OWASP — CSV Injection](https://owasp.org/www-community/attacks/CSV_Injection): the attack the ledger's apostrophe prefix defends against.
- [.NET HKDF API](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.hkdf): the built-in primitive used by `LicenseCrypto`.
- [Apple — Notarizing macOS software before distribution](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution): the code-signing layer that gateway Q3 made the real tamper-evidence mechanism.
