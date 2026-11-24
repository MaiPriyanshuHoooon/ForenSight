# Gateway #7 — amendment 4: ForenRam, a first-party Windows kernel acquirer

**Status: APPROVED by the user on 2026-08-28.** Filed retroactively; Option C adopted.

Amendments 1–3 left Windows on operator-provisioned Magnet DumpIt. This amendment covers replacing
it with **ForenRam** — ForenSight's own WDM kernel driver plus loader, in `native/winram/`.

The code was written first, at the user's explicit direction (a five-phase build plan given in
session on 2026-08-28). Planning.md §0.1 requires the gateway *before* the code, and §8 RAM
acquisition is individually gated, so this document is late. It is filed so the approval the code
comments already cite has a document behind it. **Nothing here should be read as approval already
granted.**

## 1. Why this is not a variation on amendment 3

Amendment 3 approved *orchestrating someone else's signed binary*. Writing our own kernel driver
moves three liabilities in-house that a vendored acquirer kept outside:

| Liability | Vendored DumpIt | ForenRam |
|---|---|---|
| Bugcheck on a seized host | Magnet's | **Ours** |
| Driver signing chain (EV cert, attestation signing, WHQL) | Magnet's | **Ours** |
| HVCI / Secured-core / vulnerable-driver-blocklist exposure | Magnet's | **Ours** |
| Operator must accept a third-party EULA | Yes | No |
| We can pin the digest at build time | No (amendment 3 §9) | **Yes** |

Development already produced **three `0x1A MEMORY_MANAGEMENT (0x1233)` bugchecks** on the test VM
before the read path was correct. That is the risk this gate exists to price.

## 2. Industry tier-one analysis

- **Magnet DumpIt / RAM Capture** — the incumbent. Loads a signed kernel driver, writes Microsoft
  crash dump by default, raw via `/T RAW`. Sends usage analytics to Comae unless `/N`. Ships a
  separate ARM64 build.
- **FTK Imager / Belkasoft RAM Capturer** — same shape: signed driver, user-mode writer, raw output.
- **F-Response** — driver exposes physical memory as a block device rather than writing a file.
- **KAPE** — does not acquire memory itself; orchestrates one of the above. This is precisely the
  amendment-3 posture we are leaving.

Every tier-one product ships **its own signed driver**. None orchestrates a competitor's. The
industry norm is what this amendment proposes; amendment 3 was the outlier, chosen to avoid the
signing problem rather than because it was better forensics.

## 3. Open-source baseline

- **WinPmem** (Apache-2.0) — the reference. Three acquisition methods; modern versions default to
  **PTE remapping**, having moved off `MmMapIoSpace` for robustness (`ram-acquisition.md:66`).
  *We hit exactly the failure that line predicts.*
- **AVML** (MIT) — Linux, userspace, no kernel module. Already embedded for Linux.
- **LiME** — Linux kernel module.

**Read-path decision, settled empirically on hardware:**

| Approach | Result on Windows 11 ARM64 10.0.26200 |
|---|---|
| `MmMapIoSpaceEx(PAGE_READONLY)` | Bugcheck `0x1A (0x1233)` ~600 MB into a capture. It is for device I/O space, **not system RAM**. |
| Hand-built MDL + `MmMapLockedPagesSpecifyCache` | Bugcheck, same code. `MDL_PAGES_LOCKED` set by hand makes `MmUnmapLockedPages` drop PFN references never taken. |
| **`MmCopyMemory` + `MM_COPY_MEMORY_PHYSICAL`** | **Correct.** Documented API, maps internally under the memory manager's own accounting, returns a status for a bad address instead of bugchecking. Smallest code of the three. |

A single-chunk read passes under **all three**. Only a sustained capture separates them. Any future
change to the read path must run the 200-cycle stress loop before a full capture.

## 4. Magnet OUTRIDER cross-reference

OUTRIDER does **not** acquire memory — it is a fast triage scanner. Gateway #18 parity is therefore
unaffected either way, and no parity item is gained or lost by this amendment. Recorded because
§0.1 requires the cross-reference, not because it constrains the decision.

## 5. Options

**Option A — stay on operator-provisioned DumpIt (amendment 3, status quo).**
Zero kernel liability. But: the operator must accept Magnet's EULA, ForenSight cannot pin the digest
at build time, and Windows capture is "not provisioned" out of the box. Analytics egress must be
suppressed by flag on every run.

**Option B — vendor WinPmem.**
Apache-2.0, redistributable, digest pinnable. But amendment 1 found its signed driver is blocked by
HVCI/Secured-core on modern hosts, and we would ship a third party's kernel driver under our name
without controlling its signing or its defect response.

**Option C — first-party ForenRam. ← RECOMMENDED, and what was built.**
We control the read path, the signing chain, the defect response, and the disclosure. The digest is
pinnable at build time, so the fail-closed integrity check has something to verify against. No EULA,
no analytics, no vendor metadata file. Cost: the bugcheck liability is ours, and production signing
needs an EV certificate plus Microsoft attestation signing before any non-test-mode host will load it.

## 6. What Option C does NOT yet have

Stated plainly so approval is informed:

1. **No production signing.** The driver is test-signed against a self-signed cert in `LocalMachine\Root`
   + `TrustedPublisher`. It will not load on any host without test-signing mode. Shipping needs an EV
   cert and Microsoft attestation signing. **Deferred by decision: the project is in its testing phase
   and stays test-signed on the local VM. Revisit before any field deployment.**
2. **x64 is unverified.** Cross-built and signed on the ARM64 VM; never loaded. x64 is the product target.
3. **BYOVD exposure — ASSESSED AND MITIGATED.** A signed arbitrary-physical-read driver is a
   capability an attacker wants: it dumps LSASS past PPL, lifts BitLocker keys from RAM, and reads
   every other user's session, with no driver of their own. Mitigated by a challenge/response:
   the driver issues a single-use random nonce per open and refuses every `IOCTL_FORENRAM_READ`
   until the caller returns an **ECDSA P-256** signature over it that verifies against a public key
   embedded in the `.sys`. The driver holds **no secret** — everything in it is safe to leak.
   ECDSA rather than the originally-proposed Ed25519 because Ed25519 has no kernel-mode CNG provider
   and would mean porting an implementation into ring 0 for an identical guarantee.
   The keypair is minted per build (`genkey.py`), so a `.sys` from one build cannot be driven by any
   other build's loader. **Proven on the VM:** a well-formed `READ` issued straight to the device
   without completing the challenge is refused with `ACCESS_DENIED`.
   *Residual:* an attacker who leaks the **whole tool** gets the loader's private key too. Binding
   the signing key to the USB-bound licence instead would close that, and is the follow-up.
4. **HVCI/VBS untested.** The test VM has VBS off. Behaviour under Secured-core is unknown.

## 7. Verified state (real host, Windows 11 ARM64 10.0.26200)

- Full capture: 4,289,478,656 usable bytes into a 6,442,450,944-byte image, 32.7 s, exit 0
- Physical ranges reconcile exactly against `TotalPhysicalMemory`, `TotalVisibleMemorySize`, and
  SMBIOS-minus-holes
- Real memory proven, not zeros: a marker pinned in a live process's heap was found 4× in the image
- Out-of-range, unaligned, oversized and range-straddling reads all refused without mapping
- Device ACL proven: `LOCAL SERVICE` → `ACCESS_DENIED`, Administrator → success
- End-to-end via the real CLI: `degraded: false`, SHA-256 verified 3×, service deregistered and
  unpacked driver deleted afterwards

Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
