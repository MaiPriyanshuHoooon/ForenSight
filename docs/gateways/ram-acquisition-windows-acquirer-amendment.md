# Gateway #7 amendment — the Windows acquirer

Amends `ram-acquisition.md`. Written 2026-08-15 after the first real Windows-host run.
**Status: awaiting approval. No code beyond the two already-shipped bug fixes.**

## Why this amendment exists

Gateway #7 was approved and built on a macOS host, where the Windows acquirer physically cannot
execute. The first run on real Windows produced four findings, in ascending order of seriousness.

### 1. Two code bugs — already fixed, committed `4b20ffa`

- `WindowsSpec().BuildArgs` emitted `winpmem.exe --format raw -o <dest>`. The embedded binary is
  subcommand-based (`winpmem acquire <file>`) and has no `--format` flag and no top-level `-o`.
  **Every Windows capture ever attempted died at argument parsing and never reached the driver.**
- `MemoryAcquirerRunner` hardcoded *"WinPmem driver likely blocked by HVCI/VBS/Secured-core"* onto
  any non-zero exit. VBS is **off** on the test host (`VirtualizationBasedSecurityStatus: 0`), so the
  report asserted a security configuration of the evidence machine that did not exist. Now reports
  the real exit code and stderr.

### 2. The driver is blocked, and disabling the blocklist does not help

With `VulnerableDriverBlocklistEnable=0` and a confirmed reboot (uptime 2.5 min, regkey read back
as `0`):

```
Creating service winpmem
winpmem.exe: error: acquire: could not start service: This driver has been blocked from loading
```

No CodeIntegrity `3077`/`3076` block events are logged. The block is therefore **not** the
Microsoft vulnerable-driver blocklist that the regkey controls.

### 3. The shipped binary is not what our documentation claims — the serious one

Extracted via `winpmem save` and inspected on the host:

| Property | Value |
|---|---|
| Driver signer | **`CN=Binalyze LLC`**, `contact@binalyze.com`, Syosset NY |
| Issuer | GlobalSign CodeSigning CA - G3 |
| Cert `NotAfter` | **2023-05-14** (expired 3 years ago) |
| Timestamp countersig | GlobalSign TSA, valid to 2027 — so expiry alone is not the block |
| Driver SHA-256 | `B1B866F7CF86BD2BBBD8BECA081E9DF836911D938FD129CD615CFCB04399212B` |
| `winpmem.exe` version info | **none** — no FileVersion, no ProductVersion, no CompanyName |
| `winpmem.exe` SHA-256 | `86691bb4af2c17dd9ec4834c04a99ad51e04f780a07d1b05bc382a5d1892e0c4` |

Our gateway doc, the signed acquirer manifest, and every runtime footprint string describe this as
*"WinPmem (Apache-2.0) — own signed .sys driver"*. The driver is signed by **Binalyze LLC**, a
commercial DFIR vendor — not Velocidex, not Google. The wrapper carries no provenance metadata at
all.

**We are embedding and redistributing a third party's signed kernel driver while telling the
operator it is Apache-2.0.** That claim is unverified and may be false. This is a problem with what
is in the repo **today**, independent of any replacement decision.

### 4. Independent analysis says the design is unsafe

ERNW White Paper 73 (Oct 2025) analysed WinPmem's driver and concluded its "read-anything-where"
interface inherently breaks isolation guarantees and that the driver "should be considered unsafe
in practice." Microsoft blocking it is not over-caution — and it means **no configuration change
will keep it working long-term.**

### Bonus finding — driver service is never removed (`#7-1`, upgraded to 🔥)

After a failed capture, `winpmem` remains registered in SCM pointing at an already-deleted
`%TEMP%\*.sys`. A permanent, undisclosed modification to the seized machine. It surfaced as a
phantom entry in our own service listing. Must be uninstalled in a `finally` and disclosed.

---

## Industry-standard analysis (Planning.md §0.1 step 1)

| Tool | Windows memory approach | What it means for us |
|---|---|---|
| **Magnet OUTRIDER** | Triage-first; does **not** bundle a memory acquirer. Magnet keeps RAM capture in the separate **Magnet RAM Capture** / **Magnet Response** free tools. | The closest analog to ForenSight deliberately **separates triage from memory acquisition**. Strong signal. |
| **KAPE** | Ships **no** acquirer. Targets/Modules call an operator-supplied binary the examiner drops in `KAPE\Modules\bin\`. | The dominant triage tool solves exactly our problem by **not shipping the binary**. |
| **Velociraptor** | Its own signed driver for fleet collection; also runs operator-supplied tools. Has hit the same signing/blocklist pressure. | Maintaining your own signed driver is a continuous cost, not a one-off. |
| **FTK Imager / EnCase** | Bundle their own vendor-signed acquirers under a commercial licence. | Only viable with a vendor relationship and code-signing certificate. |
| **F-Response** | Remote/agentless acquisition. | Out of scope for on-scene USB triage. |

## Open-source baseline (step 2)

- **WinPmem** — what we ship. Blocked, unsafe-by-design per ERNW, and our copy has wrong provenance.
- **AVML** (Linux) — MIT, no kernel module needed on most kernels. Our Linux side is unaffected by
  all of this and remains fine.
- **MemProcFS** — an *analysis* layer over an existing dump, not an acquirer. Complementary, not a fix.
- **Belkasoft Live RAM Capturer** — free to use; redistribution terms unverified.

## Magnet OUTRIDER cross-reference (step 3 — carries the most weight)

OUTRIDER is our closest analog and it **does not ship a memory acquirer at all**. Magnet keeps
memory capture in separate free tools with their own EULA. Since ForenSight is positioned as an
OUTRIDER-class on-scene triage tool, embedding a kernel driver is *more* than parity — and it is the
single highest-risk thing in the product: it is the one module that cannot be zero-footprint, and it
is now also the one module with a licensing question over it.

**Parity with OUTRIDER does not require an embedded acquirer. It argues against one.**

---

## Options

### Option A — Swap in a different embedded acquirer

Find a currently-loadable, redistributable driver and embed it instead.

- ✅ Full RAM capture works out of the box.
- ❌ Every memory acquirer is a "read anything" driver by definition, so this is a **treadmill** —
  today's working driver is tomorrow's blocklist entry.
- ❌ Redistribution licensing is unresolved for every candidate (Magnet's EULA is not published as
  fetchable text; Belkasoft's is unverified). May cost money or require a negotiated agreement.
- ❌ Leaves us shipping someone else's kernel driver, which is what caused this.

### Option B — Sidecar provisioning + hash pinning (no embedded Windows acquirer) — **RECOMMENDED**

Remove the embedded Windows binary. Keep the acquirer's SHA-256 pinned in the signed manifest. The
operator drops their own licensed acquirer into `acquirers/` on the USB sidecar; the manifest
verifies they got the genuine, unmodified binary.

- ✅ **Zero redistribution exposure** — a hash is a fact about a file, not the file. We distribute nothing.
- ✅ **Zero cost.** The operator uses a tool their agency already licenses (most LE labs hold Magnet
  or FTK licences).
- ✅ Integrity is *preserved and arguably stronger* — we attest to a known-good hash, so a swapped or
  tampered acquirer is still refused exactly as today.
- ✅ **The machinery already exists.** `MemoryAcquirerRunner.ResolveAcquirer` already falls back to
  `SidecarRelativePath`, and the footprint already calls an absent acquirer "a normal shape, not a
  failure." Only the provisioning docs and manifest workflow need finishing.
- ✅ Matches KAPE and OUTRIDER, the two closest analogs.
- ❌ No RAM capture out of the box — but that is the situation **today** regardless, so it is not a
  regression.
- ❌ Needs a documented, signed way to pin a hash the operator can verify against.

### Option C — Drop kernel-mode acquisition entirely

Keep only the labeled PARTIAL minidump consolation, plus Linux AVML.

- ✅ Simplest, no driver, no licence, no blocklist.
- ❌ Abandons full physical RAM capture on Windows permanently.
- ❌ The minidump path is thin: `lsass` is denied even elevated; in practice you get browser process
  memory only.

## Recommended: **Option B**

It removes a licensing exposure we currently have, stops us shipping a revoked third-party driver
under a licence claim we cannot substantiate, costs nothing, matches both closest analogs, and reuses
machinery that is already built. Option A can still be layered on later *if* a genuinely
redistributable and currently-loadable driver is identified — but it should never again be embedded
without verified provenance.

## Immediate remediation regardless of which option is chosen

1. Stop describing the embedded binary as "WinPmem (Apache-2.0)" until provenance is established.
2. Fix `#7-1` — uninstall the driver service in a `finally`, and disclose load **and** unload.
3. Record acquirer provenance (source URL, version, upstream hash) in the manifest, not just a hash.

## Open questions this amendment cannot close from here

- Magnet's free-tool EULA is published as a PDF without fetchable text; redistribution/OEM terms
  need a direct read or an email to Magnet.
- Belkasoft's redistribution terms are unverified.
- Whether *any* current memory-acquisition driver loads on a default Windows 11 with Smart App
  Control active needs testing on hardware, not research.

---

> Please review this structural gap analysis and blueprint comparison. Once you approve or modify these requirements, I will provide the step-by-step C# architecture plan and execution blocks to build this module from scratch.
