# Handoff — ForenRam x64 verification

Paste this into a new session. It is the whole context needed to take ForenRam from
"proven on ARM64" to "proven on x64".

---

## 1. What ForenRam is

`native/winram/` — ForenSight's **own** Windows RAM acquirer, replacing the operator-provisioned
Magnet DumpIt. Two parts, shipped as **one file**:

- a **WDM kernel driver** (`driver/forenram.c`) that reads physical memory with
  `MmCopyMemory(MM_COPY_MEMORY_PHYSICAL)`, validated against `MmGetPhysicalMemoryRanges`
- a **user-mode loader** (`loader/forenram.cpp`) that carries the signed `.sys` as an RCDATA
  resource, unpacks it at run time, registers it as a kernel service, captures, then stops,
  deregisters and deletes it

Gateway #7 amendment 4 (`docs/gateways/ram-acquisition-forenram-amendment.md`) is **approved**.

## 2. Machines

| Role | Host | Notes |
|---|---|---|
| Build VM (ARM64) | `Priyanshu@172.16.247.128` | Windows 11 ARM64 10.0.26200. VS 18, WDK kit 10.0.28000.0. **This is where x64 is cross-compiled.** |
| Repo | `/Users/priyanshu/Desktop/Forensic Tool/ForenSight` on the Mac | branch `main` |
| Test VM (x64) | **TO BE CREATED** — user will supply the IP | Runs binaries only |

**The x64 VM needs NO build tooling.** No Visual Studio, no Windows SDK, no WDK, no .NET SDK.
`build.cmd x64` on the ARM64 VM uses `vcvarsarm64_amd64.bat` + the WDK's `km\x64` libs and produces
a signed AMD64 binary (verified: `PE machine: 0x8664`).

## 3. Setting up the x64 VM

The user handles: ISO install, OpenSSH server, SSH key, Secure Boot off.

Then, from the Mac:

```bash
# 1. Ship the kit (already committed except the exe, which is per-build)
ssh <x64ip> 'mkdir C:\forenram'
scp native/winram/x64-host/setup-x64-host.ps1 \
    native/winram/x64-host/forensight-test-signing.cer \
    native/winram/x64-host/forenram.exe  <x64ip>:'C:/forenram/'

# 2. Trust the cert, enable testsigning, report HVCI/Secure Boot
ssh <x64ip> 'powershell -NoProfile -ExecutionPolicy Bypass -File C:\forenram\setup-x64-host.ps1'
# reboot if it says so

# 3. Smoke
ssh <x64ip> 'C:\forenram\forenram.exe load & C:\forenram\forenram.exe ping & C:\forenram\forenram.exe unload'
```

If `forenram.exe` is stale, rebuild and re-pull:
```bash
ssh 172.16.247.128 'cmd /c "C:\Users\Priyanshu\ForenSight\native\winram\build.cmd" x64'
scp 172.16.247.128:"C:/Users/Priyanshu/ForenSight/native/winram/build/x64/forenram.exe" native/winram/x64-host/
```

### THE gotcha
**Windows 11 x64 ships with Memory Integrity (HVCI) ON by default** far more often than ARM64.
It silently blocks test-signed drivers. The setup script detects it.
**Run the capture BOTH ways** — with HVCI off (should be a clean capture) and with it on (VTL1 pages
are refused by `MmCopyMemory`, which must surface as a **DEGRADED** capture with zero-filled regions,
never a silent clean one). The HVCI-on run is the only place the degraded-reporting fix can be proven.

## 4. Full CLI end-to-end on x64

No .NET on the VM — cross-publish from the Mac:

```bash
dotnet publish src/ForenSight.Cli/ForenSight.Cli.csproj -c Debug -r win-x64 \
  --self-contained true -p:PublishAot=false -p:PublishSingleFile=false -o <outdir>
```
`-c Release` is **blocked on purpose** by a guard in `Directory.Build.targets` — the dev licence
anchor is a committed placeholder. Debug is the intended local-test path.

Then on the VM: put `forenram_x64.exe` on the sidecar under `acquirers/`, mint a licence bound to
that host, and scan:

```
forensight.exe license status                       # read the host fingerprint
forensight.exe license issue-dev --provisioning tests/ForenSight.Tests/Resources/dev-provisioning.json \
    --output <lic> --tier FULL --le-verified --licensee vm-operator --days 365
forensight.exe scan --module crossplatform.ramacquisition --target C: --output <out> \
    --capture-ram --case-number <case> --sidecar <sidecardir> --license <lic>
```

**If the sidecar `forenram_x64.exe` changes, the acquirer manifest must be re-pinned** or the runner
fail-closes and refuses to exec it:
```bash
# copy avml, avml-aarch64 and both forenram_*.exe into one dir, then:
dotnet run --project src/ForenSight.Cli -- license resign-acquirers \
  --provisioning tests/ForenSight.Tests/Resources/dev-provisioning.json \
  --acquirers-dir <dir> --out-dir <out>
cp <out>/forensight-acquirers.manifest{,.sig} src/ForenSight.Modules/Resources/
```
This path does **not** rotate the Ed25519 key, so existing licences stay valid.

## 5. Seeding

`tools/vm-seed/seed-windows.ps1 -Yes` (elevated). It deliberately weakens the VM.
Two known limits, both hit on the ARM64 box:
- it needs a **UTF-8 BOM** or PowerShell 5.1 misparses it (fixed in `41b3346` — do not remove the BOM)
- the **Recycle Bin** step and the **live process/listener** step report `[ok]` but produce nothing
  over SSH (no user shell; the SSH job object kills detached children). Re-run just those two as an
  **interactive scheduled task** in the console session (`schtasks /ru <user> /it`)
- reboot before scanning, or Shimcache is legitimately empty

## 6. What is already proven (ARM64, do not re-litigate)

- Full capture 4,289,490,944 bytes, exit 0, no bugcheck, driver deregistered + `.sys` deleted after
- Ranges reconcile exactly vs `TotalPhysicalMemory`, `TotalVisibleMemorySize`, SMBIOS−holes
- Real memory, not zeros: a marker pinned in a live process's heap found 4× in the image
- Out-of-range / unaligned / oversized / range-straddling reads all refused without mapping
- Device ACL: `LOCAL SERVICE` → ACCESS_DENIED, Administrator → OK
- Device is **exclusive**: second concurrent open refused (error 5)
- Pre-existing `forenram` service is **refused, never adopted**
- **ECDSA P-256 challenge/response**: an unauthenticated well-formed READ is refused ACCESS_DENIED
- End-to-end via the real CLI: `degraded: false`, SHA-256 verified three times

## 7. What x64 must establish

1. **The driver loads and captures at all** — never done; this is the Real-Host Verification Gate.
2. **Volatility 3 parses the image.** It could not parse the ARM64 image and that was NOT our bug:
   vol3 has no AArch64 translation layer (verified — `framework/layers/` is Intel-only, upstream too).
   x64 page tables are what its Intel layer walks, so this is where memory-forensics tooling is proven.
3. **RAM starts at 0 on x64**, so the image ≈ RAM size and the sparse pad largely disappears. The
   `imageOverRamBytes: 2 GiB` allowance in `RamAcquisitionModule` is sized from the ARM64 gap and
   should be revisited with a real x64 number.
4. **HVCI degraded path** (see §3).

## 8. Traps that already cost time

- **Kernel read path.** `MmMapIoSpaceEx` and a hand-built MDL + `MmMapLockedPagesSpecifyCache` BOTH
  bugcheck with `0x1A MEMORY_MANAGEMENT (0x1233)` — they second-map RAM the memory manager already
  tracks. `MmCopyMemory` is correct. **A single-chunk read passes under all three**, so any change to
  the read path must run the 200-cycle stress loop before a full capture.
- **`BCryptHash` one-shot is not exported to kernel mode** — use create/hash/finish.
- **The ECDSA keypair is minted per build** (`genkey.py`, headers gitignored). A `.sys` from one build
  cannot be driven by another build's loader. Rebuild both halves together.
- **PowerShell 5.1 casts**: `0x80000000` parses as signed Int32 and throws. Use `[uint32]2147483648`.
  Two security tests silently reported bogus results because of this.
- **Sparse**: `fsutil sparse queryflag`, not Valid Data Length. VDL advances to the highest completed
  write regardless of allocation, so it does not tell you whether a file is sparse.
- **Never `Clear-RecycleBin` on a seeded VM** — the seed plants 3 files there.

## 9. Open items

- Loader's private key ships with the tool: leaking the WHOLE tool leaks it. Binding the signing key
  to the USB-bound licence would close that. **Follow-up.**
- Production signing (EV cert + Microsoft attestation) — **deferred by decision**, testing phase.
- `setup-testcert.ps1` mints an **exportable** CA into `Root` + `TrustedPublisher`, no testsigning
  guard, no removal instructions.
- `forenram_drv.sys` is not recorded (path + SHA-256) in the footprint the way the extracted exe is.
- Capture throughput varied 125 → 52 MiB/s between runs on the same host; unexplained, not a
  correctness issue.

## 10. Commits

`fdbbf04` P1 skeleton · `79779bf` P2 IOCTL · `8f801ca` P3 ranges · `c6b49d2` P4 read ·
`729b4dc` MmCopyMemory fix · `5ec73b8` DumpIt→ForenRam · `41b3346` seed BOM ·
`7f63328` PII hash-field fix · `0cdd475` audit findings · `12a76c0` output-volume disclosure ·
`f251a44` ECDSA challenge/response · `baaf28f` x64 host kit
