# ForenRam — custom Windows RAM acquisition driver

Replaces the vendored `sidecar/acquirers/DumpIt_*.exe` with our own signed
kernel driver + user-mode loader.

**Status marks:** `[ ]` not started · `[~]` in progress · `[x]` done and proven on the real VM · `[!]` blocked

## Environment (verified 2026-08-28 over SSH, not assumed)

| Fact | Value |
|---|---|
| VM | `Priyanshu@172.16.247.128`, Windows 11 Pro **10.0.26200**, **ARM64** |
| SSH token | `Windows_VM\Priyanshu`, `IsInRole(Administrator) = True` — `net session` returns the list, not error 5 |
| Test signing | `testsigning Yes` |
| VBS / HVCI | `VirtualizationBasedSecurityStatus = 0`, `SecurityServicesRunning = 0` — off, so a test-signed driver can load |
| Toolchain | Visual Studio **18** Community (not 2022) — `C:\Program Files\Microsoft Visual Studio\18\Community`, MSVC 14.51.36231 |
| WDK | Kit **10.0.28000.0** — `Include\km`, `Lib\km\{x64,arm64}`, `Lib\wdf\kmdf` all present |
| WDK MSBuild integration | **ABSENT** — no `WindowsDriver` VC targets, no `Windows Kits\10\build`. A `.vcxproj` driver project cannot build here. |
| Cross-compile | `vcvarsarm64_amd64.bat` present, `Lib\10.0.28000.0\km\x64` present — x64 driver can be *built* here |
| Physical RAM | 4,289,478,656 B (~4.0 GiB) → full raw dump ≈ 4.0 GB |
| Free on C: | 13.8 GB |

## Phases

- [x] **P1 — Scaffolding.** WDM skeleton (`DriverEntry`/`Unload`), SCM-based loader, `build.cmd`.
      **Proven on the real VM 2026-08-28:** arm64 built clean (`/W4 /WX`, zero warnings), signed with the
      self-signed cert, `forenram.exe load` → `sc query` `STATE: 4 RUNNING`, `driverquery /v` lists it
      `Kernel / Running / OK`, 4,096 bytes resident; `forenram.exe unload` → `sc query` `1060: service does
      not exist`. Full load/unload/deregister cycle, no reboot, no residue.
      x64 cross-built and signed (4,496 B) — **NOW LOADED AND PROVEN, see "x64 verification" below.**
- [x] **P2 — IOCTL.** Device object + symbolic link, `IRP_MJ_CREATE/CLOSE/DEVICE_CONTROL` dispatch, round-trip ping.
      **Proven on the VM:** `forenram.exe ping` → `ping ok, protocol v1` through `IOCTL_FORENRAM_PING`;
      after `unload` the same call fails with win32 error 2, so device + symlink really are torn down.
      **Device ACL proven, not assumed:** `IoCreateDeviceSecure` + `SDDL_DEVOBJ_SYS_ALL_ADM_ALL` — the same
      ping run as `NT AUTHORITY\LOCAL SERVICE` via a LIMITED scheduled task fails with **win32 error 5
      (ACCESS_DENIED)** while the Administrator control run succeeds. A default-ACL device would have let
      any logged-on user read all of physical memory.
      *Build note:* `wdmsec.lib` needs `libcntpr.lib` (kernel CRT) for `__security_push_cookie`.
- [x] **P3 — Memory layout.** `MmGetPhysicalMemoryRanges` snapshotted once at load, returned via
      `IOCTL_FORENRAM_RANGES`. **Reconciled exactly on the VM — 7 ranges, `0x80000000`–`0x180000000`
      (ARM64 starts RAM at 2 GiB):**
      | check | value |
      |---|---|
      | our total usable | **4,289,478,656** |
      | `Win32_ComputerSystem.TotalPhysicalMemory` | 4,289,478,656 ✓ |
      | `Win32_OperatingSystem.TotalVisibleMemorySize` | 4,289,478,656 ✓ |
      | `GetPhysicallyInstalledSystemMemory` (SMBIOS) | 4,294,967,296 |
      | interior holes we skip | 5,488,640 |
      | 4,294,967,296 − 5,488,640 | **4,289,478,656** ✓ |
      Not an empty-and-plausible result: every byte is accounted for against three independent sources.
- [x] **P4 — Memory read.** `MmMapIoSpaceEx(PAGE_READONLY)` + `MmUnmapIoSpace`, 1 MiB cap,
      `METHOD_OUT_DIRECT`, `__try` guard, single-fetch of the request struct.
      **Proven on the VM.** Positive: `read 0x80000000 4096` returns the real UEFI memory map at the
      base of RAM (16.3% non-zero, structured), no bugcheck. Negative — every one refused, none mapped:
      | request | result |
      |---|---|
      | `0xffcca000` — inside the hole between range 0 and 1 | refused, outside range list |
      | `0x1000` — below the lowest range | refused, outside range list |
      | `0x80000001` — unaligned | refused, malformed |
      | 2 MiB length — over the cap | refused, malformed |
      | `0xffcc9000 +8192` — straddles range 0's end into the hole | refused, outside range list |
      The straddle case is the important one: a length check alone would have passed it and mapped
      firmware-reserved space.
- [~] **P5 — Integration.** Streaming `.raw` writer **done and proven**; C# swap still to do.
      **Full capture on the VM, exit 0, no bugcheck:** 4,289,478,656 usable bytes into a
      6,442,450,944-byte image in **32.7 s (125.1 MiB/s)**, driver unloaded and deregistered after.
      **Proven to be real memory, not zeros:** a unique marker
      (`FORENRAM-PROOF-BA89257919BB4F409C2515113BBEEE6D`) was pinned in a live PowerShell process's
      heap before the capture and **found 4 times** in the resulting image.
      Layout: file offset **is** the physical address, holes zero-filled — the only layout Volatility
      and Rekall's raw layer can parse. Destination is refused up front if it is FAT (4 GiB file cap)
      or has less free space than the image needs.
  - [x] Single-file acquirer: the signed `.sys` is compiled into the exe as an RCDATA resource and
        unpacked at run time. The runner copies exactly ONE binary to its working directory, so a
        two-file acquirer would arrive with its driver missing. **Proven:** the exe alone in an empty
        `C:\solo` loads, pings (`protocol v3, 7 ranges`), unloads, and leaves the directory as it found it.
  - [x] `RamAcquisitionModule.WindowsSpec()` swapped onto ForenRam — raw not `.dmp`,
        `BuildArgs: dump <dest>`, `SupportsCompression: false` (ForenRam never compresses, so the
        capacity check must budget the full image). DumpIt's Comae-analytics disclosure replaced with
        ForenRam's own kernel-load disclosure.
  - [x] Acquirer manifest re-signed via `license resign-acquirers` (narrow path — does **not** rotate
        the Ed25519 key, so existing licences stay valid). All 5 pre-existing digests verified byte-for-byte
        unchanged; `forenram_x64.exe` + `forenram_arm64.exe` added. Without this the runner fail-closes
        and refuses to exec ForenRam, by design.
  - [ ] **End-to-end run of the real CLI on the VM** (`triage scan --module crossplatform.ram`).
        Not yet done — this is the Real-Host Verification Gate for the integration, distinct from the
        acquirer's own proven capture.

## Bugchecks hit during P4/P5 — read before touching the read path

Three identical `0x1A MEMORY_MANAGEMENT (0x1233)` bugchecks on the VM, at 03:16, 03:30 and 03:35 on
2026-08-28 (`C:\Windows\Minidump\082826-*.dmp`). All three had the same root cause: **creating a
second mapping of RAM pages the memory manager already tracks.**

| Approach | Result |
|---|---|
| `MmMapIoSpaceEx(PAGE_READONLY)` | Bugcheck ~600 MB into a capture. It is for **device I/O space, not system RAM.** Single 4 KB reads pass, which is exactly why it looked fine in P4's tests. |
| Hand-built MDL + `MmMapLockedPagesSpecifyCache` | Bugcheck the same way. Setting `MDL_PAGES_LOCKED` by hand makes `MmUnmapLockedPages` drop PFN references that were never taken. |
| **`MmCopyMemory` + `MM_COPY_MEMORY_PHYSICAL`** | **Correct.** The documented API for this exact job — maps internally with the memory manager's own accounting and returns a status for a bad address instead of bugchecking. Also the smallest code. |

`docs/decisions/ram-acquisition.md:66` already said WinPmem moved off `MmMapIoSpace` for robustness.
That line was the answer before the first bugcheck.

**A single-chunk read cannot distinguish these.** Any future change to the read path needs the 200-cycle
stress run (`forenram.exe read` in a loop) before a full capture, or it will look fine and take the
host down mid-seizure.

## Open risks

- **x64 is the product target; the VM is ARM64.** This was the standing blocker: we could cross-build x64 but not load or test it, so per `CLAUDE.md`'s Real-Host Verification Gate the x64 driver stayed **unverified**. **CLOSED 2026-09-13** on a real x64 host — see below.
- Self-signed kernel signing on **ARM64** Windows 11 is stricter than on x64. P1 is the experiment that settles whether testsigning + Secure Boot off is enough here.


## Audit round (code-review + security-audit, 2026-08-28)

Both agents reviewed `fdbbf04..5ec73b8`. Findings and status.

### Fixed and verified on the VM

- [x] **Silent zero-fill.** A failed chunk was zero-filled and counted, but the warning went to stdout
      and the C# runner discarded stdout, so a capture with fabricated zeros reported `degraded=false`
      with a valid hash. Now: stderr + distinct exit code 3 → `Degraded=true` + reason in the manifest.
- [x] **Driver loaded before the destination was checked.** `Dump()` registered and started the driver,
      then refused a FAT/full destination — kernel code loaded for a capture that could never run.
      Split into `DestinationPreflight` (FAT + volume, runs BEFORE load) and `DestinationHasRoom`.
- [x] **`Unload()` skipped deregistration on its own failure paths** while the disclosure asserted it
      unconditionally. Rewritten: single cleanup, no early returns, failures accumulated and reported,
      `DeleteService` attempted even when the stop fails, exit code 4 surfaced to the manifest.
- [x] **`.sys` swap TOCTOU.** The unpacked driver was closed, then registered and started — a window in
      which anyone with write access to the media could swap it. Now reopened deny-write and
      **re-verified byte-for-byte against the embedded resource** before `CreateService`.
      (`ReOpenFile` and holding a write handle both fail — the kernel's own open needs the share.)
- [x] **Service adoption removed.** `ERROR_SERVICE_EXISTS` used to adopt and start whatever the existing
      registration pointed at — an anti-forensic pre-registration would have had the examiner's own tool
      load someone else's driver. Now refuses with an explanatory message. **Proven on the VM** by
      planting a `forenram` service pointing at `null.sys`.
- [x] **Device is now exclusive.** Anything already running as SYSTEM on a live target could open
      `\\.\forenram` alongside the capture and read all of memory through our driver. **Proven:** second
      concurrent open refused, win32 error 5.
- [x] **Capacity gate budgeted installed RAM, not the image** (4.29 GB vs the real 6.44 GB — 47% short).
      `RamCapacityCheck.Decide` now takes `imageOverBytes`.
- [x] **Image ACL.** Output inherited the destination directory's ACL; on exFAT there are none at all, so
      a memory image holding every credential on the box was world-readable. Now explicit SYSTEM+Admins,
      with a warning when the filesystem cannot carry ACLs.
- [x] Missing footprint disclosures added: SYSTEM-hive residue (recoverable in `.LOG1/.LOG2` after
      `sc delete`), our own Prefetch entry, kernel image-load ETW / CodeIntegrity / Sysmon 6 / EDR
      alerting, and System event 7000.
- [x] `SC_MANAGER_CONNECT` added — `OpenService` needs it and `CREATE_SERVICE` does not imply it.
- [x] Failed `Load()` no longer leaves `forenram_drv.sys` behind.
- [x] Heap over-read in the `read` hexdump (`read <addr> 8` printed 16 bytes from an 8-byte buffer).
- [x] `MdlAddress` NULL check + IRQL guard before `MmCopyMemory`; `DbgPrintEx` wrapped in `#if DBG`.
- [x] No WER crash dump on the target: `SetErrorMode` + a top-level handler.
- [x] Ranges sorted rather than assumed sorted; zero-`TotalBytes` guard; "wrote N bytes" now reports
      bytes actually read, not the sparse extent.
- [x] Unreachable `DumpIt_*` digests dropped from the pinned acquirer list.
- [x] **Sparse: I was wrong, the reviewer was right.** `fsutil sparse queryflag` → "This file is set as
      sparse". Valid Data Length was the wrong metric — it advances to the highest completed write
      regardless of allocation. The stale `ponytail:` comment claiming otherwise is gone.

### Still open — needs a decision, not just a patch

- [x] **`--output` is now checked against the target volume and DISCLOSED, not refused.** ForenSight's
      designed deployment is a USB stick, so --output is normally external media — but an operator
      testing the tool on their own machine legitimately writes to the volume being scanned, so
      refusing would break that. Three states, all disclosed: same volume (warns that unallocated
      space on the volume under examination is being consumed), different volume, and undeterminable
      (reported as unknown, never assumed off-target). `12a76c0`.
- [~] ~~**`--output` is never checked against the target volume.**~~ `triage scan --capture-ram --output C:\case`
      on a live Windows target writes a multi-GB image to the evidence disk while the module's own text
      asserts it never touches the target. Same class as the already-fixed `ArtifactTierRunner` temp-path
      claim, at ~6000x the byte count. Either refuse, or disclose conditionally.
- [x] **BYOVD hardening DONE — ECDSA P-256 challenge/response.** The driver issues a single-use random
      nonce per open and refuses every READ until the caller returns a signature over it verifying
      against a public key embedded in the `.sys`. The driver holds NO secret. ECDSA rather than
      Ed25519: Ed25519 has no kernel-mode CNG provider, and porting one into ring 0 buys nothing.
      Keypair minted per build by `genkey.py` (headers gitignored), so a `.sys` from one build cannot
      be driven by another build's loader.
      **Proven on the VM:** a well-formed READ issued straight to the device without completing the
      challenge is refused `ACCESS_DENIED`; PING still works unauthenticated (layout only, no
      contents); 200-cycle stress clean; full 4.29 GB capture clean with zero failed chunks.
      *Residual, tracked:* leaking the WHOLE tool leaks the loader's private key too. Binding the
      signing key to the USB-bound licence would close that — follow-up.
- [~] ~~**BYOVD hardening.**~~ The signed driver is a clean arbitrary-physical-**read** primitive if it leaks:
      dumps LSASS bypassing PPL, reads BitLocker FVEK from memory. No write primitive, so no direct
      kernel-code-exec. Proposed mitigation: nonce challenge at `IRP_MJ_CREATE` + Ed25519 signature over
      it using the existing licensing key, so a leaked `.sys` is inert without the private key.
- [ ] **Production signing — DEFERRED by decision** (testing phase; stays test-signed on the VM). Test-signed only; will not load on any host without testsigning mode.
      Needs an EV cert + Microsoft attestation signing. Also decide the blocklist risk — an attested
      arbitrary-physical-read driver is a WDAC vulnerable-driver-blocklist candidate.
- [ ] `setup-testcert.ps1` mints an **exportable** CA into LocalMachine `Root` + `TrustedPublisher` with
      no testsigning guard and no removal instructions.
- [ ] `forenram_drv.sys` is not recorded (path + SHA-256) in the footprint the way the extracted exe is.
- [x] **Gateway #7 amendment 4 APPROVED** 2026-08-28 — — `docs/decisions/ram-acquisition-forenram-amendment.md`.


## x64 verification — CLOSED 2026-09-13

Run on a **real** Windows 11 x64 laptop (`LAPTOP-VBA4PEFR`, build **10.0.26200**, AMD64, 7.78 GiB RAM,
Defender real-time protection **ON**, Secure Boot **off**), over SSH with a full Administrator token.
Not a VM, and not a unit test — the shipped self-contained `win-x64` binary against the real machine.

| Check | Result |
|---|---|
| Acquirer selected | `forenram_x64.exe` (ProcessArchitecture = X64) |
| Signed-manifest integrity | on-host SHA-256 `7829C966…D854B` == the digest pinned in `forensight-acquirers.manifest` |
| Driver loaded | `driver_or_module_loaded = true`, `degraded = false`, `elevated = true` |
| Installed RAM | 8,358,518,784 B (`GlobalMemoryStatusEx.ullTotalPhys`) |
| Image written | **11,551,113,216 B** — larger than RAM, and correctly so: offset = physical address, and the firmware MMIO hole below 4 GiB pushes the top of RAM past the installed size |
| Wall time | 1 m 46 s (11:50:14Z → 11:52:00Z) |
| Hash integrity | recorded SHA-256 `aac022ba…61ed4` **reproduced** against the written file (24.5 s re-hash) |
| Content | non-zero physical memory sampled at offsets 0, 4 GiB, 8 GiB and end-of-image; zero-filled at the holes, as declared |
| Cleanup | `HKLM\SYSTEM\CurrentControlSet\Services\forenram` **absent**; zero `*foren*` services; zero `*foren*` files in `System32\drivers` |
| Defender | **no detection** — the acquirer and its driver were not quarantined, with real-time protection on |

**The disclosed traces were verified to actually occur, rather than taken on trust:**
`C:\Windows\Prefetch\FORENRAM_X64.EXE-1CD89696.pf` exists, written at the capture time. The honest-
footprint disclosure is accurate on a real host.

**One over-claim found, left as-is deliberately:** the disclosure says the driver load emits a
`Microsoft-Windows-CodeIntegrity/Operational` record. That channel logged **0** events on this host in
the 25 minutes around the capture (Secure Boot off, and that channel largely records failures). The
disclosure therefore warns about a trace that did not materialise here — it errs toward disclosing more
than happened, which is the safe direction for a footprint claim, so it stays.
