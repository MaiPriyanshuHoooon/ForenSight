# Handoff — 2026-09-30: licence fingerprint fix awaiting Windows verification

Written for the next session (a fresh Claude Code chat) picking this up cold. Read `CLAUDE.md` first.
The previous handoff (`HANDOFF-SESSION-2026-09-29.md`) is fully closed except the VM gates in §5.

## 1. Shipped this session (all on `main`, pushed, NO tag — operator said no tag yet)

| Commit | What |
|---|---|
| `0eae61a` | `--carve-free-space-only` reads APFS / ext4 / NTFS (+GPT); raw-device length ioctls; darwin-arm64 ioctl ABI fix; 4Kn block probe; security audit PASS (two rounds) |
| `a4ca3ab` | Report: every view's banner describes exactly its rows (PII Hit vs Document Extraction vs Files With No Findings — `FactTruncation.View`); "Medium+ exempt" claim removed everywhere (the cap is absolute). YARA: candidacy by extension OR mismatch OR executable/container header, wider list (research in `PLAN-MALWARE-DETECTION-PIPELINE.md` §8 — from model knowledge, **not web-verified**), a `YARA Scan Result` fact per mismatch file, a YARA count line in every Lab scan. Content extraction names the whole InnerException chain; release gate has a real PDF fixture |
| `64862e9` | Carving notes (`MODULE-INTELLIGENCE-PASS.md`), parity rows 16-19 (`CROSS-OS-PARITY-CHECKLIST.md`), `tools/verify-apfs-v5.sh` |

Verified on real hosts: APFS map on the operator's containers (V5 re-run 2026-09-30: idle external
container within 1 block of diskutil); malware pipeline from the stick's 0.9.5 CLI against seeded samples
in `~/Downloads/ForenSight-MalwareSelfTest/` (known-bad ×2, YARA ×2, mismatch ×3); the stick's 0.9.5 CLI
parses the fixture PDF fine.

## 2. UNCOMMITTED — licensing fix (the reason for the next session)

Files: `licensing/DeviceFingerprint.cs`, `SerialReaderWindows.cs`, `SerialReaderMacOs.cs`,
`SerialReaderLinux.cs`, `LicenseGate.cs`, `Gui/ViewModels/LicensingViewModel.cs`,
`tests/.../SerialReaderParsersTests.cs`. Targeted tests 101/101; forensic-integrity 144/144; full suite
**3,738/3,738 on a clean tree at hand-off** (re-run only if the code changes again). `tools/apfs-v5.out` is a local V5 result — don't commit it.

**Bug 1 — one USB stick, two fingerprints.** Same Samsung T7: macOS read the USB iSerialNumber
(`S6XPNS0T722830R` → `9ffae37b37227f57ef4d95aa246e28c7c2a3b518afa3038702679091d5197786`), Windows read
`Win32_DiskDrive.SerialNumber` (the UAS/SCSI serial → `7b6d92c3…`). A stick licence minted on one OS was
refused on the other. **Fix:** USB-attached media bind to the USB iSerialNumber on all three OSes via
`DeviceFingerprint.CanonicalUsbSerial` (trim + upper-invariant); non-USB media unchanged byte-for-byte.
Windows walks `DEVPKEY_Device_Parent` to the `USB\VID_` device and accepts its instance-ID tail only with
the UniqueID capability and no `&` (Windows-generated IDs refused). macOS/Linux no longer inherit a hub's /
root hub's serial. Mismatch message names the reader + medium + 12-char fingerprint prefixes. Verified on
this Mac: T7 → `9ffae37b…`, internal → `1e9c73fc…` (both match the ledger).
**Consequence:** the ledger row "exFAT" (LAB, `7b6d92c3…`, minted 2026-09-29 on Windows) will no longer
validate anywhere. The Mac-minted `9ffae37b…` FULL licence is now the one that works on all OSes; issue a
fresh LAB licence against `9ffae37b…` if the operator wants LAB.

**Bug 2 — GUI "Import licence" froze on Windows** and the process outlived the window: a deadlock —
`LicensePathChanged` → `LoadAsync` on the UI thread → `SerialReaderWindows.Read` blocked on
`GetAwaiter().GetResult()` while `ProcessRunner`'s continuation needed that same UI thread. **Fix:** async
all the way (`ReadAsync`), `LoadAsync` off the UI thread; a tripwire test fails on any `GetAwaiter()
.GetResult()` / `.Wait()` in licensing/GUI code.

**Report 3 — Explorer window "vanished" at start:** no defect found (no relaunch/kill on Windows; the
elevated window takes the foreground). Reopen only if it is gone from the taskbar/Alt-Tab too.

**Dates:** the GUI now shows local time with its UTC offset plus UTC. The operator's "25 Sep" was the
24 Sep 21:15 UTC issue time in IST. Also: the 29 Sep licence was overwritten on the stick at 23:55 by a
copy of the old one (same mtime) — nothing to recover.

### Windows verification (needed before commit — Real-Host Verification Gate)

A Debug build of the fix (the Release guard FSG8001 needs CI's production anchors — do not bypass it) is on
the T7 at `ForenSight\win-x64-fixtest\{Cli,Gui}\`. In **admin PowerShell on the laptop, T7 attached**:

```powershell
$d = (Get-Volume | ? { Test-Path "$($_.DriveLetter):\ForenSight\win-x64-fixtest" }).DriveLetter
& "${d}:\ForenSight\win-x64-fixtest\Cli\forensight.exe" license request --out "$env:TEMP\fs-request.json"
Get-Content "$env:TEMP\fs-request.json"
& "${d}:\ForenSight\win-x64-fixtest\Gui\ForenSight.Gui.exe"
```

Pass = fingerprint `9ffae37b…`, medium ending `, USB`, "identified via" names `USB\VID_04E8&PID_4001`.
GUI: Licensing → Import licence… stays responsive (the licence may read invalid — Debug embeds the DEV
public key; that is expected), and no ForenSight process remains after closing. If the fingerprint is
wrong: `Get-PnpDeviceProperty -InstanceId <disk PNPDeviceID> -KeyName DEVPKEY_Device_Parent`, then the
parent's `DEVPKEY_Device_Capabilities`. Also open: a change-journal census of one `license request` run
(the new `Get-PnpDeviceProperty` may rewrite `%LOCALAPPDATA%\...\PowerShell\ModuleAnalysisCache` —
disclosed, unmeasured). Linux USB binding is unverified on real USB hardware (the VM disk is NVMe).

After both pass: full suite once, commit + push to `main` (no tag), delete `win-x64-fixtest` from the T7.

## 3. Findings the operator should know (no action unless asked)

- The lab report `~/Desktop/ForenSight-Reports/macOS_lab_test_01` was run from the `/Applications`
  install, so it never loaded the sidecar on the stick (no hashsets/YARA/OCR). Operator accepted this as
  setup, not a bug. GUI still has no sidecar picker (by design, `SidecarStatus.cs`).
- 2,518 PDFs failed in that run with one cached `TypeInitializationException`; NOT reproducible with the
  same 0.9.5 CLI. Cause will now be named in the footprint if it recurs — ask the operator to run one big
  elevated Lab scan with the next build.
- YARA compiles rules to the TARGET's temp dir (`/var/folders/.../forensight-yara-*.yarc`), deleted after —
  a transient write on the examined machine. Not yet disclosed/fixed; raise with the operator.
- GitHub MCP plugin fails because `GITHUB_PERSONAL_ACCESS_TOKEN` is unset (header becomes `Bearer `).
  Fix: `launchctl setenv GITHUB_PERSONAL_ACCESS_TOKEN "$(gh auth token)"` + restart VS Code. `gh` CLI works.
  Obsidian MCP: connection closed — Obsidian + its plugin server must be running.

## 4. Agents — paste-ready briefs

Workflow (memory `delegation-workflow`): dev agent codes → test-engineer → code-reviewer → security-auditor;
the orchestrator runs the full suite ONCE at the end (operator's instruction — agents run targeted tests
only). Commit + push without asking, no tag.

- **Licensing follow-up (heavy-modules)** — only if Windows verification fails: "Repo … Read CLAUDE.md and
  docs/HANDOFF-SESSION-2026-09-30.md §2. The uncommitted USB-serial canonicalisation fails on real Windows
  with <paste output>. Fix in SerialReaderWindows (selection stays in SelectSerialForToolVolume, fixture-
  tested); targeted tests only; don't commit."
- **Security audit of the licensing diff (security-auditor)** — run before commit: "Repo … Read CLAUDE.md
  (Licensing model) and handoff §2. Audit the uncommitted licensing diff: fail-closed on every unresolvable
  case, no fallback to another device's serial, no raw serial in any output, arg-array spawn, PowerShell
  command built from no external string, footprint disclosure complete. Verdict PASS or blocking."

## 5. Still open from earlier handoffs

1. ext4 carve on the Ubuntu VM (`tools/vm-seed/verify-linux-module.sh`, VM `172.16.247.129`, was off).
2. NTFS carve on a real Windows volume (the laptop now, instead of the VM) — also the first real check of
   NTFS volume slack (`AllocationMapNtfsRealFsTests` skips on this Mac: ntfsprogs absent).
3. Linux elevated file-picker check (2026-09-29 §1).
4. Replace `/Applications/ForenSight.app` (0.9.6-local) with the next real DMG. No tag until the operator
   says so.
5. `~/Downloads/ForenSight-MalwareSelfTest/` — seeded benign samples; keep for demos or delete.

## 6. Session 2 (2026-09-30, afternoon) — real-host results

**Licensing (uncommitted, ready once the operator's T7 import passes):**
- Windows T7 fingerprint was `3587126f…`: usbhub3 names a SuperSpeed device `USB\VID_04E8&PID_4001\MSFT30<iSerial>`.
  Fixed (`SerialReaderWindows.UsbSerialFromInstanceId` strips `MSFT30`) → real laptop now gives `9ffae37b…` = macOS.
- GUI import freeze: verified fixed on the laptop (the reported freeze was the old 0.9.5 `win-x64` build).
- Security audit PASS after 4 fail-closed fixes (Windows ancestry must end at PCI/ACPI/ROOT/HTREE; macOS failed ioreg
  = hard fail; Linux unresolved /sys/block = hard fail; bare `MSFT30` refused). Laptop internal NVMe still `c4eda39e…`.
- Full suite 3,742/3,743 (the 1 = `FactStoreBatchInsertTests` 5 s timing test under load; passes alone).
- Linux: kernel `udev->serial = usb_cache_string(iSerialNumber)` → sysfs `serial`, no prefix. Real-USB run still open.
- T7 now has `win-x64-fixtest\` (audited Debug build) + `license-dev-T7.forensight` (dev LAB, 90 d, `9ffae37b…`);
  real licence backed up as `ForenSight\license.production-backup-2026-09-30.forensight` (import overwrites).
- Linux VM dev licence re-issued (VM NVMe serial changed since 2026-08-19 → `ed8b2d6f…`); old one kept `.pre-2026-09-30`.

**Carving free-space maps — all three PASS on real hosts:**
| FS | Map free bytes | Reference | Δ |
|---|---|---|---|
| ext4 (VM `/`) | 48,594,776,064 | live free + scan's own 5.1 GB output ≈ 11.886M blocks | 0.2 % |
| NTFS (laptop `C:`) | 75,336,220,672 (+1.44 GB phantom slack) | `fsutil` 18,392,620 clusters = 75,336,171,520 | 12 clusters |
| APFS (Mac disk3) | 39,551,025,152 | `diskutil` Not Allocated 39,527,817,216 | 0.06 % |

**Carving BUGS found (open — operator decisions pending):**
1. **Self-carve**: `--output` on the carved volume → 1,220 / 4,098 Linux carves (30 %) sourced from the scan's own
   output blocks (filefrag-proved); also destroys evidence; footprint's "never the target" is false. No guard exists.
   Operator to choose: refuse (recommended) vs warn.
2. **Windows device length**: .NET `Stream.Length` on a volume handle = whole DISK (256,060,514,304) not `C:`
   (254,620,467,200) → phantom 1.44 GB "volume slack". FIXED uncommitted in `DeviceLength.Probe` (Windows ioctl
   first); tests 98/98 on Mac; **needs a real-Windows run** (footprint should say "via Windows ioctl", 254,620,467,200).
3. **Unvalidated GZIP/BMP false positives**: Linux gz 1,499/1,591 invalid, bmp 367/379 unrecognised; Mac 1,698/1,698
   gz invalid. Proposal: validate gzip by inflating + CRC32/ISIZE trailer; BMP header sanity (size, dims, bpp, offset).
4. **Apple-silicon APFS free space is ciphertext** (APFS encrypts in the FS layer; raw rdisk reads return ciphertext):
   carving an Apple-silicon internal disk recovers only random signature hits. Proposal: entropy sample of the free
   surface → disclose "surface is encrypted; carving cannot recover content" instead of emitting noise.

Outputs kept: Mac `/Volumes/exFAT/ForenSight-carve-mac-2026-09-30/`; laptop `C:\ForenSight-verify\carve-out\`;
VM `/var/tmp/forensight-carve-20260930T131505Z/`.
