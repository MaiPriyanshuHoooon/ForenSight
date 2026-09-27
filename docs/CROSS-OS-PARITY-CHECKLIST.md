# Cross-OS parity checklist — Mac findings carried to Windows and Linux

Every issue the operator found running the macOS arm64 build, and whether the same fix holds on
Windows and Linux. Started 2026-09-27 at v0.9.4. **Verified** = run on a real host; **code** = shared
code path, covered by the suite that CI runs on all six RIDs; **open** = still needs a real host.

Real hosts available: Ubuntu 26.04 ARM VM (`linux-arm64`), Windows 11 ARM VM (`win-arm64`, encrypted —
needs the operator's password to start). No x64 Windows/Linux hardware.

| # | Found on Mac | Fix lives in | Windows | Linux |
|---|---|---|---|---|
| 1 | Licence defaulted beside the binary, not the ForenSight folder | `ToolBundle` (shared) | code — `ToolBundleRootTests` win layout | code |
| 2 | Reports defaulted to the Desktop of the machine under examination | `ToolBundle.DefaultOutputDirectory` (shared) | code | code |
| 3 | A denied licence read was reported as "Malformed" | `LicenseGate` → `Unreadable` (shared) | code (test skips Windows: no Unix mode) | **verified** 0.9.4, chmod 000 → `Unreadable` |
| 4 | Clock set before issue date must refuse | `LicenseGate` → `ClockBeforeIssue` (shared) | code — suite on win-x64/arm64 CI | **verified** 0.9.4, clock −5 d → `ClockBeforeIssue` |
| 5 | Licence status text clipped | `LicensingView.axaml` (shared) | code | code |
| 6 | Licence picker showed root's Desktop | `LicenseFilePicker` → `OperatorPaths.Desktop` | code — UAC keeps the same account, so the platform Desktop is already right. Ceiling: a standard user typing ANOTHER admin's credentials gets that admin's Desktop; there is no SUDO_USER on Windows | code — pkexec relaunch passes `HOME` + `SUDO_USER` (`SelfElevation.cs`) |
| 7 | Browse + Import did nearly the same thing | one **Import licence…** (shared) | code | code |
| 8 | Local install had no sensible licence home | `ScanSession.LicenseHome` → `~/ForenSight` | code — `%USERPROFILE%\ForenSight` | code |
| 9 | Double-clicking the CLI flashed and closed | `cli/ForenSight-CLI.command` (mac) | `cli/ForenSight-CLI.cmd` added — **open**: ships in 0.9.5 | `cli/ForenSight-CLI.sh` added — **verified** in a terminal; double-click from Files **open** (no desktop session on the VM) |
| 10 | Package executables must keep +x | release.yml archives in-job | n/a | **verified** 0.9.4 tar: `ForenSight`, `cli/ForenSight-cli` are 0755 |
| 11 | "Damaged" / Open Anyway (ad-hoc signature) | macOS only | equivalent: SmartScreen + Mark-of-the-Web "Unblock" — README §2 | equivalent: exec bit / noexec mount — README §2 |
| 12 | TCC blocked the USB read | macOS only | no per-app volume consent exists | no per-app volume consent exists |
| 13 | Spotlight launched a stale dev build | macOS only | no equivalent | no equivalent |
| 14 | DMG window white on resize | macOS only | zip — no window | tar.gz — no window |
| 15 | GUI elevation | osascript (verified) | UAC | pkexec + `xhost +SI:localuser:root` — **open** on a real Wayland desktop |

## Still needs a person at a real desktop

- Windows VM: start it (password), run `win-arm64` GUI → Licensing: Import opens on your Desktop, a
  licence saved there is visible and imports; status text wraps; `cli\ForenSight-CLI.cmd` stays open.
- Linux VM: log into the desktop, run the GUI (items 6, 7, 15) and double-click `cli/ForenSight-CLI.sh`
  in Files (right-click → Run as a Program).

## Real-host results, 2026-09-27 (v0.9.4 release packages, both ARM64 VMs)

| Check | Windows 11 ARM64 | Ubuntu 26.04 ARM64 (Wayland) |
|---|---|---|
| GUI starts elevated | ✅ (scheduled task, highest) | ✅ (root via XWayland + `xhost +SI:localuser:root`, the pkexec route) |
| Reports default to `ForenSight/cases` | ✅ `C:\fs\ForenSight\cases` | ✅ `~/fs/ForenSight/cases` |
| Licence found at bundle root, Licensed | ✅ | ✅ |
| Denied read → `Unreadable`, message wraps | ✅ GUI + CLI | ✅ CLI |
| Clock before issue → `ClockBeforeIssue` | ✅ CLI | ✅ CLI |
| Import picker opens on the operator's Desktop | ✅ | ✅ — **but GTK-as-root shows every icon as a missing-icon placeholder** (root doesn't get the user's icon theme). Open. |
| Live Triage, all modules | 3 m 03 s — OS metrics ~90 s (!), Windows artifacts ~45 s, deleted files ~29 s | 65 s **incl. 3.7 GB RAM capture** (RAM 38 s, deleted files 12 s, artifacts 6 s) |

Open: why Windows OS metrics takes ~90 s (0 s on Linux); why a one-file Document Text run takes ~46 s on
the Windows CI runner (it is NOT the $MFT index — content extraction never calls the raw reader). Both need
the Windows VM to profile.
