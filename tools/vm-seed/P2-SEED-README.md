# P2 correlation seed: Windows VM

Companion to `seed-windows-p2.ps1`. Evidence targets come from `docs/PLAN-CORRELATION-P2.md` section J; the
exact row/field/value expectations are in the header comment above each scenario in the script.
Windows 11 ARM64 VM (172.16.247.130), Mac at 172.16.247.1. Run once from a clean snapshot, sweep, roll back.

## Order

1. **Snapshot** the VM (the script clears event logs, creates an administrator, a service, tasks, Run keys, an SMB share, turns RDP and Defender off).
2. Optional clean-machine guard before seeding: run the sweep once on the bare snapshot and expect 0 High findings (plan section K).
3. Copy `seed-windows-p2.ps1` and an `sqlite3.exe` (x64 build is fine under emulation) to the VM. The sidecar must be the one the scan will use.
4. Elevated PowerShell as the **primary user** (not SYSTEM):
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\seed-windows-p2.ps1 -Yes -SidecarDir C:\fs\sidecar -Sqlite3 C:\tools\sqlite3.exe
   ```
   It takes about 5 to 15 minutes (the Amcache refresh waits for the Compatibility Appraiser). It prints a per-playbook summary at the end.
5. Do the manual steps below (PWGUESS, REMOTERUN, USB), in any order, **before** the scan.
6. Leave the four detached processes running (below). Do not reboot after step 4 (a reboot kills them; only the beacon returns, via its Run key, at logon).
7. Sweep from the Mac: `tools/vm-seed/verify-windows-module.sh full-forensic-sweep --lab` (elevated on the VM, `--sidecar` = the same `-SidecarDir`).
8. Check with plan section K, then **roll the snapshot back**.

The script clears the Security log FIRST (event 1102 is the COVER anchor). Clearing it later would delete every 4720/4732/4624/4625/4688 row the other scenarios need.

## Per playbook

| Playbook | Status | Notes |
|---|---|---|
| COR-ACCTABUSE-01 | script | `p2-admin` created by you (4720), added to Administrators (4732), 6 failed then successful local logons (4625/4624). |
| COR-DROPPER-01 | script, needs sqlite3 + Amcache | Downloads row, run, copy to `AppData\Roaming\SeedDropper\winupdate.exe` (same SHA-1), Run key, live copy. Amcache needs path + SHA-1 for BOTH paths; the script forces the Compatibility Appraiser and reports 0/1/2 of 2. If it reports less, the chain will not fire and that is a seeding gap, not a defect. |
| COR-ANON-01 | script | Renamed PowerShell as `Desktop\Tor Browser\...\tor.exe`, listening on 127.0.0.1:9050, plus an installer Downloads row. Works without sqlite3 through the process and listener steps. |
| COR-COVER-01 | script | 1102 + 104 by the primary user, `bleachbit.exe` stand-in run, `bleachbit.ini` with shred + free-space overwrite. |
| COR-ENCHIDE-01 | script | `VeraCrypt.exe` stand-in, `History.xml` naming an 8 MiB random `p2-container.hc`, LNK to it. USB step skipped by design. |
| COR-FLAGOPEN-01 | script (sidecar) | Hash Match (High) on `p2-flagged-tool.exe` + Keyword Hit (Medium) on `p2-flagged-notes.txt`, each with an LNK and (exe) an Exec row. |
| COR-FLAGIN-01 | script (sidecar, sqlite3) | Same hash-matched exe with a Downloads row. Bonus removable variant with `-UsbDrive`. |
| COR-DLDEL-01 | script, needs sqlite3 | Downloads row, run (the red flag), Recycle Bin last. |
| COR-PWGUESS-01 | **MANUAL (Mac)** | Script prepares account, SMB share, firewall. Failures must come from a routable address. |
| COR-REMOTERUN-01 | **MANUAL (RDP)** | Script enables RDP and stages the helper exe. Needs Windows Pro. |
| COR-RAT-01 | script | `ProgramData\SeedRAT\AnyDesk.exe` stand-in, ran, service `SeedAnyDeskSvc` (7045), live process. |
| COR-DLRUN-01 | script | A real `Invoke-WebRequest -OutFile` against a local HTTP server on 127.0.0.1:8099, then the result runs. Needs command-line auditing (script enables it). |
| COR-C2ORIGIN-01 | script (sidecar) + leave running | Beacon to 203.0.113.50 (SYN_SENT) from `AppData\Roaming\SeedC2\syshelper.exe`, Run key naming it. |
| COR-USBOUT-01 | **MANUAL (USB) + script stage 2** | Needs a real removable stick. |
| COR-USBRUN-01 | **MANUAL (USB) + script stage 2** | Same stick. |
| COR-SVCUSER-01 | script | Service `SeedUserSvc` -> `C:\Users\Public\SeedSvc\updsvc.exe`, ran. |
| COR-TASKUSER-01 | script | Task `SeedSyncAgent` (SYSTEM) -> `AppData\Roaming\SeedTask\syncagent.exe`, started (Task Events 106/200). |

Not seedable: none outright. At risk: DROPPER if Amcache will not store path + SHA-1 on this build; REMOTERUN on Windows Home; the USB "device" step (empty serial on Windows 11, by design optional).

## Manual: PWGUESS (from the Mac)

The script already created `p2-admin` / `P2seedPass2026x` and the share `\\172.16.247.130\seedshare`, and opened the firewall.
Run on the Mac in Terminal. Seven wrong passwords inside 10 minutes, then the right one, same account and source address:

```bash
VM=172.16.247.130; U=p2-admin
for i in 1 2 3 4 5 6 7; do smbutil view "//$U:wrong$i@$VM" </dev/null 2>&1 | tail -1; done
smbutil view "//$U:P2seedPass2026x@$VM" </dev/null
```

Fallback if `smbutil` does not authenticate:

```bash
mkdir -p /tmp/p2mnt
for i in 1 2 3 4 5 6 7; do mount_smbfs "//$U:wrong$i@$VM/seedshare" /tmp/p2mnt 2>&1 | tail -1; done
mount_smbfs "//$U:P2seedPass2026x@$VM/seedshare" /tmp/p2mnt && umount /tmp/p2mnt
```

Check on the VM that the source address is the Mac's (not `-`):

```powershell
Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625,4624} -MaxEvents 20 | ForEach-Object {
  $d = ([xml]$_.ToXml()).Event.EventData.Data; "{0} {1} type={2} ip={3}" -f $_.Id, ($d|? Name -eq TargetUserName).'#text', ($d|? Name -eq LogonType).'#text', ($d|? Name -eq IpAddress).'#text' }
```

Expect seven `4625 p2-admin type=3 ip=172.16.247.1` then `4624 p2-admin type=3 ip=172.16.247.1`. If `ip` is `-` or `::1`, the guard drops it and the playbook cannot fire.

## Manual: REMOTERUN (RDP from the Mac)

1. Microsoft Remote Desktop on the Mac: PC `172.16.247.130`, user `p2-admin`, password `P2seedPass2026x`. (Windows Pro only; the script prints a warning if the edition is Home.)
2. In the session press Win+R and run `C:\Users\Public\p2-remote-helper.exe` (staged in a staging folder, stand-in for a hostname tool). Wait 20 seconds.
3. **Sign out** (Start, user, Sign out). Do not just close the window: the session needs an end time.
4. Check: `wevtutil qe Microsoft-Windows-TerminalServices-LocalSessionManager/Operational /c:8 /rd:true /f:text`. Events 21/23/24 present, and the 4624 type 10 shows `ip=172.16.247.1`.

## Manual: USB stage 2 (USBOUT, USBRUN, FLAGIN-removable)

1. Pass a real USB flash stick through (VMware: VM > Removable Devices > USB). A USB hard disk or a mounted VHD reports as fixed and will NOT be recognised.
2. Note the drive letter (`Get-Volume`), then:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\seed-windows-p2.ps1 -Yes -UsbOnly -UsbDrive E: -SidecarDir C:\fs\sidecar
   ```
   It writes `p2-client-list.csv` (4096 bytes) to the stick and to Documents, runs `E:\p2-portable.exe`, writes `p2-flagged-usb.bin` and appends its hash to the sidecar, creates the Recent LNKs, waits for Prefetch.
3. Leave the stick attached (or detach and keep the snapshot) for the sweep. Do not delete anything from it.
4. Record whether the USB Device History row carries `volume_serial` on this VM (plan section J, last bullet).

## Leave running during the scan

| Process | Why |
|---|---|
| `AppData\Roaming\SeedC2\syshelper.exe` (renamed PowerShell, loops TCP connects to 203.0.113.50:443) | C2ORIGIN needs a SYN_SENT row with its pid. Verify: `Get-NetTCPConnection -State SynSent \| ? RemoteAddress -eq 203.0.113.50`. It needs the VM's NAT default route; with no route the connect fails instantly and C2ORIGIN cannot fire. |
| `Desktop\Tor Browser\...\tor.exe` (renamed PowerShell, LISTEN 127.0.0.1:9050) | ANON live steps |
| `SeedDropper\winupdate.exe`, `SeedRAT\AnyDesk.exe` (ping -n 999999) | optional "Running now" steps |

Restart the beacon if it died:

```powershell
Invoke-CimMethod Win32_Process Create @{CommandLine = '"' + "$env:USERPROFILE\AppData\Roaming\SeedC2\syshelper.exe" + '" -NoProfile -ExecutionPolicy Bypass -File C:\ProgramData\P2Seed\beacon.ps1'}
```

## Sidecar files written (under `-SidecarDir`)

| File | Format | Content |
|---|---|---|
| `keywords\p2-seed-terms.txt` | one whole-word term per line, severity Medium | `p2seedflagterm` |
| `hashsets\known-bad\p2-seed.high.txt` | `sha256,size` per line, `.high.txt` = High; the comma form is mandatory | the stand-in `p2-flagged-tool.exe`; stage 2 appends `p2-flagged-usb.bin` |
| `ioc\c2-ips\p2-seed.txt` | one IP, `ip:port`, CIDR or `[v6]:port` per line (read by `LiveIocAnalyzer.LoadC2IpRules`) | `203.0.113.50` (RFC 5737 TEST-NET-3) |

`sidecar/manifest.json` is not updated by the script. Check the footprint log for "loaded keyword list / known-bad hashset / c2 IP list" with non-zero entry counts: an absent folder and a malformed file both read as "nothing found".
SYN_SENT yields a High C2 match (not Critical-IoC, which needs ESTABLISHED); C2ORIGIN is High either way.

## Notes and ceilings

- Defender real-time protection is switched off; Tamper Protection or Smart App Control (enforcing) would quarantine or block the unsigned stand-ins. The script warns on either.
- Stand-ins are System32 tools (`whoami`, `hostname`, `ping`, PowerShell) copied and renamed, each with a unique ASCII tail so every scenario owns a unique SHA-1 (shared hashes trip the hub rule).
- The existing seed scripts never produced browser Downloads rows. This script writes them with sqlite3 into the Edge (or Chrome) `History` DB beside real files; the browsers are closed first. No sqlite3 means DROPPER, DLDEL and the Downloads half of FLAGIN/ANON are skipped, and the summary says so.
- The seed leaves many stand-ins in staging folders on purpose; extra generic chain/Unlinked findings besides the 17 playbooks are expected and are not seeding bugs.
- Re-running the script on the same VM works (it removes and recreates `p2-admin`, services and the task, and kills its earlier processes up front) but the intended path is snapshot, run once, sweep, roll back.
- The local read-back at the end of the script (Prefetch files, event counts) is a sanity check, not the Real-Host Verification. The sweep is.
