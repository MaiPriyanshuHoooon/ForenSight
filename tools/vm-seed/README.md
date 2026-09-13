# VM seeding + the SSH test loop

Two scripts that make a fresh Windows/Linux VM worth scanning, and the workflow for driving the
tests from the macOS dev host. Pass criteria live in [`docs/WINDOWS-VM-PROGRESS.md`](../../docs/WINDOWS-VM-PROGRESS.md) / [`docs/LINUX-VM-PROGRESS.md`](../../docs/LINUX-VM-PROGRESS.md) —
this is only how to get there.

## What the scripts do, and what they deliberately do not

| | |
|---|---|
| **Created directly** | Photos with EXIF, ZIPs, PII text, PDFs, wallet files (Bitcoin/Electrum/Ethereum/Exodus), app directories for the File Category rules, high-entropy containers, EICAR, SSH keys, shell history, LNK shortcuts, trashed + hard-deleted files |
| **Caused, never written** | Prefetch, Amcache/Shimcache, `$MFT`/`$UsnJrnl`, EVTX, `auth.log`, journald, dpkg/RPM history, browser History DBs, service/task registration events |

The second row is the point. Hand-writing a `.pf` or an Amcache hive would only re-test a parser
that fixtures already cover — and if the parser holds a wrong assumption, a fake file built from
that same assumption returns a false PASS. So the scripts run binaries, log in and fail to log in,
install services, churn the filesystem, and let the OS write the artifact.

Both scripts print a **MANUAL STEPS** block at the end for the things no script can honestly fake:
attaching a real USB stick, joining real Wi-Fi, rebooting so Shimcache flushes, copying a real
camera photo.

## Running them

Snapshot the VM first. Both scripts intentionally weaken the machine.

```bash
scp tools/vm-seed/seed-linux.sh user@linux-vm:~/
ssh user@linux-vm 'chmod +x seed-linux.sh && sudo ./seed-linux.sh --yes'
```

```powershell
scp tools/vm-seed/seed-windows.ps1 user@win-vm:C:/Users/user/
ssh user@win-vm "powershell -ExecutionPolicy Bypass -File C:\Users\user\seed-windows.ps1 -Yes"
```

`-KeepDefender` leaves Defender real-time protection on; without it the script turns it off, because
Defender otherwise quarantines EICAR and some seeded archives before the scan ever sees them. Undo
with `Set-MpPreference -DisableRealtimeMonitoring $false`.

Reboot after seeding (Shimcache only flushes on shutdown), then take a **second** snapshot and scan
from that one — every re-run then starts from identical evidence.

## The build → run → fix loop

Build on the Mac, run on the VM, fix here.

```bash
dotnet publish src/ForenSight.Cli -c Debug -r linux-x64 --self-contained /p:PublishSingleFile=true -o out/linux
dotnet publish src/ForenSight.Cli -c Debug -r win-x64   --self-contained /p:PublishSingleFile=true -o out/win

scp out/linux/triage user@linux-vm:~/triage
scp out/win/forensight.exe user@win-vm:C:/Users/user/forensight.exe
```

- **`-c Debug`, not Release.** `Directory.Build.targets` fails a Release publish with `FSG8001`
  while the dev trust anchors are still the committed placeholders.
- **No NativeAOT in the csproj**, so cross-compiling `win-x64`/`linux-x64` from an arm64 Mac works.
- **Mint the licence on the VM.** `issue-dev` binds to *that host's* media fingerprint, so a licence
  minted on the Mac will be refused. Once per VM:

```bash
ssh user@linux-vm './triage license keygen-dev --out-dir ~/lic --acquirers-dir .'
ssh user@linux-vm './triage license issue-dev --provisioning ~/lic/dev-provisioning.json --output ~/vm.lic --tier FULL --le-verified'
```

Then scan, and paste the output (or `facts.json`) back into Claude Code here — the fix goes into the
C# on the Mac, rebuild, re-`scp`, re-run:

```bash
ssh user@linux-vm './triage scan -m linux.artifacts -t / -o ~/out --license ~/vm.lic --case-number VM-P2'
ssh user@win-vm 'C:\Users\user\forensight.exe scan -m windows.artifacts -t C: -o C:\out --license C:\vm.lic --case-number VM-P1'
```

Run every module both unelevated and elevated — several degrade by design, and the disclosure has to
be correct in each case.

## Windows SSH setup

```powershell
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0
Start-Service sshd; Set-Service sshd -StartupType Automatic
New-ItemProperty -Path "HKLM:\SOFTWARE\OpenSSH" -Name DefaultShell `
  -Value "C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -PropertyType String -Force
```

SSH in as a member of Administrators — half of Priority 1 needs elevation, and OpenSSH gives an
admin account a full token.

## Pulling results back

```bash
scp -r user@linux-vm:~/out ./vm-results/linux-p2
scp -r user@win-vm:C:/out ./vm-results/win-p1
```

Open `report.html` from the copy on the Mac. Record every result in the VM-TEST-PLAN results table —
**a collector that returns empty without an explanation is a FAIL, not a pass.**
