param(
    [switch]$Yes,
    [string]$SidecarDir = "",
    [string]$Sqlite3 = "",
    [string]$UsbDrive = "",
    [switch]$UsbOnly,
    [string]$MacAddr = "172.16.247.1",
    [string]$C2Address = "203.0.113.50",
    [switch]$SkipAmcache
)

# Plain ASCII on purpose: Windows PowerShell 5.1 reads a BOM-less file as ANSI.
$ErrorActionPreference = 'Continue'

if (-not $Yes) {
@'
seed-windows-p2.ps1 -Yes [-SidecarDir <dir>] [-Sqlite3 <sqlite3.exe>] [-UsbDrive E:] [-UsbOnly]
                        [-MacAddr 172.16.247.1] [-C2Address 203.0.113.50] [-SkipAmcache]

Seeds evidence for the 16 W1 correlation playbooks + Account abuse (docs/PLAN-CORRELATION-P2.md section J),
so `full-forensic-sweep --lab` fires each one. Companion: tools/vm-seed/P2-SEED-README.md (manual steps).

It WEAKENS and DIRTIES the machine: clears the Security and Application event logs, creates a local
administrator, a service, scheduled tasks, Run keys, an SMB share, enables RDP, turns Defender real-time
protection off, drops benign stand-in binaries (renamed copies of System32 tools) and leaves four
detached processes running (one beacons to a TEST-NET address). Run ONLY on the snapshotted test VM,
ELEVATED, as the primary user (not SYSTEM), once, then roll the snapshot back after the sweep.

-SidecarDir  the sidecar the scan will use (--sidecar). Writes keywords/, hashsets/known-bad/, ioc/c2-ips/.
-Sqlite3     sqlite3.exe (x64 runs under emulation on ARM64). Needed to write browser Downloads rows.
-UsbDrive    stage 2: drive letter of an attached removable stick (USBOUT / USBRUN / FLAGIN-removable).
-UsbOnly     with -UsbDrive: run ONLY stage 2 (after stage 1 has already run).
'@ | Write-Host
    exit 2
}

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { Write-Host "must run elevated"; exit 2 }
if ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem) { Write-Host "run as the primary user, not SYSTEM"; exit 2 }
if ($UsbOnly -and -not $UsbDrive) { Write-Host "-UsbOnly needs -UsbDrive"; exit 2 }

# ---------------------------------------------------------------------------------------------------
# state, helpers
# ---------------------------------------------------------------------------------------------------
$Work     = 'C:\ProgramData\P2Seed'
$Www      = "$Work\www"
$H        = $env:USERPROFILE
$UserName = $env:USERNAME
$Sys32    = Join-Path $env:SystemRoot 'System32'
$Recent   = Join-Path $env:APPDATA 'Microsoft\Windows\Recent'
$Utf8     = New-Object System.Text.UTF8Encoding($false)
$AdminU   = 'p2-admin'
$AdminPw  = 'P2seedPass2026x'
$HttpPort = 8099
$script:Skipped = @()

$Ids = @('COR-ACCTABUSE-01','COR-DROPPER-01','COR-ANON-01','COR-COVER-01','COR-ENCHIDE-01','COR-FLAGOPEN-01',
         'COR-FLAGIN-01','COR-DLDEL-01','COR-PWGUESS-01','COR-REMOTERUN-01','COR-RAT-01','COR-DLRUN-01',
         'COR-C2ORIGIN-01','COR-USBOUT-01','COR-USBRUN-01','COR-SVCUSER-01','COR-TASKUSER-01')
$script:Pb = [ordered]@{}
foreach ($i in $Ids) { $script:Pb[$i] = @{ State = 'not-run'; Notes = New-Object System.Collections.ArrayList } }
$Rank = @{ 'not-run' = 0; 'seeded' = 1; 'seeded-unverified' = 2; 'partial' = 3; 'manual' = 4; 'skipped' = 5 }

function Step($m) { Write-Host "`n=== $m" }
function Ok($m)   { Write-Host "  [ok]   $m" }
function Warn($m) { Write-Host "  [warn] $m" }
function Skip($m) { Write-Host "  [SKIP] $m"; $script:Skipped += $m }
# state: seeded | seeded-unverified | partial | manual | skipped ; the worst state across calls wins.
function Mark([string]$id, [string]$state, [string]$note) {
    $e = $script:Pb[$id]
    if ($state -eq 'seeded' -and $e.State -ne 'not-run') { [void]$e.Notes.Add($note); return }
    if ($e.State -eq 'not-run' -or $Rank[$state] -gt $Rank[$e.State]) { $e.State = $state }
    [void]$e.Notes.Add($note)
}
function Write-Text([string]$path, [string]$text) {
    New-Item -ItemType Directory -Path (Split-Path $path) -Force | Out-Null
    [IO.File]::WriteAllText($path, $text, $Utf8)
}
# A benign stand-in: a copy of a System32 tool plus a unique ASCII tail, so every scenario owns a unique SHA-1
# (shared hashes would trip the engine's hub rule) and the copy is unsigned.
function New-StandIn([string]$Base, [string]$Dest, [string]$Tag) {
    $src = if ($Base -eq 'powershell.exe') { Join-Path $Sys32 'WindowsPowerShell\v1.0\powershell.exe' } else { Join-Path $Sys32 $Base }
    if (-not (Test-Path $src)) { Skip "stand-in source $src missing ($Tag)"; return $false }
    try {
        New-Item -ItemType Directory -Path (Split-Path $Dest) -Force | Out-Null
        Copy-Item $src $Dest -Force -ErrorAction Stop
        $tail = [Text.Encoding]::ASCII.GetBytes("P2-STANDIN-$Tag")
        $fs = [IO.File]::Open($Dest, 'Append', 'Write'); $fs.Write($tail, 0, $tail.Length); $fs.Close()
        return $true
    } catch { Skip "stand-in $Dest ($Tag): $($_.Exception.Message)"; return $false }
}
function Run-Exe([string]$exe, [string[]]$a) {
    try {
        if ($a -and $a.Count -gt 0) { Start-Process -FilePath $exe -ArgumentList $a -WindowStyle Hidden -Wait -ErrorAction Stop }
        else { Start-Process -FilePath $exe -WindowStyle Hidden -Wait -ErrorAction Stop }
        return $true
    } catch { Warn "could not run ${exe}: $($_.Exception.Message)"; return $false }
}
# Survives the end of an SSH session (a child of the session is killed with its job object); runs as this user.
function Start-Detached([string]$CommandLine) {
    try {
        $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $CommandLine } -ErrorAction Stop
        if ($r.ReturnValue -eq 0) { return [int]$r.ProcessId }
        Warn "Win32_Process.Create returned $($r.ReturnValue) for: $CommandLine"
    } catch { Warn "detached start failed: $($_.Exception.Message)" }
    return $null
}
function New-Lnk([string]$Target, [string]$Name) {
    try {
        New-Item -ItemType Directory -Path $Recent -Force | Out-Null
        $sh = New-Object -ComObject WScript.Shell
        $l = $sh.CreateShortcut((Join-Path $Recent "$Name.lnk")); $l.TargetPath = $Target; $l.Save()
        return $true
    } catch { Warn "LNK $Name -> ${Target}: $($_.Exception.Message)"; return $false }
}
function Count-Events([string]$log, [int[]]$ids) {
    try { return @(Get-WinEvent -FilterHashtable @{ LogName = $log; Id = $ids } -ErrorAction Stop).Count } catch { return 0 }
}
function Sq1([string]$s) { return $s.Replace("'", "''") }
function ChromeTime([datetime]$d) { return [int64](($d.ToUniversalTime().Ticks - 504911232000000000L) / 10) }

# ---------------------------------------------------------------------------------------------------
# sidecar location
# ---------------------------------------------------------------------------------------------------
if (-not $SidecarDir) {
    foreach ($c in @((Join-Path $PSScriptRoot 'sidecar'), 'C:\forensight\sidecar', 'C:\fs\sidecar')) {
        if (Test-Path $c) { $SidecarDir = $c; break }
    }
    if (-not $SidecarDir) { $SidecarDir = 'C:\fs-sidecar' }
}
New-Item -ItemType Directory -Path $SidecarDir -Force | Out-Null
$KeywordFile = Join-Path $SidecarDir 'keywords\p2-seed-terms.txt'
$HashFile    = Join-Path $SidecarDir 'hashsets\known-bad\p2-seed.high.txt'
$C2File      = Join-Path $SidecarDir 'ioc\c2-ips\p2-seed.txt'
$SidecarWritten = @()

# ===================================================================================================
# STAGE 2 (USB) - separate function so -UsbOnly can run it alone
# ===================================================================================================
# COR-USBOUT-01   Same file on removable media and in a user folder (Removable, Medium)
#   Expected: LNK Files row A: drive_type Removable, volume_serial_number <stick>, target_path <stick>:\p2-client-list.csv,
#             file_size_bytes 4096. LNK Files row B (+ File Activity Timeline row): target under C:\Users\..\Documents\p2-client-list.csv,
#             same file name and size 4096. Join: name + size. USB Device History step is optional (serial empty on Win11).
# COR-USBRUN-01   Program run from a removable volume (Removable, Medium)
#   Expected: Prefetch row for P2-PORTABLE.EXE with executable_path <stick>:\p2-portable.exe and the stick's volume_serial; LNK row with
#             the SAME volume_serial_number and drive_type Removable (the p2-client-list LNK or the p2-portable LNK).
# COR-FLAGIN-01 (removable variant, bonus)
#   Expected: Hash Match (High) path <stick>:\p2-flagged-usb.bin; LNK with drive_type Removable naming that path.
function Seed-Usb([string]$drive) {
    Step "STAGE 2: removable volume $drive"
    $d = $drive.TrimEnd('\', ':').ToUpper() + ':'
    $ld = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$d'" -ErrorAction SilentlyContinue
    if (-not $ld) { Skip "no volume $d"; Mark 'COR-USBOUT-01' 'skipped' "no volume $d"; Mark 'COR-USBRUN-01' 'skipped' "no volume $d"; return }
    if ($ld.DriveType -ne 2) {
        Warn "$d reports DriveType $($ld.DriveType), not 2 (Removable). The shell will record it as a FIXED drive and the removable playbooks will not recognise it. Attach a flash stick (not a USB hard disk / mounted VHD)."
        Mark 'COR-USBOUT-01' 'partial' "$d is DriveType $($ld.DriveType), not Removable"; Mark 'COR-USBRUN-01' 'partial' "$d is DriveType $($ld.DriveType), not Removable"
    }
    $root = "$d\"
    $csv = New-Object System.Text.StringBuilder
    [void]$csv.AppendLine('name,email,note')
    1..90 | ForEach-Object { [void]$csv.AppendLine("customer$_,customer$_@example.com,usb copy test row $_ padding padding padding") }
    $csvText = $csv.ToString()
    $csvText = $csvText.Substring(0, [Math]::Min($csvText.Length, 4096)).PadRight(4096, ' ')
    $usbCsv = "${root}p2-client-list.csv"; $locCsv = "$H\Documents\p2-client-list.csv"
    Write-Text $usbCsv $csvText
    Write-Text $locCsv $csvText
    Ok "p2-client-list.csv (4096 bytes) on $d and in Documents"
    $portable = "${root}p2-portable.exe"
    if (New-StandIn 'hostname.exe' $portable 'USBRUN') {
        Start-Sleep -Seconds 3
        if (Run-Exe $portable @()) { Ok "ran $portable (Prefetch with the stick's volume serial)" }
    }
    $bin = "${root}p2-flagged-usb.bin"
    $rnd = New-Object byte[] 2048; (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($rnd)
    [IO.File]::WriteAllBytes($bin, $rnd)
    try {
        $sha = (Get-FileHash $bin -Algorithm SHA256).Hash.ToLower()
        New-Item -ItemType Directory -Path (Split-Path $HashFile) -Force | Out-Null
        Add-Content -Path $HashFile -Value "$sha,2048" -Encoding ASCII
        Ok "hashset line appended for p2-flagged-usb.bin ($HashFile)"
    } catch { Warn "hashset append failed: $($_.Exception.Message)" }
    Start-Sleep -Seconds 2
    $l1 = New-Lnk $usbCsv 'p2-client-list (USB)'
    $l2 = New-Lnk $locCsv 'p2-client-list (local)'
    $l3 = New-Lnk $portable 'p2-portable (USB)'
    $l4 = New-Lnk $bin 'p2-flagged-usb (USB)'
    Ok "Recent LNKs written: USB csv=$l1 local csv=$l2 portable=$l3 flagged=$l4"
    try { Write-VolumeCache -DriveLetter $d.Substring(0,1) -ErrorAction SilentlyContinue } catch { }
    Start-Sleep -Seconds 15   # Prefetch flush delay (~10 s)
    $pf = @(Get-ChildItem 'C:\Windows\Prefetch' -Filter 'P2-PORTABLE.EXE-*.pf' -ErrorAction SilentlyContinue).Count
    if ($pf -gt 0) { Ok "Prefetch P2-PORTABLE.EXE-*.pf present ($pf)" } else { Warn "no P2-PORTABLE prefetch file yet (Prefetch off, or flush pending)" }
    if ($ld.DriveType -eq 2) {
        Mark 'COR-USBOUT-01' 'seeded-unverified' "LNKs for $usbCsv and $locCsv (4096 B each); device step skipped if USB serial empty"
        Mark 'COR-USBRUN-01' 'seeded-unverified' "ran $portable; Prefetch=$pf; LNK on the same volume"
    }
    Mark 'COR-FLAGIN-01' 'seeded-unverified' "bonus removable variant: $bin hashed in sidecar + removable LNK"
}

function Write-Summary {
    Step "PER-PLAYBOOK SUMMARY"
    foreach ($k in $script:Pb.Keys) {
        $e = $script:Pb[$k]
        Write-Host ("  {0,-18} {1}" -f $k, $e.State.ToUpper())
        foreach ($n in $e.Notes) { Write-Host "       - $n" }
    }
    Write-Host "`nSidecar files written:"
    foreach ($s in @($KeywordFile, $HashFile, $C2File)) { if (Test-Path $s) { Write-Host "  $s" } }
    if ($script:Skipped.Count -gt 0) { Write-Host "`nSkipped / failed:"; $script:Skipped | ForEach-Object { Write-Host "  - $_" } }
    Write-Host "`nNext: read tools/vm-seed/P2-SEED-README.md for the MANUAL steps (Mac SMB failures, RDP session, USB stage 2), leave the detached processes running, reboot NOT needed, then run the sweep."
}

if ($UsbOnly) { Seed-Usb $UsbDrive; Write-Summary; exit 0 }

# ===================================================================================================
# 0. Preflight, clean-up of an earlier run, Defender
# ===================================================================================================
Step "0. preflight"
New-Item -ItemType Directory -Path $Work, $Www -Force | Out-Null
try {
    Get-CimInstance Win32_Process -ErrorAction Stop | Where-Object {
        ($_.CommandLine -like '*P2Seed\serve.ps1*') -or ($_.ExecutablePath -and ($_.ExecutablePath -like "$H\AppData\Roaming\Seed*" -or $_.ExecutablePath -like "$H\Desktop\Tor Browser\*" -or
                                $_.ExecutablePath -like 'C:\ProgramData\SeedRAT\*'))
    } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
} catch { }
try { Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop; Ok "Defender real-time protection OFF" }
catch { Skip "could not disable Defender ($($_.Exception.Message)); Tamper Protection may be on - stand-ins may be quarantined" }
$sac = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue
if ($sac -and $sac.VerifiedAndReputablePolicyState -eq 1) { Warn "Smart App Control is ENFORCING - unsigned stand-ins will be blocked. Turn it off (Windows Security > App & browser control) and re-run." }
$ip = (Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -First 1).IPAddress
Ok "user=$UserName home=$H vm-ip=$ip sidecar=$SidecarDir"

# ===================================================================================================
# 1. Audit policy, logging, and the log clear (FIRST, so it destroys nothing we seed)
# ===================================================================================================
# COR-COVER-01   Covering tracks (Hiding, Medium)
#   Expected: Log Tampering row: event 1102 (Security) with data_SubjectUserSid = this user's SID (human, not S-1-5-18) and data_Channel filled;
#             plus event 104 (Application cleared, logged in System). Anti-forensic Exec row (BAM user_sid = same SID, image bleachbit.exe)
#             within 120 min. Optional: Encryption & Anti-Forensics row record_type "anti-forensic tool config", tool BleachBit.
#   Why first: clearing Security late would delete the 4720/4732/4624/4625/4688 rows every other scenario needs. The "create before delete"
#   rule is about MFT/inode reuse; this is the event-log analogue, so the clear goes BEFORE any seeding instead.
Step "1. audit policy + logging + log clear"
$aud = @('Logon', 'Logoff', 'Special Logon', 'User Account Management', 'Security Group Management', 'Other Account Management Events',
         'Process Creation', 'Credential Validation', 'File Share')
foreach ($a in $aud) {
    auditpol /set /subcategory:"$a" /success:enable /failure:enable 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { Warn "auditpol could not set '$a' (non-English Windows? run auditpol /list /subcategory:*)" }
}
reg add 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f | Out-Null
reg add 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' /v EnableScriptBlockLogging /t REG_DWORD /d 1 /f | Out-Null
wevtutil sl 'Microsoft-Windows-TaskScheduler/Operational' /e:true 2>&1 | Out-Null
wevtutil sl 'Microsoft-Windows-PowerShell/Operational' /e:true 2>&1 | Out-Null
$ap = (auditpol /get /subcategory:"Process Creation","Logon","User Account Management","Security Group Management" /r 2>&1) -join ' '
Ok "audit policy applied (verify below): $(($ap -replace '\s+',' ').Substring(0,[Math]::Min(300,($ap -replace '\s+',' ').Length)))"
Start-Sleep -Seconds 2
wevtutil cl Application 2>&1 | Out-Null
wevtutil cl Security 2>&1 | Out-Null
Start-Sleep -Seconds 2
$c1102 = Count-Events 'Security' @(1102); $c104 = Count-Events 'System' @(104)
if ($c1102 -gt 0) { Ok "Security cleared (1102 x$c1102), Application cleared (System 104 x$c104)" } else { Warn "no 1102 found after clearing Security" }
Mark 'COR-COVER-01' $(if ($c1102 -gt 0) { 'seeded' } else { 'partial' }) "Security cleared (1102 x$c1102), Application cleared (104 x$c104), by the primary user"

# ===================================================================================================
# 2. Accounts: Account abuse + the PWGUESS / REMOTERUN target
# ===================================================================================================
# COR-ACCTABUSE-01   Account abuse (Accounts, High)
#   Expected: Account Changes 4720 (data_SubjectUserSid = this human, data_TargetSid = p2-admin SID);
#             Account Changes 4732 (data_MemberSid = p2-admin SID, data_TargetSid = S-1-5-32-544);
#             Logon Events 4624 (data_TargetUserSid = p2-admin SID). Optional: >=5 x 4625 for p2-admin in the 10 min before the 4624.
# COR-PWGUESS-01   (account half) p2-admin exists with a known password and an SMB share \\VM\seedshare reachable from the Mac.
# COR-REMOTERUN-01 (account half) p2-admin is an Administrator, so it may RDP once Remote Desktop is on.
Step "2. accounts, SMB share, RDP"
try {
    if (Get-LocalUser -Name $AdminU -ErrorAction SilentlyContinue) { Remove-LocalUser -Name $AdminU -ErrorAction SilentlyContinue; Warn "$AdminU existed from an earlier run; recreated so a fresh 4720 exists" }
    New-LocalUser -Name $AdminU -Password (ConvertTo-SecureString $AdminPw -AsPlainText -Force) -FullName 'P2 Seed Admin' `
        -Description 'ForenSight P2 seed' -PasswordNeverExpires -ErrorAction Stop | Out-Null
    Start-Sleep -Seconds 2
    Add-LocalGroupMember -Group 'Administrators' -Member $AdminU -ErrorAction Stop
    Ok "created $AdminU / $AdminPw and added it to Administrators (4720, 4732)"
    Start-Sleep -Seconds 3
    1..6 | ForEach-Object { net use '\\localhost\IPC$' "/user:$AdminU" "WrongPass$_" 2>&1 | Out-Null }
    Ok "6 failed local network logons for $AdminU (4625, loopback address)"
    net use '\\localhost\IPC$' "/user:$AdminU" $AdminPw 2>&1 | Out-Null
    net use '\\localhost\IPC$' /delete /y 2>&1 | Out-Null
    $cred = New-Object PSCredential($AdminU, (ConvertTo-SecureString $AdminPw -AsPlainText -Force))
    Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList '/c', 'whoami' -Credential $cred -LoadUserProfile -WindowStyle Hidden -Wait -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    $n4720 = Count-Events 'Security' @(4720); $n4732 = Count-Events 'Security' @(4732); $n4624 = Count-Events 'Security' @(4624); $n4625 = Count-Events 'Security' @(4625)
    $st = if ($n4720 -gt 0 -and $n4732 -gt 0 -and $n4624 -gt 0) { 'seeded' } else { 'partial' }
    Mark 'COR-ACCTABUSE-01' $st "4720 x$n4720, 4732 x$n4732, 4624 x$n4624, 4625 x$n4625 (p2-admin, created by $UserName)"
} catch { Skip "account creation: $($_.Exception.Message)"; Mark 'COR-ACCTABUSE-01' 'skipped' $_.Exception.Message }
try {
    New-Item -ItemType Directory -Path 'C:\Users\Public\seedshare' -Force | Out-Null
    if (-not (Get-SmbShare -Name seedshare -ErrorAction SilentlyContinue)) { New-SmbShare -Name seedshare -Path 'C:\Users\Public\seedshare' -FullAccess $AdminU, $UserName -ErrorAction Stop | Out-Null }
    Get-NetFirewallRule -DisplayGroup 'File and Printer Sharing' -ErrorAction SilentlyContinue | Set-NetFirewallRule -Enabled True -Profile Any -ErrorAction SilentlyContinue
    Ok "SMB share \\$ip\seedshare + File and Printer Sharing firewall group open on all profiles"
    Mark 'COR-PWGUESS-01' 'manual' "script side done (account $AdminU / $AdminPw, share \\$ip\seedshare, firewall); the failed + successful network logons must come from the Mac ($MacAddr) - see README step PWGUESS"
} catch { Skip "SMB share/firewall: $($_.Exception.Message)"; Mark 'COR-PWGUESS-01' 'skipped' "SMB share failed: $($_.Exception.Message)" }
try {
    Set-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 0 -ErrorAction Stop
    Get-NetFirewallRule -DisplayGroup 'Remote Desktop' -ErrorAction SilentlyContinue | Set-NetFirewallRule -Enabled True -Profile Any -ErrorAction SilentlyContinue
    $ed = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').EditionID
    Ok "Remote Desktop enabled (edition $ed)"
    if ($ed -like '*Core*') { Warn "Windows Home cannot host RDP; REMOTERUN is not seedable on this VM" }
    Mark 'COR-REMOTERUN-01' $(if ($ed -like '*Core*') { 'skipped' } else { 'manual' }) "script side done (RDP on, $AdminU is an Administrator, helper exe staged below); the RDP session itself is manual - see README step REMOTERUN"
} catch { Skip "RDP enable: $($_.Exception.Message)"; Mark 'COR-REMOTERUN-01' 'skipped' "RDP enable failed" }

# ===================================================================================================
# 3. Stand-in binaries, content files, local HTTP server
# ===================================================================================================
Step "3. stand-ins and content"
$f = @{}   # name -> path
$f.Dropper   = "$H\Downloads\p2-invoice-viewer.exe"
$f.DropCopy  = "$H\AppData\Roaming\SeedDropper\winupdate.exe"
$f.TorInst   = "$H\Downloads\torbrowser-install-win64-14.0.3_en-US.exe"
$f.Tor       = "$H\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe"
$f.Wiper     = 'C:\Program Files\BleachBit\bleachbit.exe'
$f.Vera      = 'C:\Program Files\VeraCrypt\VeraCrypt.exe'
$f.Container = "$H\Documents\p2-container.hc"
$f.FlagExe   = "$H\Downloads\p2-flagged-tool.exe"
$f.FlagTxt   = "$H\Documents\p2-flagged-notes.txt"
$f.OneShot   = "$H\Downloads\p2-oneshot-setup.exe"
$f.Rat       = 'C:\ProgramData\SeedRAT\AnyDesk.exe'
$f.Svc       = 'C:\Users\Public\SeedSvc\updsvc.exe'
$f.Task      = "$H\AppData\Roaming\SeedTask\syncagent.exe"
$f.C2        = "$H\AppData\Roaming\SeedC2\syshelper.exe"
$f.Fetched   = "$H\AppData\Roaming\SeedDL\fetched.exe"
$f.Remote    = 'C:\Users\Public\p2-remote-helper.exe'
$ok = @{}
$ok.Dropper = New-StandIn 'ping.exe'       $f.Dropper  'DROPPER'
$ok.TorInst = New-StandIn 'hostname.exe'   $f.TorInst  'ANONINST'
$ok.Tor     = New-StandIn 'powershell.exe' $f.Tor      'ANON'
$ok.Wiper   = New-StandIn 'whoami.exe'     $f.Wiper    'COVER'
$ok.Vera    = New-StandIn 'whoami.exe'     $f.Vera     'ENCHIDE'
$ok.FlagExe = New-StandIn 'whoami.exe'     $f.FlagExe  'FLAG'
$ok.OneShot = New-StandIn 'hostname.exe'   $f.OneShot  'DLDEL'
$ok.Rat     = New-StandIn 'ping.exe'       $f.Rat      'RAT'
$ok.Svc     = New-StandIn 'whoami.exe'     $f.Svc      'SVCUSER'
$ok.Task    = New-StandIn 'whoami.exe'     $f.Task     'TASKUSER'
$ok.C2      = New-StandIn 'powershell.exe' $f.C2       'C2ORIGIN'
$ok.Remote  = New-StandIn 'hostname.exe'   $f.Remote   'REMOTERUN'
$ok.Fetch   = New-StandIn 'whoami.exe'     "$Www\seedfetch.exe" 'DLRUN'

# 8 MiB random file: size multiple of 512 and >= 5 MiB, no container magic (the "Potential Encrypted Container" heuristic).
$rnd = New-Object byte[] 8388608; (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($rnd)
[IO.File]::WriteAllBytes($f.Container, $rnd)
Write-Text $f.FlagTxt "Meeting notes. p2seedflagterm is the agreed codeword for the second ledger.`r`nNothing else of interest here.`r`n"
New-Item -ItemType Directory -Path "$H\AppData\Roaming\SeedDL" -Force | Out-Null
Ok "stand-ins + 8 MiB container + flagged text written"

# ---- sidecar: keyword, hash, C2 ----
Write-Text $KeywordFile "p2seedflagterm`r`n"
if ($ok.FlagExe) {
    $sha = (Get-FileHash $f.FlagExe -Algorithm SHA256).Hash.ToLower(); $len = (Get-Item $f.FlagExe).Length
    Write-Text $HashFile "# P2 seed: inert stand-in (copy of whoami.exe + ASCII tail)`r`n$sha,$len`r`n"
}
Write-Text $C2File "# P2 seed: RFC 5737 TEST-NET-3 documentation address, never routed`r`n$C2Address`r`n"
Ok "sidecar written under $SidecarDir (keywords/p2-seed-terms.txt, hashsets/known-bad/p2-seed.high.txt, ioc/c2-ips/p2-seed.txt)"

# ---- local HTTP server for the DLRUN download ----
$serve = @'
$www = 'C:\ProgramData\P2Seed\www'
$l = New-Object Net.HttpListener
$l.Prefixes.Add('http://127.0.0.1:8099/')
$l.Start()
while ($l.IsListening) {
    $c = $l.GetContext()
    $n = [IO.Path]::GetFileName($c.Request.Url.AbsolutePath)
    $p = Join-Path $www $n
    if ($n -and (Test-Path $p -PathType Leaf)) {
        $b = [IO.File]::ReadAllBytes($p)
        $c.Response.ContentType = 'application/octet-stream'
        $c.Response.OutputStream.Write($b, 0, $b.Length)
    } else { $c.Response.StatusCode = 404 }
    $c.Response.Close()
}
'@
Write-Text "$Work\serve.ps1" $serve
$srv = Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', "$Work\serve.ps1" -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 2

# ===================================================================================================
# 4. Browser Downloads rows
# ===================================================================================================
# Needs: History DB of the user's Chromium browser + sqlite3.exe. The existing seed scripts never produced Downloads rows
# (seed-windows.ps1 only drives a headless page view), so this inserts real rows beside real files. Rows reference the local server URL.
# COR-DROPPER-01  step 0: Downloads target_path <Downloads>\p2-invoice-viewer.exe, start_utc = now
# COR-ANON-01     optional step: Downloads target_path ...\torbrowser-install-win64-14.0.3_en-US.exe (same profile, < 7 days)
# COR-DLDEL-01    step 0: Downloads target_path ...\p2-oneshot-setup.exe
# COR-FLAGIN-01   step 1: Downloads target_path ...\p2-flagged-tool.exe (same path as the Hash Match)
# COR-SVCUSER-01  optional step: Downloads target_path C:\Users\Public\SeedSvc\updsvc.exe
Step "4. browser Downloads rows"
$dlPaths = @($f.Dropper, $f.TorInst, $f.OneShot, $f.FlagExe, $f.Svc)
$haveDl = $false
$Sq = $Sqlite3
if (-not $Sq) { $Sq = (Get-Command sqlite3 -ErrorAction SilentlyContinue).Source }
if (-not $Sq -or -not (Test-Path $Sq)) {
    Skip "no sqlite3.exe (-Sqlite3 <path>): Downloads rows NOT written. DROPPER, DLDEL and FLAGIN-downloads cannot fire; ANON falls back to its live-process steps."
} else {
    Get-Process msedge, chrome, msedgewebview2 -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    Start-Sleep -Seconds 2
    $dbs = @("$env:LOCALAPPDATA\Microsoft\Edge\User Data\Default\History", "$env:LOCALAPPDATA\Google\Chrome\User Data\Default\History")
    $db = $dbs | Where-Object { Test-Path $_ } | Select-Object -First 1
    if (-not $db) {
        $exe = @("$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe", "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
                 "$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
        if ($exe) {
            Write-Text "$Work\seedpage.html" "<html><title>P2 seed</title><body>p2 seed navigation</body></html>"
            $udd = if ($exe -like '*msedge*') { "$env:LOCALAPPDATA\Microsoft\Edge\User Data" } else { "$env:LOCALAPPDATA\Google\Chrome\User Data" }
            $bp = Start-Process $exe -ArgumentList '--headless=new', '--disable-gpu', "--user-data-dir=`"$udd`"", '--virtual-time-budget=1500', '--dump-dom', 'file:///C:/ProgramData/P2Seed/seedpage.html' -PassThru -WindowStyle Hidden
            [void]$bp.WaitForExit(40000); Start-Sleep -Seconds 4
            Get-Process msedge, chrome -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 2
            $db = $dbs | Where-Object { Test-Path $_ } | Select-Object -First 1
        }
    }
    if (-not $db) { Skip "no Chromium History DB and none could be created: Downloads rows NOT written" }
    else {
        $info = @(& $Sq $db "PRAGMA table_info(downloads);" 2>&1)
        if ($info.Count -eq 0 -or ($info -join ' ') -match 'locked|Error') {
            if (($info -join ' ') -match 'locked|Error') { Skip "History DB not writable: $($info -join ' ')" }
        }
        $cols = @()
        foreach ($l in $info) { $p = "$l" -split '\|'; if ($p.Count -ge 3) { $cols += [pscustomobject]@{ Name = $p[1]; Type = $p[2] } } }
        if ($cols.Count -eq 0) {
            & $Sq $db "CREATE TABLE IF NOT EXISTS downloads (id INTEGER PRIMARY KEY, guid VARCHAR NOT NULL, current_path LONGVARCHAR NOT NULL, target_path LONGVARCHAR NOT NULL, start_time INTEGER NOT NULL, received_bytes INTEGER NOT NULL, total_bytes INTEGER NOT NULL, state INTEGER NOT NULL, danger_type INTEGER NOT NULL, interrupt_reason INTEGER NOT NULL, hash BLOB NOT NULL, end_time INTEGER NOT NULL, opened INTEGER NOT NULL, last_access_time INTEGER NOT NULL, transient INTEGER NOT NULL, referrer VARCHAR NOT NULL, site_url VARCHAR NOT NULL, tab_url VARCHAR NOT NULL, tab_referrer_url VARCHAR NOT NULL, mime_type VARCHAR(255) NOT NULL, original_mime_type VARCHAR(255) NOT NULL);" | Out-Null
            $info = @(& $Sq $db "PRAGMA table_info(downloads);" 2>&1)
            foreach ($l in $info) { $p = "$l" -split '\|'; if ($p.Count -ge 3) { $cols += [pscustomobject]@{ Name = $p[1]; Type = $p[2] } } }
        }
        & $Sq $db "CREATE TABLE IF NOT EXISTS downloads_url_chains (id INTEGER NOT NULL, chain_index INTEGER NOT NULL, url LONGVARCHAR NOT NULL, PRIMARY KEY (id, chain_index));" | Out-Null
        $sql = New-Object System.Text.StringBuilder
        $id = 920000
        foreach ($p in $dlPaths) {
            if (-not (Test-Path $p)) { continue }
            $id++
            $leaf = Split-Path $p -Leaf
            $url = "http://127.0.0.1:$HttpPort/$leaf"
            $now = ChromeTime (Get-Date)
            $size = (Get-Item $p).Length
            $v = @{
                id = "$id"; guid = "'" + [guid]::NewGuid().ToString().ToUpper() + "'"; current_path = "'" + (Sq1 $p) + "'"; target_path = "'" + (Sq1 $p) + "'"
                start_time = "$now"; end_time = "$now"; last_access_time = "$now"; received_bytes = "$size"; total_bytes = "$size"; state = '1'; danger_type = '0'
                interrupt_reason = '0'; hash = "X''"; opened = '0'; transient = '0'; referrer = "''"; site_url = "'http://127.0.0.1:$HttpPort/'"
                tab_url = "'" + (Sq1 $url) + "'"; tab_referrer_url = "''"; mime_type = "'application/octet-stream'"; original_mime_type = "'application/octet-stream'"
            }
            $names = New-Object System.Collections.ArrayList; $vals = New-Object System.Collections.ArrayList
            foreach ($c in $cols) {
                [void]$names.Add($c.Name)
                if ($v.ContainsKey($c.Name)) { [void]$vals.Add($v[$c.Name]) } elseif ($c.Type -match 'INT|REAL|NUM') { [void]$vals.Add('0') } elseif ($c.Type -match 'BLOB') { [void]$vals.Add("X''") } else { [void]$vals.Add("''") }
            }
            [void]$sql.AppendLine("DELETE FROM downloads WHERE target_path = '" + (Sq1 $p) + "';")
            [void]$sql.AppendLine("DELETE FROM downloads_url_chains WHERE id = $id;")
            [void]$sql.AppendLine("INSERT INTO downloads (" + ($names -join ',') + ") VALUES (" + ($vals -join ',') + ");")
            [void]$sql.AppendLine("INSERT INTO downloads_url_chains (id, chain_index, url) VALUES ($id, 0, '" + (Sq1 $url) + "');")
            Start-Sleep -Milliseconds 1200
        }
        $out = & $Sq $db $sql.ToString() 2>&1
        $n = (& $Sq $db "SELECT count(*) FROM downloads WHERE target_path LIKE '%p2-%' OR target_path LIKE '%torbrowser-install%' OR target_path LIKE '%updsvc.exe';" 2>&1) -join ''
        if ($n -match '^\d+$' -and [int]$n -ge 4) { $haveDl = $true; Ok "$n Downloads rows in $db" } else { Skip "Downloads insert failed (count=$n): $out" }
    }
}
$dlNote = if ($haveDl) { 'seeded' } else { 'skipped' }
Mark 'COR-DROPPER-01' $dlNote "Downloads row for p2-invoice-viewer.exe $(if (-not $haveDl) { '(MISSING: needs sqlite3 + History DB; chain cannot start)' })"
Mark 'COR-DLDEL-01'   $dlNote "Downloads row for p2-oneshot-setup.exe $(if (-not $haveDl) { '(MISSING; anchor absent)' })"
Mark 'COR-FLAGIN-01'  $(if ($haveDl) { 'seeded' } else { 'partial' }) "Downloads row for p2-flagged-tool.exe $(if (-not $haveDl) { '(MISSING; only the removable-stick variant can fire)' })"
Mark 'COR-ANON-01'    $(if ($haveDl) { 'seeded' } else { 'partial' }) "Downloads row for the Tor Browser installer $(if (-not $haveDl) { '(MISSING; relies on the live-process / listener steps)' })"

Write-Host "  ... 8 s gap: download before run"
Start-Sleep -Seconds 8

# ===================================================================================================
# 5. Runs (BAM / Prefetch / 4688 / UserAssist-free) - always AFTER the downloads
# ===================================================================================================
# COR-DROPPER-01  Possible malware dropper (Execution, Medium)
#   Expected: Browser Downloads row target_path = Downloads\p2-invoice-viewer.exe; BAM/Prefetch/4688 Exec row on the SAME path;
#             Amcache row path = same path with sha1 X; Amcache row path = AppData\Roaming\SeedDropper\winupdate.exe, SAME sha1 X,
#             signature_status != Trusted; Run Keys row (HKCU SeedWinUpdate) command naming winupdate.exe; optional Process Snapshot of it.
# COR-ANON-01  Anonymous browsing (Internet, Medium)
#   Expected: BAM Exec row image_path ...\Desktop\Tor Browser\Browser\TorBrowser\Tor\tor.exe (user SID); optional Downloads row torbrowser-install...exe;
#             live Process Snapshot of tor.exe; Network Connections LISTEN 127.0.0.1:9050 with tor.exe's pid.
# COR-COVER-01 (anti-forensic half)  BAM/4688 Exec row C:\Program Files\BleachBit\bleachbit.exe, same SID as the log clear.
# COR-ENCHIDE-01  Hidden encrypted data (Hiding, Medium; High with the corroborated-container finding)
#   Expected: Exec row C:\Program Files\VeraCrypt\VeraCrypt.exe; Encryption & Anti-Forensics record_type "container history"
#             tool VeraCrypt volume_path ...\Documents\p2-container.hc; optional LNK target_path = that container.
# COR-FLAGOPEN-01  Flagged file was opened (Matches, High for the hash, Medium for the keyword)
#   Expected: Hash Match path ...\Downloads\p2-flagged-tool.exe + (Exec row on it | LNK target_path); Keyword Hit path ...\Documents\p2-flagged-notes.txt + LNK target_path.
# COR-FLAGIN-01  Flagged file arrived from outside: Hash Match above + Downloads row on the same path.
# COR-DLDEL-01   Downloaded, then deleted: Downloads row, Exec row on p2-oneshot-setup.exe (red flag), Recycle Bin row original_path = same path (deleted LAST, section 9).
# COR-RAT-01     Remote-control tool set up (Internet, Medium): Exec row ...\SeedRAT\AnyDesk.exe, Service Installs 7045 data_ImagePath naming it.
# COR-SVCUSER-01 New service from a user folder (Execution, Medium): 7045 data_ImagePath C:\Users\Public\SeedSvc\updsvc.exe + Exec row on it.
# COR-TASKUSER-01 Scheduled task runs a user-folder program (Execution, Medium): Scheduled Tasks exec_command ...\SeedTask\syncagent.exe (unsigned) + Task Events 200 / Exec row.
# COR-DLRUN-01   Script downloaded and ran (Internet, Medium): 4688 data_CommandLine / 4104 text with "-OutFile <dest>" + Exec row on ...\SeedDL\fetched.exe after it.
Step "5. runs"
$pingArgs = @('-n', '1', '127.0.0.1')
if ($ok.Dropper) { [void](Run-Exe $f.Dropper $pingArgs) }
if ($ok.Dropper) {
    New-Item -ItemType Directory -Path (Split-Path $f.DropCopy) -Force | Out-Null
    Copy-Item $f.Dropper $f.DropCopy -Force   # byte-identical: same SHA-1, different path
    Start-Sleep -Seconds 2
    [void](Run-Exe $f.DropCopy $pingArgs)
}
if ($ok.Tor) { [void](Run-Exe $f.Tor @('-NoProfile', '-Command', 'exit')) }
if ($ok.Wiper)   { [void](Run-Exe $f.Wiper @()) }
if ($ok.Vera)    { [void](Run-Exe $f.Vera @()) }
if ($ok.FlagExe) { [void](Run-Exe $f.FlagExe @()) }
if ($ok.OneShot) { [void](Run-Exe $f.OneShot @()) }
if ($ok.Rat)     { [void](Run-Exe $f.Rat $pingArgs) }
if ($ok.Task)    { [void](Run-Exe $f.Task @()) }
if ($ok.C2)      { [void](Run-Exe $f.C2 @('-NoProfile', '-Command', 'exit')) }
Ok "stand-ins executed once each (BAM, Prefetch, 4688)"

# DLRUN: a real download through the local HTTP server, then run the result.
if ($ok.Fetch -and -not $srv.HasExited) {
    $cmd = "Invoke-WebRequest -Uri http://127.0.0.1:$HttpPort/seedfetch.exe -OutFile $($f.Fetched) -UseBasicParsing"
    Start-Process powershell -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "`"$cmd`"" -WindowStyle Hidden -Wait
    if (Test-Path $f.Fetched) {
        Start-Sleep -Seconds 3
        [void](Run-Exe $f.Fetched @())
        Ok "fetched.exe downloaded over HTTP ($((Get-Item $f.Fetched).Length) bytes) and run"
        Mark 'COR-DLRUN-01' 'seeded' "powershell -Command `"Invoke-WebRequest ... -OutFile $($f.Fetched)`" (4688 cmdline + 4104), then fetched.exe ran"
    } else { Skip "DLRUN download did not arrive"; Mark 'COR-DLRUN-01' 'skipped' 'download via local server failed' }
} else { Skip "DLRUN: stand-in or local HTTP server not available"; Mark 'COR-DLRUN-01' 'skipped' 'no local HTTP server' }
if (-not $srv.HasExited) { Stop-Process -Id $srv.Id -Force -ErrorAction SilentlyContinue }

Write-Host "  ... 6 s gap: run before persistence"
Start-Sleep -Seconds 6

# ===================================================================================================
# 6. Persistence: Run keys, services, scheduled task
# ===================================================================================================
Step "6. persistence"
$runKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
if ($ok.Dropper) {
    Set-ItemProperty $runKey -Name 'SeedWinUpdate' -Value "`"$($f.DropCopy)`" -n 1 127.0.0.1" -Force
    Ok "HKCU Run SeedWinUpdate -> $($f.DropCopy)"
}
if (Test-Path $f.Fetched) { Set-ItemProperty $runKey -Name 'SeedFetched' -Value "`"$($f.Fetched)`"" -Force }
function New-Svc([string]$name, [string]$bin, [string]$disp) {
    sc.exe delete $name 2>&1 | Out-Null
    sc.exe create $name binPath= $bin start= auto DisplayName= $disp 2>&1 | Out-Null
    return ($LASTEXITCODE -eq 0)
}
$svcOk = $false; $ratSvc = $false
if ($ok.Svc) { $svcOk = New-Svc 'SeedUserSvc' $f.Svc 'Seed User Service'; if ($svcOk) { [void](Run-Exe $f.Svc @()) } }   # SVCUSER is ordered: the run must come after the 7045
if ($ok.Rat) { $ratSvc = New-Svc 'SeedAnyDeskSvc' "$($f.Rat) --service" 'AnyDesk Service (seed)' }
Start-Sleep -Seconds 2
$n7045 = Count-Events 'System' @(7045)
Ok "services created (7045 x$n7045 in System)"
Mark 'COR-SVCUSER-01' $(if ($svcOk -and $ok.Svc) { 'seeded' } else { 'skipped' }) "service SeedUserSvc -> $($f.Svc) (7045), binary ran, Downloads row $(if ($haveDl) { 'present' } else { 'ABSENT' })"
Mark 'COR-RAT-01'     $(if ($ratSvc -and $ok.Rat) { 'seeded' } else { 'skipped' }) "AnyDesk.exe stand-in ran + service SeedAnyDeskSvc (7045); Process Snapshot step is live (section 8)"

if ($ok.Task) {
    try {
        Unregister-ScheduledTask -TaskName 'SeedSyncAgent' -Confirm:$false -ErrorAction SilentlyContinue
        $act = New-ScheduledTaskAction -Execute $f.Task
        $trg = New-ScheduledTaskTrigger -Once -At (Get-Date).AddHours(6)
        $pr = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
        Register-ScheduledTask -TaskName 'SeedSyncAgent' -Action $act -Trigger $trg -Principal $pr -ErrorAction Stop | Out-Null
        Start-ScheduledTask -TaskName 'SeedSyncAgent'
        Start-Sleep -Seconds 6
        $t106 = Count-Events 'Microsoft-Windows-TaskScheduler/Operational' @(106); $t200 = Count-Events 'Microsoft-Windows-TaskScheduler/Operational' @(200)
        Ok "task SeedSyncAgent registered and started (Task Events 106 x$t106, 200 x$t200)"
        Mark 'COR-TASKUSER-01' $(if ($t200 -gt 0) { 'seeded' } else { 'partial' }) "task SeedSyncAgent -> $($f.Task) (unsigned); Task Events 106 x$t106, 200 x$t200; Exec row from the manual run too"
    } catch { Skip "scheduled task: $($_.Exception.Message)"; Mark 'COR-TASKUSER-01' 'skipped' $_.Exception.Message }
} else { Mark 'COR-TASKUSER-01' 'skipped' 'stand-in missing' }

# ===================================================================================================
# 7. Config files, LNKs
# ===================================================================================================
Step "7. tool config, LNKs"
$vc = "$env:APPDATA\VeraCrypt"
Write-Text "$vc\History.xml" ('<?xml version="1.0" encoding="utf-8"?>' + "`r`n" + '<VeraCrypt><history><volume>' + $f.Container + '</volume></history></VeraCrypt>' + "`r`n")
Write-Text "$env:APPDATA\BleachBit\bleachbit.ini" "[bleachbit]`r`nshred = True`r`n`r`n[tree]`r`nsystem.free_disk_space = True`r`nfirefox.cache = True`r`nsystem.recycle_bin = True`r`n"
Ok "VeraCrypt History.xml -> p2-container.hc ; bleachbit.ini (shred + free-space overwrite)"
foreach ($pair in @(@($f.FlagExe, 'p2-flagged-tool'), @($f.FlagTxt, 'p2-flagged-notes'), @($f.Container, 'p2-container'))) {
    if (Test-Path $pair[0]) { [void](New-Lnk $pair[0] $pair[1]) }
}
Ok "Recent LNKs: flagged exe, flagged notes, container"
Mark 'COR-ENCHIDE-01' $(if ($ok.Vera) { 'seeded' } else { 'skipped' }) "VeraCrypt.exe stand-in ran; History.xml names p2-container.hc (8 MiB random); LNK to the container; USB-device step skipped by design"
Mark 'COR-COVER-01' 'seeded' "bleachbit.exe stand-in ran under the same SID; bleachbit.ini with shred + free-space overwrite (wiper-config row)"
$hs = if ($ok.FlagExe) { 'seeded' } else { 'skipped' }
Mark 'COR-FLAGOPEN-01' $hs "Hash Match (High) on p2-flagged-tool.exe + Exec + LNK; Keyword Hit (Medium) on p2-flagged-notes.txt + LNK; both need the sidecar (-SidecarDir) used by the scan"
Mark 'COR-FLAGIN-01' $hs "Hash Match on p2-flagged-tool.exe (see the Downloads row note)"

# ===================================================================================================
# 8. Live processes (left running for the scan)
# ===================================================================================================
# COR-C2ORIGIN-01  Live connection to a flagged address, with its origin (Internet, High)
#   Expected: C2 Endpoint Match remote_address 203.0.113.50:443 state SYN_SENT (High, not ESTABLISHED), pid P, owner_command naming syshelper.exe;
#             Process Snapshot pid P image C:\Users\<u>\AppData\Roaming\SeedC2\syshelper.exe; Run Keys row (HKCU SeedSysHelper) naming that image.
# COR-DROPPER-01 optional "Running now": Process Snapshot image ...\SeedDropper\winupdate.exe (ping -n 999999).
# COR-ANON-01 "Running now"/"Local proxy": Process Snapshot of tor.exe + LISTEN 127.0.0.1:9050 same pid.
# COR-RAT-01 optional "Running now": Process Snapshot of AnyDesk.exe.
Step "8. live processes"
Write-Text "$Work\listen9050.ps1" "`$l = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, 9050); `$l.Start(); Start-Sleep -Seconds 604800`r`n"
$beacon = @"
`$ip = '$C2Address'
while (`$true) {
    `$a = New-Object Net.Sockets.TcpClient; `$b = New-Object Net.Sockets.TcpClient
    `$null = `$a.BeginConnect(`$ip, 443, `$null, `$null); Start-Sleep -Seconds 7
    `$null = `$b.BeginConnect(`$ip, 443, `$null, `$null); Start-Sleep -Seconds 8
    `$a.Close(); `$b.Close()
}
"@
Write-Text "$Work\beacon.ps1" $beacon
$pids = @{}
if ($ok.Dropper) { $pids.Dropper = Start-Detached "`"$($f.DropCopy)`" -n 999999 127.0.0.1" }
if ($ok.Rat)     { $pids.Rat = Start-Detached "`"$($f.Rat)`" -n 999999 127.0.0.1" }
if ($ok.Tor)     { $pids.Tor = Start-Detached "`"$($f.Tor)`" -NoProfile -ExecutionPolicy Bypass -File `"$Work\listen9050.ps1`"" }
if ($ok.C2) {
    $pids.C2 = Start-Detached "`"$($f.C2)`" -NoProfile -ExecutionPolicy Bypass -File `"$Work\beacon.ps1`""
    Set-ItemProperty $runKey -Name 'SeedSysHelper' -Value "`"$($f.C2)`" -NoProfile -ExecutionPolicy Bypass -File `"$Work\beacon.ps1`"" -Force
}
Start-Sleep -Seconds 12
$running = @{}
foreach ($k in $pids.Keys) { $running[$k] = [bool]($pids[$k] -and (Get-Process -Id $pids[$k] -ErrorAction SilentlyContinue)) }
$lis = @(Get-NetTCPConnection -LocalPort 9050 -State Listen -ErrorAction SilentlyContinue).Count
$syn = @(Get-NetTCPConnection -State SynSent -ErrorAction SilentlyContinue | Where-Object { $_.RemoteAddress -eq $C2Address })
Ok "detached pids: $(($pids.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)/$($running[$_.Key])" }) -join ' ')  LISTEN 9050: $lis  SYN_SENT to ${C2Address}: $($syn.Count)"
if ($syn.Count -eq 0) { Warn "no SYN_SENT to $C2Address yet. The VM needs a default route (NAT). Check Get-NetTCPConnection -State SynSent again in 20 s; with no route the connect fails instantly and C2ORIGIN cannot fire." }
Mark 'COR-C2ORIGIN-01' $(if ($syn.Count -gt 0 -and $running.C2) { 'seeded-unverified' } else { 'partial' }) "beacon syshelper.exe (pid $($pids.C2)) -> ${C2Address}:443 SYN_SENT x$($syn.Count); Run key SeedSysHelper; sidecar ioc/c2-ips/p2-seed.txt. Must still be running at scan time; it dies if the VM reboots (the Run key restarts it at logon)"
Mark 'COR-ANON-01' $(if ($running.Tor -and $lis -gt 0) { 'seeded' } else { 'partial' }) "tor.exe stand-in (pid $($pids.Tor)) running with LISTEN 127.0.0.1:9050 (x$lis)"
Mark 'COR-DROPPER-01' 'seeded' "winupdate.exe copy (pid $($pids.Dropper)) running; Run key SeedWinUpdate"
Mark 'COR-RAT-01' 'seeded' "AnyDesk.exe stand-in (pid $($pids.Rat)) running"

# ===================================================================================================
# 9. Amcache refresh (best effort), then the one deletion
# ===================================================================================================
# Amcache rows carry path + sha1 only after the Compatibility Appraiser has run (on a fresh VM most rows had only ProgramId + FileId,
# WINDOWS-VM-PROGRESS.md 2026-08). DROPPER needs path + sha1 on TWO paths.
Step "9. Amcache refresh"
if ($SkipAmcache) { Skip "-SkipAmcache: DROPPER's two Amcache rows may be missing" ; Mark 'COR-DROPPER-01' 'partial' 'Amcache not refreshed (-SkipAmcache)' }
else {
    $tp = '\Microsoft\Windows\Application Experience\'
    $t = Get-ScheduledTask -TaskPath $tp -TaskName 'Microsoft Compatibility Appraiser' -ErrorAction SilentlyContinue
    if (-not $t) { Skip "Compatibility Appraiser task not found: Amcache stays as Windows left it"; Mark 'COR-DROPPER-01' 'partial' 'Amcache refresh task missing' }
    else {
        try {
            Enable-ScheduledTask -InputObject $t -ErrorAction SilentlyContinue | Out-Null
            Start-ScheduledTask -TaskPath $tp -TaskName 'Microsoft Compatibility Appraiser'
            Write-Host "  waiting for the Appraiser (up to 12 min)..."
            $t0 = Get-Date
            Start-Sleep -Seconds 10
            while (((Get-ScheduledTask -TaskPath $tp -TaskName 'Microsoft Compatibility Appraiser').State -eq 'Running') -and ((Get-Date) - $t0).TotalMinutes -lt 12) { Start-Sleep -Seconds 10 }
            Ok "Appraiser finished after $([int]((Get-Date) - $t0).TotalSeconds) s"
        } catch { Warn "Appraiser run: $($_.Exception.Message)" }
        # Verify on a copy of the hive (+ logs) so the live one is untouched.
        $hit = $null
        try {
            $am = 'C:\Windows\appcompat\Programs'
            foreach ($n in 'Amcache.hve', 'Amcache.hve.LOG1', 'Amcache.hve.LOG2') {
                $s = [IO.File]::Open("$am\$n", 'Open', 'Read', 'ReadWrite,Delete')
                $d = [IO.File]::Create("$Work\$n"); $s.CopyTo($d); $d.Close(); $s.Close()
            }
            reg load HKLM\P2AM "$Work\Amcache.hve" 2>&1 | Out-Null
            $paths = @(Get-ChildItem 'HKLM:\P2AM\Root\InventoryApplicationFile' -ErrorAction Stop | ForEach-Object { (Get-ItemProperty $_.PSPath).LowerCaseLongPath })
            $want = @($f.Dropper, $f.DropCopy) | ForEach-Object { $_.ToLower() }
            $hit = @($paths | Where-Object { $_ -and ($want -contains $_.ToLower()) }).Count
            [gc]::Collect(); Start-Sleep -Seconds 1
            reg unload HKLM\P2AM 2>&1 | Out-Null
        } catch { Warn "Amcache verification unavailable: $($_.Exception.Message)"; reg unload HKLM\P2AM 2>&1 | Out-Null }
        if ($null -eq $hit) { Mark 'COR-DROPPER-01' 'seeded-unverified' 'Appraiser ran; Amcache rows with path+sha1 not verified (check in the sweep)' }
        elseif ($hit -ge 2) { Ok "Amcache holds both dropper paths"; Mark 'COR-DROPPER-01' 'seeded' "Amcache has path rows for both p2-invoice-viewer.exe and winupdate.exe" }
        else { Warn "Amcache holds $hit of 2 dropper paths (Appraiser may not inventory these)"; Mark 'COR-DROPPER-01' 'partial' "Amcache has only $hit of the 2 path rows - the chain may not fire; a reboot then re-run of the Appraiser can help" }
    }
}

# The deletion goes last: nothing above is deleted before every artifact exists.
Step "10. the one deletion (DLDEL)"
if ($ok.OneShot -and (Test-Path $f.OneShot)) {
    try {
        Add-Type -AssemblyName Microsoft.VisualBasic
        Start-Sleep -Seconds 5
        [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($f.OneShot, 'OnlyErrorDialogs', 'SendToRecycleBin')
        Ok "p2-oneshot-setup.exe sent to the Recycle Bin"
        Mark 'COR-DLDEL-01' $(if ($haveDl) { 'seeded' } else { 'skipped' }) "Downloads -> ran (red flag) -> Recycle Bin (original_path $($f.OneShot))"
    } catch { Skip "recycle: $($_.Exception.Message)"; Mark 'COR-DLDEL-01' 'skipped' $_.Exception.Message }
} else { Mark 'COR-DLDEL-01' 'skipped' 'stand-in missing' }

# ---- REMOTERUN / PWGUESS notes depend on the earlier marks; USBOUT / USBRUN are stage 2 ----
if (-not $UsbDrive) {
    Mark 'COR-USBOUT-01' 'manual' "needs a real removable stick: attach it, then run this script with -UsbDrive E: -UsbOnly"
    Mark 'COR-USBRUN-01' 'manual' "needs a real removable stick: same stage 2 run (-UsbDrive E: -UsbOnly)"
}

if ($UsbDrive) { Seed-Usb $UsbDrive }

# ---- local sanity read-back ----
Step "11. local read-back (not a substitute for the sweep)"
foreach ($n in 'P2-INVOICE-VIEWER', 'WINUPDATE', 'TOR', 'BLEACHBIT', 'VERACRYPT', 'AnyDesk', 'UPDSVC', 'SYNCAGENT', 'SYSHELPER', 'FETCHED') {
    $c = @(Get-ChildItem 'C:\Windows\Prefetch' -Filter "$n.EXE-*.pf" -ErrorAction SilentlyContinue).Count
    Write-Host ("  prefetch {0,-18} {1}" -f $n, $c)
}
Write-Host "  4688 x$(Count-Events 'Security' @(4688))  4720 x$(Count-Events 'Security' @(4720))  4732 x$(Count-Events 'Security' @(4732))  4624 x$(Count-Events 'Security' @(4624))  4625 x$(Count-Events 'Security' @(4625))  1102 x$(Count-Events 'Security' @(1102))"
Write-Host "  4104 x$(Count-Events 'Microsoft-Windows-PowerShell/Operational' @(4104))  7045 x$(Count-Events 'System' @(7045))  104 x$(Count-Events 'System' @(104))"
Write-Host "  VM address for the Mac steps: $ip   (account $AdminU / $AdminPw, share \\$ip\seedshare)"

Write-Summary
