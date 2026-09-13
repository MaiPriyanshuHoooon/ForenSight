param(
    [switch]$Yes,
    [switch]$KeepDefender
)

$ErrorActionPreference = 'Continue'

if (-not $Yes) {
@'
seed-windows.ps1 -Yes [-KeepDefender]

Populates a DISPOSABLE Windows VM with artifacts for every ForenSight windows/crossplatform
collector (docs/VM-TEST-PLAN.md Priority 0/1/5).

It deliberately weakens this machine: creates a local user with a known password, installs a
service and a scheduled task, writes Run keys, opens a firewall port, leaves a listener
running, and (unless -KeepDefender) turns off Defender real-time protection so the EICAR test
file and the seeded archives survive. Snapshot the VM first. NEVER run on a real machine.
'@ | Write-Host
    exit 2
}

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "must run elevated"
    exit 2
}

$script:Skipped = @()
function Step($m) { Write-Host "`n=== $m" }
function Ok($m)   { Write-Host "  [ok]   $m" }
function Skip($m) { Write-Host "  [SKIP] $m"; $script:Skipped += $m }

$U2 = 'evidence2'
$U2Pass = 'SeedPass!234'
$Primary = $env:USERNAME
$PrimaryHome = $env:USERPROFILE

$ExifB64 = (@'
/9j/4AAQSkZJRgABAQAAAQABAAD/4QD0RXhpZgAATU0AKgAAAAgABQEPAAIAAAASAAAASgEQAAIAAAAMAAAAXAExAAIAAAAJAAAA
aAEyAAIAAAAUAAAAcoglAAQAAAABAAAAhgAAAABOSUtPTiBDT1JQT1JBVElPTgBOSUtPTiBENzUwMABWZXIuMS4wMQAAMjAyNjow
MzoxNCAwOToyMTowNwAABAABAAIAAAACTgAAAAACAAUAAAADAAAAvAADAAIAAAACRQAAAAAEAAUAAAADAAAA1AAAAAAAAAAcAAAA
AQAAACQAAAABAAAAJAAAAAEAAABNAAAAAQAAAAwAAAABAAAANgAAAAX/2wBDABIMDRANCxIQDhAUExIVGywdGxgYGzYnKSAsQDlE
Qz85Pj1HUGZXR0thTT0+WXlaYWltcnNyRVV9hnxvhWZwcm7/2wBDARMUFBsXGzQdHTRuST5Jbm5ubm5ubm5ubm5ubm5ubm5ubm5u
bm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm5ubm7/wAARCAB4AKADASIAAhEBAxEB/8QAHwAAAQUBAQEBAQEAAAAAAAAAAAECAwQF
BgcICQoL/8QAtRAAAgEDAwIEAwUFBAQAAAF9AQIDAAQRBRIhMUEGE1FhByJxFDKBkaEII0KxwRVS0fAkM2JyggkKFhcYGRolJico
KSo0NTY3ODk6Q0RFRkdISUpTVFVWV1hZWmNkZWZnaGlqc3R1dnd4eXqDhIWGh4iJipKTlJWWl5iZmqKjpKWmp6ipqrKztLW2t7i5
usLDxMXGx8jJytLT1NXW19jZ2uHi4+Tl5ufo6erx8vP09fb3+Pn6/8QAHwEAAwEBAQEBAQEBAQAAAAAAAAECAwQFBgcICQoL/8QA
tREAAgECBAQDBAcFBAQAAQJ3AAECAxEEBSExBhJBUQdhcRMiMoEIFEKRobHBCSMzUvAVYnLRChYkNOEl8RcYGRomJygpKjU2Nzg5
OkNERUZHSElKU1RVVldYWVpjZGVmZ2hpanN0dXZ3eHl6goOEhYaHiImKkpOUlZaXmJmaoqOkpaanqKmqsrO0tba3uLm6wsPExcbH
yMnK0tPU1dbX2Nna4uPk5ebn6Onq8vP09fb3+Pn6/9oADAMBAAIRAxEAPwDj44qsxxU+OKrEcVNF0agyOKrMcVPjiqzHFVI9ajUM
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
f//Z
'@ -replace '\s', '')
$ExifBytes = [Convert]::FromBase64String($ExifB64)

function New-RandomFile($path, $bytes) {
    $b = New-Object byte[] $bytes
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    [IO.File]::WriteAllBytes($path, $b)
}

Step "0. Defender"
if ($KeepDefender) {
    Skip "Defender left on — EICAR and some seeded archives will be quarantined before the scan runs"
} else {
    try {
        Set-MpPreference -DisableRealtimeMonitoring $true -ErrorAction Stop
        Ok "real-time protection OFF (undo: Set-MpPreference -DisableRealtimeMonitoring `$false)"
    } catch { Skip "could not disable Defender: $($_.Exception.Message)" }
}

Step "1. accounts"
if (Get-LocalUser -Name $U2 -ErrorAction SilentlyContinue) {
    Ok "$U2 already exists"
} else {
    try {
        auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable | Out-Null
        auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
        New-LocalUser -Name $U2 -Password (ConvertTo-SecureString $U2Pass -AsPlainText -Force) `
            -FullName "Second Evidence User" -Description "ForenSight VM seed" -ErrorAction Stop | Out-Null
        Add-LocalGroupMember -Group "Users" -Member $U2 -ErrorAction SilentlyContinue
        Ok "created $U2 / $U2Pass (Security 4720 written, account-management auditing enabled)"
    } catch { Skip "could not create ${U2}: $($_.Exception.Message)" }
}

$U2Home = "C:\Users\$U2"
try {
    $cred = New-Object PSCredential($U2, (ConvertTo-SecureString $U2Pass -AsPlainText -Force))
    Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList '/c','whoami' `
        -Credential $cred -LoadUserProfile -WindowStyle Hidden -Wait -ErrorAction Stop
    Ok "$U2 profile created by a real interactive logon (4624)"
} catch {
    Skip "could not spawn a process as $U2 ($($_.Exception.Message)) — log in as $U2 once by hand, then re-run"
}

function Seed-Home($root) {
    if (-not (Test-Path $root)) { New-Item -ItemType Directory -Path $root -Force | Out-Null }
    foreach ($d in 'Documents','Desktop','Downloads','Pictures','Videos') {
        New-Item -ItemType Directory -Path (Join-Path $root $d) -Force | Out-Null
    }

@'
Payout ledger - do not circulate
raj.kapoor@example.com   +91 98765 43210   raj@okhdfcbank
meena.iyer@example.org   +91 91234 56780   meena.iyer@ybl
card on file 4111 1111 1111 1111 exp 09/28
backup card 5500 0000 0000 0004
settlement wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
segwit payout bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq
eth treasury 0x742d35Cc6634C0532925a3b844Bc454e4438f44e
alt contact +91 70123 45678 / accounts@example.net
'@ | Set-Content -Path (Join-Path $root 'Documents\client-payouts.txt') -Encoding UTF8

@'
seed phrase is in the electrum file, do not lose it
veracrypt container password hint: same as the old laptop
tor bundle is on the desktop
'@ | Set-Content -Path (Join-Path $root 'Desktop\notes-to-self.txt') -Encoding UTF8

    [IO.File]::WriteAllBytes((Join-Path $root 'Pictures\DSC_0041.jpg'), $ExifBytes)
    [IO.File]::WriteAllBytes((Join-Path $root 'Downloads\holiday-photo.jpg'), $ExifBytes)

    try {
        [IO.File]::WriteAllText((Join-Path $root 'Downloads\invoice_2026.pdf.exe'),
            'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*')
        Ok "EICAR written to $root\Downloads"
    } catch { Skip "EICAR write blocked in $root" }

@'
%PDF-1.4
1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj
2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj
3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>endobj
4 0 obj<</Length 122>>stream
BT /F1 12 Tf 72 720 Td (Account holder raj.kapoor@example.com contact +91 98765 43210 card 4111111111111111) Tj ET
endstream
endobj
5 0 obj<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>endobj
trailer<</Root 1 0 R>>
'@ | Set-Content -Path (Join-Path $root 'Documents\statement.pdf') -Encoding ASCII

    $src = Join-Path $root 'Downloads\archive-src'
    New-Item -ItemType Directory -Path $src -Force | Out-Null
    Copy-Item (Join-Path $root 'Documents\client-payouts.txt') $src
    Copy-Item (Join-Path $root 'Pictures\DSC_0041.jpg') $src
    Compress-Archive -Path "$src\*" -DestinationPath (Join-Path $root 'Downloads\case-bundle.zip') -Force
    Compress-Archive -Path (Join-Path $root 'Downloads\case-bundle.zip') `
        -DestinationPath (Join-Path $root 'Downloads\nested-bundle.zip') -Force
    Remove-Item $src -Recurse -Force

    $appdata = Join-Path $root 'AppData\Roaming'
    $local   = Join-Path $root 'AppData\Local'
    foreach ($d in "$appdata\Bitcoin", "$appdata\Electrum\wallets", "$appdata\Ethereum\keystore",
                   "$appdata\Exodus\exodus.wallet", "$appdata\qBittorrent", "$appdata\Signal",
                   "$appdata\Telegram Desktop", "$appdata\uTorrent", "$local\NordVPN",
                   "$local\Dropbox", "$local\Cryptomator", "$root\Desktop\Tor Browser") {
        New-Item -ItemType Directory -Path $d -Force | Out-Null
    }

    $wallet = New-Object byte[] 4096
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($wallet)
    [byte[]]$bdb = 0,0,0,0,0x62,0x31,0x05,0x00
    [Array]::Copy($bdb, $wallet, 8)
    [IO.File]::WriteAllBytes("$appdata\Bitcoin\wallet.dat", $wallet)

    '{"seed_type":"segwit","wallet_type":"standard","keystore":{"type":"bip32","seed":"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about","xpub":"zpub6jftahH18ngZxLmXaKw3GSZzZsszmt9WqedkyZdezFtWRFBZqsQH5hyUmb4pCEeZGmVfQuP5bedXTB8is6fTv19U1GQRyQUKQGUTzyHACMF"},"addresses":{"receiving":["bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"]}}' |
        Set-Content -Path "$appdata\Electrum\wallets\default_wallet" -Encoding UTF8

    '{"address":"742d35cc6634c0532925a3b844bc454e4438f44e","crypto":{"cipher":"aes-128-ctr","ciphertext":"5318b4d5bcd28de64ee5559e671353e16f075ecae9f99c7a79a38af5f869aa46","cipherparams":{"iv":"6087dab2f9fdbbfaddc31a909735c1e6"},"kdf":"scrypt","kdfparams":{"dklen":32,"n":262144,"p":1,"r":8,"salt":"ae3cd4e7013836a3df6bd7241b12db061dbe2c6785853cce422d148a624ce0bd"},"mac":"517ead924a9d0dc3124507e3393d175ce3ff7c1e96529c6c555ce9e51205e9b2"},"id":"3198bc9c-6672-5ab3-d995-4942343ae5b6","version":3}' |
        Set-Content -Path "$appdata\Ethereum\keystore\UTC--2026-02-11T08-12-44.000Z--742d35cc6634c0532925a3b844bc454e4438f44e" -Encoding UTF8
    'seed' | Set-Content -Path "$appdata\Exodus\exodus.wallet\seed.seco"

    $vmdk = New-Object byte[] 1048576
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($vmdk)
    [byte[]]$kdmv = 0x4B,0x44,0x4D,0x56
    [Array]::Copy($kdmv, $vmdk, 4)
    [IO.File]::WriteAllBytes((Join-Path $root 'Videos\burner-vm.vmdk'), $vmdk)
    New-RandomFile (Join-Path $root 'Videos\analysis.vhdx') 2097152

    New-RandomFile (Join-Path $root 'Documents\container.hc') 10485760
    New-RandomFile (Join-Path $root 'Documents\backup.gpg') 524288

    Ok "seeded $root"
}

Step "2. user content"
Seed-Home $PrimaryHome
if (Test-Path $U2Home) { Seed-Home $U2Home } else { Skip "$U2Home does not exist — second-user artifacts not seeded" }

Step "3. shortcuts (P0.4 target_status)"
$sh = New-Object -ComObject WScript.Shell
$recent = Join-Path $env:APPDATA 'Microsoft\Windows\Recent'
New-Item -ItemType Directory -Path $recent -Force | Out-Null

$live = $sh.CreateShortcut((Join-Path $recent 'payouts-live.lnk'))
$live.TargetPath = (Join-Path $PrimaryHome 'Documents\client-payouts.txt'); $live.Save()

$goneTarget = Join-Path $PrimaryHome 'Documents\deleted-target.txt'
'this target is about to be deleted' | Set-Content $goneTarget
$gone = $sh.CreateShortcut((Join-Path $recent 'payouts-deleted.lnk'))
$gone.TargetPath = $goneTarget; $gone.Save()
Remove-Item $goneTarget -Force

$unc = $sh.CreateShortcut((Join-Path $recent 'share-dead-unc.lnk'))
$unc.TargetPath = '\\10.255.255.1\share\ledger.xlsx'; $unc.Save()

$desk = $sh.CreateShortcut((Join-Path $PrimaryHome 'Desktop\Tor Browser.lnk'))
$desk.TargetPath = (Join-Path $PrimaryHome 'Desktop\Tor Browser\firefox.exe'); $desk.Save()
Ok "4 LNKs written: exists / missing / dead-UNC / missing-app"

Step "4. persistence"
Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'SeedUpdater' `
    -Value "`"$env:TEMP\svchost-helper.exe`" -silent" -Force
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'SeedMachineTask' `
    -Value 'C:\Users\Public\svchost-update.exe' -Force
Ok "HKCU + HKLM Run values written"

schtasks /create /tn "ForenSightSeedTask" /tr "C:\Users\Public\svchost-update.exe" /sc daily /st 03:17 /f | Out-Null
schtasks /create /tn "ForenSightSeedLogon" /tr "cmd.exe /c whoami" /sc onlogon /f | Out-Null
Ok "2 scheduled tasks created"

New-Item -ItemType Directory -Path 'C:\Program Files\Seed App' -Force | Out-Null
Copy-Item "$env:SystemRoot\System32\cmd.exe" 'C:\Program Files\Seed App\svc.exe' -Force
sc.exe create SeedUnquotedSvc binPath= "C:\Program Files\Seed App\svc.exe -k netsvcs" start= demand | Out-Null
sc.exe create SeedOutsideSvc  binPath= "C:\Users\Public\svchost-update.exe" start= demand | Out-Null
Ok "2 services created (7045): one unquoted-with-spaces, one outside the system dirs — P0.1 true positives"

Step "5. execution artifacts (Prefetch / Amcache / Shimcache)"
$pf = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' -ErrorAction SilentlyContinue
if ($pf.EnablePrefetcher -in 1,2,3) { Ok "EnablePrefetcher = $($pf.EnablePrefetcher)" }
else { Skip "EnablePrefetcher = $($pf.EnablePrefetcher) — Prefetch is OFF. Set it to 3 and reboot, or PrefetchCollector is legitimately empty" }

Copy-Item "$env:SystemRoot\System32\notepad.exe" 'C:\Users\Public\svchost-update.exe' -Force
Copy-Item "$env:SystemRoot\System32\cmd.exe" "$env:TEMP\svchost-helper.exe" -Force
Copy-Item "$env:SystemRoot\System32\whoami.exe" (Join-Path $PrimaryHome 'Downloads\setup_installer.exe') -Force

foreach ($round in 1..3) {
    foreach ($exe in 'ipconfig.exe','whoami.exe','tasklist.exe','systeminfo.exe','hostname.exe','driverquery.exe') {
        Start-Process -FilePath "$env:SystemRoot\System32\$exe" -WindowStyle Hidden -Wait -ErrorAction SilentlyContinue
    }
    Start-Process -FilePath (Join-Path $PrimaryHome 'Downloads\setup_installer.exe') -WindowStyle Hidden -Wait -ErrorAction SilentlyContinue
}
Ok "7 binaries executed x3 (one from Downloads, one from Public, one from TEMP)"

Step '6. filesystem churn ($MFT / $UsnJrnl / Recycle Bin)'
$churn = Join-Path $PrimaryHome 'Documents\churn'
New-Item -ItemType Directory -Path $churn -Force | Out-Null
1..300 | ForEach-Object { "churn $_" | Set-Content "$churn\file-$_.tmp" }
Remove-Item "$churn\*" -Force
Remove-Item $churn -Force
Ok "300 files created and deleted"

Add-Type -AssemblyName Microsoft.VisualBasic
foreach ($n in 1..3) {
    $p = Join-Path $PrimaryHome "Documents\recycle-me-$n.txt"
    "recycled sample $n with raj.kapoor@example.com" | Set-Content $p
    [Microsoft.VisualBasic.FileIO.FileSystem]::DeleteFile($p, 'OnlyErrorDialogs', 'SendToRecycleBin')
}
Ok "3 files sent to the Recycle Bin via the shell"

$carve = Join-Path $PrimaryHome 'Documents\carve-me.jpg'
[IO.File]::WriteAllBytes($carve, $ExifBytes)
Remove-Item $carve -Force
Ok "JPEG hard-deleted (unallocated carving input)"

Step "7. logon + service events"
foreach ($n in 1..4) {
    net use '\\localhost\IPC$' /user:"nosuchuser$n" "BadPass!$n" 2>&1 | Out-Null
}
Ok "4 failed network logons (4625)"
foreach ($svc in 'BITS','Winmgmt') {
    $s = Get-Service $svc -ErrorAction SilentlyContinue
    if ($s -and $s.Status -ne 'Running') { Start-Service $svc -ErrorAction SilentlyContinue }
}
Ok "service state touched (System log 7036)"

Step "8. live process / socket IoC"
Start-Process -FilePath "$env:TEMP\svchost-helper.exe" -ArgumentList '/c','ping -n 9000 127.0.0.1' -WindowStyle Hidden
$listener = @'
$l = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Any, 48080)
$l.Start(); Start-Sleep -Seconds 86400
'@
Start-Process powershell -ArgumentList '-NoProfile','-WindowStyle','Hidden','-Command',$listener -WindowStyle Hidden
New-NetFirewallRule -DisplayName "ForenSight Seed 48080" -Direction Inbound -LocalPort 48080 `
    -Protocol TCP -Action Allow -ErrorAction SilentlyContinue | Out-Null
Ok "process running from TEMP + listener on 0.0.0.0:48080 + inbound firewall rule"

Step "9. firewall state"
netsh advfirewall set allprofiles state on | Out-Null
Ok "all firewall profiles ON (P0.3 needs a non-trivial state to read)"

Step "10. browser history"
$chrome = @(
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
    "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($chrome) {
    1..3 | ForEach-Object {
        "<html><title>Seed page $_</title><body>seed navigation $_ - raj.kapoor@example.com</body></html>" |
            Set-Content "$env:PUBLIC\seed-page$_.html"
    }
    $profileDir = Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data'
    1..3 | ForEach-Object {
        & $chrome --headless=new --disable-gpu --user-data-dir="$profileDir" `
            --virtual-time-budget=1500 --dump-dom "file:///$($env:PUBLIC -replace '\\','/')/seed-page$_.html" | Out-Null
    }
    Ok "$(Split-Path $chrome -Leaf) wrote a real History DB"
} else {
    Skip "no Chrome/Edge found — browser collector has no profile. Install one or browse manually"
}

Step "SUMMARY"
if ($script:Skipped.Count -eq 0) { Write-Host "  nothing skipped" }
else { $script:Skipped | ForEach-Object { Write-Host "  skipped: $_" } }

@'

=== MANUAL STEPS THE SCRIPT CANNOT DO ===
1. Attach a real USB stick (USB passthrough) and copy a file to it. USBSTOR history is written
   by the kernel on a real device arrival and cannot be faked without invalidating the test.
2. Connect to real Wi-Fi so `netsh wlan show networks mode=bssid` returns something —
   VM-TEST-PLAN P0.2 reads "empty" otherwise, and empty is indistinguishable from broken.
3. REBOOT before scanning. Shimcache (AppCompatCache) is only flushed to the registry on
   shutdown, so without a reboot AmcacheShimcacheCollector legitimately finds nothing.
4. Copy a real camera photo from a phone into Pictures. The seeded JPEG is spec-correct, but
   only a real photo proves the EXIF path end to end.
5. Mount a second volume (a VHD or a second virtual disk) and re-run the scan with --target
   pointed at it. That is what proves P0.4 anti-fabrication and P1.13 host-rooted enumeration.
6. Take a VM snapshot now, and scan from the snapshot so every run is repeatable.

=== NEXT ===
  .\forensight.exe license keygen-dev --out-dir C:\lic --acquirers-dir .
  .\forensight.exe license issue-dev --provisioning C:\lic\dev-provisioning.json --output C:\vm.lic --tier FULL --le-verified
  .\forensight.exe scan -m windows.artifacts -t C: -o C:\out --license C:\vm.lic --case-number VM-P1
'@ | Write-Host
