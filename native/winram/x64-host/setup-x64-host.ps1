# Prepares a FRESH x64 Windows VM to RUN the ForenRam acquirer. Run elevated.
#
# Deliberately installs no build tooling: the x64 driver and loader are CROSS-COMPILED on the ARM64
# build VM (build.cmd x64), so this host needs no Visual Studio, no Windows SDK and no WDK. It only
# has to trust the test-signing certificate and allow a test-signed driver to load.
$ErrorActionPreference = 'Stop'

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
        ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "must run elevated"; exit 2
}

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$cer  = Join-Path $here 'forensight-test-signing.cer'
if (-not (Test-Path $cer)) { Write-Host "missing $cer"; exit 2 }

Write-Host "=== 1. architecture"
Write-Host "  PROCESSOR_ARCHITECTURE = $env:PROCESSOR_ARCHITECTURE  (expect AMD64)"

Write-Host "=== 2. trust the test-signing certificate (public half only)"
foreach ($store in 'Root', 'TrustedPublisher') {
    Import-Certificate -FilePath $cer -CertStoreLocation "Cert:\LocalMachine\$store" | Out-Null
    Write-Host "  imported into LocalMachine\$store"
}

Write-Host "=== 3. test signing"
$ts = (bcdedit /enum "{current}" | Select-String -Pattern 'testsigning\s+(\w+)').Matches.Groups[1].Value
if ($ts -eq 'Yes') { Write-Host "  already on" }
else { bcdedit /set testsigning on | Out-Null; Write-Host "  ENABLED - REBOOT REQUIRED" }

Write-Host "=== 4. VBS / HVCI (must be OFF - Memory Integrity blocks test-signed drivers)"
$dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard -EA SilentlyContinue
$running = @($dg.SecurityServicesRunning) -join ','
Write-Host "  VirtualizationBasedSecurityStatus = $($dg.VirtualizationBasedSecurityStatus)  SecurityServicesRunning = $running"
if ($dg.SecurityServicesRunning -contains 1) {
    Write-Host "  HVCI/Memory Integrity is RUNNING. Turn it off:"
    Write-Host "    Windows Security > Device security > Core isolation > Memory integrity = Off, then reboot."
    Write-Host "  NOTE: capturing WITH it on is also a valid test - MmCopyMemory refuses VTL1 pages, which"
    Write-Host "  should surface as a DEGRADED capture with zero-filled regions, never a silent clean one."
}

Write-Host "=== 5. Secure Boot (must be off for a test-signed driver)"
try { Write-Host "  SecureBoot enabled = $(Confirm-SecureBootUEFI)" } catch { Write-Host "  not reported (legacy BIOS or unsupported)" }

Write-Host ""
Write-Host "Done. After any required reboot, run:  .\forenram.exe ping"
