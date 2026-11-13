# Windows twin of build-sidecar.sh: builds the win-x64 slot of the PDF page render helper (Gateway #16 §A.1 Option A).
#   powershell -ExecutionPolicy Bypass -File build-sidecar.ps1 -Sidecar <sidecar-root>
# Needs the .NET 8 SDK on PATH and Visual Studio C++ build tools (NativeAOT links with link.exe). DEV/BUILD TIME ONLY.
param([Parameter(Mandatory = $true)][string]$Sidecar)
$ErrorActionPreference = 'Stop'

$Tag = 'chromium/8125'
$Pin = '9a964261760cff52570aabf038ab346d3a5034dd8b30d0d5fe8861235d356b8b'
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Out = Join-Path $Sidecar 'pdf-render\windows-x64'
$Work = Join-Path ([IO.Path]::GetTempPath()) ("pdfium-fetch-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path (Join-Path $Out 'licenses'), (Join-Path $Work 'x') | Out-Null
try {
    # pdfium: download, verify the pin BEFORE extracting.
    $Url = "https://github.com/bblanchon/pdfium-binaries/releases/download/$([uri]::EscapeDataString($Tag))/pdfium-win-x64.tgz"
    $Tgz = Join-Path $Work 'pdfium.tgz'
    Invoke-WebRequest -UseBasicParsing -Uri $Url -OutFile $Tgz
    $Got = (Get-FileHash -Algorithm SHA256 $Tgz).Hash.ToLowerInvariant()
    if ($Got -ne $Pin) { throw "SHA-256 MISMATCH for pdfium-win-x64.tgz: got $Got, pinned $Pin" }
    tar -xzf $Tgz -C (Join-Path $Work 'x')
    if ($LASTEXITCODE -ne 0) { throw 'tar extract failed' }
    Copy-Item (Join-Path $Work 'x\bin\pdfium.dll') $Out
    Copy-Item (Join-Path $Work 'x\LICENSE') (Join-Path $Out 'licenses\pdfium-binaries-LICENSE.txt')
    Copy-Item (Join-Path $Work 'x\licenses\*') (Join-Path $Out 'licenses')
    Copy-Item (Join-Path $Work 'x\VERSION') (Join-Path $Out 'licenses\pdfium-VERSION.txt')

    # The helper: NativeAOT, self-contained, one file. NuGetAudit off: the advisory fetch can hang.
    dotnet publish (Join-Path $Here 'PdfRender.csproj') -c Release -r win-x64 -p:NuGetAudit=false -o (Join-Path $Work 'pub')
    if ($LASTEXITCODE -ne 0) { throw 'dotnet publish failed (are the VS C++ build tools installed?)' }
    Copy-Item (Join-Path $Work 'pub\pdf-render.exe') $Out

    Write-Host "pdf-render/windows-x64 ready (pdfium $Tag):"
    foreach ($f in 'pdf-render.exe', 'pdfium.dll') {
        Write-Host ("  pdf-render/windows-x64/$f  sha256=" + (Get-FileHash -Algorithm SHA256 (Join-Path $Out $f)).Hash.ToLowerInvariant())
    }
    Write-Host 'These two digests are NOT trusted until the operator re-signs the acquirer manifest (§A.1 ceremony).'
}
finally { Remove-Item -Recurse -Force $Work -ErrorAction SilentlyContinue }
