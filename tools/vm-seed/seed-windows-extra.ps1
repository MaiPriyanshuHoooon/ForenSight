param(
    [switch]$Yes,
    [string]$Sqlite3 = ""
)

$ErrorActionPreference = 'Continue'

if (-not $Yes) {
@'
seed-windows-extra.ps1 -Yes [-Sqlite3 C:\path\sqlite3.exe]

Supplement to seed-windows.ps1 - covers every collector/analyzer added AFTER 2026-08-17, the
Windows mirror of tools/vm-seed/seed-linux-extra.sh. Run it AFTER seed-windows.ps1, on a
DISPOSABLE VM only.

Typed entity engine, whole-home document sweep, torrent resume stores, deep browser artifacts,
cloud-sync/messaging/gaming app state, live-IoC enrichment (spoofed extension, ESTABLISHED
sockets, duplicate MAC), installed-application churn.

Pure PowerShell 5.1 on purpose: the Windows VM has no real Python (WindowsApps\python.exe is the
0-byte Microsoft Store stub, exit 9009), so the Linux script's python3 heredocs cannot be reused.

-Sqlite3 points at a sqlite3.exe used ONLY to write the deep browser artifacts (Top Sites,
cookies, autofill, sessions) that no headless browser run will produce on its own. Without it
those are SKIPPED and said so - never silently omitted.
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

# BOTH assemblies: .FileSystem carries ZipFile, but ZipArchive/ZipArchiveMode live in
# System.IO.Compression itself, and PS 5.1 does not load it implicitly.
Add-Type -AssemblyName System.IO.Compression.FileSystem
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.Drawing

# No BOM anywhere: a BOM in a .eml/.csv/.json is a parser's problem, not evidence.
$Utf8 = New-Object System.Text.UTF8Encoding($false)
function Write-Text($path, $text) {
    New-Item -ItemType Directory -Path (Split-Path $path) -Force | Out-Null
    [IO.File]::WriteAllText($path, $text, $Utf8)
}

$Homes = @("C:\Users\$env:USERNAME", "C:\Users\evidence2") | Where-Object { Test-Path $_ }
if (-not $Homes) { Write-Host "no home directories found"; exit 2 }

# ---------------------------------------------------------------------------------------------
# The corpus. Identifiers are checksum-VALID (Verhoeff Aadhaar, GSTIN base-36, Luhn cards/IMEI/
# ICCID, mod-97 IBAN) - a shape match alone stays Medium, so invalid ones would never exercise
# the Medium->High promotion path at all. Byte-identical to seed-linux-extra.sh's corpus, so a
# cross-OS diff of the findings compares like with like.
# ---------------------------------------------------------------------------------------------
$LEDGER = @'
CONFIDENTIAL - settlement ledger, do not circulate
Contact: raj.kapoor@example.com / meena.iyer@example.org / accounts@example.net
Phones: +91 98765 43210, +91 91234 56780, +1 (415) 555-0142
UPI VPAs: raj@okhdfcbank, meena.iyer@ybl, 9876543210@paytm
UPI link: upi://pay?pa=raj@okhdfcbank&pn=Raj%20Kapoor&am=250000&cu=INR
Aadhaar: 2345 6789 0124 and 9876 5432 1096 (KYC on file)
Second KYC batch: 345678901238
PAN: AAPFU0939F, ABCPE1234K, holder PAN ABCPK5678L
GSTIN: 27AAPFU0939F1ZV, 29ABCDE1234F2ZV, 07AAACH7409R1Z3
IFSC: HDFC0001234, ICIC0005678, SBIN0011223
A/c no: 502010012345678, account number 91234567890123
IBAN: GB82WEST12345698765432, DE89370400440532013000
SWIFT code: HDFCINBBXXX   BIC: ICICINBBCTS
Cards on file: 4111 1111 1111 1111 exp 09/28 cvv 123
             5500 0000 0000 0004 exp 01/29
             378282246310005 (amex), 6073841234567895 (rupay)
Passport no: M1234567, second holder P7654321
Device IMEIs: 490154203237518, 352099001761481
SIM ICCID: 8944703100012345673
Payment links: https://rzp.io/l/seedpay1  https://paypal.me/seedoperator
Gateway keys: rzp_live_A1b2C3d4E5f6G7 and sk_live_51HxYzAbCdEfGhIjKlMnOpQr
Wallets: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa (settlement)
         bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq
         0x742d35Cc6634C0532925a3b844Bc454e4438f44e (treasury)
         TN3W4H6rK2ce4vX9YnFQHwKENnHjoxb3m9 (tron)
Meeting point 19.0759837, 72.8776559 - dead drop, cash courier pickup
Route via hawala desk; mule account opened at shell company; proceeds of crime staged offshore trust
Server 203.0.113.44, node 198.51.100.7, adapter 00:1B:44:11:3A:B7
'@

$MEMO = @'
Internal memo - restructuring
The encrypted container on the desktop holds the second ledger.
Use the burner phone for the courier, not the office line.
Layering step: mule account -> shell company -> offshore trust.
Counterparty PAN ABCPE1234K, GSTIN 29ABCDE1234F2ZV.
Wire to IBAN DE89370400440532013000, SWIFT code HDFCINBBXXX.
Settlement wallet 0x742d35Cc6634C0532925a3b844Bc454e4438f44e.
Aadhaar of nominee 9876 5432 1096. Passport no M1234567.
'@

$CSV = @'
name,email,phone,aadhaar,pan,card,upi,wallet
Raj Kapoor,raj.kapoor@example.com,+91 98765 43210,234567890124,AAPFU0939F,4111111111111111,raj@okhdfcbank,1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa
Meena Iyer,meena.iyer@example.org,+91 91234 56780,987654321096,ABCPE1234K,5500000000000004,meena.iyer@ybl,bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq
Arjun Nair,arjun.nair@example.net,+91 70123 45678,345678901238,ABCPK5678L,378282246310005,9876543210@paytm,0x742d35Cc6634C0532925a3b844Bc454e4438f44e
'@

$JSONDOC = @'
{
  "case": "settlement-2026",
  "operator": {"email": "accounts@example.net", "upi": "raj@okhdfcbank"},
  "kyc": [{"aadhaar": "234567890124", "pan": "AAPFU0939F", "passport": "M1234567"}],
  "banking": {"ifsc": "HDFC0001234", "iban": "GB82WEST12345698765432", "swift": "HDFCINBBXXX"},
  "cards": ["4111111111111111", "5500000000000004"],
  "wallets": ["1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "0x742d35Cc6634C0532925a3b844Bc454e4438f44e"],
  "aws_key": "AKIAIOSFODNN7EXAMPLE",
  "note": "hawala leg settles Friday"
}
'@

$APPLOG = @'
2026-08-20 09:14:02 INFO  payment accepted card=4111111111111111 upi=raj@okhdfcbank
2026-08-20 09:14:07 INFO  kyc verified aadhaar=234567890124 pan=AAPFU0939F
2026-08-20 09:15:44 WARN  payout to 0x742d35Cc6634C0532925a3b844Bc454e4438f44e flagged
2026-08-20 09:16:01 INFO  peer 203.0.113.44 authenticated as burner
2026-08-20 09:20:33 ERROR transfer to IBAN GB82WEST12345698765432 rejected
'@

$RTF = '{\rtf1\ansi\deff0{\fonttbl{\f0 Helvetica;}}\f0\fs24 ' +
       'Deed of settlement.\par Holder PAN AAPFU0939F, Aadhaar 2345 6789 0124.\par ' +
       'Remit to IBAN GB82WEST12345698765432, SWIFT code HDFCINBBXXX.\par ' +
       'Card on file 4111 1111 1111 1111. Wallet bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq.\par ' +
       'Courier paid in cash; hawala desk confirms.\par}'

$EML = @'
From: Raj Kapoor <raj.kapoor@example.com>
To: Meena Iyer <meena.iyer@example.org>
Cc: accounts@example.net
Subject: Re: settlement instructions (do not forward)
Date: Thu, 20 Aug 2026 09:32:11 +0530
Message-ID: <seed-20260820-0932@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Confirmed. Send the balance to IBAN GB82WEST12345698765432, SWIFT code HDFCINBBXXX.
Backup rail is UPI raj@okhdfcbank, or the wallet 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa.
KYC pack attached earlier: Aadhaar 2345 6789 0124, PAN AAPFU0939F, passport no M1234567.
Card 4111 1111 1111 1111 is still live. Use the burner phone +91 98765 43210 only.
The hawala leg clears Friday; keep the mule account under the reporting threshold.
'@

function XmlEsc($s) { $s -replace '&','&amp;' -replace '<','&lt;' -replace '>','&gt;' }

# Real OOXML, not a renamed .txt - the docx/xlsx parsers have to actually do their work.
function New-ZipPackage($path, [hashtable]$entries) {
    if (Test-Path $path) { Remove-Item $path -Force }
    New-Item -ItemType Directory -Path (Split-Path $path) -Force | Out-Null
    $fs = [IO.File]::Open($path, 'Create')
    $zip = New-Object IO.Compression.ZipArchive($fs, [IO.Compression.ZipArchiveMode]::Create)
    foreach ($k in $entries.Keys) {
        $e = $zip.CreateEntry($k)
        $w = New-Object IO.StreamWriter($e.Open(), $Utf8)
        $w.Write($entries[$k]); $w.Dispose()
    }
    $zip.Dispose(); $fs.Dispose()
}

function New-Docx($path, [string[]]$paragraphs) {
    $body = ($paragraphs | ForEach-Object {
        '<w:p><w:r><w:t xml:space="preserve">' + (XmlEsc $_) + '</w:t></w:r></w:p>' }) -join ''
    New-ZipPackage $path @{
        '[Content_Types].xml' =
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
            '<Default Extension="xml" ContentType="application/xml"/>' +
            '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>' +
            '</Types>'
        '_rels/.rels' =
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>' +
            '</Relationships>'
        'word/document.xml' =
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">' +
            '<w:body>' + $body + '</w:body></w:document>'
    }
}

function New-Xlsx($path, $rows) {
    $strings = New-Object System.Collections.ArrayList
    $index = @{}
    $xmlRows = New-Object System.Collections.ArrayList
    $r = 0
    foreach ($row in $rows) {
        $r++; $c = 0; $cells = ''
        foreach ($v in $row) {
            $c++
            if (-not $index.ContainsKey($v)) { $index[$v] = $strings.Count; [void]$strings.Add($v) }
            $cells += '<c r="' + [char](64 + $c) + $r + '" t="s"><v>' + $index[$v] + '</v></c>'
        }
        [void]$xmlRows.Add('<row r="' + $r + '">' + $cells + '</row>')
    }
    $si = ($strings | ForEach-Object { '<si><t xml:space="preserve">' + (XmlEsc $_) + '</t></si>' }) -join ''
    New-ZipPackage $path @{
        '[Content_Types].xml' =
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
            '<Default Extension="xml" ContentType="application/xml"/>' +
            '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
            '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' +
            '<Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/>' +
            '</Types>'
        '_rels/.rels' =
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>' +
            '</Relationships>'
        'xl/workbook.xml' =
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" ' +
            'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">' +
            '<sheets><sheet name="Ledger" sheetId="1" r:id="rId1"/></sheets></workbook>'
        'xl/_rels/workbook.xml.rels' =
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>' +
            '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/>' +
            '</Relationships>'
        'xl/worksheets/sheet1.xml' =
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
            '<sheetData>' + ($xmlRows -join '') + '</sheetData></worksheet>'
        'xl/sharedStrings.xml' =
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
            '<sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" count="' +
            $strings.Count + '" uniqueCount="' + $strings.Count + '">' + $si + '</sst>'
    }
}

# A real one-page PDF with a genuine content stream, so PdfPig has text to extract.
function New-Pdf($path, [string[]]$lines) {
    $content = "BT /F1 10 Tf 40 750 Td 14 TL`n"
    foreach ($l in $lines) {
        $content += '(' + ($l -replace '\\','' -replace '\(','' -replace '\)','') + ") Tj T*`n"
    }
    $content += 'ET'
    $objs = @(
        '<</Type/Catalog/Pages 2 0 R>>',
        '<</Type/Pages/Kids[3 0 R]/Count 1>>',
        '<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>',
        ('<</Length ' + $content.Length + ">>stream`n" + $content + "`nendstream"),
        '<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>'
    )
    $out = "%PDF-1.4`n"; $offsets = @()
    for ($i = 0; $i -lt $objs.Count; $i++) {
        $offsets += $out.Length
        $out += ($i + 1).ToString() + " 0 obj`n" + $objs[$i] + "`nendobj`n"
    }
    $xref = $out.Length
    $out += "xref`n0 " + ($objs.Count + 1) + "`n0000000000 65535 f `n"
    foreach ($o in $offsets) { $out += $o.ToString('0000000000') + " 00000 n `n" }
    $out += 'trailer<</Size ' + ($objs.Count + 1) + "/Root 1 0 R>>`nstartxref`n" + $xref + "`n%%EOF`n"
    New-Item -ItemType Directory -Path (Split-Path $path) -Force | Out-Null
    [IO.File]::WriteAllBytes($path, [Text.Encoding]::GetEncoding('iso-8859-1').GetBytes($out))
}

Step "1. typed-entity document corpus (checksum-VALID identifiers, so Medium->High promotion fires)"
$rows = @()
foreach ($line in ($CSV -split "`r?`n" | Where-Object { $_ })) { $rows += ,($line -split ',') }
foreach ($h in $Homes) {
    try {
        Write-Text "$h\Documents\settlement-ledger.txt"          $LEDGER
        Write-Text "$h\Documents\restructuring-memo.md"          $MEMO
        Write-Text "$h\Documents\kyc-pack\customers.csv"         $CSV
        Write-Text "$h\Documents\kyc-pack\case-config.json"      $JSONDOC
        Write-Text "$h\Desktop\payments-service.log"             $APPLOG
        Write-Text "$h\Desktop\deed-of-settlement.rtf"           $RTF
        Write-Text "$h\Downloads\settlement-instructions.eml"    $EML
        Write-Text "$h\Dropbox\sync-notes.txt"                   $LEDGER
        New-Docx "$h\Documents\counterparty-agreement.docx" (@($MEMO -split "`r?`n") + @($LEDGER -split "`r?`n") | Where-Object { $_ })
        New-Xlsx "$h\Documents\kyc-pack\payout-ledger.xlsx" $rows
        New-Pdf  "$h\Downloads\bank-statement-aug.pdf" (($LEDGER -split "`r?`n" | Where-Object { $_ }) | Select-Object -First 26)
        New-Pdf  "$h\Dropbox\shared-invoice.pdf" ($MEMO -split "`r?`n" | Where-Object { $_ })
        Ok "entity corpus written under $h"
    } catch { Skip "entity corpus under ${h}: $($_.Exception.Message)" }
}

Step "2. OCR target - an IMAGE that only OCR can read (Lab mode)"
# The text exists NOWHERE else on disk, so a hit proves tesseract actually ran rather than some
# other collector finding the same string in a sibling text file.
$ocrLines = @(
    'SCANNED KYC RECORD - PAGE 1 OF 1', '',
    'Name     : Raj Kapoor',
    'Aadhaar  : 2345 6789 0124',
    'PAN      : AAPFU0939F',
    'Passport : M1234567',
    'Mobile   : +91 98765 43210',
    'Email    : raj.kapoor@example.com',
    'UPI VPA  : raj@okhdfcbank',
    'Card     : 4111 1111 1111 1111',
    'IFSC     : HDFC0001234',
    'IBAN     : GB82WEST12345698765432',
    'Wallet   : 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', '',
    'Remarks  : hawala desk settlement, cash courier'
)
foreach ($h in $Homes) {
    foreach ($pair in @(@('Pictures','scanned-kyc-card.png',[Drawing.Imaging.ImageFormat]::Png),
                        @('Documents','scan-0007.tiff',[Drawing.Imaging.ImageFormat]::Tiff))) {
        try {
            $dir = Join-Path $h $pair[0]
            New-Item -ItemType Directory -Path $dir -Force | Out-Null
            $bmp = New-Object Drawing.Bitmap 1000,560
            $g = [Drawing.Graphics]::FromImage($bmp)
            $g.Clear([Drawing.Color]::White)
            $g.TextRenderingHint = 'AntiAliasGridFit'
            $f = New-Object Drawing.Font("Consolas",22)
            for ($i = 0; $i -lt $ocrLines.Count; $i++) {
                $g.DrawString($ocrLines[$i], $f, [Drawing.Brushes]::Black, 36, (24 + $i*34))
            }
            $g.Dispose(); $bmp.Save((Join-Path $dir $pair[1]), $pair[2]); $bmp.Dispose()
        } catch { Skip "OCR image $($pair[1]) under ${h}: $($_.Exception.Message)" }
    }
    Ok "OCR-only images written under $h"
}

Step "3. torrent resume stores (qBittorrent BT_backup + Transmission resume)"
# Bencode by hand - no library, and the parser under test is ours anyway.
function Bencode($o) {
    if ($o -is [int] -or $o -is [long]) { return "i${o}e" }
    if ($o -is [string]) { return "$($o.Length):$o" }
    if ($o -is [object[]]) { return 'l' + (($o | ForEach-Object { Bencode $_ }) -join '') + 'e' }
    if ($o -is [System.Collections.Specialized.OrderedDictionary]) {
        $s = 'd'
        foreach ($k in $o.Keys) { $s += Bencode $k; $s += Bencode $o[$k] }
        return $s + 'e'
    }
    throw "bencode: unsupported $($o.GetType())"
}
foreach ($h in $Homes) {
    try {
        $bt = "$h\AppData\Local\qBittorrent\BT_backup"
        New-Item -ItemType Directory -Path $bt -Force | Out-Null
        $i = 0
        foreach ($t in @(
            @{ n='ledger-archive-2026.7z';  p='C:\Users\Public\Downloads\ledger-archive-2026.7z'; s=734003200 },
            @{ n='kyc-scans-batch3.zip';    p='C:\Users\Public\Downloads\kyc-scans-batch3.zip';   s=209715200 },
            @{ n='courier-routes.tar.gz';   p='C:\Users\Public\Downloads\courier-routes.tar.gz';  s=52428800  })) {
            $i++
            $d = New-Object System.Collections.Specialized.OrderedDictionary
            $d.Add('active_time', 86400 * $i)
            $d.Add('added_time', [int][double]::Parse(((Get-Date).AddDays(-$i*3) - (Get-Date '1970-01-01')).TotalSeconds))
            $d.Add('completed_time', [int][double]::Parse(((Get-Date).AddDays(-$i*3).AddHours(4) - (Get-Date '1970-01-01')).TotalSeconds))
            $d.Add('name', $t.n)
            $d.Add('qBt-savePath', 'C:\Users\Public\Downloads\')
            $d.Add('qBt-name', $t.n)
            $d.Add('total_downloaded', [int]$t.s)
            $d.Add('total_uploaded', [int]($t.s / 4))
            $d.Add('trackers', @(,@('udp://tracker.example.org:6969/announce')))
            $hash = (('{0:x40}' -f 0) -replace '0', ([string]$i))
            [IO.File]::WriteAllBytes("$bt\$hash.fastresume",
                [Text.Encoding]::GetEncoding('iso-8859-1').GetBytes((Bencode $d)))
            Write-Text "$bt\$hash.torrent" ("d4:infod4:name$($t.n.Length):$($t.n)12:piece lengthi262144e6:lengthi$($t.s)eee")
        }
        # Transmission's resume store, same evidence in the other client's shape.
        $tr = "$h\AppData\Roaming\transmission\resume"
        New-Item -ItemType Directory -Path $tr -Force | Out-Null
        $d = New-Object System.Collections.Specialized.OrderedDictionary
        $d.Add('destination', 'C:\Users\Public\Downloads')
        $d.Add('name', 'offshore-trust-docs.iso')
        $d.Add('added-date', [int][double]::Parse(((Get-Date).AddDays(-9) - (Get-Date '1970-01-01')).TotalSeconds))
        $d.Add('done-date', [int][double]::Parse(((Get-Date).AddDays(-8) - (Get-Date '1970-01-01')).TotalSeconds))
        $d.Add('uploaded', 1073741824)
        [IO.File]::WriteAllBytes("$tr\offshore-trust-docs.abc123.resume",
            [Text.Encoding]::GetEncoding('iso-8859-1').GetBytes((Bencode $d)))
        Ok "3 qBittorrent .fastresume + 1 Transmission resume under $h"
    } catch { Skip "torrent stores under ${h}: $($_.Exception.Message)" }
}

Step "4. cloud-sync + messaging + gaming app state"
foreach ($h in $Homes) {
    try {
        foreach ($d in @(
            "$h\OneDrive\Documents", "$h\Dropbox", "$h\Google Drive\My Drive",
            "$h\AppData\Roaming\Signal\attachments.noindex",
            "$h\AppData\Roaming\Telegram Desktop\tdata",
            "$h\AppData\Roaming\discord\Local Storage\leveldb",
            "$h\AppData\Local\Packages\Microsoft.SkypeApp_kzf8qxf38zg5c\LocalState",
            "$h\AppData\Roaming\WhatsApp\Cache",
            "$h\AppData\Roaming\Steam\userdata\7100420\config",
            "$h\AppData\Local\EpicGamesLauncher\Saved\Config")) {
            New-Item -ItemType Directory -Path $d -Force | Out-Null
        }
        Write-Text "$h\OneDrive\Documents\onedrive-ledger-copy.txt" $LEDGER
        Write-Text "$h\Google Drive\My Drive\drive-kyc.csv"        $CSV
        Write-Text "$h\AppData\Roaming\Signal\config.json" '{"key":"0f1e2d3c4b5a69788796a5b4c3d2e1f0","mediaPermissions":true}'
        Write-Text "$h\AppData\Roaming\Signal\attachments.noindex\a1b2c3" 'attachment blob placeholder - courier route photo'
        Write-Text "$h\AppData\Roaming\Telegram Desktop\tdata\key_datas" 'TDF$ telegram key store placeholder'
        Write-Text "$h\AppData\Roaming\discord\Local Storage\leveldb\000003.log" 'discord token cache: raj.kapoor@example.com'
        Write-Text "$h\AppData\Roaming\Steam\userdata\7100420\config\localconfig.vdf" '"UserLocalConfigStore" { "friends" { "PersonaName" "burner_courier" } }'
        Write-Text "$h\AppData\Local\EpicGamesLauncher\Saved\Config\GameUserSettings.ini" "[Offline]`nLastUser=raj.kapoor@example.com"
        Ok "cloud-sync / messaging / gaming state under $h"
    } catch { Skip "app state under ${h}: $($_.Exception.Message)" }
}

Step "5. deep browser artifacts (Top Sites, cookies, autofill, sessions)"
$sq = $Sqlite3
if (-not $sq) { $sq = (Get-Command sqlite3 -EA SilentlyContinue).Source }
if (-not $sq -or -not (Test-Path $sq)) {
    Skip "no sqlite3.exe (-Sqlite3 <path>) - Top Sites / cookies / autofill NOT seeded. The History DB that seed-windows.ps1's headless browser run wrote is unaffected."
} else {
    foreach ($h in $Homes) {
        $prof = "$h\AppData\Local\Google\Chrome\User Data\Default"
        if (-not (Test-Path $prof)) { $prof = "$h\AppData\Local\Microsoft\Edge\User Data\Default" }
        if (-not (Test-Path $prof)) { Skip "no Chrome/Edge profile under $h"; continue }
        try {
            # Chrome epoch: microseconds since 1601-01-01.
            $chromeNow = [int64](((Get-Date).ToUniversalTime() - (Get-Date '1601-01-01Z').ToUniversalTime()).TotalSeconds * 1000000)
            $sql = @"
CREATE TABLE IF NOT EXISTS top_sites (url LONGVARCHAR NOT NULL, url_rank INTEGER NOT NULL, title LONGVARCHAR NOT NULL);
DELETE FROM top_sites;
INSERT INTO top_sites VALUES ('https://rzp.io/l/seedpay1',0,'Payment link - settlement');
INSERT INTO top_sites VALUES ('https://paypal.me/seedoperator',1,'PayPal.Me operator');
INSERT INTO top_sites VALUES ('http://203.0.113.44/panel',2,'Ops panel');
"@
            & $sq "$prof\Top Sites" $sql 2>&1 | Out-Null
            $sql = @"
CREATE TABLE IF NOT EXISTS autofill (name VARCHAR, value VARCHAR, value_lower VARCHAR, date_created INTEGER DEFAULT 0, date_last_used INTEGER DEFAULT 0, count INTEGER DEFAULT 1);
DELETE FROM autofill;
INSERT INTO autofill (name,value,value_lower,date_created,date_last_used,count) VALUES ('email','raj.kapoor@example.com','raj.kapoor@example.com',$chromeNow,$chromeNow,7);
INSERT INTO autofill (name,value,value_lower,date_created,date_last_used,count) VALUES ('phone','+91 98765 43210','+91 98765 43210',$chromeNow,$chromeNow,4);
INSERT INTO autofill (name,value,value_lower,date_created,date_last_used,count) VALUES ('upi','raj@okhdfcbank','raj@okhdfcbank',$chromeNow,$chromeNow,3);
INSERT INTO autofill (name,value,value_lower,date_created,date_last_used,count) VALUES ('pan','AAPFU0939F','aapfu0939f',$chromeNow,$chromeNow,2);
"@
            & $sq "$prof\Web Data" $sql 2>&1 | Out-Null
            $sql = @"
CREATE TABLE IF NOT EXISTS cookies (creation_utc INTEGER NOT NULL, host_key TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL, path TEXT NOT NULL, expires_utc INTEGER NOT NULL, is_secure INTEGER NOT NULL DEFAULT 0, is_httponly INTEGER NOT NULL DEFAULT 0, last_access_utc INTEGER NOT NULL DEFAULT 0);
DELETE FROM cookies;
INSERT INTO cookies VALUES ($chromeNow,'rzp.io','session','seedsession1','/',$chromeNow,1,1,$chromeNow);
INSERT INTO cookies VALUES ($chromeNow,'203.0.113.44','opsauth','burner-token','/',$chromeNow,0,1,$chromeNow);
"@
            & $sq "$prof\Network\Cookies" $sql 2>&1 | Out-Null
            Ok "Top Sites / Web Data / Cookies seeded in $prof"
        } catch { Skip "browser DBs under ${h}: $($_.Exception.Message)" }
    }
}

Step "6. live-IoC enrichment surface (spoofed extension, ESTABLISHED sockets, duplicate MAC)"
try {
    # A PE with a .jpg extension - extension-vs-magic spoofing, honestly detectable.
    $pub = 'C:\Users\Public\Downloads'
    New-Item -ItemType Directory -Path $pub -Force | Out-Null
    Copy-Item "$env:SystemRoot\System32\notepad.exe" "$pub\holiday-photo.jpg" -Force
    Copy-Item "$env:SystemRoot\System32\calc.exe"    "$pub\invoice-scan.pdf"  -Force
    Ok "2 spoofed-extension files (PE magic, image/document extension) in $pub"
} catch { Skip "spoofed-extension files: $($_.Exception.Message)" }

try {
    # A real listener plus a real ESTABLISHED loopback pair, so the socket table has something
    # in every state rather than LISTEN only.
    $listener = Start-Job -Name ForenSightSeedListener -ScriptBlock {
        $l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 48210)
        $l.Start()
        $c = $l.AcceptTcpClient()
        Start-Sleep -Seconds 3600
    }
    Start-Sleep -Seconds 2
    $client = Start-Job -Name ForenSightSeedClient -ScriptBlock {
        $c = [Net.Sockets.TcpClient]::new('127.0.0.1', 48210)
        Start-Sleep -Seconds 3600
    }
    Start-Sleep -Seconds 3
    $est = @(Get-NetTCPConnection -LocalPort 48210 -EA SilentlyContinue).Count
    Ok "loopback listener + client on 48210 - $est socket rows now visible (kill with Get-Job ForenSightSeed* | Stop-Job)"
} catch { Skip "socket pair: $($_.Exception.Message)" }

try {
    # Two ARP entries sharing one MAC - the duplicate-MAC flag needs an actual duplicate.
    netsh interface ip add neighbors "Ethernet" 172.16.247.240 "00-1b-44-11-3a-b7" 2>&1 | Out-Null
    netsh interface ip add neighbors "Ethernet" 172.16.247.241 "00-1b-44-11-3a-b7" 2>&1 | Out-Null
    $dup = @(Get-NetNeighbor -LinkLayerAddress '00-1B-44-11-3A-B7' -EA SilentlyContinue).Count
    if ($dup -ge 2) { Ok "$dup static ARP entries share MAC 00-1B-44-11-3A-B7" }
    else { Skip "duplicate-MAC ARP entries did not stick (got $dup)" }
} catch { Skip "duplicate MAC: $($_.Exception.Message)" }

Step "7. installed-application churn + event volume"
try {
    # Real registry uninstall entries, so OS Metrics' installed-application enumeration has
    # third-party rows and not only what Windows shipped with.
    foreach ($app in @(
        @{ k='SeedVeraCrypt'; n='VeraCrypt'; v='1.26.20'; p='IDRIX' },
        @{ k='SeedTor';       n='Tor Browser'; v='14.0.3'; p='The Tor Project' },
        @{ k='SeedQbt';       n='qBittorrent'; v='5.0.1'; p='The qBittorrent project' })) {
        $path = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\$($app.k)"
        New-Item -Path $path -Force | Out-Null
        New-ItemProperty -Path $path -Name DisplayName    -Value $app.n -Force | Out-Null
        New-ItemProperty -Path $path -Name DisplayVersion -Value $app.v -Force | Out-Null
        New-ItemProperty -Path $path -Name Publisher      -Value $app.p -Force | Out-Null
        New-ItemProperty -Path $path -Name InstallDate    -Value (Get-Date).AddDays(-12).ToString('yyyyMMdd') -Force | Out-Null
    }
    Ok "3 third-party uninstall entries registered (VeraCrypt / Tor Browser / qBittorrent)"
} catch { Skip "uninstall entries: $($_.Exception.Message)" }

try {
    # Failed logons, so the auth surface is not all-success.
    $bad = New-Object PSCredential('evidence2', (ConvertTo-SecureString 'WrongPass!000' -AsPlainText -Force))
    1..4 | ForEach-Object {
        try { Start-Process cmd.exe -ArgumentList '/c','exit' -Credential $bad -WindowStyle Hidden -EA Stop } catch { }
    }
    Ok "4 failed logon attempts for evidence2 (Security 4625)"
} catch { Skip "failed logons: $($_.Exception.Message)" }

Step "SUMMARY"
if ($script:Skipped.Count -eq 0) { Write-Host "  nothing skipped" }
else { $script:Skipped | ForEach-Object { Write-Host "  skipped: $_" } }

@'

MANUAL STEPS no script can honestly fake:
  - reboot, so Shimcache flushes and the new execution artifacts land
  - attach a real USB stick once, so USBSTOR has a real device
  - browse a few pages in Edge/Chrome interactively, so the History DB has real visits
'@ | Write-Host
