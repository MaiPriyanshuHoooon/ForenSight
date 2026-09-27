param([string]$Name, [string]$Module, [string]$Target, [string]$Extra = '')
Set-Location C:\fsdev
New-Item -ItemType Directory -Force C:\fsdev\tiny | Out-Null
Set-Content C:\fsdev\tiny\a.txt 'card 4111 1111 1111 1111'
Remove-Item -Recurse -Force "C:\fsdev\p-$Name" -ErrorAction SilentlyContinue
$x = @(); if ($Extra) { $x = $Extra.Split(' ') }
$t = Measure-Command { .\forensight.exe scan --module $Module @x --target $Target --output "C:\fsdev\p-$Name" --case-number P --license dev.lic *> "C:\fsdev\p-$Name.log" }
"=== $Name ({0:N0} s)" -f $t.TotalSeconds
$j = Get-Content "C:\fsdev\p-$Name\P\footprint.json" -Raw | ConvertFrom-Json
$e = if ($j.entries) { $j.entries } else { $j }
$prev = $null; $prevd = ''
foreach ($y in $e) {
    $ts = [datetime]$y.TimestampUtc
    if ($prev) {
        $g = ($ts - $prev).TotalSeconds
        if ($g -gt 2) { "{0,6:N1}s after: {1}" -f $g, $prevd }
    }
    $prev = $ts
    $prevd = $y.Detail.Substring(0, [Math]::Min(200, $y.Detail.Length))
}
