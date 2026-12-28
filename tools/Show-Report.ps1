<#
.SYNOPSIS
    Prints the summary of a report as text: the verdict, what each part of the scan managed to read, and the findings.
    For the Windows build (PowerShell 7).
.PARAMETER Path
    A report, or a folder whose newest report is read.
#>
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$Path)
$ErrorActionPreference = 'Stop'

if (Test-Path -LiteralPath $Path -PathType Container) { $Path = (Get-ChildItem -LiteralPath $Path -Filter *.html | Sort-Object LastWriteTime | Select-Object -Last 1).FullName }
$match = [regex]::Match([IO.File]::ReadAllText($Path), '<script id="payload" type="application/octet-stream">([^<]+)</script>')
if (-not $match.Success) { throw "$Path holds no report data." }
$packed = [IO.MemoryStream]::new([Convert]::FromBase64String($match.Groups[1].Value))
$data = [IO.StreamReader]::new([IO.Compression.GZipStream]::new($packed, [IO.Compression.CompressionMode]::Decompress)).ReadToEnd() | ConvertFrom-Json -Depth 30

"Verdict: tier $($data.meta.verdict.tier) - $($data.meta.verdict.headline)"
$data.meta.verdict.reasons | ForEach-Object { "  - $_" }
''
'Parts of the scan:'
foreach ($c in $data.collectors) {
    "  $($c.name): $($c.status) ($([Math]::Round($c.ms / 1000)) s)"
    $c.errors | Select-Object -First 25 | ForEach-Object { "      $_" }
}
''
"Counts (clean, low, medium, high, confirmed): files $($data.counts.files -join ' '), devices $($data.counts.devices -join ' '), downloads $($data.counts.downloads -join ' ')"
"Prefetch $(@($data.prefetch).Count), registry $(@($data.registry).Count), events $(@($data.events).Count), devices $(@($data.devices).Count)"
''
'Highest rated files:'
$cols = @($data.files.cols)
foreach ($row in @($data.files.rows) | Select-Object -First 25) {
    $tier = $row[$cols.IndexOf('tier')]
    if ($tier -lt 1) { break }
    $rules = @($row[$cols.IndexOf('findings')] | ForEach-Object { if ($_ -is [array]) { $_[0] } else { $_.rule } }) -join ' '
    "  $tier $($data.dirs[$row[$cols.IndexOf('dir')]])\$($row[$cols.IndexOf('name')])  $rules"
}
''
'Devices and settings with findings:'
$data.devices | Where-Object { $_.tier -gt 0 } | ForEach-Object { "  $($_.tier) $($_.name): $(($_.findings | ConvertTo-Json -Compress -Depth 4))" }
$data.facts | Where-Object { $_.tier -gt 0 -or $_.state -in 'bad', 'warn', 'unknown' } | ForEach-Object { "  [$($_.state)] $($_.name) = $($_.value)  $($_.detail)" }
