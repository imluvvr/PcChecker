<#
.SYNOPSIS
    Writes manifest.json: the SHA-256 of every file PcCheck.ps1 loads. Run it after every change to src or to the version.
.PARAMETER Check
    Change nothing. Fail when manifest.json is out of date, or when a file breaks a rule of docs/ARCHITECTURE.md.
#>
[CmdletBinding()]
param([switch]$Check, [string]$Root = (Split-Path $PSScriptRoot -Parent))
$ErrorActionPreference = 'Stop'

$problems = @()
$launcher = [IO.File]::ReadAllText((Join-Path $Root 'PcCheck.ps1'))
$version = [regex]::Match($launcher, "(?m)^\s*\`$Version = '([0-9.]+)'").Groups[1].Value
if (-not $version) { throw 'PcCheck.ps1 has no $Version line.' }

$files = @()
foreach ($set in @('src/native', '*.cs'), @('src/collectors', '*.ps1'), @('src/rules', '*.json'), @('src/report', 'template.html')) {
    $dir = Join-Path $Root $set[0]
    if (Test-Path -LiteralPath $dir) { foreach ($f in Get-ChildItem -LiteralPath $dir -Filter $set[1] -File) { $files += "$($set[0])/$($f.Name)" } }
}
[Array]::Sort($files, [StringComparer]::Ordinal)
if ($files -notcontains 'src/report/template.html') { $problems += 'src/report/template.html is missing' }

$sha = [Security.Cryptography.SHA256]::Create()
$lines = foreach ($p in $files) {
    $bytes = [IO.File]::ReadAllBytes((Join-Path $Root $p))
    # GitHub serves the files as committed, with LF. A CRLF working copy would give a different hash.
    if ([Array]::IndexOf($bytes, [byte]13) -ge 0) { $problems += "$p has CR line ends" }
    if ($p -notlike '*.html' -and [Text.Encoding]::GetEncoding(28591).GetString($bytes) -match '[^\x00-\x7e]') { $problems += "$p has characters outside ASCII" }
    if ($p -like '*.json') { try { $null = [Text.Encoding]::UTF8.GetString($bytes) | ConvertFrom-Json } catch { $problems += "$p is not valid JSON: $($_.Exception.Message)" } }
    if ($p -like '*.html' -and [regex]::Matches([Text.Encoding]::UTF8.GetString($bytes), '__PAYLOAD__').Count -ne 1) { $problems += "$p must have __PAYLOAD__ exactly once" }
    '    {{ "path": "{0}", "sha256": "{1}" }}' -f $p, ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-').ToLowerInvariant()
}
if ([regex]::IsMatch($launcher, '[^\x00-\x7e]')) { $problems += 'PcCheck.ps1 has characters outside ASCII' }
if ($problems) { $problems | ForEach-Object { Write-Host "  $_" -ForegroundColor Red }; throw "$($problems.Count) problem(s), manifest.json was not written." }

$text = "{`n  `"schema`": 1,`n  `"version`": `"$version`",`n  `"files`": [`n" + ($lines -join ",`n") + "`n  ]`n}`n"
$target = Join-Path $Root 'manifest.json'
if ($Check) {
    if (-not (Test-Path -LiteralPath $target) -or [IO.File]::ReadAllText($target) -cne $text) { throw 'manifest.json is out of date. Run tools/Build-Manifest.ps1.' }
    Write-Host "manifest.json is current: version $version, $($files.Count) files."
    return
}
[IO.File]::WriteAllText($target, $text, (New-Object Text.UTF8Encoding($false)))
Write-Host "manifest.json written: version $version, $($files.Count) files."
