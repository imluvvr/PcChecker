<#
.SYNOPSIS
    Builds dist\PcCheck.exe, the app: one file that holds PcCheck.ps1, everything it loads, and the window (app/).
    Uses the C# compiler that comes with Windows, so nothing has to be installed.
.PARAMETER SelfTest
    Build dist\PcCheck-selftest.exe instead, which can drive itself (app/SelfTest.cs). Not for handing out.
#>
[CmdletBinding()]
param([switch]$SelfTest)
$ErrorActionPreference = 'Stop'

$root = Split-Path $PSScriptRoot -Parent
$framework = Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319'
$compiler = Join-Path $framework 'csc.exe'
if (-not (Test-Path -LiteralPath $compiler)) { throw 'Build the app on 64-bit Windows with .NET Framework 4.7.2 or later.' }

# The app refuses to run files that the manifest does not describe, so a stale manifest must not be built in.
& (Join-Path $PSScriptRoot 'Build-Manifest.ps1') -Check
$manifest = [IO.File]::ReadAllText((Join-Path $root 'manifest.json')) | ConvertFrom-Json

$dist = Join-Path $root 'dist'
$null = New-Item -ItemType Directory -Force -Path $dist
$name = 'PcCheck.exe'; if ($SelfTest) { $name = 'PcCheck-selftest.exe' }
$out = Join-Path $dist $name

$options = @(
    '/nologo', '/target:winexe', '/platform:x64', '/optimize+', '/warnaserror+', "/out:`"$out`""
    "/win32manifest:`"$root\app\app.manifest`"", "/win32icon:`"$root\icon.ico`""
    '/r:System.dll', '/r:System.Core.dll', '/r:System.Web.Extensions.dll', '/r:System.Xaml.dll', '/r:System.Xml.dll'
    "/r:`"$framework\WPF\PresentationFramework.dll`"", "/r:`"$framework\WPF\PresentationCore.dll`"", "/r:`"$framework\WPF\WindowsBase.dll`""
    "/resource:`"$root\app\Window.xaml`",Window.xaml"
)
if ($SelfTest) { $options += '/define:SELFTEST' }
# The resource names are the paths the launcher expects next to itself.
foreach ($path in @('PcCheck.ps1', 'manifest.json') + @($manifest.files | ForEach-Object { $_.path })) {
    $options += "/resource:`"$root\$($path.Replace('/', '\'))`",$path"
}
foreach ($source in Get-ChildItem -LiteralPath (Join-Path $root 'app') -Filter *.cs) { $options += "`"$($source.FullName)`"" }

$response = Join-Path $dist 'build.rsp'
[IO.File]::WriteAllLines($response, [string[]]$options)
try {
    & $compiler /noconfig "@$response"
    if ($LASTEXITCODE -ne 0) { throw "The compiler failed with code $LASTEXITCODE." }
}
finally { Remove-Item -LiteralPath $response }
Write-Host "Built $out ($([Math]::Round((Get-Item -LiteralPath $out).Length / 1KB)) KB)"
