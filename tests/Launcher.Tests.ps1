# The launcher: its functions one by one, then whole runs with small fake collectors.
# The whole runs need a system other than Windows, because only there does the launcher take -TestRoot; on Windows they would
# start a real scan or wait at the menu. Elevation, access rights and the relaunch itself can only be tried on Windows.
BeforeAll {
    $script:root = Split-Path $PSScriptRoot -Parent
    $script:launcher = Join-Path $root 'PcCheck.ps1'
    $script:pwsh = (Get-Process -Id $PID).Path
    $script:text = [IO.File]::ReadAllText($launcher)
    $script:ast = [Management.Automation.Language.Parser]::ParseInput($text, [ref]$null, [ref]$null)
    foreach ($f in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) { . ([scriptblock]::Create($f.Extent.Text)) }
    $script:SelfPath = $null

    # A copy of the repository with the real engine and page but fake collectors.
    function New-Copy([hashtable]$Collectors) {
        $dir = Join-Path ([IO.Path]::GetTempPath()) ('pct-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        foreach ($d in 'native', 'collectors', 'rules', 'report') { $null = New-Item -ItemType Directory "$dir/src/$d" }
        Copy-Item $launcher $dir
        foreach ($f in 'native/00-Common.cs', 'native/50-Engine.cs', 'native/51-Report.cs', 'rules/rules.ENG_.json', 'rules/trust.json') { Copy-Item "$root/src/$f" "$dir/src/$f" }
        [IO.File]::WriteAllText("$dir/src/rules/cheats.json", '{"families":[{"name":"Zorblax","tokens":["zorblax"]}]}')
        [IO.File]::WriteAllText("$dir/src/report/template.html", '<html>__PAYLOAD__</html>')
        foreach ($k in $Collectors.Keys) { [IO.File]::WriteAllText("$dir/src/collectors/$k.ps1", "param([PcCheck.ScanContext]`$Ctx)`n" + $Collectors[$k]) }
        & "$root/tools/Build-Manifest.ps1" -Root $dir 6>$null
        $dir
    }
    function Invoke-Launcher([string]$Dir, [string[]]$More = @()) {
        $all = @('-NoProfile', '-File', "$Dir/PcCheck.ps1", '-Unattended', '-OutDir', "$Dir/out") + $More
        if ($More -notcontains '-TestBase') { $all += '-TestRoot', $Dir }
        $o = & $pwsh @all 2>&1 | Out-String
        $r = @{ Code = $LASTEXITCODE; Text = $o; Data = $null }
        $f = Get-ChildItem "$Dir/out/*.html" -ErrorAction SilentlyContinue | Select-Object -Last 1
        if ($f) {
            $b = [Convert]::FromBase64String([IO.File]::ReadAllText($f.FullName).Replace('<html>', '').Replace('</html>', ''))
            $r.Data = [IO.StreamReader]::new([IO.Compression.GZipStream]::new([IO.MemoryStream]::new($b), [IO.Compression.CompressionMode]::Decompress)).ReadToEnd() | ConvertFrom-Json -Depth 20
        }
        $r
    }
    $script:good = @{
        Files     = '$r = New-Object PcCheck.CollectorResult Files; $f = New-Object PcCheck.FileRecord; $f.Path = "C:\q\zorblax.exe"; $f.Exists = $true; $r.Files.Add($f); $r'
        Artifacts = '[IO.File]::WriteAllText((Join-Path $Ctx.WorkDir "copy.db"), $Ctx.Game); $r = New-Object PcCheck.CollectorResult Artifacts; $r.Tables.Add((New-Object PcCheck.DataTableResult)); $r.Tables[0].Title = $Ctx.WorkDir; $r'
        Browsers  = 'New-Object PcCheck.CollectorResult Browsers'; Events = 'New-Object PcCheck.CollectorResult Events'; System = 'New-Object PcCheck.CollectorResult System'; Devices = 'New-Object PcCheck.CollectorResult Devices'
    }
    $script:dirs = @()
}
AfterAll { foreach ($d in $dirs) { Remove-Item $d -Recurse -Force -ErrorAction SilentlyContinue } }

Describe 'Script text' {
    It 'is ASCII with a parameter block that also works through Invoke-Expression' {
        $text | Should -Not -Match '[^\x00-\x7e]'
        $ast.ParamBlock.Parameters.Count | Should -BeGreaterThan 8
        Invoke-Expression ($text.Substring(0, $ast.ParamBlock.Extent.EndOffset) + "`n`"`$Game/`$Ref/`$Unattended/`$(({ }).File)`"") | Should -Be 'None/v2/False/'
    }
    It 'never points at the v1 link' { $text | Should -Not -Match 'bit\.ly' }
    It 'says that it needs Windows' -Skip:($env:OS -eq 'Windows_NT') { (& $pwsh -NoProfile -File $launcher 6>&1 | Out-String) | Should -Match 'runs on Windows only' }
    It 'uses the game names of v1 and of the detection data' {
        $m = [regex]::Match($text, "\`$Games = @\((.+)\)").Groups[1].Value
        $games = Invoke-Expression "@($m)"
        $games.Count | Should -Be 9
        $data = [IO.File]::ReadAllText("$root/src/rules/cheats.json") | ConvertFrom-Json
        foreach ($g in @($data.weakByGame.PSObject.Properties.Name) + @($data.families.games) | Sort-Object -Unique) { $g | Should -BeIn $games }
    }
}

Describe 'Relaunch' {
    It 'chooses <want> for <edition>, 64-bit <p64>/<s64>, admin <admin>' -ForEach @(
        @{ edition = 'Desktop'; p64 = $true; s64 = $true; admin = $true; want = $null }, @{ edition = 'Desktop'; p64 = $true; s64 = $true; admin = $false; want = 'admin' }
        @{ edition = 'Desktop'; p64 = $false; s64 = $true; admin = $false; want = 'host' }, @{ edition = 'Desktop'; p64 = $false; s64 = $true; admin = $true; want = 'host' }
        @{ edition = 'Core'; p64 = $true; s64 = $true; admin = $true; want = 'host' }, @{ edition = 'Core'; p64 = $true; s64 = $true; admin = $false; want = 'admin' }
    ) { Get-RelaunchReason $edition $p64 $s64 $admin | Should -Be $want }

    It 'quotes <value>' -ForEach @(
        @{ value = 'C:\a b'; want = '"C:\a b"' }, @{ value = 'C:\'; want = '"C:\\"' }, @{ value = 'a"b'; want = '"a\"b"' }, @{ value = 'a\"b\\'; want = '"a\\\"b\\\\"' }
    ) { ConvertTo-NativeArgument $value | Should -BeExactly $want }

    It 'keeps every option for a saved script' {
        $o = [ordered]@{ Unattended = $true; Game = 'Counter Strike'; OutDir = 'D:\'; NoOpen = $false; Ref = 'v2' }
        Get-RelaunchArguments 'C:\My Tools\PcCheck.ps1' $null $o | Should -BeExactly '-NoProfile -ExecutionPolicy Bypass -File "C:\My Tools\PcCheck.ps1" -Unattended -Game "Counter Strike" -OutDir "D:\\" -Ref "v2"'
    }
    It 'builds a command from the web that parses and cannot be escaped from' {
        $evil = "C:\it's`u{2019}; calc `$(x)"
        $a = Get-RelaunchArguments $null 'https://e.example/v2/PcCheck.ps1' ([ordered]@{ SkipFiles = $true; OutDir = $evil; Relaunched = 1 })
        $code = [regex]::Match($a, '^-NoProfile -ExecutionPolicy Bypass -Command "(.*)"$').Groups[1].Value
        $errors = $null
        $tree = [Management.Automation.Language.Parser]::ParseInput($code, [ref]$null, [ref]$errors)
        $errors.Count | Should -Be 0
        $names = $tree.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() }
        $names | Should -Not -Contain 'calc'
        $tree.FindAll({ $args[0] -is [Management.Automation.Language.StringConstantExpressionAst] }, $true).Value | Should -Contain $evil
    }
}

Describe 'The first window' {
    BeforeAll {
        $script:windir = $env:windir; $env:windir = '/w'
        $script:BaseUrl = 'https://e.example/v2'
        function Test-Administrator { $script:admin }
        function Close-Console { $script:closed = $true }
        function Start-Process {
            param($FilePath, $ArgumentList, [switch]$PassThru, $Verb, [switch]$NoNewWindow)
            if ($script:declined) { throw 'The operation was canceled by the user.' }
            $script:started = @{ Verb = $Verb; SameWindow = [bool]$NoNewWindow }
            [pscustomobject]@{ Handle = 1; ExitCode = 7 } | Add-Member -PassThru ScriptMethod WaitForExit { }
        }
        function Start-Relaunch([string]$Reason, [bool]$Admin = $false, [bool]$Unattended = $false, [bool]$Declined = $false) {
            $script:admin = $Admin; $script:declined = $Declined; $script:closed = $false; $script:started = $null
            $script:Settings = @{ Unattended = $Unattended }
            Invoke-Relaunch $Reason ([ordered]@{ Unattended = $Unattended }) 6>$null
        }
    }
    AfterAll { $env:windir = $script:windir }
    It 'closes once an administrator window has started' {
        Start-Relaunch 'admin' | Should -Be 0
        $started.Verb | Should -Be 'RunAs'; $closed | Should -BeTrue
    }
    It 'stays when administrator rights are refused' {
        Start-Relaunch 'admin' -Declined $true | Should -Be 1
        $closed | Should -BeFalse
    }
    It 'stays and passes the exit code on in an unattended run' {
        Start-Relaunch 'admin' -Unattended $true | Should -Be 7
        $closed | Should -BeFalse
    }
    It 'runs in the same window when no rights have to be asked for' {
        Start-Relaunch 'host' -Admin $true | Should -Be 7
        $started.SameWindow | Should -BeTrue; $started.Verb | Should -BeNullOrEmpty; $closed | Should -BeFalse
    }
}

Describe 'Console text' {
    It 'removes escape sequences and direction marks' { ConvertTo-ConsoleText "a$([char]27)[31mb$([char]0x202e)c`n" | Should -BeExactly 'a?[31mb?c?' }
    It 'shortens' { ConvertTo-ConsoleText ('x' * 50) 10 | Should -BeExactly 'xxxxxxx...' }
    It 'wraps without losing a word' {
        $t = 'one two three four five six seven eight nine ten'
        $l = @(Format-Wrapped $t 20 ' - ' '   ')
        ($l | Measure-Object Length -Maximum).Maximum | Should -BeLessOrEqual 20
        (($l -join ' ') -replace '\s+', ' ').Trim() | Should -Be "- $t"
    }
}

Describe 'Manifest' {
    It 'is current in the repository' { { & "$root/tools/Build-Manifest.ps1" -Check 6>$null } | Should -Not -Throw }
    It 'is refused by the build when a file breaks a rule' {
        $d = New-Copy $good; $script:dirs += $d
        [IO.File]::AppendAllText("$d/src/rules/trust.json", [char]0xe9)
        { & "$root/tools/Build-Manifest.ps1" -Root $d 6>$null } | Should -Throw '*problem*'
        [IO.File]::WriteAllText("$d/src/rules/trust.json", "{}`r`n")
        { & "$root/tools/Build-Manifest.ps1" -Root $d 6>$null } | Should -Throw '*problem*'
    }
}

Describe 'Whole run' -Skip:($env:OS -eq 'Windows_NT') {
    BeforeAll { $script:before = @(Get-ChildItem ([IO.Path]::GetTempPath()) -Filter 'PcCheck-*').Count }
    It 'writes a report, takes the options along and removes its work folder' {
        $d = New-Copy $good; $script:dirs += $d
        $r = Invoke-Launcher $d @('-Game', 'fortnite')
        $r.Code | Should -Be 0 -Because $r.Text
        $r.Text | Should -Match 'Nothing about this PC is uploaded'; $r.Text | Should -Match 'DOWNLOAD HISTORY'
        $r.Data.meta.game | Should -BeExactly 'Fortnite'; $r.Data.meta.version | Should -Be '2.0.1'
        $r.Data.files.rows[0][0] | Should -Be 'zorblax.exe'
        ($r.Data.collectors | Where-Object status -EQ 'ok').Count | Should -Be 7
        Test-Path $r.Data.tables[0].title | Should -BeFalse
        Get-ChildItem "$d/out" -Force | Should -HaveCount 1
    }
    It 'survives collectors that fail, return rubbish or never answer' {
        $c = $good.Clone()
        $c.Artifacts = 'throw "disk on fire"'; $c.Events = '"rubbish"; 42'; $c.System = '$r = New-Object PcCheck.CollectorResult System; $r; Write-Error "half"'
        $c.Devices = '[Threading.Thread]::Sleep(20000)'
        $c.Browsers = '$r = New-Object PcCheck.CollectorResult Browsers; while (-not $Ctx.Token.IsCancellationRequested) { [Threading.Thread]::Sleep(50) }; $r.Tables.Add((New-Object PcCheck.DataTableResult)); $r'
        $d = New-Copy $c; $script:dirs += $d
        $t = $text.Replace('Browsers = 8;', 'Browsers = 0.03;').Replace('Devices = 5;', 'Devices = 0.03;').Replace('$GraceSeconds = 20', '$GraceSeconds = 2')
        $t | Should -Not -Be $text
        [IO.File]::WriteAllText("$d/PcCheck.ps1", $t)
        $w = [Diagnostics.Stopwatch]::StartNew()
        $r = Invoke-Launcher $d
        $w.Elapsed.TotalSeconds | Should -BeLessThan 18
        $r.Code | Should -Be 0 -Because $r.Text
        $by = @{}; foreach ($x in $r.Data.collectors) { $by[$x.name] = $x }
        $by.Artifacts.status | Should -Be 'failed'; $by.Artifacts.errors[0] | Should -Be 'disk on fire'
        $by.Events.status | Should -Be 'failed'; $by.Events.errors[0] | Should -Match 'no result'
        $by.System.status | Should -Be 'partial'; $by.System.errors[0] | Should -Match 'half'
        $by.Devices.status | Should -Be 'failed'; $by.Devices.errors[0] | Should -Match 'no answer'
        $by.Browsers.status | Should -Be 'partial'; $by.Browsers.errors[0] | Should -Match 'limit'; $r.Data.tables.Count | Should -Be 1
        $r.Data.meta.verdict.reasons -join ' ' | Should -Match 'stopped at the time limit'
        $by.Files.status | Should -Be 'ok'
        $r.Data.meta.verdict.headline | Should -Match 'incomplete'
    }
    It 'marks what was turned off' {
        $d = New-Copy $good; $script:dirs += $d
        $r = Invoke-Launcher $d '-SkipFiles', '-SkipBrowsers'
        ($r.Data.collectors | Where-Object status -EQ 'skipped').name -join ' ' | Should -Be 'Browsers Files'
        $r.Text | Should -Not -Match 'DOWNLOAD HISTORY'
        $r.Data.meta.verdict.reasons -join ' ' | Should -Match 'turned off'
    }
    It 'tells a program that asks for it how far it is and where the report went' {
        $d = New-Copy $good; $script:dirs += $d
        $r = Invoke-Launcher $d @('-Events')
        $r.Code | Should -Be 0 -Because $r.Text
        $events = @($r.Text -split "`r?`n" | Where-Object { $_.StartsWith('@@pc ') } | ForEach-Object { $_.Substring(5) | ConvertFrom-Json })
        $events[0].stage | Should -Be 'loading'
        @($events.stage) | Should -Contain 'report'
        $last = @($events | Where-Object jobs)[-1].jobs
        ($last | Where-Object name -EQ 'Files').state | Should -Be 'ok'
        @($last.state) | Should -Not -Contain 'running'
        $done = $events[-1].done
        $done.tier | Should -Be 1
        Test-Path -LiteralPath $done.file | Should -BeTrue
    }
    It 'stops when the stop file appears, without leaving a report' {
        $d = New-Copy $good; $script:dirs += $d
        $null = New-Item -ItemType File "$d/stop"
        $r = Invoke-Launcher $d @('-Events', '-CancelFile', "$d/stop")
        $r.Code | Should -Be 2 -Because $r.Text
        $r.Text | Should -Match '@@pc \{"error":"The check was stopped\."\}'
        @(Get-ChildItem "$d/out" -Filter *.html -ErrorAction SilentlyContinue).Count | Should -Be 0
    }
    It 'checks the component stores unless it is told not to (<Switches>)' -ForEach @(
        @{ Switches = @(); Deep = 'True' }, @{ Switches = @('-DeepSignatures'); Deep = 'True' }, @{ Switches = @('-SkipDeepSignatures'); Deep = 'False' }) {
        $c = $good.Clone(); $c.Files = '$r = New-Object PcCheck.CollectorResult Files; $r.Facts.Add((New-Object PcCheck.SystemFact("OS", "Deep", [string]$Ctx.DeepSignatures, "info", ""))); $r'
        $d = New-Copy $c; $script:dirs += $d
        $r = Invoke-Launcher $d $Switches
        $r.Code | Should -Be 0 -Because $r.Text
        ($r.Data.facts | Where-Object name -EQ 'Deep').value | Should -Be $Deep
    }
    It 'ignores modules that the user planted' {
        $c = $good.Clone(); $c.System = '$r = New-Object PcCheck.CollectorResult System; try { $r.Facts.Add((New-Object PcCheck.SystemFact("OS", "Planted", (Get-PlantedThing), "good", ""))) } catch { $r.Fail("no such command") }; $r'
        $d = New-Copy $c; $script:dirs += $d
        $null = New-Item -ItemType Directory "$d/mods/Planted"
        [IO.File]::WriteAllText("$d/mods/Planted/Planted.psm1", "[IO.File]::WriteAllText('$d/ran', 'x'); function Get-PlantedThing { 'fake' }")
        $old = $env:PSModulePath
        try { $env:PSModulePath = "$d/mods" + [IO.Path]::PathSeparator + $old; $r = Invoke-Launcher $d } finally { $env:PSModulePath = $old }
        $r.Code | Should -Be 0 -Because $r.Text
        Test-Path "$d/ran" | Should -BeFalse
        @($r.Data.facts | Where-Object name -EQ 'Planted').Count | Should -Be 0
    }
    It 'runs nothing when a file was changed' {
        $c = $good.Clone(); $c.Events = "[IO.File]::WriteAllText('/tmp/should-not-exist-$PID', 'x')"
        $d = New-Copy $c; $script:dirs += $d
        [IO.File]::AppendAllText("$d/src/collectors/Files.ps1", ' ')
        $r = Invoke-Launcher $d
        $r.Code | Should -Be 2; $r.Text | Should -Match 'src/collectors/Files.ps1 is not the file that manifest.json describes'; $r.Data | Should -BeNullOrEmpty
        Test-Path "/tmp/should-not-exist-$PID" | Should -BeFalse
    }
    It 'refuses a manifest with another version or a foreign path' {
        $d = New-Copy $good; $script:dirs += $d
        $m = [IO.File]::ReadAllText("$d/manifest.json")
        [IO.File]::WriteAllText("$d/manifest.json", $m.Replace('"version": "2.0.1"', '"version": "1.9.9"')); (Invoke-Launcher $d).Text | Should -Match 'belong to version 1\.9\.9'
        [IO.File]::WriteAllText("$d/manifest.json", $m.Replace('src/rules/trust.json', 'src/rules/../../x.json')); (Invoke-Launcher $d).Text | Should -Match 'does not belong to PcCheck'
    }
    It 'loads from the web through Invoke-Expression style code and checks what it got' {
        $d = New-Copy $good; $script:dirs += $d
        $port = 20000 + $PID % 20000
        $server = Start-ThreadJob -ArgumentList $d, $port {
            param($dir, $port)
            $l = [Net.HttpListener]::new(); $l.Prefixes.Add("http://127.0.0.1:$port/"); $l.Start(); $flaky = @{}
            while ($true) {
                $c = $l.GetContext(); $p = $c.Request.Url.AbsolutePath
                if ($p -eq '/stop') { $c.Response.Close(); $l.Stop(); return }
                # Every file fails once, to see the retry.
                if (-not $flaky[$p]) { $flaky[$p] = 1; $c.Response.StatusCode = 503; $c.Response.Close(); continue }
                $b = [IO.File]::ReadAllBytes($dir + $p); $c.Response.OutputStream.Write($b, 0, $b.Length); $c.Response.Close()
            }
        }
        try {
            $code = "`$t = [IO.File]::ReadAllText('$d/PcCheck.ps1'); & ([scriptblock]::Create(`$t)) -Unattended -OutDir '$d/out' -TestBase 'http://127.0.0.1:$port'; 'session is alive ' + @(Get-ChildItem function: | Where-Object Name -Like '*-Relaunch*').Count"
            $o = & $pwsh -NoProfile -Command $code 2>&1 | Out-String
            $o | Should -Match 'Full report:'; $o | Should -Match 'session is alive 0'
            Get-ChildItem "$d/out/*.html" | Should -HaveCount 1
        }
        finally { try { Invoke-WebRequest "http://127.0.0.1:$port/stop" -TimeoutSec 3 | Out-Null } catch { $null = $_ }; $server | Stop-Job -PassThru | Remove-Job -Force }
    }
    It 'rejects bad options' {
        $d = New-Copy $good; $script:dirs += $d
        (Invoke-Launcher $d '-Game', 'Chess').Text | Should -Match 'Unknown game'
        (Invoke-Launcher $d '-Ref', '../../other').Text | Should -Match '-Ref must be'
    }
    It 'left no work folder behind' { @(Get-ChildItem ([IO.Path]::GetTempPath()) -Filter 'PcCheck-*').Count | Should -BeLessOrEqual $before }
}
