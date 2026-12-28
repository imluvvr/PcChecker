# Engine and report writer. Runs without Windows. Use a fresh PowerShell process: C# types cannot be reloaded.
BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    if (-not ('PcCheck.Engine' -as [type])) {
        $src = '00-Common.cs', '50-Engine.cs', '51-Report.cs' | ForEach-Object { [IO.File]::ReadAllText("$root/src/native/$_") }
        $dll = Join-Path ([IO.Path]::GetTempPath()) "PcCheckTest-$PID.dll"     # on disk, so the size test can refer to it
        Add-Type -TypeDefinition ($src -join "`n") -IgnoreWarnings -OutputAssembly $dll
        Add-Type -Path $dll
    }
    $script:engRules = [IO.File]::ReadAllText("$root/src/rules/rules.ENG_.json")

    # All names below are made up, so the tests do not depend on the real detection data.
    $script:cheats = @{
        families      = @(@{ name = 'Zorblax'; tokens = @('zorblax'); games = @('Fortnite') }, @{ name = 'Quux Hax'; tokens = @('quuxhax'); games = @() }, @{ name = 'Ring-7'; tokens = @('ring7') })
        weakTokens    = @('loader', 'phantasm', 'external')
        weakByGame    = @{ Fortnite = @('phantasm') }
        weakAllow     = @('studio')
        dualUse       = @(@{ name = 'Cheat Engine'; tokens = @('cheatengine'); productNames = @('Cheat Engine') })
        allow         = @(@{ name = 'Operation Throwback'; tokens = @('throwback') })
        hashes        = @(@{ sha256 = 'ab' * 32; name = 'Zorblax loader' })
        publishers    = @(@{ publisher = 'Evil Soft LLC'; name = 'Zorblax' })
        domains       = @(@{ domain = 'zorblax.example'; kind = 'vendor' }, @{ domain = 'forum.example'; kind = 'forum' })
        versionValues = @()
    }
    $sha = [Security.Cryptography.SHA512]::Create()
    function Hash([string]$s) { ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($s)))) -replace '-' }
    $script:cheats.versionValues = @(
        @{ field = 'ProductName'; sha512 = (Hash 'Totally Legit'); name = 'Zorblax'; definitive = $true }
        @{ field = 'CompanyName'; sha512 = (Hash 'Maybe Corp'); name = 'Quux Hax'; definitive = $false })
    $script:extra = '{"rules":{"T_60":{"title":"sixty","weight":60,"group":"origin"},"T_30":{"title":"thirty","weight":30,"group":"structure"},"T_DEF":{"title":"exact","weight":80,"definitive":true,"group":"identity"},"T_NAME":{"title":"n","weight":30,"group":"name"}}}'

    $script:now = [datetime]::new(2026, 5, 1, 12, 0, 0, [DateTimeKind]::Utc)
    function New-Ctx([string]$Game = 'None') {
        $c = [PcCheck.ScanContext]::new(); $c.IsAdmin = $true; $c.Game = $Game; $c.StartedUtc = $now
        $c.Rules['rules.ENG_.json'] = $engRules; $c.Rules['rules.T_.json'] = $extra
        $c.Rules['cheats.json'] = $cheats | ConvertTo-Json -Depth 6
        $c.Rules['trust.json'] = '{"publishers":["Good Corp"]}'
        $c
    }
    function New-File([string]$Path, [hashtable]$Set = @{}) {
        $f = [PcCheck.FileRecord]::new(); $f.Path = $Path; $f.Name = $Path.Substring($Path.LastIndexOf('\') + 1); $f.Ext = [IO.Path]::GetExtension($f.Name).ToLower(); $f.Exists = $true
        foreach ($k in $Set.Keys) { if ($k -eq 'Rules') { foreach ($r in $Set.Rules) { $f.Findings.Add([PcCheck.Finding]::new($r, 'd')) } } else { $f.$k = $Set[$k] } }
        $f
    }
    function New-Ev([string]$Source, [string]$Path, [string]$Kind, $Time, [hashtable]$Set = @{}) {
        $e = [PcCheck.Evidence]::new(); $e.Source = $Source; $e.Kind = $Kind; $e.TimeUtc = $Time
        if ($Path.Contains('\')) { $e.Path = $Path }
        $e.FileName = $Path.Substring($Path.LastIndexOf('\') + 1)
        foreach ($k in $Set.Keys) { $e.$k = $Set[$k] }
        $e
    }
    function New-Dl([string]$Target, [string]$Url, [string[]]$Rules = @()) {
        $d = [PcCheck.DownloadRecord]::new(); $d.Browser = 'Chrome'; $d.TargetPath = $Target; $d.Url = $Url; $d.TimeUtc = $now.AddDays(-2)
        foreach ($r in $Rules) { $d.Findings.Add([PcCheck.Finding]::new($r, 'd')) }
        $d
    }
    $script:every = 'Files', 'Artifacts', 'Events', 'Browsers', 'System', 'Devices'
    function Invoke-Engine($Ctx, $Files = @(), $Evidence = @(), $Downloads = @(), $Devices = @(), [hashtable]$Status = @{}, [scriptblock]$Probe) {
        $results = foreach ($n in $every) { $r = [PcCheck.CollectorResult]::new($n); if ($Status[$n]) { $r.Status = $Status[$n] }; $r }
        foreach ($x in $Files) { $results[0].Files.Add($x) }
        foreach ($x in $Evidence) { $results[1].Evidence.Add($x) }
        foreach ($x in $Downloads) { $results[3].Downloads.Add($x) }
        foreach ($x in $Devices) { $results[5].Devices.Add($x) }
        if (-not $Probe) { $Probe = { $p = [PcCheck.ProbeResult]::new(); $p.State = 'Missing'; $p } }
        [PcCheck.Engine]::Build($Ctx, [PcCheck.CollectorResult[]]$results, [PcCheck.ReportMeta]::new(), [Func[string, PcCheck.ProbeResult]]$Probe)
    }
    function Rules-Of($Item) { @($Item.Findings | ForEach-Object RuleId) }
    function Get-Json($Report) { $w = [IO.StringWriter]::new(); [PcCheck.ReportWriter]::WriteJson($Report, $w); $w.ToString() }
}

AfterAll { if ($dll) { Remove-Item $dll -ErrorAction SilentlyContinue } }

Describe 'Name matching' {
    BeforeAll {
        $script:m = [PcCheck.NameMatcher]::new()
        foreach ($t in 'esp', 'engineowning', 'ring7', 'cheat', 'hx') { $e = [PcCheck.NameEntry]::new(); $e.Label = $t; $e.Kind = 'Feature'; $m.Add($t, $e) }
    }
    It '<text> -> <hit>' -ForEach @(
        @{ text = 'response'; hit = '' }, @{ text = 'esp32-flash'; hit = '' }, @{ text = 'my_esp_v2'; hit = 'esp' }, @{ text = 'SuperESP'; hit = 'esp' }, @{ text = 'ESPHack'; hit = 'esp' }
        @{ text = 'engine-owning'; hit = 'engineowning' }, @{ text = 'EngineOwningLoader'; hit = 'engineowning' }, @{ text = 'engineowning2'; hit = 'engineowning' }
        @{ text = 'Ring7Loader'; hit = 'ring7' }, @{ text = 'string7'; hit = '' }, @{ text = 'e-s-p'; hit = '' }, @{ text = 'h x'; hit = '' }, @{ text = 'cheatsheet'; hit = '' }
        @{ text = 'EasyAntiCheat'; hit = '' }, @{ text = 'anti-cheat'; hit = '' }, @{ text = 'cheat'; hit = 'cheat' }, @{ text = ''; hit = '' }, @{ text = '---'; hit = '' }
    ) { (@($m.Match($text) | ForEach-Object Matched) -join ',') | Should -BeExactly $hit }
    It 'survives very long and odd input' {
        { $m.Match('a1B' * 5000) } | Should -Not -Throw
        { $m.Match([string][char]0xD800 + 'esp' + [char]0) } | Should -Not -Throw
    }
}

Describe 'JSON reader' {
    It 'reads all kinds of values' {
        $o = [PcCheck.EngineJson]::Parse('{"a":[1,-2.5e1,true,null,"x\u00e9\n\"\\"],"b":{}}')
        $o['A'][1] | Should -Be -25
        $o['a'][4] | Should -BeExactly ("x" + [char]0xe9 + "`n`"\")
    }
    It 'rejects <_>' -ForEach '', '{', '{"a":1,}', '[1 2]', '"a', '{"a":1} x', '"\ud8"', 'nul' {
        { [PcCheck.EngineJson]::Parse($_) } | Should -Throw
    }
    It 'refuses endless nesting' { { [PcCheck.EngineJson]::Parse('[' * 100000) } | Should -Throw }
}

Describe 'Scoring' {
    It 'rates <rules> as <tier> (<score>)' -ForEach @(
        @{ rules = @(); tier = 'Clean'; score = 0 }, @{ rules = @('T_30'); tier = 'Low'; score = 30 }, @{ rules = @('T_30', 'T_30', 'T_30'); tier = 'Low'; score = 30 }
        @{ rules = @('T_60'); tier = 'Medium'; score = 60 }, @{ rules = @('T_60', 'T_30'); tier = 'High'; score = 90 }, @{ rules = @('T_DEF'); tier = 'Confirmed'; score = 80 }
    ) {
        $f = (Invoke-Engine (New-Ctx) (New-File 'C:\x\a.exe' @{ Rules = $rules })).Files[0]
        $f.Tier | Should -Be $tier; $f.Score | Should -Be $score
    }
    It 'caps names at 30, so that a name and a location stay below Medium' {
        $f = (Invoke-Engine (New-Ctx) (New-File 'C:\zorblax\zorblax-aimbot.exe' @{ Rules = @('T_NAME') })).Files[0]
        $f.Score | Should -Be 30; $f.Tier | Should -Be 'Low'
    }
    It 'never lets a trusted publisher reduce a definitive hit' {
        $f = (Invoke-Engine (New-Ctx) (New-File 'C:\x\a.exe' @{ Signature = 'Valid'; Publisher = 'Good Corp'; Sha256 = 'AB' * 32 })).Files[0]
        $f.Tier | Should -Be 'Confirmed'; $f.Score | Should -Be 100
    }
    It 'reports a rule that is not defined instead of ignoring it' {
        $r = Invoke-Engine (New-Ctx) (New-File 'C:\x\a.exe' @{ Rules = @('NOPE_1') })
        $r.Files[0].Tier | Should -Be 'Clean'
        ($r.Collectors | Where-Object Name -EQ 'Engine').Errors -join ' ' | Should -Match 'NOPE_1'
    }
    It 'reaches Confirmed from an evidence finding, such as a Defender detection' {
        $e = New-Ev 'Defender' 'C:\x\a.exe' 'Detected' $now; $e.Findings.Add([PcCheck.Finding]::new('T_DEF', 'Hack.X'))
        $r = Invoke-Engine (New-Ctx) (New-File 'C:\x\a.exe') $e
        $r.Files[0].Tier | Should -Be 'Confirmed'; $r.Events[0].Tier | Should -Be 'Confirmed'
    }
    It 'scores devices' {
        $d = [PcCheck.DeviceRecord]::new(); $d.Name = 'x'; $d.Findings.Add([PcCheck.Finding]::new('T_60', 'd'))
        $r = Invoke-Engine (New-Ctx) -Devices $d
        $r.Devices[0].Tier | Should -Be 'Medium'; $r.DeviceCounts -join ',' | Should -Be '0,0,1,0,0'
    }
}

Describe 'Detection data' {
    It 'matches version values by SHA-512 in the right field only' {
        $r = Invoke-Engine (New-Ctx) (New-File 'C:\x\a.exe' @{ Product = 'Totally Legit' }), (New-File 'C:\x\b.exe' @{ Company = 'Totally Legit' }), (New-File 'C:\x\c.exe' @{ Company = 'Maybe Corp' })
        ($r.Files | ForEach-Object { $_.Name + $_.Tier }) -join ' ' | Should -Be 'a.exeConfirmed c.exeMedium b.exeClean'
    }
    It 'trusts an exact publisher only with a valid signature' {
        $good = Invoke-Engine (New-Ctx) (New-File 'C:\x\zorblax.exe' @{ Signature = 'Catalog'; Publisher = 'Good Corp' })
        $good.Files[0].Tier | Should -Be 'Clean'
        foreach ($set in @{ Signature = 'Invalid'; Publisher = 'Good Corp' }, @{ Signature = 'Untrusted'; Publisher = 'Good Corp' }, @{ Signature = 'Valid'; Publisher = 'Good Corp.' }) {
            Rules-Of (Invoke-Engine (New-Ctx) (New-File 'C:\x\zorblax.exe' $set)).Files[0] | Should -Not -Contain 'ENG_TRUSTED_PUBLISHER'
        }
    }
    It 'gives a signed driver no credit' {
        Rules-Of (Invoke-Engine (New-Ctx) (New-File 'C:\x\a.sys' @{ Signature = 'Valid'; Publisher = 'Good Corp' })).Files[0] | Should -Not -Contain 'ENG_TRUSTED_PUBLISHER'
    }
    It 'flags a cheat publisher' { Rules-Of (Invoke-Engine (New-Ctx) (New-File 'C:\x\a.exe' @{ Signature = 'Valid'; Publisher = 'Evil Soft LLC' })).Files[0] | Should -Contain 'ENG_PUBLISHER_CHEAT' }
    It 'uses game words only for the selected game' {
        Rules-Of (Invoke-Engine (New-Ctx) (New-File 'C:\x\phantasm.exe')).Files[0] | Should -Be 'ENG_NAME_WEAK'
        $f = (Invoke-Engine (New-Ctx 'Fortnite') (New-File 'C:\x\phantasm.exe')).Files[0]
        Rules-Of $f | Should -Be 'ENG_NAME_GAME'; $f.Tier | Should -Be 'Low'
    }
    It 'drops common words when the file is signed or another word explains them' {
        (Invoke-Engine (New-Ctx) (New-File 'C:\x\phantasm.exe' @{ Signature = 'Valid' })).Files[0].Findings.Count | Should -Be 0
        (Invoke-Engine (New-Ctx 'Fortnite') (New-File 'C:\x\Phantasm Studio.exe')).Files[0].Findings.Count | Should -Be 0
    }
    It 'keeps dual-use and allowlisted tools at Low at most' {
        $r = Invoke-Engine (New-Ctx) (New-File 'C:\x\cheatengine-x86_64.exe' @{ Rules = 'T_60', 'T_30' }), (New-File 'C:\x\ce.exe' @{ Product = 'Cheat Engine' }), (New-File 'C:\x\Throwback Loader.exe'), (New-File 'C:\x\Throwback2.exe' @{ Rules = @('T_DEF') })
        $r.Files[0].Name | Should -Be 'Throwback2.exe'; $r.Files[0].Tier | Should -Be 'Confirmed'
        $r.Files[1].Name | Should -Be 'ce.exe'; $r.Files[1].Tier | Should -Be 'Low'; Rules-Of $r.Files[1] | Should -Be 'ENG_DUAL_USE'
        $r.Files[2].Name | Should -Be 'cheatengine-x86_64.exe'; $r.Files[2].Tier | Should -Be 'Low'; $r.Files[2].Score | Should -Be 39
        Rules-Of $r.Files[2] | Should -Not -Contain 'ENG_NAME_FEATURE'
        $r.Files[3].Tier | Should -Be 'Clean'; Rules-Of $r.Files[3] | Should -Be 'ENG_ALLOWED'
    }
    It 'refuses the label when the file is evidently something else' {
        foreach ($set in @{ Zone = 'https://zorblax.example/x' }, @{ Company = 'Maybe Corp' }, @{ Description = 'Zorblax menu' }) {
            $set.Rules = 'T_60', 'T_30'
            $f = (Invoke-Engine (New-Ctx) (New-File 'C:\x\throwback.exe' $set)).Files[0]
            $f.Tier | Should -Be 'High'; Rules-Of $f | Should -Not -Contain 'ENG_ALLOWED'
        }
    }
    It 'does not use the account name as a folder name' {
        (Invoke-Engine (New-Ctx) (New-File 'C:\Users\Zorblax\app\a.exe')).Files[0].Findings.Count | Should -Be 0
        Rules-Of (Invoke-Engine (New-Ctx) (New-File 'C:\Users\Bob\Zorblax\a.exe')).Files[0] | Should -Be 'ENG_FOLDER_KNOWN'
    }
    It 'says so when the data is missing or broken' {
        $c = New-Ctx; $c.Rules['cheats.json'] = '{"families":'
        ((Invoke-Engine $c).Collectors | Where-Object Name -EQ 'Engine').Errors -join ' ' | Should -Match 'cheats.json could not be read'
    }
    It 'adds location findings only for files without a good signature' {
        Rules-Of (Invoke-Engine (New-Ctx) (New-File 'C:\Users\a\AppData\Local\Temp\q.exe' @{ Signature = 'Unsigned' })).Files[0] | Should -Be 'ENG_LOC_TEMP'
        Rules-Of (Invoke-Engine (New-Ctx) (New-File 'D:\q.exe' @{ Signature = 'Unsigned' })).Files[0] | Should -Be 'ENG_LOC_ROOT'
        Rules-Of (Invoke-Engine (New-Ctx) (New-File 'C:\$Recycle.Bin\S-1\$R1.exe' @{ Signature = 'Invalid' })).Files[0] | Should -Be 'ENG_LOC_RECYCLE'
        (Invoke-Engine (New-Ctx) (New-File 'C:\Users\a\Downloads\q.exe' @{ Signature = 'Valid' })).Files[0].Findings.Count | Should -Be 0
    }
}

Describe 'Merging' {
    It 'joins paths that differ only in case' {
        $r = Invoke-Engine (New-Ctx) (New-File 'C:\X\A.exe'), (New-File 'c:\x\a.EXE' @{ Sha256 = '00'; Company = 'c' }) (New-Ev 'BAM' 'C:\x\a.exe' 'Executed' $now)
        $r.Files.Count | Should -Be 1; $r.Files[0].Company | Should -Be 'c'; $r.Files[0].Evidence.Count | Should -Be 1
    }
    It 'takes last run and run count from Executed evidence only' {
        $ev = (New-Ev 'Prefetch' 'C:\x\a.exe' 'Executed' $now.AddDays(-3) @{ RunCount = 7 }), (New-Ev 'BAM' 'C:\x\a.exe' 'Executed' $now.AddDays(-1)),
        (New-Ev 'UserAssist' 'C:\x\a.exe' 'Executed' $now.AddDays(-2) @{ RunCount = 4; User = 'a' }), (New-Ev 'UserAssist' 'C:\x\a.exe' 'Executed' $now.AddDays(-2) @{ RunCount = 5; User = 'b' }),
        (New-Ev 'ShimCache' 'C:\x\a.exe' 'Present' $now @{ RunCount = 99 }), (New-Ev 'BAM' 'C:\x\a.exe' 'Executed' $now.AddYears(5))
        $f = (Invoke-Engine (New-Ctx) (New-File 'C:\x\a.exe') $ev).Files[0]
        $f.LastRunUtc | Should -Be $now.AddDays(-1); $f.LastRunSource | Should -Be 'BAM'; $f.RunCount | Should -Be 9
    }
    It 'leaves last run empty for presence-only evidence' {
        $f = (Invoke-Engine (New-Ctx) (New-File 'C:\x\a.exe') (New-Ev 'Amcache' 'C:\x\a.exe' 'Present' $now)).Files[0]
        $f.LastRunUtc | Should -BeNullOrEmpty; $f.RunCount | Should -Be 0
    }
    It 'counts each start event once' {
        $f = (Invoke-Engine (New-Ctx) (New-File 'C:\x\a.exe') (1..3 | ForEach-Object { New-Ev 'Event4688' 'C:\x\a.exe' 'Executed' $now.AddHours(-$_) })).Files[0]
        $f.RunCount | Should -Be 3
    }
    It 'creates a record for a missing file and prefers the readable spelling' {
        $r = Invoke-Engine (New-Ctx) @() (New-Ev 'Prefetch' 'C:\GAMES\TOOL.EXE' 'Executed' $now.AddDays(-9)), (New-Ev 'BAM' 'C:\Games\Tool.exe' 'Executed' $now.AddDays(-9))
        $r.Files.Count | Should -Be 1; $r.Files[0].Exists | Should -BeFalse; $r.Files[0].Name | Should -BeExactly 'Tool.exe'
    }
    It 'believes the disk, not the index, about files the index does not cover' {
        $r = Invoke-Engine (New-Ctx) @() (New-Ev 'BAM' 'C:\x\a.exe' 'Executed' $now), (New-Ev 'BAM' 'X:\b.exe' 'Executed' $now), (New-Ev 'RunMRU' 'C:\dir' 'Executed' $now) -Probe {
            param($path) $p = [PcCheck.ProbeResult]::new(); $p.State = if ($path -like 'X:*') { 'Unknown' } elseif ($path -eq 'C:\dir') { 'Directory' } else { 'Exists' }; $p.Reason = 'drive X: is not connected'; $p }
        $r.Files.Count | Should -Be 2
        ($r.Files | Where-Object Name -EQ 'a.exe').Exists | Should -BeTrue
        Rules-Of ($r.Files | Where-Object Name -EQ 'b.exe') | Should -Be 'ENG_NOT_CHECKED'
    }
    It 'links a bare name only when it is unique, and never counts it as a run' {
        $files = (New-File 'C:\x\one.exe'), (New-File 'C:\x\two.exe'), (New-File 'C:\y\two.exe')
        $r = Invoke-Engine (New-Ctx) $files (New-Ev 'FeatureUsage' 'one.exe' 'Executed' $now), (New-Ev 'FeatureUsage' 'two.exe' 'Executed' $now), (New-Ev 'FeatureUsage' 'zorblax.exe' 'Executed' $now)
        $one = $r.Files | Where-Object Name -EQ 'one.exe'
        $one.LastRunUtc | Should -BeNullOrEmpty; $one.RunCount | Should -Be 0; $one.Evidence[0].Detail | Should -Match 'does not count as a run'
        ($r.Files | Where-Object Name -EQ 'two.exe').Evidence.Count | Should -Be 0
        ($r.Registry | Where-Object { $_.Item.FileName -eq 'two.exe' }).Item.Detail | Should -Match '2 files have it'
        ($r.Files | Where-Object Name -EQ 'zorblax.exe').Tier | Should -Be 'Low'
    }
    It 'does not call a name missing when the file index is incomplete' {
        (Invoke-Engine (New-Ctx) @() (New-Ev 'FeatureUsage' 'gone.exe' 'Executed' $now) -Status @{ Files = 'partial' }).Files.Count | Should -Be 0
    }
}

Describe 'Downloads and combinations' {
    It 'links an unfinished download name to the final file' {
        $r = Invoke-Engine (New-Ctx) (New-File 'C:\d\a.exe') -Downloads (New-Dl 'C:\D\a.exe.crdownload' 'https://ok.example/a.exe')
        $r.Files.Count | Should -Be 1; $r.Files[0].Evidence[0].Source | Should -Be 'Download'; $r.Files[0].Evidence[0].Kind | Should -Be 'Downloaded'
        $r.Files[0].LastRunUtc | Should -BeNullOrEmpty
    }
    It 'rates unsigned + run + from a cheat seller as High' {
        $f = New-File 'C:\Users\a\Downloads\setup.exe' @{ Signature = 'Unsigned' }
        $r = Invoke-Engine (New-Ctx) $f (New-Ev 'Prefetch' 'C:\Users\a\Downloads\setup.exe' 'Executed' $now) (New-Dl 'C:\Users\a\Downloads\setup.exe' 'https://zorblax.example/x' 'T_60')
        $r.Files[0].Tier | Should -Be 'High'; Rules-Of $r.Files[0] | Should -Contain 'ENG_RUN_FROM_FLAGGED'
        $r.Verdict.Headline | Should -Match 'not proof'
    }
    It 'does not apply the combination when one part is missing' {
        $dl = New-Dl 'C:\q\s.exe' 'https://bad.example/x' 'T_60'
        Rules-Of (Invoke-Engine (New-Ctx) (New-File 'C:\q\s.exe' @{ Signature = 'Unsigned' }) @() $dl).Files[0] | Should -Not -Contain 'ENG_RUN_FROM_FLAGGED'
        $dl = New-Dl 'C:\q\s.exe' 'https://bad.example/x' 'T_60'
        Rules-Of (Invoke-Engine (New-Ctx) (New-File 'C:\q\s.exe' @{ Signature = 'NotChecked' }) (New-Ev 'BAM' 'C:\q\s.exe' 'Executed' $now) $dl).Files[0] | Should -Not -Contain 'ENG_RUN_FROM_FLAGGED'
    }
    It 'uses the download mark of Windows, with exact domain borders' {
        Rules-Of (Invoke-Engine (New-Ctx) (New-File 'C:\q\s.exe' @{ Zone = 'https://cdn.zorblax.example/a' })).Files[0] | Should -Contain 'ENG_FROM_FLAGGED_SITE'
        $ran = New-Ev 'BAM' 'C:\q\s.exe' 'Executed' $now
        Rules-Of (Invoke-Engine (New-Ctx) (New-File 'C:\q\s.exe' @{ Zone = 'https://zorblax.example/a'; Signature = 'Unsigned'; CreatedUtc = $now.AddDays(-1) }) $ran).Files[0] | Should -Contain 'ENG_RUN_FROM_FLAGGED'
        Rules-Of (Invoke-Engine (New-Ctx) (New-File 'C:\q\s.exe' @{ Zone = 'https://forum.example/a'; Signature = 'Unsigned' }) $ran).Files[0] | Should -Be 'ENG_FROM_FLAGGED_SITE'
        (Invoke-Engine (New-Ctx) (New-File 'C:\q\s.exe' @{ Zone = 'https://notzorblax.example/a' })).Files[0].Findings.Count | Should -Be 0
    }
    It 'notices a program deleted soon after its run' {
        $run = $now.AddDays(-5)
        $a = (New-Ev 'Prefetch' 'D:\t\a.exe' 'Executed' $run), (New-Ev 'USN' 'D:\t\a.exe' 'Deleted' $run.AddMinutes(10)),
        (New-Ev 'Prefetch' 'D:\t\b.exe' 'Executed' $run), (New-Ev 'USN' 'D:\t\b.exe' 'Deleted' $run.AddDays(2)),
        (New-Ev 'Prefetch' 'C:\Program Files\U\up.exe' 'Executed' $now.AddHours(-1)), (New-Ev 'Prefetch' 'C:\Users\a\AppData\Local\Temp\i\s.exe' 'Executed' $now.AddHours(-1))
        $r = Invoke-Engine (New-Ctx) @() $a
        Rules-Of ($r.Files | Where-Object Name -EQ 'a.exe') | Should -Be 'ENG_DELETED_AFTER_RUN'
        Rules-Of ($r.Files | Where-Object Name -EQ 'b.exe') | Should -Be @()
        Rules-Of ($r.Files | Where-Object Name -EQ 'up.exe') | Should -Be @()
        ($r.Files | Where-Object Name -EQ 's.exe').Tier | Should -Be 'Clean'
    }
}

Describe 'Reviewed defects' {
    BeforeAll {
        $script:live = [PcCheck.ScanContext]::new(); $live.IsAdmin = $true; $live.StartedUtc = $now
        foreach ($f in Get-ChildItem "$root/src/rules/*.json") { $live.Rules[$f.Name] = [IO.File]::ReadAllText($f.FullName) }
        $script:dir = 'C:\Users\a\Downloads\'
        # A file that was downloaded two days ago and, unless told otherwise, run today.
        function Invoke-Case([string]$Name, [string]$Url, [hashtable]$Set = @{ Signature = 'Unsigned' }, [string[]]$DlRules = @(), $Run = $now, $Ctx = $live) {
            $ev = @(); if ($Run) { $ev = @(New-Ev 'Prefetch' "$dir$Name" 'Executed' $Run) }
            Invoke-Engine $Ctx (New-File "$dir$Name" $Set) $ev (New-Dl "$dir$Name" $Url $DlRules)
        }
    }
    It 'does not turn a word in a name into evidence about the site: <_>' -ForEach 'klar.exe', 'aimbot-demo.exe', 'esp-flash-tool.exe' {
        $r = Invoke-Case $_ 'https://cdn.discordapp.com/attachments/1/2/x' -DlRules 'URL_CHAT_PROGRAM'
        [int]$r.Files[0].Tier | Should -BeLessOrEqual 1
        Rules-Of $r.Files[0] | Should -Not -Contain 'ENG_FROM_FLAGGED_SITE'; Rules-Of $r.Files[0] | Should -Not -Contain 'ENG_RUN_FROM_FLAGGED'
    }
    It 'keeps <name> from <url> at Low' -ForEach @(
        @{ name = 'CheatEngine75.exe'; url = 'https://cheatengine.org/x' }, @{ name = 'CheatEngine75.exe'; url = 'https://github.com/cheat-engine/x' }
        @{ name = 'CheatEngine75.exe'; url = 'https://guidedhacking.com/x' }, @{ name = 'processhacker-2.39-setup.exe'; url = 'https://github.com/x' }
    ) {
        $r = Invoke-Case $name $url
        $r.Files[0].Tier | Should -Be 'Low'; [int]$r.Downloads[0].Tier | Should -BeLessOrEqual 1
        Rules-Of $r.Files[0] | Should -Contain 'ENG_DUAL_USE'
    }
    It 'does not excuse a dual-use name that came from a cheat seller' {
        (Invoke-Case 'cheatengine.exe' 'https://zorblax.example/x' -Ctx (New-Ctx)).Files[0].Tier | Should -Be 'High'
    }
    It 'counts only a run after the download' {
        $r = Invoke-Case 'setup.exe' 'https://zorblax.example/x' -Run $now.AddDays(-90) -Ctx (New-Ctx)
        Rules-Of $r.Files[0] | Should -Not -Contain 'ENG_RUN_FROM_FLAGGED'
        Rules-Of (Invoke-Case 'setup.exe' 'https://zorblax.example/x' -Ctx (New-Ctx)).Files[0] | Should -Contain 'ENG_RUN_FROM_FLAGGED'
    }
    It 'does not give a run on an unplugged drive to a file with the same name' {
        $e = New-Ev 'Prefetch' 'LOADER.EXE' 'Executed' $now @{ RawValue = 'LOADER.EXE'; Decoded = '\VOLUME{01d9-9C3ED0CD}\LOADER.EXE'; RunCount = 7 }
        $r = Invoke-Engine (New-Ctx) (New-File "${dir}Loader.exe" @{ Signature = 'Unsigned' }) $e (New-Dl "${dir}Loader.exe" 'https://zorblax.example/x')
        $here = $r.Files | Where-Object Path; $there = $r.Files | Where-Object { -not $_.Path }
        $here.RunCount | Should -Be 0; $here.LastRunUtc | Should -BeNullOrEmpty; Rules-Of $here | Should -Not -Contain 'ENG_RUN_FROM_FLAGGED'
        $there.RunCount | Should -Be 7; Rules-Of $there | Should -Contain 'ENG_NOT_CHECKED'
    }
    It 'caps script tweaks at 30' {
        $c = New-Ctx; $c.Rules['rules.X_.json'] = '{"rules":{"X_1":{"title":"a","weight":25,"group":"tweak"},"X_2":{"title":"b","weight":25,"group":"tweak"}}}'
        $f = (Invoke-Engine $c (New-File "${dir}tweak.bat" @{ Signature = 'Unsigned'; Rules = 'X_1', 'X_2' })).Files[0]
        $f.Score | Should -Be 35; $f.Tier | Should -Be 'Low'
    }
    It 'does not let "steam" in a name hide serious findings of an unsigned file' {
        $c = New-Ctx; $j = $cheats.Clone(); $j.allow = @(@{ name = 'Steam'; tokens = @('steam') }); $c.Rules['cheats.json'] = $j | ConvertTo-Json -Depth 6
        (Invoke-Engine $c (New-File 'C:\x\steam_helper.exe' @{ Signature = 'Unsigned'; Rules = 'T_60', 'T_30' })).Files[0].Tier | Should -Be 'High'
        (Invoke-Engine $c (New-File 'C:\x\steam_helper.exe' @{ Signature = 'Valid'; Rules = 'T_60', 'T_30' })).Files[0].Tier | Should -Be 'Low'
        (Invoke-Engine $live (New-File 'C:\x\windows.exe' @{ Signature = 'Valid'; Rules = 'FILE_SIG_FAKE_MICROSOFT', 'FILE_PROTECTOR_DROP', 'FILE_DMA_LIB' })).Files[0].Findings.RuleId | Should -Not -Contain 'ENG_ALLOWED'
    }
    It 'rates a published injector as a tool and not as a confirmed cheat' {
        $h = ($live.Rules['cheats.json'] | ConvertFrom-Json).hashes
        foreach ($x in $h) { $f = (Invoke-Engine $live (New-File 'C:\x\a.exe' @{ Sha256 = $x.sha256 })).Files[0]; $f.Tier | Should -Be 'Medium'; Rules-Of $f | Should -Contain 'ENG_HASH_TOOL' }
    }
    It 'reads every form of the documented data format' {
        $c = New-Ctx; $j = $cheats.Clone()
        $j.publishers = @('Evil Cheats Ltd'); $j.hashes = @(@{ sha1 = 'cd' * 20; name = 'Zorblax' })
        $j.versionValues = @(@{ field = 'FileDescription'; exact = 'Zorb Loader 1'; name = 'Zorblax'; definitive = $true }, @{ field = 'CompanyName'; exact = 'Film Corp'; common = $true })
        $c.Rules['cheats.json'] = $j | ConvertTo-Json -Depth 6
        $files = (New-File 'C:\x\1.exe' @{ Signature = 'Valid'; Publisher = 'Evil Cheats Ltd' }), (New-File 'C:\x\2.exe' @{ Description = 'Zorb Loader 1' }), (New-File 'C:\x\3.exe' @{ Company = 'Film Corp' }), (New-File 'C:\x\4.exe')
        $r = Invoke-Engine $c $files (New-Ev 'Amcache' 'C:\x\4.exe' 'Present' $null @{ Detail = 'x; SHA1 ' + 'cd' * 20 })
        $by = @{}; foreach ($f in $r.Files) { $by[$f.Name] = Rules-Of $f }
        $by['1.exe'] | Should -Contain 'ENG_PUBLISHER_CHEAT'; $by['2.exe'] | Should -Contain 'ENG_VERSION_KNOWN'; $by['3.exe'] | Should -Contain 'ENG_VERSION_COMMON'; $by['4.exe'] | Should -Contain 'ENG_HASH_KNOWN'
        $j.hashes = @(@{ sha512 = 'ab' * 64 }); $c.Rules['cheats.json'] = $j | ConvertTo-Json -Depth 6
        [PcCheck.Detections]::new($c.Rules).Problems -join ' ' | Should -Match 'not understood'
    }
    It 'never calls a scan complete without cheat data: <_>' -ForEach 'missing', '{}', '{"families":[]}', '{broken' {
        $c = New-Ctx; if ($_ -eq 'missing') { $null = $c.Rules.Remove('cheats.json') } else { $c.Rules['cheats.json'] = $_ }
        $r = Invoke-Engine $c (New-File 'C:\x\engineowning.exe')
        $r.Verdict.NotChecked -join ' ' | Should -Match 'known cheats'; $r.Verdict.Headline | Should -Match 'incomplete'
        ($r.Collectors | Where-Object Name -EQ 'Engine').Status | Should -Be 'partial'
    }
    It 'fills every section of the shipped cheat data' {
        $d = $live.Rules['cheats.json'] | ConvertFrom-Json
        foreach ($s in 'families', 'weakTokens', 'dualUse', 'allow', 'hashes', 'domains') { @($d.$s).Count | Should -BeGreaterThan 0 -Because $s }
        [PcCheck.Detections]::new($live.Rules).Families | Should -BeGreaterThan 50
    }
    It 'ignores <_>' -ForEach 'git-cheat-sheet.pdf', 'Manual_ESP.pdf', 'cheat-sheet.zip', 'AntiAimbot.zip' {
        (Invoke-Engine $live -Downloads (New-Dl "$dir$_" 'https://education.github.com/x')).Downloads[0].Tier | Should -Be 'Clean'
    }
    It 'counts one word once, also for a selected game' {
        $live.Game = 'Rainbow Six Siege'
        try { $f = (Invoke-Engine $live (New-File 'C:\x\injector.exe' @{ Signature = 'Unsigned' })).Files[0] } finally { $live.Game = 'None' }
        @(Rules-Of $f | Where-Object { $_ -like 'ENG_NAME*' }).Count | Should -Be 1
    }
    It 'does not report an update of a self-updating program as removed evidence' {
        $old = 'C:\Users\a\AppData\Local\Discord\app-1.0.9001\Discord.exe'
        $r = Invoke-Engine (New-Ctx) (New-File 'C:\Users\a\AppData\Local\Discord\app-1.0.9002\Discord.exe') (New-Ev 'Prefetch' $old 'Executed' $now.AddHours(-3))
        Rules-Of ($r.Files | Where-Object Path -EQ $old) | Should -Not -Contain 'ENG_DELETED_AFTER_RUN'
    }
    It 'puts the deciding finding first and explains an inherited tier' {
        $f = New-File 'C:\x\a.exe' @{ Sha256 = 'ab' * 32; Rules = 'T_30', 'T_60' }
        $r = Invoke-Engine (New-Ctx) $f (New-Ev 'USN' 'C:\x\a.exe' 'Deleted' $now)
        Rules-Of $r.Files[0] | Should -Be 'ENG_HASH_KNOWN', 'T_60', 'T_30'
        $r.Events[0].Tier | Should -Be 'Confirmed'; $r.Events[0].TierFrom | Should -Match 'because of the file: Known cheat file'
    }
    It 'keeps prefetch paths on the Windows drive when a cloned disk is attached' {
        $p = [PcCheck.PathTools]::new(); $p.AddSerial(2621362381, 'C:'); $p.AddSerial(2621362381, 'D:')
        $p.Normalize('\VOLUME{01d9-9c3ed0cd}\A\B.EXE') | Should -Be 'C:\A\B.EXE'; $p.SharedSerials.Count | Should -Be 1
        $q = [PcCheck.PathTools]::new(); $q.AddSerial(1, 'E:'); $q.AddSerial(1, 'F:'); $q.Normalize('\VOLUME{01d9-00000001}\A.EXE') | Should -BeNullOrEmpty
    }
}

Describe 'The shipped data' {
    BeforeAll {
        $script:real = [PcCheck.ScanContext]::new(); $real.IsAdmin = $true
        foreach ($f in Get-ChildItem "$root/src/rules/*.json") { $real.Rules[$f.Name] = [IO.File]::ReadAllText($f.FullName) }
    }
    It 'loads without problems' {
        $d = [PcCheck.Detections]::new($real.Rules)
        $d.Problems -join '; ' | Should -BeNullOrEmpty
        $d.TrustedPublishers.Contains('Valve Corp.') | Should -BeTrue
        foreach ($r in $d.Rules.Values) {
            $r.Group | Should -BeIn 'identity', 'name', 'origin', 'structure', 'behaviour', 'location', 'trust', 'device', 'tamper', 'tweak'
            $r.Explain.Length | Should -BeGreaterThan 20 -Because $r.Id
        }
    }
    It 'defines every ENG_ rule the engine uses, and uses every one it defines' {
        $used = [regex]::Matches([IO.File]::ReadAllText("$root/src/native/50-Engine.cs"), '"(ENG_[A-Z_]+)"') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
        $defined = ([IO.File]::ReadAllText("$root/src/rules/rules.ENG_.json") | ConvertFrom-Json).rules.PSObject.Properties.Name | Sort-Object
        $used -join ' ' | Should -Be ($defined -join ' ')
    }
    It 'rates <name> as <tier>' -ForEach @(
        @{ name = 'response.exe'; tier = 'Clean' }, @{ name = 'esp32-flasher.exe'; tier = 'Clean' }, @{ name = 'GameLauncher.exe'; tier = 'Clean' }, @{ name = 'EasyAntiCheat_Setup.exe'; tier = 'Clean' }
        @{ name = 'aimware.exe'; tier = 'Low' }, @{ name = 'Engine-Owning_v4.exe'; tier = 'Low' }, @{ name = 'cheatengine-x86_64.exe'; tier = 'Low' }
        @{ name = 'Steam.exe'; tier = 'Clean' }, @{ name = 'Discord Loader.exe'; tier = 'Clean' }
    ) { (Invoke-Engine $real (New-File "C:\x\$name" @{ Signature = 'Unsigned' })).Files[0].Tier | Should -Be $tier }
    It 'has no Low rating for the names of ordinary Windows files' {
        $names = 'svchost explorer notepad regedit cmd conhost dllhost rundll32 taskmgr mmc spoolsv lsass services winlogon wininit csrss smss sihost ctfmon SearchIndexer MsMpEng SecurityHealthService WUDFHost msiexec setup unins000 vcredist_x64 node python git chrome firefox steamwebhelper GameOverlayUI EpicWebHelper RiotClientServices vgc BEService EasyAntiCheat_EOS'.Split(' ')
        $r = Invoke-Engine $real ($names | ForEach-Object { New-File "C:\x\$_.exe" @{ Signature = 'Unsigned' } })
        ($r.Files | Where-Object Tier -NE 'Clean' | ForEach-Object Name) -join ' ' | Should -BeNullOrEmpty
    }
}

Describe 'Order and verdict' {
    It 'does not call a check complete when a part of it was stopped at its time limit' {
        $results = foreach ($n in $every) { [PcCheck.CollectorResult]::new($n) }
        $results[0].Status = 'partial'; $results[0].CutShort = $true
        $v = [PcCheck.Engine]::Build((New-Ctx), [PcCheck.CollectorResult[]]$results, [PcCheck.ReportMeta]::new()).Verdict
        $v.NotChecked -join ';' | Should -Be 'some of the program files on the disks (stopped at the time limit)'
        $v.Headline | Should -Match 'incomplete'
    }
    It 'sorts by tier, then name, then path' {
        $r = Invoke-Engine (New-Ctx) (New-File 'C:\b\b.exe'), (New-File 'C:\z\A.exe'), (New-File 'C:\a\a.exe'), (New-File 'C:\q\z.exe' @{ Rules = 'T_30' }), (New-File 'C:\q\y.exe' @{ Rules = 'T_DEF' })
        ($r.Files | ForEach-Object Path) -join ' ' | Should -Be 'C:\q\y.exe C:\q\z.exe C:\a\a.exe C:\z\A.exe C:\b\b.exe'
        $r.FileCounts -join ',' | Should -Be '3,1,0,0,1'
    }
    It 'never says cheater, clean or safe' {
        foreach ($rules in @(), @('T_30'), @('T_60'), @('T_60', 'T_30'), @('T_DEF')) {
            $v = (Invoke-Engine (New-Ctx) (New-File 'C:\x\a.exe' @{ Rules = $rules })).Verdict
            ($v.Headline + ' ' + ($v.Reasons -join ' ')) | Should -Not -Match '(?i)cheater|\bclean\b|\bsafe\b'
        }
    }
    It 'says what was not checked when <name> is <state>' -ForEach @{ name = 'Files'; state = 'failed' }, @{ name = 'Browsers'; state = 'skipped' }, @{ name = 'Devices'; state = 'failed' } {
        $v = (Invoke-Engine (New-Ctx) -Status @{ $name = $state }).Verdict
        $v.Headline | Should -Match 'incomplete'; $v.NotChecked.Count | Should -Be 1; $v.Reasons -join ' ' | Should -Match 'Not checked: '
    }
    It 'claims nothing when no collector ran' { [PcCheck.Engine]::Build((New-Ctx), [PcCheck.CollectorResult[]]@(), $null).Verdict.NotChecked.Count | Should -Be 6 }
    It 'mentions partial collectors' { (Invoke-Engine (New-Ctx) -Status @{ Events = 'partial' }).Verdict.Reasons -join ' ' | Should -Match 'Only partly read: Windows event logs' }
}

Describe 'Report' {
    BeforeAll {
        $script:nasty = 'a"\/</script><!--' + [char]0 + [char]7 + "`t`r`n" + [char]0x7f + [char]0x85 + [char]0x2028 + [char]0xD800 + 'x' + [char]0xDC00 + [char]0xD83D + [char]0xDE00 + [char]0x4e2d + [char]0xFFFF + [char]0x202e
        $d = [PcCheck.DeviceRecord]::new(); $d.Name = $nasty; $d.Set('k', $nasty)
        $f = New-File 'C:\x\a.exe' @{ Description = $nasty; Publisher = 'P'; CreatedUtc = [datetime]::new(1970, 1, 2, 0, 0, 0, [DateTimeKind]::Utc); Signature = 'Valid' }
        $ev = (New-Ev 'Prefetch' 'C:\x\a.exe' 'Executed' $now @{ RunCount = 2; Location = 'A.pf' }), (New-Ev 'UserAssist' 'C:\x\a.exe' 'Executed' $now @{ RawValue = $nasty; Decoded = 'q' }), (New-Ev 'Event4688' 'C:\x\a.exe' 'Executed' $now)
        $script:rep = Invoke-Engine (New-Ctx) $f, (New-File 'D:\root.exe') $ev (New-Dl 'C:\x\a.exe' 'https://e.example/') $d
        $rep.Tables.Add([PcCheck.DataTableResult]@{ Id = 't'; Tab = 'system'; Title = 'T' }); $rep.Tables[0].Columns.Add('c'); $rep.Tables[0].Rows.Add([string[]]($nasty))
        $rep.Facts.Add([PcCheck.SystemFact]::new('OS', 'n', 'v', 'good', $null))
        $script:doc = [Text.Json.JsonDocument]::Parse((Get-Json $rep)).RootElement
    }
    It 'has every key of the contract' {
        (@($doc.EnumerateObject().Name) | Sort-Object) -join ' ' | Should -Be 'collectors counts devices dirs downloads events facts files meta prefetch pubs registry rules schema tables'
        @($doc.GetProperty('meta').EnumerateObject().Name) -join ' ' | Should -Be 'tool version scanId computer user game os started finished admin tzOffsetMin verdict'
        @($doc.GetProperty('meta').GetProperty('verdict').EnumerateObject().Name) -join ' ' | Should -Be 'tier headline reasons notChecked'
        @($doc.GetProperty('devices')[0].EnumerateObject().Name) -join ' ' | Should -Be 'name id bus class vendor status present driver lastSeen tier score props findings'
        @($doc.GetProperty('downloads')[0].EnumerateObject().Name) -join ' ' | Should -Be 'browser profile user target url referrer tab time bytes state chain tier score findings'
        @($doc.GetProperty('prefetch')[0].EnumerateObject().Name) -join ' ' | Should -Be 'name path runs times file detail tier tierFrom'
        @($doc.GetProperty('registry')[0].EnumerateObject().Name) -join ' ' | Should -Be 'source location raw decoded path time kind runs user detail tier tierFrom'
        @($doc.GetProperty('events')[0].EnumerateObject().Name) -join ' ' | Should -Be 'source path time kind user detail tier tierFrom findings'
        @($doc.GetProperty('facts')[0].EnumerateObject().Name) -join ' ' | Should -Be 'group name value state detail tier score findings'
        @($doc.GetProperty('tables')[0].EnumerateObject().Name) -join ' ' | Should -Be 'id tab title note columns rows'
    }
    It 'gives each file row one value per column' {
        $cols = @($doc.GetProperty('files').GetProperty('cols').EnumerateArray() | ForEach-Object { $_.GetString() })
        $row = $doc.GetProperty('files').GetProperty('rows')[0]
        $row.GetArrayLength() | Should -Be $cols.Count
        $row[$cols.IndexOf('created')].GetInt64() | Should -Be 86400000
        $row[$cols.IndexOf('modified')].ValueKind | Should -Be 'Null'
        $doc.GetProperty('dirs')[$row[$cols.IndexOf('dir')].GetInt32()].GetString() | Should -Be 'C:\x'
        $doc.GetProperty('pubs')[$row[$cols.IndexOf('pub')].GetInt32()].GetString() | Should -Be 'P'
        $row[$cols.IndexOf('evidence')].GetArrayLength() | Should -Be 4
        $doc.GetProperty('files').GetProperty('rows')[1][$cols.IndexOf('pub')].GetInt32() | Should -Be -1
        $doc.GetProperty('dirs')[1].GetString() | Should -Be 'D:\'
    }
    It 'escapes hostile text without changing it' {
        $raw = Get-Json $rep
        $raw | Should -Not -Match '[\x00-\x1f\x7f-\x9f\u2028\u2029\uffff]'
        $raw.Contains('\ud800x\udc00') | Should -BeTrue
        $sb = [Text.StringBuilder]::new(); $w = [IO.StringWriter]::new($sb); $j = [PcCheck.ReportJson]::new($w); $j.Text($nasty)
        [PcCheck.EngineJson]::Parse($sb.ToString()) | Should -BeExactly $nasty
    }
    It 'puts the compressed payload into the page' {
        $ms = [IO.MemoryStream]::new(); [PcCheck.ReportWriter]::Write($rep, '<a>__PAYLOAD__</a>', $ms)
        $page = [Text.Encoding]::UTF8.GetString($ms.ToArray())
        $page | Should -Match '^<a>[A-Za-z0-9+/]+=*</a>$'
        $gz = [IO.Compression.GZipStream]::new([IO.MemoryStream]::new([Convert]::FromBase64String($page.Substring(3, $page.Length - 7))), [IO.Compression.CompressionMode]::Decompress)
        [IO.StreamReader]::new($gz).ReadToEnd() | Should -BeExactly (Get-Json $rep)
    }
    It 'rejects a template without exactly one marker' {
        { [PcCheck.ReportWriter]::CheckTemplate('x') } | Should -Throw '*no __PAYLOAD__*'
        { [PcCheck.ReportWriter]::CheckTemplate('__PAYLOAD____PAYLOAD__') } | Should -Throw '*more than once*'
    }
    It 'never replaces an existing file' {
        $p = Join-Path $TestDrive 'r.html'; [PcCheck.ReportWriter]::Save($rep, '__PAYLOAD__', $p)
        { [PcCheck.ReportWriter]::Save($rep, '__PAYLOAD__', $p) } | Should -Throw
        (Get-Item $p).Length | Should -BeGreaterThan 100
    }
    It 'limits the evidence of one file and says so' {
        $r = Invoke-Engine (New-Ctx) (New-File 'C:\x\a.exe') (1..150 | ForEach-Object { New-Ev 'Event4688' 'C:\x\a.exe' 'Executed' $now.AddMinutes(-$_) })
        Get-Json $r | Should -Match '50 older entries are not repeated here'
    }
}

Describe 'Size' {
    It 'handles 400000 files in seconds' {
        Add-Type -TypeDefinition @'
public static class BigScan { public static PcCheck.CollectorResult Make(int n) {
  var r = new PcCheck.CollectorResult("Files"); var rnd = new System.Random(1); string[] words = { "Setup", "core", "Update", "lib", "ui", "Net", "helper", "x64", "Runtime", "app" };
  for (int i = 0; i < n; i++) { string name = words[rnd.Next(10)] + words[rnd.Next(10)] + "-" + i + ".dll";
    r.Files.Add(new PcCheck.FileRecord { Path = "C:\\Program Files\\Vendor" + (i / 200) + "\\bin\\" + words[rnd.Next(10)] + "\\" + name, Name = name, Ext = ".dll", Exists = true, Size = i, Product = "Product " + (i / 50), Company = "Company " + (i / 500),
      Description = "Description " + i, FileVersion = "1.0." + i % 5000, Signature = i % 3 == 0 ? PcCheck.SigState.Unsigned : PcCheck.SigState.Valid, Publisher = "Publisher " + i % 300, CreatedUtc = System.DateTime.UtcNow, ModifiedUtc = System.DateTime.UtcNow }); }
  return r; } }
'@ -ReferencedAssemblies ([PcCheck.ScanContext].Assembly.Location), 'System.Runtime', 'System.Collections' -ErrorAction Stop
        $big = [BigScan]::Make(400000)
        $w = [Diagnostics.Stopwatch]::StartNew()
        $r = [PcCheck.Engine]::Build((New-Ctx), [PcCheck.CollectorResult[]]@($big), $null)
        $engine = $w.Elapsed.TotalSeconds
        $p = Join-Path $TestDrive 'big.html'; [PcCheck.ReportWriter]::Save($r, '__PAYLOAD__', $p)
        Write-Host ("      400k files: engine {0:n1} s, report {1:n1} s, {2:n1} MB, {3:n0} MB working set" -f $engine, ($w.Elapsed.TotalSeconds - $engine), ((Get-Item $p).Length / 1MB), ([Diagnostics.Process]::GetCurrentProcess().WorkingSet64 / 1MB))
        $r.Files.Count | Should -Be 400000
        $w.Elapsed.TotalSeconds | Should -BeLessThan 45
    }
}
