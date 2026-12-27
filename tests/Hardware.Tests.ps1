# Runs on any platform: every fixture is built here. Invoke-Pester tests/Hardware.Tests.ps1
BeforeAll {
    $root = Split-Path $PSScriptRoot -Parent
    $src = '00-Common.cs', '40-SystemSecurity.cs', '41-PciDevices.cs' | ForEach-Object { [IO.File]::ReadAllText("$root/src/native/$_") }
    Add-Type -TypeDefinition ($src -join "`n") -IgnoreWarnings -WarningAction SilentlyContinue
    $json = [IO.File]::ReadAllText("$root/src/rules/pci.json")
    $data = [PcCheck.PciData]::new($json)
    $now = [DateTime]::new(2026, 12, 27, 12, 0, 0, [DateTimeKind]::Utc)
    $boot = $now.AddHours(-10)

    function Set-Le([byte[]]$b, [int]$at, [uint64]$v, [int]$n) { for ($i = 0; $i -lt $n; $i++) { $b[$at + $i] = [byte](($v -shr (8 * $i)) -band 255) } }
    function Set-Sum([byte[]]$b, [int]$from, [int]$len, [int]$at) { $b[$at] = 0; $s = 0; for ($i = $from; $i -lt $from + $len; $i++) { $s += $b[$i] }; $b[$at] = [byte]((256 - $s % 256) % 256) }

    function New-Acpi([string]$sig, [int]$len, [scriptblock]$fill) {
        $b = [byte[]]::new($len); [Text.Encoding]::ASCII.GetBytes($sig).CopyTo($b, 0); Set-Le $b 4 $len 4
        & $fill $b; Set-Sum $b 0 $len 9; , $b
    }
    function New-Device([string]$id, [hashtable]$p = @{}, [bool]$present = $true, [int]$problem = 0) {
        $d = [PcCheck.RawDevice]::new(); $d.InstanceId = $id; $d.Present = $present; if ($present) { $d.Problem = $problem }
        foreach ($k in $p.Keys) { if ($p[$k] -is [int]) { $d.P[$k] = [uint32]$p[$k] } else { $d.P[$k] = $p[$k] } }
        $d
    }
    $g = [Guid]'11111111-2222-3333-4444-555555555555'
    function New-Nic([string]$id, [hashtable]$p = @{}, [int]$problem = 0) {
        $all = @{ Class = 'Net'; Service = 'nic'; BaseClass = 2; SubClass = 0; ProgIf = 0; FriendlyName = 'NIC' }; foreach ($k in $p.Keys) { $all[$k] = $p[$k] }
        $d = New-Device $id $all $true $problem; $d.NetGuid = $g; $d
    }
    function New-If([string]$mac = '04-42-1A-12-34-56', [string]$perm = $mac, [bool]$up = $true, [uint64]$in = 5000, [uint64]$out = 5000, [int]$type = 6) {
        $i = [PcCheck.IfRow]::new(); $i.Guid = $g; $i.Alias = 'Ethernet'; $i.Description = 'x'; $i.Type = $type; $i.Oper = if ($up) { 1 } else { 2 }; $i.Media = if ($up) { 1 } else { 2 }; $i.Admin = 1
        $i.Mac = [byte[]]($mac -split '-' | ForEach-Object { [Convert]::ToByte($_, 16) }); $i.Permanent = [byte[]]($perm -split '-' | ForEach-Object { [Convert]::ToByte($_, 16) })
        $i.InBytes = $in; $i.OutBytes = $out; $i.Speed = 1000000000; $i
    }
    function Test-Devices($devices, $ifs = @(), [bool]$vm = $false) {
        $l = [Collections.Generic.List[PcCheck.RawDevice]]::new(); foreach ($d in @($devices)) { $l.Add($d) }
        $n = [Collections.Generic.List[PcCheck.IfRow]]::new(); foreach ($i in @($ifs)) { $n.Add($i) }
        , [PcCheck.DeviceRules]::Evaluate($l, $n, $data, $boot, $now, $vm)
    }
    function Get-Ids($record) { @($record.Findings | ForEach-Object RuleId) -join ',' }
    function New-Edid([string]$maker = 'DEL', [int]$product = 0x40F4, [uint32]$serial = 12345, [string]$name = 'DELL U2720Q', [int]$week = 10, [int]$year = 2020) {
        $b = [byte[]]::new(128); 1..6 | ForEach-Object { $b[$_] = 255 }
        $v = (([int]$maker[0] - 64) -shl 10) -bor (([int]$maker[1] - 64) -shl 5) -bor ([int]$maker[2] - 64); $b[8] = $v -shr 8; $b[9] = $v -band 255
        Set-Le $b 10 $product 2; Set-Le $b 12 $serial 4; $b[16] = $week; $b[17] = $year - 1990; $b[18] = 1; $b[19] = 4
        $b[54] = 1; $b[56] = 0; $b[58] = 0xF0; $b[59] = 0x70; $b[61] = 0x80                 # 3840 x 2160
        $b[75] = 0xFC; [Text.Encoding]::ASCII.GetBytes(($name + "`n").PadRight(13).Substring(0, 13)).CopyTo($b, 77)
        Set-Sum $b 0 128 127; , $b
    }
    function New-Monitor([byte[]]$edid, [string]$id = 'DISPLAY\DEL40F4\5&1&0&UID1', [bool]$present = $true) { $d = New-Device $id @{ Class = 'Monitor' } $present; $d.Edid = $edid; $d }
}

Describe 'JSON reader' {
    It 'reads nested values and escapes' {
        $o = [PcCheck.HwJson]::Parse('{"a":[1,-2.5e1,true,null],"b":{"c":"x\u0041\n\"\\"}}')
        $o['a'][1] | Should -Be (-25); $o['a'][2] | Should -BeTrue; $o['a'][3] | Should -BeNullOrEmpty; $o['b']['c'] | Should -Be "xA`n`"\"
    }
    It 'rejects damaged text: <_>' -ForEach '{"a":1', '[1,]', '{"a" 1}', '"x', '"\u00g0"', '1 2', '', '"\q"' { { [PcCheck.HwJson]::Parse($_) } | Should -Throw }
    It 'stops at deep nesting' { { [PcCheck.HwJson]::Parse('[' * 5000) } | Should -Throw '*nested too deep*' }
}

Describe 'Rule files' {
    It 'defines every rule the code emits, once, and only one is definitive' {
        $code = ((40, 41 | ForEach-Object { Get-Content -Raw (Get-ChildItem "$root/src/native/$_-*.cs") }) -join "`n")
        $used = [regex]::Matches($code, '"((?:SYS|DEV)_[A-Z0-9_]+)"') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
        $rules = @{}; foreach ($f in 'SYS_', 'DEV_') { (Get-Content -Raw "$root/src/rules/rules.$f.json" | ConvertFrom-Json).rules.PSObject.Properties | ForEach-Object { $rules[$_.Name] = $_.Value } }
        @($rules.Keys | Sort-Object) | Should -Be @($used)
        @($rules.Keys | Where-Object { $rules[$_].definitive }) | Should -Be @('DEV_PCILEECH_DEFAULT')
        foreach ($r in $rules.Values) { $r.title | Should -Not -BeNullOrEmpty; $r.explain | Should -Not -BeNullOrEmpty; $r.group | Should -BeIn 'device', 'tamper' }
    }
    It 'keeps all owned files ASCII and pci.json under 400 KB' {
        (Get-Item "$root/src/rules/pci.json").Length | Should -BeLessThan 400000
        foreach ($f in 'src/native/40-SystemSecurity.cs', 'src/native/41-PciDevices.cs', 'src/rules/pci.json', 'src/rules/rules.SYS_.json', 'src/rules/rules.DEV_.json', 'src/collectors/System.ps1', 'src/collectors/Devices.ps1', 'src/collectors/Network.ps1', 'src/collectors/Games.ps1') {
            @([IO.File]::ReadAllBytes("$root/$f") | Where-Object { $_ -gt 127 }).Count | Should -Be 0 -Because $f
        }
    }
    It 'leaves prefetch, SysMain and BAM to the artifact scanners' {
        $code = [IO.File]::ReadAllText("$root/src/native/40-SystemSecurity.cs")
        foreach ($word in 'EnablePrefetcher', '"SysMain"', '"bam"', 'SYS_PREFETCH_OFF', 'SYS_BAM_OFF') { $code.Contains($word) | Should -BeFalse -Because $word }
        $rules = [IO.File]::ReadAllText("$root/src/rules/rules.SYS_.json"); $rules | Should -Not -Match 'PREFETCH_OFF|BAM_OFF'
    }
    It 'looks up names' {
        $data.Vendor('8086') | Should -Be 'Intel'; $data.Device('8086', '1533') | Should -BeLike 'I210*'; $data.Device('8086', 'zzzz') | Should -BeNullOrEmpty
        $data.Pnp('BNQ') | Should -Be 'BenQ'; $data.ExpectedClass('8086', '2723') | Should -Be '0280'
    }
    It 'has a class table that its own name patterns agree with' {
        foreach ($c in ($json | ConvertFrom-Json).expectedClass.PSObject.Properties) { foreach ($v in $c.Value.PSObject.Properties) { foreach ($d in $v.Value -split ' ') {
            $n = $data.Device($v.Name, $d); if ($n) { $data.NameContradicts($n, $c.Name.Substring(0, 2)) | Should -BeNullOrEmpty -Because "$($v.Name):$d $n" } } } }
    }
    It 'loads the abused driver list' {
        $h = [Collections.Generic.Dictionary[string, PcCheck.KnownDriver]]::new(); $n = [Collections.Generic.Dictionary[string, PcCheck.KnownDriver]]::new([StringComparer]::OrdinalIgnoreCase)
        [PcCheck.SystemSecurity]::LoadKnownDrivers($json, $h, $n)
        $h['4429f32db1cc70567919d7d47b844a91cf1329a6cd116f582305f3b7b60cd60b'].Mapper | Should -BeTrue
        $n['GDRV.sys'].Mapper | Should -BeTrue; $n['rtcore64.sys'].Mapper | Should -BeFalse
        @($h.Keys | Where-Object { $_ -notmatch '^[0-9a-f]{64}$' }).Count | Should -Be 0
    }
}

Describe 'Firmware tables' {
    It 'reads DMAR flags and units' {
        $t = New-Acpi 'DMAR' 80 { param($b) $b[36] = 38; $b[37] = 5; Set-Le $b 48 0 2; Set-Le $b 50 16 2; Set-Le $b 64 1 2; Set-Le $b 66 16 2 }
        $i = [PcCheck.SystemSecurity]::ParseDmar($t); $i.Valid | Should -BeTrue; $i.OptIn | Should -BeTrue; $i.InterruptRemapping | Should -BeTrue; $i.Units | Should -Be 1; $i.AddressWidth | Should -Be 39
        $f = [PcCheck.SystemSecurity]::IommuFact($i, $true, $null, $false, 'Intel'); $f.State | Should -Be 'good'; $f.Name | Should -Be 'IOMMU (VT-d)'; $f.Findings.Count | Should -Be 0
    }
    It 'reads the IVRS opt-in and counts an IOMMU listed in two formats once' {
        $t = New-Acpi 'IVRS' 96 { param($b) Set-Le $b 36 3 4; foreach ($p in @(48, 0x10), @(72, 0x11)) { $b[$p[0]] = $p[1]; Set-Le $b ($p[0] + 2) 24 2; Set-Le $b ($p[0] + 4) 2 2 } }
        $i = [PcCheck.SystemSecurity]::ParseIvrs($t); $i.OptIn | Should -BeTrue; $i.Units | Should -Be 1
    }
    It 'survives zero-length structures, truncation and wrong checksums' {
        $t = New-Acpi 'DMAR' 64 { param($b) $b[48] = 0 }; [PcCheck.SystemSecurity]::ParseDmar($t).Units | Should -Be 0
        $t[60] = 9; [PcCheck.SystemSecurity]::ParseDmar($t).Valid | Should -BeFalse
        foreach ($n in 0, 3, 47, 63) { [PcCheck.SystemSecurity]::ParseDmar([byte[]]::new($n)).Valid | Should -BeFalse }
        [PcCheck.SystemSecurity]::ParseDmar($null).Valid | Should -BeFalse
    }
    It 'never says off when it could not look' {
        [PcCheck.SystemSecurity]::IommuFact($null, $false, 'error 5', $false, 'AMD').State | Should -Be 'unknown'
        [PcCheck.SystemSecurity]::IommuFact($null, $true, $null, $true, 'AMD').State | Should -Be 'unknown'
        [PcCheck.SystemSecurity]::IommuFact($null, $true, $null, $false, 'AMD').Findings[0].RuleId | Should -Be 'SYS_IOMMU_OFF'
        [PcCheck.SystemSecurity]::KernelDmaFact($null, -1073741821).State | Should -Be 'unknown'
    }
    It 'reads Secure Boot with the registry as fallback' {
        [PcCheck.SystemSecurity]::SecureBootFact([byte[]](1, 1), $null, $false).Value | Should -Be 'On'
        [PcCheck.SystemSecurity]::SecureBootFact([byte[]](0, 1), '1', $false).State | Should -Be 'warn'
        [PcCheck.SystemSecurity]::SecureBootFact($null, '1', $false).State | Should -Be 'good'
        [PcCheck.SystemSecurity]::SecureBootFact($null, $null, $false).State | Should -Be 'unknown'
    }
}

Describe 'Security facts' {
    It 'virtualization: <vendor> hypervisor=<hv> firmware=<fw> vm=<vm> gives <name> <value>' -ForEach @(
        @{ vendor = 'AMD'; hv = $true; fw = $false; vm = $false; name = 'SVM (AMD-V)'; value = 'On' }
        @{ vendor = 'Intel'; hv = $false; fw = $true; vm = $false; name = 'VT-x'; value = 'On' }
        @{ vendor = 'Intel'; hv = $false; fw = $false; vm = $false; name = 'VT-x'; value = 'Off' }
        @{ vendor = 'Intel'; hv = $null; fw = $false; vm = $false; name = 'VT-x'; value = 'Unknown' }
        @{ vendor = 'AMD'; hv = $true; fw = $false; vm = $true; name = 'SVM (AMD-V)'; value = 'Unknown' }
    ) { $f = [PcCheck.SystemSecurity]::VirtualizationFact($vendor, $hv, $fw, $vm); $f.Name | Should -Be $name; $f.Value | Should -Be $value }

    It 'separates HVCI configured from running and decodes services' {
        $r = [PcCheck.CollectorResult]::new('x')
        [PcCheck.SystemSecurity]::DeviceGuardFacts($r, @{ VirtualizationBasedSecurityStatus = [uint32]2; SecurityServicesConfigured = [uint32[]](1, 2); SecurityServicesRunning = [uint32[]](1, 7, 9); AvailableSecurityProperties = [uint32[]](1, 3) }, [uint32]1, 0)
        $h = $r.Facts | Where-Object Name -eq 'Memory Integrity (HVCI)'; $h.Value | Should -Be 'Turned on but not running'; $h.State | Should -Be 'warn'
        ($r.Facts | Where-Object Name -eq 'VBS services').Value | Should -Be 'Running: Credential Guard, Hypervisor-Enforced Paging Translation, unknown service 9'
        ($r.Facts | Where-Object Name -eq 'Virtualization-based security').Detail | Should -BeLike '*DMA protection*'
    }
    It 'flags test signing and missing enforcement' {
        $r = [PcCheck.CollectorResult]::new('x'); [PcCheck.SystemSecurity]::DeviceGuardFacts($r, $null, [uint32]2, 0)
        (@($r.Facts.Findings.RuleId) | Sort-Object) -join ',' | Should -Be 'SYS_DSE_OFF,SYS_TESTSIGNING'
        ($r.Facts | Where-Object Name -eq 'Virtualization-based security').State | Should -Be 'unknown'
    }
    It 'does not call an unset blocklist off' {
        [PcCheck.SystemSecurity]::BlocklistFact($null, $false, 19045).State | Should -Be 'unknown'
        [PcCheck.SystemSecurity]::BlocklistFact('0', $true, 22631).Findings.Count | Should -Be 0
        [PcCheck.SystemSecurity]::BlocklistFact('0', $false, 22631).Findings[0].RuleId | Should -Be 'SYS_BLOCKLIST_OFF'
    }
    It 'reports Defender exclusions, and hides nothing it could not read' {
        $bag = [PcCheck.WmiBag]::new(); $bag.Add('MSFT_MpComputerStatus', @{ RealTimeProtectionEnabled = $false; IsTamperProtected = $true })
        $bag.Add('MSFT_MpPreference', @{ ExclusionPath = [string[]]('C:\', 'D:\Games\X'); ThreatIDDefaultAction_Ids = [long[]](5, 6); ThreatIDDefaultAction_Actions = [byte[]](6, 2) })
        $r = [PcCheck.CollectorResult]::new('x'); [PcCheck.SystemSecurity]::Defender($r, $bag, $true)
        (@($r.Facts.Findings.RuleId) | Sort-Object) -join ',' | Should -Be 'SYS_DEFENDER_ALLOWED_THREAT,SYS_DEFENDER_BROAD_EXCLUSION,SYS_DEFENDER_EXCLUSION,SYS_DEFENDER_OFF'
        $r.Tables[0].Rows.Count | Should -Be 2
        $r = [PcCheck.CollectorResult]::new('x'); [PcCheck.SystemSecurity]::Defender($r, $bag, $false); ($r.Facts | Where-Object Name -eq 'Defender exclusions').State | Should -Be 'unknown'
        $bag.Add('AntiVirusProduct', @{ displayName = 'Other AV' })
        $r = [PcCheck.CollectorResult]::new('x'); [PcCheck.SystemSecurity]::Defender($r, $bag, $true); @($r.Facts.Findings.RuleId) | Should -Not -Contain 'SYS_DEFENDER_OFF'
    }
    It 'treats a Defender service that is not running as a state of the PC, and reads exclusions from the registry' {
        $msg = 'Operation failed with the following error: 0x800106ba'
        $bag = [PcCheck.WmiBag]::new(); $bag.Fail('MSFT_MpComputerStatus', $msg); $bag.Fail('MSFT_MpPreference', $msg)
        $reg = @{ ExclusionPath = [string[]]('D:\Games\X'); ThreatIDDefaultAction_Ids = [string[]]('5'); ThreatIDDefaultAction_Actions = [string[]]('6') }
        $r = [PcCheck.CollectorResult]::new('x'); [PcCheck.SystemSecurity]::Defender($r, $bag, $true, $reg)
        ($r.Facts | Where-Object Name -eq 'Defender real-time protection').Value | Should -Be 'Off'
        (@($r.Facts.Findings.RuleId) | Sort-Object) -join ',' | Should -Be 'SYS_DEFENDER_ALLOWED_THREAT,SYS_DEFENDER_EXCLUSION,SYS_DEFENDER_OFF'
        $r.Errors.Count | Should -Be 0
        $bag.Add('AntiVirusProduct', @{ displayName = 'Other AV' })
        $r = [PcCheck.CollectorResult]::new('x'); [PcCheck.SystemSecurity]::Defender($r, $bag, $true, $reg)
        @($r.Facts.Findings.RuleId) | Should -Not -Contain 'SYS_DEFENDER_OFF'
        ($r.Facts | Where-Object Name -eq 'Defender real-time protection').Detail | Should -Match 'Other AV'
        $r = [PcCheck.CollectorResult]::new('x'); [PcCheck.SystemSecurity]::Defender($r, $bag, $true, $null)
        ($r.Facts | Where-Object Name -eq 'Defender exclusions').State | Should -Be 'unknown'
        $r.Errors -join ' ' | Should -Match 'registry could not be read'
    }
    It 'does not claim there is no antivirus when the list of them could not be read' {
        $bag = [PcCheck.WmiBag]::new(); $bag.Fail('AntiVirusProduct', 'Invalid namespace'); $bag.Fail('MSFT_MpPreference', 'error 0x800106BA')
        $r = [PcCheck.CollectorResult]::new('x'); [PcCheck.SystemSecurity]::Defender($r, $bag, $false, $null)
        @($r.Facts.Findings.RuleId) | Should -Not -Contain 'SYS_DEFENDER_OFF'
    }
    It 'lists other WMI failures as errors, but not a stopped Defender' {
        $bag = [PcCheck.WmiBag]::new(); $bag.Fail('MSFT_MpPreference', 'error 0x800106ba'); $bag.Fail('MSFT_MpComputerStatus', 'Access denied'); $bag.Fail('Win32_Tpm', 'error 0x800106ba')
        $errors = [PcCheck.SystemSecurity]::Run([PcCheck.ScanContext]::new(), $bag).Errors -join ' | '
        $errors | Should -Not -Match 'WMI MSFT_MpPreference'
        $errors | Should -Match 'WMI MSFT_MpComputerStatus'; $errors | Should -Match 'WMI Win32_Tpm'
    }
    It 'broad exclusion <kind> <value>: <broad>' -ForEach @(
        @{ kind = 'Path'; value = 'C:\Users\bob\Downloads\'; broad = $true }, @{ kind = 'Path'; value = 'C:\Users\*'; broad = $true }, @{ kind = 'Path'; value = 'C:\Program Files\Steam'; broad = $false }
        @{ kind = 'Extension'; value = '.exe'; broad = $true }, @{ kind = 'Extension'; value = 'log'; broad = $false }, @{ kind = 'Process'; value = 'C:\'; broad = $false }
    ) { [PcCheck.SystemSecurity]::IsBroadExclusion($kind, $value) | Should -Be $broad }
    It 'reads boot options and the install date' {
        [PcCheck.SystemSecurity]::StartOptionsFact(' NOEXECUTE=OPTIN  TESTSIGNING').State | Should -Be 'warn'; [PcCheck.SystemSecurity]::StartOptionsFact(' NOEXECUTE=OPTIN').State | Should -Be 'info'
        [PcCheck.SystemSecurity]::InstallFact($now.AddDays(-1), $now).Findings.Count | Should -Be 1; [PcCheck.SystemSecurity]::InstallFact($now.AddDays(-9), $now).Findings.Count | Should -Be 0; [PcCheck.SystemSecurity]::InstallFact($null, $now).State | Should -Be 'unknown'
        [PcCheck.SystemSecurity]::DebugFact([byte[]](1, 0), 0).Findings.Count | Should -Be 1; [PcCheck.SystemSecurity]::DebugFact([byte[]](0, 1), 0).State | Should -Be 'good'
    }
    It 'recognises virtual machines but not Surface or a Hyper-V host' {
        [PcCheck.SystemSecurity]::IsVirtualMachine('Microsoft Corporation', 'Virtual Machine') | Should -BeTrue; [PcCheck.SystemSecurity]::IsVirtualMachine('VMware, Inc.', 'VMware7,1') | Should -BeTrue
        [PcCheck.SystemSecurity]::IsVirtualMachine('Microsoft Corporation', 'Surface Pro 9') | Should -BeFalse; [PcCheck.SystemSecurity]::IsVirtualMachine('ASUS', 'PRIME') | Should -BeFalse
    }
    It 'parses the loaded driver list and resolves its paths' {
        $b = [byte[]]::new(8 + 2 * 296); Set-Le $b 0 50 4
        [Text.Encoding]::ASCII.GetBytes('\SystemRoot\System32\drivers\a.sys').CopyTo($b, 48); [Text.Encoding]::ASCII.GetBytes('\??\C:\Users\b\AppData\Local\Temp\x.sys').CopyTo($b, 344)
        $m = [PcCheck.SystemSecurity]::ParseModules($b); $m.Count | Should -Be 2
        $p = [PcCheck.PathTools]::new(); [PcCheck.SystemSecurity]::DriverPath($p, $m[0]) | Should -Be 'C:\Windows\System32\drivers\a.sys'
        [PcCheck.SystemSecurity]::DriverPath($p, '\Windows\System32\hal.dll') | Should -Be 'C:\Windows\System32\hal.dll'
        [PcCheck.SystemSecurity]::IsOddDriverPath($p, [PcCheck.SystemSecurity]::DriverPath($p, $m[1])) | Should -BeTrue
        [PcCheck.SystemSecurity]::IsOddDriverPath($p, 'C:\Windows\System32\drivers\a.sys') | Should -BeFalse
        [PcCheck.SystemSecurity]::IsOddDriverPath($p, 'C:\Program Files\X\a.sys') | Should -BeFalse
    }
    It 'resolves the relative driver path <Raw>' -ForEach @(
        @{ Raw = 'SysWow64\drivers\AsIO.sys'; Path = 'C:\Windows\SysWow64\drivers\AsIO.sys'; Odd = $false }, @{ Raw = 'Temp\evil.sys'; Path = 'C:\Windows\Temp\evil.sys'; Odd = $true }
        @{ Raw = '"temp/evil.sys"'; Path = 'C:\Windows\temp\evil.sys'; Odd = $true }, @{ Raw = '\Device\NoSuch\x.sys'; Path = ''; Odd = $false }
        @{ Raw = '%NoSuch%\x.sys'; Path = ''; Odd = $false }, @{ Raw = '{none}\x.sys'; Path = ''; Odd = $false }) {
        $p = [PcCheck.PathTools]::new(); $found = [PcCheck.SystemSecurity]::DriverPath($p, $Raw)
        "$found" | Should -Be $Path; [PcCheck.SystemSecurity]::IsOddDriverPath($p, $(if ($found) { $found } else { [NullString]::Value })) | Should -Be $Odd
    }
}

Describe 'Root certificates' {
    BeforeAll {
        function New-Root([string]$Subject) {
            $key = [Security.Cryptography.RSA]::Create(2048)
            $ask = [Security.Cryptography.X509Certificates.CertificateRequest]::new($Subject, $key, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $ask.CreateSelfSigned([DateTimeOffset]::new(2025, 1, 2, 0, 0, 0, [TimeSpan]::Zero), [DateTimeOffset]::new(2035, 1, 2, 0, 0, 0, [TimeSpan]::Zero))
        }
        function New-Store { $c = [Security.Cryptography.X509Certificates.X509Certificate2Collection]::new(); foreach ($x in $args) { $null = $c.Add($x) }; , $c }
        $own = New-Root 'CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation'; $public = New-Root 'CN=Public CA'; $listed = New-Root 'CN=Listed CA'; $home1 = New-Root 'CN=Ad Blocker'; $corp = New-Root 'CN=Corp Root'
        $windows = [Collections.Generic.HashSet[string]]::new([string[]]$own.Thumbprint.ToLowerInvariant(), [StringComparer]::OrdinalIgnoreCase)
        $ctl = [byte[]](1, 2, 3) + $listed.GetCertHash() + [byte[]](4, 5)
        function Get-Facts($Machine, $User, $Third, $Ctl, $Known) { $r = [PcCheck.CollectorResult]::new('x'); [PcCheck.SystemSecurity]::RootCertificateFacts($r, $Machine, $User, $Third, $Ctl, $Known); $r }
    }
    It 'lists only certificates that neither Windows nor Microsoft brought, once' {
        $r = Get-Facts (New-Store $own $public $listed $corp) (New-Store $own $public $listed $corp $home1) (New-Store $public) $ctl $windows
        $r.Facts.Count | Should -Be 1; $r.Facts[0].Value | Should -Be '2'; $r.Facts[0].Findings.Count | Should -Be 1
        $r.Facts[0].Findings[0].RuleId | Should -Be 'SYS_ROOT_CUSTOM'; $r.Facts[0].Findings[0].Detail | Should -Be 'CN=Corp Root; CN=Ad Blocker'
        ($r.Tables[0].Rows | ForEach-Object { $_ -join '|' }) | Should -Be "CN=Corp Root|This PC|$($corp.Thumbprint)|2025-01-02|2035-01-02", "CN=Ad Blocker|User|$($home1.Thumbprint)|2025-01-02|2035-01-02"
    }
    It 'judges by thumbprint, not by name' {
        $fake = New-Root 'CN=Microsoft Root Certificate Authority 2010, O=Microsoft Corporation'
        (Get-Facts (New-Store $own $fake) (New-Store) (New-Store) $null $windows).Tables[0].Rows[0][2] | Should -Be $fake.Thumbprint
    }
    It 'says so when nothing was added, and never calls an unread store clean' {
        $r = Get-Facts (New-Store $own $public) (New-Store $own) (New-Store $public) $null $windows
        $r.Facts[0].State | Should -Be 'good'; $r.Facts[0].Value | Should -Be 'None'; $r.Tables.Count | Should -Be 0
        (Get-Facts (New-Store $corp) (New-Store) $null $null $windows).Facts[0].State | Should -Be 'unknown'
        (Get-Facts $null $null (New-Store) $null $windows).Facts[0].State | Should -Be 'unknown'
        (Get-Facts (New-Store) (New-Store) (New-Store) $null $windows).Facts[0].State | Should -Be 'unknown' -Because 'Windows always has root certificates'
        (Get-Facts (New-Store $own) $null (New-Store) $null $windows).Facts[0].State | Should -Be 'unknown'
        (Get-Facts (New-Store $corp) $null (New-Store) $null $windows).Facts[0].Findings.Count | Should -Be 1
        (Get-Facts (New-Store $corp) (New-Store) (New-Store) $null $null).Facts[0].State | Should -Be 'unknown'
    }
    It 'reads the list of Windows roots and weighs the rule lightly' {
        $text = [IO.File]::ReadAllText("$root/src/rules/rules.SYS_.json"); $list = [PcCheck.SystemSecurity]::WindowsRoots($text)
        $list.Contains('8f43288ad272f3103b6fb1428485ea3014c0bcfe') | Should -BeTrue; $list.Count | Should -BeGreaterThan 12
        @($list | Where-Object { $_ -cnotmatch '^[0-9A-F]{40}$' }).Count | Should -Be 0
        [PcCheck.SystemSecurity]::WindowsRoots('{"rules":{}}') | Should -BeNullOrEmpty
        (ConvertFrom-Json $text).rules.SYS_ROOT_CUSTOM.weight | Should -Be 5
    }
}

Describe 'PCI identity' {
    It 'takes the serial number out of the instance ID' {
        $p = [PcCheck.PciId]::Parse('PCI\VEN_10EC&DEV_8168&SUBSYS_86771043&REV_15\01000000684CE00000'); $p.SerialText | Should -Be '01-00-00-00-68-4C-E0-00'; $p.Function | Should -Be '00'; $p.Subsystem | Should -Be '86771043'
        [PcCheck.PciId]::Parse('PCI\VEN_8086&DEV_15F3&SUBSYS_87D21043&REV_02\6&102E3ADF&0&0048020A').Serial | Should -BeNullOrEmpty
        [PcCheck.PciId]::Parse('PCI\VEN_144D&DEV_A804&SUBSYS_A801144D&REV_00\000000000000000000').Serial | Should -BeNullOrEmpty
        [PcCheck.PciId]::Parse('USB\VID_0403&PID_601F\1') | Should -BeNullOrEmpty; [PcCheck.PciId]::Parse($null) | Should -BeNullOrEmpty
    }
    It 'confirms only the full published default, present or past' {
        foreach ($here in $true, $false) {
            $r = (Test-Devices (New-Device 'PCI\VEN_10EE&DEV_0666&SUBSYS_000710EE&REV_02\0000000101000A3500' @{ BaseClass = 2; SubClass = 0; ProgIf = 0 } $here 28))[0]
            Get-Ids $r | Should -BeLike 'DEV_PCILEECH_DEFAULT*'
        }
        Get-Ids (Test-Devices (New-Device 'PCI\VEN_10EE&DEV_0666&SUBSYS_00011234&REV_02\4&1&0&00E0' @{} $false))[0] | Should -Be 'DEV_PCILEECH_ID'
        Get-Ids (Test-Devices (New-Device 'PCI\VEN_10EE&DEV_7024&SUBSYS_000710EE&REV_00\4&1&0&00E0' @{ BaseClass = 5; SubClass = 0x80 }))[0] | Should -Be 'DEV_FPGA_VENDOR'
        Get-Ids (Test-Devices (New-Device 'PCI\VEN_10EE&DEV_3FC5&SUBSYS_00000000&REV_00\4&1&0&00E0' @{ BaseClass = 4; SubClass = 1 }))[0] | Should -Be 'DEV_FPGA_PRODUCT'
    }
    It 'finds FPGA serial numbers under other vendors' {
        Get-Ids (Test-Devices (New-Nic 'PCI\VEN_10EC&DEV_8168&SUBSYS_86771043&REV_15\0000000101000A3500') (New-If))[0] | Should -Be 'DEV_FPGA_SERIAL_CLONE'
        Get-Ids (Test-Devices (New-Device 'PCI\VEN_BDBD&DEV_A106&SUBSYS_00000000&REV_00\000A35000000000100' @{ BaseClass = 4; SubClass = 0 }))[0] | Should -BeLike '*DEV_FPGA_SERIAL'
        Get-Ids (Test-Devices (New-Nic 'PCI\VEN_8086&DEV_1539&SUBSYS_00000000&REV_03\01000000684CE00000') (New-If))[0] | Should -BeLike 'DEV_SERIAL_FOREIGN*'
    }
    It 'finds one serial number under two vendor IDs, but not in functions of one card or Realtek chips' {
        $r = Test-Devices @((New-Device 'PCI\VEN_10EE&DEV_7024&SUBSYS_000710EE&REV_00\123456789ABCDEF000' @{} $false), (New-Device 'PCI\VEN_144D&DEV_A804&SUBSYS_A801144D&REV_00\123456789ABCDEF000' @{ BaseClass = 1; SubClass = 8 }))
        Get-Ids $r[1] | Should -Be 'DEV_SERIAL_REUSED'
        $r = Test-Devices @((New-Device 'PCI\VEN_1002&DEV_73BF&SUBSYS_00000000&REV_C1\123456789ABCDEF000' @{ BaseClass = 3; SubClass = 0 }), (New-Device 'PCI\VEN_1002&DEV_AB28&SUBSYS_00000000&REV_00\123456789ABCDEF001' @{ BaseClass = 4; SubClass = 3 }))
        "$(Get-Ids $r[0])$(Get-Ids $r[1])" | Should -BeNullOrEmpty
    }
    It 'compares class codes, also from the hardware IDs' {
        Get-Ids (Test-Devices (New-Device 'PCI\VEN_8086&DEV_2723&SUBSYS_00848086&REV_1A\4&1&0&00E0' @{ CompatibleIds = [string[]]('PCI\VEN_8086&CC_020000', 'PCI\VEN_8086&CC_0200') } $false))[0] | Should -Be 'DEV_CLASS_MISMATCH'
        Get-Ids (Test-Devices (New-Device 'PCI\VEN_144D&DEV_A804&SUBSYS_A801144D&REV_00\4&1&0&00E0' @{ BaseClass = 2; SubClass = 0 } $false))[0] | Should -Be 'DEV_CLASS_MISMATCH'
        Get-Ids (Test-Devices (New-Device 'PCI\VEN_144D&DEV_A804&SUBSYS_A801144D&REV_00\4&1&0&00E0' @{ BaseClass = 1; SubClass = 8; Class = 'SCSIAdapter'; Service = 'stornvme' }))[0] | Should -BeNullOrEmpty
        Get-Ids (Test-Devices (New-Device 'PCI\VEN_1234&DEV_0001&SUBSYS_00000000&REV_00\4&1&0&00E0' @{ BaseClass = 2; SubClass = 0; Class = 'HDC'; Service = 'x' }))[0] | Should -BeLike '*DEV_DRIVER_MISMATCH*'
    }
    It 'flags only links above the limit of the chip' {
        $id = 'PCI\VEN_10EC&DEV_8168&SUBSYS_86771043&REV_15\01000000684CE00000'
        Get-Ids (Test-Devices (New-Nic $id @{ MaxLinkSpeed = 2; MaxLinkWidth = 1 }) (New-If))[0] | Should -Be 'DEV_LINK_IMPOSSIBLE'
        Get-Ids (Test-Devices (New-Nic $id @{ MaxLinkSpeed = 1; MaxLinkWidth = 1 }) (New-If))[0] | Should -BeNullOrEmpty
        Get-Ids (Test-Devices (New-Nic 'PCI\VEN_8086&DEV_125C&SUBSYS_00000000&REV_04\4&1&0&00E0' @{ MaxLinkSpeed = 1; MaxLinkWidth = 1 }) (New-If))[0] | Should -BeNullOrEmpty
    }
}

Describe 'Network cards' {
    BeforeAll { $rtl = 'PCI\VEN_10EC&DEV_8168&SUBSYS_86771043&REV_15\01000000684CE00000' }
    It 'does not flag a normal, unplugged, disabled or freshly connected port' {
        Get-Ids (Test-Devices (New-Nic $rtl) (New-If))[0] | Should -BeNullOrEmpty
        Get-Ids (Test-Devices (New-Nic $rtl) (New-If -up $false -in 0 -out 0))[0] | Should -BeNullOrEmpty
        Get-Ids (Test-Devices (New-Nic $rtl @{} 22) @())[0] | Should -BeNullOrEmpty
        Get-Ids (Test-Devices (New-Nic $rtl @{ LastArrival = $now.AddMinutes(-5) }) (New-If -in 0 -out 0))[0] | Should -BeNullOrEmpty
    }
    It 'flags missing drivers, problems and interfaces separately' {
        Get-Ids (Test-Devices (New-Nic $rtl @{ Service = '' } 28))[0] | Should -Be 'DEV_NIC_NO_DRIVER'
        Get-Ids (Test-Devices (New-Nic $rtl @{} 10))[0] | Should -Be 'DEV_NIC_PROBLEM'
        Get-Ids (Test-Devices (New-Nic $rtl))[0] | Should -Be 'DEV_NIC_NO_INTERFACE'
    }
    It 'says nothing about interfaces it could not read' {
        $l = [Collections.Generic.List[PcCheck.RawDevice]]::new(); $l.Add((New-Nic $rtl))
        Get-Ids ([PcCheck.DeviceRules]::Evaluate($l, $null, $data, $boot, $now, $false))[0] | Should -BeNullOrEmpty
    }
    It 'flags a link without traffic' {
        Get-Ids (Test-Devices (New-Nic $rtl) (New-If -in 0 -out 0))[0] | Should -Be 'DEV_NIC_IDLE_LINK'
        Get-Ids (Test-Devices (New-Nic $rtl) (New-If -in 0))[0] | Should -Be 'DEV_NIC_NO_RECEIVE'
    }
    It 'checks the permanent address' {
        Get-Ids (Test-Devices (New-Nic $rtl) (New-If -perm '00-00-00-00-00-00'))[0] | Should -Be 'DEV_MAC_MISSING'
        Get-Ids (Test-Devices (New-Nic $rtl) (New-If -mac '02-36-9F-12-34-56'))[0] | Should -Be 'DEV_MAC_LOCAL'
        Get-Ids (Test-Devices (New-Nic $rtl) (New-If -mac '00-0A-35-12-34-56'))[0] | Should -Be 'DEV_FPGA_MAC'
        Get-Ids (Test-Devices (New-Nic 'PCI\VEN_8086&DEV_15B8&SUBSYS_86721043&REV_00\3&1&0&FE') (New-If -mac '00-E0-4C-12-34-56'))[0] | Should -Be 'DEV_MAC_OUI'
        Get-Ids (Test-Devices (New-Nic $rtl) (New-If -mac '04-42-1A-12-34-57' -perm '04-42-1A-12-34-56'))[0] | Should -Be 'DEV_MAC_CHANGED'
        Get-Ids (Test-Devices (New-Nic $rtl) (New-If -perm '00-00-00-00-00-00') $true)[0] | Should -BeNullOrEmpty
    }
    It 'checks the Intel serial number scheme from the datasheet' {
        [PcCheck.DeviceRules]::SerialMacProblem('00A0C9FFFF234567', [byte[]](0, 0xA0, 0xC9, 0x23, 0x45, 0x67)) | Should -BeNullOrEmpty
        [PcCheck.DeviceRules]::SerialMacProblem('00A0C9FFFF234567', [byte[]](0, 0xA0, 0xC9, 0x23, 0x45, 0x68)) | Should -BeNullOrEmpty
        [PcCheck.DeviceRules]::SerialMacProblem('00A0C9FFFF234567', [byte[]](0, 0xA0, 0xC9, 0x99, 0x45, 0x67)) | Should -Not -BeNullOrEmpty
        Get-Ids (Test-Devices (New-Nic 'PCI\VEN_8086&DEV_1533&SUBSYS_00018086&REV_03\A0369FFFFF12345600') (New-If 'A0-36-9F-12-34-56'))[0] | Should -BeNullOrEmpty
        Get-Ids (Test-Devices (New-Nic 'PCI\VEN_8086&DEV_1533&SUBSYS_00018086&REV_03\B0369FFFFF12345600') (New-If 'A0-36-9F-12-34-56'))[0] | Should -Be 'DEV_INTEL_SERIAL'
        Get-Ids (Test-Devices (New-Nic 'PCI\VEN_8086&DEV_1533&SUBSYS_00018086&REV_03\4&1&0&00E0') (New-If))[0] | Should -BeNullOrEmpty
    }
    It 'parses MIB_IF_ROW2 and ignores rows past the buffer' {
        $b = [byte[]]::new(8 + 1352); $o = 8; $g.ToByteArray().CopyTo($b, $o + 12); [Text.Encoding]::Unicode.GetBytes('Ethernet 2').CopyTo($b, $o + 28); Set-Le $b ($o + 1056) 6 4
        1..6 | ForEach-Object { $b[$o + 1059 + $_] = $_; $b[$o + 1091 + $_] = $_ + 16 }; Set-Le $b ($o + 1128) 6 4; $b[$o + 1152] = 5; Set-Le $b ($o + 1156) 1 4; Set-Le $b ($o + 1164) 1 4; Set-Le $b ($o + 1208) 77 8; Set-Le $b ($o + 1280) 88 8
        $l = [PcCheck.IfRow]::ParseTable($b, 9); $l.Count | Should -Be 1; $r = $l[0]
        $r.Alias | Should -Be 'Ethernet 2'; $r.Guid | Should -Be $g; $r.Hardware | Should -BeTrue; $r.Filter | Should -BeFalse; $r.Connected | Should -BeTrue; $r.InBytes | Should -Be 77; $r.OutBytes | Should -Be 88
        [PcCheck.IfRow]::MacText($r.Mac) | Should -Be '01-02-03-04-05-06'; [PcCheck.IfRow]::MacText($r.Permanent) | Should -Be '11-12-13-14-15-16'
    }
}

Describe 'USB, input and displays' {
    It '<id> as <class> gives <rule>' -ForEach @(
        @{ id = 'USB\VID_0403&PID_601F\000000000001'; class = 'USB'; rule = 'DEV_USB3_FIFO' }, @{ id = 'USB\VID_1A86&PID_7523\5&1&0&2'; class = 'Ports'; rule = 'DEV_USB_SERIAL' }
        @{ id = 'USB\VID_2341&PID_8036&MI_00\6&1'; class = 'Ports'; rule = 'DEV_BOARD' }, @{ id = 'HID\VID_2341&PID_8036&MI_02\7&1'; class = 'Mouse'; rule = 'DEV_BOARD_INPUT' }
        @{ id = 'USB\VID_046D&PID_C547\5&1&0&2'; class = 'USB'; rule = '' }, @{ id = 'HID\VID_046D&PID_C547&MI_00\7&1'; class = 'Mouse'; rule = '' }
    ) { Get-Ids (Test-Devices (New-Device $id @{ Class = $class } $false))[0] | Should -Be $rule }
    It 'reads a genuine EDID without findings' {
        $r = (Test-Devices (New-Monitor (New-Edid)))[0]; Get-Ids $r | Should -BeNullOrEmpty; $r.Name | Should -Be 'DELL U2720Q'
        ($r.Props | Where-Object Key -eq 'Preferred mode').Value | Should -Be '3840 x 2160'; ($r.Props | Where-Object Key -eq 'Made').Value | Should -Be 'week 10 of 2020'
    }
    It 'finds damaged and inconsistent EDIDs' {
        $e = New-Edid; $e[100] = $e[100] -bxor 1; Get-Ids (Test-Devices (New-Monitor $e))[0] | Should -Be 'DEV_EDID_CHECKSUM'
        Get-Ids (Test-Devices (New-Monitor (New-Edid -maker 'QZX' -serial 0 -name 'X' -year 2099) 'DISPLAY\QZX40F4\1'))[0] | Should -Be 'DEV_EDID_VENDOR,DEV_EDID_NO_SERIAL,DEV_EDID_DATE'
        Get-Ids (Test-Devices (New-Monitor (New-Edid -maker 'SAM')))[0] | Should -Be 'DEV_EDID_ID_MISMATCH,DEV_EDID_NAME'
        $r = Test-Devices @((New-Monitor (New-Edid)), (New-Monitor (New-Edid) 'DISPLAY\DEL40F4\5&1&0&UID2')); Get-Ids $r[1] | Should -Be 'DEV_EDID_DUPLICATE'
    }
    It 'survives short and random EDIDs' {
        $rnd = [Random]::new(7)
        foreach ($n in 0, 1, 127, 128, 129, 256, 300) { $b = [byte[]]::new($n); $rnd.NextBytes($b); { Test-Devices (New-Monitor $b) } | Should -Not -Throw }
        [PcCheck.EdidInfo]::Parse($null) | Should -BeNullOrEmpty
    }
    It 'selects device nodes' {
        [PcCheck.DeviceReader]::Wanted('USB\ROOT_HUB30\4&1', 'USB') | Should -BeFalse; [PcCheck.DeviceReader]::Wanted('SWD\X', 'Net') | Should -BeFalse; [PcCheck.DeviceReader]::Wanted('HID\VID_1', 'HIDClass') | Should -BeFalse
        [PcCheck.DeviceReader]::Wanted('pci\VEN_8086&DEV_1', $null) | Should -BeTrue; [PcCheck.DeviceReader]::Wanted('ACPI\PNP0303\4', 'Keyboard') | Should -BeTrue
    }
    It 'decodes device properties' {
        [PcCheck.DeviceReader]::Decode(0x12, [Text.Encoding]::Unicode.GetBytes("abc`0"), 8) | Should -Be 'abc'; [PcCheck.DeviceReader]::Decode(0x2012, [Text.Encoding]::Unicode.GetBytes("a`0b`0`0"), 10).Count | Should -Be 2
        [PcCheck.DeviceReader]::Decode(7, [byte[]](1, 0), 2) | Should -BeNullOrEmpty; [PcCheck.DeviceReader]::Decode(0x11, [byte[]](255), 1) | Should -BeTrue
        [PcCheck.DeviceReader]::Decode(0x10, [BitConverter]::GetBytes([long]::MaxValue), 8) | Should -BeNullOrEmpty; [PcCheck.DeviceReader]::Decode(0x10, [BitConverter]::GetBytes($now.ToFileTimeUtc()), 8) | Should -Be $now
    }
}

Describe 'Games collector' {
    BeforeAll {
        $ctx = [PcCheck.ScanContext]::new(); $games = "$root/src/collectors/Games.ps1"
        function Get-ItemProperty { throw 'no registry here' }
        $fake = @{}
        function Test-Path { param($LiteralPath, $ErrorAction) $fake.ContainsKey($LiteralPath) -or [IO.File]::Exists($LiteralPath) }
        function Get-ChildItem { param($LiteralPath, [switch]$Directory, [switch]$Force, $ErrorAction) $fake[$LiteralPath] | ForEach-Object { [pscustomobject]@{ Name = $_; FullName = "$LiteralPath\$_"; LastWriteTimeUtc = $now } } }
        $user = [PcCheck.UserProfile]::new(); $user.Path = 'C:\Users\b'; $ctx.Users.Add($user)
        $old = ${env:ProgramFiles(x86)}; ${env:ProgramFiles(x86)} = 'C:\PF'
    }
    AfterAll { ${env:ProgramFiles(x86)} = $old }
    It 'is skipped without a supported game' { (& $games $ctx).Status | Should -Be 'skipped' }
    It 'lists each Siege account once and ignores other folders' {
        $id = '3f2504e0-4f89-41d3-9a0c-0305e82c3301'
        $fake['C:\PF\Ubisoft\Ubisoft Game Launcher\savegames'] = @($id, 'readme'); $fake['C:\Users\b\AppData\Local\Ubisoft Game Launcher\spool'] = @($id)
        $ctx.Game = 'Rainbow Six Siege'; $r = & $games $ctx
        $r.Errors.Count | Should -Be 0; $r.Tables[0].Rows.Count | Should -Be 1; $r.Tables[0].Rows[0][2] | Should -Be "https://stats.cc/siege/$id"
    }
    It 'turns Steam account IDs into profile addresses' {
        $fake['C:\PF\Steam\userdata'] = @('22202', '0', 'anonymous', '5'); $fake['C:\PF\Steam\userdata\22202\730'] = @()
        $ctx.Game = 'Counter Strike'; $r = & $games $ctx
        $r.Errors.Count | Should -Be 0; $r.Tables[0].Rows.Count | Should -Be 1; $r.Tables[0].Rows[0][0] | Should -Be '76561197960287930'; $r.Tables[0].Rows[0][5] | Should -Be 'https://steamcommunity.com/profiles/76561197960287930'
    }
}

Describe 'System and Network collectors' {
    BeforeAll {
        $ctx = [PcCheck.ScanContext]::new(); $ctx.IsAdmin = $true; $ctx.Rules['pci.json'] = $json
        $cim = @{}
        function Get-CimInstance {
            param($ClassName, $Namespace, $Property, $Filter, $OperationTimeoutSec, $ErrorAction)
            if (-not $cim.ContainsKey($ClassName)) { throw "no $ClassName" }
            foreach ($h in $cim[$ClassName]) {
                $props = @{}; foreach ($k in $h.Keys) { $props[$k] = [pscustomobject]@{ Value = $h[$k] } }
                $o = [pscustomobject]$h; $o | Add-Member CimInstanceProperties $props -PassThru
            }
        }
        function Get-NetTCPConnection { param($State, $ErrorAction) [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 445; OwningProcess = 4 }; [pscustomobject]@{ LocalAddress = '::1'; LocalPort = 80; OwningProcess = 700 } }
        function Get-NetUDPEndpoint { param($ErrorAction) throw 'not allowed' }
    }
    It 'passes WMI values through and records what failed' {
        $cim['Win32_ComputerSystem'] = @(@{ Manufacturer = 'ASUS'; Model = 'PRIME'; HypervisorPresent = $true }); $cim['Win32_Processor'] = @(@{ Name = 'Ryzen'; Manufacturer = 'AuthenticAMD'; VirtualizationFirmwareEnabled = $false })
        $cim['Win32_PhysicalMemory'] = @(@{ Capacity = [uint64]17179869184; DeviceLocator = 'A1' }, @{ Capacity = [uint64]17179869184; DeviceLocator = 'B1' })
        $cim['Win32_BaseBoard'] = @(@{ Manufacturer = 'ASUS'; Product = 'B550'; SerialNumber = '1' })
        $r = @(& "$root/src/collectors/System.ps1" $ctx)
        $r.Count | Should -Be 1; $r[0].Status | Should -Be 'partial'; @($r[0].Errors | Where-Object { $_ -like 'WMI Win32_Tpm: no Win32_Tpm' }).Count | Should -Be 1
        ($r[0].Facts | Where-Object Name -eq 'Memory').Value | Should -Be '32 GB'; ($r[0].Facts | Where-Object Name -eq 'Motherboard').Value | Should -Be 'ASUS B550'
        ($r[0].Facts | Where-Object Name -eq 'SVM (AMD-V)').Value | Should -Be 'On'
    }
    It 'lists ports with process, services and path, and keeps going after a failure' {
        $cim['Win32_Process'] = @(@{ ProcessId = [uint32]4; Name = 'System'; ExecutablePath = $null }, @{ ProcessId = [uint32]700; Name = 'svchost.exe'; ExecutablePath = 'C:\Windows\System32\svchost.exe' }); $cim['Win32_Service'] = @(@{ ProcessId = [uint32]700; Name = 'A' }, @{ ProcessId = [uint32]700; Name = 'B' })
        $r = @(& "$root/src/collectors/Network.ps1" $ctx); $r.Count | Should -Be 1
        $r[0].Errors.Count | Should -Be 1; $r[0].Errors[0] | Should -BeLike 'UDP ports*'
        $r[0].Tables[0].Rows[0] -join '|' | Should -Be 'TCP|::1|80|svchost.exe|700|A, B|C:\Windows\System32\svchost.exe'; $r[0].Tables[0].Rows[1][3] | Should -Be 'System'
    }
    It 'keeps what it can still tell after a cancel: <_>' -ForEach 'System', 'Network', 'Games' {
        $source = [Threading.CancellationTokenSource]::new(); $source.Cancel()
        $c = [PcCheck.ScanContext]::new(); $c.Token = $source.Token; $c.Game = 'Rainbow Six Siege'; $c.Rules['rules.SYS_.json'] = [IO.File]::ReadAllText("$root/src/rules/rules.SYS_.json")
        $old = ${env:ProgramFiles(x86)}
        try { ${env:ProgramFiles(x86)} = 'C:\P'; $r = @(& "$root/src/collectors/$_.ps1" $c) } finally { ${env:ProgramFiles(x86)} = $old }
        $r.Count | Should -Be 1; $r[0].Status | Should -Be 'partial'; ($r[0].Errors -match 'stopped before').Count | Should -BeGreaterThan 0
        if ($_ -eq 'System') { $r[0].Facts.Count | Should -BeGreaterThan 0 } else { $r[0].Tables.Count | Should -Be 1 }
    }
    It 'stops the device list at a cancel and says that devices are missing' {
        $source = [Threading.CancellationTokenSource]::new(); $c = [PcCheck.ScanContext]::new(); $c.Token = $source.Token; $r = [PcCheck.CollectorResult]::new('x')
        [PcCheck.DeviceReader]::Stopped($r, $c, 7) | Should -BeFalse; $r.Errors.Count | Should -Be 0
        $source.Cancel(); [PcCheck.DeviceReader]::Stopped($r, $c, 7) | Should -BeTrue; $r.Errors[0] | Should -BeLike '*after 7 entries*'
    }
}
