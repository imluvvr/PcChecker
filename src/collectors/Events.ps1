param([PcCheck.ScanContext]$Ctx)
# Windows event logs: program starts, Defender detections, new services and drivers, refused drivers, cleared logs.
# Fields are always read by their XML name. Their position differs between Windows versions.

$result = New-Object PcCheck.CollectorResult 'Events'
$scoredLogs = 'Security', 'System', 'Application', 'Microsoft-Windows-Windows Defender/Operational',
    'Microsoft-Windows-CodeIntegrity/Operational', 'Microsoft-Windows-Sysmon/Operational',
    'Microsoft-Windows-PowerShell/Operational', 'Windows PowerShell'

function ConvertFrom-EventXml([string]$Text) {
    $settings = New-Object System.Xml.XmlReaderSettings
    $settings.CheckCharacters = $false    # event text can hold control characters
    $settings.DtdProcessing = [System.Xml.DtdProcessing]::Prohibit
    $fields = @{}
    $reader = [System.Xml.XmlReader]::Create((New-Object System.IO.StringReader $Text), $settings)
    try {
        $doc = New-Object System.Xml.XmlDocument
        $doc.XmlResolver = $null
        $doc.Load($reader)
    } finally { $reader.Dispose() }
    foreach ($part in $doc.DocumentElement.ChildNodes) {
        if ($part.LocalName -eq 'EventData') { $nodes = $part.ChildNodes }
        elseif ($part.LocalName -eq 'UserData' -and $part.FirstChild) { $nodes = $part.FirstChild.ChildNodes }
        else { continue }
        foreach ($node in $nodes) {
            if ($node.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
            $name = $node.GetAttribute('Name')
            if (-not $name) { $name = $node.get_LocalName() }
            $fields[$name] = $node.InnerText
        }
    }
    $fields
}

# Returns Rows (Id, Time, Fields), newest first, and State: ok, partial, missing, denied, failed.
function Read-Log([string]$Log, [string]$XPath, [int]$Max, [int]$Seconds, [string]$What) {
    $rows = New-Object System.Collections.Generic.List[object]
    $state = 'ok'
    if ($Ctx.Token.IsCancellationRequested) { $result.Fail("${What}: stopped before all events were read"); return [pscustomobject]@{ Rows = $rows; State = 'partial' } }
    $bad = 0
    $problems = @()
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        # The one-pass loop gives break something to leave, which stops the pipeline early.
        foreach ($once in 1) {
            # Not -ErrorAction Stop: one event whose message text is missing would then end the whole read.
            Get-WinEvent -LogName $Log -FilterXPath $XPath -MaxEvents $Max -ErrorAction SilentlyContinue -ErrorVariable problems | ForEach-Object {
                if ($Ctx.Token.IsCancellationRequested) { $state = 'partial'; $result.Fail("${What}: stopped before all events were read"); break }
                if ($watch.Elapsed.TotalSeconds -gt $Seconds) { $state = 'partial'; $result.Fail("${What}: stopped after $Seconds seconds, the newest $($rows.Count) events were read"); break }
                try {
                    $rows.Add([pscustomobject]@{ Id = [int]$_.Id; Time = $_.TimeCreated.ToUniversalTime(); Fields = ConvertFrom-EventXml $_.ToXml() })
                } catch { $bad++ }
            }
        }
    } catch { $problems = @($_) }
    if ($rows.Count -eq 0 -and $state -eq 'ok') {
        foreach ($p in $problems) {
            if ($p -isnot [System.Management.Automation.ErrorRecord]) { continue }
            $cause = $p.Exception
            while ($cause.InnerException) { $cause = $cause.InnerException }
            if ($p.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { continue }
            if ($p.FullyQualifiedErrorId -like 'NoMatchingLogsFound*') { $state = 'missing' }
            elseif ($cause -is [UnauthorizedAccessException]) { $state = 'denied'; $result.Fail("${What}: no permission to read the $Log log") }
            else { $state = 'failed'; $result.Fail("${What}: $($p.Exception.Message)") }
            break
        }
    }
    if ($bad -gt 0) { $result.Fail("${What}: $bad damaged events were skipped") }
    if ($rows.Count -ge $Max) { $result.Fail("${What}: only the newest $Max events were read") }
    [pscustomobject]@{ Rows = $rows; State = $state }
}

function Limit-Text([string]$Text, [int]$Length) {
    if ($Text.Length -gt $Length) { $Text.Substring(0, $Length) + '...' } else { $Text }
}

function New-Evidence([string]$Source, [string]$Location, [string]$Raw, $Time, [PcCheck.TimeKind]$Kind, [string]$User, [string]$Detail, [switch]$IsCommand) {
    $e = New-Object PcCheck.Evidence
    $e.Source = $Source; $e.Location = $Location; $e.RawValue = $Raw; $e.TimeUtc = $Time; $e.Kind = $Kind; $e.Detail = $Detail
    if ($User) { $e.User = $User }
    $program = $Raw
    if ($IsCommand) { $program = [PcCheck.RegistryArtifacts]::ProgramOf($Raw); if (-not $program) { $program = $Raw } }
    $path = $Ctx.Paths.Normalize($program)
    if ($path) { $e.Path = $path }    # assigning $null to a string field would store ''
    $name = [PcCheck.PathTools]::FileNameOf($(if ($path) { $path } else { $program }))
    $e.FileName = $(if ($name) { $name } else { '(unnamed)' })
    $e
}

function Get-Account($Fields, [string]$Domain, [string]$Name) {
    if (-not $Fields[$Name] -or $Fields[$Name] -eq '-') { return '' }
    if ($Fields[$Domain] -and $Fields[$Domain] -ne '-') { "$($Fields[$Domain])\$($Fields[$Name])" } else { $Fields[$Name] }
}

# One row per program and account. A busy PC starts the same few hundred programs thousands of times.
function Add-Starts([string]$Source, [string]$Log, $Rows, [scriptblock]$Read) {
    $seen = @{}
    foreach ($row in $Rows) {
        $s = & $Read $row.Fields
        if (-not $s.Path) { continue }
        $key = "$($s.Path)|$($s.User)".ToLowerInvariant()
        if ($seen.ContainsKey($key)) {
            $e = $seen[$key]; $e.RunCount = $e.RunCount + 1
            if ($e.AllTimesUtc.Count -lt 8) { $e.AllTimesUtc.Add($row.Time) }
            continue
        }
        $detail = "started by $($s.Parent)"
        if ($s.Command) { $detail += "; command line: $(Limit-Text $s.Command 300)" }
        if ($s.Extra) { $detail += "; $($s.Extra)" }
        $e = New-Evidence $Source $Log $s.Path $row.Time Executed $s.User $detail
        $e.RunCount = 1
        $e.AllTimesUtc.Add($row.Time)
        $seen[$key] = $e
        $result.Evidence.Add($e)
    }
    foreach ($e in $seen.Values) { if ($e.RunCount -gt 1) { $e.Detail = "$($e.RunCount) starts in the events read, newest shown; $($e.Detail)" } }
}

function Get-DefenderRule([string]$Threat, $Families) {
    # Type:Platform/Family.Variant!Suffix
    if ($Threat -notmatch '^(\w+):[^/]+/([^.!:]+)') { return $null }
    $type = $Matches[1]; $family = $Matches[2]
    foreach ($f in $Families) { if ($f.family -eq $family -and $f.types -contains $type) { return $f.rule } }
    $null
}

# "file:_C:\a.zip->b.exe; webfile:_C:\c.exe|https://...|pid:1" becomes the files it names.
function Get-DefenderPath([string]$Text) {
    foreach ($part in [regex]::Split($Text, ';\s*(?=[A-Za-z]+:_)')) {
        if ($part -notmatch '^(file|containerfile|webfile):_(.+)$') { continue }
        $kind = $Matches[1]; $path = $Matches[2]
        if ($kind -eq 'webfile') { $path = $path.Split('|')[0] }
        if ($kind -eq 'containerfile') { continue }    # the same container is listed again with the file inside it
        $inner = ''
        $arrow = $path.IndexOf('->')
        if ($arrow -gt 0) { $inner = $path.Substring($arrow + 2); $path = $path.Substring(0, $arrow) }
        [pscustomobject]@{ Path = $path; Inner = $inner }
    }
}

function Add-Fact([string]$Name, [string]$Value, [string]$State, [string]$Detail, $Finding) {
    $f = New-Object PcCheck.SystemFact 'Tamper', $Name, $Value, $State, $Detail
    if ($Finding) { $f.Findings.Add($Finding) }
    $result.Facts.Add($f)
}

$month = 'TimeCreated[timediff(@SystemTime) <= 2592000000]'

# ---- program starts ----
$Ctx.Report('Events', 'Program starts', 0, 5)
$log = Read-Log 'Security' "*[System[(EventID=4688) and $month]]" 5000 60 'Process creation events (4688)'
Add-Starts 'Event4688' 'Security, event 4688' $log.Rows {
    param($f)
    # Target* is the new process's own account when it differs from the creator's.
    $user = Get-Account $f 'TargetDomainName' 'TargetUserName'
    if (-not $user) { $user = Get-Account $f 'SubjectDomainName' 'SubjectUserName' }
    @{ Path = $f['NewProcessName']; User = $user; Parent = $(if ($f['ParentProcessName']) { $f['ParentProcessName'] } else { 'process ' + $f['ProcessId'] }); Command = $f['CommandLine'] }
}
$reason = ''
$audited = [PcCheck.AuditPolicy]::ProcessCreationAudited([ref]$reason)
$found = "$($log.Rows.Count) events from the last 30 days."
if ($log.State -eq 'partial') { $found = "$($log.Rows.Count) events were read before the check stopped; there can be more." }
if ($log.State -notin 'ok', 'partial') { Add-Fact 'Process creation auditing' 'Unknown' 'unknown' 'The Security log could not be read.' }
elseif ($audited -eq $true) { Add-Fact 'Process creation auditing' 'On' 'good' $found }
elseif ($audited -eq $false) { Add-Fact 'Process creation auditing' 'Off' 'info' "Off is the Windows default, so the Security log does not list program starts. $found" }
else { Add-Fact 'Process creation auditing' 'Unknown' 'unknown' "Could not read the audit policy: $reason. $found" }

$log = Read-Log 'Microsoft-Windows-Sysmon/Operational' "*[System[(EventID=1) and $month]]" 5000 60 'Sysmon process events'
if ($log.State -in 'ok', 'partial') {
    Add-Starts 'Sysmon1' 'Sysmon, event 1' $log.Rows {
        param($f)
        @{ Path = $f['Image']; User = $f['User']; Parent = $f['ParentImage']; Command = $f['CommandLine']; Extra = $(if ($f['Hashes']) { 'hashes ' + $f['Hashes'] }) }
    }
}

# ---- Defender ----
$Ctx.Report('Events', 'Defender detections', 1, 5)
$families = @()
$json = ''
if ($Ctx.Rules.TryGetValue('rules.EVT_.json', [ref]$json)) { try { $families = @(($json | ConvertFrom-Json).defenderFamilies | Where-Object { $_ }) } catch { $result.Fail("Defender cheat families: $($_.Exception.Message)") } }
if ($families.Count -eq 0) { $result.Fail('Defender cheat families: the list is empty, so detections are shown but not judged') }
$log = Read-Log 'Microsoft-Windows-Windows Defender/Operational' '*[System[(EventID=1116 or EventID=1117)]]' 2000 60 'Defender detections'
if ($log.State -eq 'missing') { $result.Fail('Defender detections: the Defender event log does not exist') }
$seen = @{}
foreach ($row in $log.Rows) {
    $f = $row.Fields
    $threat = [string]$f['Threat Name']
    $rule = Get-DefenderRule $threat $families
    $when = $row.Time
    $parsed = [datetime]::MinValue
    if ([datetime]::TryParse([string]$f['Detection Time'], [Globalization.CultureInfo]::InvariantCulture, 'AssumeUniversal, AdjustToUniversal', [ref]$parsed)) { $when = $parsed }
    # 1117 is newer, so its action is known by the time the detection itself (1116) comes up.
    $action = $(if ($row.Id -eq 1117 -and $f['Action Name'] -and $f['Action Name'] -notlike '%%*') { $f['Action Name'] })
    $targets = @(Get-DefenderPath $f['Path'])
    if ($targets.Count -eq 0) { $targets = @([pscustomobject]@{ Path = [string]$f['Path']; Inner = '' }) }
    foreach ($t in $targets) {
        $key = "$($f['Detection ID'])|$threat|$($t.Path)|$($t.Inner)".ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $detail = $threat
        if ($t.Inner) { $detail += "; inside the archive: $($t.Inner)" }
        if ($action) { $detail += "; action: $action" }
        if ($f['Process Name'] -and $f['Process Name'] -ne 'Unknown') { $detail += "; found while used by $($f['Process Name'])" }
        $e = New-Evidence 'Defender' "Defender, event $($row.Id)" $t.Path $when Detected $f['Detection User'] $detail
        if ($rule) { $e.Findings.Add((New-Object PcCheck.Finding $rule, "$threat in $($t.Path)")) }
        $seen[$key] = $true
        $result.Evidence.Add($e)
    }
}

# ---- new services and drivers ----
# 'driver', 'service' or '' when it cannot be told. 7045 stores the type as text in the language of Windows, 4697 as a number.
function Get-ServiceKind([string]$Type, [string]$Code, [string]$Name, [string]$FileName) {
    if ($FileName -like '*.sys') { return 'driver' }
    foreach ($t in $Code, $Type) {
        $n = 0
        if ($t -match '^0x([0-9a-f]{1,7})$') { $n = [Convert]::ToInt32($Matches[1], 16) } elseif ($t -match '^\d{1,8}$') { $n = [int]$t }
        # 1 kernel driver, 2 file system driver, 8 file system recognizer
        if ($n) { if ($n -band 11) { return 'driver' } else { return 'service' } }
    }
    if ($Type -match 'kernel mode driver|file system driver') { return 'driver' }
    if ($Type -match 'user mode') { return 'service' }
    if (-not $Name -or $Name.Contains('\')) { return '' }
    # The service may still exist. Its key holds the number.
    $n = (Get-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" -Name Type -ErrorAction SilentlyContinue).Type
    if ($n -isnot [int]) { return '' }
    if ($n -band 11) { 'driver' } else { 'service' }
}

$Ctx.Report('Events', 'Service installations', 2, 5)
$installs = New-Object System.Collections.Generic.List[object]
$byName = @{}
foreach ($row in (Read-Log 'System' "*[System[Provider[@Name='Service Control Manager'] and (EventID=7045)]]" 2000 45 'Service installations (7045)').Rows) {
    $f = $row.Fields
    $i = @{ Id = 7045; Time = $row.Time; Name = $f['ServiceName']; Image = $f['ImagePath']; Type = $f['ServiceType']; Start = $f['StartType']; User = $f['AccountName'] }
    $installs.Add($i)
    $byName["$($i.Name)"] = @($byName["$($i.Name)"]) + $i
}
$log = Read-Log 'Security' '*[System[(EventID=4697)]]' 2000 45 'Service installations (4697)'
foreach ($row in $log.Rows) {
    $f = $row.Fields
    # The same installation is normally in both logs.
    $twin = $byName["$($f['ServiceName'])"] | Where-Object { $_ -and [Math]::Abs(($_.Time - $row.Time).TotalSeconds) -le 10 } | Select-Object -First 1
    if ($twin) { $twin.Code = $f['ServiceType']; $twin.By = Get-Account $f 'SubjectDomainName' 'SubjectUserName'; continue }
    $installs.Add(@{ Id = 4697; Time = $row.Time; Name = $f['ServiceName']; Image = $f['ServiceFileName']; Type = $f['ServiceType']; Start = $f['ServiceStartType']; User = $f['ServiceAccount']; By = Get-Account $f 'SubjectDomainName' 'SubjectUserName' })
}
foreach ($i in $installs) {
    if (-not $i.Image) { continue }
    $e = New-Evidence "Event$($i.Id)" "$(if ($i.Id -eq 7045) { 'System' } else { 'Security' }), event $($i.Id)" $i.Image $i.Time Installed $i.By '' -IsCommand
    $kind = Get-ServiceKind $i.Type $i.Code $i.Name $e.FileName
    if (-not $e.Path -and $kind -ne 'service') {
        # The kernel looks for a relative driver path in the Windows folder.
        $path = [PcCheck.SystemSecurity]::DriverPath($Ctx.Paths, $i.Image)
        if ($path) { $e.Path = $path; $e.FileName = [PcCheck.PathTools]::FileNameOf($path) }
    }
    $e.Detail = "$(if ($kind) { $kind } else { 'service or driver' }) `"$($i.Name)`" installed; type $($i.Type), start $($i.Start)$(if ($i.User) { ", account $($i.User)" })"
    # Services run .exe and .dll files, so another file type in a user folder is most likely a driver.
    $odd = -not $kind -and $e.FileName -notmatch '\.(exe|dll)$'
    if (($kind -eq 'driver' -or $odd) -and [PcCheck.RegistryArtifacts]::InUserFolder($e.Path)) {
        $e.Findings.Add((New-Object PcCheck.Finding 'EVT_DRIVER_USER_PATH', "$($i.Name): $($e.Path)$(if ($odd) { '; the service type could not be read, so this may not be a driver' })"))
    }
    $result.Evidence.Add($e)
}

# ---- code integrity ----
$Ctx.Report('Events', 'Code integrity', 3, 5)
$meaning = @{
    3001 = 'an unsigned driver tried to load'; 3004 = 'the signature of the file could not be verified'; 3023 = 'the driver was refused by policy'
    3033 = 'the file did not meet the signing level of the process'; 3076 = 'would have been blocked, the policy only audits'; 3077 = 'blocked by policy'
}
$log = Read-Log 'Microsoft-Windows-CodeIntegrity/Operational' '*[System[(EventID=3001 or EventID=3004 or EventID=3023 or EventID=3033 or EventID=3076 or EventID=3077 or EventID=3099)]]' 3000 60 'Code integrity events'
$seen = @{}
$policies = @{}
foreach ($row in $log.Rows) {
    $f = $row.Fields
    # Field names differ between events: "File Name" or "FileNameBuffer", and the same for the process and policy.
    $file = ''; $process = ''; $policy = ''
    foreach ($n in $f.Keys) {
        if ($n -match '^File ?Name(Buffer)?$') { $file = $f[$n] }
        elseif ($n -match '^Process ?Name(Buffer)?$') { $process = $f[$n] }
        elseif ($n -match '^Policy ?Name(Buffer)?$') { $policy = $f[$n] }
    }
    if ($row.Id -eq 3099) {
        $key = $(if ($policy) { $policy } else { '(unnamed)' })
        if (-not $policies.ContainsKey($key)) { $policies[$key] = $row.Time }
        continue
    }
    if (-not $file) { continue }
    $key = "$($row.Id)|$file|$process".ToLowerInvariant()
    if ($seen.ContainsKey($key)) { $seen[$key].N++; continue }
    $detail = $meaning[$row.Id]
    if ($process) { $detail += "; process $process" }
    if ($policy) { $detail += "; policy $policy" }
    $e = New-Evidence 'CodeIntegrity' "Code Integrity, event $($row.Id)" $file $row.Time Detected '' $detail
    if ($e.FileName -like '*.sys' -and $row.Id -in 3001, 3004, 3023, 3077) { $e.Findings.Add((New-Object PcCheck.Finding 'EVT_DRIVER_BLOCKED', "$($e.FileName): $($meaning[$row.Id])")) }
    $seen[$key] = @{ Row = $e; N = 1 }
    $result.Evidence.Add($e)
}
foreach ($s in $seen.Values) { if ($s.N -gt 1) { $s.Row.Detail = "$($s.N) times, newest shown; $($s.Row.Detail)" } }
if ($policies.Count -gt 0) {
    $names = ($policies.Keys | Sort-Object | ForEach-Object { "$_ (last loaded $([PcCheck.ArtifactUtil]::Stamp($policies[$_])))" }) -join '; '
    Add-Fact 'App Control policies loaded' "$($policies.Count)" 'info' $names
}

# ---- cleared logs ----
$Ctx.Report('Events', 'Cleared logs', 4, 5)
$clears = New-Object System.Collections.Generic.List[object]
$security = Read-Log 'Security' "*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=1102)]]" 200 30 'Cleared Security log (1102)'
foreach ($row in $security.Rows) { $clears.Add(@{ Time = $row.Time; Log = 'Security'; By = Get-Account $row.Fields 'SubjectDomainName' 'SubjectUserName' }) }
$system = Read-Log 'System' "*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=104)]]" 500 30 'Cleared logs (104)'
foreach ($row in $system.Rows) { $clears.Add(@{ Time = $row.Time; Log = [string]$row.Fields['Channel']; By = Get-Account $row.Fields 'SubjectDomainName' 'SubjectUserName' }) }
if ($clears.Count -gt 0) {
    $table = New-Object PcCheck.DataTableResult
    $table.Id = 'log-clears'; $table.Tab = 'activity'; $table.Title = 'Cleared event logs'
    $table.Note = 'Times a Windows event log was emptied. Clearing the log also removes older entries of this list.'
    $table.Columns.AddRange([string[]]('Time (UTC)', 'Log', 'By'))
    foreach ($c in ($clears | Sort-Object { $_.Time } -Descending)) { $table.Rows.Add([string[]]([PcCheck.ArtifactUtil]::Stamp($c.Time), $c.Log, $c.By)) }
    $result.Tables.Add($table)
}
$important = @($clears | Where-Object { $scoredLogs -contains $_.Log } | Sort-Object { $_.Time } -Descending)
if ($important.Count -gt 0) {
    $text = "newest: $($important[0].Log) at $([PcCheck.ArtifactUtil]::Stamp($important[0].Time))$(if ($important[0].By) { " by $($important[0].By)" }); logs: $((@($important | ForEach-Object { $_.Log }) | Sort-Object -Unique) -join ', ')"
    Add-Fact 'Event logs cleared' $(if ($important.Count -eq 1) { 'Once' } else { "$($important.Count) times" }) 'warn' $text (New-Object PcCheck.Finding 'EVT_LOG_CLEARED', $text)
} elseif ($security.State -eq 'ok' -and $system.State -eq 'ok') {
    Add-Fact 'Event logs cleared' 'Not recorded' 'good' 'No event says that a log with program, service or security records was cleared.'
} else {
    Add-Fact 'Event logs cleared' 'Unknown' 'unknown' 'The Security or System log could not be read completely.'
}

# ---- how far back the logs reach ----
$table = New-Object PcCheck.DataTableResult
$table.Id = 'log-coverage'; $table.Tab = 'activity'; $table.Title = 'Event log coverage'
$table.Note = 'How far back each log reaches. A log that starts recently was cleared, is small, or is busy.'
$table.Columns.AddRange([string[]]('Log', 'Recording', 'Events', 'Oldest event (UTC)'))
foreach ($name in $scoredLogs) {
    if ($Ctx.Token.IsCancellationRequested) { break }
    try {
        $info = Get-WinEvent -ListLog $name -ErrorAction Stop
        $oldest = ''
        if ($info.RecordCount -gt 0) { $oldest = [PcCheck.ArtifactUtil]::Stamp((Get-WinEvent -LogName $name -Oldest -MaxEvents 1 -ErrorAction Stop).TimeCreated.ToUniversalTime()) }
        $table.Rows.Add([string[]]($name, $(if ($info.IsEnabled) { 'on' } else { 'off' }), "$($info.RecordCount)", $oldest))
    } catch {
        if ($name -notlike '*Sysmon*') { $table.Rows.Add([string[]]($name, 'unknown', '', $_.Exception.Message)) }
    }
}
$result.Tables.Add($table)
$Ctx.Report('Events', 'Done', 5, 5)
$result
