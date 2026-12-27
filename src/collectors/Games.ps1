param([PcCheck.ScanContext]$Ctx)
# Accounts that played the selected game on this PC, from the folders the launchers leave behind.
$r = New-Object PcCheck.CollectorResult 'Games'
$watch = [Diagnostics.Stopwatch]::StartNew()

function Get-RegistryText([string]$Path, [string]$Name) {
    try { [string](Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { '' }
}

function Get-Subfolders([string]$Path) {
    if (-not $Path) { return }
    if ($Ctx.Token.IsCancellationRequested) { $r.Fail($Path + ': the scan was stopped before this was read'); return }
    try {
        if (Test-Path -LiteralPath $Path -ErrorAction Stop) { Get-ChildItem -LiteralPath $Path -Directory -Force -ErrorAction Stop }
    }
    catch { $r.Fail($Path + ': ' + $_.Exception.Message) }
}

function New-Table([string]$Id, [string]$Title, [string]$Note, [string[]]$Columns) {
    $t = New-Object PcCheck.DataTableResult
    $t.Id = $Id; $t.Tab = 'activity'; $t.Title = $Title; $t.Note = $Note
    $t.Columns.AddRange($Columns)
    $t
}

function Get-SiegeAccounts {
    $t = New-Table 'accounts-r6' 'Rainbow Six Siege accounts' 'Ubisoft accounts that signed in on this PC, from save game and launcher folders.' @('Account ID', 'Last used (UTC)', 'Profile', 'Found in')
    $roots = @(${env:ProgramFiles(x86)} + '\Ubisoft\Ubisoft Game Launcher')
    foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\Ubisoft\Launcher', 'HKLM:\SOFTWARE\Ubisoft\Launcher') { $roots += (Get-RegistryText $k 'InstallDir').Replace('/', '\').TrimEnd('\') }
    $folders = @($roots | Where-Object { $_ } | Sort-Object -Unique | ForEach-Object { $_ + '\savegames' })
    foreach ($u in $Ctx.Users) { if ($u.Path) { $folders += $u.Path + '\AppData\Local\Ubisoft Game Launcher\spool' } }
    $found = @{}
    foreach ($folder in $folders) {
        foreach ($d in @(Get-Subfolders $folder)) {
            $guid = [Guid]::Empty
            if (-not [Guid]::TryParseExact($d.Name, 'D', [ref]$guid)) { continue }
            $id = $guid.ToString()
            if (-not $found.ContainsKey($id)) { $found[$id] = @{ Time = $d.LastWriteTimeUtc; Where = $folder } }
            else {
                if ($d.LastWriteTimeUtc -gt $found[$id].Time) { $found[$id].Time = $d.LastWriteTimeUtc }
                $found[$id].Where += '; ' + $folder
            }
        }
    }
    foreach ($id in ($found.Keys | Sort-Object { $found[$_].Time } -Descending)) {
        $t.Rows.Add([string[]]($id, $found[$id].Time.ToString('yyyy-MM-dd HH:mm'), "https://stats.cc/siege/$id", $found[$id].Where))
    }
    $r.Tables.Add($t)
}

function Get-SteamAccounts {
    $t = New-Table 'accounts-steam' 'Counter Strike accounts' 'Steam accounts known to this PC. Played here means the account has a Counter Strike settings folder.' @('Steam ID', 'Account name', 'Profile name', 'Played here', 'Last used (UTC)', 'Profile', 'Statistics', 'Found in')
    $roots = @(${env:ProgramFiles(x86)} + '\Steam')
    foreach ($k in 'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam', 'HKLM:\SOFTWARE\Valve\Steam') { $roots += Get-RegistryText $k 'InstallPath' }
    foreach ($u in $Ctx.Users) { if ($u.Sid -and $u.HiveLoaded) { $roots += Get-RegistryText "Registry::HKEY_USERS\$($u.Sid)\Software\Valve\Steam" 'SteamPath' } }
    $roots = @($roots | Where-Object { $_ } | ForEach-Object { $_.Replace('/', '\').TrimEnd('\') } | Sort-Object -Unique)
    $base = [uint64]76561197960265728      # SteamID64 of an individual account = this + the 32-bit account ID
    $found = @{}
    foreach ($root in $roots) {
        $vdf = $root + '\config\loginusers.vdf'
        try {
            if (Test-Path -LiteralPath $vdf -ErrorAction Stop) {
                $text = [IO.File]::ReadAllText($vdf)
                foreach ($m in [regex]::Matches($text, '"(7656\d{13})"\s*\{([^{}]*)\}')) {
                    $id = $m.Groups[1].Value; $v = @{}
                    foreach ($p in [regex]::Matches($m.Groups[2].Value, '"(\w+)"\s+"((?:[^"\\]|\\.)*)"')) { $v[$p.Groups[1].Value] = $p.Groups[2].Value }
                    $stamp = [long]0; $time = $null
                    if ([long]::TryParse([string]$v['Timestamp'], [ref]$stamp) -and $stamp -gt 0 -and $stamp -lt 4102444800) { $time = (New-Object DateTime 1970, 1, 1, 0, 0, 0, ([DateTimeKind]::Utc)).AddSeconds($stamp) }
                    $found[$id] = @{ Account = $v['AccountName']; Persona = $v['PersonaName']; Time = $time; Played = 'No'; Where = $vdf }
                }
            }
        }
        catch { $r.Fail($vdf + ': ' + $_.Exception.Message) }
        foreach ($d in @(Get-Subfolders ($root + '\userdata'))) {
            $acc = [uint32]0
            if (-not [uint32]::TryParse($d.Name, [ref]$acc) -or $acc -eq 0) { continue }
            $id = [string]($base + $acc)
            $played = Test-Path -LiteralPath ($d.FullName + '\730') -ErrorAction SilentlyContinue
            if (-not $found.ContainsKey($id)) {
                if (-not $played) { continue }
                $found[$id] = @{ Account = ''; Persona = ''; Time = $d.LastWriteTimeUtc; Played = 'Yes'; Where = $d.FullName }
            }
            elseif ($played) { $found[$id].Played = 'Yes'; $found[$id].Where += '; ' + $d.FullName }
        }
    }
    foreach ($id in ($found.Keys | Sort-Object { $found[$_].Played -eq 'Yes' }, { $found[$_].Time } -Descending)) {
        $a = $found[$id]
        $when = if ($a.Time) { $a.Time.ToString('yyyy-MM-dd HH:mm') } else { '' }
        $t.Rows.Add([string[]]($id, [string]$a.Account, [string]$a.Persona, $a.Played, $when, "https://steamcommunity.com/profiles/$id", "https://tracker.gg/cs2/profile/steam/$id", $a.Where))
    }
    $r.Tables.Add($t)
}

$Ctx.Report('Games', 'accounts for ' + $Ctx.Game, 0, 1)
switch ($Ctx.Game) {
    'Rainbow Six Siege' { Get-SiegeAccounts }
    'Counter Strike' { Get-SteamAccounts }
    default { $r.Status = 'skipped' }
}
$Ctx.Report('Games', 'done', 1, 1)
$r.ElapsedMs = $watch.ElapsedMilliseconds
$r
