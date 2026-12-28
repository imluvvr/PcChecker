<#
.SYNOPSIS
    PcCheck v2 - checks a Windows PC for game cheats, with the owner's consent, and writes one HTML report.
.DESCRIPTION
    Run it from a folder that has the rest of the repository next to it, or straight from the web:
        irm https://raw.githubusercontent.com/imluvvr/pcchecker/v2/PcCheck.ps1 | iex
    It only reads. Nothing about the PC is sent anywhere. See README.md.
.PARAMETER Unattended
    No menu and no questions. Using it means the owner of the PC has agreed to the check.
.PARAMETER Game
    One of the games in the menu, for example 'Fortnite'. Adds the words that only matter for that game.
.PARAMETER OutDir
    Folder for the report. Default: Documents\PC Scans.
.PARAMETER NoOpen
    Do not open the report when it is ready.
.PARAMETER SkipFiles
    Leave out the search of all drives.
.PARAMETER SkipBrowsers
    Leave out the browser download history.
.PARAMETER SkipDeepSignatures
    Do not verify signatures in WinSxS and other Windows component stores. They are checked by default, and last.
.PARAMETER Ref
    Branch, tag or commit to load the other files from when they are not next to this script.
#>
[CmdletBinding()]
param(
    [switch]$Unattended,
    [string]$Game = 'None',
    [string]$OutDir,
    [switch]$NoOpen,
    [switch]$SkipFiles,
    [switch]$SkipBrowsers,
    [switch]$SkipDeepSignatures,
    # The deep check is on by default now. Still accepted, so that a command written for 2.0.0 runs.
    [Parameter(DontShow = $true)][switch]$DeepSignatures,
    [string]$Ref = 'v2',
    [Parameter(DontShow = $true)][int]$Relaunched = 0,
    # For the app (app/), which shows the progress of an unattended run itself.
    [Parameter(DontShow = $true)][switch]$Events,
    [Parameter(DontShow = $true)][string]$CancelFile,
    # For the tests, which run on other systems. Both are ignored on Windows.
    [Parameter(DontShow = $true)][string]$TestRoot,
    [Parameter(DontShow = $true)][string]$TestBase
)

# Everything lives in this block, so that "irm | iex" leaves no functions behind in the user's session.
# Only Windows' own modules, from the first command on. The user's module folder normally comes first, and a module planted
# there would run as administrator and could fake what the scan sees.
$pcCheckModules = $env:PSModulePath
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$pcCheckExit = try { & {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $Version = '2.0.1'
    $Games = @('Rainbow Six Siege', 'Counter Strike', 'Call of Duty: Black Ops 6', 'Fortnite', 'FiveM', 'Escape from Tarkov', 'Marvel Rivals', 'Valorant', 'Apex Legends')
    $OnWindows = $env:OS -eq 'Windows_NT'
    $Culture = [Globalization.CultureInfo]::InvariantCulture
    $SelfPath = ({ }).File          # empty under iex; $PSCommandPath could be that of a calling script

    # Minutes each collector may take. Whatever it has found by then is still used when it reacts to being cancelled.
    $Minutes = @{ Files = 45; Artifacts = 12; Events = 10; Browsers = 8; System = 5; Devices = 5; Network = 3; Games = 3 }
    $GraceSeconds = 20

    #region console

    function Write-Center([string]$Text, [ConsoleColor]$Color = 'White') {
        $width = 80
        try { if ($Host.UI.RawUI.WindowSize.Width -gt 0) { $width = $Host.UI.RawUI.WindowSize.Width } } catch { $width = 80 }
        Write-Host ((' ' * [Math]::Max(0, [int][Math]::Floor(($width - $Text.Length) / 2))) + $Text) -ForegroundColor $Color
    }

    function Show-Header([string]$Title) {
        try { Clear-Host } catch { Write-Host '' }
        Write-Host ''
        Write-Center "======== $Title ========" DarkRed
        Write-Host ''
    }

    function Show-Footer {
        Write-Host "`n"
        Write-Center '======== Written by @imluvvr on X ========' DarkRed
    }

    # One line for a program that shows the progress itself. ASCII only, so that no code page can damage a path.
    function Send-Status([Collections.IDictionary]$Data) {
        if (-not $Events) { return }
        $json = [regex]::Replace((ConvertTo-Json $Data -Compress -Depth 4), '[^\x20-\x7e]', [Text.RegularExpressions.MatchEvaluator] { param($m) '\u{0:x4}' -f [int]$m.Value[0] })
        [Console]::Out.WriteLine("@@pc $json")
        [Console]::Out.Flush()
    }

    function Send-Progress($Jobs) {
        if (-not $Events) { return }
        $list = foreach ($j in $Jobs) {
            $p = $null; $done = 0; $total = 0
            if ($j.State -eq 'running') {
                $null = $j.Context.Progress.TryGetValue($j.Name, [ref]$p)
                if ($p) { $done = $p.Done; $total = $p.Total }
            }
            @{ name = $j.Name; state = $j.State; done = $done; total = $total }
        }
        Send-Status @{ jobs = @($list) }
    }

    function Test-Stop { if ($CancelFile -and [IO.File]::Exists($CancelFile)) { throw 'The check was stopped.' } }

    # Names of files and devices are not trusted: no escape sequences, control or direction characters.
    function ConvertTo-ConsoleText([string]$Text, [int]$Max = 0) {
        $t = [regex]::Replace([string]$Text, '\p{C}', '?')
        if ($Max -gt 3 -and $t.Length -gt $Max) { $t = $t.Substring(0, $Max - 3) + '...' }
        $t
    }

    # Breaks text into indented lines at spaces.
    function Format-Wrapped([string]$Text, [int]$Width, [string]$First, [string]$Next) {
        $line = $First
        foreach ($word in (ConvertTo-ConsoleText $Text 1000) -split ' ') {
            if ($line.Length + $word.Length -ge $Width -and $line.Trim().Length -gt 1) { $line.TrimEnd(); $line = $Next }
            $line += $word + ' '
        }
        $line.TrimEnd()
    }

    # One pressed key as '0'..'9', a letter, 'Esc' or 'Enter'.
    function Read-Key {
        while ($true) {
            try { $k = $Host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown') }
            catch {
                # A host without single keys, such as the ISE.
                $line = [string](Read-Host 'Type a number and press Enter (empty = back)')
                if ($line.Trim().Length -eq 0) { return 'Esc' }
                return $line.Trim().Substring(0, 1).ToUpperInvariant()
            }
            if ($k.VirtualKeyCode -eq 27 -or [int]$k.Character -eq 27) { return 'Esc' }
            if ([int]$k.Character -eq 13 -or [int]$k.Character -eq 10) { return 'Enter' }
            if ([int]$k.Character -gt 32) { return ([string]$k.Character).ToUpperInvariant() }     # Shift and the like alone have no character
        }
    }

    function Wait-AnyKey([string]$Text) {
        Write-Host ''
        Write-Center $Text DarkGray
        $null = Read-Key
    }

    #endregion
    #region menu

    function Format-Switch([bool]$On) { if ($On) { 'ON ' } else { 'OFF' } }

    function Show-MainMenu($Settings) {
        $message = $null
        while ($true) {
            Show-Header 'Windows OS Deep Scan'
            $gameColor = 'DarkCyan'; if ($Settings.Game -ne 'None') { $gameColor = 'Green' }
            Write-Center "Game Selected: $($Settings.Game)" $gameColor
            Write-Center "Output Path: $($Settings.OutDir)" DarkCyan
            Write-Host ''
            if ($message) { Write-Center $message Red; Write-Host ''; $message = $null }
            Write-Center '1) Start Scan   ' DarkGreen
            Write-Center '2) Select Game  ' DarkGreen
            Write-Center '3) Output Folder' DarkGreen
            Write-Center '4) Options      ' DarkGreen
            Write-Host ''
            Write-Center 'Esc) Exit Program' DarkGreen
            Show-Footer
            switch (Read-Key) {
                '1' { return $true }
                '2' { Show-GameMenu $Settings }
                '3' { $message = Select-OutDir $Settings }
                '4' { Show-OptionsMenu $Settings }
                'Esc' { return $false }
                default { $message = 'That is not a valid option!' }
            }
        }
    }

    function Show-GameMenu($Settings) {
        $message = $null
        while ($true) {
            Show-Header 'Select Game'
            if ($message) { Write-Center $message Red; Write-Host '' }
            $long = ($Games | Measure-Object -Property Length -Maximum).Maximum
            for ($i = 0; $i -lt $Games.Count; $i++) { Write-Center ("$($i + 1)) " + $Games[$i].PadRight($long)) DarkGreen }
            Write-Center ('0) ' + 'None'.PadRight($long)) DarkGreen
            Write-Host ''
            Write-Center 'Esc) Back' DarkGreen
            Show-Footer
            $key = Read-Key
            if ($key -eq 'Esc') { return }
            if ($key -eq '0') { $Settings.Game = 'None'; return }
            if ($key -match '^[1-9]$' -and [int]$key -le $Games.Count) { $Settings.Game = $Games[[int]$key - 1]; return }
            $message = 'That is not a valid option!'
        }
    }

    function Show-OptionsMenu($Settings) {
        $message = $null
        while ($true) {
            Show-Header 'Options'
            if ($message) { Write-Center $message Red; Write-Host ''; $message = $null }
            Write-Center "1) $(Format-Switch $Settings.Browsers) | Browser Downloads Scan" DarkGreen
            Write-Center "2) $(Format-Switch $Settings.Files) | File System Scan      " DarkGreen
            Write-Center "3) $(Format-Switch $Settings.Deep) | Deep Signature Check  " DarkGreen
            Write-Host ''
            Write-Center 'Deep signature check also verifies the Windows component stores. Turn it off for a faster check.' DarkGray
            Write-Host ''
            Write-Center 'Esc) Back' DarkGreen
            Show-Footer
            switch (Read-Key) {
                '1' { $Settings.Browsers = -not $Settings.Browsers }
                '2' { $Settings.Files = -not $Settings.Files }
                '3' { $Settings.Deep = -not $Settings.Deep }
                'Esc' { return }
                'Enter' { return }
                default { $message = 'That is not a valid option!' }
            }
        }
    }

    # Returns a message when the choice cannot be used.
    function Select-OutDir($Settings) {
        $picked = $null
        try {
            Add-Type -AssemblyName System.Windows.Forms
            $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
            $dialog.Description = 'Folder for the reports'
            $dialog.ShowNewFolderButton = $true
            if (Test-Path -LiteralPath $Settings.OutDir) { $dialog.SelectedPath = $Settings.OutDir }
            if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $picked = $dialog.SelectedPath }
        }
        catch { $picked = [string](Read-Host 'Folder for the reports (empty = no change)') }
        if ([string]::IsNullOrWhiteSpace($picked)) { return }
        try { $Settings.OutDir = Initialize-OutDir $picked.Trim().Trim('"') } catch { return "Cannot write there: $(ConvertTo-ConsoleText $_.Exception.Message 100)" }
    }

    function Get-NoticeLines($Settings) {
        '  This check reads, on this PC only:'
        if ($Settings.Files) { '   - program files on all fixed and removable drives: name, signature, version information, hash' }
        '   - traces of programs that were run: prefetch, registry, event logs, change journal'
        if ($Settings.Browsers) { '   - the DOWNLOAD HISTORY of the browsers of every user account, with the page each file came from' }
        '   - hardware, displays, firmware and security settings, network ports, names of local game accounts'
        ''
        '  Nothing about this PC is uploaded, and no setting or file on it is changed.'
        '  The result is one HTML file. It holds user names, file names and web links, so choose who gets it:'
        "  $($Settings.OutDir)"
    }

    function Confirm-Scan($Settings) {
        $message = $null
        while ($true) {
            Show-Header 'Before the Scan'
            foreach ($l in Get-NoticeLines $Settings) { Write-Host $l -ForegroundColor Gray }
            Write-Host ''
            if ($Settings.Game -eq 'None') { Write-Center 'You have not selected a game. Words that only matter for one game are not used.' Yellow; Write-Host '' }
            if ($message) { Write-Center $message Red; Write-Host '' }
            Write-Center 'Does the owner of this PC agree?' DarkCyan
            Write-Host ''
            Write-Center '1) Yes, start' DarkGreen
            Write-Center '2) No, back  ' DarkGreen
            Show-Footer
            switch (Read-Key) {
                '1' { return $true }
                '2' { return $false }
                'Esc' { return $false }
                default { $message = 'That is not a valid option!' }
            }
        }
    }

    function Show-ExitScreen {
        Show-Header 'Windows OS Deep Scan'
        Write-Center 'Main Developer: @imluvvr on X' DarkCyan
        Write-Center 'BIOS Info Detections: @ScaRMR6 on X' DarkCyan
        Write-Host ''
        Write-Center '======== Program Exited ========' DarkRed
        Write-Host ''
        Start-Sleep -Seconds 2
    }

    #endregion
    #region environment

    function Test-Administrator {
        if (-not $OnWindows) { return $false }
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        try { return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } finally { $id.Dispose() }
    }

    # Quotes one argument for a command line by the rules of the C runtime.
    function ConvertTo-NativeArgument([string]$Value) {
        '"' + [regex]::Replace([regex]::Replace($Value, '(\\*)"', '$1$1\"'), '(\\+)$', '$1$1') + '"'
    }

    function ConvertTo-Literal([string]$Value) { "'" + [Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($Value) + "'" }

    # The arguments for a new powershell.exe that carries on with the same options.
    function Get-RelaunchArguments([string]$File, [string]$Url, [Collections.IDictionary]$Options) {
        $list = foreach ($name in $Options.Keys) {
            $v = $Options[$name]
            if ($v -is [bool]) { if ($v) { "-$name" } }
            elseif ($File) { "-$name $(ConvertTo-NativeArgument ([string]$v))" }
            else { "-$name $(ConvertTo-Literal ([string]$v))" }
        }
        if ($File) { return "-NoProfile -ExecutionPolicy Bypass -File $(ConvertTo-NativeArgument $File) $($list -join ' ')" }
        $code = "[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; & ([scriptblock]::Create((Invoke-RestMethod -UseBasicParsing -Uri $(ConvertTo-Literal $Url)))) $($list -join ' ')"
        # The first window closes, so a failed download must stay readable in the new one.
        if (-not $Options['Unattended']) { $code = "try { $code } catch { Write-Host `$_; `$null = Read-Host 'Press Enter to close' }" }
        "-NoProfile -ExecutionPolicy Bypass -Command $(ConvertTo-NativeArgument $code)"
    }

    # 'host' = not 64-bit Windows PowerShell 5.1, 'admin' = no administrator rights, $null = fine as it is.
    function Get-RelaunchReason([string]$Edition, [bool]$Is64Process, [bool]$Is64System, [bool]$IsAdmin) {
        if ($Is64System -and -not $Is64Process) { return 'host' }
        if (-not $IsAdmin) { return 'admin' }
        if ($Edition -eq 'Core') { return 'host' }
    }

    # Ends the window PcCheck was started from, once another one has taken over. Editors that host PowerShell stay open.
    function Close-Console { if ($Host.Name -eq 'ConsoleHost') { $Host.SetShouldExit(0) } }

    function Invoke-Relaunch([string]$Reason, [Collections.IDictionary]$Options) {
        $folder = 'System32'
        if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $folder = 'Sysnative' }
        $start = @{
            FilePath     = Join-Path $env:windir "$folder\WindowsPowerShell\v1.0\powershell.exe"
            ArgumentList = Get-RelaunchArguments $SelfPath "$BaseUrl/PcCheck.ps1" $Options
            PassThru     = $true
        }
        if ($SelfPath -and $Reason -eq 'admin') {
            # Mapped drives belong to the normal session; the elevated one would not find the script.
            $drive = [IO.Path]::GetPathRoot($SelfPath)
            if ($drive -match '^[A-Za-z]:' -and ([IO.DriveInfo]$drive).DriveType -eq 'Network') { Write-Host '  PcCheck cannot start from a network drive. Copy the folder to this PC first.' -ForegroundColor Red; return 1 }
        }
        # Elevation goes through a 64-bit service that does not know Sysnative, so a 32-bit host changes first and asks for rights later.
        if ($Reason -eq 'admin') { $start.Verb = 'RunAs' }
        elseif (Test-Administrator) { $start.NoNewWindow = $true }      # no rights to ask for, so it can stay in this window
        try { $p = Start-Process @start; $null = $p.Handle }            # without the handle 5.1 loses the exit code
        catch {
            Write-Host "`n  PcCheck needs administrator rights to read prefetch, event logs and the other user accounts." -ForegroundColor Yellow
            Write-Host "  Windows did not start it: $(ConvertTo-ConsoleText $_.Exception.Message 200)" -ForegroundColor Yellow
            return 1
        }
        if ($start.NoNewWindow -or $Settings.Unattended) { $p.WaitForExit(); return $p.ExitCode }
        Write-Host "`n  PcCheck continues in a new window." -ForegroundColor Green
        Close-Console
        return 0
    }

    function Get-DefaultOutDir {
        $docs = [Environment]::GetFolderPath('MyDocuments')
        if (-not $docs) { $docs = [Environment]::GetFolderPath('UserProfile') }
        Join-Path $docs 'PC Scans'
    }

    # Returns the full path after proving that a file can be created there.
    function Initialize-OutDir([string]$Path) {
        $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
        $null = [IO.Directory]::CreateDirectory($full)
        $probe = Join-Path $full ('.pccheck-' + [guid]::NewGuid().ToString('N'))
        $s = New-Object IO.FileStream($probe, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None, 16, [IO.FileOptions]::DeleteOnClose)
        $s.Dispose()
        $full
    }

    # Holds copies of locked files (browser databases, registry hives), so nobody else may read it.
    function New-WorkDir {
        $name = 'PcCheck-' + [guid]::NewGuid().ToString('N')
        if (-not $OnWindows) { return [IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) $name)).FullName }
        $path = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) $name
        $acl = New-Object Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $admins = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
        $acl.SetOwner($admins)
        foreach ($sid in $admins, (New-Object Security.Principal.SecurityIdentifier('S-1-5-18'))) {
            $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
        }
        [IO.Directory]::CreateDirectory($path, $acl).FullName       # created with these rights, never open for a moment
    }

    function Remove-WorkDir([string]$Path) {
        for ($i = 0; $i -lt 20 -and [IO.Directory]::Exists($Path); $i++) {
            try {
                foreach ($f in [IO.Directory]::GetFiles($Path, '*', 'AllDirectories')) { [IO.File]::SetAttributes($f, 'Normal') }     # copies keep "read-only"
                [IO.Directory]::Delete($Path, $true)
                return
            }
            catch { [Threading.Thread]::Sleep(250) }     # Start-Sleep refuses to work after Ctrl+C
        }
        if ([IO.Directory]::Exists($Path)) { Write-Host "  Temporary files could not be removed. Please delete this folder: $Path" -ForegroundColor Yellow }
    }

    # Left behind when the window was closed during a scan. Only folders owned by Administrators are touched: anyone
    # may create a folder or a link in ProgramData, but nobody else can make Administrators its owner.
    function Remove-OldWorkDirs {
        if (-not $OnWindows) { return }
        try {
            foreach ($d in Get-ChildItem -LiteralPath ([Environment]::GetFolderPath('CommonApplicationData')) -Directory -Filter 'PcCheck-*' -Force -ErrorAction SilentlyContinue) {
                if ($d.Name -notmatch '^PcCheck-[0-9a-f]{32}$' -or ($d.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $d.CreationTimeUtc -gt [DateTime]::UtcNow.AddDays(-1)) { continue }
                $owner = [IO.Directory]::GetAccessControl($d.FullName, 'Owner').GetOwner([Security.Principal.SecurityIdentifier])
                if ($owner.Value -eq 'S-1-5-32-544') { [IO.Directory]::Delete($d.FullName, $true) }
            }
        }
        catch { Write-Verbose "Old work folders: $($_.Exception.Message)" }
    }

    function Get-UserProfiles {
        if (-not $OnWindows) { return }
        $list = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList')
        if (-not $list) { return }
        try {
            foreach ($sid in $list.GetSubKeyNames()) {
                if ($sid -notmatch '^S-1-(5-21|12-1)-[0-9-]+$') { continue }     # local, domain and Entra ID accounts
                $k = $list.OpenSubKey($sid)
                if (-not $k) { continue }
                try { $path = [string]$k.GetValue('ProfileImagePath') } finally { $k.Dispose() }
                if (-not $path) { continue }
                $u = New-Object PcCheck.UserProfile
                $u.Sid = $sid; $u.Path = [Environment]::ExpandEnvironmentVariables($path); $u.Name = Split-Path $path -Leaf
                try { $u.Name = ((New-Object Security.Principal.SecurityIdentifier($sid)).Translate([Security.Principal.NTAccount]).Value -split '\\')[-1] }
                catch { Write-Verbose "No name for $sid" }
                $hive = [Microsoft.Win32.Registry]::Users.OpenSubKey($sid)
                if ($hive) { $u.HiveLoaded = $true; $hive.Dispose() }
                $u
            }
        }
        finally { $list.Dispose() }
    }

    function Get-OsText {
        if (-not $OnWindows) { return [Environment]::OSVersion.VersionString }
        $v = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $name = [string]$v.ProductName
        if ([int]$v.CurrentBuildNumber -ge 22000) { $name = $name -replace '^Windows 10', 'Windows 11' }     # Windows 11 still calls itself 10 here
        $release = $v.DisplayVersion; if (-not $release) { $release = $v.ReleaseId }
        "$name $release (build $($v.CurrentBuildNumber).$($v.UBR))"
    }

    #endregion
    #region loading

    function Get-Sha256([byte[]]$Bytes) {
        $sha = [Security.Cryptography.SHA256]::Create()
        try { ([BitConverter]::ToString($sha.ComputeHash($Bytes)) -replace '-').ToLowerInvariant() } finally { $sha.Dispose() }
    }

    function ConvertFrom-Utf8([byte[]]$Bytes) { [Text.Encoding]::UTF8.GetString($Bytes).TrimStart([char]0xFEFF) }

    # Downloads several files at once into memory. A file that fails is tried three times.
    function Get-WebFiles([string]$Base, [string[]]$Paths, [int]$TimeoutSeconds = 120) {
        $result = @{}; $tries = @{}; $running = @()
        $queue = New-Object Collections.Queue (, $Paths)
        $until = [DateTime]::UtcNow.AddSeconds($TimeoutSeconds)
        try {
            while ($queue.Count -gt 0 -or $running.Count -gt 0) {
                while ($queue.Count -gt 0 -and $running.Count -lt 6) {
                    $c = New-Object Net.WebClient
                    $c.Headers.Add('User-Agent', 'PcCheck')
                    if ($c.Proxy) { $c.Proxy.Credentials = [Net.CredentialCache]::DefaultCredentials }
                    $p = $queue.Dequeue(); $tries[$p] = 1 + $tries[$p]
                    $running += @{ Path = $p; Client = $c; Task = $c.DownloadDataTaskAsync([Uri]"$Base/$p") }
                }
                Start-Sleep -Milliseconds 20
                $still = @()
                foreach ($w in $running) {
                    if (-not $w.Task.IsCompleted) { $still += $w; continue }
                    $w.Client.Dispose()
                    if ($w.Task.Status -eq 'RanToCompletion') { $result[$w.Path] = $w.Task.Result; continue }
                    if ($tries[$w.Path] -lt 3) { Start-Sleep -Milliseconds 300; $queue.Enqueue($w.Path); continue }
                    $why = 'cancelled'; if ($w.Task.Exception) { $why = $w.Task.Exception.GetBaseException().Message }
                    throw "$($w.Path) could not be downloaded from $Base ($why)"
                }
                $running = $still
                if ([DateTime]::UtcNow -gt $until) { throw "The files could not be downloaded from $Base within $TimeoutSeconds seconds." }
            }
        }
        finally { foreach ($w in $running) { if (-not $w.Task.IsCompleted) { $w.Client.CancelAsync() }; $w.Client.Dispose() } }
        $result
    }

    # Reads the manifest and every file it lists, from the script's folder or the web, and checks each one.
    function Get-Sources([string]$Root, [string]$Base) {
        $read = { param($paths) if ($Root) { $r = @{}; foreach ($p in $paths) { $r[$p] = [IO.File]::ReadAllBytes((Join-Path $Root $p)) }; $r } else { Get-WebFiles $Base $paths } }
        $manifest = ConvertFrom-Utf8 (& $read 'manifest.json')['manifest.json'] | ConvertFrom-Json
        if ($manifest.version -ne $Version) {
            throw "This is PcCheck $Version, but the other files belong to version $($manifest.version). Right after an update the download servers can mix versions for a few minutes: get PcCheck.ps1 again and retry."
        }
        $allowed = '^src/(native/[\w.-]+\.cs|collectors/[\w.-]+\.ps1|rules/[\w.-]+\.json|report/template\.html)$'
        $files = @($manifest.files)
        foreach ($f in $files) { if ($f.path -notmatch $allowed) { throw "The manifest lists a file that does not belong to PcCheck: $(ConvertTo-ConsoleText $f.path 100)" } }
        $bytes = & $read @($files | ForEach-Object { $_.path })
        $texts = @{}
        foreach ($f in $files) {
            if ((Get-Sha256 $bytes[$f.path]) -ne $f.sha256) {
                $hint = 'Right after an update the download servers can mix versions for a few minutes, so try again later. If it stays like this, do not use this copy.'
                if ($Root) { $hint = 'Download the whole folder again. If you changed a file yourself, run tools/Build-Manifest.ps1.' }
                throw "$($f.path) is not the file that manifest.json describes, so nothing was run. $hint"
            }
            $texts[$f.path] = ConvertFrom-Utf8 $bytes[$f.path]
        }
        if (-not $texts.ContainsKey('src/report/template.html')) { throw 'The report template is missing from the manifest.' }
        $texts
    }

    # Compiles all C# once. Types cannot be unloaded, so a second scan in the same session uses them again.
    function Import-Native([hashtable]$Texts, [string]$TempDir) {
        $names = @($Texts.Keys | Where-Object { $_ -like 'src/native/*' } | Sort-Object { $_.ToLowerInvariant() })
        $source = (@($names | ForEach-Object { $Texts[$_] }) -join "`n")
        $hash = Get-Sha256 ([Text.Encoding]::UTF8.GetBytes($source))
        if ('PcCheck.ScanContext' -as [type]) {
            if ([AppDomain]::CurrentDomain.GetData('PcCheck.Source') -eq $hash) { return }
            throw 'Another version of PcCheck was already used in this PowerShell window. Close the window and start again.'
        }
        $options = @{ TypeDefinition = $source; Language = 'CSharp'; IgnoreWarnings = $true; WarningAction = 'SilentlyContinue' }
        if ($PSVersionTable.PSEdition -ne 'Core') {
            $framework = [Runtime.InteropServices.RuntimeEnvironment]::GetRuntimeDirectory()
            $options.ReferencedAssemblies = 'System.dll', 'System.Core.dll', 'System.Xml.dll' | ForEach-Object { Join-Path $framework $_ }
        }
        # The compiler goes through temporary files, which must not lie where another program could swap them.
        $old = $env:TEMP, $env:TMP
        try { $env:TEMP = $TempDir; $env:TMP = $TempDir; Add-Type @options }
        finally { $env:TEMP = $old[0]; $env:TMP = $old[1] }
        [AppDomain]::CurrentDomain.SetData('PcCheck.Source', $hash)
    }

    #endregion
    #region running

    # What one job looks like on the console: "Files      [#####-----]  50%  0:12  C:\Games"
    function Format-JobLine($Job, [int]$Width) {
        $mid = ''.PadRight(18); $text = ''
        if ($Job.State -eq 'running') {
            $p = $null; $null = $Job.Context.Progress.TryGetValue($Job.Name, [ref]$p)
            $text = 'working'
            if ($p) {
                $text = $p.Text
                if ($p.Total -gt 0) {
                    $part = [Math]::Max(0.0, [Math]::Min(1.0, [double]$p.Done / $p.Total)); $fill = [int][Math]::Floor($part * 10)
                    $mid = ('[' + ('#' * $fill).PadRight(10, '-') + '] ' + ([int][Math]::Floor($part * 100)).ToString().PadLeft(3) + '%').PadRight(18)
                }
                elseif ($p.Done -gt 0) { $mid = ([string]$p.Done).PadRight(18) }
            }
        }
        else {
            $mid = $Job.State.PadRight(18)
            if ($Job.Result -and $Job.Result.Errors.Count -gt 0) { $text = $Job.Result.Errors[0] }
        }
        $time = '{0}:{1:00}' -f [int][Math]::Floor($Job.Watch.Elapsed.TotalMinutes), $Job.Watch.Elapsed.Seconds
        $line = '  ' + $Job.Name.PadRight(11) + $mid + ' ' + $time.PadLeft(5) + '  ' + (ConvertTo-ConsoleText $text)
        if ($line.Length -gt $Width) { $line = $line.Substring(0, $Width) }
        $line.PadRight($Width)
    }

    function New-View([int]$Lines) {
        $v = @{ Live = $false; Top = 0; Lines = $Lines; Said = @{}; Next = [DateTime]::UtcNow.AddSeconds(15) }
        try {
            if ($Host.Name -eq 'ConsoleHost' -and -not [Console]::IsOutputRedirected -and [Console]::WindowHeight -gt $Lines + 1 -and [Console]::WindowWidth -ge 50) {
                for ($i = 0; $i -lt $Lines; $i++) { Write-Host '' }
                $v.Top = [Console]::CursorTop - $Lines
                $v.Live = $v.Top -ge 0
                if ($v.Live) { [Console]::CursorVisible = $false }
            }
        }
        catch { $v.Live = $false }
        $v
    }

    function Update-View($View, $Jobs) {
        $color = @{ running = 'Gray'; ok = 'DarkGreen'; partial = 'Yellow'; failed = 'Red'; skipped = 'DarkGray' }
        if ($View.Live) {
            try {
                $width = [Console]::WindowWidth - 1
                for ($i = 0; $i -lt $Jobs.Count; $i++) {
                    [Console]::SetCursorPosition(0, $View.Top + $i)
                    Write-Host (Format-JobLine $Jobs[$i] $width) -ForegroundColor $color[$Jobs[$i].State] -NoNewline
                }
                [Console]::SetCursorPosition(0, $View.Top + $Jobs.Count)
                return
            }
            catch { $View.Live = $false; Write-Host '' }
        }
        # Plain lines: each change of state, and now and then what is still running.
        $due = [DateTime]::UtcNow -ge $View.Next
        foreach ($j in $Jobs) {
            if ($View.Said[$j.Name] -eq $j.State -and -not ($due -and $j.State -eq 'running')) { continue }
            $View.Said[$j.Name] = $j.State
            Write-Host (Format-JobLine $j 118).TrimEnd() -ForegroundColor $color[$j.State]
        }
        if ($due) { $View.Next = [DateTime]::UtcNow.AddSeconds(15) }
    }

    function Close-View($View) { if ($View -and $View.Live) { try { [Console]::CursorVisible = $true } catch { Write-Verbose 'No cursor' } } }

    $Bootstrap = {
        param($Text, $Arguments)
        [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::InvariantCulture
        [Threading.Thread]::CurrentThread.CurrentUICulture = [Globalization.CultureInfo]::InvariantCulture
        $ProgressPreference = 'SilentlyContinue'
        & ([scriptblock]::Create($Text)) @Arguments
    }.ToString()

    function Start-Job2($Pool, [string]$Name, [string]$Text, [object[]]$Arguments, $Context, [double]$LimitMinutes, $Cancel) {
        $ps = [PowerShell]::Create()
        $ps.RunspacePool = $Pool
        $null = $ps.AddScript($Bootstrap).AddArgument($Text).AddArgument($Arguments)
        @{ Name = $Name; Shell = $ps; Handle = $ps.BeginInvoke(); Context = $Context; Cancel = $Cancel; Limit = [TimeSpan]::FromMinutes($LimitMinutes); Watch = [Diagnostics.Stopwatch]::StartNew(); State = 'running'; Result = $null; Cancelled = $false; Output = $null }
    }

    function New-Result([string]$Name, [string]$Status, [string]$Why) {
        $r = New-Object PcCheck.CollectorResult($Name)
        $r.Status = $Status
        if ($Why) { $r.Errors.Add($Why) }
        $r
    }

    # The cause, without "Exception calling Run with 1 argument(s)" around it.
    function Get-ErrorText($Exception) { while ($Exception.InnerException) { $Exception = $Exception.InnerException }; [string]$Exception.Message }

    # Turns whatever a finished collector left behind into exactly one CollectorResult.
    function Receive-Collector($Job) {
        $why = $null; $output = @()
        try { $output = @($Job.Shell.EndInvoke($Job.Handle)) } catch { $why = Get-ErrorText $_.Exception }
        $found = @($output | Where-Object { $_ -is [PcCheck.CollectorResult] })
        $messages = @($Job.Shell.Streams.Error | Select-Object -First 5 | ForEach-Object { Get-ErrorText $_.Exception })
        if ($found.Count -eq 0) {
            if (-not $why) { $why = 'it returned no result'; if ($messages.Count -gt 0) { $why = $messages[0] } }
            $r = New-Result $Job.Name 'failed' $why
        }
        else {
            $r = $found[$found.Count - 1].PSObject.BaseObject
            $r.Name = $Job.Name
            if ($why) { $r.Fail($why) }
            foreach ($m in $messages) { $r.Fail($m) }
        }
        if ($Job.Cancelled) { $r.CutShort = $true; $r.Fail("stopped after the limit of $($Job.Limit.TotalMinutes.ToString($Culture)) minutes, so it is incomplete") }
        if ($r.ElapsedMs -le 0) { $r.ElapsedMs = $Job.Watch.ElapsedMilliseconds }
        $r
    }

    function Complete-Jobs($Jobs, $View) {
        while ($true) {
            $busy = $false
            foreach ($j in $Jobs) {
                if ($j.State -ne 'running') { continue }
                if ($j.Handle.IsCompleted) {
                    $j.Watch.Stop()
                    $j.Result = Receive-Collector $j
                    $j.State = $j.Result.Status; if ($j.State -notmatch '^(ok|partial|failed|skipped)$') { $j.State = 'partial' }
                    $j.Shell.Dispose()
                    continue
                }
                if (-not $j.Cancelled -and $j.Watch.Elapsed -gt $j.Limit) { $j.Cancelled = $true; $j.Cancel.Cancel() }
                elseif ($j.Cancelled -and $j.Watch.Elapsed.TotalSeconds -gt $j.Limit.TotalSeconds + $GraceSeconds) {
                    # It does not react, perhaps because a driver call hangs. Go on without it and do not wait for the stop.
                    $j.Watch.Stop()
                    $null = $j.Shell.BeginStop($null, $null)
                    [AppDomain]::CurrentDomain.SetData('PcCheck.Stuck', $true)
                    $j.Result = New-Result $j.Name 'failed' "no answer within $($j.Limit.TotalMinutes.ToString($Culture)) minutes"
                    $j.Result.ElapsedMs = $j.Watch.ElapsedMilliseconds
                    $j.State = 'failed'
                    continue
                }
                $busy = $true
            }
            Update-View $View $Jobs
            Send-Progress $Jobs
            if (-not $busy) { return }
            Test-Stop
            Start-Sleep -Milliseconds 200
        }
    }

    function New-ScanContext($Settings, [hashtable]$Texts, [string]$WorkDir) {
        $c = New-Object PcCheck.ScanContext
        $c.IsAdmin = Test-Administrator
        $c.Game = $Settings.Game
        $c.WorkDir = $WorkDir
        $c.StartedUtc = [DateTime]::UtcNow
        $c.ScanFiles = $Settings.Files
        $c.ScanBrowsers = $Settings.Browsers
        $c.DeepSignatures = $Settings.Deep
        if ($OnWindows) { $c.BootUtc = [PcCheck.HostInfo]::BootUtc(); $c.Paths.LoadFromSystem() }
        foreach ($u in @(Get-UserProfiles)) { if ($u) { $c.Users.Add($u) } }
        foreach ($k in $Texts.Keys) { if ($k -like 'src/rules/*') { $c.Rules[$k.Substring(10)] = $Texts[$k] } }
        $c
    }

    # Runs the whole scan and returns @{ Path; Report }.
    function Invoke-Scan($Settings, [string]$Root, [string]$Base) {
        $work = $null; $pool = $null; $view = $null; $jobs = @(); $final = $null
        $oldPolicy = $env:PSExecutionPolicyPreference
        try {
            $Settings.OutDir = Initialize-OutDir $Settings.OutDir
            Send-Status @{ stage = 'loading' }
            Write-Host "`n  Loading PcCheck $Version from $(if ($Root) { $Root } else { $Base })" -ForegroundColor Gray
            $texts = Get-Sources $Root $Base
            Remove-OldWorkDirs
            $work = New-WorkDir
            Write-Host '  Preparing' -ForegroundColor Gray
            Import-Native $texts $work
            [PcCheck.ReportWriter]::CheckTemplate($texts['src/report/template.html'])
            $context = New-ScanContext $Settings $texts $work

            # Windows' own script modules (PnpDevice, NetTCPIP) do not load under the default policy. This variable counts for this process only.
            if ($OnWindows) { $env:PSExecutionPolicyPreference = 'Bypass' }
            $collectors = @($texts.Keys | Where-Object { $_ -like 'src/collectors/*' } | Sort-Object)
            $pool = [RunspaceFactory]::CreateRunspacePool(1, [Math]::Max(2, $collectors.Count + 1))
            $pool.Open()
            Test-Stop
            Write-Host "  Scanning. Large drives take several minutes. Ctrl+C stops the check.`n" -ForegroundColor Gray
            foreach ($path in $collectors) {
                $name = [IO.Path]::GetFileNameWithoutExtension($path)
                if (($name -eq 'Files' -and -not $Settings.Files) -or ($name -eq 'Browsers' -and -not $Settings.Browsers)) {
                    $jobs += @{ Name = $name; State = 'skipped'; Watch = New-Object Diagnostics.Stopwatch; Result = New-Result $name 'skipped' 'turned off in the options'; Context = $context }
                    continue
                }
                $limit = 5; if ($Minutes.ContainsKey($name)) { $limit = $Minutes[$name] }
                if ($name -eq 'Files' -and $Settings.Deep) { $limit *= 2 }
                $cancel = New-Object Threading.CancellationTokenSource
                $own = [PcCheck.HostInfo]::CopyContext($context, $cancel.Token)     # its own token: one collector can be stopped alone
                $jobs += Start-Job2 $pool $name $texts[$path] (, $own) $own $limit $cancel
            }
            $view = New-View $jobs.Count
            Complete-Jobs $jobs $view
            Close-View $view; $view = $null

            $meta = New-Object PcCheck.ReportMeta
            $meta.Version = $Version
            $meta.ScanId = [guid]::NewGuid().ToString('N').Substring(0, 12)
            $meta.Computer = [Environment]::MachineName
            $meta.User = [Environment]::UserName
            $meta.Os = Get-OsText
            $meta.FinishedUtc = [DateTime]::UtcNow
            $meta.TzOffsetMin = [int][TimeZoneInfo]::Local.GetUtcOffset([DateTime]::UtcNow).TotalMinutes
            $file = Join-Path $Settings.OutDir ('pc_check_' + [DateTime]::Now.ToString('yyyy-MM-dd-HH-mm-ss', $Culture) + '.html')
            [PcCheck.CollectorResult[]]$results = @($jobs | ForEach-Object { $_.Result })
            foreach ($j in $jobs) { $j.Result = $null }

            Write-Host "`n  Putting the report together" -ForegroundColor Gray
            Send-Status @{ stage = 'report' }
            $final = [PowerShell]::Create(); $final.RunspacePool = $pool
            $code = { param($Context, $Results, $Meta, $Template, $File) $r = [PcCheck.Engine]::Build($Context, $Results, $Meta); [PcCheck.ReportWriter]::Save($r, $Template, $File); $r }.ToString()
            $null = $final.AddScript($Bootstrap).AddArgument($code).AddArgument(@($context, $results, $meta, $texts['src/report/template.html'], $file))
            $handle = $final.BeginInvoke()
            while (-not $handle.IsCompleted) { Start-Sleep -Milliseconds 100; Test-Stop }      # keeps Ctrl+C working
            $report = @($final.EndInvoke($handle) | Where-Object { $_ -is [PcCheck.ScanReport] })[0]
            $firstError = [string]($final.Streams.Error | Select-Object -First 1)
            $final.Dispose(); $final = $null
            if (-not $report) { throw "The report could not be written. $firstError" }
            @{ Path = $file; Report = $report }
        }
        finally {
            # Also runs after Ctrl+C.
            Close-View $view
            foreach ($j in $jobs) { if ($j.State -eq 'running') { try { $j.Cancel.Cancel(); $null = $j.Shell.BeginStop($null, $null) } catch { Write-Verbose $_.Exception.Message } } }
            if ($final) { try { $null = $final.BeginStop($null, $null) } catch { Write-Verbose $_.Exception.Message } }
            if ($pool) { try { $null = $pool.BeginClose($null, $null) } catch { Write-Verbose $_.Exception.Message } }
            $env:PSExecutionPolicyPreference = $oldPolicy
            if ($work) { Remove-WorkDir $work }
        }
    }

    function Show-Result($Done, [bool]$Clear) {
        if ($Clear) { Show-Header 'Scan Complete' } else { Write-Host '' }
        $v = $Done.Report.Verdict
        $colors = 'Green', 'Yellow', 'Yellow', 'Red', 'Red'
        $color = $colors[[int]$v.Tier]; if ($color -eq 'Green' -and $v.NotChecked.Count -gt 0) { $color = 'Yellow' }      # incomplete is not a pass
        Write-Host ('  ' + $v.Headline) -ForegroundColor $color
        Write-Host ''
        $width = 110; try { $width = [Math]::Max(60, $Host.UI.RawUI.WindowSize.Width - 1) } catch { $width = 110 }
        foreach ($r in $v.Reasons) { foreach ($l in Format-Wrapped $r $width '   - ' '     ') { Write-Host $l -ForegroundColor Gray } }
        Write-Host "`n  Full report: $($Done.Path)" -ForegroundColor DarkCyan
        Write-Host '  It shows the evidence for each item. A person should read it before anyone is judged.' -ForegroundColor DarkGray
    }

    # Through Explorer, so that the browser does not run with administrator rights.
    function Open-Report([string]$Path) {
        if (-not $OnWindows) { return }
        try { Start-Process -FilePath (Join-Path $env:windir 'explorer.exe') -ArgumentList (ConvertTo-NativeArgument $Path) }
        catch { Write-Host "  Open it yourself, Windows did not: $(ConvertTo-ConsoleText $_.Exception.Message 150)" -ForegroundColor Yellow }
    }

    #endregion
    #region main

    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') { Write-Host '  This PC restricts PowerShell (constrained language mode), so PcCheck cannot run.' -ForegroundColor Red; return 1 }
    if (-not $OnWindows -and -not $TestRoot -and -not $TestBase) { Write-Host '  PcCheck runs on Windows only.' -ForegroundColor Red; return 1 }
    if ($Ref -notmatch '^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$' -or $Ref.Contains('..')) { Write-Host '  -Ref must be the name of a branch, tag or commit.' -ForegroundColor Red; return 1 }
    $known = @(@('None') + $Games | Where-Object { $_ -eq $Game })
    if ($known.Count -eq 0) { Write-Host "  Unknown game. Use one of: None, $($Games -join ', ')" -ForegroundColor Red; return 1 }

    $BaseUrl = "https://raw.githubusercontent.com/imluvvr/pcchecker/$Ref"
    $root = $null
    if (-not $OnWindows) { if ($TestBase) { $BaseUrl = $TestBase }; $root = $TestRoot }
    elseif ($SelfPath) {
        $here = Split-Path $SelfPath -Parent
        if ((Test-Path -LiteralPath (Join-Path $here 'manifest.json')) -and (Test-Path -LiteralPath (Join-Path $here 'src\native'))) { $root = $here }
    }
    if ($OutDir) { try { $OutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir) } catch { Write-Host "  -OutDir is not a usable folder: $OutDir" -ForegroundColor Red; return 1 } }
    else { $OutDir = Get-DefaultOutDir }
    $Settings = @{ Unattended = [bool]$Unattended; Game = $known[0]; OutDir = $OutDir; Browsers = -not $SkipBrowsers; Files = -not $SkipFiles; Deep = -not $SkipDeepSignatures }

    $protocol = [Net.ServicePointManager]::SecurityProtocol
    $connections = [Net.ServicePointManager]::DefaultConnectionLimit
    $cultures = [Globalization.CultureInfo]::DefaultThreadCurrentCulture, [Globalization.CultureInfo]::DefaultThreadCurrentUICulture
    try {
        [Net.ServicePointManager]::SecurityProtocol = $protocol -bor [Net.SecurityProtocolType]::Tls12
        [Net.ServicePointManager]::DefaultConnectionLimit = 8

        if ($OnWindows) {
            $why = Get-RelaunchReason $PSVersionTable.PSEdition ([Environment]::Is64BitProcess) ([Environment]::Is64BitOperatingSystem) (Test-Administrator)
            if ($why) {
                if ($Relaunched -ge 3) { Write-Host '  PcCheck needs 64-bit Windows PowerShell 5.1 with administrator rights and could not start it.' -ForegroundColor Red; return 1 }
                # The folder is passed on because the administrator may be another account with another Documents folder.
                $options = [ordered]@{
                    Unattended = [bool]$Unattended; Game = $Settings.Game; OutDir = $Settings.OutDir; NoOpen = [bool]$NoOpen; SkipFiles = [bool]$SkipFiles
                    SkipBrowsers = [bool]$SkipBrowsers; SkipDeepSignatures = [bool]$SkipDeepSignatures; Ref = $Ref; Relaunched = $Relaunched + 1
                }
                return (Invoke-Relaunch $why $options)
            }
            if (-not [Environment]::Is64BitOperatingSystem) { Write-Host '  PcCheck needs 64-bit Windows.' -ForegroundColor Red; return 1 }
            $net = 0; try { $net = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full').Release } catch { $net = 0 }
            if ($PSVersionTable.PSVersion.Major -lt 5 -or $net -lt 461808) { Write-Host '  PcCheck needs Windows 10 version 1809 or later (PowerShell 5.1, .NET Framework 4.7.2).' -ForegroundColor Red; return 1 }
        }
        # Numbers and dates must not change with the language of the PC, on threads started from here on either.
        [Globalization.CultureInfo]::DefaultThreadCurrentCulture = $Culture
        [Globalization.CultureInfo]::DefaultThreadCurrentUICulture = $Culture

        if ($Settings.Unattended) {
            Get-NoticeLines $Settings | ForEach-Object { Write-Host $_ -ForegroundColor Gray }
            try { $done = Invoke-Scan $Settings $root $BaseUrl }
            catch {
                $why = ConvertTo-ConsoleText (Get-ErrorText $_.Exception)
                Write-Host "`n  The check could not be completed: $why" -ForegroundColor Red
                Send-Status @{ error = $why }
                return 2
            }
            Show-Result $done $false
            Send-Status @{ done = @{ file = $done.Path; tier = [int]$done.Report.Verdict.Tier; notChecked = @($done.Report.Verdict.NotChecked) } }
            if (-not $NoOpen) { Open-Report $done.Path }
            return 0
        }

        $redirected = $false; try { $redirected = $Host.Name -eq 'ConsoleHost' -and [Console]::IsInputRedirected } catch { $redirected = $false }
        if ($redirected) { Write-Host '  There is no keyboard to answer the menu with. Use -Unattended if the owner of this PC has agreed to the check.' -ForegroundColor Red; return 1 }
        while (Show-MainMenu $Settings) {
            if (-not (Confirm-Scan $Settings)) { continue }
            Show-Header 'Scanning'
            try {
                $done = Invoke-Scan $Settings $root $BaseUrl
                Show-Result $done $true
                if (-not $NoOpen) { Open-Report $done.Path }
                $done = $null
            }
            catch { Write-Host "`n  The check could not be completed: $(ConvertTo-ConsoleText (Get-ErrorText $_.Exception))" -ForegroundColor Red }
            Show-Footer
            Wait-AnyKey 'Press any key to continue...'
        }
        Show-ExitScreen
        return 0
    }
    finally {
        [Net.ServicePointManager]::SecurityProtocol = $protocol
        [Net.ServicePointManager]::DefaultConnectionLimit = $connections
        [Globalization.CultureInfo]::DefaultThreadCurrentCulture = $cultures[0]
        [Globalization.CultureInfo]::DefaultThreadCurrentUICulture = $cultures[1]
    }

    #endregion
} }
catch { Write-Host "`n  PcCheck stopped: $($_.Exception.Message)" -ForegroundColor Red; 1 }
finally { $env:PSModulePath = $pcCheckModules }

# A window that PcCheck opened closes by itself, and the one before it is gone, so a failure waits to be read.
if ($Relaunched -gt 0 -and -not $Unattended -and [int](@($pcCheckExit)[-1]) -ne 0) { $null = Read-Host "`n  Press Enter to close" }

# PowerShell waits for a hung collector before it closes. Do not wait in a process that was started only for this check.
if ([AppDomain]::CurrentDomain.GetData('PcCheck.Stuck')) {
    $pcCheckLine = [Environment]::GetCommandLineArgs() -join ' '
    if ($Relaunched -gt 0 -or (({ }).File -and $pcCheckLine.Contains([IO.Path]::GetFileName(({ }).File)) -and $pcCheckLine -notmatch '-noexit')) { [Environment]::Exit([int](@($pcCheckExit)[-1])) }
}
# "exit" would close the window of someone who used "irm | iex", so only a saved script that nobody watches sets a code.
if ($Unattended -and ({ }).File) { exit ([int](@($pcCheckExit)[-1])) }
