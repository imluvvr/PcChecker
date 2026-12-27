param([PcCheck.ScanContext]$Ctx)
$r = New-Object PcCheck.CollectorResult 'Network'
$watch = [Diagnostics.Stopwatch]::StartNew()
$Ctx.Report('Network', 'listening ports', 0, 1)

# After a cancel each remaining step is recorded as missing and what was read stays.
function Test-Go([string]$What) {
    if (-not $Ctx.Token.IsCancellationRequested) { return $true }
    $r.Fail($What + ': the scan was stopped before this was read')
    $false
}

$procs = @{}; $services = @{}
try {
    if (Test-Go 'Process list') { foreach ($p in @(Get-CimInstance Win32_Process -Property ProcessId, Name, ExecutablePath -OperationTimeoutSec 15 -ErrorAction Stop)) { $procs[[int]$p.ProcessId] = $p } }
}
catch { $r.Fail('Process list: ' + $_.Exception.Message) }
try {
    if (Test-Go 'Service list') { foreach ($s in @(Get-CimInstance Win32_Service -Filter 'ProcessId > 0' -Property Name, ProcessId -OperationTimeoutSec 15 -ErrorAction Stop)) {
        $id = [int]$s.ProcessId
        if ($services.ContainsKey($id)) { $services[$id] += ', ' + $s.Name } else { $services[$id] = $s.Name }
    } }
}
catch { $r.Fail('Service list: ' + $_.Exception.Message) }

$rows = New-Object 'Collections.Generic.List[object]'
try { if (Test-Go 'TCP ports') { foreach ($c in @(Get-NetTCPConnection -State Listen -ErrorAction Stop)) { $rows.Add(@('TCP', $c.LocalAddress, [int]$c.LocalPort, [int]$c.OwningProcess)) } } }
catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { $r.Fail('TCP ports: ' + $_.Exception.Message) } }
try { if (Test-Go 'UDP ports') { foreach ($c in @(Get-NetUDPEndpoint -ErrorAction Stop)) { $rows.Add(@('UDP', $c.LocalAddress, [int]$c.LocalPort, [int]$c.OwningProcess)) } } }
catch { if ($_.CategoryInfo.Category -ne 'ObjectNotFound') { $r.Fail('UDP ports: ' + $_.Exception.Message) } }

$t = New-Object PcCheck.DataTableResult
$t.Id = 'ports'; $t.Tab = 'activity'; $t.Title = 'Listening ports'
$t.Note = 'Programs that accept network traffic. Windows and most launchers have some. An address of 127.0.0.1 or ::1 can only be reached from this PC.'
$t.Columns.AddRange([string[]]('Protocol', 'Address', 'Port', 'Process', 'Process ID', 'Services', 'Path'))
foreach ($x in ($rows | Sort-Object { $_[0] }, { $_[2] }, { $_[1] })) {
    $p = $procs[$x[3]]
    $name = if ($p) { [string]$p.Name } else { 'unknown' }
    $t.Rows.Add([string[]]($x[0], [string]$x[1], [string]$x[2], $name, [string]$x[3], [string]$services[$x[3]], [string]$(if ($p) { $p.ExecutablePath })))
}
$r.Tables.Add($t)
$Ctx.Report('Network', 'done', 1, 1)
$r.ElapsedMs = $watch.ElapsedMilliseconds
$r
