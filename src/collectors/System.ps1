param([PcCheck.ScanContext]$Ctx)
# Collects the WMI classes that C# has no direct access to; every decision is made in SystemSecurity.
$bag = New-Object PcCheck.WmiBag
$queries = @(
    @('root/cimv2', 'Win32_ComputerSystem', @('Manufacturer', 'Model', 'TotalPhysicalMemory', 'HypervisorPresent')),
    @('root/cimv2', 'Win32_BaseBoard', @('Manufacturer', 'Product', 'Version', 'SerialNumber')),
    @('root/cimv2', 'Win32_BIOS', @('Manufacturer', 'SMBIOSBIOSVersion', 'ReleaseDate')),
    @('root/cimv2', 'Win32_Processor', @('Name', 'Manufacturer', 'NumberOfCores', 'NumberOfLogicalProcessors', 'VirtualizationFirmwareEnabled')),
    @('root/cimv2', 'Win32_PhysicalMemory', @('DeviceLocator', 'Capacity', 'Manufacturer', 'PartNumber', 'ConfiguredClockSpeed')),
    @('root/cimv2', 'Win32_VideoController', @('Name', 'DriverVersion', 'PNPDeviceID')),
    @('root/cimv2', 'Win32_DiskDrive', @('Model', 'Size', 'InterfaceType', 'SerialNumber', 'FirmwareRevision')),
    @('root/cimv2', 'Win32_OperatingSystem', @('Caption', 'InstallDate')),
    @('root/Microsoft/Windows/DeviceGuard', 'Win32_DeviceGuard', @('VirtualizationBasedSecurityStatus', 'AvailableSecurityProperties', 'SecurityServicesConfigured', 'SecurityServicesRunning')),
    @('root/cimv2/Security/MicrosoftTpm', 'Win32_Tpm', @('SpecVersion', 'IsEnabled_InitialValue', 'IsActivated_InitialValue', 'ManufacturerIdTxt')),
    @('root/Microsoft/Windows/Defender', 'MSFT_MpComputerStatus', @('RealTimeProtectionEnabled', 'IsTamperProtected', 'AMRunningMode', 'AntivirusSignatureLastUpdated')),
    @('root/Microsoft/Windows/Defender', 'MSFT_MpPreference', @('ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress', 'ThreatIDDefaultAction_Ids', 'ThreatIDDefaultAction_Actions')),
    @('root/SecurityCenter2', 'AntiVirusProduct', @('displayName'))
)
$n = 0
foreach ($q in $queries) {
    # A failed class shows as unknown; the checks that need no WMI still run.
    if ($Ctx.Token.IsCancellationRequested) { $bag.Fail($q[1], 'the scan was stopped before this was read'); continue }
    $Ctx.Report('System', 'reading ' + $q[1], $n, $queries.Count)
    $n++
    try {
        foreach ($row in @(Get-CimInstance -Namespace $q[0] -ClassName $q[1] -OperationTimeoutSec 15 -ErrorAction Stop)) {
            $h = @{}
            foreach ($name in $q[2]) {
                $p = $row.CimInstanceProperties[$name]     # null when this Windows version lacks it
                if ($null -ne $p) { $h[$name] = $p.Value }
            }
            $bag.Add($q[1], $h)
        }
    }
    catch { $bag.Fail($q[1], $_.Exception.Message) }
}
[PcCheck.SystemSecurity]::Run($Ctx, $bag)
