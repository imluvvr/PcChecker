param([PcCheck.ScanContext]$Ctx)
# Download history of every browser, profile and user. The work is done in src/native/31-Browsers.cs.
[PcCheck.Browsers]::Run($Ctx)
