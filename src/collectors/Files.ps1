param([PcCheck.ScanContext]$Ctx)
# Every .exe, .dll, .msi, .bat and .cmd on local drives: signature, structure, origin and hash.
[PcCheck.FileIndexer]::Run($Ctx)
