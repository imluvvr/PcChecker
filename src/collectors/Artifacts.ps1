param([PcCheck.ScanContext]$Ctx)
# Prefetch, registry traces of every user, Amcache, PCA files and the NTFS change journal.
[PcCheck.ArtifactsCollector]::Run($Ctx)
