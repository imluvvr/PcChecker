# PcCheck v2 architecture

One script, `PcCheck.ps1`, is all a user runs. It loads the files below from its own folder when they are
there, otherwise from this repository, checks each one against `manifest.json`, compiles the C# once, and runs
every collector at the same time in a runspace pool. The engine merges the results and writes one HTML file.

    PcCheck.ps1                  launcher: elevation, menu, loading, scheduling, output
    app/                         PcCheck.exe: a window that runs the launcher hidden and reads its "@@pc " status lines
                                 (-Events) and stops it through a file (-CancelFile). No scanning logic of its own.
    manifest.json                SHA-256 of every loaded file (tools/Build-Manifest.ps1 writes it)
    src/native/*.cs              C#: anything heavy, binary, or needing Win32
    src/collectors/*.ps1         one collector per file, each run in its own runspace
    src/rules/*.json             detection data; no detection names are hard-coded in code
    src/report/template.html     the report; `__PAYLOAD__` is replaced by base64(gzip(JSON))
    tests/                       tests that run without Windows

## Hard constraints

* Runs on 64-bit Windows PowerShell 5.1, Windows 10 1809 and later, with nothing installed. C# 5 only
  (no `$""`, `?.`, `=>` members, `nameof`, `out var`, exception filters, auto-property initializers), .NET 4.7.2.
* `.ps1`, `.cs` and `.json` files are pure ASCII. Windows PowerShell reads files without a BOM as ANSI.
* Each `.cs` file is one `namespace PcCheck { using ...; }` block. The launcher concatenates them.
* Read-only. A scan never changes a setting, never deletes or quarantines, never loads a driver, and never
  sends anything about the machine anywhere. Locked files are copied to `Ctx.WorkDir`, which the launcher deletes.
* Never report a guess as a fact. Unavailable is `unknown` with the reason, not `off`. Every source that could
  not be read is listed in the report.
* One bad file, key, event or device must not end a collector. Catch per item, and record with `Fail`.
* Everything read from the machine is hostile text: file names, version strings, URLs, monitor names.
* All times are UTC `DateTime` until the report shows them.

## Collector interface

`src/collectors/<Name>.ps1` begins with `param([PcCheck.ScanContext]$Ctx)` and outputs exactly one
`PcCheck.CollectorResult`. It must not write to the host. It reports progress with
`$Ctx.Report('<Name>', 'text', done, total)` and honours `$Ctx.Token`. Heavy work sits in a C# class with
`public static CollectorResult Run(ScanContext ctx)`, making the `.ps1` a few lines long.

| File | Contents |
|---|---|
| `Files.ps1` / `10-FileIndexer.cs`, `11-PeInfo.cs`, `12-Trust.cs` | every .exe .dll .msi .bat .cmd on fixed and removable drives |
| `Artifacts.ps1` / `20-Prefetch.cs`, `21-RegistryArtifacts.cs`, `22-RegfHive.cs`, `23-UsnJournal.cs` | prefetch, UserAssist (ROT13), BAM/DAM, ShimCache, Amcache, MuiCache, FeatureUsage, RunMRU, PCA, USN |
| `Events.ps1` | 4688, Sysmon 1, Defender 1116/1117, service installs, log clears |
| `Browsers.ps1` / `30-Sqlite.cs`, `31-Browsers.cs`, `32-UrlAnalysis.cs` | download history, all browsers, profiles and users |
| `System.ps1` / `40-SystemSecurity.cs` | hardware, BIOS, Secure Boot, TPM, IOMMU, Kernel DMA Protection, SVM/VT-x, VBS, HVCI, tampering |
| `Devices.ps1` / `41-PciDevices.cs` | PCIe, USB, displays, adapters, DMA board detection |
| `Network.ps1`, `Games.ps1` | listening ports; local game accounts |
| `50-Engine.cs`, `51-Report.cs` | rules, merging, scoring, sorting, JSON payload |

## Evidence and time

`TimeKind.Executed` is only for sources that prove execution: Prefetch, BAM/DAM, UserAssist with a run count,
PCA launch dictionary, 4688 and Sysmon 1. ShimCache and Amcache prove presence, and their times are file or
registration times. `FileRecord.LastRunUtc` comes only from Executed evidence. A file referenced by an artifact
but no longer on disk becomes a `FileRecord` with `Exists = false`.

## Scoring

Rules live in `src/rules/rules.json`:

    { "rules": { "<RULE_ID>": { "title": "", "explain": "", "weight": 0, "definitive": false, "group": "identity|name|origin|structure|behaviour|location|trust|device|tamper|tweak" } } }

* A collector adds `Finding(ruleId, detail)`; it never sets a score. The engine scores everything.
* **Confirmed** needs a rule with `definitive: true`: an exact known hash, exact known version-info value, or a default identity of a published DMA firmware. Nothing else can reach it.
* Otherwise sum the weights: 70+ High, 40-69 Medium, 15-39 Low, under 15 Clean.
* Each rule counts once per item. The `name` group is worth at most 30 in total and `tweak` (system tweaks in scripts)
  at most 30, so neither a file name nor an ordinary tweak script can pass Low, even in a Downloads folder.
* Site evidence means a listed vendor, marketplace or forum domain. A name match on a download is never site evidence.
* A run counts for "downloaded, then run" only when its time is at or after the download, and the source knew the full path.
* Weights may be negative (a valid signature from a well-known publisher). They never reduce a definitive hit.
* Legitimate dual-use tools (Cheat Engine, debuggers, process tools) and allowlisted products are labelled as
  such and stay at Low at most, unless a definitive rule hits. v1 deliberately allowlisted Cheat Engine and "throwback".
  Being called "steam" or "windows" proves nothing, so the allowlist cap needs a valid signature or no serious
  structural finding, and never applies to a fake Microsoft signature or a DMA library.
* Findings on an item are ordered: definitive first, then weight from high to low, then rule ID.
* Order everywhere: tier from Confirmed to Clean, then name A-Z ignoring case, then path.

Rule IDs by prefix, each owned by the collector that emits it: `FILE_`, `ART_`, `EVT_`, `URL_`, `SYS_`, `DEV_`, `ENG_`.
Each owner writes `src/rules/rules.<prefix>.json` in the format above. The engine merges every `rules.*.json`.
Other data: `cheats.json` (known names, hashes, version values, publishers, domains), `pci.json` (device data).

## Detection data: `src/rules/cheats.json`

This format is binding. The engine's loader adapts to the data, not the other way round.

    {
     "families":      [ { "name", "tokens": [], "games": [], "feature": bool, "source" } ],  // known names; feature: a cheat function, not a brand
     "weakTokens":    [ "token" ],                                                      // generic words, weak on their own
     "weakByGame":    { "<game name>": [ "token" ] },                                   // generic words that count for one game only
     "dualUse":       [ { "name", "tokens": [], "productNames": [], "note" } ],
     "allow":         [ { "name", "tokens": [], "always": bool, "note" } ],             // always: also when unsigned
     "weakAllow":     [ "token" ],                                                      // ordinary words that explain a weak token beside them
     "hashes":        [ { "sha256" | "sha1", "name", "source", "tool": bool } ],  // tool: general injector or driver loader, not definitive
     "versionValues": [ { "field", "sha512" | "exact", "name", "definitive", "common": bool, "source" } ],  // sha512 of the UTF-8 value, any case; common: others use it too
     "domains":       [ { "domain", "kind": "vendor|forum|marketplace", "source" } ],   // a forum is weaker evidence than a vendor
     "publishers":    [ "signer common name" ]
    }

Game names are spelled exactly as in the launcher menu. Missing or unreadable data, or data with no families, is
reported as a collector error, so that a scan without detection data can never read as clean. Only the engine
creates `Download` evidence and matches the names of downloaded files.

## Report payload

UTC milliseconds since 1970 for every time, `null` when unknown. Tier is 0-4. Rows arrive already sorted.

    {
     "schema": 2,
     "meta": { "tool", "version", "scanId", "computer", "user", "game", "os", "started", "finished", "admin": bool,
               "tzOffsetMin", "verdict": { "tier", "headline", "reasons": [string], "notChecked": [string] } },  // not empty = incomplete
     "counts": { "files": [clean,low,medium,high,confirmed], "devices": [5], "downloads": [5] },
     "rules": { id: { "title", "explain", "weight", "definitive", "group" } },
     "dirs": [string], "pubs": [string],
     "files": { "cols": ["name","dir","tier","score","ext","size","sig","pub","created","modified","lastRun","lastRunSource",
                "runs","exists","sha256","company","product","description","original","version","zone","hidden","findings","evidence"],
                "rows": [[...]] },            // dir and pub index into dirs/pubs, -1 for none; sig is the SigState number
                                              // findings: [[ruleId, detail]]; evidence: [[source, kindNumber, time, user, detail]]
     "devices": [ { "name","id","bus","class","vendor","status","present","driver","lastSeen","tier","score","props":[[k,v]],"findings":[[ruleId,detail]] } ],
     "downloads": [ { "browser","profile","user","target","url","referrer","tab","time","bytes","state","chain":[string],"tier","score","findings" } ],
     "prefetch": [ { "name","path","runs","times":[ms],"file","detail","tier","tierFrom" } ],
     "registry": [ { "source","location","raw","decoded","path","time","kind","runs","user","detail","tier","tierFrom" } ],
     "events": [ { "source","path","time","kind","user","detail","tier","tierFrom","findings" } ],
                                              // tierFrom: why a row has its file's tier, null when the tier is its own
     "facts": [ { "group","name","value","state","detail","tier","score","findings" } ],
     "tables": [ { "id","tab","title","note","columns":[string],"rows":[[string]] } ],
     "collectors": [ { "name","status","ms","errors":[string] } ]
    }

## What user mode cannot do

Kernel anti-cheats read a device's raw PCI configuration space and registers from their own signed driver.
Windows gives no such access to a script. PcCheck uses what Windows' own PCI driver read from that space and
publishes as device properties, plus the device serial number, driver binding, problem codes and real traffic.
That catches default and carelessly cloned DMA firmware. It cannot rule out a careful full clone, and the
report must say so rather than call such a device genuine.
