# PcCheck

PcCheck looks for traces of game cheats on a Windows PC. It is meant for checks the owner of the PC has agreed
to, for example before a tournament or in a league. It reads what Windows, the browsers and the hardware already
record, rates each item by published rules, and writes one HTML report that opens in any browser.

Written by [@imluvvr on X](https://x.com/imluvvr). BIOS info detections: [@ScaRMR6 on X](https://x.com/ScaRMR6).

## Run it

You need 64-bit Windows 10 version 1809 or later, or Windows 11, and an administrator account. Nothing is installed.

### The app

1. Double-click `PcCheck.exe` and answer **Yes** when Windows asks.
2. Pick the game, or leave it on "Not sure", and press **I agree - start the check**.
3. When it is done, press **Show my report file** and send that file to whoever asked for the check.

The app is not code-signed, so Windows SmartScreen may say "Windows protected your PC" the first time. Choose
**More info**, then **Run anyway**. Do that only for a copy from someone you trust.

It is one file that holds the scripts described below and a window around them. To build it, on Windows:

    powershell -ExecutionPolicy Bypass -File .\tools\Build-App.ps1

The result is `dist\PcCheck.exe`. Every push to the `ui` branch also builds it, under Actions in the `PcCheck` artifact.

### Without the app

Open PowerShell and run:

    irm https://raw.githubusercontent.com/imluvvr/pcchecker/v2/PcCheck.ps1 | iex

Or download the whole repository, right-click `PcCheck.ps1` and choose **Run with PowerShell**. If Windows blocks it:

    powershell -ExecutionPolicy Bypass -File .\PcCheck.ps1

PcCheck needs administrator rights. Started from a normal window, it asks for them, continues in the administrator
window that Windows opens and closes the first one. To stay in one window, start PowerShell as administrator.
It then shows a menu, says what it is going to read and asks before it starts. The
report goes to `Documents\PC Scans\pc_check_<date>.html`. Press Ctrl+C to stop a scan.

### Without the menu

    powershell -ExecutionPolicy Bypass -File .\PcCheck.ps1 -Unattended -Game "Rainbow Six Siege" -OutDir D:\Reports -NoOpen

| Switch | Meaning |
|---|---|
| `-Unattended` | No menu, no questions. Use it only when the owner has agreed. |
| `-Game <name>` | A game from the menu. Adds words that only matter for that game. |
| `-OutDir <folder>` | Where the report goes. |
| `-NoOpen` | Do not open the report. |
| `-SkipFiles`, `-SkipBrowsers` | Leave out the drives or the browser downloads. The report says so. |
| `-SkipDeepSignatures` | Do not verify the Windows component stores. Faster. |
| `-Ref <name>` | Branch, tag or commit to load from when the other files are not next to the script. |

The exit code is 0 when a report was written, 1 when PcCheck could not start and 2 when the scan failed.

## What the ratings mean

| Rating | Score | Meaning |
|---|---|---|
| Confirmed | - | An exact match: the file hash of a known cheat, a known value inside the file, or the factory identity of DMA firmware. |
| High | 70+ | Several strong signs together. Not proof. |
| Medium | 40-69 | Needs a closer look and a question to the owner. |
| Low | 15-39 | A weak sign, such as a file name. Harmless in most cases. |
| Clean | under 15 | No rule said anything that matters. |

The detection data does not yet hold the hash or an inside value of any cheat (its hashes are general injector tools),
so today no file is rated Confirmed. Only factory DMA firmware can be. Add proven entries to `cheats.json` to change that.

Points add up, and each rule counts once per item. A file name alone can never get past Low, and neither can a script that only
tweaks Windows. A valid signature from
a well-known publisher lowers the score, but it never cancels an exact match. Cheat Engine, debuggers and similar tools have
honest uses: they are labelled and stay at Low, unless there is an exact match or the file is evidently something else.

Every item in the report shows its rules and its evidence. **A rating is a reason to ask, not a verdict on a person.**

"Last run" is only filled in from records that prove a run. Other records only prove that a file was there, and the
report keeps the two apart.

## Limits

* A script cannot read a PCIe card's raw configuration space. PcCheck finds default and carelessly copied DMA firmware,
  but it cannot rule out a careful copy of a real device.
* A cheat that runs on a second PC, or that left no trace in Windows, does not show up.
* A valid signature is only as good as the PC's list of trusted certificates. The report lists certificates that were added to it.
* Records can be deleted. PcCheck reports many signs of that, but not all of them.
* Harmless programs do turn up at Low and sometimes at Medium: mods, trainers, developer tools, unsigned hobby projects.
* When a source could not be read, the report says which one and why. "Nothing found" covers only what was checked.

## Privacy

* Nothing about the PC is sent anywhere. The only network access is the download of PcCheck's own files from GitHub, and
  even that is not needed when you run it from a folder with the whole repository.
* It changes no settings and deletes nothing but its own temporary folder. That folder holds copies of locked files such
  as browser databases; only administrators can open it, and it is removed at the end.
* From the browsers it takes the download history of every user account, with the page each file came from. It does
  not take passwords, cookies or the list of visited pages.
* The report contains user names, file names, links, game account names and hardware serial numbers. Treat it as a private document.

## Is the download safe?

`manifest.json` lists the SHA-256 of every file that PcCheck loads, and PcCheck runs nothing when one of them differs. That
catches damaged downloads and files from different versions. It does **not** protect against someone who takes over the
repository, because they could change the manifest too. To be sure of what you run, read the code and pin a commit: use the
full commit hash both in the link and as `-Ref`.

    & ([scriptblock]::Create((irm https://raw.githubusercontent.com/imluvvr/pcchecker/<commit>/PcCheck.ps1))) -Ref <commit>

## Updating the detection data

All names, hashes, sites and weights are in `src/rules`. No code has to change.

| File | Contents |
|---|---|
| `cheats.json` | Cheat families with their name words, file hashes, version values, sites, dual-use tools, allowlist |
| `trust.json` | Publishers whose valid signature lowers a score, exactly as written in their certificates |
| `pci.json` | Device data for the DMA checks |
| `rules.*.json` | Title, explanation, weight and group of every rule |

1. Change the data. Add only what you can prove, and note the source.
2. Run `tools/Build-Manifest.ps1`. PcCheck refuses to start with an outdated manifest.
3. Run the tests and commit everything together, including `manifest.json`.

Name words match whole words only: `aimbot` matches `my-aimbot.exe` and `SuperAimbot.exe`, but `esp` does not match `response.exe`. A version value is
stored as the SHA-512 of its text, so that the list does not tell a cheat's author what to change.

## Development

The design and the rules for contributions are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). The tests run on Windows and
Linux with PowerShell 7 and Pester 5 or later. Run every file in a process of its own, because C# types cannot be reloaded:

    foreach ($t in Get-ChildItem tests/*.Tests.ps1) { pwsh -NoProfile -Command "Invoke-Pester '$t' -CI" }
    pwsh -NoProfile -File tools/Build-Manifest.ps1 -Check

They cover the parsers, the rules, the report and the launcher's flow; the launcher's whole runs are skipped on Windows.
The `Windows` workflow also builds the app, lets it drive itself through a check on real Windows (pictures of every screen
are kept as the `screens` artifact). A commit message with `[full scan]` in it adds a full scan from the command line. The administrator prompt and real gaming
hardware still need a try on a real PC before a release.
