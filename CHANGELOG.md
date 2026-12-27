# Changelog

All notable changes, per script. Versions follow [Semantic Versioning](https://semver.org/);
a script's version is `$script:Version` at the top of the script, the module's version is
`ModuleVersion` in its manifest.

## PowerShell-Library

### 3.4.0 - 2026-12-27

- DeepScan 1.7.0: new module "Smart cards". It reports a card or USB token that Windows knows no driver for, with the solution for the ELSTER stick, and a stopped smart card service.

### 3.3.0 - 2026-12-27

- New script ElsterAuthDoctor 1.0.0: read-only check whether the ElsterAuthenticator is installed cleanly, with its log anonymised first.
- PCWatch.Core 2.3.0: anonymising text (`New-PCWatchAnonymizer`, `ConvertTo-PCWatchAnonymousText`).

### 3.2.0 - 2026-12-23

- New script AdGroupMembers 1.0.0: read-only list of the members of an Active Directory group, nested groups included.

### 3.1.0 - 2026-12-20

- PCWatch.Core 2.2.0: common finding shape (`New-PCWatchFinding`, stable `Id`, `Cause`, `Evidence`, `Source`) and a collector registry with an isolating runner (`Register-PCWatchCollector`, `Invoke-PCWatchCollectors`, collector files via `Import-PCWatchCollectors`). First step towards a common debug platform.
- DeepScan 1.6.0: its modules run through the registry; `-Json` adds `Schema`, and `Id` and `Source` per finding. Screen, log, exit codes and checks are unchanged.

### 3.0.1 - 2026-12-19

- Strict mode (`Set-StrictMode -Version Latest`) in six scripts (AcronisLogWatch, BackupDoctor, BackupWatch, DeepScan, NetDoctor, SleepWatch): reading an undefined variable or property now stops the script instead of passing silently. READMEs document the switches each script accepts (`-PreflightOnly`, `-WhatIf`, `-NoRollback`, `-Json`, `-NoOpen`). Running the tests under strict mode also exposed two spots that only worked by accident: BackupDoctor's count helper (an empty result counted as an error) and DeepScan's module runner (a hashtable property read for a missing Details entry). Both now read the same values as before. No other behaviour change.

### 3.0.0 - 2026-12-19

- Breaking default: DiskSpaceWatch 2.0.0 only reports; the permanent cleanup needs the new switch `-EnableCleanup`.
- Security fixes from a code review: the SYSTEM installer of PCWatch.Core 2.1.0 now checks the whole code path (owner, permissions, links, parent folders, file contents) and aborts before the task is registered; SpoolerWatch restores the service state after a partial failure; BackupDoctor and SleepWatch report the real rollback status; BrowserWatch keeps the baseline of unreadable profiles; NetDoctor shows its diagnosis with `-NoLog`.
- CI: Windows PowerShell 7 joins Windows PowerShell 5.1 (static checks and Pester each, in parallel).

### 2.9.0 - 2026-12-19

- DeepScan 1.5.0: six more checks (clock, proxy and hosts file, Defender scan age, hardware errors, printing and backup, disk temperature).

### 2.8.0 - 2026-12-19

- DeepScan 1.4.0: eleven new checks (update failures, persistence, hardening, boot slowdowns, recovery, processes and ports, power plan, certificates, router by UPnP, network quality).

### 2.7.1 - 2026-12-19

- CI: static checks and Pester run as two parallel Windows jobs, the Linux job is gone, the analyzer runs once per folder. README describes the new CI. No script changed.

### 2.7.0 - 2026-12-19

- DeepScan 1.3.0: six new modules (stability index, CPU throttling, security details, autostart entries, file system, age and support).

### 2.6.0 - 2026-12-19

- DeepScan 1.2.0: the outage list and live test of NetDoctor are part of the DeepScan log ("Details: Network"), also without findings. NetDoctor 1.1.0: new -NoLog, CauseText in the JSON.

### 2.5.0 - 2026-12-19

- DeepScan 1.1.0: new module "Net setup" (adapter state, 169.254 address, DHCP and lease, gateway, DNS servers, Wi-Fi signal, DHCP client events).

### 2.4.2 - 2026-12-19

- DeepScan 1.0.2: a PC without a battery lists Battery as "Not applicable on this PC" instead of "Not checked".

### 2.4.1 - 2026-12-19

- DeepScan 1.0.1: the integrity scan no longer hangs for minutes at its end. CBS.log (often hundreds of MB) is now read as a stream from where SFC started instead of with Get-Content; progress lines tell which step runs.

### 2.4.0 - 2026-12-19

- New script DeepScan 1.0.0: intensive read-only scan listing every problem of a Windows PC (events, disks, DISM/SFC, devices, services, boot, memory, updates, security, battery, network via NetDoctor), with a log and the Explorer opened on it.

### 2.3.0 - 2026-12-19

- New script NetDoctor 1.0.0: on-demand analysis why the internet did not work (outages with causes from the event logs, DNS time-outs, live test), writes a log and opens the Explorer on it.

### 2.2.0 - 2026-12-19

- SleepWatch 1.1.0: failures in connected standby are now a confirmed PROBLEM when they clearly exceed the time share.

### 2.1.0 - 2026-12-19

- New script SleepWatch 1.0.0: checks whether PC sleep makes Acronis backups fail, with an undoable repair. README table: BackupWatch has its own row again.

### 2.0.0 - 2026-12-19

- PCWatch.Core 2.0.0: the central log sink is removed again (sending and reading back). Log files now go to the
  receiver by upload instead. Breaking: Set-PCWatchLogSink, Get-PCWatchLogSink, Remove-PCWatchLogSink,
  Get-PCWatchLogSinkPath, Send-PCWatchLog, New-PCWatchLogEntry, Invoke-PCWatchLogPost, Get-PCWatchLog,
  Get-PCWatchLogSource and Invoke-PCWatchLogGet are gone.

### 1.8.0 - 2026-12-19

- BackupDoctor 1.3.0, BackupWatch 1.4.0, AcronisLogWatch 1.1.0: open the Explorer with the new report selected.

### 1.7.1 - 2026-12-19

- BackupDoctor 1.2.1: fix a PSScriptAnalyzer finding that blocked the 1.7.0 release (1.7.0 was never published; its changes ship in 1.7.1).

### 1.7.0 - 2026-12-19

- BackupDoctor 1.2.0 (service repair, crash signature, sleep verdict) and BackupWatch 1.3.0 (sleep overlap).

### 1.6.0 - 2026-12-19

- PCWatch.Core 1.2.0: read the central log sink back with Get-PCWatchLog and Get-PCWatchLogSource.

### 1.5.0 - 2026-12-19

- PCWatch.Core 1.1.0: configurable central log sink; every script sends its status line to it.

### 1.4.0 - 2026-12-19

- BackupDoctor 1.1.0 and BackupWatch 1.2.0: more accurate diagnosis from the first real run.

### 1.3.0 - 2026-12-19

- New script BackupDoctor 1.0.0: guided Acronis and SMB diagnosis.

### 1.2.0 - 2026-12-19

- BackupWatch 1.1.0: more forgiving input.

### 1.1.0 - 2026-12-18

- New script AcronisLogWatch 1.0.0.

### 1.0.1 - 2026-12-18

- BackupWatch 1.0.2: clearer target parameter failures; README note on script execution policy.

### 1.0.0 - 2026-12-15

- First combined ZIP with all nine scripts, PCWatch.Core, documentation,
  tests, version inventory and SHA-256 checksums.

## AdGroupMembers

### 1.0.0 - 2026-12-23

- First version: direct and nested members with type, disabled accounts and the way in, loop-safe, primary group members included, unresolved members reported, `-DirectOnly`, `-Server`, `-Csv`, `-Json`.

## ElsterAuthDoctor

### 1.0.0 - 2026-12-27

- First version: installed exactly once, files, signature, leftovers, autostart, running copy, port 24848, smart card service, Windows version and errors in the program's log with their meaning. The log is anonymised in memory first; without a complete result no log text is written. `-LogOnly` with `-LogPath` anonymises a log from another PC on any system.

## DeepScan

### 1.7.0 - 2026-12-27

- New module "Smart cards", also with `-Quick` and `-NoNetwork`: hints for a card or USB token that is plugged in but not known to Windows (the ELSTER stick StarSign CUT S with its solution, others in general) and for a stopped smart card service while a reader is connected. The log lists every reader. Only the reader state is read; the card is never opened and no PIN is involved. The smart card API runs in a process of its own with a time limit. A PC without a reader shows "Not applicable".

### 1.6.0 - 2026-12-20

- The modules run through the PCWatch.Core collector registry. `-Json` adds `Schema` and, per finding, a stable `Id` and the `Source` module. Screen, log, exit codes and checks are unchanged.

### 1.5.1 - 2026-12-19

- Strict mode (`Set-StrictMode -Version Latest`); README documents `-PreflightOnly`, `-WhatIf` and `-NoRollback` (no effect).

### 1.5.0 - 2026-12-19

- New modules: Clock (Windows Time service, last sync), Proxy and hosts (manual proxy, setup script, local proxy, redirected names in the hosts file), Defender scan (age of the last scan), Hardware errors (memory test results, WHEA events), Printing and backup (spooler, stuck jobs, Windows Backup failures, File History state), Disk temperature.

### 1.4.0 - 2026-12-19

- New modules: Update failures (error codes with a remedy, blocking policies, pause, free space), Persistence (scheduled tasks and services from risky folders, unquoted service paths, WMI consumers), Hardening (failed sign-ins, administrators, tamper protection, PowerShell 2.0), Boot slowdowns, Recovery (WinRE, restore points), Processes and ports, Power plan, Certificates, Router (UPnP link status and online time, no login), Network quality (packet loss and latency to router and internet, DNS answer times; not with `-Quick`).

### 1.3.0 - 2026-12-19

- New modules: Stability index (reliability index per day), CPU throttling (event 37, ACPI temperature), Security details (Defender detections and exclusions, RDP, guest, passwords, shares), Autostart entries (missing or risky targets), File system (dirty bit, read-only chkdsk scan, TRIM, BitLocker, power-on hours), Age and support (Windows build support end, BIOS, old and unsigned drivers).
- The throttling warning is no longer repeated as a noisy event source.

### 1.2.0 - 2026-12-19

- New "Details" sections in the log: for the Network module the NetDoctor outage list with causes and the live test, also when nothing was found. NetDoctor runs with -NoLog, so there is one log file.

### 1.1.0 - 2026-12-19

- New module "Net setup": per connected adapter a self-assigned 169.254 address, no address, DHCP off, expired lease, missing default gateway, no or dead DNS server, DNS set by hand, weak Wi-Fi signal; DHCP client warnings and errors of the period. Complements the NetDoctor module (outages, live test).

### 1.0.2 - 2026-12-19

- Fix: a module that does not apply to the PC (no battery in a desktop) is shown as "Not applicable on this PC", not under "Not checked".

### 1.0.1 - 2026-12-19

- Fix: reading the CBS log after SFC took minutes (Get-Content over a huge file, twice). It is read as a stream from the saved position now. Progress lines for the DISM and SFC steps.

### 1.0.0 - 2026-12-19

- First release: eleven scan modules with PROBLEM and HINT findings, a "Not checked" list for modules that could not run, -Quick, -NoNetwork, -Days, log file and Explorer.

## DiskSpaceWatch

### 2.0.0 - 2026-12-19

- Breaking default: DiskSpaceWatch only diagnoses and reports. The permanent cleanup (temporary files older than 7 days, Delivery Optimization cache) runs only with the new switch `-EnableCleanup`; `-Install` stores it in the task. `-NoRepair` still deletes nothing and wins over `-EnableCleanup`. A task registered by an older version keeps deleting until `-Install` is run again.

## SpoolerWatch

### 1.1.1 - 2026-12-19

- Fix: when the first file move failed, the rollback returned before restoring the service. The service state before the repair is now recorded and put back whatever happened to the files; every restore step is tried and a failure is reported as an incomplete rollback (exit 35).

## BrowserWatch

### 1.0.1 - 2026-12-19

- Fix: `-AcceptCurrent` no longer drops the baseline of a profile that could not be read at that moment. Its old entries are kept, so a later change in it is still reported. A profile that is clearly gone is not carried over.

## NetDoctor

### 1.1.2 - 2026-12-19

- Strict mode (`Set-StrictMode -Version Latest`); README documents `-PreflightOnly`, `-WhatIf` and `-NoRollback` (no effect).

### 1.1.1 - 2026-12-19

- Fix: with `-NoLog` (without `-Json`) the diagnosis is shown on the console again; only the file and the Explorer call are skipped. `-Json -NoLog` still gives one JSON object with `Log` null.

### 1.1.0 - 2026-12-19

- New -NoLog (no log file, no Explorer); the JSON outages carry CauseText.

### 1.0.0 - 2026-12-19

- First release: reads the Windows event logs (network connect/disconnect, Wi-Fi, DHCP, DNS, sleep, restart), lists outages with a cause each, finds DNS time-out clusters and same-hour patterns, tests every layer live, writes a log and opens the Explorer with it selected.

## SleepWatch

### 1.2.1 - 2026-12-19

- Strict mode (`Set-StrictMode -Version Latest`); README documents `-Json`, `-PreflightOnly`, `-WhatIf`, `-NoRollback` and `-NoOpen`.

### 1.2.0 - 2026-12-19

- The repair result is taken from the real rollback: `RolledBack` is true only when every step was undone; new JSON field `RollbackStatus` (`NotNeeded`, `Complete`, `Incomplete`, `Skipped`). With `-NoRollback` or a failed undo the text no longer says the settings were set back. The sleep timeout is not changed when its old value cannot be read; a failing adapter undo is no longer hidden.

### 1.1.0 - 2026-12-19

- Connected standby is confirmed as the cause (PROBLEM) when at least half of the failed backups started in or right after standby, no successful one did, and the failure share is 30 points above the share of time in standby. Before, it was only a hint.

### 1.0.0 - 2026-12-19

- First release: compares Windows power events with the Acronis backup runs (asleep, after wake, cut off by sleep, standby, awake), reads the sleep settings, explains the result and offers a separate -Repair (Start-SleepWatch-Repair.cmd) with plan, question and undo.

## BackupDoctor

### 1.4.1 - 2026-12-19

- Strict mode (`Set-StrictMode -Version Latest`); README documents `-Json`, `-PreflightOnly`, `-WhatIf`, `-NoRollback` and `-NoOpen`.

### 1.4.0 - 2026-12-19

- The repair result is taken from the real rollback: `RolledBack` is true only when every step was undone; new JSON field `RollbackStatus` (`NotNeeded`, `Complete`, `Incomplete`, `Skipped`). Undo steps no longer hide errors (service stop, registry value).

### 1.3.0 - 2026-12-19

- After the report was written, open the Explorer with it selected; -NoOpen switches it off.

### 1.2.1 - 2026-12-19

- Rename a parameter that shadowed the automatic variable Event (analyzer finding); no behavior change.

### 1.2.0 - 2026-12-19

- New: shows the state of the two Acronis services and the crash signature of mms_mini.exe (version, module, code, offset).
- New: -Repair and Start-BackupDoctor-Repair.cmd (asks for administrator rights): start the stopped service and set restart-after-crash, with a plan, a question and undo on failure.
- The sleep verdict uses BackupWatch's overlap counts: confirmed, partial or ruled out.

### 1.1.0 - 2026-12-19

- A share that this Windows account cannot open is only a hint unless sign-in errors were logged (Acronis uses its own sign-in).
- New: failed backups with "network path not found" while the NAS is healthy and the PC sleeps or wakes often are named as the likely cause, with actions.
- Name the stopped Acronis service; stronger crash hint; the live-probe line no longer counts history rows.

### 1.0.0 - 2026-12-19

- New: one guided run that reads the Acronis logs, finds the target, probes the share and gives a plain-language diagnosis with next steps; double-click launcher; report without private data.

## AcronisLogWatch

### 1.1.1 - 2026-12-19

- Strict mode (`Set-StrictMode -Version Latest`); README documents `-NoRollback`.

### 1.1.0 - 2026-12-19

- After a report was written, show its path and open the Explorer with it selected (not with -Json); -NoOpen switches it off.

### 1.0.0 - 2026-12-18

- New: on-demand, read-only Acronis log check with run timeline, success bar, error code table, findings and verdict; redacted JSON report.

## BackupWatch

### 1.4.1 - 2026-12-19

- Strict mode (`Set-StrictMode -Version Latest`).

### 1.4.0 - 2026-12-19

- After a report was written by this run, open the Explorer with it selected (not with -Json); -NoOpen switches it off. The report path is only shown when this run created the file.

### 1.3.0 - 2026-12-19

- New: counts failed and completed runs that overlap PC sleep or start within 5 minutes after waking (counts only).

### 1.2.0 - 2026-12-19

- Name which Acronis service is not running or missing (fixed service names).

### 1.1.0 - 2026-12-19

- Accept `\\server\share` in -Share (and `\\server` in -Server) when it names the given server; resolve a relative -Report path against the current folder, add `.json` when missing and print the report path after the run.

### 1.0.2 - 2026-12-18

- Name the missing or invalid target part (-Server, -Share, -IPv4) when Target parameters fails, without echoing values.

### 1.0.1 - 2026-12-15

- Use the shared script version convention for the report and bundle inventory.

### 1.0.0 - 2026-12-15

- Add on-demand SMB probes, redacted Acronis run summaries and Windows event correlation.

## PCWatch.Core

### 2.3.0 - 2026-12-27

- New: `New-PCWatchAnonymizer` and `ConvertTo-PCWatchAnonymousText` replace personal data in a text (names, accounts, computers, addresses, tax and bank numbers, certificate data, serial numbers, passwords, keys) with stable placeholders. The result goes through all rules again; if it does not settle, the function throws instead of returning an unsafe text.

### 2.2.0 - 2026-12-20

- New: `New-PCWatchFinding` (fixed shape, stable id from the title with digits masked, `Cause`, `Evidence`, `Source`), `Get-PCWatchFindingId`, and a collector registry: `New-PCWatchCollectorRegistry`, `Register-PCWatchCollector`, `Invoke-PCWatchCollectors` (isolates each collector, sorts the outcome into findings, not checked and not applicable), `Import-PCWatchCollectorFile`, `Import-PCWatchCollectors`.

### 2.1.0 - 2026-12-19

- Installer: the SYSTEM task is only registered after the whole code path was checked. `Set-PCWatchLockdown` now fails on every icacls error (an empty folder is fine, a failed reset of existing content is not) and does not follow links. New checks: owner, permissions and links of every item below the data folder, parent folders that others could rename, and the installed script and module files against their source (SHA-256). A custom data folder below a folder that normal users control is refused. Old files and the old task stay as they were when the install stops.
- New function `Get-PCWatchRollbackStatus` (what the rollback really did).
- Tests on real NTFS ACLs (Windows, elevated).

### 2.0.0 - 2026-12-19

- Removed: the central log sink (Set-/Get-/Remove-PCWatchLogSink, Get-PCWatchLogSinkPath, Send-PCWatchLog,
  New-PCWatchLogEntry, Invoke-PCWatchLogPost, Get-PCWatchLog, Get-PCWatchLogSource, Invoke-PCWatchLogGet).
- Complete-PCWatchRun no longer sends the run record anywhere; status files, event log, notification and
  housekeeping are unchanged. An existing %ProgramData%\PCWatch\logsink.json is ignored and can be deleted.

### 1.2.0 - 2026-12-19

- New: `Get-PCWatchLog` reads entries back from the log sink (`-Source`, `-Day` or `-Days`, `-Level`, `-Text`,
  `-Last`), oldest first, only for days the receiver still holds; `Get-PCWatchLogSource` lists its sources with
  days and size. Same config as the sender, or `-Url`.

### 1.1.0 - 2026-12-19

- New: central log sink. `Set-PCWatchLogSink` (URL, token, `-Runs All|Changes`, `-Disable`/`-Enable`) writes
  `%ProgramData%\PCWatch\logsink.json`, readable only by SYSTEM and Administrators; `Get-PCWatchLogSink` never
  shows the token; `Remove-PCWatchLogSink`. Environment variables `PCWATCH_LOGSINK_URL`/`_TOKEN`/`_CONFIG` override it.
- New: `Send-PCWatchLog` (one message or a batch from `New-PCWatchLogEntry`, JSON POST with a bearer token).
- `Complete-PCWatchRun` sends every run's status line to the log sink when one is configured (level from the
  result); a failing receiver only warns.

### 1.0.0 - 2026-12-03

- New shared module for all scripts: engine (state bitmask, Preflight -> Prepare ->
  Execute -> Post, commit or rollback, exit codes 10/20/30/40 +5), report, transcript,
  JSONL status lines and `last.json`, event log (1001/1002/1003), notifications,
  housekeeping and the scheduled-task installer/uninstaller with folder lockdown.
- The engine takes the script's state enum as `-StateType` and computes with `[long]` masks,
  so it works with Int32 and Int64 enums without knowing them.
- New: `findings` (reported, not repaired) next to `repairs`; notified only when they change.
- The installer copies the module next to the installed script, so every installed script
  has its own copy.
- CI also checks ASCII-only sources and the module manifest.

## AudioWatch

### 1.0.0 - 2026-12-04

- First release: watches the sound as a scheduled task (SYSTEM, every hour and at startup).
  Reports missing, disabled or stopped audio services (`Audiosrv`, `AudioEndpointBuilder`),
  no sound hardware or a Device Manager problem of a sound device (in plain words, with the
  code), no playback device or none active (with every disabled and unplugged one), and a
  muted or almost silent default playback device (Core Audio API via `Add-Type`).
- The only repair: a disabled audio service gets its default start type back (Undo: Disabled
  again) and a stopped one is started, endpoint builder first; counted only when the service
  runs afterwards. `-NoRepair` changes nothing.
- Every source is read on its own; one that can not be read is a finding, the run stays green.
- Pester 5 tests against a fake PC with playback and sound devices in `tests/fixtures`.

## BrowserWatch

### 1.0.0 - 2026-12-04

- First release: reports changes to Chrome and Edge of every user on the PC - extensions,
  sites allowed to send notifications, homepage, startup pages, default search engine and
  machine-wide browser policies - against an accepted baseline. Changes nothing.
- First run creates the baseline and reports everything suspicious on its own (extensions
  not installed by a user, notification permissions, policies); `-AcceptCurrent` accepts the
  current state.
- Findings go to the event log (ID 1003) on every run and are notified only when they change.
- Reads Chromium JSON with keys that differ only in case on 5.1 and 7.

## DiskSpaceWatch

### 1.0.0 - 2026-12-04

- First release: watches the free space of every local fixed drive as a scheduled task (SYSTEM,
  every hour and at startup). A drive is low below the larger of `-MinFreeGB` (10) and
  `-MinFreePercent` (5 %) of its size; the system drive below `-SystemMinFreeGB` (20).
  `-ExcludeDrives` leaves out drives that are meant to be full.
- Trend: every run adds the free space to `history.json` in the data folder (14 days, written
  under a temporary name and renamed); a drive that is full within `-FullWithinDays` (7) at the
  rate of the last 7 days is reported before it is low.
- When the system drive is low, names the known space users over 1 GB (Recycle Bin,
  `Windows.old`, Windows Update downloads, Delivery Optimization cache, temporary files, memory
  dumps, hibernation file).
- The only repair, only when the system drive is low: temporary files older than 7 days
  (Windows, SYSTEM, every user profile) and the Delivery Optimization cache are deleted, as Disk
  Cleanup and Storage Sense do; counted only when space was freed, no Undo. `-NoRepair` deletes
  nothing.
- Pester 5 tests against a fake PC with drives and trend files in `tests/fixtures`.

## NetWatch

### 1.0.0 - 2026-12-04

- First release: watches the network connection as a scheduled task (SYSTEM, every hour and at
  startup). Reports no connected adapter (with disabled adapters), a connected adapter without
  an address from DHCP or without a default gateway, and no internet - naming the first thing
  that fails: the router, DNS or the router's internet connection - with the probes Windows
  itself uses (`msftconnecttest.com`, `dns.msftncsi.com`).
- Reports redirections: a login page or proxy instead of the test page, a wrong DNS answer, DNS
  servers set by hand (unless in `-AllowedDnsServers`), hosts file entries and proxies of
  logged-on users.
- Two repairs, only counted when they helped: DHCP renewal of a connected adapter without an
  address, clearing the DNS cache when name resolution fails. `-NoRepair` changes nothing.
- Every source is read on its own; one that can not be read is a finding, the run stays green.
- Pester 5 tests against a fake PC with adapters and hosts files in `tests/fixtures`.

## RebootWatch

### 1.0.0 - 2026-12-04

- First release: reports unplanned restarts of the last 7 days as a scheduled task (SYSTEM,
  every 6 hours and at startup) - bluescreens with their stop code, unexpected shutdowns and a
  held power button, from Kernel-Power 41, EventLog 6008 and BugCheck 1001 (events of one
  restart give one finding) - plus Windows not restarted for more than 14 days (with a hint
  when Fast Startup is the reason) and a restart other programs wait for (pending file
  operations, an installation, a new computer name) after more than 3 days.
- Changes nothing. A restart needed for Windows updates stays with UpdateWatch.
- Every source is read on its own; one that can not be read is a finding, the run stays green.
- Pester 5 tests against a fake PC with fake System log events in `tests/fixtures`.

## TimeWatch

### 1.0.0 - 2026-12-04

- First release: watches the clock as a scheduled task (SYSTEM, every hour and at startup).
  Compares it with a time server (`-TimeServer`, default `time.windows.com`) by its own SNTP
  request, so nothing depends on the language of `w32tm`; refuses answers that can not be
  trusted. Reports a clock off by more than `-MaxOffsetSeconds` (default 60), and says so when
  that is more than Windows Time corrects by itself.
- Reports a disabled Windows Time service, "Set time automatically" switched off (`NoSync`), no
  time server set, the weekly `SynchronizeTime` task disabled (outside a domain), another time
  zone than `-ExpectedTimeZone` and clock corrections of an hour or more in the last 7 days
  (hint to an empty mainboard battery).
- Two repairs, only counted when they helped: a disabled Windows Time gets its default start
  type back (Manual; Undo: Disabled again), a wrong clock is set by Windows Time
  (`w32tm /resync /rediscover`). `-NoRepair` changes nothing.
- Every source is read on its own; one that can not be read is a finding, the run stays green.
- Pester 5 tests against a fake PC with Windows Time settings and clock changes in
  `tests/fixtures` and real SNTP packets.

## UpdateWatch

### 1.0.0 - 2026-12-04

- First release: watches Windows Update as a scheduled task (SYSTEM, every 6 hours and at
  startup). Reports no update installed for more than 40 days (definition updates do not
  count), failed updates not installed afterwards, updates pending for more than 14 days, a
  restart needed for updates when the PC has not restarted for more than 3 days, an active
  pause, blocking policies (NoAutoUpdate, AUOptions 2/3, DisableWindowsUpdateAccess, WSUS) and
  missing or disabled update services.
- The only repair: a disabled `wuauserv`, `BITS` or `CryptSvc` gets its default start type back
  (Undo: Disabled again); `UsoSvc` is only reported. `-NoRepair` changes nothing.
- Every source is read on its own; one that can not be read is a finding, the run stays green.
  The pending-update search runs in a job with a 150 s timeout and can be skipped with `-NoSearch`.
- Pester 5 tests against a fake PC with fake update history and pending updates in
  `tests/fixtures`.

## SpoolerWatch

### 1.1.0 - 2026-12-03

- Uses PCWatch.Core; the script now only holds its states, checks and tasks. Behaviour,
  states, exit codes and event IDs are unchanged.
- Default data folder is now `%ProgramData%\PCWatch\SpoolerWatch` (was
  `%ProgramData%\SpoolerWatch`). `-Install` re-registers the task with the new folder; the
  old folder can be deleted.
- Status lines have two new fields: `script` and `findings`.

### 1.0.0 - 2026-12-03

- First release: monitors the Windows print spooler as a scheduled task (SYSTEM, every
  10 minutes and at startup).
- Repairs: start type back to Automatic, stuck jobs moved to quarantine, stopped or hung
  spooler restarted; full rollback when a repair doesn't help.
- Reports: transcript and JSON status lines per run, Application event log (IDs 1001/1002),
  optional push message via `-NotifyUrl` (repairs and status changes only).
- `-Install` / `-Uninstall`, locks the install folder down to SYSTEM and Administrators.
- Pester 5 tests against a fake spooler; CI on Windows PowerShell 5.1 and PowerShell 7
  with pinned, cached test tools (`tools/Install-TestTools.ps1`).
