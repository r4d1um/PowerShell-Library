# DeepScan

Intensive, read-only scan of a Windows PC that lists every problem it can find. It is the
wide counterpart of the Watch scripts: those watch one area each, DeepScan looks at all of
them in one run. Nothing is changed. The result goes to a log file and the Explorer opens
with the log selected.

## Run

Double-click `scripts\DeepScan\Start-DeepScan.cmd`. It asks for administrator rights (the
integrity scan and some disk values need them) and keeps the window open at the end.

Or from an administrator PowerShell window:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\DeepScan\Invoke-DeepScan.ps1
```

| Switch | Effect |
|---|---|
| `-Days 30` | Days of event history to read (1-90, default 14). |
| `-Quick` | Skip the slow integrity scan (DISM `/ScanHealth` and `sfc /verifyonly`, 5 to 20 minutes) and the network quality measurement; DISM `/CheckHealth` still runs. |
| `-NoNetwork` | Skip all network modules (setup, router, quality, NetDoctor). |
| `-NoOpen` | Do not open the Explorer. |
| `-Json` | Print one JSON object instead of the screen. |
| `-PreflightOnly` | Only check that this is Windows; nothing else runs. |
| `-WhatIf` | Same as `-PreflightOnly`: changes nothing. |
| `-NoRollback` | Accepted for the common interface; no effect, DeepScan changes nothing. |

## What it checks

| Category | Finds |
|---|---|
| Events | disk and file system errors, hardware errors (WHEA), bluescreens, unexpected restarts, graphics driver resets, low memory, failing services, programs that crash repeatedly, noisy event sources |
| Disks | health status, SSD wear, temperature, uncorrected read/write errors, free space per drive |
| Integrity | damaged Windows component store (DISM) and system files (SFC, verify only) |
| Devices | devices with a driver or hardware error in the device manager |
| Services | automatic services that stopped after an error |
| Startup | slow boots (average of the last boots), many start-up programs |
| Resources | too little or almost no free RAM, no page file, long uptime |
| Updates | last installed update, pending restart, disabled update service |
| Security | Defender real-time protection and signatures, firewall, UAC, SMBv1, Secure Boot, activation |
| Battery | wear of the battery (laptops) |
| Stability | the Windows reliability index per day (1 to 10): low average or single bad days |
| CPU | processor throttling events (firmware or heat), ACPI temperature |
| Security details | Defender detections and exclusions (risky ones: Temp, Downloads, whole drive), Remote Desktop (with or without network level authentication), guest account, accounts without a password, network shares |
| Autostart | Run-key and Startup-folder entries that point to nothing, to Temp / Downloads / Public, or are scripts in the Startup folder |
| File system | dirty bit, read-only chkdsk scan (not with `-Quick`, needs administrator), TRIM on SSDs, BitLocker on the system drive, disk power-on hours |
| Age | Windows build past its support end (Home/Pro, table in the script), BIOS older than 4 years, graphics and network drivers older than 3 years, unsigned drivers |
| Update failures | error codes of failed update downloads and installations with what to do about them, policies that block or redirect updates, pause, free space on the system drive |
| Persistence | scheduled tasks and services that start from Temp / Downloads / Public, tasks pointing to nothing, unquoted service paths with a space, WMI event consumers |
| Hardening | failed sign-ins (event 4625, needs administrator), number of administrators, Defender tamper protection, PowerShell 2.0 |
| Boot slowdowns | programs that slowed the boot by 10 s or more, repeatedly (Diagnostics-Performance event 101) |
| Recovery | Windows recovery environment on or off, restore points (none, or the newest is 60 days old) |
| Processes | programs running from Temp / Downloads / Public; the log lists the largest RAM and CPU users and programs listening on the network (no addresses) |
| Power plan, Certificates | "Power saver" on a PC without a battery; expired certificates in the personal and computer stores |
| Clock | Windows Time service stopped or disabled, last synchronisation older than 7 days |
| Proxy and hosts | a manual proxy or setup script, a proxy on this PC itself, a hosts file that redirects Windows, security or well-known site names |
| Defender scan | no scan ever, or none for 30 days |
| Hardware errors | memory test failures and WHEA hardware errors (memory, processor, bus) |
| Printing and backup | print spooler stopped, jobs stuck for over a day, Windows Backup failures; the log shows whether File History runs |
| Disk temperature | drives above 55 C (hard disk) or 70 C (SSD) |
| Smart cards | a card or USB token that is plugged in but that Windows knows no driver for (for the ELSTER stick with the solution), the smart card service stopped although a reader is connected. The log lists the readers. "Not applicable" without a reader. |
| Router | the router's own internet link status, last connection error and online time, asked by UPnP without a login (FRITZ!Box and others). "Not applicable" when the router has UPnP off. Not with `-NoNetwork`. |
| Net quality | 20 pings each to the router and to the internet (packet loss, latency) and the answer time of up to 3 DNS servers; tells a bad link at home from a fault behind the router. About 10 seconds. Not with `-Quick` or `-NoNetwork`. |
| Net setup | per adapter: connection, self-assigned 169.254 address, DHCP on/off, expired lease, default gateway, DNS servers (none, dead, set by hand), weak Wi-Fi signal, DHCP client warnings and errors |
| Network | the [NetDoctor](../NetDoctor/) analysis (outages with causes, DNS, live test). Its outage list and live test are copied into the DeepScan log as "Details: Network", also when nothing was found, so one file is enough. NetDoctor runs without a log of its own. |

Findings are PROBLEM (act now) or HINT (look at it). In `-Json` every finding has a stable `Id`
(for example `clock.1a2b3c4d`, digits in the title masked) and the `Source` module, and the object
has `Schema` 1; the ids let two runs be compared. A module that cannot run (no
administrator rights, log switched off, no such hardware) is listed under "Not checked" and
never counted as healthy. A value Windows does not report is silent, not a finding.

The smart card module asks Windows only for the state of the readers and the type of the card. It never
opens the card, so it needs no PIN and cannot lock a stick. A card with software of its own, or one of the
PIV and GIDS types Windows supports without an entry for each card, can work although it is reported: then ignore the hint.

The log `DeepScan-<date>-<time>-<id>.log` is in `%LOCALAPPDATA%\DeepScan`, a new file per run. It
holds counts, device, card reader, service and program names and times; no user names, addresses or
paths. Look at it before sending it to someone.

The support end dates of the Windows builds are a table in the script (`$script:BuildSupport`,
taken from Microsoft's lifecycle pages). A build that is not in the table is never reported;
add a line when a new build appears.

## Exit codes

0 nothing found, 10 not Windows, 40 problems or hints to review.
