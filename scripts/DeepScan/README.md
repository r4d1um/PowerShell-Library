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
| `-Quick` | Skip the slow integrity scan (DISM `/ScanHealth` and `sfc /verifyonly`, 5 to 20 minutes); DISM `/CheckHealth` still runs. |
| `-NoNetwork` | Skip the network module. |
| `-NoOpen` | Do not open the Explorer. |
| `-Json` | Print one JSON object instead of the screen. |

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
| Net setup | per adapter: connection, self-assigned 169.254 address, DHCP on/off, expired lease, default gateway, DNS servers (none, dead, set by hand), weak Wi-Fi signal, DHCP client warnings and errors |
| Network | the [NetDoctor](../NetDoctor/) analysis (outages with causes, DNS, live test). Its outage list and live test are copied into the DeepScan log as "Details: Network", also when nothing was found, so one file is enough. NetDoctor runs without a log of its own. |

Findings are PROBLEM (act now) or HINT (look at it). A module that cannot run (no
administrator rights, log switched off, no such hardware) is listed under "Not checked" and
never counted as healthy. A value Windows does not report is silent, not a finding.

The log `DeepScan-<date>-<time>-<id>.log` is in `%LOCALAPPDATA%\DeepScan`, a new file per run. It
holds counts, device, service and program names and times; no user names, addresses or
paths. Look at it before sending it to someone.

## Exit codes

0 nothing found, 10 not Windows, 40 problems or hints to review.
