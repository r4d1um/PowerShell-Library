# NetDoctor

Finds out why the internet did not work. It reads the Windows event logs of the last days,
lists every time the connection was lost, names a cause for each one and tests the
connection right now. Nothing is changed. The result goes to a log file, and the Explorer
opens with the log selected.

## Run

Double-click `scripts\NetDoctor\Start-NetDoctor.cmd` in the extracted folder. It lets Windows
run the script for this window only and keeps the window open at the end.

Or from PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\NetDoctor\Invoke-NetDoctor.ps1 -Days 7
```

`-Days` sets how much history to read (1-30, default 3). `-NoOpen` keeps the Explorer
closed, `-NoLog` writes no log and opens nothing (DeepScan uses it), `-NoLive` skips the live test, `-Json` prints one JSON object instead of the screen. `-PreflightOnly` or `-WhatIf` only checks that this is Windows. `-NoRollback` is accepted for the common interface and has no effect, because NetDoctor changes nothing.
An administrator window is not needed, but a few logs may only be readable with it.

## What you get

- A verdict (HEALTHY, ATTENTION, PROBLEM) and numbered findings with what to do.
- A list of outages (no network connected for at least 30 seconds) with start, end,
  duration and cause:

  | Cause | Meaning | Counts as outage |
  |---|---|---|
  | PC was off or restarting | a start or stop of Windows lies next to it | no |
  | PC was asleep | the outage overlaps a sleep period | no |
  | Wi-Fi connection dropped | WLAN-AutoConfig logged a disconnect or failed connect | yes |
  | No address from the router (DHCP) | DHCP client warnings or errors next to it | yes |
  | Link lost, no local sign of a cause | none of the above: cable, router, modem or provider | yes |

- Name-resolution failures while the connection was up (at least 3 DNS time-outs within
  10 minutes, not explained by an outage): points to the DNS server, not the link.
- Outages that start in the same hour three times or more: usually a timer in the router.
- A live test from the PC outwards: adapter, address, router, internet by address, name
  resolution, Windows web probe (the same probe Windows itself uses). The innermost failing
  layer is named.
- The log `NetDoctor-<date>-<time>-<id>.log` in `%LOCALAPPDATA%\NetDoctor`, a new file per
  run. It holds outage times and fixed labels only: no adapter, network or Wi-Fi names and
  no addresses. Look at it before sending it to someone.

## Limits

Windows keeps the logs only as long as their size allows, and Windows only logs what it
sees: when the router fails but the cable stays plugged in, the PC may see no disconnect.
Then the live test and the router's own log are the next step. A cause is the best match
by time, not proof.

## Exit codes

0 nothing found, 10 not Windows, 40 problems or hints to review.
