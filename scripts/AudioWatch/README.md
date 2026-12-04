# AudioWatch

Tells you when a PC you look after from afar has no sound: the Windows audio services stopped,
a sound driver missing or broken, no speakers or headphones active, or the sound muted or turned
almost all the way down.

`Invoke-AudioWatch.ps1` runs every hour and at startup as a scheduled task and checks:

| What | Reported when |
|---|---|
| Audio services | `Windows Audio` or `Windows Audio Endpoint Builder` is missing, disabled or not running |
| Sound hardware | Device Manager lists no sound device, or reports a problem for one (no driver, can not start, disabled, ...) |
| Playback devices | No speakers or headphones are set up, or none is active - with every disabled and unplugged one |
| Mute | The default playback device is muted |
| Volume | The default playback device is turned down below 5 % |

AudioWatch **repairs one thing**: the two audio services. Windows needs them for any sound at
all and runs them all the time, so

- a **disabled** audio service gets its Windows default start type back (Automatic),
- a **stopped** audio service is started.

A service only counts as repaired when it runs afterwards; otherwise the finding stays.
Everything else is only reported: AudioWatch does not install drivers, does not enable playback
devices, does not pick another default device and does not unmute or turn up the sound - a
muted PC may be muted on purpose. `-NoRepair` changes nothing at all.

> **Disclaimer:** AudioWatch is provided as is, without any warranty (see [LICENSE](../../LICENSE)).
> It changes the start type of the Windows audio services and starts them on the PC it runs on.
> It puts the names of sound devices into its logs, the event log and, if you set it up, a push
> message. Use it only on PCs you look after with the users' knowledge, and at your own risk.

## Contents

- [Requirements](#requirements)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Findings and repairs](#findings-and-repairs)
- [Parameters](#parameters)
- [Exit codes](#exit-codes)
- [State bitmask](#state-bitmask)
- [Files and folders](#files-and-folders)
- [Event log and notifications](#event-log-and-notifications)
- [Limits](#limits)
- [Updating and uninstalling](#updating-and-uninstalling)
- [Development and tests](#development-and-tests)

## Requirements

- Windows 10 or 11 (or Windows Server 2016 and later with the audio services).
- Windows PowerShell 5.1 (built in) or PowerShell 7.
- Administrator rights for manual runs, `-Install` and `-Uninstall`; the scheduled task runs
  as `SYSTEM`.
- The shared module [PCWatch.Core](../../modules/PCWatch.Core/).

## Quick start

Copy the repository's `scripts\AudioWatch` and `modules\PCWatch.Core` folders to the PC, keeping
that layout (or simply the whole repository). On the PC, open **PowerShell as administrator**
in the `scripts\AudioWatch` folder:

```powershell
# 1. Look first, change nothing
.\Invoke-AudioWatch.ps1 -NoRepair

# 2. Install as a scheduled task (every hour and at startup), with push messages
.\Invoke-AudioWatch.ps1 -Install -NotifyUrl https://ntfy.sh/<your-secret-topic>
```

If the execution policy blocks the script, start it with
`powershell.exe -ExecutionPolicy Bypass -File .\Invoke-AudioWatch.ps1`.

A run prints what it found, for example (made-up PC):

```text
=== Execute   mask=0x001F ===
    service AudioEndpointBuilder         Running, Auto
    service Audiosrv                     Running, Auto
    sound device: Example High Definition Audio ok
    sound device: Example Display Audio  ok
    playback: Speakers (Example High Definition Audio) Active
    playback: Example Monitor (Example Display Audio) Disabled
    default playback                     Speakers (Example High Definition Audio)
    volume                               60 %, muted
    finding: Speakers (Example High Definition Audio): the sound is muted
  [ OK ] task  ServicesRepaired
  [ OK ] task  StatusCollected
```

## How it works

| Step | State | What happens |
|---|---|---|
| Preflight | `RunningOnWindows`, `RunningAsAdmin` | must pass, else exit 10 |
| Preflight | `AudioServiceFound` | the service `Audiosrv` (Windows Audio) exists |
| Execute | `ServicesRepaired` | repair: disabled audio services back to Automatic, stopped ones started, endpoint builder first (skipped with `-NoRepair`) |
| Execute | `StatusCollected` | read-only: services, sound devices, playback devices, volume and mute -> findings |

There is no Prepare step and no Post check. A repair that can not run (e.g. the service does
not start within 30 seconds) only prints a warning - it is not a failed run, the findings still
show the problem. The status is collected after the repair, so the findings show the state the
PC is left in. The only `Undo` sets a start type this run changed back to Disabled; it runs only
if the run fails afterwards.

Every source is read on its own. A source that can not be read becomes a finding
(`could not read the sound devices: ...`); the other sources are still checked and the run
stays green.

### Audio services

| Service | Name | Windows default |
|---|---|---|
| `AudioEndpointBuilder` | Windows Audio Endpoint Builder | Automatic |
| `Audiosrv` | Windows Audio | Automatic |

Windows Audio depends on the endpoint builder, so the endpoint builder is repaired first. The
start type is set with `sc.exe`.

### Sound hardware

The sound devices are read from WMI (`Win32_SoundDevice`, Device Manager: *Sound, video and game
controllers*). A device with a Device Manager problem code is reported with the code in plain
words, for example code 28 *has no driver installed*, code 22 *is disabled in Device Manager*,
code 10 *can not start*.

### Playback devices

The playback devices (what the Sound settings list as *Output*) are read from
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\MMDevices\Audio\Render`: one key per device, its
`DeviceState` (the low four bits: 1 active, 2 disabled, 4 removed, 8 unplugged) and its name from
the `Properties` subkey. Removed devices (a USB headset that is not plugged in) are ignored. As
long as one device is active, disabled and unplugged ones are normal (a monitor without speakers,
an empty headphone jack) and not reported.

### Volume and mute

Volume and mute of the default playback device come from the Windows Core Audio API
(`IMMDeviceEnumerator`, `IAudioEndpointVolume`), through a small C# type the script compiles with
`Add-Type`. This is the master volume of the device, the same for every user. It is read only
when both audio services run and a playback device is active.

## Findings and repairs

A finding stays as long as the problem is there, so it is in the event log on every run, but
sent as a push message only once (and again when the set of findings changes). Examples:

```text
service Audiosrv (Windows Audio) is not running - no sound at all
service Audiosrv (Windows Audio) is disabled - no sound at all
service Audiosrv (Windows Audio) not found - no sound at all
no sound device found - Device Manager lists no sound hardware
sound device High Definition Audio Device has no driver installed (Device Manager code 28)
no playback device found - no speakers or headphones are set up
no playback device is active - check that speakers or headphones are plugged in and switched on
playback device Example Monitor (Example Display Audio) is disabled (Sound settings)
playback device Speakers (Example High Definition Audio) is unplugged
no default playback device is set (Sound settings)
Speakers (Example High Definition Audio): the sound is muted
Speakers (Example High Definition Audio): the volume is turned almost all the way down (below 5 %)
could not read the volume: <reason>
```

Repairs are sent on every run they happen:

```text
service Audiosrv (Windows Audio): started
service Audiosrv (Windows Audio): start type Disabled -> Automatic, started
```

At most 25 findings per run; the rest is counted (`... and N more`) and in the run's log.

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `-NoRepair` | | Change nothing: no start type changes, no service starts. |
| `-PreflightOnly` | | Only the read-only Preflight checks. |
| `-WhatIf` | | Show which tasks would run. |
| `-Json` | | No coloured report; one JSON object on stdout. |
| `-NoRollback` | | On a failure keep every change (for debugging). |
| `-Install` | | Copy script + PCWatch.Core to `-DataDir`, register event source and scheduled task; stores `-NoRepair`, `-KeepDays` and `-NotifyUrl` in the task. |
| `-Uninstall` | | Remove the scheduled task (logs stay). |
| `-IntervalMinutes` | `60` | Install only: how often the task runs (15-1440). It also runs 2 minutes after every start. |
| `-KeepDays` | `30` | Logs older than this are deleted. |
| `-NotifyUrl` | | URL that gets a POST on a repair or when the findings change (e.g. an ntfy topic). Treat it like a password. |
| `-DataDir` | `%ProgramData%\PCWatch\AudioWatch` | Installed script, logs, status files. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | All green - findings and repairs that did not help do not change the exit code. |
| `10` | Preflight failed (not Windows, not admin, Windows Audio service missing). |
| `20`-`45` | Only from `-Install` / `-Uninstall` (see [PCWatch.Core](../../modules/PCWatch.Core/)). |

## State bitmask

| Bit | Value | State | Kind |
|---|---|---|---|
| 0 | `0x0001` | `RunningOnWindows` | Preflight check |
| 1 | `0x0002` | `RunningAsAdmin` | Preflight check |
| 2 | `0x0004` | `AudioServiceFound` | Preflight check |
| 3 | `0x0008` | `ServicesRepaired` | Execute task (repair) |
| 4 | `0x0010` | `StatusCollected` | Execute task (read-only) |
| 5-13 | `0x0020`-`0x2000` | `ScheduledTasksAvailable` ... `TaskGone` | Installer / uninstaller (PCWatch.Core) |

A healthy monitor run ends with mask `0x001F`.

## Files and folders

| Path in `-DataDir` | Content |
|---|---|
| `logs\<date>.log` | Transcript of every run, including the summary above |
| `logs\status-<date>.jsonl`, `last.json` | One JSON status line per run (see [PCWatch.Core](../../modules/PCWatch.Core/README.md#status-files-event-log-notifications)) |
| `Invoke-AudioWatch.ps1`, `modules\PCWatch.Core` | Installed copies the scheduled task runs |

The data folder is locked to SYSTEM and Administrators by `-Install`; normal users can read it.

## Event log and notifications

Application log, source `AudioWatch`:

| ID | Level | When |
|---|---|---|
| `1001` | Warning | An audio service was repaired. |
| `1002` | Error | The run failed. |
| `1003` | Warning | There are findings (every run, while the problem is there). |

With `-NotifyUrl`, a plain-text POST is sent on every repair, when the findings change and when
a failure starts or ends. A run without findings after a run with findings sends `Sound OK`.

## Limits

- **Volume and mute are read as SYSTEM.** The Core Audio API normally answers a service too; if
  it does not on a PC, every run reports `could not read the volume: ...`. Run the script once
  by hand as administrator to compare, and switch the task to a user account if needed.
- Only the master volume of the default playback device is checked. A single program muted in
  the volume mixer, the volume knob of the speakers and the volume inside a program are not.
- A default playback device that is active but has nothing attached (a monitor without
  speakers, an empty headphone jack whose driver does not detect plugs) looks fine.
- Bluetooth speakers and headphones that are switched off are *unplugged* or removed; with no
  other active device that gives *no playback device is active*.
- Only playback is checked, not microphones.
- Times are UTC.

## Updating and uninstalling

Run `-Install` again from a newer copy: it replaces the installed script and module (the old
copies are restored if the install fails). `-Uninstall` removes the scheduled task; delete
`%ProgramData%\PCWatch\AudioWatch` by hand to remove everything.

## Development and tests

[`tests/Invoke-AudioWatch.Tests.ps1`](tests/Invoke-AudioWatch.Tests.ps1) (Pester 5) runs against
a fake PC: playback and sound devices come from [`tests/fixtures`](tests/fixtures/) (a healthy
PC, one with nothing plugged in, one without a sound driver), the services and the volume are a
hashtable, and changing a start type or starting a service change that hashtable. Windows/admin
checks, event log and notifications are mocked, so the tests run on Linux too. They cover every
finding, the service repair (helping and not helping, disabled and stopped), `-NoRepair`,
sources that can not be read and the notify behaviour, and check that the Core Audio type
compiles.

```powershell
. ./tools/Install-TestTools.ps1
Invoke-Pester -Path scripts/AudioWatch -Output Detailed
```
