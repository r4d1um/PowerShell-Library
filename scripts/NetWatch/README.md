# NetWatch

Tells you when a PC you look after from afar loses its network or internet connection, and when
something redirects its traffic: DNS servers set by hand, a changed hosts file, a proxy.

`Invoke-NetWatch.ps1` runs every hour and at startup as a scheduled task and checks:

| What | Reported when |
|---|---|
| Connection | No network adapter is connected (with every disabled adapter), or there is no adapter at all |
| Address | A connected adapter has no address from the router (DHCP) or no default gateway |
| Internet | The internet test page Windows itself uses can not be loaded - with the first thing on the way that fails: the router, name resolution (DNS) or the router's internet connection |
| Login page | The test page returns something else: a hotel or guest Wi-Fi login page, or a proxy |
| DNS answer | The DNS test name resolves to a wrong address - name resolution is redirected |
| DNS by hand | A connected adapter has DNS servers set by hand that are not in `-AllowedDnsServers` |
| Hosts file | The hosts file sends a name somewhere (localhost lines and comments are ignored) |
| Proxy | A logged-on user has a proxy or a proxy script set in Internet Options |

NetWatch **repairs two things**, both harmless and both something Windows does by itself sooner
or later:

- a connected adapter **without an address** asks the router for one again (DHCP renewal),
- when **name resolution fails**, the DNS cache is cleared.

A renewal or a cleared cache only counts as a repair when it helped; otherwise the finding
stays. Everything else is only reported: NetWatch does not enable adapters, does not change DNS
servers, the hosts file or proxy settings and does not restart the router - those need someone
who knows whether the setting is wanted. `-NoRepair` changes nothing at all.

> **Disclaimer:** NetWatch is provided as is, without any warranty (see [LICENSE](../../LICENSE)).
> It renews DHCP leases and clears the DNS cache on the PC it runs on, which can interrupt
> connections for a moment. It puts adapter names, addresses, hosts file entries, proxy
> addresses and Windows user names into its logs, the event log and, if you set it up, a push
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

- Windows 10 or 11 (or Windows Server 2016 and later) with the built-in `NetAdapter`,
  `NetTCPIP` and `DnsClient` modules.
- Windows PowerShell 5.1 (built in) or PowerShell 7.
- Administrator rights for manual runs, `-Install` and `-Uninstall`; the scheduled task runs
  as `SYSTEM`.
- The shared module [PCWatch.Core](../../modules/PCWatch.Core/).

## Quick start

Copy the repository's `scripts\NetWatch` and `modules\PCWatch.Core` folders to the PC, keeping
that layout (or simply the whole repository). On the PC, open **PowerShell as administrator**
in the `scripts\NetWatch` folder:

```powershell
# 1. Look first, change nothing
.\Invoke-NetWatch.ps1 -NoRepair

# 2. Install as a scheduled task (every hour and at startup), with push messages
.\Invoke-NetWatch.ps1 -Install -NotifyUrl https://ntfy.sh/<your-secret-topic>

# DNS servers set on purpose (e.g. a filtering DNS) are no finding:
.\Invoke-NetWatch.ps1 -Install -AllowedDnsServers 198.51.100.53,198.51.100.54 -NotifyUrl https://ntfy.sh/<your-secret-topic>
```

If the execution policy blocks the script, start it with
`powershell.exe -ExecutionPolicy Bypass -File .\Invoke-NetWatch.ps1`.

A run prints what it found, for example (made-up PC):

```text
=== Execute   mask=0x003F ===
    Ethernet: Ethernet           Up, 192.0.2.23, gateway 192.0.2.1, DNS by hand 198.51.100.53 198.51.100.54
    Wi-Fi: Wi-Fi                 Disconnected
    router answers               yes
    name resolution              wrong answer
    internet test                ok
    hosts file entries           1
    user proxies                 0
    finding: Ethernet: DNS servers set by hand (198.51.100.53, 198.51.100.54) - check they are wanted
    finding: DNS gives a wrong address for dns.msftncsi.com - name resolution may be redirected (router or DNS settings changed?)
    finding: hosts file sends bank.example.com to 203.0.113.7
  [ OK ] task  AddressesRenewed
  [ OK ] task  DnsCacheCleared
  [ OK ] task  StatusCollected
```

## How it works

| Step | State | What happens |
|---|---|---|
| Preflight | `RunningOnWindows`, `RunningAsAdmin` | must pass, else exit 10 |
| Preflight | `NetCmdletsAvailable` | `Get-NetAdapter` and `Get-NetIPAddress` exist |
| Execute | `AddressesRenewed` | repair: DHCP renewal of every connected DHCP adapter without an address (skipped with `-NoRepair`) |
| Execute | `DnsCacheCleared` | repair: clear the DNS cache when the DNS test fails or answers wrongly and an adapter has an address (skipped with `-NoRepair`) |
| Execute | `StatusCollected` | read-only: adapters, router, DNS, internet test, DNS by hand, hosts file, proxies -> findings |

There is no Prepare step and no Post check. The repairs have no `Undo`: a renewed lease and an
empty DNS cache leave nothing behind that could be restored. A repair that can not run (e.g.
WMI does not answer) only prints a warning - it is not a failed run, the findings still show
the problem. The status is collected after the repairs, so the findings show the state the PC
is left in.

Every source is read on its own. A source that can not be read becomes a finding
(`could not read the network adapters: ...`); the other sources are still checked and the run
stays green.

### Adapters

Only physical adapters (`Get-NetAdapter -Physical`) count; VPN, Hyper-V and other virtual
adapters are ignored. An address from `169.254.x.x` is one Windows picks itself when no DHCP
server answers, so it counts as *no address*. Whether DHCP is on and which DNS servers were set
by hand comes from `HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}`
(`EnableDHCP`, `NameServer`).

### Connection probes

NetWatch uses the probes the *Network Connectivity Status Indicator* of Windows uses itself, so
it asks nothing that Windows does not ask anyway:

| Probe | Expected |
|---|---|
| `http://www.msftconnecttest.com/connecttest.txt` | exactly `Microsoft Connect Test` |
| DNS name `dns.msftncsi.com` | `131.107.255.255` |
| Ping to the default gateway (3 tries) | an answer |

The probes run only when a connected adapter has an address (without one, the adapter finding
says everything). When the test page can not be loaded, the finding names the first thing on
the way that fails: the router does not answer ping -> DNS does not answer -> otherwise the
router's internet connection. A router that ignores ping is only mentioned when the internet is
gone too, because many routers do.

### Hosts file and proxy

`%SystemRoot%\System32\drivers\etc\hosts` ships with comments only. Every other entry (except
`localhost`) sends a name to a fixed address - malware uses that to redirect banking or update
sites, ad blockers to send names to `0.0.0.0`. Each name is one finding.

The proxy settings in Internet Options are per user (`HKEY_USERS\<SID>\Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
`ProxyEnable` + `ProxyServer`, `AutoConfigURL`). Only users who are logged on have their
registry loaded, so only they are checked.

## Findings and repairs

A finding stays as long as the problem is there, so it is in the event log on every run, but
sent as a push message only once (and again when the set of findings changes). Examples:

```text
no network connection - no adapter is connected, check the cable or Wi-Fi
network adapter Wi-Fi (Example Wireless-AC Adapter) is disabled
no network adapter found
Ethernet: no address from the router (DHCP) - restart the router or check the cable
Ethernet: no usable IPv4 address
Ethernet: no default gateway, the router can not be reached
no internet - the router (192.0.2.1) does not answer, check the cable or Wi-Fi and restart the router
no internet - name resolution (DNS) does not work, restart the router or check DNS servers set by hand
no internet - the router answers but the internet does not, check the router's internet connection
the internet test page returns something else - a login page (hotel, guest Wi-Fi) or a proxy is in the way
DNS gives a wrong address for dns.msftncsi.com - name resolution may be redirected (router or DNS settings changed?)
Ethernet: DNS servers set by hand (198.51.100.53, 198.51.100.54) - check they are wanted
hosts file sends bank.example.com to 203.0.113.7
user LAB-PC\ops: proxy 203.0.113.8:8080 is set (Internet Options)
user LAB-PC\ops: proxy script http://203.0.113.8/proxy.pac is set (Internet Options)
could not read the network adapters: <reason>
```

Repairs are sent on every run they happen:

```text
renewed the DHCP lease of Ethernet, address now 192.0.2.23
cleared the DNS cache - name resolution works again (was: failed)
```

At most 25 findings per run; the rest is counted (`... and N more`) and in the run's log.

## Parameters

| Parameter | Default | Meaning |
|---|---|---|
| `-NoRepair` | | Change nothing: no DHCP renewal, no clearing of the DNS cache. |
| `-AllowedDnsServers` | | DNS servers that may be set by hand without a finding; a list or comma-separated. |
| `-PreflightOnly` | | Only the read-only Preflight checks. |
| `-WhatIf` | | Show which tasks would run. |
| `-Json` | | No coloured report; one JSON object on stdout. |
| `-NoRollback` | | Common switch of all scripts; the repairs have nothing to roll back. |
| `-Install` | | Copy script + PCWatch.Core to `-DataDir`, register event source and scheduled task; stores the settings above in the task. |
| `-Uninstall` | | Remove the scheduled task (logs stay). |
| `-IntervalMinutes` | `60` | Install only: how often the task runs (15-1440). It also runs 2 minutes after every start. |
| `-KeepDays` | `30` | Logs older than this are deleted. |
| `-NotifyUrl` | | URL that gets a POST on a repair or when the findings change (e.g. an ntfy topic). Treat it like a password. |
| `-DataDir` | `%ProgramData%\PCWatch\NetWatch` | Installed script, logs, status files. |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | All green - findings and repairs that did not help do not change the exit code. |
| `10` | Preflight failed (not Windows, not admin, network cmdlets missing). |
| `20`-`45` | Only from `-Install` / `-Uninstall` (see [PCWatch.Core](../../modules/PCWatch.Core/)). |

## State bitmask

| Bit | Value | State | Kind |
|---|---|---|---|
| 0 | `0x0001` | `RunningOnWindows` | Preflight check |
| 1 | `0x0002` | `RunningAsAdmin` | Preflight check |
| 2 | `0x0004` | `NetCmdletsAvailable` | Preflight check |
| 3 | `0x0008` | `AddressesRenewed` | Execute task (repair) |
| 4 | `0x0010` | `DnsCacheCleared` | Execute task (repair) |
| 5 | `0x0020` | `StatusCollected` | Execute task (read-only) |
| 6-14 | `0x0040`-`0x4000` | `ScheduledTasksAvailable` ... `TaskGone` | Installer / uninstaller (PCWatch.Core) |

A healthy monitor run ends with mask `0x003F`.

## Files and folders

| Path in `-DataDir` | Content |
|---|---|
| `logs\<date>.log` | Transcript of every run, including the summary above |
| `logs\status-<date>.jsonl`, `last.json` | One JSON status line per run (see [PCWatch.Core](../../modules/PCWatch.Core/README.md#status-files-event-log-notifications)) |
| `Invoke-NetWatch.ps1`, `modules\PCWatch.Core` | Installed copies the scheduled task runs |

The data folder is locked to SYSTEM and Administrators by `-Install`; normal users can read it.

## Event log and notifications

Application log, source `NetWatch`:

| ID | Level | When |
|---|---|---|
| `1001` | Warning | Something was repaired (DHCP renewal or DNS cache that helped). |
| `1002` | Error | The run failed. |
| `1003` | Warning | There are findings (every run, while the problem is there). |

With `-NotifyUrl`, a plain-text POST is sent on every repair, when the findings change and when
a failure starts or ends. A run without findings after a run with findings sends `Network OK`.

## Limits

- **A PC without internet can not send a push message.** The finding goes to the event log and
  the status log; the message you get is the one after the connection is back (`Network OK`, or
  whatever is left). If a PC stays silent, look at its last status time (`last.json`).
- The task runs 2 minutes after startup. A Wi-Fi that connects only after someone logs on can
  give a short *no network connection* finding that the next run clears again.
- Only IPv4 is checked; a PC with IPv6 only is reported as having no usable address.
- With a Hyper-V external switch the physical adapter has no address of its own (the virtual
  switch has it), which NetWatch reports as *no usable IPv4 address*.
- Proxies of users who are not logged on, a machine-wide proxy (`netsh winhttp`) and proxy
  policies are not read.
- Behind a router that blocks the Microsoft test page or DNS name on purpose, the internet test
  always fails or answers wrongly.
- Times are UTC.

## Updating and uninstalling

Run `-Install` again from a newer copy: it replaces the installed script and module (the old
copies are restored if the install fails). `-Uninstall` removes the scheduled task; delete
`%ProgramData%\PCWatch\NetWatch` by hand to remove everything.

## Development and tests

[`tests/Invoke-NetWatch.Tests.ps1`](tests/Invoke-NetWatch.Tests.ps1) (Pester 5) runs against a
fake PC: adapters and hosts files come from [`tests/fixtures`](tests/fixtures/) (a healthy PC,
one without a DHCP answer, one unplugged with Wi-Fi disabled, one with DNS servers set by hand,
a clean and a redirected hosts file), ping, DNS, the test page and the proxies are a hashtable,
and DHCP renewal and clearing the DNS cache change that hashtable. Windows/admin checks, event
log and notifications are mocked, so the tests run on Linux too. They cover every finding, both
repairs (helping and not helping), `-NoRepair`, sources that can not be read, a failing repair
and the notify behaviour.

```powershell
. ./tools/Install-TestTools.ps1
Invoke-Pester -Path scripts/NetWatch -Output Detailed
```
