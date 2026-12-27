# ElsterAuthDoctor

Checks whether the ElsterAuthenticator (the program between a security stick or signature card and
the German tax portal Mein ELSTER) is installed cleanly, and says in plain words what is wrong if
not. Read-only: nothing is changed, repaired or sent anywhere. The program's own log is anonymised
before anything is counted, shown or written.

Not made or endorsed by ELSTER or the tax authorities.

## Run

Double-click `scripts\ElsterAuthDoctor\Start-ElsterAuthDoctor.cmd` in the extracted folder, as the
user who uses the ElsterAuthenticator. Or from PowerShell:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\scripts\ElsterAuthDoctor\Invoke-ElsterAuthDoctor.ps1 -Redact 'Mara Muster'
```

An administrator window is not needed. If you open one with another account, the script looks at
that account's profile, not at yours.

| Switch | Meaning |
|---|---|
| `-Days` | how many days of the program log are counted (1-90, default 14) |
| `-Redact` | more names or words to mask, for example a name in a certificate file |
| `-LogOnly` | only anonymise and read the program log; with `-LogPath` also on macOS and Linux |
| `-LogPath` | these log files instead of the ones in your profile |
| `-ReportDir`, `-NoOpen`, `-NoLog` | where the log goes, keep the Explorer closed, write nothing |
| `-Json` | one JSON object instead of the screen |

`-PreflightOnly` or `-WhatIf` only checks that this is Windows. `-NoRollback` is accepted for the
common interface and has no effect, because nothing is changed.

A log from another PC, anonymised on any system with PowerShell 7:

```powershell
./scripts/ElsterAuthDoctor/Invoke-ElsterAuthDoctor.ps1 -LogOnly -LogPath ./elster-authenticator.log -Redact 'Mara Muster', 'LAB-PC01'
```

## What it checks

| Area | OK when |
|---|---|
| Installation | listed exactly once under installed programs (for this user or for all users) |
| Files | the folder behind that entry holds the program, its uninstaller and the uninstaller's data |
| Signature | the program is signed and unchanged since then; the signer's name is shown |
| Leftovers | no folder of an earlier installation in the usual places, no dead shortcut or autostart entry |
| Autostart | at most one entry (none is fine, then start it by hand) |
| Running | what runs is the installed program, not a copy from somewhere else |
| Port | port 24848 on this PC belongs to the running ElsterAuthenticator |
| Smart card | the Windows smart card service is not disabled |
| Windows | the version is on the list in the manual of version 67.1.0 |
| Program log | no errors in the last days; the most frequent causes are explained |

Verdicts: `CLEAN`, `ATTENTION` (hints), `PROBLEM`, `NOT INSTALLED`. The checks follow the
[user manual](https://download.elster.de/download/authenticator/ElsterAuthenticator-Benutzerhandbuch.pdf).

## Anonymising

The script reads `elster-authenticator.log` in `.elster-authenticator` of your profile (the newest
2 MB of up to five files), replaces personal data in memory and works only with the result:

- names and accounts, the names of this PC and other computers, network and mail addresses
- tax, bank, phone and other long numbers, serial numbers, fingerprints, card answers
- certificate subjects and certificate file names, values in XML
- passwords, PINs, tokens, cookies, keys, link parameters

The same value always becomes the same placeholder (`<NAME-1>`, `<HOST-2>`), so the log stays
readable. Time stamps, program messages, `elster.de` addresses, Java error names, smart card codes
(`0x8...`) and result codes starting with 610 stay. The result is checked again with all rules; if
something is still found after four passes, **no** log text is used or written.

A name that Windows does not know and that stands in the middle of a sentence cannot be recognised.
Give it with `-Redact` and **look through the file before you pass it on**.

## The log

`ElsterAuthDoctor-<date>-<time>-<id>.log` in `%LOCALAPPDATA%\ElsterAuthDoctor`, a new file per run:
the report and below it the anonymised program log. The original log is neither changed nor copied.

## Limits

- The format of the program's log is not documented, so errors are counted by the usual words and
  Java error names. Zero errors is a good sign, not proof.
- An installation in an unusual folder that Windows no longer lists is not found.
- Whether a newer version exists is not checked (the script does not go online).
- A login is not tested. That needs your stick and PIN.

## Exit codes

0 clean, 10 not Windows, 40 not installed, problems or hints to review. Mask bits: runnable 1,
analysed 2, installed 4, clean 8, log anonymised 16.

## Tests

`tests/fixtures` holds invented PCs and an invented log. `tests/Show-Demo.ps1 -Pc Messy` runs the
script against them on any system.
