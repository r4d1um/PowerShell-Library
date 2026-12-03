# PowerShell-Library

A small collection of self-contained PowerShell scripts for looking after Windows PCs.
Every script lives in its own folder under [`scripts/`](scripts/) with its own README and
Pester tests.

| Script | What it does |
|---|---|
| [SpoolerWatch](scripts/SpoolerWatch/) | Scheduled task that keeps the print spooler running: restarts a stopped or hung spooler, clears stuck print jobs, logs, writes to the event log and can send a push message. |

## Conventions

All scripts follow the same pattern, so they read and behave alike:

- **One shared state bitmask** (`[Flags()] enum State`), one bit per check and task, only ever
  appended. The report and `-Json` output show the mask.
- **Preflight -> Prepare -> Execute -> Post.** Preflight checks are read-only; Prepare and
  Execute run tasks in order and stop at the first error; Post checks always run.
- **Rollback.** After a failure every task that ran is undone, newest first. Destructive
  steps move things to a backup that `Undo` restores and `Commit` cleans up.
- **Fixed exit codes:** `0` OK, `10` Preflight, `20` Prepare, `30` Execute, `40` Post,
  `+5` when the rollback was incomplete.
- **Switches everywhere:** `-PreflightOnly`, `-WhatIf`, `-Json`, `-NoRollback`.
- **Logic separate from I/O**, so the tests mock every system access and run on any OS.
- Windows PowerShell 5.1 and PowerShell 7; ASCII-only source files.

## Tests and CI

The workflow [`.github/workflows/powershell.yml`](.github/workflows/powershell.yml) runs on
every push and pull request that touches a script:

- **PSScriptAnalyzer** with [`PSScriptAnalyzerSettings.psd1`](PSScriptAnalyzerSettings.psd1)
  (every excluded rule is explained there),
- **Pester 5** on Windows PowerShell 5.1 (Windows) and PowerShell 7 (Linux).

### Test tools are pinned and cached

The tool versions are pinned in [`tools/test-tools.psd1`](tools/test-tools.psd1).
[`tools/Install-TestTools.ps1`](tools/Install-TestTools.ps1) saves exactly those versions
into `.tools/Modules` (git-ignored) and only downloads what is missing there. CI caches
`.tools` with the hash of the pin file as key, so the modules are downloaded once per OS
and then restored from the cache; installing them on every run took over 3 minutes on
Windows PowerShell 5.1. To update a tool, change its version in the pin file - the next run
fills a new cache.

Run the same locally (the first run downloads, later runs reuse `.tools`):

```powershell
. ./tools/Install-TestTools.ps1          # dot-source: puts .tools/Modules on PSModulePath
Invoke-ScriptAnalyzer -Path scripts -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
Invoke-Pester -Path scripts -Output Detailed
```

## Contributing a script

1. New folder `scripts/<Name>/` with `Invoke-<Name>.ps1`, `README.md` and
   `tests/Invoke-<Name>.Tests.ps1`.
2. `SPDX-License-Identifier: MIT` at the top of every source file.
3. No secrets, host names, IP addresses, user names or other personal data in code, docs,
   tests or sample output - this repository is public. Settings like notification URLs are
   parameters, never defaults.
4. Add a line to the table above and an entry to [CHANGELOG.md](CHANGELOG.md).

## Disclaimer

These scripts are provided as is, without warranty of any kind (see [LICENSE](LICENSE)).
They change system settings and services on the machine they run on. Read a script's README,
try it with `-PreflightOnly` and `-WhatIf` first and use it at your own risk.

## License

[MIT](LICENSE)
