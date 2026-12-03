# Changelog

All notable changes, per script. Versions follow [Semantic Versioning](https://semver.org/);
a script's version is `$script:Version` at the top of the script.

## SpoolerWatch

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
