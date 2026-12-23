# AdGroupMembers

Read-only, on-demand list of the members of an Active Directory group. It answers two
questions: who is in this group, and through which nested group did they get in? Nothing in
the directory is changed.

## Run

Windows PowerShell 5.1 or PowerShell 7 on a domain PC with the ActiveDirectory module (RSAT:
Active Directory tools). A normal domain account is usually enough to read groups.

```powershell
.\scripts\AdGroupMembers\Invoke-AdGroupMembers.ps1 -Group 'Example-Group'
.\scripts\AdGroupMembers\Invoke-AdGroupMembers.ps1 -Group 'Example-Group' -DirectOnly
.\scripts\AdGroupMembers\Invoke-AdGroupMembers.ps1 -Group 'Example-Group' -Csv "$env:TEMP\members-1.csv"
```

`-Group` takes the sAMAccountName, distinguished name, SID or GUID. `-Server` asks another
domain or domain controller, `-Json` prints JSON instead of the screen, `-PreflightOnly` /
`-WhatIf` only check the module and the group. `-NoRollback` has no effect: the script changes
nothing, so there is nothing to roll back.

## What you see

One line per member: name, account, type (user, group, computer, ...), `disabled` for disabled
accounts and `via A > B` for members of nested groups. Everyone is listed once, with the
shortest way in. Groups that contain each other are followed only once.

Compared with `Get-ADGroupMember` it shows the way through nested groups and the disabled
accounts, and asks once per group, so it does not run into the limit of 5000 members.

Members the domain cannot resolve, for example from another domain of the forest, are listed as
`Unresolved` and the exit code is 40: nested groups among them were not followed, so the list
may be incomplete.

`-Csv` needs a new absolute path; an existing file is never replaced. The file uses the list
separator of the PC, so Excel opens it with columns.

Exit codes: 0 complete list, 10 module or group missing, 40 list incomplete or CSV not
written. Mask bits: module 1, group 2, members read 4, all resolved 8.

## Privacy

Screen, JSON and CSV hold names and accounts of people. Keep the files local and delete them
when you are done.
