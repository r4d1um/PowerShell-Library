# Fake clock data

Made-up data for the TimeWatch tests. Nothing here describes a real PC; the only host name is
`time.windows.com`, the Windows default time server.

| File | What it is |
|---|---|
| `clock-changes-small.json` | Normal corrections by Windows Time: less than a second, a few seconds, 42 seconds |
| `clock-changes-cmos.json` | The clock set forward by a whole day after a start, set back by two hours, a small correction and an event with a broken date |
| `config-standalone.json` | Windows Time as Windows 10/11 ships it outside a domain: `NTP`, `time.windows.com,0x9`, corrects at most 15 hours by itself |
| `config-nosync.json` | "Set time automatically" switched off (`NoSync`) |
| `config-domain.json` | A domain member (`NT5DS`): no time server set, no correction limit |

Clock change fields, in the shape `Get-ClockChangeEvents` returns them: `timeUtc` (when the event
was written), `oldTime` and `newTime` (as Kernel-General event 1 stores them: UTC with 9 fraction
digits). Settings fields, in the shape `Get-TimeConfig` returns them: `type`, `ntpServer`,
`maxPos` and `maxNeg` (seconds; 4294967295 = no limit).
