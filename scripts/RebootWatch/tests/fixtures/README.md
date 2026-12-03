# Fake System event log data

Made-up events for the RebootWatch tests, in the shape `Get-SystemEvents` returns them. The
tests run with the clock fixed at 2026-12-01 12:00 UTC.

| File | What it is |
|---|---|
| `events-crashes.json` | A PC that restarted unplanned four times: a power loss on 2026-11-20 (outside the 7-day window), a hard reset on 2026-11-27, a bluescreen 0x9F on 2026-11-29 (Kernel-Power 41 + EventLog 6008 + BugCheck 1001 a few minutes later, one restart) and the power button held on 2026-11-30; plus an unrelated event 1001 of another provider that must not count |
| `events-quiet.json` | A PC without unplanned restarts in the window: one old Kernel-Power 41 and the unrelated event 1001 |

Fields: `id`, `provider` (event provider name), `timeUtc` (ISO 8601, UTC, the time the event
was logged - for these events that is when Windows started again), `data` (event data by name;
unnamed values as `param1`, `param2`, ...). Kernel-Power 41 `BugcheckCode` is decimal
(159 = 0x9F); BugCheck 1001 `param1` starts with the code in hex.
