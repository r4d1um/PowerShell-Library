# Fake Windows Update data

Made-up data for the UpdateWatch tests, in the shape the script reads from the Windows Update
agent (all KB numbers above KB5099000 are invented). The tests run with the clock fixed at
2026-12-01 12:00 UTC.

| File | What it is |
|---|---|
| `history-healthy.json` | Update history of a PC that is up to date: last cumulative update 19 days ago, a .NET update that failed once and then installed, daily Defender definition updates |
| `history-stale.json` | Update history of a PC that has not installed a Windows update since September: the November cumulative update failed twice (0x800F0922), an older failure outside the 14-day window, recent definition updates that must not count |
| `pending.json` | Two updates waiting: one offered 20 days ago, one offered 4 days ago |

Fields: `title`, `dateUtc` (ISO 8601, UTC), `result` (IUpdateHistoryEntry.ResultCode:
2 succeeded, 3 succeeded with errors, 4 failed, 5 aborted), `hresult` (signed 32-bit);
pending: `title`, `releasedUtc` (LastDeploymentChangeTime), `downloaded`.
