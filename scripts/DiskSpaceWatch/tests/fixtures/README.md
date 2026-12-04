# Fake drive data

Made-up data for the DiskSpaceWatch tests. Nothing here describes a real PC.

| File | What it is |
|---|---|
| `drives-healthy.json` | `C:` (System, 238 GB, 120 GB free) and `D:` (Data, 932 GB, 600 GB free) |
| `drives-low.json` | `C:` with 8 GB free, a 4 TB `D:` with 150 GB free (more than 95 % full) and a 500 GB `E:` without a label with 2 GB free |
| `history-filling.json` | Trend file: `C:` lost 20 GB a day over the last 3 days, `D:` lost 1 GB in 2 days, and an old disk whose samples are 20 days old |
| `history-broken.json` | Trend file cut off in the middle (e.g. power loss while writing) |

Drive fields, in the shape `Get-LocalDrives` returns them: `name`, `label`, `fileSystem`,
`serial` (volume serial number), `size` and `free` (bytes). Trend file fields, as
`Save-SpaceHistory` writes them: `drives` with one list per `<letter>|<serial>`, each sample
`t` (Unix seconds, UTC) and `free` (bytes). The samples are relative to the tests' fixed
"now", 2026-12-04 08:00 UTC (`1796371200`).
