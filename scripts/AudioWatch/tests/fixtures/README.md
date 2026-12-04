# Fake audio data

Made-up data for the AudioWatch tests. Device names use the word *Example*, ids are all-zero
GUIDs, so nothing here describes a real PC.

| File | What it is |
|---|---|
| `playback-healthy.json` | Speakers active, a monitor's audio output disabled, a USB headset that was removed |
| `playback-none-active.json` | Speakers unplugged, the monitor output disabled, the headset removed: no active playback device |
| `sound-devices-healthy.json` | Two sound devices without a problem |
| `sound-devices-no-driver.json` | The onboard sound without a driver (Device Manager code 28) |

Playback device fields, in the shape `Get-PlaybackDeviceInfo` returns them: `id` (the registry
key name under `MMDevices\Audio\Render`), `name` (as the Sound settings show it), `state`
(Active, Disabled, NotPresent, Unplugged). Sound device fields, in the shape
`Get-SoundDeviceInfo` returns them: `name`, `problemCode` (Device Manager problem code, 0 = fine).
