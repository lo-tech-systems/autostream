# Playback Defaults

Open **Setup** and expand the **Playback** card. Its collapsed row shows the Auto-Start
speakers and the start volume (for example "Living Room · 45%").

Every control on this card applies immediately as you change it. There is no separate Save
button.

## Auto-Start Speakers

The speakers autostream starts when playback begins. Each is listed with the volume it starts
at. To change the set, choose the speakers you want on **Home** while something is playing, then
tap the pin above the speaker list and confirm.

Each speaker has a **Remove** button. The last speaker cannot be removed, because autostream
needs at least one to start on.

<img src="images/webui/setup-auto-start.png" width="360" alt="Auto-Start Speakers list with Lounge and Kitchen, and the start volume for other speakers">

## Start volume for other speakers

A slider from 0-100% sets the volume a speaker starts at when it is not in the Auto-Start set.

## Silence detection

A single slider controls how long an input must stay quiet before autostream treats playback
as stopped. It runs from 5 to 300 seconds on a logarithmic scale, so short settings are easier
to dial in precisely than long ones.

A short quiet patch never ends a session in its first 30 seconds, so a stylus drop or a gap between tracks does not cut it short. A single click does not start playback at all; a short amount of sound is needed first (see [Start after](SETUP-INPUTS.md#start-after)).

This is separate from each input's own **Sensitivity** (the level below which audio counts
as silence in the first place), which is set per input under
[Setup > Inputs](SETUP-INPUTS.md#sensitivity).

## Repeat playback

**Enable repeat playback** turns on a rolling in-memory recording of the active input, sized to
the **Buffer target** below. Once the toggle is on, the drop-down offers:

- **Vinyl (33 minutes)**
- **CD (80 minutes)**

If the saved value is something else (only possible by editing the config file directly), a
third **Custom (N minutes)** entry appears showing that value, but there's no way to type a
custom number into the drop-down itself.

Underneath, a note reports what the target buys you, for example "Buffer: 80
mins (256Kbps MP2)". If memory is short, the recording is made at lower quality or holds
fewer minutes, and the note says which, for example "80 minutes requested; 50 minutes at
160Kbps MP2 fit in memory". If there isn't enough for even the shortest recording, the card
shows "Repeat unavailable: insufficient free memory" instead.

<img src="images/webui/setup-repeat.png" width="360" alt="Repeat playback switch, buffer target and the note saying how much fits">

Turning repeat on here only makes the feature and its **↻ Repeat Play** button available on
the Home page. It does not start recording by itself. To use it:

1. **Turn it on.** Tap **Repeat Play** on the Home page. autostream records while the source is
   playing.
2. **It replays when the source goes quiet.** After the silence detection time, the recording
   plays and loops until you turn Repeat Play off or a new record or CD starts on that input.
3. **It turns itself off** once no speaker has been on for 5 minutes. A replay fades out, and
   the recording is kept, so you can turn it on again. It does this at once when the
   [Pause timeout](SETUP-PERSONALISATION.md#speaker-controls) turns the last speaker off.

See [Home page](HOME-PAGE.md#repeat-play) for the button itself.

## Audio processing

**Input Resampling Quality** selects how much CPU autostream's resampler is allowed to spend
on incoming audio:

- **Best (highest CPU use and best quality)**: only offered on higher-performance Raspberry Pi
  models (Pi 4/400/CM4, Pi 5/500/CM5); left out of the list entirely on smaller boards, where it
  isn't affordable.
- **Balanced (moderate CPU use)**
- **Fast (lowest CPU use, fine for most sources)**

Changing it applies immediately: playback stops and resumes automatically a few seconds later
while the pipeline restarts at the new setting.

## More Owntone Settings

A **More Owntone Settings** button opens a separate page covering AirPlay-specific behaviour
(buffered audio, per-speaker modes, output offsets); see [Owntone Setup](SETUP-OWNTONE.md).
With owntone-mini, a **Run Speaker Synchronisation** button
also appears, opening the automatic alignment tool described in [Speaker Synchronisation](SPEAKER-SYNC.md).
