# Owntone Setup

This page holds the AirPlay settings that don't fit on the main Setup page:
buffered audio, per-speaker AirPlay modes (including Apple TV surround), and
per-speaker output offsets.

<img src="images/webui/owntone-setup-page.png" width="260" alt="Owntone Setup page with the AirPlay Settings card and a speaker's row">


## Reaching the page

<img src="images/webui/owntone-entry.png" width="360" alt="Foot of Setup > Playback, with the More Owntone Settings button">

Open **Setup > Playback** and tap **More Owntone Settings** (the page is titled
**Owntone Setup**).

With [output offsets](#output-offsets) available, the same card
also shows a **Run Speaker Synchronisation** button, which opens the
automatic alignment tool described in [Speaker Synchronisation](SPEAKER-SYNC.md).

## AirPlay Settings

At the top of the page is an **AirPlay Settings** card:

- **Enable AirPlay 2 Buffered Audio** - a toggle. Turning it on unlocks the
  buffered and surround modes on every speaker's mode drop-down below (see
  [Enabling buffered audio](#enabling-buffered-audio)). Turning it off hides
  those modes again; any speaker that was using one falls back to Auto.
- **Use uncompressed audio** - a toggle that sends audio uncompressed.
- **Start Buffer (ms)** - a drop-down controlling how much audio is queued
  before playback starts.
- **AirPlay User Agent** - a free-text field overriding the User-Agent
  string AirPlay advertises. Changing it restarts owntone-mini; clearing it
  restores the built-in default. Every update resets it to the release
  default (`AirPlay/950.7.1`). See
  [HomePod refuses to play (403)](TROUBLESHOOTING.md#homepod-refuses-to-play-403)
  if a HomePod on OS 27 won't connect.

<img src="images/webui/owntone-airplay-settings.png" width="357" alt="AirPlay Settings card with buffered audio, uncompressed audio, start buffer and user agent">

Some of these controls only appear when your speaker supports them. With full OwnTone
some of these controls do nothing; see [Running autostream with full OwnTone](FULL-OWNTONE.md).

## Speaker rows

Below AirPlay Settings, every known speaker gets its own row:

- **Show in autostream** - a toggle that hides or shows the speaker
  elsewhere in the app. Hidden speakers still keep their saved mode and
  offset.
- **Mode** - a drop-down (see [AirPlay modes](#airplay-modes) below).
- **Offset** - the current offset with step buttons either side (see [Output offsets](#output-offsets) below), shown
  only with owntone-mini.
- **Play on the Apple TV as well as its HomePods** - a toggle that appears
  only on the row of an Apple TV that has HomePods behind it. On (the
  default), the Apple TV plays too. Off, the HomePods play as a stereo pair
  and the Apple TV shows nothing. Changing it while they are playing restarts
  them.

<img src="images/webui/owntone-speaker-row.png" width="357" alt="Lounge speaker settings: Show in autostream, Mode and Offset">

If a speaker isn't currently discovered, its row still appears (from saved
state) but shows: "Speaker not currently discovered. Saved mode will be
applied when it reappears." Any mode you choose while it's away is saved
and pushed to it automatically the next time autostream sees it.

If only Auto mode is currently available for a speaker, its row explains
that other protocols will appear there when supported.

## AirPlay modes

### Enabling buffered audio

Most speakers only ever need **Auto**. The buffered and surround modes are
extra choices that only appear once **Enable AirPlay 2 Buffered Audio** (in
the AirPlay Settings card above) is switched on. Turn it on first if you
don't see them.

### The standard modes

With buffered audio off, or on a speaker that doesn't support it, the mode
drop-down offers:

- **Auto** - AirPlay 2 whenever the speaker offers it (buffered when the
  speaker supports it and buffered audio is on), AirPlay 1 only when it has
  no AirPlay 2.
- **AirPlay** - force classic AirPlay 1.
- **AirPlay 2** - force standard AirPlay 2.

With buffered audio on, two more choices appear:

- **AirPlay 2 (buffered)**
- **AirPlay 2 (buffered lossless)**

### The two surround modes (Apple TV only)

Two further modes can appear once buffered audio is on, but **only for a
standalone Apple TV connected to a 5.1-capable system**. They never appear
for a HomePod, a stereo-paired HomePod, or HomePods grouped behind an Apple
TV, and there's no way to select them for anything but a lone Apple TV.

- **AirPlay 2 (stereo for 5.1 systems)** - in plain terms, a 2.1 layout.
  Your stereo signal plays on the front-left and front-right channels, and
  a blend of left and right goes to the subwoofer (LFE). The centre and
  rear channels stay silent. The stream sent to the Apple TV is still a
  full 5.1 stream; the unused channels just carry silence. Use this when
  you want clean stereo-plus-bass through a 5.1 system rather than a
  synthesised surround effect.
- **AirPlay 2 (5.1 upmix)** - spreads the stereo signal across all six
  channels, creating centre, rear, and subwoofer channels from the source.
  This is a synthetic surround effect, not a true discrete mix, and it
  costs noticeably more processing power than the stereo mode above.

A mode drop-down is only editable when your speaker supports changing
modes; otherwise the page shows the current mode as fixed text alongside
the notes above.

## Output offsets

Where supported, each speaker row shows its **Offset** in milliseconds
between four buttons: **-25** and **-5** on the left, **+5** and **+25** on
the right. A **Reset** button sets it back to 0. The offset runs from
-2000 ms to +2000 ms, and a button that would go past either end is greyed
out. This shifts that speaker's audio earlier (negative) or later
(positive) relative to the others, for correcting small timing mismatches
between speakers (for example one lagging behind the rest in a multi-room
group).

Offsets are applied live: a moment after your last press, the new value is
saved and sent to the speaker. The same offset values are
what [Speaker Synchronisation](SPEAKER-SYNC.md) measures and writes
automatically if you'd rather not set them by ear - run that first, then
fine-tune here if needed.
