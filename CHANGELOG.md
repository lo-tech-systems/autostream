# Changelog

## Unreleased

- new: optional buffered playback controls (Digital Vinyl Recorder). While
  enabled, autostream records the input into a rolling buffer split into
  tracks, so playback can pause, scrub, skip and repeat (once, all, or one
  track) from the web app or a HomePod while recording continues. Go Live
  returns to the live edge; explicit pause/navigation keeps position when a
  new side starts, while auto-repeat/live-waiting jumps live. Buffer length,
  maximum recorded silence and auto-clear are configurable in Setup.

## Version 0.8.0 - 2026-12-13

The first stable release of 0.8, made of the three 0.8.0 betas below plus one
fix. Update every appliance and every dial to 0.8 together: a 0.7 dial or
appliance cannot be used alongside 0.8, and one left behind is shown as
needing an update. The update rebuilds owntone-mini (1.6.2 since 0.7.0's
1.5.0), which takes a long time on a Pi Zero 2 W; leave the device powered.

### Highlights since 0.7.0

- Support for newer Apple receivers (OS 27, such as HomeView), and for
  receivers reached over IPv6, such as a Mac.
- A speaker's own volume knob, buttons or app are followed, and Pause and Play
  on a HomePod, a speaker or the Apple TV remote work.
- Auto-Start can be a set of speakers, and HomePods behind an Apple TV can play
  without the TV.
- Speakers start faster and more reliably, one that cannot start says why, and
  one that drops out is tried again by itself.
- Bluetooth is its own input, Input 3, with pairing from either side.
- Turntable and Line inputs have an adjustable "Start after" time.
- The web pages and dials show changes made anywhere at once, with one set of
  warnings everywhere.
- The audio monitor is sturdier and lighter, with click-free EQ and gain
  changes.
- The 2.8 inch dial has round buttons, a keypad for PINs, a settings menu and
  its own software updates.

### Changes since 0.8.0-beta.3

- fixed: on an iPad with iPadOS 17 or earlier, the web page added to the Home
  Screen now opens as an app rather than a Safari bookmark. In the Home Screen
  app, turning an iPad from landscape to portrait no longer leaves the bottom
  bar too wide, with the last button off the screen, or part way up the page.

## Version 0.8.0-beta.3 - 2026-12-05

Update every appliance and every dial together, as for 0.8.0-beta.2. The
update rebuilds owntone-mini (now 1.6.2), which takes a long time on a Pi
Zero 2 W.

### Highlights

- Bluetooth input plays steadily, recovers by itself, and refuses a built-in
  radio that cannot carry audio.
- The audio monitor is sturdier and lighter, with click-free EQ and gain
  changes.
- A speaker that drops out is tried again by the player with one shared,
  growing wait, and the appliance takes over only when the player gives up.
- owntone-mini keeps its settings safely, so a power cut can no longer leave
  a half-written file, and it is restarted if it stops answering.
- owntone-mini's web API is tighter: no cross-site access unless you ask for
  it, JSON only, and every refusal says what was wrong.
- The 2.8 inch dial has round buttons, a keypad for speaker and dial PINs, a
  settings menu and its own software updates.

### Speakers

- changed: a speaker that drops out while it plays is tried again by the
  appliance's player itself, 2 and 3 seconds later, and speakers that drop out
  together are retried together on a growing gap. Only when the player gives up
  does autostream step in: an Auto-Start speaker is switched on again after 10,
  then 20, then every 40 seconds, the count starting afresh after 10 seconds of
  playing, so a poor link is not hammered; any other speaker is switched off
  with a Could not start notice.
- new: if the player stops answering for 20 seconds during a session while its
  process is still running, autostream restarts it (at most once every 10
  minutes), as it already does when the audio pipe to it is stuck.
- changed: the player's refusals are read by name from its replies, so the
  reason shown is the player's own.

### The dial

- changed: on dials with a 2.8 inch screen, the controls are round
  buttons in a familiar mobile style, drawn as light glass over the artwork.
  The playing screen's mute, pause, bass and treble, the replay screen's
  rewind and Stop, and Repeat Play are all round buttons, with the replay
  time in a read-out between them.
- changed: on those dials, and on the 1.3 and 1.4 inch dials, the idle screen
  shows the logo full size, the Wi-Fi symbol on its own top right, and a
  round settings button top left. While there are warnings the bell takes
  the settings button's place and pulses slowly.
- changed: on those dials the info, speaker and appliance lists are a card of
  rows under a header with a round close button, scrolled a row at a time by
  one up and down button, the rows sliding into place. Over the artwork the
  card is see-through, and the bass and treble page sits on the same blurred
  artwork. In the replay list each row has the orange play mark. A speaker's
  page has an on/off switch and a level bar.
- changed: on those dials a warning card has a round close top left, a round
  next top right when another warning follows, and one wide button along the
  bottom only when there is something to do, such as Restart. The starting
  and restarting screens are a card too.
- new: three dial screen settings, `list_scroll_rows`, `list_background_dim`
  and `list_card_transparency`, set how many rows a tap scrolls a list and how
  the artwork shows behind the lists on the 2.8 inch dial. They are set in the
  dial's settings file for now.
- new: on the 2.8 inch dial, a speaker that needs a PIN (a new Apple TV, for
  example) opens a keypad on the dial in place of "Pair in Autostream". Type
  the 4 digits shown on the TV and press OK. The keypad says when a PIN was
  wrong and counts down any wait before the next try.
- new: on the 2.8 inch dial the settings button opens a settings menu: Info,
  Software update, Change or set PIN, and Restart. Software update checks for
  a new release of the dial's software and starts the update after asking
  first. Restart asks first too.
- new: the dial's own PIN can be set or changed on the 2.8 inch dial's keypad,
  with the new PIN entered twice.
- new: a dial installed with a factory PIN accepts it in place of its PIN for
  the first 30 minutes after it starts, as an appliance does, so a forgotten
  PIN can be replaced by restarting the dial.
- changed: dial PINs are exactly 4 digits, on the dial and on the appliance's
  Dials page. A longer PIN set before keeps working until it is changed.
- changed: Update firmware on the appliance's Dials page asks for the dial's
  PIN when the dial has one, and checking for or starting a dial update over
  the network needs it too.
- new: the HD dial's pull-down has Software update and Restart, each asking
  first. Restart no longer needs the dial to be off the network.
- changed: the HD dial's keypad takes speaker PINs of exactly 4 digits.
- The 1.3 and 1.4 inch dials keep their other screens as they were; the
  keypad and the settings menu are on the 2.8 inch dial only.
- fixed: on the small-screen dial, the appliance list and the replay list
  could show "No devices" or "Nothing to replay" for a few seconds when opened,
  before the appliances appeared.
- fixed: when a wrong PIN for an Apple TV was reported just before the reply to
  it, the dialog for the new PIN did not say that the last one was not
  accepted.
- new: a Layout setting on the appliance's Dials page, in place of Screen Size
  and Layout Size. Tiny is the 2x2 grid of controls, and the 2.8 inch dial
  also offers Small, Medium (the default) and Large round buttons. The 1.3,
  1.44 and 1.8 inch dials offer Tiny only, so the row is not shown for them.
  Changing the layout takes effect at once. Settings saved by an earlier
  version for the removed screen size and layout size are ignored.
- changed: the 1.8 inch dial now uses the Tiny layout, the same 2x2 grid as the
  1.3 and 1.44 inch dials, and its older band layout is gone. It no longer
  shows the appliance name, the speakers list, the equaliser, the track and
  artist, a volume number, the replay time on the playing screen or the bell
  on the repeat pages, and the controls appear when the screen is touched.
  The volume knob still changes the volume.
- new: a Display Speed setting for the 2.8 inch ILI9341 screen, set to
  Standard, Fast (50 MHz) or Faster (66.7 MHz). It takes effect at once; if
  the picture is garbled, set it back to Standard.
- new: a dial can switch itself to Wi-Fi setup mode from its own screen: a
  Wi-Fi setup row in the settings menu on the 2.8 inch dial and in the HD
  dial's pull-down, and a screen that shows the setup network's name while
  the dial is in setup mode, with Cancel to leave it.
- fixed: the check that follows a dial update no longer rolls back a good
  update on a slow board. It judges the dial and its Wi-Fi watcher by their
  own answers instead of asking the service manager, which can be slow to
  answer on a Pi Zero, waits up to 5 minutes for them, and passes them only
  once they have answered correctly for a full minute without a break.
- changed: Update firmware on the appliance's Dials page shows a box saying
  "Starting update..." while the dial starts the update, then "Update started"
  or "Could not start update" with the dial's reason, and a Close button.
- changed: the round buttons keep to the panel at the Small and Large layouts,
  and a card's text uses the room beside the corner buttons. At Small the
  replay time moves up a row when it will not fit between Restart and Stop.
- changed: the dial reads its knob, buttons and touch screen through gpiod
  edge events.

### Inputs

- new: Dynamic Noise Reduction on every input, Bluetooth included, off by default. A switch
  and a Strength dropdown (Low, Medium or High) in a Dynamic Noise Reduction card under
  the input's Gain and Equaliser card soften the treble of a noisy source such
  as a cassette deck whenever the music has little treble of its own, and
  leave it untouched otherwise. It acts after Gain and before the Equaliser,
  and a repeat replay follows it.
- fixed: Bluetooth audio from a phone or a Bluetooth CD player no longer
  breaks up every minute or so. The appliance now reads the Bluetooth stream
  on every pass instead of waiting on its own output, so bursts from the
  source are held rather than lost. When a source runs late the gap is
  faded in and out, the delay is restored straight after, and the appliance
  follows the source's clock so a long session never drifts into a gap.
  Smaller build-ups are played out slightly faster, inaudibly, instead of
  cut.
- changed: the Bluetooth Audio Buffer is now exactly the delay the Bluetooth
  input adds, and how late the source may run before there is a gap. The
  default is now 300 ms; appliances still on the old 200 ms default move to
  it, and a value you chose is kept. A change applies at once, with a moment
  of silence.
- new: an **Always discoverable** switch on Input 3's card keeps the
  appliance visible to Bluetooth devices at all times, for players that only
  reconnect to a speaker they can see. Pairing a new device still needs the
  pairing screen. The Bluetooth service's log level now follows the
  appliance's log level.
- changed: the Bluetooth service was restructured. It no longer waits on the
  system's Bluetooth stack, so Input 3's card stays responsive; if the
  appliance is very busy the card says Bluetooth is still working and
  catches up a moment later.
- new: Bluetooth recovers by itself when the system's Bluetooth service
  restarts, and an adapter that is present but will not start shows
  "Not ready, retrying" instead of "No Bluetooth adapter found".
- new: Bluetooth input is refused on a board whose built-in radio runs over
  the mini UART (a power board that needs the main serial port), where
  Bluetooth audio breaks up too badly to use; plug in a USB adapter. The
  built-in radio is switched off there.
- fixed: a 44.1 kHz Bluetooth source following a refused sample-rate change
  could play at the wrong speed.
- changed: the Bluetooth capture ring is 32 periods (about 370 ms) and its
  granted size is logged, following the report in issue #49.
- fixed: turning Bluetooth input on no longer times out on a Pi Zero 2 W.
- fixed: the onboard Bluetooth switch asks for a restart only when the boot
  configuration actually changed, and says so.
- fixed: fewer audio glitches on a Pi Zero 2 W: a background check that
  started a helper program every minute now runs it only when something has
  changed.
- changed: BlueZ's mpris-proxy no longer runs, and the BlueALSA plugin's
  debug lines are kept out of the journal.
- The Bluetooth service is now version 0.7.3.

### Audio engine

- changed: the audio monitor was reworked where its threads hand work to
  each other: stopping or unplugging an input, the repeat recording and
  replay, and its control connection. It recovers from more faults by itself
  and uses noticeably less CPU while playing. The monitor is now build 0.8.3.
- fixed: moving an EQ slider or the output gain no longer clicks, and an
  automatic trim cut eases in rather than stepping.
- fixed: turning **Automatically trim gain** off gives the level straight
  back.
- changed: a repeat replay that keeps failing is retried after 1, 2 and 4
  seconds, then disarmed.

### System

- new: at the debug log level the Wi-Fi watcher logs the Wi-Fi link's signal,
  bit rates, retries, throughput sent and gateway round-trip time every pass,
  so a link that is up but too poor for several speakers shows in the logs.
- changed: the Wi-Fi watcher does a full check only when something has
  changed, and checks the router from the kernel's tables instead of pinging
  it, so it adds less load while playing. The watcher is now version 1.3.0.
- new: the Network card shows the Wi-Fi signal and band.
- new: Setup, System, Network has a Wi-Fi transmit power setting for the
  built-in radio: Low (6 dBm), Medium (12 dBm, the previous fixed value and
  still the default) or High (20 dBm). High can help an appliance a long way
  from the router. USB Wi-Fi adapters are not affected, and the setup hotspot
  never runs below Medium. The card shows the power the radio reports, and a
  change shows "Applying..." until the appliance confirms it.
- changed: the Network card's settings (roaming management, transmit power)
  now take effect within a second or two instead of up to 15 seconds.
- changed: owntone-mini 1.6.2. Its settings now live in
  `/var/lib/owntone-mini/`; the installer moves an existing settings file
  there and leaves the old path as a link to it, and a factory reset or an
  uninstall clears the new directory too. It keeps only the audio path's
  libraries locked in memory, about 22 MiB less on a Pi Zero 2 W.
- fixed: volume sliders catch up after the browser tab has been in the
  background.
- changed: the SD card health card shows the date it was last checked.

## Version 0.8.0-beta.2 - 2026-11-22

Update every appliance and every dial together, as for 0.8.0-beta.1. The
update rebuilds owntone-mini (now 1.6.1), which takes a long time on a Pi
Zero 2 W.

### Highlights

- Bluetooth is its own input, Input 3, so Input 1 and Input 2 are both free
  for wired devices.
- Pairing works from either side on one screen: autostream searches and can be
  found at the same time, and nothing pairs until you tap it.
- A speaker that fails to start or drops out is tried again quickly, and a
  stereo pair missing one of its speakers is asked again until it comes back.
- Pause all pauses every speaker, and Play on any of them brings them all back.

### Inputs

- new: Input 3 (Bluetooth), shown on appliances with Bluetooth built in. Its
  Enable switch turns Bluetooth on and off; while it is off Bluetooth isn't
  running and nothing is captured. It has the adapter, onboard radio, paired
  device, Forget, pairing and audio buffer controls, and the same input type,
  sensitivity, Start after, Dynamic Rate Matching, gain and equaliser as a
  wired input. The separate Bluetooth card goes.
- new: turning Bluetooth on or off asks first, then shows a message until the
  services have started or stopped, which can take up to 30 seconds. On a
  board with 512 MB of memory the card and the question say Bluetooth uses
  about 40 MB and the replay buffer may hold less. The question also says
  when a replay playing will stop or music held in the replay buffer will be
  lost.
- changed: turning Bluetooth on or off sizes the replay buffer again for the
  memory then free.
- fixed: turning Bluetooth on could time out in the browser on a slower board
  and leave the switch showing off, though Bluetooth had started.
- changed: Inputs 1 and 2 no longer offer Bluetooth as a device, and pairing
  no longer assigns an input.
- update: an appliance with Bluetooth on Input 1 or Input 2 has it moved to
  Input 3 with its settings, playing hours and service counters; the input it
  left is switched off and freed. Both cards say so until either is changed.
- new: the Service page tracks Input 3 too, for a Bluetooth record player.
- fixed: a source that sits at a constant offset when it isn't playing, such
  as a CD player with Bluetooth while paused, never counted as silent, so its
  input kept playing until the source was switched off and track changes
  were missed. Silence and track-gap detection, and the level the input card
  shows, now ignore a constant offset. The audio itself is unchanged.
- changed: a CD input now waits for Start after like the others, and its card
  shows the setting. A CD player that clicks as it switches itself off no
  longer starts a session, which could replace the music held for replay
  with an empty recording. An existing CD input starts at 60 ms.
- changed: Start after counts the sound itself, not the pieces of audio it
  arrives in. A click counts for its own length plus about 10 ms however the
  audio is split, so a Bluetooth source's larger pieces no longer let a
  click through. Steady music still starts after the set time; a start can be
  noticed up to about 21 ms later on a wired input, or about 46 ms on
  Bluetooth.
- changed: an input's equaliser bands at 0 dB are skipped, live and on
  replay, so a flat equaliser leaves the audio exactly as it was. A band
  moved off 0 dB takes effect straight away.
- fixed: a live input interrupting a replay needs a quarter of a second of
  unbroken sound (1.25 seconds for a turntable), now measured in the audio
  itself. A burst of Bluetooth audio after a short drop-out could count the
  drop-out as sound and stop the replay.

### Bluetooth pairing

- new: one pairing screen lists devices autostream finds and devices that try
  to connect, with a phone's code beside it; a tap selects and a button pairs,
  and anything not chosen is removed when the screen closes. The screen stays
  open for up to five minutes while it is visible.
- changed: the built-in radio isn't offered on appliances with a power board;
  use a USB adapter.
- fixed: autostream now shows itself to other devices as a speaker, so a CD
  player or other source searching for one finds it. Before, BlueZ never read
  autostream's settings, and a source that had lost its pairing could not
  pair again.
- fixed: while the paired Bluetooth device was switched off, autostream tried
  to reach it every 30 seconds, and on an appliance whose Bluetooth and Wi-Fi
  share a radio each try stopped the music for up to five seconds. autostream
  no longer calls the device; it connects to autostream when switched on.
- fixed: after a Bluetooth device dropped its connection, BlueZ itself tried
  to reach it seven times over about three minutes, stalling the music and
  the web pages on a shared radio. It no longer does.

### Speakers

- fixed: a stereo pair, or HomePods with their Apple TV, no longer show as
  failed and off while one of the speakers plays. One that fails to start
  while the other plays is tried again a few seconds later.
- changed: a speaker that fails to start or drops out is tried again twice,
  about 2 and 5 seconds after the first try, whether it said no or didn't
  answer at all. One that isn't there is given up after about 7 seconds.
  After that, a speaker you chose is switched off and a message says it
  failed; a default speaker keeps being tried again while the session plays,
  after 10, 20 and 30 seconds and then every 30 seconds, with no message.
- new: a stereo pair, or HomePods behind an Apple TV, playing with one of its
  speakers missing is asked again on the same schedule while the session
  plays, default or not, which brings the missing speaker back without
  interrupting the one playing.
- changed: a speaker that comes back while its group is paused stays paused
  with the rest of the group.
- fixed: with "Pause all speakers when pause is pressed on a speaker" on, the
  other speakers pause too and show as Paused, and Play on any of them brings
  them all back. Before, they were muted and still showed as On, and only
  Play on the speaker paused first brought them back.
- new: a speaker that is on but muted shows Muted on the Home page and on
  both dials' speaker lists, where it used to show On or its level.
- fixed: an Apple TV started while its TV is off pauses itself at once, and
  with "Pause all speakers when pause is pressed on a speaker" on that paused
  every speaker. A speaker that pauses as it starts, before it plays or within
  about 5 seconds of starting, now pauses on its own.
- new: on the HD dial, when every playing speaker is paused, the mute button
  becomes a slowly pulsing pause sign, and a tap on it starts them all again.
- new: on the small-screen dial, the mute button glows red while muted,
  fading slowly between pale and solid red, where it used to show a faint
  grey. When every playing speaker is paused it shows a red pause sign
  instead, and a tap starts them all again. Either way the controls stay on
  screen until the state ends; tapping the artwork still hides them.
- changed: the small-screen dial's mute icon is centred in its button, with a
  lighter slash that has a clear gap either side where it crosses the
  speaker. The speaker in it and in the volume readout is drawn with a proper
  cone; before, the cone was pinched in the middle.
- changed: on the small-screen dial, the repeat page shows the artwork while
  playing live, as it does while replaying, with "Repeat Play" and an on/off
  switch in the bottom bar where it used to be a dot on a black screen. Tap
  the right-hand half of the bar to flip it; tapping the artwork hides the
  bars. A speaker's own page uses the same switch. On the smallest screens
  the "Repeat Play" row lights up while repeat is on.
- changed: a speaker left on Automatic plays AirPlay 2 whenever it offers it,
  and AirPlay 1 only when it has no AirPlay 2. Before, a speaker with no
  buffered AirPlay 2 played AirPlay 1. A speaker that plays better on AirPlay
  1 can be set to it in its speaker settings.
- fixed: a replay, or a session with repeat on, whose speakers are switched on
  but can't be reached is stopped after 5 minutes like one with no speakers
  on. Before, a default speaker being retried kept it going to nobody for as
  long as the speaker was still listed.
- fixed: an AirPlay 2 speaker played after a pause and resume but still showed
  Connecting until it was switched off.
- fixed: the player stopped, taking every speaker with it, when a speaker was
  started while the network was down.
- fixed: on the small-screen dial, a speaker just switched on showed the level
  it had before, often the old master level, rather than the level it starts
  at.

### System

- changed: owntone-mini 1.6.1.

## Version 0.8.0-beta.1 - 2026-11-18

Update every appliance and every dial to 0.8 together: a 0.7 dial or appliance
cannot be used alongside 0.8, and one left behind is shown as needing an
update. The update rebuilds owntone-mini (now 1.6.0), which takes a long time
on a Pi Zero 2 W.

### Highlights

- Support for newer Apple receivers (OS 27, such as HomeView), and for
  receivers reached over IPv6, such as a Mac.
- Speaker controls: a speaker's own volume knob, buttons or app are followed
  (AirPlay 2 and UPnP), and Pause and Play on a HomePod or speaker work (AirPlay
  2).
- Apple TV remote: Pause, Play and volume work, including from the TV's
  now-playing screen.
- Auto-Start can be a set of speakers, and HomePods behind an Apple TV can play
  without the TV.
- Speakers start faster and more reliably, and one that cannot start says why.
- Turntable and Line inputs have an adjustable "Start after" time.
- The web pages and dials show changes made anywhere at once.
- One set of warnings on every page and dial.

### Speakers

- new: Auto-Start is a set of speakers, saved with the pin in the master volume
  card, each starting at the level it was saved with. A member that is missing
  is retried for the rest of the session.
- new: Pause and Play on a HomePod, on a speaker's own buttons or on an Apple TV
  remote. The speaker shows as Paused and plays on from where the music has got
  to when Play is pressed on it, when it is switched off and on, or when it is
  tapped in a small-screen dial's speaker list.
- new: Speaker controls in Setup > Personalisation: "Pause all speakers when
  pause is pressed on a speaker", "Stop paused speakers after" (1, 3, 5 or 10
  minutes) and "Apply volume changes made at any speaker to all playing
  speakers".
- new: a speaker's own volume changes are followed, over AirPlay 2 and, for
  speakers such as the Edifier MS50A and Arylic amplifiers, UPnP. Turning the
  knob of a paused or muted speaker brings it back.
- new: HomePods behind an Apple TV can play without the TV ("Play on the Apple
  TV as well as its HomePods" on the OwnTone page).
- new: repeat stops by itself once no speaker has been on for 5 minutes, and
  keeps the recording so it can be armed again.
- changed: speakers start and stop together, and a slow or missing speaker no
  longer holds up the others or the speaker list. Speakers show Connecting,
  Stopping, offline or Paused as they go.
- changed: a speaker that fails to start says why (it could not be reached, did
  not answer, is not following the clock, or refused), and one that drops out
  while playing is tried again, then switched off with a notice.
- changed: mute keeps each speaker's level, so it comes back where it was.
- changed: Apple TV PINs: a wrong PIN brings up a new one on the TV, the right
  one pairs the speaker and switches it on, and an unpaired Auto-Start Apple TV
  now asks for its PIN when playback starts.
- changed: a stereo pair pauses and resumes as one from the Home app, and the
  clock on an Apple TV's now-playing screen moves.
- changed: a speaker's offset is set with -25, -5, +5 and +25 ms buttons.

### Inputs

- new: "Start after" on Turntable and Line inputs (30 to 250 ms, 60 by
  default): how much sound above the Sensitivity level starts playback. A longer
  time ignores more clicks and spikes. At the Debug log level the audio monitor
  logs what started each session.

### Web pages and dials

- new: the Home and Equaliser pages and the dials follow the appliance's changes
  as they happen instead of polling.
- new: warnings come from one list and show on every page and dial, as a short
  instruction with the reason. There is a new CPU temperature warning, and
  dials show a bell instead of pop-ups.
- new: another appliance's pages, opened from the appliance selector, are the
  same as this appliance's own. A dial and an appliance on different versions
  say so.
- new: the HD dial has volume buttons, the Auto-Start pin, and Connecting and
  offline on its speaker rows.
- changed: on Setup, the Playback card lists the Auto-Start speakers,
  Personalisation is three cards, and a dial's settings stay unlocked until you
  leave the Dials panel.
- fixed: a small dial with an FT6206 or FT6236 touch panel could not use it.

### System

- changed: owntone-mini 1.6.0.
- changed: faster boot on small boards.
- changed: the audio monitor repeats itself less in the logs, and reports when
  audio was lost on the way to the player.
- fixed: a stream that ended while the player was not reading could play old
  audio at the start of the next session.
- fixed: stopping or restarting autostream during a repeat replay left its
  speakers switched on.
- changed: refactored the web server, the core and the dial to improve
  maintainability.

### API

- changed: the old status and control routes are replaced by `GET
  /api/v1/state`, the change stream `GET /api/v1/events` and `POST
  /api/v1/intents/<name>`. These are marked unstable.

## Version 0.7.0 - 2026-10-19

This is the first release of the autostream dial; earlier versions were
previews. Upgrade appliances and dials together: a 0.7 dial is not supported
with a 0.6 appliance, and several features below need both sides updated.

### Inputs and playback

- new: Dynamic Rate Matching, a switch on each input's Setup card, on by
  default. An appliance updated from an earlier release has it on unless the
  switch was turned off on purpose. Some optical (S/PDIF) USB adapters deliver
  audio at the source's rate whatever rate they were opened at, so a CD could
  play about 8 percent slow and low. With the switch on, autostream finds the
  real rate (32, 44.1 or 48 kHz) within about half a second and follows it,
  without interrupting playback. With it off, a mismatch raises a "Sample Rate
  Mismatch" banner on the Home page that opens the input's card, which shows the rate arriving and the rate
  in use.
- new: each input has a type (Turntable, CD or Line) in place of the Turntable
  switch, and a Sensitivity slider (-70 dB to -30 dB) with a live level readout.
  Both apply at once. On update a turntable input becomes Turntable and every
  other input becomes Line, so set a CD player to CD yourself.
- improvement: a click, pop or knock no longer starts a session or wakes the
  speakers. Turntable and Line inputs need a short run of sound above the
  sensitivity level; a CD input still starts on the first sound.
- change: this release builds owntone-mini 1.5.0, so the update rebuilds it,
  which takes a long time on small Pis; leave the device powered. The two
  speakers of an AirPlay 2 stereo pair now start together and stay in step, and
  starting a speaker no longer interrupts outputs already playing.

### Dials

- new: HD dial. A dial can drive a full-size HDMI or DSI touchscreen through a
  kiosk browser on the same board, with appliances and speakers, artwork, replay
  controls, volume, a six-band equaliser where the appliance has one, and a
  pull-down for brightness, sleep and details. Install it with
  `autostream_dial_install.sh --hd`; a 512 MB board such as a Pi 3 Model A+ is
  enough. HDMI panels with DDC/CI get brightness control. Switching the panel off
  when asleep is an opt-in setting, as some panels keep image retention.
- new: dials follow changes made elsewhere. Speakers, volume, mute, repeat, the
  track and the equaliser, changed on one dial or in the web page, show on the
  other dials within a second or so instead of on their next poll.
- new: an HD dial can pair a speaker that asks for a PIN, with a keypad on the
  dial. The Home page's PIN dialog now pairs and switches the speaker on in one
  go.
- new: appliances send stylus, drive belt, bearing and power-supply warnings to
  dials, and dials show a Starting... and Shutting down... splash on HDMI and DSI
  screens.
- improvement: a dial lists the appliances it is authorised on first, then
  playing before idle, then by name.
- improvement: the replay timer on a small screen dial now sits on a dark rounded
  backing, so its digits stay readable over covers with printed text.
- change: a factory reset of an appliance erases its list of authorised dials,
  and a factory reset of a dial gives it a new identity, so it has to be
  authorised again on each appliance.
- fix: the title and cover no longer drop out every few minutes while a playing
  track is re-checked, and the HD dial's mute and volume no longer flick back to
  an old value after a press.

### Install and update

- new: an opt-in `--low-power` installer switch for boards such as a Zero 2 W
  (two cores at 700 MHz), kept by every update and removed on uninstall.
- improvement: the installers cap core dumps and limit the swap file to
  512 MiB. The dump cap only takes effect if `systemd-coredump` is installed,
  which Raspberry Pi OS does not include.
- fix: an update no longer fails when a package upgrade briefly drops the
  Wi-Fi or after a power cut during the upgrade, and an HD dial update is rolled
  back if its page or kiosk does not come up.
- fix: re-running the dial installer keeps the dial's name, PIN and settings,
  and a fresh dial install no longer fails with "Unable to locate package".
- fix: uninstalling removes the track identification service and the
  `autostream` account, and the dial uninstaller hands saved Wi-Fi networks back
  to NetworkManager.

### Notes

- Install logs always go to `/var/log/autostream/`, so they are in the Download
  Logs bundle. Updates are staged where only the system can write, and sudoers
  files are checked with `visudo` before use.
- The dial applies the appliance's base system tuning, and its code is split
  into a core shared by the small screen and the HD page. New HD dial guide.

## Version 0.6.1 - 2026-10-02

- fix: on a fresh install protected by a setup PIN, opening the web UI now
  asks for the PIN and continues to first-boot setup, instead of showing
  only "Authentication required".

## Version 0.6.0 - 2026-09-30

The stable release of the 0.6 series. This summarises everything since 0.5.0;
the beta sections below have the detail.

- new: Speaker Synchronisation lines up your speakers automatically, with one
  tap to apply the result.
- new: output offsets take effect while music plays, so you can align by ear.
- new: lossless AirPlay to receivers that support it, on by default for new
  installs.
- new: dial touch panels, more dial display types and on-screen playback
  buttons.
- new: SD card health monitoring, switched on from the Setup page.
- new: settings changes shipped with a release apply on update, leaving values
  you have changed alone.
- improvement: steadier playback with fewer dropouts, and a smoother handover
  between live input and repeat.
- improvement: the repeat buffer reserves its memory up front and says how much
  audio fits.
- fix: HomePods grouped behind an Apple TV start reliably, and volume reaches
  both members of a stereo pair (owntone-mini 1.4.2).
- fix: track identification no longer stalls during repeat and replay.
- change: the update rebuilds owntone-mini from source, which takes a long time
  on a Pi Zero 2 W. Leave it powered; it reboots itself.

### HomePod OS 27 and the AirPlay User-Agent

HomePods on OS 27 refuse AirPlay senders without an AirPlay-style User-Agent:
playback fails with a 403, and autostream may show a PIN prompt although no PIN
appears. Every install and update now sets the User-Agent to that of a current
iPhone, `AirPlay/950.7.1`, replacing any previous value. This has not yet been
confirmed against OS 27. If a HomePod on OS 27 still refuses to play, a user
has reported that `AirPlay/999.0.0` works
([issue #26](https://github.com/lo-tech-systems/autostream/issues/26)): set it
in Setup → AirPlay Settings → AirPlay User Agent, and OwnTone restarts on its
own. Updates reset the value, so re-enter it after each update.

## Version 0.6.0-beta.4 - 2026-09-23

- fix: track identification no longer stalls during repeat/replay playback. A
  brief transient on the replay-origin input could tear down the
  identification schedule with no replay-aware re-arm, leaving identification
  stuck on the previous track until the replay's own gap detector produced
  its next boundary. The Home page and now-playing metadata also now show
  the real "Waiting for audio" / "Analysing" state instead of a single
  "Identifying Track…" label throughout.
- fix: the installer now sets gpu_mem to 16 in the Pi firmware config for
  headless operation, and guarantees the owntone build toolchain (including
  libtool-bin) is present on every install and update rather than only the
  first, so a later rebuild cannot fail for a missing build tool.
- change: this release builds owntone-mini 1.4.1, which adds the pipe
  metadata teardown deadlock fix on top of the 1.4.0 memory-retention and
  Apple-TV group memory work.
- docs: describe the monitor's real-time thread scheduling.

## Version 0.6.0-beta.3 - 2026-09-20

- feat: the audio monitor runs its capture, input-processing, replay-decode
  and output-stage threads at real-time priority (SCHED_FIFO), so a transient
  scheduling delay can no longer drop captured samples or force silence into
  playback. Each thread falls back to normal priority if the real-time grant
  is unavailable.
- feat: the audio monitor reports playback underruns per output source and,
  per input, capture losses (recovered ALSA overruns and periods dropped when
  processing falls behind) in its status, and logs a warning when an output
  tick is scheduled more than half a second late, so audio dropouts can be
  told apart from audio lost at capture.
- change: this release builds owntone-mini 1.4.0.
- fix: disabling SD card health monitoring removes the last reading and the
  About and Setup pages stop showing SD health until it is enabled again,
  so a stale figure can never claim better health than reality.
- feat: SD card health monitoring can be switched on from the Setup page.
  The card is probed once first and monitoring is enabled only if the probe
  succeeds; the page warns that an unsupported card may stop responding and
  restart the system, and warns more strongly if that has already happened
  on this card. A wrapper around the health tool records a marker before
  every query, so a query that locks the system up is detected at the next
  boot, monitoring is switched off, and the query is never repeated on its
  own. The installer's sdmon flag now probes the card as its last step.
- feat: the installer always builds the SD card health tool at a pinned
  upstream version and installs its units; `--sdmon=<method>` only enables
  the daily timer, the choice is preserved across updates, and an update
  rebuilds the tool when the pinned version changes. A check switched on
  outside the installer is no longer switched off by an update.
- feat: the audio monitor now produces one continuous output stream. Live
  inputs and the repeat replay feed a single output stage that mixes them
  with gain ramps and writes the FIFO from one place, instead of two
  writers handing the pipe over. A live input taking over from a replay is
  a 1.5 s crossfade heard the moment it is made, the replay no longer runs
  ahead of the output, and a session that starts by interrupting a replay
  has the same latency as one started from idle. The half-second pipe
  prefill now happens only when the stream starts from idle.
- feat: a live input that interrupts a repeat replay is admitted after
  0.25 s above its silence threshold when it is a line-level input, and
  after the existing 1.25 s continuous-audio check when it is a turntable;
  the monitor tells the two apart by the threshold preset the coordinator
  sends. The replay-takeover hold that ignored a live input for the first
  thirty seconds of a replay is removed, since probation covers that case.
  The recorder keeps the audio played during probation and the crossfade,
  so the recording made by such a session starts at the real onset even
  though the listener missed it.
- fix: the audio monitor keeps unwritten audio when the FIFO is full and
  sends it ahead of the next block, instead of discarding the rest of the
  block and reopening the pipe. Audio is lost only if the reader stays
  stalled for more than a second. The pipe is now requested at 1 MiB.
- feat: the audio monitor re-plans its repeat buffer 5, 10 and 15 minutes
  after start-up. The buffer is sized when it is first built, which on a
  fresh boot happens while other services are still claiming memory, so it
  could come out shorter than the configured length even though memory
  frees up shortly afterwards. Each pass now grows a short buffer to the
  configured length when memory allows, keeping its codec so a recording
  in memory is never lost, and, when nothing is recorded and the buffer
  already meets the target, rebuilds it at a higher bitrate if one now fits
  the full length. A buffer is never shrunk and its bitrate never lowered.
- fix: the audio monitor's repeat buffer is now built from memory mappings
  that are returned to the system when the buffer is torn down. Previously,
  because the monitor locks its memory, a disable and re-enable or a
  configuration change could leave a whole buffer's worth of pinned pages
  behind and rebuild a smaller buffer on top; the monitor's allocator is
  also limited to two heaps
- change: the audio monitor logs a memory line at info level every 5 minutes
  while an input is capturing and hourly when idle, and once when a capture
  session ends: resident, peak and locked size, heap in use and held by the
  allocator, malloc arenas, the repeat arena's chunks, capturing inputs,
  system available memory and swap in use. The monitor runs at warning level
  by default, so raise it to info (`set_log_level` over the control socket,
  or `--log-level info`) to see the line
- change: the web UI now prompts for an AirPlay PIN whenever the playback
  backend reports that an output is asking for a PIN, not only when the user
  has just switched it on. This matters for HomePods grouped behind an Apple
  TV, where owntone-mini now drives the group through the Apple TV and the
  PIN request can arrive when playback starts. Cancelling the prompt hides it
  until that output next asks for a PIN
- fix: the automatic default-output retry and the restart reconcile no
  longer keep re-enabling an output that is waiting for a PIN, which would
  otherwise make an Apple TV show a fresh PIN on every retry

## Version 0.6.0-beta.2

- change: the bundled owntone-mini moves to 1.3.0, so installs and updates
  rebuild it once to pick it up. Its AirPlay 2 encoder now drains its backlog
  instead of dropping audio after a stall, its pipe input buffer holds a few
  seconds of audio whatever the stream format, and it locks its own memory at
  startup like the capture daemon below
- fix: HomePods on OS 27 refused playback (403) because they now reject
  senders without an AirPlay-style User-Agent — updates set the OwnTone
  user-agent to a compatible value automatically. To use a different value,
  set it on the OwnTone setup page after updating
- fix: the audio pipe to the playback backend is now 256 KiB (up from the
  kernel default), so a brief playback stall no longer drops audio
- change: the repeat buffer now keeps 96 MiB of RAM free (up from 64 MiB),
  which may select a lower recording bitrate on 512 MB boards
- change: the capture daemon now locks its working memory so it can't be
  paged out under memory pressure

## Version 0.6.0-beta.1

- new: release-shipped settings changes are now applied automatically on
  every install and update — new defaults and one-shot fixes take effect
  without any manual step, while values you've already changed yourself
  are left alone unless a change is explicitly forced
- new: the AirPlay User-Agent string is now settable from the OwnTone setup
  page — useful when diagnosing a receiver that treats the appliance
  differently from an Apple sender. Clearing the field restores the default,
  and applying a change restarts OwnTone (requires owntone-mini 1.2.1 or
  above; hidden on other backends)
- improvement: settings that restart OwnTone now show an "Applying
  setting…" notice until the restart completes, instead of restarting
  silently in the background
- change: the Start Buffer control is now a drop-down (250 ms steps) rather
  than a slider, and the OwnTone page's card is titled "AirPlay Settings";
  saves on that page now report their status ("Saved" / "Could not apply")
- new: Speaker Synchronisation — automatic output alignment. The appliance
  plays a short tone through each selected output in turn while a companion
  page opened on your phone listens, measures the timing differences, and
  hands back per-output offsets to review and apply with one tap — so a
  TV-connected Apple TV can be lined up with other speakers automatically.
  Reached from the playback page; requires owntone-mini 1.2 or above
- new: dial touch panels — resistive and capacitive touch controllers are
  now supported, adding on-screen playback buttons alongside the rotary
  input, with the controller selectable per dial from the web UI
- new: dial displays — selectable screen types (ST7735S, ST7789, ILI9341)
  with per-dial colour-order and rotation controls, support for screen-only
  builds without rotary hardware, and an ambient-blur backdrop behind
  album art
- improvement: dial PIN recovery is now explicitly requested from the web
  UI, arms only after a power cycle, and accepts any physical input on the
  dial as proof of presence
- new: each AirPlay output's Offset control now takes effect while music is
  playing — drag the slider and that output shifts within a second or two,
  so it can also be aligned by ear. On buffered receivers the adjustment
  re-times the receiver without interrupting the audio stream (requires
  owntone-mini 1.2 or above)
- new: lossless AirPlay — with "uncompressed audio" enabled, receivers that
  support it are sent bit-exact lossless audio on the buffered transport
  instead of AAC, which is also far lighter to encode on the appliance;
  new installs have this enabled by default (requires owntone-mini 1.2.1
  or above)
- improvement: the repeat buffer now reserves its memory up front when the
  feature is enabled, at the best quality that fits the chosen duration.
  What you actually get is stated plainly (for example "80 minutes
  requested; 67 minutes at 256Kbps MP2 fit in memory"), the figure
  recalculates live when the target duration is changed, and a session
  longer than the buffer keeps the most recent audio rather than stopping
- fix: the repeat buffer's reported capacity and quality no longer drift
  between checks — the figure shown is the reserved buffer's actual size
  and bitrate, including for a held recording awaiting replay

## Version 0.5.0

- fix: the updating screen no longer briefly claims a new update is already
  100% complete (a leftover result from the previous update) — progress now
  starts at "Preparing update..." the moment an update begins, and the page
  only reports completion for an update it has actually watched run, so
  there's no window inviting a power-cycle mid-update
- fix: the platform log level chosen on the Info page now survives an
  appliance restart — previously any later settings change could silently
  revert it to the default
- fix: the first action in an already-open browser tab no longer silently
  fails after the appliance restarts — the page now refreshes its session
  transparently and retries, so buttons work first time
- improvement: when a track change is detected, the receiver now switches
  straight to the input label and the autostream logo while the new track is
  being identified, instead of continuing to show the previous track's
  title and cover until identification finishes
- fix: track cover art is now resized before being sent to AirPlay speakers,
  fixing an issue where larger covers would silently fail to display on
  Apple TV; the artwork pipeline also no longer touches disk, closing a
  narrow window where a fast track change could show the wrong cover
- fix: updating an appliance that still carried the old built-in "Turntable"
  now-playing hints file removes it, restoring the input-aware labels and
  placeholder artwork (customised hints files are always preserved)
- improvement: the wired input can now be disabled/skipped so setup can be
  completed without a wired input device connected — first-run setup gains a
  "Skip — configure later" option, Input 1 can be enabled/disabled from
  Setup, and a notice on the Home page flags when no input is configured
- improvement: pairing a Bluetooth device now automatically assigns it to a
  free input where safe, with a Setup-page prompt when both inputs are
  already in use
- fix: the Bluetooth service no longer crashes and restarts repeatedly while
  the paired device is switched off or out of range
- fix: Bluetooth input now recovers by itself when the internal audio link is
  left at incompatible settings (previously it could stay silent until a
  restart)
- improvement: warning-level logs now record when OwnTone, the monitor daemon
  connection, Bluetooth, and track identification recover from a prior
  failure, not just the failure itself
- improvement: when OwnTone denies or fails an output/setting request, the
  log now includes the HTTP status code and a snippet of the backend's
  response instead of a bare generic failure message
- improvement: stability and reliability improvements to in-app updates — the
  appliance now confirms the "updating" page is showing before it changes
  anything, puts itself back the way it was if an update fails, and skips
  rebuilding components that are already up to date, which makes most updates
  considerably faster
- improvement: stability and memory improvements for low-memory devices such
  as the Pi Zero 2 W — lower background memory use, tuned swap behaviour, and
  a longer, more reliable repeat-playback buffer
- improvement: faster start-up, by removing system services the appliance
  does not need
- improvement: the About page now shows CPU temperature, CPU load, and memory
  usage alongside the existing system information
- improvement: repeat playback now shows a "stopping" state while it winds
  down, instead of appearing to still be playing

## Version 0.5.0-beta.1

- fix: Repeat playback no longer sounds muddled during the first few seconds
  of each loop
- fix: Bluetooth input could play garbled audio after a software update or
  reboot
- fix: the onboard-Bluetooth setting is now preserved across software updates
- fix: the Setup page's Bluetooth card now shows the connected device's codec
  and sample rate
- fix: Repeat playback now produces correct audio when the output runs in the
  44.1 kHz/16-bit compatible format

## Version 0.5.0-alpha.4

- new: direct Bluetooth turntable input — pair a Bluetooth-equipped turntable and
  stream its audio straight into an input, no USB adapter needed
- new: Bluetooth card on the Setup page — enable/disable the feature, pair or
  forget a device, and see connection status, all in one place; a USB Bluetooth
  adapter is recommended, with the Pi's onboard radio available as a toggle
- new: Bluetooth Audio Buffer control — adjust how much audio is held in reserve
  to trade off dropout resistance against start-up delay
- fix: a Bluetooth device (or any device) selected on one input can no longer also
  be selected on the other input at the same time

## Version 0.5.0-alpha.2

- new: "Repeat" — buffers the current source into RAM and loops it back
  seamlessly once the source stops, with a codec ladder (MP2/PCM) sized to
  available memory
- new: live-audio interrupt crossfades out of a repeat loop the moment the
  source starts playing again
- new: Repeat controls in the web UI (Setup toggle, small repeat button on the
  Home screen)
- new: monitor now depends on `libtwolame` and `libmpg123` for repeat's
  MP2 encode/decode
- improved: `autostream_monitor.service` sets `OOMScoreAdjust=200` so the
  monitor is preferred over other processes in a worst-case OOM
- fix: Setup page's "Max buffer time" note no longer sticks at "—"
  forever until buffering actually starts — it now shows an estimate
  as soon as repeat is enabled

## Version 0.5.0-alpha.1

- new: "Enable AirPlay 2 Buffered Audio" toggle — surfaces buffered/surround
  output modes from owntone-mini end-to-end
- fix: audio FIFO moved from `/tmp` to `/run` — the daily storage-guard
  cleanup could delete an idle FIFO out from under OwnTone, silently killing
  autostart playback until a manual restart ([#15](https://github.com/lo-tech-systems/autostream/issues/15))
- fix: storage-guard no longer runs `tmpfiles --clean` when storage isn't
  actually under pressure
- fix: Owntone Setup page settings (including the new buffered-audio toggle)
  now actually autosave — a missing script injection meant every toggle on
  that page silently failed to persist

## Version 0.4.0 - 2026-07-10

- new: track identification showing current playback details on the home page
- new: multi-unit control — control other appliances from one WebUI
- new: beta support for the Autostream Dial volume control
- improved: reorganized Setup interface
- improved: updater now supports a pre-release channel
- new: experimental support for USB Wi-Fi adapters

## Version 0.3.0 - 2026-06-07

- improved: home page now live-updates and ignores brief network glitches

## Version 0.2.2 - 2026-06-05

- improved: network connection health monitoring

## Version 0.2.1 - 2026-05-10

- fix: various bug fixes
- new: factory PIN usable for 30 minutes after boot if the user-set PIN is
  forgotten

## Version 0.2.0 - 2026-05-03

- new: output equalizer
- improved: general UI improvements
- improved: update process

## Version 0.1.1 - 2026-04-25

- improved: WebUI layout, with optional dark mode
- new: optional master volume control on the home page
- improved: stylus wear tracking reorganized into a Service page
- improved: update process

## Version 0.0.4 - 2026-04-19

- new: initial release — web-based UI, C++ audio monitor with clock-drift
  compensation, AirPlay output, stylus tracking, per-input equalizer, WiFi
  hotspot recovery interface
