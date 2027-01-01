# Personalisation

This page holds the appearance, multi-appliance and speaker-control settings for the Home
page and the rest of the web UI. It has three cards: **Display**, **Appliance control** and
**Speaker controls**. Each setting's name is on the left and its switch or choice on the
right, and every change is saved as soon as you make it.

## Reaching the page

Open **Setup** and expand **Personalisation**.

## Display

<img src="images/webui/setup-personalisation-display.png" width="360" alt="Display card with the hostname, master volume, input detail and Dark mode switches">

- **Display hostname** - shows this appliance's hostname as a pill in the top-right of the
  Home page. Turning this on is also the prerequisite for using the appliance selector
  described under Appliance control.
- **Show master volume control** - shows a Master Volume slider on the Home page's Now
  Playing card, which scales the volume of every selected output at once. On by default;
  turning it off hides the slider entirely rather than showing it disabled. See
  [Home page](HOME-PAGE.md) for how the slider behaves.
- **Display input detail** - shows the locked sample-rate line and the stereo VU meter on
  the Home page's Now Playing card. Off by default. See [Home page](HOME-PAGE.md) for
  details.
- **Dark mode** - switches the web UI to a dark colour theme. Applies immediately across
  the whole app.

<img src="images/webui/dark-home.png" width="220" alt="Home page in dark mode"> <img src="images/webui/dark-equaliser.png" width="220" alt="Equaliser page in dark mode"> <img src="images/webui/dark-info.png" width="220" alt="Info page in dark mode">

## Appliance control

- **Allow control of other appliances** - lets you use the hostname pill to jump to and
  control other autostream appliances discovered on the network. This switch is greyed out
  until **Display hostname** is switched on, and turning **Display hostname** off turns this
  behaviour off with it.
- **Allow control of this from other appliances** - controls whether this appliance
  announces itself for discovery at all. Turn it off and this appliance stops appearing in
  other appliances' selectors, even if its own **Allow control of other appliances** switch
  is on and it can still browse and control others.

See [Multi-Appliance](MULTI-APPLIANCE.md) for the full behaviour of these two switches,
including the selector pill, remote-control mode, and discovery requirements.

## Speaker controls

These settings are about what happens when someone presses Pause or turns the volume on a
speaker itself: a HomePod, a speaker's own buttons, knob or app, or an Apple TV remote. A
stereo pair, or an Apple TV with its HomePods, counts as one speaker.

<img src="images/webui/setup-speaker-controls.png" width="360" alt="Speaker controls card: Pause all speakers, Stop paused speakers after, and volume changes">

- **Pause all speakers when pause is pressed on a speaker** - off by default. A speaker you
  press Pause on always pauses and shows as **Paused**; Play starts it again. With this off,
  only that speaker pauses. With it on, the other playing speakers pause too, and Play on any
  of them brings them all back. An Apple TV whose TV is off pauses itself; switch the TV on
  and press Play on its remote. If a speaker won't pause or resume, see
  [A speaker won't pause or resume](TROUBLESHOOTING.md#a-speaker-wont-pause-or-resume).
- **Stop paused speakers after** - 1, 3, 5 or 10 minutes, 5 by default. A paused speaker,
  and any speakers its Pause paused or muted, are turned off once the Pause has lasted this long. This
  applies whether or not **Pause all speakers** is on. If that leaves no speaker on, repeat is
  stopped too (see [Repeat playback](SETUP-PLAYBACK.md#repeat-playback)).
- **Apply volume changes made at any speaker to all playing speakers** - off by default.
  When on, turning the volume up or down on a speaker itself moves the other playing
  speakers too, each in proportion to its own level, so they all reach silent together.
  Muted and paused speakers stay so, and their levels move with the others, so they come
  back in proportion. A paused or muted speaker is never the one that moves the others:
  turning its knob starts or unmutes that speaker alone.

If these are greyed out, the line under the title says why.
