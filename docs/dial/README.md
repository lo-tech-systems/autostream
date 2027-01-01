# autostream dial

Part of autostream from lo-tech. [Back to the autostream product page](https://www.lo-tech.co.uk/autostream/)

autostream dial is a remote control for your autostream appliances. It can be a
simple rotary volume control, a small touch-screen companion, or a wall-mounted HD
screen, typically 7 inches or more.

<img src="images/knob-dial.svg" width="90" alt="A round knob on a square wall plate"> <img src="images/showcase/spi-dial/compact/now-playing.png" width="46" alt="The 1.3 inch dial playing a track"> <img src="images/showcase/spi-dial/now-playing.png" width="112" alt="The 2.8 inch dial playing a track"> <img src="images/showcase/hd-dial/now-playing-jazz-1024x600.png" width="300" alt="The HD dial playing a track">

*A knob-only dial, then the same track on the 1.3 inch, 2.8 inch and HD dials. The screens are shown at their real sizes relative to each other.*

| | Knob only | Small screen dial | 2.8 inch dial | HD dial |
|---|---|---|---|---|
| **Screen** | None | 1.8, 1.44 or 1.3 inch | 2.8 inch, 320x240 | 5 inch or larger touchscreen, HDMI or DSI |
| **Setting up** | Wire the rotary encoder | Wire the encoder and the panel | Wire the panel and its touch controller | The easiest: plug in the screen, nothing to wire |
| **Board** | Pi Zero W, Zero 2 W, Pi 3 or Pi 4 | Pi Zero W, Zero 2 W, Pi 3 or Pi 4 | Pi Zero W, Zero 2 W, Pi 3 or Pi 4 | Pi 3, Pi 4 or Pi 5 (512MB is enough) |
| **Shows** | Nothing; an optional LED shows activity | Artwork and the basic controls | Artwork, track and artist, appliances and speakers, equaliser, repeat, with a choice of layout | Artwork, track and artist, appliances and speakers, equaliser, repeat |
| **Controls** | Turn for volume, press to mute | Rotary knob, and touch if the panel has it | Touch | Touch |
| **Good for** | A volume control on the wall or beside the turntable | A volume knob with a little feedback | A wall plate or a small box beside the turntable | A room where you want to see and change everything at a glance |

Every dial follows the same appliances, needs the same authorisation and takes the same updates.

## Next steps

- [Getting Started](GETTING-STARTED.md): set up a dial from an appliance's WebUI.
- [Using the Screen](USING-THE-SCREEN.md): what the small screens show, with a page for each panel.
- [HD dial](HD-DIAL.md): the HD screen.
- [Build Guide](BUILD-GUIDE.md): parts and wiring.
