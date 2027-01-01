# autostream

autostream turns a Raspberry Pi into a small, always-on box that streams your turntable or CD player to AirPlay speakers such as HomePods, an Apple TV or Sonos. Drop the needle and the music comes out of your speakers, automatically. Learn more about [what autostream is at lo-tech.co.uk](https://www.lo-tech.co.uk/autostream/).

## Setting it up

1. **Install.** On a Raspberry Pi running 64-bit Raspberry Pi OS Lite, run one command:

    ```sh
    curl -fsSL https://raw.githubusercontent.com/lo-tech-systems/autostream/main/bootstrap.sh | sudo bash
    ```

    It asks you to set a PIN (you can skip it), then installs everything. This can take half an hour.

2. **Plug in your turntable** through a USB audio adapter, and reboot the Pi.

3. **Answer two setup screens.** From any phone, tablet or computer with a web browser, open `http://autostream.local/`. Pick the speaker to play to, then pick your turntable's input and a starting volume. Tap **Finish**.

That's it. From then on, autostream starts streaming when it hears music and stops when the music stops.

[Full installation guide](GETTING-STARTED.md){ .md-button .md-button--primary }
[Playing your first track](FIRST-TRACK.md){ .md-button }

To see autostream in a finished build, read about the [integrated automatic AirPlay turntable](https://www.lo-tech.co.uk/building-an-integrated-automatic-airplay-turntable/) or [adding AirPlay to a vintage CD player](https://www.lo-tech.co.uk/add-airplay-to-a-vintage-cd-player/).

## Day to day

Add autostream to your phone's home screen and it works like an app: choose speakers, set the volume and see what's playing. An optional dial with a knob and a small screen does the same from the wall.

## Everything else

The rest of this site is reference. You don't need it to get started, but it's here when you want to change a setting or something isn't working.

- **Using autostream**: the Home page, the equaliser, turntable servicing reminders, several appliances, speaker timing.
- **Setup**: every setting on the Setup page, explained.
- **Appliance**: updates, install options and removal.
- **Dial**: setting up, using and building the optional dial.
- **Help**: troubleshooting and support.
