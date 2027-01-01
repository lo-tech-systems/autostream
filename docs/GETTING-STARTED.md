# Getting Started

Part of autostream from lo-tech. [Back to the autostream product page](https://www.lo-tech.co.uk/autostream/)

## Installation

Run the installer on a Raspberry Pi running **Raspberry Pi OS Lite (Trixie)**. Use the 64-bit version; 32-bit is not supported for the appliance.

```sh
curl -fsSL https://raw.githubusercontent.com/lo-tech-systems/autostream/main/bootstrap.sh | sudo bash
```

This downloads the latest stable release and installs everything autostream needs, including owntone-mini for speaker discovery and streaming.

During installation you are asked to set a PIN for the appliance (your install PIN). You can press Enter to skip it, but then anyone on your network can change the settings. See [What the PIN does](#what-the-pin-does) below.

The install can take half an hour or more; leave it running. If you lose the connection, see [Update problems](TROUBLESHOOTING.md#update-problems).

For install options, such as running a full OwnTone build instead of the bundled one, see [Advanced Operations](ADVANCED.md).

---

## Wi-Fi

autostream uses the Wi-Fi settings you gave the Pi, normally set with Raspberry Pi Imager when you flashed the card. USB Wi-Fi adapters are supported and used automatically when one is present.

If you later change networks (a new router, for example), or you did not set Wi-Fi up with the Imager, autostream provides a setup hotspot on boot so you can point it at the new network. See [Connecting or changing Wi-Fi](TROUBLESHOOTING.md#connecting-or-changing-wi-fi) for how to use the hotspot and switch networks later.

### Wired or wireless?

Wi-Fi works well for most homes, including with four or more speakers. autostream sends a separate AirPlay 2 stream to every speaker it plays to, though, so the more speakers you use, the more of the appliance's Wi-Fi airtime they share. If your Wi-Fi is busy or the signal is weak, streaming stability may be improved by connecting the appliance with Ethernet. The built-in radio on a Pi 3 B or a Pi Zero 2 W is 2.4GHz and single-stream, so it has the least room to spare. (A Pi 3 B+, Pi 4 or Pi 5 also has 5GHz.)

If you see dropouts and a cable is not convenient, try putting the appliance closer to your router or access point, or use a board or a USB Wi-Fi adapter that can use 5GHz. If the router is a long way off, you can also try the Wi-Fi transmit power setting (see [Network](SETUP-SYSTEM.md#network)). If speakers drop out and you suspect the link, see [A speaker keeps dropping out](TROUBLESHOOTING.md#a-speaker-keeps-dropping-out).

---

## Initial Setup

After installation, **autostream** only requires a short, one-time setup. You can do it from any phone, tablet or computer with a web browser.

1. Connect your audio sources (turntable, CD player, etc.) and reboot the Pi.

   Inputs are optional at this stage. If nothing is connected yet, you can still
   complete setup and add an input later. See [Setup Page 2](#setup-page-2---input--defaults) below.

2. In a web browser, go to:

   ```
   http://autostream.local/
   ```

   Use `http`, not `https`. Replace `autostream` with your Pi's hostname if you changed it.

3. If you set a PIN during installation, enter it before the setup pages appear. See [What the PIN does](#what-the-pin-does) below.

### What the PIN does

The PIN prevents other people on your network from changing the appliance's settings. Viewing the Home page and the other screens never needs it; only Setup does. You set your install PIN during installation and can set your own PIN later in [Setup > System](SETUP-SYSTEM.md).

For more detail, including how to recover a forgotten PIN, see [Forgotten PIN](TROUBLESHOOTING.md#forgotten-pin) and [Authentication and PIN security](TROUBLESHOOTING.md#authentication-and-pin-security) in Troubleshooting.

---

### Setup Page 1 - Speaker Selection

Under **Auto-Start Speaker**, pick the AirPlay speaker autostream streams to by default, and tap **Continue**. You must select a speaker to continue, so at least one has to be detected on your network. If yours does not appear, make sure it is powered on and tap **Refresh**.

<img src="images/webui/getting-started-setup-1.png" width="260" alt="First setup page, with Lounge chosen as the Auto-Start speaker">

You can add and switch to other speakers later from the [Home page](HOME-PAGE.md).

---

### Setup Page 2 - Input & Defaults

On the second setup page:

1. Choose your connected **input device** for **Input 1** from the list.
2. Choose the **Input type**: Turntable, CD or Line.
3. Choose a **default volume level**.
4. Confirm or change the appliance's **hostname**.

<img src="images/webui/getting-started-setup-2-1.png" width="200" alt="Second setup page, top: the input device and input type, the skip option and the default volume"> <img src="images/webui/getting-started-setup-2-2.png" width="200" alt="Second setup page, bottom: default volume, hostname and the Finish button">

Input 1 is optional. If you have no input connected yet, tap **Skip - configure
later** to finish setup without one. You can set Input 1 up from the Setup page at
any time, or pair a Bluetooth turntable on Input 3 (see [Setup > Inputs](SETUP-INPUTS.md)).

While no input is enabled, the Home page shows a **No input** card ("Set up an input in
the web UI") above the speaker list. It links to Setup and disappears as soon as you enable
an input.

**Input 2** and **Input 3** (Bluetooth) are not part of first-time setup. If you
have a second wired input or a Bluetooth turntable, enable it from the **Setup page**
once setup is complete.

You chose your Auto-Start speaker on Setup Page 1. You can change it later from the Home page; see [Auto-Start Speakers](SETUP-PLAYBACK.md#auto-start-speakers).

Tap **Finish** to complete setup.
autostream then shows its **Home page**.

---

## Home screen web app mode

This part is for iPhone or iPad. Add autostream to your home screen and it opens like an app. Safari reminds you once a day until you do.

### Add autostream to the home screen

On an iPhone or iPad:

1. Open autostream in **Safari**
2. Tap the **Share** button at the bottom of the screen

<img src="safari-share.png" width="260" alt="Safari's Share button at the bottom of the screen">

3. Swipe up and select **Add to Home Screen**

<img src="add-to-home-screen.png" width="260" alt="The Share menu with Add to Home Screen"> <img src="add-to-home-screen-2.png" width="260" alt="The Add to Home Screen prompt">

Once added, autostream opens like any other app.

---

## Next steps

* [Playing your first track](FIRST-TRACK.md) - connect a source and hear it play.
* [Home page](HOME-PAGE.md) - volume, speaker selection and Now Playing.
* [Equaliser](EQUALISER.md) - EQ bands, output gain and trim.
* Setup pages: [Inputs](SETUP-INPUTS.md), [Playback](SETUP-PLAYBACK.md), [Owntone Setup](SETUP-OWNTONE.md) (including AirPlay 2 buffered and surround modes), [Track Identification](SETUP-TRACK-ID.md), [Dials](SETUP-DIALS.md), [Personalisation](SETUP-PERSONALISATION.md), [System](SETUP-SYSTEM.md) (Wi-Fi, hostname, SD card health), [Factory Reset](SETUP-FACTORY-RESET.md).
* [Service](SERVICE.md) - stylus, belt and bearing wear tracking for turntable inputs.
* [Multi-Appliance Control](MULTI-APPLIANCE.md) - view and control more than one autostream from a single home screen app.
* [System Maintenance](SYSTEM-MAINTENANCE.md) - update channels and keeping autostream current.
* [Troubleshooting](TROUBLESHOOTING.md) - if something is not working as expected.
