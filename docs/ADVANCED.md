# Advanced Operations

Options for people who want to change how autostream is installed or which
streaming software it runs. Most users never need anything here.

## Install options

The one-line installer accepts flags after `-s --`. For example, to use
full OwnTone instead of owntone-mini:

```sh
curl -fsSL https://raw.githubusercontent.com/lo-tech-systems/autostream/main/bootstrap.sh | sudo bash -s -- --owntone=full
```

### Streaming software (`--owntone=`)

By default the installer builds **owntone-mini** from source, a lightweight
build maintained by Lo-tech Systems and tuned for the Pi Zero and other
low-power devices. It streams to AirPlay and AirPlay 2 speakers.

- `--owntone=full` installs full OwnTone, the packaged build, instead. Use
  this if you need streaming protocols owntone-mini does not carry, such
  as Chromecast. See [Running autostream with full OwnTone](FULL-OWNTONE.md)
  for what the installer sets up and what you maintain yourself.
- `--owntone=skip` leaves OwnTone alone, for a machine where you manage it
  yourself.

### Low power mode (`--low-power`)

For low-power boards such as a Pi Zero 2 W, `--low-power` limits the appliance
to two cores at 700MHz to lower its power draw. It is off
unless you ask for it. It writes four settings:

- `maxcpus=2` on the kernel command line in `/boot/firmware/cmdline.txt` (added
  once, or changed in place if there is a `maxcpus` setting with another value
  already, and the file stays a single line; the first change keeps a copy of the
  original as `cmdline.txt.autostream-bak`);
- `arm_freq=700`, `arm_boost=0` and `force_turbo=0` under `[all]` in
  `/boot/firmware/config.txt`.

It does not set `over_voltage`, and never removes an `over_voltage` line that is
already there.

```sh
curl -fsSL https://raw.githubusercontent.com/lo-tech-systems/autostream/main/bootstrap.sh | sudo bash -s -- --low-power
```

The settings take effect at the next reboot. Reduced to two cores at 700MHz,
the appliance has less headroom than at full speed, so use it only where the
power or heat budget needs it.

If you are building the appliance into a case, see also
[Raspberry Pi Zero 2 W power](https://www.lo-tech.co.uk/docs/raspberry-pi-zero-2w-power/).

The switch belongs to the appliance installer. The dial installer has no low
power mode.

Once used, every update reapplies it, so settings you remove from the two files come back.
An update run by hand can switch it on too
(`sudo ./autostream_install.sh --update --low-power`).

There is no switch to turn it off again. To turn it off:

1. Remove `maxcpus=2` from `cmdline.txt` and the three lines from `config.txt`.
2. Delete the `LOW_POWER=` line from `/var/lib/autostream/install-state.env`. Without this
   step the next update puts the settings back.
3. Reboot.

The uninstaller can also remove these settings; see [The uninstall script](reference/UNINSTALL-SCRIPT.md).

### Unattended install

Set the appliance PIN without the interactive prompt by passing it on the
install command:

```sh
curl -fsSL https://raw.githubusercontent.com/lo-tech-systems/autostream/main/bootstrap.sh | sudo bash -s -- --unattended PIN=1234
```

## API reference

Full documentation is in the [engineering documentation](architecture/README.md). autostream
exposes local interfaces for integration and diagnostics, not needed for normal use:

- [Monitor socket API](AUTOSTREAM-MONITOR-API.md) - the audio monitor's control and status interface.
- [Log level API](LOG-LEVEL-API.md) - reading and setting log verbosity at runtime.
- [API error contract](API-ERROR-CONTRACT.md) - how the web interface reports errors.
- [Client protocol](CLIENT-PROTOCOL.md) - the state, event and intent routes the Web UI, dials and other appliances use, including track identification (unstable until 1.0).

## See also

- [Getting Started](GETTING-STARTED.md) - the normal install and setup.
- [Running autostream with full OwnTone](FULL-OWNTONE.md) - full OwnTone in place of owntone-mini.
- [System Maintenance](SYSTEM-MAINTENANCE.md) - updates and channels.
