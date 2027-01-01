# The uninstall script

`autostream_uninstall.sh` is a best-effort way to remove autostream from a Raspberry Pi. It
removes the main application and most of the clearly autostream-owned service files, but it
is not a full system rollback. The supported way to remove autostream is to
[re-image the SD card](../UNINSTALL.md).

The script is not copied onto the appliance, so get it from the project first (see
[Running the script](#running-the-script)).

## What the script does

`autostream_uninstall.sh` currently:

- Shows a warning and asks for confirmation before continuing.
- Stops and disables these services when present:
  `autostream.service`, `autostream_monitor.service`, `vibra-mini.service`,
  `autostream_wifi_watcher.service`, `autostream_storage_guard.timer`,
  `autostream_storage_guard.service`, `autostream_sdcardhealth.service`,
  `autostream_sdcardhealth.timer`, `autostream_sdcardhealth_boot.service`,
  `autostream_dnsmasq.service`, `owntone.service`, and `nginx.service`.
- Removes the main application directories:
  `/opt/autostream`, `/var/log/autostream`, `/var/lib/autostream`,
  `/var/lib/autostream-update` (where updates are staged),
  and `/usr/local/libexec/autostream` (this also removes the SD card health
  wrapper, its status file, and its in-flight marker).
  `/usr/local/sbin/sdmon` is removed separately.
- Attempts to remove packaged OwnTone with `apt-get remove -y owntone`.
- Removes a few possible OwnTone and owntone-mini files if present:
  `/usr/sbin/owntone`, `/etc/systemd/system/owntone.service`,
  `/var/lib/owntone-mini` (its settings), `/etc/owntone-settings.json`,
  `/etc/owntone.conf`,
  `/etc/apt/sources.list.d/owntone.list`,
  and `/usr/share/keyrings/owntone-archive-keyring.gpg`.
- Removes the autostream nginx config files:
  `/etc/nginx/sites-enabled/autostream-nginx.conf`,
  `/etc/nginx/sites-available/autostream-nginx.conf`,
  `/etc/nginx/conf.d/autostream-nginxd.conf`,
  and `/etc/nginx/conf.d/99-autostream-access-log.conf`.
- Hands saved Wi-Fi profiles back to NetworkManager: restores
  `connection.autoconnect yes` and clears any BSSID/interface-name pins on
  client profiles, and deletes leftover AP-mode (`Hotspot`) profiles, so a
  Wi-Fi-only device is not stranded after the wifi watcher is gone.
- Removes the systemd unit files created by the installer for autostream.
- Removes the `autostream` service account and its group, once the services that
  ran as it have stopped and the directories it owned are gone. If a process is
  still running as it, the script says so and leaves the account; run
  `sudo userdel autostream` once that process has stopped.
- Removes the sudoers snippets created by the installer.
- Removes the journald storage drop-in
  (`/etc/systemd/journald.conf.d/99-autostream-storage.conf`) and restarts
  `systemd-journald` to apply the removal.
- Removes the swap file limit (`/etc/rpi/swap.conf.d/99-autostream-swap.conf`). The
  system's own swap setup applies again from the next boot; a swap file that already
  exists is not resized while the system is running.
- Removes the low power mode settings (`maxcpus=2` in `cmdline.txt`, and `arm_freq=700`,
  `arm_boost=0` and `force_turbo=0` in `config.txt`) if the install state records
  that the installer's `--low-power` switch was used, and puts back what the switch
  replaced: an `arm_freq`, `arm_boost` or `force_turbo` line that was outside any
  section of `config.txt` or under `[all]`, and a `maxcpus` value other than 2. Nothing
  else in those two files is touched, and the backup `cmdline.txt.autostream-bak` is
  left in place. The change applies at the next reboot.
- Removes a few other installer-managed files we can identify confidently, such as
  the autostream logrotate file, the autostream dnsmasq snippet, the
  NetworkManager files copied by the installer, the network state file
  `/etc/autostream-network.json`, the location record `/etc/autostream-location.json`, the
  pending Wi-Fi country record `/etc/autostream-wifi-country.json`, the dnsmasq template at
  `/usr/local/share/autostream/dnsmasq/`, and the runtime dnsmasq configuration
  at `/run/autostream/autostream-setup.conf`.
- Runs `systemctl daemon-reload` and prompts for reboot.

## What the script does not do

The uninstall script does not try to fully reverse the installer.

In particular, it does not attempt to:

- Remove all packages that may have been installed as dependencies for autostream.
- Restore the previous nginx site layout.
- Re-enable services that may have been disabled during install.
- Reconstruct previous versions of shared config files.
- Undo changes to firmware or boot configuration (other than the low power mode settings above).
- Undo cloud-init changes.
- Guarantee removal of every OwnTone-related artifact.
- Guarantee that the system is returned to a known-good non-autostream state.

These changes are deliberately not reversed, so they remain after the script has run:

- `/boot/firmware/config.txt` (apart from the low power mode settings above)
- the system time zone, and the Wi-Fi country option (`cfg80211.ieee80211_regdom=`) in
  `/boot/firmware/cmdline.txt` if a location was set
- `/boot/firmware/user-data`
- `/etc/sysctl.d/90-autostream-swappiness.conf` (`vm.swappiness=20`)
- the masked `rpi-zram-writeback.timer`
- `/etc/cloud/cloud-init.disabled`
- the hardware watchdog setup (`/etc/watchdog.conf` and the enabled `watchdog` service)
- the removal of the `modemmanager` and `udisks2` packages
- the `tzdata` and `wireless-regdb` packages
- Any generic packages that may also be useful to other software on the system

## Running the script

On the appliance, get a copy of the project and run the script from inside it:

```bash
git clone https://github.com/lo-tech-systems/autostream.git
cd autostream
sudo ./autostream_uninstall.sh
```

The script requires root privileges and an interactive terminal. It will ask for
confirmation before making changes, and it will offer a reboot prompt at the end.

## After running it

Expect to do some manual cleanup if you are trying to reuse the machine.

At minimum, review:

- `systemctl list-unit-files | grep -E 'autostream|owntone'`
- `/etc/nginx/`
- `/etc/NetworkManager/`
- `/boot/firmware/config.txt` (apart from the low power mode settings above)
- `/boot/firmware/user-data`

If the Raspberry Pi was a dedicated autostream appliance, re-image the SD card instead of
cleaning up by hand.
