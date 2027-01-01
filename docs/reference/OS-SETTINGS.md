# Firmware and operating system settings

Every firmware and operating system setting the installer writes, and what an uninstall does with it. The summary is on [The appliance platform](../architecture/platform.md#firmware-and-kernel-settings).

## Firmware and kernel settings

| Setting | Where | Why |
|---|---|---|
| `dtparam=watchdog=on` | `config.txt`, always | Turns on the hardware watchdog. The `watchdog` daemon, with autostream's `watchdog.conf`, reboots the board on a hung kernel, very high load or a temperature limit. |
| `gpu_mem=16` | `config.txt`, always | An appliance is headless, so almost all memory goes to Linux. |
| `dtoverlay=disable-bt` | `config.txt`, fresh installs | The on-board radio is off by default, which frees the primary UART (`hciuart.service` then does nothing). The line is also the only store of the Setup page's on-board Bluetooth switch (removed and put back by `autostream_admin bt-onboard-on` and `bt-onboard-off`), so an update keeps whatever is there. |
| `maxcpus=2`, `arm_freq=700`, `arm_boost=0`, `force_turbo=0` | `cmdline.txt` and `config.txt`, only with `--low-power` | Low power mode for the smallest boards: two cores at 700MHz. Off unless the installer is given the switch ([Advanced operations](../ADVANCED.md#low-power-mode---low-power)). It takes effect at the next reboot. Once used it is saved and applied again by every update; on an appliance that has never used it, an update leaves any such lines alone. `over_voltage` is never written or removed. |
| `snd-aloop` as card `ASBT` | `modules-load.d`, `modprobe.d` | The loopback sound card that carries Bluetooth audio to the monitor ([Bluetooth input](../architecture/platform.md#bluetooth-input)). |

The uninstaller does not revert the watchdog, GPU memory and Bluetooth settings; they stay on the card. It does remove the low power mode settings, but only if `--low-power` was used, and puts back the `config.txt` lines and the `maxcpus` value that the switch replaced.

## Operating system settings

The installer also changes these, on every install and update. "Dials too" means a dial gets the same change.

| Path or item | Change | Dials too | After an uninstall |
|---|---|---|---|
| `/etc/systemd/logind.conf.d/90-autostream-ignore-power-key.conf` | `HandlePowerKey=ignore`. USB enumeration can raise a spurious power-key event, and an unattended appliance must not shut down on it. This also disables shutdown from a physical power button, system-wide. | yes | removed |
| `/etc/systemd/journald.conf.d/99-autostream-storage.conf` | Journal kept in memory, capped at 128MB and 14 days ([Storage](../architecture/platform.md#storage-logs-and-card-care)). | yes | removed |
| `/etc/systemd/coredump.conf.d/99-autostream-coredump.conf` | Core dumps limited to 256MB each and 256MB in total, keeping 512MB of disk free. It matters only if `systemd-coredump` is installed, which Raspberry Pi OS does not include and autostream does not install; the limit is there so a dump is bounded if you add the package to investigate a crash. | yes | removed |
| `/etc/rpi/swap.conf.d/99-autostream-swap.conf` | Swap file limited to 512MiB. Raspberry Pi OS makes it as large as the board's RAM, up to 2GiB, on the card. Written only when the `rpi-swap` package is present; applies at boot. With the default `rpi-swap` mechanism the file is the target that zram writes back to. The zram swap settings are untouched. | yes | removed |
| `/etc/sysctl.d/90-autostream-swappiness.conf` | `vm.swappiness=20`, so that on a small board zram absorbs pressure spikes and does not hold the working set. | yes | stays |
| `rpi-zram-writeback.timer` | Masked (`systemctl mask --now`): it writes compressed zram pages out to the card, which is pure wear here. The mask holds even if a later package installs the timer. | yes | stays masked |
| `MALLOC_ARENA_MAX=2` | Set in the `autostream`, `autostream_monitor` and `autostream_bluetooth` units, capping glibc's per-thread malloc arenas. | | removed with the units |
| `/etc/sudoers.d/autostream_updater`, `autostream_admin` | Passwordless root for named update, reboot and reconfiguration commands ([Security](../architecture/security.md#root-and-the-service-account)). | | removed |
| `/etc/logrotate.d/autostream` | Rotates `/var/log/autostream/`. | | removed |
| `/etc/cloud/cloud.cfg.d/` | When cloud-init is present, stops it managing `/etc/hosts`, so it cannot overwrite the appliance's host name entry at each boot. | | |
| `/etc/cloud/cloud-init.disabled` | When cloud-init is present, turns off its per-boot stage. Its provisioning is done by the time the installer runs, and the stage costs a large part of every boot, the reboot after an update included. An empty root-owned flag file, the supported alternative to purging the package. | | stays |
| `modemmanager`, `udisks2` | Removed when present: the appliance has no modem and no removable storage. Best-effort. | yes | not reinstalled |

For uninstalling, see [Uninstalling](../UNINSTALL.md).
