# Info

The **Info** page is the place to check
before reporting a problem or installing an update: it shows exactly which
build of each component is running, whether the background services are
healthy, and how the appliance itself is doing (temperature, CPU, memory,
disk, SD card wear).

## Getting there

Tap **Info** in the bottom navigation bar. It opens on a hero screen with the autostream logo, the
"Powered By Lo-tech Systems" logo, and the installed **autostream** version
underneath. Below that are four rows: **System**, **Copyright**, **License**,
and **Logs**.

<img src="images/webui/info-page.png" width="260" alt="Info page with the logos, the version and the System, Copyright, License and Logs rows">

`Logs` is a direct link to the log viewer, useful when troubleshooting - see
[Getting logs](TROUBLESHOOTING.md#getting-logs) if you need help with what
you find there.

## System

Tapping **System** opens a detail panel with two cards: system information
and services. Everything on this panel loads asynchronously after the page
opens, so fields briefly read "Loading..." before they're filled in; if the
appliance can't answer, the affected fields read "Unavailable" instead.

### Build and device information

- **autostream Build** - the installed release tag (e.g. `0.8.0`).
- **Device** - the Raspberry Pi model detected at startup.
- **OS Build** - the operating system version.
- **Total Playback Time** - cumulative playback hours across all inputs,
  to one decimal place. This includes repeat playback, not just live audio.

### System status

These bars only appear when the appliance can actually read the underlying
value; if a reading isn't available, its whole row is hidden rather than
shown as zero or blank. Each bar is colour-coded healthy / warning /
critical:

| Bar | Shows | Healthy | Warning | Critical |
|-----|-------|---------|---------|----------|
| CPU Temperature | Current temperature, as a percentage of 85°C | below 70°C | 70-78°C | above 78°C |
| CPU Load | Current busy percentage | below 70% | 70-85% | above 85% |
| Memory Usage | Percentage used, plus free/total in MB | more than 96MB free | 64-96MB free | less than 64MB free |
| Disk Usage | Percentage used, plus free/total in GB, for the root filesystem | below 60% | 60-80% | above 80% |
| SD Health | Manufacturer-reported endurance remaining, as a percentage | above 30% | 11-30% | 10% or below |

<img src="images/webui/info-system-status.png" width="360" alt="System information with bars for temperature, CPU load, memory and disk use">

SD Health only appears once SD card health monitoring has been turned on and
has completed at least one successful check. See [SD card health monitoring](SETUP-SYSTEM.md#sd-card-health-monitoring)
for how to turn it on. The bar's colours are not the warning levels: the Home page and dials
warn you below 20% and turn critical below 10%.

### Services

The Services card lists the background services autostream depends on, and whether each is
running:

- **Autostream**
- **Audio Monitor**
- **Wi-Fi Watcher**
- **OwnTone Mini** (owntone-mini) or **OwnTone** (full OwnTone), whichever is installed
- **Vibra Mini**
- **Bluetooth Service** - only listed when the Bluetooth-input subsystem is installed
- **NGINX**

Each row shows the component's build/version where one is known, followed by
its state: **OK** (running), **Failed** (stopped), or **Disabled**
(turned off). Only the Bluetooth row shows **Disabled** when you have switched it off.

If a component isn't currently connected to autostream but a build number is
still known from an earlier session, its build shows `(last seen)` next to
the version.

## Copyright

The **Copyright** panel shows autostream's copyright information.

## License

The **License** panel renders the project's `LICENSE` file. A **Copy** button
copies the full license text to the clipboard.

## Logs

The **Logs** row links straight to the log viewer, for reviewing recent
activity or pulling logs when diagnosing a problem.
