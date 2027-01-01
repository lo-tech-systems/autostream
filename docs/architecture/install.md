# Installing and first boot

How a fresh Raspberry Pi becomes an appliance or a dial, step by step in the order the installer runs, and what happens on its first boot.

## What the installer does

One Bash script, `autostream_install.sh`, turns a Raspberry Pi running 64-bit Raspberry Pi OS Lite (trixie) into an appliance. It installs the packages, builds the native parts on the board, copies the code, writes the system configuration and enables the services. The same script, with `--update`, is how an appliance moves to a new release ([The updater](updates.md)), so a fresh install and an update end in the same state.

The script's steps are its own functions, grouped into phases; the libraries in `installer/lib/` supply the pieces each phase uses (packages, the streaming engine, vibra-mini, Bluetooth, firmware settings, sudoers, state files, the handover). A dial has its own, smaller installer, `autostream_dial_install.sh`, which shares several of those libraries ([Installing a dial](#installing-a-dial)).

Where: `bootstrap.sh`, `autostream_install.sh`, `installer/lib/`, `dial_bootstrap.sh`, `autostream_dial_install.sh`, `installer/dial/helpers.sh`.

## The bootstrap

The documented install is one line that pipes `bootstrap.sh` to a root shell. The bootstrap:

- refuses to run unless it is root;
- installs `git` if it is missing;
- makes `/var/lib/autostream-update/` owned by root with mode 0700, removing anything else at that path first (a link, a file, the wrong owner or mode), and makes a fresh `staging/` inside it;
- asks GitHub's API for the latest release, downloads its tarball into `staging/release.tgz` over HTTPS and unpacks it into `staging/src` with plain `tar` (an update unpacks with Python's data filter instead);
- runs that release's `autostream_install.sh` with the same arguments, telling it the release tag.

So even a first install runs from the root-only staging area, the same place an update stages its release ([The updater](updates.md#root-only-staging)). With `--fetch-autostream` the bootstrap clones the repository's main branch into staging instead, for development.

Where: `bootstrap.sh` (`prepare_update_dir`, `fresh_staging_dir`).

## Install steps, in order

<img src="diagrams/install-1.svg" width="760" alt="The installer's steps in order: questions and handover, the bootstrap phase, fetch and sdmon, deploy of code and builds, deploy of helpers and the virtual environment, then configure in four parts (policy and settings, the engine, system files, the board), and finally network state, services and saved choices">

*Figure 1. What a fresh install does, in the order run_install calls it.* Each box names the installer function that does the work. An update runs steps 3 to 10 except the network-state step, after stopping the services, upgrading the system packages and adding any new build dependencies; its fetch step only checks the staged tree. Line meanings are in the [legend](README.md#legend).

| Step | What it does | Pieces from |
|---|---|---|
| 1 Questions, handover | Checks NetworkManager runs, warns if the OS is not trixie (an attended install goes on only if the user types `TRIXIE`; an unattended one stops), shows the warnings, asks for the PIN (`pin.txt` on the boot partition; it can be skipped, and the WebUI then asks for no login until one is set; the same PIN guards factory reset and log download on the recovery page), then reruns itself as a system service ([Handing over to a service](#handing-over-to-a-service)). | `handover.sh`, `helpers.sh` |
| 2 `bootstrap_phase` | Makes the directories and the root-only update area, recovers an interrupted apt run, then installs curl and certificates, the build tools, nginx, the watchdog, dnsmasq, fcgiwrap, avahi and the libraries vibra-mini needs. Creates the `autostream` account (groups `netdev`, `audio`, `video`). | `apt.sh`, `update_state.sh`, `helpers.sh` |
| 3 `fetch_phase`, `sdmon_phase` | Uses the tree the bootstrap staged (or clones one with `--fetch-autostream`). Builds `sdmon` at a pinned ref, always, so the card check can be turned on later. | `helpers.sh` |
| 4 and 5 `deploy_phase` | Copies the code to the board, builds the native parts and installs the root helpers and the Python environment ([below](#what-deploy-and-configure-do)). | `vibra.sh` |
| 6 to 9 `configure_phase` | Writes the system's configuration and provisions the streaming engine ([below](#what-deploy-and-configure-do)). | `sudoers.sh`, `owntone.sh`, `deploy_manifest.sh`, `system_tuning.sh`, `swap.sh`, `hardware.sh`, `bluetooth.sh` |
| 10 `network_state_phase`, `services_phase`, `save_state` | Records the current Wi-Fi profile for the watcher. Installs the unit files, enables the monitor, vibra-mini, the coordinator, the watcher, the update retry and the SD health boot check, and starts the storage guard and log policy timers. Saves the install choices to `install-state.env`, runs the guarded card probe if one was asked for, and frees the package cache. The script then offers a reboot. | `wifi_restore.sh`, `state_files.sh` |

### What deploy and configure do

`deploy_phase`:

- copies `core/` to `/opt/autostream`, and the Wi-Fi watcher beside it;
- builds `autostream_monitor` with `g++ -std=c++17 -O2` against ALSA, libsamplerate, twolame and mpg123, and vibra-mini from source at a pinned tag;
- installs the root helpers (the updater, the admin helper, the update retry, the storage guard, the SD health check);
- creates the virtualenv (with `--system-site-packages`, so it also sees a few apt-installed modules), upgrades pip, and installs `requirements.lock` with `--require-hashes`, falling back to the unhashed `requirements.txt` only if the lock is missing.

`configure_phase`:

- installs and checks the sudoers files;
- migrates the settings layout and applies the settings directives (among them owntone-mini's `trusted_networks`, written as `localhost` every time);
- creates the `autostream-audio` group and the FIFO directory before the streaming engine starts, and gives an existing FIFO mode 0640 and that group;
- provisions the streaming engine ([The engine choice](#the-engine-choice)), adds its account to the group, and restarts it if the account has only just joined;
- copies the WebUI's files and prunes what the previous release shipped and this one does not;
- writes the nginx site and the shared `autostream-common.conf`, keeps the "Other names" map, checks the configuration and writes the stored names again;
- writes the dnsmasq template, the [operating system settings](platform.md#operating-system-settings) and the firmware lines;
- installs the Bluetooth stack (disabled), enables the watchdog, and makes `/opt/autostream` owned by root.

The streaming engine's unit is enabled by the streaming engine step, not the services step, and the Bluetooth unit stays disabled until the owner turns Bluetooth on.

### Handing over to a service

A fresh install can take half an hour or more, and is usually started over SSH. So the installer asks its questions in the login session, writes the PIN to its file, and then runs itself again as a transient system unit named `autostream-install`, following that unit's log in the terminal. A dropped connection then ends only the view, not the install. The PIN is left off the unit's command line, so it does not appear in the process list or the unit's properties. A second install started while one runs is refused. If the handover is not possible, the installer warns that it will stop with the session and carries on in place.

### Options and saved choices

| Option | Effect | Saved for updates |
|---|---|---|
| `--unattended PIN=...` | No questions; sets the PIN (4 to 20 letters, digits or hyphens). | no |
| `--owntone=mini\|full\|skip` | Which engine ([The engine choice](#the-engine-choice)); `mini` is the default. | yes |
| `--sdmon[=method]` | Turn on the SD card health check, for a card the tool supports. | yes |
| `--low-power` | Two cores at 700MHz (`maxcpus=2` and `arm_freq=700`), for the smallest boards. Off unless given. | yes |
| `--fetch-autostream` | Clone the repository instead of using the staged release. | no |
| `--update`, `--skip-os-upgrade` | The update mode; the second leaves system packages alone (for test builds). | no |

For the options as a user sees them, see [Advanced operations](../ADVANCED.md).

Where: `autostream_install.sh` (`main`, `run_install`, `bootstrap_phase`, `deploy_phase`, `configure_phase`, `services_phase`, `usage`), `installer/lib/handover.sh`, `installer/lib/`.

## The engine choice

The installer provisions one streaming engine, chosen with `--owntone` and saved for every update. Whichever engine is installed runs as the `owntone` unit and reads the same FIFO; what each one offers is on [Streaming engines](engines.md).

| Mode | What the installer does |
|---|---|
| `mini` (default) | Clones owntone-mini at the tag the release pins and builds it on the board, then enables avahi and the `owntone` unit. A version stamp means an update rebuilds it only when the pinned version changes. Its settings file lives in its own state directory, `/var/lib/owntone-mini/`, and the settings directives are applied to it. |
| `full` | Adds the OwnTone package repository and installs packaged OwnTone. The coordinator then uses it through its JSON API only, as a black box. |
| `skip` | Installs no engine, but still updates the streaming engine's configuration file if one is present. |

Where: `installer/lib/owntone.sh` (`provision_owntone`, `install_owntone_mini_from_source`, `install_packaged_owntone`).

## First boot

<img src="diagrams/install-2.svg" width="760" alt="First boot: the services start and the Wi-Fi watcher checks the network; if the Wi-Fi from the imaging tool works the appliance is online, the owner logs in with the PIN and completes the two first-boot pages, then reaches the home page; if not, the watcher raises the setup hotspot with its captive page, and once the owner joins a home network the appliance comes online">

*Figure 2. The first boot.* The board normally comes up on the Wi-Fi set in the imaging tool; the hotspot is the fallback. Either way the owner finishes setup in a browser, and nothing plays until the two first-boot pages are done.

- **Services start** in the order on [The appliance platform](platform.md#start-order). The update retry finds nothing to do.
- **The watcher adopts the network.** If the board is on the Wi-Fi given in the imaging tool, the watcher keeps that profile as the one it manages and deletes any other saved client profile, once (a marker file in `/var/lib/autostream/` stops it repeating; [detail](../WIFI-WATCHER.md#first-boot-profile-import)).
- **No network: the setup hotspot.** With no usable network the watcher raises the hotspot for the `first_run` purpose, which has no deadline. A phone that joins gets the captive setup page, served by the watcher, where the owner picks the home network.
- **Log in.** The owner opens the appliance in a browser and logs in with the PIN set at install, if one was set ([Security](security.md#the-login-and-the-pin)).
- **First-boot pages.** Until setup is done, the coordinator sends every page to the first-boot screens and refuses other writes as unconfigured. The first page picks the default speaker (`/first-boot/owntone`); the second picks the input device and the defaults (`/first-boot/appliance`). Finish marks setup complete, and from then on the home page is shown.

Setup counts as complete when the settings name a FIFO path, a valid capture device for input 1 (unless input 1 is turned off) and a default speaker, and the first-boot marker, where there is one, says it was finished (an older install with no marker counts as finished).

For how this looks to a user, see [Getting started](../GETTING-STARTED.md).

Where: `core/autostream_commissioning.py`, `core/webui/browser/first_boot.py`, `platform/wifi_watcher.py`, `platform/wifi_policy.py`.

## Installing a dial

A dial is installed the same way, from `dial_bootstrap.sh`, which prepares the same root-only staging area, fetches the latest release and runs `autostream_dial_install.sh`. One installer covers every kind of dial: the panel is a display profile chosen later from the appliance, not a different install. `--hd` adds the HD dial's kiosk ([Dial screens](dial-screens.md)).

| Phase | Percent | What it does |
|---|---|---|
| prepare | 5 | OS and board checks; on an update, bring the account, directories and permissions to the current layout. A fresh install records the Wi-Fi profile. |
| packages | 10 | System upgrade, the offline-recovery tools (fcgiwrap, zip, iw), Pillow and fonts for the display, GPIO and display hardware packages, and for `--hd` the boot splash and the kiosk's packages (`cog` and GLES); `sdmon`. |
| python | 45 | The virtualenv. |
| files | 70 | The code tree, the control tool, the admin helper, the avahi template, images, the offline pages and CGIs (with the recovery nonce CGI, its shared library and the page's SHA-256 script). |
| configure | 80 | The SPI group and buffer size, the PWM backlight overlay, the HD boot settings, the splash, cloud-init, Wi-Fi power saving, memory tuning, the power key. |
| then |  | The unit files; enables `autostream_dial`, its Wi-Fi watcher, the update recovery unit, the storage guard timer and the SD health boot check (the update timer is opt-in); the nginx site and the shared `autostream-common.conf`, the dnsmasq template, sudoers, logrotate, journald, coredump and swap limits; the install state. |
| staged, reboot | 92, 96 | Update only: write the swap hand-off and reboot ([The updater](updates.md#the-boot-time-swap)). |

A fresh install ends by restarting the dial service and offering a reboot. If no Wi-Fi was recorded, the dial comes up with its own setup hotspot; once it is on the network, the dial is set up from an appliance's WebUI. Run again over an installed dial, the installer is a reinstall that keeps the dial's name, PIN, settings and display profile; `--hd` over an SPI dial turns it into an HD dial.

For building and installing a dial, see [the dial build guide](../dial/BUILD-GUIDE.md) and [dial getting started](../dial/GETTING-STARTED.md).

Where: `dial_bootstrap.sh`, `autostream_dial_install.sh`, `installer/dial/helpers.sh`.

## Uninstalling

The supported way back is to re-image the card. The uninstall scripts remove the application but are not a full system rollback; see [Uninstalling](../UNINSTALL.md).

## Rules that bind it

| Rule | Why |
|---|---|
| The installer runs from the root-only staging area, for an install as for an update. | What root runs is never in a place the service account can change. |
| One script for install and update; every step can be run again. | An updated board matches a fresh one, and a failed run can be repeated. |
| Native parts are built on the board at pinned versions; Python packages are installed from a hash-checked lock (pip itself is upgraded first, and the venv also sees a few apt-installed modules). | A release names exactly what it runs. |
| Long installs hand over to a system service. | A dropped SSH session must not leave a half-built board. |
