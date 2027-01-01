# The updater

How a running appliance or dial moves to a new release, how settings change between releases, and what happens when an update fails.

## What the updater does

An update fetches the latest release from GitHub, unpacks it into a directory only root can use, and runs that release's own installer with `--update`. The installer is the same script that built the board ([Installing and first boot](install.md)), so an update converges the board on exactly what a fresh install of the new release would give, keeping the choices saved at install time.

Appliances and dials share the staging area, the status file and the offline "updating" page, but they finish differently:

- **An appliance installs in place.** The installer stops the services, writes the new release over `/opt/autostream`, restarts the services and reboots. If a reset interrupts it, the next boot runs it again, up to three retries (four runs in all). There is no rollback.
- **A dial stages, swaps, verifies and rolls back.** Its installer builds the new release beside the live one without touching it, the dial reboots, and an early boot step swaps the new tree in, checks the dial service comes up with the new version, and restores the old tree if it does not.

Where: `supervisor/autostream_updater`, `supervisor/autostream_update_support.py`, `supervisor/autostream_update_retry`, `supervisor/autostream_dial_updater`, `autostream_install.sh`, `autostream_dial_install.sh`, `installer/lib/update_state.sh`.

## What starts an update

| Trigger | Path | Notes |
|---|---|---|
| The WebUI's update button | `POST /api/update/apply`, behind the login; the coordinator runs `sudo -n autostream_updater apply` | The updater is reached by its own sudoers rule, not through the admin helper. The rule allows exactly `check` and `apply`, with no other argument, so the service account cannot pass `--auto` or anything else. A check (`/api/update/check`) runs `autostream_updater check` the same way. |
| The weekly timer | `autostream_updater.timer`, Monday 03:00 plus up to 30 minutes, runs `apply --auto` | Off by default; the Setup page turns it on through the admin helper. An automatic run does nothing unless automatic updates are on in the settings and nothing is playing (the session flag in `/run/autostream-pipes/`). |
| The boot-time retry | `autostream_update_retry.service`, before the monitor | Only for an update that a reset or power loss interrupted ([The boot-time retry](#the-boot-time-retry)). |
| A dial's update | The appliance's dial page proxies to the dial's `POST /update`; the dial runs `sudo autostream_admin run-updater`, which starts `autostream_dial_updater apply` in a transient unit. Or the dial's own weekly timer, Monday 03:30, opt-in. | The dial PIN is needed when one is set ([A dial update](#a-dial-update)). |

The updater refuses to start while the setup hotspot is up, or while another update's installer unit is running.

For how this looks to a user, see [System maintenance](../SYSTEM-MAINTENANCE.md) and, for dials, [Dial system maintenance](../dial/SYSTEM-MAINTENANCE.md).

Where: `core/webui/system/updates.py`, `core/webui/routes.py`, `system/sudoers/autostream_updater`, `system/sudoers/autostream_admin`, `system/sudoers/autostream_dial`, `system/systemd/autostream_updater.timer`, `core/webui/dial/management.py`, `dial/dial_http_server.py`.

## An appliance update

### From the button to the reboot

<img src="diagrams/updates-1.svg" width="760" alt="Update sequence: the browser asks autostream to apply; autostream saves any unsaved settings, answers accepted at once and runs the updater by sudo on a background thread; the updater, running as root, looks up the latest release on GitHub, downloads it, stages it in the root-only area and starts the installer in a transient unit, and its exit status is only logged; the installer creates the updating flag so nginx shows the updating page, the browser polls the status through a CGI and the admin helper, and the installer reboots the appliance through the admin helper">

*Figure 1. An appliance update, from the button to the reboot.* Amber dashed lines go to GitHub over HTTPS; the heads in the green root zones run as root. Messages 1, 2 and 10 pass through nginx, which proxies them; message 9 is a flag file nginx reads, not a request. The installer runs in its own transient unit, outside the coordinator's control group, so stopping the coordinator does not stop the update. Line meanings are in the [legend](README.md#legend).

- **Ask.** The browser posts to `/api/update/apply`. The coordinator checks the login and first saves any unsaved settings (if it cannot, it refuses the update). It answers "accepted" at once and runs the updater by sudo on a background thread, with a 180-second limit.
- **Apply.** `autostream_updater apply` writes "in progress" to the status file, so a stale result is never shown while it works.
- **Look up.** One GitHub API call finds the latest release on the configured channel. If it is not newer than the installed release, the updater says "Already up to date" and stops.
- **Download.** It takes the update lock (`/run/autostream-update.lock`) and downloads the release tarball over HTTPS. The download address is built from the release tag (checked as a version first), never taken from the API reply, and a redirect is followed only to HTTPS on GitHub's API or download host, at most five times. There is no checksum or signature check: the release is trusted because it comes from GitHub over HTTPS.
- **Stage.** It unpacks the tarball into `/var/lib/autostream-update/staging/` ([Root-only staging](#root-only-staging)) and writes the in-progress marker beside it. On a best-effort basis it then stops playback and frees the monitor's repeat buffer, so the install has the memory; it also tries the monitor's socket at its old `/tmp` path, because the monitor still running may belong to a release that put it there.
- **Hand over.** It starts `autostream_install.sh --update` from the staging directory in a transient unit, `autostream-update-<time>-<pid>`, under the same lock.
- **Reply.** The coordinator has already answered "accepted", and the browser has gone to the updating page; the updater's exit and the staged tag are only logged.
- **Hold the pages.** The installer creates `/run/autostream-flags/autostream-updating`, and also `/tmp/autostream-updating` (the nginx site still loaded may belong to a release that looks there; a new site never reads it), then checks that nginx now answers with the updating page before it changes anything. It removes both when it exits. From here every proxied route shows `/offline/updating`.
- **Install.** It stops the watchdog if it watches memory (the shipped settings do not, so it normally keeps running), stops and records the monitor, Bluetooth, engine, vibra-mini and the coordinator, upgrades the system packages and waits for the network, then runs the same deploy, configure and services steps as a fresh install. The Wi-Fi watcher, nginx, NetworkManager and ssh are left running, so the appliance stays reachable.
- **Report.** The updating page polls `/offline/update-status`, a CGI that reads the status through the admin helper's `update-status` verb, so progress shows even with the coordinator stopped.
- **Finish.** On success the installer writes "success" at 100 percent, removes the staged release, and asks the admin helper for a reboot three seconds later.

Where: `supervisor/autostream_updater` (`cmd_apply`), `supervisor/autostream_update_support.py` (`stage_release`, `schedule_locked_installer`), `autostream_install.sh` (`run_update`, `engage_update_page`, `stop_services_for_update`), `nginx/cgi/update-status.cgi`.

### Root-only staging

The service account owns `/var/lib/autostream/`, so anything kept there could be replaced by it between the download and the moment root runs it. Everything an update runs, and everything it trusts after a reboot, is therefore kept in `/var/lib/autostream-update/`.

| Path | Owner and mode | Holds | Who can read it |
|---|---|---|---|
| `/var/lib/autostream-update/` | `root:root`, 0700 | `staging/` with the release, the `update-in-progress` marker, the retry count and the list of services the installer stopped. On a dial also the backup of the old release and the swap hand-off file. If low power mode is used, a note of the boot settings it replaced, for the uninstaller. The release and the list are removed once an update has succeeded. | root only |
| `/var/lib/autostream/update-result.env` | root-written, 0600 on an appliance ([Status and states](#status-and-states)) | The progress and last result of an update. | The WebUI and the setup pages, through the admin helper |
| `/var/lib/autostream/install-state.env` | root-written, 0644 | The installed version and the choices saved for the next update. | The WebUI, the storage guard and the SD card health check |

- **Exactly root's.** The directory must be a real directory, owned by root, mode 0700. The bootstrap and the installers remove anything else there (a link, a file, the wrong owner or mode) and make it again; the updater and the boot retry refuse to use it, and create it only when it is absent.
- **Safe unpacking.** The tarball is unpacked with Python's tar data filter, so no entry can escape the staging directory, be absolute, or be a device or other special file.
- **The status file is not trusted.** `update-result.env` sits in the service account's directory, so it only says an update may have been interrupted. What runs is always chosen from the root-only area.
- **Saved choices are checked.** The installer checks each value it reads from `install-state.env`, and always installs into `/opt/autostream`.
- **The marker bounds the retry.** The boot-time retry acts only while `update-in-progress` is there; otherwise it marks the update failed and leaves the appliance as it was. The record is removed as soon as the update has a final result.
- **Upgrading from an earlier release.** An appliance updated from a release that staged elsewhere has its staged release copied across by that one update, and the old copy is removed once the update has succeeded.

### Status and states

Progress is one small file, `/var/lib/autostream/update-result.env`, which the installer writes root-only (0600); the WebUI and the offline page both read it through the admin helper's `update-status` verb. It holds `STATUS` (`in_progress`, `success` or `failure`), `MESSAGE`, `PERCENT_COMPLETE` and `LAST_RUN_AT`. The installer also tracks `CURRENT_PHASE`, so a failure says where it stopped.

<img src="diagrams/updates-2.svg" width="660" alt="Appliance update states: idle, staging, installing, then success and a reboot back to idle; staging goes straight to success when the release is already up to date; a failed lookup or staging, or a failed install step, leads to failed, which restores the services; a reset during installing leads to a retry at boot, up to three retries, after which the update is marked failed">

*Figure 2. The appliance update's states, as the status file shows them.* Staging and Installing both write in_progress; the percentage tells them apart. Only an update left in_progress across a reboot is retried: a failure the installer catches itself is final, and the owner starts the next attempt. A new apply starts from Failed just as from Idle. When the release is not newer, the updater writes success at 100 percent without staging; a failed lookup, or no release found, writes failure at 0.

| Installer phase | Percent | What it does |
|---|---|---|
| preflight, update page | 0 | Prepare the staging area, write "in progress", raise the updating page. |
| stopping services | 8 | Stop the monitor, Bluetooth, the streaming engine, vibra-mini and the coordinator, and record which were running. |
| system upgrade | 20 to 22 | `apt-get upgrade` (skipped with `--skip-os-upgrade`), then wait for the network. |
| sdmon, deploy | 38 to 57 | Copy the code, build the monitor and vibra-mini, update the Python packages. |
| configure | 62 to 78 | sudoers, [settings directives](#settings-between-releases), the streaming engine, nginx and the system files. |
| services, state save, sdmon probe | 80 to 95 | Install and enable the units, restart the services, save the install choices. |
| complete | 100 | Write "success", remove the staged release, schedule the reboot. |

### The boot-time retry

A hardware watchdog reset or a power cut can stop an update part way. `autostream_update_retry` runs once at every boot, before the monitor and the Wi-Fi watcher, and acts only when all of these hold:

- the status file says `in_progress` and its time is before this boot;
- `/var/lib/autostream-update/` passes the root-only check and holds root's in-progress marker;
- the staged release's installer is there and executable;
- fewer than three retries have been made (`MAX_RETRIES = 3`, so four runs in all).

It then raises the updating flag (both copies, as the installer does, and clears them on each of its failure paths), adds one to the retry count in the staging directory, writes "Retrying update (attempt N of 3)" and starts the installer again in a transient unit, exactly as the updater does. When the cap is reached, or the staged files are missing or fail the check, it marks the update failed and the appliance carries on with what it has.

### When an update fails

A step that fails runs the installer's error trap: it writes `failure` with the phase it stopped in ("Failed at configure stage"), restarts whatever services it had stopped, and does not reboot. The updating flag is removed when the installer exits, so the WebUI comes back with the result.

**Limit:** an appliance has no rollback. The installer writes the new release over `/opt/autostream`, so a failure part way leaves the old services running over a partly changed tree until the next successful update. The installer is written to be run again safely, and a later update converges the board.

Where: `supervisor/autostream_update_retry`, `autostream_install.sh` (`on_error`, `restore_stopped_services`), `installer/lib/update_state.sh`.

## Settings between releases

A release that needs a settings change (a new default, a renamed key, a one-shot migration) ships it as data in `installer/settings-directives.json`, applied during the configure phase of every install and update, after the services are stopped and before the streaming engine starts again. One of the shipped directives writes the streaming engine's `trusted_networks` as `localhost` every time, so its JSON API answers only the appliance itself ([Security](security.md#the-players-control-api)). A bad directive stops the update rather than writing a broken file. A separate migration step, `tools/autostream_migrate.py`, keeps the settings layout current.

The modes and the manifest format: [Settings-Apply](../SETTINGS-APPLY.md).

Where: `installer/settings-directives.json`, `tools/autostream_settings_apply.py`, `tools/autostream_migrate.py`, `autostream_install.sh` (`configure_phase`).

## A dial update

A dial's update starts the same way: `autostream_dial_updater apply` stages the latest release in the dial's own `/var/lib/autostream-update/` and starts `autostream_dial_install.sh --update` in a transient unit under `/run/autostream-dial-update.lock`. From there it differs.

<img src="diagrams/updates-3.svg" width="760" alt="Two lanes compared: the appliance stages the release, installs it in place over the live tree, restarts and reboots, retries an interrupted run at boot and has no rollback; the dial stages the release, builds the new tree beside the live one, reboots, swaps the new tree in at boot before its services start, then verifies it and rolls back on failure">

*Figure 3. Where the dial's update differs.* The appliance writes over its live tree and can only try again; the dial never touches its live tree while running, so it can always go back. A dial run interrupted before the swap is retried at boot, up to three retries (four runs in all), the same scheme as the appliance; a rollback is never retried.

### The boot-time swap

The dial's installer stages without touching anything that runs: the new code in `/opt/autostream/.next` with a manifest of every file and its owner and mode, a versioned virtualenv `venv.<tag>` beside the live one, and a backup of every file the installer owns in `update-prev/` in the root-only area. It writes the hand-off file `update-swap.env` there too and reboots cleanly. At the next boot, `autostream_dial_update_recover.service` runs `autostream_dial_updater boot` before the dial service, its Wi-Fi watcher, its updater and nginx, with no default dependencies, so nothing has the old tree open.

| Swap phase | Meaning | What the boot step does |
|---|---|---|
| `staged` | Written by the installer | Swaps the new tree and virtualenv in, then schedules `verify`. |
| `swapped` | The swap is complete; verify is scheduled | If found at boot, the verdict never came: roll back. |
| `verifying` | The health check is running | If found at boot: roll back. |
| `rollback` | A rollback has started | Finish it. |
| `done` | The check passed | Clean up only. |

- **Verify.** The dial service must be active, with no restarts, and answer with the expected version. A pass records success and removes the backup; a fail rolls back.
- **Roll back.** Restore the previous tree, virtualenv and owned files, record the failure with `ROLLED_BACK=1`, and reboot. A rollback is never retried.
- **Repeatable.** A power cut at any point leaves a phase the next boot completes or reverts.
- **Checked.** Values read back from the swap file are checked first (a virtualenv is a plain name beside the code tree, a tag is a version) and the backup is restored only to paths the installer owns. If anything does not check out, the dial keeps the release it has and shows the update as not applied.
- **From an earlier release.** The dial copies the downloaded release into the root-only area at the start of that one update, so that a power cut part-way is still retried, and removes the old copies in `/var/lib/autostream` once the update has an outcome. After a rollback that folder holds nothing the earlier release could mistake for an update in progress.
- **Status.** The same `update-result.env` as the appliance, root-owned 0644 so the dial can read it, with extra keys: the phase, the tag and previous tag, the attempt and `MAX_ATTEMPTS = 4` (the first run and three retries), and whether it rolled back. The dial's screen and the appliance's dial page both show it.

Where: `supervisor/autostream_dial_updater`, `autostream_dial_install.sh` (`write_update_swap`, `schedule_update_reboot`), `installer/dial/helpers.sh`, `system/systemd/autostream_dial_update_recover.service`, `system/systemd/autostream_dial_updater.service`, `dial/dial_update.py`, `dial/dial_update_watch.py`.

## Channels and versions

- **Two channels.** `stable` asks GitHub for the latest release; `dev` also reads the list of releases and takes the highest version, pre-releases included. Any other value is read as `stable`. The channel is a setting on the appliance and on each dial.
- **Version order.** Tags are compared as versions, with a final release above any pre-release of the same number (alpha below beta below rc).
- **Every device on the same release.** Before 1.0 the protocol may change from one release to the next, and every appliance and dial must be on the same release ([Keeping everything on the same release](../SYSTEM-MAINTENANCE.md#keeping-everything-on-the-same-release)). Appliances and dials announce their protocol number, and one that is behind is shown as needing an update rather than half-working ([Lasting decisions](decisions.md#architecture), [Client protocol](../CLIENT-PROTOCOL.md)).
- **Pinned parts.** A release pins the streaming engine and vibra-mini versions it builds. An update rebuilds them only when the installed version differs from the pin.


Where: `supervisor/autostream_update_support.py` (`_github_latest_release`, `_version_key`), `installer/lib/owntone.sh`, `installer/lib/vibra.sh`.

## Rules that bind it

| Rule | Why |
|---|---|
| What root runs comes only from the root-only staging area. | The service account owns `/var/lib/autostream/` and could replace anything there. |
| An update is a re-run of the installer, not a separate code path. | One way to build a board; an updated board matches a fresh install. |
| Settings change by directives shipped in the release, never by hand-written upgrade code. | The change is data that can be read, checked and limited to upgrades from older releases. |
| No automatic update while playing. | An update stops the audio parts and frees the repeat buffer. |

Every device runs the same release ([Lasting decisions](decisions.md#architecture)). Root and sudo in general are on [Security](security.md#root-and-the-service-account); where the files live is on [The appliance platform](platform.md#filesystem-layout).
