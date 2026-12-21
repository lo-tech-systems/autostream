#!/usr/bin/env bash
#
# autostream_install.sh
#
# Deployment script for autostream on Raspberry Pi OS Lite (Trixie).
# This installer is intentionally defensive and verbose.
#
# Copyright (c) 2025-2026 Lo-tech Systems Limited. All rights reserved.
# www.lo-tech.co.uk/autostream • GitHub.com/lo-tech-systems/autostream
#
# IMPORTANT
# - This script is for Raspberry Pi OS (Trixie) ONLY.
# - Run this on a dedicated Raspberry Pi that will be a single-purpose autostream device.
# - It will install packages, enable services, and modify system configuration.
#
# Modes:
#   (default)  First-time installation.
#   --update   Update an existing installation, reusing prior install choices.
#              This must be the only flag passed, except that --low-power
#              may accompany it.
#
# Options:
# --unattended PIN=1234
#   Skips Continue Y/N prompt and sets the PIN to the value specified.
#   Falls back to attended mode if PIN is not specified.
#
# --sdmon=[auto|sandisk|adata|transcend|micron|swissbit|2step|innodisk]
#   Enable the daily SD card health check with the specified query method.
#   The sdmon tool and its systemd units are always installed; this flag
#   probes the card as the very last step of the install, and the timer is
#   enabled only if that probe succeeds. The choice is saved and preserved
#   by --update.
#   IMPORTANT: Enable only for supported cards, generally industrial-grade
#              cards from the listed manufacturers. Querying a consumer-grade
#              card can take it offline until the next power cycle.
#
# --low-power
#   Limit the appliance to two cores at 700 MHz, for low-power boards such as a
#   Pi Zero 2 W: maxcpus=2 on the kernel command line, and arm_freq=700,
#   arm_boost=0 and force_turbo=0 under [all] in config.txt. Off unless given.
#   Takes effect at the next reboot. The choice is saved and re-applied by
#   --update; without the flag an update leaves any such settings as they are.
#   The uninstaller removes exactly these settings if this flag was used.
#
# --fetch-autostream
#   Clone or update the Autostream repository from GitHub.
#
# --help, -h
#   Show usage information and exit.
#
# --owntone=[mini|full|skip]
#   Select how OwnTone should be provisioned:
#     mini (default): build and install OwnTone from the lo-tech-systems source
#                     repository without modifying /etc/owntone.conf
#     full: install packaged OwnTone from the public repository
#     skip: do not install or build OwnTone; only reuse an existing installation
#           and update /etc/owntone.conf when present
#
# The Bluetooth input subsystem (bluez, bluez-alsa-utils, snd-aloop config,
# and the autostream_bluetooth service) is always installed, letting the
# appliance pair with a Bluetooth (A2DP) turntable and present it as an
# ordinary capture device. The service is installed disabled; enabling it
# (and, separately, the onboard Bluetooth radio, which stays disabled by
# default) is a later, opt-in runtime action and is not part of installation.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.

set -Eeuo pipefail
IFS=$'\n\t'

#############################################
# Source libraries
#############################################
INSTALLER_LIB="$(cd "$(dirname "$0")/installer/lib" && pwd)"
# shellcheck source=installer/lib/helpers.sh
source "${INSTALLER_LIB}/helpers.sh"
# shellcheck source=installer/lib/apt.sh
source "${INSTALLER_LIB}/apt.sh"
# shellcheck source=installer/lib/sudoers.sh
source "${INSTALLER_LIB}/sudoers.sh"
# shellcheck source=installer/lib/swap.sh
source "${INSTALLER_LIB}/swap.sh"
# shellcheck source=installer/lib/state_files.sh
source "${INSTALLER_LIB}/state_files.sh"
# shellcheck source=installer/lib/update_state.sh
source "${INSTALLER_LIB}/update_state.sh"
# shellcheck source=installer/lib/system_tuning.sh
source "${INSTALLER_LIB}/system_tuning.sh"
# shellcheck source=installer/lib/owntone.sh
source "${INSTALLER_LIB}/owntone.sh"
# shellcheck source=installer/lib/vibra.sh
source "${INSTALLER_LIB}/vibra.sh"
# shellcheck source=installer/lib/hardware.sh
source "${INSTALLER_LIB}/hardware.sh"
# shellcheck source=installer/lib/bluetooth.sh
source "${INSTALLER_LIB}/bluetooth.sh"
# shellcheck source=installer/lib/handover.sh
source "${INSTALLER_LIB}/handover.sh"
# shellcheck source=installer/lib/deploy_manifest.sh
source "${INSTALLER_LIB}/deploy_manifest.sh"

#############################################
# Globals
#############################################
SCRIPT_NAME="$(basename "${0}")"
ORIG_USER="${SUDO_USER:-$(id -un)}"
ORIG_HOME="$(getent passwd "${ORIG_USER}" | cut -d: -f6)"

AUTOSTREAM_DIR="$(cd "$(dirname "$0")" && pwd)"

INSTALL_DIR="/opt/autostream"
APP_LOG_DIR="/var/log/autostream"

# The install log is always here, whoever starts the installer and however
# (from a terminal, as a system service, by the updater), so it is in the
# support log bundle and rotated.
LOGFILE="${APP_LOG_DIR}/autostream_install.log"
STAMP_DIR="/var/lib/autostream"          # root-only stamp/admin area
UPDATE_STATE_DIR="/var/lib/autostream-update"   # root-only: what an update executes and trusts
LIBEXEC_DIR="/usr/local/libexec/autostream"

STATE_FILE="${STAMP_DIR}/install-state.env"
UPDATE_RESULT_FILE="${STAMP_DIR}/update-result.env"
UPDATING_FLAG_FILE="/tmp/autostream-updating"
# Kept where only root can write: restore_stopped_services starts what it names.
STOPPED_SERVICES_FILE="${UPDATE_STATE_DIR}/update-stopped-services.env"
# Written by the updater when it stages a release; cleared by the first final
# result, so the boot-time retry only ever acts on an update still in flight.
UPDATE_IN_PROGRESS_FILE="${UPDATE_STATE_DIR}/update-in-progress"
SWAPPINESS_SYSCTL_CONF="/etc/sysctl.d/90-autostream-swappiness.conf"

PIN_REGEX='^[A-Za-z0-9-]{4,20}$'

# Installer flags — defaults; overridden by saved state then CLI args
INSTALL_MODE="install"           # install | update
UNATTENDED=0
PIN_VALUE=""
SDMON_METHOD=""
# SDMON_CHECK and its three companions are owned by the autostream_sdcardhealth
# wrapper, not by this installer; these globals only carry forward whatever the
# wrapper last recorded (see load_state/save_state below) so an install/update
# never clobbers them. SDMON_CHECK defaults to "none" (no probe has ever run).
SDMON_CHECK="none"
SDMON_CHECK_SERIAL=""
SDMON_CHECK_AT=""
SDMON_CHECK_REASON=""
# Set for the remainder of this run when --sdmon was passed on the command
# line, so save_state knows to mark the check pending for the probe that
# run_install/run_update perform as their last step.
SDMON_FLAG_THIS_RUN=0
# Upstream sdmon commit the installer builds; the built version is recorded
# in ${STAMP_DIR}/sdmon-version so an update rebuilds only when this changes.
SDMON_GIT_REF="8a70aed673f4b319972b3a2cfac043e3b171653a"
FETCH_AUTOSTREAM=0
OWNTONE_MODE="mini"
# Low power mode (--low-power): two cores at 700 MHz. Off unless asked for; the
# choice is saved in install-state.env and re-applied by --update. LOW_POWER_
# REQUESTED is set when the flag was given on this run, so the saved value
# cannot override it.
LOW_POWER=0
LOW_POWER_REQUESTED=0
SKIP_OS_UPGRADE=0
PROMPT_REBOOT_ON_EXIT=0
# Set once the confirmation, the OS check and the PIN have been settled with
# the person at the terminal, so a run that has no terminal does not ask them
# again. HANDED_OVER is set in the system service a login session handed the
# install to (see installer/lib/handover.sh); the reboot question is then the
# terminal side's.
PROMPTS_DONE=0
HANDED_OVER="${AUTOSTREAM_HANDED_OVER:-0}"
if [[ "${HANDED_OVER}" == "1" ]]; then PROMPTS_DONE=1; fi
CURRENT_PHASE=""
UPDATE_RUN_AT=""

#############################################
# Usage
#############################################
usage() {
  cat <<EOF
Usage: sudo ./${SCRIPT_NAME} [--unattended PIN=1234] [--sdmon[=<method>]] [--owntone=<mini|full|skip>] [--low-power] [--fetch-autostream]
       sudo ./${SCRIPT_NAME} --update [--low-power] [--skip-os-upgrade]

Modes:
  (default)               First-time install.
  --update                Update an existing installation using the choices
                          saved in ${STATE_FILE}. This must be the only flag,
                          except that --low-power and --skip-os-upgrade may
                          accompany it.

Options:
  --unattended PIN=1234   Run non-interactively and set the PIN.
                          If PIN is omitted/invalid, falls back to attended mode.

  --sdmon[=<method>]      Enable sdmon (SD Card Monitoring); bare --sdmon uses auto.
                          auto | sandisk | adata | transcend | micron | swissbit | 2step

  --owntone=MODE          OwnTone provisioning mode:
                          mini = build/install lo-tech OwnTone from source (default)
                                 without editing /etc/owntone.conf
                          full = install packaged OwnTone
                          skip = do not install/build OwnTone, but update /etc/owntone.conf when present

  --low-power             Limit the appliance to two cores at 700 MHz, for low-power
                          boards such as a Zero 2 W (maxcpus=2 in cmdline.txt;
                          arm_freq=700, arm_boost=0, force_turbo=0 in config.txt).
                          Off unless given. Takes effect after a reboot. Saved,
                          and re-applied by --update.

  --skip-os-upgrade       With --update: leave the installed system packages as
                          they are instead of upgrading them. For test builds,
                          where the upgrade costs time and card wear. Not saved.

  --fetch-autostream      Clone/update the autostream GitHub repository.
  --help, -h              Show this help.

Examples:
  sudo ./${SCRIPT_NAME}
  sudo ./${SCRIPT_NAME} --unattended PIN=1234
  sudo ./${SCRIPT_NAME} --unattended PIN=abcd-1234 --sdmon=sandisk
  sudo ./${SCRIPT_NAME} --owntone=full
  sudo ./${SCRIPT_NAME} --update

EOF
}

#############################################
# Argument validation helpers
#############################################
is_valid_sdmon_method() {
  case "$1" in
    auto|sandisk|adata|transcend|micron|swissbit|2step|innodisk) return 0 ;;
    *) return 1 ;;
  esac
}

is_valid_owntone_mode() {
  case "$1" in
    mini|full|skip) return 0 ;;
    *) return 1 ;;
  esac
}

detect_install_version() {
  local raw=""

  # A source fetch installs origin/main rather than the release tarball that
  # launched the installer, so do not record that release's tag. FETCH_AUTOSTREAM
  # persists in install-state.env; restrict this override to fresh installs so a
  # later release update records its actual tag.
  if [[ "${INSTALL_MODE:-install}" == "install" && "${FETCH_AUTOSTREAM:-0}" -eq 1 ]]; then
    raw="test"
  elif [[ -n "${AUTOSTREAM_RELEASE_TAG:-}" ]]; then
    raw="${AUTOSTREAM_RELEASE_TAG}"
  fi

  raw="${raw#refs/tags/}"
  raw="${raw#v}"
  printf '%s\n' "${raw:-unknown}"
}

#############################################
# Argument parsing
#############################################
parse_args() {
  local _unattended_seen=0
  local _update_seen=0
  local _non_update_arg_seen=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --update)
        INSTALL_MODE="update"
        _update_seen=1
        shift
        ;;
      --unattended)
        _non_update_arg_seen=1
        _unattended_seen=1
        UNATTENDED=1
        if [[ $# -ge 2 && "$2" == PIN=* ]]; then
          PIN_VALUE="${2#PIN=}"
          shift 2
        else
          PIN_VALUE=""
          UNATTENDED=0
          shift
        fi
        ;;
      --sdmon)
        _non_update_arg_seen=1
        SDMON_METHOD="auto"
        SDMON_FLAG_THIS_RUN=1
        shift
        ;;
      --sdmon=*)
        _non_update_arg_seen=1
        SDMON_METHOD="${1#--sdmon=}"
        if ! is_valid_sdmon_method "${SDMON_METHOD}"; then
          error "Invalid --sdmon method: ${SDMON_METHOD}"
          usage; exit 2
        fi
        SDMON_FLAG_THIS_RUN=1
        shift
        ;;
      --owntone=*)
        _non_update_arg_seen=1
        OWNTONE_MODE="${1#--owntone=}"
        if ! is_valid_owntone_mode "${OWNTONE_MODE}"; then
          error "Invalid --owntone mode: ${OWNTONE_MODE}"
          usage; exit 2
        fi
        shift
        ;;
      --owntone)
        _non_update_arg_seen=1
        [[ $# -ge 2 ]] || { error "--owntone requires a value"; exit 2; }
        OWNTONE_MODE="$2"
        if ! is_valid_owntone_mode "${OWNTONE_MODE}"; then
          error "Invalid --owntone mode: ${OWNTONE_MODE}"
          usage; exit 2
        fi
        shift 2
        ;;
      --low-power)
        # Allowed beside --update, so an update can switch the mode on.
        LOW_POWER=1
        LOW_POWER_REQUESTED=1
        shift
        ;;
      --skip-os-upgrade)
        # Allowed beside --update; a fresh install always upgrades.
        SKIP_OS_UPGRADE=1
        shift
        ;;
      --fetch-autostream)
        _non_update_arg_seen=1
        FETCH_AUTOSTREAM=1
        shift
        ;;
      --help|-h)
        usage; exit 0
        ;;
      *)
        error "Unknown argument: $1"
        usage; exit 2
        ;;
    esac
  done

  if [[ ${_update_seen} -eq 1 && ${_non_update_arg_seen} -eq 1 ]]; then
    error "--update must be the only flag, except that --low-power and --skip-os-upgrade may accompany it."
    usage
    exit 2
  fi

  # Only validate PIN against UNATTENDED when --unattended was present on this
  # invocation.  If UNATTENDED=1 was loaded from saved state (update mode) but
  # --unattended was not passed this run, we must not clear it.
  if [[ ${_unattended_seen} -eq 1 && ${UNATTENDED} -eq 1 ]]; then
    if [[ -z "${PIN_VALUE}" || ! "${PIN_VALUE}" =~ ${PIN_REGEX} ]]; then
      warn "--unattended supplied but PIN is missing/invalid; falling back to attended mode."
      UNATTENDED=0
      PIN_VALUE=""
    fi
  fi
}

#############################################
# Install state persistence
#############################################
save_state() {
  local release_tag
  release_tag="$(detect_install_version)"
  mkdir -p "${STAMP_DIR}"

  # SDMON_CHECK/_SERIAL/_AT/_REASON are owned by the autostream_sdcardhealth
  # wrapper: it rewrites them in place whenever it runs, outside the
  # installer's control. This heredoc replaces the whole file, so the values
  # written here must be whatever load_state most recently captured from the
  # file on disk (SDMON_CHECK etc. above), not values this installer derived
  # itself -- that is what keeps a save_state call from ever reverting the
  # wrapper's last recorded outcome. A fresh install has no prior file, so
  # the globals stay at their "none"/empty defaults declared above.
  #
  # The one deliberate exception: when --sdmon was passed on this run, the
  # check is forced to "pending" so the probe that install/update run as
  # their last step is not skipped by an update's "already passed" check.
  local sdmon_check="${SDMON_CHECK}"
  if [[ "${SDMON_FLAG_THIS_RUN}" -eq 1 ]]; then
    sdmon_check="pending"
  fi

  # Low power mode is recorded as on once it has been asked for, and stays
  # recorded until the line is cleared by hand: a later run without the flag
  # leaves the settings in the boot files, so the uninstaller must still know
  # to take them back.
  local low_power="${LOW_POWER}" saved_state
  if [[ "${low_power}" != "1" ]]; then
    saved_state="$(read_state_file "${STATE_FILE}" || true)"
    if grep -qE '^LOW_POWER="?1"?[[:space:]]*$' <<< "${saved_state}"; then
      low_power=1
    fi
  fi

  # Written beside the old file and renamed over it: the directory belongs to
  # the service account.
  write_state_file "${STATE_FILE}" 0644 root:root <<EOF
# autostream install state — written by ${SCRIPT_NAME}
# Do not edit manually.
AUTOSTREAM_PRODUCT=autostream
AUTOSTREAM_RELEASE_TAG="${release_tag}"
INSTALL_TIMESTAMP="$(date -Is)"
INSTALL_DIR="${INSTALL_DIR}"
OWNTONE_MODE="${OWNTONE_MODE}"
SDMON_METHOD="${SDMON_METHOD}"
SDMON_CHECK="${sdmon_check}"
SDMON_CHECK_SERIAL="${SDMON_CHECK_SERIAL}"
SDMON_CHECK_AT="${SDMON_CHECK_AT}"
SDMON_CHECK_REASON="${SDMON_CHECK_REASON}"
FETCH_AUTOSTREAM="${FETCH_AUTOSTREAM}"
LOW_POWER="${low_power}"
EOF
  info "Saved install state to ${STATE_FILE}"
}

load_state() {
  # The file is in a directory the service account owns, so it is read without
  # following a link and a link, or anything that is not a regular file, counts
  # as no saved state at all.
  local _state
  local _re_word='^[a-z_]{1,24}$' _re_serial='^[A-Za-z0-9._:-]{0,64}$'
  local _re_when='^[0-9A-Za-z:+.,_ -]{0,40}$' _re_text='^[[:print:]]{0,400}$'
  if ! _state="$(read_state_file "${STATE_FILE}")"; then
    error "No saved install state found at ${STATE_FILE}."
    error "Cannot run --update without a prior installation."
    error "Run without --update to perform a first-time install."
    exit 1
  fi
  info "Loading saved install state from ${STATE_FILE}"

  # Parse KEY=VALUE pairs explicitly rather than using 'source'.
  # 'source' executes the file as shell code; a compromised or malformed
  # state file could run arbitrary commands as root during an update.
  # Only the specific keys required are accepted; all others are ignored.
  #
  # AUTOSTREAM_RELEASE_TAG and INSTALL_DIR are intentionally excluded:
  #   AUTOSTREAM_RELEASE_TAG — exported by the supervisor via --setenv and
  #                            carries the NEW tag; the state file records the
  #                            OLD installed tag and must not overwrite it.
  #   INSTALL_DIR            — always /opt/autostream. The file can be replaced
  #                            by the service account, and root deploys into
  #                            this directory and takes ownership of it.
  #
  # What is accepted is checked against the values the installer itself writes;
  # anything else keeps the default, since each of these ends up in a test,
  # a command line or a file root writes.
  local _key _val _line
  while IFS= read -r _line || [[ -n "${_line}" ]]; do
    # Skip blank lines and comments.
    [[ -n "${_line}" && "${_line}" != \#* ]] || continue
    # Skip lines with no '='.
    [[ "${_line}" == *=* ]] || continue

    _key="${_line%%=*}"
    _val="${_line#*=}"

    # Strip surrounding double or single quotes written by save_state's heredoc.
    if [[ ${#_val} -ge 2 ]]; then
      if [[ "${_val:0:1}" == '"' && "${_val: -1}" == '"' ]]; then
        _val="${_val:1:${#_val}-2}"
      elif [[ "${_val:0:1}" == "'" && "${_val: -1}" == "'" ]]; then
        _val="${_val:1:${#_val}-2}"
      fi
    fi

    case "${_key}" in
      OWNTONE_MODE)
        if is_valid_owntone_mode "${_val}"; then OWNTONE_MODE="${_val}"; fi
        ;;
      SDMON_METHOD)
        if [[ -z "${_val}" ]] || is_valid_sdmon_method "${_val}"; then SDMON_METHOD="${_val}"; fi
        ;;
      SDMON_CHECK)
        if [[ "${_val}" =~ ^[a-z_]{1,24}$ ]]; then SDMON_CHECK="${_val}"; fi
        ;;
      SDMON_CHECK_SERIAL)
        if [[ "${_val}" =~ ^[A-Za-z0-9._:-]{0,64}$ ]]; then SDMON_CHECK_SERIAL="${_val}"; fi
        ;;
      SDMON_CHECK_AT)
        if [[ "${_val}" =~ ^[0-9A-Za-z:+.,_\ -]{0,40}$ ]]; then SDMON_CHECK_AT="${_val}"; fi
        ;;
      SDMON_CHECK_REASON)
        if [[ "${_val}" =~ ^[[:print:]]{0,200}$ && "${_val}" != *[\"\`\$\\]* ]]; then
          SDMON_CHECK_REASON="${_val}"
        fi
        ;;
      FETCH_AUTOSTREAM)
        # Used in arithmetic tests, so anything but 0 or 1 must never reach them.
        if [[ "${_val}" =~ ^[01]$ ]]; then FETCH_AUTOSTREAM="${_val}"; fi
        ;;
      LOW_POWER)
        # A flag given on this run wins; otherwise re-assert what was recorded.
        if [[ "${LOW_POWER_REQUESTED}" -eq 0 ]]; then
          [[ "${_val}" == "1" ]] && LOW_POWER=1 || LOW_POWER=0
        fi
        ;;
    esac
  done <<< "${_state}"

  info "Update mode: using staged release at ${AUTOSTREAM_DIR}"
}

write_update_result() {
  local status="$1"
  local message="$2"
  local percent="${3:-}"
  local run_at="${UPDATE_RUN_AT:-$(date -Is)}"

  mkdir -p "${STAMP_DIR}"
  # Written beside the old file and renamed over it: the directory belongs to
  # the service account, which could have put a link at the name.
  write_state_file "${UPDATE_RESULT_FILE}" 0600 root:root <<EOF
LAST_RUN_AT="${run_at}"
STATUS="${status}"
MESSAGE="${message}"
PERCENT_COMPLETE="${percent}"
EOF
  # A final result ends the window in which the boot-time retry may act.
  case "${status}" in
    success|failure) rm -f -- "${UPDATE_IN_PROGRESS_FILE}" || true ;;
  esac
}

# prepare_update_state_dir: the root-only directory an update stages into and
# keeps its hand-off state in, made on a fresh install and on every update so
# a device that predates it gains it from the update that first needs it.
prepare_update_state_dir() {
  if ! ensure_update_state_dir "${UPDATE_STATE_DIR}"; then
    error "Could not prepare ${UPDATE_STATE_DIR}."
    exit 1
  fi
}

# adopt_older_update_state: an update started by an older release's updater runs
# this installer from the old staging place, inside the directory the service
# account owns. That run cannot be moved or protected, and nothing is copied
# from it: if it is cut short the update is reported as failed and the next one
# stages in the system-only directory. The record that an update is under way
# is written, and the list of stopped services the older installer kept in the
# old place is dropped.
adopt_older_update_state() {
  printf '%s\n' "${AUTOSTREAM_RELEASE_TAG:-unknown}" \
    | write_state_file "${UPDATE_IN_PROGRESS_FILE}" 0600 root:root
  remove_legacy_update_state "${STAMP_DIR}/update-stopped-services.env"
}

# retire_older_update_state: once an update has succeeded nothing reads the old
# staging place, so what an older release's updater left there is removed.
retire_older_update_state() {
  remove_legacy_update_state "${STAMP_DIR}/update-staging"
}

# remove_staged_update: once an update has succeeded, the downloaded release and
# the list of services stopped for it have no further use: no retry follows a
# success. This installer runs from the staged copy; what it has already read,
# and its open script, stay readable until it exits. A failed update keeps both,
# which its retry needs.
remove_staged_update() {
  rm -rf --one-file-system -- "${UPDATE_STATE_DIR}/staging" || true
  rm -f -- "${STOPPED_SERVICES_FILE}" || true
}

update_progress() {
  # Write a progress update only when running in update mode.
  [[ "${INSTALL_MODE}" == "update" ]] || return 0
  write_update_result "in_progress" "$1" "$2"
}

engage_update_page() {
  # Switch the web UI to the nginx-served "updating" holding page before any
  # destructive step runs, and confirm it is actually being served. If the
  # holding page cannot be verified, the update must not proceed: continuing
  # would stop services with no page left to explain why to anyone looking
  # at the appliance's web UI at that moment.
  local attempt code redirect

  install -m 0644 /dev/null "${UPDATING_FLAG_FILE}"

  for attempt in 1 2 3; do
    # curl's -w output carries no trailing newline, so it must be captured
    # with command substitution: read(1) would hit EOF, return nonzero, and
    # abort the whole update via the ERR trap despite a healthy reply.
    local response
    response="$(curl -s -o /dev/null -w '%{http_code} %{redirect_url}' http://localhost/ || true)"
    code="${response%% *}"
    redirect="${response#* }"
    if [[ "${code}" == "302" && "${redirect}" == *"/offline/updating"* ]]; then
      return 0
    fi
    sleep 1
  done

  error "Update page not confirmed at http://localhost/ (last response: ${code:-none} ${redirect:-}); aborting before stopping services."
  rm -f "${UPDATING_FLAG_FILE}"
  return 1
}


#############################################
# Error and exit traps
#############################################
on_error() {
  local exit_code=$?
  local line_no=${BASH_LINENO[0]:-?}
  if [[ "${INSTALL_MODE}" == "update" ]]; then
    if [[ -n "${CURRENT_PHASE}" ]]; then
      write_update_result "failure" "Failed at ${CURRENT_PHASE} stage"
    else
      write_update_result "failure" "Update failed"
    fi
    # A failed update does not reboot, so bring back whatever
    # stop_services_for_update took down; best-effort, after the failure
    # result is written so the retry service still sees the true status.
    restore_stopped_services || true
  fi
  error "Installation failed (exit ${exit_code}) at line ${line_no}."
  open_log_prompt "Check ${LOGFILE} for details."
  exit "${exit_code}"
}
trap on_error ERR

on_exit() {
  local exit_code=$?
  # Remove the nginx redirect flag written by the boot-time retry service and
  # by engage_update_page. This runs on both success and failure paths (trap
  # on EXIT).
  rm -f "${UPDATING_FLAG_FILE}" || true
  # Run from a terminal, say where the log is. Handed over to a service, the
  # process that holds the terminal says it.
  if [[ "${HANDED_OVER:-0}" != "1" ]]; then
    info "Install log: ${LOGFILE}"
  fi
  if [[ ${PROMPT_REBOOT_ON_EXIT} -ne 1 ]]; then
    finish_output_log
    exit "${exit_code}"
  fi
  if [[ ${exit_code} -eq 0 ]]; then
    info "Installer completed successfully."
    if has_tty; then
      echo
      tty_read "Reboot now to complete setup? (Y/N) " rb || true
      case "${rb:-N}" in
        Y|y) info "Rebooting..."; finish_output_log; reboot ;;
        *)   info "Reboot skipped. It's recommended to reboot soon." ;;
      esac
    else
      info "Non-interactive session detected; not prompting for reboot."
      info "Please reboot the device when convenient."
    fi
  fi
  # Last, so everything above is in the log before the process ends.
  finish_output_log
}
trap on_exit EXIT

#############################################
# Preflight checks
#############################################
check_network_manager() {
  if ! command -v nmcli >/dev/null 2>&1; then
    error "nmcli not found. This application requires NetworkManager. Aborting."
    exit 1
  fi
  if ! systemctl is-active --quiet NetworkManager; then
    error "NetworkManager service is not active. Aborting."
    exit 1
  fi
  if ! nmcli -t -f RUNNING general status 2>/dev/null | grep -qx running; then
    error "NetworkManager is installed but not managing networking."
    error "Please disable other network managers (e.g. dhcpcd, ifupdown). Aborting."
    exit 1
  fi
}

# stop_services_for_update: stop the audio-path consumers and the
# coordinator before /opt is overwritten and apt/builds compete for RAM
# during an update. Audio consumers are stopped before the coordinator so
# nothing is left trying to feed a coordinator that is about to disappear.
#
# autostream_wifi_watcher, nginx, NetworkManager and ssh are deliberately
# never touched here: the wifi watcher is the appliance's network recovery
# path and must keep running through the whole update, and the others are
# needed to keep the update page and remote access reachable.
#
# Each unit is stopped only if currently active; a unit that is already
# stopped or not present is skipped silently. Units successfully stopped are
# recorded, one per line, in STOPPED_SERVICES_FILE so restore_stopped_services
# can bring back exactly what was taken down. A failure to stop an individual
# unit is logged and does not abort the update; the reboot at the end of a
# successful update, or restore_stopped_services on the failure path, settles
# service state either way.
STOPPABLE_UNITS=(
  autostream_monitor
  autostream_bluetooth
  owntone
  vibra-mini
  autostream
)

stop_services_for_update() {
  local units=("${STOPPABLE_UNITS[@]}")
  local unit

  install -m 0600 -o root -g root /dev/null "${STOPPED_SERVICES_FILE}"

  # Snapshot the active set BEFORE stopping anything: stopping one unit can
  # propagate to another via unit dependencies (e.g. a coordinator that
  # Requires= a daemon stopped earlier in this loop), and a unit that is
  # already deactivating by the time the loop reaches it would otherwise be
  # skipped, never recorded, and never restored on the failure path.
  # Recording first is safe: restarting a unit that never fully stopped is a
  # no-op for systemctl start.
  local active=()
  for unit in "${units[@]}"; do
    if systemctl is-active --quiet "${unit}"; then
      active+=("${unit}")
      echo "${unit}" >> "${STOPPED_SERVICES_FILE}"
    fi
  done

  for unit in "${active[@]}"; do
    systemctl stop "${unit}" || warn "Failed to stop ${unit} before update; continuing."
  done
}

# restore_stopped_services: used by the update failure path to bring back
# whatever stop_services_for_update took down, in reverse order (coordinator
# first, then the audio consumers). Tolerates a missing or empty state file.
# An individual start failure is logged and does not stop the restore of the
# remaining units. Removes the state file once restore has been attempted.
restore_stopped_services() {
  if [[ ! -f "${STOPPED_SERVICES_FILE}" ]]; then
    return 0
  fi

  # Only a unit this installer stops is started again, whatever the file says.
  local units=() unit known _stoppable
  while IFS= read -r unit || [[ -n "${unit}" ]]; do
    [[ -n "${unit}" ]] || continue
    known=0
    for _stoppable in "${STOPPABLE_UNITS[@]}"; do
      [[ "${unit}" == "${_stoppable}" ]] && known=1
    done
    if [[ "${known}" -eq 1 ]]; then
      units+=("${unit}")
    else
      warn "Ignoring unexpected unit name in ${STOPPED_SERVICES_FILE}."
    fi
  done < "${STOPPED_SERVICES_FILE}"

  local i
  for (( i=${#units[@]}-1; i>=0; i-- )); do
    unit="${units[i]}"
    systemctl start "${unit}" || warn "Failed to restart ${unit} after update failure."
  done

  rm -f "${STOPPED_SERVICES_FILE}"
}

# require_rpi_os_trixie: check the OS release on an install and on an update.
#
# Fresh install (attended, or unattended with a terminal to ask on): warn, and
# let the user continue by typing TRIXIE; with no terminal to ask on, refuse.
#
# Update (run unattended by the built-in updater, with no terminal): warn and
# carry on. It never prompts and never blocks, because an appliance installed
# with the override above must keep updating.
require_rpi_os_trixie() {
  local codename
  codename="$(. /etc/os-release 2>/dev/null && echo "${VERSION_CODENAME:-}")"

  if [[ "${codename}" != "trixie" ]]; then
    warn "Detected VERSION_CODENAME='${codename:-unknown}'."
    warn "This installer is intended ONLY for Raspberry Pi OS (Trixie)."
    warn "Continuing on other OS versions may break the system."

    if [[ "${INSTALL_MODE:-install}" == "update" ]]; then
      warn "Continuing with the update; it is not blocked on this OS."
      return 0
    fi

    if has_tty; then
      echo
      tty_read "Type 'TRIXIE' to continue anyway, or anything else to abort: " confirm || true
      if [[ "${confirm}" != "TRIXIE" ]]; then
        error "Aborting."; exit 1
      fi
    else
      error "Non-interactive session detected; refusing to override OS safety check."
      exit 1
    fi
  fi
}

show_warnings_and_prompt() {
  cat <<EOF

=============================================================================
AUTOSTREAM INSTALLER
=============================================================================
This script will:
- Install OS packages (nginx, watchdog, dnsmasq, build tools, etc.)
- Provision OwnTone according to the selected mode (mini by default)
- Build and install vibra-mini ${VIBRA_VERSION} for optional track identification
- Install the Bluetooth input subsystem (bluez, bluez-alsa-utils), disabled
  until enabled later
- Enable/disable systemd services
- Create system users/groups and modify permissions
- Modify /boot/firmware/config.txt to enable the hardware watchdog and disable Bluetooth
- Configure nginx, logrotate, NetworkManager hooks, and autostream services

WARNING:
- Use ONLY on a dedicated Raspberry Pi running Raspberry Pi OS Lite (Trixie).
- Ideally, run this on a clean image (otherwise, ensure you have a backup).
- Do NOT run on machines containing important data or multi-purpose systems.

A full activity log will be written to /var/log/autostream/autostream_install.log
Note: each run adds to the end of the log.
=============================================================================
EOF

  if has_tty; then
    if [[ ${UNATTENDED} -eq 1 && -n "${PIN_VALUE}" ]]; then
      info "--unattended supplied with PIN; skipping interactive confirmation."
      return 0
    fi
    tty_read "Continue with installation? (Y/N) " ans || true
    case "${ans:-N}" in
      Y|y) info "Continuing..." ;;
      *) error "Aborted by user."; exit 1 ;;
    esac
  else
    if [[ ${UNATTENDED} -eq 1 && -n "${PIN_VALUE}" ]]; then
      info "Non-interactive session; --unattended supplied, continuing."
    else
      error "Non-interactive session detected. Refusing to proceed without a valid unattended PIN."
      error "Re-run with: sudo ./${SCRIPT_NAME} --unattended PIN=<4-20 chars A-Z a-z 0-9 hyphen>"
      exit 1
    fi
  fi
}

#############################################
# PIN management
#############################################
set_pin_file() {
  local pin="$1"
  if [[ -d /boot/firmware ]]; then
    echo "${pin}" > /boot/firmware/pin.txt
    chmod 0644 /boot/firmware/pin.txt || true
    info "Wrote PIN to /boot/firmware/pin.txt"
  elif [[ -d /boot ]]; then
    echo "${pin}" > /boot/pin.txt
    chmod 0644 /boot/pin.txt || true
    info "Wrote PIN to /boot/pin.txt"
  else
    warn "Could not find /boot or /boot/firmware; PIN not saved."
  fi
}

prompt_for_pin() {
  local pin=""

  if ! has_tty; then
    warn "Non-interactive session: cannot prompt for PIN."
    warn "The web UI will be accessible without authentication until a PIN is set."
    warn "To set a PIN, create /boot/firmware/pin.txt (or /boot/pin.txt) containing"
    warn "a 4-20 character string (A-Z a-z 0-9 and hyphens), then restart autostream."
    warn "Or re-run the installer with: sudo ./${SCRIPT_NAME} --unattended PIN=<your-pin>"
    return 0
  fi

  while true; do
    echo
    tty_read "Enter a setup PIN (4-20 chars; A-Z a-z 0-9 and hyphen only, Enter to skip): " pin || true
    if [[ -z "${pin}" ]]; then
      warn "No PIN set. The web UI will be accessible without authentication."
      warn "You can set a PIN later by creating /boot/firmware/pin.txt (or /boot/pin.txt)."
      return 0
    fi
    if [[ "${pin}" =~ ${PIN_REGEX} ]]; then
      break
    fi
    warn "Invalid PIN. Must match: ${PIN_REGEX}"
  done

  set_pin_file "${pin}"
}

handle_pin() {
  # install: prompt or use unattended PIN
  # update:  skip unless --unattended PIN=... explicitly provided on this run
  if [[ "${INSTALL_MODE}" == "update" ]]; then
    if [[ ${UNATTENDED} -eq 1 && -n "${PIN_VALUE}" ]]; then
      info "Update mode: overwriting PIN from --unattended flag"
      set_pin_file "${PIN_VALUE}"
    else
      info "Update mode: skipping PIN prompt (re-run with --unattended PIN=... to change)"
    fi
    return 0
  fi

  if [[ ${UNATTENDED} -eq 1 && -n "${PIN_VALUE}" ]]; then
    info "Unattended mode: setting PIN from command line"
    set_pin_file "${PIN_VALUE}"
  else
    prompt_for_pin
  fi
}

#############################################
# Install phases
#############################################

# ensure_build_deps: build/runtime packages needed by deploy_phase's compiles
# (monitor g++, venv). Idempotent (apt_install skips present packages) and
# called from BOTH bootstrap_phase (fresh install) and run_update: an
# appliance installed before a dependency joined this list must acquire it on
# its next update, or deploy_phase's monitor build fails with missing headers.
ensure_build_deps() {
  # python3-pil: now-playing artwork normalisation (covers are re-encoded to
  # the size receivers reliably display); without it oversized covers are
  # published as-is and may not appear on some receivers.
  #
  # autoconf/automake/libtool/libtool-bin/gettext/gawk/gperf/bison/flex/cmake:
  # the autoreconf/cmake build toolchain owntone.sh and vibra.sh depend on.
  # Those scripts' own apt_install calls only run when a source rebuild is
  # actually triggered -- both have a fast path that skips straight past them
  # on a routine update where the pinned version already reports as running,
  # so a tool added to (or removed from) the box after that fast path was
  # last exercised would go unensured until a rebuild is eventually forced.
  # Listing them here too guarantees them on every install and update
  # regardless of that fast path, at near-zero cost once already present.
  #
  # iw: the 99-wlan-fix NetworkManager dispatcher script turns Wi-Fi power
  # saving off and sets the transmit power with it; the Wi-Fi watcher counts
  # the stations on the setup hotspot with it. Without it neither setting is
  # applied. Ensured on every install and update, like the rest of this list.
  apt_install git build-essential libffi-dev pkg-config fq \
    libasound2-dev libsamplerate0-dev libtwolame-dev libmpg123-dev \
    python3-dev python3-venv python3-pip python3-flask python3-pil \
    autoconf automake libtool libtool-bin gettext gawk gperf bison flex cmake \
    iw
}

# bootstrap_phase: first-time-only setup — users, groups, directories, base packages.
bootstrap_phase() {
  info "=== Phase: bootstrap ==="

  info "Creating directories"
  mkdir -p "${AUTOSTREAM_DIR}" || true
  mkdir -p "${INSTALL_DIR}" "${APP_LOG_DIR}"
  mkdir -p "${STAMP_DIR}"
  prepare_update_state_dir
  mkdir -p /etc/autostream
  mkdir -p "${LIBEXEC_DIR}"

  # Finish any package run an earlier power cut or crash interrupted, or apt
  # refuses everything below.
  recover_interrupted_packages

  info "Updating apt metadata"
  apt_refresh_lists env DEBIAN_FRONTEND=noninteractive

  apt_install curl gpg ca-certificates

  # Note: Flask is installed at system level because autostream_wifi_watcher
  # runs directly via its shebang as a boot/recovery path and must not depend
  # on the application venv being present.
  ensure_build_deps

  apt_install nginx watchdog dnsmasq fcgiwrap avahi-daemon avahi-utils

  apt_install --soft python3-requests

  # Lets autostream follow output changes pushed by an upstream OwnTone; without
  # it autostream polls the player instead.
  apt_install --soft python3-websocket

  # Track identification: Vibra/Shazam daemon build dependencies.
  apt_install libfftw3-dev libcurl4-openssl-dev libjson-c-dev cmake

  # Create user and group before applying ownership — chown fails if the user
  # does not yet exist and set -e aborts the install.
  ensure_group autostream
  ensure_user autostream autostream
  ensure_user_in_group autostream netdev
  ensure_user_in_group autostream audio
  # video group required to allow autostream to query PSU status via vcgencmd
  ensure_user_in_group autostream video

  # Apply directory ownership now that the user exists.
  chown autostream:autostream "${STAMP_DIR}"
  chmod 0750 "${STAMP_DIR}"

  chown autostream:autostream /etc/autostream
  chmod 0755 /etc/autostream

  chown root:root "${LIBEXEC_DIR}"
  chmod 0755 "${LIBEXEC_DIR}"
}

# system_upgrade_phase: refresh installed OS packages during update.
system_upgrade_phase() {
  CURRENT_PHASE="system upgrade"
  info "=== Phase: system upgrade ==="
  write_update_result "in_progress" "Refreshing package lists..." 20
  # An update interrupted inside apt would otherwise fail the same way on every
  # retry; finish the interrupted package run first.
  recover_interrupted_packages
  info "Updating apt metadata"
  apt_refresh_lists env DEBIAN_FRONTEND=noninteractive
  if [[ "${SKIP_OS_UPGRADE:-0}" -eq 1 ]]; then
    # The lists are still refreshed: later steps install packages from them.
    info "Leaving the installed system packages as they are (--skip-os-upgrade)"
    return 0
  fi
  write_update_result "in_progress" "Upgrading system packages (this may take several minutes)..." 22
  info "Upgrading installed system packages"
  network_step env NEEDRESTART_MODE=l DEBIAN_FRONTEND=noninteractive apt-get upgrade -y
  # Upgrading the Wi-Fi authentication service, NetworkManager, firmware or a
  # driver can drop the link for a while. Go on only once it is back, so the
  # log shows where a wait happened.
  info "System packages upgraded; checking the network before going on"
  network_wait || warn "The network is not back yet; each step that needs it will wait for it"
}

# fetch_phase: clone/update the autostream source repo (install only).
fetch_phase() {
  CURRENT_PHASE="fetch"
  info "=== Phase: fetch ==="

  if [[ "${INSTALL_MODE}" == "update" ]]; then
    info "Update mode: skipping autostream GitHub fetch"
    if [[ ! -d "${AUTOSTREAM_DIR}/system" ]]; then
      error "autostream files not found at ${AUTOSTREAM_DIR}."
      error "The update service should provide the application files before running --update."
      exit 1
    fi
    return 0
  fi

  if [[ ${FETCH_AUTOSTREAM} -eq 1 ]]; then
    info "Fetching autostream repository from GitHub"
    git_clone_or_update https://github.com/lo-tech-systems/autostream.git "${AUTOSTREAM_DIR}"
  else
    info "Skipping autostream GitHub fetch (use --fetch-autostream to enable)"
  fi

  if [[ ! -d "${AUTOSTREAM_DIR}/system" ]]; then
    error "autostream files not found at ${AUTOSTREAM_DIR}."
    error "Either pre-populate this directory or re-run with --fetch-autostream."
    exit 1
  fi
}

# sdmon_marker_matches REF: true when the sdmon binary is installed and the
# marker beside the other state names REF. The marker is in the directory the
# service account owns, so it is read without following a link.
sdmon_marker_matches() {
  [[ -x "/usr/local/sbin/sdmon" && "$(read_state_file "${STAMP_DIR}/sdmon-version" || true)" == "$1" ]]
}

# record_sdmon_marker REF: write the marker, replacing whatever is at its name
# (a link included) without following it.
record_sdmon_marker() {
  mkdir -p "${STAMP_DIR}"
  printf '%s\n' "$1" | write_state_file "${STAMP_DIR}/sdmon-version" 0644
}

# sdmon_phase: build and install the sdmon binary (install and update).
# The binary is always present so the health check can be switched on later
# without a build; SDMON_METHOD only decides whether services_phase and
# sdmon_probe_and_enable go on to probe the card and enable the timer.
sdmon_phase() {
  CURRENT_PHASE="sdmon"
  info "=== Phase: sdmon ==="

  if sdmon_marker_matches "${SDMON_GIT_REF}"; then
    info "sdmon binary already at ${SDMON_GIT_REF}"
    return 0
  fi

  update_progress "Installing sdmon..." 38
  info "Building sdmon at ${SDMON_GIT_REF}"
  local tmpdir
  tmpdir="$(mktemp -d)"
  if network_step --host github.com git -c advice.detachedHead=false clone -q https://github.com/Ognian/sdmon.git "${tmpdir}/sdmon" \
     && git -C "${tmpdir}/sdmon" checkout -q "${SDMON_GIT_REF}" \
     && make -s -C "${tmpdir}/sdmon/src"; then
    install -m 0755 "${tmpdir}/sdmon/src/sdmon" "/usr/local/sbin/sdmon"
    record_sdmon_marker "${SDMON_GIT_REF}"
  else
    if [[ -x "/usr/local/sbin/sdmon" ]]; then
      warn "sdmon build failed; keeping the existing binary"
    else
      warn "sdmon build failed and no binary is installed; the health check timer will not be enabled"
      SDMON_METHOD=""
    fi
  fi
  rm -rf "${tmpdir}"
}

# deploy_phase: copy app files, build monitor binary, set up venv (install and update).
deploy_phase() {
  CURRENT_PHASE="deploy"
  info "=== Phase: deploy ==="
  update_progress "Deploying application files..." 40

  info "Deploying autostream files to ${INSTALL_DIR}"
  # Remove stale dependency lockfiles before copying — an old requirements.lock
  # can survive repo upgrades and reinstall packages no longer in the project.
  rm -f "${INSTALL_DIR}/requirements.lock"
  # Remove stray root-level copies of the Bluetooth daemon modules. Their
  # only supported home is ${INSTALL_DIR}/platform (installer/lib/
  # bluetooth.sh); copies at the install root are never on any process's
  # import path but read as live code to anyone inspecting the appliance,
  # and a mixed-version set invites exactly that confusion.
  local bt_mod
  for bt_mod in bluetooth_service.py bluetooth_bluez.py bluetooth_agent.py \
                bluetooth_socket.py bluetooth_pump.py; do
    rm -f "${INSTALL_DIR}/${bt_mod}"
  done
  cp -a "${AUTOSTREAM_DIR}/core/."     "${INSTALL_DIR}/"
  install -m 0755 -o root -g root \
      "${AUTOSTREAM_DIR}/platform/wifi_watcher.py" "${INSTALL_DIR}/autostream_wifi_watcher"
  sed -i 's/\r$//' "${INSTALL_DIR}/autostream_wifi_watcher"
  # wifi_watcher's split sibling modules (imported beside it from /opt/autostream).
  cp    "${AUTOSTREAM_DIR}/platform/wifi_state.py"    "${INSTALL_DIR}/"
  cp    "${AUTOSTREAM_DIR}/platform/wifi_status.py"   "${INSTALL_DIR}/"
  cp    "${AUTOSTREAM_DIR}/platform/wifi_recovery.py" "${INSTALL_DIR}/"
  cp    "${AUTOSTREAM_DIR}/platform/wifi_policy.py"   "${INSTALL_DIR}/"
  cp    "${AUTOSTREAM_DIR}/platform/wifi_mdns.py"     "${INSTALL_DIR}/"
  cp    "${AUTOSTREAM_DIR}/platform/wifi_nm.py"       "${INSTALL_DIR}/"
  cp    "${AUTOSTREAM_DIR}/platform/wifi_hotspot.py"  "${INSTALL_DIR}/"
  cp    "${AUTOSTREAM_DIR}/platform/wifi_config.py"   "${INSTALL_DIR}/"
  cp    "${AUTOSTREAM_DIR}/platform/wifi_activation.py" "${INSTALL_DIR}/"
  cp    "${AUTOSTREAM_DIR}/platform/wifi_adoption.py"  "${INSTALL_DIR}/"
  cp    "${AUTOSTREAM_DIR}/platform/wifi_loop.py"      "${INSTALL_DIR}/"
  cp    "${AUTOSTREAM_DIR}/platform/wifi_linkstats.py" "${INSTALL_DIR}/"
  cp    "${AUTOSTREAM_DIR}/platform/wifi_txpower.py"   "${INSTALL_DIR}/"
  cp    "${AUTOSTREAM_DIR}/platform/wifi_fingerprint.py" "${INSTALL_DIR}/"
  cp    "${AUTOSTREAM_DIR}/platform/wifi_cadence.py"   "${INSTALL_DIR}/"
  # wifi_web.py owns the Flask presentation/HTTP surface; deploy it root-owned
  # 0644 so the recovery web server has a complete, missing-import-free module set.
  install -m 0644 -o root -g root \
      "${AUTOSTREAM_DIR}/platform/wifi_web.py" "${INSTALL_DIR}/wifi_web.py"
  cp -a "${AUTOSTREAM_DIR}/LICENSE" "${INSTALL_DIR}/"
  # Only deploy the bundled hints file when neither the new location nor the old
  # (to-be-migrated) location exists.  This prevents the repo defaults from
  # overwriting a user-customized file that migration will later copy into place.
  if [[ -f "${AUTOSTREAM_DIR}/nowplaying_hints.json" && \
        ! -f /etc/autostream/nowplaying_hints.json && \
        ! -f /opt/autostream/nowplaying_hints.json ]]; then
    install -m 0644 -o root -g root \
        "${AUTOSTREAM_DIR}/nowplaying_hints.json" /etc/autostream/nowplaying_hints.json
  fi

  update_progress "Building autostream_monitor..." 50
  info "Building autostream_monitor"
  mkdir -p "${INSTALL_DIR}/monitor"
  g++ -std=c++17 -O2 \
    -o "${INSTALL_DIR}/monitor/autostream_monitor" \
    "${INSTALL_DIR}/monitor/autostream_monitor.cpp" \
    "${INSTALL_DIR}/monitor/autostream_monitor_dsp.cpp" \
    "${INSTALL_DIR}/monitor/autostream_monitor_io.cpp" \
    "${INSTALL_DIR}/monitor/autostream_monitor_utils.cpp" \
    "${INSTALL_DIR}/monitor/autostream_repeat.cpp" \
    "${INSTALL_DIR}/monitor/autostream_dvr.cpp" \
    "${INSTALL_DIR}/monitor/autostream_fifo_writer.cpp" \
    "${INSTALL_DIR}/monitor/autostream_output_stage.cpp" \
    -lasound -lsamplerate -lpthread -latomic -ltwolame -lmpg123
  chmod 0755 "${INSTALL_DIR}/monitor/autostream_monitor"

  update_progress "Building vibra-mini..." 55
  if [[ "${INSTALL_MODE}" == "install" ]]; then
    install_vibra_from_source
  else
    update_vibra_from_source
  fi

  info "Installing supervisor and helper scripts"
  install_text_linux "${AUTOSTREAM_DIR}/supervisor/autostream_update_support.py"  "${LIBEXEC_DIR}/autostream_update_support.py"  0644 root root
  install_text_linux "${AUTOSTREAM_DIR}/supervisor/autostream_updater"            "${LIBEXEC_DIR}/autostream_updater"            0755 root root
  install_text_linux "${AUTOSTREAM_DIR}/supervisor/autostream_admin"              "${LIBEXEC_DIR}/autostream_admin"              0755 root root
  install_text_linux "${AUTOSTREAM_DIR}/supervisor/autostream_update_retry"       "${LIBEXEC_DIR}/autostream_update_retry"       0755 root root
  install_text_linux "${AUTOSTREAM_DIR}/supervisor/autostream_storage_guard"      "${LIBEXEC_DIR}/autostream_storage_guard"      0755 root root
  install_text_linux "${AUTOSTREAM_DIR}/supervisor/autostream_sdcardhealth"       "${LIBEXEC_DIR}/autostream_sdcardhealth"       0755 root root

  update_progress "Updating Python packages..." 57
  info "Creating/updating Python virtual environment"
  if [[ ! -d "${INSTALL_DIR}/venv" ]]; then
    PIP_CACHE_DIR=/tmp/pip-cache python3 -m venv --system-site-packages "${INSTALL_DIR}/venv"
  fi
  network_step --host pypi.org env PIP_CACHE_DIR=/tmp/pip-cache PIP_ROOT_USER_ACTION=ignore \
    "${INSTALL_DIR}/venv/bin/pip" install -U pip

  if [[ -f "${INSTALL_DIR}/requirements.lock" ]]; then
    info "Installing Python dependencies from requirements.lock (hash-checked)"
    network_step --host pypi.org env PIP_CACHE_DIR=/tmp/pip-cache PIP_ROOT_USER_ACTION=ignore \
      "${INSTALL_DIR}/venv/bin/pip" install --require-hashes -r "${INSTALL_DIR}/requirements.lock"
  else
    warn "requirements.lock not found; installing from requirements.txt (not hash-pinned)"
    network_step --host pypi.org env PIP_CACHE_DIR=/tmp/pip-cache PIP_ROOT_USER_ACTION=ignore \
      "${INSTALL_DIR}/venv/bin/pip" install -r "${INSTALL_DIR}/requirements.txt"
  fi
}

# configure_phase: apply/refresh all managed system configs (install and update).
configure_phase() {
  CURRENT_PHASE="configure"
  info "=== Phase: configure ==="
  update_progress "Applying configuration..." 62

  info "Configuring permissions and policy"
  # Each file is checked as a temporary copy before it replaces the installed
  # one, so a bad file never lands in /etc/sudoers.d; validate_sudoers then
  # checks the whole configuration.
  install_sudoers_file "${AUTOSTREAM_DIR}/system/sudoers/autostream_updater" /etc/sudoers.d/autostream_updater
  install_sudoers_file "${AUTOSTREAM_DIR}/system/sudoers/autostream_admin"   /etc/sudoers.d/autostream_admin
  validate_sudoers

  info "Running config layout migration (idempotent)"
  # Input 3 (Bluetooth) is enabled exactly when the Bluetooth services are.
  local bt_services=off
  if systemctl is-enabled --quiet autostream_bluetooth 2>/dev/null; then
    bt_services=on
  fi
  python3 "${AUTOSTREAM_DIR}/tools/autostream_migrate.py" --bluetooth-services "${bt_services}"

  # owntone-mini keeps its settings in its own state directory; move an old
  # file there before the directives below are applied to it
  if [[ "${OWNTONE_MODE}" == "mini" ]]; then
    provision_owntone_mini_settings_dir
  fi

  update_progress "Applying settings directives..." 70
  info "Applying settings directives"
  python3 "${AUTOSTREAM_DIR}/tools/autostream_settings_apply.py" --manifest "${AUTOSTREAM_DIR}/installer/settings-directives.json"

  remove_legacy_default_nowplaying_hints

  # Must be in place before OwnTone is provisioned and (re)started below, so
  # that the FIFO it watches already exists.
  info "Configuring the audio FIFO runtime directory"
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/tmpfiles.d/autostream.conf" /usr/lib/tmpfiles.d/autostream.conf
  systemd-tmpfiles --create /usr/lib/tmpfiles.d/autostream.conf || warn "Could not create /run/autostream-pipes now; it will be created on next boot"

  provision_owntone "${INSTALL_MODE}"
  update_progress "Configuring system services..." 78

  # nginx
  info "Configuring nginx"
  cp -a "${AUTOSTREAM_DIR}/nginx"  "${INSTALL_DIR}/"
  cp -a "${AUTOSTREAM_DIR}/images" "${INSTALL_DIR}/"
  # Both trees are in place: drop what the previous release shipped and this
  # one does not, then record what this one ships.
  deploy_manifest_prune "${INSTALL_DIR}" "${AUTOSTREAM_DIR}"
  deploy_manifest_write "${INSTALL_DIR}" "${AUTOSTREAM_DIR}"
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/nginx/autostream-nginx.conf"          /etc/nginx/sites-available/autostream-nginx.conf
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/nginx/autostream-nginxd.conf"         /etc/nginx/conf.d/autostream-nginxd.conf
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/nginx/99-autostream-access-log.conf"  /etc/nginx/conf.d/99-autostream-access-log.conf

  if [[ -e /etc/nginx/sites-enabled/default ]]; then
    rm -f /etc/nginx/sites-enabled/default
  fi
  ln -sf /etc/nginx/sites-available/autostream-nginx.conf /etc/nginx/sites-enabled/autostream-nginx.conf
  nginx -t
  systemctl enable nginx

  # journald storage drop-in (fixed appliance bounds; rests at volatile --
  # persistence is coupled to the DIAG log tier, not to install-time configuration)
  mkdir -p /etc/systemd/journald.conf.d
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/journald/99-autostream-storage.conf" \
    /etc/systemd/journald.conf.d/99-autostream-storage.conf
  # Remove any stale DIAG-tier persistent override from a previous build/session so an
  # upgrading box resets to the volatile baseline instead of staying persistent forever.
  rm -f /etc/systemd/journald.conf.d/zz-autostream-diag-persistent.conf
  # Also drop the toggle's success marker so the next set_journald_persistent
  # call re-drives the admin helper instead of trusting pre-upgrade state.
  rm -f /var/lib/autostream/journald-persistent.applied
  # The appliance no longer announces a playing record; remove the one an
  # earlier release left, so an upgraded appliance stops advertising it.
  rm -f /etc/avahi/services/autostream-playing.service
  systemctl restart systemd-journald || warn "systemctl restart systemd-journald failed"

  # systemd-coredump storage bounds: cap how much disk core dumps may use so a
  # crash cannot fill the SD card. Raspberry Pi OS does not include
  # systemd-coredump and this installer does not add it, so the cap has no
  # effect until someone installs the package to investigate a crash. Applied
  # per-dump by systemd-coredump, so no service restart is required.
  mkdir -p /etc/systemd/coredump.conf.d
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/coredump/99-autostream-coredump.conf" \
    /etc/systemd/coredump.conf.d/99-autostream-coredump.conf

  # Swap file limit: rpi-swap sizes the file from RAM, so a 4 GB board would put
  # 2 GB on the SD card. The limit takes effect at the next boot.
  install_swap_limit "${AUTOSTREAM_DIR}/system/rpi-swap/99-autostream-swap.conf"

  # logind drop-in: suppress power-key events so USB enumeration cannot shut down the appliance
  # (installer/lib/system_tuning.sh)
  ignore_power_key "${AUTOSTREAM_DIR}/system"

  # logrotate
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/logrotate/autostream" /etc/logrotate.d/autostream

  # dnsmasq — install the captive-portal config as a root-owned TEMPLATE outside
  # dnsmasq's automatic include directory.  The watcher substitutes the resolved
  # built-in recovery interface into a runtime file under /run/autostream and the
  # dedicated service reads only that runtime file.  Remove the obsolete
  # /etc/dnsmasq.d/ copy so a manually started system dnsmasq cannot read a
  # placeholder-bearing or stale config.
  mkdir -p /usr/local/share/autostream/dnsmasq
  install -m 0644 -o root -g root \
      "${AUTOSTREAM_DIR}/system/dnsmasq/autostream-setup.conf" \
      /usr/local/share/autostream/dnsmasq/autostream-setup.conf
  rm -f /etc/dnsmasq.d/autostream-setup.conf
  systemctl disable dnsmasq || true

  # NetworkManager: Wi-Fi power saving off (the wifi-powersave.conf drop-in and
  # the 99-wlan-fix dispatcher, installer/lib/system_tuning.sh).
  install_wifi_power_save_off "${AUTOSTREAM_DIR}/system"
  # Earlier releases also set NetworkManager's mDNS mode. NetworkManager only
  # passes that to systemd-resolved, which is not installed: avahi answers
  # mDNS here. Remove the leftover so it cannot start a second responder if
  # systemd-resolved is ever added.
  rm -f /etc/NetworkManager/conf.d/mdns.conf

  # cloud-init
  configure_cloud_init

  # Memory/swap tuning
  tune_memory_behaviour "${SWAPPINESS_SYSCTL_CONF}"

  # Unneeded system services / boot-time tax
  remove_unneeded_system_services

  # Firmware / watchdog
  # update_pi_firmware_config writes dtoverlay=disable-bt on fresh installs
  # (the onboard radio is opt-in via a later, separate runtime action) and
  # preserves the line's current presence/absence on updates -- the line is
  # the onboard-radio setting's only store.
  # Before low power mode first changes the boot files, note what it is about to
  # replace, so removing it can put that back (once; see record_low_power_originals).
  if [[ "${LOW_POWER}" == "1" ]]; then
    record_low_power_originals
  fi
  update_pi_firmware_config
  # Low power mode writes its config.txt lines in the call above and its kernel
  # command line token here. Without --low-power (or a saved choice) neither file
  # gets these settings, and any already there are left as they are.
  if [[ "${LOW_POWER}" == "1" ]]; then
    apply_low_power_cmdline
    info "Low power mode: two cores at 700 MHz. This takes effect at the next reboot."
  fi
  install_bluetooth_stack
  cp -a "${AUTOSTREAM_DIR}/system/watchdog/watchdog.conf" /etc/watchdog.conf
  systemctl enable watchdog

  # Permissions pass
  permissions_pass

  # Create stable appliance identity fallback only when no valid CPU serial is
  # available and the file does not yet exist.  On hardware with a readable serial,
  # the runtime derives the identity from a hash and the file is not needed.
  info "Ensuring appliance identity"
  python3 - <<'PYEOF'
import hashlib, os, re, secrets
from pathlib import Path

def _get_cpu_serial():
    try:
        text = Path('/proc/cpuinfo').read_text(encoding='utf-8', errors='ignore')
        for ln in text.splitlines():
            if ln.strip().lower().startswith('serial'):
                parts = ln.split(':', 1)
                if len(parts) == 2 and parts[1].strip():
                    return parts[1].strip()
    except Exception:
        pass
    try:
        raw = Path('/proc/device-tree/serial-number').read_bytes()
        if raw:
            return raw.replace(b'\x00', b'').decode('utf-8', errors='ignore').strip()
    except Exception:
        pass
    return ''

serial = _get_cpu_serial().strip().lower()
fallback_path = Path('/var/lib/autostream/appliance-id')

if re.match(r'^[0-9a-f]+$', serial) and serial:
    print('appliance-id: CPU serial available; fallback file not needed')
elif fallback_path.exists():
    print(f'appliance-id: fallback file already exists; preserving')
else:
    new_id = secrets.token_hex(10)
    tmp = fallback_path.with_suffix('.tmp')
    tmp.write_text(new_id, encoding='utf-8')
    os.chmod(tmp, 0o644)
    os.chown(tmp, 0, 0)
    tmp.replace(fallback_path)
    print(f'appliance-id: created fallback identity at {fallback_path}')
PYEOF
}

remove_legacy_default_nowplaying_hints() {
  # Earlier releases shipped a nowplaying_hints.json whose "default" entry
  # blanketed EVERY input with turntable text and the bundled badge image,
  # overriding the input-aware now-playing labels and the playback-logo
  # placeholder. The repo now ships an empty hints file, but the deploy step
  # above intentionally never overwrites an existing one -- so updated
  # devices keep the bad default forever unless it is migrated out.
  #
  # Remove the fielded file only when BOTH hold:
  #   - OwnTone mode is "mini": with full OwnTone the input-aware label flow
  #     is not the supported path, and the hints file may still be wanted.
  #   - Every entry in the file is byte-for-byte the legacy shipped default,
  #     i.e. the user never customised it. Any edited, extended or malformed
  #     file is preserved untouched.
  if [[ "${OWNTONE_MODE}" != "mini" ]]; then
    return 0
  fi
  # Paths overridable so the migration can be exercised against a scratch
  # tree (same pattern as the vibra stamp-path override).
  python3 - \
    "${AUTOSTREAM_HINTS_FILE:-/etc/autostream/nowplaying_hints.json}" \
    "${AUTOSTREAM_LEGACY_HINTS_FILE:-/opt/autostream/nowplaying_hints.json}" \
    <<'PYHINTS'
import json
import os
import sys

LEGACY_ENTRY = {
    "title": "Enjoy",
    "artist": "Turntable",
    "album": "Vinyl LP",
    "artwork_path": "/opt/autostream/images/autostream-badge.png",
}

for path in sys.argv[1:]:
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        continue
    except Exception:
        # Unreadable or malformed: not provably the shipped default, keep it.
        continue
    if isinstance(data, dict) and data and all(v == LEGACY_ENTRY for v in data.values()):
        os.unlink(path)
        print(f"Removed legacy default now-playing hints file {path}")
PYHINTS
}

configure_cloud_init() {
  info "Disabling cloud-init /etc/hosts management"
  local user_data="/boot/firmware/user-data"

  if [[ ! -f "${user_data}" ]]; then
    warn "cloud-init user-data not found at ${user_data}"
    return 0
  fi

  if grep -q '^manage_etc_hosts:' "${user_data}"; then
    sed -i 's/^manage_etc_hosts:.*/manage_etc_hosts: false/' "${user_data}"
  else
    printf "\nmanage_etc_hosts: false\n" >> "${user_data}"
  fi

  if grep -q '^preserve_hostname:' "${user_data}"; then
    sed -i 's/^preserve_hostname:.*/preserve_hostname: true/' "${user_data}"
  else
    printf "preserve_hostname: true\n" >> "${user_data}"
  fi

  if command -v cloud-init >/dev/null 2>&1; then
    info "Resetting cloud-init state to apply updated user-data"
    cloud-init clean --logs || true
  fi
}

# remove_unneeded_system_services: converge every install and update on a
# minimal package set and trim a fixed per-boot cost, matching what a
# dedicated audio appliance actually needs.
#
# - modemmanager and udisks2 are pulled in by desktop-oriented base images
#   but have no role here: there is no modem hardware, and no removable-
#   storage workflow that would need udisks2 (removing it also closes an
#   otherwise-idle D-Bus surface). Each is removed only after a `dpkg -s`
#   presence check -- an unguarded `apt-get remove` on a package apt has
#   never seen exits non-zero and would abort the install under `set -e`,
#   so the check makes re-running this on an already-clean box a no-op.
# - cloud-init's final per-boot stage costs a large fraction of every boot
#   on these devices, including the automatic reboot that follows every
#   update, yet its provisioning job is finished after the OS image's first
#   boot -- which is guaranteed to have already happened by the time this
#   installer runs. The supported way to stop the per-boot run without
#   uninstalling the package is an empty, root-owned
#   /etc/cloud/cloud-init.disabled flag file: it is reversible and survives
#   package updates, unlike purging cloud-init outright. The flag is only
#   created when cloud-init is actually installed.
#
# Not reversed on uninstall, matching the swap/zram tuning convention in
# tune_memory_behaviour(): this is one-way convergence, not session state.
remove_unneeded_system_services() {
  info "Removing unneeded system services"

  # modemmanager and udisks2 (installer/lib/system_tuning.sh)
  remove_unneeded_packages

  if dpkg -s cloud-init >/dev/null 2>&1; then
    info "Disabling cloud-init per-boot runs"
    mkdir -p /etc/cloud
    install -m 0644 -o root -g root /dev/null /etc/cloud/cloud-init.disabled || \
      warn "Could not create /etc/cloud/cloud-init.disabled; continuing."
  else
    info "cloud-init not installed; skipping disable flag."
  fi
}

permissions_pass() {
  info "Setting ownership and permissions"

  # Reclaim the entire application tree as root:root.  Existing installations
  # may have subdirectories (nginx/, images/, monitor/, venv/) still owned by
  # the service account from older installers; a recursive pass fixes them all.
  chown -R root:root "${INSTALL_DIR}"
  chmod 0755 "${INSTALL_DIR}"
  chown -R autostream:autostream "${APP_LOG_DIR}"
  chmod 0755 "${APP_LOG_DIR}"

  find "${INSTALL_DIR}" -maxdepth 1 -type f -name "*.sh" -exec chmod 0755 {} + 2>/dev/null || true
  chmod 0755 "${INSTALL_DIR}/nginx/cgi"/*.cgi  2>/dev/null || true
  chmod 0644 "${INSTALL_DIR}/nginx/offline"/*.html 2>/dev/null || true

  # The Wi-Fi recovery watcher and its dedicated helper are one inseparable
  # root-owned recovery component. Enforce root:root and a non-writable mode so
  # the unprivileged autostream/www-data accounts cannot modify either file.
  chown root:root "${INSTALL_DIR}/autostream_wifi_watcher"
  chmod 0755 "${INSTALL_DIR}/autostream_wifi_watcher"
  if [[ -f "${INSTALL_DIR}/autostream_wifi_network.py" ]]; then
    chown root:root "${INSTALL_DIR}/autostream_wifi_network.py"
    chmod 0644 "${INSTALL_DIR}/autostream_wifi_network.py"
  fi

  if [[ -f "${INSTALL_DIR}/ssid" ]]; then
    chown root:root "${INSTALL_DIR}/ssid"
    chmod 0644 "${INSTALL_DIR}/ssid"
  fi

  # Enforce root:root 0644 on the persistent network-state file when present.
  # The installer never creates it; the watcher writes it on migration/commit.
  if [[ -f /etc/autostream-network.json ]]; then
    chown root:root /etc/autostream-network.json
    chmod 0644 /etc/autostream-network.json
  fi

  ensure_dials_store
}

# ensure_dials_store: create the dial authorization store if absent (under
# /var/lib/autostream/). Runs on both fresh install and --update; a regular
# file already there is kept, so existing authorizations survive. The service
# account owns that directory and can leave a link at the name, so a link
# (dangling or not) does not count as the store: it is replaced by a new file
# written beside it and renamed over it, with owner and mode set on the open
# file, never by name.
ensure_dials_store() {
  local file="${STAMP_DIR}/dials.json"
  if [[ -f "${file}" && ! -L "${file}" ]]; then
    return 0
  fi
  printf '{}\n' | write_state_file "${file}" 0600 autostream:autostream
}

# services_phase: install and enable/reload systemd units (install and update).
services_phase() {
  CURRENT_PHASE="services"
  info "=== Phase: services ==="
  update_progress "Restarting services..." 80

  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/systemd/autostream_update_retry.service" /etc/systemd/system/
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/systemd/autostream_dnsmasq.service"       /etc/systemd/system/
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/systemd/autostream_monitor.service"       /etc/systemd/system/
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/systemd/vibra-mini.service"              /etc/systemd/system/

  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/systemd/autostream_sdcardhealth.service"      /etc/systemd/system/
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/systemd/autostream_sdcardhealth.timer"        /etc/systemd/system/
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/systemd/autostream_sdcardhealth_boot.service" /etc/systemd/system/

  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/systemd/autostream.service"              /etc/systemd/system/
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/systemd/autostream_wifi_watcher.service" /etc/systemd/system/
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/systemd/autostream_updater.service"      /etc/systemd/system/
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/systemd/autostream_updater.timer"        /etc/systemd/system/
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/systemd/autostream_storage_guard.service" /etc/systemd/system/
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/systemd/autostream_storage_guard.timer"   /etc/systemd/system/
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/systemd/autostream_log_policy.service"    /etc/systemd/system/
  install -m 0644 -o root -g root "${AUTOSTREAM_DIR}/system/systemd/autostream_log_policy.timer"      /etc/systemd/system/

  systemctl daemon-reload

  # The boot-check unit is always installed and enabled: it only ever acts
  # when a marker names the card present (a probe that never completed
  # before this boot), so it is harmless with the timer disabled.
  systemctl enable autostream_sdcardhealth_boot.service

  # The SD health units are always present; the saved method and its last
  # recorded outcome decide whether the timer runs. A method whose last
  # check already passed keeps the timer enabled across --update (it may
  # already be enabled; this just re-asserts it). A method that has not yet
  # been confirmed (SDMON_CHECK is "none", "pending", "failed" or "hung")
  # is left alone here -- sdmon_probe_and_enable(), run as the very last
  # step of install/update, is what enables the timer, and only once its
  # guarded probe has actually succeeded. A fresh install without a method
  # leaves it disabled; an update without a saved method leaves the timer
  # as it is, so a check switched on outside the installer is not switched
  # off by an update.
  if [[ -n "${SDMON_METHOD}" && "${SDMON_CHECK}" == "passed" ]]; then
    systemctl enable autostream_sdcardhealth.timer
  elif [[ -z "${SDMON_METHOD}" ]] && \
       [[ "${INSTALL_MODE}" != "update" || ! -x "/usr/local/sbin/sdmon" ]]; then
    systemctl disable autostream_sdcardhealth.timer 2>/dev/null || true
    info "SD card health check installed but not enabled (use --sdmon=<method> to enable)"
  fi

  systemctl enable autostream_update_retry.service
  systemctl enable autostream_monitor.service
  systemctl enable vibra-mini.service
  systemctl enable autostream.service
  systemctl enable autostream_wifi_watcher.service
  systemctl enable --now autostream_storage_guard.timer
  systemctl enable --now autostream_log_policy.timer

  if [[ "${INSTALL_MODE}" == "update" ]]; then
    info "Restarting affected services"
    systemctl restart autostream_monitor.service || true
    systemctl restart vibra-mini.service         || true
    systemctl restart autostream.service         || true
    systemctl restart autostream_wifi_watcher.service || true
    systemctl reload  nginx                      || true
  fi
}

# sdmon_probe_and_enable: the guarded end-of-run probe (install and update).
#
# Must run after save_state and services_phase: a watchdog reboot triggered
# by the probe itself then lands on a fully installed, fully saved system,
# and the boot-check unit (already enabled by services_phase) is what
# reacts to that on the next boot. Only autostream_sdcardhealth's own
# enable/disable modes touch the timer; this function never calls
# systemctl directly.
#
# Skipped entirely when no method is configured. Skipped on --update when
# the last recorded check for the saved method already passed, so a plain
# --update does not re-probe a card that is already known good.
sdmon_probe_and_enable() {
  CURRENT_PHASE="sdmon probe"
  [[ -n "${SDMON_METHOD}" ]] || return 0
  if [[ "${INSTALL_MODE}" == "update" && "${SDMON_CHECK}" == "passed" ]]; then
    info "sdmon: saved method already passed its last check; not re-probing"
    return 0
  fi

  local wrapper="${LIBEXEC_DIR}/autostream_sdcardhealth"
  if [[ ! -x "${wrapper}" ]]; then
    warn "sdmon: ${wrapper} is not installed; SD card health monitoring stays disabled"
    return 0
  fi

  info "=== Phase: sdmon probe ==="
  update_progress "Checking SD card health..." 95
  if "${wrapper}" check --method "${SDMON_METHOD}"; then
    "${wrapper}" enable --method "${SDMON_METHOD}"
  else
    local rc=$?
    warn "sdmon: probe for method '${SDMON_METHOD}' exited ${rc}; SD card health monitoring stays disabled"
  fi
}

# _wifi_profile_mode: print the NetworkManager Wi-Fi mode for a profile.
_wifi_profile_mode() {
  local uuid="$1" name="${2:-}" ident=()
  if [[ -n "${uuid}" ]]; then
    ident=(uuid "${uuid}")
  else
    ident=("${name}")
  fi
  nmcli -t -f 802-11-wireless.mode connection show "${ident[@]}" 2>/dev/null \
    | awk -F: '{print tolower($2)}' | head -n1
}

# _record_wifi_connection_state: persist the chosen NM connection identity.
_record_wifi_connection_state() {
  local wifi_conn="$1" wifi_uuid="${2:-}"

  printf "%s\n" "${wifi_conn}" > "${INSTALL_DIR}/ssid"
  AUTOSTREAM_WIFI_CONN_NAME="${wifi_conn}" \
  AUTOSTREAM_WIFI_CONN_UUID="${wifi_uuid}" \
    python3 - <<'PYEOF'
import json
import os
from pathlib import Path

payload = {
    "schema_version": 1,
    "connection_name": os.environ["AUTOSTREAM_WIFI_CONN_NAME"],
    "connection_uuid": os.environ.get("AUTOSTREAM_WIFI_CONN_UUID", ""),
}
Path("/etc/autostream-network.json").write_text(
    json.dumps(payload, separators=(",", ":")) + "\n",
    encoding="utf-8",
)
PYEOF
  chown root:root "${INSTALL_DIR}/ssid" /etc/autostream-network.json
  chmod 0644 "${INSTALL_DIR}/ssid" /etc/autostream-network.json
}

# _network_state_configured: true if JSON state already commits a connection.
_network_state_configured() {
  python3 - <<'PYEOF'
import json
import sys
from pathlib import Path

try:
    data = json.loads(Path("/etc/autostream-network.json").read_text(encoding="utf-8"))
except Exception:
    sys.exit(1)
sys.exit(0 if isinstance(data, dict) and bool(str(data.get("connection_name", "")).strip()) else 1)
PYEOF
}

# _select_active_wifi_connection: prefer the currently active non-AP Wi-Fi.
_select_active_wifi_connection() {
  local default_dev wifi_devices dev conn uuid mode
  default_dev="$(ip route show default 2>/dev/null | awk '/dev/{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' | head -n1)"
  wifi_devices="$(
    nmcli -t -f DEVICE,TYPE,STATE device status 2>/dev/null \
      | awk -F: -v prefer="${default_dev}" '
          NF>=3 && $2=="wifi" && ($3=="connected" || $3=="activated") {
            if ($1==prefer) { preferred=$1 }
            else { others[++n]=$1 }
          }
          END {
            if (preferred!="") print preferred
            for (i=1; i<=n; i++) print others[i]
          }
        '
  )"

  while IFS= read -r dev; do
    [[ -z "${dev}" ]] && continue
    conn="$(nmcli -g GENERAL.CONNECTION device show "${dev}" 2>/dev/null | head -n1)"
    uuid="$(nmcli -g GENERAL.CON-UUID device show "${dev}" 2>/dev/null | head -n1)"
    [[ -z "${conn}" || "${conn}" == "--" ]] && continue
    mode="$(_wifi_profile_mode "${uuid}" "${conn}")"
    if [[ "${mode}" != "ap" ]]; then
      printf "%s\t%s\n" "${conn}" "${uuid}"
      return 0
    fi
    info "Wi-Fi connection '${conn}' is AP mode; skipping" >&2
  done <<< "${wifi_devices}"

  return 1
}

# _select_saved_wifi_connection: import a unique saved infrastructure profile.
#
# Client-profiles-autoconnect=no trace: this selection runs only
# at fresh install (network_state_phase short-circuits once network.json/ssid is
# recorded), on profiles that PRE-EXIST the install and are therefore still
# autoconnect=yes, so the best-autoconnect-priority path below is unaffected. The
# watcher's autoconnect=no migration runs later, at boot, after selection
# has already recorded a default. A user who manually set autoconnect=no on their
# one profile before install is still imported by the suitable_count==1 fallback
# (which does not require autoconnect=yes), so no widening is needed — the fallback
# already covers the lone autoconnect=no case.
_select_saved_wifi_connection() {
  local uuid type name mode autoconnect priority
  local best_auto_name="" best_auto_uuid="" best_auto_priority=-2147483648 best_auto_count=0
  local only_name="" only_uuid="" suitable_count=0

  while IFS=: read -r uuid type; do
    [[ -z "${uuid}" ]] && continue
    [[ "${type}" == "802-11-wireless" || "${type}" == "wifi" ]] || continue

    name="$(nmcli -g connection.id connection show uuid "${uuid}" 2>/dev/null | head -n1)"
    [[ -z "${name}" || "${name}" == "Hotspot" ]] && continue
    mode="$(_wifi_profile_mode "${uuid}" "${name}")"
    if [[ "${mode}" == "ap" ]]; then
      info "Saved Wi-Fi connection '${name}' is AP mode; skipping" >&2
      continue
    fi

    suitable_count=$((suitable_count + 1))
    only_name="${name}"
    only_uuid="${uuid}"

    autoconnect="$(nmcli -g connection.autoconnect connection show uuid "${uuid}" 2>/dev/null | head -n1 | tr '[:upper:]' '[:lower:]')"
    priority="$(nmcli -g connection.autoconnect-priority connection show uuid "${uuid}" 2>/dev/null | head -n1)"
    [[ "${priority}" =~ ^-?[0-9]+$ ]] || priority=0
    if [[ "${autoconnect}" == "yes" ]]; then
      if (( priority > best_auto_priority )); then
        best_auto_name="${name}"
        best_auto_uuid="${uuid}"
        best_auto_priority="${priority}"
        best_auto_count=1
      elif (( priority == best_auto_priority )); then
        best_auto_count=$((best_auto_count + 1))
      fi
    fi
  done < <(nmcli -t -f UUID,TYPE connection show 2>/dev/null)

  if (( best_auto_count == 1 )); then
    printf "%s\t%s\n" "${best_auto_name}" "${best_auto_uuid}"
    return 0
  fi
  if (( best_auto_count > 1 )); then
    info "Multiple saved autoconnect Wi-Fi profiles share priority ${best_auto_priority}; not recording a default" >&2
    return 1
  fi
  if (( suitable_count == 1 )); then
    printf "%s\t%s\n" "${only_name}" "${only_uuid}"
    return 0
  fi
  if (( suitable_count > 1 )); then
    info "Multiple saved Wi-Fi profiles found and none is a unique autoconnect default; not recording a default" >&2
  fi
  return 1
}

# network_state_phase: record current or saved WiFi connection (install only).
network_state_phase() {
  info "=== Phase: network state ==="
  info "Recording current network connection (if applicable)"

  if [[ -s "${INSTALL_DIR}/ssid" ]]; then
    info "WiFi connection already recorded at ${INSTALL_DIR}/ssid"
    return 0
  fi
  if _network_state_configured; then
    info "WiFi connection already recorded at /etc/autostream-network.json"
    return 0
  fi

  local selected wifi_conn wifi_uuid source
  selected="$(_select_active_wifi_connection || true)"
  source="active"
  if [[ -z "${selected}" ]]; then
    selected="$(_select_saved_wifi_connection || true)"
    source="saved"
  fi

  if [[ -n "${selected}" ]]; then
    wifi_conn="${selected%%$'\t'*}"
    wifi_uuid="${selected#*$'\t'}"
    if [[ "${wifi_uuid}" == "${wifi_conn}" ]]; then
      wifi_uuid=""
    fi
    _record_wifi_connection_state "${wifi_conn}" "${wifi_uuid}"
    info "Recorded ${source} WiFi connection '${wifi_conn}' to ${INSTALL_DIR}/ssid and /etc/autostream-network.json"
  else
    info "No active or uniquely selectable saved WiFi client connection detected; hotspot mode will be used if wired connection is not detected"
  fi
}

#############################################
# Watchdog safety
#############################################

# stop_watchdog_if_ram_monitored
#
# If the system watchdog service is enabled AND /etc/watchdog.conf has
# min-memory set to a non-zero value, stop the watchdog before the
# install/update begins.
#
# Why: the watchdog daemon will force-reboot the system if free RAM drops
# below the configured threshold.  apt upgrades, g++ compilation, and pip
# installs can all cause transient memory pressure that exceeds a tight
# min-memory limit, causing a spurious mid-update reboot.  Stopping the
# watchdog for the duration of the script is safe because the hardware
# watchdog timer is reset during graceful stops and the OS remains running.
stop_watchdog_if_ram_monitored() {
  # Nothing to do if the watchdog unit is not present or not enabled.
  if ! systemctl is-enabled watchdog &>/dev/null; then
    return 0
  fi

  # Parse the last uncommented min-memory line from /etc/watchdog.conf.
  # A value of 0 means the RAM check is disabled; anything else is active.
  local conf="/etc/watchdog.conf"
  local min_mem=""
  if [[ -f "${conf}" ]]; then
    min_mem="$(grep -E '^\s*min-memory\s*=' "${conf}" 2>/dev/null \
               | tail -n1 \
               | sed 's/[^=]*=\s*//' \
               | tr -d '[:space:]')" || true
  fi

  if [[ -z "${min_mem}" || "${min_mem}" == "0" ]]; then
    return 0
  fi

  info "Watchdog RAM monitoring is active (min-memory = ${min_mem} pages);" \
       "stopping watchdog service to prevent a spurious reboot during update"
  systemctl stop watchdog || true
}

#############################################
# Orchestration
#############################################
run_install() {
  info ">>> Starting first-time installation <<<"
  # Handed over to a service, the reboot question is asked where the terminal is.
  if [[ "${HANDED_OVER:-0}" == "1" ]]; then
    PROMPT_REBOOT_ON_EXIT=0
  else
    PROMPT_REBOOT_ON_EXIT=1
  fi

  stop_watchdog_if_ram_monitored
  check_network_manager
  if [[ "${PROMPTS_DONE:-0}" == "1" ]]; then
    info "Confirmation, OS check and PIN were settled before the install started running."
  else
    show_warnings_and_prompt
    require_rpi_os_trixie
    handle_pin
  fi

  info "Setting working directory to original user's home: ${ORIG_HOME}"
  cd "${ORIG_HOME}"

  bootstrap_phase
  fetch_phase
  sdmon_phase
  deploy_phase
  configure_phase
  network_state_phase
  services_phase
  save_state
  sdmon_probe_and_enable

  # Everything has succeeded; free the space the downloaded packages took.
  clean_package_cache

  info "Installation complete."
  if [[ "${HANDED_OVER:-0}" == "1" ]]; then
    info "Reboot the device to complete setup."
  fi
}

run_update() {
  info ">>> Starting update of existing installation <<<"
  PROMPT_REBOOT_ON_EXIT=0
  UPDATE_RUN_AT="$(date -Is)"
  CURRENT_PHASE="preflight"
  prepare_update_state_dir
  adopt_older_update_state
  write_update_result "in_progress" "Starting update" 0

  CURRENT_PHASE="update page"
  engage_update_page

  stop_watchdog_if_ram_monitored
  check_network_manager
  require_rpi_os_trixie

  CURRENT_PHASE="stopping services"
  update_progress "Stopping services..." 8
  stop_services_for_update

  system_upgrade_phase

  info "Setting working directory to original user's home: ${ORIG_HOME}"
  cd "${ORIG_HOME}"

  # Dependencies that joined the list since this appliance was installed
  # must be acquired before deploy_phase compiles against them (idempotent;
  # see ensure_build_deps above).
  ensure_build_deps

  fetch_phase
  sdmon_phase
  deploy_phase
  configure_phase
  services_phase

  CURRENT_PHASE="state save"
  save_state

  sdmon_probe_and_enable

  CURRENT_PHASE="complete"
  write_update_result "success" "Update complete" 100
  remove_staged_update

  # The update has succeeded, and the appliance has no rollback that could need
  # the downloaded packages; free the space they took.
  clean_package_cache
  retire_older_update_state

  info "Update complete. Scheduling reboot..."
  /usr/local/libexec/autostream/autostream_admin reboot --delay 3 AutostreamUpdate || true
}

#############################################
# Main
#############################################
main() {
  require_sudo
  parse_args "$@"

  # A fresh install is long, so a login session that ends part way must not end
  # it: it asks its questions here, then runs itself again as a system service
  # and follows that. An update is already started as a service.
  if [[ "${INSTALL_MODE}" == "install" && "${PROMPTS_DONE}" != "1" ]]; then
    PROMPT_REBOOT_ON_EXIT=1
    handover_refuse_if_running autostream-install "${LOGFILE}"
    check_network_manager
    show_warnings_and_prompt
    require_rpi_os_trixie
    handle_pin
    PROMPTS_DONE=1
    # The PIN is already in its file, and the service does not ask for it, so it
    # is not put on the service's command line where anyone could read it.
    local -a unit_args=()
    local arg
    for arg in "$@"; do
      [[ "${arg}" == PIN=* ]] || unit_args+=("${arg}")
    done
    if hand_over_to_unit autostream-install "${AUTOSTREAM_DIR}/${SCRIPT_NAME}" "${LOGFILE}" "${unit_args[@]}"; then
      exit "${HANDOVER_RC}"
    else
      if in_login_session; then
        warn "The install could not be handed over to a system service, so it will"
        warn "stop if this session ends. Keep the connection up, or run it in tmux or screen."
      fi
      stay_running_after_hangup
    fi
  fi

  init_logging

  if [[ "${INSTALL_MODE}" == "update" ]]; then
    load_state
    info "Loaded saved update config: OWNTONE_MODE=${OWNTONE_MODE} SDMON_METHOD=${SDMON_METHOD:-none} LOW_POWER=${LOW_POWER}"
    run_update
  else
    run_install
  fi
}

main "$@"
