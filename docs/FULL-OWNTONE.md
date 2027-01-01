# Running autostream with full OwnTone

autostream normally bundles owntone-mini, a stripped-down build tuned for
this project. It can instead run against a full, packaged OwnTone install
(`--owntone=full` / `--owntone=skip` at install time). This document covers
what the installer sets up automatically, what you're expected to
maintain yourself, and what doesn't work in this configuration.

Unlike the bundled owntone-mini build, which streams to AirPlay and AirPlay 2
only, full OwnTone also supports other streaming protocols, including
Chromecast. Install it with `--owntone=full` (see [Advanced Operations](ADVANCED.md))
if you need those.

For how autostream drives each of them, and what full OwnTone does not offer, see [Streaming engines](architecture/engines.md#capability-matrix).

## What the installer configures

On every install and update, the installer edits `/etc/owntone.conf`'s
`library { }` block so its `directories` line points at autostream's pipe
directory (`/run/autostream-pipes`), creating the `library` block if
none exists. This is the one setting autostream depends on and it is
safe to run repeatedly: it only touches the
`directories` line, leaving the rest of the block alone.

This edit is skipped when owntone-mini is installed (it
manages its own settings file, not `owntone.conf`), and skipped for
`--owntone=skip` if `/etc/owntone.conf` doesn't exist yet.

## What autostream expects

- A reachable OwnTone JSON API at the configured `base_url`/port
  (default `http://localhost:3689`).
- `/run/autostream-pipes` present in OwnTone's library directories, as
  configured above, so it picks up autostream's playback pipe.

## What is not managed

Every other `/etc/owntone.conf` setting - ports, library scan behaviour,
AirPlay device names, audio backends, and so on - is yours to configure
and maintain; the installer never touches them. See upstream OwnTone's
own documentation for the full set of `owntone.conf` options.

## Capability note

Full OwnTone's JSON API does not expose the same settings surface as
owntone-mini's, so the live controls on the [Owntone Setup](SETUP-OWNTONE.md) page do not
work with full OwnTone. Depending on the control, it is either
left off the page or shown inactive with a note saying full OwnTone
does not offer it - but none of them can change full OwnTone's
settings. Speaker selection, volume, and playback control work normally;
they use the standard OwnTone API.

Full OwnTone has no mute of its own, so autostream mutes a speaker by
setting its volume to 0 and keeps the level it returns to in memory. If
autostream restarts while a speaker is muted, that speaker then reads as
unmuted at volume 0; set its level again from the Home page or a dial.
