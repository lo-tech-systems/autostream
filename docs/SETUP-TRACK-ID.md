# Track Identification

Open **Setup** and expand the **Track Identification** card. Its collapsed row shows **On** or
**Off**.

## Enabling it

**Track identification** is a single toggle, off by default. Turning it on tells autostream to
identify what's currently playing so it can show a real title, artist and artwork instead of
just an input label. There is one identification provider, Shazam.

<img src="images/webui/setup-track-id.png" width="360" alt="Track identification switch, its privacy note and the three timing sliders">

## What actually leaves the device

The card says:

> A compact frequency fingerprint is derived from a short audio sample and sent to Apple's
> Shazam using vibra-mini. No raw audio leaves the device. The use of this feature requires
> internet access and may be subject to third-party terms of service.

So the appliance needs internet access, and if it can't reach Shazam, identification fails or is
unavailable. When identification is off, the three sliders below are greyed out: nothing is
analysed or sent anywhere.

## Lead-in before analysis

Once a track change is detected, autostream ignores audio for this many seconds before starting
analysis (0-30s). Higher values help avoid an unnecessary online check on the transient at the
very start of a track, and help first-time identification succeed.

## Re-identify period

While no track change is detected, autostream periodically re-identifies the current track
anyway, on this interval (1-15 minutes, shown rounded to the nearest minute). This is aimed at
continuous or noisy records where a track boundary might never trigger a silence gap on its
own. Lower values catch changes faster but mean autostream checks online more often.

## Track-change detection

A silence gap of this length (1.00-3.00 seconds) is what autostream uses to decide a track has
changed, which in turn triggers automatic re-identification.
