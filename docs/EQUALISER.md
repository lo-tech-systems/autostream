# Equaliser

The Equaliser page sets the tone and level of everything you hear, whichever input is playing.
There is no PIN gate on this page, so it stays reachable for quick adjustments while music is
playing.

<img src="images/webui/equaliser-page.png" width="260" alt="Equaliser page with the response curve, six band sliders and the output gain">

> Note: This page controls the overall output. Each input also has its own three-band
> equaliser: see [Setup > Inputs](SETUP-INPUTS.md).

## Equaliser bands

Six fixed parametric bands shape the final tone:

| Band  | Centre / corner frequency | Character |
|-------|---------------------------|-----------|
| 1     | 40Hz                     | Low shelf - overall bass weight |
| 2     | 100Hz                    | Peak - upper bass / low-mid |
| 3     | 300Hz                    | Peak - low-mid body |
| 4     | 1kHz                     | Peak - midrange |
| 5     | 4kHz                     | Peak - presence |
| 6     | 10kHz                    | High shelf - overall treble/air |

Each band is a slider running **-12 dB to +12 dB** in 1 dB steps, labelled with its frequency
(40Hz, 100Hz, 300Hz, 1kHz, 4kHz, 10kHz) and its current value. Above the sliders, a live
frequency-response curve redraws as you move any band, so you can see the combined shape of all
six bands at once rather than reading the sliders individually.

A **Flat** button above the curve zeroes all six bands in one tap. It does not change output
gain or the auto-trim setting below.

## Output gain

Below the Equaliser card, the **Output gain** slider sets the overall level of the final mix, on
top of whatever the EQ bands are doing. It runs **-10 dB to +10 dB** in 0.5 dB steps and shows its
current value (for example "+2.5 dB" or "-4.0 dB").

Applying bass boost and other equaliser effects can overload the digital signal headroom,
particularly for modern recordings that are already produced near maximum output. The overall
gain may then need to be reduced to compensate and keep a clean signal. The automatic trim
function below can help you set this level. See
[Why clipping happens](TROUBLESHOOTING.md#why-clipping-happens) if you want the background.

## Automatically trim gain (auto-trim)

A toggle labelled **Automatically trim gain** - "Prevent clipping by adjusting output level
automatically" - watches the final signal after EQ and gain have been applied. If it detects a
sample that would clip (exceed full scale), it immediately cuts the output level by enough to
stop that overshoot happening again, then holds that cut for the rest of the session.

- The cut only ever gets larger during a session; it never eases back up on its own. It is capped
  at 10 dB of cut.
- While auto-trim is on, a status line under the toggle reads "Calculating…" until it has a
  reading, then "Auto-trim: -N dB applied" (or "unavailable" if it can't get one).
- Turning auto-trim off releases whatever cut has accumulated: the level returns to your
  Output gain setting straight away, with a short fade rather than a jump.
- Turning auto-trim back on starts fresh from 0 dB.

<img src="images/webui/equaliser-auto-trim.png" width="360" alt="Automatically trim gain switched on, showing 6 dB of trim, above the Output gain slider">

Auto-trim is a safety net for occasional loud peaks, not a substitute for setting a sensible
baseline level yourself - see the recommended workflow below.

## Recommended workflow

1. Start with the EQ bands at or near flat.
2. Turn on **Automatically trim gain**.
3. Play a loud or "hot" track - ideally one with strong bass or bright peaks - and let it run
   past its loudest section.
4. Check the auto-trim status line for how much cut was needed.
5. Set **Output gain** manually to roughly that same negative value.
6. Turn auto-trim off and back on to reset the accumulated cut to 0 dB now that the manual
   gain covers the everyday case.
7. Then choose by source:
    - **CD and line:** leave auto-trim on, so occasional louder peaks are still caught.
    - **Turntable:** turn it off once the gain is set, because clicks and pops trigger it.

Example: if auto-trim settles at about -6 dB, set Output gain to about -6 dB, then reset auto-trim
(off, then on).

## Practical advice

- Make small EQ moves first. Large boosts eat into headroom quickly and make clipping more likely.
- If you've boosted several bands, expect to need some negative output gain to compensate.
- If one input is consistently louder or has a different tonal balance than the other, fix that
  at the input's own gain/EQ controls (see [Setup > Inputs](SETUP-INPUTS.md)) rather than
  compensating here every time you switch sources.
- Auto-trim reacts to peaks; it doesn't fix a persistently too-hot recording on its own - a
  negative output gain baseline does that.

## Multiple appliances

If **Display hostname** and **Allow control of other appliances** are both enabled
([Setup > Personalisation](SETUP-PERSONALISATION.md)), a selector in the top-right of the page lets you jump to another autostream
appliance's Equaliser page and adjust it directly, the same way as on the Home page. See
[Multi-Appliance](MULTI-APPLIANCE.md) for the full behaviour and what happens if the other
appliance goes offline mid-edit.

## See also

- [Setup > Inputs](SETUP-INPUTS.md) - per-input gain and 3-band tone control.
- [Home page](HOME-PAGE.md) - the appliance selector and day-to-day playback controls.
- [Troubleshooting](TROUBLESHOOTING.md) - general recovery steps.
