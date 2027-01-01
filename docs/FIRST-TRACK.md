# Playing your first track

This assumes you have completed [Initial Setup](GETTING-STARTED.md#initial-setup): Input 1 is connected and enabled, and a default speaker is chosen.

## 1. Connect a source

Plug your turntable, CD player, or other line-level source into the input you configured as **Input 1** (or **Input 2**, if you have set up a second input in [Setup > Inputs](SETUP-INPUTS.md)).

## 2. Start playback at the source

Press play on the turntable or CD player itself. autostream has no play or stop button: it listens to each input all the time, and the sound itself starts and ends a session.

## 3. autostream starts streaming automatically

As soon as the input's level rises above its sensitivity level (set per input in [Setup > Inputs](SETUP-INPUTS.md#sensitivity)), autostream starts a listening session and streams to your Auto-Start speaker. A brief quiet passage will not cut it short; see [Silence detection](SETUP-PLAYBACK.md#silence-detection) for the minimum hold that keeps a session running.

## 4. Choose your speakers

Your Auto-Start speaker (chosen during [Setup Page 1](GETTING-STARTED.md#setup-page-1---speaker-selection)) is switched on automatically if nothing else is already selected. Open the [Home page](HOME-PAGE.md) at any time to:

- See which speaker(s) are currently playing (shown as **On**/**Off** on each speaker card).
- Turn on a different speaker, or more than one.
- Adjust the volume.

<img src="images/webui/first-track-speaker-cards.png" width="360" alt="Two speaker cards: Lounge switched on with its volume slider, Kitchen switched off">

## 5. Sound plays

Once a speaker is on and the session has started, audio streams to it continuously for as long as the source keeps producing sound.

## 6. Playback stops on silence

When you stop the source (or the record/CD finishes), autostream waits for a period of continuous silence (30 seconds by default) before ending the session and switching outputs off again. How long autostream waits is one setting shared by all inputs, under [Silence detection](SETUP-PLAYBACK.md#silence-detection) in Setup > Playback.

## Next steps

* [Home page](HOME-PAGE.md) - volume, speaker selection and Now Playing details.
* [Setup > Inputs](SETUP-INPUTS.md) - configuring inputs, input type and sensitivity.
