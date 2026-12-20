// Node fixtures for the Now Recording tile + Track N placement.
// Run: node tests/test_dvr_recording_tile.mjs
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { nowPlaying } from '../nginx/static/shared/state_view.js';
import { nowRecording, recordedTracks, dvrControls, dvrScrub, dvrSeekIntent } from '../nginx/static/shared/dvr_view.js';

const seg = (over = {}) => ({
  start_seconds: 0, end_seconds: 200, closed: false,
  name_state: 'identified', title: 'Schism', artist: 'Tool',
  artwork_url: 'https://example.com/a.jpg', duration_seconds: 408,
  offset_seconds: 300, sample_start_seconds: 35, predicted_end_seconds: 143,
  ...over,
});
const parts = (dvr, recording = { active: true, seconds: 300 }) => ({
  session: { active: true, source: 'input1' },
  inputs: { entries: [{ index: 1, input_type: 'line', level: {} }] },
  track: { entries: {} },
  repeat: { block: { recording, dvr } },
});
const dvr = (over = {}) => ({
  enabled: true, state: 'playing', live_mode: 'behind', behind_live_seconds: 173,
  position_seconds: 49, live_edge_seconds: 222, segment_index: 0,
  segments: [seg()], ...over,
});

// Visibility matrix. Now Recording: behind live only. Recorded
// list: always while DVR is on, even redundant.
const twoSegs = [seg({ closed: true, end_seconds: 143 }),
  seg({ start_seconds: 143, predicted_end_seconds: 551,
        title: 'Lose Control', artist: 'Teddy Swims' })];
// Live, single segment: Now Recording hidden, list still shows.
assert.equal(nowRecording(parts(dvr({ live_mode: 'live', behind_live_seconds: 0, live_edge_seconds: 100, position_seconds: 100 }))).shown, false);
assert.equal(recordedTracks(parts(dvr({ live_mode: 'live', behind_live_seconds: 0, live_edge_seconds: 100, position_seconds: 100 }))).shown, true);
// No segments yet: list shows a lone Unknown line, not clickable.
const emptyRec = recordedTracks(parts(dvr({ segments: [], segment_index: -1,
  position_seconds: 0, live_edge_seconds: 0, behind_live_seconds: 0 })));
assert.equal(emptyRec.shown, true);
assert.deepEqual(emptyRec.lines.map((l) => [l.text, l.seekSeconds, l.deleteSeconds]),
  [['1. Unknown \u00b7 0:00', null, null]]);
// Live, earlier tracks recorded: list shows, Now Recording hidden.
assert.equal(nowRecording(parts(dvr({ live_mode: 'live', behind_live_seconds: 0, segments: twoSegs, segment_index: 1 }))).shown, false);
assert.equal(recordedTracks(parts(dvr({ live_mode: 'live', behind_live_seconds: 0, segments: twoSegs, segment_index: 1 }))).shown, true);
// Behind, single segment (paused within the current track): both show.
assert.equal(nowRecording(parts(dvr({ live_edge_seconds: 100 }))).shown, true);
assert.equal(recordedTracks(parts(dvr({ live_edge_seconds: 100 }))).shown, true);
// Behind, recording ahead into a later track: both show.
assert.equal(nowRecording(parts(dvr({ segments: twoSegs }))).shown, true);
assert.equal(recordedTracks(parts(dvr({ segments: twoSegs }))).shown, true);
// Cleared buffer, recording stopped: no phantom Now Recording tile
// toggling with the behind-live clock.
assert.equal(nowRecording(parts(dvr({ segments: [], segment_index: -1,
  live_mode: 'live_waiting', behind_live_seconds: 3,
  position_seconds: 192.5, live_edge_seconds: 195.5 }),
  { active: false, seconds: 3 })).shown, false);
// DVR off: both hidden.
assert.equal(nowRecording(parts(dvr({ enabled: false, segments: twoSegs }))).shown, false);
assert.equal(recordedTracks(parts(dvr({ enabled: false, segments: twoSegs }))).shown, false);
// Side ended, playback continuing behind: list shows the manifest.
assert.equal(recordedTracks(parts(dvr({ segments: twoSegs }), { active: false, seconds: 500 })).shown, true);

// Named current recording track: offset position over catalog length.
let nr = nowRecording(parts(dvr({ live_edge_seconds: 100 })));
assert.equal(nr.title, 'Schism');
assert.equal(nr.subtitle, 'Tool \u00b7 6:05 / 6:48');
assert.equal(nr.artUrl, 'https://example.com/a.jpg');

// Past predicted end: unknown, no stuck name/artwork, elapsed since end.
nr = nowRecording(parts(dvr({ live_edge_seconds: 160 })));
assert.equal(nr.title, 'Unknown track');
assert.equal(nr.artUrl, '');
assert.match(nr.subtitle, /0:17$/);

// Gap-closed last segment while recording continues: unknown next track.
nr = nowRecording(parts(dvr({
  live_edge_seconds: 230,
  segments: [seg({ closed: true, end_seconds: 200 })],
})));
assert.equal(nr.title, 'Unknown track');
assert.match(nr.subtitle, /0:30$/);

// Recorded list: one compact line per track, Unknown for unnamed.
const rec = recordedTracks(parts(dvr({
  live_edge_seconds: 500, segment_index: 1,
  segments: [
    seg({ closed: true, end_seconds: 143 }),
    seg({ start_seconds: 143, name_state: 'pending', title: null, artist: null,
          duration_seconds: null, offset_seconds: null, predicted_end_seconds: null }),
  ],
})));
assert.deepEqual(rec.lines.map((l) => l.text),
  ['1. Schism \u2014 Tool \u00b7 4:25 - 6:48', '2. Unknown \u00b7 5:57']);
assert.deepEqual(rec.lines.map((l) => l.kind), ['track', 'track']);
// Delete carries the line's absolute start, first track included;
// the still-recording track has no delete.
assert.deepEqual(rec.lines.map((l) => l.deleteSeconds), [0, null]);
// Clicking a line jumps to its track start; the still-recording
// track is clickable too (restarts / jumps to its start).
assert.deepEqual(rec.lines.map((l) => l.seekSeconds), [0, 143]);
// Refined start inside recorded programme wins; a refined start
// before the segment (mid-track start) clamps to first sample.
const refinedRec = recordedTracks(parts(dvr({
  live_edge_seconds: 500, segment_index: 1,
  segments: [
    seg({ closed: true, end_seconds: 143, refined_start_seconds: 5.7 }),
    seg({ start_seconds: 143, refined_start_seconds: 71.9, predicted_end_seconds: 551,
          title: 'Lose Control', artist: 'Teddy Swims' }),
  ],
})));
assert.deepEqual(refinedRec.lines.map((l) => l.seekSeconds), [5.7, 143]);

// Late-started track shows the recorded range within the track;
// recorded from its start, just the length. Unknown catalog
// duration still ranges off the offset anchor; no offset, length
// only (Unknown line above). Crossfade refined start at the
// boundary is not a late start.
const rangeLines = (segments, live = 500) => recordedTracks(parts(dvr({
  live_edge_seconds: live, segments,
}))).lines.map((l) => l.text);
assert.deepEqual(rangeLines([seg({
  start_seconds: 82.5, duration_seconds: 207.679,
  offset_seconds: 70.469133, sample_start_seconds: 87.5,
  predicted_end_seconds: 224.71, title: 'Better Together',
  artist: 'Jack Johnson' })], 123.030867),
  ['1. Better Together \u2014 Jack Johnson \u00b7 1:05 - 1:46']);
assert.deepEqual(rangeLines([seg({
  offset_seconds: 0, sample_start_seconds: 0,
  predicted_end_seconds: 408 })], 408),
  ['1. Schism \u2014 Tool \u00b7 6:48']);
assert.deepEqual(rangeLines([seg({
  duration_seconds: null, predicted_end_seconds: null })], 100),
  ['1. Schism \u2014 Tool \u00b7 4:25 - 6:05']);
assert.deepEqual(rangeLines([
  seg({ closed: true, end_seconds: 143, offset_seconds: 0,
        sample_start_seconds: 0, refined_start_seconds: 0,
        gap_seconds: -5.7 }),
  seg({ start_seconds: 143, refined_start_seconds: 143,
        offset_seconds: 5, sample_start_seconds: 148,
        duration_seconds: 180, predicted_end_seconds: 323,
        title: 'Next', artist: 'N' })], 323),
  ['1. Schism \u2014 Tool \u00b7 6:48 (-5.7s crossfade)',
   '2. Next \u2014 N \u00b7 3:00']);

// Gap diagnostic at end of track line: heard positive, overlap
// negative, omitted without evidence (above).
const gapLines = (gap) => recordedTracks(parts(dvr({
  segments: [seg({ closed: true, end_seconds: 143, gap_seconds: gap }),
    seg({ start_seconds: 143, title: 'Lose Control', artist: 'Teddy Swims' })],
}))).lines.map((l) => l.text);
assert.match(gapLines(0.5)[0], /\(0\.5s gap\)$/);
assert.match(gapLines(-5.4)[0], /\(-5\.4s crossfade\)$/);
assert.doesNotMatch(gapLines(null)[0], /gap|crossfade/);

// Track N in Now Playing; "of N" only after the side ends.
let np = nowPlaying(parts(dvr()));
assert.match(np.subtitle, /Track 1$/);
np = nowPlaying(parts(dvr(), { active: false, seconds: 500 }));
assert.match(np.subtitle, /Track 1 of 1$/);

// Album in the Now Playing subtitle: Artist \u00b7 Album \u00b7 Track N.
// Unknown album and self-titled duplicate add nothing.
np = nowPlaying(parts(dvr({ segments: [seg({ album: 'Lateralus' })] })));
assert.equal(np.subtitle, 'Tool \u00b7 Lateralus \u00b7 Track 1');
for (const album of ['', 'Unknown', 'Unknown Album', ' tool ']) {
  np = nowPlaying(parts(dvr({ segments: [seg({ album })] })));
  assert.equal(np.subtitle, 'Tool \u00b7 Track 1', album);
}

// Top line keeps position/behind only, no track name redundancy.
const dc = dvrControls(parts(dvr()));
assert.doesNotMatch(dc.positionLabel, /Schism|Track/);
assert.match(dc.positionLabel, /behind live/);
assert.equal(dc.liveLabel, 'Go live');
assert.equal(dc.liveDisabled, false);

// Go Live optimistic pending: tap shows Going live, disables
// repeat taps, and the behind label anticipates live until a poll
// confirms behind ~0; a dropped/timed-out hold (held null again)
// reverts to the server rendering.
const going = dvrControls(parts(dvr()), { paused: false, goingLive: true });
assert.equal(going.liveLabel, 'Going live\u2026');
assert.equal(going.liveDisabled, true);
assert.match(going.positionLabel, /Going live\u2026$/);
assert.doesNotMatch(going.positionLabel, /behind live/);
const confirmed = dvrControls(parts(dvr({ live_mode: 'live', behind_live_seconds: 0 })),
  { paused: false, goingLive: true });
assert.equal(confirmed.liveLabel, 'Go live');
assert.equal(confirmed.liveDisabled, true);
assert.match(confirmed.positionLabel, /\u00b7 Live$/);
assert.equal(dvrControls(parts(dvr()), null).liveLabel, 'Go live');
assert.equal(dvrControls(parts(dvr()), { command: 'next' }).pendingCommand,
  'next');
// Track-line click / scrub seek optimistic pending: Jumping shows
// at once instead of the behind-live label, reverting with the hold.
const jumping = dvrControls(parts(dvr()), { jumping: true });
assert.match(jumping.positionLabel, /Jumping\u2026$/);
assert.doesNotMatch(jumping.positionLabel, /behind live/);
assert.match(dvrControls(parts(dvr()), null).positionLabel, /behind live/);
assert.equal(dc.pendingCommand, null);
// Live provenance, not behind amount, gates Go Live.
const autoRepeat = dvrControls(parts(dvr({ live_mode: 'live_waiting' })));
assert.equal(autoRepeat.liveDisabled, true);
assert.match(autoRepeat.positionLabel, /Live waiting$/);
const explicitNear = dvrControls(parts(dvr({
  live_mode: 'behind', behind_live_seconds: 0.5,
  position_seconds: 221.5, live_edge_seconds: 222,
})));
assert.equal(explicitNear.liveDisabled, false);
assert.match(explicitNear.positionLabel, /behind live$/);
const waitingAck = dvrControls(parts(dvr()), {
  paused: false, liveMode: 'live_waiting',
  positionSeconds: 49, liveEdgeSeconds: 222,
});
assert.equal(waitingAck.liveDisabled, true);
assert.match(waitingAck.positionLabel, /Live waiting$/);

// Buffer lifecycle: eviction notice is ghosted and unnumbered;
// long gaps fold into the prior track's gap diagnostic, with no
// silence line, and never count in Track N of N.
const lifeSegs = [
  seg({ start_seconds: 400, end_seconds: 580, closed: true, gap_seconds: 42,
        duration_seconds: 180, title: 'Side B One', artist: 'A' }),
  seg({ start_seconds: 622, end_seconds: 802, closed: true,
        duration_seconds: 180, title: 'Side B Two', artist: 'B' }),
  seg({ start_seconds: 900, end_seconds: 1080, closed: false,
        duration_seconds: 180, predicted_end_seconds: 1080,
        title: 'Side C One', artist: 'C' }),
];
const life = recordedTracks(parts(dvr({
  live_edge_seconds: 1080, segment_index: 2, segments: lifeSegs,
  evicted_tracks: 3,
  side_breaks: [{ at_seconds: 900, gap_seconds: 98 }],
})));
assert.deepEqual(life.lines.map((l) => [l.kind, l.text]), [
  ['notice', '3 oldest tracks dropped to fit buffer'],
  ['track', '1. Side B One \u2014 A \u00b7 3:00 (42.0s gap)'],
  ['track', '2. Side B Two \u2014 B \u00b7 3:00 (98.0s gap)'],
  ['track', '3. Side C One \u2014 C \u00b7 3:00'],
]);
assert.deepEqual(life.lines.map((l) => l.deleteSeconds),
  [null, 400, 622, null]);
// Notice line never seeks; track lines seek to their starts.
assert.deepEqual(life.lines.map((l) => l.seekSeconds),
  [null, 400, 622, 900]);
// Track N of N counts segments only, notice excluded.
np = nowPlaying(parts(dvr({ segments: lifeSegs, segment_index: 2,
  evicted_tracks: 3, side_breaks: [{ at_seconds: 900, gap_seconds: 98 }] }),
  { active: false, seconds: 1200 }));
assert.match(np.subtitle, /Track 3 of 3$/);
// Singular eviction, and the tile shows for one segment when
// eviction left something to explain.
const oneEvicted = recordedTracks(parts(dvr({ evicted_tracks: 1 })));
assert.equal(oneEvicted.shown, true);
assert.equal(oneEvicted.lines[0].text, '1 oldest track dropped to fit buffer');
// Short side breaks / gaps stay in the parenthetical.
const shortBreak = recordedTracks(parts(dvr({
  segments: twoSegs, segment_index: 1,
  side_breaks: [{ at_seconds: 143, gap_seconds: 3 }],
})));
assert.deepEqual(shortBreak.lines.map((l) => l.kind), ['track', 'track']);

// Second track starts unidentified: Now Playing and the Recorded
// list update to the default listing at once, even while live
// identification still names the previous track; identification
// then updates both.
const livePrev = (p) => {
  p.track.entries = { 1: { enabled: true, state: 'identified',
    title: 'Schism', artist: 'Tool',
    artwork_url: 'https://example.com/a.jpg' } };
  return p;
};
const pendingSecond = [
  seg({ closed: true, end_seconds: 143 }),
  seg({ start_seconds: 143, end_seconds: 200, name_state: 'pending',
        title: null, artist: null, artwork_url: '',
        duration_seconds: null, offset_seconds: null,
        sample_start_seconds: null, refined_start_seconds: null,
        predicted_end_seconds: null }),
];
np = nowPlaying(livePrev(parts(dvr({
  segments: pendingSecond, segment_index: 1,
  position_seconds: 150, live_edge_seconds: 200,
  behind_live_seconds: 50 }))));
assert.match(np.title, /Identifying Track/);
assert.equal(np.artUrl, '');
assert.match(np.subtitle, /Track 2$/);
assert.deepEqual(
  recordedTracks(parts(dvr({ segments: pendingSecond, segment_index: 1,
    live_edge_seconds: 200 }))).lines.map((l) => l.text),
  ['1. Schism \u2014 Tool \u00b7 4:25 - 6:48', '2. Unknown \u00b7 0:57']);
// Identified: both update to the name.
const namedSecond = [pendingSecond[0],
  seg({ start_seconds: 143, predicted_end_seconds: 551,
        title: 'Lose Control', artist: 'Teddy Swims' })];
np = nowPlaying(livePrev(parts(dvr({
  segments: namedSecond, segment_index: 1,
  position_seconds: 150, live_edge_seconds: 200,
  behind_live_seconds: 50 }))));
assert.equal(np.title, 'Lose Control');
assert.match(np.subtitle, /Teddy Swims \u00b7 Track 2$/);
// In the gap between segments (segment_index -1): no sticking on
// the previous track either.
np = nowPlaying(livePrev(parts(dvr({
  segments: pendingSecond, segment_index: -1,
  position_seconds: 145, live_edge_seconds: 200,
  behind_live_seconds: 55 }))));
assert.match(np.title, /Identifying Track/);
assert.match(np.subtitle, /Track 2$/);
// Past predicted end, no segment yet (crossfade): pending track 2
// in both tiles at once.
const crossfade = parts(dvr({
  segments: [seg()], segment_index: 0,
  position_seconds: 150, live_edge_seconds: 160,
  behind_live_seconds: 10 }));
np = nowPlaying(livePrev(crossfade));
assert.match(np.title, /Identifying Track/);
assert.match(np.subtitle, /Track 2$/);
const crossRec = recordedTracks(crossfade);
assert.equal(crossRec.shown, true);
assert.deepEqual(crossRec.lines.map((l) => l.text),
  ['1. Schism \u2014 Tool \u00b7 4:25 - 6:48', '2. Unknown \u00b7 0:17']);
// Neither the recording track nor the pending virtual one deletes;
// the virtual pending track is not clickable either.
assert.deepEqual(crossRec.lines.map((l) => l.deleteSeconds), [null, null]);
assert.deepEqual(crossRec.lines.map((l) => l.seekSeconds), [0, null]);
// Pausing the input closes the segment far past its predicted end:
// the unidentified tail row stays listed, not deleted with the close.
const closedTail = recordedTracks(parts(dvr({
  segments: [seg({ closed: true, end_seconds: 600 })],
  segment_index: 0, position_seconds: 150, live_edge_seconds: 600,
  behind_live_seconds: 450 }), { active: false, seconds: 600 }));
assert.deepEqual(closedTail.lines.map((l) => l.text),
  ['1. Schism \u2014 Tool \u00b7 4:25 - 6:48', '2. Unknown \u00b7 7:37']);
// A deleted middle track leaves no orphan gap
// diagnostic across its hole; neighbours keep their starts.
const afterDelete = recordedTracks(parts(dvr({
  live_edge_seconds: 900, segment_index: 1,
  deleted_ranges: [{ start_seconds: 400, end_seconds: 580 }],
  side_breaks: [{ at_seconds: 450, gap_seconds: 60 }],
  segments: [
    seg({ start_seconds: 0, end_seconds: 397, closed: true,
          gap_seconds: null, duration_seconds: 397, title: 'One' }),
    seg({ start_seconds: 583, end_seconds: 763, closed: true,
          duration_seconds: 180, title: 'Three' }),
    seg({ start_seconds: 766, end_seconds: 900, closed: false,
          duration_seconds: 180, predicted_end_seconds: 946,
          title: 'Four' }),
  ],
})));
assert.deepEqual(afterDelete.lines.map((l) => [l.kind, l.text, l.deleteSeconds]), [
  ['track', '1. One \u2014 Tool \u00b7 4:25 - 6:37', 0],
  ['track', '2. Three \u00b7 3:00 (3.0s gap)', 583],
  ['track', '3. Four \u00b7 3:00', null],
]);
// Deleted holes are excluded: neighbours seek to their own starts.
assert.deepEqual(afterDelete.lines.map((l) => l.seekSeconds), [0, 583, 766]);

// Recorded list does not repeat an artist matching the previous
// listed track (normalized case/whitespace), as on most albums.
// A different artist shows, and an Unknown line breaks the chain
// so the next identified artist shows again.
const artistLines = recordedTracks(parts(dvr({
  live_edge_seconds: 1080, segment_index: 5,
  segments: [
    seg({ start_seconds: 0, end_seconds: 180, closed: true,
          offset_seconds: 0, sample_start_seconds: 0,
          duration_seconds: 180, title: 'One', artist: 'Tool' }),
    seg({ start_seconds: 180, end_seconds: 360, closed: true,
          offset_seconds: 0, sample_start_seconds: 180,
          duration_seconds: 180, title: 'Two', artist: '  tool ' }),
    seg({ start_seconds: 360, end_seconds: 540, closed: true,
          name_state: 'pending', title: null, artist: null,
          duration_seconds: null, offset_seconds: null,
          sample_start_seconds: null, predicted_end_seconds: null }),
    seg({ start_seconds: 540, end_seconds: 720, closed: true,
          offset_seconds: 0, sample_start_seconds: 540,
          duration_seconds: 180, title: 'Three', artist: 'Tool' }),
    seg({ start_seconds: 720, end_seconds: 900, closed: true,
          offset_seconds: 0, sample_start_seconds: 720,
          duration_seconds: 180, title: 'Four', artist: 'Other Artist' }),
    seg({ start_seconds: 900, end_seconds: 1080, closed: false,
          offset_seconds: 0, sample_start_seconds: 900,
          duration_seconds: 180, predicted_end_seconds: 1080,
          title: 'Five', artist: 'Other   Artist' }),
  ],
})));
assert.deepEqual(artistLines.lines.map((l) => l.text), [
  '1. One \u2014 Tool \u00b7 3:00',
  '2. Two \u00b7 3:00',
  '3. Unknown \u00b7 3:00',
  '4. Three \u2014 Tool \u00b7 3:00',
  '5. Four \u2014 Other Artist \u00b7 3:00',
  '6. Five \u00b7 3:00',
]);

// Scrub bar: recorded extent is the forward limit, catalog
// duration the bar length, offset anchor for a mid-track start.
let scrub = dvrScrub(parts(dvr({
  segments: [seg({ offset_seconds: 0, sample_start_seconds: 0,
                   predicted_end_seconds: 408 })],
  position_seconds: 49, live_edge_seconds: 100,
  behind_live_seconds: 51 })));
assert.equal(scrub.shown, true);
assert.equal(scrub.maxSeconds, 408);
assert.equal(scrub.valueSeconds, 49);
assert.equal(scrub.recordedSeconds, 100);
assert.ok(Math.abs(scrub.recordedFraction - 100 / 408) < 1e-9);
assert.equal(scrub.label, '0:49 / 6:48');
// Dropping past the recorded end snaps to it; when that end is
// the live edge of a still-recording track, the drop goes live
// instead of seeking to a stale edge snapshot.
assert.deepEqual(dvrSeekIntent(parts(dvr({
  segments: [seg({ offset_seconds: 0, sample_start_seconds: 0,
                   predicted_end_seconds: 408 })],
  position_seconds: 49, live_edge_seconds: 100,
  behind_live_seconds: 51 })), 300),
  { name: 'dvr.transport', args: { command: 'go_live' },
    held: { jumping: true, positionSeconds: 100, positionFrozen: true, liveEdgeSeconds: 100,
      paused: false, liveMode: 'live', goingLive: true } });
assert.equal(dvrSeekIntent(parts(dvr({
  segments: [seg({ offset_seconds: 0, sample_start_seconds: 0,
                   predicted_end_seconds: 408 })],
  position_seconds: 49, live_edge_seconds: 100,
  behind_live_seconds: 51 })), 99).args.position, 99);
// Fractional recorded end: paint clamps the input to it and the
// 0.1 step reads back below it; that drop still goes live.
assert.equal(dvrSeekIntent(parts(dvr({
  segments: [seg({ offset_seconds: 0, sample_start_seconds: 0,
                   predicted_end_seconds: 408 })],
  position_seconds: 49, live_edge_seconds: 100.37,
  behind_live_seconds: 51.37 })), 100.3).args.command, 'go_live');
assert.equal(dvrSeekIntent(parts(dvr({
  segments: [seg({ offset_seconds: 0, sample_start_seconds: 0,
                   predicted_end_seconds: 408 })],
  position_seconds: 49, live_edge_seconds: 100,
  behind_live_seconds: 51 })), -5).args.position, 0);
// Mid-track start: true position, earliest scrub is the first
// recorded sample, recorded extent caps at catalog duration.
scrub = dvrScrub(parts(dvr()));
assert.equal(scrub.minSeconds, 265);
assert.equal(scrub.valueSeconds, 314);
assert.equal(scrub.recordedSeconds, 408);
assert.equal(dvrSeekIntent(parts(dvr()), 0).args.position, 0);
// Mid-track start still recording: recorded fill starts at the
// earliest recorded within-track position, not at 0, and both
// seek ends clamp to the recorded extent.
scrub = dvrScrub(parts(dvr({ live_edge_seconds: 100 })));
assert.equal(scrub.minSeconds, 265);
assert.equal(scrub.recordedSeconds, 365);
assert.ok(Math.abs(scrub.recordedStartFraction - 265 / 408) < 1e-9);
assert.ok(Math.abs(scrub.recordedFraction - 365 / 408) < 1e-9);
assert.equal(dvrScrub(parts(dvr({ live_edge_seconds: 100 })), 0).valueSeconds, 265);
assert.equal(dvrScrub(parts(dvr({ live_edge_seconds: 100 })), 408).valueSeconds, 365);
assert.equal(dvrSeekIntent(parts(dvr({ live_edge_seconds: 100 })), 0).args.position, 0);
assert.equal(dvrSeekIntent(parts(dvr({ live_edge_seconds: 100 })), 408).args.command, 'go_live');
// Screenshot regression (2026-12-10 Better Together): segment
// starts 82.5 s into the recording, offset anchor puts that at
// 1:05 within the 3:28 track; live at 1:46, so the recorded
// region is 31.5%..51.0% of the bar and the thumb sits at 51.0%,
// not mapped from the segment start as if it were track zero.
scrub = dvrScrub(parts(dvr({
  segments: [seg({ start_seconds: 82.5, end_seconds: 123.030867,
                   duration_seconds: 207.679,
                   offset_seconds: 70.469133,
                   sample_start_seconds: 87.5,
                   predicted_end_seconds: 224.71 })],
  position_seconds: 123.030867, live_edge_seconds: 123.030867,
  behind_live_seconds: 0 })));
assert.ok(Math.abs(scrub.minSeconds - 65.469133) < 1e-6);
assert.ok(Math.abs(scrub.valueSeconds - 106) < 1e-6);
assert.ok(Math.abs(scrub.recordedSeconds - 106) < 1e-6);
assert.ok(Math.abs(scrub.recordedStartFraction - 65.469133 / 207.679) < 1e-9);
assert.ok(Math.abs(scrub.valueFraction - 106 / 207.679) < 1e-9);
assert.ok(Math.abs(scrub.recordedFraction - 106 / 207.679) < 1e-9);
assert.equal(scrub.label, '1:46 / 3:28');
// Unknown duration: bar spans the recorded extent, forward limit
// is the live edge.
scrub = dvrScrub(parts(dvr({
  segments: pendingSecond, segment_index: 1,
  position_seconds: 160, live_edge_seconds: 200,
  behind_live_seconds: 40 })));
assert.equal(scrub.maxSeconds, 57);
assert.equal(scrub.valueSeconds, 17);
assert.equal(scrub.recordedSeconds, 57);
assert.equal(dvrSeekIntent(parts(dvr({
  segments: pendingSecond, segment_index: 1,
  position_seconds: 160, live_edge_seconds: 200,
  behind_live_seconds: 40 })), 999).args.command, 'go_live');
// Same drop with recording stopped is a seek snapped to the end:
// there is no live edge to join.
assert.equal(dvrSeekIntent(parts(dvr({
  segments: pendingSecond, segment_index: 1,
  position_seconds: 160, live_edge_seconds: 200,
  behind_live_seconds: 40 }), { active: false, seconds: 200 }), 999).args.position, 200);
// Closed segment: recorded extent ends at programme end, silence
// after it is not scrub-able track.
scrub = dvrScrub(parts(dvr({
  segments: [seg({ closed: true, end_seconds: 143,
                   offset_seconds: 0, sample_start_seconds: 0 }),
             pendingSecond[1]],
  segment_index: 0, position_seconds: 49, live_edge_seconds: 300,
  behind_live_seconds: 251 })));
assert.equal(scrub.recordedSeconds, 143);
// Dropping past a closed track's end advances to the next track,
// not its programme end (the inter-track silence) and not live:
// recording has moved on into later tracks.
assert.deepEqual(dvrSeekIntent(parts(dvr({
  segments: [seg({ closed: true, end_seconds: 143,
                   offset_seconds: 0, sample_start_seconds: 0 }),
             pendingSecond[1]],
  segment_index: 0, position_seconds: 49, live_edge_seconds: 300,
  behind_live_seconds: 251 })), Infinity).args,
  { command: 'seek', position: 143 });
// The Man regression: closed track, gap, open next track -- past
// the end lands on the next track's start, past the gap.
assert.deepEqual(dvrSeekIntent(parts(dvr({
  segments: [seg({ closed: true, start_seconds: 711.1, end_seconds: 895.6,
                   offset_seconds: 23.146447,
                   sample_start_seconds: 734.208937,
                   duration_seconds: 190.363, title: 'The Man',
                   track_id: '488840235' }),
             seg({ start_seconds: 898.6, end_seconds: 965.1,
                   title: 'Right Now', track_id: '283136' })],
  segment_index: 0, position_seconds: 793.7, live_edge_seconds: 965.1,
  behind_live_seconds: 171.3, loop_mode: 'repeat_all' })), Infinity).args,
  { command: 'seek', position: 898.6 });
// Repeat Track: past the end loops the track instead.
assert.deepEqual(dvrSeekIntent(parts(dvr({
  segments: [seg({ closed: true, end_seconds: 143,
                   offset_seconds: 0, sample_start_seconds: 0 }),
             pendingSecond[1]],
  segment_index: 0, position_seconds: 49, live_edge_seconds: 300,
  behind_live_seconds: 251, loop_mode: 'repeat_track' })), Infinity).args,
  { command: 'seek', position: 0 });
// Past the last closed track while recording continues: go live.
assert.equal(dvrSeekIntent(parts(dvr({
  segments: [seg({ closed: true, end_seconds: 143,
                   offset_seconds: 0, sample_start_seconds: 0 })],
  segment_index: 0, position_seconds: 49, live_edge_seconds: 300,
  behind_live_seconds: 251 })), Infinity).args.command, 'go_live');
// Duplicate open segment of the same track is not the next track:
// past the closed end goes live while it is still recording.
assert.equal(dvrSeekIntent(parts(dvr({
  segments: [seg({ closed: true, end_seconds: 143,
                   offset_seconds: 0, sample_start_seconds: 0,
                   track_id: '42' }),
             seg({ start_seconds: 140, end_seconds: 300, track_id: '42' })],
  segment_index: 0, position_seconds: 49, live_edge_seconds: 300,
  behind_live_seconds: 251 })), Infinity).args.command, 'go_live');
// Finished side, Repeat All, past the last track: loop to first.
assert.deepEqual(dvrSeekIntent(parts(dvr({
  segments: [seg({ closed: true, end_seconds: 143,
                   offset_seconds: 0, sample_start_seconds: 0 }),
             seg({ start_seconds: 146, end_seconds: 300, closed: true,
                   offset_seconds: 0, sample_start_seconds: 146 })],
  segment_index: 1, position_seconds: 200, live_edge_seconds: 300,
  behind_live_seconds: 100, loop_mode: 'repeat_all' }),
  { active: false, seconds: 300 }), Infinity).args,
  { command: 'seek', position: 0 });
// DVR off: no bar, no intent.
assert.equal(dvrScrub(parts(dvr({ enabled: false }))).shown, false);
assert.equal(dvrSeekIntent(parts(dvr({ enabled: false })), 10), null);

// Optimistic scrub drop: the held target, not the stale server
// copy, drives the bar and stays frozen there until sequenced
// state converges, rather than extrapolating ahead of delayed
// playback and snapping back. No timeout is involved.
{
  const stale = parts(dvr({
    segments: [seg({ offset_seconds: 0, sample_start_seconds: 0,
                     predicted_end_seconds: 408 })],
    position_seconds: 49, live_edge_seconds: 100,
    behind_live_seconds: 51 }));
  const intent = dvrSeekIntent(stale, 80);
  assert.equal(intent.held.positionSeconds, 80);
  assert.equal(dvrScrub(stale, null, intent.held, 0).valueSeconds, 80);
  assert.equal(dvrScrub(stale, null, intent.held, 1).valueSeconds, 80);
  assert.match(dvrControls(stale, intent.held, 1).positionLabel, /1:20/);
}

// Red-x isolation: the delegated click handler checks delete
// first and returns before any seek jump can fire.
const homeDvr = readFileSync(
  new URL('../nginx/static/page/home/home_dvr_manifest.js', import.meta.url), 'utf8');
const clickHandler = homeDvr.slice(homeDvr.indexOf("lines.addEventListener('click'"));
assert.ok(clickHandler.indexOf('[data-delete]') >= 0
  && clickHandler.indexOf('[data-delete]') < clickHandler.indexOf('[data-seek]'));
assert.match(clickHandler, /\}\s*return;\s*\}\s*const row = event\.target\.closest\('\[data-seek\]'\)/);

// The Home DVR coordinator module graph must link: a missing
// export here blanks the whole Home page at load.
const coordinator = await import('../nginx/static/page/home/home_dvr.js');
assert.equal(typeof coordinator.drawDvr, 'function');
assert.equal(typeof coordinator.initDvr, 'function');

// Held ack state and bounded clock extrapolation.
{
  // Pre-rename alias in a held ack displays canonical.
  const ackHeld = { state: 'paused', paused: true, loopMode: 'repeat_side',
    positionSeconds: 60, liveEdgeSeconds: 100 };
  const acked = dvrControls(parts(dvr()), ackHeld, 1);
  assert.equal(acked.paused, true);
  assert.equal(acked.loopMode, 'repeat_all');
  assert.equal(acked.loopLabel, 'Repeat all');
  // Ended shows Play (paused) so the toggle restarts.
  const ended = dvrControls(parts(dvr({
    state: 'ended', paused: false, position_seconds: 200,
    live_edge_seconds: 200, behind_live_seconds: 0 })), null, 0);
  assert.equal(ended.paused, true);
  assert.match(acked.positionLabel, /5:25 \/ 6:48/);
  assert.match(acked.positionLabel, /0:41 behind live/);
  const playing = dvrControls(parts(dvr({
    position_seconds: 60, live_edge_seconds: 100,
    behind_live_seconds: 40, state: 'playing', paused: false })), null, 1);
  assert.match(playing.positionLabel, /5:26 \/ 6:48/);
  assert.match(playing.positionLabel, /0:40 behind live/);
  const capped = dvrControls(parts(dvr({
    position_seconds: 60, live_edge_seconds: 100,
    behind_live_seconds: 40, state: 'playing', paused: false })), null, 30);
  assert.match(capped.positionLabel, /5:27 \/ 6:48/);
  const scrubAck = dvrScrub(parts(dvr()), null, ackHeld, 0);
  assert.equal(scrubAck.valueSeconds, 325);
}

// Sequenced pending state settles at the reply part-version.
{
  const { Pending } = await import('../nginx/static/shared/pending.js');
  let now = 1000;
  const pending = new Pending(() => now);
  pending.markSequenced('dvr', { paused: true }, 12, 'repeat');
  now += 60000;
  pending.settle(11, false, { repeat: 11 });
  assert.deepEqual(pending.value('dvr', null), { paused: true });
  pending.settle(11, false, { repeat: 12 });
  assert.equal(pending.value('dvr', null), null);
}

// Loop ack confirmation is sequenced by part-version.
{
  const { LoopSelector } = await import(
    '../nginx/static/page/home/home_dvr_transport.js');
  const selector = new LoopSelector(
    async () => ({ ok: true, version: 12, result: { ack: { ok: true } } }),
    () => {});
  selector.tap();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(selector.display('once', 11), 'repeat_all');
  assert.equal(selector.display('repeat_side', 12), 'repeat_all');
  assert.equal(selector.display('repeat_track', 13), 'repeat_track');
}

// Clock redraws must not rebuild the loop button's contents: replacing
// innerHTML between mousedown and mouseup eats the click, so taps
// landing across a 250 ms repaint intermittently do nothing.
{
  const { drawTransport } = await import(
    '../nginx/static/page/home/home_dvr_transport.js');
  let htmlSets = 0;
  const el = () => { const e = { _text: '', textSets: 0, disabled: false, attrs: {},
    setAttribute(k, v) { this.attrs[k] = v; },
    getAttribute(k) { return this.attrs[k] ?? null; } };
    Object.defineProperty(e, 'textContent', {
      get() { return this._text; },
      set(v) { this.textSets += 1; this._text = v; } });
    return e; };
  const loop = el();
  Object.defineProperty(loop, 'innerHTML', {
    get() { return this._html || ''; },
    set(v) { htmlSets += 1; this._html = v; } });
  const els = { 'dvr-position': el(), 'dvr-playpause': el(),
    'dvr-live': el(), 'dvr-prev': el(), 'dvr-next': el(),
    'dvr-loop': loop };
  globalThis.document = { getElementById: (id) => els[id] };
  const pending = { value: () => null };
  const view = { partVersions: { repeat: 1 }, partReceivedAt: {},
    receivedAt: Date.now() / 1000 };
  drawTransport(parts(dvr({ loop_mode: 'once' })), pending, view);
  drawTransport(parts(dvr({ loop_mode: 'once' })), pending, view);
  drawTransport(parts(dvr({ loop_mode: 'once' })), pending, view);
  assert.equal(htmlSets, 1, 'same mode redraws keep button contents');
  drawTransport(parts(dvr({ loop_mode: 'repeat_all' })), pending, view);
  assert.equal(htmlSets, 2, 'mode change redraws button contents');
  assert.equal(loop.getAttribute('data-loop-mode'), 'repeat_all');
  for (const id of ['dvr-position', 'dvr-playpause', 'dvr-live']) {
    assert.equal(els[id].textSets, 1, id + ' label set once across redraws');
  }
  delete globalThis.document;
}

// Polls merge by part-version; equal versions merge fast fields.
{
  const { StateStream } = await import('../nginx/static/shared/state_stream.js');
  const stream = Object.create(StateStream.prototype);
  stream.base = '/api/v1';
  stream._gone = false;
  stream._view = { boot: 'b', version: 10, time: 0,
    parts: { repeat: { block: { dvr: { paused: true } } } },
    partVersions: { repeat: 10 } };
  stream.onChange = () => {};
  globalThis.document = { hidden: false };
  globalThis.fetch = async () => ({ ok: true, json: async () => ({
    boot: 'b', version: 9, part_versions: { repeat: 9 },
    parts: { repeat: { block: { dvr: { paused: false } } } } }) });
  let stop = stream.pollParts(['repeat'], 100000);
  await new Promise((r) => setTimeout(r, 10));
  stop();
  assert.equal(stream.view.parts.repeat.block.dvr.paused, true);
  globalThis.fetch = async () => ({ ok: true, json: async () => ({
    boot: 'b', version: 10, part_versions: { repeat: 10 },
    parts: { repeat: { block: { dvr: { paused: true, position_seconds: 5 } } } } }) });
  stop = stream.pollParts(['repeat'], 100000);
  await new Promise((r) => setTimeout(r, 10));
  stop();
  assert.equal(stream.view.parts.repeat.block.dvr.position_seconds, 5);
  globalThis.fetch = async () => ({ ok: true, json: async () => ({
    boot: 'b', version: 12, part_versions: { repeat: 11 },
    parts: { repeat: { block: { dvr: { paused: false, position_seconds: 6 } } } } }) });
  stop = stream.pollParts(['repeat'], 100000);
  await new Promise((r) => setTimeout(r, 10));
  stop();
  assert.equal(stream.view.parts.repeat.block.dvr.paused, false);
  assert.equal(stream.view.partVersions.repeat, 11);
  globalThis.fetch = async () => ({ ok: true, json: async () => ({
    boot: 'b', version: 12, part_versions: { repeat: 10 },
    parts: { repeat: { block: { dvr: { paused: true, position_seconds: 5 } } } } }) });
  stop = stream.pollParts(['repeat'], 100000);
  await new Promise((r) => setTimeout(r, 10));
  stop();
  assert.equal(stream.view.parts.repeat.block.dvr.paused, false);
  delete globalThis.document;
  delete globalThis.fetch;
}



// Scrub wiring: recorded extent/progress are separate fills, while
// dragging stays native range behavior (input clamps, change seeks
// on release, including outside the bounds).
const scrubJs = readFileSync(new URL(
  '../nginx/static/page/home/home_dvr_scrub.js', import.meta.url), 'utf8');
const homeCss = readFileSync(new URL(
  '../nginx/static/page/home.css', import.meta.url), 'utf8');
assert.ok(scrubJs.includes('els.fill.style.left'));
assert.ok(!scrubJs.includes('marginLeft'));
assert.ok(scrubJs.includes("addEventListener('input'"));
assert.ok(scrubJs.includes("addEventListener('change'"));
// The raw overshoot reaches the intent so past-the-end can go
// live; paint alone snaps the thumb to the recorded end and the
// step-rounded readback would hide the overshoot.
assert.ok(scrubJs.includes('pastRecordedEnd ? Infinity : dropped'));
assert.ok(!scrubJs.includes('pointermove'));
assert.ok(!scrubJs.includes('setPointerCapture'));
assert.ok(homeCss.includes('.dvr-scrub-recorded{position:absolute;left:0;right:0;top:50%;height:10px;border-radius:999px;background:var(--color-surface-muted);transform:translateY(-50%);pointer-events:none;}'));
assert.ok(homeCss.includes('.dvr-scrub-recorded-fill{position:absolute;top:0;bottom:0;border-radius:999px;background:var(--color-accent);opacity:.28;}'));
assert.ok(homeCss.includes('.dvr-scrub-progress-fill{position:absolute'));
assert.ok(scrubJs.includes('dvr-scrub-progress-fill'));
assert.ok(scrubJs.includes('els.progress.style.width'));
assert.ok(homeCss.includes('#dvr-scrub{position:relative;z-index:1;background:transparent;-webkit-appearance:none;appearance:none;}'));
assert.ok(homeCss.includes('#dvr-scrub::-webkit-slider-runnable-track{background:transparent;-webkit-appearance:none;appearance:none;}'));
assert.ok(homeCss.includes('#dvr-scrub::-webkit-slider-thumb{'));
assert.ok(homeCss.includes('background:var(--color-surface);border:1px solid var(--color-border-card)'));
// Unknown-track dummy art occupies the artwork box, so identifying
// a track does not resize the card.
assert.ok(homeCss.includes('.now-playing-icon{width:72px;height:72px;'));

console.log('test_dvr_recording_tile: all passed');

// Same guard for the classic Repeat Play button, redrawn on every
// state poll: an unchanged label must not replace its text node.
{
  const { drawRepeat } = await import(
    '../nginx/static/page/home/home_repeat.js');
  let textSets = 0;
  const btn = { _text: '', hidden: false, disabled: false, title: '',
    classList: { toggle() {} }, setAttribute() {} };
  Object.defineProperty(btn, 'textContent', {
    get() { return this._text; },
    set(v) { textSets += 1; this._text = v; } });
  globalThis.document = {
    getElementById: (id) => id === 'repeat-btn' ? btn : null,
    querySelector: () => null,
    body: { classList: { toggle() {} } },
  };
  const view = { parts: { session: { active: true },
    repeat: { block: { enabled: true, recording: { bytes: 10 },
      replay: {}, dvr: { enabled: false } } } } };
  const pending = { value: () => null };
  drawRepeat(view, pending);
  drawRepeat(view, pending);
  drawRepeat(view, pending);
  assert.equal(textSets, 1, 'repeat label set once across redraws');
  delete globalThis.document;
}
