// Buffered playback (DVR) derivations from the state parts: segment
// selection, transport controls, scrub, Now Recording and Recorded.
// Pure functions of view.parts (p below): no DOM, no clock, no storage.
import { IDENTIFYING, block, clock, cleanText, normalizedArtist, safeArtUrl } from './state_view_helpers.js';

export const dvrSegments = (d) => (Array.isArray(d.segments) ? d.segments : []);

// The next track once the last segment is believed done -- programme
// continuing past its predicted end (crossfade / too-short gap), so
// no segment exists for it yet. Closed or open, side ended or not:
// recorded programme past the predicted end is an unidentified tail
// track, not silence. Pausing the input closes the segment; the
// tail row must not vanish with it.
function pendingNextSegment(p, d, segments) {
  const last = segments[segments.length - 1];
  const liveEdge = Number(d.live_edge_seconds) || 0;
  const predictedEnd = last ? Number(last.predicted_end_seconds) || 0 : 0;
  const recordedEnd = last && last.closed
    ? Number(last.end_seconds) || 0 : liveEdge;
  if (!d.enabled || !last || !(predictedEnd > (Number(last.start_seconds) || 0))
      || recordedEnd <= predictedEnd) return null;
  return {
    start_seconds: predictedEnd, end_seconds: recordedEnd, closed: false,
    name_state: 'pending', title: null, artist: null, artwork_url: '',
    duration_seconds: null, virtual: true,
  };
}

// { seg, index } at the playback position, or null with DVR off /
// before the first segment. segment_index is -1 in a gap: the
// previous track has ended there, so the next one (real, or the
// pending virtual one past a predicted end) is what is playing
// next, unidentified until naming lands -- never the previous
// track's name/artwork sticking over the boundary.
export function playbackSegment(p, held = null) {
  const d = block(p).dvr || {};
  if (!d.enabled) return null;
  const segments = dvrSegments(d);
  const heldPosition = held && held.positionSeconds;
  const position = Number.isFinite(Number(heldPosition))
    && heldPosition !== null && heldPosition !== undefined
    ? Number(heldPosition) : Number(d.position_seconds) || 0;
  // A held command position is the local playback truth until its
  // sequenced state copy arrives, so segment selection follows it
  // rather than the server copy's segment_index.
  let index = Number.isInteger(d.segment_index) ? d.segment_index : -1;
  if (position !== (Number(d.position_seconds) || 0) || heldPosition != null) {
    index = segments.findIndex((seg) =>
      position < (Number(seg.end_seconds) || 0)
      || position < (Number(seg.start_seconds) || 0));
    if (index === -1 && segments.length) index = segments.length - 1;
    else if (index > 0
        && position < (Number(segments[index].start_seconds) || 0)
        && position < (Number(segments[index - 1].end_seconds) || 0)) {
      index -= 1;
    }
  }
  const pending = pendingNextSegment(p, d, segments);
  // The virtual next track only takes over once playback reaches
  // the open segment it splits; a stale predicted end must not
  // hijack an earlier closed track still playing behind live.
  const last = segments[segments.length - 1];
  if (pending && position >= pending.start_seconds
      && position >= (Number(last.start_seconds) || 0)) {
    return { seg: pending, index: segments.length };
  }
  if (index >= 0 && segments[index]) return { seg: segments[index], index };
  const next = segments.findIndex((s) => position < (Number(s.end_seconds) || 0)
    || position < (Number(s.start_seconds) || 0));
  if (next > 0 && position >= (Number(segments[next - 1].end_seconds) || 0)) {
    return { seg: segments[next], index: next };
  }
  if (next === -1 && segments.length
      && position >= (Number(segments[segments.length - 1].end_seconds) || 0)
      && pending) {
    return { seg: pending, index: segments.length };
  }
  return null;
}

// Position within a named segment at recording time pos. The offset
// anchor is authoritative: a stream started mid-track has a refined
// start before the recording, so this is offset + (pos - sample),
// not pos - segment start.
function withinTrack(seg, pos) {
  if (seg.offset_seconds != null && Number.isFinite(Number(seg.offset_seconds))
      && Number.isFinite(Number(seg.sample_start_seconds))) {
    return Number(seg.offset_seconds) + (pos - Number(seg.sample_start_seconds));
  }
  return pos - (Number(seg.refined_start_seconds ?? seg.start_seconds) || 0);
}

// The side is over when recording has stopped with a recording held:
// silence on the input ended the session, so the segment count is
// the final track total.
export function sideEnded(p) {
  const rec = block(p).recording || {};
  const d = block(p).dvr || {};
  return !!d.enabled && !rec.active && Number(rec.seconds) > 0
    && dvrSegments(d).length > 0;
}

export const LOOP_LABELS = { once: 'Play once', repeat_all: 'Repeat all', repeat_track: 'Repeat track' };
// "repeat_side" is the pre-rename name; accepted, never emitted.
export function normalizeLoopMode(mode) {
  return mode === 'repeat_side' ? 'repeat_all' : mode;
}
const BEHIND_LIVE_LABEL_SECONDS = 1;
// Mirrors Transport::kLiveEpsilonS in the monitor.
const LIVE_EDGE_EPSILON_SECONDS = 0.25;
const CLOCK_EXTRAPOLATION_SECONDS = 2;

// Playback/recording clocks between sequenced state reads. held may
// carry the command ack's authoritative position/live edge; elapsed
// is seconds since that ack or state copy was received. A frozen held
// position is a commanded target awaiting its sequenced state copy:
// it stays put (the live edge still advances) so local extrapolation
// cannot run ahead of the delayed playback and then snap back when
// the copy converges. Otherwise position advances only while not
// paused, the live edge only while recording, neither passing other.
function dvrClock(p, held = null, elapsed = 0) {
  const d = block(p).dvr || {};
  const finite = (v) => Number.isFinite(Number(v)) && v !== null && v !== undefined;
  let position = finite(held && held.positionSeconds)
    ? Number(held.positionSeconds) : Number(d.position_seconds) || 0;
  let liveEdge = finite(held && held.liveEdgeSeconds)
    ? Number(held.liveEdgeSeconds) : Number(d.live_edge_seconds) || 0;
  const paused = (held && held.paused !== undefined
    ? !!held.paused : !!d.paused || d.state === 'paused')
    || (held && held.state) === 'ended' || d.state === 'ended';
  const recording = !!((block(p).recording || {}).active);
  const step = Math.min(CLOCK_EXTRAPOLATION_SECONDS,
    Math.max(0, Number(elapsed) || 0));
  const baseBehind = finite(held && held.positionSeconds)
    && finite(held && held.liveEdgeSeconds)
    ? Math.max(0, liveEdge - position)
    : Number(d.behind_live_seconds) || 0;
  const frozen = !!(held && held.positionFrozen);
  if (recording) liveEdge += step;
  if (!paused && !frozen) position = Math.min(liveEdge, position + step);
  const behind = frozen
    ? Math.max(0, liveEdge - position)
    : Math.max(0,
      baseBehind + (recording ? step : 0) - (paused ? 0 : step));
  return { position, liveEdge, behind, paused };
}

// Buffered playback controls (DVR), from block.dvr and any held ack state.
export function dvrControls(p, held = null, elapsed = 0) {
  const d = block(p).dvr || {};
  const { position, liveEdge, behind } = dvrClock(p, held, elapsed);
  const playback = playbackSegment(p, held);
  const curSeg = playback ? playback.seg : {};
  // Catalog duration wins when the current segment is named with one:
  // position within the track / track length, not recording-so-far.
  const catalogDuration = Number(curSeg.duration_seconds) || 0;
  let positionLabel;
  if (catalogDuration > 0) {
    const within = Math.min(Math.max(0, withinTrack(curSeg, position)), catalogDuration);
    positionLabel = clock(within) + ' / ' + clock(catalogDuration);
  } else if (playback) {
    const start = Number(curSeg.start_seconds) || 0;
    positionLabel = clock(Math.max(0, position - start))
      + ' / ' + clock(Math.max(0, liveEdge - start));
  } else {
    positionLabel = clock(position) + ' / ' + clock(liveEdge);
  }
  // Track number/name now live in the Now Playing / Now Recording
  // tiles; this line keeps only position and behind-live.
  const liveMode = (held && held.liveMode) || d.live_mode
    || (behind > BEHIND_LIVE_LABEL_SECONDS ? 'behind' : 'live');
  const goingLive = !!(held && held.goingLive) && liveMode === 'behind';
  // A track-line click / scrub seek has no button of its own to
  // flip, so the held tap shows Jumping until its ack lands.
  const jumping = !!(held && held.jumping);
  positionLabel += goingLive ? ' \u00b7 Going live\u2026'
    : jumping ? ' \u00b7 Jumping\u2026'
    : liveMode === 'behind'
      ? ' \u00b7 \u2212' + clock(behind) + ' behind live'
      : liveMode === 'live_waiting' ? ' \u00b7 Live waiting' : ' \u00b7 Live';
  const loopMode = normalizeLoopMode(
    (held && held.loopMode) || d.loop_mode) || 'once';
  return {
    shown: !!d.enabled,
    state: (held && held.state) || d.state || 'live',
    // Ended shows Play: the toggle there restarts from the first track.
    paused: (held && held.paused !== undefined
      ? !!held.paused : !!d.paused || d.state === 'paused')
      || (held && held.state) === 'ended' || d.state === 'ended',
    loopMode,
    loopLabel: LOOP_LABELS[loopMode] || LOOP_LABELS.once,
    positionLabel,
    liveLabel: goingLive ? 'Going live\u2026' : 'Go live',
    liveMode,
    liveDisabled: liveMode !== 'behind' || goingLive,
    pendingCommand: held && held.command ? held.command : null,
  };
}

// { shown, minSeconds, maxSeconds, valueSeconds, recordedSeconds,
// valueFraction, recordedStartFraction, recordedFraction, label }
// for the Now Playing
// track scrub bar (DVR). The bar spans the track: catalog
// duration when named, else the recorded extent so far. The
// recorded portion is how far forward it can be scrubbed -- the
// segment end when closed, the live edge while still recording --
// anchored by the recognition offset, so a mid-track start shows
// its true position and only the recorded part is reachable.
// Silence between segments is never part of a track's bar: a
// closed segment's recorded extent ends at its programme end.
export function dvrScrub(p, valueOverride = null, held = null, elapsed = 0) {
  const hidden = { shown: false, minSeconds: 0, maxSeconds: 0, valueSeconds: 0,
    recordedSeconds: 0, valueFraction: 0, recordedStartFraction: 0,
    recordedFraction: 0, label: '' };
  const d = block(p).dvr || {};
  const playback = playbackSegment(p, held);
  if (!playback) return hidden;
  const seg = playback.seg;
  const { position, liveEdge } = dvrClock(p, held, elapsed);
  const segStart = Number(seg.start_seconds) || 0;
  const anchor = segStart - withinTrack(seg, segStart);
  const duration = Number(seg.duration_seconds) || 0;
  const recordedEnd = seg.closed
    ? Number(seg.end_seconds) || segStart
    : Math.max(segStart, liveEdge);
  const recorded = Math.max(0, recordedEnd - anchor);
  const within = Math.max(0, position - anchor);
  const max = duration > 0 ? duration : Math.max(recorded, within);
  if (!(max > 0)) return hidden;
  const min = Math.min(max, Math.max(0, segStart - anchor));
  const recordedSeconds = Math.min(max, Math.max(min, recorded));
  const valueSeconds = valueOverride == null
    ? Math.min(max, Math.max(min, within))
    : Math.min(recordedSeconds, Math.max(min, Number(valueOverride) || 0));
  const label = clock(valueSeconds) + ' / ' + clock(max);
  return {
    shown: true, minSeconds: min, maxSeconds: max, valueSeconds,
    recordedSeconds,
    valueFraction: valueSeconds / max,
    recordedStartFraction: min / max,
    recordedFraction: recordedSeconds / max,
    label,
  };
}

// The dvr.transport intent for a scrub-bar drop (seconds within
// the track). The drop snaps to the recorded extent: never before
// the segment's first recorded sample, never past what is recorded.
// Dropping at or past that end goes live when the end is the live
// edge of a still-recording track, rather than seeking to a
// snapshot of an edge that has already moved on. Dropping past a
// closed track's end advances like Next -- the next track's start,
// live when recording has moved past the last track, the first
// track under Repeat All once finished -- except Repeat Track,
// which loops the track. Seeking to the programme end itself would
// land in the inter-track silence (or snap back in the UI while
// the seek ack still reports the old position).
export function dvrSeekIntent(p, withinSeconds) {
  const scrub = dvrScrub(p);
  if (!scrub.shown) return null;
  const d = block(p).dvr || {};
  const playback = playbackSegment(p);
  const seg = playback.seg;
  const segStart = Number(seg.start_seconds) || 0;
  const anchor = segStart - withinTrack(seg, segStart);
  const dropped = Number(withinSeconds) || 0;
  const recordedEnd = anchor + scrub.recordedSeconds;
  const liveEdge = Number(d.live_edge_seconds) || 0;
  const recording = !!(block(p).recording || {}).active;
  const heldAt = (position, extra = {}) => ({
    jumping: true, positionSeconds: position, positionFrozen: true,
    liveEdgeSeconds: liveEdge, paused: !!d.paused,
    liveMode: liveEdge - position <= LIVE_EDGE_EPSILON_SECONDS
      ? 'live' : 'behind', ...extra,
  });
  const goLive = () => ({ name: 'dvr.transport',
    args: { command: 'go_live' },
    held: heldAt(liveEdge, { paused: false, goingLive: true }) });
  if (dropped >= scrub.recordedSeconds - LIVE_EDGE_EPSILON_SECONDS
      && recording
      && liveEdge - recordedEnd <= LIVE_EDGE_EPSILON_SECONDS) {
    return goLive();
  }
  if (dropped > scrub.recordedSeconds && seg.closed) {
    const loopMode = normalizeLoopMode(d.loop_mode) || 'once';
    const seek = (position) => ({ name: 'dvr.transport',
      args: { command: 'seek', position }, held: heldAt(position) });
    if (loopMode === 'repeat_track') return seek(segStart);
    // Skip a duplicate open segment overlapping this track (same
    // programme re-opened): it is not the next track.
    const segments = dvrSegments(d);
    const segEnd = Number(seg.end_seconds) || recordedEnd;
    const next = segments.slice(playback.index + 1).find((s) =>
      (Number(s.start_seconds) || 0) >= segEnd - LIVE_EDGE_EPSILON_SECONDS
      && !(s.track_id && seg.track_id && s.track_id === seg.track_id));
    if (next) return seek(Number(next.start_seconds) || 0);
    if (recording) return goLive();
    if (loopMode === 'repeat_all' && segments.length) {
      return seek(Number(segments[0].start_seconds) || 0);
    }
  }
  const within = Math.min(scrub.recordedSeconds,
    Math.max(scrub.minSeconds, dropped));
  const position = anchor + within;
  return { name: 'dvr.transport',
    args: { command: 'seek', position }, held: heldAt(position) };
}

// { shown, title, subtitle, artUrl } for the Now Recording tile
// (DVR): what the live edge is recording while playback is
// behind it. Hidden at the live edge and with DVR off, where Now
// Playing already says it all. The current track goes Unknown once
// it is believed done -- past its predicted end, or closed by a
// gap with recording continuing -- rather than sticking on the old
// name/length until recognition lands.
export function nowRecording(p) {
  const d = block(p).dvr || {};
  const behind = Number(d.behind_live_seconds) || 0;
  if (!d.enabled || (behind <= BEHIND_LIVE_LABEL_SECONDS
      && d.live_mode !== 'behind')) return { shown: false, title: '', subtitle: '', artUrl: '' };
  const liveEdge = Number(d.live_edge_seconds) || 0;
  const segments = dvrSegments(d);
  if (!segments.length && !(block(p).recording || {}).active)
    return { shown: false, title: '', subtitle: '', artUrl: '' };
  const last = segments[segments.length - 1] || null;
  const ended = sideEnded(p);
  let title = 'Unknown track';
  let subtitle = '';
  let artUrl = '';
  if (last && last.name_state === 'identified' && last.title
      && !(last.closed && !ended)
      && !(Number(last.predicted_end_seconds) > 0 && liveEdge > Number(last.predicted_end_seconds) && !ended)) {
    title = last.title;
    const duration = Number(last.duration_seconds) || 0;
    const within = Math.max(0, withinTrack(last, liveEdge));
    subtitle = (last.artist ? last.artist + ' \u00b7 ' : '')
      + clock(duration > 0 ? Math.min(within, duration) : within)
      + (duration > 0 ? ' / ' + clock(duration) : '');
    artUrl = safeArtUrl(last.artwork_url);
  } else {
    const since = !last ? 0
      : last.closed ? Number(last.end_seconds) || 0
      : Number(last.predicted_end_seconds) > 0 && liveEdge > Number(last.predicted_end_seconds)
        ? Number(last.predicted_end_seconds)
        : Number(last.start_seconds) || 0;
    subtitle = IDENTIFYING + ' \u00b7 ' + clock(Math.max(0, liveEdge - since));
  }
  return { shown: true, title, subtitle, artUrl };
}

// { shown, lines } for the Recorded tile (DVR): one compact
// line per recorded segment, plus a ghosted eviction notice.
// Always shown while DVR is on, even for the one current track or
// none yet (a lone Unknown line, as at the start of a side).
// Lines are { text, kind, deleteSeconds, seekSeconds }:
// kind 'track' lines are numbered over segments only (notices
// never take a track number, here or in Track N of N, which
// counts segments), deleteSeconds is the absolute start of the
// track a per-line delete removes (null on the still-recording and
// pending virtual tracks, which cannot be deleted), and
// seekSeconds is where clicking the line jumps playback -- the
// track's refined start, clamped to recorded programme, so a
// mid-track start jumps to its first recorded sample and the
// playing track restarts (null on notices and the
// pending virtual track, which has no segment to seek into).
// An artist matching the previous listed track is not repeated
// (the usual album case); an Unknown line breaks that chain.
export function recordedTracks(p) {
  const d = block(p).dvr || {};
  const realSegments = dvrSegments(d);
  // Past the last segment's predicted end with programme continuing,
  // the next track has started unidentified: list it at once, as a
  // pending segment would be listed, until naming splits it for real.
  const pending = pendingNextSegment(p, d, realSegments);
  const segments = pending ? [...realSegments, pending] : realSegments;
  const evicted = Math.max(0, Math.floor(Number(d.evicted_tracks) || 0));
  const breaks = (Array.isArray(d.side_breaks) ? d.side_breaks : [])
    .filter((b) => b && Number(b.gap_seconds) > 0
      && Number.isFinite(Number(b.at_seconds)))
    .sort((a, b) => Number(a.at_seconds) - Number(b.at_seconds));
  if (!d.enabled) return { shown: false, lines: [] };
  const liveEdge = Number(d.live_edge_seconds) || 0;
  const deleted = (Array.isArray(d.deleted_ranges) ? d.deleted_ranges : [])
    .filter((r) => r && Number.isFinite(Number(r.start_seconds))
      && Number.isFinite(Number(r.end_seconds)));
  const holeBetween = (from, to) => deleted.some((r) =>
    from <= Number(r.start_seconds) && Number(r.end_seconds) <= to);
  const lines = [];
  if (evicted) {
    lines.push({ kind: 'notice', deleteSeconds: null, seekSeconds: null,
      text: evicted + ' oldest track' + (evicted > 1 ? 's' : '')
        + ' dropped to fit buffer' });
  }
  // A side break folds into the prior track's gap diagnostic;
  // there is no separate silence line.
  const breakGapAfter = new Map();
  for (const b of breaks) {
    const at = Number(b.at_seconds);
    if (deleted.some((r) => at >= Number(r.start_seconds)
        && at < Number(r.end_seconds))) continue;
    let priorIdx = -1;
    segments.forEach((seg, i) => {
      if ((Number(seg.start_seconds) || 0) <= at + 0.05) priorIdx = i;
    });
    if (priorIdx >= 0 && priorIdx < segments.length - 1) {
      breakGapAfter.set(priorIdx, Number(b.gap_seconds));
    }
  }
  let previousArtist = '';
  segments.forEach((seg, i) => {
    const start = Number(seg.start_seconds) || 0;
    const programmeEnd = seg.closed ? Number(seg.end_seconds) || start
      : Math.min(Math.max(start, liveEdge),
          Number(seg.predicted_end_seconds) || liveEdge);
    const catalog = Number(seg.duration_seconds) > 0
      ? Number(seg.duration_seconds) : 0;
    const duration = catalog || Math.max(0, programmeEnd - start);
    // A track whose recording started late shows the recorded
    // range within the track (earliest recorded sample to
    // programme end, offset-anchored as the scrub bar is);
    // a track recorded from its start shows just its length.
    const earliest = withinTrack(seg, start);
    const recordedTo = catalog
      ? Math.min(catalog, withinTrack(seg, programmeEnd))
      : withinTrack(seg, programmeEnd);
    const lengthLabel = earliest > 1 && recordedTo > earliest
        && (!catalog || earliest < catalog)
      ? clock(earliest) + ' - ' + clock(recordedTo)
      : clock(duration);
    const identified = seg.name_state === 'identified' && seg.title;
    const artist = identified ? normalizedArtist(seg.artist) : '';
    const name = identified
      ? seg.title + (artist && artist !== previousArtist
        ? ' \u2014 ' + cleanText(seg.artist) : '')
      : 'Unknown';
    previousArtist = artist;
    // Gap diagnostic folds in side breaks and long heard gaps;
    // a deleted hole between tracks is not a gap.
    const next = segments[i + 1];
    const heardGap = next && seg.closed
        && !holeBetween(Number(seg.end_seconds) || 0,
                        Number(next.start_seconds) || 0)
      ? (Number(next.start_seconds) || 0) - (Number(seg.end_seconds) || 0) : 0;
    let gap = seg.gap_seconds == null ? null : Number(seg.gap_seconds);
    if (breakGapAfter.has(i)) gap = breakGapAfter.get(i);
    else if (heardGap > 0 && (gap == null || heardGap > gap)) gap = heardGap;
    const gapLabel = gap != null && Number.isFinite(gap) && Math.abs(gap) > 0.05
      ? ' (' + (Object.is(gap, -0) ? '0.0' : gap.toFixed(1))
        + (gap < 0 ? 's crossfade)' : 's gap)') : '';
    const refined = Number(seg.refined_start_seconds);
    const recordedEnd = seg.closed ? Number(seg.end_seconds) || start
      : Math.max(start, liveEdge);
    const seekSeconds = seg.virtual ? null
      : Number.isFinite(refined) && refined > start && refined < recordedEnd
        ? refined : start;
    lines.push({ kind: 'track', deleteSeconds: seg.closed && !seg.virtual ? start : null,
      seekSeconds,
      text: (i + 1) + '. ' + name + ' \u00b7 ' + lengthLabel + gapLabel });
  });
  if (!lines.length) {
    lines.push({ kind: 'track', deleteSeconds: null, seekSeconds: null,
      text: '1. Unknown \u00b7 ' + clock(0) });
  }
  return { shown: true, lines };
}
