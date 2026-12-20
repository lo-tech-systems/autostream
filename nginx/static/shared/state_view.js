// What a page shows, worked out from the state parts. Pure functions of
// view.parts (p below): no DOM, no clock, no storage.
import { INPUT_TYPE_LABELS, TYPE_WORD, PREFIX_WORD } from './texts.js';

const START_FAILURE_MAX_AGE_S = 30;
const RANK = { critical: 0, warning: 1, info: 2 };
const TRACK_WORDS = { error: 'Track ID function not available', not_found: 'Unknown track' };
const IDENTIFYING = 'Identifying Track\u2026';

const entries = (p) => (p.inputs && p.inputs.entries) || [];
const block = (p) => (p.repeat && p.repeat.block) || {};
const replay = (p) => block(p).replay || {};
const dvrSegments = (d) => (Array.isArray(d.segments) ? d.segments : []);
const cleanText = (v) => String(v || '').trim().replace(/\s+/g, ' ');
const normalizedArtist = (artist) => cleanText(artist)
  .normalize('NFC').toLowerCase();
const safeArtUrl = (url) => (/^https?:\/\//.test(url || '') ? url : '');
// Artist \u00b7 Album for the Now Playing subtitle; an unknown album, or
// one repeating the artist (self-titled), adds nothing.
const artistAlbum = (artist, album) => {
  const a = cleanText(artist);
  const b = cleanText(album);
  const showAlbum = b && !/^(unknown( album)?|\.\.\.)$/i.test(b)
    && normalizedArtist(b) !== normalizedArtist(a);
  return [a, showAlbum ? b : ''].filter(Boolean).join(' \u00b7 ');
};

// The next track once the last segment is believed done -- programme
// continuing past its predicted end (crossfade / too-short gap), so
// no segment exists for it yet. A gap-closed last segment needs no
// virtual entry: the detector opens the next segment on programme,
// and until then it is silence, not a track. Null when the side has
// ended (trailing silence is not a new track either).
function pendingNextSegment(p, d, segments) {
  const last = segments[segments.length - 1];
  const liveEdge = Number(d.live_edge_seconds) || 0;
  const predictedEnd = last ? Number(last.predicted_end_seconds) || 0 : 0;
  if (!d.enabled || !last || last.closed || !(predictedEnd > 0)
      || liveEdge <= predictedEnd || sideEnded(p)) return null;
  return {
    start_seconds: predictedEnd, end_seconds: liveEdge, closed: false,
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
function playbackSegment(p) {
  const d = block(p).dvr || {};
  if (!d.enabled) return null;
  const segments = dvrSegments(d);
  const position = Number(d.position_seconds) || 0;
  const index = Number.isInteger(d.segment_index) ? d.segment_index : -1;
  const pending = pendingNextSegment(p, d, segments);
  if (pending && position >= pending.start_seconds) {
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

export const playing = (p) => !!(p.session && p.session.active);

// Playing, or a replay that is running or fading out.
export const live = (p) => playing(p) || !!replay(p).active || !!replay(p).fading_out;

// The input number behind the session: the session's own source, else the
// first input above its threshold, else the first input; null with no inputs.
export function activeInput(p) {
  const src = (p.session && p.session.source) || '';
  let n = null;
  if (src === 'replay') {
    const origin = (block(p).recording || {}).origin_input;
    if (replay(p).active && Number.isInteger(origin)) n = origin;
  } else if (/^input\d+$/.test(src)) {
    n = Number(src.slice(5));
  }
  if (n === null) {
    const hot = entries(p).find((e) => e.level && e.level.is_above_threshold);
    const first = entries(p)[0];
    n = hot ? hot.index : first ? first.index : null;
  }
  return n;
}

function signal(lv) {
  const lock = lv.rate_lock == null ? 'locked' : String(lv.rate_lock);
  if (lock === 'mismatch' && lv.rate_mismatch_khz) return 'Mismatch \u00b7 ' + lv.rate_mismatch_khz;
  if (lock === 'acquiring') return 'Acquiring';
  return lock && lv.detected_khz ? 'Locked \u00b7 ' + lv.detected_khz : '';
}

// { header, iconKind, artUrl, title, subtitle, muted } for the Now Playing card.
export function nowPlaying(p, prefs = {}) {
  const active = playing(p);
  const found = activeInput(p);
  const n = found === null ? 1 : found;
  const e = entries(p).find((x) => x.index === found);
  const lv = (e && e.level) || {};
  const pb = ((p.playback && p.playback.inputs) || {})[String(n)] || {};
  const type = e && INPUT_TYPE_LABELS[e.input_type] ? e.input_type : '';
  const kind = pb.is_turntable ? 'turntable' : pb.is_bluetooth ? 'bluetooth' : type === 'cd' ? 'cd' : 'line';
  const t = ((p.track && p.track.entries) || {})[String(n)] || {};
  const muted = active && !!(p.outputs && p.outputs.muted_all);
  let title;
  let subtitle = '';
  let artUrl = '';
  // DVR: the named segment at the playback position owns the
  // card, at the live edge and behind it. The track part is live
  // identification, which names the live edge, not what is playing
  const dvr = block(p).dvr || {};
  const playback = playbackSegment(p);
  const seg = playback ? playback.seg : null;
  if (seg && seg.name_state === 'identified' && seg.title) {
    title = seg.title;
    subtitle = artistAlbum(seg.artist, seg.album);
    artUrl = safeArtUrl(seg.artwork_url);
  } else if (seg) {
    // A new segment (or the pending track past a predicted end)
    // shows the default unidentified listing from the moment it
    // starts, as at the beginning of a side; live identification
    // still names the previous track here and must not stick.
    title = t.enabled
      ? (type ? INPUT_TYPE_LABELS[type] : PREFIX_WORD[kind]) + ' \u2013 ' + IDENTIFYING
      : (lv.label || 'Input ' + n) + ' \u00b7 ' + (type ? INPUT_TYPE_LABELS[type] : TYPE_WORD[kind]);
  } else if (t.enabled && t.state === 'identified') {
    title = t.title || 'Unknown';
    subtitle = artistAlbum(t.artist, t.album);
    artUrl = safeArtUrl(t.artwork_url);
  } else if (t.enabled) {
    const word = t.state === 'waiting_for_audio' || t.state === 'analysing' ? t.status_text || IDENTIFYING : TRACK_WORDS[t.state] || IDENTIFYING;
    title = (type ? INPUT_TYPE_LABELS[type] : PREFIX_WORD[kind]) + ' \u2013 ' + word;
  } else {
    title = (lv.label || 'Input ' + n) + ' \u00b7 ' + (type ? INPUT_TYPE_LABELS[type] : TYPE_WORD[kind]);
    subtitle = prefs.show_input_detail ? signal(lv) : '';
  }
  // Track N is playback status and lives here; "of N" is recording
  // status, shown only once silence has ended the side and the
  // total is known.
  if (playback) {
    const track = 'Track ' + (playback.index + 1)
      + (sideEnded(p) ? ' of ' + dvrSegments(dvr).length : '');
    subtitle = subtitle ? subtitle + ' \u00b7 ' + track : track;
  }
  const head = active ? (p.session.source === 'replay' ? 'Repeat Play' : 'Now Playing') : 'Ready';
  return { header: head + (muted ? ' (Muted)' : ''), iconKind: kind, artUrl, title, subtitle, muted };
}

// The speaker cards in order: Auto-Start first, then by name. A hidden speaker
// stays while it is on or in the Auto-Start set; an offline Auto-Start card
// shows only with opts.includeOffline.
export function speakerRows(p, opts = {}) {
  const inSession = playing(p);
  const rows = [];
  for (const u of (p.outputs && p.outputs.units) || []) {
    const on = !!u.selected && u.availability !== 'password';
    if (!u.id || !u.name || (u.offline && !(opts.includeOffline && u.auto_start)) || (u.hidden && !on && !u.auto_start)) continue;
    const by = u.in_use_by || '';
    // A speaker that paused itself is on, held until its own Play
    const paused = !by && on && !!u.held;
    // Muted on its own: a paused speaker shows Paused, as its Play unmutes it too
    const muted = !by && on && !paused && !!u.muted;
    rows.push({
      id: u.id,
      name: u.name,
      on,
      volume: Math.max(0, Math.min(100, Math.round(u.volume) || 0)),
      chip: by ? 'in-use' : paused ? 'paused' : muted ? 'muted' : on ? 'on' : 'off',
      paused,
      muted,
      autoStart: !!u.auto_start,
      inUseBy: by,
      inUseId: by ? u.in_use_id || '' : '',
      connecting: !by && !!u.connecting,
      stopping: !by && !!u.stopping,
      offline: !by && !u.connecting && !u.stopping && !!u.offline,
      disabled: !!by || (!!u.offline && !inSession),
      pinPending: !!(u.reported && u.reported.pin_pending),
      pinClaim: u.pin_claim || '',
    });
  }
  const key = (r) => r.name.toLowerCase();
  return rows.sort((a, b) => (b.autoStart - a.autoStart) || key(a).localeCompare(key(b)));
}

export function masterVolume(p) {
  const m = p.outputs && p.outputs.master_volume;
  return m == null ? null : m;
}

// Decide whether to tell the person about the latest failed start. seen is
// { boot, seq, first } (first: this is the first reading since the page
// loaded, when a failure already over 30 s old is not news). Returns { show,
// seen }: the failure to show or null, and the new seen. A PIN reason is
// answered by the PIN dialog, so it is marked seen and not shown.
export function startFailure(view, seen) {
  const f = (view.parts.outputs || {}).start_failure || null;
  const cur = seen || { boot: '', seq: 0, first: true };
  const kept = { boot: cur.boot, seq: cur.seq, first: false };
  if (!f || (cur.boot === view.boot && f.seq <= cur.seq)) return { show: null, seen: kept };
  const stale = cur.first && view.time - f.at > START_FAILURE_MAX_AGE_S;
  const quiet = stale || f.reason === 'pin_invalid' || f.reason === 'pin_required';
  return { show: quiet ? null : f, seen: { boot: view.boot, seq: f.seq, first: false } };
}

const clock = (s) => {
  const t = Math.max(0, Math.round(Number(s) || 0));
  return Math.floor(t / 60) + ':' + (t % 60 < 10 ? '0' : '') + (t % 60);
};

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
function sideEnded(p) {
  const rec = block(p).recording || {};
  const d = block(p).dvr || {};
  return !!d.enabled && !rec.active && Number(rec.seconds) > 0
    && dvrSegments(d).length > 0;
}

// { shown, state, label, title, disabled } for the repeat button.
export function repeatControls(p) {
  const b = block(p);
  const rec = b.recording || {};
  const rp = b.replay || {};
  const hasBuffer = Number(rec.bytes || 0) > 0;
  const on = !!rp.active || !!b.armed;
  const stopping = !!rp.fading_out;
  let title = '';
  if (rp.active) title = clock(rp.position_seconds) + ' / ' + clock(rp.duration_seconds) + (rec.truncated_head ? ' \u00b7 most recent kept' : '');
  else if (b.armed) title = rec.active ? 'Buffering\u2026' : 'Waiting for playback';
  const again = !playing(p) && !on && hasBuffer;
  return {
    shown: !!b.enabled && !(b.dvr && b.dvr.enabled),
    state: stopping ? 'stopping' : rp.active ? 'repeating' : b.armed ? 'armed' : 'off',
    label: stopping ? 'Stopping\u2026' : again ? '\u21bb Replay Last' : '\u21bb Repeat Play',
    title,
    disabled: stopping || (!hasBuffer && !on),
  };
}

export const LOOP_LABELS = { once: 'Play once', repeat_side: 'Repeat side', repeat_track: 'Repeat track' };
// UI behind-live label threshold, invented for DVR display: sub-
// second lag reads Live so the label does not flicker. Wider than
// transport live epsilon (0.25 s), tighter than metadata (3 s);
// each guards a different layer, deliberately not unified.
const BEHIND_LIVE_LABEL_SECONDS = 1;

// Playback/recording clocks between sequenced state reads. held may
// carry the command ack's authoritative position/live edge; elapsed
// is seconds since that ack or state copy was received. Position
// advances only while not paused, the live edge only while recording,
// and neither passes the other.
function dvrClock(p, held = null, elapsed = 0) {
  const d = block(p).dvr || {};
  const finite = (v) => Number.isFinite(Number(v)) && v !== null && v !== undefined;
  let position = finite(held && held.positionSeconds)
    ? Number(held.positionSeconds) : Number(d.position_seconds) || 0;
  let liveEdge = finite(held && held.liveEdgeSeconds)
    ? Number(held.liveEdgeSeconds) : Number(d.live_edge_seconds) || 0;
  const paused = held && held.paused !== undefined
    ? !!held.paused : !!d.paused || d.state === 'paused';
  const recording = !!((block(p).recording || {}).active);
  // Two 1 s verification polls: past that, hold the last sequenced
  // reading rather than extrapolating a possibly dead stream.
  const step = Math.min(2, Math.max(0, Number(elapsed) || 0));
  const baseBehind = finite(held && held.positionSeconds)
    && finite(held && held.liveEdgeSeconds)
    ? Math.max(0, liveEdge - position)
    : Number(d.behind_live_seconds) || 0;
  if (recording) liveEdge += step;
  if (!paused) position = Math.min(liveEdge, position + step);
  const behind = Math.max(0,
    baseBehind + (recording ? step : 0) - (paused ? 0 : step));
  return { position, liveEdge, behind, paused };
}

// { shown, state, paused, loopMode, loopLabel, positionLabel,
// liveLabel, liveDisabled, pendingCommand } for the buffered
// playback controls (DVR), from block.dvr. held is the
// optimistic value for a transport tap, replaced by the command
// ack's authoritative state when it lands and held only until a
// sequenced state read verifies that ack: Go Live shows Going
// live until the ack confirms behind ~0.
export function dvrControls(p, held = null, elapsed = 0) {
  const d = block(p).dvr || {};
  const { position, liveEdge, behind } = dvrClock(p, held, elapsed);
  const playback = playbackSegment(p);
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
  const goingLive = !!(held && held.goingLive) && behind > BEHIND_LIVE_LABEL_SECONDS;
  // A track-line click / scrub seek has no button of its own to
  // flip, so the held tap shows Jumping until its ack lands.
  const jumping = !!(held && held.jumping);
  positionLabel += goingLive ? ' \u00b7 Going live\u2026'
    : jumping ? ' \u00b7 Jumping\u2026'
    : behind > BEHIND_LIVE_LABEL_SECONDS ? ' \u00b7 \u2212' + clock(behind) + ' behind live' : ' \u00b7 Live';
  return {
    shown: !!d.enabled,
    state: (held && held.state) || d.state || 'live',
    paused: held && held.paused !== undefined
      ? !!held.paused : !!d.paused || d.state === 'paused',
    loopMode: (held && held.loopMode) || d.loop_mode || 'once',
    loopLabel: LOOP_LABELS[(held && held.loopMode) || d.loop_mode] || LOOP_LABELS.once,
    positionLabel,
    liveLabel: goingLive ? 'Going live\u2026' : 'Go live',
    liveDisabled: behind <= BEHIND_LIVE_LABEL_SECONDS || goingLive,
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
  const playback = playbackSegment(p);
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

// The dvr.transport seek intent for a scrub-bar position (seconds
// within the track), clamped to the recorded extent: never before
// the segment's first recorded sample, never past what is recorded.
export function dvrSeekIntent(p, withinSeconds) {
  const scrub = dvrScrub(p);
  if (!scrub.shown) return null;
  const d = block(p).dvr || {};
  const seg = playbackSegment(p).seg;
  const segStart = Number(seg.start_seconds) || 0;
  const anchor = segStart - withinTrack(seg, segStart);
  const within = Math.min(scrub.recordedSeconds,
    Math.max(scrub.minSeconds, Number(withinSeconds) || 0));
  return { name: 'dvr.transport',
    args: { command: 'seek', position: anchor + within } };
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
  if (!d.enabled || behind <= BEHIND_LIVE_LABEL_SECONDS) return { shown: false, title: '', subtitle: '', artUrl: '' };
  const liveEdge = Number(d.live_edge_seconds) || 0;
  const segments = dvrSegments(d);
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

const kindWord = (k) => k.charAt(0).toUpperCase() + k.slice(1).replace(/_/g, ' ');

// banner: every critical entry. strip: the others, with same-kind entries for
// several inputs folded into one card, and a link only on the appliance's own
// page. more: how many cards lie beyond the first two. serviceSeverity: the
// worst severity of an entry that links to /service, or null (always null on
// another appliance's page, which has no links).
export function warningsFor(p, { own = true } = {}) {
  const all = (p.warnings && p.warnings.entries) || [];
  const cards = [];
  const folds = new Map();
  for (const e of all.filter((x) => x.severity !== 'critical')) {
    const key = e.subject ? e.kind + '|' + e.severity : '';
    const prior = key && folds.get(key);
    if (prior) { prior.subjects.push(e.subject); if (prior.link && e.link !== prior.link) prior.link = prior.link.split('#')[0]; continue; }
    const card = { severity: e.severity, kind: e.kind, title: e.title, message: e.message, link: own ? e.link || null : null, subjects: e.subject ? [e.subject] : [] };
    if (key) folds.set(key, card);
    cards.push(card);
  }
  const strip = cards.map((c) => {
    const folded = c.subjects.length > 1;
    return { severity: c.severity, title: folded ? kindWord(c.kind) : c.title, message: folded ? c.message + ' on ' + c.subjects.join(', ') : c.message, link: c.link };
  });
  let serviceSeverity = null;
  for (const e of all) {
    if (own && e.link === '/service' && (serviceSeverity === null || RANK[e.severity] < RANK[serviceSeverity])) serviceSeverity = e.severity;
  }
  const banner = all.filter((e) => e.severity === 'critical').map((e) => ({ severity: e.severity, title: e.title, message: e.message }));
  return { banner, strip, more: Math.max(0, strip.length - 2), serviceSeverity };
}
