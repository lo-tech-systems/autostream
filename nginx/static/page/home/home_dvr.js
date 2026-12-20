// Buffered playback controls (DVR): coordinator composing the
// transport, scrub, Now Recording and Recorded tiles.
import { dvrControls } from '../../shared/state_view.js';
import { drawTransport, dvrSubmit, initTransport } from './home_dvr_transport.js';
import { drawRecorded, initRecorded } from './home_dvr_manifest.js';
import { drawNowRecording } from './home_dvr_recording.js';
import { drawScrub, initScrub } from './home_dvr_scrub.js';

let clockTimer = null;
let clockView = null;
let clockPending = null;

// Position/scrubber extrapolation between sequenced state reads:
// repaint only those two controls four times a second while playing.
// The 1 s poll and the change stream remain the verification path.
function syncClock(shown, paused) {
  if (shown && !paused && !clockTimer) {
    clockTimer = setInterval(() => {
      if (!clockView || document.hidden) return;
      drawScrub(clockView.parts, clockPending.value('dvr', null), clockView);
      drawTransport(clockView.parts, clockPending, clockView);
    }, 250);
  } else if ((!shown || paused) && clockTimer) {
    clearInterval(clockTimer);
    clockTimer = null;
  }
}

export function drawDvr(view, pending, icons = {}) {
  const shell = document.getElementById('dvr-controls');
  if (!shell) return;
  clockView = view;
  clockPending = pending;
  const held = pending.value('dvr', null);
  const dc = dvrControls(view.parts, held);
  shell.hidden = !dc.shown;
  drawScrub(view.parts, held, view);
  drawNowRecording(view.parts, icons);
  drawRecorded(view.parts);
  drawTransport(view.parts, pending, view);
  syncClock(dc.shown, dc.paused);
}

export function initDvr(pending, redraw) {
  const shell = document.getElementById('dvr-controls');
  if (!shell) return;
  initTransport(pending, redraw);
  initScrub((intent) => dvrSubmit(pending, redraw, intent.name,
    intent.args, { jumping: true }), redraw);
  initRecorded((name, args, held) => dvrSubmit(pending, redraw, name, args, held));
}
