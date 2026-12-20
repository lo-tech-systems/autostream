// Buffered playback controls (DVR): coordinator composing the
// transport, scrub, Now Recording and Recorded tiles.
import { dvrControls } from '../../shared/state_view.js';
import { drawTransport, dvrSubmit, initTransport } from './home_dvr_transport.js';
import { drawRecorded, initRecorded } from './home_dvr_manifest.js';
import { drawNowRecording } from './home_dvr_recording.js';
import { drawScrub, initScrub } from './home_dvr_scrub.js';

export function drawDvr(view, pending, icons = {}) {
  const shell = document.getElementById('dvr-controls');
  if (!shell) return;
  const dc = dvrControls(view.parts, pending.value('dvr', null));
  shell.hidden = !dc.shown;
  drawScrub(view.parts);
  drawNowRecording(view.parts, icons);
  drawRecorded(view.parts);
  drawTransport(view.parts, pending);
}

export function initDvr(pending, redraw) {
  const shell = document.getElementById('dvr-controls');
  if (!shell) return;
  initTransport(pending, redraw);
  initScrub((intent) => dvrSubmit(pending, redraw, intent.name,
    intent.args, { jumping: true }), redraw);
  initRecorded((name, args, held) => dvrSubmit(pending, redraw, name, args, held));
}
