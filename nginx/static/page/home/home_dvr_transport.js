// DVR transport controls: previous/pause/next/go-live and the loop
// selector, drawn from dvr_view's dvrControls.
import { dvrControls, LOOP_LABELS, normalizeLoopMode } from '../../shared/dvr_view.js';
import { submit } from './home_intents.js';

let loopSelector = null;

const LOOP_ORDER = ['once', 'repeat_all', 'repeat_track'];
const _svg = (inner) => '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"'
  + ' stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + inner + '</svg>';
const _repeatIcon = (one) => _svg('<polyline points="17 2 21 6 17 10"/><path d="M3 12V10a4 4 0 0 1 4-4h14"/>'
  + '<polyline points="7 22 3 18 7 14"/><path d="M21 12v2a4 4 0 0 1-4 4H3"/>'
  + (one ? '<text x="12" y="15.5" text-anchor="middle" font-size="8" font-weight="700" fill="currentColor" stroke="none">1</text>' : ''));
export const LOOP_ICONS = {
  once: _svg('<line x1="4" y1="12" x2="19" y2="12"/><polyline points="13 6 19 12 13 18"/>'),
  repeat_all: _repeatIcon(false),
  repeat_track: _repeatIcon(true),
};

// Serialised loop-mode taps: the target advances immediately, queued taps
// send in order, and each ack confirms the mode it sent.
export class LoopSelector {
  constructor(submitFn, redraw) {
    this._submit = submitFn; this._redraw = redraw;
    this.confirmed = 'once'; this.confirmedVersion = null;
    this.target = null; this.inFlight = false;
  }
  // What to display, given the server copy's mode. Confirms the target
  // when the copy catches up to it.
  display(serverMode, serverVersion = null) {
    serverMode = normalizeLoopMode(serverMode);
    const sequenced = serverVersion == null || this.confirmedVersion == null
      || serverVersion >= this.confirmedVersion;
    if (sequenced && LOOP_ORDER.includes(serverMode)) {
      this.confirmed = serverMode;
      if (serverVersion != null) this.confirmedVersion = serverVersion;
    }
    if (this.target && !this.inFlight && this.confirmed === this.target) {
      this.target = null;
    }
    return this.target || this.confirmed;
  }
  tap() {
    const base = this.target || this.confirmed;
    this.target = LOOP_ORDER[(LOOP_ORDER.indexOf(base) + 1) % LOOP_ORDER.length];
    this._redraw();
    if (!this.inFlight) this._send();
  }
  async _send() {
    this.inFlight = true;
    const sending = this.target;
    let reply = null;
    try { reply = await this._submit('dvr.loop', { mode: sending }); }
    catch (e) { /* failure handled below */ }
    const ok = !!(reply && reply.ok && ((reply.result || {}).ack || {}).ok);
    this.inFlight = false;
    if (ok) {
      this.confirmed = sending;
      this.confirmedVersion = reply.version;
    }
    if (this.target !== sending) { this._send(); return; }  // newer taps queued
    this.target = null;
    this._redraw();
  }
}

export function drawTransport(parts, pending, view = null) {
  const held = pending.value('dvr', null);
  const receivedAt = held && held.receivedAt ? held.receivedAt
    : view && (view.partReceivedAt.repeat || view.receivedAt);
  const elapsed = receivedAt ? Date.now() / 1000 - receivedAt : 0;
  const dc = dvrControls(parts, held, elapsed);
  if (!dc.shown) return dc;
  const paused = dc.paused;
  const loopMode = loopSelector
    ? loopSelector.display(dc.loopMode, view && view.partVersions.repeat)
    : dc.loopMode;
  // Guard every label like the loop contents below: replacing a
  // button's text node between mousedown and mouseup can eat taps
  // straddling the 250 ms clock / 1 s poll repaint.
  const setText = (el, text) => { if (el.textContent !== text) el.textContent = text; };
  setText(document.getElementById('dvr-position'), dc.positionLabel);
  const playPause = document.getElementById('dvr-playpause');
  setText(playPause, paused ? 'Play' : 'Pause');
  playPause.setAttribute('data-state', paused ? 'paused' : dc.state);
  const live = document.getElementById('dvr-live');
  live.disabled = dc.liveDisabled;
  setText(live, dc.liveLabel);
  // A pending prev/next tap disables its own button until its
  // ack lands or the submit fails, so taps cannot stack.
  document.getElementById('dvr-prev').disabled = dc.pendingCommand === 'previous';
  document.getElementById('dvr-next').disabled = dc.pendingCommand === 'next';
  const loop = document.getElementById('dvr-loop');
  // Only rebuild on a mode change: this runs on the 250 ms clock
  // repaint, and replacing the button's contents between mousedown
  // and mouseup eats the click.
  if (loop.getAttribute('data-loop-mode') !== loopMode) {
    loop.innerHTML = LOOP_ICONS[loopMode] + '<span>' + (LOOP_LABELS[loopMode] || LOOP_LABELS.once) + '</span>';
    loop.setAttribute('data-loop-mode', loopMode);
  }
  return dc;
}

// Optimistic feedback, then the ack state until sequenced verification.
export async function dvrSubmit(pending, redraw, name, args, held) {
  pending.markSequenced('dvr', { receivedAt: Date.now() / 1000, ...held }, null, 'repeat');
  redraw();
  let reply = null;
  try { reply = await submit(name, args); } catch (e) { /* shown as a failure below */ }
  const ack = reply && reply.ok ? (reply.result || {}).ack : null;
  if (ack && ack.ok) {
    pending.markSequenced('dvr', {
      state: ack.state, paused: ack.paused, liveMode: ack.live_mode,
      loopMode: normalizeLoopMode(ack.loop_mode),
      positionSeconds: ack.position_seconds, positionFrozen: true,
      liveEdgeSeconds: ack.live_edge_seconds,
      receivedAt: Date.now() / 1000,
    }, reply.version, 'repeat');
  } else pending.drop('dvr');
  redraw();
}


export function initTransport(pending, redraw) {
  const shell = document.getElementById('dvr-controls');
  if (!shell) return;
  const transport = (id, command, held) => {
    const btn = document.getElementById(id);
    if (btn) btn.addEventListener('click', () => {
      if (!btn.disabled) dvrSubmit(pending, redraw, 'dvr.transport', { command }, held());
    });
  };
  transport('dvr-prev', 'previous', () => ({ command: 'previous' }));
  transport('dvr-next', 'next', () => ({ command: 'next' }));
  transport('dvr-live', 'go_live', () => ({ paused: false, goingLive: true }));
  transport('dvr-playpause', 'toggle', () => ({
    paused: document.getElementById('dvr-playpause').getAttribute('data-state') !== 'paused',
  }));
  loopSelector = new LoopSelector(submit, redraw);
  const loop = document.getElementById('dvr-loop');
  if (loop) loop.addEventListener('click', () => loopSelector.tap());
}
