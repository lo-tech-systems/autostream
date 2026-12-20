// DVR transport controls: previous/pause/next/go-live and the loop
// selector, drawn from state_view's dvrControls.
import { dvrControls, LOOP_LABELS } from '../../shared/state_view.js';
import { submit } from './home_intents.js';

let loopSelector = null;

const LOOP_ORDER = ['once', 'repeat_side', 'repeat_track'];
const _svg = (inner) => '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2"'
  + ' stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + inner + '</svg>';
const _repeatIcon = (one) => _svg('<polyline points="17 2 21 6 17 10"/><path d="M3 12V10a4 4 0 0 1 4-4h14"/>'
  + '<polyline points="7 22 3 18 7 14"/><path d="M21 12v2a4 4 0 0 1-4 4H3"/>'
  + (one ? '<text x="12" y="15.5" text-anchor="middle" font-size="8" font-weight="700" fill="currentColor" stroke="none">1</text>' : ''));
export const LOOP_ICONS = {
  once: _svg('<line x1="4" y1="12" x2="19" y2="12"/><polyline points="13 6 19 12 13 18"/>'),
  repeat_side: _repeatIcon(false),
  repeat_track: _repeatIcon(true),
};

// Loop selector state: one source of truth. A tap advances the target at
// once and the button shows the target until the server copy confirms that
// exact value; stale polls carrying the previous mode are ignored, so the
// label cannot flicker new -> prev -> new. Submits are serialised: taps
// during a flight only advance the target, and the final target is sent
// when the flight lands, so N taps always land N cycle steps from the
// confirmed mode. A 6 s timeout returns authority to the server copy if
// confirmation never arrives; a failed submit with no newer tap reverts.
export class LoopSelector {
  constructor(submitFn, redraw, setTimer = setTimeout, clearTimer = clearTimeout) {
    this._submit = submitFn; this._redraw = redraw;
    this._setTimer = setTimer; this._clearTimer = clearTimer;
    this.confirmed = 'once'; this.target = null; this.inFlight = false; this._timer = null;
  }
  // What to display, given the server copy's mode. Confirms the target
  // when the copy catches up to it.
  display(serverMode) {
    if (LOOP_ORDER.includes(serverMode)) this.confirmed = serverMode;
    if (this.target && !this.inFlight && this.confirmed === this.target) {
      this.target = null; this._disarm();
    }
    return this.target || this.confirmed;
  }
  tap() {
    const base = this.target || this.confirmed;
    this.target = LOOP_ORDER[(LOOP_ORDER.indexOf(base) + 1) % LOOP_ORDER.length];
    this._arm(); this._redraw();
    if (!this.inFlight) this._send();
  }
  async _send() {
    this.inFlight = true;
    const sending = this.target;
    let ok = false;
    try {
      const reply = await this._submit('dvr.loop', { mode: sending });
      ok = !!(reply && reply.ok && ((reply.result || {}).ack || {}).ok);
    } catch (e) { /* failure handled below */ }
    this.inFlight = false;
    if (this.target !== sending) { this._send(); return; }  // newer taps queued
    if (!ok) { this.target = null; this._disarm(); }
    this._redraw();
  }
  _arm() {
    this._disarm();
    this._timer = this._setTimer(() => { this.target = null; this._redraw(); }, 6000);
  }
  _disarm() { if (this._timer) { this._clearTimer(this._timer); this._timer = null; } }
}

export function drawTransport(parts, pending) {
  const dc = dvrControls(parts, pending.value('dvr', null));
  if (!dc.shown) return dc;
  const held = pending.value('dvr', null);
  const paused = held && held.paused !== undefined ? held.paused : dc.paused;
  const loopMode = loopSelector ? loopSelector.display(dc.loopMode) : dc.loopMode;
  document.getElementById('dvr-position').textContent = dc.positionLabel;
  const playPause = document.getElementById('dvr-playpause');
  playPause.textContent = paused ? 'Play' : 'Pause';
  playPause.setAttribute('data-state', paused ? 'paused' : dc.state);
  const live = document.getElementById('dvr-live');
  live.disabled = dc.liveDisabled;
  live.textContent = dc.liveLabel;
  // A pending prev/next tap disables its own button until the
  // hold confirms, times out, or fails, so taps cannot stack.
  document.getElementById('dvr-prev').disabled = dc.pendingCommand === 'previous';
  document.getElementById('dvr-next').disabled = dc.pendingCommand === 'next';
  const loop = document.getElementById('dvr-loop');
  loop.innerHTML = LOOP_ICONS[loopMode] + '<span>' + (LOOP_LABELS[loopMode] || LOOP_LABELS.once) + '</span>';
  loop.setAttribute('data-loop-mode', loopMode);
  return dc;
}

export async function dvrSubmit(pending, redraw, name, args, held) {
  pending.mark('dvr', held, null);
  redraw();
  let reply = null;
  try { reply = await submit(name, args); } catch (e) { /* shown as a failure below */ }
  if (reply && reply.ok && ((reply.result || {}).ack || {}).ok) {
    pending.mark('dvr', pending.value('dvr', null), reply.version);
  } else pending.drop('dvr');
  redraw();
  setTimeout(redraw, 2100);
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
