import { dvrScrub, dvrSeekIntent } from '../../shared/dvr_view.js';

// Track scrub bar in the Now Playing card (DVR): the recorded
// portion of the track is filled, the rest is not yet recorded and
// cannot be scrubbed into. Built like the speaker sliders (created
// in JS, mainline range styling) inside the card's volume-wrap
// treatment, above Master Volume. While dragging, the bar is held
// against state redraws, as speaker sliders are; the seek
// intent fires once, on release.
let scrubEls = null;
let scrubHeld = false;
let scrubParts = null;

function ensureScrub() {
  if (scrubEls) return scrubEls;
  const card = document.getElementById('now-playing-card');
  if (!card) return null;
  const wrap = document.createElement('div');
  wrap.className = 'np-volume-wrap dvr-scrub-wrap';
  wrap.id = 'dvr-scrub-wrap';
  wrap.hidden = true;
  const hdr = document.createElement('div');
  hdr.className = 'slider-header';
  const title = document.createElement('span');
  title.textContent = 'Track';
  const label = document.createElement('span');
  label.id = 'dvr-scrub-label';
  hdr.append(title, label);
  const track = document.createElement('div');
  track.className = 'dvr-scrub-track';
  const recorded = document.createElement('div');
  recorded.className = 'dvr-scrub-recorded';
  const fill = document.createElement('div');
  fill.className = 'dvr-scrub-recorded-fill';
  const progress = document.createElement('div');
  progress.className = 'dvr-scrub-progress-fill';
  recorded.append(fill, progress);
  const input = Object.assign(document.createElement('input'),
    { type: 'range', id: 'dvr-scrub', min: 0, max: 100, step: 0.1, value: 0 });
  input.setAttribute('aria-label', 'Track position');
  track.append(recorded, input);
  wrap.append(hdr, track);
  const volume = document.getElementById('master-volume-card');
  if (volume && volume.parentNode === card) card.insertBefore(wrap, volume);
  else card.appendChild(wrap);
  scrubEls = { wrap, label, fill, progress, input };
  return scrubEls;
}

export function drawScrub(parts, held = null, view = null) {
  scrubParts = parts;
  const els = ensureScrub();
  if (!els) return;
  const receivedAt = held && held.receivedAt ? held.receivedAt
    : view && (view.partReceivedAt.repeat || view.receivedAt);
  const elapsed = receivedAt ? Date.now() / 1000 - receivedAt : 0;
  const scrub = dvrScrub(parts, null, held, elapsed);
  els.wrap.hidden = !scrub.shown;
  if (!scrub.shown || scrubHeld) return;
  // The input spans the whole track so the thumb sits at its true
  // within-track position; dvrScrub clamps drags to the recorded
  // extent [minSeconds, recordedSeconds] on input.
  els.input.min = 0;
  els.input.max = scrub.maxSeconds;
  els.input.value = scrub.valueSeconds;
  els.fill.style.left = (scrub.recordedStartFraction * 100) + '%';
  els.fill.style.width = ((scrub.recordedFraction
    - scrub.recordedStartFraction) * 100) + '%';
  els.progress.style.left = (scrub.recordedStartFraction * 100) + '%';
  els.progress.style.width = (Math.max(0, scrub.valueFraction
    - scrub.recordedStartFraction) * 100) + '%';
  els.label.textContent = scrub.label;
}

// Wire the bar: onSeek(intent) fires once on release with the
// dvrSeekIntent for the released position; redraw repaints after a
// cancelled drag.
export function initScrub(onSeek, redraw) {
  const scrub = ensureScrub();
  if (!scrub) return;
  const paint = (withinSeconds) => {
    if (!scrubParts) return null;
    const view = dvrScrub(scrubParts, withinSeconds);
    scrub.input.value = view.valueSeconds;
    scrub.progress.style.left = (view.recordedStartFraction * 100) + '%';
    scrub.progress.style.width = (Math.max(0, view.valueFraction
      - view.recordedStartFraction) * 100) + '%';
    scrub.label.textContent = view.label;
    return view;
  };
  // Native range dragging captures the pointer; clamp its value
  // to the recorded extent and do not track pointer movement.
  // paint() clamps the input to the recorded end, and reading it
  // back rounds down to the 0.1 step, so the raw overshoot is
  // remembered here: dropping past the recorded end is how
  // dvrSeekIntent knows to go live when that end is the live edge.
  // Commit once, on whichever of pointerup/change arrives: a
  // release past the clamped value does not reliably fire change
  // in every browser, and the other event must not commit twice.
  let pastRecordedEnd = false;
  let dragged = false;
  let committed = true;
  const commit = () => {
    if (committed) return;
    committed = true;
    scrubHeld = false;
    const dropped = Number(scrub.input.value);
    const view = paint(dropped);
    const intent = view
      ? dvrSeekIntent(scrubParts, pastRecordedEnd ? Infinity : dropped)
      : null;
    pastRecordedEnd = false;
    dragged = false;
    if (intent) onSeek(intent);
    else redraw();
  };
  scrub.input.addEventListener('pointerdown', () => {
    scrubHeld = true;
    pastRecordedEnd = false;
    dragged = false;
    committed = false;
  });
  scrub.input.addEventListener('input', () => {
    scrubHeld = true;
    dragged = true;
    committed = false;
    const raw = Number(scrub.input.value);
    const view = paint(raw);
    pastRecordedEnd = !!view && raw > view.recordedSeconds;
  });
  scrub.input.addEventListener('change', commit);
  scrub.input.addEventListener('pointerup', () => { if (dragged) commit(); });
  for (const event of ['pointercancel', 'blur']) {
    scrub.input.addEventListener(event, () => {
      if (!scrubHeld) return;
      scrubHeld = false;
      pastRecordedEnd = false;
      dragged = false;
      committed = true;
      redraw();
    });
  }
}
