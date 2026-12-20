// Stubbed-browser harness for the DVR scrub bar: a minimal fake DOM
// drives the real home_dvr_scrub module with arranged state parts,
// so scrub drags iterate without a live DVR service or a browser.
// Run: node tests/test_dvr_scrub_harness.mjs
import assert from 'node:assert';

class El {
  constructor(tag) {
    this.tagName = tag; this.children = []; this.style = {};
    this.listeners = {}; this.hidden = false; this.textContent = '';
    this.className = ''; this.id = ''; this.parentNode = null;
  }
  append(...kids) { for (const k of kids) { k.parentNode = this; this.children.push(k); } }
  appendChild(k) { this.append(k); return k; }
  insertBefore(k, ref) {
    k.parentNode = this;
    this.children.splice(this.children.indexOf(ref), 0, k);
    return k;
  }
  setAttribute(name, value) { this[name] = value; }
  addEventListener(name, fn) { (this.listeners[name] ||= []).push(fn); }
  fire(name) { for (const fn of this.listeners[name] || []) fn({ target: this }); }
  find(id) {
    if (this.id === id) return this;
    for (const k of this.children) { const hit = k.find(id); if (hit) return hit; }
    return null;
  }
}

const card = new El('section'); card.id = 'now-playing-card';
const volume = new El('div'); volume.id = 'master-volume-card';
card.append(volume);
globalThis.document = {
  hidden: false,
  createElement: (tag) => new El(tag),
  getElementById: (id) => card.find(id),
};

const { drawScrub, initScrub } = await import(
  '../nginx/static/page/home/home_dvr_scrub.js');

// Right Now, partial: open segment 898.6..live 1159.9, catalog
// 320.8s, playback behind at 966.8. Recorded extent ends at the
// live edge, ~262s within the track; the bar spans 320.8s.
const seg = (over = {}) => ({
  start_seconds: 898.6, end_seconds: 1159.9, closed: false,
  name_state: 'identified', title: 'Right Now', artist: 'Van Halen',
  artwork_url: '', duration_seconds: 320.834,
  offset_seconds: 5.940259, sample_start_seconds: 903.6,
  refined_start_seconds: 897.659741, predicted_end_seconds: 1218.49,
  ...over,
});
const parts = {
  session: { active: true, source: 'input1' },
  repeat: { block: {
    recording: { active: true, seconds: 1159.9 },
    dvr: {
      enabled: true, rendering: true, paused: false, live_mode: 'live',
      state: 'playing', loop_mode: 'repeat_all',
      position_seconds: 966.8, live_edge_seconds: 1159.9,
      behind_live_seconds: 193.1, segment_index: 0, segments: [seg()],
    },
  } },
};

const intents = [];
let redraws = 0;
drawScrub(parts);
initScrub((intent) => intents.push(intent), () => { redraws += 1; });
const input = card.find('dvr-scrub');
assert.ok(input, 'scrub input created');
assert.equal(Number(input.max), 320.834);

// Drag past the recorded end (~262s) and release. Browsers do not
// all fire `change` when paint() has clamped the value during the
// drag and the release lands outside the recorded extent, so the
// commit must not depend on `change` alone.
input.fire('pointerdown');
input.value = 300; input.fire('input');
assert.ok(Number(input.value) < 263, 'paint snaps thumb to recorded end');
input.fire('pointerup');
await new Promise((r) => setTimeout(r, 10));
assert.deepEqual(intents.map((i) => i.args), [{ command: 'go_live' }],
  'drop past recorded end goes live even without a change event');

// A following change event (the usual order in some browsers)
// must not commit twice.
input.fire('change');
await new Promise((r) => setTimeout(r, 10));
assert.equal(intents.length, 1);

// Ordinary drag within the recorded extent still seeks, once,
// whether change arrives before or after pointerup.
input.fire('pointerdown');
input.value = 120; input.fire('input');
input.fire('change');
input.fire('pointerup');
await new Promise((r) => setTimeout(r, 10));
assert.equal(intents.length, 2);
assert.equal(intents[1].args.command, 'seek');
assert.ok(Math.abs(intents[1].args.position - (897.659741 + 120)) < 0.2);

// Release redraw against the stale server copy stays frozen at the
// drop until the sequenced state copy converges: local extrapolation
// must not run ahead of delayed playback, then snap back to target.
drawScrub(parts, { ...intents[1].held, receivedAt: Date.now() / 1000 - 1 });
assert.ok(Math.abs(Number(input.value) - 120) < 0.2,
  'held scrub position stays at the drop instead of advancing');

// Cancelled drag commits nothing and redraws.
input.fire('pointerdown');
input.value = 300; input.fire('input');
input.fire('pointercancel');
await new Promise((r) => setTimeout(r, 10));
assert.equal(intents.length, 2);
assert.ok(redraws > 0);

// Full release sequence: optimistic hold -> intent ack -> sequenced
// settle -> poll. The daemon ack reports the commanded target (the
// rendering snapshot still shows the pre-seek position until the
// replay thread applies the seek); with the old position in the ack,
// the ack overlay and the settle dropped the bar back to it until
// the next poll merged the daemon's new position.
{
  globalThis.window = { __CSRF: 'x', location: { reload() {} } };
  globalThis.fetch = async () => ({
    status: 200, ok: true,
    json: async () => ({ ok: true, version: 11, result: { ack: {
      ok: true, state: 'playing', paused: false, live_mode: 'behind',
      loop_mode: 'repeat_all', position_seconds: 1017.7,
      live_edge_seconds: 1159.9 } } }),
  });
  const { Pending } = await import('../nginx/static/shared/pending.js');
  const { dvrSubmit } = await import(
    '../nginx/static/page/home/home_dvr_transport.js');
  const pending = new Pending();
  const view = { version: 10, partVersions: { repeat: 10 } };
  let partsPosition = 966.8;
  const drawn = [];
  const redraw = () => {
    pending.settle(view.version, false, view.partVersions);
    const held = pending.value('dvr', null);
    drawn.push(held ? held.positionSeconds : partsPosition);
  };
  const done = dvrSubmit(pending, redraw, 'dvr.transport',
    { command: 'seek', position: 1017.7 },
    { jumping: true, positionSeconds: 1017.7, liveEdgeSeconds: 1159.9,
      paused: false, liveMode: 'behind' });
  // Ack publish streams in at version 11 carrying the ack position,
  // then the reply lands and the held copy settles against it.
  partsPosition = 1017.7;
  view.version = 11; view.partVersions.repeat = 11;
  await done;
  assert.ok(drawn.every((v) => Math.abs(v - 1017.7) < 0.01),
    'scrub stays at the drop through ack and settle: ' + drawn);
}

console.log('test_dvr_scrub_harness: all passed');
