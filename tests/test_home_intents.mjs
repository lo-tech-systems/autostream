import assert from 'node:assert/strict';

let reloads = 0;
const calls = [];
globalThis.window = {
  __CSRF: 'stale',
  location: { reload() { reloads += 1; } },
};
globalThis.fetch = async (url, init) => {
  calls.push({ url, init });
  if (calls.length === 1) {
    return {
      status: 403,
      async json() { return { ok: false, error: 'csrf_stale', csrf_token: 'fresh' }; },
    };
  }
  return {
    status: 200,
    async json() { return { ok: true, version: 42, result: { live_mode: 'live' } }; },
  };
};

const { submit } = await import('../nginx/static/page/home/home_intents.js');
const reply = await submit('dvr.transport', { action: 'go_live' });

assert.equal(reply.ok, true);
assert.equal(reply.version, 42);
assert.equal(calls.length, 2);
assert.equal(calls[0].init.headers['X-CSRF-Token'], 'stale');
assert.equal(calls[1].init.headers['X-CSRF-Token'], 'fresh');
assert.equal(calls[1].url, calls[0].url);
assert.equal(calls[1].init.body, calls[0].init.body);
assert.equal(window.__CSRF, 'fresh');
assert.equal(reloads, 0);
console.log('home intents csrf retry: ok');
