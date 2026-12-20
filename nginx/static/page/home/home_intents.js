// Everything Home asks the appliance to do goes through submit().
let reloading = false;
let base = '/api/v1';

// The path the intents go to: this appliance's, or the relay's for another.
export const setBase = (b) => { base = b; };

async function post(name, args) {
  return fetch(base + '/intents/' + name, {
    method: 'POST',
    credentials: 'same-origin',
    signal: AbortSignal.timeout(5000),
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': window.__CSRF || '' },
    body: JSON.stringify({ args }),
  });
}

// POST <base>/intents/<name> with { args }; resolves with the reply
// ({ ok, error, version, result, ... }). A stale CSRF token means the
// command was refused before it ran, so refresh the token and retry the
// exact intent once. Other rejected sessions reload the page once, so
// sign-in takes effect.
export async function submit(name, args = {}) {
  let r = await post(name, args);
  let reply;
  try { reply = await r.json(); } catch (e) { reply = null; }
  if (r.status === 403 && reply?.error === 'csrf_stale' && reply.csrf_token) {
    window.__CSRF = reply.csrf_token;
    r = await post(name, args);
    try { reply = await r.json(); } catch (e) { reply = null; }
  }
  if ((r.status === 401 || r.status === 403) && !reloading) {
    reloading = true;
    window.location.reload();
  }
  return reply || { ok: false, error: 'bad_reply', version: null, result: {} };
}
