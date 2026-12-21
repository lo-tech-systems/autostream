// The state_view.js derivations give the case table's answers.
// Every case of tests/fixtures/state_view_cases.json runs against
// the module directly under Node: these are pure functions of the
// state parts, so no browser is needed. A case whose function the
// module does not export fails.
// Run: node --test tests/test_state_view_cases.mjs
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as view from '../nginx/static/shared/state_view.js';

const cases = JSON.parse(readFileSync(
  new URL('./fixtures/state_view_cases.json', import.meta.url), 'utf8')).cases;

assert.ok(cases.length > 0, 'the case table is empty');
for (const c of cases) {
  const fn = view[c.fn];
  assert.equal(typeof fn, 'function', `${c.name}: no such function ${c.fn}`);
  const got = c.fn === 'startFailure' ? fn(c.view, c.seen) : fn(c.parts, c.opts);
  assert.deepEqual(got === undefined ? null : got, c.expect, c.name);
}
console.log(`test_state_view_cases: ${cases.length} cases passed`);
