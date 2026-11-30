// csr-071-audit phase 8: sessions.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { read, rustTree } from './lib.mjs';

test('the page keeps the token per tab and uses no EventSource', () => {
  const js = read('runner', 'assets', 'app.js');
  assert.match(js, /sessionStorage/);
  assert.doesNotMatch(js, /new\s+EventSource\s*\(/);
});

test('a logout route exists', () => {
  assert.match(rustTree('runner/src/web'), /"\/api\/logout"/);
});
