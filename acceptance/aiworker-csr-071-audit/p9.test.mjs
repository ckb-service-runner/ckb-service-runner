// csr-071-audit phase 9: server setup and challenge time.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { read, exists } from './lib.mjs';

test('both listeners use the limited server', () => {
  assert.ok(exists('runner', 'src', 'server.rs'));
  const run = read('runner', 'src', 'run.rs');
  assert.doesNotMatch(run, /axum::serve\s*\(/);
  assert.ok((run.match(/serve_with_limits\s*\(/g) || []).length >= 2, 'dashboard and ping listener');
});

test('the challenge time check cannot overflow', () => {
  assert.match(read('runner', 'src', 'ping', 'protocol.rs'), /abs_diff/);
});
