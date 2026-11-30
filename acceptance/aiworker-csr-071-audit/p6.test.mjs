// csr-071-audit phase 6: storage locks.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rustTree } from './lib.mjs';

test('storage uses a lock file and unique temporary names', () => {
  const s = rustTree('runner/src/storage');
  assert.match(s, /storage\.lock/);
  assert.doesNotMatch(s, /with_extension\(\s*"tmp"\s*\)/);
});
