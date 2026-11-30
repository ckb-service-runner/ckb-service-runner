// csr-071-audit phase 5: run states, wallet journal.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { read, rustTree } from './lib.mjs';

test('committed state, confirmations and the wallet journal exist', () => {
  const src = rustTree('runner/src');
  assert.match(src, /\bCommitted\b/);
  assert.match(read('runner', 'src', 'config.rs'), /confirmations/);
  assert.match(read('runner', 'src', 'db.rs'), /wallet_journal/);
});
