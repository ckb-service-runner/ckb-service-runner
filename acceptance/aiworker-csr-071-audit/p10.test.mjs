// csr-071-audit phase 10: genesis hashes.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { rustTree, read } from './lib.mjs';

test('the genesis hashes are built in', () => {
  const src = rustTree('runner/src/node');
  assert.ok(src.includes('10639e0895502b5688a6be8cf69460d76541bfa4821629d86d62ba0aae3f9606'), 'testnet');
  assert.ok(src.includes('92b197aa1fba0f63633922c61c92375c9c074a93e85963554f5499fe1450d0e5'), 'mainnet');
  assert.match(read('docs', 'security-model.md'), /not a remote proof|no remote proof/i);
});
