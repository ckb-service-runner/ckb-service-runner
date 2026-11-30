// csr-071-audit phase 3: skeleton validation and limits.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { read } from './lib.mjs';

test('validate_skeleton exists with the agreed limits', () => {
  const c = read('runner', 'src', 'chain.rs');
  assert.match(c, /fn validate_skeleton\s*\(/);
  assert.match(c, /SKELETON_MAX_BYTES\s*:\s*usize\s*=\s*65_?536/);
  for (const n of ['SKELETON_MAX_INPUTS', 'SKELETON_MAX_OUTPUTS', 'SKELETON_MAX_DEPS']) assert.match(c, new RegExp(n), n);
  assert.match(read('spec', 'host-interface.md'), /65536|64 KiB/);
});
