// csr-071-audit phase 11: run-local options.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { read, rustTree } from './lib.mjs';

test('run-local has the new options and canonical paths', () => {
  const src = rustTree('runner/src');
  assert.match(src, /use-real-data|use_real_data/);
  assert.match(src, /allow-dir|allow_dir/);
  assert.match(read('runner', 'src', 'runtime', 'manifest.rs'), /canonicalize/);
  assert.match(read('docs', 'security-model.md'), /as far as possible/i);
});
