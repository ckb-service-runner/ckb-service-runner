// csr-071-audit phase 2: pre-signing check (fix A).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { read, exists, rustFn } from './lib.mjs';

test('presign module exists with an absolute fee limit', () => {
  assert.ok(exists('runner', 'src', 'presign.rs'));
  assert.match(read('runner', 'src', 'main.rs'), /^\s*(pub\s+)?mod presign;/m);
  const p = read('runner', 'src', 'presign.rs');
  assert.match(p, /MAX_FEE_SHANNONS\s*:\s*u64\s*=\s*100_?000_?000\s*;/);
  assert.match(p, /get_transaction/);
});

test('signing paths use the pre-signing check', () => {
  assert.match(read('runner', 'src', 'chain.rs'), /presign::/);
  assert.match(read('runner', 'src', 'publish.rs'), /presign::/);
  assert.doesNotMatch(read('runner', 'src', 'publish.rs'), /\blive_type\b/);
});

test('wallet and job searches are exact', () => {
  const c = read('runner', 'src', 'chain.rs');
  for (const f of ['plain_cells', 'job_cells']) {
    const b = rustFn(c, f);
    assert.ok(b, `fn ${f}`);
    assert.match(b, /script_search_mode/, f);
    assert.match(b, /"exact"/, f);
  }
});
