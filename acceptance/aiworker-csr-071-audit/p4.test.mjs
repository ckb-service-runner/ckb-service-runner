// csr-071-audit phase 4: jobs before running, guard hashes, config values.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { read, rustTree } from './lib.mjs';

test('the guard knows every deployment', () => {
  const src = rustTree('runner/src');
  for (const h of ['e81c8076b9fd9e18e2394a5933f841b6ce924d398d52bdcd26f876378a7feb76',
    '1d934fbd6f1e7bf0bfe39119f321c625659e61c479f2b1740f30d790ebf1c2d5',
    '47fee83ea91eabdfc8827045f63fe051b8fee5c05b9280a35f42f2e3597d3f36',
    '4796879ebfc99db2cfd6205545382ab81a662bfdac7cc276d438f8aaef1788eb',
    '411aceb357a61684226169902cab2ccf64f470f0aaf93687d7cd2904f3c741d8',
    'c047d4036a79f38535eb8560f17b79aea100f9e27c2f9267c9fa333d4ebd5067',
    '7dc04432bf57078a8865e119aae43644adee88f3098467375939eb4c9364a66b',
    '93122d3717533f248c22b7a4cf208f1bcf5226799b890fc758dc494e9d3d0657',
    '74f086bb31e2499b0674667639049a8e866e9fdb96fb8986b67d51a1356517c7',
    'fc793a6a201037498630f6c8ce5aa263316f44d032d44889553d3c14384e13c9',
    '53acb984728884282457ac353173bb806a96e14e26a58d0af6ad23565b5fae2b']) {
    assert.ok(src.includes(h), h.slice(0, 12));
  }
});

test('payload limit and new settings exist', () => {
  const src = rustTree('runner/src');
  assert.match(src, /JOB_PAYLOAD_MAX\s*:\s*usize\s*=\s*65_?536/);
  const cfg = read('runner', 'src', 'config.rs');
  for (const k of ['expiry_margin', 'min_job_cycles']) assert.match(cfg, new RegExp(k), k);
  assert.match(read('docs', 'install.md'), /list-old/);
});
