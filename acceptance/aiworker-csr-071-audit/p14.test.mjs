// csr-071-audit phase 14: report, changelog, version, roadmap.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { read } from './lib.mjs';

const IDS = [
  ...Array.from({ length: 17 }, (_, i) => `P1-${i + 1}`),
  ...Array.from({ length: 9 }, (_, i) => `P2-${i + 1}`),
  ...Array.from({ length: 10 }, (_, i) => `P3-${i + 1}`),
  ...Array.from({ length: 11 }, (_, i) => `P4-${i + 1}`),
  ...Array.from({ length: 13 }, (_, i) => `P5-${i + 1}`),
  ...Array.from({ length: 11 }, (_, i) => `P6-${i + 1}`),
  ...Array.from({ length: 9 }, (_, i) => `P8-${i + 1}`),
  'P9-1',
];

// Statuses after the verification that are not one of the usual ones.
const VERIFIED = {
  'P3-6': 'partly fixed; global lockout remains, local unlock command',
  'P6-6': 'fixed for new owners; same-owner reuse until expiry accepted, expiry capped at 30 days (contract redeploy pending)',
  'P6-7': 'mitigated by a deployment rule; contract not changed',
  'P8-2': 'fixed in 0.7.1',
  'P8-3': 'genesis check added; fixed answers can still pass, cannot be fixed locally',
};

test('the review report lists every finding with a status', () => {
  assert.equal(IDS.length, 81);
  const r = read('docs', 'security-review-2026-12.md');
  assert.match(r, /not an independent audit/i);
  assert.match(r, /78a411b/);
  assert.match(r, /Pass 7[^\n]*not completed/i);
  for (const id of IDS) {
    const row = r.split('\n').find((l) => l.startsWith('|') && new RegExp(`\\|\\s*${id}\\s*\\|`).test(l));
    assert.ok(row, `row for ${id}`);
    const status = row.split('|').at(-2).trim();
    if (VERIFIED[id]) assert.equal(status, VERIFIED[id], `status for ${id}`);
    else assert.match(status, /fixed in 0\.7\.1|open|redeploy pending/i, `status for ${id}`);
  }
  assert.match(r, /^## Verification$/m);
  for (const id of ['P2-6', 'P2-9', 'P4-4']) {
    const row = r.split('\n').find((l) => new RegExp(`\\|\\s*${id}\\s*\\|`).test(l));
    assert.match(row, /open/i, `${id} stays open`);
  }
});

test('changelog, version and roadmap', () => {
  const c = read('CHANGELOG.md').split(/^## Unreleased/m)[1].split(/^## /m)[0];
  assert.match(c, /Security fixes from the review of 0\.7\.0/);
  assert.match(c, /list-old/);
  assert.match(read('runner', 'Cargo.toml'), /^version = "0\.7\.1"/m);
  const road = read('docs', 'roadmap.md');
  const sec = road.split(/^### 0\.7\.1 also: hardening[^\n]*$/m)[1];
  assert.ok(sec, 'roadmap section "0.7.1 also: hardening" (merge PR #38 before this spec)');
  const body = sec.split(/^## /m)[0];
  const done = (body.match(/^- \[x\]/gm) || []).length;
  const open = body.split('\n').filter((l) => /^- \[ \]/.test(l)).join('\n');
  assert.ok(done >= 55, `${done} items ticked`);
  assert.match(open, /protocol version/);
  assert.match(open, /remaining review passes/);
  assert.match(open, /Publish the review report/);
});

test('security model links the report', () => {
  assert.match(read('docs', 'security-model.md'), /security-review-2026-12\.md/);
});
