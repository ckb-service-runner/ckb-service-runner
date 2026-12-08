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

// Release 0.7.1: findings that are open, only partly fixed or not confirmed on Windows are not described in the
// published report until they are fixed (owner decision for the public release).
const UNPUBLISHED = ['P2-3', 'P2-6', 'P2-7', 'P2-9', 'P3-6', 'P4-4', 'P4-5', 'P8-3'];

// Statuses after the verification that are not one of the usual ones.
const VERIFIED = {
  'P6-6': 'fixed for new owners; same-owner reuse until expiry accepted, expiry capped at 30 days (deployed on testnet on 8 Dec 2026)',
  'P6-7': 'mitigated by a deployment rule; contract not changed',
  'P8-2': 'fixed in 0.7.1',
};

test('the review report lists every fixed finding with a status, and no open one', () => {
  assert.equal(IDS.length, 81);
  const r = read('docs', 'security-review-2026-12.md');
  assert.match(r, /not an independent audit/i);
  assert.match(r, /78a411b/);
  assert.match(r, /Pass 7[^\n]*not completed/i);
  assert.match(r, /\*\*81 findings/);
  for (const id of IDS.filter((i) => !UNPUBLISHED.includes(i))) {
    const row = r.split('\n').find((l) => l.startsWith('|') && new RegExp(`\\|\\s*${id}\\s*\\|`).test(l));
    assert.ok(row, `row for ${id}`);
    const status = row.split('|').at(-2).trim();
    if (VERIFIED[id]) assert.equal(status, VERIFIED[id], `status for ${id}`);
    else assert.match(status, /fixed in 0\.7\.1|deployed on testnet on 8 Dec 2026/i, `status for ${id}`);
  }
  assert.match(r, /^## Verification$/m);
  for (const id of UNPUBLISHED) assert.doesNotMatch(r, new RegExp(`\\b${id}\\b`), `${id} is not described`);
});

test('changelog, version and roadmap', () => {
  const log = read('CHANGELOG.md');
  assert.match(log, /^## Unreleased\s*\n\s*## 0\.7\.1 \(\d{4}-\d{2}-\d{2}\)/m);
  const c = log.split(/^## 0\.7\.1/m)[1].split(/^## /m)[0];
  assert.match(c, /Upgrade notes/);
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
  // Release 0.7.1: the open items moved to the 0.7.2 section, in generic words.
  assert.equal(open, '', 'no open item left in the 0.7.1 hardening section');
  assert.match(body, /^- \[x\] Publish the review report/m);
  const next = road.split(/^## Runner release 0\.7\.2[^\n]*$/m)[1];
  assert.ok(next, 'roadmap section for 0.7.2');
  const nextOpen = next.split(/^## /m)[0];
  assert.match(nextOpen, /^- \[ \][^\n]*Low/m);
  assert.match(nextOpen, /^- \[ \][^\n]*review passes/m);
});

test('security model links the report', () => {
  assert.match(read('docs', 'security-model.md'), /security-review-2026-12\.md/);
});
