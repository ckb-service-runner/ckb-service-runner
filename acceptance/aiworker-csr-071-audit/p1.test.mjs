// csr-071-audit phase 1: review material, owner decisions, dependency updates, size-limited reader.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { read, exists, lockVersions, cmpVer, mainnetLockClosed } from './lib.mjs';

test('the review material is in place', () => {
  for (const f of ['summary.md', 'summary-tools.md', 'pass-1.md', 'pass-2.md', 'pass-3.md', 'pass-4.md', 'pass-5.md',
    'pass-6.md', 'pass-8.md', 'poc/P1-1.md', 'poc/P5-1.md', 'poc/P5-harness.rs']) {
    assert.ok(exists('acceptance', 'aiworker-csr-071-audit', 'review', ...f.split('/')), f);
  }
});

test('owner decisions AD1 to AD17 are recorded', () => {
  const d = read('docs', 'decisions.md');
  assert.match(d, /^## csr-071-audit \(owner\)/m);
  const sec = d.split(/^## csr-071-audit \(owner\)/m)[1].split(/^## /m)[0];
  for (let i = 1; i <= 17; i++) assert.match(sec, new RegExp(`\\bAD${i}\\b`), `AD${i}`);
  assert.match(sec, /presign/);
  assert.match(sec, /0x10639e0895502b5688a6be8cf69460d76541bfa4821629d86d62ba0aae3f9606/);
  assert.match(d, /^## csr-071-audit\s*$/m);
});

test('TLS and URL packages are updated', () => {
  const lock = read('Cargo.lock');
  const need = { 'rustls-webpki': '0.103.16', 'webpki-roots': '1.0.10', url: '2.5.9' };
  for (const [name, min] of Object.entries(need)) {
    const vs = lockVersions(lock, name);
    assert.ok(vs.length > 0, `${name} not found in Cargo.lock`);
    for (const v of vs) {
      if (name === 'rustls-webpki' && !v.startsWith('0.103.')) continue;
      assert.ok(cmpVer(v, min) >= 0, `${name} ${v} < ${min}`);
    }
  }
});

test('one size-limited reader is used for monitor and node answers', () => {
  const net = read('runner', 'src', 'network.rs');
  assert.match(net, /pub async fn read_body_limited\s*\(/);
  assert.match(net, /pub async fn read_json_limited\s*</);
  assert.match(net, /MONITOR_SMALL_LIMIT\s*:\s*usize\s*=\s*16\s*\*\s*1024/);
  assert.match(net, /RPC_LIMIT\s*:\s*usize\s*=\s*32\s*\*\s*1024\s*\*\s*1024/);
  for (const f of [['monitor', 'mod.rs'], ['ping', 'outbound.rs'], ['attest.rs'], ['node', 'rpc.rs']]) {
    const src = read('runner', 'src', ...f);
    assert.doesNotMatch(src, /\.(json|text|bytes)\s*(::<[^>]*>)?\s*\(\s*\)\s*\.await/, `${f.join('/')} still reads a body without limit`);
  }
  for (const f of [['monitor', 'mod.rs'], ['node', 'rpc.rs']]) {
    assert.match(read('runner', 'src', ...f), /read_(body|json)_limited/, `${f.join('/')} uses the limited reader`);
  }
});

test('the mainnet runtime lock is still closed', () => {
  assert.ok(mainnetLockClosed());
});
