// csr-071-audit phase 12: contract release.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { read, rustTree } from './lib.mjs';

test('consent v2 in registry and runner', () => {
  assert.match(rustTree('contracts/csr-registry/src'), /CSR-STAKE-CONSENT-v2/);
  assert.match(read('runner', 'src', 'consent.rs'), /CSR-STAKE-CONSENT-v2/);
  assert.match(read('spec', 'registry.md'), /CSR-STAKE-CONSENT-v2/);
});

test('signing lock code hashes and payload limit', () => {
  const c = rustTree('contracts');
  assert.match(c, /9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8|0x9b,\s*0xd7,\s*0xe0,\s*0x6f/i);
  assert.match(c, /5c5069eb0857efc65e1bca0c07df34c31663b3622fd3876c876320fc9634e2a8|0x5c,\s*0x50,\s*0x69,\s*0xeb/i);
  assert.match(rustTree('contracts/csr-job-type/src'), /JOB_PAYLOAD_MAX\s*:\s*usize\s*=\s*65_?536/);
  assert.match(read('spec', 'job-cell-standard.md'), /65536|64 KiB/);
});

test('the testnet deployment is unchanged', () => {
  assert.match(read('deployments', 'testnet.json'), /1d934fbd6f1e7bf0bfe39119f321c625659e61c479f2b1740f30d790ebf1c2d5/);
});
