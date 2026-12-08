// csr-071-audit phase 13: installers. Content checks only (no PowerShell here).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { read, psFn } from './lib.mjs';

const inst = read('scripts', 'install.ps1');

test('the data root is created or checked before use', () => {
  const body = psFn(inst, 'Initialize-DataRoot');
  assert.ok(body, 'function Initialize-DataRoot');
  assert.match(body, /\/setowner/);
  assert.match(body, /S-1-5-32-544/);
  assert.match(body, /Get-Acl/);
  assert.match(body, /ReparsePoint/);
  assert.match(body, /RepairDataRoot/);
  assert.match(body, /TRUST/);
  assert.match(inst, /\[switch\]\$RepairDataRoot/);
  const main = psFn(inst, 'Install-Csr');
  assert.ok(main, 'function Install-Csr');
  const init = main.search(/Initialize-DataRoot/);
  const cfg = main.search(/Write-InstanceConfig/);
  assert.ok(init >= 0 && cfg >= 0 && init < cfg, 'Initialize-DataRoot runs before the configs are written');
});

test('the node RPC is chosen from ckb.toml and never as localhost', () => {
  assert.ok(psFn(inst, 'Select-NodeRpc'), 'function Select-NodeRpc');
  assert.match(read('scripts', 'install.sh'), /choose_rpc\s*\(\)/);
  assert.doesNotMatch(inst, /http:\/\/localhost/);
  assert.match(read('docs', 'windows.md'), /RepairDataRoot/);
});
