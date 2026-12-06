// Phase 9: report section, public summary, changelog and release checklist.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const read = (...p) => fs.readFileSync(path.join(ROOT, ...p), 'utf8');

function verdictRows() {
  const lines = read('security', 'scan-verdicts.md').split('\n');
  const h = lines.findIndex((l) => /^\|\s*ID\s*\|\s*Verdict\s*\|/.test(l.trim()));
  const rows = [];
  for (let i = h + 2; i < lines.length && lines[i].trim().startsWith('|'); i++) {
    const c = lines[i].trim().slice(1, -1).split('|').map((x) => x.trim());
    rows.push({ id: c[0], verdict: c[1], tests: c[2], evidence: c[3] });
  }
  return rows;
}
function section(md, re) {
  const lines = md.split('\n');
  const i = lines.findIndex((l) => re.test(l));
  if (i < 0) return null;
  const level = /^(#+)/.exec(lines[i])[1].length;
  let j = i + 1;
  while (j < lines.length && !(new RegExp(`^#{1,${level}} `).test(lines[j]))) j++;
  return lines.slice(i, j).join('\n');
}

test('report has a plugin-scan section with the verdict counts', () => {
  const md = read('docs', 'security-review-2026-12.md');
  const s = section(md, /^##+ .*Claude Security plugin/);
  assert.ok(s, 'a "## … Claude Security plugin …" section is missing in docs/security-review-2026-12.md');
  assert.match(s, /\b155\b/, 'the section must name the 155 candidates');
  assert.match(s, /unverified/i, 'the section must say that the plugin left the candidates unverified');
  const counts = {};
  for (const r of verdictRows()) { const k = r.verdict.split(' ')[0]; counts[k] = (counts[k] ?? 0) + 1; }
  for (const k of ['FIXED', 'REJECTED', 'NO-ISSUE', 'KNOWN', 'DUPLICATE', 'DEFERRED']) {
    const m = new RegExp(`^\\|\\s*${k}\\s*\\|\\s*(\\d+)\\s*\\|`, 'm').exec(s);
    assert.ok(m, `the section needs a table row "| ${k} | <count> |"`);
    assert.equal(Number(m[1]), counts[k] ?? 0, `count for ${k} must match security/scan-verdicts.md`);
  }
  assert.ok(!/\bOPEN\b/.test(verdictRows().map((r) => r.verdict).join(' ')), 'no row may stay OPEN');
});

test('report keeps the earlier content', () => {
  const md = read('docs', 'security-review-2026-12.md');
  assert.match(md, /mutation/i);
  assert.match(md, /CodeQL/);
});

test('public summary mentions the scan without details', () => {
  const md = read('docs', 'security-review.md');
  assert.match(md, /Claude Security plugin/);
  assert.ok(!/\b[CLN]\d{1,3}\b/.test(md), 'docs/security-review.md must not contain candidate IDs');
  assert.ok(!/\.(?:sh|ps1|rs|cmd):\d+/.test(md), 'docs/security-review.md must not contain file:line references');
  assert.ok(!/scan_[cln]\d/.test(md), 'docs/security-review.md must not name scan tests');
  const sec = read('SECURITY.md');
  assert.ok(!/\b[CL]\d{1,3}\b/.test(sec), 'SECURITY.md must not contain candidate IDs');
});

test('changelog has a 0.7.1 entry for the scan fixes without details', () => {
  const ch = read('CHANGELOG.md');
  const s = section(ch, /^##+ .*0\.7\.1/);
  assert.ok(s, 'CHANGELOG.md needs a 0.7.1 section');
  assert.match(s, /signature/i, 'the installer signature check must be in the changelog');
  assert.ok(!/\b[CLN]\d{1,3}\b/.test(s), 'no candidate IDs in the changelog');
});

test('release checklist covers every manual step', () => {
  const p = path.join(ROOT, 'security', 'release-checklist-0.7.1.md');
  assert.ok(fs.existsSync(p), 'security/release-checklist-0.7.1.md is missing');
  const c = fs.readFileSync(p, 'utf8');
  for (const k of ['get_block_hash', 'deploy-contracts', 'deployments/testnet.json', 'header dep', 'register list-old',
    'CodeQL #6', 'SHA256SUMS.sig', 'git tag', 'Telegram', 'security/', 'acceptance/aiworker-csr-071-release/candidates']) {
    assert.ok(c.includes(k), `checklist must mention "${k}"`);
  }
  assert.match(c, /Windows/);
  for (const r of verdictRows()) {
    if (r.verdict === 'FIXED' && /windows-vm:/i.test(r.evidence)) {
      assert.ok(new RegExp(`\\b${r.id}\\b`).test(c), `checklist must list the Windows check for ${r.id}`);
    }
    if (r.verdict === 'DEFERRED') assert.ok(new RegExp(`\\b${r.id}\\b`).test(c), `checklist must list deferred ${r.id}`);
  }
});

test('version stays 0.7.1 and the mainnet runtime stays locked', () => {
  assert.match(read('runner', 'Cargo.toml'), /^version\s*=\s*"0\.7\.1"/m);
  const src = fs.readdirSync(path.join(ROOT, 'runner', 'src')).filter((f) => f.endsWith('.rs'))
    .map((f) => read('runner', 'src', f)).join('\n');
  const m = /fn\s+mainnet_runtime_unlocked\s*\(\s*\)\s*->\s*bool\s*\{([^}]*)\}/.exec(src);
  assert.ok(m, 'mainnet_runtime_unlocked() not found');
  assert.match(m[1].trim(), /^false$/);
});
