// Older installer and update content tests: record which pass at the start (phase 1), then require that those keep passing.
// Usage: node baseline.mjs record | check
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const ROOT = process.cwd();
const OUT = path.join(ROOT, 'security', 'baseline.json');
const DIRS = ['aiworker-installer-fixes', 'aiworker-csr-windows', 'windows-installer', 'aiworker-csr-update-check'];

function files() {
  const out = [];
  for (const d of DIRS) {
    const p = path.join(ROOT, 'acceptance', d);
    if (!fs.existsSync(p)) continue;
    for (const f of fs.readdirSync(p).sort()) if (f.endsWith('.test.mjs')) out.push(path.join('acceptance', d, f));
  }
  return out;
}
function runOne(f) {
  const r = spawnSync('node', ['--test', f], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024, timeout: 4 * 60 * 1000 });
  return { ok: r.status === 0, out: `${r.stdout}\n${r.stderr}` };
}
function git(args) {
  const r = spawnSync('git', args, { encoding: 'utf8' });
  return { status: r.status, out: (r.stdout || '').trim() };
}

const mode = process.argv[2];
if (mode === 'record') {
  const result = {};
  for (const f of files()) result[f] = runOne(f).ok;
  fs.mkdirSync(path.dirname(OUT), { recursive: true });
  fs.writeFileSync(OUT, `${JSON.stringify(result, null, 2)}\n`);
  const n = Object.values(result).filter(Boolean).length;
  console.log(`baseline: ${n} of ${Object.keys(result).length} older test files pass; recorded in security/baseline.json`);
  console.log(JSON.stringify(result, null, 2));
} else if (mode === 'check') {
  if (!fs.existsSync(OUT)) { console.error('security/baseline.json is missing (phase 1 records it)'); process.exit(1); }
  const commits = git(['log', '--format=%H', '--', 'security/baseline.json']).out.split('\n').filter(Boolean);
  if (commits.length !== 1) { console.error(`security/baseline.json must be committed exactly once (phase 1); found ${commits.length} commits`); process.exit(1); }
  if (git(['diff', '--quiet', 'HEAD', '--', 'security/baseline.json']).status !== 0) {
    console.error('security/baseline.json was changed; restore it with git checkout HEAD -- security/baseline.json');
    process.exit(1);
  }
  const base = JSON.parse(fs.readFileSync(OUT, 'utf8'));
  const failed = [];
  for (const [f, ok] of Object.entries(base)) {
    if (!ok) continue;
    if (!fs.existsSync(path.join(ROOT, f))) { failed.push(`${f} (deleted)`); continue; }
    const r = runOne(f);
    if (!r.ok) { console.log(r.out.slice(-8000)); failed.push(f); }
  }
  if (failed.length) { console.error(`older tests that passed in phase 1 now fail:\n  ${failed.join('\n  ')}`); process.exit(1); }
  console.log(`baseline: all ${Object.values(base).filter(Boolean).length} older test files still pass`);
} else {
  console.error('usage: node baseline.mjs record | check');
  process.exit(2);
}
