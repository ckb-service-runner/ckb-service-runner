// Checks security/scan-verdicts.md and runs every test it names.
// Usage: node verdicts.mjs <phase>
//   phase 1: structure only (every ID present once, verdicts may be OPEN)
//   phase 2..10: the groups of phases 2..min(phase, 9) must be decided; their tests must exist and pass
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';

const GROUPS = {
  2: { ids: ["C1", "C2", "C27", "C38", "C62", "C16"], leads: ["L1", "L2", "L3"] },
  3: { ids: ["C8", "C15", "C23", "C31", "C48", "C22", "C52", "C57", "C61"], leads: ["L5", "L6", "L7", "L12"] },
  4: { ids: ["C24", "C43", "C44", "C45", "C46", "C49", "C50", "C51", "C54", "C64", "C152", "C35", "C36"], leads: ["L4", "L13"] },
  5: { ids: ["C3", "C30", "C17", "C56", "C12", "C32", "C33", "C53", "C6", "C7", "C13", "C37"], leads: [] },
  6: { ids: ["C10", "C55", "C59", "C63", "C29", "C18", "C34"], leads: [] },
  7: { ids: ["C4", "C25", "C26", "C58", "C39", "C14", "C19", "C20", "C60"], leads: [] },
  8: { ids: ["C11", "C40", "C47", "C28", "C41", "C42"], leads: [] },
  9: { ids: ["C5", "C9", "C21"], leads: ["L8", "L9", "L10", "L11"] },
};
const ROOT = process.cwd();
const FILE = path.join(ROOT, 'security', 'scan-verdicts.md');
const errors = [];
const err = (m) => errors.push(m);

const phase = Number(process.argv[2]);
if (!Number.isInteger(phase) || phase < 1 || phase > 10) {
  console.error('usage: node verdicts.mjs <1..10>');
  process.exit(2);
}
if (!fs.existsSync(FILE)) {
  console.error('security/scan-verdicts.md is missing');
  process.exit(1);
}

// ---- parse the table
const lines = fs.readFileSync(FILE, 'utf8').split('\n');
const headerIdx = lines.findIndex((l) => /^\|\s*ID\s*\|\s*Verdict\s*\|\s*Tests\s*\|\s*Evidence\s*\|\s*$/.test(l.trim()));
if (headerIdx < 0) {
  console.error('no table header "| ID | Verdict | Tests | Evidence |" found');
  process.exit(1);
}
const rows = new Map();
for (let i = headerIdx + 2; i < lines.length; i++) {
  const l = lines[i].trim();
  if (!l.startsWith('|')) break;
  const cells = l.slice(1, l.endsWith('|') ? -1 : undefined).split('|').map((c) => c.trim());
  if (cells.length !== 4) { err(`line ${i + 1}: expected 4 cells, found ${cells.length}`); continue; }
  const [id, verdict, tests, evidence] = cells;
  if (!/^[CLN]\d+$/.test(id)) { err(`line ${i + 1}: bad ID "${id}"`); continue; }
  if (rows.has(id)) err(`${id}: listed twice`);
  rows.set(id, { id, verdict, tests, evidence, line: i + 1 });
}

// ---- which IDs belong where
const groupOf = new Map();
for (const [n, g] of Object.entries(GROUPS)) for (const id of [...g.ids, ...g.leads]) groupOf.set(id, Number(n));
for (const id of groupOf.keys()) if (!rows.has(id)) err(`${id}: missing from the table`);
for (const id of rows.keys()) {
  if (id.startsWith('N')) continue;
  if (!groupOf.has(id)) err(`${id}: not an ID of this spec (Low candidates and other leads are out of scope)`);
}
// New issues (N rows) say their group in the Evidence: "group <n>".
for (const r of rows.values()) {
  if (!r.id.startsWith('N')) continue;
  const m = /\bgroup ([2-9])\b/.exec(r.evidence);
  if (!m) { err(`${r.id}: an N row must name its group in Evidence ("group <2..9>")`); continue; }
  groupOf.set(r.id, Number(m[1]));
}

const upto = phase === 1 ? 1 : Math.min(phase, 9);
const decided = [...rows.values()].filter((r) => groupOf.get(r.id) <= upto);

// ---- path:line references
function hasCodeRef(text) {
  const refs = [...text.matchAll(/([A-Za-z0-9_./-]+\.(?:rs|sh|ps1|cmd|js|mjs|toml|json|service|path|md|mol|c|h)):(\d+)/g)];
  for (const [, p, ln] of refs) {
    const f = path.join(ROOT, p);
    if (!p.includes('..') && fs.existsSync(f) && fs.statSync(f).isFile()) {
      const n = fs.readFileSync(f, 'utf8').split('\n').length;
      if (Number(ln) >= 1 && Number(ln) <= n) return true;
    }
  }
  return false;
}

// ---- rules
const wanted = { runner: new Set(), 'csr-dev': new Set(), contracts: new Set(), node: new Set() };
const deferredPerGroup = new Map();
const HIGH = new Set(['C1', 'C2', 'C16']);
for (const r of decided) {
  const g = groupOf.get(r.id);
  const v = r.verdict;
  const tests = r.tests === '-' || r.tests === '' ? [] : r.tests.split(',').map((t) => t.trim()).filter(Boolean);
  const parsed = [];
  for (const t of tests) {
    const m = /^(runner|csr-dev|contracts|node):([A-Za-z0-9_]+)$/.exec(t);
    if (!m) { err(`${r.id}: bad test entry "${t}" (use <suite>:<name>)`); continue; }
    parsed.push({ suite: m[1], name: m[2] });
  }
  const own = parsed.filter((t) => t.name.startsWith(`scan_${r.id.toLowerCase()}_`));
  const isCand = r.id.startsWith('C');
  const isLead = r.id.startsWith('L');
  if (v === 'OPEN') { err(`${r.id}: still OPEN (group ${g} must be decided in this phase)`); continue; }
  if (v === 'FIXED') {
    if (own.length === 0) err(`${r.id}: FIXED needs a test named scan_${r.id.toLowerCase()}_…`);
    if (!/before fix/i.test(r.evidence)) err(`${r.id}: FIXED evidence must say how the test failed "before fix"`);
    if (g === 4 && !/windows-vm:/i.test(r.evidence)) err(`${r.id}: FIXED in group 4 needs "windows-vm:" in Evidence`);
  } else if (v === 'REJECTED' || v === 'NO-ISSUE') {
    if (v === 'REJECTED' && !isCand) err(`${r.id}: REJECTED is only for candidates (use NO-ISSUE for leads)`);
    if (v === 'NO-ISSUE' && !isLead) err(`${r.id}: NO-ISSUE is only for leads`);
    const min = (r.id === 'L12' || r.id === 'L13') ? 300 : 60;
    if (r.evidence.length < min) err(`${r.id}: ${v} evidence needs at least ${min} characters`);
    if (!hasCodeRef(r.evidence)) err(`${r.id}: ${v} evidence needs a path:line reference to existing code`);
  } else if (/^KNOWN \S+$/.test(v)) {
    if (parsed.length === 0) err(`${r.id}: KNOWN needs the existing test(s) that prove it`);
    if (r.evidence.length < 40) err(`${r.id}: KNOWN evidence needs at least 40 characters`);
  } else if (/^DUPLICATE [CLN]\d+$/.test(v)) {
    const target = v.split(' ')[1];
    const t = rows.get(target);
    if (!t) err(`${r.id}: duplicate target ${target} not in the table`);
    else if (target === r.id) err(`${r.id}: duplicate of itself`);
    else if (/^DUPLICATE/.test(t.verdict)) err(`${r.id}: target ${target} is itself a DUPLICATE`);
    else if ((groupOf.get(target) ?? 99) > upto) err(`${r.id}: target ${target} is in a later group`);
    else if (t.verdict === 'OPEN') err(`${r.id}: target ${target} is still OPEN`);
  } else if (v === 'DEFERRED') {
    if (HIGH.has(r.id)) err(`${r.id}: may not be DEFERRED`);
    if (r.evidence.length < 60 || !r.evidence.includes('0.7.2')) err(`${r.id}: DEFERRED evidence needs 60+ characters and "0.7.2"`);
    deferredPerGroup.set(g, (deferredPerGroup.get(g) ?? 0) + 1);
  } else {
    err(`${r.id}: unknown verdict "${v}"`);
  }
  for (const t of parsed) wanted[t.suite].add(t.name);
}
for (const [g, n] of deferredPerGroup) if (n > 3) err(`group ${g}: ${n} DEFERRED rows (at most 3)`);

if (errors.length) {
  console.error(errors.join('\n'));
  process.exit(1);
}

// ---- run the named tests
function cargo(args) {
  const r = spawnSync('bash', ['acceptance/a1/cargo.sh', ...args], { encoding: 'utf8', maxBuffer: 512 * 1024 * 1024 });
  return { status: r.status, out: `${r.stdout}\n${r.stderr}` };
}
const results = [];
function checkCargo(suite, args) {
  const names = [...wanted[suite]];
  if (!names.length) return;
  const r = cargo([...args, '--', '--test-threads=1', ...names]);
  const passed = [...r.out.matchAll(/^test (\S+) \.\.\. ok$/gm)].map((m) => m[1]);
  const missing = names.filter((w) => !passed.some((p) => p === w || p.endsWith(`::${w}`)));
  if (r.status !== 0 || missing.length) {
    console.log(r.out.slice(-30000));
    if (r.status !== 0) console.error(`${suite}: cargo test exited with ${r.status}`);
    if (missing.length) console.error(`${suite}: tests missing or not passing:\n  ${missing.join('\n  ')}`);
    process.exit(1);
  }
  results.push(`${suite}: ${names.length} named tests passed`);
}
checkCargo('runner', ['test', '-p', 'csr', '--bin', 'csr']);
checkCargo('csr-dev', ['test', '-p', 'csr-dev']);
checkCargo('contracts', ['test', '--manifest-path', 'contracts/Cargo.toml', '-p', 'csr-contract-tests']);

const nodeNames = [...wanted.node];
if (nodeNames.length) {
  const dir = path.join(ROOT, 'tests', 'scan');
  const files = fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.endsWith('.test.mjs')).map((f) => path.join('tests', 'scan', f)) : [];
  if (!files.length) { console.error('node tests are named but tests/scan/*.test.mjs does not exist'); process.exit(1); }
  const r = spawnSync('node', ['--test', '--test-reporter=tap', ...files], { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, timeout: 18 * 60 * 1000 });
  const out = `${r.stdout}\n${r.stderr}`;
  const passed = new Set([...out.matchAll(/^\s*ok \d+ - (.+)$/gm)]
    .filter((m) => !/#\s*(SKIP|TODO)\b/i.test(m[1]))
    .map((m) => m[1].replace(/\s+#.*$/, '').trim()));
  const missing = nodeNames.filter((n) => !passed.has(n));
  if (r.status !== 0 || missing.length) {
    console.log(out.slice(-30000));
    if (r.status !== 0) console.error(`node tests exited with ${r.status}`);
    if (missing.length) console.error(`node tests missing or not passing:\n  ${missing.join('\n  ')}`);
    process.exit(1);
  }
  results.push(`node: ${nodeNames.length} named tests passed`);
}

const counts = {};
for (const r of decided) { const k = r.verdict.split(' ')[0]; counts[k] = (counts[k] ?? 0) + 1; }
console.log(`verdicts for groups up to ${upto}: ${JSON.stringify(counts)}`);
for (const l of results) console.log(l);
