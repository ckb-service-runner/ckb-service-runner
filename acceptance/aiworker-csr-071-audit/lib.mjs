// Small helpers for the content checks.
import fs from 'node:fs';
import path from 'node:path';

export const ROOT = process.cwd();
export const read = (...p) => fs.readFileSync(path.join(ROOT, ...p), 'utf8');
export const exists = (...p) => fs.existsSync(path.join(ROOT, ...p));

// All .rs files below a folder, concatenated.
export function rustTree(dir) {
  const out = [];
  const walk = (d) => {
    for (const e of fs.readdirSync(path.join(ROOT, d), { withFileTypes: true })) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.name.endsWith('.rs')) out.push(fs.readFileSync(path.join(ROOT, p), 'utf8'));
    }
  };
  walk(dir);
  return out.join('\n');
}

// Body of a Rust fn (from "fn name" to its matching closing brace), or null.
export function rustFn(src, name) {
  const m = new RegExp(`fn\\s+${name}\\b[^{]*\\{`).exec(src);
  if (!m) return null;
  let i = m.index + m[0].length;
  let depth = 1;
  while (i < src.length && depth > 0) {
    const c = src[i++];
    if (c === '{') depth++;
    else if (c === '}') depth--;
  }
  return src.slice(m.index, i);
}

// Body of a PowerShell function, or null.
export function psFn(src, name) {
  const m = new RegExp(`function\\s+${name}\\s*(?:\\([^)]*\\))?\\s*\\{`).exec(src);
  if (!m) return null;
  let i = m.index + m[0].length;
  let depth = 1;
  while (i < src.length && depth > 0) {
    const c = src[i++];
    if (c === '{') depth++;
    else if (c === '}') depth--;
  }
  return src.slice(m.index, i);
}

// Versions of a package in a Cargo.lock.
export function lockVersions(lock, name) {
  return [...lock.matchAll(new RegExp(`\\[\\[package\\]\\]\\nname = "${name}"\\nversion = "([^"]+)"`, 'g'))].map((m) => m[1]);
}

export function cmpVer(a, b) {
  const pa = a.split(/[.-]/).map((x) => (/^\d+$/.test(x) ? Number(x) : x));
  const pb = b.split(/[.-]/).map((x) => (/^\d+$/.test(x) ? Number(x) : x));
  for (let i = 0; i < 3; i++) {
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  return 0;
}

export function mainnetLockClosed() {
  const m = read('runner', 'src', 'network.rs').match(/fn mainnet_runtime_unlocked\s*\(\s*\)\s*->\s*bool\s*\{([\s\S]{0,200}?)\}/);
  return Boolean(m) && /^\s*false\s*$/.test(m[1].replace(/\/\/.*$/mg, ''));
}
