// Scan verification, group 2: values from less trusted places in scripts/install.sh, and the release signature.
// Regression tests (see docs/security-testing.md). Run: node --test tests/scan/*.test.mjs
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import crypto from 'node:crypto';
import { execFile, execFileSync } from 'node:child_process';

const ROOT = process.cwd();
const INSTALL = path.join(ROOT, 'scripts', 'install.sh');
const EXAMPLE = path.join(ROOT, 'config', 'csr.example.toml');
const servers = [];
after(() => servers.forEach((s) => s.close()));
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'csr-scan-g2-'));

// Runs a bash snippet after sourcing install.sh; root-only commands are stubbed like in the earlier installer tests.
function sh(snippet, env = {}) {
  const script = `set -euo pipefail
source "${INSTALL}"
own_csr() { :; }
${snippet}`;
  return new Promise((resolve) => execFile('bash', ['-c', script], { timeout: 60000, env: { ...process.env, ...env } },
    (err, stdout, stderr) => resolve({ code: err ? (err.code ?? 1) : 0, stdout, stderr })));
}
function fakeNode(chain) {
  return new Promise((resolve) => {
    const s = http.createServer((req, res) => {
      let b = '';
      req.on('data', (d) => { b += d; });
      req.on('end', () => {
        let m = {};
        try { m = JSON.parse(b || '{}'); } catch { /* ignore */ }
        res.end(JSON.stringify({ id: m.id, jsonrpc: '2.0', result: m.method === 'get_blockchain_info' ? { chain } : {} }));
      });
    });
    s.listen(0, '127.0.0.1', () => { servers.push(s); resolve(`http://127.0.0.1:${s.address().port}`); });
  });
}
const closed = () => new Promise((r) => { const s = http.createServer(); s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => r(`http://127.0.0.1:${p}`)); }); });

// A program that a correct installer never runs: it creates the marker file.
function markerProgram(d) {
  const marker = path.join(d, 'MARKER');
  const prog = path.join(d, 'p');
  fs.writeFileSync(prog, `#!/bin/sh\ntouch '${marker}'\n`, { mode: 0o755 });
  return { prog, marker };
}

// ------------------------------------------------------------------ C1 / C38: RPC URLs

test('scan_c1_listen_address_must_be_loopback_port', async () => {
  const d = tmp();
  const w = (name, addr) => { fs.writeFileSync(path.join(d, name), `[rpc]\nlisten_address = "${addr}"\n`); return path.join(d, name); };
  const good = [['127.0.0.1:8114', 'http://127.0.0.1:8114'], ['0.0.0.0:8124', 'http://127.0.0.1:8124'],
    ['localhost:18114', 'http://127.0.0.1:18114'], ['127.0.0.1:1', 'http://127.0.0.1:1'], ['127.0.0.1:65535', 'http://127.0.0.1:65535']];
  const bad = ['127.0.0.1:9999/|;1e/tmp/p;#', '127.0.0.1:0', '127.0.0.1:65536', '127.0.0.1:123456', '127.0.0.1:', '127.0.0.1:8114 ',
    '127.0.0.1:81a4', '127.0.0.1:8114/x', '127.0.0.1:+80', '192.168.1.5:8114', '127.0.0.1:8114:1'];
  for (const [addr, want] of good) {
    const r = await sh(`rpc_url_from_ckb_toml "${w('g.toml', addr)}"`);
    assert.equal(r.code, 0, `${addr}: ${r.stderr}`);
    assert.equal(r.stdout.trim(), want, addr);
  }
  for (const addr of bad) {
    const r = await sh(`rpc_url_from_ckb_toml "${w('b.toml', addr)}" || echo refused`);
    assert.equal(r.stdout.trim(), 'refused', `${addr} must be refused, got ${r.stdout}`);
  }
});

test('scan_c1_planted_ckb_toml_runs_no_command', async () => {
  const d = tmp();
  const { prog, marker } = markerProgram(d);
  const node = await fakeNode('ckb');
  const port = node.split(':').pop();
  const nodeDir = path.join(d, 'x');
  fs.mkdirSync(path.join(nodeDir, 'data', 'network'), { recursive: true });
  fs.writeFileSync(path.join(nodeDir, 'data', 'network', 'secret_key'), 'k', { mode: 0o600 });
  fs.writeFileSync(path.join(nodeDir, 'ckb.toml'), `[rpc]\nlisten_address = "127.0.0.1:${port}/|;1e${prog};#"\n`);
  const data = path.join(d, 'data');
  fs.mkdirSync(data);
  const dead = await closed();
  const r = await sh(`DATA="${data}"; EXAMPLE="${EXAMPLE}"; RPCS=(); DEFAULT_RPCS=("${dead}")
find_keys() { echo "${nodeDir}/data/network/secret_key"; }
out="$(find_nodes)" || { echo "no node"; exit 0; }
echo "found: $out"
write_instance_config "\${out%% *}" "\${out#* }"`);
  assert.equal(fs.existsSync(marker), false, `the installer ran a command from a ckb.toml value\n${r.stdout}${r.stderr}`);
  for (const f of fs.readdirSync(data)) assert.doesNotMatch(fs.readFileSync(path.join(data, f), 'utf8'), /1e\//);
});

test('scan_c1_csr_config_rpc_url_runs_no_command', async () => {
  // the rpc_url of a config the csr account owns, on a re-run (configured_rpc_urls -> existing config rewrite)
  const d = tmp();
  const { prog, marker } = markerProgram(d);
  const node = await fakeNode('ckb_testnet');
  const evil = `${node}/|;1e${prog};#`;
  const conf = path.join(d, 'csr-testnet.toml');
  fs.writeFileSync(conf, `network = "testnet"\n[node]\nrpc_url = "${evil}"\n`);
  const dead = await closed();
  const r = await sh(`DATA="${d}"; EXAMPLE="${EXAMPLE}"; RPCS=(); DEFAULT_RPCS=("${dead}")
find_keys() { :; }
echo "configured: $(configured_rpc_urls)"
out="$(find_nodes)" || { echo "no node"; exit 0; }
write_instance_config "\${out%% *}" "\${out#* }"`);
  assert.equal(fs.existsSync(marker), false, `the installer ran a command from csr's rpc_url\n${r.stdout}${r.stderr}`);
  assert.doesNotMatch(r.stdout, /configured: \S/, 'configured_rpc_urls must drop a URL with extra text');
});

test('scan_c1_write_instance_config_refuses_bad_url', async () => {
  // a second line of defence: the config writer itself refuses anything but a normalised loopback URL
  for (const existing of [false, true]) {
    const d = tmp();
    const { prog, marker } = markerProgram(d);
    if (existing) fs.writeFileSync(path.join(d, 'csr-testnet.toml'), 'network = "testnet"\n[node]\nrpc_url = "http://127.0.0.1:8114"\n');
    const r = await sh(`DATA="${d}"; EXAMPLE="${EXAMPLE}"; PING_MODE=outbound; RUNTIME=true
write_instance_config testnet 'http://127.0.0.1:9/|;1e${prog};#'`);
    assert.notEqual(r.code, 0, 'a bad URL must stop the installer');
    assert.equal(fs.existsSync(marker), false, `command ran (existing config: ${existing})`);
    if (existing) assert.match(fs.readFileSync(path.join(d, 'csr-testnet.toml'), 'utf8'), /^rpc_url = "http:\/\/127\.0\.0\.1:8114"$/m);
  }
});

test('scan_c1_rpc_argument_is_checked_and_normalised', async () => {
  const ok = [['http://127.0.0.1:8114', 'http://127.0.0.1:8114'], ['http://localhost:8112', 'http://127.0.0.1:8112'],
    ['http://[::1]:8124', 'http://127.0.0.1:8124'], ['http://127.0.0.1:08114', 'http://127.0.0.1:8114']];
  for (const [arg, want] of ok) {
    const r = await sh(`parse_args --rpc '${arg}'; printf '%s\\n' "\${RPCS[@]}"`);
    assert.equal(r.code, 0, `${arg}: ${r.stderr}`);
    assert.equal(r.stdout.trim(), want);
  }
  for (const arg of ['http://127.0.0.1:8114/|;1e/tmp/p;#', 'http://127.0.0.1:0', 'http://127.0.0.1:70000', 'http://127.0.0.1:',
    'http://localhost:8114/', 'http://127.0.0.1:8114 x', 'https://127.0.0.1:8114', 'http://10.0.0.1:8114']) {
    const r = await sh(`parse_args --rpc '${arg}'; echo accepted`);
    assert.notEqual(r.code, 0, `${arg} must be refused`);
    assert.doesNotMatch(r.stdout, /accepted/);
  }
});

test('scan_c1_config_values_are_written_as_data', async () => {
  const d = tmp();
  const { prog, marker } = markerProgram(d);
  const f = path.join(d, 'c.toml');
  fs.writeFileSync(f, 'network = "testnet"\n[node]\nrpc_url = "http://127.0.0.1:8114"   # note\n[dashboard]\nbind = "127.0.0.1:8130"\n');
  const evil = `x|;1e${prog};# \\1 & \\n %s`;
  const r = await sh(`toml_edit "${f}" replace node '^rpc_url[[:space:]]*=[[:space:]]*"[^"]*"' 'rpc_url = "${evil}"'`);
  assert.equal(r.code, 0, r.stderr);
  assert.equal(fs.existsSync(marker), false);
  const t = fs.readFileSync(f, 'utf8');
  assert.ok(t.includes(`rpc_url = "${evil}"   # note\n`), t);
  assert.match(t, /^bind = "127\.0\.0\.1:8130"$/m);
  const nl = await sh(`toml_edit "${f}" replace node '^rpc_url.*' $'rpc_url = "a"\\n[x]'`);
  assert.notEqual(nl.code, 0, 'a value with a line break must be refused');
});

// ------------------------------------------------------------------ C2 / C27 / C62: node key paths

const identityStubs = (d) => `grant_key_access() { echo "grant $1" >> "${d}/log"; }
identity_state() { echo proven; }
write_dropin() { echo "dropin $1" >> "${d}/log"; }
setfacl() { :; }`;

function hostileKey(d, prog) {
  // a real 0600 file whose path contains sed syntax
  const k = path.join(d, `x|;1e${prog};#`, 'data', 'network', 'secret_key');
  fs.mkdirSync(path.dirname(k), { recursive: true });
  fs.writeFileSync(k, 'k', { mode: 0o600 });
  return k;
}

test('scan_c2_found_key_path_runs_no_command', async () => {
  const d = tmp();
  const { prog, marker } = markerProgram(d);
  const k = hostileKey(d, prog);
  for (const example of [EXAMPLE, null]) {   // the commented p2p_key_file line of the example, and no such line
    const conf = path.join(d, 'csr-testnet.toml');
    fs.writeFileSync(conf, example ? fs.readFileSync(example, 'utf8') : 'network = "testnet"\n[node]\nrpc_url = "http://127.0.0.1:8114"\n');
    const r = await sh(`${identityStubs(d)}
CONF="${conf}"; NET=testnet; RPC=http://127.0.0.1:8114; NODES=("testnet http://127.0.0.1:8114"); KEY=""; IDENTITY=1; YES=1
find_keys() { printf '%s\\n' '${k}'; }
setup_identity`);
    assert.equal(fs.existsSync(marker), false, `command ran from a found key path\n${r.stdout}${r.stderr}`);
    assert.doesNotMatch(fs.readFileSync(conf, 'utf8'), /^p2p_key_file = ".*1e/m);
    assert.match(r.stdout, /skipped/);
  }
});

test('scan_c2_configured_key_path_runs_no_command', async () => {
  // p2p_key_file from the config that the csr account owns (re-run)
  const d = tmp();
  const { prog, marker } = markerProgram(d);
  const k = hostileKey(d, prog);
  const conf = path.join(d, 'csr-testnet.toml');
  fs.writeFileSync(conf, `network = "testnet"\n[node]\nrpc_url = "http://127.0.0.1:8114"\np2p_key_file = "${k}"\n`);
  const r = await sh(`${identityStubs(d)}
CONF="${conf}"; NET=testnet; RPC=http://127.0.0.1:8114; NODES=("testnet http://127.0.0.1:8114"); KEY=""; IDENTITY=1; YES=1
find_keys() { :; }
setup_identity`);
  assert.equal(fs.existsSync(marker), false, `command ran from csr's p2p_key_file\n${r.stdout}${r.stderr}`);
  assert.equal(fs.existsSync(path.join(d, 'log')) && /grant/.test(fs.readFileSync(path.join(d, 'log'), 'utf8')), false,
    'a refused key path must not get an ACL');
});

test('scan_c2_key_argument_path_is_checked', async () => {
  const d = tmp();
  const { prog, marker } = markerProgram(d);
  const k = hostileKey(d, prog);
  const conf = path.join(d, 'csr-testnet.toml');
  fs.writeFileSync(conf, fs.readFileSync(EXAMPLE, 'utf8'));
  const r = await sh(`${identityStubs(d)}
CONF="${conf}"; NET=testnet; RPC=http://127.0.0.1:8114; NODES=("testnet http://127.0.0.1:8114"); KEY='${k}'; IDENTITY=1; YES=1
setup_identity`);
  assert.equal(fs.existsSync(marker), false, `command ran from --key\n${r.stdout}${r.stderr}`);
});

test('scan_c2_key_path_rule', async () => {
  const good = ['/var/lib/ckb/data/network/secret_key', '/mnt/ps_data/02_NervosNetwork/BlockChainData/data/network/secret_key',
    '/home/alice/.ckb-testnet/data/network/secret_key', '/srv/ckb_main-1/data/network/secret_key'];
  const bad = ['relative/data/network/secret_key', '/a//b/secret_key', '/a/../etc/secret_key', '/a/b c/secret_key',
    '/a/b:c/secret_key', '/a/%n/secret_key', '/a/x|;1e/p;#/k', '/a/"q"/k', "/a/'q'/k", '/a/b\\c/k', '/a/\u00e4/k', '/a/$x/k', ''];
  for (const p of good) {
    const r = await sh(`safe_key_path '${p}' && echo yes || echo no`);
    assert.equal(r.stdout.trim(), 'yes', p);
  }
  for (const p of bad) {
    const r = await sh(`safe_key_path ${JSON.stringify(p).replace(/\$/g, '\\$')} && echo yes || echo no`);
    assert.equal(r.stdout.trim(), 'no', p);
  }
});

test('scan_c2_set_key_writes_the_path_as_data', async () => {
  const d = tmp();
  const k = '/var/lib/ckb/data/network/secret_key';
  const a = path.join(d, 'a.toml');
  fs.writeFileSync(a, fs.readFileSync(EXAMPLE, 'utf8'));
  const b = path.join(d, 'b.toml');
  fs.writeFileSync(b, 'network = "testnet"\n[node]\nrpc_url = "http://127.0.0.1:8114"\n[dashboard]\nbind = "127.0.0.1:8130"\n');
  const r = await sh(`CONF="${a}"; set_key_in_config '${k}'; CONF="${b}"; set_key_in_config '${k}'
CONF="${b}"; set_key_in_config '/a/x|;1e/p;#/k' || echo refused`);
  assert.match(r.stdout, /refused/);
  for (const f of [a, b]) {
    const t = fs.readFileSync(f, 'utf8');
    assert.equal((t.match(/^p2p_key_file = /mg) || []).length, 1, t);
    assert.ok(t.includes(`p2p_key_file = "${k}"\n`), t);
  }
  assert.match(fs.readFileSync(b, 'utf8'), /^rpc_url = "http:\/\/127\.0\.0\.1:8114"\np2p_key_file = /m);
});

test('scan_c62_dropin_refuses_unit_syntax_in_key_path', async () => {
  const d = tmp();
  for (const bad of ['/home/a b/k', '/home/a:/etc/shadow/k', '/home/a/%h/k', '/home/a/-x/../k']) {
    const r = await sh(`UNIT_DIR="${d}"; NET=testnet; write_dropin '${bad}'`);
    const f = path.join(d, 'csr@testnet.service.d', 'node-key.conf');
    const t = fs.existsSync(f) ? fs.readFileSync(f, 'utf8') : '';
    assert.ok(!t.includes(bad), `drop-in written for ${bad}:\n${t}`);
    assert.notEqual(r.code, 0, `${bad} must stop the installer`);
  }
  const ok = '/home/alice/ckb/data/network/secret_key';
  const r = await sh(`UNIT_DIR="${d}"; NET=testnet; write_dropin '${ok}'`);
  assert.equal(r.code, 0, r.stderr);
  assert.match(fs.readFileSync(path.join(d, 'csr@testnet.service.d', 'node-key.conf'), 'utf8'), new RegExp(`^BindReadOnlyPaths=${ok}$`, 'm'));
});

test('scan_c62_home_key_with_mount_syntax_is_skipped', async () => {
  // through setup_identity: the key is skipped with a warning before any ACL, config line or drop-in
  const d = tmp();
  const conf = path.join(d, 'csr-testnet.toml');
  fs.writeFileSync(conf, fs.readFileSync(EXAMPLE, 'utf8'));
  const k = path.join(d, 'a b:c', 'data', 'network', 'secret_key');
  fs.mkdirSync(path.dirname(k), { recursive: true });
  fs.writeFileSync(k, 'k', { mode: 0o600 });
  const r = await sh(`${identityStubs(d)}
CONF="${conf}"; NET=testnet; RPC=http://127.0.0.1:8114; NODES=("testnet http://127.0.0.1:8114"); KEY=""; IDENTITY=1; YES=1
find_keys() { printf '%s\\n' '${k}'; }
setup_identity`);
  assert.equal(r.code, 0, r.stderr);
  assert.match(r.stdout, /skipped/);
  assert.equal(fs.existsSync(path.join(d, 'log')), false, 'no ACL and no drop-in for a refused path');
});

// ------------------------------------------------------------------ C16 / L1: release signature

function hasOpenssl() {
  try { execFileSync('openssl', ['version'], { stdio: 'pipe' }); return true; } catch { return false; }
}
function keypair(d, name) {
  assert.ok(hasOpenssl(), 'openssl is required for these tests');
  const key = path.join(d, `${name}.key`);
  const pub = path.join(d, `${name}.pub`);
  execFileSync('openssl', ['genpkey', '-algorithm', 'ed25519', '-out', key], { stdio: 'pipe' });
  execFileSync('openssl', ['pkey', '-in', key, '-pubout', '-out', pub], { stdio: 'pipe' });
  return { key, pub };
}
function sign(keyFile, file, out, hex = false) {
  const raw = path.join(path.dirname(out), `${path.basename(out)}.raw`);
  execFileSync('openssl', ['pkeyutl', '-sign', '-rawin', '-inkey', keyFile, '-in', file, '-out', raw], { stdio: 'pipe' });
  const b = fs.readFileSync(raw);
  fs.writeFileSync(out, hex ? `${b.toString('hex')}\n` : b);
  return b;
}
const verify = (sums, sig, pub) => sh(`verify_sums_signature "${sums}" "${sig}" "${pub}" && echo VALID || echo INVALID`);

test('scan_c16_installer_key_matches_update_rs', async () => {
  const src = fs.readFileSync(path.join(ROOT, 'runner', 'src', 'update.rs'), 'utf8');
  const m = /pub const RELEASE_PUBKEY: \[u8; 32\] = \[([^\]]*)\]/.exec(src);
  assert.ok(m, 'RELEASE_PUBKEY in update.rs');
  const bytes = [...m[1].matchAll(/0x([0-9a-fA-F]{2})/g)].map((x) => parseInt(x[1], 16));
  assert.equal(bytes.length, 32);
  assert.ok(bytes.some((b) => b !== 0), 'the release key is configured');
  const der = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(bytes)]);
  const pem = `-----BEGIN PUBLIC KEY-----\n${der.toString('base64')}\n-----END PUBLIC KEY-----`;
  const r = await sh('printf "%s" "$RELEASE_PUBKEY_PEM"');
  assert.equal(r.code, 0, r.stderr);
  assert.equal(r.stdout.trim(), pem);
  // the same key, as node:crypto reads it
  assert.equal(crypto.createPublicKey(r.stdout).export({ format: 'der', type: 'spki' }).toString('hex'), der.toString('hex'));
});

test('scan_c16_good_signature_raw_and_hex', async () => {
  const d = tmp();
  const { key, pub } = keypair(d, 'a');
  const sums = path.join(d, 'SHA256SUMS');
  fs.writeFileSync(sums, `${'a'.repeat(64)}  csr-0.7.1-linux-x86_64.tar.gz\n`);
  const raw = path.join(d, 'raw.sig');
  const b = sign(key, sums, raw);
  assert.equal(b.length, 64);
  assert.equal((await verify(sums, raw, pub)).stdout.trim(), 'VALID');
  const hex = path.join(d, 'hex.sig');
  sign(key, sums, hex, true);
  assert.equal((await verify(sums, hex, pub)).stdout.trim(), 'VALID');
  const upper = path.join(d, 'upper.sig');
  fs.writeFileSync(upper, `  ${b.toString('hex').toUpperCase()}\r\n`);
  assert.equal((await verify(sums, upper, pub)).stdout.trim(), 'VALID');
});

test('scan_c16_wrong_key_refused', async () => {
  const d = tmp();
  const a = keypair(d, 'a');
  const other = keypair(d, 'b');
  const sums = path.join(d, 'SHA256SUMS');
  fs.writeFileSync(sums, `${'b'.repeat(64)}  csr-0.7.1-linux-x86_64.tar.gz\n`);
  const sig = path.join(d, 'SHA256SUMS.sig');
  sign(other.key, sums, sig);
  assert.equal((await verify(sums, sig, a.pub)).stdout.trim(), 'INVALID');
  sign(other.key, sums, sig, true);
  assert.equal((await verify(sums, sig, a.pub)).stdout.trim(), 'INVALID');
});

test('scan_c16_changed_file_refused', async () => {
  const d = tmp();
  const { key, pub } = keypair(d, 'a');
  const sums = path.join(d, 'SHA256SUMS');
  fs.writeFileSync(sums, `${'c'.repeat(64)}  csr-0.7.1-linux-x86_64.tar.gz\n`);
  const sig = path.join(d, 'SHA256SUMS.sig');
  sign(key, sums, sig);
  fs.writeFileSync(sums, `${'d'.repeat(64)}  csr-0.7.1-linux-x86_64.tar.gz\n`);
  assert.equal((await verify(sums, sig, pub)).stdout.trim(), 'INVALID');
});

test('scan_c16_malformed_signature_refused', async () => {
  const d = tmp();
  const { key, pub } = keypair(d, 'a');
  const sums = path.join(d, 'SHA256SUMS');
  fs.writeFileSync(sums, 'x\n');
  const b = sign(key, sums, path.join(d, 'good.sig'));
  const h = b.toString('hex');
  const cases = { short: b.subarray(0, 63), long: Buffer.concat([b, Buffer.from([0])]), hex127: h.slice(0, 127),
    hex129: `${h}0`, nonhex: `${h.slice(0, 126)}zz`, inner_space: `${h.slice(0, 64)} ${h.slice(64)}`,
    nul: Buffer.concat([Buffer.from(h), Buffer.from([0])]), empty: '' };
  for (const [name, content] of Object.entries(cases)) {
    const f = path.join(d, `${name}.sig`);
    fs.writeFileSync(f, content);
    assert.equal((await verify(sums, f, pub)).stdout.trim(), 'INVALID', name);
  }
  assert.equal((await verify(sums, path.join(d, 'missing.sig'), pub)).stdout.trim(), 'INVALID');
});

test('scan_c16_missing_openssl_stops', async () => {
  const d = tmp();
  fs.writeFileSync(path.join(d, 's'), 'x');
  const r = await sh(`PATH="${d}/nothing"; verify_sums_signature "${d}/s" "${d}/s" "${d}/s"; echo continued`);
  assert.notEqual(r.code, 0);
  assert.doesNotMatch(r.stdout, /continued/);
  assert.match(r.stderr, /openssl/);
});

// A fake release served through file:// (curl reads it like the GitHub download).
function fakeRelease(d, { name = 'csr-0.7.1-linux-x86_64.tar.gz', extraLine = '' } = {}) {
  const rel = path.join(d, 'release');
  const pkg = path.join(d, 'pkg', name.replace(/\.tar\.gz$/, '').replace(/^.*\//, ''));
  fs.mkdirSync(pkg, { recursive: true });
  for (const f of ['csr', 'csr@.service', 'csr-update@.path', 'csr-update@.service', 'install-update.sh', 'csr.example.toml']) fs.writeFileSync(path.join(pkg, f), 'x');
  fs.mkdirSync(path.join(rel, 'sub'), { recursive: true });
  const tarball = path.join(rel, 'sub', name);
  fs.mkdirSync(path.dirname(tarball), { recursive: true });
  execFileSync('tar', ['-C', path.dirname(pkg), '-czf', tarball, path.basename(pkg)]);
  const hash = crypto.createHash('sha256').update(fs.readFileSync(tarball)).digest('hex');
  fs.writeFileSync(path.join(rel, 'sub', 'SHA256SUMS'), `${hash}  ${name}\n${extraLine}`);
  return { base: `file://${rel}/sub`, sums: path.join(rel, 'sub', 'SHA256SUMS'), sig: path.join(rel, 'sub', 'SHA256SUMS.sig') };
}
const installStubs = (d) => `install() { echo "install $*" >> "${d}/installed"; }
BIN=/bin/true; UNIT_DIR="${d}/units"; EXAMPLE="${d}/example"`;

test('scan_c16_unsigned_release_installs_nothing', async () => {
  for (const variant of ['no-sig', 'bad-sig', 'zero-key']) {
    const d = tmp();
    const work = path.join(d, 'work');
    fs.mkdirSync(work);
    const rel = fakeRelease(d);
    const other = keypair(d, 'other');
    if (variant !== 'no-sig') sign(other.key, rel.sums, rel.sig);
    const zero = variant === 'zero-key'
      ? `RELEASE_PUBKEY_PEM=$'-----BEGIN PUBLIC KEY-----\\nMCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\\n-----END PUBLIC KEY-----'` : ':';
    if (variant === 'zero-key') sign(other.key, rel.sums, rel.sig);
    const r = await sh(`${installStubs(d)}; BASE="${rel.base}"; ${zero}; install_binary`, { TMPDIR: work });
    assert.notEqual(r.code, 0, `${variant}: the installer must stop`);
    assert.equal(fs.existsSync(path.join(d, 'installed')), false, `${variant}: nothing may be installed\n${r.stdout}${r.stderr}`);
  }
});

test('scan_c16_signed_release_installs', async () => {
  // the whole path with a release key of the test (the installer's own key is not available here)
  const d = tmp();
  const rel = fakeRelease(d);
  const { key, pub } = keypair(d, 'rel');
  sign(key, rel.sums, rel.sig, true);
  const r = await sh(`${installStubs(d)}; BASE="${rel.base}"; RELEASE_PUBKEY_PEM="$(cat "${pub}")"; install_binary`);
  assert.equal(r.code, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /signature OK/);
  assert.match(fs.readFileSync(path.join(d, 'installed'), 'utf8'), /csr-0\.7\.1-linux-x86_64\/csr /);
});

test('scan_c16_signature_is_checked_before_any_hash', () => {
  const t = fs.readFileSync(INSTALL, 'utf8');
  const body = t.slice(t.indexOf('install_binary() {'), t.indexOf('setup_user() {'));
  const v = body.indexOf('verify_sums_signature');
  assert.ok(v > 0, 'install_binary calls verify_sums_signature');
  for (const use of ['release_tarball', 'sha256sum', 'install -m', 'tar -C']) {
    const i = body.indexOf(use);
    assert.ok(i > v, `${use} must come after the signature check`);
  }
  assert.match(body.slice(v, v + 200), /\|\|\s*die/);
});

test('scan_l1_tarball_name_from_sums_is_checked', async () => {
  for (const [name, extra] of [['../evil-linux-x86_64.tar.gz', ''], ['csr-0.7.1-linux-x86_64.tar.gz', `${'0'.repeat(64)}  csr-0.7.0-linux-x86_64.tar.gz\n`]]) {
    const d = tmp();
    const work = path.join(d, 'work');
    fs.mkdirSync(work);
    const rel = fakeRelease(d, { name, extraLine: extra });
    if (name.startsWith('../')) fs.copyFileSync(path.join(d, 'release', 'evil-linux-x86_64.tar.gz'), path.join(d, 'release', 'sub', 'evil-linux-x86_64.tar.gz'));
    const r = await sh(`${installStubs(d)}; BASE="${rel.base}"; verify_sums_signature() { return 0; }; install_binary`, { TMPDIR: work });
    assert.notEqual(r.code, 0, `${name}: must stop`);
    assert.equal(fs.existsSync(path.join(d, 'installed')), false, `${name}: nothing may be installed\n${r.stdout}${r.stderr}`);
    assert.deepEqual(fs.readdirSync(work).filter((f) => !f.startsWith('tmp.')), [], `${name}: a download left the temp directory`);
  }
});
