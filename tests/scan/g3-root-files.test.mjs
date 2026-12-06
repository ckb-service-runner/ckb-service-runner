// Scan verification, group 3: root file operations on paths the csr account can change (scripts/install.sh,
// scripts/install-update.sh). Internal regression tests (see security/scan-verdicts.md). Run: node --test tests/scan/
// The tests run as an ordinary user: the "csr" side is simulated with files and links this user owns, and
// root-only commands (chown, setfacl, runuser, systemctl) are stubbed and recorded.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile, execFileSync } from 'node:child_process';

const ROOT = process.cwd();
const INSTALL = path.join(ROOT, 'scripts', 'install.sh');
const UPDATER = path.join(ROOT, 'scripts', 'install-update.sh');
const EXAMPLE = path.join(ROOT, 'config', 'csr.example.toml');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'csr-scan-g3-'));
const ME = execFileSync('id', ['-un'], { encoding: 'utf8' }).trim();

function run(script, env = {}, args = []) {
  return new Promise((resolve) => execFile('bash', ['-c', script, 'bash', ...args],
    { timeout: 60000, env: { ...process.env, ...env } },
    (err, stdout, stderr) => resolve({ code: err ? (err.code ?? 1) : 0, stdout, stderr })));
}
// Sources install.sh. chown/chmod/setfacl of the root shell are recorded; a call on a symbolic link is logged as
// "followed" (root would act on the file the link points to).
function sh(snippet, log, env = {}) {
  return run(`set -euo pipefail
source "${INSTALL}"
LOG="${log}"
chown() { local a; for a; do [ -L "$a" ] && echo "chown followed $a" >> "$LOG"; done; echo "chown $*" >> "$LOG"; return 0; }
chmod() { local a; for a; do [ -L "$a" ] && echo "chmod followed $a" >> "$LOG"; done; echo "chmod $*" >> "$LOG"; command chmod "$@"; }
setfacl() { echo "setfacl $*" >> "$LOG"; }
systemctl() { echo "systemctl $*" >> "$LOG"; }
${snippet}`, env);
}
const readLog = (f) => (fs.existsSync(f) ? fs.readFileSync(f, 'utf8') : '');
const mode = (f) => fs.statSync(f).mode & 0o777;

function dataDir() {
  const d = tmp();
  const data = path.join(d, 'data');
  fs.mkdirSync(data, { mode: 0o750 });
  const victim = path.join(d, 'victim');
  fs.writeFileSync(victim, 'VICTIM\n', { mode: 0o600 });
  return { d, data, victim, log: path.join(d, 'log'), conf: path.join(data, 'csr-testnet.toml') };
}

// ------------------------------------------------------------------ C8: new config, owner and mode

test('scan_c8_new_config_is_not_chowned_through_a_link', async () => {
  const { data, victim, log, conf } = dataDir();
  // Every config edit is followed by the csr side putting a link to the victim at the config path (a won race).
  const r = await sh(`DATA="${data}"; EXAMPLE="${EXAMPLE}"; PING_MODE=outbound; RUNTIME=true
eval "orig_$(declare -f toml_edit)"
toml_edit() { local rc=0; orig_toml_edit "$@" || rc=$?; rm -f "${conf}"; ln -s "${victim}" "${conf}"; return $rc; }
write_instance_config testnet http://127.0.0.1:8114 || true`, log);
  assert.doesNotMatch(readLog(log), /followed/, `${readLog(log)}\n${r.stderr}`);
  assert.equal(fs.readFileSync(victim, 'utf8'), 'VICTIM\n');
  assert.equal(mode(victim), 0o600);
});

test('scan_c8_new_config_is_renamed_into_place_with_its_mode', async () => {
  const { data, log, conf } = dataDir();
  const r = await sh(`DATA="${data}"; EXAMPLE="${EXAMPLE}"; PING_MODE=outbound; RUNTIME=true
write_instance_config testnet http://127.0.0.1:8114`, log);
  assert.equal(r.code, 0, r.stderr);
  const st = fs.lstatSync(conf);
  assert.ok(st.isFile());
  assert.equal(st.mode & 0o777, 0o640);
  assert.match(fs.readFileSync(conf, 'utf8'), /^network = "testnet"/m);
  assert.doesNotMatch(readLog(log), /^chown /m, 'the root shell runs no chown on a path in the data directory');
  assert.deepEqual(fs.readdirSync(data), ['csr-testnet.toml'], 'no temporary file is left');
});

// ------------------------------------------------------------------ C48: links at the config path

test('scan_c48_config_link_to_directory_is_refused', async () => {
  const { d, data, log, conf } = dataDir();
  const dir = path.join(d, 'victimdir');
  fs.mkdirSync(dir);
  fs.symlinkSync(dir, conf);
  const r = await sh(`DATA="${data}"; EXAMPLE="${EXAMPLE}"; PING_MODE=outbound; RUNTIME=true
write_instance_config testnet http://127.0.0.1:8114`, log);
  assert.notEqual(r.code, 0);
  assert.match(r.stderr + r.stdout, /symbolic link|not a regular file/);
  assert.deepEqual(fs.readdirSync(dir), []);
  assert.ok(fs.lstatSync(conf).isSymbolicLink(), 'the link is left alone');
});

test('scan_c48_dangling_config_link_creates_nothing', async () => {
  const { d, data, log, conf } = dataDir();
  const target = path.join(d, 'created-by-root');
  fs.symlinkSync(target, conf);
  const r = await sh(`DATA="${data}"; EXAMPLE="${EXAMPLE}"; PING_MODE=outbound; RUNTIME=true
write_instance_config testnet http://127.0.0.1:8114`, log);
  assert.notEqual(r.code, 0);
  assert.ok(!fs.existsSync(target));
});

test('scan_c48_existing_config_link_to_file_is_refused', async () => {
  const { data, victim, log, conf } = dataDir();
  fs.writeFileSync(victim, 'network = "testnet"\n[node]\nrpc_url = "http://127.0.0.1:8114"\n', { mode: 0o600 });
  fs.symlinkSync(victim, conf);
  const r = await sh(`DATA="${data}"; EXAMPLE="${EXAMPLE}"; PING_MODE=outbound; RUNTIME=true
write_instance_config testnet http://127.0.0.1:8124`, log);
  assert.notEqual(r.code, 0, 'a config that is a link is not edited');
  assert.match(r.stderr + r.stdout, /symbolic link|not a regular file/);
  assert.ok(fs.lstatSync(conf).isSymbolicLink());
  assert.match(fs.readFileSync(victim, 'utf8'), /8114/);
});

test('scan_c48_config_edits_refuse_links', async () => {
  const { data, victim, log, conf } = dataDir();
  fs.symlinkSync(victim, conf);
  for (const call of [`set_peer_url testnet http://127.0.0.1:8140`, `CONF="${conf}"; clear_key_in_config`,
    `CONF="${conf}"; set_key_in_config /var/lib/ckb/data/network/secret_key`]) {
    const r = await sh(`DATA="${data}"; ${call}`, log);
    assert.notEqual(r.code, 0, call);
    assert.ok(fs.lstatSync(conf).isSymbolicLink(), call);
    assert.equal(fs.readFileSync(victim, 'utf8'), 'VICTIM\n', call);
  }
});

// ------------------------------------------------------------------ C31: legacy migration

test('scan_c31_migration_does_not_move_into_a_linked_directory', async () => {
  const { d, data, log, conf } = dataDir();
  const dir = path.join(d, 'victimdir');
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(data, 'csr.toml'), 'network = "testnet"\n# planted\n');
  fs.symlinkSync(dir, conf);
  const r = await sh(`DATA="${data}"; migrate_legacy`, log);
  assert.deepEqual(fs.readdirSync(dir), [], `${r.stdout}${r.stderr}`);
  assert.ok(fs.existsSync(path.join(data, 'csr.toml')), 'the old config stays where it is');
  assert.ok(fs.lstatSync(conf).isSymbolicLink());
});

test('scan_c31_migration_refuses_a_linked_source', async () => {
  const { data, victim, log, conf } = dataDir();
  fs.writeFileSync(victim, 'network = "testnet"\n', { mode: 0o600 });
  fs.symlinkSync(victim, path.join(data, 'csr.toml'));
  const r = await sh(`DATA="${data}"; migrate_legacy`, log);
  assert.ok(!fs.existsSync(conf), `${r.stdout}${r.stderr}`);
  assert.ok(fs.lstatSync(path.join(data, 'csr.toml')).isSymbolicLink());
  assert.equal(fs.readFileSync(victim, 'utf8'), 'network = "testnet"\n');
});

test('scan_c31_migration_still_moves_a_plain_file', async () => {
  const { data, log, conf } = dataDir();
  fs.writeFileSync(path.join(data, 'csr.toml'), 'network = "testnet"\n# mine\n');
  const r = await sh(`DATA="${data}"; migrate_legacy`, log);
  assert.equal(r.code, 0, r.stderr);
  assert.match(fs.readFileSync(conf, 'utf8'), /# mine/);
  assert.ok(!fs.existsSync(path.join(data, 'csr.toml')));
  assert.match(readLog(log), /disable --now .*csr\.service/);
});

// ------------------------------------------------------------------ C15 / C23: key access

// setup_identity for one testnet node; the search (keys_for_node) prints FOUND.
function identity(data, conf, log, found, extra = '') {
  return sh(`DATA="${data}"; CONF="${conf}"; NET=testnet; RPC=http://127.0.0.1:8114; NODES=("testnet http://127.0.0.1:8114")
IDENTITY=1; KEY=""; YES=1; UNIT_DIR="${path.dirname(data)}/units"
keys_for_node() { ${found.length ? `printf '%s\\n' ${found.map((f) => `"${f}"`).join(' ')}` : ':'}; }
identity_state() { echo not_read; }
${extra}
setup_identity`, log);
}
function nodeKey(d, name) {
  const k = path.join(d, name, 'data', 'network', 'secret_key');
  fs.mkdirSync(path.dirname(k), { recursive: true });
  fs.writeFileSync(k, 'k'.repeat(32), { mode: 0o600 });
  return k;
}

test('scan_c15_configured_key_path_gets_no_acl', async () => {
  const { d, data, log, conf } = dataDir();
  const secret = path.join(d, 'rootonly', 'shadow');
  fs.mkdirSync(path.dirname(secret));
  fs.writeFileSync(secret, 'root:secret\n', { mode: 0o600 });
  const text = `network = "testnet"\n[node]\nrpc_url = "http://127.0.0.1:8114"\np2p_key_file = "${secret}"\n`;
  fs.writeFileSync(conf, text, { mode: 0o640 });
  const r = await identity(data, conf, log, []);
  assert.equal(r.code, 0, r.stderr);
  assert.doesNotMatch(readLog(log), /setfacl/, 'no ACL for a path named only by the csr-owned config');
  assert.equal(fs.readFileSync(conf, 'utf8'), text, 'the configured path is kept as it is');
  assert.match(r.stdout + r.stderr, /--key/);
});

test('scan_c15_configured_key_found_by_search_is_used', async () => {
  const { d, data, log, conf } = dataDir();
  const key = nodeKey(d, 'node');
  fs.writeFileSync(conf, `network = "testnet"\n[node]\nrpc_url = "http://127.0.0.1:8114"\np2p_key_file = "${key}"\n`, { mode: 0o640 });
  const other = nodeKey(d, 'other');
  const r = await identity(data, conf, log, [other, key]);
  assert.equal(r.code, 0, r.stderr);
  const l = readLog(log);
  assert.match(l, new RegExp(`setfacl .*-m u:csr:r ${key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`, 'm'));
  assert.doesNotMatch(l, new RegExp(`setfacl .*u:csr:r ${other.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
});

test('scan_c15_found_key_link_or_in_data_dir_gets_no_acl', async () => {
  const { d, data, log, conf, victim } = dataDir();
  fs.writeFileSync(conf, 'network = "testnet"\n[node]\nrpc_url = "http://127.0.0.1:8114"\n', { mode: 0o640 });
  const linkKey = path.join(d, 'lnode', 'data', 'network', 'secret_key');
  fs.mkdirSync(path.dirname(linkKey), { recursive: true });
  fs.symlinkSync(victim, linkKey);
  const dirLink = path.join(d, 'dnode');                    // a directory link on the way to the key
  fs.symlinkSync(path.join(d, 'real'), dirLink);
  nodeKey(d, 'real');
  const viaLink = path.join(dirLink, 'data', 'network', 'secret_key');
  const inData = nodeKey(data, 'x');
  const r = await identity(data, conf, log, [linkKey, viaLink, inData]);
  assert.equal(r.code, 0, r.stderr);
  assert.doesNotMatch(readLog(log), /setfacl/, readLog(log));
});

test('scan_c15_acl_does_not_follow_a_final_link', () => {
  const t = fs.readFileSync(INSTALL, 'utf8');
  const body = t.slice(t.indexOf('grant_key_access() {'), t.indexOf('hidden_by_unit() {'));
  assert.match(body, /setfacl -P -m u:csr:r /);
});

// ------------------------------------------------------------------ C22 / C52: the root updater's account

function fakeBin(d) {
  const bin = path.join(d, 'bin');
  fs.mkdirSync(bin);
  // runuser records the account it was asked for and runs the command as this test user.
  fs.writeFileSync(path.join(bin, 'runuser'), `#!/bin/sh\necho "runuser $*" >> "$UPD_LOG"\n[ "$1" = -u ] && shift 2\n[ "$1" = -- ] && shift\nexec "$@"\n`, { mode: 0o755 });
  fs.writeFileSync(path.join(bin, 'systemctl'), `#!/bin/sh\necho "systemctl $*" >> "$UPD_LOG"\n`, { mode: 0o755 });
  return bin;
}
function stage(dir, size = 8) {
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'csr.new'), Buffer.alloc(size, 1));
  for (const f of ['SHA256SUMS', 'SHA256SUMS.sig']) fs.writeFileSync(path.join(dir, f), 'x\n');
  fs.writeFileSync(path.join(dir, 'ready.json'), '{"version":"9.9.9","asset":"csr-9.9.9-x86_64-linux"}');
}

test('scan_c22_updater_never_takes_its_account_from_the_path', async () => {
  const d = tmp();
  const log = path.join(d, 'log');
  const dir = path.join(d, 'testnet', 'update');                // owned by this user, not by csr
  stage(dir);
  const bin = fakeBin(d);
  const r = await run(`bash "${UPDATER}" "${dir}"`, { PATH: `${bin}:${process.env.PATH}`, UPD_LOG: log });
  assert.notEqual(r.code, 0);
  const l = readLog(log);
  for (const line of l.split('\n').filter((x) => x.startsWith('runuser'))) {
    assert.match(line, /^runuser -u csr -- /, `runuser with another account: ${line}`);
  }
  assert.match(r.stderr, /not owned by csr/);
  assert.ok(fs.existsSync(path.join(dir, 'ready.json')), 'nothing was moved');
});

test('scan_c22_updater_account_is_a_constant', () => {
  const t = fs.readFileSync(UPDATER, 'utf8');
  assert.match(t, /^CSR_USER=csr$/m);
  assert.doesNotMatch(t, /stat -c %U "\$DIR"\)"$/m, 'no account is chosen with stat');
  assert.match(t, /runuser -u "\$CSR_USER" -- /);
  assert.doesNotMatch(t, /runuser -u "\$OWNER"/);
});

// Sources the updater with this test user as "csr", a fake installed binary and a work directory under d.
function updater(d, snippet) {
  const log = path.join(d, 'log');
  const fakeCsr = path.join(d, 'csr');
  fs.writeFileSync(fakeCsr, `#!/bin/sh\necho "csr $*" >> "$UPD_LOG"\n[ "$1" = --version ] && echo "csr 9.9.9"\nexit 0\n`, { mode: 0o755 });
  fs.mkdirSync(path.join(d, 'run'));
  return run(`set -euo pipefail
source "${UPDATER}"
CSR_USER="${ME}"; BIN="${fakeCsr}"; PREV="${d}/csr.prev"; WORK_BASE="${d}/run"
install() { echo "install $*" >> "$UPD_LOG"; command cp "\${@: -2:1}" "\${@: -1}"; }
${snippet}`, { PATH: `${fakeBin(d)}:${process.env.PATH}`, UPD_LOG: log });
}

test('scan_c22_updater_runs_staged_file_operations_as_csr', async () => {
  const d = tmp();
  const dir = path.join(d, 'testnet', 'update');
  stage(dir);
  const r = await updater(d, `main "${dir}"`);
  assert.equal(r.code, 0, r.stderr);
  const l = readLog(path.join(d, 'log'));
  assert.match(l, /csr update verify --dir /);
  const runusers = l.split('\n').filter((x) => x.startsWith('runuser'));
  assert.ok(runusers.length >= 5, l);
  for (const line of runusers) assert.ok(line.startsWith(`runuser -u ${ME} -- `), line);
  assert.ok(!fs.existsSync(path.join(dir, 'ready.json')));
});

// ------------------------------------------------------------------ N1: bounded copies of staged files

test('scan_n1_updater_copies_staged_files_with_a_size_limit', async () => {
  const d = tmp();
  const dir = path.join(d, 'testnet', 'update');
  stage(dir, 4097);
  const r = await updater(d, `MAX_BIN=4096; main "${dir}"`);
  assert.notEqual(r.code, 0);
  assert.match(r.stderr, /csr\.new.*(too large|larger)/);
  const l = readLog(path.join(d, 'log'));
  assert.doesNotMatch(l, /update verify/, 'an oversized file is never handed to the verifier');
  assert.ok(fs.existsSync(path.join(dir, 'rejected', 'csr.new')));
  assert.deepEqual(fs.readdirSync(path.join(d, 'run')), [], 'the work directory is removed');
});

test('scan_n1_updater_small_files_are_bounded', async () => {
  const d = tmp();
  const dir = path.join(d, 'testnet', 'update');
  stage(dir);
  fs.writeFileSync(path.join(dir, 'SHA256SUMS'), 'x'.repeat(65537));
  const r = await updater(d, `main "${dir}"`);
  assert.notEqual(r.code, 0);
  assert.match(r.stderr, /SHA256SUMS.*(too large|larger)/);
});
