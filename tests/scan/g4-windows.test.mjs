// Scan verification, group 4: Windows installer, uninstaller and launchers. Internal regression tests (see
// security/scan-verdicts.md). Run: node --test tests/scan/
// There is no Windows here: these are content tests. They read the scripts, cut out whole function bodies by brace
// matching and check what the bodies do and in which order. Each fails on the scripts of the scanned commit.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const ROOT = process.cwd();
const rd = (f) => fs.readFileSync(path.join(ROOT, 'scripts', f), 'utf8');
const INST = rd('install.ps1');
const UNINST = rd('uninstall.ps1');

function psFn(src, name) {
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
// the function body without comment lines
const code = (src, name) => {
  const b = psFn(src, name);
  assert.ok(b, `function ${name} exists`);
  return b.split(/\r?\n/).filter((l) => !/^\s*#/.test(l)).join('\n');
};
const at = (body, re, what) => {
  const m = re.exec(body);
  assert.ok(m, `${what}: ${re} not found`);
  return m.index;
};

// --- the local-path rule of install.ps1 and uninstall.ps1, evaluated from the regular expressions in the body
function pathRule(src) {
  const body = code(src, 'Test-LocalAbsolutePath');
  const lits = [...body.matchAll(/-(notmatch|match)\s+'([^']*)'/g)].map((m) => [m[1], new RegExp(m[2])]);
  assert.equal(lits.length, 3, 'three pattern checks');
  return (p) => {
    if (!p) return false;
    for (const [op, re] of lits) {
      if (op === 'notmatch' && !re.test(p)) return false;
      if (op === 'match' && re.test(p)) return false;
    }
    return p.indexOf(':', 2) < 0;
  };
}

test('scan_c49_path_rule_accepts_only_local_absolute_paths', () => {
  for (const src of [INST, UNINST]) {
    const ok = pathRule(src);
    for (const p of ['C:\\ckb\\data', 'D:\\Users\\a b\\AppData\\Roaming\\Neuron\\x\\secret_key']) assert.ok(ok(p), p);
    for (const p of ['\\\\attacker\\share\\x', '\\\\?\\C:\\x', '\\\\.\\pipe\\x', '//host/s/x', 'C:x', 'x\\y', '..\\x', 'C:\\a\\..\\b',
      'C:\\a:stream', 'C:\\a\\b*', 'C:\\a|b', '', '\\Windows']) {
      assert.ok(!ok(p), `${p} must be refused`);
    }
  }
  assert.match(code(INST, 'Test-LocalAbsolutePath'), /DriveType[^\n]*Fixed/, 'mapped and removable drives are refused');
});

test('scan_c49_running_node_folders_must_be_local_absolute_before_any_access', () => {
  const b = code(INST, 'Get-RunningNodeDirs');
  const rule = at(b, /Test-LocalAbsolutePath \$d/, 'path rule');
  const access = at(b, /Test-Path -LiteralPath \$d/, 'first file system access');
  assert.ok(rule < access, 'the path rule comes before Test-Path');
  assert.match(b, /Test-LocalAbsolutePath \$d[^\n]*continue/, 'a refused folder is skipped');
});

test('scan_c152_configured_key_path_must_be_local_before_it_is_opened', () => {
  const b = code(INST, 'Set-Identity');
  const rule = at(b, /Test-LocalAbsolutePath \$configured/, 'path rule');
  const open = at(b, /Test-Path -LiteralPath \$k/, 'Test-Path on a candidate');
  assert.ok(rule < open);
  assert.match(b, /\$configured = \$null/, 'a refused value is dropped and the search is used');
  assert.match(b, /Clear-NodeKey/);
});

test('scan_l4_invoke_csr_refuses_a_config_with_a_non_local_key_path', () => {
  const b = code(INST, 'Invoke-Csr');
  const guard = at(b, /Test-LocalAbsolutePath/, 'guard');
  const run = at(b, /& \$Exe @all/, 'csr.exe run');
  assert.ok(guard < run, 'the key path is checked before csr.exe (running as Administrator) reads the config');
  assert.match(b, /p2p_key_file/);
  assert.match(b, /return @\{ Code = 1/);
  // the other elevated runs of csr.exe go through Invoke-Csr
  assert.doesNotMatch(code(INST, 'Install-Files'), /Invoke-Csr/);
});

test('scan_c24_key_grant_only_after_checks_and_confirmation', () => {
  const b = code(INST, 'Grant-NodeKeyRead');
  const grant = at(b, /icacls\.exe \$Key \/grant/, 'grant');
  for (const re of [/Test-LocalAbsolutePath \$Key/, /Test-PathHasLink \$Key/, /StartsWith\(\$Data/, /Find-NodeKeys/, /Read-Host/]) {
    assert.ok(at(b, re, String(re)) < grant, `${re} before the grant`);
  }
  assert.match(b, /IsInputRedirected/, 'no terminal: no grant for an unknown key');
  assert.match(b, /\(R\)/);
  assert.doesNotMatch(b, /\(OI\)|\(CI\)|:F\b|\(M\)/);
  // the caller no longer opens the path itself
  const main = code(INST, 'Install-Csr');
  assert.doesNotMatch(main, /Test-Path -LiteralPath \$key/);
  assert.match(main, /Grant-NodeKeyRead \$net \$key/);
  // the link walk looks at every folder above the file
  const l = code(INST, 'Test-PathHasLink');
  assert.match(l, /ReparsePoint/);
  assert.match(l, /Split-Path -Parent/);
});

test('scan_c45_services_stop_before_the_data_root_is_checked_and_links_are_rechecked_before_the_acl_change', () => {
  const main = code(INST, 'Install-Csr');
  const stop = at(main, /Stop-CsrService/, 'service stop');
  const init = at(main, /Initialize-DataRoot/, 'data root check');
  assert.ok(stop < init, 'the CSR services are stopped before the data root is checked');
  const r = code(INST, 'Restrict-DataRoot');
  const tree = at(r, /Get-DataTree/, 'tree check');
  const first = at(r, /icacls\.exe/, 'first icacls call');
  assert.ok(tree < first, 'links are checked before the first permission change');
  assert.ok(at(r, /Stop-Install[^\n]*Nothing was changed/, 'stop') < first, 'a link stops the run before any change');
  const reset = at(r, /\/reset \/T/, 'recursive reset');
  assert.ok(tree < reset);
  const after = r.slice(reset);
  assert.match(after, /Get-DataRootProblems/, 'the result is checked again afterwards');
});

test('scan_c44_repair_checks_the_whole_tree_before_any_recursive_change', () => {
  const b = code(INST, 'Initialize-DataRoot');
  const firstRecursive = at(b, /icacls\.exe[^\n]*\/T/, 'first recursive icacls');
  const tree = at(b, /\$tree = Get-DataTree/, 'tree check');
  assert.ok(tree < firstRecursive, 'the tree is checked for links before the recursive owner change');
  assert.ok(at(b, /Stop-Install[^\n]*links or folders that cannot be listed/, 'refusal') < firstRecursive);
  // a second check right before the change (after the TRUST prompt)
  const trust = at(b, /Read-Host/, 'prompt');
  const again = b.indexOf('Get-DataTree', trust);
  assert.ok(again > trust && again < firstRecursive, 'tree checked again after the prompt and before the change');
  // the old code used a recursive owner change with errors ignored before looking for links
  assert.doesNotMatch(b.slice(0, tree), /\/T/);
});

test('scan_c64_a_folder_that_cannot_be_listed_is_a_problem_and_links_are_not_entered', () => {
  const b = code(INST, 'Get-DataTree');
  assert.match(b, /Get-ChildItem -LiteralPath \$dir -Force -ErrorAction Stop/, 'a listing error is not silenced');
  assert.doesNotMatch(b, /SilentlyContinue/);
  assert.match(b, /cannot be listed/);
  assert.match(b, /ReparsePoint[^\n]*\n?[^\n]*continue/, 'a link is reported and not entered');
  assert.doesNotMatch(b, /-Recurse/, 'no Get-ChildItem -Recurse (it can follow links)');
  const p = code(INST, 'Get-DataRootProblems');
  assert.doesNotMatch(p, /SilentlyContinue/);
  assert.match(p, /\$tree\.Problems/);
});

test('scan_c54_owner_and_acl_of_every_item_are_checked', () => {
  const p = code(INST, 'Get-DataRootProblems');
  assert.match(p, /foreach \(\$c in \$tree\.Items\)/);
  assert.match(p, /Get-AclProblems \$c\.FullName/);
  assert.match(p, /Get-AclProblems \$Data/);
  const a = code(INST, 'Get-AclProblems');
  assert.match(a, /GetOwner/);
  assert.match(a, /FileSystemRights\]::Delete/);
  assert.match(a, /ChangePermissions/);
  assert.match(a, /has write access to \$Path/);
});

test('scan_c50_repair_result_is_checked_for_the_whole_tree', () => {
  const b = code(INST, 'Initialize-DataRoot');
  const lastIcacls = b.lastIndexOf('/reset /T');
  const left = at(b.slice(lastIcacls), /\$left = @\(Get-DataRootProblems\)/, 'final check');
  assert.ok(left > 0);
  assert.match(b.slice(lastIcacls), /Stop-Install[^\n]*still not trusted/);
  // the final check includes sub-folders that cannot be listed (see scan_c64) and every item's ACL (scan_c54)
  assert.match(code(INST, 'Get-DataRootProblems'), /\$tree\.Problems/);
});

test('scan_c51_trust_prompt_lists_everything_including_config_files_before_any_change', () => {
  const b = code(INST, 'Initialize-DataRoot');
  const list = at(b, /foreach \(\$c in \$tree\.Items\)/, 'listing');
  const prompt = at(b, /Read-Host 'Type TRUST/, 'prompt');
  const change = at(b, /\/setowner/, 'owner change');
  assert.ok(list < prompt && prompt < change, 'listing, then TRUST, then the change');
  // not only key-like names: every item is printed, and config files are marked
  assert.match(b.slice(list, prompt), /\[CONFIG\]/);
  assert.match(b.slice(list, prompt), /owner:/);
  assert.doesNotMatch(b.slice(list, prompt), /Where-Object/, 'no name filter on the list');
  assert.match(b, /-cne 'TRUST'/);
});

test('scan_c46_new_data_root_gets_its_final_acl_in_the_creating_call', () => {
  const n = code(INST, 'New-DataRoot');
  assert.match(n, /DirectorySecurity/);
  assert.match(n, /SetAccessRuleProtection\(\$true, \$false\)/, 'no inherited entries');
  assert.match(n, /SetOwner/);
  assert.match(n, /\$di\.Create\(\$sec\)/);
  assert.doesNotMatch(n, /New-Item[^\n]*\$Data/, 'the data root itself is not made with New-Item');
  const b = code(INST, 'Initialize-DataRoot');
  assert.doesNotMatch(b, /New-Item -ItemType Directory[^\n]*\$Data/);
  const create = at(b, /New-DataRoot/, 'creation');
  const verify = at(b, /Get-DataRootProblems/, 'check after creation');
  assert.ok(create < verify, 'the created folder is verified (it may have been made by someone else first)');
});

test('scan_c43_uninstall_cmd_uses_full_paths_and_leaves_temp_alone', () => {
  for (const f of ['uninstall.cmd', 'install.cmd']) {
    const t = rd(f);
    const lines = t.split(/\r?\n/).filter((l) => !/^\s*rem\b/i.test(l));
    assert.ok(t.includes('%SystemRoot%\\System32\\WindowsPowerShell\\v1.0\\powershell.exe'), `${f}: full PowerShell path`);
    for (const l of lines) {
      assert.doesNotMatch(l, /^\s*powershell\b/i, `${f}: bare powershell: ${l}`);
      assert.doesNotMatch(l, /%TEMP%|%TMP%/i, `${f}: user-writable folder: ${l}`);
      assert.doesNotMatch(l, /^\s*fltmc\b/i, `${f}: bare fltmc: ${l}`);
    }
    const cds = lines.filter((l) => /\bcd\b/i.test(l));
    for (const l of cds) assert.match(l, /%SystemRoot%/, `${f}: cd must go to a protected folder: ${l}`);
  }
  const u = rd('uninstall.cmd');
  assert.match(u, /cd \/d "%SystemRoot%\\System32"/);
  // the elevated PowerShell is started after the cd, by its full path
  assert.ok(u.indexOf('cd /d') < u.lastIndexOf('"%CSR_POWERSHELL%" -NoProfile -ExecutionPolicy Bypass'));
});

test('scan_n3_uninstaller_does_not_open_a_non_local_key_path_and_does_not_follow_links_when_deleting_data', () => {
  const k = code(UNINST, 'Remove-KeyEntry');
  const rule = at(k, /Test-LocalAbsolutePath \$key/, 'path rule');
  assert.ok(rule < at(k, /Test-Path -LiteralPath \$key/, 'first access'));
  assert.ok(rule < at(k, /icacls\.exe \$key/, 'icacls'));
  const d = code(UNINST, 'Remove-DataTree');
  assert.match(d, /\[IO\.Directory\]::Delete\(\$c\.FullName\)/, 'a junction is removed as a link');
  assert.doesNotMatch(d.split('Remove-Item')[0], /-Recurse/, 'the tree is walked without Get-ChildItem -Recurse');
  const link = at(d, /ReparsePoint/, 'link test');
  assert.ok(link < at(d, /Remove-Item -LiteralPath \$Data -Recurse/, 'recursive delete'));
  assert.doesNotMatch(UNINST.replace(/function Remove-DataTree[\s\S]*?\n}\n/, ''), /Remove-Item -LiteralPath \$Data/, 'only Remove-DataTree deletes the data');
});
