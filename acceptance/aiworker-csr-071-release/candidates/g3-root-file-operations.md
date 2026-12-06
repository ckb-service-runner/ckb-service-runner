# Scan candidates, group g3-root-file-operations: Root file operations on csr-owned paths, and the self-updater

Unverified output of the Claude Security plugin scan of commit `dfcee63` (6 Dec 2026). Every statement here is a
claim to check against the code, not a fact. Line numbers refer to `dfcee63`.

## C8: Root changes the owner and mode of a config path that csr can replace with a link

- Location: `scripts/install.sh:71` (own_csr)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-59 (also CWE-367); reports merged: 3
- Preconditions:
  - Code execution as csr
  - An administrator runs the installer while the instance config is missing
  - The attacker wins a short race
- Impact: csr can take ownership of a system file and gain root.

Rationale: Source: entries in /var/lib/csr, which csr owns. Sink: root chown and chmod commands that follow links. write_instance_config copies and edits the file before it calls own_csr. Between these separate commands, csr can replace the entry. The installer stops no csr@ instance first, so its processes can still run. The cp at line 297 has the same gap after its existence check. Linux protected_symlinks does not cover this directory because it is not sticky and world-writable. The timing was not tested, but nothing in the code prevents the replacement. Also CWE-367: The source is the csr service account. It owns /var/lib/csr (mode 0750) and the csr@ unit lets it write there (ReadWritePaths=/var/lib/csr), so it controls the directory entry csr-<net>.toml. The sink is root's chown and chmod in own_csr: both run on that path without -h and follow a symlink. When install.sh writes a new config, it runs cp, sed -i and then own_csr as separate commands on the same path. Each gap between them lets csr rename a symlink, for example to /etc/shadow or /etc/ssh/ssh_host_ed25519_key, over the file. Root then chowns the target to csr:csr with mode 0640. Swapping between cp and sed -i also works: sed -i copies the target into /var/lib/csr, and own_csr then makes that copy readable by csr. On a rerun the csr service is still running, because install_binary does not stop it. Since csr owns the directory, it can delete its own csr-<net>.toml to force the new-file branch. fs.protected_symlinks does not apply here because /var/lib/csr is not a sticky, world-writable folder. Two points are open. First, the attacker must already run code as csr, for example after escaping the service sandbox or exploiting the runner. Second, an administrator must run the installer again. ProtectSystem=strict keeps /etc read-only inside the unit, so the gain is reading any file plus availability damage, not writing outside the sandbox.

Exploit scenario: A compromised csr account makes its instance config missing before an upgrade. While root creates it again, csr replaces the path with a link to a system file, so the ownership change applies to that file.

Evidence (as the scan quoted it, line numbers may have moved):

    71: own_csr() { chown csr:csr "$1"; chmod 0640 "$1"; }
    272: install -d -o csr -g csr -m 0750 "$DATA"
    291: if [ -f "$f" ]; then
    297: cp "$EXAMPLE" "$f"
    306: own_csr "$f"

Snippet:

    own_csr() { chown csr:csr "$1"; chmod 0640 "$1"; }

Scan recommendation: Create the file as csr, or prepare it in a root-only directory and have csr copy it into place. If root must change its owner, use an open file descriptor and refuse links. Stop all csr processes before root changes files in the data directory. Also CWE-367: Do not run root file operations by path in a folder the service account can write. Create the config under a root-owned temporary name, or in a root-owned staging folder, with the final owner and mode already set (`install -o csr -g csr -m 0640`). Then rename it into place, or stop csr@<net> and check with `[ -L ]` and `stat` before touching it. At minimum, use `chown -h` and refuse to continue if $f is a symlink. Better still, write the config through `sudo -u csr` so the operation never has root rights.

## C15: Root gives csr read access to any private file named in the config that csr owns

- Location: `scripts/install.sh:364` (grant_key_access)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-73; reports merged: 2
- Preconditions:
  - Code execution as csr, or write access to the instance config
  - An administrator runs the installer again without --no-identity
  - For a configured path, no --key override is in effect
- Impact: csr can read root-only files, including password hashes and private keys. The ACL remains after the upgrade.

Rationale: Source: p2p_key_file in a config that csr can write. Sink: the root ACL change, followed by search access on every parent directory. The path becomes the only candidate, so there is no question. The installer requires only a regular file with no access for other users, which also describes private system files. It does not check the name, size, owner or key format. Access is granted before the identity check. That check omits --check-key, so a nonempty key path gives not_read. The default branch then keeps the ACL and can expose paths under home directories with a drop-in. A newline in a discovered path can also split it into separate candidates.

Exploit scenario: A compromised csr account sets p2p_key_file to a private system file. When the administrator upgrades with the installer, root gives csr lasting read access to that file.

Evidence (as the scan quoted it, line numbers may have moved):

    364: setfacl -m u:csr:r "$1"
    366: while [ "$d" != "/" ]; do setfacl -m u:csr:x "$d"; d="$(dirname "$d")"; done
    391: configured="$(sed -nE 's/^p2p_key_file...' "$CONF" | head -1)"
    394: elif [ -n "$configured" ]; then candidates=("$configured")
    404: if [ "$(stat -c %a "$k" | cut -c3)" != 0 ]; then
    408: grant_key_access "$k"
    422: *) # the node did not answer: keep the key

Snippet:

      setfacl -m u:csr:r "$1"

Scan recommendation: Do not trust a path from a csr-owned config when changing ACLs. Use an explicit administrator choice or a verified node path. Safely open the file, check its owner, size, format and node identity as root, and grant access only to that open file. Always remove access if a check fails, and use NUL-separated search results.

## C23: On a re-run, the root installer gives the csr account read access to any non-world-readable file named in csr's own config

- Location: `scripts/install.sh:408` (setup_identity)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-73; reports merged: 1
- Preconditions:
  - The attacker controls the unprivileged `csr` account
  - The administrator runs install.sh again without --no-identity, and without --key in a single-node setup
- Impact: A compromised service account can read files meant only for root, such as password hashes, SSH keys or TLS keys. This breaks the boundary between the csr account and root, and the stolen data can lead to full control of the host. The ACL stays until someone removes it.

Rationale: Source: `p2p_key_file` in a config file that the unprivileged `csr` account owns and can change. The sink is `setfacl`, run as root on that path. The only checks are that the path is a regular file and that others have no access to it, which is also true of files such as /etc/shadow or root's private keys. Nothing checks for a CKB key path, size or content. A configured path is the only candidate, so no question is asked. The later check cannot undo the grant: `csr check` without `--check-key` reports `not_read`, and that state keeps the ACL. For files under /root or /home, the installer also adds execute ACLs to the parent folders and a systemd drop-in that makes the file visible to the service. The script and docs/quickstart.md say that running the installer again is a safe way to upgrade.

Exploit scenario: An attacker who controls the `csr` account changes csr-testnet.toml to `p2p_key_file = "/etc/shadow"`, or names an SSH private key under /root. Later, the administrator runs `sudo bash install.sh` again to upgrade. Root gives `csr` read access and says the key was kept. The attacker can now read the file.

Evidence (as the scan quoted it, line numbers may have moved):

    install.sh:391 configured=$(sed -nE 's/^p2p_key_file...//p' "$CONF"), where CONF=/var/lib/csr/csr-<net>.toml is owned by csr
    install.sh:394 candidates=("$configured")
    install.sh:403-404 requires a regular file that others have no access to; a single candidate gets no prompt (407)
    install.sh:363-366 grant_key_access(): setfacl -m u:csr:r "$1", then setfacl -m u:csr:x on each parent folder
    install.sh:384-385 identity_state() runs `csr check` without --check-key
    node/mod.rs:40 without --check-key the state is not_read
    install.sh:422-425 any other state keeps the entry and calls write_dropin
    install.sh:373-377 write_dropin(): BindReadOnlyPaths=<path> for paths under /home or /root

Snippet:

        grant_key_access "$k"

Scan recommendation: Do not trust a path from a config file that `csr` can change. Give access only to a path from --key, from the installer's own search, or confirmed by the administrator after it is shown. Resolve links, require the expected `network/secret_key` location and size, and have root check that the key matches the node ID before granting access. Run `csr check --check-key` afterwards, and remove the new file and folder ACLs unless the state is `proven`.

## C31: Root's legacy config migration follows a directory link planted by csr and moves a csr-owned file into any directory

- Location: `scripts/install.sh:284` (migrate_legacy)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-59; reports merged: 1
- Preconditions:
  - The attacker controls the unprivileged csr account
  - An administrator runs the installer again
  - For code execution, a privileged program or login shell loads a file named csr.toml from the chosen directory
- Impact: The csr account can place a file it still owns and can edit, always named csr.toml, in any directory root can write to. Where a program loads every file in such a directory, this leads to code execution as an administrator or root.

Rationale: The csr account owns /var/lib/csr, so it controls both the source csr.toml and the destination name that root passes to mv. The only guard is `[ -f ]`, which is false for a link to a directory, and mv without -T then moves the source into the linked directory. By reading I confirmed that migrate_legacy runs on every install run and that the file's content is never checked before the move. I ran nothing. The bash-completion step in the scenario relies on that package's usual behaviour of sourcing every readable file in /etc/bash_completion.d without checking its owner. The package is not part of this repository, but the move itself does not depend on it.

Exploit scenario: An attacker controlling the csr account writes shell commands to /var/lib/csr/csr.toml with mode 0644. They move csr-testnet.toml away and create a link with that name to /etc/bash_completion.d. When the administrator re-runs the installer to upgrade, root moves the file to /etc/bash_completion.d/csr.toml, still owned by csr. Where bash-completion is active, the next interactive shell of an administrator sources it and runs the commands as that user.

Evidence (as the scan quoted it, line numbers may have moved):

    scripts/install.sh:510 main runs as root -> scripts/install.sh:272 /var/lib/csr belongs to csr -> scripts/install.sh:516 migrate_legacy is called on every run -> scripts/install.sh:276-277 a csr.toml created by csr is accepted -> scripts/install.sh:278-279 network is read from that file, default testnet -> scripts/install.sh:280 the -f test is false for a link to a directory -> scripts/install.sh:284 mv moves csr.toml into the linked directory and keeps csr as its owner

Snippet:

      mv "$old" "$DATA/csr-$net.toml"

Scan recommendation: Do the migration as csr (for example with runuser), or use `mv -T` and refuse the source or destination when either is a link. Root should not do path-based file operations in a directory that csr can write to.

## C48: Root's cp of the example config follows a link planted by csr and can overwrite a block device

- Location: `scripts/install.sh:297` (write_instance_config)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-59; reports merged: 1
- Preconditions:
  - The attacker controls the unprivileged csr account
  - An administrator runs the installer again
  - For a disk in use, the kernel allows writes to mounted block devices
  - For a regular-file target, the attacker wins the race between the test and the copy
- Impact: The csr account can make root overwrite the start of a disk or, by winning a race, a root-owned file with the example config. This can destroy data or leave the machine unable to boot. The attacker does not control what is written.

Rationale: The destination is a name in /var/lib/csr, which csr owns, and root's cp follows an existing link there. The only guard is `[ -f "$f" ]`, which is false for a link to a block device or a directory, so those targets need no race. A regular file can be reached only if the link is swapped in between the test and the copy. I confirmed that no link check comes before the copy. I did not run GNU cp: it normally writes through a link to an existing device, and it refuses dangling links. Whether a write to a mounted disk succeeds depends on the kernel configuration, which the repository does not show.

Exploit scenario: An attacker controlling the csr account replaces /var/lib/csr/csr-testnet.toml with a link to the system disk's block device. When the administrator re-runs the installer, the -f test fails and root copies the example config over the start of the disk, destroying its partition table. The sed command that follows then stops on the non-regular file, after the damage is done.

Evidence (as the scan quoted it, line numbers may have moved):

    scripts/install.sh:510 main runs as root -> scripts/install.sh:272 /var/lib/csr belongs to csr -> scripts/install.sh:518 setup_instance -> scripts/install.sh:502 write_instance_config -> scripts/install.sh:291 the -f test is false for a link to a device or directory -> scripts/install.sh:297 cp writes through the link

Snippet:

      cp "$EXAMPLE" "$f"

Scan recommendation: Create the config as csr, or write it to a root-owned temporary directory and have csr install it. Refuse any existing path at the destination, including links, and create the file exclusively.

## C22: The root updater picks its user from a path csr can redirect, so csr can make it handle files as root

- Location: `scripts/install-update.sh:21` (main script body)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-367; reports merged: 2
- Preconditions:
  - The attacker has code execution as csr
  - csr-update@<network>.path is enabled, as the installer does by default
  - Unprivileged user namespaces can mount, or a root-owned directory named update already exists
  - The attacker wins the race between reading the owner and using the path
- Impact: A compromised service account can move its files into root-only directories and gain root, despite the signed-update check.

Rationale: Source: csr owns /var/lib/csr, so it can replace /var/lib/csr/<net> with a symlink and change its target at any time. The check on line 18 covers only the final `update` directory, not its parent. Line 21 chooses the user from whatever that path points to at that moment. Sink: later commands resolve the path again but still run as that user. If stat sees a root-owned directory, the script's protection against planted symlinks is lost, because cat, mkdir and mv run as root in a directory csr controls. This needs a root-owned directory named `update` and a won race between line 21 and the later commands. Where unprivileged user namespaces can mount, csr can bind-mount a root-owned directory at a path ending in `update`. It can then point the symlink through /proc/<pid>/root. csr@.service sets neither RestrictNamespaces nor SystemCallFilter. Some distributions block such mounts; there, a suitable existing directory is needed. I did not run it, so confidence is MEDIUM.

Exploit scenario: An attacker running as csr opens a user and mount namespace and bind-mounts /etc at <dir>/update. The attacker also prepares a second directory. Its `update` folder contains ready.json, an executable SHA256SUMS script, the other staged files, and `rejected`, a symlink to /etc/cron.daily. The attacker moves the real /var/lib/csr/testnet away. A symlink in its place switches between /proc/<pid>/root/<dir> and the second directory. If lines 18 and 21 see the bind mount, OWNER is root. If later lines see the second directory, verification fails and `reject` runs mv as root. This puts the attacker's SHA256SUMS script in /etc/cron.daily, where run-parts accepts its name and runs it as root. After a failed attempt, the path unit can start the updater again, subject to systemd's start limits.

Evidence (as the scan quoted it, line numbers may have moved):

    config/csr-update@.service: ExecStart=/usr/local/lib/csr/install-update.sh /var/lib/csr/%i/update   (User=root)
    18: [ -d "$DIR" ] && [ ! -L "$DIR" ] || { ...; exit 1; }
    21: OWNER="$(stat -c %U "$DIR")"
    22: as_owner() { runuser -u "$OWNER" -- "$@"; }
    26: as_owner mkdir -p "$DIR/rejected"
    28: as_owner mv -f "$DIR/$f" "$DIR/rejected/$f" 2>/dev/null || true
    34: [ -e "$DIR/ready.json" ] || ...
    39: as_owner cat "$DIR/$f" > "$WORK/$f" || reject "cannot read $f"

Snippet:

    OWNER="$(stat -c %U "$DIR")"

Scan recommendation: Always use the fixed csr user, and stop if the directory is not owned by csr. Never choose the user from the path. Open each path component without following symlinks, keep the directory descriptor and use it for every operation. A root-owned parent that csr cannot rename also works. Add RestrictNamespaces=yes to csr@.service. Add restrictions such as ProtectSystem and ReadWritePaths to the updater unit.

## C52: The root updater picks the account for its file operations with one stat of a path that csr can replace, so a race can make them run as root

- Location: `scripts/install-update.sh:22` (as_owner)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-367; reports merged: 1
- Preconditions:
  - The attacker runs code as the csr account
  - The update path unit is enabled (the installer enables it)
  - A root-owned object that csr can place at the update path exists, for example after an installer re-run on a config symlink that csr planted
  - The attacker wins a race of a few milliseconds, which can be tried again
- Impact: The sandboxed csr service account gets root on the host. The updater was designed to prevent exactly this.

Rationale: The source is the update directory. Its parents, /var/lib/csr and /var/lib/csr/<network>, belong to the untrusted csr account. The sink is `runuser -u "$OWNER"`: OWNER comes from a single `stat -c %U "$DIR"`, is never compared with `csr`, and is used for all later cat, mkdir, mv and rm calls on the same path, which is looked up again each time. If a root-owned object is at that path only during the stat, every later 'unprivileged' operation runs as root inside a directory that csr controls. Open point: csr needs a root-owned object it can place at that path. From reading, a root run of scripts/install.sh can leave one. Line 292 runs `sed -i` without --follow-symlinks on csr's config path. If csr made that path a symlink to a root-owned file, GNU sed replaces the link with a regular file that has the target's owner. Lines 297-306 also create a config that is root-owned until the chown. This relies on known GNU sed behaviour and was not run. I also checked that nothing in the script requires OWNER to be csr, and that config/csr-update@.service runs the script as root and does not make the file system read-only.

Exploit scenario: An attacker who controls the csr account has a root-owned file in the data root. They use renameat2(RENAME_EXCHANGE) to put this file at <network>/update after the directory check, then swap the real directory back after the stat. That directory has no csr.new, an executable script named SHA256SUMS, and `rejected` as a symlink to /etc/cron.daily. OWNER is now root, so cat fails on csr.new and reject runs `mv -f` as root, which moves SHA256SUMS into /etc/cron.daily. On Debian and Ubuntu, run-parts accepts that name and does not check the owner, so it runs the script as root. The attacker can create ready.json again for each try and wait between tries to stay under systemd's start limit.

Evidence (as the scan quoted it, line numbers may have moved):

    config/csr-update@.path:9 csr creates ready.json, which starts the root service -> config/csr-update@.service:11 runs install-update.sh as root on /var/lib/csr/%i/update -> scripts/install.sh:272 the data root belongs to csr, so csr can rename or replace <network>/update -> scripts/install-update.sh:17 one check that the path is a directory and not a symlink -> scripts/install-update.sh:21 OWNER comes from a separate stat and is not compared with csr -> scripts/install-update.sh:22 runuser uses that OWNER -> scripts/install-update.sh:39 cat fails on a missing file and calls reject -> scripts/install-update.sh:26-28 mkdir -p and mv run as OWNER through csr's `rejected` symlink

Snippet:

    as_owner() { runuser -u "$OWNER" -- "$@"; }

Scan recommendation: Do not take the account from the path: always use the fixed `csr` account and exit if the directory's owner is not csr. Do all the work on staged files in one process that runs as csr with a directory opened once. Run the unit with ProtectSystem=strict and only the write paths it needs.

## C57: Config saves run as root (`csr set-password`, `csr service approve` and others) follow symlinks in /var/lib/csr and write csr-controlled bytes to any file

- Location: `runner/src/config.rs:447` (Config::save)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-59; reports merged: 1
- Preconditions:
  - The attacker already runs code as the csr account (it owns /var/lib/csr and the config)
  - An administrator runs a config-writing CLI command (set-password, service approve/enable/revoke/disable) as root with the /var/lib/csr config
- Impact: Starting from the csr service account, the attacker can make root write content of the attacker's choice to any path, which can lead to root login or code execution (authorized_keys, shell startup files). Root can also be made to truncate or create any file through the `.tmp` and `.lock` paths.

Rationale: Config::update_file opens `<config>.lock` with create, and Config::save opens `<config>.tmp` with create+truncate and runs `std::fs::copy(path, <config>.bak)`. None of these use O_NOFOLLOW, and all three paths are in the csr-owned /var/lib/csr. `fs::copy` writes the raw bytes of the config file, which csr owns, to wherever the `.bak` symlink points, and then sets the target's mode to the config's mode. The config only needs to parse as TOML. The original `dashboard.password_hash` value is never validated (it is replaced before validate), so it can be a multi-line string with any lines. Whether root actually runs these commands is open: install.md and install.sh say `sudo -u csr`, but README.md:117 and the dashboard text (runner/assets/app.js:850) say only `csr set-password`.

Exploit scenario: Running as csr, the attacker writes `/var/lib/csr/csr-testnet.toml` with `network = "testnet"` and `[dashboard] password_hash = '''` followed by the line `ssh-ed25519 AAAA... attacker` and a closing `'''`. The attacker then runs `ln -s /root/.ssh/authorized_keys /var/lib/csr/csr-testnet.toml.bak`. The operator, following the dashboard hint, runs `sudo csr --data-root /var/lib/csr --config /var/lib/csr/csr-testnet.toml set-password`. Root copies the file's raw bytes into /root/.ssh/authorized_keys with mode 0600/0640. sshd ignores the lines that are not keys and accepts the attacker's key for root.

Evidence (as the scan quoted it, line numbers may have moved):

    runner/src/password.rs:142,158,171 set-password -> store_hash -> Config::update_file; runner/src/registry.rs:351 service approve/revoke/enable/disable -> update_file; runner/src/config.rs:465-466 lock taken and file read (load_unvalidated, no validation of the original values); runner/src/config.rs:687-692 `<config>.lock` opened with create, follows symlinks; runner/src/config.rs:443 `<config>.tmp` opened with create+truncate, follows symlinks; runner/src/config.rs:447 fs::copy writes raw config bytes through the `.bak` symlink

Snippet:

    std::fs::copy(path, &bak)?;

Scan recommendation: In save and FileLock::take, open every helper file with O_NOFOLLOW and O_EXCL (create_new) after removing any stale entry. Write the backup from the parsed text rather than with fs::copy of the path. Better still, have the CLI refuse to run as root, or drop to the owner of the config directory, whenever the config directory is not owned by the caller.

## C61: `csr storage simulate-consumed` follows links in the service account's data root, so a root or Administrator run can write outside it

- Location: `runner/src/service.rs:88` (simulate_consumed)
- Scan severity / confidence: MEDIUM / LOW (unverified); CWE-59; reports merged: 1
- Preconditions:
  - The attacker already controls the service account
  - A root or Administrator user runs simulate-consumed directly on that data root
  - The operator's out point matches a rule the attacker prepared (for chosen log content)
- Impact: On Linux, a compromised service account can append chosen lines to a file as root, which can lead to root access. On Windows, a junction can make an elevated run create files or delete *.tmp files outside the data root.

Rationale: Source: files, links and directory names in the data root, which the service account (csr or NT SERVICE\CSR-<net>) controls. Sink: an append that follows links and has no owner check, run with the caller's rights. The folder name goes into the log line unchecked. On Linux it can contain newlines, and the account holds storage.key, so it can create a valid rule and entry that make a line be written. Not settled: whether an operator runs the command as root. The Linux docs use `sudo -u csr` for other CLI commands, but spec/host-interface.md gives no user for this one, and no code checks it. On Windows only Administrators and the service accounts can open the data root. Creating file symlinks there normally needs a privilege, so I can only support junctions and fixed file names for Windows. The attacker's rule must also match the out point the operator passes; rules for several known out points could be prepared.

Exploit scenario: An attacker controlling the csr account replaces service_data/deletions.log with a symlink to a root-owned configuration file. They also create a service folder whose name contains newlines and a configuration line, with valid encrypted rules for likely out points. An administrator runs `sudo csr --data-root /var/lib/csr --config ... storage simulate-consumed --outpoint ...`. Root then appends the attacker's line to the target file.

Evidence (as the scan quoted it, line numbers may have moved):

    service.rs:82-89: root = storage_root(cfg, data_root); create_dir_all(&root); start_storage(&root); OpenOptions::new().create(true).append(true).open(root.join("deletions.log"))
    storage/mod.rs:509-517: code_hash = dir_name(&dir); writeln!(log, "{now} delete_on_consume service=0x{code_hash} outpoint=0x{op_hex}")
    storage/disk.rs:190-206: every directory name is accepted; is_dir() follows links
    storage/disk.rs:142-157: remove_tmp deletes *.tmp files in those folders
    scripts/install.ps1:615-619: the service accounts get rights on the data root

Snippet:

    .open(root.join("deletions.log"))

Scan recommendation: Refuse to run when the effective user does not own the data root, or drop to its owner. Open deletions.log with O_NOFOLLOW and check that it is a regular file. Ignore linked folders, and accept only 64-character hex service folder names.

## L5: review lead

- Location: `runner/src/config.rs:443`
- Noted as a possible flaw; never followed up. Config saving, see also C57.

## L6: review lead

- Location: `runner/src/config.rs:714`
- Noted as a possible flaw; never followed up.

## L7: review lead

- Location: `runner/src/config.rs:591`
- Noted as a possible flaw; never followed up.

## L12: review lead

- Location: `runner/src/update.rs, scripts/install-update.sh, config/csr-update@.path, config/csr-update@.service`
- Self-updater: the scan read these files, but a safety check stopped the report, so there is NO conclusion. Review the whole signed-update path (download, signature, hash, staging, the root helper, the path unit) as an attacker who controls the csr account or the network.
