
## RFC draft
- Draft written in `docs/rfc/`; number `0000`, date 2026-11-10; the spec wins on any difference.
- Listed 7050/7051 as reserved only; 7099 appears only as the range end. No syscalls invented.
- Reserved-range registration for a future CKB-VM is phrased as a documentation registry, not a VM change.
- Retry: the previous run failed because Node 22 treats `node --test acceptance/aiworker-csr-host-interface-rfc/` as a module path. Added the sibling shim `acceptance/aiworker-csr-host-interface-rfc.js` (same pattern as `aiworker-csr-app-sdk.js`), which imports the `*.test.mjs` files in that directory; the protected directory itself is untouched.

## csr-07-security phase 3 (Windows installer)
- Data root: `/inheritance:r` + grants on the root, then `icacls "<data>\*" /reset /T` so existing children inherit the new ACL (a plain `/inheritance:r /T` would leave children with empty ACLs), then `/remove:g *S-1-5-18 /T`. Install-Files also sets an Administrators-only ACL right after creating the folder so files written before the services exist are never world-readable.
- The dashboard password step runs before the services are registered (and before Restrict-DataRoot), so its files get the final ACL from the reset.
- The wide key search is asked at most once (cached) and only reached when the known places found no key; non-interactive sessions answer no.
- `binPath=` embeds quotes as `\"` because PowerShell 5.1 does not escape quotes in native arguments.
- A missing read ACE grant is only a warning (the install continues, identity stays unproven); a failed `sc.exe` call stops the install.
- package-windows.sh's README text mentions neither tasks nor SYSTEM, so it is unchanged.

## Phase 1 notes
- Phase 1 follows the spec's reference files unchanged (comments/formatting only). `csr-svc` lives in the separate `services/rust` workspace (the root workspace excludes `services`), so `cargo check -p csr-svc` passes when run from `services/rust` but not from the repo root; I did not change the root workspace (spec constraint).
- The RISC-V binary `crowdcell-finalize` was not compiled here (target not available); the owner builds it with `scripts/build-services.sh`.

- acceptance/a1/cargo.sh now switches to `services/rust` when `-p csr-svc|crowdcell-finalize[-logic]` is given, because the root workspace excludes `services` and `cargo check -p csr-svc` from the repo root otherwise fails ("did not match any packages").

## Phase 3
- reclaimJob/crowdcellFinalizePayload added to the SDK; d.ts hand-written; example uses CCC-style objects and is untested documentation.
- Roadmap/testing/integration docs written to the agreed design; no acceptance file edited.

## Phase 2 (dashboard)
- Detail panel logic lives in app.js `detailPanel()`; added a "Code cell in explorer" link in the Code hash column. Verify button never runs automatically. No test seemed wrong.

## csr-071-audit
- All decisions of this project are in `docs/decisions.md` under `## csr-071-audit`.

## csr-071-release
- RD1 Trusted: root / Administrator, the node operator at the console, the CKB node binary, the GitHub release signer.
- RD2 Not trusted: other local users; the `csr` service account and anything it can write (`csr` to root is a real escalation); job creators and every on-chain party; remote clients of the ping port; a browser tab with a stolen dashboard session but without the password; data returned by a node RPC that is not on the configured loopback URL.
- RD3 Mainnet: the Service Runtime stays locked (`mainnet_runtime_unlocked()` is `false`); a candidate that needs the runtime on mainnet still counts on testnet. `config/networks/mainnet.toml` and `deployments/testnet.json` are not changed.
- RD4 Signed installs: `install.sh` must check the ed25519 signature of `SHA256SUMS` (`SHA256SUMS.sig`) with the same public key as `RELEASE_PUBKEY` in `runner/src/update.rs`, via `openssl` 3.x (`pkeyutl -verify -rawin`), before trusting any hash; stop with a clear message if openssl is missing. The key is a constant; tests call the verification function with their own key.
- RD5 Lows wait for 0.7.2. Leads other than `L1`…`L13` are out of scope.
- RD6 No new dependencies unless a phase says so. No new network calls.

Agent decisions:

### Phase 2 (group 2: installer values, release signature)
- One validator `loopback_rpc_url` for every RPC URL (`--rpc`, `ckb.toml`, configs in the data dir, and again in `write_instance_config`). It also normalises `http://[::1]:<port>` to `http://127.0.0.1:<port>` (the spec asks for one normal form); before, `[::1]` was kept as written. A port with leading zeros is accepted and written without them. A trailing `/` or any other text after the port is refused.
- `norm_rpc` was removed; `loopback_rpc_url` replaces it (no test used it).
- All config writes of the installer go through `toml_edit FILE replace|after SECTION REGEX TEXT` (awk, the value passed through the environment, not `-v`, so backslashes stay literal; line breaks refused). It writes a temp file next to the config, copies mode and owner with `--reference` and renames it, like `sed -i` did, so link handling is unchanged here (links under the data dir are group 3). Output for valid values was compared byte for byte with the old sed version. `clear_key_in_config` keeps its constant sed program (no value in it).
- Key paths: allowed are absolute paths of `A-Z a-z 0-9 . _ / -` without `//` and without any `..` substring (also inside a name, stricter than needed but simple). Other paths are skipped in `setup_identity` with a warning that prints the path with `printf %q` (no raw control characters on the admin's terminal). `set_key_in_config` refuses such a path; `write_dropin` stops the installer (unreachable after the check, defence in depth).
- Release signature: `verify_sums_signature` refuses a signature file with a NUL byte or over 1 KiB before it reads it as hex; hex is converted with `printf \x..` (no xxd dependency). `openssl` is added to the tools `check_system` installs with apt; `verify_sums_signature` itself stops with a clear message without it. `release_key_configured` compares the PEM constant with the SubjectPublicKeyInfo of the all-zero key.
- `install_binary` additionally requires exactly one `csr-…-linux-x86_64.tar.gz` line (name of `A-Za-z0-9._-`, no `..`, 64 hex hash) and matches it exactly with awk instead of a grep regex (lead L1). A version-downgrade check was not added (not asked in this phase).
- L3 (`choose_rpc` returns the single answering URL) decided NO-ISSUE; the remaining design question (any local listener that answers like a node is accepted) is written in the Notes of the verdict file for the owner.
- `docs/quickstart.md` now says the installer verifies the signature (with `openssl`) and the checksum. No candidate details in it.
- Pre-existing failures, not caused by this phase (same result on the unchanged tree): `acceptance/aiworker-csr-mainnet-dashboard/p2.test.mjs` tests "live: status carries peer_dashboard…" and "find_nodes with --rpc URLs: … first URL wins" (the latter expects the first URL to win silently, which the csr-071-audit `choose_rpc` change replaced by a question/refusal without a terminal). Not in this phase's gates; left unchanged.

### Phase 3 (group 3: root file operations on csr-owned paths, self-updater)
- Installer: instead of `chown -h` on paths in `$DATA`, root does no by-path work there at all. Edits and new files of the csr-owned data dir run as `csr` (`as_csr`, `runuser -u csr`; as a non-root user, i.e. in tests, it runs the command directly). A new config is a `mktemp` file next to the target, made 0640 and renamed with `mv -fT`; `own_csr` was removed (no chown needed). `toml_edit`, `write_instance_config` and `migrate_legacy` refuse a link or non-regular file with a clear message; `clear_key_in_config` uses `toml_edit` instead of root `sed -i`. Read-only uses of csr-owned files by root (`sed -n`, `grep`, `awk` reading the network, port, password presence) were kept: they only extract checked values.
- `migrate_legacy` uses `mv -nT` and checks afterwards that the move happened (GNU `mv -n` exit codes differ between coreutils versions).
- Key access: a `p2p_key_file` from the csr-owned config only selects among keys the installer's own search found (or `--key`). If the configured key is not found by the search, the installer now leaves the config and ACLs unchanged and suggests `--key` (before, it re-granted the ACL). Found keys must be regular files, reached without any symbolic link (`realpath -e` equals the path) and outside `$DATA`; `setfacl -P` for the file. `docs/install.md` says so.
- Updater: `CSR_USER=csr` constant; the script stops when the update dir is not owned by csr (sanity check; the fixed account is the actual fix). The script got a `main` function and a `BASH_SOURCE` guard so tests can source it; `BIN`, `PREV`, `WORK_BASE`, `CSR_USER`, `MAX_BIN` are plain shell variables a test can set after sourcing (a real run cannot change them: no environment is read). `"$BIN" update verify` replaces the literal `/usr/local/bin/csr update verify` (same path). Size limits 64 MiB (`csr.new`, equal to the runner's download limit) and 64 KiB (the other files); a larger file is rejected like any other failed check (N1; it is also Low C83).
- Runner: new module `runner/src/safe_fs.rs`. For every user: config temp files have a random name and are created with `create_new` + `O_NOFOLLOW`; `.bak` is written from the read bytes through the same temp+rename (mode 0600, before it copied the config's mode, normally 0600 too); the `.lock` is opened with `O_NOFOLLOW`; the simulate-consumed deletion log with `O_NOFOLLOW` (mode 0600 when created). Only as root on a path where the file or a parent is not owned by root (checked with `lstat` over all ancestors): a config that is a link is refused, it is read with `O_NOFOLLOW`, and new files (config, `.bak`, a new `.lock`) get the old config's owner with `fchown`, so a `sudo csr set-password` no longer leaves a root-owned config the service cannot read.
- The root check is injectable as a parameter (`save_as`, `update_file_as`, `Identity::load_or_create_as`, `simulate_consumed_as`); the public functions pass `safe_fs::running_as_root()` (`geteuid() == 0`; always false on Windows, which is left for the Windows group).
- `simulate-consumed`, the identity loader (N2) and `csr service` / `csr publish` (open `csr.db`) refuse as root on a data root not owned by root and ask to run as that account (`sudo -u csr`), instead of hardening every storage/key/database write. The docs already use `sudo -u csr` for these commands. Lows C127/C128 (same class, other commands) stay for 0.7.2.
- Tests that first ran against the old API (C57 link tests, C61 log test, N2) were written with the old function signatures; the root-specific tests (`scan_c57_root_*`, `scan_c61_root_*`, `scan_n2_*`) use the new `_as` functions, so the N2 test was changed after the fix from the old call to `load_or_create_as(.., true)` (described in its evidence).
- No existing test was changed. `acceptance/aiworker-csr-mainnet-dashboard/p2.test.mjs` "find_nodes with --rpc URLs … first URL wins" still fails as before this phase (see Phase 2).

### Phase 4 (group 4: Windows)
- No Windows here: all `install.ps1`, `uninstall.ps1` and `.cmd` fixes are proved by content tests in `tests/scan/g4-windows.test.mjs` (function bodies cut by brace matching, order of operations checked). Each test was run against the scripts of the starting commit and failed (14 of 14). Every FIXED row names what the owner must try on a Windows VM.
- Local-path rule (`Test-LocalAbsolutePath`, in install.ps1 and uninstall.ps1): `X:\...` on a fixed drive only; refuses UNC, device (`\\?\`, `\\.\`), relative, stream (second colon), control characters, wildcards and `..`. The test evaluates the regexes from the script in JS. Mapped drives are refused through `DriveInfo.DriveType`, which the content test cannot execute (VM step).
- Data root: the services are stopped before it is checked (`Install-Csr`); `Get-DataTree` walks without entering links and counts listing failures as problems; owner/ACL checked for every item (owner may be Administrators, SYSTEM or `NT SERVICE\CSR-*`, since the service creates files as itself). The TRUST prompt now comes BEFORE the recursive change and lists every item with its owner; the tree is checked again after the prompt. `Restrict-DataRoot` checks links again (service stopped) before its recursive icacls and verifies the result afterwards.
- New data root: created through `DirectoryInfo.Create(DirectorySecurity)` (with the `FileSystemAclExtensions` fallback for PowerShell 7), then checked like an existing one.
- Key grant (C24): the config value is only a proposal. The grant needs a local path, no link on any parent, not inside the data root, and either a key the installer found itself or an operator `YES`. Chosen over an admin-only "approved key" file to avoid a new file format. Existing ACEs stay, so updates still work.
- `Invoke-Csr` refuses to run csr.exe when the config's `p2p_key_file` is not a local absolute path (L4/C152). The `version` call in `Install-Files` no longer goes through it.
- `install.cmd` got the same full-path/`cd` treatment as `uninstall.cmd` (same pattern, user-writable current folder), also `fltmc.exe`. Old test changed: `acceptance/windows-installer/ux.test.mjs` required `cd /d "%TEMP%"` in uninstall.cmd; it now requires `cd /d "%SystemRoot%\System32"` (TEMP is user-writable, C43).
- Manifest paths (C35/C36): `check_path_text` on the raw text in `Manifest::load` and again in `FileRules::read` before `canonicalize`, on every platform (any `:` or leading double slash/backslash is refused). add-local keeps no folder rule (its manifests use `../`), but now opens only regular files with the 64 MiB limit.
- N3 (uninstall.ps1 key path and link-safe `-RemoveData`) is numbered N3 because N1 and N2 exist from group 3.
- Pre-existing failures not touched: three changelog/roadmap tests in `acceptance/aiworker-csr-07-security` fail before and after this phase.

### Phase 5 (group 5: dashboard, ping listener, CLI output)
- Settings body (C3/C30): `SettingsBody` (deny_unknown_fields) with sections as JSON objects; `payout` is taken as a map first and typed afterwards, because serde reads a JSON array into a struct field by field (a first attempt with the typed struct directly still accepted an array). `payout: null` is treated as absent. `merge()` returns an error when an object section would be replaced by another type. `network` is still refused with the old message.
- Login (C17): typed `LoginBody` ignoring unknown fields instead of `Value`; body limits 4 KiB (login, logout) and 64 KiB (all other API routes) through `DefaultBodyLimit`. The logout body is typed too. Over-limit requests get 413 (or a closed connection while the body is still coming).
- Connections (C56/C33/C53): `ServerLimits` got `write_timeout`, `max_lifetime`, `keep_alive`, `max_requests`, `per_client_requests`. Dashboard: write timeout 15 s, no lifetime (event streams), keep-alive with `Connection: close` after 1000 requests, 16 handled requests per client. Ping: write 5 s, lifetime 20 s, no keep-alive. The proxy client address uses the last non-proxy `X-Forwarded-For` entry like the ping responder. The per-IP connection cap of the ping port already existed (4); I did not add eviction of old connections because it contradicts the existing `audit_p3_8_production_dashboard_limits` / `audit_p4_3_production_ping_limits` tests (a full server refuses new connections) and the spec asks for deadlines, idle timeout and the per-IP cap only. Existing tests that build `ServerLimits` literally got `..ServerLimits::dashboard()`; no test expectation changed.
- C32: quota per (verified monitor key, client address) instead of per key; the signature is verified first. The shared overflow bucket is used only when 4096 addresses hold non-full records.
- C12: first rejection per minute is logged, the rest summarised; warnings and errors are also kept in `<log stem>-events.log` (2 MiB) and merged by `logs::tail`. Startup without the events file (cannot open) still works.
- C6/C7: `logs::terminal_text` (also escapes line separators, zero-width and bidirectional controls); not applied to `--json` output, the decoder or the contract.
- C13: `app.js` matches by `manifest_type_id` and unchanged service ID; a service added without a manifest shows none. The server-side `added`/`update_available` flags were not changed.
- C37: recovery at the synced follower (lower stored numbers to the tip) plus the Sweeper needs R2 Synced. A store-time bound against a stored high-water mark was not added: no trusted source of the real tip exists while the port is held by a stand-in.
- Verification: every FIXED Rust test was run against the unchanged code (a worktree at the starting commit with only the tests added; the C6/C7 shim was the old println formatting moved into a function) and failed there. Exceptions: `scan_c32_quota_table_is_bounded`, `scan_c12_events_survive_a_flood_of_info_lines` use the new API.

