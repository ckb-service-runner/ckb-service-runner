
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
