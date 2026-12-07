# Changelog

## Unreleased

## 0.7.1 (2026-12-07)
- **Upgrade notes:**
  - Run the installer again to get the installer and update-helper fixes: on Linux `sudo bash install.sh`, on Windows
    `install.cmd` from the new zip. The self-update from the dashboard replaces only the `csr` program.
  - RPC URLs with `[::1]` are written as `127.0.0.1`.
  - A `p2p_key_file` in the config that the installer does not find in its own search gets no access for the `csr`
    account; give the key with `--key` instead.
  - Windows: the installer accepts only local paths on a fixed drive for the node key and node folders (no network
    shares or device paths); service manifests may not name network shares, devices or drives on any system.
  - Jobs that fail under their own cycle limit end without counting against the service.
  - The testnet contracts are redeployed, so testnet runners register again: list the old registrations with
    `csr register list-old`, then remove them.
- **Security fixes from the review of 0.7.0** (release 0.7.1; report in `docs/security-review-2026-12.md`; not an independent audit):
  - Wallet: one pre-signing check verifies every input against its creating transaction before any key signs; exact lock and type per role; fee limits; exact-match cell searches; shared transaction journal.
  - Dashboard: password for every write by default, again for sending, sweep address and updates; login per tab, logout, growing waits, limits for logins, connections and timeouts; the password prompt uses the terminal functions of the system; only the dashboard's own page names are accepted in the URL (CodeQL).
  - Sandbox and storage: invalid values from services fail only that run; skeleton limits checked before node requests; host work charged by size; quota counts real disk use; one lock per service; consumed marker (`kv_put` returns 13 after a rule was applied first); deletion after confirmations.
  - Jobs: a trial settlement before each run; payload limit and expiry margin; fair ranking; `Settled` only after `confirmations` (default 24) with reorg handling; settlements rebuilt without re-running; `Lost` only when the job cell was spent.
  - Node checks: tip age (the count is kept across outages; one old tip is enough before the first `Synced` poll) and clock, `best_known`, genesis hash, whole-poll time limit, one shared node client, RPC answer limit, RPC URL on loopback only.
  - Ping and monitor: one size-limited answer reader, fixed-size rate limit, connection limits, escaped and limited text from the monitor, public IPs only for `add_node`, update download limits.
  - Contracts: see the Contracts entry below.
  - Installers: the Windows installer creates the data folder with its final owner and refuses an untrusted existing one; the installer prefers the RPC from the node's `ckb.toml`.
  - Additional scan (Claude Security plugin) of the fixed code; confirmed issues fixed or hardened:
    - Installer: checks the signature of the release checksums (`SHA256SUMS.sig`) before installing; a release without it is refused.
    - Installer: stricter handling of discovered paths and addresses (node RPC address and key paths are validated and written as data).
    - Installer and updater: no root file operations through links in service-writable folders; the updater uses a fixed account and size limits.
    - Windows installer and uninstaller: whole-tree checks of the data folder, no access to network paths, safer start of PowerShell.
    - Runner: manifest paths must be local; dashboard settings body is strict; limits for login bodies, ping connections and unread responses.
    - Runner: job and registry discovery and wallet listings keep working under many unrelated cells; immature rewards are not used as wallet inputs.
    - Runner: failing jobs of one creator no longer lock a service; storage of aborted runs is rolled back; cached data no longer keeps whole transactions in memory.
    - Catalog and `csr-dev`: bounded catalog table and lock data; exact cell searches and locally verified inputs and headers.
  - How CSR is secured (`docs/security-review.md`): no paid, independent audit (open-source project without a budget). Security rests on AI-assisted reviews with two models (this review used Claude; a second review with another AI model is planned, to check the results independently and to complete Pass 7), evidence and regression tests, a public testnet phase of at least four months before the Service Runtime can be unlocked on mainnet, and community review. Later releases that change security-relevant code are reviewed in the same way before they are released. AI review is not complete, and the other layers do not close the gap completely: treat CSR as pre-alpha software and keep the amounts at stake small. An independent audit may follow later through Community Fund DAO funding, once developer adoption and the number of nodes justify it (no timeline).
  - Not done here: Pass 7 (installers and update) of the review; confirmation of the Windows fixes on a real Windows machine; a few Low and Info findings and the Low-rated scan candidates (planned for 0.7.2). What the security tests cover: `docs/security-testing.md`.
  - **Operator note:** check your approved services after the update (`csr service list`); remove old testnet registrations with `csr register list-old`; the contracts were deployed on testnet on 8 Dec 2026, so register again (`csr register create`, with `--consent-expiry`); every dashboard tab needs its own login.
- **Contracts** (0.7.1; deployed on testnet on 8 Dec 2026, `deployments/testnet.json` updated, registry type hash `0x8944c877…f4dd`, new config cell `0x72358e59…`): manifest creation is signed by the manifest publisher; refund and tip outputs must be plain cells; a refund after the expiry needs no signature but must pay the job capacity minus `max_fee_shannons` at the job input's index; job updates keep the lock and the full funding; payloads of at most 65,536 bytes (also in the JS SDK); the registry owner and the stake owner's input need a sighash or multisig lock (`hash_type type`); the config cell's lock is fixed, and its creation and clock increases need a header dep; every new job lock needs a new registry type hash. **Stake consent v2** (`CSR-STAKE-CONSENT-v2`: owner, registry and expiry, at most 30 days after the config clock, error 27): `csr register create` needs `--consent-expiry`, `POST /api/registry/create` needs `consent_expiry_ms`, and `verify-consent` shows the terms. The monitor's clock updates need a header dep.
- **`run-local`** (0.7.1): temporary data root with new keys by default (`--use-real-data` for the real one), manifest files only inside the manifest folder or `--allow-dir` and (Linux) with a single hard link (`build-services.sh` copies cargo's linked outputs), service ID from the running code, refused on mainnet while the lock is on; service approvals are refused on mainnet while the lock is on. The node's P2P key is read only when a proof is due (`csr check --check-key` for the check).
- **Dashboard sessions** (0.7.1): login per tab (the token is in the login answer only and kept in `sessionStorage`), sent with every request; `GET /api/session` gives the state only; log out and log out everywhere; 30-minute idle timeout; sending CKB, changing the sweep address and installing an update ask for the password again; growing waits after failed logins, `csr dashboard unlock`, `dashboard.trusted_proxies`; `csr set-password` and other config saves no longer overwrite each other (lock between processes) and a changed password reaches the running service.
- **Services page: know what you approve** (open item #21, dashboard only): a detail panel per service with explorer links (from `links.explorer` in `/api/status`); **Verify binary** (`GET /api/services/{id}/verify`, reads from the runner's own node only, read-only); names with version, publisher and short service ID, and a "No manifest" chip; approve shows the facts first and warns about services without a manifest; the manifest's source link is the publisher's claim, not a proof. Decision D56.
- **Service `crowdcell-finalize`** (creator side only): finalizes a CrowdCell campaign (status `Active` -> `Success`/`Failed`) after its deadline for a creator who ticked "finalize automatically". New crates `crowdcell-finalize-logic` (`no_std`, host-tested) and `crowdcell-finalize`; `csr-svc` gains `block_info`, `chain_read`, `cells_query`, `tx_skeleton_put`; spec in `spec/crowdcell-finalize.md`. Test it with a testnet campaign; the mainnet manifest is not published yet. Decision D54.
- **Check-in reports approved service IDs**: the check-in body gains `approved_services` (sorted, unique, at most 64 IDs of services that are approved, enabled and allowed; empty on mainnet). Advisory, not signed; the signed messages are unchanged. Decision D55.
- **Attestation request names the deployment**: the `POST /v1/attest` body gains `registry_type_hash` (the registry deployment the runner uses, the value the attestation signs); optional for monitors, which ignore it or use it to choose between deployments (`spec/ping-protocol.md` §5a).
- Packaging: `license = "MIT"` in the runner, tools and service crates (the repository has been MIT-licensed from the start; contracts unchanged).
- Docs: `docs/release.md` names the artifacts to use and the `gh` version needed for `gh attestation verify`; `docs/windows.md` states that Authenticode signing is planned for 0.7.x.

## 0.7.0
- **Security hardening**:
  - Windows: CSR runs as a native Windows service per network (`CSR-<network>`) under the virtual service account `NT SERVICE\CSR-<network>`, no longer as SYSTEM. Existing scheduled-task installs are migrated; data and keys are kept.
  - Windows: the data root `%ProgramData%\csr` no longer grants SYSTEM; the node's P2P key file gets one read-only ACE for the service account, which the uninstaller removes again.
  - Windows: the installer searches for node key files only in known places (`-CkbDir`, running `ckb.exe` folders, `%APPDATA%\Neuron`); the wide search needs `-SearchWide` and a yes; every key candidate is printed.
  - The node's P2P key is no longer kept in memory: only the path and peer ID are kept, the key is re-read for each identity proof and erased right after signing.
  - Ping port: no firewall rule in `outbound` mode (an old rule is removed); the inbound rule exists only for `inbound`/`both`.
  - Release provenance: release binaries are built by GitHub Actions from the tag (`release-build`) with a build provenance attestation (`gh attestation verify`); `scripts/release.sh <version> --ci-dir <dir>` uses them. `SHA256SUMS` is still signed offline.
  - Windows installer and uninstaller: a still-running old `csr.exe` is now ended robustly (wait up to 30 s, `Stop-Process`, then `taskkill /F`, otherwise a clear message). Before, `Process.Kill()` could fail with "Access is denied" and a second install attempt was needed (issue #32).
  - Windows installer: reads `csr-<network>.toml` values written with single quotes (the runner rewrites the file that way after `set-password`); before, the key-file entry could be skipped.
  - Docs: new `docs/security-model.md` (what CSR reads, never touches, sends; privileges per platform; verifying a download; known gaps); `SECURITY.md` status updated (mainnet is a dashboard only); linked from the README.

## 0.6.1
- **Host interface: `random_bytes` (7050)**, requested by CRT. A service gets `len` bytes (1–1024) from the operating system's CSPRNG (`OsRng`); 11 above 1024, 12 for 0; cost 500 + ceil(len / 4) cycles; available in every mode including `csr service run-local`. The host never logs, captures or stores the bytes. 7051 `prekey_decrypt` stays reserved; no other number changes, so existing services are unaffected. New example service `randtest` (`services/rust/randtest`) and the test `acceptance/v0.6.1/randtest.test.mjs`. Decision D53.
- **Dashboard: Runner ID layout** (owner feedback on 0.6.0): the full Runner ID on its own line in the monospace block (on the Node page below **Tip hash** and **Node ID**), the ID itself linking to the runner's row on the monitor (first monitor if several). The copy button, the shortened form and the separate "View on monitor" link are gone. Same on the CSR monitor page. The Node page also redraws once the status arrives, so the ID shows on a direct page load.

## 0.6.0
- **JavaScript job builder and integration guide** (csr-app-sdk): `sdk/js/csr-job.mjs`, a dependency-free ES module to encode the `Job`, build the job cell, cell deps and `CSRW` watch payload from a web front end (the runner test `js_sdk_vectors_decode` checks the runner decodes what it encodes), and `docs/integrating-an-app.md` (pattern, costs, failure modes; worked example CrowdCell auto-settle). No contract or runner change.
- **Service catalog** (D47–D52): the new contract `csr-service-manifest` (a manifest cell per service, bound to the lock that owns the code cell), composite services (service ID = hash over code hash, args and data cells; unchanged code hash for a single binary), a daily catalog scan from the runner's own node, the Services page with description and links and a "New service available" notice on the Overview. `csr service publish` (create, `--update`, `--deprecate`, `--destroy`; `--dry-run`) for developers, `csr service catalog [--refresh]` and `csr service add-onchain --manifest`. `csr-dev deploy-contracts` deploys the manifest script (`scripts.service_manifest`). **New services need no runner update.** Guide: `docs/publishing-a-service.md`; spec: `spec/service-manifest.md`.
- **Runner ID**: the ID the CSR Network Monitor lists (`0x` + blake2b-256 of the service public key) is now shown on the dashboard (Overview and Network, shortened, with a copy button and a "View on monitor" link per monitor), in `/api/status` (`runner_id`, `runner_links`) and in `csr identity` (text and `--json`). Ships in 0.6.0.

## 0.5.3
- **Windows installer, easier start** (after the first real Windows installs, 2 Nov 2026):
  - Double-click `install.cmd` (asks for Administrator rights, bypasses the execution policy for that run, keeps the window open); `uninstall.cmd` likewise, also kept in `%ProgramFiles%\csr` (`uninstall.cmd -RemoveData` deletes the data too).
  - The installer finds the node folder from the running `ckb.exe` (its `-C` argument). Neuron users with the node data in a folder of their choice get the node identity proven without `-CkbDir`. Neuron's light-client keys (`chains\light\...`) are never used.
  - A CKB light client (Neuron on testnet, `127.0.0.1:9000`) is now reported as such ("a CKB light client answers ..., but CSR needs a full node") instead of "no CKB node answers", also with `-Rpc`.
  - Removes the "downloaded from the internet" mark from the unpacked files, adds a Start menu folder **CSR** with a dashboard link per instance, and opens the dashboard at the end (`-NoBrowser` to skip). The uninstaller removes the Start menu folder.
  - `csr.exe` started without arguments from the unpacked zip shows how to install instead of flashing the CLI help.
- Dashboard, Services page: the empty state now says that services become available once the Service Runtime is active (and that developers can test locally with `csr service add-local`), instead of only "No services registered", which looked broken to dashboard-only operators.
- Docs: Neuron's internal mainnet node has the Net and Indexer modules on by default and keeps its key in `<node data folder>\data\network\secret_key` (`docs/windows.md`, `docs/open-questions.md`).
- Linux: no behaviour change.

## 0.5.2
- **Windows beta** (x86_64, csr-windows W1–W5): `csr-0.5.2-x86_64-windows.zip` with `csr.exe`, `install.ps1` and `uninstall.ps1`. Run `install.ps1` in PowerShell as Administrator: it finds the CKB node (`ckb.exe`, or Neuron's internal mainnet full node), checks the Indexer and Net modules, installs to `%ProgramFiles%\csr` with data in `%ProgramData%\csr` (SYSTEM and Administrators only), proves the node identity, opens only the ping port and starts one scheduled task per network (`CSR-testnet`, `CSR-mainnet`; at startup, as SYSTEM). Same config, ports and data layout as Linux; no auto-update and no code signing (update = run the installer of the new zip again). Guide: `docs/windows.md`.
- The installer keeps a copy of `uninstall.ps1` in `%ProgramFiles%\csr`, so it is still there after the unpacked zip is deleted; the summary names that path.
- Windows CI (`.github/workflows/windows.yml`): builds `csr.exe`, uploads it as the artifact `csr-windows-x86_64` and runs the unit tests on Windows.
- Linux: no behaviour change (Unix-only code is now gated with `cfg(unix)`; `scripts/release.sh` adds the Windows zip to `SHA256SUMS` when it exists).

## 0.5.1
- **Mainnet notices** (until 1.x): the Wallet & registration page shows "Mainnet: dashboard and ranking only" instead of the funding text and the stake, sign, register, renew and Auto renew controls; the runner address, balance and "Send" stay, so CKB sent there by mistake can be returned. Overview, Jobs and Earnings show the same notice; the CSR network card shows the **Phase 2 gate progress** from the monitor (ranked runners of 20, days of history of 120, ASN and country shares).
- The server refuses registration on mainnet before 1.x: `POST /api/registry/{consent-message,create,refresh,remove}` answer 409 `{"error": "mainnet_locked", "detail": …}`, `GET /api/registry` answers `{"locked": true, "message": …}`, `csr register …` (except `status` and `verify-consent`) exits 1 with the same message. `/api/status` has `registration_locked` (the message, or `null`). `/api/network` has `gate` (`GET /v1/{network}/summary` of the monitor).
- The mainnet dashboard uses its own session cookie `csr_session_mainnet` (testnet keeps `csr_session`), so both dashboards on one host can be logged in at the same time in one browser.
- Installer: the node identity uses the key of the node's own folder first (the `ckb.toml` that serves the instance's RPC port), instead of asking about every key on the disk; a key that belongs to another node or cannot be read is removed from the config and the next one is tried. Keys of running nodes (`ckb run -C <dir>`) and of disks mounted under `/mnt` or `/media` are found.

## 0.5.0
- **Mainnet as a node dashboard** (D29–D39): the installer finds every CKB node on the machine and installs one instance per network: `csr@testnet` (`/var/lib/csr/csr-testnet.toml`, dashboard 8130, ping 8131) and `csr@mainnet` (`csr-mainnet.toml`, dashboard 8140, ping 8141), each with its own update helper `csr-update@<network>.path`. `--rpc` may be given twice. An older install (`csr.toml`, `csr.service`) is migrated to `csr-<network>.toml` and `csr@<network>`, keeping its settings and ports. On mainnet the Service Runtime stays inactive until 1.x.
- The network follows the node: the Settings page no longer offers a network field and `PUT /api/settings` refuses `network` (400).
- New `csr confirm-mainnet` (what `csr run --confirm-mainnet` does once); the installer runs it for the mainnet instance.
- New `[dashboard] peer_url`: the dashboard of the other instance on the machine, shown as a link next to the network badge (`peer_dashboard` in `/api/status`).
- The installer also finds the nodes an existing CSR config uses (`rpc_url` of `csr.toml` / `csr-<network>.toml`), and stops before changing anything when the latest release has no `csr@` templates (older than 0.5.0).
- The update helper restarts every instance (`csr.service` and `csr@*.service`).
- New template units `config/csr@.service`, `csr-update@.path`, `csr-update@.service` (also in the tarball).
- Docs: "What it costs an operator" in the README, "One instance per network" in the install guide, Neuron finding in the open questions.

## 0.4.1
- CSR monitor map: dots at 60 % of their size; your own node's dot is larger and orange, with a "your node" key under the map and in its label. Needs a monitor whose `/v1/nodes` sends `location` (older monitors: no own dot, nothing else changes).
- API: `/api/network` passes on the monitor's `node.location` (`{lat, lon}`, the node's 2° map cell, or `null`).

## 0.4.0
- New dashboard look (ckbdash style) with a light and a dark theme (the theme button stays in the header).
- Overview: node card (tip, behind, tip age, peers, sync bar, epoch, explorer link), CSR monitor card with rank, score and its terms, Wallet & registration card (balance, stake, attestation expiry, next renewal), service runtime card (job counts, tips; the Runtime switch now saves the setting), last 24 hours sparklines, machine bars, CSR network card, update card. A warning card when the attestation expires within 3 days without automatic renewal.
- Node page: the node card with tip hash and node ID, node identity, tip lag history, peers and tx pool.
- Auto renew (`[registry] auto_renew`, on by default): the attestation is renewed 2 days before it expires whether the service runtime is on or off (before: only with the runtime on). Switch and renewal timeline on the Wallet & registration page; also in Settings.
- API: `/api/status` has `hostname` and `links` (explorer and node list URLs come from the runner, the assets keep no external URLs); `/api/node` has `epoch_index`, `epoch_length`, `tip_timestamp_ms`, `node_id`, `rpc_url`; `/api/registry` has `auto_renew` and `next_renewal_ms`; `/api/network` passes on the monitor's `score` and `metrics`.

## 0.3.1
- Dashboard: elements marked `hidden` stay hidden (the "Remove the registration? Yes, remove / Cancel" confirmation was always visible because `.row` set `display:flex`).
- A new registration (`csr register create`, dashboard "Register") clears the error of an earlier attestation renewal.
- "Check for update" asks GitHub again (cache at most 60 s instead of 1 hour); the daily background check keeps the hour.

## 0.3.0
- Contracts v3 on testnet (`deployments/testnet.json`, new config cell `0x912124d6…`): Registry v3, CSR-ATTEST-v2 (stake and registry type hash signed), `csr-config-type`, 8-day attestation cap, refund at the job input's index; runners register again (`csr register create`). Docs follow the code (csr-docs). Devnet tests and the manual checks follow v3.
- Contracts v3 phase 2: the runner writes and reads Registry v3 (`chain::RegistryV3` encode/decode; `parse_registry_data` still reads v1/v2 cells), runner-owned registry cells with 32-byte dual-lock args, `CSR-ATTEST-v2` (`attest::attestation_message_v2`; `check` and `register create` verify stake and registry type hash, the 8-day cap and the config cell's monitor key), new setting `ranking.public_endpoint` written into the cell (`endpoint`), `register status` shows `registry_version` and `endpoint`; deployments files with `scripts.config_type` (v3; the config cell found under `csr-config-type`, registry args = `config_id`, hashes checked); `build_run` keeps the job output at the job input's index (`JOB_INDEX`). `csr-dev`: `deploy-contracts` deploys `csr-config-type` and a new config cell of that type (`--keep-config` only for such a cell), `clock-update` never moves the clock back, `attest --stake` signs v2. Docs: devnet flow on v3 (`docs/testing.md`), testnet migration (`docs/install.md`).
- Contracts v3 phase 1 (D20 A–D24 A): `RegistryV3` (node ID once, optional `endpoint`, `version = 3`) and `CSR-ATTEST-v2` (signs stake and registry type hash) in `csr.mol`, `csr-registry` and `csr-job-lock`; 8-day attestation lifetime cap (registry error 24, job lock 18); consent of the stake owner for `peer_id`/`network`/`service_pubkey` changes; 32-byte dual-lock args for runner-owned cells; new `csr-config-type` (Type ID, clock only forward, monitor key fixed, no destroy) on the monitor config cell, found by its type hash (registry args = its Type ID); job refund/recreation at the job input's index (job lock error 19). Specs and `docs/decisions.md` updated. Runner and `csr-dev` follow in later phases.

## 0.2.1
- First update delivered through the signed update path (dashboard "Update"); the dashboard session helper `anonymous_count` is test-only (no dead-code warning in release builds).

## 0.2.0
- First signed release: `RELEASE_PUBKEY` is set (ed25519, private key offline), so the dashboard "Update" and `csr update stage` accept releases signed with it; `docs/release.md`.
- Audit fixes, Oct 2026 (PR #1): the AIWorker branches before contracts v3 (skeleton guard, delete-on-consume, keeper robustness, dashboard security, sandbox storage v2, runner fixes, attestation renewal, check-in v1.1, node identity, cell-consumed trigger, update check) and the integration fixes; a spent cell counts as consumed when the node answers `unknown`; devnet manual checks `scripts/manual-checks.sh`.
- csr-update-check phase 1 (D5 B): update check and verified staging. `csr update check|stage|verify`, `GET /api/update`, `POST /api/update/install` (needs a dashboard password), daily background check with a notice and "Check for update"/"Update" on the Overview; ed25519-signed `SHA256SUMS` checked against `RELEASE_PUBKEY` (all zeros in this build: every update is refused); root installer `config/csr-update.path`, `config/csr-update.service`, `scripts/install-update.sh` (verify by the installed binary, `csr.prev` rollback); `scripts/release.sh`, `docs/release.md`; `csr --version`.
- A8b phase 1: `csr-dev attest` no longer has a devnet faucet (`--faucet-ckb`, the transfer, the `faucet` JSON key and the stderr line are gone); the A8 tests that needed it are replaced by `acceptance/a8b/p3`–`p5` with 700 CKB; setup figures in the docs corrected (about 700 CKB to send, registry cell about 540 CKB).
- A8b phase 2: dashboard – setup text (700/540 CKB), runner address shown in full without a Copy button, Copy of the text to sign works over plain http (execCommand fallback), project logo (header, login, favicon), PNG served as `image/png`.
- A8: the runner wallet (D-A8-1). Setup needs one transfer to the runner address and one signed message; tips collect in the runner wallet and are swept to `[payout] sweep_address`. Dashboard page "Wallet & registration" (`#/wallet`; runner address with copy button, balance, send form, sweep settings, text to sign, signature, Register/Update stake, Remove with in-page confirmation), Overview card "Wallet", Settings `payout.sweep_address|sweep_threshold_ckb|sweep_amount_ckb`. **Removed:** the anyone-can-pay payout cell and `csr payout …`, `[payout] lock_args`, `csr register prepare`, `/api/payout…`, `/api/registry/prepare-create`, `/api/tx/submit-signed` and their dashboard controls (`csr tx submit` stays); acceptance/a7 p2–p5 are obsolete.
- A8 phase 2 (D-A8-1): the runner wallet. `csr wallet status|send|sweep`, `GET /api/wallet`, `POST /api/wallet/send`; automatic sweep in `csr run` (`[payout] sweep_address`, `sweep_threshold_ckb`, `sweep_amount_ckb`; `lock_args` ignored); `runner_address` in `csr identity` and `/api/runner-cell`. Registration owned and paid by the runner wallet with the stake owner's signed consent: `csr register consent-message|verify-consent|create|remove`, `POST /api/registry/consent-message|create|remove`. Tips go into the runner wallet (`/api/earnings` reports `wallet`). Removed: `csr payout …`, `csr register prepare`, `/api/payout…`, `/api/registry/prepare-create`, `/api/tx/submit-signed`. `csr-dev sign-message`, `reclaim`, `deploy-contracts --reuse-unchanged`; `csr-dev attest` sends a devnet faucet of `--faucet-ckb` (default 200) CKB to the runner wallet.
- A7: dashboard page "Stake & payout" (`#/payout`) replaces the Float page, Overview card "Payout", setting `payout.lock_args`, stake of the CSR monitor in "My rank" (`node.stake` in `/api/network`); `spec/float-lock.md` → `spec/dual-lock.md`, job/monitor specs and testing runbook updated for the DAO stake and payout cell.
- A7 phase 3: registration with the DAO stake: `csr register prepare --stake 0x<tx>:<index>` (required; checks payout cell and stake, stake = `cell_deps[0]`, registry data v2), `csr register status` reports `stake {outpoint, status, capacity_shannons}`, `csr register attest --stake` sends the stake to `POST /v1/attest` and shows the monitor's `reason`; `POST /api/registry/prepare-create` takes `stake`; `POST /v1/attest` with `stake_invalid`/`stake_in_use` documented in `spec/ping-protocol.md` §5a and `spec/monitor-public-api.md`.
- A7 phase 2: payout cell replaces the float: `[payout] lock_args`, `csr payout status|prepare-create|prepare-withdraw`, `GET /api/payout`, `POST /api/payout/prepare-create|prepare-withdraw`; `csr float` and `/api/float…` removed. Deployments: `scripts.anyone_can_pay` (with `dep_type`) replaces `float_lock`; vendored `devtools/vendor/anyone_can_pay` (ckb-sdk 3.7.0, pinned in `SHA256SUMS`). `csr-dev`: `deploy-contracts` without the float, with ACP and `--keep-config`; new `dao-deposit`; `sign-tx` signs every secp256k1/ACP lock group of the key.
- A7 phase 1 (D-A7-1): Registry v2 (`payout_lock_hash`, `stake` = Nervos DAO deposit out point); `csr-registry` checks the stake deposit (errors 18–21, `MIN_STAKE` 10,000 CKB); `csr-job-lock` pays tips to the registered payout cell; `csr-float-lock` and its tests removed; `spec/registry.md` rewritten for v2.
- A6: dashboard "Network" tab becomes "CSR monitor" with a world map of the CSR network (`GET /v1/locations`, shared `worldmap.js`, 2° dots); Overview card "Ranking" and setting "Join ranking" renamed.
- A5: testnet registration: chain commands work on testnet with the embedded `deployments/testnet.json`, real testnet monitor defaults, and `csr register attest --out FILE` fetches and verifies the monitor attestation.
- A3c phase 3: race between two runners on one devnet node (loser → `Lost` on pool double-spend errors), dashboard Earnings & float page and Overview float card, `docs/testing.md`, README.
- A3c phase 2: keeper execution (`runner/src/keeper.rs`): runs persisted in SQLite (`job_runs`, `job_events`, `settlements`) with the full lifecycle, sandbox execution of on-chain service code, run transaction (runner key cell, job with trigger `since`, float + tip, recreation/refund, registry + monitor config deps, fee from the job), chained batches, settlement tracking (`Settled`/`Lost`/`Rejected`); host calls `chain_read` (7003) and `cells_query` (7004); `GET /api/jobs`, `GET /api/jobs/{id}`, `GET /api/earnings`; dashboard Jobs page.
- A3b phase 4: `csr register prepare|status`, `POST /api/registry/prepare-create`, `GET /api/registry`, dashboard Register button; devnet operator flow and testnet runbook in `docs/testing.md`.
- A3b phase 2: `csr-dev` (deploy-contracts, clock-update, attest, fund, sign-tx, owner-lock-args); `csr` accepts `network = "devnet"` + `[devnet]` in debug builds (R2 without peer rule); `csr identity --json`.
- A3a security fixes, phase 2: `csr-job-lock` run path requires the registered node's runner key cell (F2, error 15) and a live attestation by the monitor config cell dep (F5, errors 16/17); job tests and helpers updated (config dep in every run); F6–F8 documented; job cycles re-measured; downstream impact in `docs/decisions.md`.
- A3a security fixes, phase 1: `csr-registry` requires the runner key cell on creation/key change (F1, error 17); `csr-float-lock` runner path forbids type/data on the float output (F3, error 10) and any capacity loss (F4; `max_fee_shannons` reserved).
- A3a phase 4: `csr-job-type` (creation funding, run counts, Every update) and `csr-job-lock` (triggers via `since`, registered-float tip, anti-siphon, refund path) with 42 ckb-testtool tests; job, float and registry standards updated.
- A3a phases 1–3: contracts workspace (`contracts/`), molecule schemas, `scripts/build-contracts.sh`, ckb-testtool harness, `csr-float-lock`, `csr-dual-lock`, `csr-registry` (in-script secp256k1 attestation check), `spec/float-lock.md`, `spec/registry.md`, `spec/job-cell-standard.md`.
- A2 phase 5: services registry (SQLite), `csr service add-local|list|approve|revoke|enable|disable`, `GET /api/services`, `POST /api/services/{code_hash}/{approve|revoke|enable|disable}`, dashboard Services page. **Milestone A2 complete.**
- A2 phase 4: C (`hello-c`, vendored ckb-c-stdlib) and JavaScript (`hello-js` on the vendored ckb-js-vm) example services; `build-services.sh` builds C and verifies the JS artefacts.
- Add `GET /api/network` and the monitor public-API client with a 5-minute cache (A1+ phase 1).
- A1+ phase 2: dashboard Network page (`#/network`), Overview ranking card with rank and 30-day availability, `spec/monitor-public-api.md`.

## A1 phase 1
- Workspace, `csr version`, `csr config validate`, full config model and validation, example config, network defaults.

- Phase 2: node JSON-RPC client, R2 guard, `csr check` and `csr detect`.

## A1 phase 3
- `csr run`: service core with graceful shutdown, startup refusals, mainnet confirmation, key generation, SQLite state, file logging, R2 guard loop, resource monitor with hold conditions, and the read API (`/healthz`, `/api/status`, `/api/node`, `/api/resources`, `/api/resources/history`, `/api/logs`).

## A1 phase 4
- Dashboard sessions, login and CSRF protection; `csr set-password` (argon2id); `GET/PUT /api/settings` with deep merge, validation, atomic save with `.bak`, live log level; `GET /api/events` SSE.

## Phase 5
- Embedded dashboard (Overview, Node, Resources, Settings, Logs), CSP + nosniff headers.

## Phase 6
- Ping protocol v1 spec (`spec/ping-protocol.md`), binding/answer signatures and the inbound `POST /v1/challenge` responder with rate limit and replay protection.

## A1 phase 7
- Outbound check-in (`ping_mode` outbound/both): `/v1/checkin` → validated challenge → `/v1/answer`, every 10 min (2 s with fast tick), `last_check_ok_at` on acceptance.
- Rust mock monitor and ping-flow integration tests; README, open questions. **Milestone A1 complete.**
- A3b Phase 3: `csr runner-cell status`, `csr float prepare-*|status`, `csr tx submit`, matching HTTP routes and a dashboard Float page.

## 0.1.0
- First Phase 1 release: release profile, `scripts/package.sh` (tarball + SHA256SUMS), `config/csr.service`, `docs/install.md`, greyed-out runtime toggle on mainnet.
