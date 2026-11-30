# Pass 2: keys, identity and wallet

Commit `78a411b` (v0.7.0). Built and tested offline in scratch copies made with `git archive`. No existing file was changed.

## Findings

"PoC" means that the named part was executed. Steps that were only read in the code are marked **not executed** in the details.

| ID | Title | Severity | Location | Evidence | Confidence |
|---|---|---|---|---|---|
| P2-1 | Anyone can block the runner wallet with one 69 CKB cell | **High** | `runner/src/chain.rs:962-973`, `:987-990`, `:1013-1055`, `:1672-1684` | [PoC](poc/P2-1.md) (real node) | High |
| P2-2 | A password change does not affect the running server, and its next config save undoes the change | **Medium** | `runner/src/password.rs:70-74`, `runner/src/web/settings.rs:71-94`, `runner/src/registry.rs:272`, `runner/src/web/auth.rs:396` | [PoC](poc/P2-2.md) | High |
| P2-3 | Windows: a local user can prepare the data folder before installation and keep access to the keys, or choose them | **Medium** | `scripts/install.ps1:371-377`, `:479-480`, `:488-500`, `:672-674`, `runner/src/identity.rs:67-84` | [Test steps](poc/P2-3.md), **not executed** | Medium |
| P2-4 | Wallet sends leave no pending marker, so a later transaction can replace a payment reported as sent | **Low** | `runner/src/web/operator.rs:102-117`, `runner/src/main.rs:792-804`, `runner/src/wallet.rs:24-38`, `runner/src/chain.rs:1034-1046` | [PoC](poc/P2-4.md) (real node, CLI) | High (CLI), Medium (other paths) |
| P2-5 | Copies of the node's P2P key stay in memory after it is "erased" | **Low** | `runner/src/identity.rs:172-176`, `:268-273`, `:292-314`, `:378-383` | [PoC](poc/P2-5.md) (release profile) | High |
| P2-6 | The signature for `/v1/attest` never expires and does not cover the stake | **Low** | `runner/src/attest.rs:241-254`, `runner/src/ping/protocol.rs:41-43` | Code and spec | High (request), Low (effect on the monitor) |
| P2-7 | Windows: `set-password` shows the password while it is typed and looks for `stty` through `PATH` | **Low** | `runner/src/password.rs:37-53` | Code, **not executed** | Medium |
| P2-8 | The P2P key is also read when nothing is signed, which the security model rules out | Info | `runner/src/run.rs:355-356`, `runner/src/node/mod.rs:37-39`, `docs/security-model.md:10-13` | Code | High |
| P2-9 | A node-identity proof does not name the monitor it is for | Info | `runner/src/identity.rs:395-397`, `runner/src/ping/outbound.rs:204-235` | Code | High (message), Low (effect) |

## Result

- **I found no way for a remote attacker to read or steal the node key, service key or runner funds.** P2-1 blocks the
  wallet's funds but does not move them. P2-3 needs a local Windows account that acts before the first installation.
- **Fix P2-1 first.** The attacker needs no login, approved service or job. The victim's runner address is enough. The wallet
  commands do not use the mainnet lock, so **the same code handles the mainnet wallet**. I reproduced it only on a dev chain.
- **Tests:** the **40 existing unit tests** selected for these modules pass (release profile; filters: `identity`, `attest`,
  `consent`, `wallet`, `password`, `registry`, `renew` and `protocol`). I did not run the full test suite. The PoCs were
  extracted from their Markdown files and run on a clean export, except P2-3, which needs Windows.

**Severity.** P2-1 is High because a stranger can cheaply stop payments, and nothing in CSR can repair it. The same code serves
settlements and renewals, so it should also stop earnings (**not executed**). P2-2 is Medium: the attacker must already have the
old password or a session, but a password change is meant to lock that person out. P2-3 is Medium because of its precondition,
although its effect on keys is serious.

---

## Details

### P2-1: Anyone can block the runner wallet with one 69 CKB cell (High)

**Attacker and preconditions.** Anyone who can pay for a cell and knows the runner address. The address is public: it comes
from the service key and appears in the runner's transactions. No login or approved service is needed.

**Cause.** `plain_cells` (`chain.rs:962-969`) calls `get_cells` without `script_search_mode`. The node's default is **prefix**
(`ckb-jsonrpc-types` 1.2.1, `indexer.rs:56-57`, `#[default] Prefix`). The result therefore includes cells whose lock args are
the runner's 20 bytes **plus extra bytes**. A lock does not run when a cell is created, so anyone can create such a cell. The
sighash lock needs exactly 20 args bytes, so nobody can spend it, and CSR cannot either.

**Scenario** (steps 1 to 3 were executed on a private ckb 0.210.0 dev chain).
1. The attacker sends 69 CKB to the sighash lock with args `<runner args> ‖ 00 00 00 00 00 00 00 00`. The extra zero bytes
   put the cell **first** in the results of the node's `Indexer` module.
2. `wallet_capacity` counts these 69 CKB. The balance rose from 4,899.99998080 to 4,968.99998080 CKB.
3. `wallet_tx` always takes the first cell. A 100 CKB send that worked before the attack now fails with
   `TransactionFailedToVerify`. Trying again picks the same cell.
4. **Not executed:** sweep, register, update, refresh and remove use `wallet_tx` too. `run_context` (`:1672-1684`) also takes
   the first cell, so settlements should fail. Without a refresh the attestation expires, and the registration then earns
   nothing (`spec/registry.md` §7). One attacker could do this to many competing runners.

**The funds are not lost.** The key can still spend the real cells with another tool that selects cells by the exact lock. In
CSR itself, only a code fix helps.

**Why existing checks do not stop it.** The filter checks only for a type script and data. `parse_cell` (`:154-169`) reads the
lock, but nobody compares it with the runner lock. `sign_wallet_inputs` signs the first `group` inputs without checking that
they share a lock. `publish.rs:99-104` asks for `"exact"`, but only for the publisher's cells. Creating such a cell cannot be
prevented, so CSR must ignore it.

**Not verified.** The cell's place in the results of the SQL-based `RichIndexer`. An exact search fixes both.

**Fix.**
- Add `"script_search_mode": "exact"` to the `plain_cells` query. **Also** drop every returned cell whose lock is not exactly
  equal to the requested lock, so that a wrong node answer has no effect.
- Make `wallet_tx` and `build_run` refuse a wallet input with another lock before signing.
- Also use `exact` for the config and registry queries (`:1193-1229`). This is extra protection: I found no exploit there,
  because both type scripts require exactly 32 args bytes when a cell is created.
- Add a test with one real cell and one cell with longer args. Check the balance, the send inputs and the `run_context` cell.

### P2-2: A password change does not affect the running server and can be undone (Medium)

**Attacker and preconditions.** Someone who has the old dashboard password or a logged-in session. The operator runs
`csr set-password` while CSR is running and does not restart it. `docs/quickstart.md:86-87` and `:268-269` include the restart,
but the remote-access section (`docs/install.md:118-123`) and `README.md:98` do not. The command itself does not mention it.

**Scenario** (PoC with the real dashboard router).
1. `set_password` changes only the config file. The server compares logins with the copy in memory (`auth.rs:396`). After the
   change, the **old password still worked (200)** and the **new one was refused (401)**.
2. The old session changed the log level through `PUT /api/settings` (200). The server starts from its copy in memory and
   writes the **whole** config back (`settings.rs:71-81`), including the old hash.
3. The saved file then accepted the **old** password and not the new one. A later restart therefore loads the old password.

Step 3 needs no attacker: the operator's own settings change has the same effect. Approving or revoking a service in the
dashboard also saves the copy in memory (`web/routes.rs:144-147`, `registry.rs:272`; **not executed**). A logged-in attacker can
send funds and change the sweep address. A restart **before** any such save loads the new password and ends all sessions, which
are kept only in memory.

**Why existing checks do not stop it.** `config_write` is a lock inside one process, so it does not cover the CLI. The API
refuses changes to `password_hash`, but not an old value that comes from memory. `needs_restart` does not check the hash. No
code reads the file again, and no code ends sessions after a password change.

**Related, but not a bypass:** other CLI config changes can be overwritten in the same way. A CLI **revoke** still works, because
`jobs::allowlist` (`jobs.rs:268-285`) also needs the database status, which both processes share. For revokes during a running
batch, see P1-11.

**Fix.**
- Before each save, take a lock that works **between processes**, read the file again, and change only the requested fields.
  Use it in the CLI, `PUT /api/settings` and `registry::act`.
- Reload the hash when it changes and end all sessions. Until then, `set-password` must clearly say that a restart is needed
  **before** anything else is saved. Put this in all docs.
- Test: change the password through the CLI path while the router runs, save a setting, and check both passwords and the old session.

### P2-3: Windows: a local user can prepare the data folder before installation (Medium)

**Not executed:** I had no Windows machine. The result depends on `icacls` behaviour, so confirm it with the
[test steps](poc/P2-3.md) in a disposable VM.

**Attacker and preconditions.** A local user without administrator rights who acts **before the first installation**. By
default, normal users can create folders in `%ProgramData%`. The attack fails if `%ProgramData%\csr` already exists and the
user cannot change it.

**Scenario.**
1. The user creates `%ProgramData%\csr`, so they own it. They also give their account an explicit, inheritable full-control entry.
2. The installer accepts the folder (`New-Item -Force`, `install.ps1:479`). `/inheritance:r` removes **inherited** entries.
   `/grant:r` replaces explicit entries only **for the accounts it names**. The user's explicit entry on the folder should stay.
3. `Restrict-DataRoot` then runs `/reset` on everything **below** the folder (`:496`). Those files should inherit the user's
   entry. This includes `keys\service.key` (which is also the wallet key), `keys\storage.key` and the config.
4. Even without that entry, the user should still **own** the folder. An owner can normally change its permissions. The scripts
   never change the owner (no `/setowner` or `takeown`).

The user can also prepare files:
- **A `service.key` they know.** `load_or_create` (`identity.rs:67-84`) uses any valid existing key. On Windows it checks neither
  the owner nor the permissions. The user then knows the wallet key, even if their access is removed later.
- **A `csr-<network>.toml`.** The installer keeps it and changes only `rpc_url` (`:371-377`). It can contain their sweep
  address. If it has a password hash, the installer says "password already set" and does not ask for one (`:672-674`).
- **A `p2p_key_file` path in that config.** If it names an existing file, the installer, running as administrator, can give
  the service account read access to it (`:797-801`). `Set-Identity` may change the path first; I did not trace every case.

**Why existing checks do not stop it.** The permission steps assume that the folder is new or came from a trusted installation.
They do not check its owner or explicit entries. The message "readable only by Administrators and the CSR service accounts"
(`:499`) appears without reading the final permissions. P2P proofs check the key against the node, but service keys have no
such check.

**Fix.**
- Create the data root with its final owner and permissions **in one step**. If it already exists, check its owner, its
  permissions and whether it or its contents are links, **before** reading or writing anything in it.
- If the folder is not trusted, stop and explain. Do not repair it automatically and then use its contents: correcting the
  permissions does not make a **planted key** safe. A repair for existing installations must be a separate, explicit step that
  checks keys and config. It must not delete wallet keys.
- Set the owner to Administrators, replace **all** entries on the folder and below it, then read the permissions back. Stop if
  a step fails; today it only warns. On Windows, the runner should also refuse key files with an untrusted owner or permissions.
- Pass 7 should check links and races between the check and the use. That is the same weak point.

### P2-4: Wallet sends leave no pending marker (Low)

**Preconditions.** Two wallet transactions are sent before the first is committed, and they pick the same cell. The second must
pay enough to replace the first under the node's RBF (replace-by-fee) rule. This can happen in normal use. An attacker who can
send funds could use it to hide a payment, but could already take the funds.

**Scenario** (executed on a private ckb 0.210.0 dev chain with the CLI and the node's default fee settings).
1. A wallet with 40 cells of 200 CKB sends 100 CKB. CSR reports a transaction hash for payment A.
2. Before the next block, the same wallet sends 7,500 CKB. The indexer still lists the cell used by A, and CSR uses it again.
   Payment B has more inputs and therefore a higher fee.
3. The node replaces A. After 8 blocks, its status is `rejected`, with the reason `RBFRejected ... replaced by tx`. CSR
   does not report this anywhere.

With **one large cell**, the node refused both conflicting sends in an earlier run, and A was committed. The second transaction
must be much larger than the first. If the operator does not notice, a payment is missing; if they send it again without
checking, they may pay twice.

**Why existing checks do not stop it.** `wallet_tx` is a lock inside one process and ends when the request does. `busy()` knows
only submitted jobs, sweeps and refreshes (`operator.rs:44-68`, `wallet.rs:24-38`). Dashboard sends, registration create/update
and remove do not store a marker. CLI wallet commands check neither markers nor the daemon's lock. The automatic renewal checks
`busy_reason` **before** it takes the lock (`run.rs:288`, `:309`), and not again afterwards. The sweep checks only submitted
jobs, also before the lock (`run.rs:203-213`).

**Markers can also be lost after a successful send.** In `renew.rs:36-38`, a database error after the broadcast returns an error
without a marker. In `wallet.rs:161-162`, a failed write of `last_sweep.json` does the same for a sweep (**not executed**).
Replacement through these paths, or by a settlement, was not tested.

**Fix.** Use one wallet transaction journal for the CLI and the daemon, with a lock that works between processes. Choose the
cells and check the journal **inside** the lock. Store the transaction hash and inputs **before** the broadcast, and keep them
reserved until the transaction is committed or definitely rejected. An unclear send error must not release them. Show
replaced payments to the operator. Do not rely on the node's RBF rule to prevent double use.

### P2-5: Copies of the P2P key stay in memory after it is "erased" (Low)

**Attacker and preconditions.** Someone who can read the memory of the CSR process, or a memory dump of it, but **not the key
file**. An attacker who already runs as the service account can simply read the file. This is why the severity is Low. On Linux,
the service unit sets `LimitCORE=0`. I did not check Windows crash dumps, swap or hibernation.

**Scenario** (PoC, release profile, random test key).
1. `secp256k1::SecretKey` is `Copy`. The key passes by value through `SecretKey::from_slice`, the `map` closure, `P2pKey` and
   several `Result`s (`identity.rs:268-273`, `:310`, `:330`, `:378`).
2. `Drop` erases only the last copy. `raw` and the file buffer are erased, but the copies between them are not.
3. After the start-up read, the scan found **two** full copies of the key in memory. After one proof was signed, it found
   **one**. Before the first read there were none. While the key was loaded, the control found it.

CSR's code ran deeper in the stack in this test, so that the scan did not overwrite old stack data. **Without this, the scan
found no copies.** Later calls can therefore overwrite them, but nothing guarantees it. I did not measure how long they
last in the running service. `docs/security-model.md:11-13` says that the key is "erased from memory immediately".

**Why existing checks do not stop it.** `non_secure_erase`, `fill(0)` and `black_box` act on one memory location. They do not
reach copies made by moves or by the compiler. The acceptance tests check behaviour and status, not process memory.

**Fix.**
- Keep the bytes in one fixed, erasable buffer and pass it by reference. Keep signing in one small function and create the
  `SecretKey` there as late as possible. This **reduces** copies, but Rust and the compiler cannot guarantee that none exist.
- For stronger protection, sign in a short-lived helper process that exits after each proof, with core dumps disabled. The
  helper needs its own review, because it would be a new privileged interface.
- Until then, change the docs to "erased as far as possible". Use the PoC as a regression check on the release build.

### P2-6: The signature for `/v1/attest` never expires and does not cover the stake (Low)

**Attacker and preconditions.** Someone who has one valid binding signature from a runner. Each monitor the runner contacts
receives one. The inbound listener itself does not use TLS, so without a TLS proxy anyone who can read that traffic also gets
one. A stranger cannot simply request it: the runner answers only challenges signed by a configured monitor.

**Scenario.** The binding message contains only `peer_id`, `service_pubkey` and `network`. The attest request adds `stake`, but
no signature covers it. It also has no time or nonce. Anyone with the signature can build new, valid-looking requests at any
time, with **any stake**. The possible effects are unwanted attestations and use of the runner's rate limit. The monitor's code
is not in this repository, so **whether it accepts these requests or limits them per runner is not verified**.

Check-ins already have this protection. `spec/ping-protocol.md:100-103` adds a signed `ts`, "so a copied binding cannot be
replayed to burn the runner's check-in slots". `/v1/attest` has no equivalent.

**Why existing checks do not stop it.** The runner checks the stake in the **reply** (`attest.rs:113-128`), but that does not
affect someone else's request. The contracts do prevent the serious outcome: creating a registration also needs the runner's
wallet input (rule 6) and the stake owner's consent. **I found no way to take over an identity or a registration.**

**Fix.** Add a new message, such as `CSR-ATTEST-REQUEST-v1`, signed by the service key. It should cover the peer ID, service
key, network, stake, registry type hash, monitor identity, `ts` and a nonce. The monitor should allow a short time window and
accept each request once. Change the runner, monitor and spec together, and set an end date for the old format.

### P2-7: Windows: `set-password` shows the password and looks for `stty` through `PATH` (Low)

**Not executed:** this comes from the code, and I had no Windows machine.

**Attacker and preconditions.** For the first part: someone who can see the screen, a recording or the console's text. For the
second part: someone who can place `stty.exe` in a folder that is searched when an administrator runs the command.

**Scenario.** `prompt` hides typing only by running `stty -echo` and ignores every error. A standard Windows installation has no
`stty`, so the console keeps its normal setting and **shows the password**. The installer asks for the password securely and
sends it through `--password-stdin`, so it is not affected. If that step is skipped, however, it tells the administrator to run
the affected command (`install.ps1:679`).

`Command::new("stty")` has no full path. If an attacker can write to a searched folder, their `stty.exe` runs with the
administrator's rights. I did not check the exact search order or any real `PATH`. On Linux, the documented `sudo -u csr` command
normally uses sudo's `secure_path`, but this depends on the local sudo settings.

**Why existing checks do not stop it.** There is no Windows-specific code or full path. Errors from `stty` are ignored, so the
command asks for the password even when hiding it failed.

**Fix.** Use the operating system's terminal functions directly: `SetConsoleMode` on Windows and `tcsetattr` on Unix. A
maintained password-prompt library is also suitable. Restore the terminal after errors. If hiding fails, **stop** and point to
`--password-stdin`. Do not start another program. Also erase the password strings after use.

### P2-8: The P2P key is also read when nothing is signed (Info)

The security model says the key is "read only while CSR signs the node-identity proof". The code also reads it in two other cases:
- **At every start**, to derive the peer ID (`run.rs:356`), even when `ranking.join = false` and no proof will be sent. The
  comment there says so, and the security model mentions a peer ID "stored at start-up", but not this extra read.
- **On every `csr check`** (`node/mod.rs:38-39`), which signs nothing. The Windows installer also uses this check.

**Why it is only Info.** The configured key file is meant to be readable by CSR, and no key is returned, logged or kept on
purpose. Still, these reads can leave copies in memory (P2-5) and do not match the stated rule.

**Fix.** Either update the security model and the comments in `identity.rs`, or delay the first read until a proof is due. The
second option needs a new state for "configured, not checked yet". `csr check` could then read the key only with an explicit option.

### P2-9: A node-identity proof does not name its monitor (Info)

The signed message contains the peer ID, service key, network and time, but **not the monitor**. CSR sends the same proof to every
configured monitor. One of them can forward it to another monitor while that monitor still accepts its time.

**Why it is only Info.** The forwarded proof is true and cannot link the node to another service key, because both keys sign the
same message. It also expires, if the monitor checks the time as the spec requires. That check is **not verified**, because the
monitor's code is not here. A monitor could still learn of a runner that did not contact it. I found no effect on ranking.

**Fix.** In the next message version, include the monitor's public key and, if possible, a nonce from that monitor. Sign a
separate proof for each monitor.

---

## Checked, with no finding

| Question | Result |
|---|---|
| Randomness | Service and storage keys, session IDs, CSRF tokens and password salts use the operating system's random source (`OsRng`). Service keys are checked for validity. ECDSA signing uses libsecp256k1's deterministic nonces. |
| Overwriting or following files when creating keys | `create_new` refuses existing files and links. A damaged key file stops startup and is not replaced. |
| Unix modes | `umask(0o077)` is set before anything is written. `keys/` is 0700 and new keys are 0600. If an existing key file is too open, CSR restricts it. It ignores an error from that step, but the 0700 folder still protects the file. |
| Keys in logs, errors, API or temporary files | I found no key output. Error messages contain paths and file modes, but no key content. `Debug` for `P2pKey` prints only the peer ID. `GET /api/settings` removes the password hash. Service output is covered by P1-17. |
| Claiming another node's identity | A proof needs the P2P key, and that key must match both the stored peer ID and the node's reported ID. A binding **without** this proof is only a claim, as `spec/ping-protocol.md` §5b says. Faking the node's RPC answers belongs to pass 8. |
| Reuse between message types | Pings, check-ins, bindings, proofs, service signatures and consents use different prefixes. Transactions and attestations use CKB's blake2b hash, not SHA-256. Service signatures also include the service ID. I found no way to use one as another. |
| P2P key and the CKB network handshake | CSR signs only a message that starts with `CSR-NODE-IDENTITY-v1`. I found no way for outside input to replace this prefix. I did not check the handshake code of the node's network library. |
| Reuse between networks | Testnet and mainnet use different key folders. Bindings, check-ins, answers, proofs, attestations and consents name the network. Challenges do not, but the answers do. |
| Attestation checks | The runner checks the peer, service key, network, stake, registry, expiry and monitor signature. `register_create` also checks the signature for attestations from a file or the API. Expiry limits: see below. |
| A monitor that issues very short attestations | Each refresh must have a later expiry than the last, but can be just 1 ms later. This could cause about one renewal every 30 minutes. CSR calculates each fee from the transaction size, so the cost is small. I found no useful way to drain the wallet. |
| Very long attestations | `register_refresh` does not check the 8-day limit itself, but the contract does (error 24). The result is a failed renewal, not a longer registration. |
| Stake consent | The runner checks the text, the recovered signer and the stake owner. The contract checks them again. Reuse without an expiry is covered by P6-6. |
| Wallet amounts | Amount parsing uses checked arithmetic, and the minimum for each lock is enforced. Sweep amounts have limits in the config. The remaining fee and change arithmetic belongs to pass 5. |
| Password hash and comparison | Argon2id with a random salt. The `argon2` crate does the comparison, and the CSRF comparison is constant-time for values of equal length. Session IDs are random 256-bit values, so I found no practical timing attack on the session lookup. |
| Service approval in `registry.rs` | Adding or updating a manifest does not approve a new service ID. The code and data hashes are checked against that ID. A job needs approval in both the config and the database. |

## Note for pass 3 (confirmed, not counted here)

**Parallel logins bypass the login limit.** `login` checks the limit (`auth.rs:388`) **before** it waits for one of the two
Argon2 slots, and records a failure only **after** the password check (`:407`). All requests that arrive together pass the limit
first. In the [PoC](poc/P2-2.md), **80 of 80** parallel wrong passwords were checked. The limits are 5 per client and 50 in total.

This belongs to pass 3 (brute force), where it should get its own ID and severity. Fix: reserve an attempt **before** the
wait, and limit the number of waiting requests. An attempt must not become free again when the client disconnects.

## How this was tested

- **Files read in full:** `identity.rs`, `attest.rs`, `consent.rs`, `wallet.rs`, `password.rs`, `registry.rs`, `renew.rs`. I also
  read `app.rs`, `network.rs`, `ping/protocol.rs`, `ping/inbound.rs`, `ping/outbound.rs`, `web/auth.rs`, `web/operator.rs`,
  `web/settings.rs`, the ping and monitor specs, and the security model. Of `chain.rs`, `main.rs`, `run.rs`, `config.rs`,
  `keeper.rs`, `host.rs`, `publish.rs`, `spec/registry.md` and the install scripts, I read the parts that use keys, identity,
  the wallet or file permissions.
- **P2-1 and P2-4** used a private ckb 0.210.0 dev chain on `127.0.0.1`, on ports 39114 and 39115. It had no bootnodes and no
  outbound peers. During the first run, `get_peers` returned an empty list. I first tried to run it in a separate network
  namespace, but this machine does not allow that, so the isolation came **only from the node's settings**. Other programs were
  already listening on 8114, 8115, 8130 and 8140. I did not connect to them.
- **I never started `csr run`**, because it checks GitHub for updates. P2-2 uses the dashboard router directly. Cargo ran with
  `--offline`.
- **Build profiles:** P2-1 and P2-4 need a debug build, because release builds do not allow `devnet`. The P2-2 file was run in
  debug and release profiles, and P2-5 in release only. The first P2-5 scanner crashed on stack guard pages. Its replacement
  has a control that shows it can find a loaded key.
- My builds reached the disk quota once. To free space, I deleted only files that I had created in this session's scratch folder.
- `git status` shows only `AGENTS.md` and `review/` as untracked, as before the review. `git diff` is empty.

## Suggested order of fixes

1. **P2-1:** use exact search **and** compare the full lock. This is a small change. Release it before relying on the mainnet wallet.
2. **P2-2** and the **pass 3 login note:** both weaken the dashboard password, which protects sending funds.
3. **P2-3:** confirm it in a Windows VM, and fix it together with the pass 7 installer review.
4. **P2-4:** add the shared wallet journal. The pass 5 review of settlement should use the same design.
5. **P2-7, P2-5 and P2-8:** fix the password prompt, limit key copies and correct the security model.
6. **P2-6 and P2-9:** plan one protocol update together with the monitor.

## Not reviewed, and why

- **Windows behaviour:** there was no Windows machine. P2-3 and P2-7 were not executed. Real permissions, service accounts,
  crash dumps and the order in which Windows searches for programs were not checked.
- **The monitor:** its code is not in this repository. Its replay protection, time limits, rate limits and key protection are
  therefore not verified (P2-6, P2-9).
- **Cryptographic libraries:** I did not review the code of libsecp256k1, the `argon2` crate, `zeroize` or the operating
  system's random source. Side channels and hardware attacks were not tested.
- **A complete running service:** there was no synced and registered runner. Sweep, settlement, renewal and registration were
  not tested with P2-1. Their parts in P2-4, and the lifetime of key copies in the service (P2-5), were not tested either.
- **The SQL-based `RichIndexer`, other ckb versions, testnet and mainnet:** not tested. No outside host or real node was contacted.
- **Swap, hibernation, backups and crash dumps:** they depend on the machine and were not checked.
- **Other passes:** the rest of the dashboard (3), ping and monitor input, including reply size limits (4), fees and
  settlement (5), contracts (6), installers and updates (7) and fake node answers (8). `review/tools/` belongs to pass 9 and was
  not used here.

## Confidence per finding

Confidence is about whether the issue exists, not how likely an attack is.

| Confidence | Findings | Reason |
|---|---|---|
| High | P2-1, P2-2, P2-5 | The main defect was reproduced. For effects marked "not executed", confidence is **medium**. |
| High / Medium | P2-4 | Replacement was reproduced with the CLI. The dashboard and background paths were only read. |
| High | P2-8 | Follows directly from the code. |
| High / Low | P2-6, P2-9 | The signed messages are clear from the code. Any effect depends on the monitor's code, which I could not check. |
| Medium | P2-3, P2-7 | The code path is clear, but the effect depends on Windows behaviour that I did not test. |
