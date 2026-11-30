# Pass 8: full-node checks

Commit `78a411b` (v0.7.0). Built and tested offline in a scratch copy made with `git archive`. No existing file was changed.

## Findings

"PoC" means that the named part was executed against loopback mock nodes. No real CKB node was used. Steps that were only read
in the code are marked **not executed** in the details.

| ID | Title | Severity | Location | Evidence | Confidence |
|---|---|---|---|---|---|
| P8-1 | A process on the node's RPC port can make CSR sign away the wallet as a fee | **Medium** | `runner/src/chain.rs:154-170`, `:1013-1088`, `runner/src/run.rs:136-228`, `runner/src/config.rs:473-481` | [PoC](poc/P8-1.md) (signed transaction) | High (signing), Medium (full attack) |
| P8-2 | A node whose tip is a year old counts as Synced | **Medium** | `runner/src/node/r2.rs:35-36`, `:141`, `:179-181`, `:211-241` | [PoC](poc/P8-2.md) (decision) | High (decision), Medium (real node) |
| P8-3 | Seven fixed answers pass as a full node; only the chain's name is checked | **Low** | `runner/src/node/r2.rs:110-168`, `:197-210`, `runner/src/node/mod.rs:153-197`, `runner/src/chain.rs:869-879` | [PoC](poc/P8-3.md) | High (local check), Low (effect on the monitor) |
| P8-4 | The consumed-cell watch deletes secrets whatever the node's chain or sync state | **Low** | `runner/src/run.rs:232-267`, `:699-714`, `runner/src/chain.rs:2084-2110` | [PoC](poc/P8-4.md) (deletion) | High (missing check), Medium (attack) |
| P8-5 | A syncing node turns waiting jobs into Lost for good | **Low** | `runner/src/keeper.rs:42-44`, `:198-254`, `:291-304`, `:321-347`, `:847-856`, `runner/src/run.rs:607-618` | [PoC](poc/P8-5.md) (change to Lost) | High |
| P8-6 | After an RPC URL change, the old node's state covers the new node's data until a restart | **Low** | `runner/src/web/settings.rs:87-94`, `runner/src/run.rs:344`, `:451`, `runner/src/catalog.rs:410`, `:432-437`, `runner/src/ping/inbound.rs:91-133` | [PoC](poc/P8-6.md) | High |
| P8-7 | A slow node keeps its old Synced state during a poll; the keeper can also use an old hold result | **Low** | `runner/src/node/rpc.rs:6`, `runner/src/run.rs:451-472`, `:569`, `:607-618` | [PoC](poc/P8-7.md) (slow poll) | High (poll), Medium (hold) |
| P8-8 | RPC answers have no size limit | **Low** | `runner/src/node/rpc.rs:53-85` | [PoC](poc/P8-8.md) (memory) | High (memory), Medium (restart) |
| P8-9 | Ranking and attestation requests do not need a synced node locally | Info | `runner/src/ping/inbound.rs:91-162`, `runner/src/ping/outbound.rs:62-125`, `runner/src/attest.rs:220-265` | Code, spec | High (code), Low (effect) |

## Result

- **A light client's own RPC does not pass, but a proxy or a fake RPC does.** If `sync_state` or `get_blockchain_info` is
  missing, CSR refuses to start, or reports Degraded if it already had contact. A program that adds these two answers passes.
  **A proxy to another full node also passes.** CSR reads no old blocks, so it would not notice a pruned node either.
- **Remote RPC URLs are refused,** but loopback does not prove who answers. A local tunnel also has a loopback address.
- **Registration and renewal run a new R2 check** on the RPC client they use. It has the gaps in P8-2 and P8-3. The contract
  needs the monitor's attestation, so **a fake RPC alone cannot register a node**. I could not review the monitor's checks.
- **Fix P8-1 and P8-2 first.** P8-1 has a strong fix that does not need to trust the RPC: check each input's capacity against
  the hash of the transaction that created it. P8-2 needs a limit on the age of the tip.
- **An R2 check cannot fix P8-1,** because the same fake RPC can report Synced. It would not fully fix P8-4 either.
- **Tests:** all **8 PoC tests** pass. I extracted each one from its Markdown file and ran it. For a PoC, **a pass means that
  the problem exists**. The **29 existing unit tests** selected with `node::`, `resources::` and `config::tests` also pass. I
  did not run the full test suite.

**Severity.** P8-1 is Medium, not High, although it can cost almost the whole wallet. A local attacker must first get the RPC
port, which normally means waiting until the node is down, and CSR must then make a wallet transaction. P8-2 is Medium because
it needs no fake RPC and affects every check that relies on Synced. It is not High because the real chain and the monitor still
limit the damage. P8-3 is Low because the docs call the local check no remote proof. P8-4 needs a false RPC answer. P8-5 to
P8-8 need a rebuilt node, a settings change, a slow node or a local attacker, and I found no loss of keys or funds from them.

---

## Details

### P8-1: A process on the node's RPC port can make CSR sign away the wallet as a fee (Medium)

**Attacker and preconditions.** A local unprivileged user who can answer on the RPC port CSR uses:
- **While the node is down:** port 8114 is not privileged. During a crash, an update or a late start, any user can open it.
  While a listener had `127.0.0.1:<port>` open on the test machine, a second listener on that address or on `0.0.0.0` failed.
- **While the node runs, only with `localhost` in the URL:** a listener on `[::1]:<port>` did work beside the one on
  `127.0.0.1`. CSR accepts `localhost`, so the system's name lookup decides which one it reaches. **Not verified:** this
  machine resolves `localhost` only to 127.0.0.1. The default URL uses `127.0.0.1` and is not affected.
- **During installation (not executed):** both installers try port 8114 first and use the first RPC per network that reports
  the right chain name. If the real node uses another port, a fake RPC on 8114 is chosen (`install.sh:46`, `:154-179`,
  `install.ps1:243-284`). Passing the real URL with `-Rpc` avoids this on Windows.

CSR must also make a wallet transaction, such as a dashboard send or a sweep. A sweep is automatic once a sweep address is set
(there is none by default). The attacker also needs a wallet cell that holds much more than the transaction needs.

**Cause.** `parse_cell` takes the capacity from the indexer's answer, and `wallet_tx` uses it to calculate the change. Nothing
checks it against the transaction that created the cell. CKB's standard lock signs the input's out point, but **not its
capacity**. If the RPC reports too little, the change is too small. On the real chain, the difference becomes the fee.

**Scenario.** The PoC covers steps 2 to 4 with placeholder chain data. Steps 1 and 5 were **not executed**.
1. The attacker takes the port and answers with public chain data, including the wallet's real out point.
2. The wallet cell holds 100,000 CKB, but the RPC claims **1,600 CKB**. This is above the default sweep threshold of 1,500.
3. `Sweeper::step` starts a normal sweep. It has no R2 check: in the PoC, the stored state is still **Unknown**. The same fake
   RPC would also get Synced.
4. CSR signs the transaction and gives it to the RPC. The outputs total 1,599 CKB. CSR expects a fee of 1,920 shannons, but
   from the real capacity the fee is **98,400 CKB**.
5. The attacker sends the transaction through a real node. The miner gets the fee, so the attacker gains only if they mine the
   block. The operator loses the CKB either way. **Not verified:** whether any node policy rejects such a high fee.

The example wallet is large to make the effect clear. With a smaller wallet, the loss is the hidden part of its inputs.

**Why existing checks do not stop it.** The loopback rule limits the address, not the process. `connect_with` checks only the
chain's name. `first_contact` runs only until the first successful contact. The P2P key check protects the identity proof, not
the wallet, and the node ID is public, so a fake RPC can report the right one. The fee looks normal because it is calculated
from the false capacity. Only an honest node could notice the difference, and here the attacker chooses the node.

**Fix.**
1. Before signing, call `get_transaction` for **every** input. Rebuild the raw transaction **locally**, check that its hash is
   the `tx_hash` in the out point, and take the capacity, lock, type and data from that output. A fake RPC cannot forge this.
   Do not use a hash that the RPC returns. Apply this to wallet, registry and job inputs, and to `csr service publish`, which
   signs with the publisher's key. Pass 5 should check each of these paths; the PoC covers only the wallet.
2. Also set an absolute fee limit on the **verified** capacities. A limit on the reported capacities would not help.
3. Accept only `127.0.0.1` and `[::1]`, or connect `localhost` to a fixed address. Document that the node should open its RPC
   port before untrusted users can, for example with systemd socket activation **if** the node supports it (not verified).
4. In the installers, prefer the RPC address from the `ckb.toml` next to the selected key, and ask if several RPCs answer.

### P8-2: A node whose tip is a year old counts as Synced (Medium)

**Attacker and preconditions.** No fake RPC is needed. The node must be stuck or cut off, for example because its peers hide
new blocks, or because it follows a dead fork after a missed upgrade. It must also report `ibd = false`, no better known block,
at least one outbound peer, and an up-to-date indexer. **Not verified:** which real failures give all these answers, and
whether `ibd` can become true again without a restart. The node's source code was not available offline.

**Cause.** R2 compares the node only with itself. `fetch_snapshot` reads the tip's timestamp, but `evaluate` never uses it.
`best_known.saturating_sub(tip)` also turns a `best_known` **below** the tip into a lag of 0.

**Scenario** (PoC, decision only). A mock node reports a one-year-old tip, no IBD and one outbound peer. The result is
**Synced, with no reasons**. This is also the result with `best_known = 0`, and with a tip at height 0.

**Effect.** The job runtime, catalog, registration and renewal checks all pass, and ping answers say `r2_state = "Synced"`.
Jobs can run on old data. Their services can change local storage and use signatures even if the settlement later fails. A
settlement still has to be valid on the real chain. A monitor that follows `spec/ping-protocol.md` §4 does not count a tip below
the challenge height as in sync. On a fork, the block hash at that height can also differ. I could not check its code.

**Why existing checks do not stop it.** IBD and `best_known` come from the same node, and the peer check only counts outbound
connections. The indexer is compared with the same old tip. `LAG_LIMIT` limits only the lag that the node itself knows about.

**Fix.**
1. On testnet and mainnet, require a timestamp, and report Syncing or Degraded if the tip is too old. Choose the limit from
   real block times, for example 10 to 15 minutes, and require several failed polls in a row to avoid short pauses. Also
   refuse timestamps that are too far in the future. Show a clear reason, because a wrong local clock has the same effect.
2. Treat a `best_known` far below the tip as a wrong answer. First check on a real node how far below it can normally be.
3. Optionally compare the tip with a signed height from the monitor, but **only to block Synced, never to grant it**.
   Otherwise, a malicious monitor could turn the check off. This needs a protocol change.
4. Add tests for old, missing and future timestamps, and for `best_known < tip`. The last case currently expects Synced
   (`r2.rs:353-356`). A tip age limit does not stop a fake RPC, which can invent a new timestamp.

### P8-3: Seven fixed answers pass as a full node; only the chain's name is checked (Low)

**Attacker and preconditions.** An operator who wants CSR to accept something other than a local full node, or a process on the
RPC port as in P8-1. A private chain with the same name is also enough, if it meets the other R2 rules.

**Cause.** R2 makes six calls, and the poll adds `tx_pool_info`, which does not affect the state. None of them needs a block
body, an old block or a script check. `expected_chain` compares only the **name**, such as `ckb_testnet`. Neither
`first_contact` nor `connect_with` checks the genesis hash. The node's version can be any text, and even a missing one does not
affect R2. `node_type = "neuron"` is only a label.

**Scenario** (PoC). A mock without any chain data gives seven fixed answers. The result is Synced, node type `ckb`, and
`first_contact = Ok(true)`. A light client with a small adapter, or a tunnel to a remote full node, could give the same answers
(**not executed**).

| Setup | Result |
|---|---|
| Light client without the two full-node methods | Refused (existing test) |
| Light client with an adapter that adds them | Can pass (from the code; the PoC shows that fixed answers are enough) |
| Loopback proxy or tunnel to a full node | Can pass; no check notices it (from the code) |
| Pruned node | CSR never asks for old blocks, so it would not notice. **Not verified:** whether a CKB node can run this way |
| Other chain with a different name | Refused at first contact; Degraded later (existing test for Degraded) |
| Other chain with the same name | Can pass; the genesis hash is not checked (from the code) |

**Why this is Low.** An operator controls their machine and can change CSR, so **no local check can prove a full node to
others**. `docs/architecture.md` says that the monitor's daily P2P check is the remote proof, and that nobody can prove from
outside that a node verified scripts. The missing genesis check is still a real gap that can catch honest mistakes. The
monitor decides what this means for ranking, and I could not check its code.

**Fix.**
1. Build in the genesis hashes of testnet and mainnet. Compare them with `get_block_hash(0)` at each connection and after each
   outage, and mark a different hash as Degraded. This finds mistakes, but a fake RPC can copy the hash.
2. Optionally read a few random old blocks and check their hashes and transaction roots locally. This can reveal missing
   data, but **a proxy can still pass**, so do not call it proof.
3. In the docs, say that R2 protects an honest operator and does not prove a full node. Base ranking on the monitor's P2P
   check and the node-identity proof, not on `r2_state`.

### P8-4: The consumed-cell watch deletes secrets whatever the node's chain or sync state (Low)

**Attacker and preconditions.** The RPC must give a false answer, for example as in P8-1. At least one service must have a
`delete_on_consume` rule. The attacker does not need to know its out point, because CSR sends it in the request.

**Cause.** The watch task creates its own client and needs only a new tip number. It does not check the R2 state, the chain's
name or the result of `first_contact`. The answer `dead` is enough for `cell_consumed`. The deletion is final.

**Scenario** (PoC with the real `watch_consumed`). The RPC reports `ckb` on a testnet runner and is in initial block download.
R2 correctly says **Degraded**. The RPC then answers `dead` for the watched cell, and the entry marked secret **is deleted**.
In `csr run`, the watch also runs with the service runtime off (`run.rs:683-684`).

**Why existing checks do not stop it.** RPC errors and live cells keep the rule, but `dead` needs no second source. For
`unknown`, CSR also asks for the creating transaction, but the same RPC answers. `first_contact` stops a wrong chain at startup,
but not after the first contact. An honest node on another chain does not know the transaction, so the rule stays. I found no
case where an honest node in initial sync wrongly reports a spend. P1-13 covers reorgs, and P1-12 covers repeated requests.

**Fix.** Delete only if the same client has just passed the R2 and genesis checks. Wait for enough confirmations (P1-13), and
check again before deleting. Find the spending transaction, check its hash **locally**, and make sure that it has the watched
out point as an input. Also check that its block is on the chain. This makes a lie harder, but without verified block headers,
a fake RPC can still invent a block. Delayed deletion with a warning would give the operator time to react, but the secret
then stays on disk longer. Decide which matters more.

### P8-5: A syncing node turns waiting jobs into Lost for good (Low)

**Attacker and preconditions.** None. The runtime is on, and a run is waiting (for example `Paused`) when the node's database is
rebuilt or restored from an old copy. The node's chain does not include the job cell yet. CSR must be connected to the node,
and the node must answer the keeper's calls with an indexer close to its own low tip.

**Cause.** While R2 is not Synced, the runtime state is `paused`, not `off`. The keeper loop therefore still calls `tick` with
`runtime_on = true`. The hold is checked only **after** `watch`, `store` and `reconcile` have written to the database. To
`reconcile`, a full list without the job cell means that the cell was spent. `wait_indexer` only compares the indexer with the
same low tip, so it does not notice the sync.

**Scenario** (PoC with the real `tick`). R2 is **Syncing** at block 10 of 20,000,000, and the runtime is `paused`. The node
returns an empty but complete cell list. The waiting run changes from `Paused` to **`Lost`**, with the false note "the job cell
was spent by someone else". **Not executed:** when the cell is back, `queue` skips it because `Lost` is in `BLOCKING`. The
runner does not try the job again while that row exists. Old runs are removed after 30 days (`run.rs:548-554`).

**Effect.** The runner misses the job and its tip, and its history is wrong. Other runners are not affected.

**Why existing checks do not stop it.** The hold stops new runs, but not these database changes. `complete` only says that
all pages were read, not that the node is synced. The chain's name is correct, so it does not help.

**Fix.** Unless R2 is **currently Synced**, do not call `watch`, `store` or `reconcile`. Keep following submitted
transactions, but do not make final decisions from missing data. Keep CPU, RAM and disk holds separate, because the chain data
is still usable then. Mark a run as Lost only after finding the spending transaction, or let a run continue if its cell is
live again. Test a full list during IBD, followed by the cell's return.

### P8-6: After an RPC URL change, the old node's state covers the new node's data until a restart (Low)

**Attacker and preconditions.** Someone with access to the settings changes `node.rpc_url` to another loopback RPC and does not
restart CSR. This can be an honest mistake. Settings changes need a password (D25 B), and pass 3 covers session attacks.

**Cause.** `settings::put` makes the whole new config live at once and only returns `restart_required`. The R2 task keeps its
startup client, but other code reads the **new** URL. The catalog, ping answers, dashboard chain actions, sweeps and the
consumed-cell watch all do this. An existing keeper keeps the old client, but one created later uses the new URL.

**Scenario** (PoC, with the config changed directly in memory). Node A is Synced. Node B is on another chain and in IBD, so its
own state is **Degraded**. After the change to B:
- `restart_required` is true, but the next guard poll still asks A and reports **Synced**.
- The catalog scan succeeds, and **all its calls go to B**. An empty list can mark catalog entries as removed
  (effect **not executed**).
- The signed ping answer has `r2_state = "Synced"` and the tip from A, but **the block hash from B**. An honest monitor should
  reject a wrong hash, so this can lower availability. It does not let A's operator pass a correct hash check with B's data.

**Why existing checks do not stop it.** The new URL must also be loopback, but nothing links a state to its RPC client.
`Chain::connect` checks the chain's name, but the catalog scan and the ping answer do not use it. Registration and renewal are
**not** affected in this way, because `register_create` and `register_refresh` run a new R2 check on their own client.

**Fix.** Keep the running URL and network separate from saved settings until a restart, and use **one shared client** for all
tasks. If changes should apply at once, first set the state to Unknown, replace all clients together, and repeat
`first_contact`. Store a client or version number with each `Polled` result, and refuse a result from another client. Do the
same for other settings that need a restart. P3-5 has the same cause for the dashboard address.

### P8-7: A slow node keeps its old Synced state during a poll; the keeper can also use an old hold result (Low)

**Attacker and preconditions.** A slow node, for example under heavy disk load, or a slow RPC on the node's port. No fake
answers are needed.

**Cause.** The 5 s timeout applies to each request, not to the whole poll. Seven requests one after another can take almost
35 s, plus up to about 10 s until the poll starts. The shared state changes only when the poll ends, and has no timestamp or
maximum age. Separately, the keeper loop reads R2 and the resources **before** it waits for `wallet_tx`. A wallet action, such
as a registration, can hold that lock during RPC or monitor calls. `tick` then uses the old hold result. It does not check
again before `execute`.

**Scenario** (PoC for the poll). The stored state is Synced. The node is then 5,000 blocks behind and needs 4 s for each answer.
The gates still read **Synced after 9, 18 and 27 s**. Only after **28 s** does the poll return Syncing. **Not executed:** the
wait for the wallet lock.

**Effect.** New work can start while the node is behind or overloaded. This weakens the "node always wins" rule, but only for a
limited time in the poll case. A failed request ends the early part of the poll, so a node that is fully offline is noticed
sooner. D4 A lets runs that have started continue, and that is not the problem here.

**Why existing checks do not stop it.** `MissedTickBehavior::Delay` prevents a burst of polls, but does not expire the old
state. The timeout limits one request only. `hold_reason` itself works correctly, but gets old values.

The docs also differ from the code. `README.md:68` and `docs/architecture.md` say that R2 is read once per block, but the guard
uses a 10 s timer. The keeper starts its work once per new tip and uses the last stored state.

**Fix.** Limit the **whole** poll, for example to 8 s. On timeout, set the state to Unreachable. Store the poll's **start**
time, and refuse Synced results older than about 20 s in one shared function. Read R2 and the resources again after getting
the wallet lock, and once more just before `execute`. Treat missing resource data as a hold. Correct the two docs.

### P8-8: RPC answers have no size limit (Low)

**Attacker and preconditions.** A process on the RPC port (see P8-1), or a faulty proxy. It must send a large answer within 5 s,
which is easy over loopback.

**Cause.** `RpcClient::call` reads the whole body with `resp.json()` before it checks anything. Neither the `Content-Length`
nor the received bytes are limited. `result` is then **cloned**, so a large string is in memory several times.

**Scenario** (PoC). One valid **400 MiB** answer is accepted after about 3.4 s. The test process had used at most 8 MiB before.
Its peak is now **812 MiB**. The systemd unit allows 256 MiB. **Not executed:** running out of memory under that limit, and the
restarts by `Restart=on-failure`. The Windows service has no such limit in the code I read (**not verified**).

**Why existing checks do not stop it.** The client blocks redirects and proxies and has a timeout, but no size limit. R2 cannot
help, because the first R2 call reads the body in the same way. Pass 4 should check the monitor client separately.

**Fix.** Check `Content-Length` first. Then read the body in chunks and stop at a limit, because the length can be missing or
wrong. Use a small limit such as 1 MiB for status calls. Measure real `get_cells` pages and blocks before choosing limits for
them, and request smaller pages if needed. Move `result` out of the parsed value instead of cloning it. Also limit the parallel
requests that services can start. Test bodies with and without a length, and just above and below the limit.

### P8-9: Ranking and attestation requests do not need a synced node locally (Info)

- **Ping:** a node that is not synced still sends signed answers. The spec wants this, and `r2_state` then shows the problem.
  The runner signs this field, so it is **only its own claim**. An operator can change it, so a check in the runner cannot
  protect the ranking.
- **Check-in and identity proof:** neither needs R2 to be Synced. The proof shows control of the P2P key, not the sync state.
- **Attestation:** `attest::request` asks the node only for its ID. The runner's later `register_create` and `register_refresh`
  calls check R2. `csr register attest` alone does not. The contract cannot check R2, so someone can also build the
  transaction without CSR.

**Why this is Info.** The spec allows these answers, and the design leaves the decision to the monitor. I found no local check
that a changed runner could not skip. **Not verified:** whether the monitor checks sync over P2P before it ranks a node or
signs an attestation.

**Fix.** For honest operators, check R2 in `attest::request`. For ranking, the monitor must do its own checks and treat
`r2_state` only as information. State this in `spec/ping-protocol.md`, and add monitor tests for a false Synced claim.

## Checked and not reported as findings

| Question | Result |
|---|---|
| Remote RPC URL | The parsed URL must use `http` and have the host `127.0.0.1`, `localhost` or `[::1]`. Text before an `@` is not used as the host, so it does not bypass this. The settings API, `Config::load` and `run` validate the config. |
| Config loaded without validation | Only `set-password` uses `load_unvalidated`, and it does not connect to the node. |
| Redirects or `HTTP_PROXY` to another host | Both are off in the shared HTTP client, and the RPC client also refuses redirect answers. A local program that forwards requests is covered by P8-3. |
| Missing or wrong types in R2 answers | A missing chain, IBD value, best known block or tip blocks Synced. Missing peers count as 0 on testnet and mainnet, and a missing indexer tip gives Degraded. P8-2 covers the unused timestamp. |
| Overflow in block numbers | Parsing is limited to `u64`, and the lag calculations do not overflow. P8-2 covers the values hidden by `saturating_sub`. |
| Failed calls in the middle of a poll | A transport error in any of the six R2 calls makes the state Unreachable, even if other answers were good. A failed `tx_pool_info` call affects only the display. |
| Values from different blocks in one poll | The calls are not one atomic read, so a new block can cause small differences. I found no separate attack beyond P8-2, P8-3 and P8-7. |
| Wrong chain after first contact | R2 becomes Degraded and blocks new runs. P8-4 and P8-5 show work that continues. Sweeps check the chain's name when they connect. |
| No outbound peers or a late indexer | Both block Synced. Devnet skips only the peer rule, and release builds refuse devnet. |
| Debug settings in release builds | `CSR_TEST_FAST_TICK` is compiled out of normal release builds. |
| Registration or renewal with an old state | Both run a new poll on the RPC client they then use. P8-7 does not affect this check, but P8-2 and P8-3 do. |
| Unknown disk or wrong CPU data | An unknown disk counts as 0 GB free, which causes a hold if `min_free_disk_gb` is above 0 (default 10). The state starts with a resource sample. I found no way for a remote attacker to change these values. |
| A fake process named `ckb` | This only changes the displayed `ckb_percent`; the hold uses total CPU. On Windows, the exact name `ckb` may not match `ckb.exe` (**not verified**, display only). |
| Using a full node's identity with another RPC | The proof needs the P2P key, and the RPC must report the matching ID. An operator with the key can use a proxy, so the proof does not show where the chain data comes from (P8-3). |

## Important missing tests

| Area | Missing case |
|---|---|
| R2 | Old, missing and future tip timestamps; a `best_known` far below the tip (**P8-2**) |
| First contact | Same chain name but another genesis hash; another node after an outage (**P8-3**) |
| Wallet | An indexer capacity that differs from the creating transaction (**P8-1**) |
| Watch task | Wrong chain, IBD and Unknown state before a deletion (**P8-4**) |
| Keeper | A complete but empty list while syncing; the job cell returns later (**P8-5**) |
| Settings | A changed RPC URL without a restart, for **every** task (**P8-6**) |
| Timing | A limit for the whole poll, an expired state, and a hold that changes during a lock wait (**P8-7**) |
| RPC client | Large bodies with and without `Content-Length` (**P8-8**) |

## Areas not reviewed, and why

- **Files.** I read all of `runner/src/node/`, including `r2.rs`, and all of `resources.rs`. I also read `config.rs`, `run.rs`,
  `app.rs`, `network.rs`, `renew.rs` and the three main ping files in full. In `chain.rs`, `keeper.rs`, `catalog.rs`,
  `attest.rs`, `wallet.rs`, `monitor/`, `main.rs`, `storage/`, `web/settings.rs` and the installers, I read only the parts that
  use the node check or its RPC. Other passes cover the rest. I did not read `acceptance/` in full.
- **Real nodes.** I did not run a CKB full node, a light client, Neuron or a pruned node, and their source code was not
  available. Claims about real `ibd`, `best_known`, peer and indexer values, or a maximum fee, need a test on a real node.
- **The monitor.** Its code is not in this repository, so I could not check its P2P, ranking or attestation checks.
- **Full attacks.** I did not use a second user account to take the port, send the transaction, or run CSR under systemd. The
  bind test used one account, on Linux only. It did not cover Windows, other socket options or all `localhost` settings.
- **Wallet paths.** P8-1 executes only the sweep path. Pass 5 should check all other signed transactions for the same problem.
- **Not tested:** long runs, reorgs, real network splits, system load, fuzzing of RPC answers, and release builds of the PoCs.
- **Tool reports.** `review/tools/` belongs to pass 9. I did not use it here.

## Confidence

| Confidence | Findings | Reason |
|---|---|---|
| High | P8-5, P8-6 | The main defect was reproduced with the real functions. For effects marked "not executed", confidence is **medium**. |
| High / Medium | P8-1, P8-2, P8-4, P8-7, P8-8 | The named part was reproduced. The full attack, real node behaviour, lock wait or restart was not. |
| High / Low | P8-3, P8-9 | The local behaviour is clear (P8-3 was also reproduced). Any effect on ranking depends on the monitor's code. |
