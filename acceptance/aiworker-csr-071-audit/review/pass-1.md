# Pass 1: sandbox and host interface

Commit `78a411b` (v0.7.0). Built and tested offline. No existing file was changed: the PoC tests ran in scratch copies of the commit.

## Result

- **I found no VM escape.** I also found no path from an **on-chain** service to the node key, the wallet key or another
  service's storage.
- **A service can crash the whole daemon** (P1-1): the host trusts bytes that the service controls *after* the sandbox has ended.
  P1-2 and P1-3 have similar causes.
- **`csr service run-local` has no file boundary** (P1-4). A third-party manifest can give `service.key`, which is also
  the runner wallet key, to the code in the VM.
- **`delete_on_consume` can fail without an error** (P1-6, P1-8), so a secret stays although its cell was consumed.

## Findings

"PoC" means that the named part was executed. Steps that were only read in the code are marked **not executed** in the details.

| ID | Title | Severity | Location | Evidence | Confidence |
|---|---|---|---|---|---|
| P1-1 | Invalid enum byte in a skeleton panics the keeper task and ends the daemon | **High** | `runner/src/chain.rs:1892`, `runner/src/keeper.rs:539-589`, `runner/src/run.rs:782-795` | [PoC](poc/P1-1.md) (panic) | High |
| P1-2 | `cells_query` with an invalid `hash_type` panics and aborts the whole batch, including other services' jobs | **Medium** | `runner/src/keeper.rs:82-91`, `:475-477`, `runner/src/chain.rs:1997` | [PoC](poc/P1-2.md) (panic) | High |
| P1-3 | Unlimited, repeated node requests for skeleton inputs outside all sandbox limits | **Medium** | `runner/src/chain.rs:1922-1939`, `runner/src/runtime/host.rs:359-363` | [PoC](poc/P1-3.md) (call count) | High |
| P1-4 | `run-local` manifests can read any file and take over another service's storage and signing identity | **Medium** | `runner/src/runtime/manifest.rs:57-70`, `:86-107`, `runner/src/service.rs:104-120` | [PoC](poc/P1-4.md) (file read, storage) | High |
| P1-5 | Tiny entries bypass the storage quota; each `kv_put` scans every service's files | **Medium** | `runner/src/storage/mod.rs:130-140`, `:234-240` | [PoC](poc/P1-5.md) (accounting, delay) | High |
| P1-6 | Unlocked storage: a `delete_on_consume` rule can be lost although the call returned 0 | **Medium** | `runner/src/storage/mod.rs:261-296`, `:435-440`, `:88-96`, `runner/src/run.rs:685-714` | [PoC](poc/P1-6.md) (lost rule) | High |
| P1-7 | One unreadable `rules.bin` stops `delete_on_consume` for all services | **Low** | `runner/src/storage/mod.rs:416`, `:450`, `:472` | [PoC](poc/P1-7.md) | High |
| P1-8 | A value stored after its out point was consumed is never deleted | **Low** | `runner/src/storage/mod.rs:435-440`, `runner/src/runtime/host.rs:425-438` | [PoC](poc/P1-8.md) | High |
| P1-9 | Host work is done before it is charged, or is not charged | **Low** | `runner/src/runtime/host.rs:270-283`, `:380-383`, `:485-488` | [PoC](poc/P1-9.md) | High |
| P1-10 | The wall-time limit cannot interrupt a host call | **Low** | `runner/src/runtime/mod.rs:146-158`, `runner/src/chain.rs:926-938` | Code | High |
| P1-11 | Revoking a service does not stop its started batch, including signing and sending | **Low** | `runner/src/keeper.rs:218`, `:246-249`, `:430-472`, `:507-589` | Code | High |
| P1-12 | Rules that can never apply cause node requests on every new tip, without limit in time | **Low** | `runner/src/run.rs:232-246`, `runner/src/chain.rs:2084-2110` | Code | Medium |
| P1-13 | Secrets are deleted without waiting for confirmations, so a reorg can destroy one whose cell is live again | **Low** | `runner/src/chain.rs:2084-2110`, `runner/src/run.rs:707-712` | Code | Medium |
| P1-14 | A crash during a write can leave a `.tmp` copy that `kv_delete` and `delete_on_consume` miss | **Low** | `runner/src/storage/mod.rs:88-96`, `:130-140`, `:246-251` | Code | Medium |
| P1-15 | Services running in parallel can slightly exceed the total quota | Info | `runner/src/storage/mod.rs:234-242` | Code | High |
| P1-16 | The sum of skeleton output capacities is unchecked and can wrap in release builds | Info | `runner/src/chain.rs:1754-1766` | Code | Medium |
| P1-17 | Results and debug lines are stored as plain text | Info | `runner/src/keeper.rs:523-537`, `:709-711`, `runner/src/db.rs:656-675` | Code | High |

**Severity.** P1-1 to P1-3 need a service that the admin has approved, or an approved service that passes a job creator's payload
to the affected call. I rate P1-1 High because containing approved but untrusted code is the sandbox's purpose, and the crash also
stops the dashboard and the ranking pings. It exposes no key and no funds. The runtime is locked on mainnet, so P1-1 to P1-3
affect testnet today. **Fix them before that lock is removed.** P1-4 is a local CLI command and is not covered by this
statement: its effect depends on the data root and on the OS account that runs it.

---

## Details

### P1-1: Invalid enum byte in a skeleton ends the daemon (High)

**Attacker and preconditions.** A malicious approved service, or a job creator whose payload an approved service copies into
its skeleton. (`services/c/skeletontest` does this, but it is a test service.) The runtime is on, the runner is registered and
its wallet has a cell. The job's `max_fee_shannons` covers the fee, and the capacity checks in `build_run` pass.

**Scenario.**
1. The service calls `tx_skeleton_put` with a well-formed molecule `Transaction` that has a cell dep with `dep_type = 0xff`. An
   invalid `hash_type` in an output script reaches the same kind of conversion (`Script`, see P1-2; not executed in a skeleton).
2. `Transaction::from_slice` (`keeper.rs:543`) checks the structure, but not enum values. With no inputs,
   `inputs_capacity` returns 0. `build_run` signs the transaction and the run is stored as `Submitting`.
3. `Chain::send` calls `json::TransactionView::from(...)` (`chain.rs:1892`). In ckb-jsonrpc-types 1.2.1
   (`src/blockchain.rs:364-365`) this calls `.expect("checked data")` and **panics**.
4. The panic is in the keeper task itself. The supervisor treats any task that ends as fatal, so `csr run` ends
   (`run.rs:782-795`). **Not executed** with the full daemon.

**Repetition.** systemd restarts CSR after 5 s (`config/csr@.service:13-14`). The `Submitting` run stops new batches
(`keeper.rs:228`) until the node has not known the transaction for more than 30 blocks (`keeper.rs:647`). The run is then
`Rejected` and tried again, up to three attempts per job cell. The job cell is never spent, so the attacker pays no tip
or fee for these attempts, and more job cells continue the attack. Windows service restart: not verified.

**Why existing checks do not stop it.**
- `check_skeleton_input` looks only at live *input* cells, not at deps or outputs.
- The node would refuse the transaction, but the panic happens before the request.
- `panic = "unwind"` does not help: no code catches the panic before the supervisor sees that the task ended.
- `abort_batch` handles only an `Err`, not a panic.

**Fix.**
1. Directly after `from_slice`, and before anything is signed, check every `dep_type` and every lock and type `hash_type` in
   the skeleton. Fail only that run if one is invalid. Use the `TryFrom` conversions and do not accept a wider set than the
   JSON conversion does.
2. As a second layer, run the build and send step of each run in its own task, and turn a `JoinError` into `Failed`.
   Do not remove the supervisor.
3. Add tests for an invalid `dep_type`, output lock `hash_type` and output type `hash_type`.

### P1-2: `cells_query` panic aborts other services' jobs (Medium)

**Attacker and preconditions.** An approved service in an on-chain job, or a job creator who controls the script that an
approved service passes to `cells_query`. The node's indexer is ready. To affect others, their jobs must be in the same batch
(default `max_concurrent_jobs` is 2).

**Scenario.** The service calls 7004 with a `Script` whose `hash_type` is `0xff`. `packed::Script::from_slice` accepts it, and
`json::Script::from` (`chain.rs:1997`) panics in the `spawn_blocking` thread. Awaiting that thread gives a `JoinError`,
so `execute` returns early (`keeper.rs:476`) and `abort_batch` marks **all** runs of the batch `Failed` (`keeper.rs:252-258`).
These effects after the panic were **not executed**:
- Failed runs count towards `MAX_ATTEMPTS = 3` (`keeper.rs:301-302`). If this happens three times, this runner never tries
  the honest job cell again.
- The early return drops the remaining task handles, which does not stop `spawn_blocking` work. An old run can still be
  active when the next batch starts, so runs of one service are no longer strictly "one after another"
  (`keeper.rs:379-380`). This makes the problem in P1-6 worse.

**Why existing checks do not stop it.** `host.rs:498` checks only the length and `script_type`. The `Ok(None)` path for
malformed scripts (`keeper.rs:83-85`) handles only structural errors.

**Fix.** In `NodeAccess::query`, check `hash_type` and return `Ok(None)` if it is invalid; the service then gets code 12, as the
spec says. In `execute`, await **all** handles, and turn a `JoinError` into a failure of that group only. Keep the run IDs outside
the closure so that they can still be marked.

### P1-3: Unlimited node requests for skeleton inputs (Medium)

**Attacker and preconditions.** As in P1-1. One live cell that is not runner-owned is enough, and the attacker does not need
to own it. Large cell data makes the effect stronger.

**Scenario.** `tx_skeleton_put` limits the skeleton only by VM memory and cycles. At 44 bytes per input, 4 MiB hold up to
about 90,000 inputs, less the program's own memory. After the VM has ended, `inputs_capacity` makes **one
`get_live_cell(..., with_data = true)` per input**, one after another, and never uses the data. Repeated out points are not
rejected: in the PoC, 500 copies of one out point caused 500 requests, and its capacity was counted 500 times.

During this time:
- the keeper loop cannot start batches or follow submitted transactions;
- `wallet_tx` stays locked (`run.rs:615`), so other wallet operations that need it must wait;
- the node has to send the same cell data again and again.

The job usually fails afterwards (fee limit or duplicate input), so its cell stays available for another attempt.

**Why existing checks do not stop it.** The cycle and wall-time limits apply only inside `runtime::run`. The 5 s RPC timeout
is per request, with no limit for the whole loop. The fee check, which would reject a very large transaction, comes later in
`build_run`.

**Fix.** Before the first request: limit the skeleton's size (for example 64 KiB) and its number of inputs, deps and
outputs, and reject repeated out points and the job's own out point. Compare the minimum fee for the skeleton's size
with `max_fee_shannons` at this point too. Request the cells with `with_data = false`, and put one time limit around all
work after the sandbox. Add the limits to the spec.

### P1-4: `run-local` has no file or identity boundary (Medium)

**Attacker and preconditions.** The author of a third-party service package. The operator runs
`csr service run-local --manifest <their file>` with the real data root, as an account that can read the target files. This is a
CLI action: on-chain manifests do **not** use this loader. The documentation describes `run-local` as a way to test a service
without a chain (`docs/publishing-a-service.md`), so users can reasonably expect it to be safe.

**Scenario A, files (executed with a throw-away key).** `elf`, `identity` and `data_cells` accept absolute paths, `..` and
symlinks. A data cell such as `/var/lib/csr/testnet/keys/service.key` is loaded as a cell dep, and the service reads it with
`load_cell_data`. The PoC returned the file byte for byte. `service.key` also signs for the runner wallet (`build_run` passes
it to `sign_wallet_inputs`, `chain.rs:1746-1749`, `:1866`). Other files that the account can read, possibly including
the node's P2P key, can be loaded in the same way.

**Scenario B, identity (storage executed; signing not executed).** The storage namespace and the signing domain use the hash of
the `identity` file, while the code that runs comes from `elf`. For a target with no args and no data cells, the service ID is
the code hash. Setting `identity` to a copy of the target's public binary therefore gives different code the target's storage,
including entries marked secret, and signatures in its domain. In the PoC, `heartbeat` read and changed `kvtest`'s counter.
This does not match the statement in `spec/host-interface.md` that a service can never get another service's message signed.

**How data could leave the machine (not executed).** `run-local` has no network access, and its result goes to the operator's
terminal. However, its code can save what it read with `kv_put` in the namespace of the attacker's own on-chain service. If the
operator later approves that service, a job can read the data and publish it in a skeleton output. The printed result also
contains the data if the operator shares it, for example in a bug report.

**Why existing checks do not stop it.** `deny_unknown_fields` checks field names, not paths. File mode 0600 does not help,
because CSR itself opens the file with the operator's rights. Storage encryption binds entries to the *claimed* identity.
`docs/decisions.md:58` documents how `identity` works but does not discuss this risk.

**Fix.**
1. By default, use a temporary data root with new keys for `run-local`. Require an explicit option such as
   `--use-real-data` for the real one. This also covers a service that uses its own namespace for the second stage.
2. Calculate the ID from what actually runs: `catalog::service_id(hash(elf), args, hashes(data_cells))`. Remove `identity`,
   or use it only for display. This changes the namespace of existing local JavaScript test data.
3. Allow only regular files inside the manifest folder, and check the path **after** resolving symlinks. Open files in a
   way that avoids a check/use race. `hello-js` uses `../vendor`, so use an explicit `--allow-dir` for such cases. Always refuse
   the data root and `node.p2p_key_file`, also when `--allow-dir` is used.
4. Warn in the documentation about third-party manifests.

Fix 1 alone does not stop file reads; fix 3 is also needed.

### P1-5: Tiny entries bypass the storage quota (Medium)

**Attacker and preconditions.** An approved service over many runs, or job creators if the service stores a new entry per job.

**Scenario.** The quota counts only key and value bytes and subtracts the 31-byte overhead per file. A 3-byte key with an empty
value counts as 3 bytes, but uses one inode and, with 4 KiB blocks, 4,096 bytes on disk. In the PoC, 50,000 such files counted as
**150,008 bytes** (including one 8-byte entry) and used **204.8 MB**, under a 1 MiB quota. The default quota is 64 MiB.

Each `put` also reads the metadata of every file of **all** services, and that of its own service twice. With these 50,000 files,
a small `put` by a **different** service took about 0.2 s instead of less than 1 ms (debug build). This can make that service
reach its wall-time limit. `GET /api/services` does a similar scan for each listed service in an async handler
(`web/routes.rs:121-122`, `registry.rs:224`). The daemon uses a current-thread runtime, so the scan also blocks the other async
tasks, including the ping responder.

**What limits it.** Every `put` waits for `fsync`, and the growing scan slows the attacker too, so filling storage takes many
runs. I did not measure how many. `min_free_disk_gb` (default 10) pauses new runs when free space is low, but it does not check
free inodes or the scan time. It also does not stop a batch that has already started.

**Fix.** Count a fixed cost per entry (for example the file size rounded up to 4 KiB) and limit the number of entries per
service and in total. Keep the totals in a locked index that is rebuilt at start, instead of scanning on each `put`. Also count
`.tmp` files (P1-14). Decide how to handle services that are already above the new limit: reads and deletes must still work.

### P1-6: Unlocked storage loses `delete_on_consume` rules (Medium)

**Attacker and preconditions.** This can happen without an attacker, when a service registers a rule while the watcher applies
another rule of the same service. A job creator who controls a watched cell can make the overlap more likely by timing
when the cell is spent. An attacker cannot control the exact moment.

**Scenario (executed).** The watcher runs on the async thread and jobs run on blocking threads. They use the same files without a
lock:
1. The watcher reads the rules again (`mod.rs:436`) and gets `[old]`.
2. The job saves `[old, new]`, and the host call returns 0 (success).
3. The watcher saves its older, filtered list. The `new` rule is lost, so its secret is **not** deleted when its cell is consumed.

With both threads started together, 50, 66, 98 and 79 of 300 rounds lost the rule, and the separate check of the published
PoC lost 57 of 300. These numbers show that the race exists, not how often it happens in production.

**Related cases from the same cause (not executed):**
- `mark_secret`, or a `put` to an existing key, can read an entry, after which the watcher deletes the entry and its rule.
  The job then writes the entry back, so the deleted secret exists again **without a rule**.
- All writers of one file share one temporary name (`with_extension("tmp")`). Interleaved writes of different lengths could
  mix two ciphertexts and leave `rules.bin` unreadable, which leads to P1-7. An I/O error is also possible. Neither occurred in
  the 1,500 rounds of these five runs.

**Why existing checks do not stop it.** An atomic rename protects one write, not a read-change-write sequence.
`keeper.rs:379-380` runs the jobs of one service one after another, but does not include the watcher or the CLI. P1-2 can also
break that order.

**Fix.** Hold one lock per service for the **whole** sequence in `put`, `delete`, `mark_secret`, `delete_on_consume` and
`apply_outpoint`. Use an inner function without locking where these call each other, to avoid a deadlock. `run-local`,
`simulate-consumed` and `migrate_v1` may run in another process, so a mutex is not enough: also use an OS file lock on a
separate file that is never renamed. Give each temporary file a unique name. The total quota needs its own lock (P1-15), always
taken in the same order.

### P1-7: One unreadable `rules.bin` stops all deletions (Low)

**Attacker and preconditions.** One `rules.bin` is unreadable, for example after disk damage, a partial restore, a changed
`storage.key`, or possibly the unconfirmed write mix in P1-6. I found no reliable way for a service to cause this. A local
unprivileged user should not have write access to the data root (permissions are part of passes 2 and 7).

**Scenario (executed).** `rule_outpoints` uses `?` for each service, so one error ends the check before **any** rule is
applied. `apply_outpoint` has the same problem. Every check fails until the file is repaired. The only sign is a repeated
log warning, while secrets of healthy services are kept.

**Why existing checks do not stop it.** Authentication correctly detects the damage, but the error is not limited to one service.

**Fix.** Handle each service separately: continue with the others, collect the errors and show them clearly in the dashboard. Do
not replace an unreadable rules file with an empty one. Stop jobs of the affected service until the operator decides.

### P1-8: A value stored after consumption is never deleted (Low)

**Attacker and preconditions.** A service registers a rule before it stores the value, which the spec allows ("The key need not
exist yet"). The cell is consumed, and the watcher runs, before the value is stored. A job creator who controls the cell
may be able to cause this if the two steps are in different jobs.

**Scenario (executed).** The watcher finds no entry to delete but still removes the rule. A later `kv_put` stores the
secret without a rule, and it stays until it is deleted in another way. Registering the same rule again would work, because the
next check finds the cell consumed, but the service does not know that its first rule is gone.

**Why existing checks do not stop it.** Rules are applied only once, and nothing records that the rule was already applied.

**Fix.** Either keep a small, limited "consumed" marker per key and refuse later writes with a documented code, or require the key
to exist when the rule is registered (code 1 if missing). The second option is simpler but changes the interface. It also needs the
lock from P1-6, and the spec must say what happens if a key is deleted and created again. Until then, document the safe
order: `kv_put`, then `delete_on_consume`, both in the same run.

### P1-9: Host work before or without a charge (Low)

**Attacker and preconditions.** An approved service.

**Scenario (executed for the first two cases).** The charge depends on the bytes copied to the VM, not on the work of the host:

| Call | Work | Charged |
|---|---|---|
| `kv_get`, 1 MiB value, buffer length 0 | Read and decrypt 1 MiB | 501 cycles |
| `load_cell_by_field`, data hash, buffer length 0 | Hash the whole cell (500 kB in the PoC) | 500 cycles |
| `chain_read`, buffer length 0 (not executed) | Fetch and decode the whole object | 100,000 cycles + 500 + key bytes |

`kv_put` also pays nothing for its `fsync` or for the scan in P1-5, and `kv_mark_secret` rewrites a value of up to 1 MiB but
pays only for the key. A job can therefore use CPU and disk for its whole wall time with few cycles. This also makes
`min_ckb_per_mcycle` a poor measure of cost. `fsync` calls in a loop also cause disk wear.

**Why existing checks do not stop it.** The wall-time limit does end such a run, apart from the current host call
(P1-10), so this is Low. The cycle limit has little effect here.

**Fix.** Charge for the full object size, before the work if the size is known (for example from file metadata). For
`chain_read`, set a size limit and charge the full size after the fetch. Calculate each cell's data hash once and reuse it. Add a
fixed cost for storage writes and a limit on writes per run. Update the spec and check the example services again, because their
cycle use changes.

### P1-10: The wall-time limit cannot interrupt a host call (Low)

**Attacker and preconditions.** An approved service whose call reaches a slow node or a lagging indexer. I found no reliable way
for the service to make the node slow.

**Scenario.** The watchdog only sets ckb-vm's pause flag, which the VM checks while it executes code, not during a host call. One
`chain_read` can exceed the limit by one RPC (timeout 5 s). `cells_query` first calls `wait_indexer`, with up to 100 rounds of
two RPCs plus 100 ms. If the indexer stays behind and the RPCs are fast, this takes at least 10 s. If every RPC succeeds just
before its timeout, the theoretical limit is about 17 minutes. An RPC error ends the wait. The batch waits for the call
while `wallet_tx` is locked.

**Why existing checks do not stop it.** The spec says that node waiting time counts towards the limit. It does, but the limit is
only enforced after the call returns. The R2 check happens before the batch starts.

**Fix.** Give `HostState` a deadline, put `tokio::time::timeout_at` around each whole `block_on` operation in
`NodeAccess`, and report `Timeout`. For `cells_query`, do not wait for the indexer: return an error if it is behind. Local
file operations cannot be interrupted in this way, so they need size limits.

### P1-11: Revoking does not stop a started batch (Low)

**Attacker and preconditions.** A service that the admin revokes or disables while its batch is running.

**Scenario.** The allowlist is read once per tick, from a copy of the configuration (`keeper.rs:218`). `execute` and `submit` do
not check it again. After "revoke" has succeeded, runs of that service that are already in the batch can still **start**, use
storage and `sign`, and have their transactions signed with the wallet key and sent. Runs of one service are done one after
another, so with the default settings (2 runs, 30 s each) this is about one minute of VM time, plus P1-3 and P1-10. The
allowed maximum settings (64 runs, 3,600 s each) make it much longer.

**What works.** The next batch respects the change: a service must be enabled in the database **and** be in
`allowed_services`. Waiting runs of a revoked service do not start in a later batch, and cached programs do not bypass the
check. Revoking keeps the service's storage, so approving the same service ID again gives it access to its old data. I
found no command to delete one service's data. Keeping the data may be intended, and `delete_on_consume` needs it.

**Why existing checks do not stop it.** The documented rule that started runs finish covers holds that *pause* runs (decision
D4 A). Revoking a service is a security action, and the same rule also lets runs in the batch that have not begun start.

**Fix.** Check the current approval before each run starts, before the wallet signature and directly before `send`. Set the
pause flag of active runs when a service is revoked. A check and a send that happen at the same time can still race, so take a
lock for that step, or document the remaining gap. Explain in the UI that a transaction that was already sent cannot be
recalled. Offer a separate "revoke and delete data" action with a clear warning.

### P1-12: Rules that never apply cause requests without limit in time (Low)

**Attacker and preconditions.** One or more approved services.

**Scenario.** A service can register 256 rules for out points that never existed. `cell_consumed` correctly says "not consumed",
so the rules stay. The watcher checks for a new tip every 10 s, and for each new tip it makes up to two requests per different
out point, one after another, even when the runtime is off or the service is revoked. If the out point uses a real, large,
committed transaction with an output index that does not exist, each check can download the **whole** transaction again.
Different non-existent indexes of one transaction count as different out points. The check can take longer than a block, which
delays deletions for other services. Node load and delay: not measured.

**Why existing checks do not stop it.** The limit of 256 is per service. There is no expiry, total limit or cache, and the same
transaction is fetched again for each index. Keeping rules for revoked services is intended and should stay.

**Fix.** Fetch each transaction only once per check, and remember the output count of committed transactions (clear this after
a reorg). Check a limited number of rules per round and rotate fairly between services, with slower checks for out points that
stay unknown. Do **not** simply let rules expire, because their secrets would then stay. Return a clear error for an invalid
index of a committed transaction if the interface can report it.

### P1-13: Deletion without confirmations (Low)

**Attacker and preconditions.** A chain reorganisation after a watched cell was spent. Someone who can spend the cell may try to
benefit from a natural reorg, but causing one on purpose needs mining power.

**Scenario.** The watcher deletes the entry as soon as the node reports the cell as consumed, without waiting for further
blocks. If a reorg removes the spending transaction and it is not included again, the cell is live but the secret is gone.
This can matter for a CRT key that its owner still needs.

**Why existing checks do not stop it.** `created_and_committed` checks that the transaction that **created** the cell is
committed. It does not check how deep the **spending** transaction is. I found no documented decision about this.

**Fix.** This is a design choice: waiting protects against reorgs, but keeps secrets for longer. If fast deletion is
more important, document that it is final even after a reorg. Otherwise, store when the cell was first seen as consumed
(height and block hash), check again after N blocks, and reset this if the cell is live again. Apply the same choice in
`Keeper::watch`, which remembers consumed cells in a similar way.

### P1-14: A crash can leave a `.tmp` copy (Low)

**Attacker and preconditions.** The process or the computer stops between creating the temporary file and renaming it. Reading
the copy later requires both this file and `storage.key`, for example from a disk image or after the service account is
compromised. Another service cannot read it.

**Scenario.** `<name>.tmp` stays on disk and may hold the full encrypted new value. `kv_delete` and `delete_on_consume`
delete only `<name>.e`. `dir_usage` does not count `.tmp` files, and I found no cleanup at start. A later successful write to
the **same** key reuses and renames the file, but after a deletion that may never happen. The current `storage.key` can
decrypt the copy: the associated data contains the final `.e` name, which can be derived from the `.tmp` name. A crash at this
exact point was **not executed**.

Two related limits were also **not verified** on real file systems. After a rename or a deletion, the directory is not synced, so
a power loss may undo it. Deleting a file also does not reliably erase its old blocks, especially on an SSD. Decision D26 A
covers a stolen disk through full-disk encryption. It does not cover later access by a compromised service account.

**Fix.** At start, before any storage access and while holding the lock from P1-6, delete leftover `.tmp` files. Also delete
the temporary file after a failed write. Sync the directory after renames and deletions where the platform supports it. For
stronger deletion, encrypt each entry with its own key and destroy that key. This helps only if old copies of the key are
also destroyed, so it needs its own design.

### P1-15: Total quota check is not atomic (Info)

Services run in parallel (`keeper.rs:379-380`), and each checks the total before it writes. Writes that overlap can all pass the
check, so the total can exceed the limit by the size of those writes (values up to 1 MiB each, by default two services at a
time). Later writes see the higher total. This is Info because the overshoot is small and limited by the number of jobs running
at once. **Fix:** reserve the space under a total-quota lock (see P1-5 and P1-6).

### P1-16: Unchecked sum of skeleton outputs (Info)

`sk_out` is a plain `.sum()` of `u64` values that the service controls. The release profile does not turn on
`overflow-checks`, so the sum can wrap and pass `sk_out > sk_in`. A debug build panics instead. Neither case was executed. This
is Info because it is only an early check: CKB's consensus rules reject outputs that exceed the inputs, and a
capacity overflow. A node that follows these rules does not accept the transaction, so I found no loss of funds. Pass 5
should confirm this together with the other capacity calculations. **Fix:** use `checked_add`, as `inputs_capacity` already does.
If release overflow checks are turned on first, this becomes another way to cause the crash in P1-1.

### P1-17: Results and debug lines are plain text (Info)

`result_put` data and debug lines are stored unencrypted in SQLite. The result is also copied into the `Completed` event, and
`run_detail` returns all of it. According to decision D25 B, read-only pages need no login on loopback if no password is set
(the routes are part of pass 3). Pruning removes a finished run only when its last event is more than 30 days old and its
job cell is no longer listed.

This is Info because the **service** has to output the data itself. I found no host code that copies `kv_*` values or
`random_bytes` output to logs, errors or the database. A service that returns a secret does make a copy that `kv_mark_secret` and
`delete_on_consume` do not cover. **Fix:** say this in the spec, and do not copy the result into the event.

---

## Checked, no finding

| Question | Result and reason |
|---|---|
| VM pointers and lengths | ckb-vm 0.24.15 checks the range and address overflow (`get_page_indices`) before `load_bytes` and `store_bytes` use memory. `read_mem` charges before it copies. In `write_partial`, `offset` and the size are limited to the data. The supported 64-bit hosts do not truncate `as usize`. I did not check 32-bit builds. 8,400 calls with boundary values caused no panic ([details and limits](poc/boundary-check.md)). |
| `random_bytes` (7050) | The length is checked as `u64` **before** the conversion and allocation (0 gives 12, more than 1,024 gives 11). It uses `OsRng` without a fallback. A bad address is a VM error, and the host buffer is cleared before that error is returned. I found no logging. At most 1,024 bytes are generated before the charge, which is negligible. |
| `debug` (2177) | The scan stops after 1,024 bytes, and a bad address gives an error before the pointer can overflow. At most 64 lines are kept. Replacing invalid UTF-8 can make a stored line up to three times longer, which is still a small limit. |
| `load_cell_data_as_code` (2091) | The offset and size checks do not overflow. `store_bytes` does not make pages executable and cannot write to executable pages, so W^X stays in force. Unlike CKB, the call does not make the loaded code executable. This is a compatibility difference, not a security problem. |
| Uninitialised host memory | The memory of `AsmCoreMachine` is not cleared when it is allocated, but the Rust code clears each memory frame before first use. I did **not** review the assembly code for this. |
| Storage paths | In the normal flow, a service does not choose a path. On-chain jobs use the hex of a decoded 32-byte ID, `run-local` uses the hex of a hash (but see P1-4), and file names are HMAC values. `storage.path` comes from the admin's configuration. |
| Mix-up between services or keys | Each service has its own HMAC-derived key. The associated data contains the service and the file name, so an entry copied to another service cannot be read (covered by an existing test). The HMAC inputs are unambiguous because only the last part varies in length. Nonces are random for each write. I found no practical nonce problem with these quotas. |
| Replay of old storage files | Someone who can already write to the data root can restore an **older** valid file of the same service. Encryption does not prevent this. A service cannot do it, so it is not a separate finding. |
| Access to keys from on-chain jobs | No host call opens a path given by the service. `HostState` holds the service's `Store` (with the storage master key) and the service key, but not the P2P key. The host uses these keys, but does not copy them into VM memory. Only a VM escape would expose them, and I found none. Clearing other copies of keys in memory is part of pass 2. |
| `sign` (7020) | The fixed prefix and the fixed-length `code_hash` and `msg32` give a clear domain for on-chain jobs. The host sets `code_hash`. P1-4 is the exception. Pass 2 should compare this with all other signature formats. |
| Running code that was not approved | `assemble` recalculates the service ID from the program, args and data cells before **every** batch, also for cached programs. Changed cells do not match the approved ID. |
| Skeleton spends runner-owned cells | Each live input is checked before signing. The inputs of an unconfirmed chained wallet transaction do not pass the live check. Other lock types that could give the runner's signature power over a cell are part of pass 5. |
| Cycle limit | The run uses the lower of the job's limit and the configured limit. The fixed 500 cycles are added without an immediate check, and I expect the VM to check the total when it continues. I read the Rust code but did not test this exact limit. Data costs use the checked `add_cycles`. P1-9 covers work that is charged too little. |
| Loop without host calls | The watchdog uses ckb-vm's pause flag, and the Rust code returns `Error::Pause`. I did not run the `loop` service. P1-10 covers host calls. |
| Memory limit | The VM is fixed at 4 MiB, and other values are refused. Host memory is **not** part of this limit. It holds program copies, RPC responses and JSON, up to 64 jobs at a time if configured. I did not test the peak against `MemoryMax=256M`. |
| Crash keeps the batch gate closed forever | **Disproved.** After a panic, `Running` and `Completed` rows would keep the gate closed, but `requeue_interrupted` resets them at start (`run.rs:525`, `db.rs:782`). `Submitting` is followed separately (see P1-1). |
| `kv_mark_secret` and exports | The flag is kept when the value is overwritten. I found no export or backup function in the reviewed storage code, so the flag has no other effect there. It does not add encryption or access control, because all entries are encrypted. |
| Example services | The first-party Rust, C and JavaScript code has no finding that affects the host. `skeletontest` passes its payload on as a skeleton without checks. It is a test service without a manifest in `services/manifests/`: **do not approve it on a real runner**. The SHA-256 of `ckb-js-vm` matches `services/vendor/SHA256SUMS`. This shows that the files agree, not where the binary came from. |

## Tests run

- All eight Rust PoC tests (P1-1 to P1-3 and P1-5 to P1-9) and the boundary check pass in scratch copies. I also extracted each Rust block from its Markdown file,
  pasted it into a **fresh** copy of `78a411b` and ran its test: all passed.
- The P1-4 script also ran successfully as one file, with new throw-away keys.
- `cargo test --offline -p csr --bin csr -- runtime:: storage::`: 37 passed, 0 failed. This includes **6 of my tests**
  (4 storage, 2 host), so **31** are the repository's own. I did not run the full test suite.
- All tests used debug builds on x86-64 Linux. Use the measured times only to compare cases. Release builds, Windows and a real
  CKB node were not tested.
- All connections were local: the mock nodes listened on 127.0.0.1, and the P1-1 control used a local port with no listener.
- `git status` shows only `AGENTS.md` and `review/` as untracked, as before the review. `git diff` is empty.

## Suggested order of fixes

1. **P1-1 and P1-2** together: check enum values where service data enters the host, and limit a panic to one run or service.
2. **P1-3:** limit the size and number of items, and reject repeated inputs, before the first RPC. This fits well with step 1.
3. **P1-4:** use a temporary data root and restrict paths. Until this is fixed, do not run third-party manifests with `run-local`,
   particularly with a real data root or as the `csr` user.
4. **P1-6**, then **P1-7, P1-8 and P1-14:** they change the same storage code, and the lock is needed first.
5. **P1-5 and P1-15:** new quota accounting, using the same locks.
6. The remaining findings. P1-8 and P1-13 need a design decision from you first.

## Not reviewed, and why

- **Vendored third-party code in `services/`:** I did not read the `ckb-c-stdlib` sources line by line, or
  analyse the `ckb-js-vm` binary. This is an exception to "read every listed file". The code runs inside the VM, so a
  bug there affects the service that uses it. It affects the host only together with a host bug. I could not compare it with
  upstream, because the network is off. I also did not audit the dependencies in `services/rust/Cargo.lock`.
- **ckb-vm internals:** I read the Rust memory and run-loop code that the host calls depend on, not the x86-64 assembly, the
  decoder, the instruction code or the complete ELF loader. Nothing was fuzzed with coverage feedback. An escape through a
  ckb-vm bug is therefore **not ruled out**. The ARM64 backend was not checked.
- **Code outside pass 1:** in `keeper.rs`, `run.rs`, `chain.rs`, `registry.rs`, `service.rs`, `jobs.rs`, `db.rs`,
  `catalog.rs`, `config.rs`, `identity.rs` and `web/routes.rs`, I read mainly the parts that connect to the sandbox. The rest
  belongs to passes 2, 3 and 5.
- **Complete attack on a running daemon:** I had no synced node or registered runner. The steps marked "not executed" come from
  reading the code, in particular the process exit and retries (P1-1), the batch abort (P1-2) and the publication of data by a
  later job (P1-4).
- **Real crashes, power loss and file systems** (P1-14), and Windows-specific file behaviour, such as renaming open files.
- **Peak host memory and real node load** (P1-3, P1-12): these need a representative node.
- **`review/tools/`:** the tool output is part of pass 9 and was not used here.

## Confidence per finding

Confidence is about whether the issue exists in the code, not how likely an attack is.

| Confidence | Findings | Reason |
|---|---|---|
| High | P1-1, P1-2, P1-3, P1-4, P1-5, P1-6, P1-7, P1-8, P1-9 | The main defect was reproduced. For effects marked "not executed", confidence is **medium**. |
| High | P1-10, P1-11, P1-15, P1-17 | Follows directly from the code, not executed. |
| Medium | P1-12, P1-13, P1-14, P1-16 | The code path is clear, but the effect depends on node, chain, file system or consensus behaviour that was not tested. |
| Low | None | Ideas I could not support with code were dropped. Unconfirmed side effects are marked in the finding. |
