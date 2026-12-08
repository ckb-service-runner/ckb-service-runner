# CSR job cell standard (`csr-job-type`, `csr-job-lock`)

Status: contracts v3 (registry v3 dep, attestation check, refund at the job input's index; decisions D21 A,
D24 A, findings F-CON-003, F-CON-007). Earlier: A3a with the security fixes (audit F2, F5–F7). Reference:
CSR-SPEC-v0.2 §9/§10, deployment plan §3.3–3.5.

## 1. Job cell

* Type script `csr-job-type`, args = `service_code_hash (32)` = the service ID, see `service-manifest.md`; equal to
  the code hash for single-binary services. The contract does not interpret it.
* Lock script `csr-job-lock`, args = `registry_type_hash (32)` – the hash of the `csr-registry` type script
  (identical for all registry cells of one deployment). The registry cell dep holds **`RegistryV3`**
  (`registry.md` §2).
* Data: molecule `Job` (`contracts/schemas/csr.mol`):

```
union Trigger { OnDemand, AtBlock(u64), AtEpoch(u64 packed), AtTimestamp(u64 ms), Every(u64 blocks) }
table Job {
    trigger: Trigger, tip_shannons: u64, max_fee_shannons: u64, max_cycles: u64, payload: Bytes,
    expiry_block: u64, refund_lock_hash: Byte32, remaining_runs: u32,
}
```

## 2. Triggers and `since`

The trigger is proven by the **`since` of the job input** (the lock reads it with
`load_input_by_field(Since)`); CKB consensus guarantees that a transaction with this `since` can only be
committed once the condition holds, the lock checks that the `since` has the right **form** (flags) and a
**value** at least the trigger.

| trigger | required `since` of the job input | flags byte |
|---------|------------------------------------|-----------:|
| `OnDemand` | none (any `since`, usually 0) | – |
| `AtBlock(n)` | absolute block number ≥ n | `0x00` |
| `AtEpoch(e)` | absolute epoch (packed `number‖index‖length`) ≥ e | `0x20` |
| `AtTimestamp(t)` | absolute median-time timestamp ≥ t (`t` in ms; since uses seconds, so `since_secs*1000 ≥ t`) | `0x40` |
| `Every(k)` | **relative** block number ≥ k (blocks since the job cell was created/recreated) | `0x80` |

Details:

* `since = 0` is "absolute block 0": it satisfies `AtBlock(0)` only.
* Epochs are compared as fractions `number + index/length` (cross-multiplied, no rounding). A packed epoch with
  `length = 0` is read as the whole epoch `number` (index 0, length 1), both in the trigger and in `since`.
* A `since` with the wrong flags (e.g. relative for `AtBlock`, block for `AtTimestamp`) is error 8, a value
  below the trigger is error 9.
* `ckb-testtool` does not verify `since` against the chain (it has no chain), so the tests exercise the lock's
  own check of the `since` value; the "the condition really holds" half is CKB consensus.

`OnCellConsumed` from the spec **cannot be proven on-chain** (a script cannot prove that a cell no longer
exists). It is an `OnDemand` job with a watch convention (decision D2 A): the payload starts with the 41-byte
header `"CSRW"` ‖ version `01` ‖ the watched out point (tx hash ‖ index as u32 LE). The runner leaves such a job
alone until it has seen the watched cell consumed, then runs it like any other job. On chain it is plain
`OnDemand`, so the chain cannot check that the event happened: a runner that does not follow the convention
could run the job earlier. The service receives the whole payload, including the header. Watch headers on
other triggers are ignored.

Example header for cell `0xaa…aa:1` (tx hash of 32 × `aa`, index 1):

```
43535257 01 aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 01000000
```

## 3. Rules

**Creation** (`csr-job-type`, group output without input): `remaining_runs ≥ 1`; `Every` allows any
`remaining_runs`, every other trigger requires `remaining_runs == 1`; capacity ≥ occupied capacity +
`remaining_runs × (tip_shannons + max_fee_shannons)`. Occupied capacity = 8 (capacity field) + lock
(32 + 1 + args) + type (32 + 1 + args) + data length, in CKBytes (10^8 shannons each); the sum is computed
without overflow (u128). The payload has at most `JOB_PAYLOAD_MAX` = 65536 bytes (64 KiB, else error 11).

**Update** (group input and output): the input trigger is `Every` (else 9); every field identical except
`remaining_runs` = input − 1 ≥ 1 (else 10); the output has the **same lock** as the input (else 12) and a
capacity of at least occupied capacity + its `remaining_runs × (tip_shannons + max_fee_shannons)` (else 8). A run
of a fully funded job always passes: the data keeps its size, and a run takes at most one tip and one fee.
Because
`remaining_runs` is the last, fixed-size field of the table, "identical except `remaining_runs`" is checked as
"same length and all bytes but the last 4 equal". Both scripts compare the data in chunks, so a run with
recreation works for every payload up to the limit (tested up to twice the limit).

**Consume** (group input without output): allowed by the type script; the lock decides.

More than one job cell of the same job type in an input or output group is rejected (9). Job data must be a
strict molecule `Job` (exact field count, no trailing bytes; error 6).

**One job input or output per service group (F-CON-007, by design).** A script group is all cells with the
same script; for `csr-job-type` that is one service (`service_code_hash`, the type args). A transaction may
therefore carry **at most one job input and at most one job output of the same service**: creating two jobs of
one service, or settling two jobs of one service, in one transaction is rejected with error 9
(`job_type_two_new_jobs_one_group_rejected`). Batching jobs of one service in one transaction is **not
supported**; use one transaction per job (the job lock also allows only one job input per transaction, error 7).

**Job lock** (one job input per transaction):

* *One job input*: no other input may be locked by the same job-lock code hash (any args, any data hash type),
  so two jobs can never share one tip (error 7). A deployment that references the lock both by data hash and
  by type ID is not covered; CSR references it by data hash only.
* *Plain cell*: no type script and empty data. Only plain cells count as a refund or a tip. The **net inflow** of a lock is
  Σ capacity(outputs) − Σ capacity(inputs) of the cells with that lock hash. It must reach the required amount
  **twice**: for all cells, and for plain cells only. Cells with a type script or data may be spent and
  recreated in the same transaction.
* *Refund path*: the job input's `since` is an absolute block number ≥ `expiry_block`, and the outputs pay the
  refund. **No signature and no input of the refund lock is needed**; anyone may send this transaction. Let *i* be
  the index of the job input and *m* = job capacity − `max_fee_shannons` (at least 0):
  * the net inflow to `refund_lock_hash` is at least *m* (all cells: else 13, plain cells only: else 20);
  * **output *i*** has lock hash `refund_lock_hash` (else 19), is a plain cell (else 20) and holds at least *m*
    (else 19).

  If these checks fail, the run path can still apply. Without a registry cell dep the code above is reported.
* *Run path* (taken when the refund path does not apply **and** a registry cell dep is present):
  1. The trigger holds (table above).
  2. Exactly one cell dep with type hash `registry_type_hash` exists; its data must be a valid **`RegistryV3`**
     (10 fields, `version = 3`; a v1/v2 table is error 10); its `payout_lock_hash` = F, and
     the net inflow to lock hash F is ≥ `tip_shannons` (all cells: else 11, plain cells only: else 21).
  3. *Registered runner* (F2): the registry cell dep's **lock** (a `csr-dual-lock`) must parse as a script with
     **64- or 32-byte** args (else 10); its runner lock hash R = the last 32 bytes (`args[32..64]`, or the
     whole 32-byte args of a runner-owned cell). An input with lock hash R must exist – the node's runner key
     cell, so the transaction is signed with the registered service key (else 15).
  4. *Valid attestation* (F5, D21 A, D24 A): `config_id` = the registry cell dep's **type script args** (32
     bytes, else 10). Exactly one cell dep has the type hash of `csr-config-type` (hash type `data2`, code hash
     embedded at build time) with `args = config_id` – the monitor config/clock cell (else 16; its data must be
     at least `monitor_pubkey (33) ‖ clock_ms (u64 LE)`, shorter data is also 16). The registry's
     `attestation_sig` must recover to `monitor_pubkey` over `CSR-ATTEST-v2` of the registry's fields with
     `registry_type_hash` = this lock's args (else 10); `expiry_ms > clock_ms` (else 17) and
     `expiry_ms − clock_ms ≤ 8 days` (else **18**, "attestation lifetime over the cap"). The registry type
     script verified the same when the cell was written; the job lock checks it again so that it does not
     depend on how the dep came to exist.
  5. No siphoning, **at the same index** (F-CON-003): let *i* be the index of the job input among the
     transaction's inputs.
     * If `remaining_runs > 1` there is exactly one output with the same job lock and job type (byte-identical
       scripts) (else 12); it must be **output *i*** (else **19**); its data equals the input data except
       `remaining_runs − 1`, and its capacity ≥ input capacity − `tip_shannons` − `max_fee_shannons` (else 12).
     * If `remaining_runs ≤ 1` the job cell is consumed: the same checks as on the refund path (13, 19, 20), with
       *m* = input capacity − `tip_shannons` − `max_fee_shannons`.

     A recreated job cell needs no plain-cell check: its lock and type must be exactly those of the job input,
     and its data is fixed.

     Why (F-CON-003): the "one job input" rule only counts inputs of the **same** job-lock code. Jobs of two
     job-lock versions (two deployments, or the old and the new code during a migration) in one transaction
     each saw one job input and could both be satisfied by one shared refund or one shared recreated output.
     With the output at the job input's own index, two jobs need two outputs
     (`job_two_lock_versions_share_refund_rejected`).
* *Neither*: no registry cell dep and the `since` condition of the refund path does not hold → error 14. The set of accepted
  transactions is exactly "refund path or run path"; the registry cell dep only selects which error is
  reported (a refund transaction never carries a registry dep, a run always does).

Both capacity sums are **net** (outputs − inputs with that lock hash), so a cell of F or of the refund lock
that is spent and recreated in the same transaction (e.g. the runner wallet cell, or a refund cell)
counts only with the amount actually added.

The **fee is paid from the job's capacity** (capped by `max_fee_shannons`); the runner wallet receives at least
the tip. The wallet cell is a plain `secp256k1_blake160_sighash_all` cell (no type, empty data) that the run
transaction spends and recreates with the tip added (inputs `[runner wallet cell, job, …]`). CSR defines no slashing and no job collateral; applications
that need a bond define it in their own contracts.

Rule order (determines the reported code): job inputs (7), data (6), refund path, registry dep (14/10),
trigger (8/9), tip (11/21), registered runner (10/15), attestation (10/16/17/18), recreation/refund
(12/19 for a recreation, 13/20/19 for a refund). A failed refund path reports its code (13/20/19) only when there
is no registry cell dep.

### Job-lock versions (AD14)

Every redeploy of `csr-job-lock` with new code must also create a **new registry type hash**. The registry type hash
depends on the `csr-registry` code and on its args (the `config_id`). If neither the registry code nor
`csr-config-type` changed, a new config cell gives a new hash. The job lock's args and every attestation contain
the registry type hash, so one registration never serves jobs of two job-lock versions. Never reuse a registry type hash for another build of the job lock. `csr-dev deploy-contracts` refuses to
(`--keep-config` with a changed job lock and an unchanged registry). Jobs of the old deployment end there: they are
settled by runners that are still registered there, or refunded after `expiry_block`. See also `docs/release.md`.

### Limits (by design)

* A run is bound to a registered node (rule 3), but not to a particular one: any node with a live registry
  cell and a fresh attestation may run any job and collects the tip in its own payout cell. Results are off-chain
  (part c).
* Attestation freshness is only as good as the monitor's `clock_ms` updates (rule 4): the clock cell is the
  upper bound for "now"; a stale clock keeps an attestation valid longer, but never more than 8 days beyond
  the clock (D24 A), and `csr-config-type` lets the clock only grow.
* The stake is not checked on a run (D22 C, `registry.md` §4.1): a registration whose deposit was withdrawn
  keeps earning until its attestation expires (at most 7 days as issued, 8 days by the cap).
* **F6 – fee may go to any output (documented, no code change).** On the last run (and on every run, for the
  recreated job's capacity) up to `max_fee_shannons` of the job capacity is not bound to the miner fee: the
  transaction builder (the runner) may send it to any output, e.g. its own cell. This is bounded by what the
  consumer chose in `max_fee_shannons` (and prepaid on creation, `runs × (tip + max_fee)`); consumers should
  set `max_fee_shannons` to a realistic fee, not a large allowance. The same holds for the refund path, which
  anyone can use after `expiry_block`.
* **F7 – job lock without job type (documented, no code change).** The job lock does not require the job input
  to carry `csr-job-type`. A cell that has only the job lock skips the creation checks (funding, run counts)
  and the update rules of the type script; that is the creator's own risk (e.g. `remaining_runs = 0`, an
  underfunded cell, or several runs of a non-`Every` trigger). CSR discovers jobs by job type **and** job lock
  and ignores cells with only one of them.
* **F8 – several registry cells per key (see `registry.md`).** One key holder may create several registry
  cells; the job lock accepts any one of them as the dep (each must pass rules 2–4). Off-chain consumers
  (CSR, monitor, CRT) pick the one with the latest attestation.
* Runs after `expiry_block` remain possible until somebody refunds (a script can only lower-bound time).
* `max_cycles` and `payload` are not interpreted on-chain; `max_cycles` is the runner's VM limit (part c).
* The job type args `service_code_hash` are not interpreted on-chain either: they identify the service
  that the runner executes.

## 4. Error codes

`csr-job-type`:

| code | meaning |
|-----:|---------|
| 1–4 | syscall error (index out of bound, item missing, length, other) |
| 5 | args are not 32 bytes |
| 6 | job data not valid molecule |
| 7 | `remaining_runs` invalid for the trigger |
| 8 | creation or update: capacity below occupied + runs × (tip + max_fee) |
| 9 | update of a non-`Every` job, or more than one input/output in the group |
| 10 | update changed a field other than `remaining_runs` / wrong decrement |
| 11 | the payload is larger than `JOB_PAYLOAD_MAX` (65,536 bytes) |
| 12 | update changed the lock |

`csr-job-lock`:

| code | meaning |
|-----:|---------|
| 1–4 | syscall error |
| 5 | args are not 32 bytes |
| 6 | job data not valid molecule |
| 7 | not exactly one job input |
| 8 | `since` has the wrong form (flags) for the trigger |
| 9 | trigger not reached |
| 10 | more than one registry cell dep, registry data not valid `RegistryV3`, or its attestation signature not by the monitor over `CSR-ATTEST-v2` with this lock's `registry_type_hash` |
| 11 | tip not paid to the registered payout cell |
| 12 | recreated job cell missing / wrong (count, data, capacity) |
| 13 | refund too small |
| 14 | neither path: no registry cell dep and the `since` is not an absolute block ≥ `expiry_block` |
| 15 | `ERR_NOT_REGISTERED_RUNNER`: no input with the registry dep's runner lock hash (last 32 bytes of its args) |
| 16 | `ERR_CONFIG_DEP`: not exactly one config cell dep (`csr-config-type`, `data2`, args = the registry's `config_id`), or its data shorter than 41 bytes |
| 17 | `ERR_ATTESTATION_EXPIRED`: registry `expiry_ms ≤ clock_ms` of the config cell |
| 18 | `ERR_LIFETIME_CAP`: attestation lifetime over the cap, `expiry_ms − clock_ms` > 8 days |
| 19 | `ERR_OUTPUT_INDEX`: the refund (last run) or the recreated job cell (`Every`) is not at the job input's index, or the refund output at that index is short |
| 20 | `ERR_REFUND_NOT_PLAIN`: the refund is paid with a cell that has a type script or data |
| 21 | `ERR_TIP_NOT_PLAIN`: the tip is paid with a cell that has a type script or data |

Error 10 additionally covers a registry dep whose lock args are neither 32 nor 64 bytes or whose type args are
not 32 bytes.

On a run with a forbidden recreation both scripts would fail; CKB runs lock groups before type groups, so the
job lock's code (12) is reported.

## 5. Worked examples

The refund or the recreated job cell sits at the **same index** as the job input; CSR puts the runner wallet
cell at index 0 and the job input at index 1, so the refund / recreated job is output 1.

*OnDemand run, single.* Inputs `[runner wallet cell, job cell (since 0)]`, outputs `[runner wallet cell (+tip),
refund cell (capacity − tip − fee)]`, cell deps `[registry cell, monitor config cell, code deps]`. The runner
wallet cell (lock hash = the registry's runner lock hash) is signed with the service key.

*Every(10) run.* Inputs `[runner wallet cell, job cell (since = relative 10 blocks)]`, outputs
`[runner wallet cell (+tip), job cell with `remaining_runs − 1` and capacity ≥ in − tip − max_fee]`.

*Last Every run.* As above with `remaining_runs == 1`: instead of the recreated job cell, a plain refund cell at
the job input's index (here output 1).

*Rejected:* the refund at another output than the job input's index (19, `job_lock_refund_at_other_index_rejected`);
one job of each of two job-lock builds with one shared refund (the second job's lock: 19,
`job_two_lock_versions_share_refund_rejected`); a registry dep whose attestation runs more than 8 days beyond the
clock (18, `job_lock_attestation_lifetime_over_cap_rejected`).

*Refund after expiry.* Inputs `[job cell (since = absolute block ≥ expiry_block)]`, outputs `[plain refund cell of
the refund lock with at least the job capacity − max_fee]`; no signature and no registry or config cell dep
needed (`job_lock_refund_path_full_refund_ok`). Further inputs may follow. If one of them has the refund lock, its
capacity must come back as well: the net inflow counts. A change output of the refund lock does this; the fee
can come from the job capacity, up to `max_fee_shannons`. *Rejected:* a smaller refund (13); a refund with a type script or data (20); a refund at another index (19)
(`job_lock_refund_path_short_refund_rejected`).

Every run transaction carries both the registry cell and the monitor config cell as cell deps.

## 6. Cycles

Measured with ckb-testtool (release build, `opt-level = "s"`; job-type binary 9,920 bytes, job-lock 94,240 bytes
since v3 includes `k256`), contracts v3:

| transaction | cycles |
|-------------|-------:|
| OnDemand run, `csr-job-lock` alone (no job type; runner wallet cell and wallet are an always-success cell) | 7,944,976 |
| OnDemand run, whole tx (job lock + job type + always-success payout + system lock) | 9,583,731 |
| Every run with recreation, whole tx | 9,652,561 |
| Every run with recreation, payload of 65,536 bytes, whole tx | 13,534,911 |
| settlement into the runner wallet, whole tx | 9,601,769 |

Before v3 (no signature check in the job lock): 51,406 / 1,779,894 / 1,780,935. The attestation signature
recovery (D21 A) costs ~7.9M cycles per run, well below the 70M limit.

## Run lifecycle

This section describes what a runner (the keeper of `csr`) does with a job cell. It is not part of the
on-chain rules above.

| State | Meaning | Next |
|---|---|---|
| `Discovered` | run created for a selected job cell | `Queued` |
| `Queued` | waits for the next batch | `Scheduled`, `Paused`, `Lost`, `Expired`, `Failed` |
| `Scheduled` | in the batch about to start | `Running`, `Paused` |
| `Paused` | held (R2 or resource hold, or an unusable attestation); not started yet | `Queued`/`Scheduled` again, `Lost`, `Expired` |
| `Running` | the service runs in the sandbox | `Completed`, `Failed` |
| `Completed` | executed, transaction not yet sent | `Submitting`, `Failed` |
| `Submitting` | the settlement is stored and sent, built again, or the chain must show who spent the job cell (below) | `Committed`, `Rejected`, `Lost`, `Failed` |
| `Committed` | the settlement is in a block (number and hash are stored) that is not deep enough; the tip is shown as unconfirmed | `Settled`, `Submitting` (the block left the chain) |
| `Settled` | the block is `confirmations` deep and still on the main chain; the tip counts | final |
| `Lost` | another transaction that spent the job cell is `confirmations` deep | final |
| `Expired` | the job reached its expiry, or the margin before it, before it ran | final |
| `Failed` | execution or transaction building failed, or a waiting job cannot be settled | final for this run |
| `Rejected` | the settlement was refused or dropped and cannot be built again, while the job cell is live | final for this run |

**Before a run.** A job is run only if it can be settled. The runner checks, in this order:

1. The service is approved. `tip + expiry_margin < expiry_block` (`runtime.expiry_margin`, default 30 blocks,
   minimum 10). Creators should set `expiry_block` well beyond this margin.
2. The trigger has a valid `since`: 56-bit values, and for `AtEpoch` an index below the length (or length 0).
3. The payload has at most **65,536 bytes** (`JOB_PAYLOAD_MAX`).
4. The capacity is at least the occupied capacity + `remaining_runs × (tip + max_fee_shannons)`, as for the
   creation (§3). `minJobCapacity` of the SDK is enough.
5. The trigger is due, and `max_cycles`, the tip rate and the service's recent failures are acceptable (below).
6. A **trial settlement** without a skeleton can be built from verified cells. The job lock has exactly the 32-byte
   args of this deployment. The refund lock is found: a script of at most 4,096 bytes in the outputs or spent cells
   of the creating transaction, or of the transactions of earlier runs, with at most 16 transactions read. This
   holds for every run, not only the last one. After tip and `max_fee_shannons` the capacity still covers the
   output the run leaves (the recreated job or the refund cell). The fee is at most `max_fee_shannons`.
7. The watched cell, if any, is consumed: the transaction that spent it is verified and final (`runtime.confirmations`,
   below). Only jobs that pass all the other checks are watched, with at most 32 cells checked per block, taking
   turns. A cell that stays unknown is checked less often, up to 100 blocks apart.
8. The service's `delete_on_consume` rules can be read (`host-interface.md`).

The expiry margin is checked again directly before each run starts; a job that is too late becomes `Expired`. Found
refund locks are stored for up to 30 days (at most 1,024). The result of a trial settlement is kept in memory: 10
minutes when the job is refused, 2 minutes when the node gives no answer. The jobs page shows the reason for each
job of an approved service that is not run. The margin makes a refund before the settlement much less likely, but
cannot rule it out. Work done before the settlement is unpaid if the settlement fails.

**Order.** Jobs are ordered by `tip / max(max_cycles, min_job_cycles)` (`runtime.min_job_cycles`, default
1,000,000). If all jobs of a batch are of one service and a job of another service waits, that job gets the last
place. With one place the services take turns. A service with 6 failed runs within 100 blocks is skipped until 100
blocks after the sixth.

**Attempts.** Only a temporary failure is tried again, with at most three runs per job cell. Temporary means: the
node cannot be reached, does not answer in time or its indexer is behind; the service was revoked or disabled; a
transaction that was sent is not committed; or the whole batch was aborted. After any other failure the job cell is
not tried again by this runner: for example a service error, all cycles or the wall time used, an invalid skeleton,
or a transaction the node refuses. Those runs and sent transactions that are not committed count as failed runs
of the service; the other temporary failures do not.

**Final states.** `runtime.confirmations` (default 24, minimum 1) is the depth at which a transaction is final: the
tip is at least that many blocks above its block, and the block hash is still the one on the main chain. Nothing is
final while the runner's node is not Synced. Then no job cells are stored and no waiting runs change; submitted
transactions are still followed. A job cell that is missing from the list does not make a run `Lost`. The runner
searches the transaction that spent the cell and waits until it is final. If the cell is live, the run continues. If
the spending transaction is an earlier settlement of this runner, the run follows that one.

**Settlements.** The runner saves the skeleton of each run and the transaction that created its wallet input. It
stores the signed settlement in the wallet journal (`docs/architecture.md`) before sending it. Then:

- **No clear answer from the node**, or the node does not know the transaction later: the run waits, and the same
  transaction is sent again, unless the service was revoked.
- **The node names another cell than the job's** (wallet, config, registry or skeleton): the runner reloads it and
  builds the settlement again, at once or at the next block. A settlement that was dropped, or whose block left the
  chain and that the node does not have any more, is also built again. This happens at most **3 times** per run; after
  a dropped parent it does not count. The service does **not** run again, and it stays the same attempt.
- **The node names the job cell, or reports a conflict:** the chain decides, as described above. This does not hold
  back the next batch. A job cell that is still live after 10 blocks gets a new settlement (it counts as one of the 3).
- **Any other refusal** ends the run as `Rejected`.

Within a batch, each settlement spends the wallet output of the one before it. The jobs closest to their expiry come
last. A settlement that could not be built again for 30 blocks is given up, and so is one that cannot be sent again
and that the node has not known for 30 blocks. After 500 blocks a pending one no longer holds back the next batch. It
is still followed, and its cells stay reserved.

**Restart.** When the runner starts, runs in `Running`, `Scheduled`, `Paused` or `Completed` go back to
`Queued`; `Submitting` and `Committed` runs are followed on. A start is counted before the service runs and before
its transaction is built, also when it is built again. It stays counted when the runner ends during that work. After
**3 interrupted starts** of a job cell its run becomes `Failed` (or `Rejected`, if its settlement was being built
again) with the reason, and the job is not tried again. A requested stop of the runner does not count. Jobs that were
active at the same moment are counted together.

**Isolation.** Each service's runs have their own sandbox thread, and building and sending each transaction is a
task of its own. An unexpected failure there makes only that service's runs, or only that run, `Failed`.

**Approval.** The runner checks that the service is approved and enabled before each run starts, before the
signature and directly before sending. When it no longer is, an active run is stopped and the run becomes
`Failed`. A change after the last check comes too late: a transaction that was sent cannot be recalled.
The service's stored data is kept.

**Batch abort.** If executing or submitting a batch fails as a whole, the runs of that batch still in
`Running`, `Completed` or `Scheduled` become `Failed` (one attempt each), so the next batch can start.

**Attestation.** No run starts while the runner's registry attestation is expired (its `expiry_ms` is not
after the chain clock of the config cell). The same holds without a registration or a runner wallet cell. The jobs
stay waiting and the jobs page shows "This runner cannot settle jobs now"; the log has the details.

**Pause rule.** The R2 and resource holds pause only runs that have not started yet. A run that has
started finishes, within `max_job_wall_seconds`. This does not apply to a service that is revoked or disabled
(see Approval).

A service must tolerate being run more than once for one job cell.

App integration (building job cells from a front end, costs, failure modes): [`docs/integrating-an-app.md`](../docs/integrating-an-app.md).
