# Pass 5: chain, jobs, settlement, catalog

Commit `78a411b` (v0.7.0). Built and tested offline in scratch copies made with `git archive`. No existing file was changed.

## Findings

"PoC" means that the named part was executed. The runner PoCs use a mock node on loopback. Most of them run the real
`Keeper::tick` with the real sandbox. "VM" means that CKB-VM also checked the result with the real scripts. No real CKB node was
used. Steps that were only read in the code are marked **not executed** in the details.

| ID | Title | Severity | Location | Evidence | Confidence |
|---|---|---|---|---|---|
| P5-1 | A fake RPC can **steal** wallet cells through a job settlement | **High** | `runner/src/chain.rs:154-170`, `:1129-1183`, `:1656-1684`, `:1745-1866` | [PoC](poc/P5-1.md) (full tick, VM) | High (signing, scripts), Medium (full attack) |
| P5-2 | `csr service publish --update` can lock the publisher's CKB behind a type script chosen by the RPC | **Medium** | `runner/src/publish.rs:71-90`, `:361-402`, `:431-441`, `runner/src/chain.rs:335-371` | [PoC](poc/P5-2.md) (full command, VM) | High (signing, scripts), Medium (full attack) |
| P5-3 | Jobs that can never be settled run three times for free, and impossible jobs go first | **Medium** | `runner/src/jobs.rs:116-118`, `:286-319`, `runner/src/keeper.rs:291-317`, `:507-580`, `runner/src/chain.rs:1772-1779`, `:1857-1865` | [PoC](poc/P5-3.md) (full ticks) | High |
| P5-4 | The skeleton guard does not protect registrations of the old deployment | **Medium** | `runner/src/chain.rs:1941-1950`, `:2123-2146` | [PoC](poc/P5-4.md) (guard, signing, VM) | High (guard, A8 scripts), Medium (full attack) |
| P5-5 | Stored run results are loaded on each batch check and can exceed the service's memory limit, also after a restart | **Medium** | `runner/src/db.rs:656-675`, `:688-696`, `:726-740`, `runner/src/keeper.rs:293`, `:523-525`, `runner/src/web/routes.rs:250-258` | [PoC](poc/P5-5.md) (database, memory) | High (memory), Medium (crash loop) |
| P5-6 | A job can run just before it expires and be refunded before settlement (the note from pass 6) | **Low** | `runner/src/jobs.rs:298`, `runner/src/keeper.rs:211-250`, `:599-616` | [PoC](poc/P5-6.md) (keeper part), CKB source | High (runner), Medium (race) |
| P5-7 | One replaced settlement drops all later ones in its batch | **Low** | `runner/src/keeper.rs:507-617`, `:645-665`, `runner/src/chain.rs:1867-1883` | [PoC](poc/P5-7.md) (keeper part) | High (runner), Medium (replacement) |
| P5-8 | Any dead input or dep marks a live job as `Lost` for good | **Low** | `runner/src/keeper.rs:42-44`, `:599-616`, `:669-675` | [PoC](poc/P5-8.md) (full ticks) | High (runner), Medium (how often) |
| P5-9 | Job creators can cause many node requests | **Low** | `runner/src/chain.rs:1695-1738`, `runner/src/keeper.rs:217`, `:271-288`, `:482-504` | [PoC](poc/P5-9.md) (request counts) | High (counts), Medium (effect) |
| P5-10 | A registration refresh signs a payout lock that the RPC chose | **Low** | `runner/src/chain.rs:698-726`, `:1497-1552` | [PoC](poc/P5-10.md) (signed transaction) | High (signing), Medium (chain) |
| P5-11 | `Settled` is final after one confirmation | **Low** | `runner/src/keeper.rs:42-44`, `:632-644`, `runner/src/db.rs:795-813` | Code | High (code), Medium (effect) |
| P5-12 | Interrupted runs do not count as attempts | Info | `runner/src/db.rs:782-792`, `runner/src/run.rs:525-529` | Code | High |
| P5-13 | The mainnet lock does not cover `csr service run-local` or approvals | Info | `runner/src/service.rs:82-133`, `runner/src/main.rs` (`RunLocal`), `runner/src/registry.rs` (`act`) | Code | High |

## Answers to the two extra questions

**1. Can a job creator get a run just before expiry and then refund before settlement? Yes (P5-6).**
CSR selects a job while `tip < expiry_block`. By the CKB rules in the source, a node can accept the refund into its pool from
`tip = expiry_block − 3`. CSR does not see refunds that are only in the pool. The service then runs, the settlement is refused,
and the run ends as `Lost`. Storage changes stay, and the creator pays only the refund fee. **P5-3 is easier:** it needs no race
and gives **three** free runs per job cell.

**2. Which transactions have the P8-1 problem? All of them.** None checks its input capacities before signing. Only
`submit` has no signing step: it sends a transaction that was signed elsewhere.

| Transaction | Inputs whose capacity is trusted | Checks before signing | Worst result with a fake RPC |
|---|---|---|---|
| **Settlement** (`build_run`) | First wallet cell, job cell, skeleton inputs | Job data and type args are parsed; skeleton inputs get the guard. **No check that the lock is the job lock.** | **Theft** (P5-1) |
| **`service publish --update`** | Manifest cell, publisher's plain cells | Manifest lock (from the RPC) must be the owner's. **The output's type script comes from the RPC.** | **Funds locked**, perhaps for ransom (P5-2) |
| `service publish` create | Publisher's plain cells | Code cell's lock and data (from the RPC) | Burned as a fee |
| `service publish --destroy` | Manifest cell, plain cells | Manifest lock (from the RPC) | Burned as a fee |
| `register create` (new) | Wallet cells | R2, attestation signature, stake, consent | Burned as a fee |
| `register create` (update) | Wallet cells, registration | As above, and the registration's lock | Burned as a fee |
| `register refresh`, also automatic | Wallet cells, registration | R2, the registration's lock, some attestation fields. **No attestation signature check.** | Burned as a fee; **payout, endpoint and prekeys from the RPC** (P5-10) |
| `register remove` | Wallet cells, registration | The registration's lock | Burned as a fee |
| Sweep, also automatic | Wallet cells | None (no R2 check) | Burned as a fee (P8-1 PoC) |
| Wallet send | Wallet cells | Amount, address | Burned as a fee |

- **Why theft is only possible in the settlement:** it is the only transaction with an output whose amount depends on a claimed
  input capacity **and** whose lock is not the signer's. Everywhere else, the change goes back to the signer. A capacity that is
  reported too low is lost as a fee. A total that is reported too high makes the transaction invalid.
- **R2 is not a defence here.** The same fake RPC can also report Synced (P8-3). `publish` asks the **same** RPC in
  `test_tx_pool_accept`, so that check does not help either.
- **Wallet inputs are not checked to have the runner's lock** (P2-1). Exact lock checks belong in the same fix.
- **One shared function should check every transaction before signing.** See the fix in P5-1.

## Result

- **Fix P5-1 first, together with P8-1.** It turns the P8-1 fee loss into theft. The two need the same fix, and P5-2 and P5-10
  need most of it.
- **Then check that a job can be settled before running it (P5-3).** The same check covers P6-4 and P6-8, and an expiry margin
  (P5-6) belongs there too. **P5-4 also needs a fix soon:** old registrations can still be live, because the migration guide
  says they can be reclaimed later.
- **Testnet and mainnet.** P5-1 and P5-3 to P5-11 need a registration, the runtime or the job code, which are locked on
  mainnet today. **P5-1 must be fixed before the mainnet runtime is unlocked.** `csr service publish` is refused on mainnet.
- **Tests:** all **11 runner PoC tests** and **3 CKB-VM tests** pass. I extracted the code from the PoC files and ran it in a
  fresh export. For a PoC, **a pass means that the problem exists**. I did not run the full existing test suites. The four A8
  contracts that I rebuilt from commit `5c2b026` have the code hashes in `deployments-testnet-a8.json`.

**Severity.** P5-1 has the same local precondition as P8-1, which is Medium. It is High because the attacker **gets the money**.
It also needs no operator action once the runtime is on and a service is approved. P5-2 needs a manual command at the right
time. P5-3 is Medium because any job creator can use it, but it does not directly cost wallet funds. P5-4 and P5-5 need a
harmful approved service, or an approved service that copies attacker data. P5-6 to P5-11 cost tips, time or correct
records, and need a race, special conditions or a fake RPC. I found no direct loss of keys or wallet funds from them.

---

## Details

### P5-1: A fake RPC can steal wallet cells through a settlement (High)

**Attacker and preconditions.** A local user who can answer on the RPC port, as in P8-1 (for example, while the node is down).
CSR runs on testnet with the runtime on, and at least one approved service can finish with exit code 0 on a payload that the
attacker chooses. Resource holds must not be active. **The runner does not need to be registered on chain,** because the fake RPC
can invent a registration and a config cell. The service can be honest, and its code is public, so the RPC can serve the real
bytes.

**Cause.** `build_run` calculates two outputs from capacities that the RPC reports:
- output 0, to the runner: the **wallet cell's claimed** capacity + tip
- output 1, to the job's refund lock: the **job cell's claimed** capacity − tip − fee

`job_cells` searches by the job lock but never compares the lock in the **answer**. The attacker can therefore present its own
plain cell as a job. The refund lock hash comes from the job data, and `find_lock` takes the script from the RPC.

**Scenario.** The PoC covers steps 2 to 4. Steps 1 and 5 were **not executed**.
1. The attacker takes the port and reports the node as Synced.
2. The wallet cell holds **100,000 CKB**, but the RPC claims **61 CKB**. The attacker's own 200 CKB cell is shown as a
   one-run job with **200 + 99,939 CKB**, and the attacker's lock as the refund lock.
3. The keeper runs the approved service, builds the settlement, **signs it with the wallet key** and gives it to the RPC.
4. Output 1 pays **100,138.99999269 CKB to the attacker**: the 200 CKB cell plus 99,939 CKB of the wallet, minus the fee. The
   outputs fit the real inputs, and the real fee is **731 shannons**. The attacker signs its own input afterwards. This does
   not change the transaction hash that the wallet signature covers. **CKB-VM accepts the transaction** with the real system
   lock. As a control, the attacker's input fails without its signature.
5. The attacker sends the transaction through a real node.

One settlement takes the first wallet cell except 61 CKB. From the code, the RPC could then report the transaction as committed
and present another wallet cell first, so it could repeat this for other cells. This was **not executed**.

**Why existing checks do not stop it.**
- The job lock would require the tip and the refund, but **it does not run**, because the real input does not have that lock.
  Output 1 of a last run has no type script, so `csr-job-type` does not run either.
- The service check works, but it protects the **code**, not the cells. Approval and the sandbox do not protect the settlement.
- `run_context` checks the claimed registration only against other data from the same RPC.
- The fee limit comes from the job, and the calculated fee looks normal.
- The system lock signs the inputs' out points, but not their capacities or locks.

**Fix.**
1. **Use one function to check every transaction before signing**, also in `publish`. For every input, fetch the creating
   transaction, rebuild the raw transaction **locally** and check that its hash equals the out point's `tx_hash`. Take the
   capacity, lock, type and data from that output. A fake RPC cannot forge this. It can still name a transaction that was
   never committed, but a transaction that spends its outputs is not valid on the real chain. An in-memory cache, or an input
   that was verified earlier in the same batch, can save requests.
2. **Check the verified cells:** every wallet input must have exactly the runner's lock, no type and no data. A job input must
   have exactly this deployment's job lock and the job type for the approved service ID, and the same data that was run.
3. **Check the finished transaction:** the total of the runner's outputs must be at least its inputs + tip. For wallet
   transactions, it must be at least the inputs − the intended payment − an absolute fee limit. Allow only expected locks,
   types and fees. Use checked arithmetic.
4. Add tests for false capacity, lock, type and data for **each** row in the table above.

Checking only the job lock in the answer is not enough, because the RPC can invent that too. P8-1's other fixes still help.

### P5-2: A publisher's CKB can be locked behind a foreign type script (Medium)

**Attacker and preconditions.** A process on the publisher's RPC port when the publisher runs `csr service publish --update`,
which includes `--deprecate`. It needs an existing manifest, its Type ID, and usually plain cells with more CKB.

**Cause.** There are three problems:
1. **Claimed capacities:** the new manifest output gets at least the manifest's **claimed** capacity, and the change is
   calculated from the other claimed capacities.
2. **Type script from a separate answer:** the output's type comes from a second `get_live_cell` call (`live_type`). It is
   **never compared** with the manifest script from the deployment, or with the Type ID.
3. **Dep group from the RPC:** `secp_dep_of` uses the transaction hash that the RPC gives for the genesis block and does not
   recalculate it. The attacker can create its own dep group with the real lock cells **and its own code**.

**Scenario** (PoC with the real `publish::run`). The manifest cell really holds 1,000 CKB and the plain cell 50,000 CKB.
1. The RPC claims the opposite and names a type script that allows creation but refuses every spend.
2. CSR signs the transaction. Output 0 holds **50,000 CKB** under the publisher's lock **and the attacker's type script**.
3. CKB-VM accepts the transaction with the real manifest contract, because the manifest may be destroyed by its owner.
4. The publisher then tries to spend both outputs **with a correct signature**. The change works. **The 50,000 CKB output
   fails** with the trap script's error. With this script, it stays locked.

A script that only unlocks the cell with the attacker's signature could be used for **ransom**. This variant was **not
executed**. Taking the port and sending the transaction on a real chain were also not executed.

**Why existing checks do not stop it.** `publish` checks the lock and the manifest data, but not the type script. The manifest
contract only controls cells with the manifest type. It cannot control a new cell with another type. `test_tx_pool_accept` and
`dry_run_transaction` ask the same RPC. The output shows the transaction hash, the Type ID and the fee. The Type ID comes from
the type script's **args** and does not show its code hash. An attacker could also use the real args with another code
hash. `--dry-run` would not reveal this.

**Fix.** Use the shared check from P5-1. Build the output type **locally** from the deployment's manifest script and the Type ID
that the user requested, and require the verified input to have exactly that type. Remove `live_type`. Use built-in system
dep groups for testnet and mainnet. Otherwise, rebuild the genesis transaction and check it and the dep group members against
known hashes. Show all outputs in `--dry-run`.

### P5-3: Jobs that can never be settled run for free, and impossible jobs go first (Medium)

**Attacker and preconditions.** Any job creator, if the service is approved and the job passes the runner's filters. The default
`min_ckb_per_mcycle` is 0. No fake RPC, registration or harmful service is needed. Most of the job's capacity can be refunded
after expiry.

**Scenario 3a: free runs** (PoC with full ticks). `build_run` checks these only **after** the service has run:

| Job | Service runs | Transactions sent | Final error |
|---|---:|---:|---|
| `max_fee_shannons = 0` | **3** | 0 | The fee is above the limit |
| Refund lock not found by CSR | **3** | 0 | The refund lock is not known |
| Control | 1 | 1 | None |

Each run changes stored data, and the changes stay. The counter reached 3. The creator never pays a tip, but the service does
its off-chain work, such as storing data or creating a signature that it stores or returns. **Every CSR runner that selects
the job can do this**, and a new job cell gives three more runs. The refund-lock variant only needs a refund lock that does not
appear near the creating transaction. `docs/decisions.md:275` describes how that search works.

From the code, the same happens in these cases, which were **not executed**:
- the job is underfunded (P6-4) or too large for its settlement (P6-8);
- an `AtEpoch` trigger is malformed. `trigger_due` can accept it, but CKB rejects the transaction (`InvalidSince`);
- the job lock's args start with `registry_type_hash` but are **longer**. `job_cells` uses the default prefix search
  (P2-1). Such a job can never be settled, but its capacity is also lost, so this variant costs the attacker money.

**Scenario 3b: impossible jobs go first** (PoC). `tip_rate` is the tip divided by the **creator's own** `max_cycles`. Two jobs
with a tip of 1,000 shannons and `max_cycles = 1` have a rate of 10 CKB per million cycles. They go before an honest job with
a 100 CKB tip, which is **10 million times as high**. They fail at once, but take both default batch places in each of
**three ticks**. The honest job runs only in the fourth. More job cells make it wait longer. Minimum tip settings help
only a little, because one cycle makes the rate extremely high. P6-4 found the same effect with false tips. This one
**needs no contract bypass**.

**Why existing checks do not stop it.** The contracts set no minimum for `max_fee_shannons` or `max_cycles`, and cannot know
whether a runner can find the refund script. `select` checks approval, expiry, the trigger, the watch, the **upper** cycle
limit and the tip rate. `MAX_ATTEMPTS` limits runs **per cell**, not per creator or service. "A service must tolerate being run
more than once" protects correctness, but does not stop free runs.

**Fix.**
1. **Before running a job, check that it can be settled.** Verify the job cell (P5-1). Check the trigger's format, the
   exact lock args, the capacity for the tip, fee and recreated or refund output, the job size and the expiry margin (P5-6).
   Find the refund lock first. Then build a trial settlement without a skeleton and compare the fee with `max_fee_shannons`.
2. **Set the skeleton's size limit and fee reserve before the run**, and reject jobs that cannot pay for them.
3. **Do not retry errors that will not change**, such as a fee that is too low. Retry only temporary errors. If a service
   uses all of its cycles, do not retry that job with the same limit.
4. **Rank jobs fairly:** require a sensible minimum for `max_cycles` and an absolute minimum tip. Limit failed runs per service,
   and keep some batch places for other services and for older jobs. A limit per creator is weak, because locks are free to create.
5. Document that work done before settlement is unpaid if settlement fails. Off-chain results cannot be made atomic with payment.

### P5-4: The skeleton guard does not protect old registrations (Medium)

**Attacker and preconditions.** A harmful approved service, or an approved service that copies a job payload into its skeleton.
The operator still has a **runner-owned A8 registration** from before contracts v3, with the same service key. The job must
be settleable.

**Cause.** `check_skeleton_input` protects the **current** deployment's dual lock and registry, but contracts v3 changed both:

| | A8 code hash | v3 code hash | Guard recognises A8 |
|---|---|---|---|
| Dual lock | `0xe81c8076…` | `0x1d934fbd…` | No |
| Registry | `0x411aceb3…` | `0xc047d403…` | No |

The A8 dual lock approves a spend when any input has the runner's lock. A8 also lets the owner destroy a registration. **Every
settlement has a wallet input signed by the runner**, so it provides both approvals. The guard exists to prevent exactly this
(F-SEC-001). This also answers pass 1's question about other locks that use the runner's authority.

**Scenario.** The PoC runs the guard on each cell. For the A8 cell, it also builds and signs the settlement:

| Skeleton input | Guard |
|---|---|
| v3 registration (control) | Refused |
| **A8 registration, 545 CKB** | **Accepted** |
| v3 dual lock with 32-byte args, not a registration | **Accepted** |

1. CSR signs a settlement with the A8 registration as input 2, and an output that pays **545 CKB to the attacker**.
2. The CKB-VM part uses the **byte-identical A8 contracts** and the real system lock. They accept the registration's spend with
   **only the wallet signature**. Without the wallet input, the dual lock refuses (error 6).

The VM test does not include the job. A service that builds this skeleton, and one full transaction with both parts, were **not
executed**. From the code, the skeleton can supply the old contracts as cell deps. The job lock does not forbid this input.

**Are such registrations still live? Not verified,** because the network was off. The release 0.3.0 migration guide
(`docs/install.md` at `2af2806`) told operators to remove the old registration before the update, "**or reclaim it later** with
the old release". The current `register remove` only searches for the current registry, so it cannot find it. A typical A8
registration holds about 543 CKB. The loss is this capacity, not the stake.

**The 32-byte gap** is a separate mistake. v3 uses 32-byte args for runner-owned cells, but the guard checks only 64-byte
args. The registry check still protects **current registrations**. Other cells with this lock are not protected. I know of
no normal CSR use for them. The guard tests have no 32-byte case.

**Why existing checks do not stop it.** The other checks cover the wallet lock, the current job lock and the current registry
type. They only check code hashes from one deployment. The live check and the capacity check both pass.

**Fix.**
1. Keep a permanent list of the code hashes of **all** CSR deployments for each network, including A7 and A8. Use it in the
   guard for every dual lock and registry. Check 32-byte and 64-byte args. Treat unknown versions and malformed args of a known
   dual lock as protected.
2. **Use an allowlist for skeleton inputs, if services can work with one.** A denylist cannot know every lock or type that
   accepts "an input has the runner's lock". Otherwise, use a separate key and cell for settlements that has no authority over
   other cells. The current job lock requires the registered key, so that needs a protocol change.
3. Add a way to find and remove old registrations with the current release, and tell operators to do so. Until this is fixed,
   **operators should remove old registrations before they approve services that create skeletons.**
4. Add tests with the real A8 code hashes and 32-byte args.

### P5-5: Stored run results can exceed the memory limit, also after a restart (Medium)

**Attacker and preconditions.** An approved service that returns a lot of data, or one that a job creator can make do so. The
jobs may fail. With P5-3, they cost no tips.

**Cause.** Each run can store a 64 KiB result, which takes **128 KiB as hex**, and 64 debug lines of up to 1 KiB. This data is
saved **before** CSR checks whether the run succeeded. Finished runs stay for 30 days, and longer while their job cell is
listed. `Keeper::queue` then loads **all** runs with **all** results and logs, although it only needs their out point and
state. It does this at each new block where no batch is active. `GET /api/jobs` also loads everything.

**Scenario.** In the PoC, **1,400 runs** with the largest results create a 263 MiB database. After 29 days, none are removed. One
`runs()` call used **266 MiB more memory**. The service unit sets `MemoryMax=256M`.
- With the default two runs per batch and fast failed runs, 1,400 runs take about **700 blocks**. With three attempts per
  job, this needs about 470 job cells. These can be reused over time after refunds. This estimate was **not executed**.
- If the service is killed, systemd restarts it after 5 s. If the keeper reaches `queue` again, it loads the same data
  **again**. This could become a **crash loop** that needs a manual fix of the database. The kill and the loop were **not
  executed**. With swap, the service may first become slow. Windows has no such limit in the installer (see P3-3).

**Why existing checks do not stop it.** There are limits per run, but none for the total size or number of rows.
`min_free_disk_gb` pauses new runs when the disk is nearly full, but **memory runs out long before that**. Pruning uses only
the age of a run. `queue` runs before resource holds are applied, so they do not stop it from loading the data.

**Other data that grows:** `refund_lock:<hash>` settings are **never** removed. A creator can use a new refund lock for
each job. Larger lock args store more data, but need more capacity for a time. Settlements are also kept for good, but each
one needs a settled job. The job cell table is replaced on each scan, so it does not keep old rows. Removed catalog entries
are kept too, but each needs a manifest cell. I did not measure these.

**Fix.**
1. In `queue`, use an indexed query that returns only the out points, states and attempt counts of the selected jobs. Use
   pages without results and logs in `/api/jobs`.
2. Store smaller results and logs, and store them separately. Set a total size limit and a limit per service, as well as the age
   limit. Remove the oldest large data first, but **keep the small records** that limit attempts.
3. Limit and expire the refund-lock cache, or store it with its job.
4. Add a startup step that cleans up large old data **before** anything loads it. Test it with a large database under 256 MiB.

### P5-6: A job can run just before expiry and be refunded (Low)

**Attacker and preconditions.** The creator of a job whose service is approved. They need the refund lock's signature (or a
lock that does not need one, P6-3), and must submit the refund at the right time.

**The time window** (from CKB source, **not executed on a node**). For a new transaction, `TxVerifyEnv::block_number` is
`tip + 1 + closest`, and the closest proposal distance is 2 (`ckb-script` 1.2.1, `verify_env.rs:84-87`; `ckb-chain-spec` 1.1.3,
`consensus.rs:48`). The `since` check compares this value with `expiry_block` (`ckb-verification` 1.2.1,
`transaction_verifier.rs:683-687`). This gives:

| Tip | Refund accepted into the pool | CSR can start the job |
|---|---|---|
| Below `expiry − 3` | No | Yes |
| **`expiry − 3` to `expiry − 1`** | **Yes** | **Yes** |
| `expiry` or later | Yes | No |

The refund can be **committed** from block `expiry_block`. CSR reads live cells from the chain, so it does not see a refund in
the pool. A run that starts earlier can also finish in this window. Each run can take up to 30 s by default, and runs of the
same service follow each other. The service's host calls can take longer (P1-10).

**Scenario** (PoC, keeper part). At tip 1000, the job expires at block 1001. In both cases, **the service runs and its storage
changes stay**. Without a conflict, the settlement is sent. If the mock node refuses it because of a pool conflict, the run
becomes `Lost`.

**The outcome is a race.** The settlement also stays valid after expiry. It can win if it reaches the miners first, or if the
refund does not replace it. If the runner's node already has the refund, a cheaper settlement is refused. The refund may also
be able to replace a settlement that was sent first, if it pays a higher fee. **Not verified:** the exact replacement and
proposal rules, because the `ckb-tx-pool` source was not available offline. P2-4 saw a real node replace a wallet transaction.

**Why existing checks do not stop it.** `select` only excludes jobs when `tip >= expiry_block`. Nothing checks the expiry again
after the run or before signing. The contract allows the refund and cannot see the run. `spec/job-cell-standard.md` says
that runs remain possible after expiry, but not that a run can be unpaid.

**Fix.**
- **Add a margin, and check it again before each run starts.** It must cover the planned work, settlement and some delay.
  For example, use at least 30 blocks **plus** the time for the rest of the batch, converted with a short block time. Check
  it against real settlement times, and make it a setting with a safe minimum. Check it again before signing. At that point,
  skipping the settlement does not undo the work, so a job that has already run should normally still be sent.
- Show "expires too soon" as its own reason, and add the minimum time to the spec and SDK.
- Checking the node's pool before a run can help, but does not replace the margin. A refund may be missing from that pool or
  arrive later.

**A margin makes this much less likely, but cannot rule it out.** Network delays, a full pool or a long reorg can still
make a settlement late.

### P5-7: One replaced settlement drops later ones (Low)

**Attacker and preconditions.** A job creator whose settlement is in the same batch as other jobs and **before** them. They must
make it invalid or replace it before it is committed. P5-6 is one way. Its exact pool behaviour was not verified.

**Cause.** Each settlement spends the wallet output of the one before it. If the first one is dropped, the later ones have a
missing input and **also become invalid**. The attacker can use P5-3b to put its job first.

**Scenario** (PoC, keeper part). The batch contains an attacker's job and an honest job.
1. Both settlements are sent. The second one spends the first one's wallet output.
2. The mock node reports both transactions as rejected, and the attacker's job cell as spent. The attacker's run becomes `Lost`.
   **The honest run becomes `Rejected`**, although its job cell is still live and nobody competed for it.
3. The honest job **runs again**. The service has now run three times for the two jobs. The honest job has used two of its
   three attempts. Three such failures stop this runner from trying that job cell again.

With 64 runs per batch, which is the highest setting, one replaced transaction could affect up to 63 others. This was **not
executed**.

**Why existing checks do not stop it.** The batch rule keeps CSR from starting another batch, but makes every later settlement
depend on the earlier ones. `track` looks at each run on its own and cannot tell that the parent transaction failed. CSR
discards the successful result instead of building a new settlement.

**Fix.** Use a separate verified wallet cell for each settlement when possible. Otherwise, put jobs near their expiry or with
other risks **last**. Store each run's result, skeleton and parent transaction. If only the parent failed, **build and sign a new
settlement without running the service again**, after all checks from P5-1. Do not count this as an attempt. Limit the batch
length, and use the shared wallet journal from P2-4.

### P5-8: Any dead input or dep marks a live job as Lost (Low)

**Preconditions.** A settlement is refused because **any** input or dep was spent or is missing. This can happen without an
attacker:
- The monitor updates its **config cell** after `run_context` has read it. Every update spends the old cell, and running the
  services can take minutes. The update interval is **not verified**.
- The registration cell is refreshed or updated.
- A wallet send or registration update that leaves no pending marker spends the wallet cell (P2-4).
- A skeleton input or dep is spent, so another user can cause this if the service uses that cell.

**Scenario** (PoC with full ticks). The node reports `Dead(OutPoint(0xb2…))`. This is the **config cell**; the job is
`0x21…`. CSR sets the run to `Lost` with the message "the job cell was spent by someone else". **The job cell is still
live.** After four more blocks, CSR has not tried it again. The service has run once, but this runner can no longer earn the
tip.

**Why existing checks do not stop it.** `is_conflict` looks for words such as `dead(`, `unknown(outpoint` or `rbf`, but **not for
the job's out point**. A match skips the `is_live` check. `Lost` is final and blocks new runs for this cell.
`docs/decisions.md:285` assumes that such errors always mean that someone else took the job. P8-5 is a different way to
reach `Lost`.

**Fix.** Read the out point from the error and compare it with the job's. If it is the wallet, config, registry or skeleton
cell, refresh it and build the settlement again **without running the service again**, if the skeleton is still valid. Stop
after a few tries. If the error is unclear, keep the run in a waiting state and check the chain. Use `Lost` only when the job
cell was spent by another **committed** transaction, with a few confirmations. Reload the config and registry cells just before
building each settlement. Add a test for each kind of input and dep.

### P5-9: Job creators can cause many node requests (Low)

**Attacker and preconditions.** Anyone who can create job cells. Part 1 needs an approved service and a job that passes the
filters. **Part 2 works for services that are not approved.**

**Part 1: finding the refund lock** (PoC). `find_lock` makes one `get_transaction` request for the creating transaction and
**one for each of its inputs**, even if they come from the same transaction. In the PoC, 1,000 such inputs cause **1,001
requests per attempt** and **3,003 for one job cell**, because a missing lock is not cached. Each answer can be a full large
transaction. `find_lock` can also follow earlier job cells for up to **64 steps**. This happens **after** the run, while the
keeper holds `wallet_tx`. It also happens on runs that do not need the refund lock. P1-3 is a similar problem, but it needs
a service that creates skeletons.

**Part 2: watched cells** (PoC). The keeper checks watched cells **before** it filters jobs by service. With 50 watched
jobs of an **unapproved** service, the mock got one `get_live_cell` **and** one `get_transaction` request per job and
block. Two blocks caused **100 of each**. Watched cells that are live need only the first. The requests run one after another
and repeat until the job is gone or the watched cell is known to be consumed. An out point that never existed stays unresolved.

**Cost and limits.** Part 1 needs a live cell for each input, usually at least 61 CKB each. Part 2 needs a job cell for each
watched cell. The attacker can get most of this capacity back. Each request has a 5 s timeout, but there is no total limit. I
did not measure the effect on a real node. The answers also have no size limit (P8-8).

**Fix.** Find the refund lock **before** the run, and only when it is needed. Request each transaction only once, and set limits
for requests, answer sizes and total time. Cache "not found" for a short time. A better solution is to include the refund
script in the job data, which needs a protocol change. Check watched cells only for approved jobs that pass all the other
filters. Remove duplicates, and limit the requests per block and per service. Take turns between jobs and wait longer after
each check.

### P5-10: A refresh signs a payout lock that the RPC chose (Low)

**Attacker and preconditions.** A fake RPC during a manual or automatic refresh of a runner-owned registration. For a change
that is valid on chain, it also needs a valid new attestation for the same identity, key and stake. CSR normally gets one from
the monitor during the refresh. The fake RPC must show matching values and the real registration's out point.

**Scenario** (PoC). The RPC shows the real registration with **another `payout_lock_hash`**. `refresh_registry_data` copies it,
and CSR signs and sends the transaction. From the code, it also copies `endpoint` and `prekeys`. The PoC's attestation signature
is a placeholder, because **`register_refresh` does not check it**. `register create` does. The contract would reject the
placeholder. The chain part was **not executed** here.

From the contract, the owner may change the payout, and the attestation does not cover it. P6-3 ran a payout change through
the owner path. False `prekeys` can also make the cell bigger, which locks more of the wallet's CKB in the registration.

**Effect.** After a real change, `run_context` refuses to settle jobs, because the payout is not the wallet. **This runner then
earns nothing until the operator registers again** (`register create`). Later refreshes would keep the wrong payout. CSR would
not pay tips to the attacker, so I found no theft through CSR. A wrong endpoint could also affect monitor checks. I did not
review the monitor.

**Why existing checks do not stop it.** The refresh compares the identity, key, network, stake, expiry and the cell's lock.
Apart from the runner's key, network and lock, the old values come from the RPC. It does not check the payout or the cell's
type script. `registry_cell` searches by type, but nobody compares the type in the answer.

**Fix.** Use the verified input from P5-1, and check its lock, its exact type and its data. For a runner-owned registration, set
the payout to the runner's lock hash. Take the endpoint from the config and the prekeys from local data or the verified cell.
Check the attestation's signature and lifetime, as `register create` does. The shared check should compare every field of the
registration's output with the expected value.

### P5-11: `Settled` is final after one confirmation (Low)

**Preconditions.** A reorg removes a block with a settlement, and that settlement is not committed again. For example, a refund
wins the race in the new chain.

**What happens.** `track` sets a run to `Settled` when the node first reports `committed`. It only follows runs in
`Submitting`, so it never checks this run again. `Settled` **also blocks new runs** for this cell, even if the job is live
again. The settlement row and the earnings total keep the tip. Later wallet transactions may depend on the removed output. The
job is not paid twice, because the chain only accepts one spend, but the records can be wrong. This comes from the code and was
**not executed**. A false RPC answer has the same effect. P1-13 describes the same gap for secrets.

**Fix.** Add a `Committed` state that stores the block **hash**. Use `Settled` and count the tip only after enough
confirmations. 24 is a common choice on CKB, but choose the number on purpose and document it. Before that, check each run at
new blocks. If the block is no longer on the main chain, follow the transaction again, or build a new settlement from the
saved result if the job is live. Show confirmed and unconfirmed earnings separately.

### P5-12: Interrupted runs do not count as attempts (Info)

This answers the note in pass 3 about a kill while CSR is sending a transaction.

| CSR is killed during | After the restart |
|---|---|
| `Running` or `Completed` | The **same** run is queued again, **without a new attempt** |
| `Submitting` | The run's hash was saved before sending, so `track` follows it. After more than 30 blocks as unknown, a live job becomes `Rejected` and can run again. |
| Sweep or refresh, after sending but before the marker is saved | The marker is missing, and the wallet may be used again (P2-4) |

The spec allows requeueing and says that services must accept more than one run. The gap is that **a job that kills CSR while it
is `Running` would run again after every restart, without a limit**. I know of no such job. The crash in P1-1 happens in
`Submitting`, so its attempts count, and P5-5 does not depend on the run state. This is Info because it only makes a
future sandbox crash worse. **Fix:** save a start counter before each run. After a few interrupted starts, stop retrying the
job and show the reason. Also handle a daemon kill by the operator, so that normal restarts do not block honest jobs for good.

### P5-13: The mainnet lock does not cover `run-local` or approvals (Info)

The keeper is locked on mainnet, and I found no way around this (see the table below). Two other functions do not check the
lock:
- **`csr service run-local`** does not check the network. With a mainnet config, it runs a local service with the **mainnet
  service key** and mainnet storage. The operator starts it on purpose, but `docs/security-model.md` says that the Service
  Runtime stays off on mainnet. P1-4 covers the other problems of this command.
- **`act`** saves service approvals on mainnet as well. They have no effect now, but **would become active after the unlock**
  if the runtime is on. Catalog entries and on-chain manifests are not available there yet, but a local service can be added.

**Fix.** Refuse `run-local` on mainnet, or use temporary keys and storage and describe the exception in the docs. Refuse mainnet
approvals while the lock is on. At the unlock, require every service to be approved again, with its current service ID.

---

## Checked and not reported as findings

| Suspected problem | Result |
|---|---|
| **Wrapping capacity sums with an honest node (P1-16)** | CKB adds output capacities with `safe_add` and normally rejects outputs above the inputs (`ckb-verification` 1.2.1, `transaction_verifier.rs:526-542`). The sum comparison is **skipped for valid DAO withdrawals**, where the DAO script checks it (**not verified**, its source was not available). Even then, `build_run` fixes the wallet output at wallet + tip. A skeleton cannot reduce it, so **I found no way to drain the wallet with an honest node**. Use checked sums anyway. |
| Very large wallet send | `wallet_tx` adds without overflow checks in release builds. A very large amount can wrap, but the huge output stays in the transaction, and CKB rejects it. A debug build can panic. Use `checked_add`. |
| A skeleton takes the tip or wallet funds with an honest node | Outputs 0 and 1 are fixed, the skeleton outputs may not exceed its inputs, and wallet cells are refused. The exceptions are the sums above and P5-4. |
| A skeleton creates a registration with the runner's key | The stake dep must come before the first dep group. A settlement starts with the system lock's dep group, and the skeleton's deps come later. The contract then fails with a stake dep error. Current registrations are refused as inputs. This comes from the code; no test was run. |
| A skeleton spends an unconfirmed wallet output of the same batch | `get_live_cell` only returns cells that are on the chain, so the skeleton is refused. This depends on the node's default. |
| Running code that the admin did not approve | A service must be `approved_enabled` **and** in `allowed_services`. `assemble` recalculates the service ID from the program, args and data cells in **every batch**, also for cached programs. A fake RPC cannot replace the code. P1-11 and P3-10 describe the remaining timing problems. |
| Service ID collision between a single program and a composite service | A program could use the bytes that a composite ID hashes, but those start with `CSR-SERVICE-v1`, so they are not an ELF file. At most, an admin who adds that cell by hand breaks the existing entry. |
| Double claim or replay of a job | The job cell can be spent only once. The database also stops a new run while one is active, settled or lost. A recreated job has a new out point. |
| Changing a manifest after the admin sees it | The contract fixes the code, data and args. Only text and links can change. See P3-10 for the missing ID check and P6-1 for false publishers. |
| SQL injection | Every value from the chain, API or RPC uses a parameter. The `format!` calls in SQL only use constants, fixed column names or generated `?` marks. |
| Overflow of SQL `SUM(tip_shannons)` | SQLite reports an error if the sum is too large. With real cells, this needs more CKB than a creator can realistically use, even with P6-4. A fake RPC could cause it. The effect is a catalog error. |
| Too many job, manifest or wallet cells | Lists are limited, and an incomplete job or catalog list does not mark anything as lost or removed. More than 20,480 wallet cells block wallet actions, but this costs an attacker at least 1.2 million CKB that they cannot get back. P8-8 covers large answers. |
| Mainnet lock: config | Release builds only accept `testnet` and `mainnet`. A `[devnet]` section is refused for both. |
| Mainnet lock: keeper, API, catalog | `runtime_state` returns `inactive`. `Chain::connect` fails without a mainnet deployment. Registration routes and commands are refused, except for `status` and `verify-consent`, which only read. The catalog and `publish` are off. A leftover `Submitting` row cannot start a run. Exceptions: P5-13. |
| A testnet setup connected to a mainnet node | `Chain::connect` checks the chain's name. A proxy can change it (P8-3), but each network has its own key folder. I found no cross-network use unless the operator copies keys. |
| Job decoding | The table reader checks the offsets, and the fixed fields have length checks. I found no panic from chain data in `jobs::decode` or `catalog::decode`. I did not fuzz them. |

## Important missing tests

| Area | Missing case |
|---|---|
| Every signed transaction | Wrong capacity, lock, type and data of each input; finished transaction against its expected outputs (**P5-1**, P8-1) |
| `publish` | A different type script from `get_live_cell`; a false system dep group (**P5-2**) |
| Job selection | Fee limit, refund lock, capacity, size, exact lock args and malformed `AtEpoch`, each **before** the run; very low `max_cycles` (**P5-3**) |
| Skeleton guard | Code hashes of all old deployments; 32-byte dual lock args (**P5-4**) |
| Database | Memory use with many large results; total size limits; cleanup at startup (**P5-5**) |
| Expiry | All blocks from `expiry − 4` to `expiry`; a refund in the pool; expiry during a run, with a real node (**P5-6**) |
| Batches | The first, middle or last settlement is dropped, without running services again (**P5-7**) |
| Send errors | A dead job, wallet, config, registry, skeleton input and skeleton dep, each on its own (**P5-8**) |
| Requests | Repeated and very large creating transactions; watched jobs of unapproved services (**P5-9**) |
| Refresh | Wrong payout, endpoint, prekeys and type; a false attestation signature (**P5-10**) |
| Reorgs and restarts | A settlement is removed, with and without a refund; a kill in every run state (**P5-11**, **P5-12**) |

## Areas not reviewed, and why

- **Files.** I read all the listed files in full: `chain.rs`, `jobs.rs`, `keeper.rs`, `catalog.rs`, `publish.rs`, `service.rs`,
  `run.rs` and `db.rs`. I also read `wallet.rs`, `renew.rs`, `registry.rs`, `app.rs`, `network.rs` and `node/rpc.rs`. I read
  only the relevant parts of `main.rs`, `config.rs`, the web code, the sandbox, the contracts and the specs. Other passes
  cover those.
- **Real node and chain.** The network was off, and I did not start a local node. This leaves open how the pool handles refunds
  and replacements, the exact error texts, settlements during clock updates, reorgs and whether A8 registrations are still
  live.
- **CKB source.** I used the offline crates for `since` and capacity rules. The sources of `ckb-tx-pool`, the indexer and the
  DAO script were not available.
- **Mock limits.** The mock does not check transactions. The CKB-VM tests for P5-1 and P5-2 run the scripts, and the tests
  check the capacity totals. Neither replaces the other rules of a full node. In P5-1 and P5-2, code cells that the scripts
  do not use are stand-ins. P5-4 leaves out the job, as described above.
- **Other.** I did not run Windows, fuzzing, long load tests or the daemon under its memory limit. I did not review the
  monitor's code or the JavaScript SDK. P5-11 to P5-13 have no PoC.
- **Fixes.** The fixes are designs. I did not implement or test them. The shared check, the expiry margin, the saved results
  and the wallet journal (P2-4) affect each other, so they should be designed and tested together.

## Confidence

The table lists the confidence for each finding. "High" covers the parts that were executed, or code paths that I read in
full. "Medium" covers the rest of an attack: taking the RPC port, real node and pool behaviour, race timing, or effects on a
real service. No finding has low confidence overall.
