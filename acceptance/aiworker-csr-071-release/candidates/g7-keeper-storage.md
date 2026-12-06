# Scan candidates, group g7-keeper-storage: Keeper, job selection and service storage

Unverified output of the Claude Security plugin scan of commit `dfcee63` (6 Dec 2026). Every statement here is a
claim to check against the code, not a fact. Line numbers refer to `dfcee63`.

## C4: Anyone can make every runner skip an approved service by creating six cheap jobs with max_cycles = 1 per 100 blocks

- Location: `runner/src/keeper.rs:1564` (Submission::fail)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-645; reports merged: 4
- Preconditions:
  - The Service Runtime is enabled (off by default) and the target service is approved
  - The attacker can lock about 1,500 to 3,000 CKB, plus the advertised tips, for a short time
- Impact: The attacker can stop a chosen approved service on every runner for as long as they continue. Honest paying jobs for it are not run, deadline jobs can expire, and runners lose tips. The cost is transaction fees and a few thousand CKB of refundable capital.

Rationale: Source: an on-chain job cell that anyone can create. Its max_cycles, payload and max_fee_shannons are chosen by the creator. Sink: every non-temporary failure is recorded against the service, not against the job or its creator. After six of these within 100 blocks, jobs::select excludes all jobs of that service for 100 blocks, including other users' jobs. I followed the whole path. select has only an upper bound on max_cycles (AboveMaxCycles). tip_rate raises max_cycles to min_job_cycles for ranking only. The trial settlement never looks at cycles. start_group passes job.max_cycles.min(limit) to the VM, so a value of 1 always ends in CyclesExceeded, whatever the service's code does. node_unavailable is false, so the failure counts. The project's own test a_service_with_six_failed_runs_is_skipped_for_100_blocks triggers the skip with exactly max_cycles = 1. docs/decisions.md calls this a known limit and says min_ckb_per_mcycle > 0 makes it more expensive. A failing job never pays its tip, so that setting only raises the capacity the attacker locks for a short time. Nothing in the code prevents the attack.

Exploit scenario: The attacker picks an approved service. They create six OnDemand jobs for it with max_cycles = 1, a max_fee_shannons that passes the trial settlement, an advertised tip above the honest jobs' tips, and an expiry_block just past the margin. Each needs about 254 CKB of capacity plus the advertised tip. Every runner with that service approved executes them, and each one fails with cycles_exceeded. With the default of two places per batch, the service is marked failing within about three blocks, and all its jobs show service_failing for 100 blocks. After expiry_block the attacker refunds the cells, loses only transaction fees, and uses the capital for the next six jobs. When each skip ends, the new jobs rank first again.

Evidence (as the scan quoted it, line numbers may have moved):

    runner/src/jobs.rs:420 } else if j.max_cycles > cfg.limits.max_cycles_per_job {   // upper bound only
    runner/src/jobs.rs:424 } else if failing.contains(&j.code_hash.to_ascii_lowercase()) { Some(Exclusion::ServiceFailing)
    runner/src/keeper.rs:1050 max_cycles: job.max_cycles.min(limits.max_cycles_per_job),
    runner/src/keeper.rs:1589 return self.fail(e.run_id, Failure { temporary: node_unavailable, text });
    runner/src/keeper.rs:1563 if !why.temporary { self.st.db.record_failure(id, self.tip, true)?; }
    runner/src/db.rs:1384-1388 b.windows(MAX_FAILED_RUNS).any(|w| ... last - w[0] < FAILED_RUNS_WINDOW && tip < last + FAILED_RUNS_WINDOW)
    runner/src/keeper.rs:2865 let fails = job_data(TIP, MAX_FEE, 1, 5000, &refund(), 1);

Snippet:

                self.st.db.record_failure(id, self.tip, true)?;

Scan recommendation: Do not count failures that the job creator can cause against the whole service. This includes cycles_exceeded when the job's max_cycles is below the runner's limit or a minimum, non-zero exits that depend on the payload, and skeletons that exceed the job's max_fee_shannons. Refuse jobs whose max_cycles is below a minimum, for example runtime.min_job_cycles, before running them. Track failures by creator (for example by refund_lock_hash or the lock that funded the job). When a service has many failures, reduce its share of places instead of excluding it, so jobs from other creators still run.

## C25: Anyone can make runners skip an approved service: six nearly free jobs with max_cycles = 1 trip the per-service failure lockout

- Location: `runner/src/db.rs:1387` (Db::failing_services)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-645; reports merged: 1
- Preconditions:
  - The service runtime is enabled and the target service is approved on the runner
  - The attacker can fund six small job cells per round (refundable after expiry)
- Impact: The service is unavailable to its legitimate users on every runner that approved it, for about 100 blocks per round. Repeated rounds keep it unavailable most of the time. Time-critical jobs expire and runners lose the tips. The attacker pays only transaction fees and locks some refundable CKB.

Rationale: Source: the job cell's max_cycles field, chosen by any chain user. Sink: the per-service lockout decision in failing_services. It counts failures by service, whoever created the jobs, and excludes every job of that service. Checked: jobs::select has only an upper bound on max_cycles. runtime.min_job_cycles affects only the ranking, and min_ckb_per_mcycle defaults to 0.0. The trial settlement never looks at max_cycles. start_group passes job.max_cycles.min(limit) to the VM, so a limit of 1 cannot end with Status::Ok. Submission::run then calls fail with a non-temporary Failure, which calls record_failure and sets failed_block for that service. A failed run pays no tip, and the job lock's refund path returns the capacity minus at most max_fee after expiry. Honest jobs with a higher tip rate can still be picked in the few blocks between two lockouts. docs/decisions.md mentions the weakness as a known limit, but nothing in the code prevents it.

Exploit scenario: The attacker creates six funded job cells for a target service with max_cycles = 1, expiry just beyond the margin, and a tip slightly above the competing jobs. With two places per batch, each runner that approved the service runs them in about three batches. All six fail on the cycle limit. Every job of that service is then excluded as service_failing until 100 blocks after the sixth failure. The attacker refunds the expired cells and repeats when the window ends.

Evidence (as the scan quoted it, line numbers may have moved):

    runner/src/db.rs:14-15 MAX_FAILED_RUNS = 6; FAILED_RUNS_WINDOW = 100
    runner/src/db.rs:1382 blocks.entry(service.to_ascii_lowercase()).or_default().push(block);
    runner/src/jobs.rs:420 } else if j.max_cycles > cfg.limits.max_cycles_per_job {   // only an upper bound
    runner/src/jobs.rs:424 } else if failing.contains(&j.code_hash.to_ascii_lowercase()) { Some(Exclusion::ServiceFailing)
    runner/src/keeper.rs:1050 max_cycles: job.max_cycles.min(limits.max_cycles_per_job),
    runner/src/keeper.rs:1584 if o.status != Status::Ok { ... return self.fail(e.run_id, Failure { temporary: node_unavailable, text });
    runner/src/keeper.rs:1563-1564 if !why.temporary { self.st.db.record_failure(id, self.tip, true)?; }
    runner/src/config.rs: min_ckb_per_mcycle: 0.0, max_concurrent_jobs: 2

Snippet:

                    last - w[0] < FAILED_RUNS_WINDOW && tip < last.saturating_add(FAILED_RUNS_WINDOW)

Scan recommendation: Do not count failures that the job creator controls towards the shared limit. A run that stopped at the job's own max_cycles, below the runner's limit, should only end that job cell. Refuse jobs with max_cycles below a floor. Count the remaining failures per job creator (for example per refund lock) as well as per service, and lower the service's priority instead of excluding it completely.

## C26: Any job creator can pause an approved service on every runner: six self-failing, refundable jobs lock it for 100 blocks, repeatable

- Location: `runner/src/db.rs:1385` (failing_services)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-645; reports merged: 1
- Preconditions:
  - The runtime is on (not mainnet in this release, where it is locked in code) and the operator has approved the service
  - The attacker has enough CKB to lock in about a dozen job cells; it is refundable after expiry
  - To prolong the outage, the attacker's jobs must offer a higher tip rate than the honest jobs; the tip is not paid when the run fails
- Impact: Anyone with some CKB can stop all jobs of a chosen service on every runner that approved it, for as long as they keep refundable capital locked. Job creators lose the automated execution, including time-limited finalizations, and operators lose the tips.

Rationale: Source: the fields of job cells that anyone can create on chain (`max_cycles`, `payload`). Sink: `failing_services`, which counts failures per service ID only, whoever created the job or caused the failure. `jobs::select` then excludes every job of that service. A creator can make a run of any approved service fail every time. `max_cycles = 1` always ends in cycles_exceeded, because there is an upper bound but no lower one. A malformed payload works too: crowdcell-finalize exits with 3. Each such run is a permanent failure and counts. I checked the defenses. The trial settlement is built without a skeleton and before the run, so a funded job with a tiny `max_cycles` or a bad payload passes it. `min_ckb_per_mcycle` defaults to 0, and a high tip is only offered, never paid, because a failed run is not settled. `min_job_cycles` affects only the ranking. Each failed job cell is not tried again, but the attacker just uses another one. The job lock's refund path (csr-job-lock/src/main.rs:284-291) returns the capacity after expiry without a runner signature. The existing test `a_service_with_six_failed_runs_is_skipped_for_100_blocks` uses `max_cycles = 1` jobs and shows the service being skipped. I did not run it.

Exploit scenario: The attacker creates six or more job cells for the `crowdcell-finalize` service ID, or any other approved service. Each has `max_cycles = 1`, valid funding, a findable refund lock, an expiry more than 30 blocks ahead, and a tip rate above the honest jobs. Every runner that approved the service picks these first, two per block by default, and all of them fail. After the sixth failure, each runner excludes all jobs of that service as `service_failing` for 100 blocks. More prepared cells with higher tips are picked first when the pause ends, which starts the next pause. Expired cells are refunded and reused, so the attacker locks up capital (about 260 CKB plus the offered tip per cell) and pays only transaction fees. Honest jobs, such as campaign finalizations, do not run during this time and can miss their expiry.

Evidence (as the scan quoted it, line numbers may have moved):

    db.rs:14-15  MAX_FAILED_RUNS = 6, FAILED_RUNS_WINDOW = 100
    db.rs:1382  blocks.entry(service.to_ascii_lowercase()).or_default().push(block);   // keyed by service only
    db.rs:1385-1387  b.windows(MAX_FAILED_RUNS).any(|w| { ... last - w[0] < FAILED_RUNS_WINDOW && tip < last.saturating_add(FAILED_RUNS_WINDOW) })
    jobs.rs:420  j.max_cycles > cfg.limits.max_cycles_per_job   // upper bound only
    jobs.rs:424  } else if failing.contains(&j.code_hash.to_ascii_lowercase()) { Some(Exclusion::ServiceFailing)
    keeper.rs:1050  max_cycles: job.max_cycles.min(limits.max_cycles_per_job),
    keeper.rs:1584-1589  if o.status != Status::Ok { ... self.fail(e.run_id, Failure { temporary: node_unavailable, text }) }
    keeper.rs:1563-1564  if !why.temporary { record_failure(id, tip, true) }
    crowdcell-finalize/src/main.rs:35  Err(_) => return EXIT_BAD_PAYLOAD,
    keeper.rs:2867 (test)  job_data(TIP, MAX_FEE, 1, 5000, ...)   // 8 max_cycles=1 jobs: 6 run, then all are service_failing

Snippet:

                b.windows(MAX_FAILED_RUNS).any(|w| {

Scan recommendation: Do not let failures that the job creator can cause pause the whole service. Count failures per creator (for example by refund lock hash) and back off only that creator's jobs. Leave out cycles_exceeded when the job's own `max_cycles` was below the operator's limit, and leave out failures caused by the payload. Set a lower bound for `max_cycles`. If a pause for the whole service must stay, require failures from several distinct creators, and still allow a small quota of jobs from creators with no failures.

## C58: Any job creator can make runners skip an approved service for 100 blocks with jobs that fail under their own cycle limit

- Location: `runner/src/keeper.rs:1589` (Submission::run)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-405; reports merged: 1
- Preconditions:
  - Runtime enabled by the operator (default off) on a non-mainnet network (mainnet runtime is locked)
  - The targeted service is approved and listed in runtime.allowed_services
  - Attacker holds enough CKB to fund about six job cells until they expire (refundable)
- Impact: Availability: honest jobs of the targeted service are not run by any runner that approved it, in repeatable 100-block windows, at almost no cost to the attacker. No effect on confidentiality or integrity, and no loss from the runner wallet.

Rationale: Source: job cell data (max_cycles, tip_shannons), which any chain user can create for an approved service. Sink: a run that fails because of the creator's own max_cycles is recorded as a permanent failure of the service (keeper.rs:1589 -> 1564), and six such failures within 100 blocks make db.failing_services skip every job of that service, including honest tipped ones. The tip is only collected in a settlement, which a failed run never sends, so a minimum tip rate (min_ckb_per_mcycle) does not raise the cost beyond capacity locked until expiry. Open points: docs/decisions.md:909 lists this as a known AD10 limit; the runtime is locked on mainnet (network.rs:116), so the impact is on testnet/devnet runners; the mechanism itself is shown by the project's own test keeper.rs:2862-2886.

Exploit scenario: An attacker creates six job cells for a popular approved service with max_cycles = 1, a large declared tip so they rank first, a valid refund lock and enough max_fee to pass the trial settlement, and an expiry just past the 30-block margin. Each runner that approved the service runs them in two or three ticks; every run exhausts its 1 cycle and is counted as a failure of the service. The service is then skipped by all those runners for 100 blocks, so honest job creators' tipped jobs are not run. The attacker refunds the cells after expiry and repeats with six new cells every ~100 blocks, paying only transaction fees.

Evidence (as the scan quoted it, line numbers may have moved):

    runner/src/jobs.rs:201-221 decode takes max_cycles and tip_shannons from the attacker's job cell -> runner/src/jobs.rs:420 select checks only an upper bound on max_cycles, no minimum -> runner/src/jobs.rs:140-142 rank uses the declared tip, so a large unpaid tip puts the job first -> runner/src/keeper.rs:1050 VM limit is job.max_cycles (e.g. 1) -> runner/src/keeper.rs:1584-1589 non-Ok outcome (cycles exhausted) becomes Failure{temporary:false} -> runner/src/keeper.rs:1563-1564 record_failure(id, tip, true) -> runner/src/db.rs:1367-1389 failures grouped by service code_hash, 6 within 100 blocks = skipped -> runner/src/jobs.rs:424 every job of the service gets ServiceFailing -> runner/src/chain.rs:2251-2255 tip and fee are taken only in a settlement, which a failed run never sends -> runner/src/keeper.rs:2862-2886 project test: eight max_cycles=1 jobs make the service skipped until block 1104

Snippet:

                return self.fail(e.run_id, Failure { temporary: node_unavailable, text });

Scan recommendation: Do not count failures that the job's own terms cause (cycle or wall-time exhaustion under a creator-chosen max_cycles, or service errors on the creator's payload) against the service as a whole. Either attribute them to the job's creator (for example by refund_lock_hash), or enforce a minimum max_cycles (for example min_job_cycles) before running and only count exhaustion above that floor. Correct docs/decisions.md:909: a minimum tip rate does not make this more expensive, because the tip of a failed run is never paid.

## C39: Any job creator can flush the shared 1,024-entry refund-lock table, so runners stop running long-lived repeating jobs

- Location: `runner/src/db.rs:1414` (Db::put_refund_lock)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-410; reports merged: 1
- Preconditions:
  - The runtime is enabled and the service of the repeating job is approved
  - The repeating job has run about 15 times or more, and its interval is longer than the time needed to insert 1,024 other locks
  - The attacker can fund the job cells (refundable), all at once or in batches
- Impact: Someone else's repeating job is no longer run by any affected runner until it expires. Its remaining runs are lost, and its capacity stays locked until the refund. Runners cannot recover on their own, because the script is out of reach of the search. The attacker's CKB is refundable.

Rationale: Source: refund_lock_hash and its on-chain script, chosen by any chain user. Sink: the DELETE that keeps only the 1,024 newest refund locks, shared by all jobs. Keeper::trial calls refund_lock, which stores the script, before trial_settlement decides whether the job can be settled. A job that is then refused (for example max_fee_shannons = 0 gives FeeAboveLimit) still adds an entry. It is never run and never counts as a failure. Up to 24 checks by tip rate are made per block, and pick goes past refused jobs, so about 43 blocks replace the whole table. An entry is refreshed only when its own job is checked or rebuilt. A repeating job with a longer interval is therefore evicted between runs. After that, only Chain::find_lock can find the script. It reads at most 16 transactions and uses one per earlier run, so it fails after about 14 runs (docs/integrating-an-app.md says the same). The job is then excluded as RefundLockUnknown, also when the next run does not need the refund lock. Not settled: the exact eviction speed. It depends on the competing jobs' tip rates, the 30 s limit for checks per block, and batch_active. I checked these in the code but did not measure them.

Exploit scenario: A user has an hourly or daily Every job that has already run more than 15 times. Between two runs, the attacker creates 1,024 or more funded job cells for the same approved service. They can be created in batches, refunding each batch after it expires. Each cell has its own refund lock, placed on an output of the creating transaction, max_fee_shannons = 0, and a slightly higher tip rate. Each runner looks up and stores these locks, refuses the jobs, and deletes the user's entry. At the next due time the 16-transaction search fails, and every affected runner shows the job as refund_lock_unknown.

Evidence (as the scan quoted it, line numbers may have moved):

    runner/src/db.rs:18 const MAX_REFUND_LOCKS: i64 = 1024;
    runner/src/db.rs:1415 (SELECT lock_hash FROM refund_locks ORDER BY t DESC, rowid DESC LIMIT ?2)
    runner/src/keeper.rs:611 None => self.chain.find_lock(&job.outpoint, &job.refund_lock_hash).await?,
    runner/src/keeper.rs:615 st.db.put_refund_lock(&key, &hex::encode(s.as_slice()), now)?;
    runner/src/keeper.rs:629 Ok(None) => return Err(Exclusion::RefundLockUnknown),
    runner/src/keeper.rs:637 self.chain.trial_settlement(ctx, &run).await?;   // after the store
    runner/src/keeper.rs:82 const CHECKS_BY_RATE: usize = 24;
    runner/src/chain.rs:2134-2135 if draft.fee > job.max_fee_shannons... return refuse(Exclusion::FeeAboveLimit, ...)
    runner/src/chain.rs:2552 pub const REFUND_LOCK_REQUESTS: usize = 16;
    runner/src/chain.rs:2574-2575 if self.seen.len() >= REFUND_LOCK_REQUESTS { return Ok(None); }

Snippet:

                    "DELETE FROM refund_locks WHERE t <= ?1 OR lock_hash NOT IN

Scan recommendation: Store a refund lock only after the trial settlement is accepted. Never evict the lock of a live, approved repeating job: exempt locks that live job cells refer to. Limit the entries that unproven jobs can add. Do not require the refund lock for runs that recreate the job cell. In the longer term, put the refund script in the job data or save it when the job has run successfully.

## C14: The verified-cell cache keeps each cell's whole creating transaction in memory, so job creators can push every runner past its 256 MB limit

- Location: `runner/src/presign.rs:90` (remember)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-770; reports merged: 2
- Preconditions:
  - The service runtime is on (not the default; testnet only today), the runner is registered with a usable attestation and wallet cell, and at least one service is approved
  - For the job-cell route: about 115,000 CKB locked for a time (the jobs can be refunded after expiry) and about 450 near-block-size transactions
- Impact: The whole daemon is killed, not only the job loop: dashboard, ping listener, renewal and delete_on_consume checks. On Linux (MemoryMax=256M) it keeps crashing while the cells stay live, for every runner that approves the service. Honest jobs active at each crash are counted as interrupted and fail for good after three. On Windows, where no limit is set, memory can grow to about 2 GB.

Rationale: Source: on-chain job cells and their creating transactions, which anyone can make, or the skeleton inputs of an approved service. Sink: the process-wide cache. `remember` copies only `cell.data`. `cell.output` (and an out point taken from a skeleton) is still a molecule view into the buffer of the fetched transaction, witnesses included. Each entry therefore holds up to about 512 KB, but only `data.len()` is counted (about 116 bytes for a job cell). The only limit that applies is 4096 entries, about 2 GB. `verify` fetches the transaction again for each out point, so cells from one transaction each hold their own copy. Entries stay after the cell is spent. `trial_settlement` calls `draft_run`, then `job_input`, then `verify`, before it checks `max_fee_shannons`. A job that can never be settled is therefore still cached. I checked that molecule uses reference-counted `bytes::Bytes`: the release build metadata in target/release/.fingerprint/molecule-*/lib-molecule.json lists `std` and not `bytes_vec`, and the code comment says the same about slices. I did not measure memory. The number of cells needed is calculated from the code.

Exploit scenario: 1. The attacker creates about 450 to 500 job cells for a service that runners approve. Each has `max_fee_shannons = 0`, a small tip, a distant expiry and a refund lock that appears in its own creating transaction. Each creating transaction is padded with witness data to about 500 KB. Witness data needs no capacity, and at the minimum fee rate each transaction costs about 0.005 CKB.
2. Every registered runner with the runtime on tries up to 24 of these jobs per block (more across services). Each is verified, cached and then refused with FeeAboveLimit. It is not run and stays live.
3. After about 20 blocks, the cache holds around 240 MB and systemd kills the process. After a restart the in-memory verdicts are gone, the same live cells are checked again, and the process is killed again.
4. The attacker gets the capital back through the refund path after expiry. An approved malicious service can do the same faster: each run can name 64 skeleton inputs from one padded transaction, about 32 MB per run.

Evidence (as the scan quoted it, line numbers may have moved):

    presign.rs:26 const CACHE_CELLS: usize = 4096;
    presign.rs:74-91 remember(): let len = cell.data.len(); ... if c.cells.len() >= CACHE_CELLS || c.data_bytes.saturating_add(len) > CACHE_DATA_BYTES { *c = Cache::default(); }
    presign.rs:88-90 // Own copy: a slice would keep the whole creating transaction in memory. / cell.data = Bytes::copy_from_slice(&cell.data); / c.cells.insert(..., cell);
    presign.rs:103-111 (Some(output), Some(data)) => Ok(VerifiedCell { out_point, output, data: data.raw_data() })
    chain.rs:2183 let job_input = self.job_input(job).await?;  (verify() at 2297, before the fee check at 2134)
    chain.rs:2424 let cell = presign::verify(&self.rpc, &point).await?;  (each skeleton input)
    keeper.rs:82-84 CHECKS_BY_RATE = 24, CHECKS_OTHER_SERVICE = 8, CHECKS_WATCHED = 8
    config/csr@.service: Restart=on-failure, MemoryMax=256M

Snippet:

        c.cells.insert(cell.out_point.as_slice().to_vec(), cell);

Scan recommendation: Store owned copies of all fields, for example rebuild `output` with `CellOutput::from_slice(cell.output.as_slice())` from a fresh buffer, and copy `out_point` too. Count the real size of each entry (output + data + key) against the byte limit. Add a test that caches small cells from large transactions and checks the memory kept.

## C19: Accepted trial verdicts keep the whole transaction in which the refund lock was found, for up to 4096 jobs and one hour

- Location: `runner/src/keeper.rs:672` (Keeper::settleable)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-770; reports merged: 2
- Preconditions:
  - The service runtime is on (testnet or devnet) with an enabled service, a registration and a free wallet cell
  - The attacker uses a different refund lock for each job, none of them already stored by the runner
  - The attacker can lock testnet CKB in the jobs and in the outputs with these locks
- Impact: An on-chain attacker can force out-of-memory restarts of the runner daemon. On Windows, where the unit sets no memory limit, the memory held can reach well over 1 GB on the node's machine. Fixing only the cache of verified cells would not stop this.

Rationale: Source: the transaction in which `find_lock` finds a job's refund lock. An on-chain job creator controls it. Sink: the long-lived `verdicts` map. `find_lock` returns a `packed::Script` that shares the allocation of the whole parsed transaction; Molecule accessors use `self.0.slice(..)`, as in the committed Molecule 0.9.2 code. `refund_lock` returns this object itself, and `trial` stores it in an accepted verdict. The 4096-byte limit on the script does not limit the memory held. Each job uses a new TxReader, so it parses and holds its own copy. This happens only when the lock is not yet in the database: a stored lock is parsed from its own small copy. The attacker therefore needs a different refund lock for each job. Locks already stored (up to 1024) do not hold memory again after a restart, so each crash needs new locks. I did not measure memory use; the sizes assume transactions of about 500 KB.

Exploit scenario: An attacker creates several hundred funded on-demand jobs for an enabled service. The jobs watch a cell that is never spent, so they are accepted but never run. Each job has a different refund lock hash, and the padded creating transaction of about 500 KB has an output with each of these locks. The keeper accepts up to 8 waiting jobs per block. Each accepted verdict holds its own copy of about 500 KB for an hour, so about 500 verdicts reach the 256 MB limit and the daemon is killed. The attacker gets the CKB back at expiry and can repeat this with new locks.

Evidence (as the scan quoted it, line numbers may have moved):

    chain.rs:2072-2073  if let Some(l) = tx.raw().outputs().into_iter().map(|o| o.lock()).find(|l| fits(l)) { return Ok(Some(l)); }   // a slice of `tx`
    chain.rs:2083-2090  lock_of(&point) ... return Ok(Some(lock));   // also a slice
    keeper.rs:611  None => self.chain.find_lock(&job.outpoint, &job.refund_lock_hash).await?,
    keeper.rs:637-638  trial_settlement(ctx, &run).await?; Ok(lock)
    keeper.rs:251  result: Result<packed::Script, Exclusion>
    keeper.rs:89,93  ACCEPTED_FOR = 3600 s; MAX_VERDICTS = 4096
    keeper.rs:672  self.verdicts.insert(job.outpoint.clone(), Verdict { result, until });

Snippet:

            self.verdicts.insert(job.outpoint.clone(), Verdict { result, until });

Scan recommendation: Return an owned copy of the script from `find_lock`, for example `packed::Script::from_slice(l.as_slice())`, which copies the bytes. Do this before the script is stored in a verdict or returned from `refund_lock`. Also limit the total script bytes held in `verdicts`.

## C20: Storage writes of an aborted run are kept, so a job creator can use max_cycles to store a secret without its deletion rule

- Location: `runner/src/runtime/host.rs:502` (Host::dispatch)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-460 (also CWE-459); reports merged: 2
- Preconditions:
  - The service runtime is on and the operator has approved a service that uses the documented order (kv_put, then delete_on_consume)
  - The attacker can post a funded job cell for that service
  - To harm other users, the attacker's job must create the entry first, and later jobs must not register the rule again
- Impact: A secret that should be destroyed when its cell is spent stays in service storage with no time limit, and later jobs can still use it. The attacker pays no tip and can recover the job capacity after expiry.

Rationale: Source: `max_cycles` in an on-chain job cell, chosen by any job creator. It is passed unchanged to the VM up to the operator's maximum; `jobs::select` has no minimum and the contract only decodes the field. Sink: `kv_put` writes durably during the run. The documented order then calls `delete_on_consume`, which charges 100,000 cycles before it saves the rule. This leaves a window about 100,000 cycles wide where the run ends with `CyclesExceeded` after the secret is stored but before its rule exists. I checked `runtime::run`, `Submission::run` and `Submission::fail`: none of them undoes storage writes. The job is marked ended, so this runner never runs it again to add the rule. The failed run is not settled, so no tip is paid. Not settled: which approved services will rely on this order. The bundled test service `dottest` does, and the specification prescribes it. A service that registers the rule first is protected by the consumed marker, but the specification says to store the value first. I did not execute this.

Exploit scenario: An approved service creates a secret for a cell, stores it with `kv_put`, then calls `delete_on_consume`. The attacker finds the cycle count after `kv_put` with `csr service run-local --max-cycles`. They post a job for that cell with `max_cycles` about 50,000 above that count. Each runner stores the secret and then stops with `cycles_exceeded`. Later jobs find the existing entry and use it. When the cell is spent, no rule matches. The secret stays on disk and the service can still read it. With `dottest`, a mode 2 job still reports `present` after the cell is spent.

Evidence (as the scan quoted it, line numbers may have moved):

    host.rs:502  match store.put(&key, &val) ...   // kv_put is on disk at once
    host.rs:544  if !charge_write(m, &mut st.storage_writes)? {  // delete_on_consume: +100,000 cycles before the rule is stored
    host.rs:240  m.add_cycles(STORAGE_WRITE_CYCLES)?;
    keeper.rs:1050 max_cycles: job.max_cycles.min(limits.max_cycles_per_job),  // only an upper limit
    keeper.rs:1584 if o.status != Status::Ok { ... return self.fail(...) }  // no storage rollback
    jobs.rs:420  } else if j.max_cycles > cfg.limits.max_cycles_per_job {  // no minimum
    spec/host-interface.md: "Safe order: first kv_put, then delete_on_consume, both in the same run"
    services/rust/dottest/src/main.rs:18-19  kv_put(...) != 0 || delete_on_consume(...) != 0

Snippet:

                    match store.put(&key, &val).map_err(storage_error)? {

Scan recommendation: Collect the storage changes of a run and commit them together only if it ends with status Ok, or add one host call that stores a value and its rule in one locked write. Until then, recommend registering the rule before `kv_put`; the consumed marker covers the gap.

## C60: Deletion rules for cells that can never be spent permanently use up the 256 slots shared by all users of a service

- Location: `runner/src/storage/mod.rs:312` (Store::delete_on_consume)
- Scan severity / confidence: MEDIUM / LOW (unverified); CWE-410; reports merged: 1
- Preconditions:
  - An approved service registers rules for out points that job creators choose
  - The service does not limit rules per user or remove old keys itself
  - The attacker can fund up to 256 job runs
- Impact: On each affected runner, the service can no longer register deletion rules, and a restart does not help. Secrets stored just before the failed call can stay without a rule. To recover, the operator must discard all of the service's rules, including the valid ones.

Rationale: Source: the out point an approved service passes to `delete_on_consume`, often taken from a job payload that anyone can create. Sink: each distinct (out point, key) pair uses one of 256 slots shared by the whole service, and rules never expire. `SpendWatch::check` can prove from the locally hashed parent transaction that an output index does not exist. It then only stops checking until the next restart; it does not free the slot. Nothing else removes such a rule: `apply` acts only on spent cells, and `kv_delete` runs only if the service calls it for that key. There is no limit per job and no operator command. The documented fix is to move `rules.bin` away, which loses every valid rule. Not settled: whether production services check out points before registering them or clean up old keys. The bundled test service `dottest` does neither. A live cell that its owner never spends has the same effect, even if the service checks that the cell exists, unless the service limits its users. I did not execute this.

Exploit scenario: A service takes an out point from its job payload and calls `kv_put`, then `delete_on_consume`. The attacker submits jobs with out points such as `<real transaction hash>:<index past the last output>`, with a different index each time, until the service has 256 rules. The default minimum tip rate is 0. From then on, every rule for another user returns code 10. If the service just returns an error, as `dottest` does, the value it has already stored stays there without a rule.

Evidence (as the scan quoted it, line numbers may have moved):

    mod.rs:34   pub const MAX_RULES_PER_SERVICE: usize = 256;
    mod.rs:311  if rules.rules.len().saturating_add(rules.consumed.len()) >= MAX_RULES_PER_SERVICE {
    mod.rs:312      return Ok(Put::QuotaExceeded);
    mod.rs:308  if rules.rules.contains(&rule) {  // only an exact (out point, key) duplicate is merged
    consumed.rs:267-270  // ... this cell can never exist  ->  wait.next = u64::MAX;  the rule stays in rules.bin
    host.rs:543 let op: [u8; 36] = read_mem(m, a2, 36)?  // any out point is accepted
    services/rust/dottest/src/main.rs:18-19  the out point comes from the job payload

Snippet:

                return Ok(Put::QuotaExceeded);

Scan recommendation: Do not keep a rule for an output that its verified parent transaction does not have. Free the slot safely, for example by replacing the rule with the existing marker in a way that does not use a shared slot, or by refusing the rule when it is registered. Limit new rules per run and reserve slots so one user cannot take them all. Give the operator a command that lists rules and removes selected ones, instead of requiring the whole file to be discarded.
