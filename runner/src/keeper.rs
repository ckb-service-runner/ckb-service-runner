//! Keeper job execution: the run lifecycle, sandbox execution, the run transaction, submission and
//! settlement tracking (`spec/job-cell-standard.md`).
//!
//! Lifecycle of a run (one per job cell outpoint):
//! `Discovered → Queued → Scheduled → Running → Completed → Submitting → Settled | Lost`,
//! side exits `Failed` (execution or transaction building failed), `Rejected` (the node refused
//! the transaction while the job cell is still live) and `Expired` (the job reached its expiry
//! before it ran). `Paused` is a hold on runs that have not started yet (`Queued`/`Scheduled`
//! ⇄ `Paused`); a started run (`Running`) is never paused, it finishes within
//! `max_job_wall_seconds`.

use crate::app::AppState;
use crate::chain::{Chain, RunJob};
use crate::config::Config;
use crate::db::{JobRun, Settlement, MAX_INTERRUPTED_STARTS};
use crate::jobs::{self, Job, Plan, Trigger};
use crate::runtime::host::{ChainAccess, ChainError, HostState, MAX_QUERY_RESULTS};
use crate::runtime::vtx::{ckb_hash, VirtualTx};
use crate::runtime::{self, Limits, Status};
use crate::storage::Store;
use ckb_types::{packed, prelude::*};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const DISCOVERED: &str = "Discovered";
pub const QUEUED: &str = "Queued";
pub const SCHEDULED: &str = "Scheduled";
pub const RUNNING: &str = "Running";
pub const PAUSED: &str = "Paused";
pub const COMPLETED: &str = "Completed";
pub const SUBMITTING: &str = "Submitting";
pub const SETTLED: &str = "Settled";
pub const LOST: &str = "Lost";
pub const FAILED: &str = "Failed";
pub const REJECTED: &str = "Rejected";
pub const EXPIRED: &str = "Expired";

/// Runs that wait for execution.
const PENDING: [&str; 4] = [DISCOVERED, QUEUED, SCHEDULED, PAUSED];
/// Runs that block a new run of the same outpoint.
const BLOCKING: [&str; 10] = [
    DISCOVERED, QUEUED, SCHEDULED, PAUSED, RUNNING, COMPLETED, SUBMITTING, SETTLED, LOST, EXPIRED,
];
/// A job cell whose runs failed or were rejected this often is not tried again.
const MAX_ATTEMPTS: usize = 3;
/// A submitted transaction the node no longer knows is given up after this many blocks.
const UNKNOWN_AFTER_BLOCKS: u64 = 30;
/// A transaction still pending after this many blocks is given up.
const PENDING_AFTER_BLOCKS: u64 = 500;
/// Time limit for building and signing one run transaction, with all its node requests. Sending has the
/// limits of its own requests: it is never cut off halfway.
const BUILD_TIMEOUT: Duration = Duration::from_secs(60);
/// How often the approval of the services with active runs is checked.
const APPROVAL_POLL: Duration = Duration::from_millis(250);

/// The `since` of the job input that proves the trigger (`job-cell-standard.md` §2).
pub fn since_for(trigger: &Trigger) -> u64 {
    match *trigger {
        Trigger::OnDemand => 0,
        Trigger::AtBlock(n) => n,
        Trigger::AtEpoch(e) => {
            // A length of 0 means the whole epoch number; CKB wants a well-formed fraction.
            let e = if (e >> 40) & 0xffff == 0 {
                (e & 0xff_ffff) | (1 << 40)
            } else {
                e
            };
            0x2000_0000_0000_0000 | (e & 0x00ff_ffff_ffff_ffff)
        }
        Trigger::AtTimestamp(ms) => 0x4000_0000_0000_0000 | ms.div_ceil(1000),
        Trigger::Every(k) => 0x8000_0000_0000_0000 | k,
    }
}

/// Node access for the `chain_read` / `cells_query` calls from the VM thread.
struct NodeAccess {
    chain: Arc<Chain>,
    handle: tokio::runtime::Handle,
}

impl NodeAccess {
    /// Waits for a whole node operation, at most until `deadline`.
    fn wait<T>(
        &self,
        deadline: Option<Instant>,
        work: impl Future<Output = Result<T, String>>,
    ) -> Result<T, ChainError> {
        self.handle
            .block_on(async {
                match deadline {
                    Some(d) => tokio::time::timeout_at(d.into(), work)
                        .await
                        .map_err(|_| ChainError::Deadline)
                        .map(|r| r.map_err(ChainError::Failed)),
                    None => Ok(work.await.map_err(ChainError::Failed)),
                }
            })
            .and_then(|r| r)
    }
}

impl ChainAccess for NodeAccess {
    fn read(
        &self,
        kind: u64,
        key: &[u8],
        deadline: Option<Instant>,
    ) -> Result<Option<Vec<u8>>, ChainError> {
        self.wait(deadline, self.chain.read_for_service(kind, key))
    }

    fn query(
        &self,
        script: &[u8],
        script_type: u64,
        deadline: Option<Instant>,
    ) -> Result<Option<Vec<[u8; 36]>>, ChainError> {
        let Ok(s) = packed::Script::from_slice(script) else {
            return Ok(None);
        };
        // `from_slice` checks the structure only, not the enum value.
        if crate::chain::check_script(&s).is_err() {
            return Ok(None);
        }
        let ops = self.wait(
            deadline,
            self.chain.query_for_service(&s, script_type, MAX_QUERY_RESULTS),
        )?;
        Ok(Some(
            ops.iter()
                .map(|o| o.as_slice().try_into().expect("36-byte out point"))
                .collect(),
        ))
    }
}

/// Whether the service is approved now: in the database and in the current config, both read again. The
/// keeper asks before a run starts, before it signs and directly before it sends.
fn check_approved(st: &AppState, service: &str) -> Result<(), String> {
    let cfg = st.config.read().unwrap_or_else(|e| e.into_inner()).clone();
    if jobs::allowlist(&st.db, &cfg)?.contains(&service.to_ascii_lowercase()) {
        Ok(())
    } else {
        Err("the service is no longer approved and enabled".into())
    }
}

/// The stop flags of the running services. All are set when this is dropped, so that no VM goes on
/// after the keeper has ended.
struct StopFlags(Vec<(String, Arc<AtomicBool>)>);

impl StopFlags {
    /// Stops the services that are no longer approved. Never returns.
    async fn watch(&self, st: &AppState) {
        loop {
            tokio::time::sleep(APPROVAL_POLL).await;
            for (service, stop) in &self.0 {
                if !stop.load(Ordering::SeqCst) && check_approved(st, service).is_err() {
                    tracing::warn!("service {service} is no longer approved: its active run is stopped");
                    stop.store(true, Ordering::SeqCst);
                }
            }
        }
    }
}

impl Drop for StopFlags {
    fn drop(&mut self) {
        for (_, stop) in &self.0 {
            stop.store(true, Ordering::SeqCst);
        }
    }
}

/// Points of a batch at which a test can step in (`Keeper::hook`): the point and the service ID or out point.
#[cfg(test)]
type Hook = Arc<dyn Fn(&str, &str) + Send + Sync>;

/// What the sandbox produced for one run.
struct Executed {
    run_id: i64,
    job: Job,
    outcome: Result<(runtime::Outcome, Option<Vec<u8>>), String>,
}

/// What a run of a service needs: the program, the data cells (cell deps) and the script args.
#[derive(Debug)]
pub struct Loaded {
    pub program: Vec<u8>,
    pub data_cells: Vec<Vec<u8>>,
    pub args: Vec<u8>,
}

impl Loaded {
    pub fn vtx(&self, payload: Vec<u8>) -> VirtualTx {
        VirtualTx::new(
            self.program.clone(),
            self.data_cells.clone(),
            self.args.clone(),
            payload,
        )
    }
}

/// Checks the program and the data cells read from the chain (`cells`: out point to data, `None` = not live)
/// against the service ID of `row`.
pub fn assemble(
    row: &crate::db::ServiceRow,
    program: Vec<u8>,
    cells: &HashMap<String, Option<Vec<u8>>>,
) -> Result<Loaded, String> {
    let mut data_cells = Vec::new();
    for c in &row.data_cells {
        match cells.get(c) {
            Some(Some(d)) => data_cells.push(d.clone()),
            _ => return Err(format!("data cell {c} is not live")),
        }
    }
    let args = hex::decode(&row.args).map_err(|_| "the stored script args are not hex")?;
    let hashes: Vec<[u8; 32]> = data_cells.iter().map(|d| ckb_hash(d)).collect();
    let id = crate::catalog::service_id(&ckb_hash(&program), &args, &hashes);
    if hex_of(&id) != row.id().to_ascii_lowercase() {
        return Err(format!(
            "the code and data cells of the service do not match its service ID {}",
            row.id()
        ));
    }
    Ok(Loaded {
        program,
        data_cells,
        args,
    })
}

pub struct Keeper {
    chain: Arc<Chain>,
    /// Service programs by service ID (verified against it).
    code: HashMap<String, Vec<u8>>,
    #[cfg(test)]
    hook: Option<Hook>,
}

fn hex_of(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn new_run(j: &Job) -> JobRun {
    JobRun {
        id: 0,
        outpoint: j.outpoint.clone(),
        code_hash: j.code_hash.clone(),
        trigger: j.trigger_label(),
        tip_shannons: j.tip_shannons,
        max_cycles: j.max_cycles,
        tip_rate: j.tip_rate(),
        state: DISCOVERED.into(),
        cycles: None,
        result_tx: None,
        result_hex: None,
        error: None,
        logs: vec![],
        submit_block: None,
    }
}

impl Keeper {
    pub fn new(chain: Chain) -> Keeper {
        Keeper {
            chain: Arc::new(chain),
            code: HashMap::new(),
            #[cfg(test)]
            hook: None,
        }
    }

    pub async fn tip(&self) -> Result<u64, String> {
        Ok(self.chain.tip_info().await?.number)
    }

    /// One scheduler step at a new tip. `runtime_on` = runtime state `on`; `hold` = why new runs
    /// must not start (R2, "node always wins").
    pub async fn tick(
        &mut self,
        st: &Arc<AppState>,
        cfg: &Config,
        runtime_on: bool,
        hold: Option<String>,
    ) -> Result<String, String> {
        let tip = self.chain.tip_info().await?;
        self.track(st, tip.number).await?;
        if !runtime_on {
            return Ok(format!("block {}: runtime not on", tip.number));
        }
        let cells = self.chain.job_cells().await?;
        let (raws, complete) = (cells.jobs, cells.complete);
        let data: HashMap<String, Vec<u8>> = raws
            .iter()
            .map(|r| (r.outpoint.clone(), r.data.clone()))
            .collect();
        let decoded: Vec<Job> = raws.iter().filter_map(jobs::decode).collect();
        let dead = self.watch(st, &decoded, tip.number).await?;
        let plan = jobs::select(cfg, &jobs::allowlist(&st.db, cfg)?, &tip, &dead, decoded);
        jobs::store(&st.db, &plan)?;
        self.reconcile(st, &plan, &data, complete)?;
        let summary = format!(
            "block {}: {} eligible job(s), {} excluded",
            tip.number,
            plan.selected.len(),
            plan.excluded.len()
        );
        // One batch at a time: its transactions chain on each other's runner wallet output.
        if !st.db.runs_in(&[RUNNING, COMPLETED, SUBMITTING])?.is_empty() {
            return Ok(summary);
        }
        let batch = self.queue(st, &plan)?;
        if batch.is_empty() {
            return Ok(summary);
        }
        if let Some(why) = hold {
            for (r, _) in &batch {
                if r.state != PAUSED {
                    st.db.set_run_state(r.id, PAUSED, Some(&why))?;
                }
            }
            return Ok(format!("{summary}; held: {why}"));
        }
        // Without a registration paying into the runner wallet, or a wallet cell, nothing can be
        // settled: do not run.
        let ctx = self.chain.run_context().await?;
        let sent = match self.execute(st, cfg, batch, &tip).await {
            Ok(executed) => {
                self.submit(st, ctx, executed, &data, tip.number).await
            }
            Err(e) => Err(e),
        };
        if let Err(e) = sent {
            // Open the batch gate again: the runs count as one attempt each.
            if let Err(a) = st.db.abort_batch(&format!("batch aborted: {e}")) {
                tracing::warn!("cannot abort the batch: {a}");
            }
            return Err(e);
        }
        Ok(summary)
    }

    /// While a runner wallet sweep is pending: follows submitted transactions only, starts no batch.
    pub async fn follow(&mut self, st: &Arc<AppState>) -> Result<(), String> {
        let tip = self.chain.tip_info().await?;
        self.track(st, tip.number).await
    }

    /// Checks the cells watched by the job cells seen (`chain::cell_consumed` per out point); the
    /// consumed ones are remembered. Live cells and RPC errors mean "not yet". Returns the
    /// known consumed out points.
    async fn watch(&self, st: &AppState, seen: &[Job], tip: u64) -> Result<HashSet<[u8; 36]>, String> {
        let watched: HashSet<[u8; 36]> = seen
            .iter()
            .filter(|j| j.trigger == Trigger::OnDemand)
            .filter_map(|j| jobs::watch_outpoint(&j.payload))
            .collect();
        let mut dead = st.db.watched_dead_blocks()?;
        for op in &watched {
            let key = jobs::outpoint_str(op);
            if !dead.contains_key(&key) && self.chain.is_dead(&key).await.unwrap_or(false) {
                st.db.mark_watched_dead(&key, tip)?;
                dead.insert(key, tip);
            }
        }
        let keep: HashSet<String> = watched.iter().map(jobs::outpoint_str).collect();
        st.db.forget_watched(&keep, tip.saturating_sub(1000))?;
        Ok(dead.keys().filter_map(|k| jobs::outpoint_bytes(k)).collect())
    }

    /// Creates runs for newly selected jobs and returns the next batch (best tip rate first).
    fn queue(&self, st: &AppState, plan: &Plan) -> Result<Vec<(JobRun, Job)>, String> {
        let cfg_cap = plan.capacity as usize;
        let runs = st.db.runs()?;
        let mut batch = Vec::new();
        for j in &plan.selected {
            let mine: Vec<&JobRun> = runs.iter().filter(|r| r.outpoint == j.outpoint).collect();
            let pending = mine.iter().find(|r| PENDING.contains(&r.state.as_str()));
            let run = match pending {
                Some(r) => (*r).clone(),
                None => {
                    if mine.iter().any(|r| BLOCKING.contains(&r.state.as_str()))
                        || mine.len() >= MAX_ATTEMPTS
                        || st.db.interrupted_starts(&j.outpoint)? >= MAX_INTERRUPTED_STARTS
                    {
                        continue;
                    }
                    let mut r = new_run(j);
                    r.id = st.db.add_run(&r)?;
                    st.db.set_run_state(r.id, QUEUED, None)?;
                    r.state = QUEUED.into();
                    r
                }
            };
            if batch.len() < cfg_cap {
                batch.push((run, j.clone()));
            }
        }
        Ok(batch)
    }

    /// Waiting runs whose job cell is gone become `Lost`; expired ones `Expired`.
    fn reconcile(
        &self,
        st: &AppState,
        plan: &Plan,
        live: &HashMap<String, Vec<u8>>,
        complete: bool,
    ) -> Result<(), String> {
        let expired: HashSet<&str> = plan
            .excluded
            .iter()
            .filter(|(_, r)| *r == jobs::Exclusion::Expired)
            .map(|(j, _)| j.outpoint.as_str())
            .collect();
        let pending = st.db.runs_in(&PENDING)?;
        let keys: HashSet<String> = live.keys().cloned().collect();
        let lost: HashSet<i64> = lost_runs(&pending, &keys, complete).into_iter().collect();
        for r in pending {
            if lost.contains(&r.id) {
                st.db
                    .set_run_state(r.id, LOST, Some("the job cell was spent by someone else"))?;
            } else if live.contains_key(&r.outpoint) && expired.contains(r.outpoint.as_str()) {
                st.db
                    .set_run_state(r.id, EXPIRED, Some("the job reached its expiry block"))?;
            }
        }
        Ok(())
    }

    /// The service's program, data cells and args from the chain. The program is cached by service ID;
    /// the data cells are read at every batch (a dead one fails the run). Everything is checked against
    /// the service ID.
    async fn load(&mut self, st: &AppState, id: &str) -> Result<Loaded, String> {
        let row = st.db.service(id)?.ok_or(
            "the service's code cell is unknown (add it with `csr service add-onchain`)",
        )?;
        let program = match self.code.get(id) {
            Some(c) => c.clone(),
            None => {
                let op = row.outpoint.clone().ok_or(
                    "the service's code cell is unknown (add it with `csr service add-onchain`)",
                )?;
                let (_, data) = self
                    .chain
                    .live_cell(&op)
                    .await?
                    .ok_or_else(|| format!("the code cell {op} is not live"))?;
                data
            }
        };
        let mut cells = HashMap::new();
        for c in &row.data_cells {
            cells.insert(c.clone(), self.chain.live_cell(c).await?.map(|(_, d)| d));
        }
        let loaded = assemble(&row, program, &cells)?;
        self.code.insert(id.to_string(), loaded.program.clone());
        Ok(loaded)
    }

    /// Runs the batch in the sandbox: different services in parallel, runs of one service one
    /// after another (they share its storage).
    async fn execute(
        &mut self,
        st: &Arc<AppState>,
        cfg: &Config,
        batch: Vec<(JobRun, Job)>,
        tip: &crate::chain::TipInfo,
    ) -> Result<Vec<Executed>, String> {
        let mut groups: Vec<(String, Vec<(i64, Job)>)> = Vec::new();
        for (r, j) in batch {
            if r.state == QUEUED {
                st.db.set_run_state(r.id, SCHEDULED, None)?;
            }
            match groups.iter_mut().find(|g| g.0 == j.code_hash) {
                Some(g) => g.1.push((r.id, j)),
                None => groups.push((j.code_hash.clone(), vec![(r.id, j)])),
            }
        }
        let mut out = Vec::new();
        let mut handles = Vec::new();
        let mut flags = StopFlags(Vec::new());
        // From the first spawn on nothing returns early: a failure belongs to its group.
        for (code_hash, runs) in groups {
            for (id, _) in &runs {
                if let Err(e) = st.db.set_run_state(*id, RUNNING, None) {
                    tracing::warn!("run {id}: {e}");
                }
            }
            let stop = Arc::new(AtomicBool::new(false));
            match self.start_group(st, cfg, &code_hash, &runs, tip, stop.clone()).await {
                Ok(handle) => {
                    flags.0.push((code_hash, stop));
                    handles.push((runs, handle));
                }
                Err(e) => out.extend(runs.into_iter().map(|(run_id, job)| Executed {
                    run_id,
                    job,
                    outcome: Err(e.clone()),
                })),
            }
        }
        let wait = async {
            for (runs, handle) in handles {
                match handle.await {
                    Ok(done) => out.extend(done),
                    Err(e) => {
                        tracing::error!("sandbox thread failed: {e}");
                        out.extend(runs.into_iter().map(|(run_id, job)| Executed {
                            run_id,
                            job,
                            outcome: Err("the sandbox thread of this service failed".into()),
                        }));
                    }
                }
            }
        };
        tokio::select! {
            () = wait => {}
            () = flags.watch(st) => {}
        }
        Ok(out)
    }

    /// Starts the runs of one service, one after another in one thread.
    async fn start_group(
        &mut self,
        st: &Arc<AppState>,
        cfg: &Config,
        code_hash: &str,
        runs: &[(i64, Job)],
        tip: &crate::chain::TipInfo,
        stop: Arc<AtomicBool>,
    ) -> Result<tokio::task::JoinHandle<Vec<Executed>>, String> {
        let loaded = self.load(st, code_hash).await?;
        let hash: [u8; 32] = hex::decode(code_hash.trim_start_matches("0x"))
            .ok()
            .and_then(|h| h.try_into().ok())
            .ok_or("bad code hash")?;
        let storage_root = st.net_dir.join(&cfg.storage.path);
        let quotas = (cfg.storage.per_service_quota_mb, cfg.storage.total_quota_mb);
        let block_info = [tip.number, tip.epoch, tip.median_ms];
        let chain = self.chain.clone();
        let handle = tokio::runtime::Handle::current();
        let limits = cfg.limits.clone();
        let (st, service, runs) = (st.clone(), code_hash.to_string(), runs.to_vec());
        #[cfg(test)]
        let hook = self.hook.clone();
        Ok(tokio::task::spawn_blocking(move || {
            let run = |id: i64, job: &Job| -> Result<(runtime::Outcome, Option<Vec<u8>>), String> {
                #[cfg(test)]
                if let Some(h) = &hook {
                    h("start", &service);
                }
                check_approved(&st, &service)?;
                if stop.load(Ordering::SeqCst) {
                    return Err("stopped before the run started".into());
                }
                let mut vtx = loaded.vtx(job.payload.clone());
                vtx.input.capacity = job.capacity;
                if let Ok((h, i)) = crate::chain::parse_out_point(&job.outpoint) {
                    if let Ok(Ok(h)) =
                        hex::decode(h.trim_start_matches("0x")).map(<[u8; 32]>::try_from)
                    {
                        vtx.input_out_point = (h, i);
                    }
                }
                let store = Store::new(
                    &storage_root,
                    &hex::encode(hash),
                    st.storage_key,
                    quotas.0,
                    quotas.1,
                );
                let state = HostState::new(vtx, block_info)
                    .with_stop(stop.clone())
                    .with_store(store)
                    .with_signer(st.service_key, hash)
                    .with_chain(Box::new(NodeAccess {
                        chain: chain.clone(),
                        handle: handle.clone(),
                    }));
                let lim = Limits {
                    max_cycles: job.max_cycles.min(limits.max_cycles_per_job),
                    max_memory_mb: limits.max_vm_memory_mb,
                    max_wall_seconds: limits.max_job_wall_seconds,
                };
                // Counted before the program runs: the count stays if the runner ends during the run.
                st.db.start_run(id)?;
                #[cfg(test)]
                if let Some(h) = &hook {
                    h("running", &service);
                }
                let outcome = runtime::run(&loaded.program, state, lim);
                if let Err(e) = st.db.end_run_start(id) {
                    tracing::warn!("run {id}: {e}");
                }
                outcome.map(|(o, s)| (o, s.skeleton))
            };
            runs.into_iter()
                .map(|(run_id, job)| Executed {
                    run_id,
                    outcome: run(run_id, &job),
                    job,
                })
                .collect()
        }))
    }

    /// Completes, signs and submits the run transactions one after another, each in its own task: a panic
    /// fails only its run. The task ends with the keeper (`JoinSet` aborts it when dropped).
    async fn submit(
        &self,
        st: &Arc<AppState>,
        mut ctx: crate::chain::RunContext,
        executed: Vec<Executed>,
        data: &HashMap<String, Vec<u8>>,
        tip: u64,
    ) -> Result<(), String> {
        for e in executed {
            let (run_id, outpoint) = (e.run_id, e.job.outpoint.clone());
            let one = Submission {
                chain: self.chain.clone(),
                st: st.clone(),
                ctx: ctx.clone(),
                data: data.get(&outpoint).cloned(),
                tip,
                #[cfg(test)]
                hook: self.hook.clone(),
            };
            let mut task = tokio::task::JoinSet::new();
            task.spawn(one.run(e));
            match task.join_next().await {
                Some(Ok(Ok(Some(next)))) => ctx = next,
                Some(Ok(Ok(None))) => {}
                // The database failed.
                Some(Ok(Err(err))) => return Err(err),
                Some(Err(err)) => {
                    tracing::error!("job {outpoint}: submitting failed: {err}");
                    st.db
                        .set_run_state(run_id, FAILED, Some("submitting this run failed unexpectedly"))?;
                }
                None => return Err("the submit task did not start".into()),
            }
        }
        Ok(())
    }

    /// Follows submitted transactions: committed → `Settled` (with the block), dropped while the
    /// job cell is gone → `Lost`, dropped while it is live → `Rejected`.
    async fn track(&self, st: &AppState, tip: u64) -> Result<(), String> {
        for r in st.db.runs_in(&[SUBMITTING])? {
            let Some(tx) = r.result_tx.clone() else {
                st.db
                    .set_run_state(r.id, FAILED, Some("no transaction recorded"))?;
                continue;
            };
            let (status, block) = self.chain.tx_status(&tx).await?;
            let age = tip.saturating_sub(r.submit_block.unwrap_or(tip));
            let give_up = match status.as_str() {
                "committed" => {
                    let Some(block) = block else { continue };
                    st.db.settle(&Settlement {
                        job_outpoint: r.outpoint.clone(),
                        run_id: r.id,
                        tx_hash: tx.clone(),
                        tip_shannons: r.tip_shannons,
                        block,
                        t: crate::run::now(),
                    })?;
                    tracing::info!("job {}: settled in block {block}", r.outpoint);
                    false
                }
                "rejected" => true,
                "pending" | "proposed" => age > PENDING_AFTER_BLOCKS,
                _ => age > UNKNOWN_AFTER_BLOCKS,
            };
            if give_up {
                if self.chain.is_live(&r.outpoint).await? {
                    st.db.set_run_state(
                        r.id,
                        REJECTED,
                        Some(&format!("transaction {tx} was not committed ({status})")),
                    )?;
                } else {
                    st.db.set_run_state(
                        r.id,
                        LOST,
                        Some("the job cell was spent by someone else"),
                    )?;
                }
            }
        }
        Ok(())
    }
}

/// Builds, signs and sends the transaction of one run.
struct Submission {
    chain: Arc<Chain>,
    st: Arc<AppState>,
    ctx: crate::chain::RunContext,
    /// Data of the job cell.
    data: Option<Vec<u8>>,
    tip: u64,
    #[cfg(test)]
    hook: Option<Hook>,
}

impl Submission {
    /// A test steps in here (`Keeper::hook`).
    #[cfg(test)]
    fn at(&self, point: &str, outpoint: &str) {
        if let Some(h) = &self.hook {
            h(point, outpoint);
        }
    }

    /// The refund lock script of a job (cached in the settings table by its hash).
    async fn refund_lock(&self, job: &Job) -> Result<Option<packed::Script>, String> {
        let db = &self.st.db;
        let key = format!("refund_lock:{}", hex::encode(&job.refund_lock_hash));
        if let Some(h) = db.get_setting(&key)? {
            if let Some(s) = hex::decode(h)
                .ok()
                .and_then(|b| packed::Script::from_slice(&b).ok())
            {
                return Ok(Some(s));
            }
        }
        let found = self
            .chain
            .find_lock(&job.outpoint, &job.refund_lock_hash)
            .await?;
        if let Some(s) = &found {
            db.put_setting(&key, &hex::encode(s.as_slice()))?;
        }
        Ok(found)
    }

    /// The signed run transaction. The skeleton is checked before the first node request.
    async fn build(
        &self,
        job: &Job,
        skeleton: Option<Vec<u8>>,
    ) -> Result<crate::chain::BuiltRun, String> {
        let skeleton = skeleton
            .filter(|s| !s.is_empty())
            .map(|b| crate::chain::parse_skeleton(&b, &job.outpoint, job.max_fee_shannons))
            .transpose()?;
        let refund_lock = match self.refund_lock(job).await {
            Ok(l) => l,
            Err(err) if job.remaining_runs <= 1 => return Err(err),
            Err(_) => None,
        };
        let run = RunJob {
            outpoint: job.outpoint.clone(),
            service_code_hash: hex::decode(job.code_hash.trim_start_matches("0x"))
                .map_err(|_| "bad code hash")?,
            capacity: job.capacity,
            data: self.data.clone().ok_or("the job cell is gone")?,
            since: since_for(&job.trigger),
            tip_shannons: job.tip_shannons,
            max_fee_shannons: job.max_fee_shannons,
            remaining_runs: job.remaining_runs,
            refund_lock,
            skeleton,
        };
        let may_sign = || {
            #[cfg(test)]
            self.at("sign", &job.outpoint);
            check_approved(&self.st, &job.code_hash)
        };
        self.chain.build_run(&self.ctx, &run, &may_sign).await
    }

    /// Returns the context for the next run if the transaction was sent. An error means that the database failed.
    async fn run(self, e: Executed) -> Result<Option<crate::chain::RunContext>, String> {
        let db = &self.st.db;
        let fail = |why: &str| db.set_run_state(e.run_id, FAILED, Some(why)).map(|()| None);
        let (o, skeleton) = match e.outcome {
            Err(err) => return fail(&err),
            Ok(x) => x,
        };
        let result_hex = hex_of(&o.result);
        db.set_run_result(e.run_id, o.cycles, &result_hex, &o.debug)?;
        // First, so that a run that was stopped for this reason says so.
        if let Err(err) = check_approved(&self.st, &e.job.code_hash) {
            return fail(&err);
        }
        if o.status != Status::Ok {
            return fail(&match &o.error {
                Some(m) => format!("{} (exit {}): {m}", o.status.as_str(), o.exit_code),
                None => format!("{} (exit {})", o.status.as_str(), o.exit_code),
            });
        }
        db.set_run_state(
            e.run_id,
            COMPLETED,
            Some(&format!("{} cycles, result {result_hex}", o.cycles)),
        )?;
        // Ends when the run becomes `Submitting` or `Failed`.
        db.start_run(e.run_id)?;
        #[cfg(test)]
        self.at("build", &e.job.outpoint);
        let built = match tokio::time::timeout(BUILD_TIMEOUT, self.build(&e.job, skeleton)).await {
            Ok(Ok(b)) => b,
            Ok(Err(err)) => return fail(&err),
            Err(_) => {
                return fail(&format!(
                    "building the transaction took longer than {} s",
                    BUILD_TIMEOUT.as_secs()
                ))
            }
        };
        db.set_run_tx(e.run_id, &built.tx_hash, self.tip)?;
        db.set_run_state(
            e.run_id,
            SUBMITTING,
            Some(&format!("{} (fee {} shannons)", built.tx_hash, built.fee)),
        )?;
        #[cfg(test)]
        self.at("send", &e.job.outpoint);
        // A revocation after this check comes too late: a sent transaction cannot be recalled.
        if let Err(err) = check_approved(&self.st, &e.job.code_hash) {
            return fail(&format!("{err}; the transaction was not sent"));
        }
        match self.chain.send(&built.tx).await {
            Ok(_) => {
                tracing::info!(
                    "job {}: submitted {} (tip {} shannons)",
                    e.job.outpoint,
                    built.tx_hash,
                    e.job.tip_shannons
                );
                Ok(Some(built.next))
            }
            Err(msg) => {
                // The winner's transaction may only be in the pool: the cell is still live
                // on chain, but the node reports its input as spent.
                let live = !is_conflict(&msg)
                    && self.chain.is_live(&e.job.outpoint).await.unwrap_or(true);
                let (state, note) = if live {
                    let msg = crate::presign::printable(&msg);
                    (REJECTED, format!("the node rejected the transaction: {msg}"))
                } else {
                    (LOST, "the job cell was spent by someone else".to_string())
                };
                tracing::warn!("job {}: {note}", e.job.outpoint);
                db.set_run_state(e.run_id, state, Some(&note))?;
                Ok(None)
            }
        }
    }
}

/// Whether a node error says that an input of our transaction was spent by another one.
fn is_conflict(msg: &str) -> bool {
    let m = msg.to_ascii_lowercase();
    ["dead(", "double", "conflict", "rbf", "unknown(outpoint"]
        .iter()
        .any(|k| m.contains(k))
}

/// `GET /api/jobs` entry of a run.
pub fn run_json(r: &JobRun) -> Value {
    json!({
        "id": r.id,
        "outpoint": r.outpoint,
        "code_hash": r.code_hash,
        "kind": "keeper",
        "trigger": r.trigger,
        "tip_shannons": r.tip_shannons,
        "tip_rate": r.tip_rate,
        "cycles": r.cycles,
        "state": r.state,
        "result_tx": r.result_tx,
    })
}

/// `GET /api/jobs/{id}`: the entry plus timeline, capped logs, result and limits.
pub fn run_detail(st: &AppState, id: i64) -> Result<Option<Value>, String> {
    let Some(r) = st.db.run(id)? else {
        return Ok(None);
    };
    let cfg = st.config.read().unwrap().clone();
    let mut v = run_json(&r);
    v["timeline"] = Value::Array(
        st.db
            .events(id)?
            .into_iter()
            .map(|e| json!({"t": e.t, "state": e.state, "note": e.note}))
            .collect(),
    );
    v["attempt"] = json!(st.db.attempt_of(id)?);
    v["max_attempts"] = json!(MAX_ATTEMPTS);
    v["interrupted_starts"] = json!(st.db.interrupted_starts(&r.outpoint)?);
    v["logs"] = json!(r.logs);
    v["result_hex"] = json!(r.result_hex);
    v["error"] = json!(r.error);
    v["limits"] = json!({
        "max_cycles": r.max_cycles.min(cfg.limits.max_cycles_per_job),
        "max_memory_mb": cfg.limits.max_vm_memory_mb,
        "max_wall_seconds": cfg.limits.max_job_wall_seconds,
    });
    Ok(Some(v))
}

/// `GET /api/earnings` without the runner wallet balance (added by the caller from the chain).
pub fn earnings_json(st: &AppState) -> Result<Value, String> {
    let s = st.db.settlements()?;
    Ok(json!({
        "tips_shannons": s.iter().map(|x| x.tip_shannons).sum::<u64>(),
        // Job transactions pay their fee from the job cell; the runner wallet never pays one.
        "fees_shannons": 0,
        "wallet": {"capacity_shannons": null},
        "settlements": s.iter().map(|x| json!({
            "job_outpoint": x.job_outpoint,
            "tx_hash": x.tx_hash,
            "tip_shannons": x.tip_shannons,
            "block": x.block,
            "t": x.t,
        })).collect::<Vec<_>>(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(program: &[u8], args: &[u8], data: &[Vec<u8>]) -> crate::db::ServiceRow {
        let hashes: Vec<[u8; 32]> = data.iter().map(|d| ckb_hash(d)).collect();
        let id = hex_of(&crate::catalog::service_id(&ckb_hash(program), args, &hashes));
        crate::db::ServiceRow {
            code_hash: id.clone(),
            name: "x".into(),
            language: "onchain".into(),
            status: "approved_enabled".into(),
            outpoint: Some("0x01:0".into()),
            service_id: Some(id),
            data_cells: (0..data.len()).map(|i| format!("0xcc:{i}")).collect(),
            args: hex::encode(args),
            manifest_type_id: None,
            manifest_outpoint: None,
        }
    }

    fn cells(data: &[Vec<u8>]) -> HashMap<String, Option<Vec<u8>>> {
        data.iter()
            .enumerate()
            .map(|(i, d)| (format!("0xcc:{i}"), Some(d.clone())))
            .collect()
    }

    #[test]
    fn composite_service_gets_data_cells_and_args() {
        let (program, args) = (vec![1u8, 2, 3], vec![7u8, 8]);
        let data = vec![vec![4u8; 5], vec![6u8; 2]];
        let r = row(&program, &args, &data);
        let l = assemble(&r, program.clone(), &cells(&data)).unwrap();
        let vtx = l.vtx(vec![0xee]);
        assert_eq!(vtx.script().args, args);
        assert_eq!(vtx.cell_deps.len(), 3);
        assert_eq!(vtx.cell_deps[0].data, program);
        assert_eq!(vtx.cell_deps[1].data, data[0]);
        assert_eq!(vtx.cell_deps[2].data, data[1]);
        // A data cell that holds other data does not match the service ID.
        let mut bad = cells(&data);
        bad.insert("0xcc:1".into(), Some(vec![0]));
        assert!(assemble(&r, program, &bad).unwrap_err().contains("service ID"));
    }

    #[test]
    fn single_binary_service_unchanged() {
        let program = vec![9u8; 10];
        let r = row(&program, &[], &[]);
        assert_eq!(r.id(), hex_of(&ckb_hash(&program)));
        let l = assemble(&r, program.clone(), &HashMap::new()).unwrap();
        let vtx = l.vtx(vec![]);
        assert!(vtx.script().args.is_empty());
        assert_eq!(vtx.cell_deps.len(), 1);
        // A row without a service ID falls back to the code hash.
        let old = crate::db::ServiceRow {
            service_id: None,
            ..r
        };
        assert!(assemble(&old, program, &HashMap::new()).is_ok());
        assert!(assemble(&old, vec![1], &HashMap::new()).is_err());
    }

    #[test]
    fn dead_data_cell_fails_the_run() {
        let program = vec![1u8, 2];
        let data = vec![vec![5u8]];
        let r = row(&program, &[], &data);
        let mut c = cells(&data);
        c.insert("0xcc:0".into(), None);
        assert_eq!(
            assemble(&r, program, &c).err().unwrap(),
            "data cell 0xcc:0 is not live"
        );
    }

    #[test]
    fn pool_conflicts_are_recognised() {
        assert!(is_conflict("Resolve failed Dead(OutPoint(0xab00000000))"));
        assert!(is_conflict("PoolRejectedRBF: conflict"));
        assert!(!is_conflict(
            "Verification failed Script(ValidationFailure)"
        ));
    }

    #[test]
    fn since_matches_the_trigger_table() {
        assert_eq!(since_for(&Trigger::OnDemand), 0);
        assert_eq!(since_for(&Trigger::AtBlock(42)), 42);
        assert_eq!(since_for(&Trigger::Every(2)), 0x8000_0000_0000_0002);
        assert_eq!(
            since_for(&Trigger::AtTimestamp(10_001)),
            0x4000_0000_0000_000b
        );
        assert_eq!(
            since_for(&Trigger::AtTimestamp(10_000)),
            0x4000_0000_0000_000a
        );
        let e = 5 | (1 << 24) | (4 << 40);
        assert_eq!(since_for(&Trigger::AtEpoch(e)), 0x2000_0000_0000_0000 | e);
        assert_eq!(
            since_for(&Trigger::AtEpoch(7)),
            0x2000_0000_0000_0000 | 7 | (1 << 40)
        );
    }
}

/// Waiting runs whose job cell is gone; only when the cell list is complete.
pub fn lost_runs(pending: &[JobRun], live: &HashSet<String>, complete: bool) -> Vec<i64> {
    if !complete {
        return Vec::new();
    }
    pending
        .iter()
        .filter(|r| !live.contains(&r.outpoint))
        .map(|r| r.id)
        .collect()
}

/// Blocks after which a pending runner wallet sweep is given up.
pub const SWEEP_PENDING_AFTER_BLOCKS: u64 = 500;

/// Whether a sweep sent at `sent_block` is given up at `tip`.
pub fn sweep_given_up(sent_block: u64, tip: u64) -> bool {
    tip >= sent_block.saturating_add(SWEEP_PENDING_AFTER_BLOCKS)
}

#[cfg(test)]
#[path = "../../acceptance/aiworker-csr-keeper-robustness/keeper_robustness_tests.rs"]
mod aiworker_keeper_robustness_tests;

#[cfg(test)]
mod audit_presign_tests {
    use crate::chain::CKB;
    use crate::testnode::{cap, hx, job_data, key, output, rig, script_json, Rig};
    use serde_json::json;

    const TIP: u64 = CKB;
    const MAX_FEE: u64 = 10_000_000;

    fn capacity(n: u64) -> serde_json::Value {
        json!(format!("0x{n:x}"))
    }

    /// The tick ran the service, but no settlement was signed or sent.
    async fn assert_run_not_settled(r: &Rig) {
        r.tick().await.unwrap();
        assert!(r.sent().is_empty());
        let runs = r.runs();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].0, super::FAILED, "{}", runs[0].1);
        assert!(runs[0].1.contains("nothing is signed"), "{}", runs[0].1);
    }

    #[tokio::test]
    async fn audit_p5_1_fake_job_cell_not_settled() {
        let (real_wallet, real_job) = (100_000 * CKB, 200 * CKB);
        let (claimed_wallet, hidden) = (61 * CKB, 99_939 * CKB);
        let (_, other) = key(0x42);
        let data = job_data(TIP, MAX_FEE, 70_000_000, 5000, &other, 1);

        // The listed cells differ from their creating transactions: the job cell and, unless
        // `honest_wallet`, also the wallet cell.
        for honest_wallet in [false, true] {
            let r = rig().await;
            r.add_registration(&r.registration());
            let wallet = r.add_wallet(real_wallet);
            let shown = r.job_output(real_job + hidden);
            {
                let mut w = r.w.lock().unwrap();
                let hash = w.create(&[(output(real_job, &other, None), vec![])]);
                w.list(&hash, 0, &shown, &data);
                if !honest_wallet {
                    w.listed(&wallet)["output"]["capacity"] = capacity(claimed_wallet);
                }
            }
            if honest_wallet {
                assert_run_not_settled(&r).await;
            } else {
                assert!(r.tick().await.unwrap_err().contains("nothing is signed"));
                assert!(r.sent().is_empty() && r.runs().iter().all(|x| x.0 != super::SUBMITTING));
            }
        }

        // Only the lock of the job cell differs.
        let r = rig().await;
        r.add_registration(&r.registration());
        r.add_wallet(real_wallet);
        let shown = r.job_output(real_job);
        let real = output(real_job, &other, shown.type_().to_opt().as_ref());
        {
            let mut w = r.w.lock().unwrap();
            let hash = w.create(&[(real, data.clone())]);
            w.list(&hash, 0, &shown, &data);
        }
        assert_run_not_settled(&r).await;

        // Control: a real job with the same terms is settled.
        let r = rig().await;
        r.add_registration(&r.registration());
        r.add_wallet(real_wallet);
        r.add_job(real_job, &data, &other);
        r.tick().await.unwrap();
        assert_eq!(r.sent().len(), 1, "{:?}", r.runs());
        assert_eq!(r.runs()[0].0, super::SUBMITTING);
    }

    #[tokio::test]
    async fn audit_p5_1_settlement_outputs_match_verified_inputs() {
        let (wallet, job) = (100_000 * CKB, 600 * CKB);
        let (_, creator) = key(0x42);
        for runs in [1u32, 2] {
            let data = job_data(TIP, MAX_FEE, 70_000_000, 5000, &creator, runs);

            let r = rig().await;
            r.add_registration(&r.registration());
            let wallet_op = r.add_wallet(wallet);
            let job_op = r.add_job(job, &data, &creator);
            r.tick().await.unwrap();
            let sent = r.sent();
            assert_eq!(sent.len(), 1, "{:?}", r.runs());
            let inputs: Vec<String> = sent[0]["inputs"].as_array().unwrap().iter()
                .map(|i| format!("{}:0", i["previous_output"]["tx_hash"].as_str().unwrap()))
                .collect();
            assert_eq!(inputs, [wallet_op, job_op]);
            let outs = sent[0]["outputs"].as_array().unwrap();
            assert_eq!(outs.len(), 2);
            // The wallet grows by exactly the tip; the job pays the tip and the fee, nothing else.
            assert_eq!(outs[0]["lock"], script_json(&r.runner_lock));
            assert!(outs[0]["type"].is_null());
            assert_eq!(cap(&outs[0]), wallet + TIP);
            let fee = job - TIP - cap(&outs[1]);
            assert!(fee > 0 && fee <= MAX_FEE, "{fee}");
            if runs == 1 {
                assert_eq!(outs[1]["lock"], script_json(&creator));
                assert!(outs[1]["type"].is_null());
                assert_eq!(sent[0]["outputs_data"][1], "0x");
            } else {
                let real = r.job_output(1);
                assert_eq!(outs[1]["lock"], script_json(&real.lock()));
                let next = job_data(TIP, MAX_FEE, 70_000_000, 5000, &creator, 1);
                assert_eq!(sent[0]["outputs_data"][1], json!(hx(next)));
            }

            // The same real job, but the node reports another capacity for it.
            for shown in [job + 1000 * CKB, job - 100 * CKB] {
                let r = rig().await;
                r.add_registration(&r.registration());
                r.add_wallet(wallet);
                let op = r.add_job(job, &data, &creator);
                r.w.lock().unwrap().listed(&op)["output"]["capacity"] = capacity(shown);
                assert_run_not_settled(&r).await;
            }
            // The data that ran must be the data of the verified cell.
            let r = rig().await;
            r.add_registration(&r.registration());
            r.add_wallet(wallet);
            let op = r.add_job(job, &data, &creator);
            let other = job_data(50 * CKB, MAX_FEE, 70_000_000, 5000, &creator, runs);
            r.w.lock().unwrap().listed(&op)["output_data"] = json!(hx(other));
            assert_run_not_settled(&r).await;
        }
    }
}

#[cfg(test)]
mod audit_isolation_tests {
    use super::*;
    use crate::chain::{parse_out_point, CKB};
    use crate::runtime::host::{Host, SVC_INVALID_ARGUMENT, SVC_OK};
    use crate::testnode::{call_elf, job_data, key, loop_elf, output, rig, Arg, Rig, VM_BUF};
    use ckb_types::bytes::Bytes;
    use ckb_types::core::TransactionBuilder;
    use ckb_types::packed::{CellDep, CellInput, CellOutput, OutPoint, Script};
    use std::sync::Mutex;

    const MAX_FEE: u64 = 10_000_000;

    /// A registered runner with a wallet.
    async fn ready() -> Rig {
        let r = rig().await;
        r.add_registration(&r.registration());
        r.add_wallet(100_000 * CKB);
        r
    }

    fn refund() -> Script {
        key(0x42).1
    }

    fn data(max_cycles: u64) -> Vec<u8> {
        job_data(CKB, MAX_FEE, max_cycles, 5000, &refund(), 1)
    }

    fn add_job(r: &Rig, service: &str) -> String {
        r.add_job_for(service, 600 * CKB, &data(70_000_000), &refund())
    }

    async fn keeper(r: &Rig, hook: impl Fn(&str, &str) + Send + Sync + 'static) -> Keeper {
        let mut k = Keeper::new(r.chain().await);
        k.hook = Some(Arc::new(hook));
        k
    }

    /// A service that stores these bytes with `tx_skeleton_put`.
    fn skeleton_elf(skeleton: &[u8]) -> Vec<u8> {
        call_elf(&[(7030, &[Arg::Data, Arg::N(skeleton.len() as u32)])], skeleton)
    }

    /// Runs a job whose service returns `skeleton`, next to a job of an honest service. Only the first
    /// one fails; returns its error.
    async fn fails_alone(skeleton: &packed::Transaction) -> String {
        let mut r = ready().await;
        let bad = r.add_service(&skeleton_elf(skeleton.as_slice()));
        let bad_job = add_job(&r, &bad);
        let good_job = add_job(&r, &r.service);
        r.tick().await.unwrap();
        assert_eq!(r.run_of(&good_job).0, SUBMITTING, "{}", r.run_of(&good_job).1);
        assert_eq!(r.sent().len(), 1);
        let (state, error) = r.run_of(&bad_job);
        assert_eq!(state, FAILED, "{error}");
        // The gate for the next batch depends only on the run that was sent.
        let open = r.st.db.runs_in(&[RUNNING, COMPLETED, SUBMITTING]).unwrap();
        assert_eq!(open.len(), 1);
        error
    }

    #[tokio::test]
    async fn audit_p1_1_invalid_dep_type_fails_only_that_run() {
        let skeleton = |dep_type: u8| {
            let dep = CellDep::new_builder().dep_type(packed::Byte::new(dep_type)).build();
            TransactionBuilder::default().cell_dep(dep).build().data()
        };
        for dep_type in [2, 0xff] {
            let e = fails_alone(&skeleton(dep_type)).await;
            assert!(e.contains("cell dep 0 has an invalid dep_type"), "{e}");
        }
        // Control: the same skeleton with a valid value is settled.
        let mut r = ready().await;
        let service = r.add_service(&skeleton_elf(skeleton(0).as_slice()));
        let job = add_job(&r, &service);
        r.tick().await.unwrap();
        assert_eq!(r.run_of(&job).0, SUBMITTING, "{}", r.run_of(&job).1);
        assert_eq!(r.sent().len(), 1);
    }

    #[tokio::test]
    async fn audit_p1_1_invalid_output_hash_type_fails_only_that_run() {
        let bad = Script::new_builder().hash_type(packed::Byte::new(0xff)).build();
        for (lock, type_, what) in [(&bad, None, "lock"), (&refund(), Some(&bad), "type")] {
            let tx = TransactionBuilder::default()
                .output(output(0, lock, type_))
                .output_data(Bytes::new().pack())
                .build()
                .data();
            let e = fails_alone(&tx).await;
            assert!(e.contains(&format!("output 0 has an invalid {what} hash_type")), "{e}");
        }
    }

    #[tokio::test]
    async fn audit_p1_1_panic_in_submit_does_not_end_keeper() {
        for point in ["build", "sign", "send"] {
            let r = ready().await;
            let (first, second) = (add_job(&r, &r.service), add_job(&r, &r.service));
            let hit = Arc::new(Mutex::new(None));
            let hit2 = hit.clone();
            let mut k = keeper(&r, move |p, job| {
                let mut hit = hit2.lock().unwrap_or_else(|e| e.into_inner());
                if p == point && hit.is_none() {
                    *hit = Some(job.to_string());
                    panic!("test panic at {p}");
                }
            })
            .await;
            k.tick(&r.st, &r.cfg, true, None).await.unwrap();
            let failed = hit.lock().unwrap_or_else(|e| e.into_inner()).clone().unwrap();
            let other = if failed == first { &second } else { &first };
            assert_eq!(r.run_of(&failed).0, FAILED, "{point}");
            assert_eq!(r.run_of(other).0, SUBMITTING, "{point}: {}", r.run_of(other).1);
            assert_eq!(r.sent().len(), 1, "{point}");
            // The keeper goes on.
            k.tick(&r.st, &r.cfg, true, None).await.unwrap();
        }
    }

    #[tokio::test]
    async fn audit_p1_2_cells_query_invalid_hash_type_returns_code() {
        use ckb_vm::machine::{DefaultCoreMachine, VERSION2};
        use ckb_vm::memory::sparse::SparseMemory;
        use ckb_vm::registers::{A0, A1, A2, A3, A4, A5, A7};
        use ckb_vm::{CoreMachine, Memory, SupportMachine, Syscalls, ISA_B, ISA_IMC, ISA_MOP};
        type Core = DefaultCoreMachine<u64, SparseMemory<u64>>;

        let r = rig().await;
        let chain = Arc::new(r.chain().await);
        for (hash_type, code) in [(1u8, SVC_OK), (3, SVC_INVALID_ARGUMENT), (0xff, SVC_INVALID_ARGUMENT)] {
            r.w.lock().unwrap().calls.clear();
            let script = Script::new_builder().hash_type(packed::Byte::new(hash_type)).build();
            let access = NodeAccess { chain: chain.clone(), handle: tokio::runtime::Handle::current() };
            let ret = tokio::task::spawn_blocking(move || {
                let vtx = VirtualTx::new(vec![], vec![], vec![], vec![]);
                let state = HostState::new(vtx, [0; 3]).with_chain(Box::new(access));
                let mut host = Host { state: Arc::new(Mutex::new(state)) };
                let mut m = Core::new(ISA_IMC | ISA_B | ISA_MOP, VERSION2, u64::MAX);
                m.memory_mut().store_bytes(0x1000, script.as_slice()).unwrap();
                let args = [0x1000, script.as_slice().len() as u64, 0, 0x3000, 0x2000, 0];
                m.set_register(A7, 7004);
                for (reg, v) in [A0, A1, A2, A3, A4, A5].into_iter().zip(args) {
                    m.set_register(reg, v);
                }
                host.ecall(&mut m).map(|_| m.registers()[A0])
            })
            .await
            .expect("no panic");
            assert_eq!(ret.unwrap(), code, "hash_type {hash_type}");
            // An invalid script causes no node request.
            assert_eq!(r.w.lock().unwrap().calls.is_empty(), code != SVC_OK);
        }
    }

    #[tokio::test]
    async fn audit_p1_2_failure_stays_in_its_group() {
        let mut r = ready().await;
        // A service that queries with an invalid script, and one whose sandbox thread panics.
        let script = Script::new_builder().hash_type(packed::Byte::new(0xff)).build();
        let len = script.as_slice().len() as u32;
        let query = [Arg::Data, Arg::N(len), Arg::N(0), Arg::N(VM_BUF), Arg::N(VM_BUF + 64), Arg::N(0)];
        let querying = r.add_service(&call_elf(&[(7004, &query)], script.as_slice()));
        let broken = r.add_service(&call_elf(&[], b"broken"));
        // A service that cannot be loaded.
        let missing = r.add_service(&call_elf(&[], b"missing"));
        let gone = format!("0x{}:0", "77".repeat(32));
        r.st.db.set_service_outpoint(&missing, &gone).unwrap();
        r.cfg.limits.max_concurrent_jobs = 5;
        let jobs = [&broken, &broken, &missing, &querying, &r.service].map(|s| add_job(&r, s));

        let service = broken.clone();
        let mut k = keeper(&r, move |point, id| {
            assert!(point != "start" || id != service, "test panic in the sandbox thread");
        })
        .await;
        k.tick(&r.st, &r.cfg, true, None).await.unwrap();
        for job in &jobs[..2] {
            let (state, error) = r.run_of(job);
            assert_eq!(state, FAILED);
            assert!(error.contains("sandbox thread"), "{error}");
        }
        assert!(r.run_of(&jobs[2]).1.contains("not live"), "{:?}", r.run_of(&jobs[2]));
        for job in &jobs[3..] {
            assert_eq!(r.run_of(job).0, SUBMITTING, "{}", r.run_of(job).1);
        }
        assert_eq!(r.sent().len(), 2);
    }

    fn input(n: u32) -> CellInput {
        let op = OutPoint::new_builder().index(Pack::<packed::Uint32>::pack(&n)).build();
        CellInput::new(op, 0)
    }

    #[test]
    fn audit_p1_3_skeleton_size_and_counts_limited() {
        use crate::chain::{
            out_point_from, parse_skeleton, validate_skeleton, SKELETON_MAX_BYTES, SKELETON_MAX_DEPS,
            SKELETON_MAX_INPUTS, SKELETON_MAX_OUTPUTS,
        };
        let job = format!("0x{}:0", "02".repeat(32));
        let job_point = out_point_from(&format!("0x{}", "02".repeat(32)), 0).unwrap();
        let check = |b: TransactionBuilder| validate_skeleton(&b.build().data(), &job_point);
        let new = TransactionBuilder::default;
        let dep = |n: usize| CellDep::new_builder().out_point(input(n as u32).previous_output()).build();
        let inputs = |n: usize| new().inputs((0..n as u32).map(input));
        let outputs = |n: usize, cap: u64| {
            let out: CellOutput = output(cap, &refund(), None);
            new().outputs(vec![out; n]).outputs_data(vec![Bytes::new().pack(); n])
        };
        let deps = |n: usize| new().cell_deps((0..n).map(dep));
        let headers = |n: usize| new().header_deps(vec![packed::Byte32::zero(); n]);

        // At the limits a skeleton is accepted, one above it is not.
        assert_eq!(check(inputs(SKELETON_MAX_INPUTS)), Ok(()));
        assert!(check(inputs(SKELETON_MAX_INPUTS + 1)).unwrap_err().contains("65 inputs"));
        assert_eq!(check(outputs(SKELETON_MAX_OUTPUTS, CKB)), Ok(()));
        assert!(check(outputs(SKELETON_MAX_OUTPUTS + 1, CKB)).unwrap_err().contains("65 outputs"));
        assert_eq!(check(deps(SKELETON_MAX_DEPS)), Ok(()));
        assert!(check(deps(SKELETON_MAX_DEPS + 1)).unwrap_err().contains("33 cell deps"));
        assert_eq!(check(headers(SKELETON_MAX_DEPS)), Ok(()));
        assert!(check(headers(SKELETON_MAX_DEPS + 1)).unwrap_err().contains("33 header deps"));

        let witness = |n: usize| new().witness(Bytes::from(vec![0u8; n]).pack());
        let empty = witness(0).build().data().as_slice().len();
        assert_eq!(check(witness(SKELETON_MAX_BYTES - empty)), Ok(()));
        assert!(check(witness(SKELETON_MAX_BYTES - empty + 1)).unwrap_err().contains("65537 bytes"));
        // Also before the bytes are decoded.
        let e = parse_skeleton(&vec![0; SKELETON_MAX_BYTES + 1], &job, u64::MAX).unwrap_err();
        assert!(e.contains("65537 bytes"), "{e}");

        assert!(check(deps(1).cell_dep(dep(0))).unwrap_err().contains("repeats"));
        assert!(check(outputs(2, CKB).output(output(1, &refund(), None))).unwrap_err().contains("differ"));
        // The sum of the outputs does not wrap.
        assert!(check(outputs(2, u64::MAX / 2 + 1)).unwrap_err().contains("overflow"));

        // The fee for the skeleton's size must fit the job's limit.
        let big = witness(50_000).build().data();
        assert!(parse_skeleton(big.as_slice(), &job, 100_000).is_ok());
        let e = parse_skeleton(big.as_slice(), &job, 50_000).unwrap_err();
        assert!(e.contains("max_fee_shannons"), "{e}");
    }

    #[tokio::test]
    async fn audit_p1_3_repeated_outpoints_rejected_before_rpc() {
        let r = ready().await;
        let chain = r.chain().await;
        let ctx = chain.run_context().await.unwrap();
        let job = add_job(&r, &r.service);
        let live = r.w.lock().unwrap().add(output(1000 * CKB, &refund(), None), &[0; 1000]);
        let point = |op: &str| {
            let (h, i) = parse_out_point(op).unwrap();
            CellInput::new(crate::chain::out_point_from(&h, i).unwrap(), 0)
        };
        let run = |inputs: Vec<CellInput>, max_fee_shannons: u64| RunJob {
            outpoint: job.clone(),
            service_code_hash: hex::decode(&r.service[2..]).unwrap(),
            capacity: 600 * CKB,
            data: data(70_000_000),
            since: 0,
            tip_shannons: CKB,
            max_fee_shannons,
            remaining_runs: 1,
            refund_lock: Some(refund()),
            skeleton: Some(TransactionBuilder::default().inputs(inputs).build().data()),
        };
        r.w.lock().unwrap().calls.clear();
        for (bad, why) in [
            (run(vec![point(&live); 500], MAX_FEE), "500 inputs"),
            (run(vec![point(&live); 2], MAX_FEE), "repeats"),
            (run(vec![point(&job)], MAX_FEE), "is the job cell"),
            (run(vec![point(&live)], 50), "max_fee_shannons"),
        ] {
            let e = chain.build_run(&ctx, &bad, &|| Ok(())).await.err().unwrap();
            assert!(e.contains(why), "{e}");
            assert_eq!(r.w.lock().unwrap().calls.values().sum::<usize>(), 0, "{why}");
        }

        // The same on the keeper's path: the service's skeleton causes no request for its inputs.
        let mut r = ready().await;
        let live = r.w.lock().unwrap().add(output(1000 * CKB, &refund(), None), &[]);
        let tx = TransactionBuilder::default().inputs(vec![point(&live); 500]).build().data();
        let service = r.add_service(&skeleton_elf(tx.as_slice()));
        let job = add_job(&r, &service);
        let (w, before) = (r.w.clone(), Arc::new(Mutex::new(None)));
        let seen = before.clone();
        let mut k = keeper(&r, move |p, _| {
            if p == "build" {
                *seen.lock().unwrap() = Some(w.lock().unwrap().calls.clone());
            }
        })
        .await;
        k.tick(&r.st, &r.cfg, true, None).await.unwrap();
        assert_eq!(r.run_of(&job).0, FAILED);
        assert!(r.run_of(&job).1.contains("500 inputs"));
        assert_eq!(*before.lock().unwrap(), Some(r.w.lock().unwrap().calls.clone()));

        // Control: one live input is requested once, without its data.
        let r = ready().await;
        let chain = r.chain().await;
        let ctx = chain.run_context().await.unwrap();
        let live = r.w.lock().unwrap().add(output(1000 * CKB, &refund(), None), &[]);
        let job = add_job(&r, &r.service);
        let tx = TransactionBuilder::default()
            .input(point(&live))
            .output(output(1000 * CKB, &refund(), None))
            .output_data(Bytes::new().pack())
            .build()
            .data();
        let good = RunJob {
            outpoint: job,
            service_code_hash: hex::decode(&r.service[2..]).unwrap(),
            capacity: 600 * CKB,
            data: data(70_000_000),
            since: 0,
            tip_shannons: CKB,
            max_fee_shannons: MAX_FEE,
            remaining_runs: 1,
            refund_lock: Some(refund()),
            skeleton: Some(tx),
        };
        {
            let mut w = r.w.lock().unwrap();
            w.calls.clear();
            w.data_calls = 0;
        }
        assert!(chain.build_run(&ctx, &good, &|| Ok(())).await.is_ok());
        let w = r.w.lock().unwrap();
        assert_eq!((w.calls["get_live_cell"], w.data_calls), (1, 0));
    }

    #[tokio::test]
    async fn audit_p1_10_host_call_deadline() {
        let r = rig().await;
        let chain = Arc::new(r.chain().await);
        let run = |program: Vec<u8>, wall: u32| {
            let access = NodeAccess { chain: chain.clone(), handle: tokio::runtime::Handle::current() };
            tokio::task::spawn_blocking(move || {
                let vtx = VirtualTx::new(program.clone(), vec![], vec![], vec![]);
                let state = HostState::new(vtx, [0; 3]).with_chain(Box::new(access));
                let limits = Limits { max_cycles: 70_000_000, max_memory_mb: 4, max_wall_seconds: wall };
                let t = Instant::now();
                let (o, _) = runtime::run(&program, state, limits).unwrap();
                (o, t.elapsed())
            })
        };
        let script = Script::new_builder().hash_type(packed::Byte::new(1)).build();
        let len = script.as_slice().len() as u32;
        let (buf, len_ptr) = (Arg::N(VM_BUF), Arg::N(VM_BUF + 64));
        let query = call_elf(
            &[(7004, &[Arg::Data, Arg::N(len), Arg::N(0), buf, len_ptr, Arg::N(0)])],
            script.as_slice(),
        );
        let read = call_elf(&[(7003, &[Arg::N(2), Arg::Data, buf, len_ptr, Arg::N(0)])], &[1; 32]);

        // A slow node: the call ends at the run's wall time, not at the request's own limit.
        {
            let mut w = r.w.lock().unwrap();
            for m in ["get_header", "get_indexer_tip"] {
                w.delay.insert(m.into(), Duration::from_secs(4));
            }
        }
        for program in [read, query.clone()] {
            let (o, took) = run(program, 1).await.unwrap();
            assert_eq!(o.status, Status::Timeout, "{:?}", o.error);
            assert!(took < Duration::from_millis(2500), "{took:?}");
        }

        // An indexer that is behind: an error after one look, no waiting.
        {
            let mut w = r.w.lock().unwrap();
            w.delay.clear();
            w.indexer_tip = Some(1);
            w.calls.clear();
        }
        let (o, _) = run(query.clone(), 30).await.unwrap();
        assert_eq!(o.status, Status::ScriptError);
        assert!(o.error.unwrap().contains("indexer is behind"));
        assert_eq!(r.w.lock().unwrap().calls["get_indexer_tip"], 1);

        // Control: an indexer at the tip.
        r.w.lock().unwrap().indexer_tip = None;
        assert_eq!(run(query, 30).await.unwrap().0.status, Status::Ok);
    }

    #[tokio::test]
    async fn audit_p1_11_revoked_service_not_started_or_sent() {
        // Revoked in the database (as `csr service revoke` does in its own process) or in the config.
        let revoke = |st: &AppState, service: &str, in_db: bool| {
            if in_db {
                st.db.set_service_status(service, crate::registry::NOT_APPROVED).unwrap();
            } else {
                st.config.write().unwrap().runtime.allowed_services.clear();
            }
        };
        for point in ["start", "build", "sign", "send"] {
            for in_db in [true, false] {
                let r = ready().await;
                let jobs = [add_job(&r, &r.service), add_job(&r, &r.service)];
                let (st, service) = (r.st.clone(), r.service.clone());
                let mut k = keeper(&r, move |p, _| {
                    if p == point {
                        revoke(&st, &service, in_db);
                    }
                })
                .await;
                k.tick(&r.st, &r.cfg, true, None).await.unwrap();
                assert!(r.sent().is_empty(), "{point}");
                for job in &jobs {
                    let (state, error) = r.run_of(job);
                    assert_eq!(state, FAILED, "{point}");
                    assert!(error.contains("no longer approved"), "{point}: {error}");
                }
                for run in r.st.db.runs().unwrap() {
                    // Not started: no cycles. Not signed: no transaction.
                    assert_eq!(run.cycles.is_none(), point == "start");
                    assert!(point == "send" || run.result_tx.is_none(), "{point}");
                }
            }
        }

        // A run that is active when its service is revoked is stopped; another service goes on.
        let mut r = ready().await;
        let endless = r.add_service(&loop_elf());
        r.cfg.limits.max_cycles_per_job = 1_000_000_000_000;
        r.cfg.runtime.min_ckb_per_mcycle = 0.0;
        *r.st.config.write().unwrap() = r.cfg.clone();
        let data = data(r.cfg.limits.max_cycles_per_job);
        let stopped = r.add_job_for(&endless, 600 * CKB, &data, &refund());
        let other = add_job(&r, &r.service);
        let st = r.st.clone();
        let revoked_at = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(700)).await;
            st.db.set_service_status(&endless, crate::registry::NOT_APPROVED).unwrap();
            Instant::now()
        });
        r.tick().await.unwrap();
        // The wall-time limit is 30 s.
        assert!(revoked_at.await.unwrap().elapsed() < Duration::from_secs(10));
        let (state, error) = r.run_of(&stopped);
        assert_eq!(state, FAILED);
        assert!(error.contains("no longer approved"), "{error}");
        assert_eq!(r.run_of(&other).0, SUBMITTING, "{}", r.run_of(&other).1);
    }

    #[tokio::test]
    async fn audit_p5_12_interrupted_runs_counted() {
        // `clean` = the operator stops the runner each time; otherwise it is killed.
        for clean in [false, true] {
            let r = ready().await;
            let job = add_job(&r, &r.service);
            // The thread stands still in the started run, as in a process that is killed there.
            let (release, held) = std::sync::mpsc::channel::<()>();
            let held = Mutex::new(held);
            let (started, mut starts) = tokio::sync::mpsc::unbounded_channel();
            let hook: Hook = Arc::new(move |point, _| {
                if point == "running" {
                    started.send(()).unwrap();
                    let _ = held.lock().unwrap().recv();
                }
            });
            for n in 1..=MAX_INTERRUPTED_STARTS {
                let mut k = Keeper::new(r.chain().await);
                k.hook = Some(hook.clone());
                tokio::select! {
                    x = k.tick(&r.st, &r.cfg, true, None) => panic!("the run ended: {x:?}"),
                    _ = starts.recv() => {}
                }
                assert_eq!(r.run_of(&job).0, RUNNING);
                if clean {
                    r.st.db.end_all_run_starts().unwrap();
                }
                // The next start of the runner.
                let queued = r.st.db.requeue_interrupted().unwrap();
                let counted = if clean { 0 } else { n };
                assert_eq!(r.st.db.interrupted_starts(&job).unwrap(), counted);
                assert_eq!(queued, usize::from(counted < MAX_INTERRUPTED_STARTS));
            }
            let (state, error) = r.run_of(&job);
            if clean {
                assert_eq!(state, QUEUED);
            } else {
                assert_eq!(state, FAILED);
                assert!(error.contains("ended 3 times"), "{error}");
                let id = r.st.db.runs().unwrap()[0].id;
                let detail = run_detail(&r.st, id).unwrap().unwrap();
                assert_eq!(detail["interrupted_starts"], 3);
                assert_eq!(detail["error"], json!(error));
                // No new run of this job; a new job still runs.
                let next = add_job(&r, &r.service);
                r.tick().await.unwrap();
                assert_eq!(r.run_of(&job).0, FAILED);
                assert_eq!(r.run_of(&next).0, SUBMITTING, "{}", r.run_of(&next).1);
                assert_eq!(r.st.db.interrupted_starts(&next).unwrap(), 0);
            }
            drop(release);
        }
    }
}
