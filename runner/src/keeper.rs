//! Keeper job execution: the run lifecycle, sandbox execution, the run transaction, submission and
//! settlement tracking (`spec/job-cell-standard.md`).
//!
//! Lifecycle of a run (one per job cell outpoint):
//! `Discovered → Queued → Scheduled → Running → Completed → Submitting → Committed → Settled | Lost`,
//! side exits `Failed` (execution or transaction building failed), `Rejected` (the settlement was
//! refused or dropped and cannot be built again while the job cell is still live) and `Expired` (the
//! job reached its expiry before it ran). `Paused` is a hold on runs that have not started yet
//! (`Queued`/`Scheduled` ⇄ `Paused`); a started run (`Running`) is never paused, it finishes within
//! `max_job_wall_seconds`.
//!
//! `Settled` and `Lost` need a transaction that is `confirmations` blocks deep, and nothing is final while the
//! node is not Synced. A `Submitting` run waits in one of three steps (`db::Step`). Its settlement is
//! followed through the wallet journal, and can be built again without running the service again.

use crate::app::AppState;
use crate::chain::{Chain, RunContext, RunJob, SendError, SpenderSearch};
use crate::config::Config;
use crate::consumed::{guard_synced as synced, SpendWatch};
use crate::db::{Db, JobRun, RunRef, Settlement, Spend, Step, Watch, MAX_INTERRUPTED_STARTS};
use crate::failure::Failure;
use crate::jobs::{self, Exclusion, Job, Plan, Trigger};
use crate::journal;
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
/// The settlement is in a block that is not deep enough to be final.
pub const COMMITTED: &str = "Committed";
pub const SETTLED: &str = "Settled";
pub const LOST: &str = "Lost";
pub const FAILED: &str = "Failed";
pub const REJECTED: &str = "Rejected";
pub const EXPIRED: &str = "Expired";

/// Runs that wait for execution.
const PENDING: [&str; 4] = [DISCOVERED, QUEUED, SCHEDULED, PAUSED];
/// Runs that block a new run of the same outpoint.
const BLOCKING: [&str; 11] = [
    DISCOVERED, QUEUED, SCHEDULED, PAUSED, RUNNING, COMPLETED, SUBMITTING, COMMITTED, SETTLED, LOST, EXPIRED,
];
/// A job cell whose runs failed or were rejected this often is not tried again. After an error that will not
/// change it is not tried again at all.
const MAX_ATTEMPTS: usize = 3;
/// A settlement that cannot be sent again is given up when the node has not known it for this many blocks,
/// and so is one that could not be built again for this many blocks.
const UNKNOWN_AFTER_BLOCKS: u64 = 30;
/// A transaction that is still pending after this many blocks no longer holds back the next batch. It is
/// still followed, and its cells stay reserved.
const PENDING_AFTER_BLOCKS: u64 = 500;
/// How often the settlement of a run is built again. After a dropped parent it does not count.
const MAX_REBUILDS: u32 = 3;
/// If a job cell that seemed spent is still live after this many blocks, its settlement is built again.
const LIVE_AFTER_BLOCKS: u64 = 10;
/// Job cells per block for which the spending transaction is searched, and the longest wait (in blocks)
/// after a search that found nothing.
const SPENT_CHECKS: usize = 8;
const SPENT_MAX_WAIT: u64 = 100;
/// Time limit for building and signing one run transaction, with all its node requests. Sending has the
/// limits of its own requests: it is never cut off halfway.
const BUILD_TIMEOUT: Duration = Duration::from_secs(60);
/// How often the approval of the services with active runs is checked.
const APPROVAL_POLL: Duration = Duration::from_millis(250);

/// Trial settlements per block that need node requests: for the jobs in order of their tip rate, for jobs of
/// another service (its place in the batch), and for jobs that wait for a watched cell.
const CHECKS_BY_RATE: usize = 24;
const CHECKS_OTHER_SERVICE: usize = 8;
const CHECKS_WATCHED: usize = 8;
/// Time limit for one trial settlement, and after which no new one starts in this block.
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
const CHECKS_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the outcome of a trial settlement is kept: accepted, refused, or the node gave no answer.
const ACCEPTED_FOR: Duration = Duration::from_secs(3600);
const REFUSED_FOR: Duration = Duration::from_secs(600);
const NO_ANSWER_FOR: Duration = Duration::from_secs(120);
/// The most outcomes that are kept.
const MAX_VERDICTS: usize = 4096;
/// Checks of watched cells per block.
const WATCH_CHECKS: usize = 32;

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
        work: impl Future<Output = Result<T, Failure>>,
    ) -> Result<T, ChainError> {
        self.handle
            .block_on(async {
                match deadline {
                    Some(d) => tokio::time::timeout_at(d.into(), work)
                        .await
                        .map_err(|_| ChainError::Deadline),
                    None => Ok(work.await),
                }
            })?
            .map_err(|f| match f.temporary {
                true => ChainError::Unavailable(f.text),
                false => ChainError::Failed(f.text),
            })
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
    outcome: Result<Ran, NotRun>,
}

struct Ran {
    outcome: runtime::Outcome,
    skeleton: Option<Vec<u8>>,
    /// A node call of the service failed because the node cannot be reached or is behind.
    node_unavailable: bool,
}

/// Why a run has no outcome.
enum NotRun {
    Failed(Failure),
    /// The job has come too close to its expiry.
    ExpiresTooSoon(String),
}

impl<T: Into<Failure>> From<T> for NotRun {
    fn from(f: T) -> NotRun {
        NotRun::Failed(f.into())
    }
}

/// The outcome of a job's trial settlement: its refund lock, or why the job is not run.
struct Verdict {
    result: Result<packed::Script, Exclusion>,
    until: Instant,
}

/// The trial settlements of one block that may still make node requests.
struct Checks {
    left: usize,
    end: Instant,
}

/// A job that may still be run, with its waiting run if it has one.
type Open = (Option<RunRef>, Job);

/// The search for the transaction that spent a job cell.
#[derive(Default)]
struct Search {
    pages: SpenderSearch,
    found: Option<String>,
    /// The next block at which to search, and the wait before it.
    next: u64,
    wait: u64,
}

/// Ends a run whose settlement cannot be made. The job itself may be fine, so it may be tried again.
fn reject(db: &Db, id: i64, tip: u64, note: &str) -> Result<(), String> {
    tracing::warn!("run {id}: {note}");
    db.set_run_state(id, REJECTED, Some(note))?;
    db.record_failure(id, tip, false)
}

/// The settlement must be built again because of `why`. False when that happened too often: the run has ended.
fn count_rebuild(db: &Db, id: i64, tip: u64, why: &str) -> Result<bool, String> {
    let saved = db.saved_settlement(id)?;
    match saved {
        Some(s) if !s.removed && s.rebuilds < MAX_REBUILDS => {
            let note = format!("the settlement is built again: {why}");
            db.set_step(id, Step::Rebuild, tip, true, &note)?;
            Ok(true)
        }
        _ => {
            reject(db, id, tip, why)?;
            Ok(false)
        }
    }
}

/// Decides what follows when the node refused a settlement. Returns the out point in the node's error if
/// the settlement is built again because of another cell than the job's.
async fn after_refusal(
    chain: &Chain,
    db: &Db,
    (id, outpoint): (i64, &str),
    error: &str,
    tip: u64,
) -> Result<Option<String>, String> {
    let points = journal::out_points(error);
    let text = format!("the node rejected the transaction: {}", crate::presign::printable(error));
    if !points.iter().any(|p| p == outpoint) {
        if let Some(cell) = points.into_iter().next() {
            return Ok(count_rebuild(db, id, tip, &text)?.then_some(cell));
        }
        // The winner's transaction may only be in the pool, so a conflict does not depend on the live cells.
        if !is_conflict(error) && chain.is_live(outpoint).await.unwrap_or(true) {
            tracing::warn!("job {outpoint}: {text}");
            db.set_run_state(id, REJECTED, Some(&text))?;
            db.record_failure(id, tip, true)?;
            return Ok(None);
        }
    }
    tracing::warn!("job {outpoint}: {text}; the job cell may be spent");
    db.set_step(id, Step::Spent, tip, false, &text)?;
    Ok(None)
}

/// The parts of a run transaction that come from the job.
fn run_job(
    job: &Job,
    data: Option<&Vec<u8>>,
    refund_lock: Option<packed::Script>,
    skeleton: Option<packed::Transaction>,
) -> Result<RunJob, String> {
    Ok(RunJob {
        outpoint: job.outpoint.clone(),
        service_code_hash: hex::decode(job.code_hash.trim_start_matches("0x"))
            .map_err(|_| "bad code hash")?,
        capacity: job.capacity,
        data: data.cloned().ok_or("the job cell is gone")?,
        since: since_for(&job.trigger),
        tip_shannons: job.tip_shannons,
        max_fee_shannons: job.max_fee_shannons,
        remaining_runs: job.remaining_runs,
        refund_lock,
        skeleton,
    })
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
    /// Outcomes of the trial settlements by job cell.
    verdicts: HashMap<String, Verdict>,
    /// The block of the last checks of watched cells, their number, and the last cell checked.
    watch_block: u64,
    watch_count: usize,
    watch_last: String,
    spends: SpendWatch,
    /// The service of the first run of the last batch.
    last_service: String,
    /// The searches for spent job cells, by run.
    searches: HashMap<i64, Search>,
    #[cfg(test)]
    hook: Option<Hook>,
}

fn hex_of(b: &[u8]) -> String {
    format!("0x{}", hex::encode(b))
}

fn new_run(j: &Job, min_cycles: u64) -> JobRun {
    JobRun {
        id: 0,
        outpoint: j.outpoint.clone(),
        code_hash: j.code_hash.clone(),
        trigger: j.trigger_label(),
        tip_shannons: j.tip_shannons,
        max_cycles: j.max_cycles,
        tip_rate: j.tip_rate(min_cycles),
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
            verdicts: HashMap::new(),
            watch_block: 0,
            watch_count: 0,
            watch_last: String::new(),
            spends: SpendWatch::new(Watch::Job),
            last_service: String::new(),
            searches: HashMap::new(),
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
        self.track(st, cfg, tip.number).await?;
        if !runtime_on {
            return Ok(format!("block {}: runtime not on", tip.number));
        }
        let not_synced = || Ok(format!("block {}: the node is not synced", tip.number));
        if !synced(st) {
            return not_synced();
        }
        self.rebuild(st, tip.number).await?;
        let cells = self.chain.job_cells().await?;
        // Checked again after the slow requests, before anything is stored.
        if !synced(st) {
            return not_synced();
        }
        let (raws, complete) = (cells.jobs, cells.complete);
        let data: HashMap<String, Vec<u8>> = raws
            .iter()
            .map(|r| (r.outpoint.clone(), r.data.clone()))
            .collect();
        let decoded: Vec<Job> = raws.iter().filter_map(jobs::decode).collect();
        let dead = known_dead(st, &decoded, tip.number)?;
        let failing = st.db.failing_services(tip.number)?;
        let allow = jobs::allowlist(&st.db, cfg)?;
        let mut plan = jobs::select(cfg, &allow, &tip, &dead, &failing, decoded);
        plan.exclude(&unreadable_rules(st, cfg, &plan).await?);
        let now = Instant::now();
        self.verdicts
            .retain(|op, v| v.until > now && data.contains_key(op));
        let refused = self
            .verdicts
            .iter()
            .filter_map(|(op, v)| Some((op.clone(), v.result.as_ref().err().copied()?)))
            .collect();
        plan.exclude(&refused);
        // The refund locks of the jobs that can run now are not evicted by other jobs' locks.
        let live: Vec<String> = plan.selected.iter().map(|j| hex::encode(&j.refund_lock_hash)).collect();
        st.db.protect_refund_locks(&live, crate::run::now())?;
        jobs::store(&st.db, &plan)?;
        let gone = self.reconcile(st, &plan, &data, complete)?;
        self.check_spent(st, cfg, tip.number, gone).await?;
        // One batch at a time: its transactions chain on each other's runner wallet output.
        if st.db.batch_active(tip.number.saturating_sub(PENDING_AFTER_BLOCKS))? {
            return Ok(summary(&plan));
        }
        // Checks that need the node, only for jobs that pass all the other rules.
        let waiting = plan.excluded.iter().filter(|(_, r)| *r == Exclusion::WaitingForCell);
        let waiting: Vec<Job> = waiting.map(|(j, _)| j.clone()).collect();
        let waiting: Vec<Job> = open_jobs(st, &waiting)?.into_iter().map(|(_, j)| j).collect();
        let mut open = open_jobs(st, &plan.selected)?;
        if open.is_empty() && waiting.is_empty() {
            return Ok(summary(&plan));
        }
        // Without a registration paying into the runner wallet, or a wallet cell, nothing can be
        // settled: do not run.
        let ctx = match (self.chain.run_context().await, &hold) {
            (Ok(c), _) => c,
            (Err(_), Some(why)) => {
                pause(st, open.iter().filter_map(|(r, _)| r.as_ref()), why)?;
                return Ok(format!("{}; held: {why}", summary(&plan)));
            }
            (Err(e), None) => {
                let all = open.iter().map(|(_, j)| j).chain(&waiting);
                plan.exclude(&all.map(|j| (j.outpoint.clone(), Exclusion::RunnerNotReady)).collect());
                jobs::store(&st.db, &plan)?;
                return Err(e);
            }
        };
        if !synced(st) {
            return not_synced();
        }
        let mut reasons = HashMap::new();
        let end = now + CHECKS_TIMEOUT;
        let consumed = self
            .watch(st, &ctx, &waiting, &data, tip.number, cfg.runtime.confirmations, end, &mut reasons)
            .await?;
        if !consumed.is_empty() {
            plan.cells_consumed(&consumed);
            open = open_jobs(st, &plan.selected)?;
        }
        let cap = plan.capacity as usize;
        let picked = self.pick(st, &ctx, open, cap, &data, end, &mut reasons).await?;
        if !synced(st) {
            return not_synced();
        }
        plan.exclude(&reasons);
        jobs::store(&st.db, &plan)?;
        self.reconcile(st, &plan, &data, complete)?;
        let summary = summary(&plan);
        let batch = self.queue(st, picked, plan.min_cycles)?;
        if batch.is_empty() {
            return Ok(summary);
        }
        if let Some(why) = hold {
            pause(st, batch.iter().map(|(r, _)| r), &why)?;
            return Ok(format!("{summary}; held: {why}"));
        }
        #[cfg(test)]
        if let Some(h) = &self.hook {
            h("before_runs", "");
        }
        // The node state and the resources are read again right before the programs run.
        let late = if !synced(st) {
            Some("node not synced".to_string())
        } else {
            let res = st.resources.read().unwrap_or_else(|e| e.into_inner()).clone();
            res.and_then(|r| crate::resources::hold_reason(&cfg.limits, &r, crate::node::r2::R2State::Synced))
        };
        if let Some(why) = late {
            pause(st, batch.iter().map(|(r, _)| r), &why)?;
            return Ok(format!("{summary}; held: {why}"));
        }
        self.last_service = batch[0].1.code_hash.clone();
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
    pub async fn follow(&mut self, st: &Arc<AppState>, cfg: &Config) -> Result<(), String> {
        let tip = self.chain.tip_info().await?;
        self.track(st, cfg, tip.number).await
    }

    /// The refund lock of a job: stored by its hash, or searched around the job cell.
    async fn refund_lock(&self, st: &AppState, job: &Job) -> Result<Option<packed::Script>, Failure> {
        let key = hex::encode(&job.refund_lock_hash);
        let now = crate::run::now();
        let stored = st.db.refund_lock(&key, now)?;
        let found = match stored
            .and_then(|s| hex::decode(s).ok())
            .and_then(|b| packed::Script::from_slice(&b).ok())
            .filter(|s| s.calc_script_hash().as_slice() == job.refund_lock_hash)
        {
            Some(s) => Some(s),
            None => self.chain.find_lock(&job.outpoint, &job.refund_lock_hash).await?,
        };
        Ok(found)
    }

    async fn trial(
        &self,
        st: &AppState,
        ctx: &crate::chain::RunContext,
        job: &Job,
        data: Option<&Vec<u8>>,
    ) -> Result<packed::Script, Exclusion> {
        let lock = match self.refund_lock(st, job).await {
            Ok(Some(l)) => l,
            Ok(None) => return Err(Exclusion::RefundLockUnknown),
            Err(f) => {
                let text = crate::presign::printable(&f);
                tracing::warn!("job {}: looking for the refund lock failed: {text}", job.outpoint);
                return Err(Exclusion::CheckFailed);
            }
        };
        let run = run_job(job, data, Some(lock.clone()), None).map_err(|_| Exclusion::NotVerified)?;
        self.chain.trial_settlement(ctx, &run).await?;
        // Only a lock of a job that can be settled is stored: a refused job adds nothing to the shared table.
        let key = hex::encode(&job.refund_lock_hash);
        st.db
            .put_refund_lock(&key, &hex::encode(lock.as_slice()), crate::run::now())
            .map_err(|_| Exclusion::CheckFailed)?;
        Ok(lock)
    }

    /// Whether a trial settlement of the job can be built, from the stored outcome or from a new check.
    /// `None` = not known: no check is left in this block.
    async fn settleable(
        &mut self,
        st: &AppState,
        ctx: &crate::chain::RunContext,
        job: &Job,
        data: &HashMap<String, Vec<u8>>,
        checks: &mut Checks,
    ) -> Option<Result<(), Exclusion>> {
        if let Some(v) = self.verdicts.get(&job.outpoint) {
            return Some(v.result.as_ref().map(|_| ()).map_err(|e| *e));
        }
        if checks.left == 0 || Instant::now() >= checks.end {
            return None;
        }
        checks.left -= 1;
        let trial = self.trial(st, ctx, job, data.get(&job.outpoint));
        let result = tokio::time::timeout(CHECK_TIMEOUT, trial)
            .await
            .unwrap_or(Err(Exclusion::CheckFailed));
        let keep = match &result {
            Ok(_) => ACCEPTED_FOR,
            Err(Exclusion::CheckFailed) => NO_ANSWER_FOR,
            Err(_) => REFUSED_FOR,
        };
        let outcome = result.as_ref().map(|_| ()).map_err(|e| *e);
        if self.verdicts.len() >= MAX_VERDICTS {
            self.verdicts.clear();
        }
        let until = Instant::now() + keep;
        self.verdicts.insert(job.outpoint.clone(), Verdict { result, until });
        Some(outcome)
    }

    /// Checks the cells watched by `waiting` (`SpendWatch`), but only for jobs that can be settled: each cell
    /// once, at most `WATCH_CHECKS` per block, taking turns. Cells whose spend is final are remembered;
    /// anything else means "not yet". Returns the cells found consumed; `reasons` gets the jobs that cannot
    /// be settled.
    #[allow(clippy::too_many_arguments)]
    async fn watch(
        &mut self,
        st: &AppState,
        ctx: &crate::chain::RunContext,
        waiting: &[Job],
        data: &HashMap<String, Vec<u8>>,
        tip: u64,
        confirmations: u64,
        end: Instant,
        reasons: &mut HashMap<String, Exclusion>,
    ) -> Result<HashSet<[u8; 36]>, String> {
        let mut checks = Checks { left: CHECKS_WATCHED, end };
        let mut cells = std::collections::BTreeSet::new();
        for j in waiting {
            match self.settleable(st, ctx, j, data, &mut checks).await {
                Some(Ok(())) => cells.extend(j.watched().map(|op| jobs::outpoint_str(&op))),
                Some(Err(e)) => {
                    reasons.insert(j.outpoint.clone(), e);
                }
                None => {}
            }
        }
        if self.watch_block != tip {
            (self.watch_block, self.watch_count) = (tip, 0);
        }
        if self.spends.len() > MAX_VERDICTS {
            self.spends.retain(|_| false);
        }
        let mut consumed = HashSet::new();
        let (before, after): (Vec<String>, Vec<String>) = cells
            .into_iter()
            .filter(|c| self.spends.is_due(c, tip))
            .partition(|c| *c <= self.watch_last);
        let chain = self.chain.clone();
        let mut round = chain.round();
        for cell in after.into_iter().chain(before) {
            if self.watch_count >= WATCH_CHECKS || !round.can_check() || Instant::now() >= end {
                break;
            }
            self.watch_count += 1;
            let check = self.spends.check(&st.db, &mut round, &cell, tip, confirmations);
            let spend = tokio::time::timeout(CHECK_TIMEOUT, check).await;
            if let Ok(Ok(Some(spend))) = spend {
                if synced(st) {
                    st.db.set_spend(Watch::Job, &cell, Some(&Spend { is_final: true, ..spend }))?;
                    consumed.extend(jobs::outpoint_bytes(&cell));
                }
            }
            self.watch_last = cell;
        }
        Ok(consumed)
    }

    /// The next batch: the best jobs that can be settled. When all of them are of one service and a job of
    /// another service waits, that job gets the last place (with one place, the services take turns).
    /// `reasons` gets the jobs that cannot be settled.
    #[allow(clippy::too_many_arguments)]
    async fn pick(
        &mut self,
        st: &AppState,
        ctx: &crate::chain::RunContext,
        open: Vec<Open>,
        cap: usize,
        data: &HashMap<String, Vec<u8>>,
        end: Instant,
        reasons: &mut HashMap<String, Exclusion>,
    ) -> Result<Vec<Open>, String> {
        let mut checks = Checks { left: CHECKS_BY_RATE, end };
        let mut picked: Vec<Open> = Vec::new();
        let mut rest: std::collections::VecDeque<Open> = open.into();
        // The service that must leave a place free.
        let mut first = match (cap, rest.front()) {
            (_, None) => return Ok(picked),
            (1, _) => self.last_service.clone(),
            (_, Some((_, j))) => j.code_hash.clone(),
        };
        let mut later = Vec::new();
        while picked.len() + 1 < cap {
            let Some(x) = rest.pop_front() else { break };
            match self.settleable(st, ctx, &x.1, data, &mut checks).await {
                Some(Ok(())) => picked.push(x),
                Some(Err(e)) => {
                    reasons.insert(x.1.outpoint, e);
                }
                None => later.push(x),
            }
        }
        later.extend(rest);
        if let Some((_, j)) = picked.first() {
            first = j.code_hash.clone();
        }
        if picked.iter().all(|(_, j)| j.code_hash == first) {
            let mut other = Checks { left: CHECKS_OTHER_SERVICE, end };
            let mut i = 0;
            while i < later.len() {
                let result = if later[i].1.code_hash == first {
                    None
                } else {
                    self.settleable(st, ctx, &later[i].1, data, &mut other).await
                };
                match result {
                    Some(Ok(())) => {
                        picked.push(later.remove(i));
                        break;
                    }
                    Some(Err(e)) => {
                        reasons.insert(later.remove(i).1.outpoint, e);
                    }
                    None => i += 1,
                }
            }
        }
        for x in later {
            if picked.len() >= cap {
                break;
            }
            match self.settleable(st, ctx, &x.1, data, &mut checks).await {
                Some(Ok(())) => picked.push(x),
                Some(Err(e)) => {
                    reasons.insert(x.1.outpoint, e);
                }
                None => {}
            }
        }
        Ok(picked)
    }

    /// Creates the missing runs of a batch.
    fn queue(
        &self,
        st: &AppState,
        picked: Vec<Open>,
        min_cycles: u64,
    ) -> Result<Vec<(RunRef, Job)>, String> {
        let mut batch = Vec::new();
        for (run, j) in picked {
            let run = match run {
                Some(r) => r,
                None => {
                    let id = st.db.add_run(&new_run(&j, min_cycles))?;
                    st.db.set_run_state(id, QUEUED, None)?;
                    RunRef {
                        id,
                        state: QUEUED.into(),
                        ended: false,
                        interrupted: 0,
                    }
                }
            };
            batch.push((run, j));
        }
        Ok(batch)
    }

    /// Waiting runs that are (almost) expired become `Expired`, and those whose terms can never be settled
    /// `Failed`. Returns the ones whose job cell is gone: only the spending transaction makes them `Lost`.
    fn reconcile(
        &self,
        st: &AppState,
        plan: &Plan,
        live: &HashMap<String, Vec<u8>>,
        complete: bool,
    ) -> Result<Vec<JobRun>, String> {
        let why: HashMap<&str, Exclusion> = plan
            .excluded
            .iter()
            .map(|(j, r)| (j.outpoint.as_str(), *r))
            .collect();
        let pending = st.db.runs_in(&PENDING)?;
        let keys: HashSet<String> = live.keys().cloned().collect();
        let lost: HashSet<i64> = lost_runs(&pending, &keys, complete).into_iter().collect();
        let mut gone = Vec::new();
        for r in pending {
            if lost.contains(&r.id) {
                gone.push(r);
                continue;
            }
            match why.get(r.outpoint.as_str()) {
                Some(Exclusion::Expired) => {
                    st.db
                        .set_run_state(r.id, EXPIRED, Some("the job reached its expiry block"))?;
                }
                Some(Exclusion::ExpiresTooSoon) => {
                    st.db.set_run_state(r.id, EXPIRED, Some("the job expires too soon"))?;
                }
                Some(
                    e @ (Exclusion::BadTrigger
                    | Exclusion::PayloadTooLarge
                    | Exclusion::Underfunded
                    | Exclusion::FeeAboveLimit),
                ) => {
                    let note = format!("the job cannot be settled ({})", e.as_str());
                    st.db.set_run_state(r.id, FAILED, Some(&note))?;
                    st.db.end_job(r.id)?;
                }
                _ => {}
            }
        }
        Ok(gone)
    }

    /// The service's program, data cells and args from the chain. The program is cached by service ID;
    /// the data cells are read at every batch (a dead one fails the run). Everything is checked against
    /// the service ID.
    async fn load(&mut self, st: &AppState, id: &str) -> Result<Loaded, Failure> {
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
        batch: Vec<(RunRef, Job)>,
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
                    outcome: Err(e.clone().into()),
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
    ) -> Result<tokio::task::JoinHandle<Vec<Executed>>, Failure> {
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
        let margin = cfg.runtime.expiry_margin;
        let (st, service, runs) = (st.clone(), code_hash.to_string(), runs.to_vec());
        #[cfg(test)]
        let hook = self.hook.clone();
        Ok(tokio::task::spawn_blocking(move || {
            let run = |id: i64, job: &Job| -> Result<Ran, NotRun> {
                #[cfg(test)]
                if let Some(h) = &hook {
                    h("start", &service);
                }
                // Not an error of the job: it may run when the service is approved again.
                check_approved(&st, &service).map_err(Failure::temporary)?;
                // Earlier runs of this batch took time.
                let tip = handle.block_on(chain.tip_number())?;
                if !jobs::expiry_ok(tip, margin, job.expiry_block) {
                    return Err(NotRun::ExpiresTooSoon(format!(
                        "the job expires too soon (block {}, the tip is {tip})",
                        job.expiry_block
                    )));
                }
                if stop.load(Ordering::SeqCst) {
                    return Err(Failure::temporary("stopped before the run started").into());
                }
                let id_hex = hex::encode(hash);
                if let Some(e) = crate::storage::rules_error(&storage_root, &id_hex, &st.storage_key) {
                    let why = format!("the delete_on_consume rules of the service cannot be read: {e}");
                    return Err(Failure::temporary(why).into());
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
                )
                .journaled();
                let undo = store.clone();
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
                // Storage changes stay only if the run ends with status `ok`.
                if !outcome.as_ref().is_ok_and(|(o, _)| o.status == Status::Ok) {
                    if let Err(e) = undo.rollback() {
                        tracing::warn!("run {id}: cannot undo the storage changes: {e}");
                    }
                }
                if let Err(e) = st.db.end_run_start(id) {
                    tracing::warn!("run {id}: {e}");
                }
                let (outcome, state) = outcome?;
                Ok(Ran {
                    outcome,
                    skeleton: state.skeleton,
                    node_unavailable: state.node_unavailable,
                })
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

    /// Completes, signs and submits the run transactions one after another. Each one spends the wallet output of
    /// the one before it, so the jobs closest to their expiry, which a refund can still spend, come last.
    async fn submit(
        &self,
        st: &Arc<AppState>,
        mut ctx: RunContext,
        mut executed: Vec<Executed>,
        data: &HashMap<String, Vec<u8>>,
        tip: u64,
    ) -> Result<(), String> {
        executed.sort_by_key(|e| std::cmp::Reverse(e.job.expiry_block));
        // The config and registry cells may have changed while the services ran.
        if let Ok(c) = self.chain.reload_deps(&ctx).await {
            ctx = c;
        }
        for e in executed {
            let (id, outpoint) = (e.run_id, e.job.outpoint.clone());
            let refund_lock = self
                .verdicts
                .get(&outpoint)
                .and_then(|v| v.result.as_ref().ok().cloned());
            let one = self.submission(st, &ctx, data.get(&outpoint).cloned(), refund_lock, tip);
            let sending = one.sending.clone();
            if let Some(next) = in_task(st, id, &outpoint, tip, &sending, one.run(e)).await? {
                ctx = next;
            }
        }
        Ok(())
    }

    fn submission(
        &self,
        st: &Arc<AppState>,
        ctx: &RunContext,
        data: Option<Vec<u8>>,
        refund_lock: Option<packed::Script>,
        tip: u64,
    ) -> Submission {
        Submission {
            chain: self.chain.clone(),
            st: st.clone(),
            ctx: ctx.clone(),
            data,
            refund_lock,
            tip,
            sending: Default::default(),
            #[cfg(test)]
            hook: self.hook.clone(),
        }
    }

    /// Builds the settlements that wait for it again (`Step::Rebuild`) from the saved skeletons. The services
    /// do not run again, and it is the same attempt.
    async fn rebuild(&self, st: &Arc<AppState>, tip: u64) -> Result<(), String> {
        let mut ctx = None;
        for r in st.db.runs_in(&[SUBMITTING])? {
            let Some(saved) = st.db.saved_settlement(r.id)?.filter(|s| s.step == Step::Rebuild) else {
                continue;
            };
            if saved.removed {
                reject(&st.db, r.id, tip, "the data to build the settlement again was removed")?;
                continue;
            }
            if tip >= saved.since.saturating_add(UNKNOWN_AFTER_BLOCKS) {
                reject(&st.db, r.id, tip, "the settlement could not be built again in time")?;
                continue;
            }
            let interrupted = st.db.interrupted_starts(&r.outpoint)?;
            if interrupted >= MAX_INTERRUPTED_STARTS {
                let why = format!("the runner ended {interrupted} times during this job; it is not tried again");
                reject(&st.db, r.id, tip, &why)?;
                continue;
            }
            if !self.chain.is_live(&r.outpoint).await? {
                let note = "the job cell is no longer live";
                st.db.set_step(r.id, Step::Spent, tip, false, note)?;
                continue;
            }
            if ctx.is_none() {
                match self.chain.run_context().await {
                    Ok(c) => ctx = Some(c),
                    Err(e) => {
                        tracing::warn!("settlements cannot be built again yet: {e}");
                        continue;
                    }
                }
            }
            let Some(current) = &ctx else { continue };
            let raw = match self.chain.verified_job(&r.outpoint).await {
                Ok(raw) => raw,
                Err(e) => {
                    tracing::warn!("job {}: {}", r.outpoint, crate::presign::printable(&e));
                    continue;
                }
            };
            let Some(job) = jobs::decode(&raw) else {
                reject(&st.db, r.id, tip, "the job data is malformed")?;
                continue;
            };
            let lock = match self.refund_lock(st, &job).await {
                Ok(lock) => lock,
                Err(e) => {
                    tracing::warn!("job {}: {}", r.outpoint, crate::presign::printable(&e));
                    continue;
                }
            };
            let skeleton = st.db.skeleton(r.id)?;
            let one = self.submission(st, current, Some(raw.data), lock, tip);
            let sending = one.sending.clone();
            let task = one.settle(r.id, job, skeleton, true);
            if let Some(next) = in_task(st, r.id, &r.outpoint, tip, &sending, task).await? {
                ctx = Some(next);
            }
        }
        Ok(())
    }

    /// Follows the settlements through the wallet journal. Only commits are recorded while the node is not
    /// Synced: nothing becomes final, and nothing counts as dropped or spent.
    async fn track(&mut self, st: &AppState, cfg: &Config, tip: u64) -> Result<(), String> {
        let synced = synced(st);
        let follow = journal::Follow {
            tip,
            confirmations: cfg.runtime.confirmations,
            synced,
            resend: true,
        };
        let mut unknown = journal::follow(&st.db, &self.chain, follow).await?;
        let mut spent = Vec::new();
        for r in st.db.runs_in(&[SUBMITTING, COMMITTED])? {
            let saved = st.db.saved_settlement(r.id)?;
            match saved.as_ref().filter(|_| r.state == SUBMITTING).map(|s| s.step) {
                Some(Step::Rebuild) => continue,
                Some(Step::Spent) => {
                    spent.push(r);
                    continue;
                }
                Some(Step::Sent) | None => {}
            }
            let Some(tx) = r.result_tx.clone() else {
                st.db
                    .set_run_state(r.id, FAILED, Some("no transaction recorded"))?;
                continue;
            };
            let is_unknown = unknown.remove(&tx);
            let Some(e) = st.db.journal_entry(&tx)? else {
                // Followed from the next block on.
                st.db
                    .import_settlement(&tx, &r.outpoint, r.submit_block.unwrap_or(tip))?;
                continue;
            };
            match (e.state.as_str(), &e.block) {
                (journal::CONFIRMED, Some((block, _))) if synced => {
                    st.db.settle(&Settlement {
                        job_outpoint: r.outpoint.clone(),
                        run_id: r.id,
                        tx_hash: tx.clone(),
                        tip_shannons: r.tip_shannons,
                        block: *block,
                        t: crate::run::now(),
                    })?;
                    tracing::info!("job {}: settled in block {block}", r.outpoint);
                }
                (journal::COMMITTED | journal::CONFIRMED, Some((block, hash))) => {
                    if r.state != COMMITTED {
                        let note = format!("block {block} ({})", crate::presign::printable(hash));
                        st.db.set_run_state(r.id, COMMITTED, Some(&note))?;
                    }
                }
                (journal::SENT, _) => {
                    if r.state == COMMITTED {
                        let note = "its block left the chain; the transaction is followed again";
                        st.db.set_run_state(r.id, SUBMITTING, Some(note))?;
                    }
                    if is_unknown {
                        self.resend(st, &r, &e, tip).await?;
                    }
                }
                _ if synced && e.failed() => self.dropped(st, &r, tip).await?,
                _ => {}
            }
        }
        // Settlements without a run that follows them, for example after an unexpected failure.
        for tx in unknown {
            let e = st.db.journal_entry(&tx)?.filter(|e| e.kind == journal::SETTLEMENT);
            if e.is_some_and(|e| tip >= e.sent_block.saturating_add(UNKNOWN_AFTER_BLOCKS)) {
                let note = Some("the node does not know it");
                st.db.journal_end(&tx, journal::REJECTED, tip, note, None)?;
            }
        }
        if synced {
            self.check_spent(st, cfg, tip, spent).await?;
        }
        Ok(())
    }

    /// A settlement that a synced node does not know is sent again.
    async fn resend(
        &self,
        st: &AppState,
        r: &JobRun,
        e: &journal::Entry,
        tip: u64,
    ) -> Result<(), String> {
        let end = |note: &str| st.db.journal_end(&e.tx_hash, journal::REJECTED, tip, Some(note), None);
        if self.parent_failed(st, r.id)? {
            end("its parent transaction was dropped")?;
            return self.dropped(st, r, tip).await;
        }
        let raw = st.db.journal_raw(&e.tx_hash)?;
        // It is not kept after a commit, and it is not sent for a service that was revoked.
        let Some(raw) = raw.filter(|_| check_approved(st, &r.code_hash).is_ok()) else {
            if tip >= e.sent_block.saturating_add(UNKNOWN_AFTER_BLOCKS) {
                end("the node does not know it")?;
                return self.dropped(st, r, tip).await;
            }
            return Ok(());
        };
        if tip <= e.sent_block {
            return Ok(());
        }
        match self.chain.send_raw(&raw).await {
            Ok(()) => tracing::info!("job {}: {} sent again", r.outpoint, e.tx_hash),
            Err(SendError::Unclear(m)) => {
                tracing::debug!("job {}: {}", r.outpoint, crate::presign::printable(&m));
            }
            Err(SendError::Refused(m)) => {
                end(&crate::presign::printable(&m))?;
                after_refusal(&self.chain, &st.db, (r.id, &r.outpoint), &m, tip).await?;
            }
        }
        Ok(())
    }

    /// Whether the transaction whose wallet output the settlement spends has failed.
    fn parent_failed(&self, st: &AppState, id: i64) -> Result<bool, String> {
        let parent = st.db.saved_settlement(id)?.and_then(|s| s.parent_tx);
        Ok(match parent {
            Some(p) => st.db.journal_entry(&p)?.is_some_and(|e| e.failed()),
            None => false,
        })
    }

    /// A settlement was dropped. If the job cell is live, it is built again. That does not count if only its
    /// parent failed.
    async fn dropped(&self, st: &AppState, r: &JobRun, tip: u64) -> Result<(), String> {
        let tx = r.result_tx.as_deref().unwrap_or("-");
        if !self.chain.is_live(&r.outpoint).await? {
            let note = format!("transaction {tx} was dropped and the job cell is no longer live");
            return st.db.set_step(r.id, Step::Spent, tip, false, &note);
        }
        let can_rebuild = st.db.saved_settlement(r.id)?.is_some_and(|s| !s.removed);
        if can_rebuild && self.parent_failed(st, r.id)? {
            let note = format!("the settlement is built again: the parent of transaction {tx} was dropped");
            return st.db.set_step(r.id, Step::Rebuild, tip, false, &note);
        }
        count_rebuild(&st.db, r.id, tip, &format!("transaction {tx} was not committed")).map(|_| ())
    }

    /// Runs whose job cell seems to be spent: `Lost` only when the spending transaction is found, is not a
    /// settlement of this runner, and is `confirmations` deep. If the cell is live, the run continues.
    async fn check_spent(
        &mut self,
        st: &AppState,
        cfg: &Config,
        tip: u64,
        runs: Vec<JobRun>,
    ) -> Result<(), String> {
        if self.searches.len() > MAX_VERDICTS {
            self.searches.clear();
        }
        let due = |r: &JobRun| self.searches.get(&r.id).is_none_or(|s| tip >= s.next);
        let due: Vec<JobRun> = runs.into_iter().filter(due).take(SPENT_CHECKS).collect();
        for r in due {
            if self.chain.is_live(&r.outpoint).await? {
                self.searches.remove(&r.id);
                if r.state == SUBMITTING {
                    let since = st.db.saved_settlement(r.id)?.map_or(0, |s| s.since);
                    if tip >= since.saturating_add(LIVE_AFTER_BLOCKS) {
                        count_rebuild(&st.db, r.id, tip, "the job cell is still live")?;
                    }
                }
                continue;
            }
            let s = self.searches.entry(r.id).or_default();
            if s.found.is_none() {
                let found = self.chain.find_spender(&r.outpoint, &mut s.pages).await;
                match found {
                    Ok(f) => s.found = f,
                    Err(e) => {
                        tracing::debug!("job {}: {}", r.outpoint, crate::presign::printable(&e));
                    }
                }
            }
            let Some(hash) = s.found.clone() else {
                if !s.pages.has_more() {
                    s.wait = (s.wait * 2).clamp(1, SPENT_MAX_WAIT);
                    s.next = tip.saturating_add(s.wait);
                }
                continue;
            };
            let Some((block, block_hash)) = self.chain.tx_status(&hash).await?.block else {
                self.searches.remove(&r.id);
                continue;
            };
            if st.db.journal_entry(&hash)?.is_some_and(|e| e.kind == journal::SETTLEMENT) {
                self.searches.remove(&r.id);
                st.db.adopt_settlement(r.id, &hash, tip)?;
            } else if tip >= block.saturating_add(cfg.runtime.confirmations)
                && self.chain.block_hash(block).await? == Some(block_hash)
                && synced(st)
            {
                self.searches.remove(&r.id);
                let note = format!("the job cell was spent by someone else ({hash} in block {block})");
                tracing::warn!("job {}: {note}", r.outpoint);
                st.db.set_run_state(r.id, LOST, Some(&note))?;
            }
        }
        Ok(())
    }
}

/// Runs the submission of one run in its own task: a panic fails only this run, and frees the cells of its
/// transaction. If that may have been sent (`sending`), the run is followed instead. The task ends with the
/// keeper (`JoinSet` aborts it when dropped). An error means that the database failed.
async fn in_task(
    st: &AppState,
    id: i64,
    outpoint: &str,
    tip: u64,
    sending: &AtomicBool,
    work: impl Future<Output = Result<Option<RunContext>, String>> + Send + 'static,
) -> Result<Option<RunContext>, String> {
    let mut task = tokio::task::JoinSet::new();
    task.spawn(work);
    match task.join_next().await {
        Some(Ok(result)) => result,
        Some(Err(err)) => {
            tracing::error!("job {outpoint}: submitting failed: {err}");
            if sending.load(Ordering::SeqCst) {
                return Ok(None);
            }
            if let Some(tx) = st.db.run(id)?.and_then(|r| r.result_tx) {
                // A stored transaction that was not sent. Earlier ones of this run have ended already.
                if st.db.journal_entry(&tx)?.is_some_and(|e| e.state == journal::SENT) {
                    let note = Some("not sent after an unexpected failure");
                    st.db.journal_end(&tx, journal::REFUSED, tip, note, None)?;
                }
            }
            st.db
                .set_run_state(id, FAILED, Some("submitting this run failed unexpectedly"))?;
            st.db.record_failure(id, tip, true)?;
            Ok(None)
        }
        None => Err("the submit task did not start".into()),
    }
}

fn summary(plan: &Plan) -> String {
    format!(
        "block {}: {} eligible job(s), {} excluded",
        plan.tip,
        plan.selected.len(),
        plan.excluded.len()
    )
}

/// Holds runs that have not started.
fn pause<'a>(
    st: &AppState,
    runs: impl Iterator<Item = &'a RunRef>,
    why: &str,
) -> Result<(), String> {
    for r in runs.filter(|r| r.state != PAUSED) {
        st.db.set_run_state(r.id, PAUSED, Some(why))?;
    }
    Ok(())
}

/// The jobs (by job cell) of services whose `delete_on_consume` rules cannot be read.
async fn unreadable_rules(
    st: &AppState,
    cfg: &Config,
    plan: &Plan,
) -> Result<HashMap<String, Exclusion>, String> {
    let waiting = plan.excluded.iter().filter(|(_, r)| *r == Exclusion::WaitingForCell).map(|(j, _)| j);
    let jobs = || plan.selected.iter().chain(waiting.clone());
    let services: HashSet<String> = jobs().map(|j| j.code_hash.clone()).collect();
    let root = st.net_dir.join(&cfg.storage.path);
    let key = zeroize::Zeroizing::new(st.storage_key);
    let bad: HashSet<String> = tokio::task::spawn_blocking(move || {
        let unreadable = |s: &String| {
            crate::storage::rules_error(&root, s.trim_start_matches("0x"), &key).is_some()
        };
        services.into_iter().filter(unreadable).collect()
    })
    .await
    .map_err(|e| format!("storage task: {e}"))?;
    let excluded = jobs().filter(|j| bad.contains(&j.code_hash));
    Ok(excluded.map(|j| (j.outpoint.clone(), Exclusion::StorageUnreadable)).collect())
}

/// The watched cells known to be consumed. Forgets old ones that no job cell in `seen` watches any more.
fn known_dead(st: &AppState, seen: &[Job], tip: u64) -> Result<HashSet<[u8; 36]>, String> {
    let keep = seen
        .iter()
        .filter(|j| j.trigger == Trigger::OnDemand)
        .filter_map(|j| jobs::watch_outpoint(&j.payload))
        .map(|op| jobs::outpoint_str(&op))
        .collect();
    st.db.forget_spends(Watch::Job, &keep, tip.saturating_sub(1000))?;
    st.db.watched_dead()
}

/// The jobs that may still be run: with a waiting run, or with attempts left. Reads only the states and
/// counts of their runs (`Db::runs_of`).
fn open_jobs(st: &AppState, list: &[Job]) -> Result<Vec<Open>, String> {
    let mut open = Vec::new();
    for j in list {
        let runs = st.db.runs_of(&j.outpoint)?;
        let has = |states: &[&str]| runs.iter().any(|r| states.contains(&r.state.as_str()));
        let interrupted: u32 = runs.iter().map(|r| r.interrupted).sum();
        if has(&PENDING)
            || !(has(&BLOCKING)
                || runs.len() >= MAX_ATTEMPTS
                || runs.iter().any(|r| r.ended)
                || interrupted >= MAX_INTERRUPTED_STARTS)
        {
            let waiting = runs.into_iter().find(|r| PENDING.contains(&r.state.as_str()));
            open.push((waiting, j.clone()));
        }
    }
    Ok(open)
}

/// A run that ran out of cycles under a limit the job creator chose (below the runner's own limit) says
/// nothing about the service; every other failure does.
fn job_caused_failure(status: Status, job_max_cycles: u64, runner_limit: u64) -> bool {
    status == Status::CyclesExceeded && job_max_cycles < runner_limit
}

/// The skeleton's fee is above the fee the job allows: the job's terms, not the service.
fn fee_limit_failure(text: &str) -> bool {
    text.contains("the job's max_fee_shannons")
}

/// Builds, signs and sends the transaction of one run.
struct Submission {
    chain: Arc<Chain>,
    st: Arc<AppState>,
    ctx: RunContext,
    /// Data of the job cell.
    data: Option<Vec<u8>>,
    /// Found by the trial settlement before the run.
    refund_lock: Option<packed::Script>,
    tip: u64,
    /// Set directly before a stored transaction is sent, cleared when the node's answer is handled.
    sending: Arc<AtomicBool>,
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

    /// The signed run transaction. The skeleton is checked before the first node request.
    async fn build(
        &self,
        job: &Job,
        skeleton: Option<&[u8]>,
    ) -> Result<crate::chain::BuiltRun, Failure> {
        let skeleton = skeleton
            .filter(|s| !s.is_empty())
            .map(|b| crate::chain::parse_skeleton(b, &job.outpoint, job.max_fee_shannons))
            .transpose()?;
        let run = run_job(job, self.data.as_ref(), self.refund_lock.clone(), skeleton)?;
        let may_sign = || {
            #[cfg(test)]
            self.at("sign", &job.outpoint);
            check_approved(&self.st, &job.code_hash).map_err(Failure::temporary)
        };
        self.chain.build_run(&self.ctx, &run, &may_sign).await
    }

    /// Only a temporary failure is tried again, and only the others count for the service.
    fn fail(&self, id: i64, why: Failure) -> Result<Option<RunContext>, String> {
        self.st.db.set_run_state(id, FAILED, Some(&why))?;
        if !why.temporary {
            if fee_limit_failure(&why.text) {
                self.st.db.end_job(id)?;
            } else {
                self.st.db.record_failure(id, self.tip, true)?;
            }
        }
        Ok(None)
    }

    /// The run failed under the job's own cycle limit: the job ends, but the service is not blamed.
    fn fail_of_job(&self, id: i64, why: Failure) -> Result<Option<RunContext>, String> {
        self.st.db.set_run_state(id, FAILED, Some(&why))?;
        self.st.db.end_job(id)?;
        Ok(None)
    }

    /// Returns the context for the next run. An error means that the database failed.
    async fn run(self, e: Executed) -> Result<Option<RunContext>, String> {
        let db = &self.st.db;
        let Ran { outcome: o, skeleton, node_unavailable } = match e.outcome {
            Err(NotRun::Failed(err)) => return self.fail(e.run_id, err),
            Err(NotRun::ExpiresTooSoon(why)) => {
                return db.set_run_state(e.run_id, EXPIRED, Some(&why)).map(|()| None);
            }
            Ok(x) => x,
        };
        db.set_run_result(e.run_id, o.cycles, &o.result, &o.debug)?;
        // First, so that a run that was stopped for this reason says so.
        if let Err(err) = check_approved(&self.st, &e.job.code_hash) {
            return self.fail(e.run_id, Failure::temporary(err));
        }
        if o.status != Status::Ok {
            let text = match &o.error {
                Some(m) => format!("{} (exit {}): {m}", o.status.as_str(), o.exit_code),
                None => format!("{} (exit {})", o.status.as_str(), o.exit_code),
            };
            let limit = self.st.config.read().unwrap_or_else(|x| x.into_inner()).limits.max_cycles_per_job;
            if !node_unavailable && job_caused_failure(o.status, e.job.max_cycles, limit) {
                return self.fail_of_job(e.run_id, Failure { temporary: false, text });
            }
            return self.fail(e.run_id, Failure { temporary: node_unavailable, text });
        }
        // `parse_skeleton` refuses a larger one, so it cannot be settled anyway.
        let keep = skeleton.as_deref();
        let keep = keep.filter(|s| !s.is_empty() && s.len() <= crate::chain::SKELETON_MAX_BYTES);
        db.save_settlement(e.run_id, keep)?;
        // Without the result: an event has no size limit and is kept as long as the run.
        let note = format!("{} cycles, {} result bytes", o.cycles, o.result.len());
        db.set_run_state(e.run_id, COMPLETED, Some(&note))?;
        self.settle(e.run_id, e.job, skeleton, false).await
    }

    /// Builds the settlement, stores it in the journal and sends it. If the node refuses it because of another
    /// cell than the job's, it is built again: at once if that cell can be reloaded, otherwise at the next
    /// block. `again` = it was stored before, so a temporary error keeps the run waiting. Returns the context
    /// for the next run.
    async fn settle(
        mut self,
        id: i64,
        job: Job,
        skeleton: Option<Vec<u8>>,
        mut again: bool,
    ) -> Result<Option<RunContext>, String> {
        let st = self.st.clone();
        let db = &st.db;
        loop {
            // Counted before the transaction is built: the count stays if the runner ends during it.
            db.start_run(id)?;
            #[cfg(test)]
            self.at("build", &job.outpoint);
            let built = tokio::time::timeout(BUILD_TIMEOUT, self.build(&job, skeleton.as_deref()))
                .await
                .unwrap_or_else(|_| {
                    Err(Failure::temporary(format!(
                        "building the transaction took longer than {} s",
                        BUILD_TIMEOUT.as_secs()
                    )))
                });
            db.end_run_start(id)?;
            let built = match built {
                Ok(b) => b,
                Err(why) if !again || check_approved(&st, &job.code_hash).is_err() => {
                    return self.fail(id, why);
                }
                Err(why) if why.temporary => {
                    tracing::warn!("job {}: {}", job.outpoint, crate::presign::printable(&why));
                    return Ok(Some(self.ctx));
                }
                Err(why) => {
                    let why = format!("the settlement cannot be built again: {}", crate::presign::printable(&why));
                    reject(db, id, self.tip, &why)?;
                    return Ok(Some(self.ctx));
                }
            };
            let parent = hex_of(self.ctx.runner.out_point().tx_hash().as_slice());
            let job_cell = Some(job.outpoint.clone());
            let new =
                crate::chain::journal_entry(&built.tx, journal::SETTLEMENT, job_cell, None, self.tip);
            let note = format!("{} (fee {} shannons)", built.tx_hash, built.fee);
            let other_cell = match db.submit_settlement(id, &new, &parent, &note)? {
                // Another transaction took a cell since the context was read. Nothing was sent.
                Err(taken) => count_rebuild(db, id, self.tip, &taken.to_string())?.then_some(taken.outpoint),
                Ok(()) => {
                    #[cfg(test)]
                    self.at("send", &job.outpoint);
                    // A revocation after this check comes too late: a sent transaction cannot be recalled.
                    if let Err(err) = check_approved(&st, &job.code_hash) {
                        let why = format!("{err}; the transaction was not sent");
                        db.journal_end(&built.tx_hash, journal::REFUSED, self.tip, Some(&why), None)?;
                        return self.fail(id, Failure::temporary(why));
                    }
                    self.sending.store(true, Ordering::SeqCst);
                    match self.chain.send(&built.tx).await {
                        Ok(()) => {
                            tracing::info!(
                                "job {}: submitted {} (tip {} shannons)",
                                job.outpoint,
                                built.tx_hash,
                                job.tip_shannons
                            );
                            return Ok(Some(built.next));
                        }
                        Err(SendError::Unclear(msg)) => {
                            // It may have been accepted: the run waits, and its cells stay reserved.
                            let msg = crate::presign::printable(&msg);
                            tracing::warn!("job {}: no clear answer to {}: {msg}", job.outpoint, built.tx_hash);
                            return Ok(Some(built.next));
                        }
                        Err(SendError::Refused(msg)) => {
                            let text = crate::presign::printable(&msg);
                            db.journal_end(&built.tx_hash, journal::REFUSED, self.tip, Some(&text), None)?;
                            self.sending.store(false, Ordering::SeqCst);
                            after_refusal(&self.chain, db, (id, &job.outpoint), &msg, self.tip).await?
                        }
                    }
                }
            };
            match other_cell {
                Some(cell) if self.reload(&cell).await => again = true,
                _ => return Ok(Some(self.ctx)),
            }
        }
    }

    /// Replaces `cell` in the context. False if it is not part of it (a cell of the skeleton), or if the node
    /// does not show another one yet.
    async fn reload(&mut self, cell: &str) -> bool {
        if !self.ctx.uses(cell) {
            return false;
        }
        let new = if crate::chain::out_point_str(self.ctx.runner.out_point()) == cell {
            self.chain.run_context().await
        } else {
            self.chain.reload_deps(&self.ctx).await
        };
        match new {
            Ok(c) if !c.uses(cell) => {
                self.ctx = c;
                true
            }
            _ => false,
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
    // Only the first part of a large result is stored, and old results and logs are removed.
    let data = st.db.run_data(id)?;
    v["logs"] = json!(r.logs);
    v["result_hex"] = json!(r.result_hex);
    v["result_bytes"] = json!(data.as_ref().map(|d| d.result_len));
    v["data_removed"] = json!(data.is_none() && r.cycles.is_some());
    if let Some(saved) = st.db.saved_settlement(id)?.filter(|_| r.state == SUBMITTING) {
        v["waits_for"] = json!(match saved.step {
            Step::Sent => "the commit of the transaction",
            Step::Rebuild => "a new settlement (the service does not run again)",
            Step::Spent => "the chain: another transaction may have spent the job cell",
        });
    }
    v["error"] = json!(r.error);
    v["limits"] = json!({
        "max_cycles": r.max_cycles.min(cfg.limits.max_cycles_per_job),
        "max_memory_mb": cfg.limits.max_vm_memory_mb,
        "max_wall_seconds": cfg.limits.max_job_wall_seconds,
    });
    Ok(Some(v))
}

/// The parameters of `GET /api/jobs`: `states` (a comma-separated list), `before` (a run ID) and `limit`.
#[derive(serde::Deserialize, Default)]
pub struct RunsQuery {
    pub states: Option<String>,
    pub before: Option<i64>,
    pub limit: Option<u32>,
}

/// The most runs on a page.
pub const RUNS_PAGE: u32 = 100;

/// A page of runs without results and logs, newest first, and the number of runs by state. `next` is the
/// `before` of the next page, or `null`.
pub fn runs_json(st: &AppState, q: &RunsQuery) -> Result<Value, String> {
    let limit = q.limit.unwrap_or(RUNS_PAGE).clamp(1, RUNS_PAGE);
    let states: Vec<&str> = q
        .states
        .as_deref()
        .unwrap_or("")
        .split(',')
        .filter(|s| !s.is_empty())
        .take(20)
        .collect();
    let runs = st.db.runs_page(&states, q.before, limit)?;
    let next = runs.last().filter(|_| runs.len() == limit as usize).map(|r| r.id);
    Ok(json!({
        "jobs": runs.iter().map(run_json).collect::<Vec<_>>(),
        "counts": st.db.run_counts()?,
        "next": next,
    }))
}

/// `GET /api/earnings` without the runner wallet balance (added by the caller from the chain).
pub fn earnings_json(st: &AppState) -> Result<Value, String> {
    let s = st.db.settlements()?;
    // Committed, but not deep enough to count.
    let open = st.db.runs_in(&[COMMITTED])?;
    Ok(json!({
        "unconfirmed_shannons": open.iter().map(|r| u128::from(r.tip_shannons)).sum::<u128>() as u64,
        "unconfirmed": open.iter().map(|r| json!({
            "job_outpoint": r.outpoint,
            "tx_hash": r.result_tx,
            "tip_shannons": r.tip_shannons,
        })).collect::<Vec<_>>(),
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

    /// The service was not run, and no settlement was signed or sent.
    async fn assert_run_not_settled(r: &Rig) {
        r.tick().await.unwrap();
        assert!(r.sent().is_empty());
        assert!(r.runs().is_empty(), "{:?}", r.runs());
        let cells = r.st.db.job_cells().unwrap();
        assert_eq!(cells.len(), 1);
        assert_eq!(cells[0].reason.as_deref(), Some("not_verified"));
    }

    #[tokio::test]
    async fn audit_p5_1_fake_job_cell_not_settled() {
        let (real_wallet, real_job) = (100_000 * CKB, 300 * CKB);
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

#[cfg(test)]
mod audit_selection_tests {
    use super::*;
    use crate::chain::{out_point_from, CKB};
    use crate::testnode::{call_elf, job_data, job_data_with, key, output, rig, Arg, Rig, VM_BUF};
    use ckb_types::packed::{OutPoint, Script};
    use std::sync::Mutex;

    const TIP: u64 = CKB;
    const MAX_FEE: u64 = 10_000_000;
    const CYCLES: u64 = 70_000_000;

    fn refund() -> Script {
        key(0x42).1
    }

    async fn ready() -> Rig {
        let r = rig().await;
        r.add_registration(&r.registration());
        r.add_wallet(100_000 * CKB);
        r
    }

    /// A keeper that lives as long as in the daemon, and the services it really executed.
    struct Runner {
        keeper: Keeper,
        executed: Arc<Mutex<Vec<String>>>,
    }

    impl Runner {
        async fn new(r: &Rig) -> Runner {
            Runner::with(r, |_, _| {}).await
        }

        async fn with(r: &Rig, hook: impl Fn(&str, &str) + Send + Sync + 'static) -> Runner {
            let mut keeper = Keeper::new(r.chain().await);
            let executed = Arc::new(Mutex::new(vec![]));
            let list = executed.clone();
            keeper.hook = Some(Arc::new(move |point, id| {
                if point == "running" {
                    list.lock().unwrap().push(id.to_string());
                }
                hook(point, id);
            }));
            Runner { keeper, executed }
        }

        fn executed(&self) -> usize {
            self.executed.lock().unwrap().len()
        }

        async fn tick(&mut self, r: &Rig) {
            self.keeper.tick(&r.st, &r.cfg, true, None).await.unwrap();
        }

        /// Ticks at `n` new blocks.
        async fn blocks(&mut self, r: &Rig, n: u64) {
            for _ in 0..n {
                self.tick(r).await;
                r.w.lock().unwrap().tip += 1;
            }
        }
    }

    fn reason(r: &Rig, job: &str) -> Option<String> {
        let cells = r.st.db.job_cells().unwrap();
        cells.into_iter().find(|c| c.outpoint == job).unwrap().reason
    }

    /// Over five blocks the job is never executed, has no run, and shows `why`.
    async fn assert_not_run(r: &Rig, job: &str, why: &str) {
        let mut k = Runner::new(r).await;
        k.blocks(r, 5).await;
        assert_eq!(k.executed(), 0, "{why}");
        assert!(r.sent().is_empty() && r.runs().is_empty(), "{why}: {:?}", r.runs());
        assert_eq!(reason(r, job).as_deref(), Some(why));
        let shown = r.st.db.job_cells_not_run(10).unwrap();
        assert!(shown.iter().any(|c| c.outpoint == job), "{why}");
    }

    /// The job is executed and settled once.
    async fn assert_run_once(r: &Rig, job: &str) {
        let mut k = Runner::new(r).await;
        k.blocks(r, 5).await;
        assert_eq!(r.run_of(job).0, SUBMITTING, "{}", r.run_of(job).1);
        assert_eq!((k.executed(), r.sent().len()), (1, 1));
    }

    #[tokio::test]
    async fn audit_p5_3_zero_fee_limit_not_run() {
        for runs in [1, 2] {
            for max_fee in [0, 500] {
                let r = ready().await;
                let data = job_data(0, max_fee, CYCLES, 5000, &refund(), runs);
                let job = r.add_job(400 * CKB, &data, &refund());
                assert_not_run(&r, &job, "fee_above_limit").await;
            }
            let r = ready().await;
            let data = job_data(0, MAX_FEE, CYCLES, 5000, &refund(), runs);
            let job = r.add_job(400 * CKB, &data, &refund());
            assert_run_once(&r, &job).await;
        }

        // A run that an earlier version queued ends without being executed.
        let r = ready().await;
        let data = job_data(0, 0, CYCLES, 5000, &refund(), 1);
        let job = r.add_job(400 * CKB, &data, &refund());
        let cells = r.chain().await.job_cells().await.unwrap();
        let mut run = new_run(&jobs::decode(&cells.jobs[0]).unwrap(), 1);
        run.state = QUEUED.into();
        r.st.db.add_run(&run).unwrap();
        let mut k = Runner::new(&r).await;
        k.blocks(&r, 5).await;
        assert_eq!(k.executed(), 0);
        assert_eq!(r.run_of(&job), (FAILED.into(), "the job cannot be settled (fee_above_limit)".into()));
    }

    #[tokio::test]
    async fn audit_p5_3_unknown_refund_lock_not_run() {
        // Also when the next run would not need the refund lock.
        for runs in [1, 2] {
            let r = ready().await;
            let data = job_data(0, MAX_FEE, CYCLES, 5000, &refund(), runs);
            // The creating transaction only shows another lock.
            let job = r.add_job(400 * CKB, &data, &key(0x43).1);
            assert_not_run(&r, &job, "refund_lock_unknown").await;
        }
        let r = ready().await;
        let data = job_data(0, MAX_FEE, CYCLES, 5000, &refund(), 1);
        let job = r.add_job(400 * CKB, &data, &refund());
        assert_run_once(&r, &job).await;
    }

    #[tokio::test]
    async fn audit_p5_3_permanent_error_not_retried() {
        // The service uses all of its cycles.
        let r = ready().await;
        let job = r.add_job(400 * CKB, &job_data(TIP, MAX_FEE, 1, 5000, &refund(), 1), &refund());
        let mut k = Runner::new(&r).await;
        k.blocks(&r, 5).await;
        assert_eq!(k.executed(), 1);
        assert_eq!(r.run_of(&job).0, FAILED);
        // Also after a restart.
        let mut k = Runner::new(&r).await;
        k.blocks(&r, 2).await;
        assert_eq!(k.executed(), 0);

        // The service stores an invalid skeleton.
        let mut r = ready().await;
        let service = r.add_service(&call_elf(&[(7030, &[Arg::Data, Arg::N(3)])], &[1, 2, 3]));
        let data = job_data(TIP, MAX_FEE, CYCLES, 5000, &refund(), 1);
        let job = r.add_job_for(&service, 400 * CKB, &data, &refund());
        let mut k = Runner::new(&r).await;
        k.blocks(&r, 5).await;
        assert_eq!(k.executed(), 1);
        assert!(r.run_of(&job).1.contains("not a molecule Transaction"));

        // The node refuses the transaction.
        let r = ready().await;
        let job = r.add_job(400 * CKB, &data, &refund());
        r.w.lock().unwrap().refuse = Some("TransactionFailedToVerify".into());
        let mut k = Runner::new(&r).await;
        k.blocks(&r, 5).await;
        assert_eq!(k.executed(), 1);
        assert_eq!(r.run_of(&job).0, REJECTED);

        // No answer to the settlement: it may have been accepted. The run waits, its cells stay reserved, and
        // the same transaction is sent again. The service does not run again.
        for comes_back in [true, false] {
            let r = ready().await;
            let job = r.add_job(400 * CKB, &data, &refund());
            r.w.lock().unwrap().down.insert("send_transaction".into());
            let mut k = Runner::new(&r).await;
            k.blocks(&r, 1).await;
            assert_eq!((k.executed(), r.run_of(&job).0.as_str()), (1, SUBMITTING));
            let tx = r.st.db.runs().unwrap()[0].result_tx.clone().unwrap();
            if comes_back {
                r.w.lock().unwrap().down.clear();
            }
            k.blocks(&r, 5).await;
            assert_eq!((k.executed(), r.run_of(&job).0.as_str()), (1, SUBMITTING));
            assert_eq!(r.sent().len(), usize::from(comes_back));
            assert_eq!(r.w.lock().unwrap().txs.contains_key(&tx), comes_back);
            assert_eq!(r.st.db.reserved_cells().unwrap().get(&job), Some(&tx));
            assert!(r.st.db.ended_jobs().unwrap().is_empty());
        }
        // Control: after a temporary error before that, the job is tried again, up to the limit, and these runs
        // do not count for the service. Here the node is down during a host call.
        let mut r = ready().await;
        let args = [Arg::N(2), Arg::Data, Arg::N(VM_BUF), Arg::N(VM_BUF + 64), Arg::N(0)];
        let service = r.add_service(&call_elf(&[(7003, &args)], &[1; 32]));
        r.add_job_for(&service, 400 * CKB, &data, &refund());
        r.w.lock().unwrap().down.insert("get_header".into());
        let mut k = Runner::new(&r).await;
        k.blocks(&r, 5).await;
        assert_eq!(k.executed(), MAX_ATTEMPTS);
        assert!(r.st.db.ended_jobs().unwrap().is_empty());
    }

    #[tokio::test]
    async fn audit_p5_3_low_max_cycles_does_not_jump_queue() {
        let r = ready().await;
        // A tip of 0.00001 CKB for one cycle, and 100 CKB for 70 million cycles.
        let cheap = job_data(1000, MAX_FEE, 1, 5000, &refund(), 1);
        let low = [0; 2].map(|_| r.add_job(400 * CKB, &cheap, &refund()));
        let honest = job_data(100 * CKB, MAX_FEE, CYCLES, 5000, &refund(), 1);
        let honest = r.add_job(600 * CKB, &honest, &refund());
        let mut k = Runner::new(&r).await;
        k.tick(&r).await;
        assert_eq!(r.run_of(&honest).0, SUBMITTING, "{}", r.run_of(&honest).1);
        assert_eq!(k.executed(), 2);
        let runs = r.st.db.runs().unwrap();
        assert_eq!(runs.iter().filter(|x| low.contains(&x.outpoint)).count(), 1);
        // Each of the cheap jobs is executed at most once.
        r.w.lock().unwrap().mine();
        k.blocks(&r, 5).await;
        assert_eq!(k.executed(), 3);
    }

    #[tokio::test]
    async fn a_place_is_kept_for_another_service() {
        let good = job_data(50 * CKB, MAX_FEE, CYCLES, 5000, &refund(), 1);
        let small = job_data(TIP, MAX_FEE, CYCLES, 5000, &refund(), 1);
        // Many jobs of the best service, of which some cannot be settled.
        let unsettleable = job_data(90 * CKB, 0, CYCLES, 5000, &refund(), 1);
        for bad in [0, CHECKS_BY_RATE + 3] {
            let mut r = ready().await;
            r.cfg.limits.max_concurrent_jobs = 3;
            for _ in 0..bad {
                r.add_job(600 * CKB, &unsettleable, &refund());
            }
            let best = [0; 4].map(|_| r.add_job(600 * CKB, &good, &refund()));
            let other = r.add_service(&call_elf(&[], b"other"));
            let waiting = r.add_job_for(&other, 400 * CKB, &small, &refund());
            let mut k = Runner::new(&r).await;
            k.tick(&r).await;
            assert_eq!(r.run_of(&waiting).0, SUBMITTING, "{bad}: {}", r.run_of(&waiting).1);
            let runs = r.st.db.runs().unwrap();
            let of_best = runs.iter().filter(|x| best.contains(&x.outpoint)).count();
            assert_eq!(of_best, if bad == 0 { 2 } else { 0 });
        }

        // With one place the services take turns.
        let mut r = ready().await;
        r.cfg.limits.max_concurrent_jobs = 1;
        for _ in 0..3 {
            r.add_job(600 * CKB, &good, &refund());
        }
        let other = r.add_service(&call_elf(&[], b"other"));
        r.add_job_for(&other, 400 * CKB, &small, &refund());
        let mut k = Runner::new(&r).await;
        for _ in 0..3 {
            k.blocks(&r, 1).await;
            r.w.lock().unwrap().mine();
        }
        let order = k.executed.lock().unwrap().clone();
        assert_eq!(order, [r.service.clone(), other, r.service.clone()]);
    }

    #[tokio::test]
    async fn a_service_with_six_failed_runs_is_skipped_for_100_blocks() {
        let mut r = ready().await;
        r.cfg.limits.max_concurrent_jobs = 1;
        // A service that never ends fails at the runner's own limit: that points at the service.
        r.cfg.limits.max_cycles_per_job = 1_000_000;
        let broken = r.add_service(&crate::testnode::loop_elf());
        let fails = job_data(TIP, MAX_FEE, 1_000_000, 5000, &refund(), 1);
        for _ in 0..8 {
            r.add_job_for(&broken, 400 * CKB, &fails, &refund());
        }
        let mut k = Runner::new(&r).await;
        // Blocks 1000 to 1005, then it is skipped until 1104.
        k.blocks(&r, 20).await;
        assert_eq!(k.executed(), 6);
        let reasons: Vec<_> = r.st.db.job_cells().unwrap().into_iter().map(|c| c.reason).collect();
        assert!(reasons.iter().all(|x| x.as_deref() == Some("service_failing")), "{reasons:?}");
        // Another service goes on.
        let other = r.add_service(&call_elf(&[], b"other"));
        let data = job_data(TIP, MAX_FEE, 1_000_000, 5000, &refund(), 1);
        let job = r.add_job_for(&other, 400 * CKB, &data, &refund());
        k.blocks(&r, 1).await;
        assert_eq!(r.run_of(&job).0, SUBMITTING);
        r.w.lock().unwrap().mine();
        for (tip, executed) in [(1104, 7), (1105, 8)] {
            r.w.lock().unwrap().tip = tip;
            k.tick(&r).await;
            assert_eq!(k.executed(), executed, "{tip}");
        }
    }

    /// Runs one job of a service that stores `key` and then ends; `max_cycles` limits the run.
    async fn stores_then_ends(r: &mut Rig, key: &[u8], max_cycles: u64) -> (String, Option<u64>, String) {
        let elf = call_elf(&[(7011, &[Arg::Data, Arg::N(key.len() as u32), Arg::Data, Arg::N(key.len() as u32)])], key);
        let service = r.add_service(&elf);
        let data = job_data(TIP, MAX_FEE, max_cycles, 5000, &refund(), 1);
        r.add_job_for(&service, 400 * CKB, &data, &refund());
        let mut k = Runner::new(r).await;
        for _ in 0..4 {
            k.blocks(r, 1).await;
            r.w.lock().unwrap().mine();
        }
        let all = r.st.db.runs().unwrap();
        let run = all.iter().find(|x| x.code_hash.eq_ignore_ascii_case(&service)).unwrap_or_else(|| panic!("{} {:?}", service, all.iter().map(|x| (&x.code_hash, &x.state)).collect::<Vec<_>>()));
        (service, run.cycles, run.error.clone().unwrap_or_default())
    }

    fn stored(r: &Rig, service: &str, key: &[u8]) -> bool {
        let root = r.st.net_dir.join(&r.cfg.storage.path);
        let id = service.trim_start_matches("0x");
        crate::storage::Store::new(&root, id, r.st.storage_key, 64, 256).get(key).unwrap().is_some()
    }

    #[tokio::test]
    async fn scan_c20_storage_of_an_aborted_run_does_not_persist() {
        let mut r = ready().await;
        r.cfg.limits.max_concurrent_jobs = 1;
        // A finished run keeps its write, and says how many cycles the program needs.
        let (ok, cycles, _) = stores_then_ends(&mut r, b"k", 1_000_000).await;
        assert!(stored(&r, &ok, b"k"));
        let need = cycles.expect("cycles of the finished run");
        // The same program under a limit that ends it after the write: nothing stays.
        let (cut, _, error) = stores_then_ends(&mut r, b"j", need - 1).await;
        assert!(error.contains("cycles_exceeded"), "the run was cut: {error}");
        assert!(!stored(&r, &cut, b"j"), "the write of an aborted run was kept");
    }

    #[tokio::test]
    async fn scan_c4_jobs_failing_under_their_own_cycle_limit_do_not_lock_the_service() {
        let mut r = ready().await;
        r.cfg.limits.max_concurrent_jobs = 1;
        let fails = job_data(TIP, MAX_FEE, 1, 5000, &refund(), 1);
        for _ in 0..8 {
            r.add_job(400 * CKB, &fails, &refund());
        }
        let mut k = Runner::new(&r).await;
        k.blocks(&r, 20).await;
        assert_eq!(k.executed(), 8, "all cheap jobs ran once and ended");
        let honest = job_data(TIP, MAX_FEE, CYCLES, 5000, &refund(), 1);
        let job = r.add_job(400 * CKB, &honest, &refund());
        k.blocks(&r, 1).await;
        assert_eq!(r.run_of(&job).0, SUBMITTING, "the service is not skipped");
    }

    #[test]
    fn scan_c4_only_service_failures_count() {
        assert!(job_caused_failure(Status::CyclesExceeded, 1, 1000));
        assert!(!job_caused_failure(Status::CyclesExceeded, 1000, 1000));
        assert!(!job_caused_failure(Status::ScriptError, 1, 1000));
        assert!(!job_caused_failure(Status::Timeout, 1, 1000));
    }

    #[tokio::test]
    async fn audit_p5_6_job_near_expiry_not_run() {
        let data = |expiry| job_data(TIP, MAX_FEE, CYCLES, expiry, &refund(), 1);
        for expiry in [1001, 1030] {
            let r = ready().await;
            let job = r.add_job(400 * CKB, &data(expiry), &refund());
            let mut k = Runner::new(&r).await;
            k.tick(&r).await;
            assert_eq!(k.executed(), 0);
            assert!(r.sent().is_empty() && r.runs().is_empty());
            assert_eq!(reason(&r, &job).as_deref(), Some("expires_too_soon"));
        }
        // Control: one block more.
        let r = ready().await;
        let job = r.add_job(400 * CKB, &data(1031), &refund());
        assert_run_once(&r, &job).await;

        // Checked again before each run of a batch: a block arrives before the first run starts, or
        // while it is active.
        for (point, executed) in [("start", 0), ("running", 1)] {
            let r = ready().await;
            let jobs = [0; 2].map(|_| r.add_job(400 * CKB, &data(1031), &refund()));
            let w = r.w.clone();
            let mut k = Runner::with(&r, move |p, _| {
                if p == point {
                    w.lock().unwrap().tip = 1001;
                }
            })
            .await;
            k.tick(&r).await;
            assert_eq!((k.executed(), r.sent().len()), (executed, executed), "{point}");
            let late: Vec<_> = jobs.iter().map(|j| r.run_of(j)).filter(|x| x.0 == EXPIRED).collect();
            assert_eq!(late.len(), 2 - executed);
            assert!(late.iter().all(|x| x.1.contains("expires too soon")), "{late:?}");
        }
    }

    #[tokio::test]
    async fn audit_p6_4_underfunded_job_not_run() {
        // A small cell that promises a tip of 10,000 CKB, next to an honest job.
        let r = ready().await;
        let promise = job_data(10_000 * CKB, MAX_FEE, CYCLES, 5000, &refund(), 1);
        let job = r.add_job(269 * CKB, &promise, &refund());
        assert_not_run(&r, &job, "underfunded").await;
        let data = job_data(TIP, MAX_FEE, CYCLES, 5000, &refund(), 2);
        let honest = r.add_job(400 * CKB, &data, &refund());
        assert_run_once(&r, &honest).await;

        // Exactly what `csr-job-type` requires (the SDK's `minJobCapacity`) is enough for every run.
        let need = (8 + 65 + 65 + data.len() as u64) * CKB + 2 * (TIP + MAX_FEE);
        let r = ready().await;
        let job = r.add_job(need - 1, &data, &refund());
        assert_not_run(&r, &job, "underfunded").await;
        let r = ready().await;
        let job = r.add_job(need, &data, &refund());
        assert_run_once(&r, &job).await;

        // The verified capacity counts, not the listed one.
        let r = ready().await;
        let job = r.add_job(269 * CKB, &promise, &refund());
        let listed = serde_json::json!(format!("0x{:x}", 20_000 * CKB));
        r.w.lock().unwrap().listed(&job)["output"]["capacity"] = listed;
        assert_not_run(&r, &job, "not_verified").await;

        // The rest must also pay for the refund cell, here with a large lock.
        let large = refund()
            .as_builder()
            .args(ckb_types::bytes::Bytes::from(vec![7; 400]).pack())
            .build();
        let data = job_data(TIP, MAX_FEE, CYCLES, 5000, &large, 1);
        let refund_cell = (8 + 33 + 400) * CKB;
        for (cap, ok) in [(refund_cell, false), (refund_cell + TIP + MAX_FEE, true)] {
            let r = ready().await;
            let hash = {
                let o = r.job_output(cap);
                let mut w = r.w.lock().unwrap();
                let h = w.create(&[(o.clone(), data.clone()), (output(refund_cell, &large, None), vec![])]);
                w.list(&h, 0, &o, &data)
            };
            if ok {
                assert_run_once(&r, &hash).await;
            } else {
                assert_not_run(&r, &hash, "underfunded").await;
            }
        }
    }

    #[tokio::test]
    async fn audit_p6_8_oversized_job_not_run() {
        for (len, ok) in [(200_000, false), (jobs::JOB_PAYLOAD_MAX + 1, false), (jobs::JOB_PAYLOAD_MAX, true)] {
            let r = ready().await;
            let payload = vec![7; len];
            let data = job_data_with(TIP, MAX_FEE, CYCLES, 5000, &refund(), 2, &payload);
            let job = r.add_job(300_000 * CKB, &data, &refund());
            if ok {
                assert_run_once(&r, &job).await;
            } else {
                assert_not_run(&r, &job, "payload_too_large").await;
            }
        }
    }

    #[tokio::test]
    async fn audit_p5_9_refund_lock_lookup_bounded() {
        use crate::chain::REFUND_LOCK_REQUESTS;
        let other = key(0x43).1;
        let data = job_data(TIP, MAX_FEE, CYCLES, 5000, &refund(), 1);
        let cell = || (output(61 * CKB, &other, None), vec![]);
        let calls = |r: &Rig| r.w.lock().unwrap().calls.get("get_transaction").copied().unwrap_or(0);
        // 1,000 inputs: all from one transaction, or each from its own.
        for (parents, requests) in [(1, 2), (1000, REFUND_LOCK_REQUESTS)] {
            let r = ready().await;
            let job = {
                let o = r.job_output(400 * CKB);
                let mut w = r.w.lock().unwrap();
                let spent: Vec<OutPoint> = if parents == 1 {
                    let h = w.create(&vec![cell(); 1000]);
                    (0..1000).map(|i| out_point_from(&h, i).unwrap()).collect()
                } else {
                    (0..parents).map(|_| out_point_from(&w.create(&[cell()]), 0).unwrap()).collect()
                };
                let h = w.create_from(&spent, &[(o.clone(), data.clone())]);
                w.list(&h, 0, &o, &data)
            };
            let chain = r.chain().await;
            let want = refund().calc_script_hash();
            assert_eq!(chain.find_lock(&job, want.as_slice()).await.unwrap(), None);
            assert_eq!(calls(&r), requests);

            // In the keeper: one search (and the wallet cell is verified once), then the answer is kept.
            let before = calls(&r);
            let mut k = Runner::new(&r).await;
            k.blocks(&r, 5).await;
            assert_eq!(k.executed(), 0);
            assert!(calls(&r) <= before + requests + 1, "{}", calls(&r));
            assert_eq!(reason(&r, &job).as_deref(), Some("refund_lock_unknown"));
        }

        // Control: the lock is found behind earlier runs of the job, and then stored by its hash.
        let r = ready().await;
        let o = r.job_output(400 * CKB);
        let job = {
            let mut w = r.w.lock().unwrap();
            let mut h = w.create(&[(output(1000 * CKB, &refund(), None), vec![])]);
            h = w.create_from(&[out_point_from(&h, 0).unwrap()], &[(o.clone(), data.clone())]);
            let mut job = out_point_from(&h, 0).unwrap();
            for _ in 0..10 {
                let wallet = out_point_from(&w.create(&[cell()]), 0).unwrap();
                h = w.create_from(&[wallet, job], &[cell(), (o.clone(), data.clone())]);
                job = out_point_from(&h, 1).unwrap();
            }
            w.list(&h, 1, &o, &data)
        };
        let chain = r.chain().await;
        let want = refund().calc_script_hash();
        assert_eq!(chain.find_lock(&job, want.as_slice()).await.unwrap(), Some(refund()));
        assert!(calls(&r) <= REFUND_LOCK_REQUESTS);
        assert_run_once(&r, &job).await;
        let stored = r.st.db.refund_lock(&hex::encode(want.as_slice()), crate::run::now()).unwrap();
        assert_eq!(stored, Some(hex::encode(refund().as_slice())));
    }

    #[tokio::test]
    async fn audit_p5_9_watch_only_for_runnable_jobs() {
        let watched = |n: u8| format!("0x{}:0", hex::encode([n; 32]));
        let data = |n: u8, max_fee: u64| {
            let payload = jobs::watch_payload(&jobs::outpoint_bytes(&watched(n)).unwrap(), b"");
            job_data_with(TIP, max_fee, CYCLES, 5000, &refund(), 1, &payload)
        };
        let asked = |r: &Rig| r.w.lock().unwrap().calls.get("get_live_cell").copied().unwrap_or(0);
        // 50 watched jobs each: of a service that is not approved, underfunded, and with too low a fee limit.
        let r = ready().await;
        let unapproved = format!("0x{}", "99".repeat(32));
        for n in 0..50 {
            r.add_job_for(&unapproved, 400 * CKB, &data(n, MAX_FEE), &refund());
            r.add_job(200 * CKB, &data(n, MAX_FEE), &refund());
            r.add_job(400 * CKB, &data(n, 0), &refund());
        }
        let mut k = Runner::new(&r).await;
        k.blocks(&r, 10).await;
        assert_eq!((asked(&r), k.executed()), (0, 0));

        // 50 cells watched by jobs that can be run, one of them twice: at most 32 checks per block, in turns.
        let r = ready().await;
        let mut cells: Vec<String> = (0..50)
            .map(|_| r.w.lock().unwrap().add(output(100 * CKB, &key(0x66).1, None), &[]))
            .collect();
        cells.sort();
        let watching = |op: &str| {
            let payload = jobs::watch_payload(&jobs::outpoint_bytes(op).unwrap(), b"");
            job_data_with(TIP, MAX_FEE, CYCLES, 5000, &refund(), 1, &payload)
        };
        let mut last = String::new();
        for op in &cells {
            last = r.add_job(400 * CKB, &watching(op), &refund());
        }
        r.add_job(400 * CKB, &watching(&cells[0]), &refund());
        let mut k = Runner::new(&r).await;
        let mut before = 0;
        for _ in 0..10 {
            k.blocks(&r, 1).await;
            assert!(asked(&r) - before <= WATCH_CHECKS);
            before = asked(&r);
        }
        // All are accepted now. A second tick at the same block makes no more checks.
        k.tick(&r).await;
        assert_eq!(asked(&r) - before, WATCH_CHECKS);
        k.tick(&r).await;
        assert_eq!(asked(&r) - before, WATCH_CHECKS);
        assert_eq!(k.executed(), 0);

        // The node says that a cell was spent, but there is no transaction that spends it: its job waits.
        let spent = serde_json::json!({"status": "dead", "cell": null});
        r.w.lock().unwrap().live.insert(cells[48].clone(), spent);
        k.blocks(&r, 40).await;
        assert_eq!(k.executed(), 0);

        // A cell is spent: its job is run when that is 24 blocks deep (and its turn has come), and only that one.
        let block = r.w.lock().unwrap().tip;
        r.w.lock().unwrap().spend(&cells[49], block);
        k.blocks(&r, 23).await;
        assert!(r.w.lock().unwrap().tip < block + 24);
        assert_eq!(k.executed(), 0);
        k.blocks(&r, 4).await;
        assert_eq!(k.executed(), 1);
        assert_eq!(r.run_of(&last).0, SUBMITTING, "{}", r.run_of(&last).1);
    }

    #[tokio::test]
    async fn a_service_with_unreadable_rules_is_not_run() {
        let mut r = ready().await;
        let other = r.add_service(&crate::testnode::call_elf(&[(7002, &[crate::testnode::Arg::N(VM_BUF)])], &[]));
        let data = job_data(TIP, MAX_FEE, CYCLES, 5000, &refund(), 1);
        let job = r.add_job(400 * CKB, &data, &refund());
        let healthy = r.add_job_for(&other, 400 * CKB, &data, &refund());
        let root = r.st.net_dir.join(&r.cfg.storage.path);
        let dir = root.join(r.service.trim_start_matches("0x"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("rules.bin"), b"damaged").unwrap();
        let mut k = Runner::new(&r).await;
        k.blocks(&r, 3).await;
        assert_eq!(k.executed(), 1);
        assert_eq!(r.run_of(&healthy).0, SUBMITTING);
        assert_eq!(reason(&r, &job).as_deref(), Some("storage_unreadable"));
        assert_eq!(std::fs::read(dir.join("rules.bin")).unwrap(), b"damaged");
        // The operator decides: the jobs go on (when the first batch has ended).
        std::fs::remove_file(dir.join("rules.bin")).unwrap();
        r.w.lock().unwrap().mine();
        k.blocks(&r, 3).await;
        assert_eq!(k.executed(), 2);
    }

    #[tokio::test]
    async fn jobs_wait_with_a_reason_while_the_runner_cannot_settle() {
        let r = rig().await;
        let data = job_data(TIP, MAX_FEE, CYCLES, 5000, &refund(), 1);
        let job = r.add_job(400 * CKB, &data, &refund());
        assert!(r.tick().await.unwrap_err().contains("not registered"));
        assert_eq!(reason(&r, &job).as_deref(), Some("runner_not_ready"));
        r.add_registration(&r.registration());
        r.add_wallet(1000 * CKB);
        assert_run_once(&r, &job).await;
    }

    #[test]
    fn scan_c39_locks_of_runnable_jobs_survive_other_creators() {
        let db = crate::db::Db::open_memory();
        let t = 1_000_000;
        db.put_refund_lock("honest", "bb", t).unwrap();
        db.protect_refund_locks(&["honest".to_string()], t).unwrap();
        for n in 0..3000 {
            db.put_refund_lock(&format!("{n:04}"), "aa", t + 1 + n).unwrap();
        }
        assert_eq!(db.refund_lock("honest", t + 4000).unwrap(), Some("bb".into()));
        // The unprotected ones stay bounded.
        assert_eq!(db.refund_lock("0000", t + 4000).unwrap(), None);
        // Once the job is no longer runnable its entry can go.
        db.protect_refund_locks(&[], t + 4000).unwrap();
        for n in 0..1100 {
            db.put_refund_lock(&format!("x{n:04}"), "aa", t + 5000 + n).unwrap();
        }
        assert_eq!(db.refund_lock("honest", t + 7000).unwrap(), None);
    }

    #[tokio::test]
    async fn scan_c39_a_refused_job_stores_no_refund_lock() {
        let r = ready().await;
        // max_fee 0: the trial settlement refuses it.
        let data = job_data(TIP, 0, CYCLES, 5000, &refund(), 1);
        r.add_job(400 * CKB, &data, &refund());
        let mut k = Runner::new(&r).await;
        k.blocks(&r, 2).await;
        let key = hex::encode(refund().calc_script_hash().as_slice());
        assert_eq!(r.st.db.refund_lock(&key, crate::run::now()).unwrap(), None);
        let ok = job_data(TIP, MAX_FEE, CYCLES, 5000, &refund(), 1);
        r.add_job(400 * CKB, &ok, &refund());
        k.blocks(&r, 1).await;
        assert!(r.st.db.refund_lock(&key, crate::run::now()).unwrap().is_some());
    }

    #[test]
    fn stored_refund_locks_are_limited() {
        let db = crate::db::Db::open_memory();
        for n in 0..1030 {
            db.put_refund_lock(&format!("{n:04}"), "aa", 1_000_000 + n).unwrap();
        }
        assert_eq!(db.refund_lock("0005", 1_001_030).unwrap(), None);
        assert_eq!(db.refund_lock("0006", 1_001_030).unwrap(), Some("aa".into()));
        // They expire.
        assert_eq!(db.refund_lock("0006", 1_000_006 + 30 * 86400).unwrap(), None);
    }
}

#[cfg(test)]
mod audit_state_tests {
    use super::*;
    use crate::chain::CKB;
    use crate::node::r2::R2State;
    use crate::testnode::{call_elf, job_data, key, output, rig, Arg, Rig, VM_BUF};
    use ckb_types::packed::Script;
    use std::sync::atomic::AtomicUsize;

    const TIP: u64 = CKB;
    const MAX_FEE: u64 = 10_000_000;
    const CYCLES: u64 = 70_000_000;
    /// The default of `runtime.confirmations`.
    const DEEP: u64 = 24;

    fn refund() -> Script {
        key(0x42).1
    }

    async fn ready() -> Rig {
        let r = rig().await;
        r.add_registration(&r.registration());
        r.add_wallet(100_000 * CKB);
        r
    }

    fn data(expiry: u64) -> Vec<u8> {
        job_data(TIP, MAX_FEE, CYCLES, expiry, &refund(), 1)
    }

    /// A keeper that counts how often a service really runs.
    async fn keeper(r: &Rig, hook: impl Fn(&str, &str) + Send + Sync + 'static) -> (Keeper, Arc<AtomicUsize>) {
        let runs = Arc::new(AtomicUsize::new(0));
        let counter = runs.clone();
        let mut k = Keeper::new(r.chain().await);
        k.hook = Some(Arc::new(move |point, id| {
            if point == "running" {
                counter.fetch_add(1, Ordering::SeqCst);
            }
            hook(point, id);
        }));
        (k, runs)
    }

    async fn tick_at(k: &mut Keeper, r: &Rig, tip: u64) {
        r.w.lock().unwrap().tip = tip;
        k.tick(&r.st, &r.cfg, true, None).await.unwrap();
    }

    fn set_r2(r: &Rig, state: R2State) {
        r.st.node.write().unwrap().report.state = state;
    }

    fn step(r: &Rig, job: &str) -> Step {
        let run = r.st.db.runs().unwrap().into_iter().find(|x| x.outpoint == job).unwrap();
        r.st.db.saved_settlement(run.id).unwrap().unwrap().step
    }

    fn input_of(tx: &Value, i: usize) -> String {
        let p = &tx["inputs"][i]["previous_output"];
        let n = crate::node::rpc::hex_u64(&p["index"]).unwrap();
        format!("{}:{n}", p["tx_hash"].as_str().unwrap())
    }

    /// The node's error for a spent or unknown cell.
    fn dead(op: &str) -> String {
        let bytes = hex::encode(jobs::outpoint_bytes(op).unwrap());
        format!("TransactionFailedToResolve: Resolve failed Dead(OutPoint(0x{bytes}))")
    }

    #[tokio::test]
    async fn audit_p5_7_dropped_parent_rebuilds_later_settlements() {
        let mut r = ready().await;
        // The service of the second job makes a skeleton.
        let (cell, skeleton) = {
            let lock = key(0x51).1;
            let cell = r.w.lock().unwrap().add(output(100 * CKB, &lock, None), &[]);
            let (h, i) = crate::chain::parse_out_point(&cell).unwrap();
            let point = crate::chain::out_point_from(&h, i).unwrap();
            let tx = ckb_types::core::TransactionBuilder::default()
                .input(packed::CellInput::new(point, 0))
                .output(output(100 * CKB, &lock, None))
                .output_data(ckb_types::bytes::Bytes::new().pack())
                .build();
            (cell, tx.data())
        };
        let len = skeleton.as_slice().len() as u32;
        let service = r.add_service(&call_elf(&[(7030, &[Arg::Data, Arg::N(len)])], skeleton.as_slice()));
        // This job comes first: its expiry is later.
        let other = r.add_job(400 * CKB, &data(6000), &refund());
        let job = r.add_job_for(&service, 400 * CKB, &data(5000), &refund());
        let (mut k, executed) = keeper(&r, |_, _| {}).await;
        tick_at(&mut k, &r, 1000).await;
        let sent = r.sent();
        assert_eq!((sent.len(), executed.load(Ordering::SeqCst)), (2, 2));
        let hash = |job: &str| {
            let runs = r.st.db.runs().unwrap();
            runs.into_iter().find(|x| x.outpoint == job).unwrap().result_tx.unwrap()
        };
        let (first, second) = (hash(&other), hash(&job));
        assert_eq!(input_of(&sent[0], 1), other);
        assert_eq!(input_of(&sent[1], 0), format!("{first}:0"));

        // A refund replaces the first settlement, so the node also drops the second one.
        let spender = {
            let mut w = r.w.lock().unwrap();
            for h in [&first, &second] {
                w.set_status(h, json!({"status": "rejected", "reason": "Resolve failed"}));
            }
            w.spend(&other, 1001)
        };
        tick_at(&mut k, &r, 1001).await;
        // The same run has a new settlement with its skeleton and the free wallet cell. No service ran.
        assert_eq!(executed.load(Ordering::SeqCst), 2);
        let sent = r.sent();
        assert_eq!(sent.len(), 3);
        assert_eq!(input_of(&sent[2], 0), input_of(&sent[0], 0));
        assert_eq!((input_of(&sent[2], 1), input_of(&sent[2], 2)), (job.clone(), cell));
        assert_eq!(sent[2]["outputs"][2], sent[1]["outputs"][2]);
        assert_eq!(r.run_of(&job).0, SUBMITTING);
        let id = r.st.db.runs().unwrap().iter().find(|x| x.outpoint == job).unwrap().id;
        assert_eq!(r.st.db.attempt_of(id).unwrap(), Some(1));
        assert_eq!(r.st.db.saved_settlement(id).unwrap().unwrap().rebuilds, 0);
        assert_ne!(hash(&job), second);

        // The job is settled. The other run is Lost only when the refund is deep enough.
        r.w.lock().unwrap().mine();
        tick_at(&mut k, &r, 1001 + DEEP - 1).await;
        assert_eq!((r.run_of(&other).0.as_str(), step(&r, &other)), (SUBMITTING, Step::Spent));
        assert_eq!(r.run_of(&job).0, COMMITTED);
        tick_at(&mut k, &r, 1001 + DEEP).await;
        let (state, error) = r.run_of(&other);
        assert!(state == LOST && error.contains(&spender), "{state}: {error}");
        assert_eq!(r.run_of(&job).0, SETTLED);
        assert_eq!(executed.load(Ordering::SeqCst), 2);

        // The job closest to its expiry is submitted last, also with the better tip.
        let r = ready().await;
        let near = job_data(50 * CKB, MAX_FEE, CYCLES, 1100, &refund(), 1);
        let near = r.add_job(600 * CKB, &near, &refund());
        let far = r.add_job(400 * CKB, &data(5000), &refund());
        r.tick().await.unwrap();
        let order: Vec<String> = r.sent().iter().map(|t| input_of(t, 1)).collect();
        assert_eq!(order, [far, near]);
    }

    #[tokio::test]
    async fn audit_p5_8_dead_dep_does_not_mark_lost() {
        // While the settlement is sent, the config, registry or wallet cell is spent and another one is listed.
        for kind in ["config", "registry", "wallet"] {
            let r = ready().await;
            let job = r.add_job(400 * CKB, &data(5000), &refund());
            let old = {
                let w = r.w.lock().unwrap();
                let config = crate::testnode::deployed("config_type", "0x");
                let registry = crate::testnode::registry_type();
                let fits = |c: &&Value| {
                    let t = &c["output"]["type"]["code_hash"];
                    let is = |s: &Script| *t == crate::testnode::script_json(s)["code_hash"];
                    match kind {
                        "config" => is(&config),
                        "registry" => is(&registry),
                        _ => c["output"]["lock"] == crate::testnode::script_json(&r.runner_lock),
                    }
                };
                w.cells.iter().find(fits).unwrap().clone()
            };
            let name = input_of(&json!({"inputs": [{"previous_output": old["out_point"]}]}), 0);
            let out: ckb_jsonrpc_types::CellOutput = serde_json::from_value(old["output"].clone()).unwrap();
            let content = hex::decode(&old["output_data"].as_str().unwrap()[2..]).unwrap();
            let w = r.w.clone();
            let (point, error) = (old["out_point"].clone(), dead(&name));
            let (mut k, executed) = keeper(&r, move |p, _| {
                let mut w = w.lock().unwrap();
                if p == "send" && w.refuse_if.is_none() {
                    w.cells.retain(|c| c["out_point"] != point);
                    w.add(out.clone().into(), &content);
                    let (point, error) = (point.clone(), error.clone());
                    w.refuse_if = Some(Box::new(move |tx| {
                        let deps = tx["cell_deps"].as_array().unwrap().iter().map(|d| &d["out_point"]);
                        let inputs = tx["inputs"].as_array().unwrap().iter().map(|i| &i["previous_output"]);
                        deps.chain(inputs).any(|p| *p == point).then(|| error.clone())
                    }));
                }
            })
            .await;
            tick_at(&mut k, &r, 1000).await;
            assert_eq!(r.run_of(&job).0, SUBMITTING, "{kind}: {}", r.run_of(&job).1);
            assert_eq!(step(&r, &job), Step::Sent, "{kind}");
            assert_eq!((r.sent().len(), executed.load(Ordering::SeqCst)), (1, 1), "{kind}");
        }

        // The node goes on listing the spent cell. It is tried at most three more times.
        for blocks in [2, 10] {
            let r = ready().await;
            let job = r.add_job(400 * CKB, &data(5000), &refund());
            r.w.lock().unwrap().refuse = Some(dead(&format!("0x{}:0", "b2".repeat(32))));
            let (mut k, executed) = keeper(&r, |_, _| {}).await;
            for i in 0..blocks {
                tick_at(&mut k, &r, 1000 + i).await;
                assert_ne!(r.runs().last().unwrap().0, LOST);
                if i < u64::from(MAX_REBUILDS) {
                    assert_eq!((r.run_of(&job).0.as_str(), executed.load(Ordering::SeqCst)), (SUBMITTING, 1));
                }
            }
            if blocks == 2 {
                r.w.lock().unwrap().refuse = None;
                tick_at(&mut k, &r, 1002).await;
                assert_eq!((r.run_of(&job).0.as_str(), step(&r, &job)), (SUBMITTING, Step::Sent));
                assert_eq!((r.sent().len(), executed.load(Ordering::SeqCst)), (1, 1));
            } else {
                // Then the run ends as Rejected, not as Lost, and the limit of attempts holds.
                assert_eq!(r.runs().last().unwrap().0, REJECTED);
                assert!(executed.load(Ordering::SeqCst) <= MAX_ATTEMPTS);
                assert!(r.w.lock().unwrap().calls["send_transaction"] <= MAX_ATTEMPTS * 4);
            }
        }

        // The job's own cell, or a conflict without a cell: the chain decides.
        for (named, spent) in [(true, true), (true, false), (false, true), (false, false)] {
            let r = ready().await;
            let job = r.add_job(400 * CKB, &data(5000), &refund());
            let error = if named { dead(&job) } else { "PoolRejectedRBF: conflict".to_string() };
            r.w.lock().unwrap().refuse = Some(error);
            let (mut k, executed) = keeper(&r, |_, _| {}).await;
            tick_at(&mut k, &r, 1000).await;
            assert_eq!((r.run_of(&job).0.as_str(), step(&r, &job)), (SUBMITTING, Step::Spent));
            // It does not hold back the next batch, and nothing is reserved.
            assert!(!r.st.db.batch_active(500).unwrap());
            assert!(r.st.db.reserved_cells().unwrap().is_empty());
            r.w.lock().unwrap().refuse = None;
            if spent {
                r.w.lock().unwrap().spend(&job, 1001);
                for (tip, state) in [(1001, SUBMITTING), (1000 + DEEP, SUBMITTING), (1001 + DEEP, LOST)] {
                    tick_at(&mut k, &r, tip).await;
                    assert_eq!(r.run_of(&job).0, state, "{tip}");
                }
            } else {
                tick_at(&mut k, &r, 1000 + LIVE_AFTER_BLOCKS - 1).await;
                assert_eq!((step(&r, &job), r.sent().len()), (Step::Spent, 0));
                tick_at(&mut k, &r, 1000 + LIVE_AFTER_BLOCKS).await;
                assert_eq!((step(&r, &job), r.sent().len()), (Step::Sent, 1));
            }
            assert_eq!(executed.load(Ordering::SeqCst), 1);
        }
    }

    #[tokio::test]
    async fn audit_p5_11_settled_only_after_confirmations() {
        let earned = |r: &Rig| {
            let e = earnings_json(&r.st).unwrap();
            let n = |k: &str| e[k].as_u64().unwrap();
            (n("tips_shannons"), n("unconfirmed_shannons"), e["settlements"].as_array().unwrap().len())
        };
        // What happens after a reorg: nothing, committed again, dropped with the job live, or a refund.
        for case in ["no reorg", "again", "dropped", "refunded"] {
            let r = ready().await;
            let job = r.add_job(400 * CKB, &data(5000), &refund());
            let (mut k, executed) = keeper(&r, |_, _| {}).await;
            tick_at(&mut k, &r, 1000).await;
            let tx = r.st.db.runs().unwrap()[0].result_tx.clone().unwrap();
            let before = r.w.lock().unwrap().cells.clone();
            r.w.lock().unwrap().mine();
            for tip in [1001, 1000 + DEEP - 1] {
                tick_at(&mut k, &r, tip).await;
                assert_eq!(r.run_of(&job).0, COMMITTED);
                assert_eq!(earned(&r), (0, TIP, 0));
            }
            let entry = r.st.db.journal_entry(&tx).unwrap().unwrap();
            assert_eq!(entry.block, Some((1000, crate::testnode::block_hash(1000))));
            if case == "no reorg" {
                // Deep enough, but nothing is final while the node is not synced.
                set_r2(&r, R2State::Syncing);
                tick_at(&mut k, &r, 1000 + DEEP).await;
                assert_eq!((r.run_of(&job).0.as_str(), earned(&r).0), (COMMITTED, 0));
                set_r2(&r, R2State::Synced);
                tick_at(&mut k, &r, 1000 + DEEP).await;
                assert_eq!(r.run_of(&job).0, SETTLED);
                assert_eq!(earned(&r), (TIP, 0, 1));
                assert!(r.st.db.reserved_cells().unwrap().is_empty());
                continue;
            }

            // The block is replaced just before the run would be settled.
            {
                let mut w = r.w.lock().unwrap();
                w.blocks.insert(1000, format!("0x{}", "ee".repeat(32)));
                w.cells = before;
                w.set_status(&tx, json!({"status": "pending"}));
            }
            tick_at(&mut k, &r, 1000 + DEEP).await;
            assert_eq!(r.run_of(&job).0, SUBMITTING);
            assert_eq!(earned(&r), (0, 0, 0));
            assert_eq!(r.st.db.reserved_cells().unwrap().get(&job), Some(&tx));
            match case {
                "again" => {
                    r.w.lock().unwrap().commit(&tx, 1025);
                    for (tip, state) in [(1025, COMMITTED), (1048, COMMITTED), (1049, SETTLED)] {
                        tick_at(&mut k, &r, tip).await;
                        assert_eq!(r.run_of(&job).0, state, "{tip}");
                    }
                    assert_eq!((earned(&r), r.sent().len()), ((TIP, 0, 1), 1));
                }
                "dropped" => {
                    r.w.lock().unwrap().set_status(&tx, json!({"status": "rejected"}));
                    tick_at(&mut k, &r, 1025).await;
                    assert_eq!((r.run_of(&job).0.as_str(), r.sent().len()), (SUBMITTING, 2));
                    assert_eq!(input_of(&r.sent()[1], 1), job);
                    r.w.lock().unwrap().mine();
                    tick_at(&mut k, &r, 1025 + DEEP).await;
                    assert_eq!((r.run_of(&job).0.as_str(), earned(&r)), (SETTLED, (TIP, 0, 1)));
                }
                _ => {
                    {
                        let mut w = r.w.lock().unwrap();
                        w.set_status(&tx, json!({"status": "rejected"}));
                        w.spend(&job, 1025);
                    }
                    for (tip, state) in [(1025, SUBMITTING), (1048, SUBMITTING), (1049, LOST)] {
                        tick_at(&mut k, &r, tip).await;
                        assert_eq!(r.run_of(&job).0, state, "{tip}");
                    }
                    assert_eq!(earned(&r), (0, 0, 0));
                }
            }
            assert_eq!((executed.load(Ordering::SeqCst), r.runs().len()), (1, 1), "{case}");
        }
    }

    #[tokio::test]
    async fn audit_p8_5_no_final_state_while_not_synced() {
        for spent in [false, true] {
            let r = ready().await;
            let job = r.add_job(400 * CKB, &data(5000), &refund());
            let (mut k, executed) = keeper(&r, |_, _| {}).await;
            k.tick(&r.st, &r.cfg, true, Some("low disk".into())).await.unwrap();
            assert_eq!(r.run_of(&job).0, PAUSED);
            let listed = r.st.db.job_cells().unwrap();
            assert_eq!(listed.len(), 1);

            // The node was rebuilt: it does not have the job cell yet, and its list is complete but empty.
            let (cells, txs) = {
                let mut w = r.w.lock().unwrap();
                (std::mem::take(&mut w.cells), std::mem::take(&mut w.txs))
            };
            for state in [R2State::Syncing, R2State::Degraded, R2State::Unknown] {
                set_r2(&r, state);
                let hold = Some("node not synced".to_string());
                r.w.lock().unwrap().tip = 10;
                k.tick(&r.st, &r.cfg, true, hold).await.unwrap();
                assert_eq!(r.run_of(&job).0, PAUSED, "{state:?}");
                assert_eq!(r.st.db.job_cells().unwrap(), listed, "{state:?}");
            }
            // Also when it counts as synced, the missing cell alone proves nothing.
            set_r2(&r, R2State::Synced);
            tick_at(&mut k, &r, 11).await;
            assert_eq!(r.run_of(&job).0, PAUSED);

            {
                let mut w = r.w.lock().unwrap();
                (w.cells, w.txs) = (cells, txs);
            }
            if spent {
                r.w.lock().unwrap().spend(&job, 1001);
                for (tip, state) in [(1000 + DEEP, PAUSED), (1001 + DEEP, LOST)] {
                    tick_at(&mut k, &r, tip).await;
                    assert_eq!(r.run_of(&job).0, state, "{tip}");
                }
                assert_eq!(executed.load(Ordering::SeqCst), 0);
            } else {
                // The cell is back: the run continues.
                tick_at(&mut k, &r, 1001).await;
                assert_eq!((r.run_of(&job).0.as_str(), executed.load(Ordering::SeqCst)), (SUBMITTING, 1));
            }
        }

        // A submitted settlement: not final and not dropped while the node is not synced.
        let r = ready().await;
        let job = r.add_job(400 * CKB, &data(5000), &refund());
        let (mut k, _) = keeper(&r, |_, _| {}).await;
        tick_at(&mut k, &r, 1000).await;
        let tx = r.st.db.runs().unwrap()[0].result_tx.clone().unwrap();
        set_r2(&r, R2State::Syncing);
        for status in ["rejected", "unknown"] {
            r.w.lock().unwrap().set_status(&tx, json!({"status": status}));
            tick_at(&mut k, &r, 1100).await;
            assert_eq!((r.run_of(&job).0.as_str(), step(&r, &job)), (SUBMITTING, Step::Sent));
            assert_eq!(r.st.db.reserved_cells().unwrap().get(&job), Some(&tx));
        }
        // It is still followed.
        r.w.lock().unwrap().commit(&tx, 1050);
        tick_at(&mut k, &r, 1100).await;
        assert_eq!(r.run_of(&job).0, COMMITTED);
    }

    #[tokio::test]
    async fn audit_p8_7_node_and_resources_checked_before_runs() {
        use crate::resources::{Cpu, Disk, Ram, Resources};
        let res = |free_gb| Resources {
            cpu: Cpu { total_percent: 1.0, csr_percent: 1.0, ckb_percent: None },
            ram: Ram { total_mb: 64_000, free_mb: 32_000, csr_mb: 100 },
            disk: Disk { free_gb, total_gb: 1000 },
        };
        // The state changes after all earlier checks of the same tick (`hold` was empty).
        for (case, why) in [("state", "not synced"), ("age", "not synced"), ("disk", "free disk")] {
            let r = ready().await;
            let job = r.add_job(400 * CKB, &data(5000), &refund());
            *r.st.resources.write().unwrap() = Some(res(500));
            let (st, changed) = (r.st.clone(), AtomicUsize::new(0));
            let (mut k, executed) = keeper(&r, move |point, _| {
                if point == "before_runs" && changed.fetch_add(1, Ordering::SeqCst) == 0 {
                    match case {
                        "state" => st.node.write().unwrap().report.state = R2State::Syncing,
                        "age" => {
                            let old = crate::node::SYNCED_FRESH_FOR + Duration::from_secs(5);
                            st.node.write().unwrap().polled_at = Instant::now().checked_sub(old).unwrap();
                        }
                        _ => *st.resources.write().unwrap() = Some(res(0)),
                    }
                }
            })
            .await;
            let summary = k.tick(&r.st, &r.cfg, true, None).await.unwrap();
            assert_eq!((r.run_of(&job).0.as_str(), executed.load(Ordering::SeqCst)), (PAUSED, 0), "{case}");
            assert!(summary.contains("held: ") && summary.contains(why), "{case}: {summary}");
            assert!(r.sent().is_empty(), "{case}");
            // Control: it runs once everything is fine again.
            set_r2(&r, R2State::Synced);
            r.st.node.write().unwrap().polled_at = Instant::now();
            *r.st.resources.write().unwrap() = Some(res(500));
            tick_at(&mut k, &r, 1001).await;
            assert_eq!((r.run_of(&job).0.as_str(), executed.load(Ordering::SeqCst)), (SUBMITTING, 1), "{case}");
        }
    }

    #[tokio::test]
    async fn own_settlement_found_as_spender_is_followed() {
        let r = ready().await;
        let job = r.add_job(400 * CKB, &data(5000), &refund());
        let (mut k, executed) = keeper(&r, |_, _| {}).await;
        tick_at(&mut k, &r, 1000).await;
        let tx = r.st.db.runs().unwrap()[0].result_tx.clone().unwrap();
        let id = r.st.db.runs().unwrap()[0].id;
        // The node dropped it and its record is old, but another node committed it.
        r.st.db.journal_end(&tx, journal::REJECTED, 1, None, None).unwrap();
        r.st.db.set_step(id, Step::Spent, 1000, false, "test").unwrap();
        r.w.lock().unwrap().mine();
        for (tip, state) in [(1001, SUBMITTING), (1002, COMMITTED), (1000 + DEEP, SETTLED)] {
            tick_at(&mut k, &r, tip).await;
            assert_eq!(r.run_of(&job).0, state, "{tip}");
        }
        assert_eq!(executed.load(Ordering::SeqCst), 1);
    }

    /// A panic after the transaction may have been sent must not free its cells. A panic before that does.
    #[tokio::test]
    async fn a_panic_frees_only_cells_of_unsent_transactions() {
        let r = ready().await;
        let job = r.add_job(400 * CKB, &data(5000), &refund());
        r.tick().await.unwrap();
        let run = r.st.db.runs().unwrap().remove(0);
        for sending in [true, false] {
            let flag = AtomicBool::new(sending);
            let work = async { panic!("test panic") };
            in_task(&r.st, run.id, &job, 1000, &flag, work).await.unwrap();
            assert_eq!(r.run_of(&job).0, if sending { SUBMITTING } else { FAILED });
            assert_eq!(r.st.db.reserved_cells().unwrap().is_empty(), !sending);
        }
    }

    #[tokio::test]
    async fn audit_p5_5_queue_loads_no_results() {
        use crate::runtime::host::{MAX_DEBUG_LINES, MAX_DEBUG_LINE_BYTES, MAX_RESULT_BYTES};
        const N: u64 = 1400;
        let mut r = rig().await;
        let file = r.tmp.path().join("large.db");
        let name = |i: u64| format!("0x{i:064x}:0");
        {
            // 1,400 runs, each with the most that a service can return. They bypass the limits.
            let db = Db::open(&file).unwrap();
            let logs = serde_json::to_string(&vec!["x".repeat(MAX_DEBUG_LINE_BYTES); MAX_DEBUG_LINES]).unwrap();
            let mut c = db.conn.lock().unwrap();
            let tx = c.transaction().unwrap();
            for i in 0..N {
                tx.execute(
                    "INSERT INTO job_runs (outpoint, code_hash, trigger, tip_shannons, max_cycles, tip_rate, state)
                     VALUES (?1, '0xaa', 'ondemand', 0, 1, 0, 'Failed')",
                    [name(i)],
                )
                .unwrap();
                tx.execute(
                    "INSERT INTO run_data (run_id, service, size, result, result_len, logs)
                     VALUES (?1, '0xaa', 1, zeroblob(?2), ?2, ?3)",
                    rusqlite::params![tx.last_insert_rowid(), 2 * MAX_RESULT_BYTES as i64, logs],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        assert!(std::fs::metadata(&file).unwrap().len() > N * 180_000);

        let db = Db::open(&file).unwrap();
        Arc::get_mut(&mut r.st).unwrap().db = db.clone();
        // The bytes this thread reads from files, with an empty page cache at the start. (SQLite's own counters
        // leave out large values, which do not go through its cache.) Only Linux has this count.
        let read = |f: &mut dyn FnMut()| -> u64 {
            let count = || -> u64 {
                let io = std::fs::read_to_string("/proc/thread-self/io").unwrap_or_default();
                let line = io.lines().find_map(|l| l.strip_prefix("rchar: "));
                line.map_or(0, |n| n.parse().unwrap())
            };
            db.conn.lock().unwrap().execute_batch("PRAGMA shrink_memory").unwrap();
            let before = count();
            f();
            count() - before
        };
        let job = jobs::decode(&crate::chain::RawJob {
            outpoint: name(0),
            service_code_hash: "0xaa".into(),
            capacity: 400 * CKB,
            block: 1,
            data: data(5000),
        })
        .unwrap();
        let list: Vec<Job> = (0..N).map(|i| Job { outpoint: name(i), ..job.clone() }).collect();
        let k = Keeper::new(r.chain().await);
        let mut open = Vec::new();
        let bytes = read(&mut || {
            open = open_jobs(&r.st, &list).unwrap();
        });
        assert_eq!(open.len() as u64, N);
        assert!(bytes < 2 * 1024 * 1024, "open_jobs read {bytes} bytes");
        let picked = std::mem::take(&mut open);
        let bytes = read(&mut || {
            assert_eq!(k.queue(&r.st, picked[..50].to_vec(), 1).unwrap().len(), 50);
        });
        assert!(bytes < 2 * 1024 * 1024, "queue read {bytes} bytes");
        // The jobs page: pages of small entries, by state, with the counts.
        let mut seen = 0;
        let bytes = read(&mut || {
            let mut q = RunsQuery { states: Some("Failed".into()), ..Default::default() };
            loop {
                let page = runs_json(&r.st, &q).unwrap();
                let jobs = page["jobs"].as_array().unwrap();
                assert!(jobs.len() <= RUNS_PAGE as usize && page["counts"]["Failed"] == N);
                assert!(jobs.iter().all(|j| j.get("result_hex").is_none() && j.get("logs").is_none()));
                seen += jobs.len() as u64;
                q.before = page["next"].as_i64();
                if q.before.is_none() {
                    break;
                }
            }
        });
        assert_eq!(seen, N);
        assert!(bytes < 4 * 1024 * 1024, "the pages read {bytes} bytes");
        // Control: reading the data is counted.
        let bytes = read(&mut || {
            for id in 1..=100 {
                r.st.db.run(id).unwrap().unwrap();
            }
        });
        assert!(bytes > 100 * 100_000 || !cfg!(target_os = "linux"), "{bytes}");

        // On every system: none of them uses the table with the results and logs.
        db.conn.lock().unwrap().execute_batch("ALTER TABLE run_data RENAME TO moved").unwrap();
        assert!(r.st.db.run(1).is_err());
        assert_eq!(open_jobs(&r.st, &list).unwrap().len() as u64, N);
        k.queue(&r.st, vec![(None, Job { outpoint: "0xff:0".into(), ..job })], 1).unwrap();
        runs_json(&r.st, &RunsQuery::default()).unwrap();
        st_queries(&r.st);
    }

    /// The other run queries of a tick.
    fn st_queries(st: &AppState) {
        st.db.runs_in(&[QUEUED, SUBMITTING, COMMITTED]).unwrap();
        st.db.batch_active(1).unwrap();
        st.db.failing_services(1000).unwrap();
    }

    #[tokio::test]
    async fn audit_p1_17_result_not_copied_into_event() {
        use crate::db::{RUN_LOGS_MAX, RUN_RESULT_MAX};
        // The largest result the host accepts, from a real run.
        let mut r = ready().await;
        let size = crate::runtime::host::MAX_RESULT_BYTES as u32;
        let marker = b"result-marker-result-marker";
        let puts = [
            (call_elf(&[(7031, &[Arg::N(VM_BUF), Arg::N(size)])], &[]), size as u64),
            (call_elf(&[(7031, &[Arg::Data, Arg::N(marker.len() as u32)])], marker), marker.len() as u64),
        ];
        for (program, len) in puts {
            let service = r.add_service(&program);
            let job = r.add_job_for(&service, 400 * CKB, &data(5000), &refund());
            let before = r.sent().len();
            r.tick().await.unwrap();
            assert_eq!((r.run_of(&job).0.as_str(), r.sent().len()), (SUBMITTING, before + 1));
            let id = r.st.db.runs().unwrap()[0].id;
            let events = r.st.db.events(id).unwrap();
            let done = events.iter().find(|e| e.state == COMPLETED).unwrap();
            assert!(done.note.as_ref().unwrap().ends_with(&format!("{len} result bytes")), "{done:?}");
            for e in &events {
                let note = e.note.clone().unwrap_or_default();
                assert!(note.len() < 300 && !note.contains(&hex::encode(marker)), "{note}");
            }
            // It is in its own table, with at most 16 KiB.
            let stored = r.st.db.run_data(id).unwrap().unwrap();
            assert_eq!(stored.result.len() as u64, len.min(RUN_RESULT_MAX as u64));
            assert_eq!(stored.result_len, len);
            let shown = run_detail(&r.st, id).unwrap().unwrap();
            assert_eq!(shown["result_bytes"], len);
            assert!(shown["logs"].to_string().len() <= RUN_LOGS_MAX);
            r.w.lock().unwrap().mine();
        }
    }
}
