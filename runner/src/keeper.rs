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
use crate::failure::Failure;
use crate::db::{JobRun, Settlement, MAX_INTERRUPTED_STARTS};
use crate::jobs::{self, Exclusion, Job, Plan, Trigger};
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
/// A job cell whose runs failed or were rejected this often is not tried again. After an error that will not
/// change it is not tried again at all.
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
type Open = (Option<JobRun>, Job);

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
    /// The service of the first run of the last batch.
    last_service: String,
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
            last_service: String::new(),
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
        let dead = known_dead(st, &decoded, tip.number)?;
        let failing = st.db.failing_services(tip.number)?;
        let allow = jobs::allowlist(&st.db, cfg)?;
        let mut plan = jobs::select(cfg, &allow, &tip, &dead, &failing, decoded);
        let now = Instant::now();
        self.verdicts
            .retain(|op, v| v.until > now && data.contains_key(op));
        let refused = self
            .verdicts
            .iter()
            .filter_map(|(op, v)| Some((op.clone(), v.result.as_ref().err().copied()?)))
            .collect();
        plan.exclude(&refused);
        jobs::store(&st.db, &plan)?;
        self.reconcile(st, &plan, &data, complete)?;
        // One batch at a time: its transactions chain on each other's runner wallet output.
        if !st.db.runs_in(&[RUNNING, COMPLETED, SUBMITTING])?.is_empty() {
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
        let mut reasons = HashMap::new();
        let end = now + CHECKS_TIMEOUT;
        let consumed = self
            .watch(st, &ctx, &waiting, &data, tip.number, end, &mut reasons)
            .await?;
        if !consumed.is_empty() {
            plan.cells_consumed(&consumed);
            open = open_jobs(st, &plan.selected)?;
        }
        let cap = plan.capacity as usize;
        let picked = self.pick(st, &ctx, open, cap, &data, end, &mut reasons).await?;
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
    pub async fn follow(&mut self, st: &Arc<AppState>) -> Result<(), String> {
        let tip = self.chain.tip_info().await?;
        self.track(st, tip.number).await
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
        if let Some(s) = &found {
            // Also when it was stored: a lock in use stays.
            st.db.put_refund_lock(&key, &hex::encode(s.as_slice()), now)?;
        }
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

    /// Checks the cells watched by `waiting` (`chain::cell_consumed`), but only for jobs that can be settled:
    /// each cell once, at most `WATCH_CHECKS` per block, taking turns. Consumed cells are remembered. Live
    /// cells and RPC errors mean "not yet". Returns the cells found consumed; `reasons` gets the jobs that
    /// cannot be settled.
    #[allow(clippy::too_many_arguments)]
    async fn watch(
        &mut self,
        st: &AppState,
        ctx: &crate::chain::RunContext,
        waiting: &[Job],
        data: &HashMap<String, Vec<u8>>,
        tip: u64,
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
        let mut consumed = HashSet::new();
        let (before, after): (Vec<String>, Vec<String>) =
            cells.into_iter().partition(|c| *c <= self.watch_last);
        for cell in after.into_iter().chain(before) {
            if self.watch_count >= WATCH_CHECKS || Instant::now() >= end {
                break;
            }
            self.watch_count += 1;
            if self.chain.is_dead(&cell).await.unwrap_or(false) {
                st.db.mark_watched_dead(&cell, tip)?;
                consumed.extend(jobs::outpoint_bytes(&cell));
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
    ) -> Result<Vec<(JobRun, Job)>, String> {
        let mut batch = Vec::new();
        for (run, j) in picked {
            let run = match run {
                Some(r) => r,
                None => {
                    let mut r = new_run(&j, min_cycles);
                    r.id = st.db.add_run(&r)?;
                    st.db.set_run_state(r.id, QUEUED, None)?;
                    r.state = QUEUED.into();
                    r
                }
            };
            batch.push((run, j));
        }
        Ok(batch)
    }

    /// Waiting runs whose job cell is gone become `Lost`, those (almost) expired `Expired`, and those whose
    /// terms can never be settled `Failed`.
    fn reconcile(
        &self,
        st: &AppState,
        plan: &Plan,
        live: &HashMap<String, Vec<u8>>,
        complete: bool,
    ) -> Result<(), String> {
        let why: HashMap<&str, Exclusion> = plan
            .excluded
            .iter()
            .map(|(j, r)| (j.outpoint.as_str(), *r))
            .collect();
        let pending = st.db.runs_in(&PENDING)?;
        let keys: HashSet<String> = live.keys().cloned().collect();
        let lost: HashSet<i64> = lost_runs(&pending, &keys, complete).into_iter().collect();
        for r in pending {
            if lost.contains(&r.id) {
                st.db
                    .set_run_state(r.id, LOST, Some("the job cell was spent by someone else"))?;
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
        Ok(())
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
                refund_lock: self
                    .verdicts
                    .get(&outpoint)
                    .and_then(|v| v.result.as_ref().ok().cloned()),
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
                    st.db.record_failure(run_id, tip, true)?;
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
                    // The job itself may be fine, so it may be tried again.
                    st.db.record_failure(r.id, tip, false)?;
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
    runs: impl Iterator<Item = &'a JobRun>,
    why: &str,
) -> Result<(), String> {
    for r in runs.filter(|r| r.state != PAUSED) {
        st.db.set_run_state(r.id, PAUSED, Some(why))?;
    }
    Ok(())
}

/// The watched cells known to be consumed. Forgets old ones that no job cell in `seen` watches any more.
fn known_dead(st: &AppState, seen: &[Job], tip: u64) -> Result<HashSet<[u8; 36]>, String> {
    let keep = seen
        .iter()
        .filter(|j| j.trigger == Trigger::OnDemand)
        .filter_map(|j| jobs::watch_outpoint(&j.payload))
        .map(|op| jobs::outpoint_str(&op))
        .collect();
    st.db.forget_watched(&keep, tip.saturating_sub(1000))?;
    st.db.watched_dead()
}

/// The jobs that may still be run: with a waiting run, or with attempts left.
fn open_jobs(st: &AppState, list: &[Job]) -> Result<Vec<Open>, String> {
    if list.is_empty() {
        return Ok(Vec::new());
    }
    let mut runs: HashMap<String, Vec<JobRun>> = HashMap::new();
    for r in st.db.runs()? {
        runs.entry(r.outpoint.clone()).or_default().push(r);
    }
    let ended = st.db.ended_jobs()?;
    let mut open = Vec::new();
    for j in list {
        let mine = runs.remove(&j.outpoint).unwrap_or_default();
        let waiting = mine.iter().find(|r| PENDING.contains(&r.state.as_str()));
        if waiting.is_some()
            || !(mine.iter().any(|r| BLOCKING.contains(&r.state.as_str()))
                || mine.len() >= MAX_ATTEMPTS
                || ended.contains(&j.outpoint)
                || st.db.interrupted_starts(&j.outpoint)? >= MAX_INTERRUPTED_STARTS)
        {
            open.push((waiting.cloned(), j.clone()));
        }
    }
    Ok(open)
}

/// Builds, signs and sends the transaction of one run.
struct Submission {
    chain: Arc<Chain>,
    st: Arc<AppState>,
    ctx: crate::chain::RunContext,
    /// Data of the job cell.
    data: Option<Vec<u8>>,
    /// Found by the trial settlement before the run.
    refund_lock: Option<packed::Script>,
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

    /// The signed run transaction. The skeleton is checked before the first node request.
    async fn build(
        &self,
        job: &Job,
        skeleton: Option<Vec<u8>>,
    ) -> Result<crate::chain::BuiltRun, Failure> {
        let skeleton = skeleton
            .filter(|s| !s.is_empty())
            .map(|b| crate::chain::parse_skeleton(&b, &job.outpoint, job.max_fee_shannons))
            .transpose()?;
        let run = run_job(job, self.data.as_ref(), self.refund_lock.clone(), skeleton)?;
        let may_sign = || {
            #[cfg(test)]
            self.at("sign", &job.outpoint);
            check_approved(&self.st, &job.code_hash).map_err(Failure::temporary)
        };
        self.chain.build_run(&self.ctx, &run, &may_sign).await
    }

    /// Returns the context for the next run if the transaction was sent. An error means that the database failed.
    async fn run(self, e: Executed) -> Result<Option<crate::chain::RunContext>, String> {
        let db = &self.st.db;
        // Only a temporary failure is tried again, and only the others count for the service.
        let fail = |why: Failure| {
            db.set_run_state(e.run_id, FAILED, Some(&why))?;
            if !why.temporary {
                db.record_failure(e.run_id, self.tip, true)?;
            }
            Ok(None)
        };
        let Ran { outcome: o, skeleton, node_unavailable } = match e.outcome {
            Err(NotRun::Failed(err)) => return fail(err),
            Err(NotRun::ExpiresTooSoon(why)) => {
                return db.set_run_state(e.run_id, EXPIRED, Some(&why)).map(|()| None);
            }
            Ok(x) => x,
        };
        let result_hex = hex_of(&o.result);
        db.set_run_result(e.run_id, o.cycles, &result_hex, &o.debug)?;
        // First, so that a run that was stopped for this reason says so.
        if let Err(err) = check_approved(&self.st, &e.job.code_hash) {
            return fail(Failure::temporary(err));
        }
        if o.status != Status::Ok {
            let text = match &o.error {
                Some(m) => format!("{} (exit {}): {m}", o.status.as_str(), o.exit_code),
                None => format!("{} (exit {})", o.status.as_str(), o.exit_code),
            };
            return fail(Failure { temporary: node_unavailable, text });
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
            Ok(Err(err)) => return fail(err),
            Err(_) => {
                return fail(Failure::temporary(format!(
                    "building the transaction took longer than {} s",
                    BUILD_TIMEOUT.as_secs()
                )))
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
            return fail(Failure::temporary(format!("{err}; the transaction was not sent")));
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
                let temporary = msg.temporary;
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
                if state == REJECTED && !temporary {
                    db.record_failure(e.run_id, self.tip, true)?;
                }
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

        // Control: after a temporary error the job is tried again, up to the limit, and these runs do not
        // count for the service.
        for comes_back in [true, false] {
            let r = ready().await;
            r.add_job(400 * CKB, &data, &refund());
            r.w.lock().unwrap().down.insert("send_transaction".into());
            let mut k = Runner::new(&r).await;
            k.blocks(&r, 1).await;
            assert_eq!((k.executed(), r.runs()[0].0.as_str()), (1, REJECTED));
            if comes_back {
                r.w.lock().unwrap().down.clear();
            }
            k.blocks(&r, 5).await;
            assert_eq!(k.executed(), if comes_back { 2 } else { MAX_ATTEMPTS });
            assert_eq!(r.sent().len(), usize::from(comes_back));
            assert!(r.st.db.ended_jobs().unwrap().is_empty());
        }
        // The same when the node is down during a host call.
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
        r.st.db.set_run_state(runs.iter().find(|x| x.outpoint == honest).unwrap().id, SETTLED, None).unwrap();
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
            for run in r.st.db.runs_in(&[SUBMITTING]).unwrap() {
                r.st.db.set_run_state(run.id, SETTLED, None).unwrap();
            }
        }
        let order = k.executed.lock().unwrap().clone();
        assert_eq!(order, [r.service.clone(), other, r.service.clone()]);
    }

    #[tokio::test]
    async fn a_service_with_six_failed_runs_is_skipped_for_100_blocks() {
        let mut r = ready().await;
        r.cfg.limits.max_concurrent_jobs = 1;
        let fails = job_data(TIP, MAX_FEE, 1, 5000, &refund(), 1);
        for _ in 0..8 {
            r.add_job(400 * CKB, &fails, &refund());
        }
        let mut k = Runner::new(&r).await;
        // Blocks 1000 to 1005, then it is skipped until 1104.
        k.blocks(&r, 20).await;
        assert_eq!(k.executed(), 6);
        let reasons: Vec<_> = r.st.db.job_cells().unwrap().into_iter().map(|c| c.reason).collect();
        assert!(reasons.iter().all(|x| x.as_deref() == Some("service_failing")), "{reasons:?}");
        // Another service goes on.
        let other = r.add_service(&call_elf(&[], b"other"));
        let data = job_data(TIP, MAX_FEE, CYCLES, 5000, &refund(), 1);
        let job = r.add_job_for(&other, 400 * CKB, &data, &refund());
        k.blocks(&r, 1).await;
        let id = r.st.db.runs().unwrap()[0].id;
        assert_eq!(r.run_of(&job).0, SUBMITTING);
        r.st.db.set_run_state(id, SETTLED, None).unwrap();
        for (tip, executed) in [(1104, 7), (1105, 8)] {
            r.w.lock().unwrap().tip = tip;
            k.tick(&r).await;
            assert_eq!(k.executed(), executed, "{tip}");
        }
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
        {
            let mut w = r.w.lock().unwrap();
            for n in 0..50 {
                w.live.insert(watched(n), serde_json::json!({"status": "live", "cell": null}));
            }
        }
        let mut last = String::new();
        for n in 0..50 {
            last = r.add_job(400 * CKB, &data(n, MAX_FEE), &refund());
        }
        r.add_job(400 * CKB, &data(0, MAX_FEE), &refund());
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

        // A cell is consumed: within two blocks its job is run, and only that one.
        let spent = serde_json::json!({"status": "dead", "cell": null});
        r.w.lock().unwrap().live.insert(watched(49), spent);
        r.w.lock().unwrap().tip += 1;
        k.blocks(&r, 2).await;
        assert_eq!(k.executed(), 1);
        assert_eq!(r.run_of(&last).0, SUBMITTING, "{}", r.run_of(&last).1);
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
