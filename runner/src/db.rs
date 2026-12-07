//! SQLite state: settings state, metric samples, services, job cells, job runs and settlements.

use rusqlite::{params, Connection};
use serde::Serialize;
use std::path::Path;
use std::sync::{Arc, Mutex};

const KEEP_SECONDS: i64 = 24 * 3600;

/// A job cell whose runs were interrupted this often (the runner ended while they were active) is not tried again.
pub const MAX_INTERRUPTED_STARTS: u32 = 3;

/// A service with this many failed runs within `FAILED_RUNS_WINDOW` blocks is skipped for as many blocks.
pub const MAX_FAILED_RUNS: usize = 6;
pub const FAILED_RUNS_WINDOW: u64 = 100;

/// Bounds of the stored refund locks: their number, and their age in seconds.
const MAX_REFUND_LOCKS: i64 = 1024;
const REFUND_LOCK_SECONDS: i64 = 30 * 86400;

/// States in which a run is still active or waiting; every other state ends its open start.
const UNFINISHED: [&str; 6] = ["Discovered", "Queued", "Scheduled", "Paused", "Running", "Completed"];

/// The results and logs that are kept (bytes): of one run, of one service, and in total. `RUN_DATA_ROW` is
/// counted for each run on top of its data.
pub const RUN_RESULT_MAX: usize = 16 * 1024;
pub const RUN_LOGS_MAX: usize = 16 * 1024;
pub const SERVICE_DATA_MAX: u64 = 8 * 1024 * 1024;
pub const TOTAL_DATA_MAX: u64 = 64 * 1024 * 1024;
const RUN_DATA_ROW: usize = 256;
/// All stored skeletons of settlements that are not final (bytes).
pub const SKELETONS_MAX: u64 = 64 * 1024 * 1024;

/// States that end a run.
const FINAL: [&str; 5] = ["Settled", "Lost", "Rejected", "Failed", "Expired"];

/// How long another process may hold the database before an operation fails.
const BUSY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Clones share one connection. The daemon and the CLI open the same file.
#[derive(Clone)]
pub struct Db {
    pub(crate) conn: Arc<Mutex<Connection>>,
}

/// What `Keeper` needs to know about an earlier run of a job cell; no result and no logs.
#[derive(Debug, Clone, PartialEq)]
pub struct RunRef {
    pub id: i64,
    pub state: String,
    /// The job cell is not tried again.
    pub ended: bool,
    pub interrupted: u32,
}

/// The stored result and logs of a run.
#[derive(Debug, Clone, PartialEq)]
pub struct RunData {
    /// The first `RUN_RESULT_MAX` bytes.
    pub result: Vec<u8>,
    /// The length of the whole result.
    pub result_len: u64,
    pub logs: Vec<String>,
}

/// What happens to the settlement of a run in state `Submitting`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Step {
    /// It was sent (or the node's answer was unclear) and is followed.
    Sent,
    /// It is built again from the saved skeleton.
    Rebuild,
    /// The job cell is, or may be, spent by another transaction, which is searched on chain.
    Spent,
}

impl Step {
    fn as_str(self) -> &'static str {
        match self {
            Step::Sent => "sent",
            Step::Rebuild => "rebuild",
            Step::Spent => "spent",
        }
    }
}

/// What is saved to build the settlement of a run again without running its service.
#[derive(Debug, Clone, PartialEq)]
pub struct SavedSettlement {
    /// The transaction that created its runner wallet input.
    pub parent_tx: Option<String>,
    /// The skeleton was removed (`SKELETONS_MAX`), so the settlement cannot be built again.
    pub removed: bool,
    /// How often it was built again, except after a dropped parent.
    pub rebuilds: u32,
    pub step: Step,
    /// The block at which `step` began.
    pub since: u64,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Sample {
    pub t: i64,
    pub cpu_percent: f64,
    pub ram_free_mb: u64,
    pub tip_lag: Option<u64>,
    pub disk_free_gb: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct ServiceRow {
    pub code_hash: String,
    pub name: String,
    pub language: String,
    pub status: String,
    /// Code cell of an on-chain service (`0x<tx>:<index>`).
    pub outpoint: Option<String>,
    /// Service ID (`catalog::service_id`); the row key (`code_hash`) holds the same value.
    pub service_id: Option<String>,
    /// Data cells of a composite service (`0x<tx>:<index>`, in manifest order).
    pub data_cells: Vec<String>,
    /// Script args of a composite service, hex without `0x`.
    pub args: String,
    pub manifest_type_id: Option<String>,
    /// Manifest cell the service was last added from (an update shows when the catalog has a newer one).
    pub manifest_outpoint: Option<String>,
}

impl ServiceRow {
    /// The service ID that job cells name (`code_hash` for rows without one).
    pub fn id(&self) -> &str {
        self.service_id.as_deref().unwrap_or(&self.code_hash)
    }
}

/// Who watches a cell (`consumed.rs`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Watch {
    /// A job that waits for the cell.
    Job = 0,
    /// A `delete_on_consume` rule.
    Rule = 1,
}

/// The committed transaction that spent a watched cell.
#[derive(Debug, Clone, PartialEq)]
pub struct Spend {
    pub tx_hash: String,
    pub block: u64,
    pub block_hash: String,
    /// It was `runtime.confirmations` deep.
    pub is_final: bool,
}

/// One manifest cell of the on-chain catalog (`catalog.rs`).
#[derive(Debug, Clone, PartialEq)]
pub struct CatalogRow {
    pub type_id: String,
    pub service_id: String,
    pub code_hash: String,
    pub outpoint: String,
    pub publisher_lock_hash: String,
    pub publisher_address: String,
    pub name: String,
    pub version: String,
    pub description: String,
    pub url: String,
    pub source: String,
    pub language: String,
    pub min_csr: String,
    pub deprecated: bool,
    pub code_cell: String,
    pub data_cells: Vec<String>,
    /// Hex without `0x`.
    pub args: String,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
    pub removed: bool,
}

/// One run of a job cell (`keeper.rs` has the states).
#[derive(Debug, Clone, PartialEq)]
pub struct JobRun {
    pub id: i64,
    pub outpoint: String,
    pub code_hash: String,
    pub trigger: String,
    pub tip_shannons: u64,
    pub max_cycles: u64,
    pub tip_rate: f64,
    pub state: String,
    pub cycles: Option<u64>,
    pub result_tx: Option<String>,
    /// Only `Db::run` reads the result (`RunData`) and the logs.
    pub result_hex: Option<String>,
    pub error: Option<String>,
    pub logs: Vec<String>,
    pub submit_block: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub t: i64,
    pub state: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Settlement {
    pub job_outpoint: String,
    pub run_id: i64,
    pub tx_hash: String,
    pub tip_shannons: u64,
    pub block: u64,
    pub t: i64,
}

const RUN_COLS: &str = "id, outpoint, code_hash, trigger, tip_shannons, max_cycles, tip_rate, state, cycles, result_tx, error, submit_block";

fn run_row(r: &rusqlite::Row) -> rusqlite::Result<JobRun> {
    Ok(JobRun {
        id: r.get(0)?,
        outpoint: r.get(1)?,
        code_hash: r.get(2)?,
        trigger: r.get(3)?,
        tip_shannons: r.get::<_, i64>(4)? as u64,
        max_cycles: r.get::<_, i64>(5)? as u64,
        tip_rate: r.get(6)?,
        state: r.get(7)?,
        cycles: r.get::<_, Option<i64>>(8)?.map(|v| v as u64),
        result_tx: r.get(9)?,
        result_hex: None,
        error: r.get(10)?,
        logs: vec![],
        submit_block: r.get::<_, Option<i64>>(11)?.map(|v| v as u64),
    })
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// A discovered job cell. `state` is `discovered` (eligible) or `excluded` (with `reason`).
#[derive(Debug, Clone, PartialEq)]
pub struct JobCellRow {
    pub outpoint: String,
    pub code_hash: String,
    pub tip_shannons: u64,
    pub max_cycles: u64,
    pub trigger: String,
    pub state: String,
    pub reason: Option<String>,
}

fn job_cell_row(r: &rusqlite::Row) -> rusqlite::Result<JobCellRow> {
    Ok(JobCellRow {
        outpoint: r.get(0)?,
        code_hash: r.get(1)?,
        tip_shannons: r.get::<_, i64>(2)? as u64,
        max_cycles: r.get::<_, i64>(3)? as u64,
        trigger: r.get(4)?,
        state: r.get(5)?,
        reason: r.get(6)?,
    })
}

/// The part of the logs that is kept: at most `RUN_LOGS_MAX` bytes as stored.
fn cut_logs(logs: &[String]) -> String {
    const CUT: &str = "(more lines were not stored)";
    let mut kept: Vec<&str> = Vec::new();
    let mut size = 2 + CUT.len() + 3;
    for l in logs {
        size += serde_json::to_string(l).map_or(RUN_LOGS_MAX, |s| s.len()) + 1;
        if size > RUN_LOGS_MAX {
            kept.push(CUT);
            break;
        }
        kept.push(l);
    }
    serde_json::to_string(&kept).unwrap_or_else(|_| "[]".into())
}

/// Stores the result and logs of a run, cut to their limits. `limit_run_data` must follow.
fn put_run_data(
    c: &Connection,
    id: i64,
    service: &str,
    result: &[u8],
    result_len: u64,
    logs: &[String],
) -> rusqlite::Result<()> {
    let result = &result[..result.len().min(RUN_RESULT_MAX)];
    let logs = cut_logs(logs);
    c.execute(
        "INSERT OR REPLACE INTO run_data (run_id, service, size, result, result_len, logs)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            id,
            service.to_ascii_lowercase(),
            (RUN_DATA_ROW + result.len() + logs.len()) as i64,
            result,
            result_len as i64,
            logs
        ],
    )?;
    Ok(())
}

/// Removes the oldest results and logs above the limits: of `service`, to which data was added, and of all.
/// The runs themselves stay.
fn limit_run_data(c: &Connection, service: &str) -> rusqlite::Result<()> {
    let service = service.to_ascii_lowercase();
    for (rows, max) in [("service = ?1", SERVICE_DATA_MAX), ("?1 IS NOT NULL", TOTAL_DATA_MAX)] {
        let used: i64 = c
            .prepare_cached(&format!("SELECT COALESCE(SUM(size), 0) FROM run_data WHERE {rows}"))?
            .query_row([&service], |r| r.get(0))?;
        if used as u64 <= max {
            continue;
        }
        c.prepare_cached(&format!(
            "DELETE FROM run_data WHERE run_id IN (SELECT run_id FROM
             (SELECT run_id, SUM(size) OVER (ORDER BY run_id DESC) AS total FROM run_data WHERE {rows})
             WHERE total > ?2)"
        ))?
        .execute(params![service, max as i64])?;
    }
    Ok(())
}

/// Moves results and logs that an earlier version stored with the runs, newest first, into `run_data`, and
/// removes the results from the events. In small steps with one run in memory at a time: there can be more
/// data than memory.
fn clean_old_results(conn: &mut Connection) -> rusqlite::Result<()> {
    const STEP: i64 = 32;
    let write = rusqlite::TransactionBehavior::Immediate;
    let mut last = i64::MAX;
    loop {
        let tx = conn.transaction_with_behavior(write)?;
        let ids: Vec<i64> = tx
            .prepare(
                "SELECT id FROM job_runs WHERE id < ?1 AND (result_hex IS NOT NULL OR logs != '[]')
                 ORDER BY id DESC LIMIT ?2",
            )?
            .query_map([last, STEP], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        let Some(next) = ids.last().copied() else { break };
        last = next;
        for id in ids {
            let (service, result, len, logs): (String, Option<String>, Option<i64>, String) = tx.query_row(
                "SELECT code_hash, substr(result_hex, 1, ?2), length(result_hex), logs FROM job_runs WHERE id = ?1",
                params![id, (2 + 2 * RUN_RESULT_MAX) as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
            let result = result.unwrap_or_default();
            let bytes = hex::decode(result.trim_start_matches("0x")).unwrap_or_default();
            let logs: Vec<String> = serde_json::from_str(&logs).unwrap_or_default();
            let full = (len.unwrap_or(0).saturating_sub(2) / 2).max(0) as u64;
            put_run_data(&tx, id, &service, &bytes, full, &logs)?;
            limit_run_data(&tx, &service)?;
            tx.execute("UPDATE job_runs SET result_hex = NULL, logs = '[]' WHERE id = ?1", [id])?;
        }
        tx.commit()?;
    }
    let mut last = 0;
    loop {
        let tx = conn.transaction_with_behavior(write)?;
        let rows: Vec<i64> = tx
            .prepare(
                "SELECT rowid FROM job_events WHERE rowid > ?1 AND state = 'Completed'
                 AND instr(note, ', result 0x') > 0 ORDER BY rowid LIMIT ?2",
            )?
            .query_map([last, STEP], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        let Some(next) = rows.last().copied() else { break };
        last = next;
        for row in rows {
            tx.execute(
                "UPDATE job_events SET note = substr(note, 1, instr(note, ', result 0x') - 1) WHERE rowid = ?1",
                [row],
            )?;
        }
        tx.commit()?;
    }
    Ok(())
}

/// Moves a run to `state` with its event, and everything that depends on the state.
pub(crate) fn change_state(
    c: &Connection,
    id: i64,
    state: &str,
    note: Option<&str>,
) -> rusqlite::Result<()> {
    c.execute("UPDATE job_runs SET state = ?2 WHERE id = ?1", params![id, state])?;
    c.execute(
        "INSERT INTO job_events (run_id, t, state, note) VALUES (?1, ?2, ?3, ?4)",
        params![id, now(), state, note],
    )?;
    if !UNFINISHED.contains(&state) {
        c.execute(
            "UPDATE job_runs SET starts = starts - start_open, start_open = 0 WHERE id = ?1",
            [id],
        )?;
    }
    if FINAL.contains(&state) {
        c.execute("DELETE FROM run_settlements WHERE run_id = ?1", [id])?;
    }
    if let (Some(n), true) = (note, ["Failed", "Rejected", "Lost", "Expired"].contains(&state)) {
        c.execute("UPDATE job_runs SET error = ?2 WHERE id = ?1", params![id, n])?;
    }
    Ok(())
}

const RUNS_OF: &str =
    "SELECT id, state, ended, starts - start_open FROM job_runs WHERE outpoint = ?1 ORDER BY id";

impl Db {
    pub fn open(path: &Path) -> Result<Db, String> {
        let conn = Connection::open(path).map_err(|e| format!("cannot open database: {e}"))?;
        Db::init(conn)
    }

    #[cfg(test)]
    pub fn open_memory() -> Db {
        Db::init(Connection::open_in_memory().unwrap()).unwrap()
    }

    fn init(mut conn: Connection) -> Result<Db, String> {
        conn.busy_timeout(BUSY_TIMEOUT)
            .map_err(|e| format!("cannot open database: {e}"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS samples (
                 t INTEGER PRIMARY KEY,
                 cpu_percent REAL NOT NULL,
                 ram_free_mb INTEGER NOT NULL,
                 tip_lag INTEGER,
                 disk_free_gb INTEGER
             );
             CREATE TABLE IF NOT EXISTS services (
                 code_hash TEXT PRIMARY KEY,
                 name TEXT NOT NULL,
                 language TEXT NOT NULL,
                 status TEXT NOT NULL DEFAULT 'not_approved'
             );
             CREATE TABLE IF NOT EXISTS job_cells (
                 outpoint TEXT PRIMARY KEY,
                 code_hash TEXT NOT NULL,
                 tip_shannons INTEGER NOT NULL,
                 max_cycles INTEGER NOT NULL,
                 trigger TEXT NOT NULL,
                 state TEXT NOT NULL,
                 reason TEXT,
                 seen_block INTEGER NOT NULL
             );
             -- Earlier versions kept spent cells here without their spending transaction.
             DROP TABLE IF EXISTS watched_cells;
             CREATE TABLE IF NOT EXISTS cell_spends (
                 watch INTEGER NOT NULL,
                 outpoint TEXT NOT NULL,
                 tx_hash TEXT NOT NULL,
                 block INTEGER NOT NULL,
                 block_hash TEXT NOT NULL,
                 final INTEGER NOT NULL,
                 PRIMARY KEY (watch, outpoint)
             );
             CREATE TABLE IF NOT EXISTS job_runs (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 outpoint TEXT NOT NULL,
                 code_hash TEXT NOT NULL,
                 trigger TEXT NOT NULL,
                 tip_shannons INTEGER NOT NULL,
                 max_cycles INTEGER NOT NULL,
                 tip_rate REAL NOT NULL,
                 state TEXT NOT NULL,
                 cycles INTEGER,
                 result_tx TEXT,
                 result_hex TEXT,
                 error TEXT,
                 logs TEXT NOT NULL DEFAULT '[]',
                 submit_block INTEGER
             );
             CREATE INDEX IF NOT EXISTS job_runs_outpoint ON job_runs (outpoint);
             CREATE INDEX IF NOT EXISTS job_runs_state ON job_runs (state);
             CREATE TABLE IF NOT EXISTS job_events (
                 run_id INTEGER NOT NULL,
                 t INTEGER NOT NULL,
                 state TEXT NOT NULL,
                 note TEXT
             );
             CREATE TABLE IF NOT EXISTS settlements (
                 job_outpoint TEXT PRIMARY KEY,
                 run_id INTEGER NOT NULL,
                 tx_hash TEXT NOT NULL,
                 tip_shannons INTEGER NOT NULL,
                 block INTEGER NOT NULL,
                 t INTEGER NOT NULL
             );",
        )
        .map_err(|e| format!("cannot initialise database: {e}"))?;
        // Added in A3c; older databases get the column here.
        let has_outpoint = conn
            .prepare("SELECT outpoint FROM services LIMIT 0")
            .is_ok();
        if !has_outpoint {
            conn.execute_batch("ALTER TABLE services ADD COLUMN outpoint TEXT")
                .map_err(|e| format!("cannot migrate database: {e}"))?;
        }
        let has_disk = conn
            .prepare("SELECT disk_free_gb FROM samples LIMIT 0")
            .is_ok();
        if !has_disk {
            conn.execute_batch("ALTER TABLE samples ADD COLUMN disk_free_gb INTEGER")
                .map_err(|e| format!("cannot migrate database: {e}"))?;
        }
        // `starts` counts the starts that did not end in this process; `start_open` = one is active now.
        for col in ["starts", "start_open"] {
            if conn
                .prepare(&format!("SELECT {col} FROM job_runs LIMIT 0"))
                .is_err()
            {
                conn.execute_batch(&format!(
                    "ALTER TABLE job_runs ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0"
                ))
                .map_err(|e| format!("cannot migrate database: {e}"))?;
            }
        }
        // `ended` = the job cell is not tried again. `failed_block` = the block at which the run failed, if
        // it counts for `failing_services`.
        for (col, kind) in [("ended", "INTEGER NOT NULL DEFAULT 0"), ("failed_block", "INTEGER")] {
            if conn
                .prepare(&format!("SELECT {col} FROM job_runs LIMIT 0"))
                .is_err()
            {
                conn.execute_batch(&format!("ALTER TABLE job_runs ADD COLUMN {col} {kind}"))
                    .map_err(|e| format!("cannot migrate database: {e}"))?;
            }
        }
        // The refund locks were in `settings` before, without a limit.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS refund_locks (
                 lock_hash TEXT PRIMARY KEY,
                 script TEXT NOT NULL,
                 t INTEGER NOT NULL
             );
             DELETE FROM settings WHERE key LIKE 'refund!_lock:%' ESCAPE '!';",
        )
        .map_err(|e| format!("cannot initialise database: {e}"))?;
        if conn.prepare("SELECT live FROM refund_locks LIMIT 0").is_err() {
            conn.execute_batch("ALTER TABLE refund_locks ADD COLUMN live INTEGER NOT NULL DEFAULT 0")
                .map_err(|e| format!("cannot migrate database: {e}"))?;
        }
        // Added with the service catalog.
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS catalog (
                 type_id TEXT PRIMARY KEY,
                 service_id TEXT NOT NULL,
                 code_hash TEXT NOT NULL,
                 outpoint TEXT NOT NULL,
                 publisher_lock_hash TEXT NOT NULL,
                 publisher_address TEXT NOT NULL,
                 name TEXT NOT NULL,
                 version TEXT NOT NULL,
                 description TEXT NOT NULL,
                 url TEXT NOT NULL,
                 source TEXT NOT NULL,
                 language TEXT NOT NULL,
                 min_csr TEXT NOT NULL,
                 deprecated INTEGER NOT NULL,
                 code_cell TEXT NOT NULL,
                 data_cells TEXT NOT NULL,
                 args TEXT NOT NULL,
                 first_seen_ms INTEGER NOT NULL,
                 last_seen_ms INTEGER NOT NULL,
                 removed INTEGER NOT NULL DEFAULT 0
             );",
        )
        .map_err(|e| format!("cannot initialise database: {e}"))?;
        for col in [
            "service_id",
            "data_cells",
            "args",
            "manifest_type_id",
            "manifest_outpoint",
        ] {
            if conn
                .prepare(&format!("SELECT {col} FROM services LIMIT 0"))
                .is_err()
            {
                conn.execute_batch(&format!("ALTER TABLE services ADD COLUMN {col} TEXT"))
                    .map_err(|e| format!("cannot migrate database: {e}"))?;
            }
        }
        conn.execute_batch("UPDATE services SET service_id = code_hash WHERE service_id IS NULL")
            .map_err(|e| format!("cannot migrate database: {e}"))?;
        // Results, logs and saved settlements have their own tables; the first index answers `runs_of` alone.
        conn.execute_batch(
            "CREATE INDEX IF NOT EXISTS job_runs_attempts
                 ON job_runs (outpoint, state, ended, starts, start_open);
             CREATE INDEX IF NOT EXISTS job_events_run ON job_events (run_id, t);
             CREATE TABLE IF NOT EXISTS run_data (
                 run_id INTEGER PRIMARY KEY,
                 service TEXT NOT NULL,
                 size INTEGER NOT NULL,
                 result BLOB NOT NULL,
                 result_len INTEGER NOT NULL,
                 logs TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS run_data_size ON run_data (service, run_id, size);
             CREATE INDEX IF NOT EXISTS run_data_age ON run_data (run_id, size);
             CREATE TABLE IF NOT EXISTS run_settlements (
                 run_id INTEGER PRIMARY KEY,
                 parent_tx TEXT,
                 skeleton BLOB,
                 skeleton_len INTEGER NOT NULL DEFAULT 0,
                 rebuilds INTEGER NOT NULL DEFAULT 0,
                 step TEXT NOT NULL DEFAULT 'sent',
                 since INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS wallet_journal (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 tx_hash TEXT NOT NULL UNIQUE,
                 kind TEXT NOT NULL,
                 job TEXT,
                 amount INTEGER,
                 inputs TEXT NOT NULL,
                 raw BLOB,
                 state TEXT NOT NULL,
                 note TEXT,
                 replaced_by TEXT,
                 sent_block INTEGER NOT NULL,
                 block INTEGER,
                 block_hash TEXT,
                 ended_block INTEGER,
                 t INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS wallet_journal_state ON wallet_journal (state);
             CREATE TABLE IF NOT EXISTS wallet_reserved (
                 outpoint TEXT PRIMARY KEY,
                 tx_hash TEXT NOT NULL
             );",
        )
        .map_err(|e| format!("cannot initialise database: {e}"))?;
        // Before anything loads them.
        clean_old_results(&mut conn).map_err(|e| format!("cannot clean up old run results: {e}"))?;
        crate::journal::import_markers(&mut conn)
            .map_err(|e| format!("cannot migrate database: {e}"))?;
        Ok(Db {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    /// Registers a service; an already known code hash keeps its status.
    pub fn add_service(&self, code_hash: &str, name: &str, language: &str) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO services (code_hash, name, language, service_id) VALUES (?1, ?2, ?3, ?1)
             ON CONFLICT(code_hash) DO UPDATE SET name = ?2, language = ?3",
            params![code_hash, name, language],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Records the code cell of an on-chain service.
    pub fn set_service_outpoint(&self, code_hash: &str, outpoint: &str) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE services SET outpoint = ?2 WHERE code_hash = ?1",
            params![code_hash, outpoint],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Stores the manifest fields of a service (data cells, args and the manifest it came from).
    pub fn set_service_manifest(
        &self,
        key: &str,
        data_cells: &[String],
        args: &str,
        type_id: &str,
        manifest_outpoint: &str,
    ) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE services SET service_id = ?1, data_cells = ?2, args = ?3, manifest_type_id = ?4,
             manifest_outpoint = ?5 WHERE code_hash = ?1",
            params![
                key,
                serde_json::to_string(data_cells).unwrap_or_else(|_| "[]".into()),
                args,
                type_id,
                manifest_outpoint
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn services(&self) -> Result<Vec<ServiceRow>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(
                "SELECT code_hash, name, language, status, outpoint, service_id, data_cells, args,
                 manifest_type_id, manifest_outpoint FROM services ORDER BY name, code_hash",
            )
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok(ServiceRow {
                    code_hash: r.get(0)?,
                    name: r.get(1)?,
                    language: r.get(2)?,
                    status: r.get(3)?,
                    outpoint: r.get(4)?,
                    service_id: r.get(5)?,
                    data_cells: r
                        .get::<_, Option<String>>(6)?
                        .and_then(|d| serde_json::from_str(&d).ok())
                        .unwrap_or_default(),
                    args: r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                    manifest_type_id: r.get(8)?,
                    manifest_outpoint: r.get(9)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    pub fn service(&self, code_hash: &str) -> Result<Option<ServiceRow>, String> {
        Ok(self
            .services()?
            .into_iter()
            .find(|s| s.code_hash == code_hash || s.id() == code_hash))
    }

    /// Sets the status of a known service; false if the code hash is unknown.
    pub fn set_service_status(&self, code_hash: &str, status: &str) -> Result<bool, String> {
        let c = self.conn.lock().unwrap();
        let n = c
            .execute(
                "UPDATE services SET status = ?2 WHERE code_hash = ?1",
                params![code_hash, status],
            )
            .map_err(|e| e.to_string())?;
        Ok(n > 0)
    }

    /// Open job cells per service ID (`code_hash` column of `job_cells`) and the sum of their tips, from the
    /// last discovery.
    pub fn open_by_service(&self) -> Result<std::collections::HashMap<String, (u64, u64)>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT code_hash, COUNT(*), SUM(tip_shannons) FROM job_cells GROUP BY code_hash")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?.to_ascii_lowercase(),
                    (r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64),
                ))
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Inserts or updates a catalog entry (keeps `first_seen_ms`), clearing `removed`.
    pub fn upsert_catalog(&self, r: &CatalogRow) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO catalog (type_id, service_id, code_hash, outpoint, publisher_lock_hash,
                 publisher_address, name, version, description, url, source, language, min_csr, deprecated,
                 code_cell, data_cells, args, first_seen_ms, last_seen_ms, removed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, 0)
             ON CONFLICT(type_id) DO UPDATE SET service_id = ?2, code_hash = ?3, outpoint = ?4,
                 publisher_lock_hash = ?5, publisher_address = ?6, name = ?7, version = ?8, description = ?9,
                 url = ?10, source = ?11, language = ?12, min_csr = ?13, deprecated = ?14, code_cell = ?15,
                 data_cells = ?16, args = ?17, last_seen_ms = ?19, removed = 0",
            params![
                r.type_id,
                r.service_id,
                r.code_hash,
                r.outpoint,
                r.publisher_lock_hash,
                r.publisher_address,
                r.name,
                r.version,
                r.description,
                r.url,
                r.source,
                r.language,
                r.min_csr,
                r.deprecated as i64,
                r.code_cell,
                serde_json::to_string(&r.data_cells).unwrap_or_else(|_| "[]".into()),
                r.args,
                r.first_seen_ms,
                r.last_seen_ms
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Marks every entry whose Type ID is not in `live` as removed.
    pub fn mark_catalog_removed(&self, live: &[String]) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT type_id FROM catalog WHERE removed = 0")
            .map_err(|e| e.to_string())?;
        let ids: Vec<String> = st
            .query_map([], |r| r.get(0))
            .map_err(|e| e.to_string())?
            .collect::<Result<_, _>>()
            .map_err(|e| e.to_string())?;
        let live: std::collections::HashSet<&String> = live.iter().collect();
        for id in ids.iter().filter(|i| !live.contains(i)) {
            c.execute("UPDATE catalog SET removed = 1 WHERE type_id = ?1", params![id])
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// The newest live entry among `ids` (last id first): `(name, type_id)`. One small query per id.
    pub fn catalog_newest_live(&self, ids: &[String]) -> Result<Option<(String, String)>, String> {
        let c = self.conn.lock().unwrap();
        for id in ids.iter().rev().take(64) {
            let r = c.query_row(
                "SELECT name, type_id FROM catalog WHERE type_id = ?1 AND removed = 0",
                params![id],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            );
            match r {
                Ok(v) => return Ok(Some(v)),
                Err(rusqlite::Error::QueryReturnedNoRows) => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(None)
    }

    /// `type_id -> first_seen_ms` of every entry (only these two columns).
    pub fn catalog_first_seen(&self) -> Result<std::collections::HashMap<String, i64>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT type_id, first_seen_ms FROM catalog")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Deletes removed entries last seen before `before_ms`, then the oldest removed entries beyond `max_rows`.
    pub fn prune_catalog(&self, before_ms: i64, max_rows: usize) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "DELETE FROM catalog WHERE removed = 1 AND last_seen_ms < ?1",
            params![before_ms],
        )
        .map_err(|e| e.to_string())?;
        c.execute(
            "DELETE FROM catalog WHERE removed = 1 AND type_id NOT IN
               (SELECT type_id FROM catalog ORDER BY removed ASC, last_seen_ms DESC LIMIT ?1)",
            params![max_rows as i64],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// All catalog entries, removed ones included.
    pub fn catalog(&self) -> Result<Vec<CatalogRow>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(
                "SELECT type_id, service_id, code_hash, outpoint, publisher_lock_hash, publisher_address, name,
                 version, description, url, source, language, min_csr, deprecated, code_cell, data_cells, args,
                 first_seen_ms, last_seen_ms, removed FROM catalog ORDER BY name, type_id",
            )
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok(CatalogRow {
                    type_id: r.get(0)?,
                    service_id: r.get(1)?,
                    code_hash: r.get(2)?,
                    outpoint: r.get(3)?,
                    publisher_lock_hash: r.get(4)?,
                    publisher_address: r.get(5)?,
                    name: r.get(6)?,
                    version: r.get(7)?,
                    description: r.get(8)?,
                    url: r.get(9)?,
                    source: r.get(10)?,
                    language: r.get(11)?,
                    min_csr: r.get(12)?,
                    deprecated: r.get::<_, i64>(13)? != 0,
                    code_cell: r.get(14)?,
                    data_cells: serde_json::from_str(&r.get::<_, String>(15)?).unwrap_or_default(),
                    args: r.get(16)?,
                    first_seen_ms: r.get(17)?,
                    last_seen_ms: r.get(18)?,
                    removed: r.get::<_, i64>(19)? != 0,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Replaces the set of discovered job cells by the live cells seen at `block`.
    pub fn replace_job_cells(&self, rows: &[JobCellRow], block: u64) -> Result<(), String> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction().map_err(|e| e.to_string())?;
        tx.execute("DELETE FROM job_cells", [])
            .map_err(|e| e.to_string())?;
        for r in rows {
            tx.execute(
                "INSERT INTO job_cells (outpoint, code_hash, tip_shannons, max_cycles, trigger, state, reason, seen_block)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    r.outpoint,
                    r.code_hash,
                    r.tip_shannons as i64,
                    r.max_cycles as i64,
                    r.trigger,
                    r.state,
                    r.reason,
                    block as i64
                ],
            )
            .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())
    }

    /// The stored spends of watched cells (or of one), by `0x<tx hash>:<index>`.
    fn spends(
        &self,
        watch: Watch,
        outpoint: Option<&str>,
    ) -> Result<std::collections::HashMap<String, Spend>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(
                "SELECT outpoint, tx_hash, block, block_hash, final FROM cell_spends
                 WHERE watch = ?1 AND (?2 IS NULL OR outpoint = ?2)",
            )
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map(params![watch as i64, outpoint], |r| {
                let spend = Spend {
                    tx_hash: r.get(1)?,
                    block: r.get::<_, i64>(2)? as u64,
                    block_hash: r.get(3)?,
                    is_final: r.get(4)?,
                };
                Ok((r.get::<_, String>(0)?, spend))
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// The stored spend of a watched cell.
    pub fn spend(&self, watch: Watch, outpoint: &str) -> Result<Option<Spend>, String> {
        Ok(self.spends(watch, Some(outpoint))?.remove(outpoint))
    }

    /// Stores how a watched cell was spent; `None` if it was not.
    pub fn set_spend(&self, watch: Watch, outpoint: &str, spend: Option<&Spend>) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        match spend {
            Some(s) => c.execute(
                "INSERT OR REPLACE INTO cell_spends (watch, outpoint, tx_hash, block, block_hash, final)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![watch as i64, outpoint, s.tx_hash, s.block as i64, s.block_hash, s.is_final],
            ),
            None => c.execute(
                "DELETE FROM cell_spends WHERE watch = ?1 AND outpoint = ?2",
                params![watch as i64, outpoint],
            ),
        }
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    /// The cells watched by jobs whose spend is final, as raw out points.
    pub fn watched_dead(&self) -> Result<std::collections::HashSet<[u8; 36]>, String> {
        let spends = self.spends(Watch::Job, None)?.into_iter().filter(|(_, s)| s.is_final);
        Ok(spends.filter_map(|(k, _)| crate::jobs::outpoint_bytes(&k)).collect())
    }

    /// Removes the spends of cells that are not in `keep` and were spent before `before_block`.
    pub fn forget_spends(
        &self,
        watch: Watch,
        keep: &std::collections::HashSet<String>,
        before_block: u64,
    ) -> Result<(), String> {
        for (k, s) in self.spends(watch, None)? {
            if !keep.contains(&k) && s.block < before_block {
                self.set_spend(watch, &k, None)?;
            }
        }
        Ok(())
    }

    #[allow(dead_code)] // read by the jobs API
    pub fn job_cells(&self) -> Result<Vec<JobCellRow>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(
                "SELECT outpoint, code_hash, tip_shannons, max_cycles, trigger, state, reason FROM job_cells ORDER BY outpoint",
            )
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], job_cell_row)
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// The excluded job cells of the approved services (best tips first, at most `limit`).
    pub fn job_cells_not_run(&self, limit: u32) -> Result<Vec<JobCellRow>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(
                "SELECT outpoint, code_hash, tip_shannons, max_cycles, trigger, state, reason FROM job_cells
                 WHERE reason IS NOT NULL AND reason != 'not_allowlisted'
                 ORDER BY tip_shannons DESC, outpoint LIMIT ?1",
            )
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([limit], job_cell_row)
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Creates a run in `state`; returns its id.
    pub fn add_run(&self, r: &JobRun) -> Result<i64, String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO job_runs (outpoint, code_hash, trigger, tip_shannons, max_cycles, tip_rate, state)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                r.outpoint,
                r.code_hash,
                r.trigger,
                r.tip_shannons as i64,
                r.max_cycles as i64,
                r.tip_rate,
                r.state
            ],
        )
        .map_err(|e| e.to_string())?;
        let id = c.last_insert_rowid();
        c.execute(
            "INSERT INTO job_events (run_id, t, state, note) VALUES (?1, ?2, ?3, NULL)",
            params![id, now(), r.state],
        )
        .map_err(|e| e.to_string())?;
        Ok(id)
    }

    /// Moves a run to `state` and records the transition in its timeline.
    pub fn set_run_state(&self, id: i64, state: &str, note: Option<&str>) -> Result<(), String> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction().map_err(|e| e.to_string())?;
        change_state(&tx, id, state, note).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    /// Stores the outcome of the VM run: the cycles, and the result and logs within their limits.
    pub fn set_run_result(
        &self,
        id: i64,
        cycles: u64,
        result: &[u8],
        logs: &[String],
    ) -> Result<(), String> {
        let store = |tx: &Connection| -> rusqlite::Result<()> {
            tx.execute(
                "UPDATE job_runs SET cycles = ?2 WHERE id = ?1",
                params![id, cycles as i64],
            )?;
            let service: String =
                tx.query_row("SELECT code_hash FROM job_runs WHERE id = ?1", [id], |r| r.get(0))?;
            put_run_data(tx, id, &service, result, result.len() as u64, logs)?;
            limit_run_data(tx, &service)
        };
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction().map_err(|e| e.to_string())?;
        store(&tx).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    /// The stored result and logs of a run; `None` if there are none or they were removed.
    pub fn run_data(&self, id: i64) -> Result<Option<RunData>, String> {
        use rusqlite::OptionalExtension;
        self.conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT result, result_len, logs FROM run_data WHERE run_id = ?1",
                [id],
                |r| {
                    Ok(RunData {
                        result: r.get(0)?,
                        result_len: r.get::<_, i64>(1)? as u64,
                        logs: serde_json::from_str(&r.get::<_, String>(2)?).unwrap_or_default(),
                    })
                },
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    /// Saves what is needed to build the settlement of a run again. Above `SKELETONS_MAX` the skeletons of the
    /// oldest runs are removed.
    pub fn save_settlement(&self, id: i64, skeleton: Option<&[u8]>) -> Result<(), String> {
        let store = |tx: &Connection| -> rusqlite::Result<()> {
            tx.execute(
                "INSERT OR REPLACE INTO run_settlements (run_id, skeleton, skeleton_len) VALUES (?1, ?2, ?3)",
                params![id, skeleton, skeleton.map_or(0, |s| s.len()) as i64],
            )?;
            tx.execute(
                "UPDATE run_settlements SET skeleton = NULL WHERE run_id IN (SELECT run_id FROM
                 (SELECT run_id, SUM(skeleton_len) OVER (ORDER BY run_id DESC) AS total
                  FROM run_settlements WHERE skeleton IS NOT NULL) WHERE total > ?1)",
                [SKELETONS_MAX as i64],
            )?;
            Ok(())
        };
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction().map_err(|e| e.to_string())?;
        store(&tx).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    /// `None` for runs of earlier versions.
    pub fn saved_settlement(&self, id: i64) -> Result<Option<SavedSettlement>, String> {
        use rusqlite::OptionalExtension;
        self.conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT parent_tx, skeleton IS NULL AND skeleton_len > 0, rebuilds, step, since
                 FROM run_settlements WHERE run_id = ?1",
                [id],
                |r| {
                    Ok(SavedSettlement {
                        parent_tx: r.get(0)?,
                        removed: r.get(1)?,
                        rebuilds: r.get(2)?,
                        step: match r.get::<_, String>(3)?.as_str() {
                            "rebuild" => Step::Rebuild,
                            "spent" => Step::Spent,
                            _ => Step::Sent,
                        },
                        since: r.get::<_, i64>(4)? as u64,
                    })
                },
            )
            .optional()
            .map_err(|e| e.to_string())
    }

    /// The saved skeleton of a run; `None` when its service made none.
    pub fn skeleton(&self, id: i64) -> Result<Option<Vec<u8>>, String> {
        use rusqlite::OptionalExtension;
        self.conn
            .lock()
            .unwrap()
            .query_row("SELECT skeleton FROM run_settlements WHERE run_id = ?1", [id], |r| r.get(0))
            .optional()
            .map(Option::flatten)
            .map_err(|e| e.to_string())
    }

    /// Sets the step of a run in state `Submitting` (its state becomes that if it is not) and records why.
    /// `counted` = the settlement is built again, which counts towards the limit.
    pub fn set_step(
        &self,
        id: i64,
        step: Step,
        block: u64,
        counted: bool,
        note: &str,
    ) -> Result<(), String> {
        let store = |tx: &Connection| -> rusqlite::Result<()> {
            tx.execute("INSERT OR IGNORE INTO run_settlements (run_id) VALUES (?1)", [id])?;
            tx.execute(
                "UPDATE run_settlements SET step = ?2, since = ?3, rebuilds = rebuilds + ?4 WHERE run_id = ?1",
                params![id, step.as_str(), block as i64, counted],
            )?;
            change_state(tx, id, "Submitting", Some(note))
        };
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction().map_err(|e| e.to_string())?;
        store(&tx).map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    /// Whether a batch is active: a run that is running, or a settlement that was submitted at or after block
    /// `from` and is not committed. A settlement whose job cell may be spent by others does not count.
    pub fn batch_active(&self, from: u64) -> Result<bool, String> {
        self.conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM job_runs j LEFT JOIN run_settlements s ON s.run_id = j.id
                 WHERE j.state IN ('Running', 'Completed') OR (j.state = 'Submitting'
                 AND COALESCE(s.step, 'sent') != 'spent' AND COALESCE(j.submit_block, ?1) >= ?1))",
                [from as i64],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())
    }

    /// The earlier runs of a job cell. The index `job_runs_attempts` alone answers this.
    pub fn runs_of(&self, outpoint: &str) -> Result<Vec<RunRef>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c.prepare_cached(RUNS_OF).map_err(|e| e.to_string())?;
        let rows = st
            .query_map([outpoint], |r| {
                Ok(RunRef {
                    id: r.get(0)?,
                    state: r.get(1)?,
                    ended: r.get(2)?,
                    interrupted: r.get(3)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// A page of runs, newest first: those with an ID below `before` in one of `states` (empty = all).
    pub fn runs_page(
        &self,
        states: &[&str],
        before: Option<i64>,
        limit: u32,
    ) -> Result<Vec<JobRun>, String> {
        let filter = match states.len() {
            0 => String::new(),
            n => format!("AND state IN ({})", vec!["?"; n].join(", ")),
        };
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(&format!(
                "SELECT {RUN_COLS} FROM job_runs WHERE id < ? {filter} ORDER BY id DESC LIMIT {limit}"
            ))
            .map_err(|e| e.to_string())?;
        let before = before.unwrap_or(i64::MAX);
        let mut args: Vec<&dyn rusqlite::ToSql> = vec![&before];
        args.extend(states.iter().map(|s| s as &dyn rusqlite::ToSql));
        let rows = st.query_map(&args[..], run_row).map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// The number of runs by state.
    pub fn run_counts(&self) -> Result<std::collections::BTreeMap<String, u64>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT state, COUNT(*) FROM job_runs GROUP BY state")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// All runs, newest first.
    #[cfg(test)]
    pub fn runs(&self) -> Result<Vec<JobRun>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(&format!("SELECT {RUN_COLS} FROM job_runs ORDER BY id DESC"))
            .map_err(|e| e.to_string())?;
        let rows = st.query_map([], run_row).map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Runs in any of `states`, oldest first.
    pub fn runs_in(&self, states: &[&str]) -> Result<Vec<JobRun>, String> {
        if states.is_empty() {
            return Ok(Vec::new());
        }
        let marks = vec!["?"; states.len()].join(", ");
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(&format!(
                "SELECT {RUN_COLS} FROM job_runs WHERE state IN ({marks}) ORDER BY id ASC"
            ))
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map(rusqlite::params_from_iter(states.iter()), run_row)
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Moves the runs of an interrupted batch (`Scheduled`, `Running`, `Completed`) to `Failed`.
    pub fn abort_batch(&self, note: &str) -> Result<usize, String> {
        let runs = self.runs_in(&["Scheduled", "Running", "Completed"])?;
        for r in &runs {
            self.set_run_state(r.id, "Failed", Some(note))?;
        }
        Ok(runs.len())
    }

    /// Deletes finished runs (and their events) last touched before `now - keep_seconds` whose
    /// job cell is no longer listed. Settlements stay.
    pub fn prune_runs(&self, now: i64, keep_seconds: i64) -> Result<usize, String> {
        let c = self.conn.lock().unwrap();
        let old = "SELECT id FROM job_runs
             WHERE state IN ('Settled', 'Lost', 'Rejected', 'Failed', 'Expired')
               AND outpoint NOT IN (SELECT outpoint FROM job_cells)
               AND COALESCE((SELECT MAX(t) FROM job_events WHERE run_id = job_runs.id), 0) < ?1";
        let cutoff = now.saturating_sub(keep_seconds);
        c.execute(
            &format!("DELETE FROM job_events WHERE run_id IN ({old})"),
            params![cutoff],
        )
        .map_err(|e| e.to_string())?;
        let n = c
            .execute(&format!("DELETE FROM job_runs WHERE id IN ({old})"), params![cutoff])
            .map_err(|e| e.to_string())?;
        c.execute("DELETE FROM run_data WHERE run_id NOT IN (SELECT id FROM job_runs)", [])
            .map_err(|e| e.to_string())?;
        Ok(n)
    }

    /// Which attempt this run is for its job cell (1 = first); `None` when it does not exist.
    pub fn attempt_of(&self, id: i64) -> Result<Option<u32>, String> {
        let c = self.conn.lock().unwrap();
        c.query_row(
            "SELECT COUNT(*) FROM job_runs
             WHERE outpoint = (SELECT outpoint FROM job_runs WHERE id = ?1) AND id <= ?1",
            [id],
            |r| r.get::<_, u32>(0),
        )
        .map(|n| Some(n).filter(|n| *n > 0))
        .map_err(|e| e.to_string())
    }

    pub fn run(&self, id: i64) -> Result<Option<JobRun>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(&format!("SELECT {RUN_COLS} FROM job_runs WHERE id = ?1"))
            .map_err(|e| e.to_string())?;
        let mut rows = st.query_map([id], run_row).map_err(|e| e.to_string())?;
        let run = rows.next().transpose().map_err(|e| e.to_string())?;
        drop(rows);
        drop(st);
        drop(c);
        let (Some(mut run), data) = (run, self.run_data(id)?) else {
            return Ok(None);
        };
        if let Some(d) = data {
            run.result_hex = Some(format!("0x{}", hex::encode(d.result)));
            run.logs = d.logs;
        }
        Ok(Some(run))
    }

    pub fn events(&self, id: i64) -> Result<Vec<Event>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT t, state, note FROM job_events WHERE run_id = ?1 ORDER BY rowid")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([id], |r| {
                Ok(Event {
                    t: r.get(0)?,
                    state: r.get(1)?,
                    note: r.get(2)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// Records that a run failed at `block`; with `ended` its job cell is not tried again.
    pub fn record_failure(&self, id: i64, block: u64, ended: bool) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE job_runs SET failed_block = ?2, ended = ?3 WHERE id = ?1",
            params![id, block as i64, ended],
        )
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    /// Ends the job cell of a run that was not started: it is not tried again, but no failed run is counted.
    pub fn end_job(&self, id: i64) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute("UPDATE job_runs SET ended = 1 WHERE id = ?1", params![id])
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// The job cells that are not tried again after a permanent error.
    #[cfg(test)]
    pub fn ended_jobs(&self) -> Result<std::collections::HashSet<String>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT DISTINCT outpoint FROM job_runs WHERE ended = 1")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// The services (lowercase IDs) that are skipped at block `tip`: `MAX_FAILED_RUNS` of their runs failed
    /// within `FAILED_RUNS_WINDOW` blocks, and the last of these fewer than that many blocks ago.
    pub fn failing_services(&self, tip: u64) -> Result<std::collections::HashSet<String>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(
                "SELECT code_hash, failed_block FROM job_runs WHERE failed_block > ?1
                 ORDER BY failed_block",
            )
            .map_err(|e| e.to_string())?;
        let from = tip.saturating_sub(2 * FAILED_RUNS_WINDOW) as i64;
        let rows = st
            .query_map([from], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64)))
            .map_err(|e| e.to_string())?;
        let mut blocks = std::collections::HashMap::<String, Vec<u64>>::new();
        for row in rows {
            let (service, block) = row.map_err(|e| e.to_string())?;
            blocks.entry(service.to_ascii_lowercase()).or_default().push(block);
        }
        blocks.retain(|_, b| {
            b.windows(MAX_FAILED_RUNS).any(|w| {
                let last = w[MAX_FAILED_RUNS - 1];
                last - w[0] < FAILED_RUNS_WINDOW && tip < last.saturating_add(FAILED_RUNS_WINDOW)
            })
        });
        Ok(blocks.into_keys().collect())
    }

    /// The stored script (hex) of a refund lock hash, unless it is too old.
    pub fn refund_lock(&self, lock_hash: &str, now: i64) -> Result<Option<String>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT script FROM refund_locks WHERE lock_hash = ?1 AND t > ?2")
            .map_err(|e| e.to_string())?;
        let mut rows = st
            .query_map(params![lock_hash, now - REFUND_LOCK_SECONDS], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        rows.next().transpose().map_err(|e| e.to_string())
    }

    /// Stores a refund lock and removes the oldest unprotected ones above the limit. The lock of a job that
    /// is runnable now (`protect_refund_locks`) is never removed to make room.
    pub fn put_refund_lock(&self, lock_hash: &str, script: &str, now: i64) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT INTO refund_locks (lock_hash, script, t) VALUES (?1, ?2, ?3)
             ON CONFLICT(lock_hash) DO UPDATE SET script = ?2, t = ?3",
            params![lock_hash, script, now],
        )
        .and_then(|_| {
            c.execute(
                "DELETE FROM refund_locks WHERE live = 0 AND (t <= ?1 OR lock_hash NOT IN
                 (SELECT lock_hash FROM refund_locks WHERE live = 0 ORDER BY t DESC, rowid DESC LIMIT ?2))",
                params![now - REFUND_LOCK_SECONDS, MAX_REFUND_LOCKS],
            )
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
    }

    /// Marks the stored locks of the jobs that are runnable at this block (and only those) as protected from
    /// eviction, and refreshes them. Their number is bounded by the job selection.
    pub fn protect_refund_locks(&self, lock_hashes: &[String], now: i64) -> Result<(), String> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction().map_err(|e| e.to_string())?;
        tx.execute("UPDATE refund_locks SET live = 0 WHERE live <> 0", []).map_err(|e| e.to_string())?;
        for h in lock_hashes {
            tx.execute("UPDATE refund_locks SET live = 1, t = ?2 WHERE lock_hash = ?1", params![h, now])
                .map_err(|e| e.to_string())?;
        }
        tx.commit().map_err(|e| e.to_string())
    }

    /// Counts a start of a run. Stored before the work begins, so it stays if the runner ends during it.
    pub fn start_run(&self, id: i64) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE job_runs SET starts = starts + 1 - start_open, start_open = 1 WHERE id = ?1",
            params![id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// The work of `start_run` has ended, so the start does not count as interrupted.
    pub fn end_run_start(&self, id: i64) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE job_runs SET starts = starts - start_open, start_open = 0 WHERE id = ?1",
            params![id],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// At a requested shutdown: the active starts do not count as interrupted.
    pub fn end_all_run_starts(&self) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE job_runs SET starts = starts - start_open, start_open = 0 WHERE start_open = 1",
            [],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// How many starts of the job cell's runs were interrupted.
    pub fn interrupted_starts(&self, outpoint: &str) -> Result<u32, String> {
        let c = self.conn.lock().unwrap();
        c.query_row(
            "SELECT COALESCE(SUM(starts - start_open), 0) FROM job_runs WHERE outpoint = ?1",
            [outpoint],
            |r| r.get(0),
        )
        .map_err(|e| e.to_string())
    }

    /// On restart, runs that were interrupted go back to `Queued`. After `MAX_INTERRUPTED_STARTS` interrupted
    /// starts of a job cell its run becomes `Failed` instead. Returns the number of queued runs.
    pub fn requeue_interrupted(&self) -> Result<usize, String> {
        // Starts still open here belong to the process that ended: they stay counted.
        self.conn
            .lock()
            .unwrap()
            .execute("UPDATE job_runs SET start_open = 0 WHERE start_open = 1", [])
            .map_err(|e| e.to_string())?;
        let mut queued = 0;
        for r in self.runs_in(&["Running", "Scheduled", "Paused", "Completed"])? {
            let n = self.interrupted_starts(&r.outpoint)?;
            if n >= MAX_INTERRUPTED_STARTS {
                let why = format!("the runner ended {n} times during this job; it is not tried again");
                tracing::warn!("job {}: {why}", r.outpoint);
                self.set_run_state(r.id, "Failed", Some(&why))?;
            } else {
                self.set_run_state(r.id, "Queued", Some("restart"))?;
                queued += 1;
            }
        }
        Ok(queued)
    }

    /// Records a settlement verified on chain and marks the run `Settled`.
    pub fn settle(&self, s: &Settlement) -> Result<(), String> {
        {
            let c = self.conn.lock().unwrap();
            c.execute(
                "INSERT OR IGNORE INTO settlements (job_outpoint, run_id, tx_hash, tip_shannons, block, t)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    s.job_outpoint,
                    s.run_id,
                    s.tx_hash,
                    s.tip_shannons as i64,
                    s.block as i64,
                    s.t
                ],
            )
            .map_err(|e| e.to_string())?;
        }
        self.set_run_state(s.run_id, "Settled", Some(&format!("block {}", s.block)))
    }

    /// Settlements, newest first.
    pub fn settlements(&self) -> Result<Vec<Settlement>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT job_outpoint, run_id, tx_hash, tip_shannons, block, t FROM settlements ORDER BY block DESC, t DESC")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok(Settlement {
                    job_outpoint: r.get(0)?,
                    run_id: r.get(1)?,
                    tx_hash: r.get(2)?,
                    tip_shannons: r.get::<_, i64>(3)? as u64,
                    block: r.get::<_, i64>(4)? as u64,
                    t: r.get(5)?,
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT value FROM settings WHERE key = ?1")
            .map_err(|e| e.to_string())?;
        let mut rows = st
            .query_map([key], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        rows.next().transpose().map_err(|e| e.to_string())
    }

    pub fn put_setting(&self, key: &str, value: &str) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)",
            params![key, value],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Stores a sample and drops everything older than 24 h.
    pub fn add_sample(&self, s: &Sample) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT OR REPLACE INTO samples (t, cpu_percent, ram_free_mb, tip_lag, disk_free_gb) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![s.t, s.cpu_percent, s.ram_free_mb as i64, s.tip_lag.map(|v| v as i64), s.disk_free_gb.map(|v| v as i64)],
        )
        .map_err(|e| e.to_string())?;
        c.execute(
            "DELETE FROM samples WHERE t < ?1",
            params![s.t - KEEP_SECONDS],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Per `job_runs.code_hash`: number of settlements and the sum of their tips.
    pub fn service_totals(&self) -> Result<std::collections::HashMap<String, (u64, u64)>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(
                "SELECT j.code_hash, COUNT(*), COALESCE(SUM(s.tip_shannons), 0)
                 FROM settlements s JOIN job_runs j ON j.id = s.run_id GROUP BY j.code_hash",
            )
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    (r.get::<_, i64>(1)? as u64, r.get::<_, i64>(2)? as u64),
                ))
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    pub fn samples_since(&self, since: i64) -> Result<Vec<Sample>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(
                "SELECT t, cpu_percent, ram_free_mb, tip_lag, disk_free_gb FROM samples WHERE t >= ?1 ORDER BY t",
            )
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map(params![since], |r| {
                Ok(Sample {
                    t: r.get(0)?,
                    cpu_percent: r.get(1)?,
                    ram_free_mb: r.get::<_, i64>(2)? as u64,
                    tip_lag: r.get::<_, Option<i64>>(3)?.map(|v| v as u64),
                    disk_free_gb: r.get::<_, Option<i64>>(4)?.map(|v| v as u64),
                })
            })
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }
}

#[cfg(test)]
#[path = "../../acceptance/aiworker-csr-runner-fixes/runner_fixes_tests.rs"]
mod aiworker_runner_fixes_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn s(t: i64) -> Sample {
        Sample {
            t,
            cpu_percent: 1.5,
            ram_free_mb: 100,
            tip_lag: Some(2),
            disk_free_gb: Some(50),
        }
    }

    #[test]
    fn service_registry() {
        let db = Db::open_memory();
        db.add_service("0xaa", "x", "rust").unwrap();
        db.set_service_status("0xaa", "approved_enabled").unwrap();
        db.add_service("0xaa", "y", "rust").unwrap();
        let s = db.service("0xaa").unwrap().unwrap();
        assert_eq!(
            (s.name.as_str(), s.status.as_str()),
            ("y", "approved_enabled")
        );
        assert!(!db.set_service_status("0xbb", "not_approved").unwrap());
    }

    #[test]
    fn job_cells_are_replaced() {
        let db = Db::open_memory();
        let row = |op: &str| JobCellRow {
            outpoint: op.into(),
            code_hash: "0xaa".into(),
            tip_shannons: 5,
            max_cycles: 6,
            trigger: "ondemand".into(),
            state: "discovered".into(),
            reason: None,
        };
        db.replace_job_cells(&[row("a"), row("b")], 1).unwrap();
        db.replace_job_cells(&[row("b")], 2).unwrap();
        assert_eq!(db.job_cells().unwrap(), vec![row("b")]);
    }

    #[test]
    fn run_lifecycle_and_settlement() {
        let db = Db::open_memory();
        let run = JobRun {
            id: 0,
            outpoint: "0x01:0".into(),
            code_hash: "0xaa".into(),
            trigger: "ondemand".into(),
            tip_shannons: 5,
            max_cycles: 6,
            tip_rate: 1.0,
            state: "Queued".into(),
            cycles: None,
            result_tx: None,
            result_hex: None,
            error: None,
            logs: vec![],
            submit_block: None,
        };
        let id = db.add_run(&run).unwrap();
        db.set_run_state(id, "Running", None).unwrap();
        assert_eq!(db.requeue_interrupted().unwrap(), 1);
        assert_eq!(db.run(id).unwrap().unwrap().state, "Queued");
        db.set_run_result(id, 100, &[1], &["line".into()])
            .unwrap();
        db.settle(&Settlement {
            job_outpoint: "0x01:0".into(),
            run_id: id,
            tx_hash: "0xbeef".into(),
            tip_shannons: 5,
            block: 8,
            t: 1,
        })
        .unwrap();
        let r = db.run(id).unwrap().unwrap();
        assert_eq!(
            (r.state.as_str(), r.cycles, r.logs.len()),
            ("Settled", Some(100), 1)
        );
        let states: Vec<_> = db
            .events(id)
            .unwrap()
            .into_iter()
            .map(|e| e.state)
            .collect();
        assert_eq!(states, ["Queued", "Running", "Queued", "Settled"]);
        assert_eq!(db.settlements().unwrap().len(), 1);
        db.put_setting("k", "v").unwrap();
        assert_eq!(db.get_setting("k").unwrap().as_deref(), Some("v"));
    }

    fn failed_run(db: &Db, outpoint: &str, service: &str, result: &[u8], logs: &[String]) -> i64 {
        let run = JobRun {
            id: 0,
            outpoint: outpoint.into(),
            code_hash: service.into(),
            trigger: "ondemand".into(),
            tip_shannons: 0,
            max_cycles: 1,
            tip_rate: 0.0,
            state: "Queued".into(),
            cycles: None,
            result_tx: None,
            result_hex: None,
            error: None,
            logs: vec![],
            submit_block: None,
        };
        let id = db.add_run(&run).unwrap();
        db.set_run_result(id, 1, result, logs).unwrap();
        db.set_run_state(id, "Failed", Some("x")).unwrap();
        id
    }

    /// The stored bytes of results and logs, of one service or of all.
    fn stored(db: &Db, service: &str) -> u64 {
        let sql = "SELECT COALESCE(SUM(length(result) + length(CAST(logs AS BLOB))), 0) FROM run_data
                   WHERE service LIKE ?1";
        let n: i64 = db.conn.lock().unwrap().query_row(sql, [service], |r| r.get(0)).unwrap();
        n as u64
    }

    #[test]
    fn audit_p5_5_result_storage_limited() {
        use crate::runtime::host::{MAX_DEBUG_LINES, MAX_DEBUG_LINE_BYTES, MAX_RESULT_BYTES};
        // The most that one run can return, and lines that grow when they are stored.
        let result = vec![0xab; MAX_RESULT_BYTES];
        let logs = vec!["x".repeat(MAX_DEBUG_LINE_BYTES); MAX_DEBUG_LINES];
        let escaped = vec!["\u{1}".repeat(MAX_DEBUG_LINE_BYTES); MAX_DEBUG_LINES];
        let n = 1400;
        let tmp = crate::test_tmp();
        let file = tmp.path().join("new.db");
        let db = Db::open(&file).unwrap();
        db.conn.lock().unwrap().execute_batch("PRAGMA synchronous = OFF").unwrap();
        let mut ids = Vec::new();
        for i in 0..n {
            let logs = if i % 2 == 0 { &logs } else { &escaped };
            ids.push(failed_run(&db, &format!("0x{i:064x}:0"), "0xaa", &result, logs));
        }
        // Per run, with the length of the whole result.
        let last = db.run_data(ids[n - 1]).unwrap().unwrap();
        assert_eq!((last.result.len(), last.result_len), (RUN_RESULT_MAX, MAX_RESULT_BYTES as u64));
        let max: i64 = {
            let c = db.conn.lock().unwrap();
            let sql = "SELECT MAX(length(CAST(logs AS BLOB))) FROM run_data";
            c.query_row(sql, [], |r| r.get(0)).unwrap()
        };
        assert!(max as usize <= RUN_LOGS_MAX, "{max}");
        // Per service: the oldest data is removed, the runs that limit the attempts stay.
        let used = stored(&db, "0xaa");
        assert!(used <= SERVICE_DATA_MAX && used > SERVICE_DATA_MAX / 2, "{used}");
        assert_eq!(db.run_data(ids[0]).unwrap(), None);
        assert!(std::fs::metadata(&file).unwrap().len() < 2 * SERVICE_DATA_MAX);
        for i in 0..n {
            let runs = db.runs_of(&format!("0x{i:064x}:0")).unwrap();
            assert_eq!((runs.len(), runs[0].state.as_str()), (1, "Failed"));
        }
        let old = db.run(ids[0]).unwrap().unwrap();
        assert_eq!((old.cycles, old.error.as_deref(), old.result_hex), (Some(1), Some("x"), None));
        // In total: ten services. Upper case does not make another service.
        for s in 0..10 {
            for i in 0..300 {
                let id = if i % 2 == 0 { format!("0xb{s}") } else { format!("0xB{s}") };
                failed_run(&db, &format!("0x{s}{i}:0"), &id, &result, &logs);
            }
            assert!(stored(&db, &format!("0xb{s}")) <= SERVICE_DATA_MAX);
        }
        let total = stored(&db, "%");
        assert!(total <= TOTAL_DATA_MAX && total > TOTAL_DATA_MAX / 2, "{total}");
        assert_eq!((stored(&db, "0xaa"), db.run_counts().unwrap()["Failed"]), (0, n as u64 + 3000));
        // Data of deleted runs is deleted too.
        db.prune_runs(now() + 31 * 86400, 30 * 86400).unwrap();
        assert_eq!((stored(&db, "%"), db.runs().unwrap().len()), (0, 0));

        // A database of an earlier version is cleaned up when it is opened.
        let file = tmp.path().join("old.db");
        let hex = format!("0x{}", hex::encode(&result));
        {
            let db = Db::open(&file).unwrap();
            let mut c = db.conn.lock().unwrap();
            let tx = c.transaction().unwrap();
            for i in 0..n {
                tx.execute(
                    "INSERT INTO job_runs (outpoint, code_hash, trigger, tip_shannons, max_cycles, tip_rate,
                     state, cycles, result_hex, logs) VALUES (?1, '0xaa', 'x', 0, 1, 0, 'Failed', 7, ?2, ?3)",
                    params![format!("0x{i}:0"), hex, serde_json::to_string(&logs).unwrap()],
                )
                .unwrap();
                tx.execute(
                    "INSERT INTO job_events VALUES (?1, 1, 'Completed', ?2)",
                    params![tx.last_insert_rowid(), format!("7 cycles, result {hex}")],
                )
                .unwrap();
            }
            tx.commit().unwrap();
        }
        assert!(std::fs::metadata(&file).unwrap().len() > n as u64 * 300_000);
        for _ in 0..2 {
            let db = Db::open(&file).unwrap();
            let used = stored(&db, "0xaa");
            assert!(used <= SERVICE_DATA_MAX && used > SERVICE_DATA_MAX / 2, "{used}");
            let left: i64 = {
                let c = db.conn.lock().unwrap();
                let sql = "SELECT (SELECT COUNT(*) FROM job_runs WHERE result_hex IS NOT NULL OR logs != '[]')
                           + (SELECT COUNT(*) FROM job_events WHERE note != '7 cycles')";
                c.query_row(sql, [], |r| r.get(0)).unwrap()
            };
            assert_eq!(left, 0);
            let newest = db.run_data(n as i64).unwrap().unwrap();
            assert_eq!((newest.result, newest.result_len), (vec![0xab; RUN_RESULT_MAX], MAX_RESULT_BYTES as u64));
            assert_eq!(db.run_data(1).unwrap(), None);
            assert_eq!(db.run_counts().unwrap()["Failed"], n as u64);
            assert_eq!(db.runs_of("0x0:0").unwrap().len(), 1);
        }
    }

    #[test]
    fn saved_skeletons_are_limited() {
        let db = Db::open_memory();
        let skeleton = vec![1; 1024 * 1024];
        let n = SKELETONS_MAX as i64 / skeleton.len() as i64;
        for id in 1..=n + 2 {
            db.save_settlement(id, Some(&skeleton)).unwrap();
        }
        db.save_settlement(n + 3, None).unwrap();
        let removed = |id| db.saved_settlement(id).unwrap().unwrap().removed;
        assert!(removed(1) && removed(2) && !removed(3) && !removed(n + 2) && !removed(n + 3));
        assert_eq!(db.skeleton(1).unwrap(), None);
        assert_eq!(db.skeleton(n + 2).unwrap(), Some(skeleton));
        assert_eq!(db.saved_settlement(n + 4).unwrap(), None);
    }

    #[test]
    fn keeps_24_hours() {
        let db = Db::open_memory();
        db.add_sample(&s(1000)).unwrap();
        db.add_sample(&s(1000 + KEEP_SECONDS + 5)).unwrap();
        let all = db.samples_since(0).unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].t, 1000 + KEEP_SECONDS + 5);
    }
}
