//! SQLite state: settings state, metric samples, services, job cells, job runs and settlements.

use rusqlite::{params, Connection};
use serde::Serialize;
use std::path::Path;
use std::sync::Mutex;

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

pub struct Db {
    conn: Mutex<Connection>,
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

const RUN_COLS: &str = "id, outpoint, code_hash, trigger, tip_shannons, max_cycles, tip_rate, state, cycles, result_tx, result_hex, error, logs, submit_block";

fn run_row(r: &rusqlite::Row) -> rusqlite::Result<JobRun> {
    let logs: String = r.get(12)?;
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
        result_hex: r.get(10)?,
        error: r.get(11)?,
        logs: serde_json::from_str(&logs).unwrap_or_default(),
        submit_block: r.get::<_, Option<i64>>(13)?.map(|v| v as u64),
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

impl Db {
    pub fn open(path: &Path) -> Result<Db, String> {
        let conn = Connection::open(path).map_err(|e| format!("cannot open database: {e}"))?;
        Db::init(conn)
    }

    #[cfg(test)]
    pub fn open_memory() -> Db {
        Db::init(Connection::open_in_memory().unwrap()).unwrap()
    }

    fn init(conn: Connection) -> Result<Db, String> {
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
             CREATE TABLE IF NOT EXISTS watched_cells (
                 outpoint TEXT PRIMARY KEY,
                 dead_block INTEGER NOT NULL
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
        Ok(Db {
            conn: Mutex::new(conn),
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
        for id in ids.iter().filter(|i| !live.contains(i)) {
            c.execute("UPDATE catalog SET removed = 1 WHERE type_id = ?1", params![id])
                .map_err(|e| e.to_string())?;
        }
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

    /// Watched cells seen consumed: `0x<tx hash>:<index>` to the block it was found dead.
    pub fn watched_dead_blocks(&self) -> Result<std::collections::HashMap<String, u64>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare("SELECT outpoint, dead_block FROM watched_cells")
            .map_err(|e| e.to_string())?;
        let rows = st
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as u64)))
            .map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    /// The watched cells seen consumed, as raw out points.
    pub fn watched_dead(&self) -> Result<std::collections::HashSet<[u8; 36]>, String> {
        Ok(self
            .watched_dead_blocks()?
            .keys()
            .filter_map(|k| crate::jobs::outpoint_bytes(k))
            .collect())
    }

    pub fn mark_watched_dead(&self, outpoint: &str, block: u64) -> Result<(), String> {
        self.conn
            .lock()
            .unwrap()
            .execute(
                "INSERT OR IGNORE INTO watched_cells (outpoint, dead_block) VALUES (?1, ?2)",
                params![outpoint, block as i64],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Removes rows no job cell watches any more that were found dead before `before_block`.
    pub fn forget_watched(
        &self,
        keep: &std::collections::HashSet<String>,
        before_block: u64,
    ) -> Result<(), String> {
        let stale: Vec<String> = self
            .watched_dead_blocks()?
            .into_iter()
            .filter(|(k, b)| !keep.contains(k) && *b < before_block)
            .map(|(k, _)| k)
            .collect();
        let c = self.conn.lock().unwrap();
        for k in stale {
            c.execute("DELETE FROM watched_cells WHERE outpoint = ?1", params![k])
                .map_err(|e| e.to_string())?;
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
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE job_runs SET state = ?2 WHERE id = ?1",
            params![id, state],
        )
        .map_err(|e| e.to_string())?;
        c.execute(
            "INSERT INTO job_events (run_id, t, state, note) VALUES (?1, ?2, ?3, ?4)",
            params![id, now(), state, note],
        )
        .map_err(|e| e.to_string())?;
        if !UNFINISHED.contains(&state) {
            c.execute(
                "UPDATE job_runs SET starts = starts - start_open, start_open = 0 WHERE id = ?1",
                params![id],
            )
            .map_err(|e| e.to_string())?;
        }
        if let (Some(n), true) = (
            note,
            ["Failed", "Rejected", "Lost", "Expired"].contains(&state),
        ) {
            c.execute(
                "UPDATE job_runs SET error = ?2 WHERE id = ?1",
                params![id, n],
            )
            .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    /// Stores the outcome of the VM run.
    pub fn set_run_result(
        &self,
        id: i64,
        cycles: u64,
        result_hex: &str,
        logs: &[String],
    ) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE job_runs SET cycles = ?2, result_hex = ?3, logs = ?4 WHERE id = ?1",
            params![
                id,
                cycles as i64,
                result_hex,
                serde_json::to_string(logs).unwrap_or_else(|_| "[]".into())
            ],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    pub fn set_run_tx(&self, id: i64, tx_hash: &str, block: u64) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "UPDATE job_runs SET result_tx = ?2, submit_block = ?3 WHERE id = ?1",
            params![id, tx_hash, block as i64],
        )
        .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// All runs, newest first.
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
        c.execute(&format!("DELETE FROM job_runs WHERE id IN ({old})"), params![cutoff])
            .map_err(|e| e.to_string())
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
        rows.next().transpose().map_err(|e| e.to_string())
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

    /// Stores a refund lock and removes the oldest ones above the limit.
    pub fn put_refund_lock(&self, lock_hash: &str, script: &str, now: i64) -> Result<(), String> {
        let c = self.conn.lock().unwrap();
        c.execute(
            "INSERT OR REPLACE INTO refund_locks (lock_hash, script, t) VALUES (?1, ?2, ?3)",
            params![lock_hash, script, now],
        )
        .and_then(|_| {
            c.execute(
                "DELETE FROM refund_locks WHERE t <= ?1 OR lock_hash NOT IN
                 (SELECT lock_hash FROM refund_locks ORDER BY t DESC, rowid DESC LIMIT ?2)",
                params![now - REFUND_LOCK_SECONDS, MAX_REFUND_LOCKS],
            )
        })
        .map(|_| ())
        .map_err(|e| e.to_string())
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
        db.set_run_result(id, 100, "0x01", &["line".into()])
            .unwrap();
        db.set_run_tx(id, "0xbeef", 7).unwrap();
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
