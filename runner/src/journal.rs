//! The wallet journal (`wallet_journal` in the database): every transaction CSR signs, with its inputs. The
//! daemon and the CLI open the same database, and SQLite's write transactions are the lock between them.
//!
//! A transaction is stored **before** it is broadcast (`Db::wallet_transaction`, `Db::submit_settlement`). Its
//! inputs stay reserved until it is definitely rejected, or is committed and `confirmations` blocks deep. After
//! its commit they are spent, so keeping them reserved only matters if its block leaves the chain. An unclear
//! answer to the broadcast never frees them.

use crate::chain::{Chain, SendError};
use crate::db::{change_state, Db};
use crate::keeper::sweep_given_up;
use crate::presign::printable;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

/// What a transaction is for.
pub const SETTLEMENT: &str = "settlement";
pub const SEND: &str = "send";
pub const SWEEP: &str = "sweep";
pub const REGISTER: &str = "register";
pub const REFRESH: &str = "refresh";
pub const REMOVE: &str = "remove";
pub const PUBLISH: &str = "publish";

/// Stored, and sent unless the runner was interrupted. Not committed.
pub const SENT: &str = "sent";
/// Committed, but not deep enough to be final.
pub const COMMITTED: &str = "committed";
/// Committed and `confirmations` deep.
pub const CONFIRMED: &str = "confirmed";
/// Refused by the node when it was first sent, or not sent at all.
pub const REFUSED: &str = "refused";
/// Accepted or unclear at first, then definitely rejected.
pub const REJECTED: &str = "rejected";
/// As `rejected`, because another transaction spends one of its inputs.
pub const REPLACED: &str = "replaced";

/// How long finished transactions are kept and lost payments are shown (seconds).
const KEEP_SECONDS: i64 = 30 * 86400;

/// A signed transaction to store.
pub struct New {
    pub tx_hash: String,
    pub kind: &'static str,
    /// The job cell of a settlement.
    pub job: Option<String>,
    /// What a payment pays (shannons).
    pub amount: Option<u64>,
    pub inputs: Vec<String>,
    /// The signed transaction (molecule).
    pub raw: Vec<u8>,
    pub sent_block: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub tx_hash: String,
    pub kind: String,
    pub job: Option<String>,
    pub amount: Option<u64>,
    pub inputs: Vec<String>,
    pub state: String,
    pub note: Option<String>,
    pub replaced_by: Option<String>,
    pub sent_block: u64,
    /// Number and hash of the block that contains it.
    pub block: Option<(u64, String)>,
    pub t: i64,
}

impl Entry {
    /// Definitely not committed.
    pub fn failed(&self) -> bool {
        [REFUSED, REJECTED, REPLACED].contains(&self.state.as_str())
    }

    pub fn to_json(&self) -> Value {
        json!({
            "tx_hash": self.tx_hash,
            "kind": self.kind,
            "amount_shannons": self.amount,
            "state": self.state,
            "note": self.note,
            "replaced_by": self.replaced_by,
            "t": self.t,
        })
    }
}

/// An input that another transaction of the journal uses.
#[derive(Debug, Clone, PartialEq)]
pub struct Taken {
    pub outpoint: String,
    pub by: String,
}

impl std::fmt::Display for Taken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the cell {} is used by the transaction {}, which is not final yet",
            self.outpoint, self.by
        )
    }
}

const COLS: &str = "tx_hash, kind, job, amount, inputs, state, note, replaced_by, sent_block, block, block_hash, t";

fn entry(r: &rusqlite::Row) -> rusqlite::Result<Entry> {
    let block = r.get::<_, Option<i64>>(9)?.map(|b| b as u64);
    Ok(Entry {
        tx_hash: r.get(0)?,
        kind: r.get(1)?,
        job: r.get(2)?,
        amount: r.get::<_, Option<i64>>(3)?.map(|v| v as u64),
        inputs: serde_json::from_str(&r.get::<_, String>(4)?).unwrap_or_default(),
        state: r.get(5)?,
        note: r.get(6)?,
        replaced_by: r.get(7)?,
        sent_block: r.get::<_, i64>(8)? as u64,
        block: block.zip(r.get(10)?),
        t: r.get(11)?,
    })
}

/// The reserved cells, with the transaction that uses each one.
fn reserved(c: &Connection) -> rusqlite::Result<HashMap<String, String>> {
    c.prepare("SELECT outpoint, tx_hash FROM wallet_reserved")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect()
}

/// Stores a transaction as `sent` and reserves its inputs, unless one is taken. The same transaction can be
/// stored again after it failed.
fn add(c: &Connection, n: &New) -> rusqlite::Result<Result<(), Taken>> {
    for op in &n.inputs {
        let by: Option<String> = c
            .query_row("SELECT tx_hash FROM wallet_reserved WHERE outpoint = ?1", [op], |r| r.get(0))
            .optional()?;
        if let Some(by) = by.filter(|b| *b != n.tx_hash) {
            return Ok(Err(Taken { outpoint: op.clone(), by }));
        }
    }
    c.execute(
        "INSERT INTO wallet_journal (tx_hash, kind, job, amount, inputs, raw, state, sent_block, t)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'sent', ?7, ?8)
         ON CONFLICT(tx_hash) DO UPDATE SET raw = ?6, state = 'sent', note = NULL, replaced_by = NULL,
             sent_block = ?7, block = NULL, block_hash = NULL, ended_block = NULL, t = ?8",
        params![
            n.tx_hash,
            n.kind,
            n.job,
            n.amount.map(|a| a as i64),
            json!(n.inputs).to_string(),
            n.raw,
            n.sent_block as i64,
            crate::run::now()
        ],
    )?;
    for op in &n.inputs {
        c.execute(
            "INSERT OR IGNORE INTO wallet_reserved (outpoint, tx_hash) VALUES (?1, ?2)",
            params![op, n.tx_hash],
        )?;
    }
    Ok(Ok(()))
}

/// Moves the pending markers of earlier versions (settings, and runs in state `Submitting`) into the journal.
/// Their inputs are not known.
pub(crate) fn import_markers(conn: &mut Connection) -> rusqlite::Result<()> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for (key, kind) in [("sweep_pending", SWEEP), ("refresh_pending", REFRESH)] {
        let value: Option<String> = tx
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| r.get(0))
            .optional()?;
        if let Some((hash, block)) = value.as_deref().and_then(|v| v.rsplit_once(':')) {
            import(&tx, hash, kind, None, block.parse().unwrap_or(0))?;
        }
        tx.execute("DELETE FROM settings WHERE key = ?1", [key])?;
    }
    tx.execute(
        "INSERT OR IGNORE INTO wallet_journal (tx_hash, kind, job, inputs, state, sent_block, t)
         SELECT result_tx, 'settlement', outpoint, '[]', 'sent', COALESCE(submit_block, 0), ?1
         FROM job_runs WHERE state = 'Submitting' AND result_tx IS NOT NULL",
        [crate::run::now()],
    )?;
    tx.commit()
}

fn import(c: &Connection, hash: &str, kind: &str, job: Option<&str>, block: u64) -> rusqlite::Result<()> {
    c.execute(
        "INSERT OR IGNORE INTO wallet_journal (tx_hash, kind, job, inputs, state, sent_block, t)
         VALUES (?1, ?2, ?3, '[]', 'sent', ?4, ?5)",
        params![hash, kind, job, block as i64, crate::run::now()],
    )?;
    Ok(())
}

impl Db {
    /// Runs `f` in a write transaction. No other process can change the database meanwhile.
    fn locked<T>(&self, f: impl FnOnce(&Connection) -> Result<T, String>) -> Result<T, String> {
        let mut c = self.conn.lock().unwrap();
        let tx = c
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|e| format!("the wallet journal is not available: {e}"))?;
        let v = f(&tx)?;
        tx.commit()
            .map_err(|e| format!("cannot store the wallet journal: {e}"))?;
        Ok(v)
    }

    /// The only way to send from the wallet, except for settlements. `choose` gets the reserved cells, chooses
    /// the inputs and signs; the result is stored in the same transaction, so before it can be sent. `None` from
    /// `choose` = nothing is stored. A sweep waits for the last sweep, and a registration change for the last one.
    pub fn wallet_transaction<T>(
        &self,
        kind: &str,
        choose: impl FnOnce(&HashMap<String, String>) -> Result<Option<(T, New)>, String>,
    ) -> Result<Option<T>, String> {
        let one_at_a_time: &[&str] = match kind {
            SWEEP => &[SWEEP],
            REGISTER | REFRESH | REMOVE => &[REGISTER, REFRESH, REMOVE],
            _ => &[],
        };
        self.locked(|c| {
            for k in one_at_a_time {
                if let Some(tx) = pending_tx(c, k).map_err(|e| e.to_string())? {
                    return Err(format!("the {k} transaction {tx} is still pending"));
                }
            }
            let taken = reserved(c).map_err(|e| e.to_string())?;
            let Some((v, new)) = choose(&taken)? else {
                return Ok(None);
            };
            match add(c, &new).map_err(|e| e.to_string())? {
                Ok(()) => Ok(Some(v)),
                Err(t) => Err(t.to_string()),
            }
        })
    }

    /// Stores the settlement of a run before it is sent, and moves the run to `Submitting`, all at once.
    pub fn submit_settlement(
        &self,
        id: i64,
        new: &New,
        parent_tx: &str,
        note: &str,
    ) -> Result<Result<(), Taken>, String> {
        self.locked(|c| {
            let store = || -> rusqlite::Result<Result<(), Taken>> {
                if let Err(t) = add(c, new)? {
                    return Ok(Err(t));
                }
                c.execute(
                    "UPDATE job_runs SET result_tx = ?2, submit_block = ?3 WHERE id = ?1",
                    params![id, new.tx_hash, new.sent_block as i64],
                )?;
                c.execute("INSERT OR IGNORE INTO run_settlements (run_id) VALUES (?1)", [id])?;
                c.execute(
                    "UPDATE run_settlements SET parent_tx = ?2, step = 'sent', since = ?3 WHERE run_id = ?1",
                    params![id, parent_tx, new.sent_block as i64],
                )?;
                change_state(c, id, crate::keeper::SUBMITTING, Some(note))?;
                Ok(Ok(()))
            };
            store().map_err(|e| e.to_string())
        })
    }

    /// The run follows `tx_hash`, a settlement of its job cell that CSR sent earlier and that was committed.
    pub fn adopt_settlement(&self, id: i64, tx_hash: &str, block: u64) -> Result<(), String> {
        self.locked(|c| {
            let store = || -> rusqlite::Result<()> {
                c.execute(
                    "UPDATE job_runs SET result_tx = ?2, submit_block = COALESCE(submit_block, ?3) WHERE id = ?1",
                    params![id, tx_hash, block as i64],
                )?;
                c.execute("INSERT OR IGNORE INTO run_settlements (run_id) VALUES (?1)", [id])?;
                c.execute(
                    "UPDATE run_settlements SET step = 'sent', since = ?2 WHERE run_id = ?1",
                    params![id, block as i64],
                )?;
                c.execute(
                    "UPDATE wallet_journal SET state = 'sent', ended_block = NULL
                     WHERE tx_hash = ?1 AND state IN ('refused', 'rejected', 'replaced')",
                    [tx_hash],
                )?;
                change_state(
                    c,
                    id,
                    crate::keeper::SUBMITTING,
                    Some(&format!("the earlier settlement {tx_hash} was committed")),
                )
            };
            store().map_err(|e| e.to_string())
        })
    }

    /// Adds the transaction of a run of an earlier version.
    pub fn import_settlement(&self, tx_hash: &str, job: &str, block: u64) -> Result<(), String> {
        self.locked(|c| import(c, tx_hash, SETTLEMENT, Some(job), block).map_err(|e| e.to_string()))
    }

    pub fn reserved_cells(&self) -> Result<HashMap<String, String>, String> {
        reserved(&self.conn.lock().unwrap()).map_err(|e| e.to_string())
    }

    fn entries(&self, filter: &str, args: impl rusqlite::Params) -> Result<Vec<Entry>, String> {
        let c = self.conn.lock().unwrap();
        let mut st = c
            .prepare(&format!("SELECT {COLS} FROM wallet_journal WHERE {filter}"))
            .map_err(|e| e.to_string())?;
        let rows = st.query_map(args, entry).map_err(|e| e.to_string())?;
        rows.collect::<Result<_, _>>().map_err(|e| e.to_string())
    }

    pub fn journal_entry(&self, tx_hash: &str) -> Result<Option<Entry>, String> {
        Ok(self.entries("tx_hash = ?1", [tx_hash])?.pop())
    }

    /// The transactions that are not final, oldest first (a transaction comes after its parents).
    pub fn journal_open(&self) -> Result<Vec<Entry>, String> {
        self.entries("state IN ('sent', 'committed') ORDER BY id", [])
    }

    /// Whether `follow` may have something to do.
    pub fn journal_active(&self) -> Result<bool, String> {
        self.conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT EXISTS (SELECT 1 FROM wallet_journal
                 WHERE state IN ('sent', 'committed', 'rejected', 'replaced'))",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())
    }

    /// The transactions that failed at or after block `from`, after they may have been accepted.
    fn journal_failed_since(&self, from: u64) -> Result<Vec<Entry>, String> {
        self.entries(
            "state IN ('rejected', 'replaced') AND ended_block >= ?1 ORDER BY id",
            [from as i64],
        )
    }

    /// Payments and other wallet transactions (not settlements) that did not happen although they may have been
    /// reported as sent, newest first.
    pub fn journal_lost(&self, now: i64) -> Result<Vec<Entry>, String> {
        self.entries(
            "state IN ('rejected', 'replaced') AND kind != 'settlement' AND t > ?1 ORDER BY id DESC LIMIT 20",
            [now - KEEP_SECONDS],
        )
    }

    /// The last transaction of this kind that did not fail.
    pub fn journal_last(&self, kind: &str) -> Result<Option<Entry>, String> {
        let ok = "kind = ?1 AND state IN ('sent', 'committed', 'confirmed') ORDER BY id DESC LIMIT 1";
        Ok(self.entries(ok, [kind])?.pop())
    }

    /// A transaction of this kind that is not committed.
    pub fn journal_pending(&self, kind: &str) -> Result<Option<String>, String> {
        pending_tx(&self.conn.lock().unwrap(), kind).map_err(|e| e.to_string())
    }

    /// The number of settlements that are not committed.
    pub fn settlements_pending(&self) -> Result<usize, String> {
        self.conn
            .lock()
            .unwrap()
            .query_row(
                "SELECT COUNT(*) FROM wallet_journal WHERE kind = 'settlement' AND state = 'sent'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n as usize)
            .map_err(|e| e.to_string())
    }

    pub fn journal_raw(&self, tx_hash: &str) -> Result<Option<Vec<u8>>, String> {
        self.conn
            .lock()
            .unwrap()
            .query_row("SELECT raw FROM wallet_journal WHERE tx_hash = ?1", [tx_hash], |r| r.get(0))
            .optional()
            .map(Option::flatten)
            .map_err(|e| e.to_string())
    }

    /// It is in this block. The inputs stay (or are again) reserved. A settlement can be built again, so its
    /// transaction is not kept.
    fn journal_committed(&self, e: &Entry, block: u64, hash: &str) -> Result<(), String> {
        self.locked(|c| {
            let store = || -> rusqlite::Result<()> {
                c.execute(
                    "UPDATE wallet_journal SET state = 'committed', block = ?2, block_hash = ?3, note = NULL,
                     replaced_by = NULL, ended_block = NULL, raw = CASE kind WHEN 'settlement' THEN NULL ELSE raw END
                     WHERE tx_hash = ?1",
                    params![e.tx_hash, block as i64, hash],
                )?;
                for op in &e.inputs {
                    c.execute(
                        "INSERT OR IGNORE INTO wallet_reserved (outpoint, tx_hash) VALUES (?1, ?2)",
                        params![op, e.tx_hash],
                    )?;
                }
                Ok(())
            };
            store().map_err(|e| e.to_string())
        })
    }

    /// Its block left the chain: it is followed again.
    fn journal_reset(&self, tx_hash: &str, tip: u64) -> Result<(), String> {
        self.locked(|c| {
            c.execute(
                "UPDATE wallet_journal SET state = 'sent', block = NULL, block_hash = NULL, sent_block = ?2
                 WHERE tx_hash = ?1 AND state = 'committed'",
                params![tx_hash, tip as i64],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
        })
    }

    /// A block number that a synced node has not reached cannot be the number of a block at which a transaction
    /// was sent (the node was asked for it, but a stand-in on the RPC port may have made it up). The number
    /// of every pending transaction and of every settlement being submitted is lowered to the tip, so that
    /// the waiting times that count from it end.
    pub fn journal_lower_sent_block(&self, tip: u64) -> Result<(), String> {
        let tip = tip.min(i64::MAX as u64) as i64;
        self.locked(|c| {
            c.execute(
                "UPDATE wallet_journal SET sent_block = ?1 WHERE state = 'sent' AND sent_block > ?1",
                params![tip],
            )
            .map_err(|e| e.to_string())?;
            c.execute(
                "UPDATE job_runs SET submit_block = ?1 WHERE state = 'Submitting' AND submit_block > ?1",
                params![tip],
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
        })
    }

    /// Ends a transaction that is final (`CONFIRMED`) or definitely failed, and frees its inputs.
    pub fn journal_end(
        &self,
        tx_hash: &str,
        state: &str,
        tip: u64,
        note: Option<&str>,
        replaced_by: Option<&str>,
    ) -> Result<(), String> {
        self.locked(|c| {
            let store = || -> rusqlite::Result<()> {
                c.execute(
                    "UPDATE wallet_journal SET state = ?2, ended_block = ?3, note = ?4, replaced_by = ?5, raw = NULL
                     WHERE tx_hash = ?1",
                    params![tx_hash, state, tip as i64, note, replaced_by],
                )?;
                c.execute("DELETE FROM wallet_reserved WHERE tx_hash = ?1", [tx_hash])?;
                Ok(())
            };
            store().map_err(|e| e.to_string())
        })
    }

    /// Deletes old finished transactions, except the ones that runs still follow.
    pub fn prune_journal(&self, now: i64) -> Result<usize, String> {
        self.conn
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM wallet_journal WHERE state NOT IN ('sent', 'committed') AND t < ?1
                 AND tx_hash NOT IN (SELECT result_tx FROM job_runs
                     WHERE state IN ('Submitting', 'Committed') AND result_tx IS NOT NULL)
                 AND tx_hash NOT IN (SELECT parent_tx FROM run_settlements WHERE parent_tx IS NOT NULL)",
                [now - KEEP_SECONDS],
            )
            .map_err(|e| e.to_string())
    }
}

fn pending_tx(c: &Connection, kind: &str) -> rusqlite::Result<Option<String>> {
    c.query_row(
        "SELECT tx_hash FROM wallet_journal WHERE kind = ?1 AND state = 'sent' ORDER BY id LIMIT 1",
        [kind],
        |r| r.get(0),
    )
    .optional()
}

/// How `follow` may use the node.
#[derive(Debug, Clone, Copy)]
pub struct Follow {
    pub tip: u64,
    pub confirmations: u64,
    /// The node is Synced now. Otherwise nothing is final: only commits are recorded.
    pub synced: bool,
    /// Transactions the node does not know are sent again (the keeper does this for settlements).
    pub resend: bool,
}

/// Follows the transactions that are not final. Returns the pending ones that a synced node does not know.
pub async fn follow(db: &Db, chain: &Chain, f: Follow) -> Result<HashSet<String>, String> {
    let mut unknown = HashSet::new();
    let mut blocks: HashMap<u64, Option<String>> = HashMap::new();
    if f.synced {
        db.journal_lower_sent_block(f.tip)?;
    }
    let mut open = db.journal_open()?;
    // A node can be wrong about a rejection: another node may still commit the transaction.
    open.extend(db.journal_failed_since(f.tip.saturating_sub(f.confirmations))?);
    for e in open {
        let mut committed = e.block.clone().filter(|_| e.state == COMMITTED);
        if committed.is_none() {
            let s = chain.tx_status(&e.tx_hash).await?;
            match (s.status.as_str(), s.block) {
                ("committed", Some((block, hash))) => {
                    db.journal_committed(&e, block, &hash)?;
                    tracing::info!("{} {} committed in block {block}", e.kind, e.tx_hash);
                    committed = Some((block, hash));
                }
                ("committed", None) | ("pending" | "proposed", _) => {}
                _ if !f.synced || e.failed() => {}
                ("rejected", _) => {
                    let by = replaced_by(&s.reason);
                    let state = match by.is_some() || s.reason.contains("RBF") {
                        true => REPLACED,
                        false => REJECTED,
                    };
                    end(db, &e, state, f.tip, &s.reason, by.as_deref())?;
                }
                _ => {
                    unknown.insert(e.tx_hash.clone());
                    if e.kind != SETTLEMENT {
                        follow_unknown(db, chain, &e, f).await?;
                    }
                }
            }
        }
        // Final only when the block is deep enough and still on the main chain.
        let Some((block, hash)) = committed.filter(|_| f.synced) else {
            continue;
        };
        let main = match blocks.get(&block) {
            Some(h) => h.clone(),
            None => {
                let h = chain.block_hash(block).await?;
                blocks.insert(block, h.clone());
                h
            }
        };
        if main.as_deref() != Some(hash.as_str()) {
            tracing::warn!("{} {}: block {block} left the chain, following it again", e.kind, e.tx_hash);
            db.journal_reset(&e.tx_hash, f.tip)?;
        } else if f.tip >= block.saturating_add(f.confirmations) {
            db.journal_end(&e.tx_hash, CONFIRMED, f.tip, None, None)?;
        }
    }
    Ok(unknown)
}

/// A wallet transaction that the node does not know: never sent, or dropped by the node. It is sent again
/// until it is committed or definitely rejected.
async fn follow_unknown(db: &Db, chain: &Chain, e: &Entry, f: Follow) -> Result<(), String> {
    let Some(raw) = db.journal_raw(&e.tx_hash)? else {
        // Of an earlier version: it cannot be sent again, and it reserves no cells.
        if sweep_given_up(e.sent_block, f.tip) {
            end(db, e, REJECTED, f.tip, "the node does not know it", None)?;
        }
        return Ok(());
    };
    // Another process may be about to send it.
    if !f.resend || f.tip <= e.sent_block {
        return Ok(());
    }
    let refused = match chain.send_raw(&raw).await {
        Ok(()) => {
            tracing::info!("{} {} sent again", e.kind, e.tx_hash);
            return Ok(());
        }
        Err(SendError::Unclear(_)) => return Ok(()),
        Err(SendError::Refused(text)) => text,
    };
    for point in out_points(&refused) {
        let parent = point.split(':').next().unwrap_or_default();
        let parent_failed = db.journal_entry(parent)?.is_some_and(|p| p.failed());
        if parent_failed || chain.is_dead(&point).await? {
            // It may have been committed meanwhile, and spent the cell itself.
            if chain.tx_status(&e.tx_hash).await?.status == "committed" {
                return Ok(());
            }
            let state = if e.inputs.contains(&point) && !parent_failed { REPLACED } else { REJECTED };
            return end(db, e, state, f.tip, &refused, None);
        }
    }
    if never_valid(&refused) {
        return end(db, e, REJECTED, f.tip, &refused, None);
    }
    Ok(())
}

/// Ends a transaction that may have been accepted before, and tells the operator.
fn end(
    db: &Db,
    e: &Entry,
    state: &str,
    tip: u64,
    reason: &str,
    by: Option<&str>,
) -> Result<(), String> {
    let reason = printable(reason);
    tracing::warn!("{} {} was {state} and is not committed: {reason}", e.kind, e.tx_hash);
    db.journal_end(&e.tx_hash, state, tip, Some(&reason), by)
}

/// The text for the operator about a lost transaction.
pub fn lost_warning(e: &Entry) -> String {
    let what = match e.amount {
        Some(a) => format!("{} of {} CKB", e.kind, a as f64 / crate::chain::CKB as f64),
        None => e.kind.clone(),
    };
    let how = match (&e.replaced_by, e.state.as_str()) {
        (Some(by), _) => format!("was replaced by {by}"),
        (None, REPLACED) => "was replaced by another transaction".into(),
        _ => "was rejected".into(),
    };
    format!("{what}: {} {how} and did not take place", e.tx_hash)
}

/// 64 hex characters at the start of `s`.
fn hash_at(s: &str) -> Option<String> {
    s.get(..64)
        .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|h| format!("0x{}", h.to_ascii_lowercase()))
}

/// The transaction named in a replace-by-fee rejection (`... replaced by tx Byte32(0x<hash>)`).
fn replaced_by(reason: &str) -> Option<String> {
    let rest = &reason[reason.find("replaced by")?..];
    hash_at(&rest[rest.find("0x")? + 2..])
}

/// The out points in a node error: `OutPoint(0x<36 bytes>)`, with the index as 4 bytes little endian.
pub fn out_points(error: &str) -> Vec<String> {
    let text = error.split("OutPoint(0x").skip(1);
    text.filter_map(|s| {
        let bytes = hex::decode(s.get(..72)?).ok()?;
        Some(crate::jobs::outpoint_str(&bytes.try_into().ok()?))
    })
    .take(16)
    .collect()
}

/// Whether the node's refusal does not depend on other transactions or on the state of its pool.
fn never_valid(error: &str) -> bool {
    let e = error.to_ascii_lowercase();
    ["failedtoverify", "minfeerate", "malformed", "sizelimit", "outputsvalidator"]
        .iter()
        .any(|k| e.contains(k))
}

#[cfg(test)]
mod scan_g5_tests {
    use super::*;
    use crate::chain::CKB;
    use crate::testnode::rig;

    /// Rule: a tip number that a synced node does not confirm does not lock the wallet for good.
    #[tokio::test]
    async fn scan_c37_made_up_tip_does_not_lock_the_wallet() {
        let mut r = rig().await;
        let file = r.tmp.path().join("csr.db");
        std::sync::Arc::get_mut(&mut r.st).unwrap().db = Db::open(&file).unwrap();
        for _ in 0..4 {
            r.add_wallet(200 * CKB);
        }
        let db = Db::open(&file).unwrap();
        let chain = r.chain().await.with_db(db.clone());
        // Something on the RPC port claims a tip near the largest number while it sends the sweep.
        r.w.lock().unwrap().tip = 0x7fff_ffff_ffff_fff0;
        let to = crate::chain::sighash_lock(&[9; 20]);
        let hash = chain.wallet_send(SWEEP, to, 100 * CKB).await.unwrap();
        assert!(db.journal_entry(&hash).unwrap().unwrap().sent_block > 1_000_000);
        // The real node is back, synced, and does not know the transaction.
        r.w.lock().unwrap().forget(&hash);
        let before = r.sent().len();
        for tip in [1000u64, 1001] {
            r.w.lock().unwrap().tip = tip;
            crate::wallet::follow(&chain, &r.cfg, &db, true).await.unwrap();
        }
        let e = db.journal_entry(&hash).unwrap().unwrap();
        assert!(e.sent_block <= 1001, "the number is lowered to the real tip: {}", e.sent_block);
        assert_eq!(r.sent().len(), before + 1, "the transaction is sent again");
        // And the pending sweep no longer holds the jobs for good: it is given up 500 blocks later.
        assert!(!crate::keeper::sweep_given_up(e.sent_block, 1001));
        assert!(crate::keeper::sweep_given_up(e.sent_block, 1001 + crate::keeper::SWEEP_PENDING_AFTER_BLOCKS));
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::chain::{sighash_lock, CKB};
    use crate::testnode::{rig, Rig};
    use ckb_types::packed::Script;

    const DEEP: u64 = 24;

    /// A wallet with 40 cells of 200 CKB, and the database file that the processes share.
    async fn setup(cells: usize) -> (Rig, std::path::PathBuf) {
        let mut r = rig().await;
        let file = r.tmp.path().join("csr.db");
        std::sync::Arc::get_mut(&mut r.st).unwrap().db = Db::open(&file).unwrap();
        for _ in 0..cells {
            r.add_wallet(200 * CKB);
        }
        (r, file)
    }

    /// A process of its own: another connection to the same database file.
    async fn process(r: &Rig, file: &std::path::Path) -> (Chain, Db) {
        let db = Db::open(file).unwrap();
        (r.chain().await.with_db(db.clone()), db)
    }

    fn to() -> Script {
        sighash_lock(&[9; 20])
    }

    fn inputs(tx: &Value) -> HashSet<String> {
        let points = tx["inputs"].as_array().unwrap().iter().map(|i| &i["previous_output"]);
        let index = |p: &Value| crate::node::rpc::hex_u64(&p["index"]).unwrap();
        points.map(|p| format!("{}:{}", p["tx_hash"].as_str().unwrap(), index(p))).collect()
    }

    fn state(db: &Db, hash: &str) -> String {
        db.journal_entry(hash).unwrap().unwrap().state
    }

    async fn follow_at(r: &Rig, (chain, db): &(Chain, Db), tip: u64) {
        r.w.lock().unwrap().tip = tip;
        crate::wallet::follow(chain, &r.cfg, db, true).await.unwrap();
    }

    #[tokio::test]
    async fn audit_p2_4_journal_reserves_inputs_until_committed() {
        let (r, file) = setup(40).await;
        // When the node gets a transaction, it is already stored with its inputs.
        let seen = Db::open(&file).unwrap();
        r.w.lock().unwrap().refuse_if = Some(Box::new(move |tx| {
            let reserved = seen.reserved_cells().unwrap();
            assert!(inputs(tx).iter().all(|i| reserved.contains_key(i)), "not stored before sending");
            assert!(seen.journal_open().unwrap().iter().any(|e| inputs(tx) == e.inputs.iter().cloned().collect()));
            None
        }));
        // Payment A, then the much larger payment B in the same block, from another process.
        let (cli, daemon) = (process(&r, &file).await, process(&r, &file).await);
        let a = cli.0.wallet_send(SEND, to(), 100 * CKB).await.unwrap();
        let b = daemon.0.wallet_send(SEND, to(), 7_500 * CKB).await.unwrap();
        let sent = r.sent();
        assert!(!inputs(&sent[0]).is_empty() && inputs(&sent[1]).len() >= 38);
        assert!(inputs(&sent[0]).is_disjoint(&inputs(&sent[1])));
        // The rest is too small, and the error says why.
        let e = cli.0.wallet_send(SEND, to(), 100 * CKB).await;
        assert!(e.is_err_and(|e| e.contains("not final yet")) || r.sent().len() == 3);

        // Still pending, or unknown to the node: the cells stay reserved, also in a new process. The unknown
        // transaction is sent again.
        let reserved = |h: &str| {
            let all = Db::open(&file).unwrap().reserved_cells().unwrap();
            all.values().filter(|by| *by == h).count()
        };
        let n = reserved(&a);
        assert_eq!(n, inputs(&sent[0]).len());
        let before = r.sent().len();
        follow_at(&r, &cli, 1600).await;
        assert_eq!((reserved(&a), r.sent().len()), (n, before));
        r.w.lock().unwrap().forget(&a);
        follow_at(&r, &daemon, 1601).await;
        assert_eq!((reserved(&a), r.sent().len()), (n, before + 1));
        assert_eq!(r.sent()[before]["inputs"], sent[0]["inputs"]);

        // Committed: no longer pending. The cells are spent, and free only when the block is final.
        r.w.lock().unwrap().mine();
        follow_at(&r, &cli, 1602).await;
        for h in [&a, &b] {
            assert_eq!((state(&daemon.1, h).as_str(), reserved(h) > 0), (COMMITTED, true));
        }
        assert_eq!(daemon.1.journal_pending(SEND).unwrap(), None);
        follow_at(&r, &cli, 1601 + DEEP).await;
        assert_eq!((state(&daemon.1, &a).as_str(), reserved(&a), reserved(&b)), (CONFIRMED, 0, 0));
        // The change can be used at once.
        daemon.0.wallet_send(SEND, to(), 61 * CKB).await.unwrap();

        // A refused transaction frees its cells. Without a clear answer they stay reserved.
        let (r, file) = setup(1).await;
        let cli = process(&r, &file).await;
        r.w.lock().unwrap().refuse = Some("TransactionFailedToVerify".into());
        assert!(cli.0.wallet_send(SEND, to(), 70 * CKB).await.unwrap_err().contains("rejected"));
        assert!(cli.1.reserved_cells().unwrap().is_empty());
        r.w.lock().unwrap().refuse = None;
        r.w.lock().unwrap().down.insert("send_transaction".into());
        let e = cli.0.wallet_send(SEND, to(), 70 * CKB).await.unwrap_err();
        let open = cli.1.journal_open().unwrap();
        assert!(open.len() == 1 && e.contains("no clear answer") && e.contains(&open[0].tx_hash), "{e}");
        let daemon = process(&r, &file).await;
        for kind in [SEND, SWEEP] {
            let e = daemon.0.wallet_send(kind, to(), 70 * CKB).await.unwrap_err();
            assert!(e.contains("not final yet"), "{e}");
        }
        // The same for a settlement.
        r.add_registration(&r.registration());
        assert!(daemon.0.run_context().await.err().unwrap().contains("not final yet"));
        // The node is back: that transaction is sent, once.
        r.w.lock().unwrap().down.clear();
        follow_at(&r, &daemon, 1001).await;
        follow_at(&r, &cli, 1002).await;
        assert_eq!(r.sent().len(), 1);
        assert_eq!(inputs(&r.sent()[0]), open[0].inputs.iter().cloned().collect());

        // Without a database nothing is signed or sent.
        let c = Chain::connect(&r.cfg, &r.st.service_pubkey).await.unwrap().with_service_key(r.st.service_key);
        assert!(c.wallet_send(SEND, to(), 70 * CKB).await.unwrap_err().contains("journal"));

        // Processes that choose at the same moment never use one cell twice.
        let (r, file) = setup(8).await;
        let mut all = Vec::new();
        for _ in 0..4 {
            all.push(process(&r, &file).await.0);
        }
        let sends = all.iter().map(|c| c.wallet_send(SEND, to(), 100 * CKB));
        for sent in futures_util::future::join_all(sends).await {
            sent.unwrap();
        }
        let used: Vec<String> = r.sent().iter().flat_map(inputs).collect();
        assert_eq!(used.iter().collect::<HashSet<_>>().len(), used.len());
        assert_eq!(r.sent().len(), 4);
    }

    #[tokio::test]
    async fn audit_p2_4_replaced_payment_reported() {
        let (r, file) = setup(40).await;
        let cli = process(&r, &file).await;
        let status = || async {
            crate::wallet::status(&cli.0, &r.cfg, &r.st.db, r.tmp.path()).await.unwrap()
        };
        let a = cli.0.wallet_send(SEND, to(), 100 * CKB).await.unwrap();
        let s = status().await;
        assert_eq!((&s["pending"][0]["tx_hash"], &s["lost"]), (&json!(a), &json!([])));
        assert!(s["spendable_shannons"].as_u64() < s["capacity_shannons"].as_u64());

        // The answer of a real node.
        let b = format!("0xddc4051d1e6af2501c0b624b4abfa4c3a79ff91aaffbc070df2502f8b2{}", "60b085");
        let reason = format!(
            "{{\"type\":\"RBFRejected\",\"description\":\"RBF rejected: replaced by tx Byte32({b})\"}}"
        );
        let rejected = json!({"status": "rejected", "reason": reason});
        r.w.lock().unwrap().set_status(&a, rejected);
        follow_at(&r, &cli, 1008).await;
        // `csr wallet status` and the dashboard (another connection) show it, and the cell is free.
        let s = status().await;
        assert_eq!(s["pending"], json!([]));
        assert_eq!((&s["lost"][0]["tx_hash"], &s["lost"][0]["state"]), (&json!(a), &json!(REPLACED)));
        assert_eq!((&s["lost"][0]["replaced_by"], &s["lost"][0]["amount_shannons"]), (&json!(b), &json!(100 * CKB)));
        let text = s["lost_warnings"][0].as_str().unwrap();
        assert!(text.contains(&a) && text.contains(&b) && text.contains("100 CKB"), "{text}");
        assert!(cli.1.reserved_cells().unwrap().is_empty());

        // If it is committed after all, that is corrected and its cells are reserved again.
        r.w.lock().unwrap().commit(&a, 1009);
        follow_at(&r, &cli, 1010).await;
        assert_eq!((state(&cli.1, &a).as_str(), &status().await["lost"]), (COMMITTED, &json!([])));
        assert!(!cli.1.reserved_cells().unwrap().is_empty());

        // The node forgot a payment, and another transaction has spent its cell.
        let (r, file) = setup(1).await;
        let cli = process(&r, &file).await;
        let a = cli.0.wallet_send(SEND, to(), 70 * CKB).await.unwrap();
        let input = cli.1.journal_entry(&a).unwrap().unwrap().inputs[0].clone();
        {
            let mut w = r.w.lock().unwrap();
            w.forget(&a);
            w.spend(&input, 1001);
            let bytes = hex::encode(crate::jobs::outpoint_bytes(&input).unwrap());
            w.refuse = Some(format!("Resolve failed Unknown(OutPoint(0x{bytes}))"));
        }
        follow_at(&r, &cli, 1002).await;
        assert_eq!(state(&cli.1, &a), REPLACED);
        assert_eq!(cli.1.journal_lost(crate::run::now()).unwrap().len(), 1);
    }

    #[test]
    fn node_errors_are_parsed() {
        let op = format!("0x{}:258", "ab".repeat(32));
        let bytes = hex::encode(crate::jobs::outpoint_bytes(&op).unwrap());
        assert_eq!(out_points(&format!("Resolve failed Dead(OutPoint(0x{bytes}))")), [op]);
        for bad in ["", "OutPoint(0x", "OutPoint(0xzz)", "Dead(OutPoint(0x12é))"] {
            assert!(out_points(bad).is_empty(), "{bad}");
        }
        assert!(out_points(&format!("OutPoint(0x{}é", "a".repeat(71))).is_empty());
        assert_eq!(replaced_by("replaced by tx Byte32(0x12)"), None);
        assert_eq!(replaced_by("other"), None);
    }
}
