//! Watched cells: when has a cell been spent for good?
//!
//! A spend counts only if its transaction is known, spends the cell (checked on the transaction whose hash is
//! computed here), and is `runtime.confirmations` deep in a block of the main chain. Until then it is stored
//! with its block and checked again; if the cell is live again, or the transaction is in another block, it
//! starts anew. `RuleWatch` uses this for the `delete_on_consume` rules, `Keeper::watch` for waiting jobs.

use crate::app::AppState;
use crate::chain::{out_point_from, parse_out_point, SpenderSearch};
use crate::config::Config;
use crate::db::{Db, Spend, Watch};
use crate::failure::Failure;
use crate::jobs::outpoint_str;
use crate::node::r2::R2State;
use crate::node::rpc::{hex_u64, RpcClient};
use crate::presign::{self, printable};
use crate::storage;
use ckb_jsonrpc_types as json;
use ckb_types::{
    packed::{self, OutPoint},
    prelude::*,
};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Rule checks per round.
pub const RULE_CHECKS: usize = 64;
/// Node requests per round, and the most one check can need. No check starts with fewer left.
const ROUND_REQUESTS: usize = 256;
const CHECK_REQUESTS: usize = 80;
/// Time limit for one check, and after which no new one starts in a round.
const CHECK_TIMEOUT: Duration = Duration::from_secs(20);
const ROUND_TIMEOUT: Duration = Duration::from_secs(30);
/// Transactions kept during a round (bytes).
const ROUND_TX_BYTES: usize = 16 * 1024 * 1024;
/// The longest wait (blocks) between the checks of a cell that stays unknown.
const MAX_WAIT: u64 = 100;
const PAGE: usize = 64;

/// A `get_transaction` answer.
struct Tx {
    /// The transaction, if its hash is the requested one (computed here).
    tx: Option<packed::Transaction>,
    /// `tx_status`.
    status: Value,
}

/// The node requests of one round: limited, and each transaction is fetched once.
pub struct Round<'a> {
    rpc: &'a RpcClient,
    left: usize,
    txs: HashMap<String, Arc<Tx>>,
    tx_bytes: usize,
}

impl<'a> Round<'a> {
    pub fn new(rpc: &'a RpcClient) -> Round<'a> {
        Round { rpc, left: ROUND_REQUESTS, txs: HashMap::new(), tx_bytes: 0 }
    }

    /// Enough requests are left for one more check.
    pub fn can_check(&self) -> bool {
        self.left >= CHECK_REQUESTS
    }

    async fn call(&mut self, method: &str, params: Value) -> Result<Value, Failure> {
        self.left = self
            .left
            .checked_sub(1)
            .ok_or_else(|| Failure::temporary("too many node requests in one round"))?;
        self.rpc.call(method, params).await.map_err(|e| Failure::rpc(method, &e))
    }

    async fn tx(&mut self, hash: &str) -> Result<Arc<Tx>, Failure> {
        if let Some(t) = self.txs.get(hash) {
            return Ok(t.clone());
        }
        let mut answer = self.call("get_transaction", json!([hash])).await?;
        let tx = presign::transaction_of(&answer)
            .filter(|t| format!("0x{}", hex::encode(t.calc_tx_hash().as_slice())) == hash);
        let len = tx.as_ref().map_or(0, |t| t.as_slice().len());
        if self.tx_bytes.saturating_add(len) > ROUND_TX_BYTES {
            self.txs.clear();
            self.tx_bytes = 0;
        }
        self.tx_bytes = self.tx_bytes.saturating_add(len);
        let t = Arc::new(Tx { tx, status: answer["tx_status"].take() });
        self.txs.insert(hash.to_string(), t.clone());
        Ok(t)
    }

    /// Number and hash of the block of a committed transaction.
    async fn block_of(&mut self, t: &Tx) -> Result<Option<(u64, String)>, Failure> {
        let (true, Some(hash)) = (t.status["status"] == "committed", t.status["block_hash"].as_str())
        else {
            return Ok(None);
        };
        let number = match hex_u64(&t.status["block_number"]) {
            Some(n) => Some(n),
            None => hex_u64(&self.call("get_header", json!([hash])).await?["number"]),
        };
        Ok(number.map(|n| (n, hash.to_string())))
    }

    async fn is_live(&mut self, point: &OutPoint) -> Result<bool, Failure> {
        let point = json::OutPoint::from(point.clone());
        let r = self.call("get_live_cell", json!([point, false])).await?;
        match r["status"].as_str() {
            Some("live") => Ok(true),
            Some("dead" | "unknown") => Ok(false),
            _ => Err("get_live_cell: unexpected answer".into()),
        }
    }

    /// The spend of `point` by this transaction, if that is committed and really spends it.
    async fn spend_by(&mut self, hash: &str, point: &OutPoint) -> Result<Option<Spend>, Failure> {
        let t = self.tx(hash).await?;
        let spends = |tx: &packed::Transaction| {
            let mut inputs = tx.raw().inputs().into_iter();
            inputs.any(|i| i.previous_output().as_slice() == point.as_slice())
        };
        if !t.tx.as_ref().is_some_and(spends) {
            return Ok(None);
        }
        let block = self.block_of(&t).await?;
        Ok(block.map(|(block, block_hash)| Spend {
            tx_hash: hash.to_string(),
            block,
            block_hash,
            is_final: false,
        }))
    }

    /// The committed transaction that spent the cell. The indexer lists the transactions that spent cells
    /// with the same type (or else lock) script since the cell was created, newest first. Each call reads
    /// one page; `search` goes on in the next call, and starts again after the last page.
    pub async fn find_spender(
        &mut self,
        point: &OutPoint,
        search: &mut SpenderSearch,
    ) -> Result<Option<Spend>, Failure> {
        let parent = self.tx(&format!("0x{}", hex::encode(point.tx_hash().as_slice()))).await?;
        let Some((created, _)) = self.block_of(&parent).await? else {
            return Ok(None);
        };
        let index: u32 = point.index().unpack();
        let output = parent.tx.as_ref().and_then(|t| t.raw().outputs().get(index as usize));
        let output = output.ok_or("the cell cannot be verified against its creating transaction")?;
        let (script, script_type) = match output.type_().to_opt() {
            Some(t) => (t, "type"),
            None => (output.lock(), "lock"),
        };
        let key = json!({
            "script": json::Script::from(script),
            "script_type": script_type,
            "script_search_mode": "exact",
            "filter": {"block_range": [format!("0x{created:x}"), "0xffffffffffffffff"]},
        });
        let limit = format!("0x{PAGE:x}");
        let r = self.call("get_transactions", json!([key, "desc", limit, search.cursor])).await?;
        let page = r["objects"].as_array().ok_or("get_transactions: no objects")?;
        let end = page.len() < PAGE;
        let mut seen = HashSet::new();
        for t in page.iter().take(PAGE).filter(|t| t["io_type"] == "input") {
            let Some(hash) = t["tx_hash"].as_str().filter(|h| seen.insert(h.to_string())) else {
                continue;
            };
            if let Some(spend) = self.spend_by(hash, point).await? {
                return Ok(Some(spend));
            }
        }
        search.cursor = if end { Value::Null } else { r["last_cursor"].clone() };
        Ok(None)
    }

    /// The spend is `confirmations` deep at `tip`, in a block of the main chain.
    async fn is_deep(&mut self, s: &Spend, tip: u64, confirmations: u64) -> Result<bool, Failure> {
        if s.block.checked_add(confirmations).is_none_or(|b| tip < b) {
            return Ok(false);
        }
        let main = self.call("get_block_hash", json!([format!("0x{:x}", s.block)])).await?;
        Ok(main == s.block_hash.as_str())
    }

    /// Asks again whether this spend of the cell is final (nothing from an earlier round is used).
    async fn still_final(
        &mut self,
        outpoint: &str,
        spend: &Spend,
        tip: u64,
        confirmations: u64,
    ) -> Result<bool, Failure> {
        let (hash, index) = parse_out_point(outpoint)?;
        let point = out_point_from(&hash, index)?;
        Ok(!self.is_live(&point).await?
            && self.spend_by(&spend.tx_hash, &point).await?.as_ref() == Some(spend)
            && self.is_deep(spend, tip, confirmations).await?)
    }
}

/// When a cell that is neither live nor known as spent is checked again.
#[derive(Default)]
struct Wait {
    pages: SpenderSearch,
    next: u64,
    blocks: u64,
    /// The creating transaction has no such output: the cell can never exist.
    never: bool,
}

/// Follows the spends of watched cells (`0x<tx hash>:<index>`).
pub struct SpendWatch {
    watch: Watch,
    waits: HashMap<String, Wait>,
}

impl SpendWatch {
    pub fn new(watch: Watch) -> SpendWatch {
        SpendWatch { watch, waits: HashMap::new() }
    }

    /// How many cells have a wait.
    pub fn len(&self) -> usize {
        self.waits.len()
    }

    pub fn is_due(&self, outpoint: &str, tip: u64) -> bool {
        self.waits.get(outpoint).is_none_or(|w| tip >= w.next)
    }

    /// Whether the last check found that the cell can never exist (its verified creating transaction has no
    /// such output).
    pub fn never_exists(&self, outpoint: &str) -> bool {
        self.waits.get(outpoint).is_some_and(|w| w.never)
    }

    /// Forgets when to check the cells for which `keep` is false.
    pub fn retain(&mut self, keep: impl Fn(&str) -> bool) {
        self.waits.retain(|op, _| keep(op));
    }

    /// Checks a cell. Returns its spend if that is final. Any other spend is stored or, if it is gone,
    /// removed. The caller stores a final spend, after it has checked that the node is Synced.
    pub async fn check(
        &mut self,
        db: &Db,
        round: &mut Round<'_>,
        outpoint: &str,
        tip: u64,
        confirmations: u64,
    ) -> Result<Option<Spend>, Failure> {
        let (hash, index) = parse_out_point(outpoint)?;
        let point = out_point_from(&hash, index)?;
        let stored = db.spend(self.watch, outpoint)?;
        if round.is_live(&point).await? {
            self.waits.remove(outpoint);
            if stored.is_some() {
                tracing::info!("the watched cell {outpoint} is live again");
                db.set_spend(self.watch, outpoint, None)?;
            }
            return Ok(None);
        }
        let mut found = match &stored {
            Some(s) => round.spend_by(&s.tx_hash, &point).await?,
            None => None,
        };
        if found.is_none() {
            if stored.is_some() {
                db.set_spend(self.watch, outpoint, None)?;
            }
            let parent = round.tx(&hash).await?;
            let wait = self.waits.entry(outpoint.to_string()).or_default();
            // The hash of a transaction fixes its outputs, so this cell can never exist.
            if parent.tx.as_ref().is_some_and(|t| index as usize >= t.raw().outputs().len()) {
                wait.next = u64::MAX;
                wait.never = true;
                return Ok(None);
            }
            found = round.find_spender(&point, &mut wait.pages).await?;
            if found.is_none() {
                if !wait.pages.has_more() {
                    wait.blocks = wait.blocks.saturating_mul(2).clamp(1, MAX_WAIT);
                    wait.next = tip.saturating_add(wait.blocks);
                }
                return Ok(None);
            }
        }
        self.waits.remove(outpoint);
        if found != stored {
            db.set_spend(self.watch, outpoint, found.as_ref())?;
        }
        match found {
            Some(s) if round.is_deep(&s, tip, confirmations).await? => Ok(Some(s)),
            _ => Ok(None),
        }
    }
}

/// The R2 guard's last result is Synced.
pub fn guard_synced(st: &AppState) -> bool {
    st.r2_state() == R2State::Synced
}

/// The tip, if the R2 guard says Synced and this very client also finds its node Synced on the right chain
/// (the node of the guard can be another one after a change of `node.rpc_url`).
async fn synced_tip(st: &AppState, cfg: &Config, client: &RpcClient) -> Option<u64> {
    if !guard_synced(st) {
        return None;
    }
    let report = crate::node::poll(client, &cfg.network).await.report;
    report.tip.filter(|_| report.state == R2State::Synced && guard_synced(st))
}

type Rules = Vec<(String, Vec<[u8; 36]>)>;

/// The watch of all `delete_on_consume` rules, also those of disabled services. Rules do not expire.
pub struct RuleWatch {
    spends: SpendWatch,
    /// The service of the last check, and the last out point checked for each service.
    last_service: String,
    last_cell: HashMap<String, [u8; 36]>,
    /// Services with unreadable rules, already reported in the log.
    reported: HashMap<String, String>,
}

impl RuleWatch {
    pub fn new() -> RuleWatch {
        RuleWatch {
            spends: SpendWatch::new(Watch::Rule),
            last_service: String::new(),
            last_cell: HashMap::new(),
            reported: HashMap::new(),
        }
    }

    /// The next checks: the services take turns, and so do the out points of each service.
    fn pick(&self, rules: &Rules, tip: u64) -> Vec<(String, [u8; 36])> {
        let (after, before): (Vec<_>, Vec<_>) = rules.iter().partition(|(s, _)| *s > self.last_service);
        let mut queues: Vec<_> = after
            .into_iter()
            .chain(before)
            .map(|(service, ops)| {
                let last = self.last_cell.get(service);
                let start = last.map_or(0, |last| ops.partition_point(|op| op <= last));
                let turn = ops[start..].iter().chain(&ops[..start]);
                (service, turn.filter(|op| self.spends.is_due(&outpoint_str(op), tip)))
            })
            .collect();
        let (mut picked, mut seen) = (Vec::new(), HashSet::new());
        loop {
            let before = picked.len();
            for (service, queue) in &mut queues {
                if picked.len() >= RULE_CHECKS {
                    return picked;
                }
                if let Some(op) = queue.find(|op| seen.insert(**op)) {
                    picked.push((service.to_string(), *op));
                }
            }
            if picked.len() == before {
                return picked;
            }
        }
    }

    /// The rules that can be read. Other services are reported once.
    fn readable(&mut self, all: Vec<(String, Result<Vec<[u8; 36]>, String>)>) -> Rules {
        let (mut rules, mut errors) = (Rules::new(), HashMap::new());
        for (service, r) in all {
            match r {
                Ok(ops) => rules.push((service, ops)),
                Err(e) => {
                    if self.reported.get(&service) != Some(&e) {
                        tracing::error!(
                            "service 0x{service}: the delete_on_consume rules cannot be read ({e}). They are \
                             not applied, and its jobs are not run; see \"Storage\" in spec/host-interface.md"
                        );
                    }
                    errors.insert(service, e);
                }
            }
        }
        self.reported = errors;
        rules
    }

    /// One round, for a new block: applies the rules whose out point was spent for good. Nothing is checked
    /// while the node is not Synced. Any doubt or error keeps the rule.
    pub async fn round(&mut self, st: &AppState, cfg: &Config, client: &RpcClient) -> Result<(), String> {
        let root = st.net_dir.join(&cfg.storage.path);
        // Copies for the file work outside the async threads are erased when dropped.
        let key = zeroize::Zeroizing::new(st.storage_key);
        let all = {
            let (root, key) = (root.clone(), key.clone());
            blocking(move || storage::rules_by_service(&root, &key)).await?
        };
        let rules = self.readable(all);
        let cells: HashSet<String> =
            rules.iter().flat_map(|(_, ops)| ops).map(outpoint_str).collect();
        self.spends.retain(|op| cells.contains(op));
        self.last_cell.retain(|service, _| rules.iter().any(|(s, _)| s == service));
        st.db.forget_spends(Watch::Rule, &cells, u64::MAX)?;
        if rules.is_empty() {
            return Ok(());
        }
        let Some(tip) = synced_tip(st, cfg, client).await else {
            tracing::debug!("delete_on_consume: not checked, the node is not synced");
            return Ok(());
        };
        let confirmations = cfg.runtime.confirmations;
        let end = Instant::now() + ROUND_TIMEOUT;
        let mut round = Round::new(client);
        for (service, op) in self.pick(&rules, tip) {
            if !round.can_check() || Instant::now() >= end {
                break;
            }
            let cell = outpoint_str(&op);
            self.last_cell.insert(service.clone(), op);
            self.last_service = service;
            let check = self.spends.check(&st.db, &mut round, &cell, tip, confirmations);
            let spend = match tokio::time::timeout(CHECK_TIMEOUT, check).await {
                Ok(Ok(Some(spend))) => spend,
                Ok(Ok(None)) => {
                    // A rule for a cell that can never be spent must not keep one of the service's slots.
                    // Nothing is asked again: the hash of the creating transaction fixes its outputs.
                    if self.spends.never_exists(&cell) {
                        let (root, key) = (root.clone(), key.clone());
                        let errors = blocking(move || apply_unspendable(&root, &key, &op)).await?;
                        for e in errors {
                            tracing::warn!("delete_on_consume: {cell}: {e}");
                        }
                    }
                    continue;
                }
                Ok(Err(e)) => {
                    tracing::debug!("delete_on_consume: {cell}: {}", printable(&e));
                    continue;
                }
                Err(_) => {
                    tracing::debug!("delete_on_consume: {cell}: no answer in time");
                    continue;
                }
            };
            // Everything is asked again directly before the deletion, which cannot be undone.
            let Some(tip) = synced_tip(st, cfg, client).await else {
                return Ok(());
            };
            let mut again = Round::new(client);
            let again = again.still_final(&cell, &spend, tip, confirmations);
            let is_final = matches!(tokio::time::timeout(CHECK_TIMEOUT, again).await, Ok(Ok(true)));
            if !is_final || !guard_synced(st) {
                continue;
            }
            let (root, key) = (root.clone(), key.clone());
            let errors = blocking(move || apply(&root, &key, &op)).await?;
            // With an error, some rules of the cell are left.
            if errors.is_empty() {
                st.db.set_spend(Watch::Rule, &cell, None)?;
            }
            for e in errors {
                tracing::warn!("delete_on_consume: {cell}: {e}");
            }
        }
        Ok(())
    }
}

/// Runs file work (which can wait for a storage lock) outside the async threads.
async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Result<T, String> {
    tokio::task::spawn_blocking(work).await.map_err(|e| format!("storage task: {e}"))
}

/// Applies the rules for a spent cell and logs the deletions; returns the errors.
fn apply(root: &std::path::Path, key: &[u8; 32], op: &[u8; 36]) -> Vec<String> {
    apply_with(root, key, op, storage::apply_outpoint)
}

/// As `apply`, for a cell that can never exist: no marker is left.
fn apply_unspendable(root: &std::path::Path, key: &[u8; 32], op: &[u8; 36]) -> Vec<String> {
    apply_with(root, key, op, storage::apply_unspendable)
}

type Applier = fn(&std::path::Path, &[u8; 32], &[u8; 36], &mut dyn std::io::Write) -> (usize, Vec<String>);

fn apply_with(root: &std::path::Path, key: &[u8; 32], op: &[u8; 36], by: Applier) -> Vec<String> {
    let mut log = Vec::new();
    let (_, errors) = by(root, key, op, &mut log);
    for line in String::from_utf8_lossy(&log).lines() {
        tracing::info!("{line}");
    }
    if !log.is_empty() {
        let path = root.join("deletions.log");
        let written = std::fs::File::options()
            .create(true)
            .append(true)
            .open(&path)
            .and_then(|mut f| std::io::Write::write_all(&mut f, &log));
        if let Err(e) = written {
            tracing::warn!("cannot write {}: {e}", path.display());
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain::CKB;
    use crate::node::r2::R2State;
    use crate::storage::Store;
    use crate::testnode::{key, output, rig, Rig};

    fn store(r: &Rig, c: &str) -> Store {
        let root = r.st.net_dir.join(&r.cfg.storage.path);
        Store::new(&root, &c.repeat(32), r.st.storage_key, 64, 256)
    }

    fn op(cell: &str) -> [u8; 36] {
        crate::jobs::outpoint_bytes(cell).unwrap()
    }

    /// A live cell, and a service with a secret that is deleted when the cell is spent.
    async fn secret() -> (Rig, Store, String) {
        let r = rig().await;
        let cell = r.w.lock().unwrap().add(output(100 * CKB, &key(0x66).1, None), &[]);
        let s = store(&r, "ab");
        s.put(b"k", b"user secret").unwrap();
        s.mark_secret(b"k").unwrap();
        s.delete_on_consume(b"k", &op(&cell)).unwrap();
        (r, s, cell)
    }

    fn kept(s: &Store) -> bool {
        s.get(b"k").unwrap().is_some()
    }

    async fn round(w: &mut RuleWatch, r: &Rig, tip: u64) {
        r.w.lock().unwrap().tip = tip;
        w.round(&r.st, &r.cfg, &RpcClient::new(&r.cfg.node.rpc_url)).await.unwrap();
    }

    fn set_guard(r: &Rig, state: R2State) {
        r.st.node.write().unwrap().report.state = state;
    }

    fn stored(r: &Rig, cell: &str) -> Option<Spend> {
        r.st.db.spend(Watch::Rule, cell).unwrap()
    }

    #[tokio::test]
    async fn audit_p1_13_deletion_waits_for_confirmations() {
        let (r, s, cell) = secret().await;
        assert_eq!(r.cfg.runtime.confirmations, 24);
        let mut w = RuleWatch::new();
        round(&mut w, &r, 1000).await;
        assert!(kept(&s) && stored(&r, &cell).is_none());

        // Spent in block 1001. The block is stored, also for the next start.
        let listed = r.w.lock().unwrap().listed(&cell).clone();
        r.w.lock().unwrap().tip = 1001;
        let first = r.w.lock().unwrap().spend(&cell, 1001);
        round(&mut w, &r, 1001).await;
        let spend = stored(&r, &cell).unwrap();
        assert_eq!((spend.tx_hash.as_str(), spend.block), (first.as_str(), 1001));
        assert_eq!(spend.block_hash, crate::testnode::block_hash(1001));
        let mut w = RuleWatch::new();
        round(&mut w, &r, 1024).await;
        assert!(kept(&s));

        // A reorg removes it and the cell is live again: nothing is deleted at the old depth.
        r.w.lock().unwrap().forget(&first);
        r.w.lock().unwrap().cells.push(listed);
        for tip in [1025, 1100] {
            round(&mut w, &r, tip).await;
            assert!(kept(&s) && stored(&r, &cell).is_none());
        }

        // Spent again in block 1101. A reorg then moves the transaction to block 1110: it counts from there.
        r.w.lock().unwrap().tip = 1101;
        let second = r.w.lock().unwrap().spend(&cell, 1101);
        round(&mut w, &r, 1124).await;
        assert!(kept(&s));
        r.w.lock().unwrap().commit(&second, 1110);
        for tip in [1125, 1133] {
            round(&mut w, &r, tip).await;
            assert!(kept(&s));
            assert_eq!(stored(&r, &cell).unwrap().block, 1110);
        }
        // Deep enough, but its block is not on the main chain.
        r.w.lock().unwrap().blocks.insert(1110, format!("0x{}", "ee".repeat(32)));
        round(&mut w, &r, 1134).await;
        assert!(kept(&s));
        r.w.lock().unwrap().blocks.clear();
        round(&mut w, &r, 1135).await;
        assert!(!kept(&s) && stored(&r, &cell).is_none());
        let log = r.st.net_dir.join(&r.cfg.storage.path).join("deletions.log");
        assert!(std::fs::read_to_string(log).unwrap().contains(&hex::encode(op(&cell))));

        // The cell is live again in the last check before the deletion.
        let (r, s, cell) = secret().await;
        r.w.lock().unwrap().spend(&cell, 900);
        r.w.lock().unwrap().instead = Some(Box::new(|method, n| {
            (method == "get_live_cell" && n == 2).then(|| json!({"status": "live", "cell": null}))
        }));
        let mut w = RuleWatch::new();
        round(&mut w, &r, 1000).await;
        assert!(kept(&s));
        round(&mut w, &r, 1001).await;
        assert!(!kept(&s));
    }

    #[tokio::test]
    async fn audit_p8_4_no_deletion_unless_synced() {
        let dead = json!({"status": "dead", "cell": null});
        // Wrong chain and initial block download, but with a real and deep spend, so
        // that only the state of the node stops the deletion. The guard's last result is still Synced.
        let (r, s, cell) = secret().await;
        {
            let mut w = r.w.lock().unwrap();
            w.spend(&cell, 900);
            w.live.insert(cell.clone(), dead.clone());
            (w.chain, w.ibd) = ("ckb", true);
        }
        let mut w = RuleWatch::new();
        round(&mut w, &r, 1000).await;
        assert!(kept(&s));
        // Only the chain is wrong; only the initial block download is left.
        r.w.lock().unwrap().ibd = false;
        round(&mut w, &r, 1001).await;
        assert!(kept(&s));
        (r.w.lock().unwrap().chain, r.w.lock().unwrap().ibd) = ("ckb_testnet", true);
        round(&mut w, &r, 1002).await;
        assert!(kept(&s));
        // This node is fine, but the guard does not say Synced.
        r.w.lock().unwrap().ibd = false;
        for state in [R2State::Unknown, R2State::Unreachable, R2State::Degraded, R2State::Syncing] {
            set_guard(&r, state);
            round(&mut w, &r, 1003).await;
            assert!(kept(&s));
        }
        // Nothing was asked about the cell until now.
        assert!(!r.w.lock().unwrap().calls.contains_key("get_live_cell"));
        set_guard(&r, R2State::Synced);

        // The node changes to another chain between the check and the deletion.
        let polls = r.w.lock().unwrap().calls["get_blockchain_info"];
        r.w.lock().unwrap().instead = Some(Box::new(move |method, n| {
            (method == "get_blockchain_info" && n == polls + 2)
                .then(|| json!({"chain": "ckb", "is_initial_block_download": false}))
        }));
        round(&mut w, &r, 1004).await;
        assert!(r.w.lock().unwrap().calls["get_blockchain_info"] >= polls + 2);
        assert!(kept(&s));
        // Control: Synced the whole time.
        round(&mut w, &r, 1005).await;
        assert!(!kept(&s));

        // Synced, but `dead` alone is no proof: there is no spending transaction, it spends another cell, or
        // its content does not have its hash.
        let (r, s, cell) = secret().await;
        r.w.lock().unwrap().live.insert(cell.clone(), dead);
        let mut w = RuleWatch::new();
        round(&mut w, &r, 1000).await;
        assert!(kept(&s));
        let lock = key(0x66).1;
        let (spender, other) = {
            let mut n = r.w.lock().unwrap();
            let other = n.add(output(100 * CKB, &lock, None), &[]);
            let other = n.spend(&other, 900);
            (n.spend(&cell, 900), other)
        };
        let real = r.w.lock().unwrap().txs[&spender].clone();
        let mut forged = real.clone();
        forged["transaction"]["outputs"][0]["capacity"] = json!("0x1");
        r.w.lock().unwrap().txs.insert(spender.clone(), forged);
        for tip in 1001..1010 {
            round(&mut w, &r, tip).await;
            assert!(kept(&s));
        }
        assert!(r.w.lock().unwrap().tx_calls.contains_key(&other));
        r.w.lock().unwrap().txs.insert(spender, real);
        for tip in 1010..1030 {
            round(&mut w, &r, tip).await;
        }
        assert!(!kept(&s));
    }

    #[tokio::test]
    async fn audit_p1_12_watch_requests_bounded() {
        let (r, s, cell) = secret().await;
        r.w.lock().unwrap().spend(&cell, 900);
        // "aa": outputs that a real transaction does not have. "cc": transactions that nobody knows.
        let (a, c) = (store(&r, "aa"), store(&r, "cc"));
        let lock = key(0x67).1;
        let big = r.w.lock().unwrap().create(&[(output(100_000 * CKB, &lock, None), vec![1; 100_000])]);
        for n in 1..=256u32 {
            a.delete_on_consume(b"k", &op(&format!("{big}:{n}"))).unwrap();
            let unknown = [[0xee; 28].as_slice(), &n.to_be_bytes(), &[0; 4]].concat();
            c.delete_on_consume(b"k", &unknown.try_into().unwrap()).unwrap();
        }
        let count = |r: &Rig, method: &str| r.w.lock().unwrap().calls.get(method).copied().unwrap_or(0);
        let checks = |r: &Rig| count(r, "get_live_cell");
        let fetched = |r: &Rig| r.w.lock().unwrap().tx_calls.get(&big).copied().unwrap_or(0);
        let mut w = RuleWatch::new();
        let (mut per_round, mut fetches) = (Vec::new(), Vec::new());
        for n in 0..120 {
            let before = (checks(&r), fetched(&r), r.w.lock().unwrap().calls.values().sum::<usize>());
            round(&mut w, &r, 1000 + n).await;
            per_round.push(checks(&r) - before.0);
            fetches.push(fetched(&r) - before.1);
            let all = r.w.lock().unwrap().calls.values().sum::<usize>() - before.2;
            // With the two checks of the node's state, and the last check before the one deletion.
            assert!(all <= ROUND_REQUESTS + 2 * 7 + 5, "{all} requests in round {n}");
            // The services take turns, so the rules of the others do not delay this one.
            assert!(!kept(&s), "round {n}");
        }
        assert!(per_round.iter().all(|n| *n <= RULE_CHECKS + 1), "{per_round:?}");
        assert!(fetches.iter().all(|n| *n <= 1), "{fetches:?}");
        // The outputs that cannot exist are checked once, the unknown ones ever more rarely.
        assert_eq!(fetches[40..].iter().sum::<usize>(), 0);
        let late: usize = per_round[80..].iter().sum();
        assert!(late <= 2 * 256, "{per_round:?}");
        // They are still checked.
        let before = checks(&r);
        round(&mut w, &r, 1300).await;
        assert_eq!(checks(&r) - before, RULE_CHECKS);
        // No rule expired.
        let root = r.st.net_dir.join(&r.cfg.storage.path);
        let rules = storage::rules_by_service(&root, &r.st.storage_key);
        let left: Vec<usize> = rules.iter().map(|(_, ops)| ops.as_ref().unwrap().len()).collect();
        // The rules of "aa" are gone: they named outputs that cannot exist.
        assert_eq!(left, [256]);
    }

    #[tokio::test]
    async fn scan_c60_rules_for_cells_that_can_never_exist_free_their_slots() {
        let r = rig().await;
        let a = store(&r, "aa");
        let lock = key(0x67).1;
        let big = r.w.lock().unwrap().create(&[(output(100_000 * CKB, &lock, None), vec![1; 100])]);
        a.put(b"k0", b"value").unwrap();
        for n in 1..=256u32 {
            let k = format!("k{}", n - 1);
            a.put(k.as_bytes(), b"value").unwrap();
            a.delete_on_consume(k.as_bytes(), &op(&format!("{big}:{n}"))).unwrap();
        }
        let more = a.delete_on_consume(b"other", &op(&format!("{big}:999")));
        assert_eq!(more.unwrap(), crate::storage::Put::QuotaExceeded);
        let mut w = RuleWatch::new();
        for n in 0..6 {
            round(&mut w, &r, 1000 + n).await;
        }
        // The rules are gone, and so are the values that hung on them.
        assert_eq!(a.delete_on_consume(b"other", &op(&format!("{big}:999"))).unwrap(), crate::storage::Put::Ok);
        assert!(a.get(b"k5").unwrap().is_none());
    }

    #[test]
    fn checks_take_turns() {
        let rules: Rules = ["a", "b", "c"]
            .map(|s| {
                let n = if s == "b" { 2 } else { 100 };
                (s.to_string(), (0..n).map(|i| [[s.as_bytes()[0]; 18], [i; 18]].concat().try_into().unwrap()).collect())
            })
            .to_vec();
        let mut w = RuleWatch::new();
        let mut seen: HashSet<[u8; 36]> = HashSet::new();
        for _ in 0..5 {
            let picked = w.pick(&rules, 1);
            assert_eq!(picked.len(), RULE_CHECKS);
            assert_eq!(picked.iter().filter(|(s, _)| s == "b").count(), 2);
            // Only half of the checks are made.
            for (service, op) in &picked[..RULE_CHECKS / 2] {
                w.last_cell.insert(service.clone(), *op);
                w.last_service = service.clone();
                seen.insert(*op);
            }
        }
        assert!(seen.len() > 140, "{}", seen.len());
        // The service after the last one checked is first.
        w.last_service = "b".into();
        assert_eq!(w.pick(&rules, 1)[0].0, "c");
    }
}
