//! Keeper jobs: decoding of job cells, discovery, selection by tip rate and `csr jobs plan`.

use crate::chain::{Chain, RawJob, TipInfo};
use crate::config::Config;
use crate::db::{Db, JobCellRow};
use crate::registry::ENABLED;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

/// The longest payload of a job that is run.
pub const JOB_PAYLOAD_MAX: usize = 65536;

/// Bytes a job cell occupies besides its data: the capacity field, and a lock and a type script with
/// 32-byte args.
const JOB_CELL_BYTES: u128 = 8 + 2 * (32 + 1 + 32);

#[derive(Debug, Clone, PartialEq)]
pub enum Trigger {
    OnDemand,
    AtBlock(u64),
    AtEpoch(u64),
    AtTimestamp(u64),
    Every(u64),
}

impl Trigger {
    /// `ondemand`, `at-block:N`, ... as shown in the API.
    pub fn label(&self) -> String {
        match self {
            Trigger::OnDemand => "ondemand".into(),
            Trigger::AtBlock(n) => format!("at-block:{n}"),
            Trigger::AtEpoch(n) => format!("at-epoch:{n}"),
            Trigger::AtTimestamp(n) => format!("at-timestamp:{n}"),
            Trigger::Every(n) => format!("every:{n}"),
        }
    }

    /// Whether the trigger has a valid `since` (`keeper::since_for`): the value has 56 bits, and the
    /// index of an epoch is below its length (a length of 0 means the whole epoch).
    pub fn well_formed(&self) -> bool {
        match *self {
            Trigger::OnDemand => true,
            Trigger::AtBlock(n) | Trigger::Every(n) => n >> 56 == 0,
            Trigger::AtTimestamp(ms) => ms.div_ceil(1000) >> 56 == 0,
            Trigger::AtEpoch(e) => {
                let (index, length) = ((e >> 24) & 0xffff, (e >> 40) & 0xffff);
                e >> 56 == 0 && (length == 0 || index < length)
            }
        }
    }
}

/// A decoded job cell.
#[derive(Debug, Clone, PartialEq)]
pub struct Job {
    pub outpoint: String,
    pub code_hash: String,
    pub trigger: Trigger,
    pub tip_shannons: u64,
    pub max_fee_shannons: u64,
    pub max_cycles: u64,
    pub payload: Vec<u8>,
    pub expiry_block: u64,
    pub refund_lock_hash: Vec<u8>,
    pub remaining_runs: u32,
    pub capacity: u64,
    /// Length of the cell's data.
    pub data_len: usize,
    /// Block that created the cell (the base of `Every`).
    pub block: u64,
}

/// Watch header: "CSRW" ‖ version 1 (one byte) ‖ watched out point (36 bytes: tx hash ‖ index u32 LE).
pub const WATCH_MAGIC: &[u8; 4] = b"CSRW";
pub const WATCH_HEADER_LEN: usize = 41;

/// A payload that starts with the watch header for `outpoint`, followed by `inner`.
#[allow(dead_code)] // used by tests and tools that build watched jobs
pub fn watch_payload(outpoint: &[u8; 36], inner: &[u8]) -> Vec<u8> {
    let mut p = WATCH_MAGIC.to_vec();
    p.push(1);
    p.extend_from_slice(outpoint);
    p.extend_from_slice(inner);
    p
}

/// The watched out point; `None` unless magic, version 1 and length >= 41.
pub fn watch_outpoint(payload: &[u8]) -> Option<[u8; 36]> {
    if payload.len() < WATCH_HEADER_LEN || &payload[..4] != WATCH_MAGIC || payload[4] != 1 {
        return None;
    }
    payload[5..WATCH_HEADER_LEN].try_into().ok()
}

/// `0x<tx hash>:<index>`, the form the node and the database use.
pub fn outpoint_str(op: &[u8; 36]) -> String {
    let index = u32::from_le_bytes(op[32..].try_into().expect("4 bytes"));
    format!("0x{}:{index}", hex::encode(&op[..32]))
}

/// Parses `0x<tx hash>:<index>`.
pub fn outpoint_bytes(s: &str) -> Option<[u8; 36]> {
    let (h, i) = s.split_once(':')?;
    let hash = hex::decode(h.trim_start_matches("0x")).ok()?;
    let index: u32 = i.parse().ok()?;
    let mut out = [0u8; 36];
    out[..32].copy_from_slice(hash.as_slice().try_into().ok()?);
    out[32..].copy_from_slice(&index.to_le_bytes());
    Some(out)
}

/// True if the payload has no watch, or the watched cell is known to be consumed.
pub fn watch_due(payload: &[u8], dead: &HashSet<[u8; 36]>) -> bool {
    watch_outpoint(payload).is_none_or(|op| dead.contains(&op))
}

/// `on-cell-consumed:0x<tx hash>:<index>`.
pub fn watch_label(outpoint: &[u8; 36]) -> String {
    format!("on-cell-consumed:{}", outpoint_str(outpoint))
}

impl Job {
    /// The watched out point of an `OnDemand` job (watch headers on other triggers are ignored).
    pub fn watched(&self) -> Option<[u8; 36]> {
        if self.trigger == Trigger::OnDemand {
            watch_outpoint(&self.payload)
        } else {
            None
        }
    }

    /// The trigger label shown in the API: the watch label for watched jobs.
    pub fn trigger_label(&self) -> String {
        self.watched()
            .map_or_else(|| self.trigger.label(), |op| watch_label(&op))
    }

    /// `(tip / 1e8) / (cycles / 1e6)`: CKB per million cycles. The creator chooses `max_cycles`, so at
    /// least `min_cycles` (`runtime.min_job_cycles`) count.
    pub fn tip_rate(&self, min_cycles: u64) -> f64 {
        let cycles = self.max_cycles.max(min_cycles).max(1);
        (self.tip_shannons as f64 / 1e8) / (cycles as f64 / 1e6)
    }

    /// The funding rule of `csr-job-type`: the occupied capacity and the tip and fee of every remaining run.
    pub fn funded(&self) -> bool {
        let occupied = (JOB_CELL_BYTES + self.data_len as u128) * crate::chain::CKB as u128;
        let per_run = self.tip_shannons as u128 + self.max_fee_shannons as u128;
        // At most 2^32 * 2^65: no overflow.
        self.capacity as u128 >= occupied + self.remaining_runs.max(1) as u128 * per_run
    }
}

fn u32_at(d: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(off..off + 4)?.try_into().ok()?))
}

fn u64_at(d: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(off..off + 8)?.try_into().ok()?))
}

/// Splits a molecule table into its fields (strict: offsets ascending, no trailing bytes).
pub fn table_fields(d: &[u8], count: usize) -> Option<Vec<&[u8]>> {
    if u32_at(d, 0)? as usize != d.len() {
        return None;
    }
    let first = u32_at(d, 4)? as usize;
    if first != 4 + 4 * count {
        return None;
    }
    let mut offs = Vec::new();
    for i in 0..count {
        offs.push(u32_at(d, 4 + 4 * i)? as usize);
    }
    offs.push(d.len());
    let mut out = Vec::new();
    for w in offs.windows(2) {
        out.push(d.get(w[0]..w[1])?);
    }
    Some(out)
}

fn decode_trigger(d: &[u8]) -> Option<Trigger> {
    let id = u32_at(d, 0)?;
    let inner = d.get(4..)?;
    if id == 0 {
        return (inner == [4, 0, 0, 0]).then_some(Trigger::OnDemand);
    }
    let f = table_fields(inner, 1)?;
    let v = u64_at(f[0], 0).filter(|_| f[0].len() == 8)?;
    match id {
        1 => Some(Trigger::AtBlock(v)),
        2 => Some(Trigger::AtEpoch(v)),
        3 => Some(Trigger::AtTimestamp(v)),
        4 => Some(Trigger::Every(v)),
        _ => None,
    }
}

/// Decodes the molecule `Job` of a job cell; `None` if it is malformed.
pub fn decode(raw: &RawJob) -> Option<Job> {
    let f = table_fields(&raw.data, 8)?;
    let payload_len = u32_at(f[4], 0)? as usize;
    if f[4].len() != 4 + payload_len || f[1].len() != 8 || f[6].len() != 32 || f[7].len() != 4 {
        return None;
    }
    Some(Job {
        outpoint: raw.outpoint.clone(),
        code_hash: raw.service_code_hash.clone(),
        trigger: decode_trigger(f[0])?,
        tip_shannons: u64_at(f[1], 0)?,
        max_fee_shannons: u64_at(f[2], 0).filter(|_| f[2].len() == 8)?,
        max_cycles: u64_at(f[3], 0).filter(|_| f[3].len() == 8)?,
        payload: f[4][4..].to_vec(),
        expiry_block: u64_at(f[5], 0).filter(|_| f[5].len() == 8)?,
        refund_lock_hash: f[6].to_vec(),
        remaining_runs: u32_at(f[7], 0)?,
        capacity: raw.capacity,
        data_len: raw.data.len(),
        block: raw.block,
    })
}

/// `number + index / length` of a packed epoch as `(num, den)` parts, cross-multiplied by the caller.
fn epoch_ge(tip: u64, want: u64) -> bool {
    let parts = |e: u64| {
        let (n, i, l) = (e & 0xff_ffff, (e >> 24) & 0xffff, (e >> 40) & 0xffff);
        if l == 0 {
            (n as u128, 0u128, 1u128)
        } else {
            (n as u128, i as u128, l as u128)
        }
    };
    let (tn, ti, tl) = parts(tip);
    let (wn, wi, wl) = parts(want);
    // tn + ti/tl >= wn + wi/wl
    (tn * tl + ti) * wl >= (wn * wl + wi) * tl
}

/// Does the trigger's `since` condition hold at the current tip?
pub fn trigger_due(job: &Job, tip: &TipInfo) -> bool {
    match job.trigger {
        Trigger::OnDemand => true,
        Trigger::AtBlock(n) => tip.number >= n,
        Trigger::AtEpoch(e) => epoch_ge(tip.epoch, e),
        Trigger::AtTimestamp(t) => tip.median_ms / 1000 * 1000 >= t,
        Trigger::Every(k) => tip.number >= job.block.saturating_add(k),
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Exclusion {
    NotAllowlisted,
    Expired,
    ExpiresTooSoon,
    BadTrigger,
    PayloadTooLarge,
    Underfunded,
    TriggerNotDue,
    AboveMaxCycles,
    BelowMinRate,
    ServiceFailing,
    WaitingForCell,
    // Found by the keeper: the `delete_on_consume` rules of the service cannot be read.
    StorageUnreadable,
    // Found by the trial settlement (`keeper.rs`).
    NotVerified,
    RefundLockUnknown,
    FeeAboveLimit,
    CheckFailed,
    RunnerNotReady,
}

impl Exclusion {
    pub fn as_str(self) -> &'static str {
        match self {
            Exclusion::NotAllowlisted => "not_allowlisted",
            Exclusion::Expired => "expired",
            Exclusion::ExpiresTooSoon => "expires_too_soon",
            Exclusion::BadTrigger => "bad_trigger",
            Exclusion::PayloadTooLarge => "payload_too_large",
            Exclusion::Underfunded => "underfunded",
            Exclusion::TriggerNotDue => "trigger_not_due",
            Exclusion::AboveMaxCycles => "above_max_cycles",
            Exclusion::BelowMinRate => "below_min_rate",
            Exclusion::ServiceFailing => "service_failing",
            Exclusion::WaitingForCell => "waiting_for_cell",
            Exclusion::StorageUnreadable => "storage_unreadable",
            Exclusion::NotVerified => "not_verified",
            Exclusion::RefundLockUnknown => "refund_lock_unknown",
            Exclusion::FeeAboveLimit => "fee_above_limit",
            Exclusion::CheckFailed => "check_failed",
            Exclusion::RunnerNotReady => "runner_not_ready",
        }
    }
}

/// Whether a run may start at block `tip`: the job expires more than `margin` blocks later.
pub fn expiry_ok(tip: u64, margin: u64, expiry_block: u64) -> bool {
    tip.checked_add(margin).is_some_and(|t| t < expiry_block)
}

pub struct Plan {
    pub tip: u64,
    pub capacity: u32,
    /// `runtime.min_job_cycles`, for the tip rates.
    pub min_cycles: u64,
    pub selected: Vec<Job>,
    pub excluded: Vec<(Job, Exclusion)>,
}

impl Plan {
    fn sort(&mut self) {
        let min = self.min_cycles;
        self.selected.sort_by(|a, b| {
            b.tip_rate(min)
                .total_cmp(&a.tip_rate(min))
                .then_with(|| a.outpoint.cmp(&b.outpoint))
        });
        self.excluded.sort_by(|a, b| a.0.outpoint.cmp(&b.0.outpoint));
    }

    /// Excludes these jobs, if they are selected or wait only for a watched cell.
    pub fn exclude(&mut self, reasons: &HashMap<String, Exclusion>) {
        if reasons.is_empty() {
            return;
        }
        for (j, r) in &mut self.excluded {
            if let (Exclusion::WaitingForCell, Some(new)) = (*r, reasons.get(&j.outpoint)) {
                *r = *new;
            }
        }
        for j in std::mem::take(&mut self.selected) {
            match reasons.get(&j.outpoint) {
                Some(r) => self.excluded.push((j, *r)),
                None => self.selected.push(j),
            }
        }
        self.sort();
    }

    /// Selects the jobs that waited only for one of these cells.
    pub fn cells_consumed(&mut self, dead: &HashSet<[u8; 36]>) {
        for (j, r) in std::mem::take(&mut self.excluded) {
            if r == Exclusion::WaitingForCell && watch_due(&j.payload, dead) {
                self.selected.push(j);
            } else {
                self.excluded.push((j, r));
            }
        }
        self.sort();
    }

    pub fn to_json(&self) -> Value {
        json!({
            "tip": self.tip,
            "capacity": self.capacity,
            "selected": self.selected.iter().map(|j| json!({
                "outpoint": j.outpoint,
                "code_hash": j.code_hash,
                "tip_shannons": j.tip_shannons,
                "max_cycles": j.max_cycles,
                "tip_rate": j.tip_rate(self.min_cycles),
            })).collect::<Vec<_>>(),
            "excluded": self.excluded.iter().map(|(j, r)| json!({
                "outpoint": j.outpoint,
                "code_hash": j.code_hash,
                "reason": r.as_str(),
            })).collect::<Vec<_>>(),
        })
    }
}

/// Services that are `approved_enabled` in the database **and** in `runtime.allowed_services`.
pub fn allowlist(db: &Db, cfg: &Config) -> Result<Vec<String>, String> {
    let allowed: Vec<String> = cfg
        .runtime
        .allowed_services
        .iter()
        .map(|a| a.trim_start_matches("0x").to_ascii_lowercase())
        .collect();
    Ok(db
        .services()?
        .into_iter()
        .filter(|s| s.status == ENABLED)
        .map(|s| s.id().to_ascii_lowercase())
        .filter(|h| allowed.contains(&h.trim_start_matches("0x").to_string()))
        .collect())
}

/// Applies the exclusion rules that need no node request (first match wins) and orders the rest by tip rate.
/// `failing` = the services that are skipped (`Db::failing_services`). `WaitingForCell` is the last rule, so
/// such a job passes all the others.
pub fn select(
    cfg: &Config,
    allow: &[String],
    tip: &TipInfo,
    dead: &HashSet<[u8; 36]>,
    failing: &HashSet<String>,
    jobs: Vec<Job>,
) -> Plan {
    let rt = &cfg.runtime;
    let mut selected = Vec::new();
    let mut excluded = Vec::new();
    for j in jobs {
        let reason = if !allow.contains(&j.code_hash.to_ascii_lowercase()) {
            Some(Exclusion::NotAllowlisted)
        } else if tip.number >= j.expiry_block {
            Some(Exclusion::Expired)
        } else if !expiry_ok(tip.number, rt.expiry_margin, j.expiry_block) {
            Some(Exclusion::ExpiresTooSoon)
        } else if !j.trigger.well_formed() {
            Some(Exclusion::BadTrigger)
        } else if j.payload.len() > JOB_PAYLOAD_MAX {
            Some(Exclusion::PayloadTooLarge)
        } else if !j.funded() {
            Some(Exclusion::Underfunded)
        } else if !trigger_due(&j, tip) {
            Some(Exclusion::TriggerNotDue)
        } else if j.max_cycles > cfg.limits.max_cycles_per_job {
            Some(Exclusion::AboveMaxCycles)
        } else if j.tip_rate(rt.min_job_cycles) < rt.min_ckb_per_mcycle {
            Some(Exclusion::BelowMinRate)
        } else if failing.contains(&j.code_hash.to_ascii_lowercase()) {
            Some(Exclusion::ServiceFailing)
        } else if j.watched().is_some_and(|_| !watch_due(&j.payload, dead)) {
            Some(Exclusion::WaitingForCell)
        } else {
            None
        };
        match reason {
            Some(r) => excluded.push((j, r)),
            None => selected.push(j),
        }
    }
    let mut plan = Plan {
        tip: tip.number,
        capacity: cfg.limits.max_concurrent_jobs,
        min_cycles: rt.min_job_cycles,
        selected,
        excluded,
    };
    plan.sort();
    plan
}

/// Reads the live job cells and the tip, and computes the plan. The keeper also makes a trial settlement
/// of each selected job before it runs it; this overview does not.
pub async fn plan_now(chain: &Chain, db: &Db, cfg: &Config) -> Result<Plan, String> {
    let tip = chain.tip_info().await?;
    let jobs: Vec<Job> = chain.job_cells().await?.jobs.iter().filter_map(decode).collect();
    let failing = db.failing_services(tip.number)?;
    Ok(select(cfg, &allowlist(db, cfg)?, &tip, &db.watched_dead()?, &failing, jobs))
}

/// Stores a plan as the set of discovered jobs (eligible ones as `discovered`).
pub fn store(db: &Db, plan: &Plan) -> Result<(), String> {
    let row = |j: &Job, reason: Option<Exclusion>| JobCellRow {
        outpoint: j.outpoint.clone(),
        code_hash: j.code_hash.clone(),
        tip_shannons: j.tip_shannons,
        max_cycles: j.max_cycles,
        trigger: j.trigger_label(),
        state: if reason.is_some() {
            "excluded"
        } else {
            "discovered"
        }
        .into(),
        reason: reason.map(|r| r.as_str().to_string()),
    };
    let rows: Vec<JobCellRow> = plan
        .selected
        .iter()
        .map(|j| row(j, None))
        .chain(plan.excluded.iter().map(|(j, r)| row(j, Some(*r))))
        .collect();
    db.replace_job_cells(&rows, plan.tip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tip(n: u64) -> TipInfo {
        TipInfo {
            number: n,
            epoch: 5,
            median_ms: 10_500,
        }
    }

    fn job(op: &str, tip_ckb: u64, cycles: u64, trigger: Trigger) -> Job {
        Job {
            outpoint: op.into(),
            code_hash: "0xaa".into(),
            trigger,
            tip_shannons: tip_ckb * 100_000_000,
            max_fee_shannons: 0,
            max_cycles: cycles,
            payload: vec![],
            expiry_block: 1000,
            refund_lock_hash: vec![0; 32],
            remaining_runs: 1,
            capacity: u64::MAX,
            data_len: 116,
            block: 10,
        }
    }

    fn table(fields: &[Vec<u8>]) -> Vec<u8> {
        let header = 4 + 4 * fields.len();
        let mut out = ((header + fields.iter().map(Vec::len).sum::<usize>()) as u32)
            .to_le_bytes()
            .to_vec();
        let mut off = header;
        for f in fields {
            out.extend_from_slice(&(off as u32).to_le_bytes());
            off += f.len();
        }
        fields.iter().for_each(|f| out.extend_from_slice(f));
        out
    }

    #[test]
    fn js_sdk_vectors_decode() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../sdk/js/test/vectors.json");
        let vectors: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let vectors = vectors.as_array().unwrap();
        assert!(vectors.len() >= 6);
        let num = |v: &serde_json::Value| v.as_str().unwrap().parse::<u64>().unwrap();
        let hex = |s: &str| -> Vec<u8> {
            (2..s.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
                .collect()
        };
        for v in vectors {
            let input = &v["job"];
            let raw = RawJob {
                outpoint: "0x01:0".into(),
                service_code_hash: "0xaa".into(),
                capacity: 1,
                block: 2,
                data: hex(v["encoded"].as_str().unwrap()),
            };
            let j = decode(&raw).expect("runner decodes the SDK encoding");
            let t = &input["trigger"];
            let expected = match t["kind"].as_str().unwrap() {
                "OnDemand" => Trigger::OnDemand,
                "AtBlock" => Trigger::AtBlock(num(&t["block"])),
                "AtEpoch" => Trigger::AtEpoch(num(&t["epoch"])),
                "AtTimestamp" => Trigger::AtTimestamp(num(&t["timestampMs"])),
                "Every" => Trigger::Every(num(&t["blocks"])),
                k => panic!("unknown kind {k}"),
            };
            assert_eq!(j.trigger, expected);
            assert_eq!(j.tip_shannons, num(&input["tipShannons"]));
            assert_eq!(j.max_fee_shannons, num(&input["maxFeeShannons"]));
            assert_eq!(j.max_cycles, num(&input["maxCycles"]));
            assert_eq!(j.payload, hex(input["payload"].as_str().unwrap()));
            assert_eq!(j.expiry_block, num(&input["expiryBlock"]));
            assert_eq!(j.refund_lock_hash, hex(input["refundLockHash"].as_str().unwrap()));
            assert_eq!(j.remaining_runs as u64, input["remainingRuns"].as_u64().unwrap());
        }
    }

    #[test]
    fn decodes_job_data() {
        let mut trig = 4u32.to_le_bytes().to_vec();
        trig.extend(table(&[7u64.to_le_bytes().to_vec()]));
        let data = table(&[
            trig,
            5u64.to_le_bytes().to_vec(),
            6u64.to_le_bytes().to_vec(),
            7u64.to_le_bytes().to_vec(),
            [2u32.to_le_bytes().to_vec(), vec![1, 2]].concat(),
            9u64.to_le_bytes().to_vec(),
            vec![3; 32],
            4u32.to_le_bytes().to_vec(),
        ]);
        let raw = RawJob {
            outpoint: "0x01:0".into(),
            service_code_hash: "0xaa".into(),
            capacity: 1,
            block: 2,
            data: data.clone(),
        };
        let j = decode(&raw).unwrap();
        assert_eq!(j.trigger, Trigger::Every(7));
        assert_eq!(
            (j.tip_shannons, j.max_fee_shannons, j.max_cycles),
            (5, 6, 7)
        );
        assert_eq!(j.payload, vec![1, 2]);
        assert_eq!((j.expiry_block, j.remaining_runs), (9, 4));
        let mut bad = data;
        bad.push(0);
        assert!(decode(&RawJob { data: bad, ..raw }).is_none());
    }

    #[test]
    fn triggers() {
        let t = tip(100);
        assert!(trigger_due(&job("a", 1, 1, Trigger::OnDemand), &t));
        assert!(trigger_due(&job("a", 1, 1, Trigger::AtBlock(100)), &t));
        assert!(!trigger_due(&job("a", 1, 1, Trigger::AtBlock(101)), &t));
        assert!(trigger_due(&job("a", 1, 1, Trigger::Every(90)), &t));
        assert!(!trigger_due(&job("a", 1, 1, Trigger::Every(91)), &t));
        assert!(trigger_due(
            &job("a", 1, 1, Trigger::AtTimestamp(10_000)),
            &t
        ));
        assert!(!trigger_due(
            &job("a", 1, 1, Trigger::AtTimestamp(11_000)),
            &t
        ));
        assert!(trigger_due(&job("a", 1, 1, Trigger::AtEpoch(5)), &t));
        assert!(!trigger_due(&job("a", 1, 1, Trigger::AtEpoch(6)), &t));
    }

    #[test]
    fn orders_by_rate_then_outpoint_and_excludes_in_order() {
        let mut cfg = Config::default();
        cfg.runtime.min_ckb_per_mcycle = 0.5;
        cfg.limits.max_cycles_per_job = 70_000_000;
        let allow = vec!["0xaa".to_string()];
        let mut foreign = job("f", 100, 1_000_000, Trigger::OnDemand);
        foreign.code_hash = "0xbb".into();
        let mut expired = job("e", 100, 1_000_000, Trigger::AtBlock(5000));
        expired.expiry_block = 50;
        let jobs = vec![
            job("b", 10, 10_000_000, Trigger::OnDemand),
            job("a", 10, 10_000_000, Trigger::OnDemand),
            job("c", 50, 10_000_000, Trigger::OnDemand),
            job("low", 1, 10_000_000, Trigger::OnDemand),
            job("big", 100, 100_000_000, Trigger::OnDemand),
            job("nd", 10, 1_000_000, Trigger::AtBlock(5000)),
            foreign,
            expired,
        ];
        let p = select(&cfg, &allow, &tip(100), &HashSet::new(), &HashSet::new(), jobs);
        let sel: Vec<_> = p.selected.iter().map(|j| j.outpoint.as_str()).collect();
        assert_eq!(sel, ["c", "a", "b"]);
        let why: std::collections::HashMap<_, _> = p
            .excluded
            .iter()
            .map(|(j, r)| (j.outpoint.as_str(), r.as_str()))
            .collect();
        assert_eq!(why["low"], "below_min_rate");
        assert_eq!(why["big"], "above_max_cycles");
        assert_eq!(why["nd"], "trigger_not_due");
        assert_eq!(why["f"], "not_allowlisted");
        assert_eq!(why["e"], "expired");
    }

    #[test]
    fn triggers_without_a_valid_since_are_refused() {
        let epoch = |number: u64, index: u64, length: u64| Trigger::AtEpoch(number | index << 24 | length << 40);
        for ok in [epoch(5, 0, 0), epoch(5, 3, 0), epoch(5, 3, 4), Trigger::Every(0), Trigger::AtBlock(1 << 55)] {
            assert!(ok.well_formed(), "{ok:?}");
        }
        for bad in [epoch(0, 4, 4), epoch(0, 9, 4), Trigger::AtEpoch(1 << 56), Trigger::AtBlock(1 << 56)] {
            assert!(!bad.well_formed(), "{bad:?}");
        }
        let cfg = Config::default();
        let j = job("a", 1, 1, epoch(0, 4, 4));
        assert!(trigger_due(&j, &tip(100)));
        let none = HashSet::new();
        let p = select(&cfg, &["0xaa".into()], &tip(100), &HashSet::new(), &none, vec![j]);
        assert!(p.selected.is_empty());
        assert_eq!(p.excluded[0].1, Exclusion::BadTrigger);
    }

    #[test]
    fn funding_rule_matches_the_job_type() {
        let mut j = job("a", 2, 1, Trigger::Every(1));
        (j.max_fee_shannons, j.remaining_runs) = (1000, 3);
        let need = (8 + 65 + 65 + 116) * 100_000_000 + 3 * (200_000_000 + 1000);
        j.capacity = need;
        assert!(j.funded());
        j.capacity = need - 1;
        assert!(!j.funded());
        // The sum does not wrap.
        (j.capacity, j.tip_shannons, j.remaining_runs) = (u64::MAX, u64::MAX, u32::MAX);
        assert!(!j.funded());
    }
}

#[cfg(test)]
#[path = "../../acceptance/aiworker-csr-cell-consumed-trigger/watch_tests.rs"]
mod aiworker_watch_tests;
