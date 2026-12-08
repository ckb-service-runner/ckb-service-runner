//! The check before every signature (AD2): the runner, wallet, service and publisher keys sign a transaction
//! only after `check` has accepted it.
//!
//! Inputs are verified against their creating transaction, which is rebuilt and hashed locally. Capacity, lock,
//! type and data are taken from that verified output only, never from a cell search or from `get_live_cell`.
//! `chain::sign_wallet_inputs` takes a `Checked` transaction, and only `check` can make one.

use crate::chain::out_point_str;
use crate::failure::Failure;
use crate::node::rpc::RpcClient;
use ckb_jsonrpc_types as json;
use ckb_types::{
    bytes::Bytes,
    core::TransactionView,
    packed::{self, CellOutput, OutPoint, Script},
    prelude::*,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

/// No transaction CSR signs pays a higher fee than this (1 CKB).
pub const MAX_FEE_SHANNONS: u64 = 100_000_000;

/// Bounds of the cache of verified cells.
const CACHE_CELLS: usize = 4096;
const CACHE_DATA_BYTES: usize = 16 * 1024 * 1024;

/// A cell whose content is proven by the hash of its creating transaction. Only this module makes one.
#[derive(Clone, Debug)]
pub struct VerifiedCell {
    out_point: OutPoint,
    output: CellOutput,
    data: Bytes,
}

impl VerifiedCell {
    pub fn out_point(&self) -> &OutPoint {
        &self.out_point
    }

    pub fn capacity(&self) -> u64 {
        self.output.capacity().unpack()
    }

    pub fn lock(&self) -> Script {
        self.output.lock()
    }

    pub fn type_(&self) -> Option<Script> {
        self.output.type_().to_opt()
    }

    pub fn data(&self) -> &Bytes {
        &self.data
    }
}

/// Verified cells of this process. An out point names its content by hash, so an entry never goes stale and
/// is valid for every node.
#[derive(Default)]
struct Cache {
    cells: HashMap<Vec<u8>, VerifiedCell>,
    data_bytes: usize,
}

static CACHE: LazyLock<Mutex<Cache>> = LazyLock::new(Default::default);

fn cached(op: &OutPoint) -> Option<VerifiedCell> {
    let c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    c.cells.get(op.as_slice()).cloned()
}

/// What an entry keeps in memory: its data, its output and the key.
fn entry_bytes(cell: &VerifiedCell) -> usize {
    cell.data.len() + cell.output.as_slice().len() + cell.out_point.as_slice().len()
}

fn remember(cell: &VerifiedCell) {
    // Own copies of every part: a slice of the creating transaction would keep the whole transaction
    // (witnesses included) in memory.
    let (Ok(output), Ok(out_point)) = (
        CellOutput::from_slice(cell.output.as_slice()),
        OutPoint::from_slice(cell.out_point.as_slice()),
    ) else {
        return;
    };
    let cell = VerifiedCell { out_point, output, data: Bytes::copy_from_slice(&cell.data) };
    let len = entry_bytes(&cell);
    if len > CACHE_DATA_BYTES {
        return;
    }
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if c.cells.contains_key(cell.out_point.as_slice()) {
        return;
    }
    if c.cells.len() >= CACHE_CELLS || c.data_bytes.saturating_add(len) > CACHE_DATA_BYTES {
        *c = Cache::default();
    }
    c.data_bytes = c.data_bytes.saturating_add(len);
    c.cells.insert(cell.out_point.as_slice().to_vec(), cell);
}

/// Output `out_point.index` of `tx`, if the locally computed hash of `tx` is `out_point.tx_hash`.
fn output_of(tx: &packed::Transaction, out_point: &OutPoint) -> Result<VerifiedCell, String> {
    if tx.calc_tx_hash().as_slice() != out_point.tx_hash().as_slice() {
        return Err(format!(
            "cell {}: the node's creating transaction does not have this hash",
            out_point_str(out_point)
        ));
    }
    let i: u32 = out_point.index().unpack();
    let raw = tx.raw();
    match (
        raw.outputs().get(i as usize),
        raw.outputs_data().get(i as usize),
    ) {
        (Some(output), Some(data)) => Ok(VerifiedCell {
            out_point: out_point.clone(),
            output,
            data: data.raw_data(),
        }),
        _ => Err(format!(
            "cell {}: its creating transaction has no such output",
            out_point_str(out_point)
        )),
    }
}

/// The creating transaction in a `get_transaction` answer. The `hash` the node reports is dropped unread.
pub(crate) fn transaction_of(answer: &Value) -> Option<packed::Transaction> {
    let t = &answer["transaction"];
    let mut t = t.get("inner").unwrap_or(t).clone();
    t.as_object_mut()?.remove("hash");
    let t: json::Transaction = serde_json::from_value(t).ok()?;
    Some(t.into())
}

/// The verified cell at `out_point`.
pub async fn verify(rpc: &RpcClient, out_point: &OutPoint) -> Result<VerifiedCell, Failure> {
    if let Some(c) = cached(out_point) {
        return Ok(c);
    }
    let name = out_point_str(out_point);
    let hash = format!("0x{}", hex::encode(out_point.tx_hash().as_slice()));
    let answer = rpc
        .call("get_transaction", json!([hash]))
        .await
        .map_err(|e| Failure {
            temporary: e.is_transport(),
            text: format!("cell {name}: get_transaction: {}", printable(&e.to_string())),
        })?;
    let tx = transaction_of(&answer).ok_or_else(|| {
        format!("cell {name}: the node does not know its creating transaction, so it cannot be verified")
    })?;
    let cell = output_of(&tx, out_point)?;
    remember(&cell);
    Ok(cell)
}

/// Output `index` of a transaction CSR built itself (its hash is computed locally).
pub fn own_output(tx: &TransactionView, index: u32) -> Result<VerifiedCell, String> {
    let tx = tx.data();
    let op = OutPoint::new_builder()
        .tx_hash(tx.calc_tx_hash())
        .index(Pack::<packed::Uint32>::pack(&index))
        .build();
    output_of(&tx, &op)
}

/// Text from the node: control characters escaped, at most 300 characters.
pub fn printable(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars().take(300) {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// What an input must be.
#[derive(Clone, Debug)]
pub enum Role {
    /// Exactly this lock, this type (or none) and, if given, this data.
    Exact {
        name: &'static str,
        lock: Script,
        type_: Option<Script>,
        data: Option<Bytes>,
    },
    /// An input of a service's skeleton. The skeleton guard has checked the verified cell; the signer's lock
    /// is never allowed here.
    Skeleton,
}

impl Role {
    /// A plain cell (no type, empty data) of `lock`.
    pub fn plain(name: &'static str, lock: &Script) -> Role {
        Role::Exact {
            name,
            lock: lock.clone(),
            type_: None,
            data: Some(Bytes::new()),
        }
    }
}

/// An input of a transaction to sign: its verified cell and its role.
#[derive(Clone, Debug)]
pub struct Input {
    pub cell: VerifiedCell,
    pub role: Role,
}

impl Input {
    /// Pairs the cell with its role; an error if the cell does not fit the role.
    pub fn new(cell: VerifiedCell, role: Role) -> Result<Input, String> {
        let i = Input { cell, role };
        i.fits()?;
        Ok(i)
    }

    fn fits(&self) -> Result<(), String> {
        let Role::Exact {
            name,
            lock,
            type_,
            data,
        } = &self.role
        else {
            return Ok(());
        };
        let bad = |what: &str| {
            Err(format!(
                "input {} is not a valid {name}: its verified {what} is not the expected one; nothing is signed",
                out_point_str(&self.cell.out_point)
            ))
        };
        if self.cell.lock().as_slice() != lock.as_slice() {
            return bad("lock");
        }
        if self.cell.type_().map(|t| t.as_bytes()) != type_.as_ref().map(|t| t.as_bytes()) {
            return bad("type script");
        }
        if data.as_ref().is_some_and(|d| d != self.cell.data()) {
            return bad("data");
        }
        Ok(())
    }
}

/// An output the finished transaction must have: the cell and its data.
pub type Output = (CellOutput, Bytes);

/// A finished transaction that passed `check`. The fields are private, so nothing else can make one.
#[derive(Clone, Debug)]
pub struct Checked {
    tx: TransactionView,
    inputs: Vec<VerifiedCell>,
    fee: u64,
}

impl Checked {
    pub fn tx(&self) -> &TransactionView {
        &self.tx
    }

    /// The verified cells of the inputs, in order.
    pub fn inputs(&self) -> &[VerifiedCell] {
        &self.inputs
    }

    /// Verified inputs minus outputs.
    pub fn fee(&self) -> u64 {
        self.fee
    }
}

/// Checks a finished transaction: its inputs are exactly `inputs` and each one fits its role, its outputs are
/// exactly `outputs`, and the fee is at most `MAX_FEE_SHANNONS` and at most `max_fee` (the job's limit).
pub fn check(
    tx: TransactionView,
    inputs: Vec<Input>,
    outputs: &[Output],
    max_fee: Option<u64>,
) -> Result<Checked, String> {
    let refuse = |why: String| Err(format!("{why}; nothing is signed"));
    let points: Vec<OutPoint> = tx.input_pts_iter().collect();
    if points.len() != inputs.len()
        || points
            .iter()
            .zip(&inputs)
            .any(|(p, i)| p.as_slice() != i.cell.out_point.as_slice())
    {
        return refuse("the inputs of the transaction are not the verified ones".into());
    }
    for (n, p) in points.iter().enumerate() {
        if points[..n].iter().any(|q| q.as_slice() == p.as_slice()) {
            return refuse(format!("input {} is used twice", out_point_str(p)));
        }
    }
    for i in &inputs {
        i.fits()?;
    }
    if tx.outputs().len() != outputs.len() || tx.outputs_data().len() != outputs.len() {
        return refuse("the transaction does not have the expected number of outputs".into());
    }
    let built = tx.outputs().into_iter().zip(tx.outputs_data());
    for (n, ((o, d), (want, want_data))) in built.zip(outputs).enumerate() {
        if o.as_slice() != want.as_slice() || d.raw_data() != *want_data {
            return refuse(format!("output {n} of the transaction is not the expected one"));
        }
    }
    let total_in = crate::chain::sum_capacity(inputs.iter().map(|i| i.cell.capacity()))?;
    let total_out = crate::chain::sum_capacity(
        tx.outputs()
            .into_iter()
            .map(|o| Unpack::<u64>::unpack(&o.capacity())),
    )?;
    let Some(fee) = total_in.checked_sub(total_out) else {
        return refuse("the outputs hold more than the verified inputs".into());
    };
    if fee > MAX_FEE_SHANNONS {
        return refuse(format!(
            "the fee ({fee} shannons) is above the limit of {MAX_FEE_SHANNONS} shannons"
        ));
    }
    if let Some(max) = max_fee.filter(|m| fee > *m) {
        return refuse(format!(
            "the fee ({fee} shannons) is above the job's max_fee_shannons ({max})"
        ));
    }
    Ok(Checked {
        tx,
        inputs: inputs.into_iter().map(|i| i.cell).collect(),
        fee,
    })
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    /// Whether `part` lies inside the buffer of `whole`.
    fn inside(part: &[u8], whole: &[u8]) -> bool {
        let (p, w) = (part.as_ptr() as usize, whole.as_ptr() as usize);
        p >= w && p + part.len() <= w + whole.len()
    }

    #[test]
    fn scan_c14_cached_cell_does_not_keep_its_transaction() {
        let witness = packed::Bytes::new_builder().extend(vec![7u8; 100_000].into_iter().map(Into::into)).build();
        let tx = packed::Transaction::new_builder()
            .raw(
                packed::RawTransaction::new_builder()
                    .outputs(vec![CellOutput::new_builder().capacity(1234u64).build()].pack())
                    .outputs_data(vec![Bytes::from(vec![1u8, 2, 3]).pack()].pack())
                    .build(),
            )
            .witnesses(vec![witness].pack())
            .build();
        let point = OutPoint::new_builder().tx_hash(tx.calc_tx_hash()).index(0u32).build();
        let cell = output_of(&tx, &point).unwrap();
        // The premise: the parsed cell is a view into the transaction.
        assert!(inside(cell.output.as_slice(), tx.as_slice()));
        remember(&cell);
        let kept = cached(&point).unwrap();
        assert!(!inside(kept.output.as_slice(), tx.as_slice()), "output still points into the transaction");
        assert!(!inside(kept.out_point.as_slice(), tx.as_slice()));
        assert_eq!(kept.capacity(), 1234);
        assert!(entry_bytes(&kept) < 200);
    }
    use crate::testnode::{key, output, rig};

    const CKB: u64 = crate::chain::CKB;

    fn point(op: &str) -> OutPoint {
        let (h, i) = crate::chain::parse_out_point(op).unwrap();
        crate::chain::out_point_from(&h, i).unwrap()
    }

    #[tokio::test]
    async fn audit_a_input_with_wrong_tx_hash_rejected() {
        let r = rig().await;
        let rpc = RpcClient::new(&r.cfg.node.rpc_url);
        let (_, lock) = key(1);
        // Only the locally computed hash counts, not the reported one.
        let op = r.w.lock().unwrap().add(output(100 * CKB, &lock, None), &[]);
        let (hash, _) = crate::chain::parse_out_point(&op).unwrap();
        let honest = r.w.lock().unwrap().txs[&hash].clone();
        let mut forged = honest.clone();
        forged["transaction"]["outputs"][0]["capacity"] = json!("0x1");
        assert_eq!(forged["transaction"]["hash"], json!(hash));
        r.w.lock().unwrap().txs.insert(hash.clone(), forged);
        let e = verify(&rpc, &point(&op)).await.unwrap_err();
        assert!(e.contains("does not have this hash"), "{e}");
        // A failed check is not cached; the real transaction passes, whatever hash the node reports with it.
        let mut other_hash = honest;
        other_hash["transaction"]["hash"] = json!(format!("0x{}", "00".repeat(32)));
        r.w.lock().unwrap().txs.insert(hash.clone(), other_hash);
        assert_eq!(verify(&rpc, &point(&op)).await.unwrap().capacity(), 100 * CKB);
        // No such output, and an unknown transaction.
        assert!(verify(&rpc, &point(&format!("{hash}:1"))).await.is_err());
        let unknown = format!("0x{}:0", hex::encode(rand::random::<[u8; 32]>()));
        assert!(verify(&rpc, &point(&unknown)).await.is_err());
    }

    #[tokio::test]
    async fn audit_a_capacity_taken_from_verified_tx() {
        let r = rig().await;
        let rpc = RpcClient::new(&r.cfg.node.rpc_url);
        let (_, lock) = key(1);
        let (_, foreign) = key(2);
        let cell = output(100_000 * CKB, &lock, Some(&foreign));
        let op = r.w.lock().unwrap().add(cell, &[7, 8]);
        // The listed fields are not used.
        {
            let mut w = r.w.lock().unwrap();
            let c = w.listed(&op);
            c["output"]["capacity"] = json!("0x1");
            c["output"]["lock"] = crate::testnode::script_json(&foreign);
            c["output"]["type"] = Value::Null;
            c["output_data"] = json!("0x");
        }
        let v = verify(&rpc, &point(&op)).await.unwrap();
        assert_eq!(v.capacity(), 100_000 * CKB);
        assert_eq!(v.lock(), lock);
        assert_eq!(v.type_(), Some(foreign));
        assert_eq!(v.data().as_ref(), [7, 8]);
        // The cached cell is the same, and it does not need the node.
        let calls = r.w.lock().unwrap().calls["get_transaction"];
        assert_eq!(verify(&rpc, &point(&op)).await.unwrap().capacity(), 100_000 * CKB);
        assert_eq!(r.w.lock().unwrap().calls["get_transaction"], calls);
        // It does not fit the role of a plain cell.
        assert!(Input::new(v, Role::plain("cell", &lock)).is_err());
    }

    /// A transaction that spends `cells` and pays `out`, with its expected outputs.
    fn spend(cells: &[VerifiedCell], out: u64, to: &Script) -> (TransactionView, Vec<Output>) {
        let o = output(out, to, None);
        let mut b = ckb_types::core::TransactionBuilder::default();
        for c in cells {
            b = b.input(packed::CellInput::new(c.out_point().clone(), 0));
        }
        let tx = b.output(o.clone()).output_data(Bytes::new().pack()).build();
        (tx, vec![(o, Bytes::new())])
    }

    #[tokio::test]
    async fn audit_a_absolute_fee_limit() {
        let r = rig().await;
        let rpc = RpcClient::new(&r.cfg.node.rpc_url);
        let (sk, lock) = key(1);
        let total = 1000 * CKB;
        let op = r.w.lock().unwrap().add(output(total, &lock, None), &[]);
        let v = verify(&rpc, &point(&op)).await.unwrap();
        let run = |out: u64, max: Option<u64>| {
            let (tx, want) = spend(&[v.clone()], out, &lock);
            let input = Input::new(v.clone(), Role::plain("cell", &lock)).unwrap();
            check(tx, vec![input], &want, max)
        };
        let ok = run(total - MAX_FEE_SHANNONS, None).unwrap();
        assert_eq!(ok.fee(), MAX_FEE_SHANNONS);
        crate::chain::sign_wallet_inputs(&ok, 1, &sk).unwrap();
        assert!(run(total - MAX_FEE_SHANNONS - 1, None).unwrap_err().contains("limit"));
        // A job with a higher limit does not raise the absolute one; a lower one counts.
        assert!(run(total - MAX_FEE_SHANNONS - 1, Some(u64::MAX)).is_err());
        assert!(run(total - 1000, Some(999)).unwrap_err().contains("max_fee_shannons"));
        assert!(run(total - 1000, Some(1000)).is_ok());
        assert!(run(total + 1, None).unwrap_err().contains("more than"));

        // Other inputs, the same input twice, or other outputs than expected.
        let input = || Input { cell: v.clone(), role: Role::plain("cell", &lock) };
        let (tx, want) = spend(&[v.clone()], total - 1000, &lock);
        assert!(check(tx.clone(), vec![], &want, None).is_err());
        assert!(check(tx.clone(), vec![input(), input()], &want, None).is_err());
        let (twice, _) = spend(&[v.clone(), v.clone()], total - 1000, &lock);
        assert!(check(twice, vec![input(), input()], &want, None).unwrap_err().contains("twice"));
        let (_, foreign) = key(2);
        let (_, other) = spend(&[v.clone()], total - 1000, &foreign);
        assert!(check(tx, vec![input()], &other, None).unwrap_err().contains("output 0"));
    }

    #[test]
    fn every_field_of_a_role_must_fit() {
        let ((_, lock), (_, other)) = (key(1), key(2));
        let parent = ckb_types::core::TransactionBuilder::default()
            .output(output(100 * CKB, &lock, Some(&other)))
            .output_data(Bytes::from_static(&[7]).pack())
            .build();
        let cell = own_output(&parent, 0).unwrap();
        let fits = |lock: &Script, type_: Option<&Script>, data: Option<&'static [u8]>| {
            let role = Role::Exact {
                name: "cell",
                lock: lock.clone(),
                type_: type_.cloned(),
                data: data.map(Bytes::from_static),
            };
            Input::new(cell.clone(), role).map(|_| ())
        };
        assert!(fits(&lock, Some(&other), Some(&[7])).is_ok());
        assert!(fits(&lock, Some(&other), None).is_ok());
        assert!(fits(&other, Some(&other), Some(&[7])).unwrap_err().contains("lock"));
        assert!(fits(&lock, Some(&lock), Some(&[7])).unwrap_err().contains("type"));
        assert!(fits(&lock, None, Some(&[7])).unwrap_err().contains("type"));
        assert!(fits(&lock, Some(&other), Some(&[])).unwrap_err().contains("data"));
        // `check` looks at the roles again.
        let (tx, want) = spend(&[cell.clone()], 100 * CKB - 1000, &lock);
        let input = Input { cell: cell.clone(), role: Role::plain("cell", &lock) };
        assert!(check(tx, vec![input], &want, None).is_err());
    }

    #[test]
    fn node_text_is_escaped_and_limited() {
        assert_eq!(printable("a\n\u{1b}[0m"), "a\\n\\u{1b}[0m");
        assert_eq!(printable(&"x".repeat(1000)).len(), 300);
    }
}
