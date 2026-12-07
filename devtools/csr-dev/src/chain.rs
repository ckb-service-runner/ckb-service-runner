//! Chain access: cells, transaction building, signing and waiting for commitment.

use crate::keys::{h, script_hash, sighash_lock, Key, SIGHASH_CODE_HASH};
use crate::rpc::{hex_u64, Rpc};
use ckb_hash::{blake2b_256, new_blake2b};
use ckb_jsonrpc_types as json;
use ckb_types::{
    bytes::Bytes,
    core::{DepType, ScriptHashType, TransactionBuilder, TransactionView},
    packed::{self, CellDep, CellInput, CellOutput, OutPoint, Script, WitnessArgs},
    prelude::*,
    H256,
};
use secp256k1::{Message, Secp256k1};
use serde_json::{json, Value};

pub const CKB: u64 = 100_000_000;
const TYPE_ID_CODE_HASH: [u8; 32] = {
    let mut a = [0u8; 32];
    let s = b"TYPE_ID";
    let mut i = 0;
    while i < s.len() {
        a[25 + i] = s[i];
        i += 1;
    }
    a
};

/// Genesis block hash of the public CKB testnet.
pub const TESTNET_GENESIS: &str =
    "0x10639e0895502b5688a6be8cf69460d76541bfa4821629d86d62ba0aae3f9606";
/// A header newer than the local clock by more than this is not trusted (ms).
pub const MAX_HEADER_AHEAD_MS: u64 = 10 * 60 * 1000;

pub struct Chain {
    pub rpc: Rpc,
    pub devnet: bool,
}

#[derive(Clone)]
pub struct LiveCell {
    pub out_point: OutPoint,
    pub capacity: u64,
}

pub struct Out {
    pub capacity: u64,
    pub lock: Script,
    pub type_: Option<Script>,
    pub data: Vec<u8>,
    /// Make `type_` a Type ID script (args filled in from the first input).
    pub type_id: bool,
}

pub fn out_point(tx_hash: &str, index: u32) -> Result<OutPoint, String> {
    let hash: H256 = tx_hash
        .trim_start_matches("0x")
        .parse()
        .map_err(|e| format!("bad tx hash {tx_hash}: {e}"))?;
    Ok(OutPoint::new_builder()
        .tx_hash(hash.pack())
        .index(Pack::<packed::Uint32>::pack(&index))
        .build())
}

pub fn type_id_script(args: &[u8]) -> Script {
    Script::new_builder()
        .code_hash(TYPE_ID_CODE_HASH.pack())
        .hash_type(packed::Byte::new(ScriptHashType::Type as u8))
        .args(Bytes::copy_from_slice(args).pack())
        .build()
}

pub fn occupied(lock: &Script, type_: &Option<Script>, data_len: usize) -> u64 {
    let script = |s: &Script| 32 + 1 + s.args().raw_data().len() as u64;
    8 + script(lock) + type_.as_ref().map(script).unwrap_or(0) + data_len as u64
}

impl Chain {
    /// Connects and refuses everything but a dev chain or testnet.
    pub fn connect(url: &str) -> Result<Chain, String> {
        let rpc = Rpc::new(url)?;
        let info = rpc.call("get_blockchain_info", json!([]))?;
        let name = info["chain"].as_str().unwrap_or("").to_string();
        if name != "ckb_dev" && name != "ckb_testnet" {
            return Err(format!(
                "refusing to run: node reports chain '{name}', csr-dev only works on ckb_dev or ckb_testnet"
            ));
        }
        let devnet = name == "ckb_dev";
        // The name comes from the node; on testnet the genesis block must also be the real one.
        if !devnet {
            let genesis = rpc.call("get_block_hash", json!(["0x0"]))?;
            if genesis.as_str().map(str::to_ascii_lowercase).as_deref() != Some(TESTNET_GENESIS) {
                return Err(
                    "refusing to run: the node says ckb_testnet but its genesis block is not the testnet genesis"
                        .into(),
                );
            }
        }
        Ok(Chain { rpc, devnet })
    }

    pub fn network_name(&self) -> &'static str {
        if self.devnet {
            "devnet"
        } else {
            "testnet"
        }
    }

    /// Timestamp (ms) and hash of the tip header, e.g. for a header dep. The hash is computed from the
    /// header's fields here, and a timestamp ahead of the local clock is refused.
    pub fn tip_header(&self) -> Result<(u64, packed::Byte32), String> {
        let header = self.rpc.call("get_tip_header", json!([]))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        checked_header(&header, now)
    }

    pub fn wait_indexer(&self) -> Result<(), String> {
        for _ in 0..200 {
            let tip = self.rpc.tip_number()?;
            let it = self.rpc.call("get_indexer_tip", json!([]))?;
            if it.is_object() && hex_u64(&it["block_number"])? >= tip {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        Err("indexer does not catch up with the tip".into())
    }

    /// Pure cells (no type script, no data) under exactly this lock script.
    pub fn plain_cells(&self, lock: &Script) -> Result<Vec<LiveCell>, String> {
        self.wait_indexer()?;
        let key = json!({
            "script": json::Script::from(lock.clone()),
            "script_type": "lock",
            "script_search_mode": "exact",
            "filter": {"script_len_range": ["0x0", "0x1"], "output_data_len_range": ["0x0", "0x1"]},
            "with_data": true,
        });
        let r = self
            .rpc
            .call("get_cells", json!([key, "asc", "0x400", Value::Null]))?;
        let mut cells = Vec::new();
        for c in r["objects"].as_array().ok_or("get_cells: no objects")? {
            let l: Result<json::Script, _> = serde_json::from_value(c["output"]["lock"].clone());
            let plain = c["output"]["type"].is_null()
                && c["output_data"].as_str().is_some_and(|d| d == "0x")
                && l.is_ok_and(|l| Script::from(l) == *lock);
            if !plain {
                continue;
            }
            cells.push(LiveCell {
                out_point: out_point(
                    c["out_point"]["tx_hash"].as_str().unwrap_or(""),
                    hex_u64(&c["out_point"]["index"])? as u32,
                )?,
                capacity: hex_u64(&c["output"]["capacity"])?,
            });
        }
        Ok(cells)
    }

    /// The output `op` as recorded in its creating transaction, which is hashed here: nothing the node
    /// says about the cell itself is used. Returns `(capacity, lock, type, data)`.
    pub fn verified_output(
        &self,
        op: &OutPoint,
    ) -> Result<(u64, Script, Option<Script>, Vec<u8>), String> {
        let hash = format!("0x{}", hex::encode(op.tx_hash().as_slice()));
        let r = self.rpc.call("get_transaction", json!([hash]))?;
        let tx: json::TransactionView = serde_json::from_value(r["transaction"].clone())
            .map_err(|e| format!("get_transaction {hash}: {e}"))?;
        let tx = packed::Transaction::from(tx.inner);
        if tx.calc_tx_hash().as_slice() != op.tx_hash().as_slice() {
            return Err(format!("the node's transaction for {hash} does not hash to it"));
        }
        let raw = tx.raw();
        let i: u32 = op.index().unpack();
        let out = raw
            .outputs()
            .get(i as usize)
            .ok_or_else(|| format!("{hash} has no output {i}"))?;
        let data = tx
            .raw()
            .outputs_data()
            .get(i as usize)
            .map(|d| d.raw_data().to_vec())
            .ok_or_else(|| format!("{hash} has no data for output {i}"))?;
        Ok((out.capacity().unpack(), out.lock(), out.type_().to_opt(), data))
    }

    /// Like `verified_output`, and the cell must be a plain cell (no type, no data) of exactly `lock`.
    pub fn verified_plain_capacity(&self, op: &OutPoint, lock: &Script) -> Result<u64, String> {
        let (cap, l, t, d) = self.verified_output(op)?;
        if l != *lock || t.is_some() || !d.is_empty() {
            return Err("an input is not a plain cell of the key's lock; refusing to sign".into());
        }
        Ok(cap)
    }

    /// First live cell with this type script, with its data.
    pub fn cell_by_type(
        &self,
        type_: &Script,
    ) -> Result<Option<(LiveCell, Vec<u8>, Script)>, String> {
        self.wait_indexer()?;
        let key = json!({
            "script": json::Script::from(type_.clone()),
            "script_type": "type",
            "script_search_mode": "exact",
            "with_data": true,
        });
        let r = self
            .rpc
            .call("get_cells", json!([key, "asc", "0x1", Value::Null]))?;
        let Some(c) = r["objects"].as_array().and_then(|a| a.first()) else {
            return Ok(None);
        };
        let lock: json::Script =
            serde_json::from_value(c["output"]["lock"].clone()).map_err(|e| e.to_string())?;
        let data = hex::decode(
            c["output_data"]
                .as_str()
                .unwrap_or("0x")
                .trim_start_matches("0x"),
        )
        .map_err(|e| e.to_string())?;
        let cell = LiveCell {
            out_point: out_point(
                c["out_point"]["tx_hash"].as_str().unwrap_or(""),
                hex_u64(&c["out_point"]["index"])? as u32,
            )?,
            capacity: hex_u64(&c["output"]["capacity"])?,
        };
        Ok(Some((cell, data, lock.into())))
    }

    pub fn live_cell(
        &self,
        op: &OutPoint,
        with_data: bool,
    ) -> Result<Option<json::CellWithStatus>, String> {
        let jop = json::OutPoint::from(op.clone());
        let r = self.rpc.call("get_live_cell", json!([jop, with_data]))?;
        let c: json::CellWithStatus = serde_json::from_value(r).map_err(|e| e.to_string())?;
        Ok(if c.status == "live" { Some(c) } else { None })
    }

    /// Cell dep of the secp256k1_blake160 dep group (found in the genesis block).
    pub fn secp_dep(&self) -> Result<CellDep, String> {
        let block = self.rpc.call("get_block_by_number", json!(["0x0"]))?;
        let block: json::BlockView = serde_json::from_value(block).map_err(|e| e.to_string())?;
        for tx in &block.transactions {
            for (i, data) in tx.inner.outputs_data.iter().enumerate() {
                let Ok(vec) = packed::OutPointVec::from_slice(data.as_bytes()) else {
                    continue;
                };
                let mut is_secp = false;
                for member in vec.into_iter() {
                    let Some(info) = self.live_cell(&member, false)?.and_then(|c| c.cell) else {
                        continue;
                    };
                    let ty = info.output.type_.map(packed::Script::from);
                    is_secp |= ty.map(|t| t.calc_script_hash().unpack()) == Some(SIGHASH_CODE_HASH);
                }
                if is_secp {
                    let op = OutPoint::new_builder()
                        .tx_hash(tx.hash.pack())
                        .index(Pack::<packed::Uint32>::pack(&(i as u32)))
                        .build();
                    return Ok(CellDep::new_builder()
                        .out_point(op)
                        .dep_type(packed::Byte::new(DepType::DepGroup as u8))
                        .build());
                }
            }
        }
        Err("secp256k1_blake160 dep group not found in the genesis block".into())
    }

    /// Code cell dep of the genesis output whose type script hash is `type_hash` (e.g. the DAO).
    pub fn genesis_code_dep(&self, type_hash: &[u8]) -> Result<CellDep, String> {
        let block = self.rpc.call("get_block_by_number", json!(["0x0"]))?;
        let block: json::BlockView = serde_json::from_value(block).map_err(|e| e.to_string())?;
        for tx in &block.transactions {
            for (i, o) in tx.inner.outputs.iter().enumerate() {
                let Some(t) = o.type_.clone() else { continue };
                if packed::Script::from(t).calc_script_hash().as_slice() == type_hash {
                    let op = OutPoint::new_builder()
                        .tx_hash(tx.hash.pack())
                        .index(Pack::<packed::Uint32>::pack(&(i as u32)))
                        .build();
                    return Ok(CellDep::new_builder()
                        .out_point(op)
                        .dep_type(packed::Byte::new(DepType::Code as u8))
                        .build());
                }
            }
        }
        Err(format!("no genesis cell with type hash {}", h(type_hash)))
    }

    /// Spends the key's plain cells to pay `outs` plus the fee; change goes back to the key.
    pub fn build_funded(
        &self,
        key: &Key,
        outs: Vec<Out>,
        deps: Vec<CellDep>,
    ) -> Result<TransactionView, String> {
        self.build_funded_with(key, outs, deps, vec![])
    }

    /// `build_funded` with header deps (block hashes).
    pub fn build_funded_with(
        &self,
        key: &Key,
        mut outs: Vec<Out>,
        mut deps: Vec<CellDep>,
        header_deps: Vec<packed::Byte32>,
    ) -> Result<TransactionView, String> {
        deps.insert(0, self.secp_dep()?);
        let need: u64 = outs.iter().map(|o| o.capacity).sum();
        let lock = key.lock();
        let change_min = occupied(&lock, &None, 0);
        let cells = self.plain_cells(&lock)?;
        let mut picked = Vec::new();
        let mut have = 0u64;
        // Fee reserve: generous upper bound, the exact fee is taken from the change below.
        let reserve = 2 * CKB;
        for c in cells {
            if have >= need + reserve + change_min {
                break;
            }
            // The capacity comes from the creating transaction, not from the node's cell listing.
            let cap = self.verified_plain_capacity(&c.out_point, &lock)?;
            have += cap;
            picked.push(LiveCell { capacity: cap, ..c });
        }
        if have < need + reserve + change_min {
            return Err(format!(
                "insufficient funds: have {have} shannons, need {}",
                need + reserve + change_min
            ));
        }
        outs.push(Out {
            capacity: have - need,
            lock,
            type_: None,
            data: vec![],
            type_id: false,
        });
        let inputs: Vec<CellInput> = picked
            .iter()
            .map(|c| CellInput::new(c.out_point.clone(), 0))
            .collect();
        let build = |outs: &[Out]| -> TransactionView {
            let mut b = TransactionBuilder::default()
                .cell_deps(deps.clone())
                .header_deps(header_deps.clone())
                .inputs(inputs.clone());
            for (i, o) in outs.iter().enumerate() {
                let type_ = if o.type_id {
                    let mut hasher = new_blake2b();
                    hasher.update(inputs[0].as_slice());
                    hasher.update(&(i as u64).to_le_bytes());
                    let mut id = [0u8; 32];
                    hasher.finalize(&mut id);
                    // `type_` names the Type ID script (e.g. `csr-config-type`); without it the built-in one.
                    Some(match &o.type_ {
                        Some(t) => t
                            .clone()
                            .as_builder()
                            .args(Bytes::copy_from_slice(&id).pack())
                            .build(),
                        None => type_id_script(&id),
                    })
                } else {
                    o.type_.clone()
                };
                let out = CellOutput::new_builder()
                    .capacity(Pack::<packed::Uint64>::pack(&o.capacity))
                    .lock(o.lock.clone())
                    .type_(type_.pack())
                    .build();
                b = b
                    .output(out)
                    .output_data(Bytes::from(o.data.clone()).pack());
            }
            b.build()
        };
        let probe = sign_sighash(&build(&outs), &(0..inputs.len()).collect::<Vec<_>>(), key)?;
        let fee = fee_for(&probe);
        let last = outs.len() - 1;
        outs[last].capacity -= fee;
        sign_sighash(&build(&outs), &(0..inputs.len()).collect::<Vec<_>>(), key)
    }

    /// Spends `cells` (all of the key's lock, `total` capacity) into one cell of the key's lock; the fee
    /// comes out of it.
    pub fn build_spend(
        &self,
        key: &Key,
        cells: &[(OutPoint, u64)],
        total: u64,
    ) -> Result<TransactionView, String> {
        let lock = key.lock();
        let dep = self.secp_dep()?;
        let build = |cap: u64| -> TransactionView {
            TransactionBuilder::default()
                .cell_dep(dep.clone())
                .inputs(cells.iter().map(|(op, _)| CellInput::new(op.clone(), 0)))
                .output(
                    CellOutput::new_builder()
                        .capacity(Pack::<packed::Uint64>::pack(&cap))
                        .lock(lock.clone())
                        .build(),
                )
                .output_data(Bytes::new().pack())
                .build()
        };
        let group: Vec<usize> = (0..cells.len()).collect();
        let fee = fee_for(&sign_sighash(&build(total), &group, key)?);
        let cap = total
            .checked_sub(fee)
            .ok_or("the cells cannot pay the fee")?;
        sign_sighash(&build(cap), &group, key)
    }

    pub fn send(&self, tx: &TransactionView) -> Result<String, String> {
        let jtx = json::TransactionView::from(tx.clone()).inner;
        let r = self
            .rpc
            .call("send_transaction", json!([jtx, "passthrough"]))?;
        let got = r.as_str().unwrap_or("").to_ascii_lowercase();
        let want = format!("0x{}", hex::encode(tx.hash().as_slice()));
        if got != want {
            return Err(format!("the node answered with transaction hash {got}, expected {want}"));
        }
        Ok(want)
    }

    /// Sends and waits until committed (devnet: mines blocks meanwhile).
    pub fn send_and_wait(&self, tx: &TransactionView) -> Result<String, String> {
        let hash = self.send(tx)?;
        self.wait_committed(&hash)?;
        Ok(hash)
    }

    /// Like `send_and_wait`, and writes one progress line to `w` right after the transaction is sent and one
    /// when it is committed: the step, the tx hash, the out point of output `index` and its capacity. After a
    /// stop, the "sent" lines name the transactions that may be on chain without a deployments file.
    pub fn send_and_wait_reporting(
        &self,
        tx: &TransactionView,
        step: &str,
        index: u32,
        w: &mut dyn std::io::Write,
    ) -> Result<String, String> {
        let capacity = tx
            .output(index as usize)
            .map(|o| Unpack::<u64>::unpack(&o.capacity()))
            .ok_or_else(|| format!("{step}: the transaction has no output {index}"))?;
        let hash = self.send(tx)?;
        let line = |state: &str| progress_line(state, step, &hash, index, capacity);
        // Progress output must never stop a deployment that is under way.
        let _ = writeln!(w, "{}", line("sent"));
        let _ = w.flush();
        self.wait_committed(&hash)?;
        let _ = writeln!(w, "{}", line("committed"));
        let _ = w.flush();
        Ok(hash)
    }

    /// Waits until the transaction `hash` is committed and the indexer has caught up.
    fn wait_committed(&self, hash: &str) -> Result<(), String> {
        for _ in 0..120 {
            let r = self.rpc.call("get_transaction", json!([hash]))?;
            match r["tx_status"]["status"].as_str() {
                Some("committed") => {
                    return self.wait_indexer();
                }
                Some("rejected") => {
                    return Err(format!("transaction rejected: {}", r["tx_status"]))
                }
                _ => {}
            }
            if self.devnet {
                self.rpc.call("generate_block", json!([]))?;
                std::thread::sleep(std::time::Duration::from_millis(100));
            } else {
                std::thread::sleep(std::time::Duration::from_secs(5));
            }
        }
        Err(format!("transaction {hash} was not committed in time"))
    }
}

/// One `deploy-contracts` progress line: `<state>: <step>, tx <hash>, out point <hash>:<index>, capacity <CKB>`.
pub fn progress_line(state: &str, step: &str, tx_hash: &str, index: u32, capacity: u64) -> String {
    format!(
        "{state}: {step}, tx {tx_hash}, out point {tx_hash}:{index}, capacity {}.{:08} CKB",
        capacity / CKB,
        capacity % CKB
    )
}

/// Checks a `get_tip_header` / `get_header` answer: the hash is computed from the header fields and the
/// timestamp must not be more than `MAX_HEADER_AHEAD_MS` ahead of `now_ms` (the local clock).
pub fn checked_header(header: &Value, now_ms: u64) -> Result<(u64, packed::Byte32), String> {
    let hv: json::HeaderView =
        serde_json::from_value(header.clone()).map_err(|e| format!("bad header: {e}"))?;
    let local = packed::Header::from(hv.inner.clone()).calc_header_hash();
    if local.as_slice() != hv.hash.as_bytes() {
        return Err("the node's header does not hash to the hash it reports".into());
    }
    let ts: u64 = hv.inner.timestamp.into();
    if ts > now_ms.saturating_add(MAX_HEADER_AHEAD_MS) {
        return Err("the tip header's timestamp is ahead of the local clock; refusing to use it".into());
    }
    Ok((ts, local))
}

/// 2 shannons per byte (the node's minimum is 1) plus a constant.
pub fn fee_for(tx: &TransactionView) -> u64 {
    tx.data().as_slice().len() as u64 * 2 + 1000
}

/// Signs the sighash group `group` (input indexes, all with the same lock) with `key`.
pub fn sign_sighash(
    tx: &TransactionView,
    group: &[usize],
    key: &Key,
) -> Result<TransactionView, String> {
    let n_inputs = tx.inputs().len();
    let mut witnesses: Vec<Bytes> = tx.witnesses().into_iter().map(|w| w.raw_data()).collect();
    while witnesses.len() < n_inputs {
        witnesses.push(Bytes::new());
    }
    let first = *group.first().ok_or("empty signing group")?;
    let args = if witnesses[first].is_empty() {
        WitnessArgs::default()
    } else {
        WitnessArgs::from_slice(&witnesses[first])
            .map_err(|e| format!("bad witness {first}: {e}"))?
    };
    let placeholder = args
        .clone()
        .as_builder()
        .lock(Some(Bytes::from(vec![0u8; 65])).pack())
        .build();
    let mut hasher = new_blake2b();
    hasher.update(tx.hash().as_slice());
    hasher.update(&(placeholder.as_bytes().len() as u64).to_le_bytes());
    hasher.update(&placeholder.as_bytes());
    for &i in &group[1..] {
        hasher.update(&(witnesses[i].len() as u64).to_le_bytes());
        hasher.update(&witnesses[i]);
    }
    for w in witnesses.iter().skip(n_inputs) {
        hasher.update(&(w.len() as u64).to_le_bytes());
        hasher.update(w);
    }
    let mut digest = [0u8; 32];
    hasher.finalize(&mut digest);
    let (rec, compact) = Secp256k1::new()
        .sign_ecdsa_recoverable(&Message::from_digest(digest), &key.sk)
        .serialize_compact();
    let mut sig = compact.to_vec();
    sig.push(rec.to_i32() as u8);
    witnesses[first] = args
        .as_builder()
        .lock(Some(Bytes::from(sig)).pack())
        .build()
        .as_bytes();
    Ok(tx
        .as_advanced_builder()
        .set_witnesses(witnesses.into_iter().map(|w| w.pack()).collect())
        .build())
}

pub fn lock_hash_hex(lock: &Script) -> String {
    h(script_hash(lock).as_slice())
}

pub fn lock_matches(lock: &Script, key: &Key) -> bool {
    let sighash = sighash_lock(&key.args);
    lock.code_hash() == sighash.code_hash()
        && lock.hash_type() == sighash.hash_type()
        && lock.args().raw_data() == sighash.args().raw_data()
}

pub fn data_hash(data: &[u8]) -> [u8; 32] {
    blake2b_256(data)
}

pub fn ckb_to_shannons(s: &str) -> Result<u64, String> {
    let bad = || format!("bad CKB amount '{s}'");
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    if frac.len() > 8 || int.is_empty() && frac.is_empty() {
        return Err(bad());
    }
    let int: u64 = if int.is_empty() {
        0
    } else {
        int.parse().map_err(|_| bad())?
    };
    let frac: u64 = if frac.is_empty() {
        0
    } else {
        format!("{frac:0<8}").parse().map_err(|_| bad())?
    };
    int.checked_mul(CKB)
        .and_then(|v| v.checked_add(frac))
        .ok_or_else(bad)
}

#[cfg(test)]
mod scan_g8_tests {
    use super::*;
    use ckb_types::core::{HeaderBuilder, TransactionBuilder};
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    type Handler = Box<dyn Fn(&str, &Value) -> Value + Send>;

    /// A mock node on 127.0.0.1:0; `seen` collects `(method, params)`.
    fn mock(handler: Handler) -> (String, Arc<Mutex<Vec<(String, Value)>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        std::thread::spawn(move || {
            for stream in l.incoming() {
                let Ok(mut st) = stream else { break };
                let mut buf = Vec::new();
                let mut b = [0u8; 4096];
                let body = loop {
                    let n = st.read(&mut b).unwrap_or(0);
                    if n == 0 {
                        break None;
                    }
                    buf.extend_from_slice(&b[..n]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(i) = text.find("\r\n\r\n") {
                        let len = text[..i]
                            .to_ascii_lowercase()
                            .split("content-length:")
                            .nth(1)
                            .and_then(|r| r.split("\r\n").next())
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if buf.len() >= i + 4 + len {
                            break Some(buf[i + 4..i + 4 + len].to_vec());
                        }
                    }
                };
                let Some(body) = body else { continue };
                let req: Value = serde_json::from_slice(&body).unwrap();
                let m = req["method"].as_str().unwrap().to_string();
                s2.lock().unwrap().push((m.clone(), req["params"].clone()));
                let result = handler(&m, &req["params"]);
                let out = json!({"jsonrpc": "2.0", "id": 1, "result": result}).to_string();
                let _ = write!(
                    st,
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    out.len(),
                    out
                );
            }
        });
        (url, seen)
    }

    fn chain(url: &str) -> Chain {
        Chain { rpc: Rpc::new(url).unwrap(), devnet: true }
    }

    fn lock_with(args: &[u8]) -> Script {
        sighash_lock_for(args)
    }

    fn sighash_lock_for(args: &[u8]) -> Script {
        let mut a = [0u8; 20];
        a[..args.len().min(20)].copy_from_slice(&args[..args.len().min(20)]);
        crate::keys::sighash_lock(&a)
    }

    fn cell_json(lock: &Script, extra_args: &[u8], cap: u64, n: u8) -> Value {
        let mut args = lock.args().raw_data().to_vec();
        args.extend_from_slice(extra_args);
        let l = lock.clone().as_builder().args(Bytes::from(args).pack()).build();
        json!({
            "out_point": {"tx_hash": format!("0x{}", hex::encode([n; 32])), "index": "0x0"},
            "output": {"capacity": format!("{cap:#x}"), "lock": json::Script::from(l), "type": null},
            "output_data": "0x",
        })
    }

    #[test]
    fn scan_c28_cell_search_is_exact_and_checks_the_lock() {
        let lock = lock_with(&[7; 20]);
        let (l2, mine) = (lock.clone(), cell_json(&lock, &[], 100 * CKB, 2));
        let dust = cell_json(&lock, &[0; 8], 69 * CKB, 1);
        let (url, seen) = mock(Box::new(move |m, _| match m {
            "get_tip_header" => json!({"number": "0x1"}),
            "get_indexer_tip" => json!({"block_number": "0x1"}),
            "get_cells" => json!({"objects": [dust.clone(), mine.clone()], "last_cursor": "0x"}),
            _ => Value::Null,
        }));
        let cells = chain(&url).plain_cells(&l2).unwrap();
        assert_eq!(cells.len(), 1, "a cell whose lock args only start with the key's is not the key's");
        assert_eq!(cells[0].capacity, 100 * CKB);
        let seen = seen.lock().unwrap();
        let key = &seen.iter().find(|(m, _)| m == "get_cells").unwrap().1[0];
        assert_eq!(key["script_search_mode"], "exact");
    }

    fn tx_with_output(lock: &Script, cap: u64, data: &[u8]) -> ckb_types::core::TransactionView {
        TransactionBuilder::default()
            .output(
                CellOutput::new_builder()
                    .capacity(Pack::<packed::Uint64>::pack(&cap))
                    .lock(lock.clone())
                    .build(),
            )
            .output_data(Bytes::from(data.to_vec()).pack())
            .build()
    }

    #[test]
    fn scan_c41_input_values_come_from_the_creating_transaction() {
        let lock = lock_with(&[7; 20]);
        let tx = tx_with_output(&lock, 100 * CKB, &[]);
        let tx_json = serde_json::to_value(json::TransactionView::from(tx.clone())).unwrap();
        let honest = tx_json.clone();
        let (url, _) = mock(Box::new(move |_, _| json!({"transaction": honest.clone()})));
        let op = OutPoint::new(tx.hash(), 0);
        assert_eq!(chain(&url).verified_plain_capacity(&op, &lock).unwrap(), 100 * CKB);
        // Another lock, or data in the cell: refused.
        assert!(chain(&url).verified_plain_capacity(&op, &lock_with(&[8; 20])).is_err());
        let tx2 = tx_with_output(&lock, 100 * CKB, &[1]);
        let t2 = serde_json::to_value(json::TransactionView::from(tx2.clone())).unwrap();
        let (url, _) = mock(Box::new(move |_, _| json!({"transaction": t2.clone()})));
        assert!(chain(&url).verified_plain_capacity(&OutPoint::new(tx2.hash(), 0), &lock).is_err());
        // The node returns a different transaction for the out point: refused.
        let other = serde_json::to_value(json::TransactionView::from(tx_with_output(&lock, 5 * CKB, &[]))).unwrap();
        let (url, _) = mock(Box::new(move |_, _| json!({"transaction": other.clone()})));
        assert!(chain(&url).verified_plain_capacity(&op, &lock).is_err());
    }

    #[test]
    fn scan_c41_node_must_have_the_testnet_genesis_and_return_the_sent_hash() {
        let (url, _) = mock(Box::new(|m, _| match m {
            "get_blockchain_info" => json!({"chain": "ckb_testnet"}),
            "get_block_hash" => json!(format!("0x{}", "ab".repeat(32))),
            _ => Value::Null,
        }));
        assert!(Chain::connect(&url).is_err());
        let (url, _) = mock(Box::new(|m, _| match m {
            "get_blockchain_info" => json!({"chain": "ckb_testnet"}),
            "get_block_hash" => json!(TESTNET_GENESIS),
            _ => Value::Null,
        }));
        assert!(Chain::connect(&url).is_ok());
        let (url, _) = mock(Box::new(|_, _| json!(format!("0x{}", "cd".repeat(32)))));
        let tx = tx_with_output(&lock_with(&[7; 20]), CKB, &[]);
        assert!(chain(&url).send(&tx).unwrap_err().contains("expected"));
    }

    #[test]
    fn deploy_progress_lines_on_send_and_on_commit() {
        let tx = tx_with_output(&lock_with(&[7; 20]), 97_485 * CKB + 1, &[1, 2, 3]);
        let hash = format!("0x{}", hex::encode(tx.hash().as_slice()));
        let node = |status: &'static str, hash: String| -> Handler {
            Box::new(move |m, _| match m {
                "send_transaction" => json!(hash.clone()),
                "get_transaction" => json!({"tx_status": {"status": status}}),
                "get_tip_header" => json!({"number": "0x1"}),
                "get_indexer_tip" => json!({"block_number": "0x1"}),
                _ => Value::Null,
            })
        };
        let (url, _) = mock(node("committed", hash.clone()));
        let mut out = Vec::new();
        let got = chain(&url)
            .send_and_wait_reporting(&tx, "code cell csr-registry", 0, &mut out)
            .unwrap();
        assert_eq!(got, hash);
        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let rest = format!(
            "code cell csr-registry, tx {hash}, out point {hash}:0, capacity 97485.00000001 CKB"
        );
        assert_eq!(lines, vec![format!("sent: {rest}"), format!("committed: {rest}")]);
        // A rejected transaction: the "sent" line is there (it may need checking), no "committed" line.
        let (url, _) = mock(node("rejected", hash.clone()));
        let mut out = Vec::new();
        assert!(chain(&url).send_and_wait_reporting(&tx, "config cell", 0, &mut out).is_err());
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(text.starts_with(&format!("sent: config cell, tx {hash}, out point {hash}:0, ")));
        // A missing output is refused before anything is sent.
        let (url, seen) = mock(node("committed", hash));
        assert!(chain(&url).send_and_wait_reporting(&tx, "x", 1, &mut Vec::new()).is_err());
        assert!(seen.lock().unwrap().iter().all(|(m, _)| m != "send_transaction"));
    }

    #[test]
    fn scan_c42_tip_header_is_hashed_locally_and_not_ahead_of_the_clock() {
        let hdr = |ts: u64| json::HeaderView::from(HeaderBuilder::default().timestamp(Pack::<packed::Uint64>::pack(&ts)).build());
        let now = 1_800_000_000_000u64;
        let good = serde_json::to_value(hdr(now - 1000)).unwrap();
        assert_eq!(checked_header(&good, now).unwrap().0, now - 1000);
        // A timestamp that is changed after hashing does not fit the hash.
        let mut forged = good.clone();
        forged["timestamp"] = json!("0xffffffffffffffff");
        assert!(checked_header(&forged, now).is_err());
        // A consistent header far in the future is refused too.
        let future = serde_json::to_value(hdr(u64::MAX / 2)).unwrap();
        assert!(checked_header(&future, now).unwrap_err().contains("ahead"));
    }
}
