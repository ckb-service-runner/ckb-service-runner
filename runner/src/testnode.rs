//! A mock CKB node for unit tests (loopback, free port). Its transactions are real: an out point's hash is
//! the hash of the transaction behind it. Tests can change single answers.

use crate::app::AppState;
use crate::chain::{Chain, CKB};
use crate::config::Config;
use crate::keeper::Keeper;
use ckb_types::{
    bytes::Bytes,
    core::TransactionBuilder,
    packed::{CellInput, CellOutput, OutPoint, Script},
    prelude::*,
};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

pub const CLOCK: u64 = 1_760_000_000_000;

pub fn hx(b: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(b))
}

pub fn script_json(s: &Script) -> Value {
    serde_json::to_value(ckb_jsonrpc_types::Script::from(s.clone())).unwrap()
}

pub fn script_of(v: Value) -> Script {
    serde_json::from_value::<ckb_jsonrpc_types::Script>(v).unwrap().into()
}

/// `capacity` of a JSON output.
pub fn cap(v: &Value) -> u64 {
    crate::node::rpc::hex_u64(&v["capacity"]).unwrap()
}

pub fn output(cap: u64, lock: &Script, type_: Option<&Script>) -> CellOutput {
    CellOutput::new_builder()
        .capacity(Pack::<ckb_types::packed::Uint64>::pack(&cap))
        .lock(lock.clone())
        .type_(type_.cloned().pack())
        .build()
}

/// `deployments/testnet.json`.
pub fn deployment() -> Value {
    serde_json::from_str(include_str!("../../deployments/testnet.json")).unwrap()
}

/// A script of the testnet deployment.
pub fn deployed(name: &str, args: &str) -> Script {
    let s = &deployment()["scripts"][name];
    script_of(json!({"code_hash": s["code_hash"], "hash_type": s["hash_type"], "args": args}))
}

pub fn registry_type() -> Script {
    deployed("registry", deployment()["config_cell"]["type_args"].as_str().unwrap())
}

/// A key and its sighash lock.
pub fn key(b: u8) -> (secp256k1::SecretKey, Script) {
    let k = secp256k1::SecretKey::from_slice(&[b; 32]).unwrap();
    let pk = secp256k1::PublicKey::from_secret_key(&secp256k1::Secp256k1::new(), &k).serialize();
    (k, crate::chain::sighash_lock(&ckb_hash::blake2b_256(pk)[..20]))
}

/// A RISC-V program that ends with exit code 0.
pub fn exit0_elf() -> Vec<u8> {
    call_elf(&[], &[])
}

/// A RISC-V program that never ends.
pub fn loop_elf() -> Vec<u8> {
    elf(&[0x0000_006f], &[]) // jal x0, 0
}

/// Free VM memory for buffers (filled with zeros).
pub const VM_BUF: u32 = 0x30_0000;

/// An argument of a host call in `call_elf`: a number below 2^31, or the address of the program's data.
#[derive(Clone, Copy)]
pub enum Arg {
    N(u32),
    Data,
}

/// A RISC-V program that makes these host calls (number, arguments), then ends with exit code 0.
pub fn call_elf(calls: &[(u32, &[Arg])], data: &[u8]) -> Vec<u8> {
    let exit: (u32, &[Arg]) = (93, &[Arg::N(0)]);
    let all: Vec<_> = calls.iter().chain([&exit]).collect();
    // Two instructions per register, one for the call.
    let len: usize = all.iter().map(|(_, args)| 2 * (args.len() + 1) + 1).sum();
    let data_at = ELF_BASE as u32 + ELF_START as u32 + 4 * len as u32;
    let mut code = Vec::new();
    let li = |code: &mut Vec<u32>, reg: u32, v: u32| {
        let hi = (v + 0x800) >> 12;
        let lo = v.wrapping_sub(hi << 12) & 0xfff;
        code.push(hi << 12 | reg << 7 | 0x37); // lui
        code.push(lo << 20 | reg << 15 | reg << 7 | 0x1b); // addiw
    };
    for (number, args) in all {
        for (i, a) in args.iter().enumerate() {
            let v = match *a {
                Arg::N(n) => n,
                Arg::Data => data_at,
            };
            li(&mut code, 10 + i as u32, v);
        }
        li(&mut code, 17, *number);
        code.push(0x0000_0073); // ecall
    }
    assert_eq!(code.len(), len);
    elf(&code, data)
}

const ELF_BASE: u64 = 0x10000;
const ELF_START: u64 = 64 + 56;

fn elf(code: &[u32], data: &[u8]) -> Vec<u8> {
    let mut e = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let (base, start) = (ELF_BASE, ELF_START);
    let size = start + (4 * code.len() + data.len()) as u64;
    e.extend(2u16.to_le_bytes());
    e.extend(243u16.to_le_bytes());
    e.extend(1u32.to_le_bytes());
    for v in [base + start, 64, 0] {
        e.extend(v.to_le_bytes());
    }
    e.extend(0u32.to_le_bytes());
    for v in [64u16, 56, 1, 64, 0, 0] {
        e.extend(v.to_le_bytes());
    }
    e.extend(1u32.to_le_bytes());
    e.extend(5u32.to_le_bytes());
    for v in [0, base, base, size, size, 0x1000] {
        e.extend(v.to_le_bytes());
    }
    code.iter().for_each(|c| e.extend(c.to_le_bytes()));
    e.extend(data);
    e
}

/// Job data with the trigger `OnDemand` and an empty payload.
pub fn job_data(tip: u64, max_fee: u64, max_cycles: u64, expiry: u64, refund: &Script, runs: u32) -> Vec<u8> {
    job_data_with(tip, max_fee, max_cycles, expiry, refund, runs, &[])
}

/// As `job_data`, with a payload.
pub fn job_data_with(
    tip: u64,
    max_fee: u64,
    max_cycles: u64,
    expiry: u64,
    refund: &Script,
    runs: u32,
    payload: &[u8],
) -> Vec<u8> {
    let fields: [Vec<u8>; 8] = [
        vec![0, 0, 0, 0, 4, 0, 0, 0],
        tip.to_le_bytes().to_vec(),
        max_fee.to_le_bytes().to_vec(),
        max_cycles.to_le_bytes().to_vec(),
        [&(payload.len() as u32).to_le_bytes(), payload].concat(),
        expiry.to_le_bytes().to_vec(),
        refund.calc_script_hash().as_slice().to_vec(),
        runs.to_le_bytes().to_vec(),
    ];
    let mut off = 4 + 4 * fields.len();
    let total = off + fields.iter().map(Vec::len).sum::<usize>();
    let mut out = (total as u32).to_le_bytes().to_vec();
    for f in &fields {
        out.extend((off as u32).to_le_bytes());
        off += f.len();
    }
    fields.iter().for_each(|f| out.extend(f));
    out
}

pub struct World {
    pub chain: &'static str,
    pub tip: u64,
    /// The `get_cells` objects. `get_live_cell` answers from them too, unless `live` has an answer.
    pub cells: Vec<Value>,
    pub live: HashMap<String, Value>,
    /// The `get_transaction` answers by transaction hash.
    pub txs: HashMap<String, Value>,
    pub genesis: Value,
    /// A wrong node: `"exact"` is treated like `"prefix"`.
    pub ignore_search_mode: bool,
    pub sent: Vec<Value>,
    pub calls: HashMap<String, usize>,
    /// `get_live_cell` calls that asked for the cell data.
    pub data_calls: usize,
    /// The indexer's tip, if it is not `tip`.
    pub indexer_tip: Option<u64>,
    /// How long the node waits before it answers these methods.
    pub delay: HashMap<String, std::time::Duration>,
    /// These methods fail with HTTP 500, as if the node could not be reached.
    pub down: std::collections::HashSet<String>,
    /// The node's error message for `send_transaction`.
    pub refuse: Option<String>,
    /// As `refuse`, if this returns a message for the transaction.
    #[allow(clippy::type_complexity)]
    pub refuse_if: Option<Box<dyn Fn(&Value) -> Option<String> + Send>>,
    /// The node is in initial block download.
    pub ibd: bool,
    /// `get_transaction` calls by transaction hash.
    pub tx_calls: HashMap<String, usize>,
    /// Answers instead of the node, if it returns an answer for this method and the number of its calls.
    #[allow(clippy::type_complexity)]
    pub instead: Option<Box<dyn Fn(&str, usize) -> Option<Value> + Send>>,
    /// Main chain block hashes that differ from `block_hash`.
    pub blocks: HashMap<u64, String>,
    /// A `get_cells` answer with more serialized bytes than this fails like an answer over the client limit.
    pub answer_limit: Option<usize>,
    /// A node that does not apply `filter` of a search key.
    pub ignore_filter: bool,
    /// The packed epoch of the tip header.
    pub tip_epoch: u64,
    /// The packed epoch of block `n` for `get_header_by_number` (the tip's epoch if absent).
    pub block_epochs: HashMap<u64, u64>,
}

/// The default hash of block `n`.
pub fn block_hash(n: u64) -> String {
    format!("0x{n:064x}")
}

impl World {
    fn new() -> World {
        World {
            chain: "ckb_testnet",
            tip: 1000,
            cells: vec![],
            live: HashMap::new(),
            txs: HashMap::new(),
            genesis: Value::Null,
            ignore_search_mode: false,
            sent: vec![],
            calls: HashMap::new(),
            data_calls: 0,
            indexer_tip: None,
            delay: HashMap::new(),
            down: Default::default(),
            refuse: None,
            refuse_if: None,
            ibd: false,
            tx_calls: HashMap::new(),
            instead: None,
            blocks: HashMap::new(),
            answer_limit: None,
            ignore_filter: false,
            tip_epoch: 0x7080018000001,
            block_epochs: HashMap::new(),
        }
    }

    /// The main chain's block `n`.
    fn main_block(&self, n: u64) -> String {
        self.blocks.get(&n).cloned().unwrap_or_else(|| block_hash(n))
    }

    /// The node's status of a transaction; the transaction itself stays if it is known.
    pub fn set_status(&mut self, hash: &str, status: Value) {
        let t = self.txs.entry(hash.to_string()).or_insert(json!({"transaction": null}));
        t["tx_status"] = status;
    }

    /// The transaction is in main chain block `n`.
    pub fn commit(&mut self, hash: &str, n: u64) {
        let block = self.main_block(n);
        let n = format!("0x{n:x}");
        self.set_status(hash, json!({"status": "committed", "block_number": n, "block_hash": block}));
    }

    /// Commits all pending transactions in the block of the tip: their inputs are spent, their outputs listed.
    pub fn mine(&mut self) {
        let pending = |t: &Value| t["tx_status"]["status"] == "pending";
        let hashes: Vec<String> =
            self.txs.iter().filter(|(_, t)| pending(t)).map(|(h, _)| h.clone()).collect();
        let txs: Vec<Value> = hashes.iter().map(|h| self.txs[h]["transaction"].clone()).collect();
        for (hash, tx) in hashes.iter().zip(&txs) {
            self.commit(hash, self.tip);
            for (i, o) in tx["outputs"].as_array().unwrap().iter().enumerate() {
                self.cells.push(json!({
                    "out_point": {"tx_hash": hash, "index": format!("0x{i:x}")},
                    "output": o, "output_data": tx["outputs_data"][i], "block_number": format!("0x{:x}", self.tip),
                }));
            }
        }
        // Also outputs that another one of them spends.
        for input in txs.iter().flat_map(|t| t["inputs"].as_array().unwrap()) {
            self.cells.retain(|c| c["out_point"] != input["previous_output"]);
        }
    }

    /// The node no longer knows the transaction.
    pub fn forget(&mut self, hash: &str) {
        self.set_status(hash, json!({"status": "unknown"}));
    }

    /// Another transaction spends the listed cell in block `n`; returns its hash.
    pub fn spend(&mut self, op: &str, n: u64) -> String {
        let (h, i) = crate::chain::parse_out_point(op).unwrap();
        let point = crate::chain::out_point_from(&h, i).unwrap();
        let spender = self.create_from(&[point], &[(output(61 * CKB, &key(0x99).1, None), vec![])]);
        self.commit(&spender, n);
        let listed = self.listed(op).clone();
        self.cells.retain(|c| *c != listed);
        spender
    }

    /// The `get_transactions` entries for inputs with this script, newest first.
    fn spent(&self, key: &Value) -> Vec<Value> {
        let field = key["script_type"].as_str().unwrap();
        let mut found = Vec::new();
        for (hash, tx) in &self.txs {
            if tx["tx_status"]["status"] != "committed" {
                continue;
            }
            for (n, input) in tx["transaction"]["inputs"].as_array().into_iter().flatten().enumerate() {
                let p = &input["previous_output"];
                let i = crate::node::rpc::hex_u64(&p["index"]).unwrap() as usize;
                let parent = p["tx_hash"].as_str().and_then(|h| self.txs.get(h));
                if parent.is_some_and(|t| t["transaction"]["outputs"][i][field] == key["script"]) {
                    found.push(json!({"tx_hash": hash, "io_index": format!("0x{n:x}"), "io_type": "input",
                        "block_number": tx["tx_status"]["block_number"]}));
                }
            }
        }
        found.sort_by_key(|t| std::cmp::Reverse(crate::node::rpc::hex_u64(&t["block_number"])));
        found
    }

    /// Stores a real transaction with these outputs and returns its hash. Its input is random, so the hash
    /// is new in every test.
    pub fn create(&mut self, outputs: &[(CellOutput, Vec<u8>)]) -> String {
        let parent = OutPoint::new_builder()
            .tx_hash(ckb_types::packed::Byte32::from_slice(&rand::random::<[u8; 32]>()).unwrap())
            .build();
        self.create_from(&[parent], outputs)
    }

    /// As `create`, spending these cells.
    pub fn create_from(&mut self, spent: &[OutPoint], outputs: &[(CellOutput, Vec<u8>)]) -> String {
        let inputs = spent.iter().map(|p| CellInput::new(p.clone(), 0));
        let mut b = TransactionBuilder::default().inputs(inputs);
        for (o, d) in outputs {
            b = b.output(o.clone()).output_data(Bytes::from(d.clone()).pack());
        }
        let tx = b.build();
        let hash = hx(tx.hash().as_slice());
        let view = ckb_jsonrpc_types::TransactionView::from(tx);
        self.txs.insert(
            hash.clone(),
            json!({"transaction": view, "tx_status":
                {"status": "committed", "block_number": "0x1", "block_hash": block_hash(1)}}),
        );
        hash
    }

    /// Lists a cell in `get_cells`; returns its out point.
    pub fn list(&mut self, hash: &str, index: u32, o: &CellOutput, data: &[u8]) -> String {
        let o = ckb_jsonrpc_types::CellOutput::from(o.clone());
        self.cells.push(json!({
            "out_point": {"tx_hash": hash, "index": format!("0x{index:x}")},
            "output": o, "output_data": hx(data), "block_number": "0x1", "tx_index": "0x1",
        }));
        format!("{hash}:{index}")
    }

    /// Creates and lists a cell; returns its out point.
    pub fn add(&mut self, o: CellOutput, data: &[u8]) -> String {
        let hash = self.create(&[(o.clone(), data.to_vec())]);
        self.list(&hash, 0, &o, data)
    }

    /// The listed cell at `op`, to change what the node says about it.
    pub fn listed(&mut self, op: &str) -> &mut Value {
        let (h, i) = crate::chain::parse_out_point(op).unwrap();
        let point = json!({"tx_hash": h, "index": format!("0x{i:x}")});
        self.cells.iter_mut().find(|c| c["out_point"] == point).unwrap()
    }

    fn search(&self, key: &Value) -> Vec<Value> {
        let field = key["script_type"].as_str().unwrap();
        let want = &key["script"];
        let exact = key["script_search_mode"] == "exact" && !self.ignore_search_mode;
        let f = &key["filter"];
        let number = crate::node::rpc::hex_u64;
        let in_range = |r: &Value, n: u64| {
            r.is_null() || (n >= number(&r[0]).unwrap() && n < number(&r[1]).unwrap())
        };
        let filtered = |c: &&Value| {
            if self.ignore_filter {
                return true;
            }
            let data = c["output_data"].as_str().unwrap_or("0x");
            let ty = &c["output"]["type"];
            // Size of the molecule `Script`: 4 + 3 * 4 + 32 + 1 + 4 + args.
            let tlen = if ty.is_null() { 0 } else { 53 + (ty["args"].as_str().unwrap().len() as u64 - 2) / 2 };
            let by_type = f["script"].is_null()
                || (!ty.is_null()
                    && ty["code_hash"] == f["script"]["code_hash"]
                    && ty["hash_type"] == f["script"]["hash_type"]
                    && ty["args"].as_str().unwrap().starts_with(f["script"]["args"].as_str().unwrap()));
            let by_data = f["output_data"].is_null()
                || data.contains(f["output_data"].as_str().unwrap().trim_start_matches("0x"));
            in_range(&f["script_len_range"], tlen)
                && in_range(&f["output_data_len_range"], (data.len() as u64 - 2) / 2)
                && by_type
                && by_data
        };
        let fits = |c: &&Value| {
            let s = &c["output"][field];
            let (have, args) = (s["args"].as_str().unwrap_or(""), want["args"].as_str().unwrap());
            s["code_hash"] == want["code_hash"]
                && s["hash_type"] == want["hash_type"]
                && if exact { have == args } else { have.starts_with(args) }
                && filtered(c)
        };
        self.cells.iter().filter(fits).cloned().collect()
    }

    fn answer(&mut self, m: &str, p: &Value) -> Result<Value, String> {
        let count = self.calls.entry(m.to_string()).or_default();
        *count += 1;
        if let Some(a) = self.instead.as_ref().and_then(|f| f(m, *count)) {
            return Ok(a);
        }
        if m == "get_transaction" {
            *self.tx_calls.entry(p[0].as_str().unwrap().to_string()).or_default() += 1;
        }
        let hex = |n: u64| json!(format!("0x{n:x}"));
        Ok(match m {
            "get_blockchain_info" => json!({"chain": self.chain, "is_initial_block_download": self.ibd}),
            "get_tip_header" => json!({"number": hex(self.tip), "hash": hx([0xab; 32]),
                                       "epoch": hex(self.tip_epoch), "timestamp": hex(crate::node::r2::now_ms())}),
            "get_tip_block_number" => hex(self.tip),
            "get_block_hash" => match crate::node::rpc::hex_u64(&p[0]).unwrap() {
                0 if crate::node::r2::expected_genesis(&self.chain).is_some() => {
                    json!(crate::node::r2::expected_genesis(&self.chain))
                }
                n if n <= self.tip => json!(self.main_block(n)),
                _ => Value::Null,
            },
            "get_transactions" => {
                let number = crate::node::rpc::hex_u64;
                let (limit, from) = (number(&p[2]).unwrap(), number(&p[3]).unwrap_or(0));
                let all = self.spent(&p[0]).into_iter();
                let page: Vec<Value> = all.skip(from as usize).take(limit as usize).collect();
                json!({"last_cursor": hex(from + page.len() as u64), "objects": page})
            }
            "get_block_median_time" => hex(CLOCK),
            "get_indexer_tip" => json!({"block_number": hex(self.indexer_tip.unwrap_or(self.tip))}),
            "get_block_by_number" => self.genesis.clone(),
            "test_tx_pool_accept" => json!({"cycles": "0x1", "fee": "0x1"}),
            "sync_state" => json!({"ibd": false, "best_known_block_number": hex(self.tip)}),
            "local_node_info" => json!({"version": "0.210.0", "node_id": "QmPeer"}),
            "get_peers" => json!([{"is_outbound": true}]),
            "tx_pool_info" => json!({"pending": "0x0", "proposed": "0x0"}),
            "get_cells" => {
                // The cursor is the number of cells already returned.
                let number = crate::node::rpc::hex_u64;
                let (limit, from) = (number(&p[2]).unwrap(), number(&p[3]).unwrap_or(0));
                let mut all = self.search(&p[0]);
                if p[1] == "desc" {
                    all.reverse();
                }
                let mut page: Vec<Value> = all.into_iter().skip(from as usize).take(limit as usize).collect();
                if p[0]["with_data"] == false {
                    for c in &mut page {
                        c.as_object_mut().unwrap().remove("output_data");
                    }
                }
                let answer = json!({"last_cursor": hex(from + page.len() as u64), "objects": page});
                if self.answer_limit.is_some_and(|n| answer.to_string().len() > n) {
                    return Err("answer is larger than the limit of the mock node".into());
                }
                answer
            }
            "get_header_by_number" => {
                let n = crate::node::rpc::hex_u64(&p[0]).unwrap();
                let epoch = self.block_epochs.get(&n).copied().unwrap_or(self.tip_epoch);
                json!({"number": hex(n), "epoch": hex(epoch)})
            }
            "get_live_cell" => {
                self.data_calls += usize::from(p[1] == true);
                let i = crate::node::rpc::hex_u64(&p[0]["index"]).unwrap();
                let op = format!("{}:{i}", p[0]["tx_hash"].as_str().unwrap());
                match (self.live.get(&op), self.cells.iter().find(|c| c["out_point"] == p[0])) {
                    (Some(a), _) => a.clone(),
                    (None, Some(c)) => json!({"status": "live", "cell":
                        {"output": c["output"], "data": {"content": c["output_data"]}}}),
                    _ => json!({"status": "unknown", "cell": null}),
                }
            }
            "get_transaction" => self
                .txs
                .get(p[0].as_str().unwrap())
                .cloned()
                .unwrap_or(json!({"transaction": null, "tx_status": {"status": "unknown"}})),
            "send_transaction" if self.refuse.is_some() => return Err(self.refuse.clone().unwrap()),
            "send_transaction" => {
                if let Some(e) = self.refuse_if.as_ref().and_then(|f| f(&p[0])) {
                    return Err(e);
                }
                let t: ckb_jsonrpc_types::Transaction = serde_json::from_value(p[0].clone()).unwrap();
                let view = ckb_types::packed::Transaction::from(t).into_view();
                let hash = hx(view.hash().as_slice());
                let known = self.txs.get(&hash).map(|t| &t["tx_status"]["status"]);
                if known.is_some_and(|s| *s == "pending") {
                    return Err("PoolRejectedDuplicatedTransaction: already exists".into());
                }
                self.sent.push(p[0].clone());
                let view = ckb_jsonrpc_types::TransactionView::from(view);
                let pending = json!({"transaction": view, "tx_status": {"status": "pending"}});
                self.txs.insert(hash.clone(), pending);
                json!(hash)
            }
            _ => return Err(format!("mock: {m} not found")),
        })
    }
}

async fn serve(w: Arc<Mutex<World>>) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let app = axum::Router::new().route(
        "/",
        axum::routing::post(move |axum::Json(q): axum::Json<Value>| {
            let w = w.clone();
            async move {
                let method = q["method"].as_str().unwrap();
                if w.lock().unwrap().down.contains(method) {
                    return Err(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
                }
                let r = w.lock().unwrap().answer(method, &q["params"]);
                let delay = w.lock().unwrap().delay.get(method).copied();
                if let Some(d) = delay {
                    tokio::time::sleep(d).await;
                }
                Ok(axum::Json(match r {
                    Ok(r) => json!({"jsonrpc": "2.0", "id": 1, "result": r}),
                    Err(e) => json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -1, "message": e}}),
                }))
            }
        }),
    );
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    url
}

/// What the R2 guard stores for a synced node.
fn synced() -> crate::node::Polled {
    let mut p = crate::node::Polled::unknown();
    p.report.state = crate::node::r2::R2State::Synced;
    p
}

pub fn make_state(dir: &std::path::Path, cfg: Config) -> Arc<AppState> {
    let id = crate::identity::Identity::load_or_create(dir).unwrap();
    let p2p_key = crate::identity::ConfiguredP2pKey::load("");
    let identity_status = RwLock::new(p2p_key.status(None));
    let node_client = Arc::new(crate::node::NodeClient::new(&cfg.node.rpc_url, &cfg.network));
    Arc::new(AppState {
        config: RwLock::new(cfg),
        config_path: dir.join("csr.toml"),
        net_dir: dir.to_path_buf(),
        started: Instant::now(),
        service_pubkey: id.service_pubkey.clone(),
        service_key: id.service_key,
        storage_key: id.storage_key,
        ping_nonces: Mutex::new(Default::default()),
        db: crate::db::Db::open_memory(),
        set_log_level: Box::new(|_| {}),
        node_client,
        node: RwLock::new(synced()),
        peer_id: RwLock::new(None),
        resources: RwLock::new(None),
        last_check_ok_at: AtomicI64::new(0),
        clock_skew_at: AtomicI64::new(0),
        clock_skew_warned_at: AtomicI64::new(0),
        config_write: Mutex::new(()),
        wallet_tx: Default::default(),
        monitor_cache: Default::default(),
        sessions: Default::default(),
        login_limiter: Default::default(),
        p2p_key,
        identity_status,
        identity_proofs: Default::default(),
        net_rpc_missing: Default::default(),
        update: Default::default(),
        catalog_busy: Default::default(),
        bound_addr: Default::default(),
    })
}

/// A testnet runner with a mock node. The node lists the code cell of an approved service that exits with 0,
/// and the config cell signed for by `monitor`. Tests add the rest.
pub struct Rig {
    pub tmp: tempfile::TempDir,
    pub w: Arc<Mutex<World>>,
    pub st: Arc<AppState>,
    pub cfg: Config,
    pub service: String,
    pub runner_lock: Script,
    pub monitor: secp256k1::SecretKey,
}

pub async fn rig() -> Rig {
    let tmp = crate::test_tmp();
    let program = exit0_elf();
    let service = hx(ckb_hash::blake2b_256(&program));
    let mut cfg = Config::default();
    cfg.network = "testnet".into();
    cfg.runtime.enabled = true;
    cfg.runtime.allowed_services = vec![service.clone()];
    let st = make_state(tmp.path(), cfg.clone());
    let pk = hex::decode(st.service_pubkey.trim_start_matches("0x")).unwrap();
    let runner_lock = crate::chain::sighash_lock(&ckb_hash::blake2b_256(&pk)[..20]);
    let (monitor, other) = key(0x77);
    let mut w = World::new();
    let code = w.add(output(1000 * CKB, &other, None), &program);
    let mut config = secp256k1::PublicKey::from_secret_key(&secp256k1::Secp256k1::new(), &monitor)
        .serialize()
        .to_vec();
    config.extend(CLOCK.to_le_bytes());
    let id = deployment()["config_cell"]["type_args"].as_str().unwrap().to_string();
    w.add(output(500 * CKB, &other, Some(&deployed("config_type", &id))), &config);
    let w = Arc::new(Mutex::new(w));
    cfg.node.rpc_url = serve(w.clone()).await;
    cfg.validate().unwrap();
    *st.config.write().unwrap() = cfg.clone();
    st.db.add_service(&service, "exit0", "rust").unwrap();
    st.db.set_service_outpoint(&service, &code).unwrap();
    st.db.set_service_status(&service, crate::registry::ENABLED).unwrap();
    Rig { tmp, w, st, cfg, service, runner_lock, monitor }
}

impl Rig {
    pub async fn chain(&self) -> Chain {
        Chain::connect(&self.cfg, &self.st.service_pubkey)
            .await
            .unwrap()
            .with_service_key(self.st.service_key)
            .with_db(self.st.db.clone())
    }

    /// One full keeper tick, with no hold.
    pub async fn tick(&self) -> Result<String, String> {
        Keeper::new(self.chain().await).tick(&self.st, &self.cfg, true, None).await
    }

    pub fn sent(&self) -> Vec<Value> {
        self.w.lock().unwrap().sent.clone()
    }

    /// A plain runner wallet cell; returns its out point.
    pub fn add_wallet(&self, cap: u64) -> String {
        self.w.lock().unwrap().add(output(cap, &self.runner_lock, None), &[])
    }

    pub fn registration(&self) -> crate::chain::RegistryV3 {
        let pk = hex::decode(self.st.service_pubkey.trim_start_matches("0x")).unwrap();
        crate::chain::RegistryV3 {
            peer_id: "QmPeer".into(),
            service_pubkey: pk.try_into().unwrap(),
            payout_lock_hash: self.runner_lock.calc_script_hash().as_slice().try_into().unwrap(),
            network: 1,
            stake: [0x5a; 36],
            expiry_ms: CLOCK + 86_400_000,
            attestation_sig: [0; 65],
            endpoint: String::new(),
            prekeys: vec![],
        }
    }

    /// Lists `reg` as a runner-owned registration; returns its out point.
    pub fn add_registration(&self, reg: &crate::chain::RegistryV3) -> String {
        let owner = hx(self.runner_lock.calc_script_hash().as_slice());
        let o = output(500 * CKB, &deployed("dual_lock", &owner), Some(&registry_type()));
        self.w.lock().unwrap().add(o, &reg.encode())
    }

    pub fn job_output(&self, cap: u64) -> CellOutput {
        let args = deployment()["registry_type_hash"].as_str().unwrap().to_string();
        output(cap, &deployed("job_lock", &args), Some(&deployed("job_type", &self.service)))
    }

    /// Adds an approved service with this program (as `rig` does for `exit0_elf`); returns its ID.
    pub fn add_service(&mut self, program: &[u8]) -> String {
        let id = hx(ckb_hash::blake2b_256(program));
        let code = self.w.lock().unwrap().add(output(100_000 * CKB, &key(0x78).1, None), program);
        self.st.db.add_service(&id, "test", "rust").unwrap();
        self.st.db.set_service_outpoint(&id, &code).unwrap();
        self.st.db.set_service_status(&id, crate::registry::ENABLED).unwrap();
        self.cfg.runtime.allowed_services.push(id.clone());
        *self.st.config.write().unwrap() = self.cfg.clone();
        id
    }

    /// As `add_job`, for another service.
    pub fn add_job_for(&self, service: &str, cap: u64, data: &[u8], refund: &Script) -> String {
        let o = output(cap, &self.job_output(cap).lock(), Some(&deployed("job_type", service)));
        let mut w = self.w.lock().unwrap();
        let h = w.create(&[(o.clone(), data.to_vec()), (output(61 * CKB, refund, None), vec![])]);
        w.list(&h, 0, &o, data)
    }

    /// `(state, error)` of the run of this job cell.
    pub fn run_of(&self, outpoint: &str) -> (String, String) {
        let runs = self.st.db.runs().unwrap();
        let mine: Vec<_> = runs.into_iter().filter(|r| r.outpoint == outpoint).collect();
        assert_eq!(mine.len(), 1, "runs of {outpoint}");
        (mine[0].state.clone(), mine[0].error.clone().unwrap_or_default())
    }

    /// A real job cell; its creating transaction also has an output with the refund lock.
    pub fn add_job(&self, cap: u64, data: &[u8], refund: &Script) -> String {
        let o = self.job_output(cap);
        let mut w = self.w.lock().unwrap();
        let h = w.create(&[(o.clone(), data.to_vec()), (output(61 * CKB, refund, None), vec![])]);
        w.list(&h, 0, &o, data)
    }

    /// `(state, error)` of all runs.
    pub fn runs(&self) -> Vec<(String, String)> {
        let runs = self.st.db.runs().unwrap();
        runs.into_iter().map(|r| (r.state, r.error.unwrap_or_default())).collect()
    }
}
