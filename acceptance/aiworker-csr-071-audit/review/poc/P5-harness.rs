// Shared helpers of the pass 5 PoCs (review/poc/P5-*.md). Compiled as a child module of runner/src/run.rs in a
// throw-away copy. One loopback mock node only; nothing here starts `csr run` or contacts another host.
// CSR_POC_ELF = the built services/rust/kvtest (adds 1 to its stored `counter` on every run).
#![allow(dead_code, unused_imports)]
use crate::app::AppState;
use crate::chain::{Chain, CKB};
use crate::config::Config;
use crate::keeper::Keeper;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

pub const CLOCK: u64 = 1_760_000_000_000;
pub const CODE_OP: u8 = 0xc0;
/// Members of the secp dep group: the lock binary and its data.
pub const SECP_BIN: u8 = 0xa1;
pub const SECP_DATA: u8 = 0xa2;
/// An extra member: a fake RPC can name any dep group, also one that adds the attacker's code (used by P5-2).
pub const EXTRA: u8 = 0xa3;

pub fn h32(b: u8) -> String {
    format!("0x{}", hex::encode([b; 32]))
}

pub fn make_state(dir: &std::path::Path, cfg: Config) -> Arc<AppState> {
    let id = crate::identity::Identity::load_or_create(dir).unwrap();
    let p2p_key = crate::identity::ConfiguredP2pKey::load("");
    let identity_status = RwLock::new(p2p_key.status(None));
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
        node: RwLock::new(crate::node::Polled::unknown()),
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
    })
}

pub fn deployment() -> Value {
    let p = concat!(env!("CARGO_MANIFEST_DIR"), "/../deployments/testnet.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// What the mock node answers. Tests change it between ticks.
pub struct World {
    pub tip: u64,
    /// `get_cells` objects of the runner wallet / the job lock / any other lock / any other type script.
    pub wallet: Vec<Value>,
    pub jobs: Vec<Value>,
    pub other_lock: Vec<Value>,
    pub other_type: Vec<Value>,
    pub registry: Value,
    pub config: Value,
    /// `get_live_cell` / `get_transaction` answers.
    pub live: HashMap<String, Value>,
    pub txs: HashMap<String, Value>,
    /// Answer of `send_transaction` number n (0-based): `Some(message)` = refused.
    pub refuse: fn(usize) -> Option<String>,
    pub sent: Vec<Value>,
    pub calls: HashMap<String, usize>,
    pub runner_args: String,
    pub genesis: Value,
    /// Also answer the calls that only the R2 check needs.
    pub synced: bool,
}

pub fn genesis_block() -> Value {
    use ckb_types::{core, packed, prelude::*};
    let op = |b: u8| crate::chain::out_point_from(&h32(b), 0).unwrap();
    let group = packed::OutPointVec::new_builder().push(op(SECP_BIN)).push(op(SECP_DATA)).push(op(EXTRA)).build();
    let tx = core::TransactionBuilder::default()
        .output(packed::CellOutput::new_builder().build())
        .output_data(group.as_bytes().pack())
        .build();
    let block = core::BlockBuilder::default().transaction(tx).build();
    serde_json::to_value(ckb_jsonrpc_types::BlockView::from(block)).unwrap()
}

impl World {
    fn answer(&mut self, m: &str, p: &Value) -> Result<Value, String> {
        *self.calls.entry(m.to_string()).or_default() += 1;
        let hex = |n: u64| json!(format!("0x{n:x}"));
        let page = |v: &[Value]| json!({"objects": v, "last_cursor": "0x"});
        Ok(match m {
            "get_blockchain_info" => json!({"chain": "ckb_testnet", "is_initial_block_download": false}),
            "get_tip_header" => json!({"number": hex(self.tip), "hash": h32(0xab), "epoch": "0x7080018000001",
                                       "timestamp": hex(CLOCK)}),
            "get_tip_block_number" => hex(self.tip),
            "get_block_median_time" => hex(CLOCK),
            "get_indexer_tip" => json!({"block_number": hex(self.tip)}),
            "get_block_by_number" => self.genesis.clone(),
            "test_tx_pool_accept" => json!({"cycles": "0x1", "fee": "0x1"}),
            "get_cells" => {
                let key = &p[0];
                let (code, args) = (&key["script"]["code_hash"], &key["script"]["args"]);
                let dep = deployment();
                if key["script_type"] == "lock" {
                    if *args == json!(self.runner_args) {
                        page(&self.wallet)
                    } else if *code == dep["scripts"]["job_lock"]["code_hash"] {
                        page(&self.jobs)
                    } else {
                        page(&self.other_lock)
                    }
                } else if *code == dep["scripts"]["registry"]["code_hash"] {
                    page(&[self.registry.clone()])
                } else if *code == dep["scripts"]["config_type"]["code_hash"] {
                    page(&[self.config.clone()])
                } else {
                    page(&self.other_type)
                }
            }
            "get_live_cell" => {
                let i = crate::node::rpc::hex_u64(&p[0]["index"]).unwrap();
                let op = format!("{}:{i}", p[0]["tx_hash"].as_str().unwrap());
                self.live.get(&op).cloned().unwrap_or(json!({"status": "unknown", "cell": null}))
            }
            "get_transaction" => self.txs.get(p[0].as_str().unwrap()).cloned()
                .unwrap_or(json!({"transaction": null, "tx_status": {"status": "unknown"}})),
            "send_transaction" => {
                self.sent.push(p[0].clone());
                if let Some(e) = (self.refuse)(self.sent.len() - 1) {
                    return Err(e);
                }
                use ckb_types::prelude::*;
                let t: ckb_jsonrpc_types::Transaction = serde_json::from_value(p[0].clone()).unwrap();
                let hash = ckb_types::packed::Transaction::from(t).calc_tx_hash();
                json!(format!("0x{}", hex::encode(hash.as_slice())))
            }
            "sync_state" if self.synced => json!({"ibd": false, "best_known_block_number": hex(self.tip)}),
            "local_node_info" if self.synced => json!({"version": "0.210.0", "node_id": "QmPeer"}),
            "get_peers" if self.synced => json!([{"is_outbound": true}]),
            "tx_pool_info" if self.synced => json!({"pending": "0x0", "proposed": "0x0"}),
            _ => return Err(format!("mock: {m} not found")),
        })
    }
}

pub async fn serve(w: Arc<Mutex<World>>) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let app = axum::Router::new().route(
        "/",
        axum::routing::post(move |axum::Json(q): axum::Json<Value>| {
            let w = w.clone();
            async move {
                let r = w.lock().unwrap().answer(q["method"].as_str().unwrap(), &q["params"]);
                axum::Json(match r {
                    Ok(r) => json!({"jsonrpc": "2.0", "id": 1, "result": r}),
                    Err(e) => json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -1, "message": e}}),
                })
            }
        }),
    );
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    url
}

pub fn script_json(s: &ckb_types::packed::Script) -> Value {
    serde_json::to_value(ckb_jsonrpc_types::Script::from(s.clone())).unwrap()
}

pub fn cell(op: u8, cap: u64, lock: &Value, type_: Value, data: &[u8]) -> Value {
    json!({"out_point": {"tx_hash": h32(op), "index": "0x0"},
           "output": {"capacity": format!("0x{cap:x}"), "lock": lock, "type": type_},
           "output_data": format!("0x{}", hex::encode(data)), "block_number": "0x1"})
}

/// The `get_live_cell` answer for a `get_cells` object.
pub fn live(c: &Value) -> Value {
    json!({"status": "live", "cell": {"output": c["output"], "data": {"content": c["output_data"]}}})
}

pub fn table(fields: &[Vec<u8>]) -> Vec<u8> {
    let header = 4 + 4 * fields.len();
    let total = header + fields.iter().map(Vec::len).sum::<usize>();
    let mut out = (total as u32).to_le_bytes().to_vec();
    let mut off = header;
    for f in fields {
        out.extend((off as u32).to_le_bytes());
        off += f.len();
    }
    fields.iter().for_each(|f| out.extend(f));
    out
}

/// Job data: one run, `OnDemand`.
pub fn job_data(tip: u64, max_fee: u64, max_cycles: u64, expiry: u64, refund_hash: &[u8]) -> Vec<u8> {
    table(&[
        vec![0, 0, 0, 0, 4, 0, 0, 0],
        tip.to_le_bytes().to_vec(),
        max_fee.to_le_bytes().to_vec(),
        max_cycles.to_le_bytes().to_vec(),
        0u32.to_le_bytes().to_vec(),
        expiry.to_le_bytes().to_vec(),
        refund_hash.to_vec(),
        1u32.to_le_bytes().to_vec(),
    ])
}

pub struct Rig {
    pub tmp: tempfile::TempDir,
    pub w: Arc<Mutex<World>>,
    pub st: Arc<AppState>,
    pub cfg: Config,
    pub keeper: Keeper,
    pub service: String,
    pub runner_lock: ckb_types::packed::Script,
}

/// Testnet config, kvtest approved, a registration that pays into the wallet, one wallet cell (0x11…:0).
pub async fn rig(wallet_claimed: u64) -> Rig {
    use ckb_types::prelude::*;
    let tmp = crate::test_tmp();
    let program = std::fs::read(std::env::var("CSR_POC_ELF").expect("CSR_POC_ELF")).unwrap();
    let service = format!("0x{}", hex::encode(ckb_hash::blake2b_256(&program)));
    let mut cfg = Config::default();
    cfg.network = "testnet".into();
    cfg.runtime.enabled = true;
    cfg.runtime.allowed_services = vec![service.clone()];
    let st = make_state(tmp.path(), cfg.clone());
    let pk = hex::decode(st.service_pubkey.trim_start_matches("0x")).unwrap();
    let runner_lock = crate::chain::sighash_lock(&ckb_hash::blake2b_256(&pk)[..20]);
    let hash: [u8; 32] = runner_lock.calc_script_hash().as_slice().try_into().unwrap();
    let reg = crate::chain::RegistryV3 {
        peer_id: "QmPeer".into(),
        service_pubkey: pk.clone().try_into().unwrap(),
        payout_lock_hash: hash,
        network: 1,
        stake: [0x5a; 36],
        expiry_ms: CLOCK + 86_400_000,
        attestation_sig: [0; 65],
        endpoint: String::new(),
        prekeys: vec![],
    };
    let lj = script_json(&runner_lock);
    let mut config_data = vec![2u8; 33];
    config_data.extend(CLOCK.to_le_bytes());
    let secp_type = json!({"code_hash": "0x00000000000000000000000000000000000000000000000000545950455f4944",
        "hash_type": "type", "args": "0x8536c9d5d908bd89fc70099e4284870708b6632356aad98734fcf43f6f71c304"});
    let mut w = World {
        tip: 1000,
        wallet: vec![cell(0x11, wallet_claimed, &lj, Value::Null, &[])],
        jobs: vec![],
        other_lock: vec![],
        other_type: vec![],
        registry: cell(0xb1, 500 * CKB, &lj, Value::Null, &reg.encode()),
        config: cell(0xb2, 500 * CKB, &lj, Value::Null, &config_data),
        live: HashMap::new(),
        txs: HashMap::new(),
        refuse: |_| None,
        sent: vec![],
        calls: HashMap::new(),
        runner_args: lj["args"].as_str().unwrap().to_string(),
        genesis: genesis_block(),
        synced: false,
    };
    w.live.insert(format!("{}:0", h32(CODE_OP)), live(&cell(CODE_OP, CKB, &lj, Value::Null, &program)));
    w.live.insert(format!("{}:0", h32(SECP_BIN)), live(&cell(SECP_BIN, CKB, &lj, secp_type, &[])));
    let w = Arc::new(Mutex::new(w));
    cfg.node.rpc_url = serve(w.clone()).await;
    cfg.validate().unwrap();
    *st.config.write().unwrap() = cfg.clone();
    st.db.add_service(&service, "kvtest", "rust").unwrap();
    st.db.set_service_outpoint(&service, &format!("{}:0", h32(CODE_OP))).unwrap();
    st.db.set_service_status(&service, crate::registry::ENABLED).unwrap();
    let chain = Chain::connect(&cfg, &st.service_pubkey).await.unwrap().with_service_key(st.service_key);
    Rig { tmp, w, st, cfg, keeper: Keeper::new(chain), service, runner_lock }
}

impl Rig {
    /// Adds a live job cell `op` whose creating transaction shows `shown_lock` as an output.
    pub fn add_job(&self, op: u8, cap: u64, data: &[u8], shown_lock: &ckb_types::packed::Script) {
        let d = deployment();
        let lock = json!({"code_hash": d["scripts"]["job_lock"]["code_hash"], "hash_type": "data2",
                          "args": d["registry_type_hash"]});
        let ty = json!({"code_hash": d["scripts"]["job_type"]["code_hash"], "hash_type": "data2",
                        "args": self.service});
        let c = cell(op, cap, &lock, ty, data);
        let mut w = self.w.lock().unwrap();
        w.live.insert(format!("{}:0", h32(op)), live(&c));
        w.txs.insert(h32(op), json!({"transaction": {"inputs": [], "outputs": [
            {"capacity": "0x1", "lock": script_json(shown_lock), "type": null}]},
            "tx_status": {"status": "committed", "block_number": "0x1"}}));
        w.jobs.push(c);
    }

    pub async fn tick(&mut self) -> Result<String, String> {
        self.keeper.tick(&self.st, &self.cfg, true, None).await
    }

    /// The stored `counter` of kvtest = how often it has really run.
    pub fn counter(&self) -> u32 {
        let s = crate::storage::Store::new(&self.tmp.path().join(&self.cfg.storage.path),
            self.service.trim_start_matches("0x"), self.st.storage_key, 1, 1);
        s.get(b"counter").unwrap().map_or(0, |v| u32::from_le_bytes(v.try_into().unwrap()))
    }

    /// `(out point byte, state, error)` of all runs, oldest first.
    pub fn runs(&self) -> Vec<(String, String, String)> {
        let mut v: Vec<_> = self.st.db.runs().unwrap().into_iter()
            .map(|r| (r.outpoint[2..4].to_string(), r.state, r.error.unwrap_or_default())).collect();
        v.reverse();
        v
    }
}

pub fn lock_hash(s: &ckb_types::packed::Script) -> Vec<u8> {
    use ckb_types::prelude::*;
    s.calc_script_hash().as_slice().to_vec()
}

pub fn cap(v: &Value) -> u64 {
    crate::node::rpc::hex_u64(&v["capacity"]).unwrap()
}
