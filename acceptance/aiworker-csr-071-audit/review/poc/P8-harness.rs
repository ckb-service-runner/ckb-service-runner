// Shared helpers of the pass 8 PoCs (review/poc/P8-*.md). Compiled as a child module of runner/src/run.rs in a
// throw-away copy. Loopback mock nodes only; nothing here starts `csr run` or contacts another host.
#![allow(dead_code, unused_imports)]
use crate::app::AppState;
use crate::config::Config;
use crate::node::r2::{evaluate, R2State};
use crate::node::rpc::RpcClient;
use serde_json::{json, Value};
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

fn make_state(dir: &std::path::Path, cfg: Config) -> Arc<AppState> {
    cfg.validate().unwrap();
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

/// A static "node": no blocks, no chain, no verification. `None` = fall through to "method not found".
fn static_node(method: &str, chain: &str, ibd: bool, tip: u64, best: u64, ts_ms: u64) -> Option<Value> {
    Some(match method {
        "get_blockchain_info" => json!({"chain": chain, "is_initial_block_download": ibd}),
        "sync_state" => json!({"ibd": ibd, "best_known_block_number": format!("0x{best:x}")}),
        "get_tip_header" => json!({"number": format!("0x{tip:x}"), "hash": format!("0x{}", "ab".repeat(32)),
                                   "epoch": "0x7080018000001", "timestamp": format!("0x{ts_ms:x}")}),
        "get_tip_block_number" => json!(format!("0x{tip:x}")),
        "get_block_median_time" => json!(format!("0x{ts_ms:x}")),
        "local_node_info" => json!({"version": "0.210.0", "node_id": "QmStatic"}),
        "get_peers" => json!([{"is_outbound": true}]),
        "get_indexer_tip" => json!({"block_number": format!("0x{tip:x}")}),
        "tx_pool_info" => json!({"pending": "0x0", "proposed": "0x0"}),
        "get_cells" => json!({"objects": [], "last_cursor": "0x"}),
        _ => return None,
    })
}

/// A mock JSON-RPC node on a free loopback port; returns its URL.
async fn mock(f: impl Fn(&str, &Value) -> Option<Value> + Send + Sync + 'static) -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let f = Arc::new(f);
    let app = axum::Router::new().route(
        "/",
        axum::routing::post(move |axum::Json(q): axum::Json<Value>| {
            let f = f.clone();
            async move {
                axum::Json(match f(q["method"].as_str().unwrap(), &q["params"]) {
                    Some(r) => json!({"jsonrpc": "2.0", "id": 1, "result": r}),
                    None => json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "Method not found"}}),
                })
            }
        }),
    );
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    url
}

fn proc_status(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix(field)?.strip_prefix(':')?.split_whitespace().next()?.parse().ok())
        .unwrap()
}
