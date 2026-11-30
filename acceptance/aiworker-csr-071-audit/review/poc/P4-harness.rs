// Shared helpers of the pass 4 PoCs (review/poc/P4-*.md). Compiled as a module of runner/src/main.rs in a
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

// ---- pass 4 ----
use crate::ping::protocol as proto;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};

fn monitor_key(b: u8) -> (secp256k1::SecretKey, String) {
    let k = secp256k1::SecretKey::from_slice(&[b; 32]).unwrap();
    let p = secp256k1::PublicKey::from_secret_key(&secp256k1::Secp256k1::new(), &k);
    (k, format!("0x{}", hex::encode(p.serialize())))
}

fn challenge(k: &secp256k1::SecretKey, n: u8, height: u64, issued_at: i64) -> Value {
    let nonce = format!("0x{}", hex::encode([n; 32]));
    let sig = proto::sign(k, &proto::challenge_message(&nonce, height, issued_at));
    json!({"nonce": nonce, "height": height, "issued_at": issued_at, "monitor_sig": sig})
}

/// A joined runner state with a synced mock node (tip 1000) and the given monitors (url, key).
async fn runner(dir: &std::path::Path, mode: &str, monitors: &[(String, String)], node_url: &str) -> Arc<AppState> {
    let mut c = Config::default();
    c.network = "testnet".into();
    c.ranking.join = true;
    c.ranking.ping_mode = mode.into();
    c.node.rpc_url = node_url.into();
    c.monitors = monitors.iter()
        .map(|(u, k)| crate::config::MonitorCfg { url: u.clone(), pubkey: k.clone() }).collect();
    let s = make_state(dir, c);
    let polled = crate::node::poll(&RpcClient::new(node_url), "testnet").await;
    *s.peer_id.write().unwrap() = polled.snap.node_id.clone();
    *s.node.write().unwrap() = polled;
    s
}

async fn good_node() -> String {
    let ts = crate::run::now() as u64 * 1000;
    mock(move |m, _| match m {
        "get_block_hash" => Some(json!(format!("0x{}", "cd".repeat(32)))),
        _ => static_node(m, "ckb_testnet", false, 1000, 1000, ts),
    }).await
}

/// Serves the real ping router the same way as run.rs:752-761.
async fn serve_ping(s: &Arc<AppState>) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    let app = crate::ping::inbound::router(crate::ping::inbound::Responder::new(s.clone()))
        .into_make_service_with_connect_info::<SocketAddr>();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    a
}

async fn post(a: SocketAddr, body: &Value) -> (u16, Value) {
    let r = crate::network::http_client(Duration::from_secs(5)).unwrap()
        .post(format!("http://{a}/v1/challenge")).json(body).send().await.unwrap();
    (r.status().as_u16(), r.json().await.unwrap_or_default())
}

/// A raw mock monitor: answers every request with `f(path, body)` = (status, body pieces).
fn mock_monitor(f: impl Fn(&str, &[u8]) -> (u16, Box<dyn Iterator<Item = Vec<u8>>>) + Send + Sync + 'static) -> String {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let f = Arc::new(f);
    std::thread::spawn(move || for s in l.incoming() {
        let (mut s, f) = (s.unwrap(), f.clone());
        std::thread::spawn(move || {
            let mut b = Vec::new();
            let mut t = [0u8; 4096];
            let (head, len) = loop {
                let n = s.read(&mut t).unwrap_or(0);
                if n == 0 { return; }
                b.extend_from_slice(&t[..n]);
                if let Some(p) = b.windows(4).position(|w| w == b"\r\n\r\n") {
                    let h = String::from_utf8_lossy(&b[..p]).to_lowercase();
                    let len = h.lines().find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok()).unwrap_or(0usize);
                    break (p + 4, len);
                }
            };
            while b.len() < head + len {
                let n = s.read(&mut t).unwrap_or(0);
                if n == 0 { return; }
                b.extend_from_slice(&t[..n]);
            }
            let path = String::from_utf8_lossy(&b[..head]).split(' ').nth(1).unwrap_or("").to_string();
            let (st, parts) = f(&path, &b[head..]);
            let _ = write!(s, "HTTP/1.1 {st} X\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n");
            for p in parts { if s.write_all(&p).is_err() { return; } }
        });
    });
    url
}

fn small(v: Value) -> Box<dyn Iterator<Item = Vec<u8>>> {
    Box::new(std::iter::once(v.to_string().into_bytes()))
}

/// `{"x":[0,0,…]}` with `mib` MiB of text, in 1 MiB pieces.
fn zeros(mib: usize) -> Box<dyn Iterator<Item = Vec<u8>>> {
    Box::new(std::iter::once(b"{\"x\":[0".to_vec())
        .chain((0..mib).map(|_| b",0".repeat(1 << 19)))
        .chain(std::iter::once(b"]}".to_vec())))
}
