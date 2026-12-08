//! Ping responder: protocol helpers and the inbound challenge endpoint.

pub mod inbound;
pub mod outbound;
pub mod protocol;

/// Helpers of the ping tests: loopback mock nodes and monitors, a joined runner state.
#[cfg(test)]
pub mod test_support {
    use crate::app::AppState;
    use crate::config::Config;
    use crate::node::rpc::RpcClient;
    use serde_json::{json, Value};
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    /// A static node: tip 1000, synced.
    pub fn static_node(method: &str, ts_ms: u64) -> Option<Value> {
        Some(match method {
            "get_blockchain_info" => json!({"chain": "ckb_testnet", "is_initial_block_download": false}),
            "sync_state" => json!({"ibd": false, "best_known_block_number": "0x3e8"}),
            "get_tip_header" => json!({"number": "0x3e8", "hash": format!("0x{}", "ab".repeat(32)),
                "epoch": "0x7080018000001", "timestamp": format!("0x{ts_ms:x}")}),
            "get_tip_block_number" => json!("0x3e8"),
            "get_block_median_time" => json!(format!("0x{ts_ms:x}")),
            "local_node_info" => json!({"version": "0.210.0", "node_id": "QmStatic"}),
            "get_peers" => json!([{"is_outbound": true}]),
            "get_indexer_tip" => json!({"block_number": "0x3e8"}),
            "tx_pool_info" => json!({"pending": "0x0", "proposed": "0x0"}),
            "get_cells" => json!({"objects": [], "last_cursor": "0x"}),
            "get_block_hash" => json!(format!("0x{}", "cd".repeat(32))),
            _ => return None,
        })
    }

    /// A mock JSON-RPC node on a free loopback port; returns its URL.
    pub async fn mock(f: impl Fn(&str, &Value) -> Option<Value> + Send + Sync + 'static) -> String {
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

    pub async fn good_node() -> String {
        let ts = crate::run::now() as u64 * 1000;
        mock(move |m, _| static_node(m, ts)).await
    }

    pub fn monitor_key(b: u8) -> (secp256k1::SecretKey, String) {
        let k = secp256k1::SecretKey::from_slice(&[b; 32]).unwrap();
        let p = secp256k1::PublicKey::from_secret_key(&secp256k1::Secp256k1::new(), &k);
        (k, format!("0x{}", hex::encode(p.serialize())))
    }

    pub fn signed_challenge(k: &secp256k1::SecretKey, n: u8, height: u64, issued_at: i64) -> Value {
        let nonce = format!("0x{}", hex::encode([n; 32]));
        let sig = super::protocol::sign(k, &super::protocol::challenge_message(&nonce, height, issued_at));
        json!({"nonce": nonce, "height": height, "issued_at": issued_at, "monitor_sig": sig})
    }

    /// A joined runner state with a synced mock node and the given monitors (url, key).
    pub async fn runner(dir: &std::path::Path, mode: &str, monitors: &[(String, String)], node_url: &str) -> Arc<AppState> {
        let mut c = Config::default();
        c.network = "testnet".into();
        c.ranking.join = true;
        c.ranking.ping_mode = mode.into();
        c.node.rpc_url = node_url.into();
        c.monitors = monitors
            .iter()
            .map(|(u, k)| crate::config::MonitorCfg { url: u.clone(), pubkey: k.clone() })
            .collect();
        let s = crate::testnode::make_state(dir, c);
        let polled = crate::node::poll(&RpcClient::new(node_url), "testnet").await;
        *s.peer_id.write().unwrap() = polled.snap.node_id.clone();
        *s.node.write().unwrap() = polled;
        s
    }

    /// A raw mock monitor: answers every request with `f(path, body)` = (status, body).
    pub fn mock_monitor(f: impl Fn(&str, &[u8]) -> (u16, Value) + Send + Sync + 'static) -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let f = Arc::new(f);
        std::thread::spawn(move || {
            for s in l.incoming() {
                let (mut s, f) = (s.unwrap(), f.clone());
                std::thread::spawn(move || {
                    let mut b = Vec::new();
                    let mut t = [0u8; 4096];
                    let (head, len) = loop {
                        let n = s.read(&mut t).unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        b.extend_from_slice(&t[..n]);
                        if let Some(p) = b.windows(4).position(|w| w == b"\r\n\r\n") {
                            let h = String::from_utf8_lossy(&b[..p]).to_lowercase();
                            let len = h.lines().find_map(|l| l.strip_prefix("content-length:")?.trim().parse().ok()).unwrap_or(0usize);
                            break (p + 4, len);
                        }
                    };
                    while b.len() < head + len {
                        let n = s.read(&mut t).unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        b.extend_from_slice(&t[..n]);
                    }
                    let path = String::from_utf8_lossy(&b[..head]).split(' ').nth(1).unwrap_or("").to_string();
                    let (st, v) = f(&path, &b[head..]);
                    let body = v.to_string();
                    let _ = write!(
                        s,
                        "HTTP/1.1 {st} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                });
            }
        });
        url
    }

    pub type Log = Arc<Mutex<Vec<(String, Value)>>>;

    pub fn short() -> Duration {
        Duration::from_millis(300)
    }
}
