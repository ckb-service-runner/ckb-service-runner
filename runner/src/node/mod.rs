//! Talking to the CKB node: JSON-RPC client and the R2 sync guard.

// Parts are consumed by the run loop and web API in later phases.
#![allow(dead_code)]

pub mod r2;
pub mod rpc;

use crate::config::Config;
use r2::{evaluate, evaluate_at, expected_chain, expected_genesis, fetch_snapshot, fetch_snapshot_with, R2Report, R2State, Snapshot};
use rpc::RpcClient;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// `node_type` to report for a snapshot (`None` while unreachable).
pub fn node_type(cfg: &Config, s: &Snapshot) -> Option<&'static str> {
    if s.transport_error || s.tip.is_none() {
        None
    } else if s.chain_info.is_none() || s.sync.is_none() {
        Some("unsupported")
    } else if cfg.node.node_type == "neuron" {
        Some("neuron")
    } else {
        Some("ckb")
    }
}

pub struct CheckResult {
    pub json: Value,
    pub report: R2Report,
}

pub async fn check(cfg: &Config, check_key: bool) -> CheckResult {
    let client = RpcClient::new(&cfg.node.rpc_url);
    let snap = fetch_snapshot(&client).await;
    let report = evaluate(&snap, expected_chain(&cfg.network));
    let reachable = !snap.transport_error && snap.tip.is_some();
    // The key file is read only with `--check-key`, and erased at the end of the check.
    let identity = crate::identity::ConfiguredP2pKey::load_if(&cfg.node.p2p_key_file, check_key)
        .status(snap.node_id.as_deref());
    let json = json!({
        "network": cfg.network,
        "config_ok": true,
        "node_identity": identity,
        "node": {
            "reachable": reachable,
            "chain": snap.chain_info.as_ref().map(|c| c.0.clone()),
            "node_version": snap.node_version,
            "node_type": node_type(cfg, &snap),
        },
        "r2": report,
    });
    CheckResult { json, report }
}

pub fn print_check_human(j: &Value, report: &R2Report) {
    let n = &j["node"];
    let show = |v: &Value| match v {
        Value::Null => "-".to_string(),
        Value::String(s) => s.clone(),
        o => o.to_string(),
    };
    println!("network:  {}", j["network"].as_str().unwrap_or("-"));
    println!(
        "node:     {}",
        if n["reachable"] == true {
            "reachable"
        } else {
            "unreachable"
        }
    );
    println!("chain:    {}", show(&n["chain"]));
    println!("version:  {}", show(&n["node_version"]));
    println!("R2 state: {}", report.state.as_str());
    for r in &report.reasons {
        println!("  - {r}");
    }
    println!(
        "tip {} / best known {} (lag {}), indexer lag {}, outbound peers {}",
        show(&j["r2"]["tip"]),
        show(&j["r2"]["best_known"]),
        show(&j["r2"]["tip_lag"]),
        show(&j["r2"]["indexer_lag"]),
        show(&j["r2"]["outbound_peers"])
    );
    let id = &j["node_identity"];
    println!("node identity: {}", id["state"].as_str().unwrap_or("-"));
    if let Some(m) = id["message"].as_str() {
        println!("  - {m}");
    }
}

pub struct DetectResult {
    pub json: Value,
    pub ok: bool,
}

const INDEXER_HINT: &str =
    "Indexer module is disabled: add \"Indexer\" to `modules` under [rpc] in ckb.toml and restart the node";

pub async fn detect_url(cfg: &Config, url: &str) -> DetectResult {
    let client = RpcClient::new(url);
    let snap = fetch_snapshot(&client).await;
    let reachable = !snap.transport_error && snap.tip.is_some();
    let nt = node_type(cfg, &snap);
    let indexer_enabled = if reachable {
        Some(snap.indexer_tip.is_some() && !snap.indexer_missing)
    } else {
        None
    };
    let hint = if !reachable {
        Some("node not reachable: check node.rpc_url and that the CKB node is running".to_string())
    } else if nt == Some("unsupported") {
        Some("unsupported node: sync_state/get_blockchain_info missing (light client?); a full node is required".to_string())
    } else if snap.indexer_missing {
        Some(INDEXER_HINT.to_string())
    } else {
        None
    };
    DetectResult {
        ok: reachable && nt != Some("unsupported"),
        json: json!({
            "rpc_url": url,
            "reachable": reachable,
            "chain": snap.chain_info.as_ref().map(|c| c.0.clone()),
            "node_version": snap.node_version,
            "node_type": nt,
            "indexer_enabled": indexer_enabled,
            "hint": hint,
        }),
    }
}

/// Everything one guard tick learns about the node.
#[derive(Debug, Clone)]
pub struct Polled {
    pub snap: Snapshot,
    pub report: R2Report,
    /// `(pending, proposed)` from `tx_pool_info`.
    pub tx_pool: Option<(u64, u64)>,
    /// The `NodeClient` that made this result (0 = none).
    pub client_id: u64,
    /// When the poll ended.
    pub polled_at: Instant,
}

/// The whole poll must end within this time, otherwise the node counts as unreachable.
pub const POLL_LIMIT: Duration = Duration::from_secs(8);
/// A `Synced` result older than this counts as unknown.
pub const SYNCED_FRESH_FOR: Duration = Duration::from_secs(20);

/// The one place that decides how old a state may be: `Synced` expires, the other states do not
/// (they only hold things back).
pub fn state_at(state: R2State, age: Duration) -> R2State {
    if state == R2State::Synced && age > SYNCED_FRESH_FOR {
        R2State::Unknown
    } else {
        state
    }
}

impl Polled {
    pub fn unknown() -> Polled {
        Polled {
            snap: Snapshot::default(),
            report: R2Report::unknown(),
            tx_pool: None,
            client_id: 0,
            polled_at: Instant::now(),
        }
    }

    /// The R2 state as far as it is current.
    pub fn state(&self) -> R2State {
        state_at(self.report.state, self.polled_at.elapsed())
    }
}

static NEXT_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

/// The one client of the running node: one URL and network for the whole run (a change needs a restart).
/// Its id is on every result it makes.
pub struct NodeClient {
    id: u64,
    rpc: RpcClient,
    network: String,
    /// The genesis hash was confirmed at this connection (asked again after an outage or a mismatch).
    genesis_ok: AtomicBool,
    /// Polls with an old tip since the last recent one. Polls that do not check the age keep it.
    old_polls: AtomicU32,
    /// A poll was `Synced` since the start or the last outage.
    was_synced: AtomicBool,
}

impl NodeClient {
    pub fn new(url: &str, network: &str) -> NodeClient {
        NodeClient {
            id: NEXT_CLIENT_ID.fetch_add(1, Ordering::Relaxed),
            rpc: RpcClient::new(url),
            network: network.to_string(),
            genesis_ok: AtomicBool::new(false),
            old_polls: AtomicU32::new(0),
            was_synced: AtomicBool::new(false),
        }
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn rpc(&self) -> &RpcClient {
        &self.rpc
    }

    pub fn network(&self) -> &str {
        &self.network
    }

    pub async fn poll(&self) -> Polled {
        self.poll_within(POLL_LIMIT).await
    }

    /// One poll; at most `limit` for all of it.
    pub async fn poll_within(&self, limit: Duration) -> Polled {
        let ask_genesis = !self.genesis_ok.load(Ordering::Acquire);
        // Without a `Synced` poll before, the first old tip already counts.
        let before = if self.was_synced.load(Ordering::Acquire) {
            self.old_polls.load(Ordering::Acquire)
        } else {
            r2::OLD_POLLS - 1
        };
        let run = poll_inner(&self.rpc, &self.network, ask_genesis, before);
        let mut p = match tokio::time::timeout(limit, run).await {
            Ok(p) => p,
            Err(_) => {
                let snap = Snapshot {
                    transport_error: true,
                    ..Snapshot::default()
                };
                let report = evaluate_at(&snap, expected_chain(&self.network), r2::now_ms(), before);
                Polled {
                    snap,
                    report,
                    tx_pool: None,
                    client_id: 0,
                    polled_at: Instant::now(),
                }
            }
        };
        p.client_id = self.id;
        let outage = p.snap.transport_error || p.snap.tip.is_none();
        let genesis_fine = expected_genesis(expected_chain(&self.network))
            .is_none_or(|g| p.snap.genesis_hash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(g)));
        if outage {
            self.genesis_ok.store(false, Ordering::Release);
            self.was_synced.store(false, Ordering::Release);
        } else if p.snap.genesis_asked {
            self.genesis_ok.store(genesis_fine, Ordering::Release);
        }
        // Only a recent tip ends the row; a poll that did not check the age changes nothing.
        if p.report.tip_recent {
            self.old_polls.store(0, Ordering::Release);
        } else if p.report.tip_old {
            self.old_polls.fetch_add(1, Ordering::AcqRel);
        }
        if p.report.state == R2State::Synced {
            self.was_synced.store(true, Ordering::Release);
        }
        p
    }
}

/// One stateless poll: asks for the genesis hash and does not wait for earlier polls with an old tip.
pub async fn poll(client: &RpcClient, network: &str) -> Polled {
    poll_inner(client, network, true, r2::OLD_POLLS - 1).await
}

/// One guard tick: snapshot, `tx_pool_info` and the R2 evaluation (up to 8 JSON-RPC calls).
async fn poll_inner(client: &RpcClient, network: &str, genesis: bool, old_before: u32) -> Polled {
    let snap = fetch_snapshot_with(client, genesis).await;
    let report = evaluate_at(&snap, expected_chain(network), r2::now_ms(), old_before);
    let tx_pool = if snap.transport_error || snap.tip.is_none() {
        None
    } else {
        client
            .call("tx_pool_info", json!([]))
            .await
            .ok()
            .and_then(|v| {
                Some((
                    rpc::hex_u64(v.get("pending")?)?,
                    rpc::hex_u64(v.get("proposed")?)?,
                ))
            })
    };
    Polled {
        snap,
        report,
        tx_pool,
        client_id: 0,
        polled_at: Instant::now(),
    }
}

/// Checks done on the first successful contact with the node. `Ok(true)` means
/// the node was contacted and is acceptable, `Ok(false)` that it is unreachable
/// (try again later), `Err` that `csr run` must refuse to work with this node.
pub fn first_contact(snap: &Snapshot, network: &str) -> Result<bool, String> {
    if snap.transport_error || snap.tip.is_none() {
        return Ok(false);
    }
    let (Some((chain, _)), Some(_)) = (&snap.chain_info, snap.sync) else {
        return Err(
            "unsupported node: sync_state or get_blockchain_info missing (light client?); a full node is required"
                .into(),
        );
    };
    let expected = expected_chain(network);
    if chain != expected {
        return Err(format!(
            "chain mismatch: expected {expected}, node reports {chain}"
        ));
    }
    Ok(true)
}

#[cfg(test)]
mod audit_node_tests {
    use super::*;

    /// A loopback mock node. `chain`/`genesis` are what it reports; every answer waits `delay`.
    async fn mock(chain: &'static str, genesis: &'static str, delay: Duration) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move |axum::Json(q): axum::Json<Value>| async move {
                tokio::time::sleep(delay).await;
                let ts = format!("0x{:x}", r2::now_ms());
                let r = match q["method"].as_str().unwrap_or("") {
                    "get_blockchain_info" => json!({"chain": chain, "is_initial_block_download": false}),
                    "sync_state" => json!({"ibd": false, "best_known_block_number": "0x3e8"}),
                    "get_tip_header" => json!({"number": "0x3e8", "hash": "0xab", "epoch": "0x1", "timestamp": ts}),
                    "get_block_hash" => json!(genesis),
                    "local_node_info" => json!({"version": "0.210.0", "node_id": "QmNode"}),
                    "get_peers" => json!([{"is_outbound": true}]),
                    "get_indexer_tip" => json!({"block_number": "0x3e8"}),
                    "tx_pool_info" => json!({"pending": "0x0", "proposed": "0x0"}),
                    _ => Value::Null,
                };
                axum::Json(json!({"jsonrpc": "2.0", "id": 1, "result": r}))
            }),
        );
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        url
    }

    #[tokio::test]
    async fn audit_p8_7_whole_poll_timeout() {
        // Seven calls of 150 ms each stay far below the single-call limit but not below a 400 ms poll limit.
        let url = mock("ckb_testnet", r2::GENESIS_TESTNET, Duration::from_millis(150)).await;
        let c = NodeClient::new(&url, "testnet");
        let t = Instant::now();
        let p = c.poll_within(Duration::from_millis(400)).await;
        assert!(t.elapsed() < Duration::from_secs(2));
        assert_eq!(p.report.state, R2State::Unreachable);
        assert_eq!(p.client_id, c.id());
        // With enough time the same node is Synced.
        let p = c.poll_within(Duration::from_secs(8)).await;
        assert_eq!(p.report.state, R2State::Synced, "{:?}", p.report.reasons);
    }

    #[test]
    fn audit_p8_7_synced_state_expires() {
        assert_eq!(state_at(R2State::Synced, Duration::from_secs(1)), R2State::Synced);
        assert_eq!(state_at(R2State::Synced, SYNCED_FRESH_FOR + Duration::from_secs(1)), R2State::Unknown);
        assert_eq!(state_at(R2State::Syncing, Duration::from_secs(3600)), R2State::Syncing);
        // The shared function is what the state of the runner uses.
        let tmp = crate::test_tmp();
        let st = crate::testnode::make_state(tmp.path(), crate::config::Config::default());
        let mut p = Polled::unknown();
        p.report.state = R2State::Synced;
        p.client_id = st.node_client.id();
        assert!(st.set_polled(p.clone()));
        assert_eq!(st.r2_state(), R2State::Synced);
        p.polled_at = Instant::now().checked_sub(SYNCED_FRESH_FOR + Duration::from_secs(5)).unwrap();
        assert!(st.set_polled(p));
        assert_eq!(st.r2_state(), R2State::Unknown);
        assert_eq!(st.status_json()["r2"]["state"], "Unknown");
    }

    #[tokio::test]
    async fn audit_p8_6_rpc_url_change_waits_for_restart() {
        let a = mock("ckb_testnet", r2::GENESIS_TESTNET, Duration::ZERO).await;
        let b = mock("ckb", "0xhash-from-node-B", Duration::ZERO).await;
        let tmp = crate::test_tmp();
        let mut cfg = crate::config::Config::default();
        cfg.node.rpc_url = a.clone();
        let st = crate::testnode::make_state(tmp.path(), cfg.clone());
        let p = st.node_client.poll().await;
        assert!(st.set_polled(p));
        assert_eq!(st.r2_state(), R2State::Synced);
        // The saved settings change the URL; the running config does not.
        let mut new = cfg.clone();
        new.node.rpc_url = b.clone();
        new.validate().unwrap();
        new.save(&st.config_path).unwrap();
        assert!(cfg.needs_restart(&new));
        st.adopt_config(new);
        assert_eq!(st.config.read().unwrap().node.rpc_url, a);
        assert_eq!(st.node_client.rpc().url(), format!("{a}"));
        let saved = crate::web::settings::saved_view(&st);
        assert_eq!(saved.node.rpc_url, b);
        // A result from a client of the other node is refused and does not replace the state.
        let other = NodeClient::new(&b, "testnet");
        let p = other.poll().await;
        assert_ne!(p.report.state, R2State::Synced);
        assert!(!st.set_polled(p));
        assert_eq!(st.r2_state(), R2State::Synced);
    }

    /// What the changeable mock node reports.
    #[derive(Clone)]
    struct Answers {
        up: bool,
        chain: &'static str,
        ibd: bool,
        tip: u64,
        best_known: u64,
        /// Age of the tip timestamp.
        age_ms: u64,
        genesis: Option<&'static str>,
    }

    /// A mock node whose answers a test can change; it records the calls.
    #[derive(Clone)]
    struct Node {
        url: String,
        a: std::sync::Arc<std::sync::Mutex<Answers>>,
        calls: std::sync::Arc<std::sync::Mutex<Vec<(String, Value)>>>,
    }

    const YEAR_MS: u64 = 365 * 86_400_000;

    impl Node {
        async fn start() -> Node {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let node = Node {
                url: format!("http://{}", l.local_addr().unwrap()),
                a: std::sync::Arc::new(std::sync::Mutex::new(Answers {
                    up: true,
                    chain: "ckb_testnet",
                    ibd: false,
                    tip: 1000,
                    best_known: 1000,
                    age_ms: 0,
                    genesis: Some(r2::GENESIS_TESTNET),
                })),
                calls: Default::default(),
            };
            let n = node.clone();
            let app = axum::Router::new().route(
                "/",
                axum::routing::post(move |axum::Json(q): axum::Json<Value>| async move {
                    let m = q["method"].as_str().unwrap_or("").to_string();
                    n.calls.lock().unwrap().push((m.clone(), q["params"].clone()));
                    let a = n.a.lock().unwrap().clone();
                    if !a.up {
                        return Err(axum::http::StatusCode::SERVICE_UNAVAILABLE);
                    }
                    let hex = |n: u64| format!("0x{n:x}");
                    let r = match m.as_str() {
                        "get_blockchain_info" => json!({"chain": a.chain, "is_initial_block_download": a.ibd}),
                        "sync_state" => json!({"ibd": a.ibd, "best_known_block_number": hex(a.best_known)}),
                        "get_tip_header" => json!({"number": hex(a.tip), "hash": "0xab", "epoch": "0x1",
                            "timestamp": hex(r2::now_ms() - a.age_ms)}),
                        "get_block_hash" => json!(a.genesis),
                        "local_node_info" => json!({"version": "0.210.0", "node_id": "QmNode"}),
                        "get_peers" => json!([{"is_outbound": true}]),
                        "get_indexer_tip" => json!({"block_number": hex(a.tip)}),
                        "tx_pool_info" => json!({"pending": "0x0", "proposed": "0x0"}),
                        _ => Value::Null,
                    };
                    Ok(axum::Json(json!({"jsonrpc": "2.0", "id": 1, "result": r})))
                }),
            );
            tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
            node
        }

        fn set(&self, f: impl FnOnce(&mut Answers)) {
            f(&mut self.a.lock().unwrap());
        }

        fn client(&self) -> NodeClient {
            NodeClient::new(&self.url, "testnet")
        }

        fn count(&self, method: &str) -> usize {
            self.calls.lock().unwrap().iter().filter(|(m, _)| m == method).count()
        }
    }

    async fn state(c: &NodeClient) -> R2State {
        c.poll().await.report.state
    }

    #[tokio::test]
    async fn audit_p8_2_client_frozen_node_never_synced() {
        let n = Node::start().await;
        n.set(|a| a.age_ms = YEAR_MS);
        let c = n.client();
        for i in 0..6 {
            assert_eq!(state(&c).await, R2State::Syncing, "poll {i}");
        }
        // A recent tip ends the row at once.
        n.set(|a| a.age_ms = 0);
        assert_eq!(state(&c).await, R2State::Synced);
    }

    #[tokio::test]
    async fn audit_p8_2_client_height_zero_never_synced() {
        let n = Node::start().await;
        n.set(|a| {
            a.age_ms = YEAR_MS;
            a.tip = 0;
            a.best_known = 0;
        });
        let c = n.client();
        for i in 0..6 {
            assert_eq!(state(&c).await, R2State::Syncing, "poll {i}");
        }
    }

    #[tokio::test]
    async fn audit_p8_2_client_frozen_node_with_outages() {
        // Frozen from the start, with one-poll outages at different distances.
        let n = Node::start().await;
        n.set(|a| a.age_ms = YEAR_MS);
        let c = n.client();
        for polls in [1, 2, 3, 1] {
            for _ in 0..polls {
                assert_eq!(state(&c).await, R2State::Syncing);
            }
            n.set(|a| a.up = false);
            assert_eq!(state(&c).await, R2State::Unreachable);
            n.set(|a| a.up = true);
        }
        // Synced first, then frozen, with an outage before the third old tip: not Synced again.
        n.set(|a| a.age_ms = 0);
        assert_eq!(state(&c).await, R2State::Synced);
        n.set(|a| a.age_ms = YEAR_MS);
        assert_eq!(state(&c).await, R2State::Synced);
        for _ in 0..3 {
            n.set(|a| a.up = false);
            assert_eq!(state(&c).await, R2State::Unreachable);
            n.set(|a| a.up = true);
            assert_eq!(state(&c).await, R2State::Syncing);
            assert_eq!(state(&c).await, R2State::Syncing);
        }
    }

    #[tokio::test]
    async fn audit_p8_2_client_counts_old_tips_while_synced() {
        let n = Node::start().await;
        let c = n.client();
        assert_eq!(state(&c).await, R2State::Synced);
        // Three old tips in a row are needed, and the state stays after that.
        n.set(|a| a.age_ms = YEAR_MS);
        assert_eq!(state(&c).await, R2State::Synced);
        assert_eq!(state(&c).await, R2State::Synced);
        for _ in 0..3 {
            assert_eq!(state(&c).await, R2State::Syncing);
        }
        // A recent tip starts the count again.
        n.set(|a| a.age_ms = 0);
        assert_eq!(state(&c).await, R2State::Synced);
        n.set(|a| a.age_ms = YEAR_MS);
        assert_eq!(state(&c).await, R2State::Synced);
        // Polls that do not check the age keep the count.
        n.set(|a| a.chain = "ckb");
        assert_eq!(state(&c).await, R2State::Degraded);
        n.set(|a| a.chain = "ckb_testnet");
        assert_eq!(state(&c).await, R2State::Synced);
        n.set(|a| a.ibd = true);
        assert_eq!(state(&c).await, R2State::Syncing);
        n.set(|a| {
            a.ibd = false;
            a.best_known = a.tip + r2::LAG_LIMIT + 1;
        });
        assert_eq!(state(&c).await, R2State::Syncing);
        n.set(|a| a.best_known = a.tip);
        assert_eq!(state(&c).await, R2State::Syncing, "the third old tip");
    }

    #[tokio::test]
    async fn audit_p8_3_client_requests_and_checks_genesis() {
        let n = Node::start().await;
        let c = n.client();
        // Wrong or missing: refused at each poll, and asked again each time.
        for (i, g) in [Some(r2::GENESIS_MAINNET), None, Some("0x00")].into_iter().enumerate() {
            n.set(|a| a.genesis = g);
            let p = c.poll().await;
            assert_eq!(p.report.state, R2State::Degraded, "{g:?}");
            assert!(p.report.reasons.join(" ").contains("genesis"), "{:?}", p.report.reasons);
            assert_eq!(n.count("get_block_hash"), i + 1);
        }
        // Right: asked for block 0, and then only again after an outage.
        n.set(|a| a.genesis = Some(r2::GENESIS_TESTNET));
        assert_eq!(state(&c).await, R2State::Synced);
        assert_eq!(state(&c).await, R2State::Synced);
        assert_eq!(n.count("get_block_hash"), 4);
        let calls = n.calls.lock().unwrap().clone();
        assert!(calls.iter().filter(|(m, _)| m == "get_block_hash").all(|(_, p)| *p == json!(["0x0"])));
        n.set(|a| a.up = false);
        assert_eq!(state(&c).await, R2State::Unreachable);
        n.set(|a| {
            a.up = true;
            a.genesis = Some(r2::GENESIS_MAINNET);
        });
        assert_eq!(state(&c).await, R2State::Degraded);
        assert_eq!(n.count("get_block_hash"), 5);
    }
}
