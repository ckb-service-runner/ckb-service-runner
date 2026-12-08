//! Outbound check-in: CSR posts to the monitor's `/v1/checkin`, answers the returned challenge.

use super::inbound::answer_challenge;
use super::protocol::{self as proto, Challenge};
use crate::app::AppState;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::{interval, MissedTickBehavior};

const CHECKIN_INTERVAL: Duration = Duration::from_secs(600);
const FAST_INTERVAL: Duration = Duration::from_secs(2);

/// Loops until `stop` fires; the first check-in happens right away (after the first R2 check).
pub async fn run(state: Arc<AppState>, mut stop: watch::Receiver<bool>) {
    let http = match crate::network::http_client(Duration::from_secs(15)) {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("outbound check-in disabled: {e}");
            return;
        }
    };
    let p = if crate::run::fast_tick() {
        FAST_INTERVAL
    } else {
        CHECKIN_INTERVAL
    };
    let mut tick = interval(p);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {},
            _ = stop.changed() => return,
        }
        let enabled = {
            let c = state.config.read().unwrap();
            c.ranking.join
                && matches!(c.ranking.ping_mode.as_str(), "outbound" | "both")
        };
        if !enabled {
            continue;
        }
        let monitors = state.config.read().unwrap().monitors();
        for m in monitors {
            // A monitor without a usable key (empty, or the placeholder) gets no check-in.
            if !crate::network::monitor_key_usable(&m.pubkey) {
                tracing::debug!("no check-in to {}: no usable monitor key", m.url);
                continue;
            }
            if let Err(e) = checkin_once(&state, &http, &m.url, &m.pubkey).await {
                tracing::warn!("outbound check-in to {} failed: {}", crate::logs::clean(&m.url, 200), crate::logs::clean(&e, 300));
            }
        }
    }
}

/// Normalises service IDs for the check-in: lowercase, `0x` + 64 hex digits only, sorted, unique, at most 64.
pub(crate) fn approved_service_ids(ids: Vec<String>) -> Vec<String> {
    let mut v: Vec<String> = ids
        .into_iter()
        .map(|i| i.to_ascii_lowercase())
        .filter(|i| {
            i.strip_prefix("0x")
                .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .collect();
    v.sort();
    v.dedup();
    v.truncate(64);
    v
}

/// Service IDs approved and enabled here and allowed by `runtime.allowed_services`; empty while the runtime is locked.
fn approved_services_from(db: &crate::db::Db, cfg: &crate::config::Config, network: &str) -> Vec<String> {
    if crate::network::registration_locked(network).is_some() {
        return Vec::new();
    }
    approved_service_ids(crate::jobs::allowlist(db, cfg).unwrap_or_default())
}

fn approved_services_for(state: &AppState, network: &str) -> Vec<String> {
    let cfg = state.config.read().unwrap().clone();
    approved_services_from(&state.db, &cfg, network)
}

async fn checkin_once(
    state: &AppState,
    http: &reqwest::Client,
    base: &str,
    monitor_key: &str,
) -> Result<(), String> {
    let base = base.trim_end_matches('/');
    let network = state.config.read().unwrap().network.clone();
    let Some(peer_id) = state.peer_id.read().unwrap().clone() else {
        return Err("node peer id unknown".into());
    };
    let binding_sig = proto::sign(
        &state.service_key,
        &proto::binding_message(&peer_id, &state.service_pubkey, &network),
    );
    let ts = crate::run::now();
    let checkin_sig = proto::sign(
        &state.service_key,
        &proto::checkin_message(&peer_id, &state.service_pubkey, &network, ts),
    );
    let approved = approved_services_for(state, &network);
    let body = json!({
        "peer_id": peer_id,
        "service_pubkey": state.service_pubkey,
        "binding_sig": binding_sig,
        "network": network,
        "csr_version": env!("CARGO_PKG_VERSION"),
        "ts": ts,
        "checkin_sig": checkin_sig,
        "approved_services": approved,
    });
    let resp = http
        .post(format!("{base}/v1/checkin"))
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("check-in request: {e}"))?;
    crate::network::check_no_redirect(&resp)?;
    if !resp.status().is_success() {
        return Err(format!("monitor replied {} to check-in", resp.status()));
    }
    let v: Value = crate::network::read_json_limited(resp, crate::network::MONITOR_SMALL_LIMIT)
        .await
        .map_err(|e| format!("bad check-in reply: {e}"))?;
    let challenge: Challenge =
        serde_json::from_value(v.get("challenge").cloned().unwrap_or_default())
            .map_err(|_| "reply has no valid challenge".to_string())?;
    let now = crate::run::now();
    let (answer, sig) = answer_challenge(state, &challenge, now, Some(monitor_key), None)
        .await
        .map_err(|e| format!("challenge rejected: {}", e.1))?;
    let resp = http
        .post(format!("{base}/v1/answer"))
        .json(&json!({"answer": answer, "sig": sig}))
        .send()
        .await
        .map_err(|e| {
            state.release_ping_nonce(&challenge.nonce);
            format!("answer request: {e}")
        })?;
    crate::network::check_no_redirect(&resp)?;
    if resp.status().as_u16() == 200 {
        state
            .last_check_ok_at
            .store(crate::run::now(), Ordering::Relaxed);
        tracing::info!("monitor accepted the ping answer");
        Ok(())
    } else {
        Err(format!("monitor replied {} to answer", resp.status()))
    }
}

const IDENTITY_TICK: Duration = Duration::from_secs(10);
const IDENTITY_INTERVAL: Duration = Duration::from_secs(24 * 3600);
/// After a failed post (network, 5xx), try again this much later instead of in 24 h.
const IDENTITY_RETRY: Duration = Duration::from_secs(600);

/// What one `POST /v1/identity` came back with.
#[derive(Debug, Clone, PartialEq)]
enum ProofOutcome {
    Accepted,
    /// 404: the monitor does not know `/v1/identity` yet.
    NotSupported,
    /// 4xx with the monitor's error code (`bad_request`, `stale`, `bad_signature`, `peer_mismatch`).
    Rejected(u16, String),
    /// Network error or 5xx: retried sooner.
    Failed(String),
}

/// Node identity (D6 A): follows the node ID, and while the P2P key is proven and `ranking.join` is
/// on, posts the identity proof to the monitor at start, every 24 h and after a node restart.
pub async fn identity_loop(state: Arc<AppState>, mut stop: watch::Receiver<bool>) {
    let http = match crate::monitor::http_client(Duration::from_secs(15)) {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("node identity proof disabled: {e}");
            return;
        }
    };
    let p = if crate::run::fast_tick() {
        Duration::from_secs(1)
    } else {
        IDENTITY_TICK
    };
    let mut tick = interval(p);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // When the next proof is due (`None` = now) and whether the node answered at the last tick.
    let mut next: Option<std::time::Instant> = None;
    let mut node_seen = true;
    // The last signing error logged, so that it is logged once per change.
    let mut sign_error: Option<String> = None;
    loop {
        tokio::select! {
            _ = tick.tick() => {},
            _ = stop.changed() => return,
        }
        let node_id = state.node.read().unwrap().snap.node_id.clone();
        let status = state.p2p_key.status(node_id.as_deref());
        {
            let mut cur = state.identity_status.write().unwrap();
            if *cur != status && status.state != "unknown" {
                match status.state {
                    "proven" => tracing::info!("node identity: proven ({})", node_id.as_deref().unwrap_or("")),
                    s => tracing::error!("node identity: {s}: {}", status.message.as_deref().unwrap_or("")),
                }
            }
            // While the node is unreachable the last known state stays visible.
            if status.state != "unknown" {
                *cur = status;
            }
        }
        // The node ID seen again after the node was unreachable: the node restarted.
        if node_id.is_some() && !node_seen {
            next = None;
        }
        node_seen = node_id.is_some();
        let (join, network) = {
            let c = state.config.read().unwrap();
            (c.ranking.join, c.network.clone())
        };
        if state.p2p_key.status(node_id.as_deref()).state != "proven" {
            sign_error = None;
            continue;
        }
        if !join || next.is_some_and(|t| std::time::Instant::now() < t) {
            continue;
        }
        let proof = match state.p2p_key.sign_identity_proof(
            node_id.as_deref(),
            &state.service_key,
            &state.service_pubkey,
            &network,
            crate::run::now(),
        ) {
            Ok(p) => {
                sign_error = None;
                p
            }
            Err(e) => {
                if sign_error.as_deref() != Some(e.as_str()) {
                    tracing::warn!("node identity proof not signed: {e}");
                    sign_error = Some(e);
                }
                continue;
            }
        };
        // Every configured monitor with a usable key gets the proof (decision D19 A).
        let monitors: Vec<String> = state
            .config
            .read()
            .unwrap()
            .monitors()
            .into_iter()
            .filter(|m| crate::network::monitor_key_usable(&m.pubkey))
            .map(|m| m.url.trim_end_matches('/').to_string())
            .collect();
        let mut wait = IDENTITY_INTERVAL;
        for base in monitors {
            let outcome = post_identity(&http, &base, &proof).await;
            match &outcome {
                ProofOutcome::Accepted => {
                    tracing::info!("monitor {base} accepted the node identity proof")
                }
                ProofOutcome::NotSupported => {
                    tracing::debug!("monitor {base} has no /v1/identity yet")
                }
                ProofOutcome::Rejected(st, code) => {
                    tracing::warn!("monitor {base} rejected the node identity proof: {st} {code}")
                }
                ProofOutcome::Failed(e) => {
                    tracing::warn!("node identity proof to {} failed: {}", crate::logs::clean(&base, 200), crate::logs::clean(&e, 300));
                    wait = IDENTITY_RETRY;
                }
            }
            let mut entry = match outcome {
                ProofOutcome::Accepted => json!({"result": "accepted"}),
                ProofOutcome::NotSupported => json!({"result": "not_supported"}),
                ProofOutcome::Rejected(st, code) => json!({"result": "rejected", "status": st, "error": code}),
                ProofOutcome::Failed(e) => json!({"result": "failed", "error": e}),
            };
            entry["at"] = json!(crate::run::now());
            state.identity_proofs.lock().unwrap().insert(base, entry);
        }
        next = Some(std::time::Instant::now() + if crate::run::fast_tick() { p * 5 } else { wait });
    }
}

async fn post_identity(http: &reqwest::Client, base: &str, proof: &Value) -> ProofOutcome {
    let resp = match http.post(format!("{base}/v1/identity")).json(proof).send().await {
        Ok(r) => r,
        Err(e) => return ProofOutcome::Failed(format!("request: {}", e.without_url())),
    };
    let st = resp.status().as_u16();
    let body: Value = crate::network::read_json_limited(resp, crate::network::MONITOR_SMALL_LIMIT)
        .await
        .unwrap_or_default();
    let code = body
        .get("error")
        .and_then(Value::as_str)
        .map(crate::logs::error_code)
        .unwrap_or_default();
    match st {
        200 if body.get("ok") == Some(&json!(true)) => ProofOutcome::Accepted,
        200 => ProofOutcome::Failed("monitor replied 200 without \"ok\": true".into()),
        404 => ProofOutcome::NotSupported,
        400..=499 => ProofOutcome::Rejected(st, code),
        _ => ProofOutcome::Failed(format!("monitor replied {st}")),
    }
}

#[cfg(test)]
mod approved_services_tests {
    use super::*;
    use crate::config::Config;
    use crate::db::Db;

    fn sid(c: char) -> String {
        format!("0x{}", c.to_string().repeat(64))
    }

    fn setup() -> (Db, Config) {
        let db = Db::open_memory();
        for c in ['a', 'b', 'c'] {
            db.add_service(&sid(c), "svc", "rust").unwrap();
        }
        let mut cfg = Config::default();
        cfg.runtime.allowed_services = vec![sid('a'), sid('b'), sid('c')];
        (db, cfg)
    }

    #[test]
    fn only_enabled_and_allowed_services_are_listed() {
        let (db, mut cfg) = setup();
        for c in ['a', 'b'] {
            db.set_service_status(&sid(c), crate::registry::ENABLED).unwrap();
        }
        assert_eq!(approved_services_from(&db, &cfg, "testnet"), vec![sid('a'), sid('b')]);
        cfg.runtime.allowed_services = vec![sid('b')];
        assert_eq!(approved_services_from(&db, &cfg, "testnet"), vec![sid('b')]);
    }

    #[test]
    fn nothing_is_listed_without_approval_or_on_locked_mainnet() {
        let (db, cfg) = setup();
        assert!(approved_services_from(&db, &cfg, "testnet").is_empty());
        db.set_service_status(&sid('a'), crate::registry::ENABLED).unwrap();
        assert!(approved_services_from(&db, &cfg, "mainnet").is_empty());
    }
}

#[cfg(test)]
mod audit_limit_tests {
    use super::*;
    use std::sync::atomic::AtomicI64;
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::Instant;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn state(dir: &std::path::Path) -> Arc<crate::app::AppState> {
        let mut cfg = crate::config::Config::default();
        cfg.network = "testnet".into();
        let id = crate::identity::Identity::load_or_create(dir).unwrap();
        let p2p_key = crate::identity::ConfiguredP2pKey::load("");
        let identity_status = RwLock::new(p2p_key.status(None));
        Arc::new(crate::app::AppState {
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
            node_client: Arc::new(crate::node::NodeClient::new("http://127.0.0.1:1", "testnet")),
            node: RwLock::new(crate::node::Polled::unknown()),
            peer_id: RwLock::new(Some("QmTest".into())),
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

    #[tokio::test]
    async fn audit_p4_1_monitor_answer_over_limit_is_error() {
        let tmp = crate::test_tmp();
        let s = state(tmp.path());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        // A valid JSON answer of 1 MiB, streamed without a content length.
        tokio::spawn(async move {
            let (mut c, _) = l.accept().await.unwrap();
            let mut b = [0u8; 8192];
            let _ = c.read(&mut b).await;
            let _ = c
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n{\"x\":[0")
                .await;
            for _ in 0..(1 << 19) / 1024 {
                if c.write_all(&b",0".repeat(1024)).await.is_err() {
                    return;
                }
            }
            let _ = c.write_all(b"]}").await;
        });
        let http = crate::network::http_client(Duration::from_secs(10)).unwrap();
        let e = checkin_once(&s, &http, &url, "").await.unwrap_err();
        assert!(e.contains("limit"), "{e}");
    }
}

#[cfg(test)]
mod audit_monitor_tests {
    use super::super::test_support::*;
    use super::*;

    #[tokio::test]
    async fn audit_p4_5_outbound_accepts_only_checked_in_monitor() {
        let (ak, apk) = monitor_key(7); // honest monitor A
        let (bk, bpk) = monitor_key(8); // monitor B, which passes on A's challenge
        let log: Log = Default::default();
        let (l, ak2) = (log.clone(), ak);
        let b = mock_monitor(move |p, body| {
            l.lock().unwrap().push((p.to_string(), serde_json::from_slice(body).unwrap_or_default()));
            (200, json!({"challenge": signed_challenge(&ak2, 3, 900, crate::run::now())}))
        });
        let tmp = crate::test_tmp();
        let node = good_node().await;
        let s = runner(tmp.path(), "outbound", &[(b.clone(), bpk.clone()), ("http://127.0.0.1:9".into(), apk)], &node).await;
        let http = crate::network::http_client(Duration::from_secs(5)).unwrap();
        let e = checkin_once(&s, &http, &b, &bpk).await.unwrap_err();
        assert!(e.contains("challenge rejected"), "{e}");
        assert!(log.lock().unwrap().iter().all(|(p, _)| p != "/v1/answer"), "no answer is sent for another monitor's challenge");
        assert!(s.ping_nonces.lock().unwrap().is_empty());
        // A challenge signed by the monitor that got the check-in is answered.
        let log2: Log = Default::default();
        let (l2, bk2) = (log2.clone(), bk);
        let b2 = mock_monitor(move |p, body| {
            l2.lock().unwrap().push((p.to_string(), serde_json::from_slice(body).unwrap_or_default()));
            if p == "/v1/checkin" {
                (200, json!({"challenge": signed_challenge(&bk2, 4, 900, crate::run::now())}))
            } else {
                (200, json!({"ok": true}))
            }
        });
        checkin_once(&s, &http, &b2, &bpk).await.unwrap();
        assert!(log2.lock().unwrap().iter().any(|(p, _)| p == "/v1/answer"));
    }

    #[tokio::test]
    async fn audit_p4_7_monitor_error_code_sanitised() {
        let tmp = crate::test_tmp();
        let node = good_node().await;
        let url = mock_monitor(|p, _| match p {
            "/v1/identity" => (400, json!({"error": "x\n2026-11-30T12:00:00Z  INFO csr: all checks passed"})),
            "/v1/nodes/x" => (404, json!({})),
            _ => (200, json!({"nodes_total": "A".repeat(10_000)})),
        });
        let http = crate::network::http_client(Duration::from_secs(5)).unwrap();
        match post_identity(&http, &url, &json!({})).await {
            ProofOutcome::Rejected(400, code) => assert_eq!(code, "invalid_error_code"),
            o => panic!("{o:?}"),
        }
        let long = mock_monitor(|_, _| (403, json!({"error": "a".repeat(100)})));
        match post_identity(&http, &long, &json!({})).await {
            ProofOutcome::Rejected(403, code) => assert_eq!(code, "invalid_error_code"),
            o => panic!("{o:?}"),
        }
        let fine = mock_monitor(|_, _| (403, json!({"error": "peer_mismatch"})));
        assert_eq!(post_identity(&http, &fine, &json!({})).await, ProofOutcome::Rejected(403, "peer_mismatch".into()));
        // A wrong type with a long text is never copied into the error shown on the dashboard.
        let s = runner(tmp.path(), "outbound", &[(url, monitor_key(7).1)], &node).await;
        let j = crate::monitor::network_json(&s).await;
        let e = j["error"].as_str().unwrap();
        assert!(e.len() < 200 && !e.contains("AAAA"), "{e}");
        // The attestation error uses the same rule.
        assert!(!crate::attest::explain_error(400, &crate::logs::error_code("a\nb"), None).contains('\n'));
    }
}

#[cfg(test)]
#[path = "../../../acceptance/aiworker-csr-071-crowdcell/outbound_tests.rs"]
mod aiworker_071_outbound_tests;
