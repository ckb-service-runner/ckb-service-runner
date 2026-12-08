//! Client for the CSR Network Monitor's public API with a 5-minute cache.

use crate::app::AppState;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tokio::sync::watch;

const CACHE_TTL: Duration = Duration::from_secs(300);
/// After a failed refresh, wait this long before asking the monitor again.
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(15);
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct Country {
    pub code: String,
    pub count: u64,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct NetworkStats {
    pub nodes_total: u64,
    pub nodes_reachable: u64,
    #[serde(default)]
    pub countries: Vec<Country>,
    pub updated_at: i64,
    #[serde(default)]
    pub locations: Vec<Location>,
    #[serde(default)]
    pub unlocated: u64,
    #[serde(default)]
    pub locations_available: bool,
}

/// Centre of a 2° cell with the number of runners in it (display only).
#[derive(Debug, Clone, PartialEq, Deserialize, serde::Serialize)]
pub struct Location {
    pub lat: f64,
    pub lon: f64,
    pub count: u64,
}

const MAX_LOCATIONS: usize = 2000;

/// Lenient parse of a `/v1/locations` reply: `None` unless it has a `locations` array.
fn parse_locations(v: &Value) -> Option<(Vec<Location>, u64)> {
    let arr = v.get("locations")?.as_array()?;
    let list = arr
        .iter()
        .filter_map(|e| {
            let lat = e.get("lat")?.as_f64()?;
            let lon = e.get("lon")?.as_f64()?;
            let count = e.get("count")?.as_u64()?;
            let ok = lat.is_finite()
                && lon.is_finite()
                && (-90.0..=90.0).contains(&lat)
                && (-180.0..=180.0).contains(&lon)
                && count > 0;
            ok.then_some(Location { lat, lon, count })
        })
        .take(MAX_LOCATIONS)
        .collect();
    let unlocated = v.get("unlocated").and_then(Value::as_u64).unwrap_or(0);
    Some((list, unlocated))
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct Availability {
    #[serde(default)]
    pub d7: Option<f64>,
    #[serde(default)]
    pub d30: Option<f64>,
    #[serde(default)]
    pub d365: Option<f64>,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct Attestation {
    pub status: String,
    #[serde(default)]
    pub expiry: Option<i64>,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
pub struct NodeStats {
    /// `null` for an unranked (provisional, flagged or registry-only) node.
    pub rank: Option<u64>,
    /// The number of ranked nodes.
    pub of: Option<u64>,
    #[serde(default)]
    pub provisional: bool,
    pub availability: Availability,
    pub check_type: String,
    pub attestation: Attestation,
    #[serde(default)]
    pub last_check_at: i64,
    /// The monitor's view of the registration stake (any JSON); `null` if it sends none.
    #[serde(default)]
    pub stake: Option<serde_json::Value>,
    /// score_v1 (0–100) and its terms (`a30`, `s30`, `f30`, `t`, `age_days`); absent from older monitors.
    #[serde(default)]
    pub score: Option<f64>,
    #[serde(default)]
    pub metrics: Option<serde_json::Value>,
    /// The node's own 2° map cell (the one `/v1/locations` counts it in); `null` when not located, when the
    /// monitor is older, or when the value is malformed (ignored, never an error).
    #[serde(default, deserialize_with = "lenient_cell")]
    pub location: Option<MapCell>,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize, serde::Serialize)]
pub struct MapCell {
    pub lat: i64,
    pub lon: i64,
}

fn lenient_cell<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<MapCell>, D::Error> {
    let v = serde_json::Value::deserialize(d)?;
    if !v.is_object() {
        return Ok(None); // serde would also accept [lat, lon]
    }
    Ok(serde_json::from_value::<MapCell>(v)
        .ok()
        .filter(|c| (-90..=90).contains(&c.lat) && (-180..=180).contains(&c.lon)))
}

#[derive(Debug, Clone)]
struct Snapshot {
    network: NetworkStats,
    node: Option<NodeStats>,
    /// The Phase 2 gate of `GET /v1/{network}/summary` (any JSON); `None` from older monitors or on error.
    gate: Option<Value>,
    fetched_at: i64,
    at: Instant,
    /// What the snapshot was fetched for (monitor URL, peer id).
    key: (String, Option<String>),
}

#[derive(Default)]
pub struct Cache {
    snap: Option<Snapshot>,
    last_error: Option<String>,
    last_failure: Option<(Instant, (String, Option<String>))>,
}

fn monitor_base(state: &AppState) -> String {
    let c = state.config.read().unwrap();
    let url = c.monitors().into_iter().next().map(|m| m.url).unwrap_or_default();
    url.trim_end_matches('/').to_string()
}

fn encode_segment(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

async fn get(http: &reqwest::Client, url: &str, limit: usize) -> Result<Option<Value>, String> {
    let resp = http
        .get(url)
        .send()
        .await
        .map_err(|e| format!("monitor request failed: {}", e.without_url()))?;
    crate::network::check_no_redirect(&resp)?;
    let status = resp.status();
    if status.as_u16() == 404 {
        return Ok(None);
    }
    if !status.is_success() {
        // Error answers are bounded too; the body itself is not used.
        let _ = crate::network::read_body_limited(resp, crate::network::MONITOR_SMALL_LIMIT).await;
        return Err(format!("monitor replied {status}"));
    }
    crate::network::read_json_limited::<Value>(resp, limit)
        .await
        .map(Some)
        .map_err(|e| format!("bad monitor reply: {e}"))
}

/// HTTP client for monitor requests: no proxy, no redirects.
pub fn http_client(timeout: Duration) -> Result<reqwest::Client, String> {
    crate::network::http_client(timeout)
}

/// The `gate` object of a `GET /v1/{network}/summary` reply, if it has the expected shape.
fn parse_gate(v: &Value) -> Option<Value> {
    let g = v.get("gate")?;
    let num = |k: &str| g.get(k).and_then(Value::as_f64).is_some();
    (num("runners") && num("min_runners") && num("history_days") && num("min_days")).then(|| g.clone())
}

async fn fetch(
    base: &str,
    peer_id: Option<&str>,
    net_name: &str,
) -> Result<(NetworkStats, Option<NodeStats>, Option<Value>), String> {
    let http = crate::network::http_client(TIMEOUT)?;
    let net = get(&http, &format!("{base}/v1/network"), crate::network::MONITOR_LIMIT)
        .await?
        .ok_or_else(|| "monitor has no /v1/network".to_string())?;
    let mut network: NetworkStats =
        serde_json::from_value(net).map_err(|_| "bad /v1/network reply: unexpected content".to_string())?;
    let parsed = match get(&http, &format!("{base}/v1/locations"), crate::network::MONITOR_LIMIT).await {
        Ok(Some(v)) => parse_locations(&v),
        _ => None,
    };
    network.locations_available = parsed.is_some();
    (network.locations, network.unlocated) = parsed.unwrap_or_default();
    let node = match peer_id {
        None => None,
        Some(id) => match get(&http, &format!("{base}/v1/nodes/{}", encode_segment(id)), crate::network::MONITOR_LIMIT).await? {
            None => None,
            Some(v) => match serde_json::from_value::<NodeStats>(v) {
                Ok(n) => Some(n),
                Err(_) => {
                    tracing::warn!("ignoring unparsable /v1/nodes reply");
                    None
                }
            },
        },
    };
    let gate = match get(&http, &format!("{base}/v1/{}/summary", encode_segment(net_name)), crate::network::MONITOR_LIMIT).await {
        Ok(Some(v)) => parse_gate(&v),
        _ => None,
    };
    Ok((network, node, gate))
}

/// Refreshes the cache if it is older than 5 minutes; failures keep the old data.
async fn refresh(state: &AppState) {
    let base = monitor_base(state);
    let peer_id = state.peer_id.read().unwrap().clone();
    let key = (base.clone(), peer_id.clone());
    let net_name = state.config.read().unwrap().network.clone();
    let mut cache = state.monitor_cache.lock().await;
    if let Some(s) = &cache.snap {
        if s.key == key && s.at.elapsed() < CACHE_TTL {
            return;
        }
    }
    if let Some((t, k)) = &cache.last_failure {
        if *k == key && t.elapsed() < RETRY_AFTER_FAILURE {
            return;
        }
    }
    match fetch(&base, peer_id.as_deref(), &net_name).await {
        Ok((network, node, gate)) => {
            cache.snap = Some(Snapshot {
                network,
                node,
                gate,
                fetched_at: crate::run::now(),
                at: Instant::now(),
                key,
            });
            cache.last_error = None;
            cache.last_failure = None;
        }
        Err(e) => {
            tracing::warn!("network stats refresh failed: {}", crate::logs::clean(&e, 300));
            cache.last_error = Some(e);
            cache.last_failure = Some((Instant::now(), key));
        }
    }
}

/// Body of `GET /api/network`.
pub async fn network_json(state: &AppState) -> Value {
    let (join, mode, key_problem) = {
        let c = state.config.read().unwrap();
        (
            c.ranking.join,
            c.ranking.ping_mode.clone(),
            crate::network::monitor_key_problem(&c),
        )
    };
    if !join {
        return json!({"join": false, "message": "Join the CSR monitor to see stats"});
    }
    refresh(state).await;
    let base = monitor_base(state);
    let key_peer = state.peer_id.read().unwrap().clone();
    let cache = state.monitor_cache.lock().await;
    let ok_at = state.last_check_ok_at.load(Ordering::Relaxed);
    let skew_at = state.clock_skew_at.load(Ordering::Relaxed);
    let ping = json!({
        "mode": mode,
        "clock_skew_at": if skew_at > 0 { json!(skew_at) } else { Value::Null },
        "last_check_ok_at": if ok_at > 0 { json!(ok_at) } else { Value::Null },
    });
    // Cached data only counts if it belongs to the current monitor and node.
    let snap = cache
        .snap
        .as_ref()
        .filter(|s| s.key == (base.clone(), key_peer.clone()));
    let (error, stale) = match (&cache.last_error, snap) {
        (Some(e), Some(_)) => (json!(e), true),
        (Some(e), None) => (json!(e), false),
        (None, None) => (json!("no data from the monitor yet"), false),
        (None, Some(_)) => (Value::Null, false),
    };
    json!({
        "join": true,
        "monitor_url": base,
        "fetched_at": snap.map(|s| json!(s.fetched_at)).unwrap_or(Value::Null),
        "stale": stale,
        "error": error,
        "network": snap.map(|s| json!(s.network)),
        "node": snap.and_then(|s| s.node.as_ref()).map(|n| json!(n)),
        "gate": snap.and_then(|s| s.gate.clone()),
        "ping": ping,
        "warning": key_problem,
        "identity": {
            "state": state.identity_status.read().unwrap().state,
            "proofs": state.identity_proofs.lock().unwrap().iter()
                .map(|(m, r)| { let mut r = r.clone(); r["monitor"] = json!(m); r })
                .collect::<Vec<_>>(),
        },
    })
}

const ADD_NODE_TICK: Duration = Duration::from_secs(10);
const ADD_NODE_INTERVAL: Duration = Duration::from_secs(6 * 3600);
const ADD_NODE_RETRY: Duration = Duration::from_secs(600);

/// D12 A: asks the node to connect to the monitor's own CKB node (`p2p_address` of `GET /v1/monitor`),
/// at start and every 6 h, unless `get_peers` already lists it. Never calls other Net methods.
pub async fn add_node_loop(state: std::sync::Arc<AppState>, mut stop: watch::Receiver<bool>) {
    let http = match http_client(TIMEOUT) {
        Ok(h) => h,
        Err(e) => {
            tracing::error!("add_node disabled: {e}");
            return;
        }
    };
    let rpc_url = state.config.read().unwrap().node.rpc_url.clone();
    let rpc = crate::node::rpc::RpcClient::new(&rpc_url);
    let p = if crate::run::fast_tick() {
        Duration::from_secs(1)
    } else {
        ADD_NODE_TICK
    };
    let mut tick = tokio::time::interval(p);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut next: Option<Instant> = None;
    let mut warned_addr = false;
    loop {
        tokio::select! {
            _ = tick.tick() => {},
            _ = stop.changed() => return,
        }
        if !state.config.read().unwrap().ranking.join
            || next.is_some_and(|t| Instant::now() < t)
        {
            continue;
        }
        // Only while the node answers.
        let Some(own_id) = state.node.read().unwrap().snap.node_id.clone() else {
            continue;
        };
        // Connect to the node of every configured monitor with a usable key (decision D19 A).
        let bases: Vec<String> = state
            .config
            .read()
            .unwrap()
            .monitors()
            .into_iter()
            .filter(|m| crate::network::monitor_key_usable(&m.pubkey))
            .map(|m| m.url.trim_end_matches('/').to_string())
            .collect();
        let mut wait = ADD_NODE_INTERVAL;
        for base in bases {
            if let Err(e) = add_monitor_node(&state, &http, &rpc, &own_id, &mut warned_addr, &base).await {
                tracing::warn!("add_node ({}): {}", crate::logs::clean(&base, 200), crate::logs::clean(&e, 300));
                wait = ADD_NODE_RETRY;
            }
        }
        next = Some(Instant::now() + if crate::run::fast_tick() { p * 5 } else { wait });
    }
}

/// `Ok` also when there is nothing to do (no `p2p_address`, already a peer, Net module off).
async fn add_monitor_node(
    state: &AppState,
    http: &reqwest::Client,
    rpc: &crate::node::rpc::RpcClient,
    own_id: &str,
    warned_addr: &mut bool,
    base: &str,
) -> Result<(), String> {
    let Some(info) = get(http, &format!("{base}/v1/monitor"), crate::network::MONITOR_SMALL_LIMIT).await? else {
        tracing::debug!("monitor {base} has no /v1/monitor");
        return Ok(());
    };
    let Some(addr) = info.get("p2p_address").and_then(Value::as_str) else {
        tracing::debug!("monitor {base} publishes no p2p_address");
        return Ok(());
    };
    let Some((peer_id, address)) = crate::identity::parse_monitor_p2p(addr) else {
        if !*warned_addr {
            tracing::warn!("monitor {} publishes an unusable p2p_address: {:?}", crate::logs::clean(base, 200), crate::logs::clean(addr, 200));
            *warned_addr = true;
        }
        return Ok(());
    };
    if peer_id == own_id {
        return Ok(());
    }
    let net_off = |state: &AppState| {
        if !state.net_rpc_missing.swap(true, Ordering::Relaxed) {
            tracing::warn!("{}", crate::app::NET_RPC_HINT);
        }
        Ok(())
    };
    let peers = match rpc.call("get_peers", json!([])).await {
        Ok(v) => v,
        Err(e) if e.is_method_not_found() => return net_off(state),
        Err(e) => return Err(format!("get_peers: {e}")),
    };
    let connected = peers.as_array().is_some_and(|a| {
        a.iter()
            .any(|p| p.get("node_id").and_then(Value::as_str) == Some(peer_id.as_str()))
    });
    if connected {
        state.net_rpc_missing.store(false, Ordering::Relaxed);
        tracing::debug!("the monitor's node {peer_id} is already a peer");
        return Ok(());
    }
    match rpc.call("add_node", json!([peer_id, address])).await {
        Ok(_) => {
            state.net_rpc_missing.store(false, Ordering::Relaxed);
            tracing::info!("asked the node to connect to the monitor's node {peer_id} at {address}");
            Ok(())
        }
        Err(e) if e.is_method_not_found() => net_off(state),
        Err(e) => Err(format!("add_node: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ping::test_support::*;

    #[tokio::test]
    async fn audit_p4_6_add_node_public_addresses_only() {
        let id = crate::identity::parse_p2p_key(&[7u8; 32]).unwrap().peer_id();
        for (target, allowed) in [
            ("/ip4/127.0.0.1/tcp/22", false),
            ("/ip4/192.168.1.1/tcp/80", false),
            ("/ip4/169.254.169.254/tcp/80", false),
            ("/ip6/::1/tcp/6379", false),
            ("/dns4/router.lan/tcp/443", false),
            ("/ip6/::ffff:127.0.0.1/tcp/22", false),
            ("/ip4/93.184.216.34/tcp/8115", true),
            ("/ip6/2606:4700::1111/tcp/8115", true),
        ] {
            let full = format!("{target}/p2p/{id}");
            let url = mock_monitor(move |_, _| (200, json!({"p2p_address": full})));
            let calls: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
            let (c, ts) = (calls.clone(), crate::run::now() as u64 * 1000);
            let node = mock(move |m, p| match m {
                "add_node" => {
                    c.lock().unwrap().push(p[1].to_string());
                    Some(Value::Null)
                }
                _ => static_node(m, ts),
            })
            .await;
            let tmp = crate::test_tmp();
            let s = runner(tmp.path(), "outbound", &[(url, monitor_key(7).1)], &node).await;
            let (_stop, rx) = tokio::sync::watch::channel(false);
            tokio::spawn(add_node_loop(s, rx));
            tokio::time::sleep(Duration::from_millis(1500)).await;
            assert_eq!(calls.lock().unwrap().len(), allowed as usize, "{target}");
        }
        // Reserved ranges.
        for a in [
            "0.0.0.0", "10.1.2.3", "100.64.0.1", "100.127.255.255", "127.0.0.1", "169.254.1.1", "172.16.0.1",
            "192.0.0.1", "192.0.2.1", "192.168.0.1", "198.18.0.1", "198.51.100.1", "203.0.113.7", "224.0.0.1",
            "240.0.0.1", "255.255.255.255",
        ] {
            assert!(!crate::identity::is_public_ip(a.parse().unwrap()), "{a}");
        }
        for a in [
            "::", "::1", "fe80::1", "fc00::1", "ff02::1", "2001:db8::1", "2002::1", "::ffff:10.0.0.1", "::ffff:192.168.1.1",
            "64:ff9b::1", "2001::1",
        ] {
            assert!(!crate::identity::is_public_ip(a.parse().unwrap()), "{a}");
        }
        for a in ["8.8.8.8", "100.63.0.1", "172.32.0.1", "2606:4700::1111", "::ffff:8.8.8.8"] {
            assert!(crate::identity::is_public_ip(a.parse().unwrap()), "{a}");
        }
    }

    /// `v` as JSON with a padding field, `size` bytes long.
    fn padded(mut v: Value, size: usize) -> Value {
        v["pad"] = json!("");
        let missing = size - v.to_string().len();
        v["pad"] = json!("x".repeat(missing));
        assert_eq!(v.to_string().len(), size);
        v
    }

    #[tokio::test]
    async fn audit_p4_1_network_answer_over_limit_is_error() {
        let limit = 256 * 1024;
        for (size, ok) in [(limit, true), (limit + 1, false), (2 * 1024 * 1024, false)] {
            let body = padded(json!({"nodes_total": 5, "nodes_reachable": 4, "updated_at": 1}), size);
            let url = mock_monitor(move |p, _| if p == "/v1/network" { (200, body.clone()) } else { (404, json!({})) });
            let (tmp, node) = (crate::test_tmp(), good_node().await);
            let s = runner(tmp.path(), "outbound", &[(url, monitor_key(7).1)], &node).await;
            let v = network_json(&s).await;
            if ok {
                assert_eq!((&v["error"], &v["network"]["nodes_total"]), (&Value::Null, &json!(5)), "{size}");
            } else {
                assert!(v["error"].as_str().unwrap().contains("limit"), "{size}: {}", v["error"]);
                assert_eq!(v["network"], Value::Null, "{size}");
            }
        }
    }

    #[tokio::test]
    async fn audit_p4_1_monitor_info_over_limit_is_error() {
        let limit = 16 * 1024;
        let id = crate::identity::parse_p2p_key(&[7u8; 32]).unwrap().peer_id();
        for (size, ok) in [(limit, true), (limit + 1, false), (2 * 1024 * 1024, false)] {
            let body = padded(json!({"p2p_address": format!("/ip4/93.184.216.34/tcp/8115/p2p/{id}")}), size);
            let url = mock_monitor(move |_, _| (200, body.clone()));
            let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let (c, ts) = (calls.clone(), crate::run::now() as u64 * 1000);
            let node = mock(move |m, _| {
                if m == "add_node" {
                    c.fetch_add(1, Ordering::SeqCst);
                    return Some(Value::Null);
                }
                static_node(m, ts)
            })
            .await;
            let tmp = crate::test_tmp();
            let s = runner(tmp.path(), "outbound", &[(url.clone(), monitor_key(7).1)], &node).await;
            let rpc = crate::node::rpc::RpcClient::new(&node);
            let http = http_client(TIMEOUT).unwrap();
            let r = add_monitor_node(&s, &http, &rpc, "QmStatic", &mut false, &url).await;
            assert_eq!(r.is_ok(), ok, "{size}: {r:?}");
            assert!(ok || r.unwrap_err().contains("limit"));
            assert_eq!(calls.load(Ordering::SeqCst), ok as usize, "{size}");
        }
    }

    #[test]
    fn gate_is_parsed_from_the_summary() {
        let v = json!({"gate": {"history_days": 13, "min_days": 120, "runners": 1, "min_runners": 20,
            "met": false, "progress": 0.05}});
        let g = parse_gate(&v).unwrap();
        assert_eq!(g["min_runners"], 20);
        assert!(parse_gate(&json!({})).is_none());
        assert!(parse_gate(&json!({"gate": {"runners": "x"}})).is_none());
    }

    #[test]
    fn null_rank_reply_parses_and_serializes_nulls() {
        let n: NodeStats = serde_json::from_value(json!({
            "peer_id": "Qm", "rank": null, "of": 42, "provisional": true,
            "availability": {"d7": null, "d30": null, "d365": null},
            "check_type": "none", "attestation": {"status": "none", "expiry": null},
            "last_check_at": 5, "stake": {"status": "deposited"}
        }))
        .unwrap();
        assert_eq!(n.rank, None);
        assert_eq!(n.of, Some(42));
        assert!(n.provisional);
        let v = serde_json::to_value(&n).unwrap();
        assert!(v["rank"].is_null());
        assert!(v["availability"]["d30"].is_null());
        assert_eq!(v["provisional"], json!(true));
    }

    #[test]
    fn reply_without_provisional_is_not_provisional() {
        let n: NodeStats = serde_json::from_value(json!({
            "rank": 3, "of": 42, "availability": {"d7": 0.9, "d30": 0.8, "d365": 0.7},
            "check_type": "p2p_verified", "attestation": {"status": "valid", "expiry": 9},
            "last_check_at": 5
        }))
        .unwrap();
        assert!(!n.provisional);
        assert_eq!(n.rank, Some(3));
        assert_eq!(n.availability.d30, Some(0.8));
    }

    #[test]
    fn own_map_cell_is_lenient() {
        let base = json!({
            "rank": 1, "of": 1, "availability": {"d7": 1.0, "d30": 1.0, "d365": 1.0},
            "check_type": "p2p_verified", "attestation": {"status": "valid", "expiry": 9}
        });
        let with = |loc: Value| {
            let mut v = base.clone();
            v["location"] = loc;
            serde_json::from_value::<NodeStats>(v).unwrap().location
        };
        assert_eq!(serde_json::from_value::<NodeStats>(base.clone()).unwrap().location, None);
        assert_eq!(with(json!({"lat": 53, "lon": 13})), Some(MapCell { lat: 53, lon: 13 }));
        assert_eq!(with(json!(null)), None);
        assert_eq!(with(json!({"lat": "53", "lon": 13})), None);
        assert_eq!(with(json!({"lat": 91, "lon": 13})), None);
        assert_eq!(with(json!([53, 13])), None);
    }

    #[test]
    fn peer_id_is_url_encoded() {
        assert_eq!(encode_segment("Qm1/a b"), "Qm1%2Fa%20b");
        assert_eq!(encode_segment("Qm-_.~Z9"), "Qm-_.~Z9");
    }

    #[test]
    fn unknown_fields_are_ignored() {
        let n: NetworkStats = serde_json::from_value(json!({
            "nodes_total": 1, "nodes_reachable": 1, "updated_at": 5, "x": 1
        }))
        .unwrap();
        assert!(n.countries.is_empty());
    }

    #[test]
    fn locations_valid_list_and_dropped_entries() {
        let (l, u) = parse_locations(&json!({"unlocated": 3, "locations": [
            {"lat": 53, "lon": 13, "count": 2}, {"lat": 95, "lon": 0, "count": 1},
            {"lat": 1, "lon": -181, "count": 1}, {"lat": 1, "lon": 1, "count": 0},
            {"lat": "5", "lon": 1, "count": 1}, {"lat": 1, "lon": 1, "count": 1.5},
            {"lat": -33, "lon": 151, "count": 1}, 7
        ]}))
        .unwrap();
        assert_eq!(u, 3);
        assert_eq!(l.len(), 2);
        assert_eq!(l[0], Location { lat: 53.0, lon: 13.0, count: 2 });
        assert_eq!(l[1].lat, -33.0);
    }

    #[test]
    fn locations_capped() {
        let arr: Vec<Value> = (0..2500).map(|_| json!({"lat": 1, "lon": 1, "count": 1})).collect();
        let (l, u) = parse_locations(&json!({"locations": arr})).unwrap();
        assert_eq!((l.len(), u), (2000, 0));
    }

    #[test]
    fn locations_missing_array() {
        assert!(parse_locations(&json!({"unlocated": 1})).is_none());
        assert!(parse_locations(&json!({"locations": "x"})).is_none());
        assert!(parse_locations(&json!([])).is_none());
    }
}
