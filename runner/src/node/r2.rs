//! R2 sync guard: gathers a node snapshot and evaluates the R2 state.

use super::rpc::{hex_u64, RpcClient, RpcError};
use serde::Serialize;
use serde_json::{json, Value};

pub const LAG_LIMIT: u64 = 5;
/// A tip older than this counts as old (testnet and mainnet).
pub const TIP_OLD_MS: u64 = 15 * 60 * 1000;
/// A tip this far ahead of the local clock is not believed.
pub const TIP_FUTURE_MS: u64 = 5 * 60 * 1000;
/// A `Synced` node must have an old tip in this many polls in a row before it is no longer `Synced`
/// (polls that do not check the age do not count and do not interrupt the row). Without a `Synced`
/// poll before (since the start or the last outage), one poll with an old tip is enough.
pub const OLD_POLLS: u32 = 3;
/// `best_known` may be at most this many blocks below the tip.
pub const BEST_KNOWN_BELOW_LIMIT: u64 = 10;
/// Genesis block hashes of the networks the runner works on.
pub const GENESIS_TESTNET: &str = "0x10639e0895502b5688a6be8cf69460d76541bfa4821629d86d62ba0aae3f9606";
pub const GENESIS_MAINNET: &str = "0x92b197aa1fba0f63633922c61c92375c9c074a93e85963554f5499fe1450d0e5";

/// The built-in genesis hash for a chain name (`None` on a devnet: no check there).
pub fn expected_genesis(chain: &str) -> Option<&'static str> {
    match chain {
        "ckb" => Some(GENESIS_MAINNET),
        "ckb_testnet" => Some(GENESIS_TESTNET),
        _ => None,
    }
}

pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(u128::from(u64::MAX)) as u64)
}

const CLOCK_NOTE: &str = "the local clock can also be wrong";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum R2State {
    Unknown,
    Unreachable,
    Degraded,
    Syncing,
    Synced,
}

impl R2State {
    pub fn as_str(self) -> &'static str {
        match self {
            R2State::Unknown => "Unknown",
            R2State::Unreachable => "Unreachable",
            R2State::Degraded => "Degraded",
            R2State::Syncing => "Syncing",
            R2State::Synced => "Synced",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TipHeader {
    pub number: u64,
    pub hash: String,
    pub epoch: String,
    /// Block timestamp in ms (`None` if the node sent none).
    pub timestamp_ms: Option<u64>,
}

/// Raw facts about the node; `None` means the call failed or the method is missing.
#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    /// A transport/HTTP failure happened.
    pub transport_error: bool,
    pub tip: Option<TipHeader>,
    /// `(chain, is_initial_block_download)` from `get_blockchain_info`.
    pub chain_info: Option<(String, bool)>,
    /// `(ibd, best_known_block_number)` from `sync_state`.
    pub sync: Option<(bool, u64)>,
    pub node_version: Option<String>,
    pub node_id: Option<String>,
    /// `is_outbound` of every peer.
    pub peers: Option<Vec<bool>>,
    pub indexer_tip: Option<u64>,
    /// `get_indexer_tip` answered "method not found".
    pub indexer_missing: bool,
    /// The genesis hash was asked for in this poll.
    pub genesis_asked: bool,
    /// `get_block_hash(0)`, when asked and answered.
    pub genesis_hash: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct R2Report {
    pub state: R2State,
    pub reasons: Vec<String>,
    pub tip: Option<u64>,
    pub best_known: Option<u64>,
    pub tip_lag: Option<u64>,
    pub indexer_tip: Option<u64>,
    pub indexer_lag: Option<u64>,
    pub outbound_peers: Option<u64>,
    pub ibd: Option<bool>,
    /// The tip timestamp is older than `TIP_OLD_MS` in this poll (the state changes after `OLD_POLLS` polls in a row).
    pub tip_old: bool,
    /// The tip's age was checked in this poll and the tip is recent. Both flags are false when the age
    /// was not checked (unreachable, wrong chain, syncing, no timestamp, timestamp in the future).
    #[serde(skip)]
    pub tip_recent: bool,
}

impl R2Report {
    pub fn unknown() -> R2Report {
        R2Report {
            state: R2State::Unknown,
            reasons: vec![],
            tip: None,
            best_known: None,
            tip_lag: None,
            indexer_tip: None,
            indexer_lag: None,
            outbound_peers: None,
            ibd: None,
            tip_old: false,
            tip_recent: false,
        }
    }
}

pub fn expected_chain(network: &str) -> &'static str {
    if network == "mainnet" {
        "ckb"
    } else if network == "devnet" {
        "ckb_dev"
    } else {
        "ckb_testnet"
    }
}

fn opt<T>(r: Result<T, RpcError>, snap: &mut Snapshot) -> Option<T> {
    match r {
        Ok(v) => Some(v),
        Err(e) => {
            if e.is_transport() {
                snap.transport_error = true;
            }
            None
        }
    }
}

/// Queries the node. Stops early on the first transport error. Asks for the genesis hash.
pub async fn fetch_snapshot(c: &RpcClient) -> Snapshot {
    fetch_snapshot_with(c, true).await
}

/// As `fetch_snapshot`; the genesis hash is only asked for when `genesis` is true.
pub async fn fetch_snapshot_with(c: &RpcClient, genesis: bool) -> Snapshot {
    let mut s = Snapshot::default();
    let info = opt(c.call("get_blockchain_info", json!([])).await, &mut s);
    if s.transport_error {
        return s;
    }
    s.chain_info = info.and_then(|v| {
        Some((
            v.get("chain")?.as_str()?.to_string(),
            v.get("is_initial_block_download")?.as_bool()?,
        ))
    });
    if genesis {
        s.genesis_asked = true;
        let h = opt(c.call("get_block_hash", json!(["0x0"])).await, &mut s);
        if s.transport_error {
            return s;
        }
        s.genesis_hash = h.and_then(|v| v.as_str().map(|x| x.to_ascii_lowercase()));
    }
    let sync = opt(c.call("sync_state", json!([])).await, &mut s);
    if s.transport_error {
        return s;
    }
    s.sync = sync.and_then(|v| {
        Some((
            v.get("ibd")?.as_bool()?,
            hex_u64(v.get("best_known_block_number")?)?,
        ))
    });
    let tip = opt(c.call("get_tip_header", json!([])).await, &mut s);
    if s.transport_error {
        return s;
    }
    s.tip = tip.and_then(|v| {
        Some(TipHeader {
            number: hex_u64(v.get("number")?)?,
            hash: v.get("hash")?.as_str()?.to_string(),
            epoch: v.get("epoch")?.as_str()?.to_string(),
            timestamp_ms: v.get("timestamp").and_then(hex_u64),
        })
    });
    let ni = opt(c.call("local_node_info", json!([])).await, &mut s);
    if let Some(v) = ni {
        s.node_version = v.get("version").and_then(Value::as_str).map(String::from);
        s.node_id = v.get("node_id").and_then(Value::as_str).map(String::from);
    }
    let peers = opt(c.call("get_peers", json!([])).await, &mut s);
    s.peers = peers.and_then(|v| {
        v.as_array().map(|a| {
            a.iter()
                .map(|p| p.get("is_outbound").and_then(Value::as_bool) == Some(true))
                .collect()
        })
    });
    match c.call("get_indexer_tip", json!([])).await {
        Ok(v) => s.indexer_tip = v.get("block_number").and_then(hex_u64),
        Err(e) => {
            if e.is_method_not_found() {
                s.indexer_missing = true;
            } else if e.is_transport() {
                s.transport_error = true;
            }
        }
    }
    s
}

/// Pure R2 evaluation with the real clock; an old tip counts at once (no earlier polls known).
pub fn evaluate(s: &Snapshot, expected_chain: &str) -> R2Report {
    evaluate_at(s, expected_chain, now_ms(), OLD_POLLS - 1)
}

/// Pure R2 evaluation at `now_ms`; the first matching rule wins. `old_before` = how many polls with an
/// old tip to count before this one.
pub fn evaluate_at(s: &Snapshot, expected_chain: &str, now_ms: u64, old_before: u32) -> R2Report {
    let mut r = R2Report::unknown();
    r.tip = s.tip.as_ref().map(|t| t.number);
    r.best_known = s.sync.map(|x| x.1);
    r.ibd = match (&s.chain_info, s.sync) {
        (Some((_, a)), Some((b, _))) => Some(*a || b),
        _ => None,
    };
    if let (Some(tip), Some(bk)) = (r.tip, r.best_known) {
        r.tip_lag = Some(bk.saturating_sub(tip));
    }
    r.outbound_peers = s
        .peers
        .as_ref()
        .map(|p| p.iter().filter(|o| **o).count() as u64);
    r.indexer_tip = s.indexer_tip;
    if let (Some(tip), Some(it)) = (r.tip, s.indexer_tip) {
        r.indexer_lag = Some(tip.saturating_sub(it));
    }

    if s.transport_error || s.tip.is_none() {
        r.state = R2State::Unreachable;
        r.reasons
            .push("node unreachable or get_tip_header failed".into());
        return r;
    }
    let (Some((chain, _)), Some(_)) = (&s.chain_info, s.sync) else {
        r.state = R2State::Degraded;
        r.reasons.push(
            "unsupported node: sync_state or get_blockchain_info missing (light client?)".into(),
        );
        return r;
    };
    if chain != expected_chain {
        r.state = R2State::Degraded;
        r.reasons.push(format!(
            "chain mismatch: expected {expected_chain}, node reports {chain}"
        ));
        return r;
    }
    if let Some(expected) = expected_genesis(expected_chain) {
        if s.genesis_asked {
            match s.genesis_hash.as_deref() {
                Some(h) if h.eq_ignore_ascii_case(expected) => {}
                Some(_) => {
                    r.state = R2State::Degraded;
                    r.reasons
                        .push("genesis block hash differs from the built-in hash of this network".into());
                    return r;
                }
                None => {
                    r.state = R2State::Degraded;
                    r.reasons.push("genesis block hash not available".into());
                    return r;
                }
            }
        }
    }
    if r.ibd == Some(true) || r.tip_lag.unwrap_or(0) > LAG_LIMIT {
        r.state = R2State::Syncing;
        if r.ibd == Some(true) {
            r.reasons.push("node is in initial block download".into());
        }
        if let Some(l) = r.tip_lag.filter(|l| *l > LAG_LIMIT) {
            r.reasons
                .push(format!("tip lag {l} blocks (limit {LAG_LIMIT})"));
        }
        return r;
    }
    // Testnet and mainnet: the tip must be recent, and not from the future. A devnet can be idle.
    if expected_chain != "ckb_dev" {
        match s.tip.as_ref().and_then(|t| t.timestamp_ms) {
            None => r.reasons.push("tip timestamp missing".into()),
            Some(ts) if ts > now_ms.saturating_add(TIP_FUTURE_MS) => r.reasons.push(format!(
                "tip timestamp is {} min ahead of this machine's clock ({CLOCK_NOTE})",
                (ts - now_ms) / 60_000
            )),
            Some(ts) if now_ms.saturating_sub(ts) > TIP_OLD_MS => {
                r.tip_old = true;
                if old_before.saturating_add(1) >= OLD_POLLS {
                    r.state = R2State::Syncing;
                    r.reasons.push(format!(
                        "tip is {} min old: the node may be behind ({CLOCK_NOTE})",
                        (now_ms - ts) / 60_000
                    ));
                    return r;
                }
            }
            Some(_) => r.tip_recent = true,
        }
        if let Some(bk) = r.best_known {
            if let Some(tip) = r.tip.filter(|t| bk.saturating_add(BEST_KNOWN_BELOW_LIMIT) < *t) {
                r.reasons.push(format!(
                    "best known block {bk} is more than {BEST_KNOWN_BELOW_LIMIT} blocks below the tip {tip}"
                ));
            }
        }
    }
    // A devnet has no peers: the outbound-peer rule does not apply there.
    if expected_chain != "ckb_dev" && r.outbound_peers.unwrap_or(0) == 0 {
        r.reasons.push("no outbound peers".into());
    }
    if s.indexer_tip.is_none() {
        r.reasons.push(if s.indexer_missing {
            "indexer module disabled".into()
        } else {
            "indexer tip unavailable".into()
        });
    } else if let Some(l) = r.indexer_lag.filter(|l| *l > LAG_LIMIT) {
        r.reasons
            .push(format!("indexer lag {l} blocks (limit {LAG_LIMIT})"));
    }
    r.state = if r.reasons.is_empty() {
        R2State::Synced
    } else {
        R2State::Degraded
    };
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Snapshot {
        Snapshot {
            transport_error: false,
            tip: Some(TipHeader {
                number: 1000,
                hash: "0xab".into(),
                epoch: "0x1".into(),
                timestamp_ms: Some(now_ms()),
            }),
            chain_info: Some(("ckb_testnet".into(), false)),
            sync: Some((false, 1000)),
            node_version: Some("0.210.0".into()),
            node_id: Some("Qm".into()),
            peers: Some(vec![true, false]),
            indexer_tip: Some(1000),
            indexer_missing: false,
            genesis_asked: true,
            genesis_hash: Some(GENESIS_TESTNET.into()),
        }
    }

    fn tip_at(s: &mut Snapshot, ts: u64) {
        s.tip.as_mut().unwrap().timestamp_ms = Some(ts);
    }

    #[test]
    fn audit_p8_2_old_tip_not_synced() {
        let now = 10_000_000_000u64;
        let mut s = good();
        tip_at(&mut s, now - TIP_OLD_MS - 1);
        // The first two old polls do not change the state; the third in a row does.
        assert_eq!(evaluate_at(&s, "ckb_testnet", now, 0).state, R2State::Synced);
        assert_eq!(evaluate_at(&s, "ckb_testnet", now, 1).state, R2State::Synced);
        assert!(evaluate_at(&s, "ckb_testnet", now, 1).tip_old);
        let r = evaluate_at(&s, "ckb_testnet", now, 2);
        assert_eq!(r.state, R2State::Syncing);
        assert!(joined(&r).contains("clock"), "{}", joined(&r));
        // A year old tip, without earlier polls, through the plain function.
        tip_at(&mut s, now_ms() - 365 * 86_400_000);
        assert_ne!(eval(&s).state, R2State::Synced);
        // A recent tip is fine; a devnet may be idle.
        tip_at(&mut s, now - TIP_OLD_MS + 1000);
        assert_eq!(evaluate_at(&s, "ckb_testnet", now, 5).state, R2State::Synced);
        let mut d = good();
        d.chain_info = Some(("ckb_dev".into(), false));
        d.genesis_asked = false;
        tip_at(&mut d, 1);
        assert_eq!(evaluate_at(&d, "ckb_dev", now, 5).state, R2State::Synced);
        // No timestamp at all is not accepted on a public network.
        let mut s = good();
        s.tip.as_mut().unwrap().timestamp_ms = None;
        assert_eq!(eval(&s).state, R2State::Degraded);
    }

    #[test]
    fn audit_p8_2_future_tip_not_synced() {
        let now = 10_000_000_000u64;
        let mut s = good();
        tip_at(&mut s, now + TIP_FUTURE_MS + 1000);
        let r = evaluate_at(&s, "ckb_testnet", now, 0);
        assert_eq!(r.state, R2State::Degraded);
        assert!(joined(&r).contains("clock"));
        tip_at(&mut s, now + TIP_FUTURE_MS - 1000);
        assert_eq!(evaluate_at(&s, "ckb_testnet", now, 0).state, R2State::Synced);
    }

    #[test]
    fn audit_p8_2_best_known_below_tip_not_synced() {
        let mut s = good();
        s.sync = Some((false, 1000 - BEST_KNOWN_BELOW_LIMIT));
        assert_eq!(eval(&s).state, R2State::Synced);
        s.sync = Some((false, 1000 - BEST_KNOWN_BELOW_LIMIT - 1));
        let r = eval(&s);
        assert_eq!(r.state, R2State::Degraded);
        assert!(joined(&r).contains("best known"));
        s.sync = Some((false, 0));
        assert_eq!(eval(&s).state, R2State::Degraded);
    }

    #[test]
    fn audit_p8_3_genesis_hash_checked() {
        // Built-in hashes.
        assert_eq!(expected_genesis("ckb_testnet"), Some(GENESIS_TESTNET));
        assert_eq!(expected_genesis("ckb"), Some(GENESIS_MAINNET));
        assert_eq!(expected_genesis("ckb_dev"), None);
        assert_ne!(GENESIS_TESTNET, GENESIS_MAINNET);
        assert_eq!(eval(&good()).state, R2State::Synced);
        let mut s = good();
        s.genesis_hash = Some(GENESIS_MAINNET.into());
        let r = eval(&s);
        assert_eq!(r.state, R2State::Degraded);
        assert!(joined(&r).contains("genesis"));
        // A hash that is not the network's is not accepted.
        s.genesis_hash = Some("0xhash-from-somewhere".into());
        assert_eq!(eval(&s).state, R2State::Degraded);
        s.genesis_hash = None;
        assert_eq!(eval(&s).state, R2State::Degraded);
        // The mainnet hash is the right one on mainnet.
        let mut m = good();
        m.chain_info = Some(("ckb".into(), false));
        m.genesis_hash = Some(GENESIS_MAINNET.into());
        assert_eq!(eval_chain(&m, "ckb").state, R2State::Synced);
        m.genesis_hash = Some(GENESIS_TESTNET.into());
        assert_eq!(eval_chain(&m, "ckb").state, R2State::Degraded);
        // Not asked in this poll (already verified at this connection): no verdict from the snapshot.
        let mut s = good();
        s.genesis_asked = false;
        s.genesis_hash = None;
        assert_eq!(eval(&s).state, R2State::Synced);
    }

    fn eval_chain(s: &Snapshot, chain: &str) -> R2Report {
        evaluate(s, chain)
    }

    fn eval(s: &Snapshot) -> R2Report {
        evaluate(s, "ckb_testnet")
    }

    fn joined(r: &R2Report) -> String {
        r.reasons.join(" | ")
    }

    #[test]
    fn synced() {
        let r = eval(&good());
        assert_eq!(r.state, R2State::Synced);
        assert!(r.reasons.is_empty());
        assert_eq!(r.tip_lag, Some(0));
        assert_eq!(r.outbound_peers, Some(1));
        assert_eq!(r.ibd, Some(false));
    }

    #[test]
    fn unreachable_by_transport_or_missing_tip() {
        let mut s = good();
        s.transport_error = true;
        assert_eq!(eval(&s).state, R2State::Unreachable);
        let mut s = good();
        s.tip = None;
        assert_eq!(eval(&s).state, R2State::Unreachable);
    }

    #[test]
    fn unreachable_beats_everything() {
        let mut s = good();
        s.tip = None;
        s.sync = None;
        s.chain_info = Some(("ckb".into(), true));
        assert_eq!(eval(&s).state, R2State::Unreachable);
    }

    #[test]
    fn unsupported_light_client() {
        for which in 0..2 {
            let mut s = good();
            if which == 0 {
                s.sync = None;
            } else {
                s.chain_info = None;
            }
            let r = eval(&s);
            assert_eq!(r.state, R2State::Degraded);
            assert!(joined(&r).contains("unsupported"));
        }
        // beats chain mismatch and IBD
        let mut s = good();
        s.sync = None;
        s.chain_info = Some(("ckb".into(), true));
        assert!(joined(&eval(&s)).contains("unsupported"));
    }

    #[test]
    fn wrong_chain_beats_syncing() {
        let mut s = good();
        s.chain_info = Some(("ckb".into(), true));
        let r = eval(&s);
        assert_eq!(r.state, R2State::Degraded);
        assert!(joined(&r).contains("chain"));
        assert_eq!(evaluate(&good(), "ckb").state, R2State::Degraded);
    }

    #[test]
    fn ibd_from_either_source() {
        let mut s = good();
        s.chain_info = Some(("ckb_testnet".into(), true));
        assert_eq!(eval(&s).state, R2State::Syncing);
        let mut s = good();
        s.sync = Some((true, 1000));
        assert_eq!(eval(&s).state, R2State::Syncing);
    }

    #[test]
    fn tip_lag_boundaries() {
        let mut s = good();
        s.sync = Some((false, 1005));
        assert_eq!(eval(&s).state, R2State::Synced);
        s.sync = Some((false, 1006));
        let r = eval(&s);
        assert_eq!(r.state, R2State::Syncing);
        assert_eq!(r.tip_lag, Some(6));
        s.sync = Some((false, 990));
        let r = eval(&s);
        assert_eq!(r.state, R2State::Synced);
        assert_eq!(r.tip_lag, Some(0));
    }

    #[test]
    fn syncing_beats_degraded() {
        let mut s = good();
        s.sync = Some((true, 1000));
        s.peers = Some(vec![]);
        s.indexer_missing = true;
        s.indexer_tip = None;
        assert_eq!(eval(&s).state, R2State::Syncing);
    }

    #[test]
    fn outbound_peers() {
        let mut s = good();
        s.peers = Some(vec![false]);
        let r = eval(&s);
        assert_eq!(r.state, R2State::Degraded);
        assert!(joined(&r).contains("outbound peers"));
        s.peers = Some(vec![]);
        assert_eq!(eval(&s).state, R2State::Degraded);
        s.peers = Some(vec![true]);
        assert_eq!(eval(&s).state, R2State::Synced);
    }

    #[test]
    fn indexer_boundaries() {
        let mut s = good();
        s.indexer_tip = Some(995);
        assert_eq!(eval(&s).state, R2State::Synced);
        s.indexer_tip = Some(994);
        let r = eval(&s);
        assert_eq!(r.state, R2State::Degraded);
        assert_eq!(r.indexer_lag, Some(6));
        assert!(joined(&r).contains("indexer"));
        s.indexer_tip = Some(1003); // indexer ahead of tip
        let r = eval(&s);
        assert_eq!(r.state, R2State::Synced);
        assert_eq!(r.indexer_lag, Some(0));
    }

    #[test]
    fn indexer_missing_and_multiple_reasons() {
        let mut s = good();
        s.indexer_tip = None;
        s.indexer_missing = true;
        s.peers = Some(vec![]);
        let r = eval(&s);
        assert_eq!(r.state, R2State::Degraded);
        assert!(joined(&r).contains("indexer"));
        assert!(joined(&r).contains("outbound peers"));
        assert_eq!(r.reasons.len(), 2);
    }

    #[test]
    fn unknown_report() {
        assert_eq!(R2Report::unknown().state, R2State::Unknown);
    }

    /// Tiny HTTP/JSON-RPC mock bound to an OS-chosen port.
    async fn mock_server(light: bool) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = l.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let body = loop {
                        let n = sock.read(&mut tmp).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        let text = String::from_utf8_lossy(&buf).to_string();
                        if let Some(h) = text.find("\r\n\r\n") {
                            let len: usize = text[..h]
                                .to_lowercase()
                                .lines()
                                .find_map(|l| {
                                    l.strip_prefix("content-length:")
                                        .map(|v| v.trim().parse().unwrap())
                                })
                                .unwrap_or(0);
                            if text.len() >= h + 4 + len {
                                break text[h + 4..h + 4 + len].to_string();
                            }
                        }
                    };
                    let req: Value = serde_json::from_str(&body).unwrap();
                    let m = req["method"].as_str().unwrap();
                    let missing = json!({"code": -32601, "message": "Method not found"});
                    let res: Result<Value, Value> = match m {
                        "get_blockchain_info" | "sync_state" if light => Err(missing),
                        "get_blockchain_info" => {
                            Ok(json!({"chain": "ckb_testnet", "is_initial_block_download": false}))
                        }
                        "sync_state" => {
                            Ok(json!({"ibd": false, "best_known_block_number": "0x3e8"}))
                        }
                        "get_tip_header" => Ok(
                            json!({"number": "0x3e8", "hash": "0xab", "epoch": "0x7080018000001", "timestamp": format!("0x{:x}", now_ms())}),
                        ),
                        "get_block_hash" => Ok(json!(GENESIS_TESTNET)),
                        "local_node_info" => Ok(json!({"version": "0.210.0", "node_id": "Qm"})),
                        "get_peers" => Ok(json!([{"is_outbound": true}])),
                        _ => Err(missing),
                    };
                    let out = match res {
                        Ok(r) => json!({"jsonrpc": "2.0", "id": 1, "result": r}),
                        Err(e) => json!({"jsonrpc": "2.0", "id": 1, "error": e}),
                    }
                    .to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        out.len(),
                        out
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        url
    }

    #[tokio::test]
    async fn fetch_against_mock() {
        let c = RpcClient::new(&mock_server(false).await);
        let s = fetch_snapshot(&c).await;
        assert!(s.indexer_missing);
        let r = eval(&s);
        assert_eq!(r.state, R2State::Degraded);
        assert_eq!(r.tip, Some(1000));
        assert_eq!(s.node_version.as_deref(), Some("0.210.0"));
        let c = RpcClient::new(&mock_server(true).await);
        let r = eval(&fetch_snapshot(&c).await);
        assert!(joined(&r).contains("unsupported"));
    }

    #[tokio::test]
    async fn fetch_unreachable() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        drop(l);
        let s = fetch_snapshot(&RpcClient::new(&url)).await;
        assert_eq!(eval(&s).state, R2State::Unreachable);
    }
}
