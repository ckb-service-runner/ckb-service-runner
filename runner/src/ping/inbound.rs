//! Inbound ping endpoint: `POST /v1/challenge` on `ranking.ping_bind`.

use super::protocol::{self as proto, Answer, Challenge};
use crate::app::AppState;
use crate::config::parse_pubkey;
use crate::node::rpc::RpcClient;
use axum::body::Body;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use futures_util::StreamExt;
use serde_json::json;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const BODY_LIMIT: usize = 4096;
/// Requests whose signature is wrong: burst and refill time of the per-address bucket.
const BAD_BURST: f64 = 10.0;
const BAD_REFILL: Duration = Duration::from_secs(6);
/// Valid challenges per monitor key: burst and refill time.
const KEY_BURST: f64 = 30.0;
const KEY_REFILL: Duration = Duration::from_secs(2);
/// Hard limit on the number of tracked addresses.
const MAX_TRACKED: usize = 4096;

/// A token bucket: a fixed-size record.
#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn full(cap: f64, now: Instant) -> Bucket {
        Bucket { tokens: cap, last: now }
    }
    fn refill(&mut self, cap: f64, every: Duration, now: Instant) {
        let add = now.saturating_duration_since(self.last).as_secs_f64() / every.as_secs_f64();
        self.tokens = (self.tokens + add).min(cap);
        self.last = now;
    }
    fn take(&mut self, cap: f64, every: Duration, now: Instant) -> bool {
        self.refill(cap, every, now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
    /// A bucket that is full again carries no information: it can be dropped without effect.
    fn idle(&self, cap: f64, every: Duration, now: Instant) -> bool {
        let mut b = *self;
        b.refill(cap, every, now);
        b.tokens >= cap
    }
}

/// The allowance of valid challenges per monitor key and client address (counted after the signature and
/// replay checks). A challenge that was issued for another runner is also valid here, so the allowance is not
/// shared between addresses: whoever relays challenges can only use up the allowance of its own address, not
/// that of the monitor's.
#[derive(Default)]
pub struct KeyQuota {
    keys: Mutex<HashMap<(String, IpAddr), Bucket>>,
    /// Shared by the addresses that do not fit into `keys` when it is full (per monitor key).
    overflow: Mutex<HashMap<String, Bucket>>,
}

impl KeyQuota {
    pub fn allow(&self, key: &str, client: IpAddr) -> bool {
        self.allow_at(key, client, Instant::now())
    }

    fn allow_at(&self, key: &str, client: IpAddr, now: Instant) -> bool {
        let key = key.to_ascii_lowercase();
        let addr = crate::server::addr_key(client);
        let mut m = self.keys.lock().unwrap();
        if !m.contains_key(&(key.clone(), addr)) && m.len() >= MAX_TRACKED {
            // Only records that are full again are dropped (no effect on their limits).
            m.retain(|_, b| !b.idle(KEY_BURST, KEY_REFILL, now));
            if m.len() >= MAX_TRACKED {
                drop(m);
                let mut o = self.overflow.lock().unwrap();
                // The monitor keys come from the configuration, so there are few; the cap is a safeguard.
                if o.len() >= 64 && !o.contains_key(&key) {
                    return false;
                }
                return o.entry(key).or_insert_with(|| Bucket::full(KEY_BURST, now)).take(KEY_BURST, KEY_REFILL, now);
            }
        }
        m.entry((key, addr))
            .or_insert_with(|| Bucket::full(KEY_BURST, now))
            .take(KEY_BURST, KEY_REFILL, now)
    }
}

/// Rejected requests are logged as a summary, not one line each: the first one of a period at once, the
/// others counted and reported when the period is over, so unauthenticated traffic cannot fill the log.
#[derive(Default)]
struct RejectLog {
    state: Mutex<(Option<Instant>, u64)>,
}

const REJECT_LOG_PERIOD: Duration = Duration::from_secs(60);

impl RejectLog {
    /// The line to log for a rejection at `now`, if any.
    fn note(&self, reason: &str, now: Instant) -> Option<String> {
        let mut g = self.state.lock().unwrap();
        match g.0 {
            Some(start) if now.saturating_duration_since(start) < REJECT_LOG_PERIOD => {
                g.1 += 1;
                None
            }
            prev => {
                let skipped = std::mem::take(&mut g.1);
                g.0 = Some(now);
                Some(match prev {
                    Some(_) if skipped > 0 => {
                        format!("ping challenge rejected: {reason} ({skipped} more rejected in the last minute)")
                    }
                    _ => format!("ping challenge rejected: {reason}"),
                })
            }
        }
    }
}

pub struct Responder {
    state: Arc<AppState>,
    /// Requests with a wrong signature, per client address (IPv6 by /64). Nothing else is stored per address.
    bad: Mutex<HashMap<IpAddr, Bucket>>,
    /// Shared by all addresses that do not fit into `bad` when it is full.
    overflow: Mutex<Bucket>,
    quota: KeyQuota,
    reject_log: RejectLog,
    trusted: Vec<IpAddr>,
    /// A test sets the time of the address limits here.
    #[cfg(test)]
    clock: Mutex<Option<Instant>>,
}

pub type Rej = (StatusCode, &'static str);

impl Responder {
    pub fn new(state: Arc<AppState>) -> Arc<Responder> {
        let trusted = state
            .config
            .read()
            .unwrap()
            .ranking
            .trusted_proxies
            .iter()
            .filter_map(|p| p.parse().ok())
            .collect();
        Arc::new(Responder {
            state,
            bad: Mutex::new(HashMap::new()),
            overflow: Mutex::new(Bucket::full(BAD_BURST, Instant::now())),
            quota: KeyQuota::default(),
            reject_log: RejectLog::default(),
            trusted,
            #[cfg(test)]
            clock: Mutex::new(None),
        })
    }

    /// The addresses of the configured proxies (they get no per-address connection limit).
    pub fn trusted(&self) -> Vec<IpAddr> {
        self.trusted.clone()
    }

    /// Number of addresses with a record (for tests).
    pub fn tracked(&self) -> usize {
        self.bad.lock().unwrap().len()
    }

    /// The client address: the peer, or, for a trusted proxy, the last `X-Forwarded-For` entry that is not
    /// a trusted proxy itself (the one the proxy added).
    fn client_ip(&self, peer: IpAddr, xff: Option<&str>) -> IpAddr {
        let is_trusted = |ip: IpAddr| self.trusted.iter().any(|t| crate::server::addr_key(*t) == crate::server::addr_key(ip));
        if !is_trusted(peer) {
            return peer;
        }
        let Some(xff) = xff else { return peer };
        for e in xff.rsplit(',').take(16) {
            match e.trim().parse::<IpAddr>() {
                Ok(ip) if is_trusted(ip) => continue,
                Ok(ip) => return ip,
                Err(_) => return peer,
            }
        }
        peer
    }

    fn now(&self) -> Instant {
        #[cfg(test)]
        if let Some(t) = *self.clock.lock().unwrap() {
            return t;
        }
        Instant::now()
    }

    /// Charges one request with a wrong signature to the address; false when the address is out of tokens.
    fn charge_bad(&self, ip: IpAddr) -> bool {
        let now = self.now();
        let key = crate::server::addr_key(ip);
        let mut m = self.bad.lock().unwrap();
        if !m.contains_key(&key) && m.len() >= MAX_TRACKED {
            // Only records that are full again are dropped (no effect on their limits).
            m.retain(|_, b| !b.idle(BAD_BURST, BAD_REFILL, now));
            if m.len() >= MAX_TRACKED {
                drop(m);
                return self.overflow.lock().unwrap().take(BAD_BURST, BAD_REFILL, now);
            }
        }
        m.entry(key)
            .or_insert_with(|| Bucket::full(BAD_BURST, now))
            .take(BAD_BURST, BAD_REFILL, now)
    }

    /// One request body from a client address. Only a request with a wrong signature is charged to the address;
    /// malformed or unsigned-cheap requests store nothing.
    pub async fn process(&self, ip: IpAddr, body: &[u8]) -> Result<(Answer, String), Rej> {
        if body.len() > BODY_LIMIT {
            return Err((StatusCode::PAYLOAD_TOO_LARGE, "too_large"));
        }
        let c = serde_json::from_slice::<Challenge>(body).map_err(|_| (StatusCode::BAD_REQUEST, "bad_request"))?;
        let now = crate::run::now();
        match answer_challenge(&self.state, &c, now, None, Some((&self.quota, ip))).await {
            Err((StatusCode::FORBIDDEN, "bad_monitor_signature")) => {
                if self.charge_bad(ip) {
                    Err((StatusCode::FORBIDDEN, "bad_monitor_signature"))
                } else {
                    Err((StatusCode::TOO_MANY_REQUESTS, "rate_limited"))
                }
            }
            r => r,
        }
    }
}

/// Validates a challenge against the config and node state and builds the signed answer.
///
/// `only` limits the accepted signer to one monitor key (outbound mode: the monitor that got the check-in).
/// `quota` counts the valid challenges per monitor key and client address.
pub async fn answer_challenge(
    state: &AppState,
    c: &Challenge,
    now: i64,
    only: Option<&str>,
    quota: Option<(&KeyQuota, IpAddr)>,
) -> Result<(Answer, String), Rej> {
    let (monitors, network, mode, rpc_url) = {
        let cfg = state.config.read().unwrap();
        if !cfg.ranking.join {
            return Err((StatusCode::FORBIDDEN, "join_off"));
        }
        let usable: Vec<_> = cfg
            .monitors()
            .into_iter()
            .filter(|m| crate::network::monitor_key_usable(&m.pubkey))
            .filter(|m| only.is_none_or(|k| m.pubkey.eq_ignore_ascii_case(k)))
            .collect();
        if usable.is_empty() {
            crate::network::monitor_key_problem(&cfg);
            return Err((StatusCode::SERVICE_UNAVAILABLE, "no monitor key set"));
        }
        (
            usable,
            cfg.network.clone(),
            cfg.ranking.ping_mode.clone(),
            cfg.node.rpc_url.clone(),
        )
    };
    if !proto::valid_nonce(&c.nonce) {
        return Err((StatusCode::BAD_REQUEST, "bad_request"));
    }
    // Cheap checks first (size and format above, time here), then the signature.
    let tip_for_status = state.node.read().unwrap().snap.tip.as_ref().map_or(0, |t| t.number);
    let status = proto::challenge_status(tip_for_status, c.height, c.issued_at, now);
    let msg = proto::challenge_message(&c.nonce, c.height, c.issued_at);
    let signer = monitors.iter().find(|m| match parse_pubkey(&m.pubkey) {
        Ok(pk) => proto::verify(&pk, &msg, &c.monitor_sig),
        Err(e) => {
            tracing::warn!("skipping monitor {}: key not usable: {e}", crate::logs::clean(&m.url, 200));
            false
        }
    });
    let Some(signer) = signer else {
        return Err((StatusCode::FORBIDDEN, "bad_monitor_signature"));
    };
    let signer_key = signer.pubkey.clone();
    let (tip, r2_state, node_version) = {
        let n = state.node.read().unwrap();
        (
            n.snap.tip.as_ref().map(|t| (t.number, t.hash.clone())),
            n.state().as_str(),
            n.snap.node_version.clone(),
        )
    };
    let block_known = match status {
        proto::ChallengeStatus::ClockSkew => {
            state.note_clock_skew(now);
            return Err((StatusCode::BAD_REQUEST, "clock_skew"));
        }
        proto::ChallengeStatus::Answer { block_known } => block_known,
    };
    let Some((tip_number, tip_hash)) = tip else {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "node_unavailable"));
    };
    let peer_id = state.peer_id.read().unwrap().clone();
    let (Some(peer_id), Some(node_version)) = (peer_id, node_version) else {
        return Err((StatusCode::SERVICE_UNAVAILABLE, "node_unavailable"));
    };
    if !state.reserve_ping_nonce(&c.nonce, now) {
        return Err((StatusCode::CONFLICT, "replay"));
    }
    if let Some((q, client)) = quota {
        if !q.allow(&signer_key, client) {
            state.release_ping_nonce(&c.nonce);
            return Err((StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
        }
    }
    let block_hash = if !block_known {
        String::new()
    } else {
        match RpcClient::new(&rpc_url)
            .call("get_block_hash", json!([format!("0x{:x}", c.height)]))
            .await
            .ok()
            .and_then(|v| v.as_str().map(str::to_string))
        {
            Some(h) => h,
            None => {
                // A failed attempt does not burn the nonce.
                state.release_ping_nonce(&c.nonce);
                return Err((StatusCode::SERVICE_UNAVAILABLE, "node_unavailable"));
            }
        }
    };
    let binding_sig = proto::sign(
        &state.service_key,
        &proto::binding_message(&peer_id, &state.service_pubkey, &network),
    );
    let answer = Answer {
        nonce: c.nonce.clone(),
        peer_id,
        service_pubkey: state.service_pubkey.clone(),
        binding_sig,
        network,
        csr_version: env!("CARGO_PKG_VERSION").to_string(),
        node_version,
        r2_state: r2_state.to_string(),
        tip_number,
        tip_hash,
        block_hash_at_height: block_hash,
        uptime_s: state.started.elapsed().as_secs(),
        ping_mode: mode,
    };
    let sig = proto::sign(&state.service_key, &proto::answer_message(&answer));
    Ok((answer, sig))
}

fn rej((status, code): Rej) -> Response {
    let mut r = (status, Json(json!({"error": code}))).into_response();
    if status == StatusCode::TOO_MANY_REQUESTS {
        // The connection is closed after a 429.
        r.headers_mut().insert(header::CONNECTION, HeaderValue::from_static("close"));
    }
    r
}

/// Reads at most `BODY_LIMIT` bytes of the request body: `Err` is the status for the client.
async fn read_body(body: Body, content_length: Option<u64>) -> Result<Vec<u8>, Rej> {
    if content_length.is_some_and(|n| n > BODY_LIMIT as u64) {
        return Err((StatusCode::PAYLOAD_TOO_LARGE, "too_large"));
    }
    let mut out = Vec::new();
    let mut st = body.into_data_stream();
    while let Some(chunk) = st.next().await {
        let Ok(chunk) = chunk else {
            return Err((StatusCode::REQUEST_TIMEOUT, "request_timeout"));
        };
        if out.len().checked_add(chunk.len()).is_none_or(|n| n > BODY_LIMIT) {
            return Err((StatusCode::PAYLOAD_TOO_LARGE, "too_large"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

/// Whether inbound challenges are accepted right now (checked for each request).
fn inbound_enabled(state: &AppState) -> bool {
    let c = state.config.read().unwrap();
    c.ranking.join && matches!(c.ranking.ping_mode.as_str(), "inbound" | "both")
}

async fn challenge(
    State(r): State<Arc<Responder>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: Request,
) -> Response {
    if !inbound_enabled(&r.state) {
        return rej((StatusCode::FORBIDDEN, "inbound_off"));
    }
    let xff = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let content_length = req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let ip = r.client_ip(addr.ip(), xff.as_deref());
    let body = match read_body(req.into_body(), content_length).await {
        Ok(b) => b,
        Err(e) => return rej(e),
    };
    match r.process(ip, &body).await {
        Ok((answer, sig)) => {
            r.state.last_check_ok_at.store(crate::run::now(), Ordering::Relaxed);
            Json(json!({"answer": answer, "sig": sig})).into_response()
        }
        Err(e) => {
            if let Some(line) = r.reject_log.note(e.1, r.now()) {
                tracing::info!("{line}");
            }
            rej(e)
        }
    }
}

pub fn router(r: Arc<Responder>) -> Router {
    Router::new().route("/v1/challenge", post(challenge)).with_state(r)
}

#[cfg(test)]
mod audit_tests {
    use super::super::test_support::*;
    use super::*;
    use crate::server::{serve_with_limits, ServerLimits};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn serve(s: &Arc<AppState>, limits: ServerLimits) -> SocketAddr {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        let app = router(Responder::new(s.clone()));
        tokio::spawn(serve_with_limits(l, app, limits, std::future::pending()));
        a
    }

    fn limits() -> ServerLimits {
        ServerLimits { total: 64, per_addr: 8, header_timeout: short(), body_timeout: short(), exempt: vec![], ..ServerLimits::dashboard() }
    }

    async fn post(a: SocketAddr, body: &serde_json::Value) -> (u16, Option<String>, serde_json::Value) {
        let r = crate::network::http_client(Duration::from_secs(5))
            .unwrap()
            .post(format!("http://{a}/v1/challenge"))
            .json(body)
            .send()
            .await
            .unwrap();
        let conn = r.headers().get("connection").and_then(|v| v.to_str().ok()).map(str::to_string);
        (r.status().as_u16(), conn, r.json().await.unwrap_or_default())
    }

    /// Whether the server has closed the connection (reads 0 bytes or fails) within `wait`.
    async fn closed(c: &mut tokio::net::TcpStream, wait: Duration) -> bool {
        let mut b = [0u8; 256];
        match tokio::time::timeout(wait, c.read(&mut b)).await {
            Ok(Ok(0)) | Ok(Err(_)) => true,
            Ok(Ok(_)) => false, // an answer; the connection may still be open
            Err(_) => false,
        }
    }

    #[tokio::test]
    async fn audit_p4_3_ping_header_timeout() {
        let tmp = crate::test_tmp();
        let (mk, mpk) = monitor_key(7);
        let node = good_node().await;
        let s = runner(tmp.path(), "inbound", &[("https://m.example".into(), mpk)], &node).await;
        let a = serve(&s, limits()).await;
        // Unfinished headers, and headers that end but a body that never comes.
        let mut conns = Vec::new();
        for i in 0..6 {
            let mut c = tokio::net::TcpStream::connect(a).await.unwrap();
            let head: &[u8] = if i % 2 == 0 {
                b"POST /v1/challenge HTTP/1.1\r\nHost: x\r\n"
            } else {
                b"POST /v1/challenge HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\n"
            };
            c.write_all(head).await.unwrap();
            conns.push(c);
        }
        tokio::time::sleep(Duration::from_millis(1200)).await;
        for c in &mut conns {
            let mut b = [0u8; 512];
            // Closed, or an error answer followed by the close; never still waiting.
            let r = tokio::time::timeout(Duration::from_millis(500), async {
                loop {
                    match c.read(&mut b).await {
                        Ok(0) | Err(_) => return true,
                        Ok(_) => continue,
                    }
                }
            })
            .await;
            assert_eq!(r, Ok(true), "an unfinished request is closed");
        }
        assert_eq!(post(a, &signed_challenge(&mk, 1, 900, crate::run::now())).await.0, 200);
    }

    #[tokio::test]
    async fn audit_p4_3_ping_connection_limit() {
        let tmp = crate::test_tmp();
        let (mk, mpk) = monitor_key(7);
        let node = good_node().await;
        let s = runner(tmp.path(), "inbound", &[("https://m.example".into(), mpk)], &node).await;
        let lim = ServerLimits { total: 6, per_addr: 3, header_timeout: Duration::from_secs(30), body_timeout: Duration::from_secs(30), exempt: vec![], ..ServerLimits::dashboard() };
        let a = serve(&s, lim).await;
        let mut held = Vec::new();
        for _ in 0..3 {
            let mut c = tokio::net::TcpStream::connect(a).await.unwrap();
            c.write_all(b"POST /v1/challenge HTTP/1.1\r\n").await.unwrap();
            held.push(c);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        // The fourth connection of the same address is closed at once.
        let mut extra = tokio::net::TcpStream::connect(a).await.unwrap();
        assert!(closed(&mut extra, Duration::from_secs(2)).await);
        for c in &mut held {
            assert!(!closed(c, Duration::from_millis(100)).await, "held connections stay open");
        }
        // A slot is free again when a connection closes.
        drop(held);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(post(a, &signed_challenge(&mk, 2, 900, crate::run::now())).await.0, 200);
    }

    #[tokio::test]
    async fn audit_p4_2_junk_does_not_block_signed_challenge() {
        let tmp = crate::test_tmp();
        let (mk, mpk) = monitor_key(7);
        let node = good_node().await;
        let s = runner(tmp.path(), "inbound", &[("https://m.example".into(), mpk)], &node).await;
        let a = serve(&s, limits()).await;
        for _ in 0..10 {
            assert_eq!(post(a, &json!({})).await.0, 400);
        }
        assert_eq!(post(a, &signed_challenge(&mk, 1, 900, crate::run::now())).await.0, 200);
        // Requests with a wrong signature run into their own limit (429, connection closed) ...
        let (other, _) = monitor_key(9);
        let mut limited = None;
        for n in 10..40u8 {
            let r = post(a, &signed_challenge(&other, n, 900, crate::run::now())).await;
            if r.0 == 429 {
                limited = Some(r);
                break;
            }
            assert_eq!(r.0, 403);
        }
        let (_, conn, body) = limited.expect("a flood of wrong signatures is limited");
        assert_eq!(conn.as_deref(), Some("close"));
        assert_eq!(body["error"], "rate_limited");
        // ... and the monitor's signed challenge from the same address still gets through.
        assert_eq!(post(a, &signed_challenge(&mk, 2, 900, crate::run::now())).await.0, 200);
    }

    #[tokio::test]
    async fn audit_p4_8_rejected_requests_not_stored() {
        let tmp = crate::test_tmp();
        let (mk, mpk) = monitor_key(7);
        let (other, _) = monitor_key(9);
        let node = good_node().await;
        let s = runner(tmp.path(), "inbound", &[("https://m.example".into(), mpk)], &node).await;
        let r = Responder::new(s.clone());
        // The time stands still, however long the requests take.
        let start = Instant::now();
        *r.clock.lock().unwrap() = Some(start);
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        // Malformed requests store nothing at all.
        for _ in 0..1000 {
            assert!(r.process(ip, b"{}").await.is_err());
        }
        assert_eq!(r.tracked(), 0);
        // A rejected signature does not store its nonce either.
        let bad = signed_challenge(&other, 5, 900, crate::run::now()).to_string();
        assert_eq!(r.process(ip, bad.as_bytes()).await.unwrap_err().0, StatusCode::FORBIDDEN);
        assert!(s.ping_nonces.lock().unwrap().is_empty());
        // The attacker uses up its limit ...
        let mut n = 0u8;
        while r.process(ip, signed_challenge(&other, n, 900, crate::run::now()).to_string().as_bytes()).await.unwrap_err().0 != StatusCode::TOO_MANY_REQUESTS {
            n += 1;
            assert!(n < 100);
        }
        // ... then fills the table with other addresses: the table stays bounded, and the attacker's own
        // limit is not reset by pushing its record out.
        for i in 0..6000u32 {
            let other_ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            let _ = r.process(other_ip, bad.as_bytes()).await;
        }
        assert!(r.tracked() <= MAX_TRACKED);
        assert_eq!(r.process(ip, bad.as_bytes()).await.unwrap_err().0, StatusCode::TOO_MANY_REQUESTS);
        // Its limit gives exactly one request back after the refill time, not earlier.
        let ms = Duration::from_millis(1);
        for (after, code) in [
            (BAD_REFILL - ms, StatusCode::TOO_MANY_REQUESTS),
            (BAD_REFILL + ms, StatusCode::FORBIDDEN),
            (BAD_REFILL + ms, StatusCode::TOO_MANY_REQUESTS),
        ] {
            *r.clock.lock().unwrap() = Some(start + after);
            assert_eq!(r.process(ip, bad.as_bytes()).await.unwrap_err().0, code, "{after:?}");
        }
        // IPv6 addresses of one /64 share one record.
        let before = r.tracked();
        for i in 0..50u16 {
            let v6: IpAddr = format!("2001:db8:1:2::{i:x}").parse().unwrap();
            let _ = r.process(v6, bad.as_bytes()).await;
        }
        assert!(r.tracked() <= before + 1);
        // The monitor is not affected by any of this.
        let good = signed_challenge(&mk, 77, 900, crate::run::now()).to_string();
        assert!(r.process(ip, good.as_bytes()).await.is_ok());
    }

    #[tokio::test]
    async fn audit_p4_10_inbound_refused_when_off() {
        let tmp = crate::test_tmp();
        let (mk, mpk) = monitor_key(7);
        let node = good_node().await;
        let s = runner(tmp.path(), "inbound", &[("https://m.example".into(), mpk)], &node).await;
        let a = serve(&s, limits()).await;
        assert_eq!(post(a, &signed_challenge(&mk, 1, 900, crate::run::now())).await.0, 200);
        s.config.write().unwrap().ranking.ping_mode = "outbound".into();
        let r = post(a, &signed_challenge(&mk, 2, 900, crate::run::now())).await;
        assert_eq!((r.0, r.2["error"].as_str()), (403, Some("inbound_off")));
        s.config.write().unwrap().ranking.ping_mode = "both".into();
        assert_eq!(post(a, &signed_challenge(&mk, 3, 900, crate::run::now())).await.0, 200);
        s.config.write().unwrap().ranking.join = false;
        assert_eq!(post(a, &signed_challenge(&mk, 4, 900, crate::run::now())).await.0, 403);
    }

    #[test]
    fn trusted_proxy_forwarded_address() {
        let tmp = crate::test_tmp();
        let mut c = crate::config::Config::default();
        c.ranking.trusted_proxies = vec!["10.0.0.1".into()];
        let r = Responder::new(crate::testnode::make_state(tmp.path(), c));
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        // From a stranger the header is ignored; from the proxy the entry the proxy added is used.
        assert_eq!(r.client_ip(ip("1.2.3.4"), Some("9.9.9.9")), ip("1.2.3.4"));
        assert_eq!(r.client_ip(ip("10.0.0.1"), Some("6.6.6.6, 9.9.9.9")), ip("9.9.9.9"));
        assert_eq!(r.client_ip(ip("10.0.0.1"), Some("9.9.9.9, 10.0.0.1")), ip("9.9.9.9"));
        assert_eq!(r.client_ip(ip("10.0.0.1"), None), ip("10.0.0.1"));
    }
}

#[cfg(test)]
mod scan_g5_tests {
    use super::super::test_support::*;
    use super::*;
    use std::sync::Mutex as StdMutex;

    /// Rule: challenges that someone else relays use up that sender's allowance, not the monitor's.
    #[tokio::test]
    async fn scan_c32_relayed_challenges_do_not_use_the_monitors_quota() {
        let tmp = crate::test_tmp();
        let (mk, mpk) = monitor_key(7);
        let node = good_node().await;
        let s = runner(tmp.path(), "inbound", &[("https://m.example".into(), mpk)], &node).await;
        let r = Responder::new(s.clone());
        let attacker: IpAddr = "198.51.100.1".parse().unwrap();
        let monitor: IpAddr = "203.0.113.5".parse().unwrap();
        // The attacker holds validly signed challenges (issued to others) and posts them until it is refused.
        let mut refused = false;
        for n in 0..120u8 {
            let c = signed_challenge(&mk, n, 900, crate::run::now()).to_string();
            if matches!(r.process(attacker, c.as_bytes()).await, Err((StatusCode::TOO_MANY_REQUESTS, "rate_limited"))) {
                refused = true;
                break;
            }
        }
        assert!(refused, "the relaying address runs into its allowance");
        // The monitor's own challenge, from its own address, is answered.
        let c = signed_challenge(&mk, 200, 900, crate::run::now()).to_string();
        assert!(r.process(monitor, c.as_bytes()).await.is_ok(), "the monitor is not locked out");
    }

    #[test]
    fn scan_c32_quota_table_is_bounded() {
        let q = KeyQuota::default();
        let now = Instant::now();
        for i in 0..(MAX_TRACKED as u32 + 500) {
            let ip = IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            let _ = q.allow_at("aa", ip, now);
        }
        assert!(q.keys.lock().unwrap().len() <= MAX_TRACKED);
    }

    struct Capture(Arc<StdMutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Rule: unauthenticated rejected requests are summarised in the log, not logged one by one.
    #[tokio::test]
    async fn scan_c12_rejected_requests_are_summarised_in_the_log() {
        let tmp = crate::test_tmp();
        let (_mk, mpk) = monitor_key(7);
        let node = good_node().await;
        let s = runner(tmp.path(), "inbound", &[("https://m.example".into(), mpk)], &node).await;
        let r = Responder::new(s);
        let out = Arc::new(StdMutex::new(Vec::new()));
        let o2 = out.clone();
        let sub = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || Capture(o2.clone()))
            .finish();
        let _g = tracing::subscriber::set_default(sub);
        let addr: SocketAddr = "198.51.100.1:5555".parse().unwrap();
        for _ in 0..500 {
            let req = Request::builder().method("POST").uri("/v1/challenge").body(Body::from("{}")).unwrap();
            let resp = challenge(State(r.clone()), ConnectInfo(addr), req).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        }
        let text = String::from_utf8(out.lock().unwrap().clone()).unwrap();
        let lines = text.lines().filter(|l| l.contains("ping challenge rejected")).count();
        assert!(lines <= 2, "{lines} log lines for 500 rejected requests");
        // After the period the count is reported once.
        let l = RejectLog::default();
        let t = Instant::now();
        assert!(l.note("bad_request", t).is_some());
        assert!(l.note("bad_request", t + Duration::from_secs(1)).is_none());
        let sum = l.note("bad_request", t + REJECT_LOG_PERIOD + Duration::from_secs(1)).unwrap();
        assert!(sum.contains("1 more"), "{sum}");
    }
}
