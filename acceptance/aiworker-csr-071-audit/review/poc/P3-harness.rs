// Shared helpers of the pass 3 PoCs (review/poc/P3-*.md). Loopback only; nothing here starts `csr run`.
#![allow(dead_code, unused_imports)]
use crate::app::AppState;
use crate::config::Config;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

fn make_state(dir: &std::path::Path, cfg: Config) -> Arc<AppState> {
    cfg.validate().unwrap();
    let path = dir.join("csr.toml");
    cfg.save(&path).unwrap();
    let id = crate::identity::Identity::load_or_create(dir).unwrap();
    let p2p_key = crate::identity::ConfiguredP2pKey::load("");
    let identity_status = RwLock::new(p2p_key.status(None));
    Arc::new(AppState {
        config: RwLock::new(cfg),
        config_path: path,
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

/// Serves the real router as `csr run` does: `axum::serve` on a current-thread runtime, here in its own
/// OS thread. `ip` is the bind address as it is written in `dashboard.bind`.
fn serve(dir: &std::path::Path, ip: &str, edit: impl FnOnce(&mut Config)) -> (Arc<AppState>, String) {
    let l = std::net::TcpListener::bind(format!("{ip}:0")).unwrap();
    l.set_nonblocking(true).unwrap();
    let bind = format!("{ip}:{}", l.local_addr().unwrap().port());
    let mut cfg = Config::default();
    cfg.dashboard.bind = bind.clone();
    edit(&mut cfg);
    let state = make_state(dir, cfg);
    let app = crate::web::router(state.clone()).into_make_service_with_connect_info::<SocketAddr>();
    std::thread::spawn(move || {
        crate::runtime().block_on(async move {
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            axum::serve(l, app).await.unwrap()
        })
    });
    (state, bind)
}

fn client() -> reqwest::Client {
    crate::network::http_client(Duration::from_secs(120)).unwrap()
}

/// A client whose connections come from `ip` (any 127.0.0.0/8 address on Linux).
fn client_from(ip: &str) -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .local_address(ip.parse::<IpAddr>().unwrap())
        .timeout(Duration::from_secs(120))
        .build()
        .unwrap()
}

fn cookie_of(r: &reqwest::Response) -> String {
    r.headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .unwrap_or("")
        .to_string()
}

/// `GET /api/session` with an optional cookie: (cookie set by the reply or "", body).
async fn session(h: &reqwest::Client, base: &str, cookie: &str) -> (String, Value) {
    let mut q = h.get(format!("{base}/api/session"));
    if !cookie.is_empty() {
        q = q.header("cookie", cookie);
    }
    let r = q.send().await.unwrap();
    (cookie_of(&r), r.json().await.unwrap())
}

/// `POST /api/login` in an existing anonymous session: (status, new cookie, new CSRF token).
async fn login_in(h: &reqwest::Client, base: &str, cookie: &str, csrf: &str, pw: &str) -> (u16, String, String) {
    let r = h
        .post(format!("{base}/api/login"))
        .header("cookie", cookie)
        .header("x-csrf-token", csrf)
        .json(&json!({"password": pw}))
        .send()
        .await
        .unwrap();
    let (st, c) = (r.status().as_u16(), cookie_of(&r));
    let v: Value = r.json().await.unwrap_or_default();
    (st, c, v["csrf_token"].as_str().unwrap_or("").to_string())
}

async fn login(h: &reqwest::Client, base: &str, pw: &str) -> (u16, String, String) {
    let (c, v) = session(h, base, "").await;
    login_in(h, base, &c, v["csrf_token"].as_str().unwrap(), pw).await
}

/// A field of /proc/self/status (Linux), e.g. "VmHWM" in kB.
fn proc_status(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap()
        .lines()
        .find_map(|l| l.strip_prefix(field)?.strip_prefix(':')?.split_whitespace().next()?.parse().ok())
        .unwrap()
}
