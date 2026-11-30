//! Helpers of the dashboard tests: the real router on a free loopback port.
#![allow(dead_code)]
use crate::app::AppState;
use crate::config::Config;
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

/// Serves the real router as `csr run` does, in its own OS thread. `ip` is the bind address as written in
/// `dashboard.bind`; returns the state and the address of the open listener.
pub fn serve(dir: &std::path::Path, ip: &str, edit: impl FnOnce(&mut Config)) -> Option<(Arc<AppState>, String)> {
    let l = std::net::TcpListener::bind(format!("{ip}:0")).ok()?;
    l.set_nonblocking(true).unwrap();
    let bind = format!("{ip}:{}", l.local_addr().unwrap().port());
    let mut cfg = Config::default();
    cfg.dashboard.bind = bind.clone();
    edit(&mut cfg);
    cfg.validate().unwrap();
    cfg.save(&dir.join("csr.toml")).unwrap();
    let state = crate::testnode::make_state(dir, cfg);
    state.bound_addr.set(l.local_addr().unwrap()).unwrap();
    let app = crate::web::router(state.clone());
    std::thread::spawn(move || {
        crate::runtime().block_on(async move {
            let l = tokio::net::TcpListener::from_std(l).unwrap();
            crate::server::serve_with_limits(l, app, crate::server::ServerLimits { total: 4000, per_addr: 4000, ..crate::server::ServerLimits::dashboard() }, std::future::pending()).await.unwrap()
        })
    });
    Some((state, bind))
}

pub fn client() -> reqwest::Client {
    crate::network::http_client(Duration::from_secs(120)).unwrap()
}

pub fn cookie_of(r: &reqwest::Response) -> String {
    r.headers()
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .unwrap_or("")
        .to_string()
}

/// `GET /api/session`: (cookie set by the reply, which is always ""; body). The answer has no token.
pub async fn get_session(h: &reqwest::Client, base: &str, cookie: &str) -> (String, Value) {
    let mut q = h.get(format!("{base}/api/session"));
    if !cookie.is_empty() {
        q = q.header("cookie", cookie);
    }
    let r = q.send().await.unwrap();
    (cookie_of(&r), r.json().await.unwrap())
}

/// `POST /api/login` the way the page sends it (the custom header, a JSON body):
/// (status, session cookie, CSRF token of the new session).
pub async fn login_in(h: &reqwest::Client, base: &str, cookie: &str, _csrf: &str, pw: &str) -> (u16, String, String) {
    let mut q = h
        .post(format!("{base}/api/login"))
        .header("x-csr-request", "1")
        .json(&json!({"password": pw}));
    if !cookie.is_empty() {
        q = q.header("cookie", cookie);
    }
    let r = q.send().await.unwrap();
    let (st, c) = (r.status().as_u16(), cookie_of(&r));
    let v: Value = r.json().await.unwrap_or_default();
    (st, c, v["csrf_token"].as_str().unwrap_or("").to_string())
}

pub async fn do_login(h: &reqwest::Client, base: &str, pw: &str) -> (u16, String, String) {
    login_in(h, base, "", "", pw).await
}

/// A request of a logged-in page: the cookie, the token and the page header.
pub fn authed(r: reqwest::RequestBuilder, cookie: &str, csrf: &str) -> reqwest::RequestBuilder {
    r.header("cookie", cookie).header("x-csrf-token", csrf).header("x-csr-request", "1")
}
