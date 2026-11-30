//! Sessions, login and the auth/CSRF middleware.

use crate::app::AppState;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::Json;
use rand::RngCore;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const COOKIE: &str = "csr_session";
/// Mainnet instance: its own cookie name, so that a testnet and a mainnet dashboard on the same host (different
/// ports; browsers keep cookies per host, not per port) can be logged in at the same time (0.5.1).
const COOKIE_MAINNET: &str = "csr_session_mainnet";

/// The session cookie name of a network.
pub fn cookie_name(network: &str) -> &'static str {
    if network == "mainnet" {
        COOKIE_MAINNET
    } else {
        COOKIE
    }
}
const SESSION_TTL: Duration = Duration::from_secs(24 * 3600);
pub const LOGIN_FAILURES_PER_CLIENT: u32 = 5;
pub const LOGIN_FAILURES_GLOBAL: u32 = 50;
pub const LOGIN_WINDOW: Duration = Duration::from_secs(15 * 60);
pub const MAX_AUTH_SESSIONS: usize = 50;
pub const MAX_ANON_SESSIONS: usize = 200;

type St = State<Arc<AppState>>;

#[derive(Clone)]
pub struct Session {
    pub csrf: String,
    pub authenticated: bool,
    created: Instant,
}

/// Writes that stay open without a dashboard password. Every other write needs one, so a new route is
/// protected unless it is added here on purpose.
const OPEN_WRITES: [&str; 4] = [
    "/api/login",
    "/api/registry/consent-message",
    "/api/catalog/seen",
    "/api/catalog/refresh",
];

/// Writes need a dashboard password unless they are on the short allow-list.
pub fn write_needs_password(method: &Method, path: &str) -> bool {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return false;
    }
    !OPEN_WRITES.contains(&path)
}

/// On a loopback bind only the loopback names with the bound port are accepted (DNS rebinding).
/// `bind` is the address of the open listener.
pub fn host_allowed(host: Option<&str>, bind: &str) -> bool {
    let Ok(addr) = bind.parse::<SocketAddr>() else {
        return false;
    };
    if !addr.ip().is_loopback() {
        return true;
    }
    let Some(host) = host else { return false };
    let host = host.to_ascii_lowercase();
    let port = addr.port();
    host == format!("127.0.0.1:{port}")
        || host == format!("localhost:{port}")
        || host == format!("[::1]:{port}")
        || host.parse::<SocketAddr>().is_ok_and(|h| h == addr)
}

pub fn origin_allowed(origin: Option<&str>, host: &str) -> bool {
    match origin {
        None => true,
        Some(o) => o == format!("http://{host}") || o == format!("https://{host}"),
    }
}

/// The testnet/devnet cookie (kept for the tests and callers that predate the per-network name).
#[allow(dead_code)]
pub fn cookie_header(id: &str, secure: bool) -> String {
    cookie_header_named(COOKIE, id, secure)
}

pub fn cookie_header_named(name: &str, id: &str, secure: bool) -> String {
    let mut c = format!("{name}={id}; HttpOnly; SameSite=Strict; Path=/");
    if secure {
        c.push_str("; Secure");
    }
    c
}

/// Login attempts that wait for a hash at the same time; more get 429.
pub const MAX_WAITING_LOGINS: usize = 4;
/// Password hashes that run at the same time.
pub const ARGON_SLOTS: usize = 2;

/// Login attempts per client and for all clients together. An attempt is counted when it is reserved,
/// before it waits for a hash, so parallel requests and disconnects cannot add free guesses.
pub struct LoginLimiter {
    inner: Mutex<LimiterInner>,
    /// Slots for password hashes. A permit is moved into the hashing task and ends with the hash.
    pub hash_slots: Arc<tokio::sync::Semaphore>,
}

#[derive(Default)]
struct LimiterInner {
    per_client: HashMap<IpAddr, Vec<(u64, Instant)>>,
    global: Vec<(u64, Instant)>,
    next: u64,
    waiting: usize,
}

/// Why an attempt was not reserved.
pub enum Refused {
    /// Over the failure limit: try again after this long.
    Limit(Duration),
    /// Too many logins are waiting.
    Busy,
}

/// A reserved attempt. Dropping it ends the wait but keeps the attempt counted.
pub struct Reservation<'a> {
    limiter: &'a LoginLimiter,
    ip: IpAddr,
    id: u64,
}

impl Reservation<'_> {
    /// The password was right: removes this reservation only.
    pub fn success(self) {
        let mut g = self.limiter.inner.lock().unwrap();
        if let Some(v) = g.per_client.get_mut(&self.ip) {
            v.retain(|(i, _)| *i != self.id);
            if v.is_empty() {
                g.per_client.remove(&self.ip);
            }
        }
        g.global.retain(|(i, _)| *i != self.id);
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let mut g = self.limiter.inner.lock().unwrap();
        g.waiting = g.waiting.saturating_sub(1);
    }
}

impl LoginLimiter {
    pub fn new() -> Self {
        LoginLimiter {
            inner: Mutex::new(LimiterInner::default()),
            hash_slots: Arc::new(tokio::sync::Semaphore::new(ARGON_SLOTS)),
        }
    }

    fn prune(g: &mut LimiterInner, now: Instant) {
        let fresh = |t: &(u64, Instant)| now.saturating_duration_since(t.1) < LOGIN_WINDOW;
        g.global.retain(fresh);
        g.per_client.retain(|_, v| {
            v.retain(fresh);
            !v.is_empty()
        });
    }

    fn over(g: &LimiterInner, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        let wait = |v: &Vec<(u64, Instant)>, limit: u32| -> Option<Duration> {
            let limit = limit as usize;
            if v.len() >= limit {
                // The block ends when the attempt that made it reach the limit leaves the window.
                let t = v[v.len() - limit].1;
                Some(LOGIN_WINDOW.saturating_sub(now.saturating_duration_since(t)))
            } else {
                None
            }
        };
        let a = g
            .per_client
            .get(&ip)
            .and_then(|v| wait(v, LOGIN_FAILURES_PER_CLIENT));
        let b = wait(&g.global, LOGIN_FAILURES_GLOBAL);
        match (a, b) {
            (None, None) => Ok(()),
            (x, y) => Err(x.max(y).unwrap().max(Duration::from_secs(1))),
        }
    }

    /// Checks the limits and counts the attempt against the client and in total, in one step.
    pub fn reserve(&self, ip: IpAddr, now: Instant) -> Result<Reservation<'_>, Refused> {
        let mut g = self.inner.lock().unwrap();
        Self::prune(&mut g, now);
        Self::over(&g, ip, now).map_err(Refused::Limit)?;
        if g.waiting >= MAX_WAITING_LOGINS {
            return Err(Refused::Busy);
        }
        let id = g.next;
        g.next += 1;
        g.waiting += 1;
        g.per_client.entry(ip).or_default().push((id, now));
        g.global.push((id, now));
        Ok(Reservation { limiter: self, ip, id })
    }

    /// `Err(wait)` when this client or all clients together are over the limit.
    #[cfg(test)]
    pub fn check(&self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        let mut g = self.inner.lock().unwrap();
        Self::prune(&mut g, now);
        Self::over(&g, ip, now)
    }

    #[cfg(test)]
    pub fn failed(&self, ip: IpAddr, now: Instant) {
        let mut g = self.inner.lock().unwrap();
        Self::prune(&mut g, now);
        let id = g.next;
        g.next += 1;
        g.per_client.entry(ip).or_default().push((id, now));
        g.global.push((id, now));
    }

    /// Removes the newest counted attempt of this client.
    #[cfg(test)]
    pub fn succeeded(&self, ip: IpAddr) {
        let mut g = self.inner.lock().unwrap();
        let id = g.per_client.get_mut(&ip).and_then(|v| v.pop()).map(|(i, _)| i);
        if let Some(id) = id {
            g.global.retain(|(i, _)| *i != id);
        }
        if g.per_client.get(&ip).is_some_and(|v| v.is_empty()) {
            g.per_client.remove(&ip);
        }
    }
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self::new()
    }
}

/// Authenticated and anonymous sessions live in separate pools.
pub struct Sessions {
    inner: Mutex<HashMap<String, Session>>,
}

impl Sessions {
    pub fn new() -> Self {
        Sessions {
            inner: Mutex::new(HashMap::new()),
        }
    }

    fn live(s: &Session, now: Instant) -> bool {
        now.saturating_duration_since(s.created) < SESSION_TTL
    }

    pub fn create(&self, authenticated: bool, now: Instant) -> (String, Session) {
        let id = token();
        let s = Session {
            csrf: token(),
            authenticated,
            created: now,
        };
        let mut m = self.inner.lock().unwrap();
        m.retain(|_, v| Self::live(v, now));
        let cap = if authenticated {
            MAX_AUTH_SESSIONS
        } else {
            MAX_ANON_SESSIONS
        };
        let mut pool: Vec<(&String, Instant)> = m
            .iter()
            .filter(|(_, v)| v.authenticated == authenticated)
            .map(|(k, v)| (k, v.created))
            .collect();
        if pool.len() >= cap {
            pool.sort_by_key(|(_, c)| *c);
            let evict: Vec<String> = pool[..pool.len() + 1 - cap]
                .iter()
                .map(|(k, _)| (*k).clone())
                .collect();
            for k in evict {
                m.remove(&k);
            }
        }
        m.insert(id.clone(), s.clone());
        (id, s)
    }

    pub fn get(&self, id: &str, now: Instant) -> Option<Session> {
        let mut m = self.inner.lock().unwrap();
        match m.get(id) {
            Some(s) if Self::live(s, now) => Some(s.clone()),
            Some(_) => {
                m.remove(id);
                None
            }
            None => None,
        }
    }

    #[cfg(test)]
    pub fn anonymous_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap()
            .values()
            .filter(|s| !s.authenticated)
            .count()
    }
}

impl Default for Sessions {
    fn default() -> Self {
        Self::new()
    }
}

fn token() -> String {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |x, (p, q)| x | (p ^ q)) == 0
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|p| p.trim().strip_prefix(prefix.as_str()))
        .map(String::from)
        .next()
}

fn set_cookie(name: &str, id: &str, headers: &HeaderMap) -> (header::HeaderName, HeaderValue) {
    let secure = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("https"));
    (
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie_header_named(name, id, secure)).unwrap(),
    )
}

impl AppState {
    fn cookie(&self) -> &'static str {
        cookie_name(&self.config.read().unwrap().network)
    }

    fn session(&self, headers: &HeaderMap) -> Option<(String, Session)> {
        let id = cookie_value(headers, self.cookie())?;
        let s = self.sessions.get(&id, Instant::now())?;
        Some((id, s))
    }

    /// The address of the open listener, read once at start (the saved setting only applies after a restart).
    pub fn dashboard_addr(&self) -> String {
        match self.bound_addr.get() {
            Some(a) => a.to_string(),
            None => self.config.read().unwrap().dashboard.bind.clone(),
        }
    }

    pub fn password_required(&self) -> bool {
        !self
            .config
            .read()
            .unwrap()
            .dashboard
            .password_hash
            .is_empty()
    }
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({"error": msg}))).into_response()
}

/// Writes that need a dashboard password to be set: without one they are refused (403), so that
/// nobody who reaches an unprotected dashboard can install software on the host.
/// `csr update stage` stays available on the command line.
/// Auth for `/api/*` (except session/login) and CSRF for every write.
pub async fn guard(State(s): St, req: Request, next: Next) -> Response {
    let path = req.uri().path();
    if !path.starts_with("/api/") {
        return next.run(req).await;
    }
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let bind = s.dashboard_addr();
    if !host_allowed(host.as_deref(), &bind) {
        return err(StatusCode::MISDIRECTED_REQUEST, "host not allowed");
    }
    let write = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    if write {
        let origin = req
            .headers()
            .get(header::ORIGIN)
            .map(|v| v.to_str().unwrap_or("null"));
        if !origin_allowed(origin, host.as_deref().unwrap_or("")) {
            return err(StatusCode::FORBIDDEN, "origin not allowed");
        }
    }
    let exempt = path == "/api/session" || path == "/api/login";
    let sess = s.session(req.headers());
    if !exempt && s.password_required() && !sess.as_ref().is_some_and(|(_, x)| x.authenticated) {
        return err(StatusCode::UNAUTHORIZED, "authentication required");
    }
    if write {
        let sent = req
            .headers()
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !sess.as_ref().is_some_and(|(_, x)| ct_eq(&x.csrf, sent)) {
            return err(
                StatusCode::FORBIDDEN,
                "missing or invalid session or CSRF token",
            );
        }
    }
    if write && !s.password_required() && write_needs_password(req.method(), req.uri().path()) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "password_required",
                "detail": "set a dashboard password (csr set-password) to use this action",
            })),
        )
            .into_response();
    }
    next.run(req).await
}

pub async fn session(State(s): St, headers: HeaderMap) -> Response {
    let (existing, fresh) = match s.session(&headers) {
        Some(x) => (x, false),
        None => (s.sessions.create(false, Instant::now()), true),
    };
    let (id, sess) = existing;
    let body = Json(json!({
        "csrf_token": sess.csrf,
        "authenticated": sess.authenticated || !s.password_required(),
        "password_required": s.password_required(),
    }));
    if fresh {
        ([set_cookie(s.cookie(), &id, &headers)], body).into_response()
    } else {
        body.into_response()
    }
}

/// Runs `work` on a blocking thread while holding one hash slot. The permit moves into the thread, so
/// the slot is free only when the work ends, also when the caller is dropped meanwhile.
async fn run_in_slot<F>(slots: Arc<tokio::sync::Semaphore>, work: F) -> bool
where
    F: FnOnce() -> bool + Send + 'static,
{
    let Ok(permit) = slots.acquire_owned().await else {
        return false;
    };
    tokio::task::spawn_blocking(move || {
        let r = work();
        drop(permit);
        r
    })
    .await
    .unwrap_or(false)
}

pub async fn login(
    State(s): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let ip = addr.ip();
    let hash = s.config.read().unwrap().dashboard.password_hash.clone();
    if hash.is_empty() {
        return err(StatusCode::BAD_REQUEST, "no password is set");
    }
    // The attempt is counted now, before any waiting; a disconnect does not give it back.
    let reservation = match s.login_limiter.reserve(ip, Instant::now()) {
        Ok(r) => r,
        Err(refused) => {
            let secs = match refused {
                Refused::Limit(wait) => wait.as_secs().max(1),
                Refused::Busy => 1,
            };
            let mut r = err(StatusCode::TOO_MANY_REQUESTS, "too many failed logins, try later");
            r.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from(secs));
            return r;
        }
    };
    let pw = body
        .get("password")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let ok = run_in_slot(s.login_limiter.hash_slots.clone(), move || {
        let mut pw = pw;
        let r = crate::password::verify(&pw, &hash);
        zeroize::Zeroize::zeroize(&mut pw);
        r
    })
    .await;
    if !ok {
        tokio::time::sleep(Duration::from_millis(500)).await;
        tracing::warn!("dashboard login failed from {ip}");
        return err(StatusCode::UNAUTHORIZED, "wrong password");
    }
    reservation.success();
    // New session id and CSRF token on privilege change.
    let (id, sess) = s.sessions.create(true, Instant::now());
    tracing::info!("dashboard login ok");
    ([set_cookie(s.cookie(), &id, &headers)], Json(json!({"csrf_token": sess.csrf}))).into_response()
}

#[cfg(test)]
#[path = "../../../acceptance/aiworker-csr-dashboard-security/dashboard_security_tests.rs"]
mod aiworker_dashboard_security_tests;
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_name_per_network() {
        assert_eq!(cookie_name("mainnet"), "csr_session_mainnet");
        assert_eq!(cookie_name("testnet"), "csr_session");
        assert_eq!(cookie_name("devnet"), "csr_session");
        assert!(cookie_header_named("csr_session_mainnet", "abc", false).starts_with("csr_session_mainnet=abc;"));
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_static("csr_session=t; csr_session_mainnet=m"));
        assert_eq!(cookie_value(&h, "csr_session").as_deref(), Some("t"));
        assert_eq!(cookie_value(&h, "csr_session_mainnet").as_deref(), Some("m"));
    }

    use super::super::test_support::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn audit_p3_1_every_write_needs_password_by_default() {
        // Every route of the router, found in its source, with every write method.
        let src = include_str!("routes.rs");
        let src = &src[..src.find("async fn status(").unwrap()];
        let mut paths = Vec::new();
        let mut rest = src;
        while let Some(i) = rest.find(".route(") {
            rest = &rest[i + 7..];
            let a = rest.find('"').unwrap() + 1;
            let b = a + rest[a..].find('"').unwrap();
            paths.push(rest[a..b].replace(['{', '}'], "").replace("hash", "0xab").replace("verb", "approve"));
            rest = &rest[b..];
        }
        paths.retain(|p| p.starts_with("/api/"));
        assert!(paths.len() > 20, "{paths:?}");
        let tmp = crate::test_tmp();
        let (_s, bind) = serve(tmp.path(), "127.0.0.1", |_| {}).unwrap();
        let (h, base) = (client(), format!("http://{bind}"));
        let (cookie, s) = get_session(&h, &base, "").await;
        let csrf = s["csrf_token"].as_str().unwrap().to_string();
        let mut checked = 0;
        for path in &paths {
            for m in [reqwest::Method::POST, reqwest::Method::PUT, reqwest::Method::DELETE, reqwest::Method::PATCH] {
                if OPEN_WRITES.contains(&path.as_str()) {
                    assert!(!write_needs_password(&Method::from_bytes(m.as_str().as_bytes()).unwrap(), path));
                    continue;
                }
                let r = h
                    .request(m.clone(), format!("{base}{path}"))
                    .header("cookie", &cookie)
                    .header("x-csrf-token", &csrf)
                    .json(&json!({"approve": true}))
                    .send()
                    .await
                    .unwrap();
                let st = r.status().as_u16();
                let v: Value = r.json().await.unwrap_or_default();
                assert_eq!((st, &v["error"]), (403, &json!("password_required")), "{m} {path}");
                checked += 1;
            }
        }
        assert!(checked >= 60, "{checked}");
        // The open writes are exactly the short list.
        assert_eq!(OPEN_WRITES.len(), 4);
        for p in OPEN_WRITES {
            assert!(paths.iter().any(|x| x == p), "{p} is a route");
        }
        assert!(write_needs_password(&Method::POST, "/api/catalog/0xab/add"));
        assert!(write_needs_password(&Method::POST, "/api/anything/new"));
    }

    #[tokio::test]
    async fn audit_p3_2_parallel_logins_limited() {
        let tmp = crate::test_tmp();
        let (_s, bind) = serve(tmp.path(), "127.0.0.1", |c| {
            c.dashboard.password_hash = crate::password::hash("guess-299").unwrap()
        })
        .unwrap();
        let (h, base) = (client(), format!("http://{bind}"));
        let (cookie, s) = get_session(&h, &base, "").await;
        let csrf = s["csrf_token"].as_str().unwrap().to_string();
        let mut set = tokio::task::JoinSet::new();
        for i in 0..300 {
            let (h, base, cookie, csrf) = (h.clone(), base.clone(), cookie.clone(), csrf.clone());
            set.spawn(async move { login_in(&h, &base, &cookie, &csrf, &format!("guess-{i}")).await.0 });
        }
        let mut n = std::collections::BTreeMap::new();
        while let Some(r) = set.join_next().await {
            *n.entry(r.unwrap()).or_insert(0u32) += 1;
        }
        let checked = n.get(&401).unwrap_or(&0) + n.get(&200).unwrap_or(&0);
        assert!(checked <= 5, "at most 5 guesses are checked, got {n:?}");
        assert!(n.get(&429).copied().unwrap_or(0) >= 295, "{n:?}");
        // Later guesses do not add checks beyond the limit (a right guess gives its own attempt back).
        let mut total = checked;
        for _ in 0..8 {
            if matches!(do_login(&h, &base, "one-more").await.0, 401 | 200) {
                total += 1;
            }
        }
        assert!(total <= 5 + n.get(&200).copied().unwrap_or(0), "{total} checks, {n:?}");
    }

    #[test]
    fn login_limiter_reserves_before_waiting() {
        let l = LoginLimiter::new();
        let ip = IpAddr::from([10, 0, 0, 7]);
        let t = Instant::now();
        let held: Vec<_> = (0..MAX_WAITING_LOGINS).map(|_| l.reserve(ip, t).ok().unwrap()).collect();
        assert!(matches!(l.reserve(ip, t), Err(Refused::Busy)), "too many waiting");
        // A disconnect ends the wait but not the attempt.
        drop(held);
        let last = l.reserve(ip, t).ok().unwrap();
        assert!(matches!(l.reserve(ip, t), Err(Refused::Limit(_))), "5 attempts are counted");
        // A correct password removes only its own reservation.
        last.success();
        let again = l.reserve(ip, t).ok().unwrap();
        assert!(matches!(l.reserve(ip, t), Err(Refused::Limit(_))));
        drop(again);
        assert!(l.reserve(IpAddr::from([10, 0, 0, 8]), t).is_ok(), "other clients are not blocked");
    }

    #[tokio::test]
    async fn audit_p3_3_aborted_login_keeps_slot() {
        let slots = Arc::new(tokio::sync::Semaphore::new(ARGON_SLOTS));
        let (running, peak, done) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let mut tasks = Vec::new();
        for _ in 0..60 {
            let (running, peak, done) = (running.clone(), peak.clone(), done.clone());
            tasks.push(tokio::spawn(run_in_slot(slots.clone(), move || {
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(30));
                running.fetch_sub(1, Ordering::SeqCst);
                done.fetch_add(1, Ordering::SeqCst);
                false
            })));
            // The clients go away while their hashes run or wait.
            tokio::time::sleep(Duration::from_millis(2)).await;
            tasks.pop().unwrap().abort();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        while running.load(Ordering::SeqCst) > 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(done.load(Ordering::SeqCst) >= 2, "some hashes ran");
        assert!(peak.load(Ordering::SeqCst) <= ARGON_SLOTS, "never more than {ARGON_SLOTS} hashes at once");
        assert_eq!(slots.available_permits(), ARGON_SLOTS, "no slot is lost");
        assert!(include_str!("auth.rs").contains("acquire_owned"));
    }

    #[test]
    fn audit_p3_5_host_check_all_loopback_forms() {
        for (bind, ok, bad) in [
            ("127.0.0.1:8130", vec!["127.0.0.1:8130", "localhost:8130", "[::1]:8130", "LOCALHOST:8130"], vec!["evil.example:8130", "localhost:1", "127.0.0.2:8130"]),
            ("127.0.0.2:8130", vec!["127.0.0.2:8130", "127.0.0.1:8130", "localhost:8130", "[::1]:8130"], vec!["evil.example:8130", "127.0.0.3:8130", "localhost:9"]),
            ("[::1]:8130", vec!["[::1]:8130", "[0:0:0:0:0:0:0:1]:8130", "127.0.0.1:8130", "localhost:8130"], vec!["evil.example:8130", "[::2]:8130"]),
            ("[0:0:0:0:0:0:0:1]:8130", vec!["[::1]:8130", "localhost:8130"], vec!["evil.example:8130"]),
        ] {
            for h in ok {
                assert!(host_allowed(Some(h), bind), "{h} on {bind}");
            }
            for h in bad {
                assert!(!host_allowed(Some(h), bind), "{h} on {bind}");
            }
            assert!(!host_allowed(None, bind));
        }
        assert!(host_allowed(Some("node.lan:8130"), "0.0.0.0:8130"));
    }

    #[tokio::test]
    async fn audit_p3_5_host_check_uses_the_open_listener() {
        let h = client();
        for ip in ["127.0.0.1", "127.0.0.2", "[0:0:0:0:0:0:0:1]"] {
            let tmp = crate::test_tmp();
            let Some((_s, bind)) = serve(tmp.path(), ip, |_| {}) else { continue };
            let port = bind.rsplit_once(':').unwrap().1;
            let evil = format!("evil.example:{port}");
            let url = format!("http://{bind}");
            let r = h.get(format!("{url}/api/session")).header("host", &evil).send().await.unwrap();
            assert_eq!(r.status(), 421, "{bind} read");
            let r = h
                .post(format!("{url}/api/catalog/seen"))
                .header("host", &evil)
                .header("origin", format!("http://{evil}"))
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 421, "{bind} write");
            let r = h.get(format!("{url}/api/session")).send().await.unwrap();
            assert_eq!(r.status(), 200, "{bind} own address");
            let r = h.get(format!("{url}/api/session")).header("host", format!("localhost:{port}")).send().await.unwrap();
            assert_eq!(r.status(), 200, "{bind} localhost");
        }
        // A saved bind does not change the check before a restart.
        let tmp = crate::test_tmp();
        let (_s, bind) = serve(tmp.path(), "127.0.0.1", |c| {
            c.dashboard.password_hash = crate::password::hash("secret").unwrap()
        })
        .unwrap();
        let base = format!("http://{bind}");
        let (_, cookie, csrf) = do_login(&h, &base, "secret").await;
        let r = h
            .put(format!("{base}/api/settings"))
            .header("cookie", &cookie)
            .header("x-csrf-token", &csrf)
            .json(&json!({"dashboard": {"bind": "127.0.0.1:1"}}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(h.get(format!("{base}/api/session")).send().await.unwrap().status(), 200);
    }

    #[test]
    fn update_writes_need_a_password() {
        assert!(write_needs_password(&Method::POST, "/api/update/install"));
        assert!(!write_needs_password(&Method::GET, "/api/update"));
        assert!(write_needs_password(&Method::POST, "/api/wallet/send"));
    }
}
