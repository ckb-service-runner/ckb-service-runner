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
/// A session that sends no request for this long ends.
pub const SESSION_IDLE: Duration = Duration::from_secs(30 * 60);
/// First wait after the failure limit of a client is reached; every further failure doubles it (up to `LOGIN_WINDOW`).
pub const LOGIN_BASE_DELAY: Duration = Duration::from_secs(15);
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
    seen: Instant,
}

/// Writes that stay open without a dashboard password. Every other write needs one, so a new route is
/// protected unless it is added here on purpose.
const OPEN_WRITES: [&str; 5] = [
    "/api/login",
    "/api/logout",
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
    /// Modification time of the unlock file when the limiter was last reset by it.
    unlock_stamp: Mutex<Option<std::time::SystemTime>>,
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

/// The key a client is counted under: an IPv6 address is grouped by its /64 network, an IPv4 address inside an
/// IPv6 one counts as that IPv4 address.
pub fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let mut o = v6.octets();
                o[8..].fill(0);
                IpAddr::V6(o.into())
            }
        },
    }
}

/// The address of the client: the connecting address, or, when that is a trusted proxy, the last address in
/// `X-Forwarded-For` that is not a trusted proxy itself.
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[String]) -> IpAddr {
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|t| t.parse::<IpAddr>().is_ok_and(|t| client_key(t) == client_key(*ip)));
    if !is_trusted(&peer) {
        return peer;
    }
    let mut found = peer;
    let all = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect::<Vec<_>>()
        .join(",");
    for part in all.rsplit(',') {
        match part.trim().parse::<IpAddr>() {
            Ok(ip) if is_trusted(&ip) => found = ip,
            Ok(ip) => return ip,
            Err(_) => return found,
        }
    }
    found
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
            unlock_stamp: Mutex::new(None),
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

    /// Wait before this client may try again: nothing below `LOGIN_FAILURES_PER_CLIENT` attempts in the window;
    /// then `LOGIN_BASE_DELAY` after the newest attempt, doubled for every attempt beyond the limit.
    pub fn client_delay(attempts: usize, newest: Instant, now: Instant) -> Option<Duration> {
        let limit = LOGIN_FAILURES_PER_CLIENT as usize;
        if attempts < limit {
            return None;
        }
        let shift = (attempts - limit).min(16) as u32;
        let delay = LOGIN_BASE_DELAY
            .checked_mul(1u32 << shift)
            .unwrap_or(LOGIN_WINDOW)
            .min(LOGIN_WINDOW);
        let rest = delay.saturating_sub(now.saturating_duration_since(newest));
        (!rest.is_zero()).then_some(rest)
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
            .and_then(|v| v.last().and_then(|(_, t)| Self::client_delay(v.len(), *t, now)));
        let b = wait(&g.global, LOGIN_FAILURES_GLOBAL);
        match (a, b) {
            (None, None) => Ok(()),
            (x, y) => Err(x.max(y).unwrap().max(Duration::from_secs(1))),
        }
    }

    /// Forgets every counted attempt (`csr dashboard unlock`).
    pub fn reset(&self) {
        let mut g = self.inner.lock().unwrap();
        g.per_client.clear();
        g.global.clear();
    }

    /// Resets the limiter when the unlock file is newer than the last time it was seen.
    pub fn check_unlock(&self, path: &std::path::Path) {
        let Ok(t) = std::fs::metadata(path).and_then(|m| m.modified()) else {
            return;
        };
        let mut stamp = self.unlock_stamp.lock().unwrap();
        if *stamp != Some(t) {
            *stamp = Some(t);
            self.reset();
        }
    }

    /// Checks the limits and counts the attempt against the client and in total, in one step.
    pub fn reserve(&self, ip: IpAddr, now: Instant) -> Result<Reservation<'_>, Refused> {
        let ip = client_key(ip);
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
        let ip = client_key(ip);
        let mut g = self.inner.lock().unwrap();
        Self::prune(&mut g, now);
        Self::over(&g, ip, now)
    }

    #[cfg(test)]
    pub fn failed(&self, ip: IpAddr, now: Instant) {
        let ip = client_key(ip);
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
        let ip = client_key(ip);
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
    /// Modification time and size of the config file when the password hash was last compared.
    pw_stamp: Mutex<Option<(std::time::SystemTime, u64)>>,
}

impl Sessions {
    pub fn new() -> Self {
        Sessions {
            inner: Mutex::new(HashMap::new()),
            pw_stamp: Mutex::new(None),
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
            seen: now,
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

    /// The session if it is neither too old nor idle, and counts this as a request that keeps it alive.
    pub fn touch(&self, id: &str, now: Instant) -> Option<Session> {
        let mut m = self.inner.lock().unwrap();
        match m.get_mut(id) {
            Some(s) if Self::live(s, now) && now.saturating_duration_since(s.seen) < SESSION_IDLE => {
                s.seen = now;
                Some(s.clone())
            }
            Some(_) => {
                m.remove(id);
                None
            }
            None => None,
        }
    }

    /// Whether the session is still valid, without counting as activity (the event stream uses this).
    pub fn valid(&self, id: &str, now: Instant) -> bool {
        let m = self.inner.lock().unwrap();
        m.get(id).is_some_and(|s| {
            Self::live(s, now) && now.saturating_duration_since(s.seen) < SESSION_IDLE
        })
    }

    pub fn remove(&self, id: &str) {
        self.inner.lock().unwrap().remove(id);
    }

    /// Ends every session.
    pub fn clear(&self) {
        self.inner.lock().unwrap().clear();
    }

    #[cfg(test)]
    pub fn total(&self) -> usize {
        self.inner.lock().unwrap().len()
    }

    #[cfg_attr(not(test), allow(dead_code))]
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

pub fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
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

/// What a request must show to be accepted as coming from the dashboard page and not from another site:
/// an `Origin` that names this host, or the custom header the page always sends (a cross-site page cannot add it
/// without a CORS preflight, which this server never answers).
pub const PAGE_HEADER: &str = "x-csr-request";

fn from_page(headers: &HeaderMap, host: &str) -> bool {
    let origin = headers.get(header::ORIGIN).map(|v| v.to_str().unwrap_or("null"));
    origin.is_some_and(|o| origin_allowed(Some(o), host)) || headers.contains_key(PAGE_HEADER)
}

impl AppState {
    fn cookie(&self) -> &'static str {
        cookie_name(&self.config.read().unwrap().network)
    }

    fn session_id(&self, headers: &HeaderMap) -> Option<String> {
        cookie_value(headers, self.cookie())
    }

    /// The session of the request; it counts as activity (idle timeout).
    fn session(&self, headers: &HeaderMap) -> Option<(String, Session)> {
        let id = self.session_id(headers)?;
        let s = self.sessions.touch(&id, Instant::now())?;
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

    /// Takes a saved config as the running one. When the password hash is not the one in use, all sessions end.
    ///
    /// The node URL, the network and the dashboard address stay as they were at the start: the running
    /// node client and the open listener do not change until a restart.
    pub fn adopt_config(&self, mut new: crate::config::Config) {
        let mut cur = self.config.write().unwrap();
        new.node.rpc_url = cur.node.rpc_url.clone();
        new.network = cur.network.clone();
        new.dashboard.bind = cur.dashboard.bind.clone();
        let changed = cur.dashboard.password_hash != new.dashboard.password_hash;
        *cur = new;
        drop(cur);
        if changed {
            self.sessions.clear();
            tracing::info!("the dashboard password changed: all sessions ended");
        }
    }

    /// Reads the config file again and, if another process changed the password hash, uses it and ends all
    /// sessions. With `force` the file is read every time; otherwise only when its time or size changed.
    pub fn reload_password(&self, force: bool) {
        let meta = std::fs::metadata(&self.config_path).ok();
        let stamp = meta.as_ref().and_then(|m| m.modified().ok().map(|t| (t, m.len())));
        if stamp.is_none() {
            return;
        }
        if !force {
            let mut last = self.sessions.pw_stamp.lock().unwrap();
            if *last == stamp {
                return;
            }
            *last = stamp;
        } else {
            *self.sessions.pw_stamp.lock().unwrap() = stamp;
        }
        let Ok(file) = crate::config::Config::load_unvalidated(&self.config_path) else {
            return;
        };
        let changed = self.config.read().unwrap().dashboard.password_hash != file.dashboard.password_hash;
        if changed {
            self.config.write().unwrap().dashboard.password_hash = file.dashboard.password_hash;
            self.sessions.clear();
            tracing::info!("the dashboard password changed: all sessions ended");
        }
    }

    fn unlock_path(&self) -> std::path::PathBuf {
        unlock_path(&self.config_path)
    }
}

/// The file `csr dashboard unlock` writes; the server resets its login limits when it changes.
pub fn unlock_path(config_path: &std::path::Path) -> std::path::PathBuf {
    let name = config_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    config_path.with_file_name(format!("{name}.unlock"))
}

fn err(code: StatusCode, msg: &str) -> Response {
    (code, Json(json!({"error": msg}))).into_response()
}

/// Auth for `/api/*` (except session/login) and CSRF for every request.
///
/// With a password set, every `/api/*` request except `/api/session` and `/api/login` needs the session cookie
/// **and** the CSRF token of that session in `X-CSRF-Token`, reads included. The token is only given in the
/// login answer, so a stolen cookie alone is not enough.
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
    if req
        .headers()
        .get("sec-fetch-site")
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"cross-site"))
    {
        return err(StatusCode::FORBIDDEN, "cross-site requests are not accepted");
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
    s.reload_password(false);
    let exempt = path == "/api/session" || path == "/api/login";
    if path == "/api/login" && !from_page(req.headers(), host.as_deref().unwrap_or("")) {
        return err(StatusCode::FORBIDDEN, "request must come from the dashboard page");
    }
    let required = s.password_required();
    if !exempt && required {
        let sess = s.session(req.headers());
        let sent = req
            .headers()
            .get("x-csrf-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        match sess {
            Some((_, x)) if x.authenticated && ct_eq(&x.csrf, sent) => {}
            Some((_, x)) if x.authenticated => {
                return err(StatusCode::FORBIDDEN, "missing or invalid session or CSRF token");
            }
            _ => return err(StatusCode::UNAUTHORIZED, "authentication required"),
        }
    }
    if write && !required && write_needs_password(req.method(), path) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({
                "error": "password_required",
                "detail": "set a dashboard password (csr set-password) to use this action",
            })),
        )
            .into_response();
    }
    if write && !required && !exempt && !from_page(req.headers(), host.as_deref().unwrap_or("")) {
        return err(StatusCode::FORBIDDEN, "request must come from the dashboard page");
    }
    next.run(req).await
}

/// The state of the session. It gives no token and creates nothing.
pub async fn session(State(s): St, headers: HeaderMap) -> Response {
    s.reload_password(false);
    let required = s.password_required();
    let authenticated = !required
        || s.session_id(&headers)
            .is_some_and(|id| s.sessions.valid(&id, Instant::now()));
    Json(json!({
        "authenticated": authenticated,
        "password_required": required,
    }))
    .into_response()
}

#[derive(serde::Deserialize)]
pub struct LogoutBody {
    #[serde(default)]
    all: bool,
}

/// `POST /api/logout`: ends this session, or every session with `{"all": true}`.
pub async fn logout(State(s): St, headers: HeaderMap, body: Option<Json<LogoutBody>>) -> Response {
    let all = body.as_ref().is_some_and(|b| b.all);
    if all {
        s.sessions.clear();
    } else if let Some(id) = s.session_id(&headers) {
        s.sessions.remove(&id);
    }
    let name = s.cookie();
    let gone = format!("{name}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
    (
        [(header::SET_COOKIE, HeaderValue::from_str(&gone).unwrap())],
        Json(json!({"ok": true})),
    )
        .into_response()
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

/// Checks a password with the login limits (the same counters as the login). `Err` is the answer to send.
pub async fn check_password(
    s: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
    password: &str,
) -> Result<(), Response> {
    s.reload_password(true);
    s.login_limiter.check_unlock(&s.unlock_path());
    let (hash, trusted) = {
        let c = s.config.read().unwrap();
        (c.dashboard.password_hash.clone(), c.dashboard.trusted_proxies.clone())
    };
    if hash.is_empty() {
        return Err(err(StatusCode::BAD_REQUEST, "no password is set"));
    }
    let ip = client_ip(peer.ip(), headers, &trusted);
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
            return Err(r);
        }
    };
    let pw = password.to_string();
    let ok = run_in_slot(s.login_limiter.hash_slots.clone(), move || {
        let mut pw = pw;
        let r = crate::password::verify(&pw, &hash);
        zeroize::Zeroize::zeroize(&mut pw);
        r
    })
    .await;
    if !ok {
        tokio::time::sleep(Duration::from_millis(500)).await;
        tracing::warn!("dashboard password check failed from {ip}");
        return Err(err(StatusCode::UNAUTHORIZED, "wrong password"));
    }
    reservation.success();
    Ok(())
}

/// The longest body of a login or logout request (the routes set it, before anything is parsed).
pub const LOGIN_BODY_LIMIT: usize = 4 * 1024;

/// The login body. Only `password` is read; other fields are skipped without being stored, so the body
/// never becomes a tree in memory.
#[derive(serde::Deserialize)]
pub struct LoginBody {
    #[serde(default)]
    password: String,
}

pub async fn login(
    State(s): St,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> Response {
    let pw = body.password.as_str();
    if let Err(r) = check_password(&s, addr, &headers, pw).await {
        return r;
    }
    // A new session id and CSRF token for every login; an older session of this browser ends.
    if let Some(old) = s.session_id(&headers) {
        s.sessions.remove(&old);
    }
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
        let (cookie, _) = get_session(&h, &base, "").await;
        let csrf = "none".to_string();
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
                    .header("x-csr-request", "1")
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
        assert_eq!(OPEN_WRITES.len(), 5);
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
        let (cookie, csrf) = (String::new(), String::new());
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
    }

    #[tokio::test]
    async fn audit_p3_3_aborted_http_logins_run_two_hashes() {
        use crate::password::gauge;
        use tokio::io::AsyncWriteExt;
        let tmp = crate::test_tmp();
        let hash = crate::password::hash("right").unwrap();
        let stored = hash.clone();
        // Each login comes from its own client address, so that only the hash slots limit the hashes.
        let (_s, bind) = serve(tmp.path(), "127.0.0.1", |c| {
            c.dashboard.password_hash = stored;
            c.dashboard.trusted_proxies = vec!["127.0.0.1".into()];
        })
        .unwrap();
        let body = r#"{"password":"wrong"}"#;
        for i in 1..=40 {
            let mut c = tokio::net::TcpStream::connect(&bind).await.unwrap();
            let req = format!(
                "POST /api/login HTTP/1.1\r\nHost: {bind}\r\nX-Forwarded-For: 198.51.100.{i}\r\nX-CSR-Request: 1\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            c.write_all(req.as_bytes()).await.unwrap();
            // The client goes away while its hash runs or waits for a slot.
            tokio::time::sleep(Duration::from_millis(15)).await;
            drop(c);
        }
        let end = Instant::now() + Duration::from_secs(60);
        while gauge::of(&hash).running > 0 {
            assert!(Instant::now() < end, "the hashes end");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let n = gauge::of(&hash);
        assert!(n.started >= ARGON_SLOTS, "the logins reach the hash: {n:?}");
        assert!(n.peak <= ARGON_SLOTS, "never more than {ARGON_SLOTS} hashes at once: {n:?}");
        // No slot is lost.
        assert_eq!(do_login(&client(), &format!("http://{bind}"), "right").await.0, 200);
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

    const SWEEP: &str = "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqvfcp906t0dguj7j9gzpjm40gsdx5l3p9qutm6yg";

    fn with_pw(pw: &'static str) -> impl FnOnce(&mut crate::config::Config) {
        move |c| c.dashboard.password_hash = crate::password::hash(pw).unwrap()
    }

    #[tokio::test]
    async fn audit_p2_2_password_change_reaches_running_server() {
        let tmp = crate::test_tmp();
        let (state, bind) = serve(tmp.path(), "127.0.0.1", with_pw("old-password")).unwrap();
        let (h, base) = (client(), format!("http://{bind}"));
        let (st, cookie, csrf) = do_login(&h, &base, "old-password").await;
        assert_eq!(st, 200);
        let read = |c: &str, t: &str| authed(h.get(format!("{base}/api/settings")), c, t).send();
        assert_eq!(read(&cookie, &csrf).await.unwrap().status(), 200);

        // What `csr set-password` does, in its own process: a new hash in the file.
        crate::password::store_hash(&state.config_path, &crate::password::hash("new-password").unwrap()).unwrap();

        // The running server notices, ends all sessions and uses the new password.
        let r = read(&cookie, &csrf).await.unwrap();
        assert_eq!(r.status(), 401, "the session from before the change is over");
        assert_eq!(do_login(&h, &base, "old-password").await.0, 401);
        let (st, c2, t2) = do_login(&h, &base, "new-password").await;
        assert_eq!(st, 200);
        assert_eq!(read(&c2, &t2).await.unwrap().status(), 200);
        // The watcher path (no request needed) does the same.
        crate::password::store_hash(&state.config_path, &crate::password::hash("third").unwrap()).unwrap();
        state.reload_password(true);
        assert_eq!(state.sessions.total(), 0, "all sessions ended");
        assert_eq!(do_login(&h, &base, "third").await.0, 200);
    }

    #[tokio::test]
    async fn audit_p2_2_settings_save_keeps_new_hash() {
        let tmp = crate::test_tmp();
        let (state, bind) = serve(tmp.path(), "127.0.0.1", with_pw("old-password")).unwrap();
        let (h, base) = (client(), format!("http://{bind}"));
        let (_, cookie, csrf) = do_login(&h, &base, "old-password").await;
        // The file gets a new hash while the server still holds the old one in memory.
        let new_hash = crate::password::hash("new-password").unwrap();
        crate::password::store_hash(&state.config_path, &new_hash).unwrap();
        // A save from the dashboard reads the file again and changes only the requested field.
        let r = crate::config::Config::update_file(&state.config_path, |c| {
            c.logging.level = "debug".into();
            Ok(())
        })
        .unwrap();
        assert_eq!(r.dashboard.password_hash, new_hash);
        state.adopt_config(r);
        assert_eq!(state.sessions.total(), 0, "a changed hash ends the sessions");
        // The dashboard itself: save a setting with a session that was made after the change.
        let (st, cookie2, csrf2) = do_login(&h, &base, "new-password").await;
        assert_eq!(st, 200);
        let r = authed(h.put(format!("{base}/api/settings")), &cookie2, &csrf2)
            .json(&json!({"logging": {"level": "warn"}}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let disk = crate::config::Config::load(&state.config_path).unwrap();
        assert_eq!(disk.logging.level, "warn");
        assert!(crate::password::verify("new-password", &disk.dashboard.password_hash));
        assert!(!crate::password::verify("old-password", &disk.dashboard.password_hash));
        // The old session is gone, so it cannot save anything.
        let r = authed(h.put(format!("{base}/api/settings")), &cookie, &csrf)
            .json(&json!({"logging": {"level": "debug"}}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 401);
        // Two writers at once never lose a change: the lock covers read, change and save.
        let path = state.config_path.clone();
        let mut hs = Vec::new();
        for i in 0..8 {
            let path = path.clone();
            hs.push(std::thread::spawn(move || {
                crate::config::Config::update_file(&path, |c| {
                    c.runtime.allowed_services.push(format!("0x{i:064x}"));
                    Ok(())
                })
                .unwrap()
            }));
        }
        for t in hs {
            t.join().unwrap();
        }
        let disk = crate::config::Config::load(&path).unwrap();
        assert_eq!(disk.runtime.allowed_services.len(), 8);
        assert!(crate::password::verify("new-password", &disk.dashboard.password_hash));
    }

    #[tokio::test]
    async fn audit_p3_4_send_needs_password_again() {
        let tmp = crate::test_tmp();
        let (state, bind) = serve(tmp.path(), "127.0.0.1", with_pw("secret")).unwrap();
        let (h, base) = (client(), format!("http://{bind}"));
        let (_, cookie, csrf) = do_login(&h, &base, "secret").await;
        let post = |path: &str, body: Value| authed(h.post(format!("{base}{path}")), &cookie, &csrf).json(&body).send();
        // Without the password, or with a wrong one, nothing is sent.
        for body in [json!({"to": "x", "ckb": "1"}), json!({"to": "x", "ckb": "1", "password": "wrong"})] {
            assert_eq!(post("/api/wallet/send", body).await.unwrap().status(), 401);
        }
        assert_eq!(post("/api/update/install", json!({})).await.unwrap().status(), 401);
        let put = |body: Value| authed(h.put(format!("{base}/api/settings")), &cookie, &csrf).json(&body).send();
        let r = put(json!({"payout": {"sweep_address": SWEEP}})).await.unwrap();
        assert_eq!(r.status(), 401, "a new sweep address needs the password");
        assert_eq!(state.config.read().unwrap().payout.sweep_address, "");
        // Other settings do not.
        assert_eq!(put(json!({"logging": {"level": "debug"}})).await.unwrap().status(), 200);
        // With the password the request goes on (it fails later: this test has no node).
        let r = post("/api/wallet/send", json!({"to": "x", "ckb": "1", "password": "secret"})).await.unwrap();
        assert!(!matches!(r.status().as_u16(), 401 | 403 | 429), "{}", r.status());
        let r = put(json!({"payout": {"sweep_address": SWEEP}, "password": "secret"})).await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(state.config.read().unwrap().payout.sweep_address, SWEEP);
        // The password is not stored as a setting.
        assert!(!std::fs::read_to_string(&state.config_path).unwrap().contains("password = "));
        // The checks share the login limits: wrong passwords run into them.
        for _ in 0..6 {
            post("/api/wallet/send", json!({"to": "x", "ckb": "1", "password": "wrong"})).await.unwrap();
        }
        let r = post("/api/wallet/send", json!({"to": "x", "ckb": "1", "password": "secret"})).await.unwrap();
        assert_eq!(r.status(), 429);
    }

    #[tokio::test]
    async fn audit_p3_4_cookie_alone_not_enough() {
        let tmp = crate::test_tmp();
        let (state, bind) = serve(tmp.path(), "127.0.0.1", with_pw("secret")).unwrap();
        let (h, base) = (client(), format!("http://{bind}"));
        let (st, operator_cookie, _csrf) = do_login(&h, &base, "secret").await;
        assert_eq!(st, 200);
        // The attacker has only the cookie value and never saw the token.
        let (_, s) = get_session(&h, &base, &operator_cookie).await;
        assert!(s.get("csrf_token").is_none(), "the session answer gives no token: {s}");
        assert_eq!(s["authenticated"], true, "it only tells the state");
        let r = h
            .put(format!("{base}/api/settings"))
            .header("cookie", &operator_cookie)
            .header("x-csr-request", "1")
            .json(&json!({"registry": {"auto_renew": false}}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403);
        assert!(state.config.read().unwrap().registry.auto_renew);
        for guess in ["", "0", &"a".repeat(64)] {
            let r = authed(h.post(format!("{base}/api/wallet/send")), &operator_cookie, guess)
                .json(&json!({}))
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 403, "token {guess:?}");
        }
        // Reads need the token as well.
        let r = h.get(format!("{base}/api/settings")).header("cookie", &operator_cookie).send().await.unwrap();
        assert_eq!(r.status(), 403);
        // A new tab (no token) has to log in: the state says authenticated only for the cookie, and the login
        // gives a new token that the old one does not match.
        let (_, _, t2) = do_login(&h, &base, "secret").await;
        assert!(!t2.is_empty());
    }

    #[tokio::test]
    async fn audit_p3_6_session_endpoint_stores_nothing() {
        let tmp = crate::test_tmp();
        let (state, bind) = serve(tmp.path(), "127.0.0.1", with_pw("secret")).unwrap();
        let (h, base) = (client(), format!("http://{bind}"));
        let (op_cookie, op_csrf) = {
            let (_, c, t) = do_login(&h, &base, "secret").await;
            (c, t)
        };
        assert_eq!(state.sessions.total(), 1);
        for _ in 0..250 {
            let r = h.get(format!("{base}/api/session")).send().await.unwrap();
            assert!(!r.headers().contains_key("set-cookie"));
            let v: Value = r.json().await.unwrap();
            assert_eq!((v["authenticated"].clone(), v["password_required"].clone()), (json!(false), json!(true)));
        }
        assert_eq!(state.sessions.total(), 1, "no session was stored");
        assert_eq!(state.sessions.anonymous_count(), 0);
        // The login needs no session first, and the logged-in session was not pushed out.
        assert_eq!(do_login(&h, &base, "secret").await.0, 200);
        assert_eq!(authed(h.get(format!("{base}/api/settings")), &op_cookie, &op_csrf).send().await.unwrap().status(), 200);
        // A login needs the page's header or a matching Origin, and a JSON body.
        let r = h.post(format!("{base}/api/login")).json(&json!({"password": "secret"})).send().await.unwrap();
        assert_eq!(r.status(), 403);
        let r = h
            .post(format!("{base}/api/login"))
            .header("origin", format!("http://{bind}"))
            .json(&json!({"password": "secret"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        let r = h
            .post(format!("{base}/api/login"))
            .header("x-csr-request", "1")
            .header("content-type", "text/plain")
            .body(r#"{"password":"secret"}"#)
            .send()
            .await
            .unwrap();
        assert!(r.status().is_client_error());
    }

    #[test]
    fn audit_p3_6_lockout_uses_growing_delay() {
        let l = LoginLimiter::new();
        let ip = IpAddr::from([10, 0, 0, 7]);
        let t0 = Instant::now();
        let mut t = t0;
        let mut waits = Vec::new();
        for _ in 0..4 {
            assert!(l.check(ip, t).is_ok());
            l.failed(ip, t);
        }
        // From the fifth failure every further one doubles the wait; it is far below the old 15 minutes at first.
        for _ in 0..5 {
            assert!(l.check(ip, t).is_ok());
            l.failed(ip, t);
            let w = l.check(ip, t).unwrap_err();
            waits.push(w);
            assert!(l.check(ip, t + w - Duration::from_millis(1)).is_err(), "{waits:?}");
            t += w;
            assert!(l.check(ip, t).is_ok(), "the wait ends");
        }
        assert_eq!(waits[0], LOGIN_BASE_DELAY);
        assert!(LOGIN_BASE_DELAY < LOGIN_WINDOW / 10);
        for w in waits.windows(2) {
            assert_eq!(w[1], (w[0] * 2).min(LOGIN_WINDOW), "{waits:?}");
        }
        // Other clients are not slowed down; an IPv6 /64 is one client; a v4 inside v6 is that v4.
        assert!(l.check(IpAddr::from([10, 0, 0, 8]), t0).is_ok());
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        for _ in 0..5 {
            l.failed(a, t0);
        }
        assert!(l.check(b, t0).is_err(), "same /64");
        assert!(l.check(c, t0).is_ok(), "another /64");
        assert_eq!(client_key("::ffff:10.0.0.7".parse().unwrap()), ip);
        // The total limit stays.
        let g = LoginLimiter::new();
        for i in 0..LOGIN_FAILURES_GLOBAL {
            g.failed(IpAddr::from([10, 1, (i / 250) as u8, (i % 250) as u8]), t0);
        }
        assert!(g.check(IpAddr::from([192, 168, 1, 1]), t0).is_err());
        // The proxy header counts only from a listed proxy, and the last foreign address is used.
        let mut hdr = HeaderMap::new();
        hdr.insert("x-forwarded-for", HeaderValue::from_static("6.6.6.6, 9.9.9.9, 10.0.0.2"));
        let proxy: IpAddr = "10.0.0.2".parse().unwrap();
        assert_eq!(client_ip(proxy, &hdr, &[]), proxy, "ignored by default");
        assert_eq!(client_ip(proxy, &hdr, &["10.0.0.2".into()]), IpAddr::from([9, 9, 9, 9]));
        assert_eq!(client_ip(IpAddr::from([1, 2, 3, 4]), &hdr, &["10.0.0.2".into()]), IpAddr::from([1, 2, 3, 4]));
    }

    #[tokio::test]
    async fn audit_p3_6_unlock_file_and_proxy_header() {
        let tmp = crate::test_tmp();
        let (state, bind) = serve(tmp.path(), "127.0.0.1", with_pw("secret")).unwrap();
        let (h, base) = (client(), format!("http://{bind}"));
        // Five failures: the right password waits for a short time (Retry-After), not 15 minutes.
        for _ in 0..5 {
            assert_eq!(do_login(&h, &base, "x").await.0, 401);
        }
        let r = h
            .post(format!("{base}/api/login"))
            .header("x-csr-request", "1")
            .json(&json!({"password": "secret"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 429);
        let wait: u64 = r.headers()["retry-after"].to_str().unwrap().parse().unwrap();
        assert!(wait <= LOGIN_BASE_DELAY.as_secs(), "{wait}");
        // `csr dashboard unlock` writes the file; the server resets the limits.
        std::fs::write(unlock_path(&state.config_path), "1").unwrap();
        assert_eq!(do_login(&h, &base, "secret").await.0, 200);

        // X-Forwarded-For counts only from a listed proxy.
        let tmp = crate::test_tmp();
        let (_s, bind) = serve(tmp.path(), "127.0.0.1", |c| {
            c.dashboard.password_hash = crate::password::hash("secret").unwrap();
            c.dashboard.trusted_proxies = vec!["127.0.0.1".into()];
        })
        .unwrap();
        let base = format!("http://{bind}");
        let login_as = |ip: &'static str, pw: &'static str| {
            h.post(format!("{base}/api/login"))
                .header("x-csr-request", "1")
                .header("x-forwarded-for", ip)
                .json(&json!({"password": pw}))
                .send()
        };
        for _ in 0..5 {
            assert_eq!(login_as("203.0.113.5", "x").await.unwrap().status(), 401);
        }
        assert_eq!(login_as("203.0.113.5", "secret").await.unwrap().status(), 429);
        assert_eq!(login_as("203.0.113.6", "secret").await.unwrap().status(), 200, "another client behind the proxy");
        assert!(crate::config::Config::parse("[dashboard]\ntrusted_proxies = [\"not an ip\"]").is_err());
    }

    #[tokio::test]
    async fn audit_p3_7_logout_ends_session() {
        let tmp = crate::test_tmp();
        let (state, bind) = serve(tmp.path(), "127.0.0.1", with_pw("secret")).unwrap();
        let (h, base) = (client(), format!("http://{bind}"));
        let (_, c1, t1) = do_login(&h, &base, "secret").await;
        let (_, c2, t2) = do_login(&h, &base, "secret").await;
        let get = |c: &str, t: &str| authed(h.get(format!("{base}/api/settings")), c, t).send();
        assert_eq!(get(&c1, &t1).await.unwrap().status(), 200);
        // A logout needs the token.
        let r = h.post(format!("{base}/api/logout")).header("cookie", &c1).header("x-csr-request", "1").send().await.unwrap();
        assert_eq!(r.status(), 403);
        assert_eq!(get(&c1, &t1).await.unwrap().status(), 200);
        let r = authed(h.post(format!("{base}/api/logout")), &c1, &t1).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert!(r.headers()["set-cookie"].to_str().unwrap().contains("Max-Age=0"));
        assert_eq!(get(&c1, &t1).await.unwrap().status(), 401, "the session is gone on the server");
        assert_eq!(get(&c2, &t2).await.unwrap().status(), 200, "another tab is not affected");
        // Log out everywhere.
        let r = authed(h.post(format!("{base}/api/logout")), &c2, &t2).json(&json!({"all": true})).send().await.unwrap();
        assert_eq!(r.status(), 200);
        assert_eq!(state.sessions.total(), 0);
        assert_eq!(get(&c2, &t2).await.unwrap().status(), 401);
        // An idle session ends after 30 minutes; the event stream does not keep it alive.
        let ss = Sessions::new();
        let t = Instant::now();
        let (id, _) = ss.create(true, t);
        assert!(ss.touch(&id, t + Duration::from_secs(29 * 60)).is_some());
        assert!(ss.valid(&id, t + Duration::from_secs(29 * 60 + 30)));
        assert!(!ss.valid(&id, t + Duration::from_secs(60 * 60)));
        assert!(ss.touch(&id, t + Duration::from_secs(60 * 60)).is_none());
        // The stream needs the token and ends with the session.
        let r = h.get(format!("{base}/api/events")).header("cookie", &c1).send().await.unwrap();
        assert_eq!(r.status(), 401);
        let (_, c3, t3) = do_login(&h, &base, "secret").await;
        let mut r = authed(h.get(format!("{base}/api/events")), &c3, &t3).send().await.unwrap();
        assert_eq!(r.status(), 200);
        let first = r.chunk().await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&first).contains("event: status"));
        state.sessions.clear();
        let ended = tokio::time::timeout(Duration::from_secs(5), async { while r.chunk().await.ok().flatten().is_some() {} }).await;
        assert!(ended.is_ok(), "the stream closes when the session ended");
    }

    #[tokio::test]
    async fn audit_p3_7_cross_site_session_request_refused() {
        let tmp = crate::test_tmp();
        let (state, bind) = serve(tmp.path(), "127.0.0.1", with_pw("secret")).unwrap();
        let (h, base) = (client(), format!("http://{bind}"));
        let (_, old, csrf) = do_login(&h, &base, "secret").await;
        // A cross-site top-level navigation to /api/session: refused, nothing is set or replaced.
        let r = h
            .get(format!("{base}/api/session"))
            .header("sec-fetch-site", "cross-site")
            .header("sec-fetch-mode", "navigate")
            .header("sec-fetch-dest", "document")
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403);
        assert!(!r.headers().contains_key("set-cookie"));
        for path in ["/api/settings", "/api/status"] {
            let r = authed(h.get(format!("{base}{path}")), &old, &csrf).header("sec-fetch-site", "cross-site").send().await.unwrap();
            assert_eq!(r.status(), 403, "{path}");
        }
        let r = h
            .post(format!("{base}/api/login"))
            .header("x-csr-request", "1")
            .header("sec-fetch-site", "cross-site")
            .json(&json!({"password": "secret"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 403);
        assert_eq!(state.sessions.total(), 1, "the session of the operator is untouched and no other was made");
        let ok = authed(h.get(format!("{base}/api/settings")), &old, &csrf).header("sec-fetch-site", "same-origin").send().await.unwrap();
        assert_eq!(ok.status(), 200);
    }
}

#[cfg(test)]
mod scan_g5_auth_tests {
    use crate::web::test_support::*;
    use serde_json::json;

    fn with_pw(c: &mut crate::config::Config) {
        c.dashboard.password_hash = crate::password::hash("secret").unwrap();
    }

    /// Rule: the login body is small and its other fields are never stored.
    #[tokio::test]
    async fn scan_c17_login_body_is_limited() {
        let tmp = crate::test_tmp();
        let (_state, bind) = serve(tmp.path(), "127.0.0.1", with_pw).unwrap();
        let (h, base) = (client(), format!("http://{bind}"));
        // The status; 413 also when the server closes the connection while the body is still coming.
        let post = |body: Vec<u8>| {
            let q = h
                .post(format!("{base}/api/login"))
                .header("x-csr-request", "1")
                .header("content-type", "application/json")
                .body(body);
            async move { Some(q.send().await.map_or(413, |r| r.status().as_u16())) }
        };
        // A large body is refused by its size before it is parsed (flat objects and deep nesting).
        let flat = format!("{{\"password\":\"x\",\"a\":[{}]}}", "{\"\":0},".repeat(100_000) + "0");
        assert_eq!(post(flat.into_bytes()).await, Some(413));
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert_eq!(post(deep.into_bytes()).await, Some(413));
        // A small deeply nested body is refused as well (the parser's depth limit), and wrong types are refused.
        let deep = format!("{{\"password\":\"x\",\"a\":{}{}}}", "[".repeat(3000), "]".repeat(3000));
        let st = post(deep.into_bytes()).await.unwrap();
        assert!((400..500).contains(&st) && st != 401, "{st}");
        assert!((400..500).contains(&post(b"{\"password\":[1]}".to_vec()).await.unwrap()));
        // The login itself works, with unknown fields in the body.
        assert_eq!(post(json!({"password": "secret", "x": {"y": [1]}}).to_string().into_bytes()).await, Some(200));
        assert_eq!(post(json!({"password": "wrong"}).to_string().into_bytes()).await, Some(401));
        // The other API bodies have a limit too (64 KiB).
        let (_, cookie, csrf) = do_login(&h, &base, "secret").await;
        let big = format!("{{\"logging\":{{\"level\":\"{}\"}}}}", "a".repeat(100_000));
        let r = authed(h.put(format!("{base}/api/settings")), &cookie, &csrf)
            .header("content-type", "application/json")
            .body(big)
            .send()
            .await;
        assert!(r.map_or(true, |r| r.status() == 413));
    }
}
