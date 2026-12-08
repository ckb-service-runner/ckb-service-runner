//! `GET/PUT /api/settings` and the live status event stream.

use crate::app::AppState;
use crate::config::Config;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::Json;
use futures_util::stream::{self, Stream};
use serde_json::{json, Value};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

type St = State<Arc<AppState>>;

fn bad(msg: impl Into<String>) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"error": msg.into()}))).into_response()
}

/// The config as the API shows it: no hash, only `dashboard.password_set`.
fn public_json(cfg: &Config) -> Value {
    let mut v = serde_json::to_value(cfg).unwrap();
    let d = v["dashboard"].as_object_mut().unwrap();
    d.remove("password_hash");
    d.insert(
        "password_set".into(),
        json!(!cfg.dashboard.password_hash.is_empty()),
    );
    v
}

/// The settings body: every part is typed, unknown fields and wrong types are refused. A section is an
/// object (never an array, which serde would read field by field), and `payout` is fully typed because
/// its sweep address needs the password again.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SettingsBody {
    password: Option<String>,
    network: Option<Value>,
    node: Option<serde_json::Map<String, Value>>,
    dashboard: Option<serde_json::Map<String, Value>>,
    ranking: Option<serde_json::Map<String, Value>>,
    monitor: Option<serde_json::Map<String, Value>>,
    monitors: Option<Vec<Value>>,
    runtime: Option<serde_json::Map<String, Value>>,
    limits: Option<serde_json::Map<String, Value>>,
    storage: Option<serde_json::Map<String, Value>>,
    logging: Option<serde_json::Map<String, Value>>,
    payout: Option<serde_json::Map<String, Value>>,
    registry: Option<serde_json::Map<String, Value>>,
    catalog: Option<serde_json::Map<String, Value>>,
    devnet: Option<serde_json::Map<String, Value>>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PayoutBody {
    lock_args: Option<String>,
    sweep_address: Option<String>,
    sweep_threshold_ckb: Option<u64>,
    sweep_amount_ckb: Option<u64>,
}

/// Merges `patch` into `base`. A section that is an object can only be changed by an object: any other type
/// is refused, so a value cannot be read as a structure field by field.
fn merge(base: &mut Value, patch: Value) -> Result<(), String> {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                match b.get_mut(&k) {
                    Some(slot) if slot.is_object() && v.is_object() => merge(slot, v)?,
                    Some(slot) if slot.is_object() => return Err(format!("{k} must be an object")),
                    _ => {
                        b.insert(k, v);
                    }
                }
            }
            Ok(())
        }
        (b, p) => {
            *b = p;
            Ok(())
        }
    }
}

/// The saved settings: the live config, but with the values that only change at a restart (node URL,
/// network, dashboard address) as saved in the file. Those fields are marked "restart required" by the page.
pub fn saved_view(s: &AppState) -> Config {
    let mut c = s.config.read().unwrap().clone();
    if let Ok(file) = Config::load_unvalidated(&s.config_path) {
        c.node.rpc_url = file.node.rpc_url;
        c.network = file.network;
        c.dashboard.bind = file.dashboard.bind;
    }
    c
}

pub async fn get(State(s): St) -> Json<Value> {
    Json(public_json(&saved_view(&s)))
}

pub async fn put(
    State(s): St,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(raw): Json<Value>,
) -> Response {
    if !raw.is_object() {
        return bad("body must be a JSON object");
    }
    // D31: the network follows the node; it is set by the installer, never from the dashboard.
    if raw.get("network").is_some() {
        return bad("network follows the node and cannot be changed here");
    }
    let mut body: SettingsBody = match serde_json::from_value(raw) {
        Ok(b) => b,
        Err(e) => return bad(format!("invalid settings: {e}")),
    };
    // The password of the request is not a setting.
    let password = body.password.clone().unwrap_or_default();
    let _ = &body.network;
    if let Some(d) = &body.dashboard {
        if d.contains_key("password_set") || d.contains_key("password_hash") {
            return bad("dashboard.password_set and the password hash are read-only (use `csr set-password`)");
        }
    }
    // Changing the sweep address asks for the password again (the same limits as the login).
    // The section is an object here (an array would be read field by field), and typed.
    let payout: Option<PayoutBody> = match body.payout.take() {
        None => None,
        Some(m) => match serde_json::from_value(Value::Object(m)) {
            Ok(p) => Some(p),
            Err(e) => return bad(format!("invalid settings: payout: {e}")),
        },
    };
    let new_sweep = payout.as_ref().and_then(|p| p.sweep_address.clone());
    if let Some(new_sweep) = new_sweep {
        if new_sweep != s.config.read().unwrap().payout.sweep_address {
            if let Err(r) = super::auth::check_password(&s, peer, &headers, &password).await {
                return r;
            }
        }
    }
    let mut patch = serde_json::Map::new();
    let mut put_section = |k: &str, v: Option<Value>| {
        if let Some(v) = v {
            patch.insert(k.to_string(), v);
        }
    };
    let obj = |m: Option<serde_json::Map<String, Value>>| m.map(Value::Object);
    put_section("node", obj(body.node));
    put_section("dashboard", obj(body.dashboard));
    put_section("ranking", obj(body.ranking));
    put_section("monitor", obj(body.monitor));
    put_section("monitors", body.monitors.map(Value::Array));
    put_section("runtime", obj(body.runtime));
    put_section("limits", obj(body.limits));
    put_section("storage", obj(body.storage));
    put_section("logging", obj(body.logging));
    put_section("registry", obj(body.registry));
    put_section("catalog", obj(body.catalog));
    put_section("devnet", obj(body.devnet));
    if let Some(p) = payout {
        let mut m = serde_json::Map::new();
        if let Some(v) = p.lock_args {
            m.insert("lock_args".into(), json!(v));
        }
        if let Some(v) = p.sweep_address {
            m.insert("sweep_address".into(), json!(v));
        }
        if let Some(v) = p.sweep_threshold_ckb {
            m.insert("sweep_threshold_ckb".into(), json!(v));
        }
        if let Some(v) = p.sweep_amount_ckb {
            m.insert("sweep_amount_ckb".into(), json!(v));
        }
        patch.insert("payout".into(), Value::Object(m));
    }
    let patch = Value::Object(patch);
    let _guard = s.config_write.lock().unwrap();
    let old = s.config.read().unwrap().clone();
    // The file is read again under the lock between processes; only the requested fields change in it.
    let saved = Config::update_file(&s.config_path, |c| {
        let mut v = serde_json::to_value(&*c).map_err(|e| e.to_string())?;
        merge(&mut v, patch)?;
        *c = serde_json::from_value(v).map_err(|e| format!("invalid settings: {e}"))?;
        Ok(())
    });
    let new = match saved {
        Ok(c) => c,
        Err(e) if !e.starts_with("cannot ") => return bad(e),
        Err(e) => {
            tracing::error!("saving settings failed: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "cannot save the config file"})),
            )
                .into_response();
        }
    };
    let restart = old.needs_restart(&new);
    if old.logging.level != new.logging.level {
        (s.set_log_level)(&new.logging.level);
    }
    let out = public_json(&new);
    s.adopt_config(new);
    tracing::info!("settings saved");
    Json(json!({"settings": out, "restart_required": restart})).into_response()
}

fn comparable(mut v: Value) -> String {
    if let Some(o) = v.as_object_mut() {
        o.remove("uptime_s");
    }
    v.to_string()
}

/// Event streams open now: per session and in total (a stream keeps its connection open for a long time).
const STREAMS_PER_SESSION: usize = 4;
const STREAMS_TOTAL: usize = 32;
static STREAMS: std::sync::Mutex<Option<std::collections::HashMap<String, usize>>> = std::sync::Mutex::new(None);

struct StreamSlot(String);

impl StreamSlot {
    fn take(session: &str) -> Option<StreamSlot> {
        let mut g = STREAMS.lock().unwrap();
        let m = g.get_or_insert_with(Default::default);
        let total: usize = m.values().sum();
        let n = m.get(session).copied().unwrap_or(0);
        if total >= STREAMS_TOTAL || n >= STREAMS_PER_SESSION {
            return None;
        }
        *m.entry(session.to_string()).or_insert(0) += 1;
        Some(StreamSlot(session.to_string()))
    }
}

impl Drop for StreamSlot {
    fn drop(&mut self) {
        let mut g = STREAMS.lock().unwrap();
        if let Some(m) = g.as_mut() {
            if let Some(n) = m.get_mut(&self.0) {
                *n = n.saturating_sub(1);
                if *n == 0 {
                    m.remove(&self.0);
                }
            }
        }
    }
}

struct Sse1 {
    _slot: StreamSlot,
    s: Arc<AppState>,
    /// The session id of the request (when a password is set).
    id: Option<String>,
    last: Option<String>,
    sent: Instant,
}

/// The status stream (server-sent events on a plain `fetch`, so that the page can send its token). It needs the
/// token like every other request, and the session is checked again before each event: the stream ends when
/// the session has ended.
pub async fn events(State(s): St, headers: HeaderMap) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, StatusCode> {
    let id = if s.password_required() {
        let name = super::auth::cookie_name(&s.config.read().unwrap().network);
        super::auth::cookie_value(&headers, name)
    } else {
        None
    };
    let Some(slot) = StreamSlot::take(id.as_deref().unwrap_or("")) else {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    };
    let st = Sse1 {
        _slot: slot,
        s,
        id,
        last: None,
        sent: Instant::now(),
    };
    let stream = stream::unfold(st, |mut st| async move {
        loop {
            if st.s.password_required()
                && !st
                    .id
                    .as_deref()
                    .is_some_and(|id| st.s.sessions.valid(id, Instant::now()))
            {
                return None;
            }
            let v = st.s.status_json();
            let key = comparable(v.clone());
            let first = st.last.is_none();
            if first
                || st.last.as_deref() != Some(&key)
                || st.sent.elapsed() >= Duration::from_secs(10)
            {
                st.last = Some(key);
                st.sent = Instant::now();
                let ev = Event::default().event("status").data(v.to_string());
                return Some((Ok(ev), st));
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    Ok(Sse::new(stream).keep_alive(KeepAlive::default()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deep_merge() {
        let mut a = json!({"a": {"b": 1, "c": 2}, "d": [1]});
        merge(&mut a, json!({"a": {"b": 5}, "d": [2, 3]})).unwrap();
        assert_eq!(a, json!({"a": {"b": 5, "c": 2}, "d": [2, 3]}));
    }

    #[test]
    fn hash_hidden() {
        let mut c = Config::default();
        c.dashboard.password_hash = "$argon2id$x".into();
        let j = public_json(&c);
        assert_eq!(j["dashboard"]["password_set"], true);
        assert!(!j.to_string().contains("argon2"));
    }
}

#[cfg(test)]
mod scan_g5_tests {
    use crate::web::test_support::*;
    use serde_json::{json, Value};

    const SWEEP: &str = "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqvfcp906t0dguj7j9gzpjm40gsdx5l3p9qutm6yg";

    fn with_pw(c: &mut crate::config::Config) {
        c.dashboard.password_hash = crate::password::hash("secret").unwrap();
    }

    /// Rule: the sweep address changes only with the password, whatever JSON type the request uses.
    #[tokio::test]
    async fn scan_c3_payout_as_array_needs_password() {
        let tmp = crate::test_tmp();
        let (state, bind) = serve(tmp.path(), "127.0.0.1", with_pw).unwrap();
        let (h, base) = (client(), format!("http://{bind}"));
        let (_, cookie, csrf) = do_login(&h, &base, "secret").await;
        let put = |body: Value| authed(h.put(format!("{base}/api/settings")), &cookie, &csrf).json(&body).send();
        // The array reads as the fields of the payout section in order: lock_args, sweep_address, ...
        let r = put(json!({"payout": ["", SWEEP, 1500, 1000]})).await.unwrap();
        assert_eq!(r.status(), 400, "an array is not a payout section");
        assert_eq!(state.config.read().unwrap().payout.sweep_address, "");
        let disk = crate::config::Config::load(&state.config_path).unwrap();
        assert_eq!(disk.payout.sweep_address, "");
        // Other types of the whole section or of the address.
        for body in [
            json!({"payout": SWEEP}),
            json!({"payout": {"sweep_address": [SWEEP]}}),
            json!({"payout": {"sweep_address": 5}}),
            json!({"payout": {"sweep_address": SWEEP, "extra": 1}}),
            json!({"payout": {"sweep_amount_ckb": "1000"}}),
        ] {
            let r = put(body.clone()).await.unwrap();
            assert_eq!(r.status(), 400, "{body}");
        }
        assert_eq!(state.config.read().unwrap().payout.sweep_address, "");
        // The object form still needs the password, and works with it.
        assert_eq!(put(json!({"payout": {"sweep_address": SWEEP}})).await.unwrap().status(), 401);
        assert_eq!(put(json!({"payout": {"sweep_address": SWEEP}, "password": 7})).await.unwrap().status(), 400);
        assert_eq!(put(json!({"payout": {"sweep_address": SWEEP}, "password": ["secret"]})).await.unwrap().status(), 400);
        assert_eq!(state.config.read().unwrap().payout.sweep_address, "");
        assert_eq!(put(json!({"payout": {"sweep_address": SWEEP}, "password": "secret"})).await.unwrap().status(), 200);
        assert_eq!(state.config.read().unwrap().payout.sweep_address, SWEEP);
    }

    /// The same rule for the other sections and unknown names.
    #[tokio::test]
    async fn scan_c30_settings_body_is_strict() {
        let tmp = crate::test_tmp();
        let (state, bind) = serve(tmp.path(), "127.0.0.1", with_pw).unwrap();
        let (h, base) = (client(), format!("http://{bind}"));
        let (_, cookie, csrf) = do_login(&h, &base, "secret").await;
        let put = |body: Value| authed(h.put(format!("{base}/api/settings")), &cookie, &csrf).json(&body).send();
        for body in [
            json!({"dashboard": ["127.0.0.1:1", "", "", []]}),
            json!({"logging": ["debug"]}),
            json!({"ranking": {"trusted_proxies": 5}}),
            json!({"unknown_section": {}}),
            json!({"logging": {"level": "debug"}, "payout": [0]}),
            json!([]),
            json!("x"),
        ] {
            let r = put(body.clone()).await.unwrap();
            assert_eq!(r.status(), 400, "{body}");
        }
        assert_eq!(state.config.read().unwrap().logging.level, crate::config::Config::default().logging.level);
        assert_eq!(state.config.read().unwrap().dashboard.bind, crate::config::Config::load(&state.config_path).unwrap().dashboard.bind);
        // A normal save still works.
        assert_eq!(put(json!({"logging": {"level": "debug"}})).await.unwrap().status(), 200);
        assert_eq!(state.config.read().unwrap().logging.level, "debug");
    }
}
