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

fn merge(base: &mut Value, patch: Value) {
    match (base, patch) {
        (Value::Object(b), Value::Object(p)) => {
            for (k, v) in p {
                match b.get_mut(&k) {
                    Some(slot) if slot.is_object() && v.is_object() => merge(slot, v),
                    _ => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (b, p) => *b = p,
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
    Json(mut patch): Json<Value>,
) -> Response {
    let Some(p) = patch.as_object_mut() else {
        return bad("body must be a JSON object");
    };
    // The password of the request is not a setting.
    let password = p.remove("password");
    // D31: the network follows the node; it is set by the installer, never from the dashboard.
    if p.contains_key("network") {
        return bad("network follows the node and cannot be changed here");
    }
    if let Some(d) = p.get("dashboard") {
        let Some(d) = d.as_object() else {
            return bad("dashboard must be an object");
        };
        if d.contains_key("password_set") || d.contains_key("password_hash") {
            return bad("dashboard.password_set and the password hash are read-only (use `csr set-password`)");
        }
    }
    // Changing the sweep address asks for the password again (the same limits as the login).
    let new_sweep = p
        .get("payout")
        .and_then(|v| v.get("sweep_address"))
        .map(|v| v.as_str().unwrap_or("\u{0}").to_string());
    if let Some(new_sweep) = new_sweep {
        if new_sweep != s.config.read().unwrap().payout.sweep_address {
            let pw = password.as_ref().and_then(Value::as_str).unwrap_or("");
            if let Err(r) = super::auth::check_password(&s, peer, &headers, pw).await {
                return r;
            }
        }
    }
    let _guard = s.config_write.lock().unwrap();
    let old = s.config.read().unwrap().clone();
    // The file is read again under the lock between processes; only the requested fields change in it.
    let saved = Config::update_file(&s.config_path, |c| {
        let mut v = serde_json::to_value(&*c).map_err(|e| e.to_string())?;
        merge(&mut v, patch);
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
        merge(&mut a, json!({"a": {"b": 5}, "d": [2, 3]}));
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
