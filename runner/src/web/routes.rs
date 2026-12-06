//! Read API routes.

use crate::app::AppState;
use crate::logs;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

type St = State<Arc<AppState>>;

/// The most job cells in `not_run` of `GET /api/jobs`.
const MAX_CELLS_SHOWN: u32 = 200;

pub fn routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .route("/api/status", get(status))
        .route("/api/node", get(node))
        .route("/api/network", get(network))
        .route("/api/resources", get(resources))
        .route("/api/resources/history", get(history))
        .route("/api/logs", get(logs_route))
        .route("/api/session", get(super::auth::session))
        .route(
            "/api/login",
            post(super::auth::login).layer(DefaultBodyLimit::max(super::auth::LOGIN_BODY_LIMIT)),
        )
        .route(
            "/api/logout",
            post(super::auth::logout).layer(DefaultBodyLimit::max(super::auth::LOGIN_BODY_LIMIT)),
        )
        .route(
            "/api/settings",
            get(super::settings::get).put(super::settings::put),
        )
        .route("/api/services", get(services))
        .route("/api/services/{hash}/verify", get(service_verify))
        .route("/api/services/{hash}/{verb}", post(service_action))
        .route("/api/catalog", get(catalog))
        .route("/api/catalog/refresh", post(catalog_refresh))
        .route("/api/catalog/seen", post(catalog_seen))
        .route("/api/catalog/{type_id}/add", post(catalog_add))
        .route("/api/runner-cell", get(super::operator::runner_cell))
        .route("/api/wallet", get(super::operator::wallet_status))
        .route("/api/wallet/send", post(super::operator::wallet_send))
        .route("/api/registry", get(super::operator::registry_status))
        .route(
            "/api/registry/consent-message",
            post(super::operator::consent_message),
        )
        .route(
            "/api/registry/create",
            post(super::operator::register_create),
        )
        .route(
            "/api/registry/refresh",
            post(super::operator::register_refresh),
        )
        .route(
            "/api/registry/remove",
            post(super::operator::register_remove),
        )
        .route("/api/jobs", get(jobs))
        .route("/api/jobs/{id}", get(job))
        .route("/api/earnings", get(earnings))
        .route("/api/events", get(super::settings::events))
        .route("/api/update", get(super::operator::update_check))
        .route("/api/update/install", post(super::operator::update_install))
}

async fn status(State(s): St) -> Json<Value> {
    Json(s.status_json())
}

async fn node(State(s): St) -> Json<Value> {
    let nt = s.config.read().unwrap().node.node_type.clone();
    Json(s.node_json(&nt))
}

async fn network(State(s): St) -> Json<Value> {
    Json(crate::monitor::network_json(&s).await)
}

async fn resources(State(s): St) -> Response {
    match &*s.resources.read().unwrap() {
        Some(r) => Json(r).into_response(),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error": "resources not sampled yet"})),
        )
            .into_response(),
    }
}

async fn history(State(s): St) -> Response {
    let since = crate::run::now() - 24 * 3600;
    match s.db.samples_since(since) {
        Ok(samples) => Json(json!({"samples": samples})).into_response(),
        Err(e) => {
            tracing::warn!("reading samples failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "database error"})),
            )
                .into_response()
        }
    }
}

async fn logs_route(State(s): St, Query(q): Query<HashMap<String, String>>) -> Response {
    let level = q.get("level").map(String::as_str).unwrap_or("info");
    if !logs::valid_level(level) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "level must be error, warn, info, debug or trace"})),
        )
            .into_response();
    }
    Json(json!({"lines": logs::tail(&s.log_path(), level)})).into_response()
}

fn storage_root(s: &AppState) -> std::path::PathBuf {
    let cfg = s.config.read().unwrap();
    s.net_dir.join(&cfg.storage.path)
}

async fn services(State(s): St) -> Response {
    let root = storage_root(&s);
    let state = s.clone();
    // Reads files, so not on the async threads.
    let list = tokio::task::spawn_blocking(move || {
        let mut list = crate::registry::list(&state.db, &root)?;
        for item in &mut list {
            let id = item["service_id"].as_str().unwrap_or_default().trim_start_matches("0x");
            let error = crate::storage::rules_error(&root, id, &state.storage_key);
            item["storage_error"] = json!(error.map(|e| crate::presign::printable(&e)));
        }
        Ok::<_, String>(list)
    });
    match list.await.unwrap_or_else(|e| Err(e.to_string())) {
        Ok(l) => Json(Value::Array(l)).into_response(),
        Err(e) => {
            tracing::warn!("listing services failed: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "database error"})),
            )
                .into_response()
        }
    }
}

/// Read-only: re-reads the cells of a service from the own node and recomputes its service ID.
async fn service_verify(State(s): St, Path(hash): Path<String>) -> Response {
    let cfg = s.config.read().unwrap().clone();
    let rpc = crate::node::rpc::RpcClient::new(&cfg.node.rpc_url);
    match crate::verify::verify_service(&s.db, &rpc, &hash).await {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({"error": "unknown service"}))).into_response(),
        Err(e) => {
            tracing::warn!("verifying service {hash} failed: {e}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": "database error"}))).into_response()
        }
    }
}

async fn service_action(State(s): St, Path((hash, verb)): Path<(String, String)>) -> Response {
    use crate::registry::{act, Action, ActionError};
    let Some(action) = Action::parse(&verb) else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "unknown action"})),
        )
            .into_response();
    };
    let _guard = s.config_write.lock().unwrap();
    let mut cfg = s.config.read().unwrap().clone();
    let root = storage_root(&s);
    match act(&s.db, &mut cfg, &s.config_path, &root, &hash, action) {
        Ok(e) => {
            s.adopt_config(cfg);
            tracing::info!("service {hash}: {verb}");
            Json(e).into_response()
        }
        Err(e) => {
            let code = match e {
                ActionError::Unknown => StatusCode::NOT_FOUND,
                ActionError::Conflict(_) => StatusCode::CONFLICT,
                ActionError::Other(_) => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (code, Json(json!({"error": e.message()}))).into_response()
        }
    }
}

async fn catalog(State(s): St) -> Response {
    let cfg = s.config.read().unwrap().clone();
    match crate::catalog::catalog_json(&s.db, &cfg) {
        Ok(v) => Json(v).into_response(),
        Err(e) => db_error(e),
    }
}

async fn catalog_refresh(State(s): St) -> Response {
    let cfg = s.config.read().unwrap().clone();
    match crate::catalog::off_reason(&cfg) {
        Ok(None) => {}
        Ok(Some(why)) => {
            return (StatusCode::CONFLICT, Json(json!({"error": "off", "detail": why}))).into_response()
        }
        Err(e) => return (StatusCode::CONFLICT, Json(json!({"error": "off", "detail": e}))).into_response(),
    }
    if s.catalog_busy.load(std::sync::atomic::Ordering::Acquire) {
        return (StatusCode::CONFLICT, Json(json!({"error": "busy"}))).into_response();
    }
    let st = s.clone();
    tokio::spawn(async move {
        if let Err(e) = crate::catalog::scan_guarded(&st, &cfg).await {
            if e != "busy" {
                tracing::warn!("service catalog scan failed: {e}");
            }
        }
    });
    (StatusCode::ACCEPTED, Json(json!({"started": true}))).into_response()
}

async fn catalog_seen(State(s): St) -> Response {
    match crate::catalog::clear_unseen(&s.db) {
        Ok(()) => Json(json!({"unseen": 0})).into_response(),
        Err(e) => db_error(e),
    }
}

/// Adds the service of a manifest; `{"approve": true}` also approves it (as `POST /api/services/{id}/approve`).
/// Body: the `service_id` and the manifest `outpoint` the page shows (required to approve). If one of them
/// has changed: 409 `{"error": "changed", "service_id", "outpoint"}` with the current values.
async fn catalog_add(
    State(s): St,
    Path(type_id): Path<String>,
    body: Option<Json<Value>>,
) -> Response {
    use crate::registry::{act, add_from_manifest, Action, ActionError, AddError, Shown};
    let body = body.map_or(Value::Null, |b| b.0);
    let approve = body["approve"] == true;
    let bad = |m: String| (StatusCode::BAD_REQUEST, Json(json!({"error": m}))).into_response();
    let Some(type_id) = crate::registry::parse_type_id(&type_id) else {
        return bad("the Type ID must be 0x followed by 64 hex characters".into());
    };
    let conflict = |v: Value| (StatusCode::CONFLICT, Json(v)).into_response();
    let shown = match (body["service_id"].as_str(), body["outpoint"].as_str()) {
        (Some(id), Some(op)) => Some(Shown {
            service_id: id.into(),
            outpoint: op.into(),
        }),
        (None, None) if !approve => None,
        _ => return bad("service_id and outpoint of the manifest shown are required".into()),
    };
    let cfg = s.config.read().unwrap().clone();
    let script = match crate::chain::manifest_script(&cfg) {
        Ok(Some(sc)) => sc,
        Ok(None) => return (StatusCode::CONFLICT, Json(json!({"error": crate::catalog::NO_SCRIPT}))).into_response(),
        Err(e) => return bad(e),
    };
    let rpc = crate::node::rpc::RpcClient::new(&cfg.node.rpc_url);
    let network = &cfg.network;
    let added = match add_from_manifest(
        &s.db, &rpc, &script, network, &type_id, shown.as_ref(), approve,
    )
    .await
    {
        Ok(v) => v,
        Err(e) => {
            let detail = e.message();
            return match e {
                AddError::Changed { service_id, outpoint } => conflict(json!({
                    "error": "changed", "detail": detail,
                    "service_id": service_id, "outpoint": outpoint,
                })),
                AddError::Refused(code, _) => conflict(json!({"error": code, "detail": detail})),
                AddError::Other(e) => bad(e),
            };
        }
    };
    if !approve {
        return Json(added).into_response();
    }
    let id = added["service_id"].as_str().unwrap_or("").to_string();
    let _guard = s.config_write.lock().unwrap();
    let mut cfg = s.config.read().unwrap().clone();
    let root = storage_root(&s);
    match act(&s.db, &mut cfg, &s.config_path, &root, &id, Action::Approve) {
        Ok(e) => {
            s.adopt_config(cfg);
            tracing::info!("service {id}: added from the catalog and approved");
            Json(e).into_response()
        }
        Err(ActionError::Unknown) => bad("unknown service".into()),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.message()}))).into_response(),
    }
}

fn db_error(e: String) -> Response {
    tracing::warn!("database error: {e}");
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(json!({"error": "database error"})),
    )
        .into_response()
}

/// A page of runs (`keeper::RunsQuery`), and the job cells of the approved services that are not run now,
/// with the reason.
async fn jobs(
    State(s): St,
    axum::extract::Query(q): axum::extract::Query<crate::keeper::RunsQuery>,
) -> Response {
    let cells = s.db.job_cells_not_run(MAX_CELLS_SHOWN);
    match crate::keeper::runs_json(&s, &q).and_then(|runs| Ok((runs, cells?))) {
        Ok((mut v, cells)) => {
            v["not_run"] = cells
                .iter()
                .map(|c| {
                    json!({
                        "outpoint": c.outpoint,
                        "code_hash": c.code_hash,
                        "trigger": c.trigger,
                        "tip_shannons": c.tip_shannons,
                        "reason": c.reason,
                    })
                })
                .collect();
            Json(v).into_response()
        }
        Err(e) => db_error(e),
    }
}

async fn job(State(s): St, Path(id): Path<String>) -> Response {
    let not_found =
        || (StatusCode::NOT_FOUND, Json(json!({"error": "unknown job"}))).into_response();
    let Ok(id) = id.parse::<i64>() else {
        return not_found();
    };
    match crate::keeper::run_detail(&s, id) {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => not_found(),
        Err(e) => db_error(e),
    }
}

/// Settlements verified on chain; the runner wallet balance is read from the node.
async fn earnings(State(s): St) -> Response {
    let mut v = match crate::keeper::earnings_json(&s) {
        Ok(v) => v,
        Err(e) => return db_error(e),
    };
    let cfg = s.config.read().unwrap().clone();
    if let Ok(c) = crate::chain::Chain::connect_wallet(&cfg, &s.service_pubkey).await {
        if let Ok(cap) = c.wallet_capacity().await {
            v["wallet"]["capacity_shannons"] = json!(cap);
        }
    }
    Json(v).into_response()
}

#[cfg(test)]
mod audit_approval_tests {
    use crate::catalog::{encode_manifest, sample_manifest, Manifest};
    use crate::chain::CKB;
    use crate::testnode::{call_elf, deployed, hx, key, output, rig, Rig};
    use serde_json::{json, Value};

    const TYPE_ID: &str = "0x7171717171717171717171717171717171717171717171717171717171717171";

    /// Lists a manifest with `TYPE_ID` (instead of the previous one) and the code cell of `program`.
    /// Returns its service ID and out point, as the catalog shows them.
    fn publish(r: &Rig, program: &[u8], change: impl Fn(&mut Manifest)) -> (String, String) {
        let publisher = key(0x55).1;
        let mut m = sample_manifest("svc");
        m.code_hash = ckb_hash::blake2b_256(program);
        let mut w = r.w.lock().unwrap();
        w.cells.retain(|c| c["output"]["type"]["args"] != TYPE_ID);
        m.code_cell = w.add(output(1000 * CKB, &publisher, None), program);
        change(&mut m);
        let cell = output(1000 * CKB, &publisher, Some(&deployed("service_manifest", TYPE_ID)));
        let outpoint = w.add(cell, &encode_manifest(&m));
        (hx(m.service_id()), outpoint)
    }

    /// The real routes over HTTP.
    async fn serve(r: &Rig) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/api/catalog/{TYPE_ID}/add", l.local_addr().unwrap());
        let app = super::routes().with_state(r.st.clone());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        url
    }

    async fn post(url: &str, body: Value) -> (u16, Value) {
        let http = crate::network::http_client(std::time::Duration::from_secs(5)).unwrap();
        let resp = http.post(url).json(&body).send().await.unwrap();
        let status = resp.status().as_u16();
        (status, serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap())
    }

    #[tokio::test]
    async fn audit_p3_10_approve_checks_shown_service_id() {
        let r = rig().await;
        let url = serve(&r).await;
        let before = r.st.config.read().unwrap().runtime.allowed_services.clone();
        let unchanged = || {
            assert_eq!(r.st.config.read().unwrap().runtime.allowed_services, before);
            assert_eq!(r.st.db.services().unwrap().len(), 1, "nothing is stored");
        };
        let body = |id: &str, op: &str| json!({"approve": true, "service_id": id, "outpoint": op});

        // The page shows the first manifest; then the node has another one with the same Type ID.
        let (shown, shown_op) = publish(&r, &call_elf(&[], b"first"), |_| {});
        let (current, current_op) = publish(&r, &call_elf(&[], b"second"), |_| {});
        assert_ne!(shown, current);
        for (id, op) in [(&shown, &shown_op), (&shown, &current_op), (&current, &shown_op)] {
            let (status, v) = post(&url, body(id, op)).await;
            assert_eq!((status, &v["error"]), (409, &json!("changed")));
            assert_eq!((&v["service_id"], &v["outpoint"]), (&json!(current), &json!(current_op)));
            unchanged();
        }
        // The shown values are required to approve.
        for b in [json!({"approve": true}), json!({"approve": true, "service_id": current})] {
            assert_eq!(post(&url, b).await.0, 400);
            unchanged();
        }

        // Only the text has changed: the service ID is the same, the out point is not.
        let (same, new_op) = publish(&r, &call_elf(&[], b"second"), |m| m.description = "new".into());
        assert_eq!(same, current);
        let (status, v) = post(&url, body(&current, &current_op)).await;
        assert_eq!((status, &v["outpoint"]), (409, &json!(new_op)));
        unchanged();

        // The server checks `min_csr` and `deprecated` itself.
        let program = call_elf(&[], b"third");
        let (id, op) = publish(&r, &program, |m| m.min_csr = "99.0.0".into());
        for b in [body(&id, &op), json!({})] {
            let (status, v) = post(&url, b).await;
            assert_eq!((status, &v["error"]), (409, &json!("needs_newer_csr")));
            unchanged();
        }
        let (id, op) = publish(&r, &program, |m| m.deprecated = true);
        let (status, v) = post(&url, body(&id, &op)).await;
        assert_eq!((status, &v["error"]), (409, &json!("deprecated")));
        unchanged();

        // Control: the manifest shown is the current one.
        let (id, op) = publish(&r, &program, |_| {});
        let (status, v) = post(&url, body(&id, &op)).await;
        assert_eq!((status, &v["status"]), (200, &json!("approved_enabled")), "{v}");
        assert!(r.st.config.read().unwrap().runtime.allowed_services.contains(&id));
    }
}

#[cfg(test)]
mod type_id_tests {
    use super::super::test_support::*;
    use serde_json::json;

    #[tokio::test]
    async fn audit_p3_9_multibyte_type_id_rejected() {
        let tmp = crate::test_tmp();
        let (_s, bind) = serve(tmp.path(), "127.0.0.1", |c| {
            c.dashboard.password_hash = crate::password::hash("secret").unwrap()
        })
        .unwrap();
        let (h, base) = (client(), format!("http://{bind}"));
        let (_, cookie, csrf) = do_login(&h, &base, "secret").await;
        // "€" is 3 bytes, so the 66-byte text has no character boundary at byte 2.
        for id in [format!("%E2%82%AC{}", "a".repeat(63)), format!("0x{}", "%E2%82%AC".repeat(21)), "0xabc".into(), format!("0x{}", "g".repeat(64))] {
            let r = h
                .post(format!("{base}/api/catalog/{id}/add"))
                .header("cookie", &cookie)
                .header("x-csrf-token", &csrf)
                .json(&json!({}))
                .send()
                .await
                .expect("the server answers");
            assert_eq!(r.status(), 400, "{id}");
        }
        assert_eq!(h.get(format!("{base}/api/session")).send().await.unwrap().status(), 200);
        let ok = format!("0x{}", "AB".repeat(32));
        assert_eq!(crate::registry::parse_type_id(&ok).unwrap(), format!("0x{}", "ab".repeat(32)));
        for bad in ["", "0x", "ab", &format!("0x{}", "a".repeat(63)), &format!("€{}", "a".repeat(63)), &format!("0X{}", "a".repeat(64))] {
            assert!(crate::registry::parse_type_id(bad).is_none(), "{bad}");
        }
    }
}

#[cfg(test)]
mod verify_route_tests {
    /// axum panics when routes conflict: building the router proves the static `verify` segment coexists
    /// with the `{verb}` parameter route (the static segment wins at dispatch).
    #[test]
    fn verify_route_coexists_with_the_action_route() {
        let _ = super::routes();
    }
}
