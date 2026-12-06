//! Dashboard HTTP server.

mod auth;
mod operator;
mod routes;
pub(crate) mod settings;
#[cfg(test)]
mod test_support;

use crate::app::AppState;
pub use auth::{LoginLimiter, Sessions};
use axum::http::{header, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::Router;
use rust_embed::RustEmbed;
use std::sync::Arc;

#[derive(RustEmbed)]
#[folder = "assets/"]
struct Assets;

/// The longest request body of the dashboard API (login and logout have a smaller limit).
const BODY_LIMIT: usize = 64 * 1024;

const CSP: &str = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'";

async fn static_file(uri: Uri) -> Response {
    let p = uri.path().trim_start_matches('/');
    let p = if p.is_empty() { "index.html" } else { p };
    match Assets::get(p) {
        Some(f) => {
            let ct = match p.rsplit('.').next() {
                Some("js") => "text/javascript; charset=utf-8",
                Some("css") => "text/css; charset=utf-8",
                Some("html") => "text/html; charset=utf-8",
                Some("svg") => "image/svg+xml",
                Some("png") => "image/png",
                Some("ico") => "image/x-icon",
                _ => "application/octet-stream",
            };
            ([(header::CONTENT_TYPE, ct)], f.data.into_owned()).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn security_headers(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let mut r = next.run(req).await;
    let h = r.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    r
}

/// Looks at the config file every 10 seconds: a password hash that another process changed is loaded and ends all
/// sessions; the unlock file of `csr dashboard unlock` resets the login limits.
pub async fn watch_password(state: Arc<AppState>, mut stop: tokio::sync::watch::Receiver<bool>) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(10)) => {},
            _ = stop.changed() => return,
        }
        state.reload_password(true);
        state.login_limiter.check_unlock(&auth::unlock_path(&state.config_path));
    }
}

pub use auth::unlock_path;

pub fn router(state: Arc<AppState>) -> Router {
    routes::routes()
        .layer(axum::extract::DefaultBodyLimit::max(BODY_LIMIT))
        .fallback(static_file)
        .layer(axum::middleware::from_fn(security_headers))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth::guard,
        ))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn audit_p3_8_dashboard_header_timeout() {
        let tmp = crate::test_tmp();
        let mut cfg = crate::config::Config::default();
        cfg.dashboard.password_hash = crate::password::hash("secret").unwrap();
        let state = crate::testnode::make_state(tmp.path(), cfg);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = l.local_addr().unwrap();
        state.bound_addr.set(a).unwrap();
        let limits = crate::server::ServerLimits {
            total: 128,
            per_addr: 40,
            header_timeout: Duration::from_millis(300),
            body_timeout: Duration::from_millis(300),
            exempt: vec![],
            ..crate::server::ServerLimits::dashboard()
        };
        tokio::spawn(crate::server::serve_with_limits(l, router(state), limits, std::future::pending()));
        // Requests whose headers never end are closed by the server.
        let mut conns = Vec::new();
        for _ in 0..30 {
            let mut c = tokio::net::TcpStream::connect(a).await.unwrap();
            c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n").await.unwrap();
            conns.push(c);
        }
        tokio::time::sleep(Duration::from_millis(1200)).await;
        for c in &mut conns {
            let mut b = [0u8; 512];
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
        // An idle kept-alive connection is closed as well, and normal requests work.
        let mut c = tokio::net::TcpStream::connect(a).await.unwrap();
        c.write_all(format!("GET /api/session HTTP/1.1\r\nHost: {a}\r\n\r\n").as_bytes()).await.unwrap();
        let mut b = [0u8; 4096];
        let n = c.read(&mut b).await.unwrap();
        assert!(String::from_utf8_lossy(&b[..n]).starts_with("HTTP/1.1 200"), "{}", String::from_utf8_lossy(&b[..n]));
        let r = tokio::time::timeout(Duration::from_secs(2), c.read(&mut b)).await;
        assert!(matches!(r, Ok(Ok(0)) | Ok(Err(_))), "idle connection closed: {r:?}");
    }
}
