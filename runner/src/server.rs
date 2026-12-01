//! HTTP server with limits: a timer for the request headers and the whole request body, idle connections
//! closed, and a limit on connections (in total and per address) applied when a connection is accepted.
//! Used for the dashboard and the ping listener.

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::Router;
use futures_util::StreamExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::Request;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tower_service::Service;

#[derive(Debug, Clone)]
pub struct ServerLimits {
    /// Connections open at the same time.
    pub total: usize,
    /// Connections per client address (IPv6 by /64).
    pub per_addr: usize,
    /// Time to receive the complete request headers (also while a kept-alive connection waits for the
    /// next request, so idle connections are closed).
    pub header_timeout: Duration,
    /// Time from the headers to the end of the request body.
    pub body_timeout: Duration,
    /// Addresses (reverse proxies) that are only subject to the total limit.
    pub exempt: Vec<IpAddr>,
}

impl ServerLimits {
    pub fn dashboard() -> ServerLimits {
        ServerLimits {
            total: 128,
            per_addr: 16,
            header_timeout: Duration::from_secs(5),
            body_timeout: Duration::from_secs(5),
            exempt: Vec::new(),
        }
    }

    pub fn ping(exempt: Vec<IpAddr>) -> ServerLimits {
        ServerLimits {
            total: 64,
            per_addr: 4,
            header_timeout: Duration::from_secs(5),
            body_timeout: Duration::from_secs(5),
            exempt,
        }
    }
}

/// The key a client address is counted under: IPv4-mapped IPv6 as IPv4, other IPv6 addresses by /64.
pub fn addr_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let mut o = v6.octets();
                o[8..].fill(0);
                IpAddr::V6(Ipv6Addr::from(o))
            }
        },
    }
}

#[derive(Default)]
struct Counts {
    total: usize,
    per: HashMap<IpAddr, usize>,
}

/// A connection slot, held until the connection closes.
struct Slot {
    counts: Arc<Mutex<Counts>>,
    key: IpAddr,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut c = self.counts.lock().unwrap();
        c.total = c.total.saturating_sub(1);
        if let Some(n) = c.per.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                c.per.remove(&self.key);
            }
        }
    }
}

fn take_slot(counts: &Arc<Mutex<Counts>>, limits: &ServerLimits, peer: IpAddr) -> Option<Slot> {
    let key = addr_key(peer);
    let mut c = counts.lock().unwrap();
    if c.total >= limits.total {
        return None;
    }
    let exempt = limits.exempt.iter().any(|e| addr_key(*e) == key);
    let n = c.per.get(&key).copied().unwrap_or(0);
    if !exempt && n >= limits.per_addr {
        return None;
    }
    c.total += 1;
    *c.per.entry(key).or_insert(0) += 1;
    Some(Slot { counts: counts.clone(), key })
}

/// The request body, ending with an error when it is not complete `timeout` after the headers.
fn timed_body(body: Incoming, timeout: Duration) -> Body {
    let deadline = tokio::time::Instant::now() + timeout;
    let stream = Body::new(body).into_data_stream();
    let s = futures_util::stream::unfold(stream, move |mut st| async move {
        match tokio::time::timeout_at(deadline, st.next()).await {
            Ok(Some(Ok(b))) => Some((Ok(b), st)),
            Ok(Some(Err(e))) => Some((Err(std::io::Error::other(e.to_string())), st)),
            Ok(None) => None,
            Err(_) => Some((
                Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "request body timeout")),
                // The next poll ends the stream.
                Body::empty().into_data_stream(),
            )),
        }
    });
    Body::from_stream(s)
}

/// Serves `app` on `listener` until `shutdown` completes. The client address is available to the handlers
/// as `ConnectInfo<SocketAddr>`.
pub async fn serve_with_limits(
    listener: TcpListener,
    app: Router,
    limits: ServerLimits,
    shutdown: impl Future<Output = ()> + Send + 'static,
) -> std::io::Result<()> {
    let counts: Arc<Mutex<Counts>> = Arc::default();
    let limits = Arc::new(limits);
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    tokio::pin!(shutdown);
    loop {
        let (stream, peer) = tokio::select! {
            biased;
            _ = &mut shutdown => {
                let _ = stop_tx.send(true);
                return Ok(());
            }
            r = listener.accept() => match r {
                Ok(x) => x,
                Err(e) => {
                    // Out of files or a reset while accepting: wait a moment, keep serving.
                    tracing::warn!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let Some(slot) = take_slot(&counts, &limits, peer.ip()) else {
            drop(stream); // over the limit: closed at once
            continue;
        };
        let app = app.clone();
        let limits = limits.clone();
        let mut stop = stop_rx.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let body_timeout = limits.body_timeout;
            let svc = service_fn(move |req: Request<Incoming>| {
                let mut app = app.clone();
                async move {
                    let (mut parts, body) = req.into_parts();
                    parts.extensions.insert(ConnectInfo::<SocketAddr>(peer));
                    let req = Request::from_parts(parts, timed_body(body, body_timeout));
                    app.call(req).await
                }
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.header_timeout)
                .keep_alive(true)
                .serve_connection(TokioIo::new(stream), svc);
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                _ = stop.changed() => {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(Duration::from_secs(1), conn.as_mut()).await;
                }
            }
        });
    }
}

#[cfg(all(test, target_os = "linux"))]
mod audit_tests {
    use super::*;
    use crate::ping::test_support::{good_node, monitor_key, runner};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpSocket, TcpStream};

    /// A connection from the loopback address 127.0.0.`host`.
    async fn connect(host: u8, to: SocketAddr) -> TcpStream {
        let s = TcpSocket::new_v4().unwrap();
        s.bind(SocketAddr::from(([127, 0, 0, host], 0))).unwrap();
        s.connect(to).await.unwrap()
    }

    /// Whether the server closes the connection within `wait` (an answer before that is read and ignored).
    async fn closed(c: &mut TcpStream, wait: Duration) -> bool {
        let mut b = [0u8; 1024];
        let end = async {
            while matches!(c.read(&mut b).await, Ok(n) if n > 0) {}
        };
        tokio::time::timeout(wait, end).await.is_ok()
    }

    /// `limits` are the production values. Unfinished requests fill the slots of one address and then all slots;
    /// more connections are closed at once, and the unfinished ones (headers or body) within a few seconds.
    async fn check(l: TcpListener, app: Router, limits: ServerLimits, per_addr: usize, total: usize, post: &str) {
        let a = l.local_addr().unwrap();
        tokio::spawn(serve_with_limits(l, app, limits, std::future::pending()));
        let heads = [
            format!("POST {post} HTTP/1.1\r\nHost: {a}\r\n"),
            format!(
                "POST {post} HTTP/1.1\r\nHost: {a}\r\nX-CSR-Request: 1\r\n\
                 Content-Type: application/json\r\nContent-Length: 10\r\n\r\n{{"
            ),
        ];
        let start = tokio::time::Instant::now();
        let mut held = Vec::new();
        for i in 0..total {
            let mut c = connect(1 + (i / per_addr) as u8, a).await;
            c.write_all(heads[i % 2].as_bytes()).await.unwrap();
            held.push(c);
            if i + 1 == per_addr {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let mut extra = connect(1, a).await;
                assert!(closed(&mut extra, Duration::from_secs(1)).await, "limit per address");
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut extra = connect(200, a).await;
        assert!(closed(&mut extra, Duration::from_secs(1)).await, "limit in total");
        assert!(start.elapsed() < Duration::from_secs(4), "too slow for this test");
        for c in &mut held {
            assert!(!closed(c, Duration::from_millis(1)).await, "connections within the limits stay open");
        }
        // Production timers: 5 s each.
        tokio::time::sleep_until(start + Duration::from_secs(9)).await;
        for (i, c) in held.iter_mut().enumerate() {
            assert!(closed(c, Duration::from_millis(200)).await, "unfinished request {i} is closed");
        }
        // All slots are free again.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut c = connect(1, a).await;
        assert!(!closed(&mut c, Duration::from_millis(200)).await);
    }

    #[tokio::test]
    async fn audit_p3_8_production_dashboard_limits() {
        let tmp = crate::test_tmp();
        let mut cfg = crate::config::Config::default();
        cfg.dashboard.password_hash = crate::password::hash("secret").unwrap();
        let state = crate::testnode::make_state(tmp.path(), cfg);
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        state.bound_addr.set(l.local_addr().unwrap()).unwrap();
        check(l, crate::web::router(state), ServerLimits::dashboard(), 16, 128, "/api/login").await;
    }

    #[tokio::test]
    async fn audit_p4_3_production_ping_limits() {
        let tmp = crate::test_tmp();
        let node = good_node().await;
        let s = runner(tmp.path(), "inbound", &[("https://m.example".into(), monitor_key(7).1)], &node).await;
        let app = crate::ping::inbound::router(crate::ping::inbound::Responder::new(s));
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        check(l, app, ServerLimits::ping(vec![]), 4, 64, "/v1/challenge").await;
    }
}
