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
    /// Addresses (reverse proxies) that are only subject to the total limit. For their requests the client
    /// address is the one in `X-Forwarded-For`, and `per_client_requests` is counted for it.
    pub exempt: Vec<IpAddr>,
    /// A response that the client does not read: the connection is closed when no byte could be written for
    /// this long.
    pub write_timeout: Duration,
    /// The longest life of a connection (`None`: no limit; the dashboard keeps event streams open).
    pub max_lifetime: Option<Duration>,
    /// Whether a connection may carry more than one request.
    pub keep_alive: bool,
    /// Requests on one connection; the response to the last one says `Connection: close`.
    pub max_requests: usize,
    /// Requests of one client address (see `exempt`) that are being handled (read, processed) at the same
    /// time; more get `429` and keep their connection.
    pub per_client_requests: usize,
}

impl ServerLimits {
    pub fn dashboard() -> ServerLimits {
        ServerLimits {
            total: 128,
            per_addr: 16,
            header_timeout: Duration::from_secs(5),
            body_timeout: Duration::from_secs(5),
            exempt: Vec::new(),
            write_timeout: Duration::from_secs(15),
            max_lifetime: None,
            keep_alive: true,
            max_requests: 1000,
            per_client_requests: 16,
        }
    }

    /// The reverse proxies in front of the server (`dashboard.trusted_proxies`).
    pub fn with_proxies(mut self, proxies: Vec<IpAddr>) -> ServerLimits {
        self.exempt = proxies;
        self
    }

    pub fn ping(exempt: Vec<IpAddr>) -> ServerLimits {
        ServerLimits {
            total: 64,
            per_addr: 4,
            header_timeout: Duration::from_secs(5),
            body_timeout: Duration::from_secs(5),
            exempt,
            write_timeout: Duration::from_secs(5),
            // A check is one small exchange: one request per connection, and the connection does not outlive it.
            max_lifetime: Some(Duration::from_secs(20)),
            keep_alive: false,
            max_requests: 1,
            per_client_requests: 4,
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

/// The client of a request: the peer, or, when the peer is one of `proxies`, the last `X-Forwarded-For`
/// entry that is not a proxy itself (the one the proxy added).
pub fn forwarded_client(peer: IpAddr, xff: Option<&str>, proxies: &[IpAddr]) -> IpAddr {
    let is_proxy = |ip: IpAddr| proxies.iter().any(|t| addr_key(*t) == addr_key(ip));
    if !is_proxy(peer) {
        return peer;
    }
    let Some(xff) = xff else { return peer };
    for e in xff.rsplit(',').take(16) {
        match e.trim().parse::<IpAddr>() {
            Ok(ip) if is_proxy(ip) => continue,
            Ok(ip) => return ip,
            Err(_) => return peer,
        }
    }
    peer
}

/// Requests being handled, per client address.
type Inflight = Arc<Mutex<HashMap<IpAddr, usize>>>;

struct RequestSlot {
    map: Inflight,
    key: IpAddr,
}

impl RequestSlot {
    fn take(map: &Inflight, key: IpAddr, max: usize) -> Option<RequestSlot> {
        let mut m = map.lock().unwrap();
        let n = m.entry(key).or_insert(0);
        if *n >= max {
            return None;
        }
        *n += 1;
        Some(RequestSlot { map: map.clone(), key })
    }
}

impl Drop for RequestSlot {
    fn drop(&mut self) {
        let mut m = self.map.lock().unwrap();
        if let Some(n) = m.get_mut(&self.key) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                m.remove(&self.key);
            }
        }
    }
}

/// A stream whose writes must make progress: when a write or flush is pending and not one byte was
/// accepted for `limit`, every call fails with `TimedOut`, so the connection ends and frees its slot.
struct WriteDeadline<S> {
    inner: S,
    limit: Duration,
    timer: Option<std::pin::Pin<Box<tokio::time::Sleep>>>,
}

impl<S> WriteDeadline<S> {
    fn new(inner: S, limit: Duration) -> Self {
        WriteDeadline { inner, limit, timer: None }
    }

    /// Called when a write call is pending: starts the timer, or fails when it has run out.
    fn pending(&mut self, cx: &mut std::task::Context<'_>) -> std::io::Result<()> {
        let limit = self.limit;
        let t = self.timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        if t.as_mut().poll(cx).is_ready() {
            return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "write timeout"));
        }
        Ok(())
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for WriteDeadline<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WriteDeadline<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        match std::pin::Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(r) => {
                if matches!(r, Ok(n) if n > 0) {
                    self.timer = None;
                }
                Poll::Ready(r)
            }
            Poll::Pending => match self.pending(cx) {
                Ok(()) => Poll::Pending,
                Err(e) => Poll::Ready(Err(e)),
            },
        }
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        match std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs) {
            Poll::Ready(r) => {
                if matches!(r, Ok(n) if n > 0) {
                    self.timer = None;
                }
                Poll::Ready(r)
            }
            Poll::Pending => match self.pending(cx) {
                Ok(()) => Poll::Pending,
                Err(e) => Poll::Ready(Err(e)),
            },
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        match std::pin::Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(r) => {
                self.timer = None;
                Poll::Ready(r)
            }
            Poll::Pending => match self.pending(cx) {
                Ok(()) => Poll::Pending,
                Err(e) => Poll::Ready(Err(e)),
            },
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        match std::pin::Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Ready(r) => Poll::Ready(r),
            Poll::Pending => match self.pending(cx) {
                Ok(()) => Poll::Pending,
                Err(e) => Poll::Ready(Err(e)),
            },
        }
    }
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
    let inflight: Inflight = Arc::default();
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
        let inflight = inflight.clone();
        let mut stop = stop_rx.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let body_timeout = limits.body_timeout;
            let served = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let svc_limits = limits.clone();
            let svc = service_fn(move |req: Request<Incoming>| {
                let mut app = app.clone();
                let limits = svc_limits.clone();
                let inflight = inflight.clone();
                let served = served.clone();
                async move {
                    let (mut parts, body) = req.into_parts();
                    // The client of the request: behind a reverse proxy, the address the proxy reports.
                    let xff = parts.headers.get("x-forwarded-for").and_then(|v| v.to_str().ok());
                    let client = forwarded_client(peer.ip(), xff, &limits.exempt);
                    let Some(_req_slot) = RequestSlot::take(&inflight, addr_key(client), limits.per_client_requests) else {
                        let mut r = axum::response::Response::new(Body::from("too many requests\n"));
                        *r.status_mut() = axum::http::StatusCode::TOO_MANY_REQUESTS;
                        r.headers_mut().insert(axum::http::header::RETRY_AFTER, axum::http::HeaderValue::from_static("1"));
                        r.headers_mut().insert(axum::http::header::CONNECTION, axum::http::HeaderValue::from_static("close"));
                        return Ok(r);
                    };
                    parts.extensions.insert(ConnectInfo::<SocketAddr>(peer));
                    let req = Request::from_parts(parts, timed_body(body, body_timeout));
                    let mut resp = app.call(req).await;
                    if served.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1 >= limits.max_requests {
                        if let Ok(r) = resp.as_mut() {
                            r.headers_mut().insert(axum::http::header::CONNECTION, axum::http::HeaderValue::from_static("close"));
                        }
                    }
                    resp
                }
            });
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(limits.header_timeout)
                .keep_alive(limits.keep_alive)
                .serve_connection(TokioIo::new(WriteDeadline::new(stream, limits.write_timeout)), svc);
            tokio::pin!(conn);
            let lifetime = async {
                match limits.max_lifetime {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = conn.as_mut() => {}
                _ = lifetime => {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(Duration::from_secs(1), conn.as_mut()).await;
                }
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

#[cfg(all(test, target_os = "linux"))]
mod scan_g5_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpSocket, TcpStream};

    async fn dashboard_app(tmp: &std::path::Path) -> (Router, TcpListener) {
        let mut cfg = crate::config::Config::default();
        cfg.dashboard.password_hash = crate::password::hash("secret").unwrap();
        let state = crate::testnode::make_state(tmp, cfg);
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        state.bound_addr.set(l.local_addr().unwrap()).unwrap();
        (crate::web::router(state), l)
    }

    async fn status_of(a: SocketAddr, req: &str) -> Option<String> {
        let mut c = TcpStream::connect(a).await.ok()?;
        c.write_all(req.as_bytes()).await.ok()?;
        let mut b = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(2), c.read(&mut b)).await.ok()?.ok()?;
        Some(String::from_utf8_lossy(&b[..n]).lines().next().unwrap_or("").to_string())
    }

    /// Rule: a client that does not read its responses loses its connection (a write deadline).
    #[tokio::test]
    async fn scan_c53_unread_responses_free_the_slot() {
        let tmp = crate::test_tmp();
        let (app, l) = dashboard_app(tmp.path()).await;
        let a = l.local_addr().unwrap();
        tokio::spawn(serve_with_limits(l, app, ServerLimits::dashboard(), std::future::pending()));
        // 16 connections (the limit of one address) with a tiny receive window ask for the big page many
        // times, and never read.
        let req = format!("GET /app.js HTTP/1.1\r\nHost: {a}\r\n\r\n").repeat(250);
        let mut held = Vec::new();
        for _ in 0..16 {
            let s = TcpSocket::new_v4().unwrap();
            s.set_recv_buffer_size(2048).unwrap();
            let mut c = s.connect(a).await.unwrap();
            c.write_all(req.as_bytes()).await.unwrap();
            held.push(c);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(status_of(a, &format!("GET /healthz HTTP/1.1\r\nHost: {a}\r\n\r\n")).await, None, "the address is full");
        // The write deadline (15 s) frees the slots.
        tokio::time::sleep(Duration::from_secs(17)).await;
        let st = status_of(a, &format!("GET /healthz HTTP/1.1\r\nHost: {a}\r\n\r\n")).await;
        assert_eq!(st.as_deref(), Some("HTTP/1.1 200 OK"), "slots of unread connections are free again");
        drop(held);
    }

    /// Rule: the ping listener serves one request per connection and a connection does not live long.
    #[tokio::test]
    async fn scan_c33_ping_connection_does_not_stay_open() {
        let tmp = crate::test_tmp();
        let (app, l) = dashboard_app(tmp.path()).await;
        let a = l.local_addr().unwrap();
        tokio::spawn(serve_with_limits(l, app, ServerLimits::ping(vec![]), std::future::pending()));
        // A complete request is answered, and then the connection is closed: it cannot be kept with small requests.
        let mut c = TcpStream::connect(a).await.unwrap();
        c.write_all(format!("GET /healthz HTTP/1.1\r\nHost: {a}\r\n\r\n").as_bytes()).await.unwrap();
        let mut b = [0u8; 1024];
        let n = c.read(&mut b).await.unwrap();
        assert!(String::from_utf8_lossy(&b[..n]).starts_with("HTTP/1.1 200"));
        let r = tokio::time::timeout(Duration::from_secs(1), c.read(&mut b)).await;
        assert!(matches!(r, Ok(Ok(0)) | Ok(Err(_))), "the connection is closed after its one request: {r:?}");
        // The limit of connections per address and in total is still the production one.
        let l = ServerLimits::ping(vec![]);
        assert_eq!((l.per_addr, l.total, l.keep_alive, l.max_requests), (4, 64, false, 1));
        assert!(l.max_lifetime.is_some() && l.max_lifetime.unwrap() <= Duration::from_secs(30));
    }

    /// Rule: behind a reverse proxy one client address cannot use up the connections of the proxy.
    #[tokio::test]
    async fn scan_c56_one_proxied_client_cannot_use_all_slots() {
        let tmp = crate::test_tmp();
        let (app, l) = dashboard_app(tmp.path()).await;
        let a = l.local_addr().unwrap();
        let limits = ServerLimits { total: 30, exempt: vec!["127.0.0.1".parse().unwrap()], ..ServerLimits::dashboard() };
        tokio::spawn(serve_with_limits(l, app, limits, std::future::pending()));
        // The attacker's requests come through the proxy (127.0.0.1) and never finish their bodies.
        let mut held = Vec::new();
        for _ in 0..60 {
            let Ok(mut c) = TcpStream::connect(a).await else { continue };
            let _ = c
                .write_all(
                    format!(
                        "POST /api/login HTTP/1.1\r\nHost: {a}\r\nX-Forwarded-For: 203.0.113.9\r\nX-CSR-Request: 1\r\n\
                         Content-Type: application/json\r\nContent-Length: 10\r\n\r\n{{"
                    )
                    .as_bytes(),
                )
                .await;
            held.push(c);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        // The operator's request through the same proxy is served.
        let st = status_of(a, &format!("GET /healthz HTTP/1.1\r\nHost: {a}\r\nX-Forwarded-For: 198.51.100.7\r\n\r\n")).await;
        assert_eq!(st.as_deref(), Some("HTTP/1.1 200 OK"));
        drop(held);
    }
}
