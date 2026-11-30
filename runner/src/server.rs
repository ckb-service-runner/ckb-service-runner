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
