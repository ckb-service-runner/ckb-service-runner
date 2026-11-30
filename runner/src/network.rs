//! Per-network defaults, embedded from `config/networks/`.

// Consumed by the monitor/ping code in later phases.
#![allow(dead_code)]

use serde::Deserialize;

const TESTNET: &str = include_str!("../../config/networks/testnet.toml");
const MAINNET: &str = include_str!("../../config/networks/mainnet.toml");

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkDefaults {
    pub monitor_url: String,
    pub monitor_pubkey: String,
}

impl NetworkDefaults {
    pub fn for_network(name: &str) -> NetworkDefaults {
        // devnet has no shipped defaults (no monitor); it reuses the testnet file.
        let text = if name == "mainnet" { MAINNET } else { TESTNET };
        toml::from_str(text).expect("embedded network file is valid")
    }
}

/// The monitor key in effect: the configured one, else the network default.
pub fn effective_monitor_key(cfg: &crate::config::Config) -> String {
    if cfg.monitor.pubkey.is_empty() {
        NetworkDefaults::for_network(&cfg.network).monitor_pubkey
    } else {
        cfg.monitor.pubkey.clone()
    }
}

/// False for an empty key, the secp256k1 generator point (the old placeholder) and a key that does not parse.
pub fn monitor_key_usable(pubkey: &str) -> bool {
    const GENERATOR: &str = "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    !pubkey.is_empty()
        && !pubkey.eq_ignore_ascii_case(GENERATOR)
        && crate::config::parse_pubkey(pubkey).is_ok()
}

/// Why no monitor key is usable, or `None`. Logs one warning per process.
pub fn monitor_key_problem(cfg: &crate::config::Config) -> Option<String> {
    static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if monitor_key_usable(&effective_monitor_key(cfg)) {
        return None;
    }
    let msg = format!(
        "no usable monitor key for {} (set monitor.pubkey); challenges are not answered and nothing is sent to the monitor",
        cfg.network
    );
    if !WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        tracing::warn!("{msg}");
    }
    Some(msg)
}

/// The HTTP client for every outgoing request: no proxy variables, no redirects.
pub fn http_client(timeout: std::time::Duration) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(timeout)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("http client: {e}"))
}

/// Error for a redirect answer.
pub fn check_no_redirect(resp: &reqwest::Response) -> Result<(), String> {
    if resp.status().is_redirection() {
        return Err("unexpected redirect".into());
    }
    Ok(())
}

/// Limit for monitor check-in, identity, attest and `/v1/monitor` answers.
pub const MONITOR_SMALL_LIMIT: usize = 16 * 1024;
/// Limit for all other monitor answers.
pub const MONITOR_LIMIT: usize = 256 * 1024;
/// Limit for node RPC answers.
pub const RPC_LIMIT: usize = 32 * 1024 * 1024;

/// Reads an answer body of at most `limit` bytes. A larger `Content-Length` is refused without reading;
/// without a length the reading stops as soon as more than `limit` bytes arrived.
pub async fn read_body_limited(mut resp: reqwest::Response, limit: usize) -> Result<bytes::Bytes, String> {
    let too_big = || format!("answer is larger than the limit of {limit} bytes");
    if resp.content_length().is_some_and(|n| n > limit as u64) {
        return Err(too_big());
    }
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match resp.chunk().await {
            Ok(Some(c)) => {
                if buf.len().checked_add(c.len()).is_none_or(|n| n > limit) {
                    return Err(too_big());
                }
                buf.extend_from_slice(&c);
            }
            Ok(None) => return Ok(bytes::Bytes::from(buf)),
            Err(e) => return Err(format!("reading answer: {}", e.without_url())),
        }
    }
}

/// `read_body_limited` followed by JSON parsing.
pub async fn read_json_limited<T: serde::de::DeserializeOwned>(
    resp: reqwest::Response,
    limit: usize,
) -> Result<T, String> {
    let body = read_body_limited(resp, limit).await?;
    serde_json::from_slice(&body).map_err(|e| format!("invalid JSON answer (line {}, column {})", e.line(), e.column()))
}

/// Switched on by the release that deploys mainnet (decision D5 B).
pub fn mainnet_runtime_unlocked() -> bool {
    false
}

/// Shown and returned while registration is not available on mainnet (0.5.1).
pub const MAINNET_LOCKED_MSG: &str = "Mainnet: node dashboard and ranking only. Registration and service jobs start with CSR 1.x, once the network has 20 ranked runners and 4 months of monitor history. Nothing needs to be funded now.";

/// `Some(message)` while registration, renewal and consent are not available on this network: mainnet before
/// the runtime is unlocked (the CSR scripts are not deployed there yet).
pub fn registration_locked(network: &str) -> Option<&'static str> {
    (network == "mainnet" && !mainnet_runtime_unlocked()).then_some(MAINNET_LOCKED_MSG)
}

#[cfg(test)]
mod lock_tests {
    #[test]
    fn registration_locked_only_on_mainnet() {
        assert!(super::registration_locked("mainnet").is_some());
        assert!(super::registration_locked("testnet").is_none());
        assert!(super::registration_locked("devnet").is_none());
    }
}

#[cfg(test)]
mod audit_reader_tests {
    use super::*;
    use axum::{body::Body, routing::get, Router};

    async fn serve(len_header: bool, size: usize) -> String {
        let app = Router::new().route(
            "/",
            get(move || async move {
                let data = vec![b'a'; size];
                if len_header {
                    axum::response::Response::new(Body::from(data))
                } else {
                    let chunks: Vec<Result<Vec<u8>, std::io::Error>> =
                        data.chunks(100).map(|c| Ok(c.to_vec())).collect();
                    axum::response::Response::new(Body::from_stream(futures_util::stream::iter(chunks)))
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        url
    }

    async fn fetch(url: &str) -> reqwest::Response {
        http_client(std::time::Duration::from_secs(5)).unwrap().get(url).send().await.unwrap()
    }

    #[tokio::test]
    async fn audit_c_reader_rejects_large_content_length() {
        let r = fetch(&serve(true, 5000).await).await;
        assert_eq!(r.content_length(), Some(5000));
        let e = read_body_limited(r, 1000).await.unwrap_err();
        assert!(e.contains("1000"), "{e}");
    }

    #[tokio::test]
    async fn audit_c_reader_stops_at_limit_without_length() {
        let r = fetch(&serve(false, 5000).await).await;
        assert_eq!(r.content_length(), None);
        let e = read_body_limited(r, 1000).await.unwrap_err();
        assert!(e.contains("1000"), "{e}");
    }

    #[tokio::test]
    async fn audit_c_reader_accepts_body_at_limit() {
        for with_len in [true, false] {
            let r = fetch(&serve(with_len, 1000).await).await;
            assert_eq!(read_body_limited(r, 1000).await.unwrap().len(), 1000);
        }
        let r = fetch(&serve(true, 1001).await).await;
        assert!(read_body_limited(r, 1000).await.is_err());
    }
}
