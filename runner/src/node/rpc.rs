//! Minimal JSON-RPC 2.0 client over HTTP (plain `reqwest` + `serde_json`).

use serde_json::{json, Value};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq)]
pub enum RpcError {
    /// Connection, HTTP or decoding failure: the node is not usable.
    Transport(String),
    /// The node answered with a JSON-RPC error object.
    Rpc { code: i64, message: String },
}

impl RpcError {
    pub fn is_method_not_found(&self) -> bool {
        matches!(self, RpcError::Rpc { code: -32601, .. })
    }
    pub fn is_transport(&self) -> bool {
        matches!(self, RpcError::Transport(_))
    }
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RpcError::Transport(m) => write!(f, "transport error: {m}"),
            RpcError::Rpc { code, message } => write!(f, "rpc error {code}: {message}"),
        }
    }
}

#[derive(Clone)]
pub struct RpcClient {
    url: String,
    http: reqwest::Client,
}

/// `localhost` becomes `127.0.0.1`: the name is never resolved.
fn fixed_host(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(mut u) if u.host_str() == Some("localhost") => match u.set_host(Some("127.0.0.1")) {
            Ok(()) => u.to_string(),
            Err(_) => url.to_string(),
        },
        _ => url.to_string(),
    }
}

impl RpcClient {
    pub fn new(url: &str) -> RpcClient {
        let http = crate::network::http_client(TIMEOUT).expect("http client");
        RpcClient {
            url: fixed_host(url),
            http,
        }
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    pub async fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
        let resp = self
            .http
            .post(&self.url)
            .json(&body)
            .send()
            .await
            .map_err(|e| RpcError::Transport(e.without_url().to_string()))?;
        if resp.status().is_redirection() {
            return Err(RpcError::Transport("unexpected redirect".into()));
        }
        if !resp.status().is_success() {
            // The error answer is not read at all.
            return Err(RpcError::Transport(format!("HTTP {}", resp.status())));
        }
        let mut v: Value = crate::network::read_json_limited(resp, crate::network::RPC_LIMIT)
            .await
            .map_err(|e| RpcError::Transport(format!("invalid response: {e}")))?;
        if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
            return Err(RpcError::Rpc {
                code: err.get("code").and_then(Value::as_i64).unwrap_or(0),
                message: err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
            });
        }
        v.get_mut("result")
            .map(Value::take)
            .ok_or_else(|| RpcError::Transport("response has neither result nor error".into()))
    }
}

/// Parses a `0x` hex quantity (also accepts a plain JSON number).
pub fn hex_u64(v: &Value) -> Option<u64> {
    match v {
        Value::String(s) => u64::from_str_radix(s.strip_prefix("0x")?, 16).ok(),
        Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

#[cfg(test)]
mod audit_rpc_tests {
    use super::*;

    #[tokio::test]
    async fn audit_p8_8_rpc_answer_over_limit_is_error() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        // An answer claiming more than RPC_LIMIT, sent without a body: it must be refused on the header alone.
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut b = [0u8; 4096];
            let _ = s.read(&mut b).await;
            let len = crate::network::RPC_LIMIT + 1024;
            let _ = s
                .write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {len}\r\n\r\n{{\"id\":1,\"result\":\"").as_bytes())
                .await;
            tokio::time::sleep(Duration::from_secs(3)).await;
        });
        let r = RpcClient::new(&url).call("get_blockchain_info", json!([])).await;
        match r {
            Err(RpcError::Transport(m)) => assert!(m.contains("limit"), "{m}"),
            other => panic!("expected a transport error, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod audit_localhost_tests {
    use super::*;

    /// Answers every request on `l` with `name` as the chain.
    fn answer(l: tokio::net::TcpListener, name: &'static str) {
        let app = axum::Router::new().route(
            "/",
            axum::routing::post(move || async move {
                axum::Json(json!({"jsonrpc": "2.0", "id": 1, "result": {"chain": name}}))
            }),
        );
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    }

    #[tokio::test]
    async fn audit_p8_1_localhost_uses_127_0_0_1() {
        let v4 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = v4.local_addr().unwrap().port();
        answer(v4, "node");
        // The IPv6 loopback address (where the host has it) must not be used for `localhost`.
        if let Ok(v6) = tokio::net::TcpListener::bind(("::1", port)).await {
            answer(v6, "other");
        }
        for name in ["localhost", "LOCALHOST"] {
            let c = RpcClient::new(&format!("http://{name}:{port}"));
            assert_eq!(c.url(), format!("http://127.0.0.1:{port}/"));
            let r = c.call("get_blockchain_info", json!([])).await.unwrap();
            assert_eq!(r["chain"], "node");
        }
        // The other accepted hosts stay as they are; any other host is refused by the config.
        for url in ["http://127.0.0.1:8114", "http://[::1]:8114"] {
            assert_eq!(RpcClient::new(url).url(), url);
        }
        for host in ["localhost.example.org", "localhost.", "127.0.0.2"] {
            let text = format!("[node]\nrpc_url = \"http://{host}:8114\"");
            assert!(crate::config::Config::parse(&text).is_err(), "{host}");
        }
    }
}
