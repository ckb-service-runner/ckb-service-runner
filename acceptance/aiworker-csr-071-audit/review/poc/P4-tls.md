# Negative result: a self-signed certificate is refused

This is not a finding. It supports the statement that both HTTP clients check TLS certificates. The server is local, and its
certificate is a normal server certificate (not a CA) for `localhost`, signed by itself.

## Command (no source file of the repository is edited)

Run from the repository root. It adds the test and the helpers in [`P4-harness.rs`](P4-harness.rs) to a throw-away copy. The
harness uses only loopback mock nodes and monitors and never starts `csr run`.

```sh
W=$(mktemp -d) && git archive 78a411b | tar -x -C "$W"
cp review/poc/P4-harness.rs "$W/runner/src/p4_poc.rs"
sed -n '/^\/\/ BEGIN TEST/,/^\/\/ END TEST/p' review/poc/P4-tls.md >> "$W/runner/src/p4_poc.rs"
printf '\n#[cfg(test)]\nmod p4_poc;\n' >> "$W/runner/src/main.rs"
cd "$W/runner" && export CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$W/target"
cargo test --offline --release -p csr --bin csr --no-run
T="$(ls "$W"/target/release/deps/csr-* | grep -v '\.d$' | head -1) --nocapture --test-threads=1"
D=$(mktemp -d) && cd "$D"
openssl req -x509 -newkey rsa:2048 -nodes -keyout k.pem -out c.pem -days 2 -subj /CN=localhost \
  -addext subjectAltName=DNS:localhost -addext basicConstraints=critical,CA:FALSE 2>/dev/null
openssl s_server -accept 127.0.0.1:18443 -cert c.pem -key k.pem -quiet >/dev/null 2>&1 & P=$!
sleep 1; (cd "$W/runner" && P4_TLS_PORT=18443 $T p4_tls); kill $P
```

```rust
// BEGIN TEST
/// Negative result: needs P4_TLS_PORT = a local TLS server with a self-signed certificate.
#[tokio::test]
async fn p4_tls_self_signed_certificate_is_refused() {
    let port = std::env::var("P4_TLS_PORT").unwrap();
    for (n, c) in [("monitor client", crate::network::http_client(Duration::from_secs(5))), ("update client", crate::update::http_client(Duration::from_secs(5)))] {
        let e = c.unwrap().get(format!("https://localhost:{port}/")).send().await.unwrap_err();
        println!("\n{n}: refused = {}, {e:?}", e.is_connect());
    }
}
// END TEST
```

## Output (30 Nov 2026, Linux x86_64, release profile)

All PoCs of this pass were extracted from their Markdown files into one copy of 78a411b and run from one build.
Except for the negative TLS result, a pass means that the problem exists. Times, ports and memory figures differ between runs.

```text
test p4_poc::p4_tls_self_signed_certificate_is_refused ... 
monitor client: refused = true, reqwest::Error { kind: Request, url: "https://localhost:18443/", source: hyper_util::client::legacy::Error(Connect, Custom { kind: Other, error: Custom { kind: InvalidData, error: InvalidCertificate(UnknownIssuer) } }) }
update client: refused = true, reqwest::Error { kind: Request, url: "https://localhost:18443/", source: hyper_util::client::legacy::Error(Connect, Custom { kind: Other, error: Custom { kind: InvalidData, error: InvalidCertificate(UnknownIssuer) } }) }
ok
test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 235 filtered out; finished in 0.01s
```
