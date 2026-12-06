# Scan candidates, group g5-dashboard-ping: Dashboard, ping listener and CLI output

Unverified output of the Claude Security plugin scan of commit `dfcee63` (6 Dec 2026). Every statement here is a
claim to check against the code, not a fact. Line numbers refer to `dfcee63`.

## C3: Sending `payout` as a JSON array changes the sweep address without the required password re-entry

- Location: `runner/src/web/settings.rs:93` (put)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-863 (also CWE-288, CWE-306); reports merged: 4
- Preconditions:
  - The attacker holds a valid session cookie and its CSRF token, but not the password
  - The runner wallet holds at least about 161 spendable CKB
  - The node answers, and no other wallet transaction is pending
- Impact: Irreversible loss of almost all CKB in the runner hot wallet. It defeats the control meant to stop a stolen session from redirecting funds.

Rationale: Source: the body of PUT /api/settings from a holder of a session cookie and CSRF token who does not know the password. Sink: the step-up check calls `Value::get("sweep_address")` on `payout`. On a JSON array this returns None, so `check_password` is skipped. merge() then inserts the array unchanged. Serde-derived structs with named fields also implement visit_seq, and serde_json's Value::deserialize_struct sends arrays to it. The array therefore fills PayoutCfg by field order (lock_args, sweep_address, threshold, amount), and the container-level `default` fills any missing elements. PayoutCfg has no custom deserializer, flatten or untagged attribute. PayoutCfg::validate only checks the address format and the amounts. adopt_config makes the new value live at once. The sweeper runs about every 60 s, independently of the runtime. I found no mainnet gate in Sweeper, wallet::sweep, connect_wallet or wallet_send. I did not run this; the serde behaviour comes from knowledge of the library, because its source is outside the repository. Also CWE-288: The source is the JSON body of PUT /api/settings. The check at line 93 only finds `sweep_address` when `payout` is an object, but `merge` and `serde_json::from_value` at line 109 also accept an array, and the sweeper then signs transfers to the new address. serde's derived Deserialize accepts a sequence for a named struct, and serde_json's Value passes arrays to it. `default` fills any missing elements, and `deny_unknown_fields` does not block sequences. PayoutCfg has no custom deserializer. A comment in this repository's runner/src/monitor/mod.rs (line 121), and a test there, confirm this serde behaviour for another derived struct. Config::validate only checks that the address is valid for the network and that the amounts are in range. The auth guard needs only the cookie and CSRF token. The only re-check test (audit_p3_4_send_needs_password_again) uses the object form. I did not run the request.

Exploit scenario: An attacker gets a logged-in tab's cookie and token, for example from an unattended browser or by sniffing the plain-HTTP traffic of a LAN-bound dashboard after login. They send PUT /api/settings with {"payout":["","<attacker address>",161,61]}, using larger amounts for a full wallet. No password is asked for. Within about a minute the runner signs a sweep to the attacker, and repeats it until the balance is below the threshold.

Evidence (as the scan quoted it, line numbers may have moved):

    settings.rs:91-95  let new_sweep = p.get("payout").and_then(|v| v.get("sweep_address")).map(...); if let Some(new_sweep) = new_sweep { ... check_password ... }
    settings.rs:40-43  merge(): `_ => { b.insert(k, v); }` replaces the payout object with whatever type was sent
    settings.rs:109  *c = serde_json::from_value(v)
    config.rs:138-149  #[derive(Deserialize)] #[serde(deny_unknown_fields, default)] struct PayoutCfg { lock_args, sweep_address, sweep_threshold_ckb, sweep_amount_ckb }
    settings.rs:82-84  `dashboard` is required to be an object; `payout` has no such check
    run.rs:523-524  sweeper.step(&state, &cfg) reads the live config every tick
    wallet.rs:171  chain.wallet_send(journal::SWEEP, lock, amount)

Snippet:

            .and_then(|v| v.get("sweep_address"))

Scan recommendation: Reject any `payout` value that is not a JSON object, as is already done for `dashboard`. More robustly, build the merged Config first, compare its typed `payout.sweep_address` with the current one, and require the password before saving if they differ. Make that comparison again under the file lock. Add a regression test that sends the array form. Also CWE-288: Compare the resulting configs instead of the shape of the patch. Inside the `Config::update_file` closure, deserialize the merged config and compare its `payout.sweep_address` with the address in the file just read under the lock. If it changed, refuse unless this request's password was verified. Also reject any top-level config section that is not an object, except list settings such as `monitors`, and add tests for array, empty-array and null payouts.

## C30: Sending `payout` as a JSON array changes the sweep address without the password, so a session alone can drain the runner wallet

- Location: `runner/src/web/settings.rs:109` (put)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-288 (also CWE-863); reports merged: 1
- Preconditions:
  - The attacker can use a valid dashboard session and its CSRF token but does not know the password
  - The runner wallet holds more than the lowest allowed sweep threshold (161 CKB)
- Impact: Loss of nearly all spendable CKB in the runner hot wallet, and of later earnings until the operator notices. This defeats the documented rule that changing the sweep address needs the password again, and no login limit applies because no password is checked.

Rationale: The source is the JSON body of PUT /api/settings. The password check looks for the new address only with `p.get("payout").and_then(|v| v.get("sweep_address"))`, which is None when `payout` is an array. `merge` then replaces the payout object with that array, and the sink `serde_json::from_value` accepts it. PayoutCfg uses derived Deserialize with named fields and no flatten, and serde_json passes an array to the derived `visit_seq`, which fills the fields in order: lock_args, sweep_address, sweep_threshold_ckb, sweep_amount_ckb. `dashboard` is refused unless it is an object, but `payout` has no such check. I checked the struct, its serde attributes and validation, and the locked versions (serde 1.0.229, serde_json 1.0.154). The serde behaviour is from knowledge of those libraries; nothing was run. Also CWE-863: Source: the JSON body of PUT /api/settings. The second password check only runs if `payout.get("sweep_address")` finds a value, and serde_json's `Value::get` with a string key returns None for an array. Sink: `merge` then replaces the whole payout object with the array, and `serde_json::from_value` builds `PayoutCfg` from it by field position. serde-derived structs accept sequences, and `deny_unknown_fields` and `default` do not prevent that. The project states this behaviour itself at runner/src/monitor/mod.rs:121 ("serde would also accept [lat, lon]"). I checked that PayoutCfg and Config use a plain derive with no flatten or custom deserializer, that `validate` only sees the finished struct, and that `put` requires an object for `dashboard` but not for `payout`. I read the code but did not run the request. The serde_json source is outside the scan root, so its sequence handling is confirmed only by the project's own comment and known serde behaviour.

Exploit scenario: An attacker uses a logged-in dashboard session without knowing the password, for example an unlocked browser tab or a stolen cookie and CSRF token. They send PUT /api/settings with {"payout": ["", "<attacker address>", 161, 61]}, choosing amounts that fit the balance shown by /api/wallet. The server saves the address without asking for the password. The automatic sweep then sends CKB to the attacker, and repeats while the balance stays at or above the threshold. The sweeper also runs on mainnet and while the service runtime is off.

Evidence (as the scan quoted it, line numbers may have moved):

    runner/src/web/routes.rs:33 PUT /api/settings is routed to settings::put
    runner/src/web/auth.rs:643 guard needs only the session cookie and its CSRF token
    runner/src/web/settings.rs:91 the new address is looked up by key, so an array payout gives None
    runner/src/web/settings.rs:95 the block that calls check_password is skipped
    runner/src/web/settings.rs:108 merge calls settings.rs:41-42, which replaces the payout object with the array
    runner/src/web/settings.rs:109 from_value fills PayoutCfg (runner/src/config.rs:137-149) from the array by position
    runner/src/config.rs:618 validation checks only the address format and the amount limits
    runner/src/web/settings.rs:129 adopt_config makes the new address live
    runner/src/run.rs:208 the sweeper calls wallet::sweep
    runner/src/wallet.rs:171 wallet_send signs and sends the CKB to the new address

Snippet:

            *c = serde_json::from_value(v).map_err(|e| format!("invalid settings: {e}"))?;

Scan recommendation: Compare the resulting configuration, not the shape of the request. Build the new Config first and require the password whenever its payout.sweep_address differs from the current one, before saving. Make this comparison inside Config::update_file against the value read from the file, so that it cannot be raced. Also refuse any settings section that is not a JSON object, as already done for `dashboard`, and add a test that sends payout as an array. Also CWE-863: Require `payout` to be a JSON object, as is done for `dashboard`, and preferably require every section to be one. Also base the check on the result: build the merged config first, compare its `payout.sweep_address` with the current one, and ask for the password whenever they differ. Repeat the comparison inside the update_file closure. Add a regression test that sends the array form.

## C17: Small JSON login bodies can exceed the runner's 256 MiB memory limit without a login

- Location: `runner/src/web/auth.rs:779` (login)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-770; reports merged: 2
- Preconditions:
  - The attacker can connect to the dashboard: any local user with the default loopback bind, or LAN or proxy clients if it is exposed
  - A password is set if two login bodies must overlap; a single deeply nested body may be enough either way
  - For a forced kill, the service has the Linux unit's MemoryMax=256M and not enough swap
- Impact: A client without the password can repeatedly stop the whole runner, including the dashboard, node checks, job processing and wallet tracking. After a crash, interrupted job starts remain counted (run.rs:778-784 and db.rs:1424-1434), so this also affects job handling.

Rationale: Source: the body of an unauthenticated POST /api/login. Sink: the handler parses it as a general serde_json Value before the login limiter runs. CSR sets no smaller limit, so axum's default of 2 MB applies. Each one-entry object such as {"":0} allocates a BTreeMap leaf. From the type layouts, I calculated about 632 bytes per leaf, or about 640 bytes allocated. Flat objects use 7 bytes of JSON each, so one 2 MB body needs about 200 MB. Objects nested below serde_json's depth limit use about 5 bytes per level, or about 265 MB. The login keeps the parsed body during the password hash and the 500 ms wait, so two requests can overlap. Not settled: I did not run this. The sizes are calculated, and the result depends on the allocator and swap. With swap, the process may slow down instead of being killed. Windows has no service memory limit. I checked that requests from other websites are refused before parsing, so the attacker needs direct access.

Exploit scenario: A local account, or a LAN client if the dashboard is exposed, sends two parallel POST /api/login requests. Each has X-CSR-Request: 1, Content-Type: application/json, an allowed Host and about 2 MB of one-entry objects. Both parsed bodies are in memory together while the first login waits. The process passes MemoryMax=256M, and systemd can kill it. It restarts after 5 s with an empty login limiter, so the attacker can repeat this.

Evidence (as the scan quoted it, line numbers may have moved):

    auth.rs:775-784    Json<Value> is parsed before check_password reserves an attempt; body stays in memory during that call
    auth.rs:638-641    /api/login needs no session, only X-CSR-Request or a matching Origin
    auth.rs:759-769    the password hash and a 500 ms wait happen while the body is held
    auth.rs:108        MAX_WAITING_LOGINS = 4
    no DefaultBodyLimit or other request body limit is set in runner/src
    Cargo.lock: serde_json has no indexmap dependency, so Map is a BTreeMap
    main.rs:593        current-thread runtime
    config/csr@.service: MemoryMax=256M, Restart=on-failure, RestartSec=5

Snippet:

        Json(body): Json<Value>,

Scan recommendation: Set a small DefaultBodyLimit for all dashboard routes, such as 4 KiB for login and 64 KiB elsewhere. Use typed request structs with deny_unknown_fields instead of Value, including for the open consent-message route. Reserve a login attempt before reading the body, and free the parsed body before hashing.

## C56: Behind a reverse proxy, one unauthenticated client can use all 16 dashboard connection slots and lock the operator out

- Location: `runner/src/run.rs:700` (run)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-770; reports merged: 1
- Preconditions:
  - The dashboard is reachable through a reverse proxy, the deployment that docs/install.md recommends for remote access
  - The proxy streams request bodies upstream instead of buffering them (the default for Caddy, Traefik and HAProxy; nginx needs proxy_request_buffering off)
  - The attacker can reach the proxy
- Impact: Denial of service of the dashboard for every user behind the proxy, including the operator, for as long as the attacker keeps going. The runner's background tasks keep working, so only the availability of the management interface is affected.

Rationale: The dashboard counts its per-address connection limit (16) by TCP peer address. It ignores dashboard.trusted_proxies, so behind the documented reverse proxy every remote client is counted as the proxy. An unauthenticated attacker who sends 16 requests with unfinished bodies through a proxy that streams request bodies holds every slot. The server closes each further connection as soon as it is accepted, so the operator gets 502s until the attacker stops. Points 3 and 4 depend on the deployment: the dashboard must sit behind a reverse proxy (non-default, but install.md recommends it for remote access), and that proxy must stream request bodies upstream. Caddy, Traefik and HAProxy stream by default; nginx with its default request buffering would mostly absorb slow bodies. Proxy behaviour is outside the repository, so it could not be confirmed from the code. The ping listener passes its trusted proxies as exempt (run.rs:728), but the dashboard has no equivalent.

Exploit scenario: The operator exposes the dashboard through Caddy on the same host (trusted_proxies = ["127.0.0.1"]). An attacker on the internet sends 16 requests every 4-5 seconds, each `POST /api/login` with `X-CSR-Request: 1`, `Content-Length: 10` and only one byte of body. Caddy opens 16 upstream connections from 127.0.0.1 and streams the partial bodies. All 16 per-address slots stay full, so the backend closes each new connection from 127.0.0.1 at once. The operator's browser, and any SSH tunnel that also arrives from 127.0.0.1, gets 502 errors and cannot log in, send CKB, change settings or install updates while the attack lasts. The attack needs about 3 requests per second from a single IP and no credentials.

Evidence (as the scan quoted it, line numbers may have moved):

    docs/install.md:129-139 recommends a TLS reverse proxy for remote access, with `[dashboard] trusted_proxies = ["127.0.0.1"]`; runner/src/config.rs:54 defines dashboard.trusted_proxies, which is used only for X-Forwarded-For in the login limiter (runner/src/web/auth.rs:738-743); runner/src/run.rs:700 starts the dashboard with ServerLimits::dashboard(), whose fields are set at runner/src/server.rs:37-44 (per_addr 16, exempt empty, trusted_proxies not passed), unlike the ping listener at run.rs:728 (ServerLimits::ping(responder.trusted())); runner/src/server.rs:162 take_slot(&counts, &limits, peer.ip()) keys the slot by the TCP peer, which is the proxy; server.rs:104-107 closes connection 17 from that key at once (server.rs:163); server.rs:115-131 timed_body allows 5 s after the headers for the body; runner/src/web/auth.rs:639 the guard lets POST /api/login through when the attacker adds X-CSR-Request; auth.rs:779 the Json<Value> extractor waits for the body before the login limiter reserves anything (auth.rs:745), so these requests are not counted or throttled

Snippet:

                crate::server::ServerLimits::dashboard(),

Scan recommendation: Exempting the proxy from the per-address limit, as the ping listener does, would only move the problem to the 128 total. Instead, limit concurrent in-flight requests and body read time per client address resolved from X-Forwarded-For (client_ip with dashboard.trusted_proxies) after the headers arrive. Answer requests over the limit with 429 instead of closing the shared proxy connection. Use a much shorter body timeout and a small body limit for unauthenticated endpoints such as /api/login and /api/logout. Document in install.md that the proxy must buffer request bodies (nginx proxy_request_buffering on, Caddy request_buffers) and should apply its own per-client connection limit.

## C12: Unauthenticated junk requests can erase the runner's log history

- Location: `runner/src/ping/inbound.rs:381` (challenge)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-779; reports merged: 2
- Preconditions:
  - The ping listener is on (join on, mode inbound or both) and the attacker can reach it
  - The log level is info or more detailed (info is the default)
- Impact: An anonymous remote client can remove the operator's local record of security and wallet events and hide current errors on the dashboard. It also causes constant synchronous disk writes on the runner's single-threaded runtime.

Rationale: Source: any client that can reach POST /v1/challenge, with no signature needed. Sink: each request rejected by process writes a log line at the default level. Malformed requests such as {} are never charged and keep the connection open, so the request rate is not limited. Two log files of at most 10 MiB each are kept, so later rotations remove older events. I estimated about 90 bytes per line by counting the characters in the default format, but did not measure it. At that size, about 230,000 requests replace both files. About 6,000 fill the 512 KiB the dashboard reads, even when it shows only errors. How fast this happens depends on the link and the host.

Exploit scenario: A client opens up to four connections to port 8131 and repeatedly posts {}. The first few thousand requests push earlier warnings and errors out of the dashboard log view. After more requests, rotation replaces csr.log.1 and then csr.log. Earlier entries, such as failed dashboard logins and wallet or settlement errors, are gone from both files. The same lines also go to stderr, so journal rate limits may drop real messages during the flood.

Evidence (as the scan quoted it, line numbers may have moved):

    inbound.rs:181    malformed JSON => 400 bad_request, before any address is charged
    inbound.rs:380-383 every error from process writes an info line
    inbound.rs:320-323 only a 429 closes the connection; 400 and 403 keep it open
    logs.rs:59-60     MAX_LOG_BYTES = 10 MiB; TAIL_BYTES = 512 KiB
    logs.rs:72-76,90-99 only one old file (log.1) is kept, and rotation replaces it
    logs.rs:125-130   each line is written synchronously to stderr and the file
    logs.rs:206-247   the dashboard reads the last 512 KiB before filtering by level
    config.rs:284-289 the default level is info

Snippet:

                tracing::info!("ping challenge rejected: {}", e.1);

Scan recommendation: Do not write one line per rejected unauthenticated request. Count rejections and log a short summary at a fixed interval, or use debug level with a strict limit. Limit malformed requests without using the monitor's allowance, and close the connection after a few errors. Keep security events in a separate log that this traffic cannot rotate.

## C32: Relayed monitor challenges use up the per-monitor quota, so the real monitor gets 429

- Location: `runner/src/ping/inbound.rs:273` (answer_challenge)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-645 (also CWE-294); reports merged: 1
- Preconditions:
  - ranking.join is on and ping_mode is inbound or both (inbound is the code default; the installers write outbound)
  - The attacker can get about 30 fresh challenges signed by a monitor key the victim trusts, then about one every 2 s
- Impact: An unauthenticated remote client can block the monitor's reachability checks on inbound-mode runners for as long as it can collect challenges. Failed checks can lower availability and rank. runner/src/attest.rs:204-206 says attestations need successful checks in the last 24 hours, so a long block can also stop renewal.

Rationale: Source: any internet client of POST /v1/challenge that holds fresh challenges signed by the monitor. Sink: the single 30-token, 0.5/s bucket for that monitor key. The signed text does not name a runner, so a challenge issued to anyone passes at every runner. Replay checks stop only a second successful use of one nonce at one runner, so distinct challenges each take a token. A quota refusal releases the nonce, so the attacker can retry a refused challenge until the next token appears. The genuine monitor uses the same bucket and gets 429. Not settled: how quickly the monitor issues challenges, because its code is not in the repository. spec/ping-protocol.md section 5 returns a signed challenge for each accepted check-in. The only limit it gives is one use per service key and ts, and service keys cost nothing to create. A per-IP limit on the monitor would raise the cost. How the monitor scores a 429 is also not visible. Also CWE-294: Source: fresh monitor-signed challenges relayed by an attacker to the public ping listener. Sink: the quota for that monitor key, shared by all senders. A challenge names no runner, so one issued elsewhere passes the signature, freshness and new-nonce checks and uses one of the victim's 30 tokens, which refill at one every 2 seconds. Open point: the attacker must obtain enough different fresh challenges, and the monitor's issue rate is not in this repository. I checked the runner's challenge format, nonce handling, quota and outbound check-in. None of them ties a challenge to its recipient. docs/security-model.md lists naming the runner in challenges as not done.

Exploit scenario: The attacker creates service keys, posts check-ins to the monitor and collects about 30 signed challenges, then about one new challenge every 2 s. The attacker finds inbound runners through the endpoint field in on-chain registry cells. It posts the same challenges to each runner's port 8131 within their 60 s lifetime, retrying refused ones. Each runner's bucket stays empty, and the monitor's own challenge gets 429 and Connection: close. One set of challenges works against all inbound runners that trust that monitor.

Evidence (as the scan quoted it, line numbers may have moved):

    inbound.rs:26-27  KEY_BURST: f64 = 30.0; KEY_REFILL = Duration::from_secs(2)
    inbound.rs:269     if !state.reserve_ping_nonce(&c.nonce, now) { ... "replay" }
    inbound.rs:273     if !q.allow(&signer_key) {
    inbound.rs:274         state.release_ping_nonce(&c.nonce);
    inbound.rs:275         return Err((StatusCode::TOO_MANY_REQUESTS, "rate_limited"));
    protocol.rs:38     format!("CSR-PING-CHALLENGE-v1\n{nonce}\n{height}\n{issued_at}")
    app.rs:89-93       each runner keeps its own nonce set

Snippet:

            if !q.allow(&signer_key) {

Scan recommendation: Include the runner (service key or peer ID), network and mode in the signed challenge, and reject challenges for other runners before taking a quota token. Until then, do not let requests from unrelated addresses use up the only allowance for a monitor key. For example, split the allowance by client address and monitor key, and reserve part of it for the addresses the monitor normally uses. Also CWE-294: Include the runner's service key or peer ID in the signed challenge and reject challenges meant for another runner before using the quota. Until then, also limit requests per source address, so that one sender cannot use up the shared quota.

## C33: A few addresses can hold all 64 ping connections indefinitely and lock out the monitor

- Location: `runner/src/server.rs:101` (take_slot)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-770; reports merged: 1
- Preconditions:
  - The ping listener is on (join on, mode inbound or both) and the attacker can reach it
  - The attacker has 16 IPv4 addresses, or an IPv6 prefix with at least 16 /64 networks if ping_bind uses IPv6
- Impact: The monitor cannot check the inbound runner while the attack continues. Failed checks can lower availability and rank. runner/src/attest.rs:204-206 says attestations need successful checks in the last 24 hours, so a long attack can also stop renewal.

Rationale: Source: any TCP client that can reach the ping port. Sink: the shared 64-slot limit refuses every new client, including the monitor, when all slots are in use. The timers limit only the wait for one request's headers or body. A complete request, such as a GET that gets 404, starts a new 5 s header wait. CSR sets no connection lifetime or request limit, and does not reserve slots or close old connections to make room. Four connections from each of 16 IPv4 addresses fill the listener. An IPv6 listener can be filled from one /60 prefix, because it contains 16 separately counted /64 networks. Not settled: I did not read hyper's source, which is outside the repository, or run this. I relied on the settings here and on the idle keep-alive test in web/mod.rs. CSR also sets no write timeout, but this finding does not depend on that.

Exploit scenario: From 16 IPv4 addresses, the attacker opens four connections each to port 8131 and sends a small GET on each connection at least every 4 s. All 64 slots stay in use with very little traffic. Connections from the monitor are accepted and closed at once. On an IPv6 listener, one subscriber with a /60 or larger prefix can do this alone.

Evidence (as the scan quoted it, line numbers may have moved):

    server.rs:47-54   ping: total 64, per_addr 4, header_timeout 5 s, body_timeout 5 s
    server.rs:101-103 no slot is available when the total is reached
    server.rs:162-165 the new connection is closed at once
    server.rs:170     the slot is held until the connection task ends
    server.rs:181-192 keep_alive(true), header_read_timeout, no request limit or total lifetime; only shutdown ends an active connection
    server.rs:59-70   IPv4 counts by full address, IPv6 by /64
    inbound.rs:388    only POST /v1/challenge is a route; other paths get a 404 that does not close the connection

Snippet:

        if c.total >= limits.total {

Scan recommendation: Turn off keep-alive on the ping listener, since each check needs only one request, or limit the number of requests and the total lifetime of each connection, including response writes. When the listener is full, close the oldest connection that has not sent a valid challenge. Also apply limits to larger IPv6 prefixes, such as /56 and /48.

## C53: Response writes have no deadline, so a client that stops reading keeps its connection slot while both timers are off

- Location: `runner/src/server.rs:185` (serve_with_limits)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-772; reports merged: 1
- Preconditions:
  - For the ping listener: ranking.join is on and ranking.ping_mode is inbound or both. This is the runner's default, but the installers write outbound.
  - To fill the ping listener: about 16 source addresses, or 16 IPv6 /64 networks, that can reach it directly and are not behind a proxy that buffers responses.
  - For the dashboard: local access with the default loopback bind, or network access with a non-loopback bind.
  - hyper 1.12.0 does not close a connection on its own when a response write stalls. Its source was not available to confirm this.
- Impact: An unauthenticated remote client can stop the ping listener from answering the monitor for as long as it keeps the sockets open, so the monitor's inbound checks of this runner fail. Anyone who can reach the dashboard can block it for clients that share their source address, or for all clients by using enough addresses. That is limited to local processes by default and includes network clients with a non-loopback bind. Confidentiality and integrity are not affected, and neither are the node, outbound check-ins or the runner's other tasks.

Rationale: Source: any unauthenticated TCP peer of the ping listener or the dashboard controls how fast its responses are read. Sink: the raw TcpStream goes to hyper with no write timeout. The connection future is then awaited only against shutdown, while the task owns the connection slot. The two configured limits cover only the request side: header_read_timeout covers waiting for a request head, and timed_body covers the request body when a handler polls it. Not settled by reading: hyper 1.12.0's write path. Its source is not in the scan root (Cargo.lock:1115 only pins it, and neither vendor directory contains it), so I did not see it. From general knowledge of hyper 1.x, not from this source, its HTTP/1 server has no built-in write timeout. While a flush is pending after a complete request, it does not start waiting for another head, so the header timer is not armed. Pipelined input also stays bounded, so I do not claim memory growth. Checked in the repository: a search of runner/src found no write timeout, keepalive, user-timeout or send-buffer socket option. ServerLimits has no write or lifetime field, and the select at lines 187-193 has no timer for normal operation. The tests in server.rs, ping/inbound.rs and web/mod.rs cover unfinished headers, unfinished bodies and an idle connection whose response was read, but not an unread response. Severity is limited because only the listener's availability is affected: the node and outbound check-ins do not use these slots. The runner's defaults (config.rs:242-244) expose the ping listener, but the installers write ping_mode = outbound. The dashboard is loopback-only by default.

Exploit scenario: The ranking is joined and ping_mode is inbound or both. An attacker opens 4 connections from each of 16 source addresses. IPv6 is counted by /64, so 16 /64 networks from one larger allocation are enough. On each connection, the attacker advertises a small receive window, pipelines short requests for an unknown path until the unread responses fill the server's send buffer, and then stops reading. The server's flush stays pending with neither request timer running. The attacker sends no more requests, and its TCP stack only acknowledges window probes. All 64 slots stay taken, so the monitor's connections are closed on accept. On the dashboard, the same method with repeated GET /app.js requests takes the 16 slots of one address before login. With a non-loopback bind, eight addresses can take all 128 slots.

Evidence (as the scan quoted it, line numbers may have moved):

    runner/src/config.rs:242-244 defaults are join = true, ping_mode = inbound and ping_bind = 0.0.0.0:8131; runner/src/run.rs:722-732 binds the public listener and calls serve_with_limits with ServerLimits::ping (64 in total, 4 per address); runner/src/server.rs:162 takes a slot for any peer on accept; runner/src/server.rs:170 the connection task owns the slot until it ends; runner/src/server.rs:177 the body timer wraps only the request body; runner/src/ping/inbound.rs:388 unknown paths get a normal 404 with no rate limit, and runner/src/ping/inbound.rs:320-323 adds Connection: close only to a 429; runner/src/server.rs:183-184 sets only the header-read timeout and turns keep-alive on, so one connection can request many responses; runner/src/server.rs:185 passes the raw stream to hyper with no write deadline; runner/src/server.rs:187-188 awaits the connection with no timer, so a blocked flush keeps the slot; runner/src/server.rs:101-102 closes every new connection, including the monitor's, once the total is reached. Dashboard path: runner/src/run.rs:697-700 uses the same server; runner/src/web/auth.rs:608-609 lets paths outside /api/ through without a login; runner/src/web/mod.rs:27-38 serves embedded files such as app.js (94,742 bytes), which can be requested repeatedly on one connection.

Snippet:

                    .serve_connection(TokioIo::new(stream), svc);

Scan recommendation: Wrap the TcpStream before TokioIo::new in an AsyncRead/AsyncWrite adapter that returns an error when a pending write or flush makes no progress for a fixed time, such as 5-10 s. Reset the timer only when bytes are written. This also works for the dashboard's event stream, which must stay open while its client reads. Cover the vectored write path too, because hyper may use it. On the ping listener, also use keep_alive(false) and a short total connection lifetime, since each challenge is one small exchange. On Linux, TCP_USER_TIMEOUT can be a second safeguard. Disabling keep-alive alone is not enough for the dashboard, because one embedded file can be larger than the available socket buffers. Add a regression test for each listener in which a client with a small receive buffer pipelines requests, never reads, and must lose its slot within the limit.

## C6: `csr service catalog` prints on-chain manifest text to the terminal without escaping control sequences

- Location: `runner/src/main.rs:1234` (main (ServiceAction::Catalog))
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-150 (also CWE-116); reports merged: 3
- Preconditions:
  - The operator runs `csr service catalog` without --json, or `csr service list` after adding the service
  - Testnet or devnet (the catalog is off on mainnet)
  - The terminal interprets control sequences
- Impact: Anyone on chain can control what operators see in the command-line list they use to choose code to approve. This can lead to approval of the attacker's service. Depending on the terminal, the text can also change the clipboard or window title.

Rationale: Source: manifest text fields chosen by anyone who pays for a manifest cell. Sink: println! of the raw strings to the operator's terminal. I checked the runner's decoder and the contract. Neither rejects control characters, and no escaping happens between Db::catalog, items() and println!. The log writer escapes control characters, but this output does not go through it. The --json form escapes ASCII control characters. The effect depends on the terminal, and I did not run it. Also CWE-116: Source: the name, version and description of a manifest cell, which anyone on chain can publish. Sink: the println! of the catalog list. decode() checks only length and UTF-8, and so does the manifest contract. row_of, items and catalog_json pass the text on unchanged. logs::clean and presign::printable are not called on this path. docs/security-model.md says that text from services is escaped and length-limited before it is shown, but this output is not escaped. After such a service is added, `csr service list` (main.rs, ServiceAction::List) prints its name and language in the same way. What the sequences can do beyond changing the displayed text depends on the terminal.

Exploit scenario: An attacker publishes a manifest on testnet. Its description (up to 512 bytes) or name (up to 48 bytes) contains newlines and ANSI cursor and erase sequences. When an operator runs `csr service catalog`, the sequences move the cursor up and rewrite lines already printed. A trusted service's line can then show the attacker's service ID. They can also erase the attacker's own line or print fake entries. The operator copies the service ID into `csr service approve` or the Type ID into `csr service add-onchain --manifest ... --approve`. Terminals that support OSC 52 also let the text replace the clipboard.

Evidence (as the scan quoted it, line numbers may have moved):

    catalog.rs:96-101 text(): checks only length and UTF-8, so ESC, CR, LF and C1 characters pass
    contracts/csr-service-manifest/src/main.rs:241-245 the contract also checks only UTF-8
    catalog.rs:507-509 name, version and description are passed on unchanged
    main.rs:1226-1235 println!("{} {} {} {} added={} jobs={} {}", type_id, name, version, service_id, ..., description)
    main.rs:1253-1260 `csr service list` prints the stored manifest name and language the same way
    logs.rs:18 clean() and presign.rs:161 printable() exist but are not used here

Snippet:

                                        i["description"].as_str().unwrap_or("")

Scan recommendation: Pass every string from the chain or the node through logs::clean (or presign::printable) before printing it in non-JSON command output. Also reject or replace control, bidirectional and zero-width characters in catalog::text() when a manifest is decoded, so every place that shows the text is protected. Also CWE-116: Pass every manifest string through logs::clean (or presign::printable) before it is printed, in both `service catalog` and `service list`. Also refuse control characters, including C1 and bidirectional controls, in catalog::decode and in the manifest contract.

## C7: `csr service catalog` prints on-chain manifest text to the terminal unescaped

- Location: `runner/src/main.rs:1226` (main)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-116 (also CWE-150); reports merged: 3
- Preconditions:
  - The operator runs `csr service catalog` without --json (or `csr service list` after adding the service)
  - The attacker can fund one manifest cell on the operator's network
- Impact: A remote, unprivileged attacker controls what the operator sees in the CLI listing used to choose services to approve, and can send control sequences to the operator's terminal. Approved code still runs in the sandbox.

Rationale: Source: the name, version and description of any csr-service-manifest cell, which anyone on chain can create. They pass decode -> row_of -> db -> catalog::items unchanged. Sink: println! to the operator's terminal. I checked the decoder, the contract source and catalog::items. None of them rejects or escapes ESC, newline or other control characters, although docs/security-model.md says service text is escaped before it is shown. The deployed contract may differ from the source, but the runner's own decoder also accepts these bytes. Also CWE-150: Source: any manifest creator controls the name, version and description, and the contract accepts every valid UTF-8 character within the length caps. Sink: the CLI writes these strings straight to stdout with println!. I followed them from parse_raw and decode through text(), row_of, upsert_catalog, catalog() and catalog_json to the print, and nothing escapes them. The log escaping does not apply to stdout. The dashboard is not affected because it inserts these fields with textContent. 'csr service list' has the same problem for the name and language stored by store_manifest. docs/security-model.md says that text from services is escaped before it is shown, but this path does not do so. The visible effect depends on the terminal and was not run.

Exploit scenario: An attacker publishes a manifest whose description contains newlines or ANSI cursor and erase sequences. When the operator runs `csr service catalog --refresh`, the text forges extra rows. It can also overwrite the row of a well-known service so that its name appears next to the attacker's Type ID and service ID. The operator copies that ID into `csr service add-onchain --manifest <id> --approve` and approves the attacker's code. On terminals that support it, the same text can write to the clipboard.

Evidence (as the scan quoted it, line numbers may have moved):

    main.rs:1225-1235: for i in v["items"] ... println!("{} {} {} {} added={} jobs={} {}", type_id, i["name"].as_str(), i["version"].as_str(), service_id, i["added"], i["open_jobs"], i["description"].as_str())
    catalog.rs:96-102: fn text(..) only checks min/max length and String::from_utf8
    catalog.rs:160-162: name 1..48, version 1..16, description 0..512
    contracts/csr-service-manifest/src/main.rs check_fields: length caps and core::str::from_utf8(t) only
    main.rs:1253-1260: `csr service list` prints the stored name and language the same way
    presign.rs:161 printable() and logs.rs:20 clean() exist but are not used here

Snippet:

    println!(

Scan recommendation: Escape and length-limit every on-chain string (name, version, description, language) with logs::clean or presign::printable before non-JSON output. Consider rejecting control characters in catalog::decode and in the contract. Also CWE-150: Pass every manifest field through logs::clean with a suitable length limit before printing it in both 'service catalog' and 'service list'. Also escape bidirectional formatting characters. For defence in depth, reject control characters in the name, version, language and other single-line fields in catalog::decode and in the next manifest contract.

## C13: An added service shows any publisher's manifest with the same service ID, so a stranger can replace its name and links and hide its deprecation and update notices

- Location: `runner/assets/app.js:1098` (load (pages.services))
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-451; reports merged: 2
- Preconditions:
  - The operator has added the service the attacker targets
  - The attacker can pay for a manifest cell and, while creating it, a copy of the code cell
  - The operator relies on the Services page
- Impact: Anyone who can publish on chain controls what the runner's Services page says about a service the operator already added. They can hide the real publisher's deprecation warning on the Confirm approve screen and its 'Update available' chip. They can also add a false deprecation notice, or put their own project and source links beside the genuine manifest cell.

Rationale: Source: on-chain manifest cells, which anyone can publish for public code. Sink: the page indexes catalog items by service ID alone and keeps the last one. It ignores the `manifest_type_id` that GET /api/services returns for the manifest the operator added. Rows arrive sorted by name, then type_id, so an attacker's manifest wins if its name sorts later. The same name plus a zero-width character is enough and looks identical. The contract's publisher rule does not prevent this: it only requires the attacker to own their own copy of the public binary, and a copy has the same service ID. The chosen item supplies the name, version, description, links and publisher address, and also the `update_available` and `deprecated` flags. The server sets `update_available` only on the item whose type_id was added, so the attacker's item never has it. `registry::act(Approve)` does not check `deprecated`, so the page's warning is the only one on this approval path. Existing defenses are partial. Details shows a 'Same service ID' note when there is more than one publisher, and the address is marked 'not verified'. Neither restores the real manifest's flags, and the table row has no such note. The code that runs is unchanged, because the service ID is a hash of the code.

Exploit scenario: Operators add service S from publisher P. P later finds a serious bug and marks the manifest as deprecated. The attacker deploys a copy of S's public binary under their own lock. They publish a manifest with P's name plus U+200B, deprecated = 0 and their own links. After the next catalog scan, byId[S] is the attacker's item. An operator who clicks approve on S's row sees no deprecation warning, and the Project and Source links lead to the attacker's site.

Evidence (as the scan quoted it, line numbers may have moved):

    runner/assets/app.js:1098: ... if (i.added) byId[(i.service_id || '').toLowerCase()] = i;
    runner/assets/app.js:1113: var item = byId[(s.service_id || s.code_hash || '').toLowerCase()] || null;
    runner/assets/app.js:1118: if (mf.update_available) nm.appendChild(chip('Update available', 'warn'));
    runner/assets/app.js:1140: detailPanel(CSRSvc.facts(s, item, ...), s, item, confirmBox = ...)
    runner/assets/svc-detail.js:39: var title = (item && item.name) || svc.name || shortId(id);
    runner/assets/svc-detail.js:88: if (item && item.deprecated) return 'The publisher has marked this service as deprecated.';
    runner/src/db.rs:830: ... FROM catalog ORDER BY name, type_id
    runner/src/catalog.rs:516: "added": svc.is_some()  (matched by service_id only)
    runner/src/catalog.rs:519: s.manifest_type_id.as_deref() == Some(r.type_id.as_str())

Snippet:

            (res[1].items || []).forEach(function (i) { if (i.added) byId[(i.service_id || '').toLowerCase()] = i; });

Scan recommendation: Match an added service to its catalog item by `manifest_type_id`. If it has none, show no manifest, or list every candidate, instead of choosing one. Have the server attach the recorded manifest's `deprecated` and update state to each /api/services row, and check `deprecated` in the service approve action too.

## C37: A tip number claimed by a process on the RPC port is stored unchecked as sent_block and locks the wallet, renewals and keeper for good

- Location: `runner/src/chain.rs:1214` (Chain::wallet_tx)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-1284; reports merged: 1
- Preconditions:
  - A local process can bind the node's loopback RPC port while the node is down (8114 is an unprivileged port)
  - payout.sweep_address is set. For the settlement variant, the runtime is enabled and a service is approved
- Impact: Lasting denial of service after a short takeover of the RPC port. Sweeps and automatic attestation renewal stay off because busy_reason is always set, so the registration expires. With a pending sweep, holds_jobs also skips every keeper tick. A settlement stored this way keeps batch_active true, so no new batch starts. Recovery needs a manual edit of csr.db.

Rationale: Source: get_tip_block_number or get_tip_header from whatever process answers on the loopback RPC port. Sink: the number is stored in wallet_journal.sent_block and job_runs.submit_block, and all later recovery is compared with it. hex_u64 accepts any u64, and evaluate_at in r2.rs has no upper bound for the tip number. presign::verify only checks that the creating transaction hashes to the out point. A made-up transaction passes, so the input does not need to exist. I followed the sweep from Sweeper::step through connect_wallet (chain name only), wallet::sweep, wallet_tx, verified_claim, sign_wallet_tx, wallet_transaction and broadcast. follow_unknown is the only code that could end the entry, and it returns at journal.rs:558. prune_journal skips `sent` entries. With an honest sent_block, a sweep with a made-up input also stays pending. The real node answers Unknown(OutPoint), is_dead is false for an unknown parent, and never_valid does not match. In that case only the keeper resumes, after 500 blocks. Not settled: I followed the settlement variant (keeper.rs:1646, keeper.rs:1299, batch_active) only from where the settlement is stored, not through every forged registry, config and job cell. Nothing was run. The project treats a process on the RPC port as an attacker for signing, but may accept it for availability.

Exploit scenario: An unprivileged local user binds 127.0.0.1:8114 while the CKB node is stopped or restarting. The fake node reports the right chain name. It lists one plain cell under the runner lock, with a capacity above the sweep threshold. The cell's creating transaction is made up, but its hash matches the out point. The fake node reports a tip and indexer tip near 0x7fffffffffffffff. Within 60 seconds Sweeper::step, which does not check R2, signs a sweep of this cell and stores it as `sent` with that sent_block. The fake node accepts send_transaction, and the attacker then frees the port. The real node does not know the transaction, and its tip is always below sent_block. The entry is therefore never sent again, rejected or given up. It survives restarts, and no CLI or dashboard action removes it.

Evidence (as the scan quoted it, line numbers may have moved):

    chain.rs:1214 let sent_block = self.tip_number().await?;
    chain.rs:1252 let new = journal_entry(&tx, kind, None, amount, sent_block);
    keeper.rs:1646 journal_entry(&built.tx, journal::SETTLEMENT, job_cell, None, self.tip)
    journal.rs:558 if !f.resend || f.tip <= e.sent_block { return Ok(()); }
    keeper.rs:1299 if tip <= e.sent_block { return Ok(()); }
    keeper.rs:1960 tip >= sent_block.saturating_add(SWEEP_PENDING_AFTER_BLOCKS)
    run.rs:107 Ok(Some(e)) => !tip.is_some_and(|t| crate::keeper::sweep_given_up(e.sent_block, t)),
    run.rs:231 || crate::wallet::busy_reason(&state.db).is_some()
    db.rs batch_active: ... COALESCE(j.submit_block, ?1) >= ?1

Snippet:

    let sent_block = self.tip_number().await?;

Scan recommendation: Check the tip before it is stored. Compare it with a bound based on time or on the last known good tip, and lower a stored sent_block that is above the current tip of a Synced node. Require R2 Synced, including the genesis check, before any automatic wallet transaction. End a journal entry when a Synced node has not known the creating transaction of one of its inputs for `confirmations` blocks. Add an operator command to abandon a pending transaction.
