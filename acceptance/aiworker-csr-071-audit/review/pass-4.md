# Pass 4: ping and monitor client

Commit `78a411b` (v0.7.0). Built and tested offline in a scratch copy made with `git archive`. No existing file was changed.

## Findings

"PoC" means that the named part was executed against loopback mocks. No real monitor, CKB node, proxy or GitHub server was used.
Steps that were only read in the code are marked **not executed** in the details.

| ID | Title | Severity | Location | Evidence | Confidence |
|---|---|---|---|---|---|
| P4-1 | Monitor answers have no size limit: a small answer uses up the runner's memory, again after each restart | **Medium** | `runner/src/monitor/mod.rs:165-183`, `runner/src/ping/outbound.rs:97-100`, `:270`, `runner/src/attest.rs:260` | [PoC](poc/P4-1.md), also under a 256 MiB limit | High (kill), Medium (restart loop) |
| P4-2 | Behind a reverse proxy, ten junk requests a minute block the monitor's challenges | **Medium** | `runner/src/ping/inbound.rs:40-52`, `:167-174` | [PoC](poc/P4-2.md) (shared address) | High (limit), Medium (effect on the ranking) |
| P4-3 | The ping listener has no timeouts and no connection limit, and can use up the runner's file limit (P3-8 on a public port) | **Medium** | `runner/src/run.rs:747-762`, `runner/src/ping/inbound.rs:167-199` | [PoC](poc/P4-3.md) (with a limit of 1,024 files) | High |
| P4-4 | A challenge does not name its runner, so anyone who gets one can create false dashboard messages on others | **Low** | `runner/src/ping/protocol.rs:37-39`, `runner/src/ping/inbound.rs:81-110`, `:184`, `runner/src/app.rs:78-88` | [PoC](poc/P4-4.md) | High (dashboard), Low (effect on the monitor) |
| P4-5 | A check-in does not name its monitor, so one monitor can pass it on to another | **Low** | `runner/src/ping/protocol.rs:46-48`, `runner/src/ping/outbound.rs:59-115` | [PoC](poc/P4-5.md) (runner side) | High (messages), Low (effect on the ranking) |
| P4-6 | A monitor can make the node connect to local and private addresses | **Low** | `runner/src/identity.rs:421-439`, `runner/src/monitor/mod.rs:396-442` | [PoC](poc/P4-6.md) (RPC call) | High (call), Medium (connection) |
| P4-7 | A monitor can write false log lines and remove the log history | **Low** | `runner/src/ping/outbound.rs:243-244`, `:270-276`, `runner/src/monitor/mod.rs:206-207`, `:264-267`, `runner/src/logs.rs:57-63` | [PoC](poc/P4-7.md) | High |
| P4-8 | Rejected requests are stored, and each one makes the next one slower | **Low** | `runner/src/ping/inbound.rs:40-52` | [PoC](poc/P4-8.md) | High (cost), Medium (effect) |
| P4-9 | The challenge time check wraps for extreme values | Info | `runner/src/ping/protocol.rs:57-65` | [PoC](poc/P4-9.md) | High |
| P4-10 | Turning inbound mode off leaves the listener open and answering until a restart | Info | `runner/src/run.rs:738-763`, `runner/src/ping/inbound.rs:55-82` | Code, docs | High |
| P4-11 | Update downloads are limited, but together they can come close to the memory limit | Info | `runner/src/update.rs:29-30`, `:354-356` | Code | High (limits), Medium (effect) |

## Result

- **I found no way to forge a challenge or the runner's signature, or to reach keys, funds or files.** A challenge needs a
  configured monitor's signature and must be at most 60 s old, apart from P4-9, which still needs that signature. A nonce is
  answered only once in 10 minutes. This record is lost on a restart, so a challenge still fresh then can be answered again.
- **Fix P4-1 to P4-3 first.** P4-1 affects **outbound mode too, which the installers use by default**. P4-2 and P4-3 need no
  key, but only affect runners in mode `inbound` or `both`. P4-2 also needs a proxy or NAT that hides the client's address.
- **The two requested checks.** P3-8 also applies to the ping listener (**P4-3**). P8-8 also applies to the **monitor client
  (P4-1)**, but **not to the GitHub client**: it checks `Content-Length` and stops reading at its limit (see P4-11).
- **TLS:** both HTTP clients refused a self-signed certificate ([negative result](poc/P4-tls.md)). See the table further down.
- **A new outbound start opens no ping listener.** Only a change while the runner is running leaves one open (P4-10).
- **Tests:** I extracted the PoCs for P4-1 to P4-9 from their Markdown files and ran them in the release profile. **Each one
  reproduced its problem**; for P4-1, that includes the expected kill. The **49 existing unit tests** selected for this pass
  succeed (9 `ping`, 9 `monitor`, 1 `network`, 10 `update`, 13 `config`, 3 `attest`, 4 `run`). I did not run the full suite.

**Severity.** P4-1 is Medium because one monitor can stop all runners that use it. It is not High: the monitor must be
malicious or compromised, and no keys or funds are exposed. The docs trust the monitor for ranking, not with the runner's
memory. P4-2 and P4-3 are Medium because a remote attacker without a key can stop the challenges. P4-3 also blocks the node RPC.
They are not High because inbound mode must be turned on, and P4-2 needs a certain network setup. P4-4 to P4-7 need a monitor's
challenge or a malicious monitor, and their proven effects are small. P4-8 slows the runner but did not stop it.

---

## Details

### P4-1: Monitor answers have no size limit (Medium)

**Attacker and preconditions.** A malicious or compromised monitor that the runner uses. `ranking.join` is on by default. The
inbound listener is not needed. With several monitors, one is enough for the check-in, the identity proof and `/v1/monitor`.

**Cause.** Each monitor request reads the whole body with `resp.json()`. Neither `Content-Length` nor the received bytes are
limited. The 10 s or 15 s timeout limits only the time. JSON also grows in memory: each `0,` in an array takes 2 bytes on the
network, but a whole `serde_json::Value` in memory. The identity and attestation requests also read error answers this way.

**Scenario.** The PoC covers steps 1 and 2. Step 3 was **not executed**.
1. The runner sends its check-in, and the monitor answers with a JSON array of zeros. It does not need a valid challenge,
   because the memory is used before CSR looks for one. The requests for `/v1/monitor` and `/api/network` have the same problem.
2. A **16 MiB** answer raises the peak memory from 10 to **284 MiB**, and 64 MiB raises it to 1,100 to 1,162 MiB. With the same
   256 MiB limit as the systemd unit and no swap, a 32 MiB answer **got the test process killed** (exit code 137).
3. systemd starts the runner again after 5 s (`Restart=on-failure`, `RestartSec=5`). In outbound mode, the first check-in is
   sent **immediately**, so the runner can be killed again. At one start every 5 s or more, systemd's default limit of 5
   starts in 10 s is not reached. In inbound mode, `/v1/monitor` is requested at the start, once the node answers. Each kill
   also stops the dashboard, running jobs and the wallet functions.

The Windows service has no such memory limit in the code I read, so there the whole machine could run low (**not verified**).
A smaller answer can also stay in memory: `gate`, `stake` and `metrics` can be any JSON, and `countries` and the text fields have
no limit. They are cached and copied for each `/api/network` call. Only `locations` has a limit (2,000), but it is applied
after the whole body has been parsed.

**Why existing checks do not stop it.** TLS proves which server answers, not that its answers are safe. Redirects and proxies
are off, and no decompression feature is enabled, but neither limits a plain body. The monitor's key signs challenges, not
these answers. The type checks, and serde_json's limit on nesting depth, do not limit the size.

**Fix.**
- Use **one shared function** for all monitor answers, including error answers. Check `Content-Length`, then read in chunks and
  stop at the limit, as `update.rs:163-191` does. For example, allow 16 KiB for check-in, identity, attestation and
  `/v1/monitor`, and 256 KiB for the rest. Measure real answers first, especially `/v1/locations`.
- Parse directly into small types instead of `Value`. Limit list lengths and text lengths, and replace the free JSON fields
  with fixed types. Ignore the body of `/v1/answer`, as now.
- Wait a random time before the first check-in, and wait longer after each failure. This does not replace the size limit.
- Use the same function for the node RPC (P8-8), with its own limits. Test bodies with and without a length, just above and
  below the limit, and arrays of small values.

### P4-2: Behind a reverse proxy, ten junk requests a minute block the monitor's challenges (Medium)

**Attacker and preconditions.** Anyone who can reach the runner's public address. The mode is `inbound` or `both`, and the
runner sees **the same IP address** for the attacker and the monitor. This happens with a normal reverse proxy or with NAT that
changes the source address. An `https://` address in `ranking.public_endpoint` is allowed, and `csr.example.toml` shows one.
**The ping listener has no TLS, so an `https://` address needs something like a proxy in front of it.** The address may be in
the public registry cell.

**Cause.** The limit counts every request from an IP address **before** it checks the monitor's signature. Rejected requests
count too, including those above the limit. The address is always the one of the TCP connection, so behind a proxy it is the
proxy's address.

**Scenario** (PoC for steps 1 and 2, with both clients on 127.0.0.1 instead of a real proxy).
1. The attacker sends 10 requests with `{}` as the body. Each one gets 400.
2. A **valid, signed** challenge from the monitor then gets **429**.
3. **Not executed:** the attacker repeats this all the time. At least 10 requests in
   every 60 s keep the block in place, or about one every 6 s. Challenges fail, and the availability and the rank can fall. **Not verified:** how the monitor counts a
   429, and whether it tries again. In mode `both`, the outbound check-in still works.

**Why existing checks do not stop it.** The signature check would tell the monitor and the attacker apart, but it comes after
the limit. With a direct connection, the attacker would need the monitor's source address, so the limit works there.

**Fix.**
- Do not let unsigned requests use up the monitor's allowance. First check the size, format and time, then the signature.
  Count **valid challenges per monitor key**, after the signature and the replay check. Otherwise, repeated copies of one
  challenge (P4-4) could use up that allowance.
- Limit the signature checks separately, because they cost CPU. One shared limit for all unsigned requests would bring the
  problem back. Use limits per connection and per IP address, a small limit on parallel checks, and the fixes for P4-3 and
  P4-8. Under heavy load, a flood can still delay the monitor.
- If you support proxies, add a setting that lists the trusted proxy addresses. Use a forwarded client address **only** for
  connections from those proxies, and take it from the entry that your own proxy added. Never trust this header by default.
- Explain in the docs that `https://` needs a proxy, and recommend per-client limits there. Add a test for this scenario.

### P4-3: The ping listener has no timeouts and no connection limit (Medium)

**Attacker and preconditions.** Anyone who can reach the ping port in mode `inbound` or `both`. The default address is
`0.0.0.0:8131`. `inbound` is the runner's own default, but **both installers write `outbound`** unless inbound is chosen. A
reverse proxy that limits and times out connections can reduce the risk.

**Cause.** This is P3-8 on a port meant for the internet. `run.rs` uses plain `axum::serve`. In axum 0.8.9, it sets no timer
(`serve/mod.rs:391`), so hyper's default 30 s header timeout has no effect. CSR adds no timeout for headers or bodies and no
connection limit. The handler gets the body as `Bytes`, so axum reads **the whole body before the rate limit runs**. An
unfinished request is never counted. The 64 KiB limit in axum limits each body, but not how long it takes.

**Scenario** (PoC with a soft limit of 1,024 open files, which is also systemd's default on the test machine).
1. Before the attack, a challenge gets 200 and the node RPC works.
2. A separate process opens 1,100 connections. Half never finish the headers, and half never send the body. Some wait in the
   system's queue, because the server has no free file descriptors for them.
3. After about 5 s and again after about 65 s, a **valid challenge times out**, and a **new node RPC connection fails**.
   Opening any file fails with **"Too many open files"**. After 75 s, the client still has **all 1,100 connections open**.
4. **Not executed:** the node check then reports the node as unreachable, which pauses the runtime. New dashboard
   connections fail too, and so can anything that opens a file, such as config saves, log rotation and reading the P2P key.

One address is enough, and the attacker needs almost no bandwidth. The unit does not set `LimitNOFILE`, so the limit depends on
the system. Windows uses other limits and was not tested. There, memory may run out first.

**Why existing checks do not stop it.** The rate limit, the 4 KiB check and the signature check all run after the body is
complete. When no file descriptor is free, axum waits 1 s and tries again. That does not close old connections.

**Fix.**
- Use **the same server setup as for P3-8**: `hyper-util` with a timer and a header timeout of about 5 s. Also set a timeout of
  about 5 s for the **whole body**, not only between chunks. Close idle connections, or turn keep-alive off for this port.
- Limit connections **when they are accepted**, for example 64 in total and 4 per IP address. Behind a proxy, a limit per
  address needs the trusted proxy setting from P4-2. Keep a connection's slot until it closes.
- Keep the ping and dashboard limits separate, and their sum well below the file limit. `LimitNOFILE` can add room, but
  **does not fix the problem alone**. Lower axum's body limit from 64 KiB to 4 KiB. Keep the JSON error for 413 (see below).
- Test slow headers, slow bodies, idle connections and too many connections. Check that the node RPC works during each test.

### P4-4: A challenge does not name its runner (Low)

**Attacker and preconditions.** Someone who has a real challenge, for example because the monitor checks their own runner. They
must reach the victim's ping port, and the victim must trust the same monitor key. A fresh challenge must be used within 60 s.
**An old one works forever for the false clock warning**, as long as the key stays the same.

**Cause.** The signed text contains only the nonce, height and time, but not the runner, network or mode. Each runner also
remembers only its own nonces. CSR changes the dashboard state for any such challenge, whoever sent it.

**Scenario** (PoC).
- **False success:** the attacker's runner answers a challenge, and the attacker sends the same challenge to the victim. The
  victim also answers with 200 and sets `last_check_ok_at`. The dashboard then shows a successful check, although the monitor
  never contacted the victim. This can hide a real problem with the monitor's checks.
- **False warning:** a second victim gets a **30-day-old** challenge. It answers `clock_skew` and tells the operator to check
  a clock that is correct. This also adds a log warning, at most one every 10 minutes.
- **Relay (not executed):** a server at the attacker's address can forward challenges to the victim and return the victim's
  answers. They still name the **victim**, so the attacker cannot use them for another service key. **Not verified:** whether
  the monitor then links the wrong address or location to the victim.

**Why existing checks do not stop it.** The signature proves who created the challenge, not who it is for. The nonce check
works per runner. The time check stops the answer to an old challenge, but it also causes the false warning. The spec makes the
monitor check the nonce's peer ID only for outbound answers (§5), not for inbound ones (§4).

**Fix.**
- Add a new challenge version that signs the **network, peer ID, service key and mode**. Check them before any state changes.
  Use a new prefix, as the spec requires, and support both versions for a limited time. Until v1 is turned off, v1 challenges
  can still be used this way. A first contact with an unknown runner needs its own rule, because the monitor may not know its
  keys yet.
- The monitor should use a new nonce for each runner **in both modes**, and check that the answer comes from that runner.
- Until then, call the value "last challenge answered". Word the clock warning more carefully: the challenge may also be old.
  Binding the challenge to its runner does not stop old challenges to the **same** runner, so keep this wording.

### P4-5: A check-in does not name its monitor (Low)

**Attacker and preconditions.** A malicious monitor B that the operator added. The target is another monitor A on the same
network. For B to also get the answer to A's challenge, **the runner must trust A's key too**. This needs more than the default
setup, which has only one monitor.

**Cause.** The check-in signs the peer ID, service key, network and time, but **not the monitor**. CSR also accepts a challenge
signed by **any** configured monitor, even in B's answer to the check-in. It then sends the signed answer to B.

**Scenario.** The PoC covers only the runner's side: the check-in to B, A's challenge in B's reply, and the answer to B. A is
only a key in this test, so the steps at A were **not executed**.
1. B gets a check-in. Its signature is valid by the spec's rules, so a monitor A that follows them should accept it from B
   within 60 s if A has not used it yet. The runner's own check-in to A normally has another time. If both have the same
   time, only the first is accepted.
2. A gives B a challenge. **If B drops it, A may count a failed check** for the runner, or use up one of its check-in slots.
   The spec added the signed time to protect these slots from copied bindings, but a live relay by B gets around that.
3. If B forwards A's challenge instead, the runner signs the answer and gives it to B, and B can send it to A. A then sees
   **B's IP address**. **Not verified:** whether this changes the runner's location or rank.

P2-9 (identity proof) and P2-6 (attestation request) also leave out the monitor. Fix all three in the same protocol update.

**Why existing checks do not stop it.** A's rule of "one use per service key and time" stops a second use, but not a first use
by B. TLS protects each connection, but B is one end of its connection. The nonce check at A passes, because A created that
nonce for this runner.

**Fix.**
- Sign the **receiving monitor's public key** in a new check-in version, and let each monitor check that it is its own key.
- In outbound mode, accept only a challenge signed by **the monitor that got the check-in**. Pass that monitor's key to
  `answer_challenge`. This small local fix stops the answer relay, but not the check-in relay. Add a test with two monitors.
- Let the new answer version sign the monitor's key and the mode too. Give old versions an end date, or they can still be relayed.

### P4-6: A monitor can make the node connect to local and private addresses (Low)

**Attacker and preconditions.** A malicious or compromised monitor with a usable key in the config. Joining is on, the node
answers, its `Net` RPC module is on, and the peer ID sent by the monitor is not the node's own or an existing peer's.

**Cause.** `parse_monitor_p2p` checks the format, but not whether the address is public. It accepts loopback, private and
link-local addresses. For `dns4` and `dns6`, it accepts any non-empty host name. CSR passes the address on to `add_node`.

**Scenario** (PoC up to the RPC call; **no connection was made**). The mock monitor sent five addresses, one per run, and the
mock node received **all five** in `add_node`:
- `127.0.0.1:22` and `[::1]:6379`
- `192.168.1.1:80`
- `169.254.169.254:80`, which some cloud providers use for instance data
- `router.lan:443`

**Not executed:** a real node may then try to connect from inside the operator's network. The monitor cannot choose the data
that the CKB P2P protocol sends, and CSR does not send it the result. I found no way to read data from such a service. A public
address could also be a victim: many nodes could connect to it at about the same time. Normally, CSR asks every 6 hours, or
after 10 minutes if a request fails. Each restart also causes a new request, so P4-1 could make this more frequent.
**Not verified:** which addresses a real node accepts, how often it tries again, how long it keeps them, and how this affects
its choice of peers.

**Why existing checks do not stop it.** The peer ID check needs only a correctly formatted ID, and the attacker can create one.
A real node should reject a peer with the wrong key only **after** it connects. HTTPS protects the monitor's answer, but here
the monitor itself is the attacker. `add_node` is the intended method, so the block on other Net methods does not help.

**Fix.**
- Accept only **public IP addresses** by default. Block loopback, private, link-local, shared (100.64.0.0/10), multicast,
  unspecified, documentation and other reserved ranges. Check IPv4 addresses inside IPv6 addresses in the same way.
- Do not just check a DNS name and then pass on the name: **it can point to another address when the node looks it up**.
  Either pass on the checked IP address, or do not accept DNS names. Update the spec to match.
- Ideally, let the operator pin the monitor node's peer ID and address, or have the monitor key sign them with the network and
  an expiry time. A signature does not help if that key is stolen, so keep the address check. Allow private addresses only
  with a local setting, for example for a devnet. Log and limit address changes.

### P4-7: A monitor can write false log lines and remove the log history (Low)

**Attacker and preconditions.** A malicious or compromised monitor. The first part needs a proven P2P key, because only then
does CSR send identity proofs. The second part needs someone to load `/api/network`, for example by opening the dashboard.
This second part works only for the **first** monitor in the list.

**Cause.** CSR logs the `error` code from `/v1/identity` as normal text. It is limited to 64 characters, but **line breaks are
allowed**. Also, if a field in `/v1/network` has the wrong type, serde can put **the whole value** in its error message. CSR
logs this message without a limit and also returns it from `/api/network`. One log write can be larger than the 10 MiB log
limit: the limit only decides when to start a new file.

**Scenario** (PoC).
1. The monitor rejects the identity proof with a code that contains a line break. `csr.log` then has its own line
   `2026-11-30T12:00:00Z  INFO csr: all checks passed`. It looks like a real log entry.
2. The monitor sends 11 MiB of text as `nodes_total`. The log entry is 11.5 MB, and so is the `error` field in `/api/network`.
3. A second such answer replaces the old `csr.log.1`. **An older, important log line is then gone from both files.** The PoC
   clears the cache between the two answers. In normal use, CSR waits 15 s, and a new request must then come in.

Only two log files are kept, but their size depends on the answer, so the 10 MiB limit does not hold. stderr gets the same text,
so it can also fill the system journal, depending on its settings. Larger answers can cause P4-1 instead. Without a dashboard
password, `/api/network` and the logs need no login (local users only, by default).

**Why existing checks do not stop it.** The 64-character limit does not remove control characters, and the log format did not
escape the line break. The dashboard showing text safely (pass 3) stops XSS, but not false log entries. Log rotation checks the
size before it writes, but never splits or shortens an entry.

**Fix.**
- Accept only **known error codes**, or only `[a-z0-9_]` with at most 64 characters. Otherwise, log `invalid_error_code`.
- Never log or return the full serde error for monitor data. Use a fixed message, with the line and column at most.
- Escape control characters in **all** outside text before logging it, and limit each log entry to, for example, 4 KiB. Make
  `RotatingFile` enforce its limit too. Fix P4-1 as well. Test `\n`, `\r`, terminal codes and very long wrong values.
- `attest.rs` returns `error` and `reason` from the monitor without these checks. Use the same function there.

### P4-8: Rejected requests are stored, and each one makes the next one slower (Low)

**Attacker and preconditions.** Anyone who can reach the ping port in mode `inbound` or `both`. One IP address is enough.

**Cause.** `rate_ok` adds the time of **every** request to the list, even after the limit is reached. For each request, it also
goes through that address's whole list for the last 60 s, while it holds the lock. With n requests in the list, the next one
needs about n steps, so the total work grows with the **square** of the number of requests. CSR runs on one main thread, which
the dashboard and background tasks also use.

**Scenario** (PoC). Four connections send invalid requests without a pause. In the first second, the server answers about
**16,800** requests. Between 40 s and 55 s, it manages only about **1,230 per second**. A client with another address needs
between 36 and 584 ms per request. The probe times vary and do not rise steadily. Client and server also share the CPU, so
part of the delay comes from the test itself. Memory rises only from 10 to 15 MiB, because the slow server also limits the
attacker. **The service stayed available in this test.** The unit's `Nice=19` and `CPUSchedulingPolicy=idle` settings help to
protect the node's CPU time, but not CSR's own tasks.

**Many addresses (not executed).** `MAX_TRACKED` is **not a hard limit**: above 10,000 entries, only old ones are removed. With
enough active addresses, the map keeps growing, and **every** request goes through all of it. IPv6 makes this easier, because
one user often has a whole /64 network. The default `0.0.0.0` accepts only IPv4. Each address needs a real TCP connection.

**Why existing checks do not stop it.** The limit rejects the request, but only after doing the extra work. The 429 answer also
keeps the connection open, so the attacker can send the next request at once. P4-3 covers the missing connection limit.

**Fix.**
- Keep a **fixed-size** record per address, such as a token bucket, or at most 10 times. Do not store rejected requests. This
  also changes the rule in the spec, so update it: today, rejected requests extend the block.
- Set a **hard limit** on the number of addresses, with a low-cost way to remove old ones. Group IPv6 addresses by /64. When the
  map is full, an attacker must not be able to block the monitor or reset their own limit by pushing out entries (P4-2).
- Close the connection after a 429. Test a long flood from one address, and more than 10,000 active addresses.

### P4-9: The challenge time check wraps for extreme values (Info)

`(now - issued_at).abs()` can overflow. Release builds have no overflow checks, so for one exact value of `issued_at` the
result stays negative. It then counts as at most 60 s, although the time is about 292 billion years away. The PoC returns
`Answer`. In builds with overflow checks, such as the default debug build, the same input should cause a panic (**not
executed**).

**Why this is only Info.** The check runs after the signature check, so it needs a monitor's key. That monitor can sign a
normal, current challenge at any time, so it gains nothing. For a given `issued_at`, the result is wrong only during **one
exact second**. The release build does not panic here. With overflow checks, a panic in the **outbound** task would be more
serious, because `run.rs` ends the whole process when a background task ends.

**Fix.** Use `now.abs_diff(issued_at) > 60`, which cannot overflow (it returns `u64`, so adjust the constant's type). Test
`i64::MIN`, `i64::MAX`, the value from the PoC and the limits of exactly 60 and 61 s.

### P4-10: Turning inbound mode off leaves the listener open until a restart (Info)

The listener is opened only at the start. If the operator changes `both` or `inbound` to `outbound`, or turns `ranking.join`
off, **it stays open**. `answer_challenge` does not check either setting, so it still signs valid challenges. With `outbound`,
the answer even says `ping_mode = "outbound"`. So P4-2 to P4-4 and P4-8 remain possible until the restart. Turning `join` off
does stop the check-ins, identity proofs and `add_node` without a restart.

**Why this is only Info.** `docs/decisions.md` describes this, and `needs_restart` covers both settings, so the dashboard says
that a restart is needed. The operator may still expect "off" to apply at once. **A new start in outbound mode, or with `join`
off, opens no ping listener:** the only bind is inside `ping_listener_wanted` (code and existing tests). The dashboard has its
own listener. Outbound mode still makes outgoing connections, and the monitor may ask the node to connect (P4-6).

**Fix.** Check `join` and the mode for each **inbound** request, and refuse it if they are off. Do not put this mode check in
`answer_challenge`, because outbound mode uses that function too. It may check `join`, though. Also stop the listener when
these settings change. If you keep the restart, say clearly that **the port stays open until then**.

### P4-11: Update downloads can together come close to the memory limit (Info)

**The GitHub client does not have the problem from P8-8.** `fetch` checks `Content-Length`, counts the bytes it receives and
stops at the limit: 1 MiB for the release information and 64 MiB for each file. But `SHA256SUMS` and its signature also get
**64 MiB each**, although a signature needs only 64 bytes or 128 hex characters. All three files are in memory together before
the signature is checked: up to **192 MiB** of the 256 MiB limit, without the spare space of growing buffers and the rest of
the runner. **Not executed:** whether this reaches the limit. The client only connects to GitHub hosts, and the network was off.

**Why this is only Info.** Someone must control the GitHub release or its answers, and the operator must start the update. The
signature still stops a changed program. At worst, this could end the runner during a manual update. The daily check only
loads the release information.

**Fix.** Allow at most 64 KiB for `SHA256SUMS` and 1 KiB for the signature. Download these two first, and **check the signature
before downloading the program**. Then write the program to a private temporary file in chunks, with a size limit, and
calculate its hash at the same time. Pass 7 should check this file handling and the check before installation.

## Checked and not reported as findings

| Question | Result |
|---|---|
| Forged or changed challenges | The signature covers the nonce, height and time. Nonces must be `0x` and 64 lower-case hex characters, so they cannot add lines to the signed text. JSON fields must have the right type, and unknown fields are refused. A high-S signature is also accepted, but it does not avoid the **nonce** check. |
| Replay to the same runner | The nonce is reserved under a lock before the RPC call, so of two parallel requests only one continues. The 10-minute record is longer than the normal 60 s window. After a restart, a challenge can be answered again while it is fresh (documented). A clock set back can extend that time. |
| Releasing a nonce | A nonce is released if the node RPC fails, or if the outbound answer request fails (even if the monitor got the answer). The challenge can then be used again, but only within its valid time. I found no gain beyond a second signed answer. |
| Memory for nonces | Only signed, fresh challenges add a nonce. A malicious monitor can add many in inbound mode. The rate limit reduces this per address, but there is **no fixed limit**. |
| Amplification | The listener uses TCP, so a faked source address normally cannot complete a connection. An unsigned request gets only a short error. Only signed, fresh challenges with a new nonce cause an RPC call, and only for known heights. Limit parallel calls when you fix P4-2. |
| Large, deep or invalid challenge | Bodies from 4,097 bytes to 64 KiB get the JSON error. Above 64 KiB, axum's limit applies **before the handler**, so the answer is not the JSON from the spec, and the request is not counted. serde_json's default depth limit is active, and the `Challenge` type accepts no nested values. |
| Monitor JSON: depth and types | `unbounded_depth` is not enabled, so serde_json's default depth limit applies. Wrong types cause an error or are ignored. **Size** is the problem (P4-1), and error text (P4-7). I found no input that causes a panic in the release build. I did not run a fuzzer. |
| Links from the monitor | The monitor's answers do not set any link. The monitor links use the URL from the **config**, and the peer ID is encoded in request paths. Release note links must use HTTPS on an allowed GitHub host, which does not limit them to this project. Pass 3 covers XSS. |
| TLS for the monitor | Monitor URLs must use HTTPS, except for the exact loopback hosts `127.0.0.1`, `localhost` and `[::1]`. Redirects and environment proxies are off. The code never turns certificate checks off. It uses the built-in `webpki-roots` list, so a private CA in the system store is not used. There is no certificate pinning. |
| TLS for GitHub | Only HTTPS without a custom port or user name, only on the allowed hosts, and at most 5 redirects. Each redirect is checked. `*.githubusercontent.com` can also hold other users' files, so **the release signature is the important check**. |
| TLS test | Both clients refused the self-signed test certificate with `UnknownIssuer`. I did not test expired certificates, wrong host names, revoked certificates or TLS downgrades. |
| TLS for inbound challenges | The ping listener uses plain HTTP. Signatures protect the content, but someone on the network can read, delay or block it, or copy a challenge (P4-4). |
| A slow monitor | Each request has a total time limit. A dashboard refresh makes up to four requests of up to 10 s each **while it holds the cache lock**, so `/api/network` can wait for about 40 s. Other pages do not use this lock. A shared time limit and a refresh without the lock would be better. |
| Faking availability or rank | **The runner cannot prevent this**, because its operator can change it. `r2_state`, the version, the uptime and the mode are only its own claims. A valid block hash does not prove that a local full node exists: another node or a public RPC can supply it (P8-3, P8-9). One node can help several service keys to answer challenges. The identity proof makes it harder to claim someone else's node, but an operator can create many P2P keys. The monitor needs its own P2P and sync checks, and rules for several runners on one node. |
| Faked rank on the dashboard | Rank, score and availability are unsigned monitor data, protected by TLS. The docs say that CSR cannot check the ranking. CSR does not compare the `peer_id` in the answer with its own, so a wrong answer could show another node's data. I found no use of these values for settlement or wallet decisions. |
| Attestations | CSR checks the node, service key, network, stake, registry, expiry and signature. The **answer size** is not limited (P4-1). P2-6 covers the request. |

## Order of fixes

1. **P4-1 (with P8-8):** add one function that limits the size of answers, and use it for all monitor and RPC requests.
2. **P4-3 (with P3-8):** use one safe server setup for both listeners, with separate connection limits.
3. **P4-2 with P4-8:** rebuild the rate limit once, for both problems. Fixing only P4-8 does not protect the monitor's requests.
4. **P4-7 and P4-6:** clean up and shorten outside text, and check addresses before `add_node`.
5. **P4-5, local part:** for a check-in, accept only that monitor's challenge. This needs no protocol change.
6. **P4-4 and the rest of P4-5, with P2-6 and P2-9:** plan **one** new protocol version together with the monitor. Include a
   time when both versions work and an end date for the old one.
7. **P4-9 to P4-11:** small changes that can go into the same release.

## Areas not reviewed, and why

- **Files.** I read these in full: all of `runner/src/ping/` and `runner/src/monitor/`, `network.rs`, `app.rs`, and both
  specs. I also read `node/rpc.rs` and the request and attestation code in `attest.rs`. In `run.rs`, `config.rs`, `identity.rs`,
  `logs.rs`, `update.rs`, `web/settings.rs`, `app.js`, the installers and the docs, I read only the parts needed here. From
  axum and hyper, I read only the parts about timeouts. I did not audit the libraries.
- **The monitor.** Its code is not in this repository. How it counts 429 answers, timeouts, relayed messages, locations,
  shared nodes and P2P checks is **not verified**. Review it together with P4-2, P4-4 and P4-5.
- **Real systems.** There was no real CKB node, so its handling of `add_node` is open. I did not test a reverse proxy, NAT,
  IPv6 clients or real internet connections. GitHub was not contacted, because the network was off.
- **Windows.** There was no Windows machine. Connection limits, memory use and service restarts were not tested there.
- **A complete running service.** I did not start `csr run` or the systemd unit. The restart loop in P4-1 and the effects of
  P4-3 on the dashboard, jobs and P2P key were not executed. The memory limit was tested with the unit's value, but not its
  other settings.
- **Not tested:** fuzzing, many attacking addresses, timing attacks on signatures, long runs, clock changes while running, and
  most TLS errors (see above). The PoCs ran only as release builds on Linux x86_64.
- **Other passes:** the update installation (7) and `review/tools/` (9). I used P3-8, P8-8, P2-6, P2-9, P8-3 and P8-9 for
  comparison, but did not run their PoCs again.

## Confidence per finding

Confidence is about whether the issue exists, not how likely an attack is.

| Confidence | Findings | Reason |
|---|---|---|
| High | P4-3, P4-7, P4-9 | The main problem was reproduced with the real functions. For the effects marked "not executed", confidence is **medium**. |
| High / Medium | P4-1, P4-2, P4-6, P4-8 | The kill, the blocked challenge, the RPC call and the rising cost were reproduced. The restart loop, the effect on the ranking, the real connection and the effect on a complete service were not. |
| High / Low | P4-4, P4-5 | The runner's behaviour was reproduced. Any effect on the ranking depends on the monitor's code. |
| High | P4-10 | Clear from the code and the docs. Not executed. |
| High / Medium | P4-11 | The limits are clear from the code. Whether they use up the memory was not tested. |
