# Pass 3: dashboard and API

Commit `78a411b` (v0.7.0). Built and tested offline in scratch copies made with `git archive`. No existing file was changed.

## Findings

"PoC" means that the named part was executed. Steps that were only read in the code are marked **not executed** in the details.

| ID | Title | Severity | Location | Evidence | Confidence |
|---|---|---|---|---|---|
| P3-1 | "Add & approve" in the catalog works without a dashboard password | **Medium** | `runner/src/web/auth.rs:46-58`, `runner/src/web/routes.rs:36`, `:203-240` | [PoC](poc/P3-1.md) | High |
| P3-2 | Parallel logins bypass the login limit (the note from pass 2) | **Medium** | `runner/src/web/auth.rs:388`, `:401-407` | [PoC](poc/P3-2.md) | High |
| P3-3 | Aborted logins remove the limit on parallel Argon2 hashes: gigabytes of memory without a login | **Medium** | `runner/src/web/auth.rs:379`, `:401-407` | [PoC](poc/P3-3.md), also under a 256 MiB limit | High |
| P3-4 | The session cookie alone is enough for every action, and browsers also send it to other ports of the same host | **Medium** | `runner/src/web/auth.rs:87-93`, `:361-377` | [PoC](poc/P3-4.md) (server part) | High (server), Medium (full attack) |
| P3-5 | The Host check is off for some loopback addresses, and it follows the saved setting instead of the open port | **Low** | `runner/src/web/auth.rs:61-72`, `:316-319`, `runner/src/config.rs:483-490` | [PoC](poc/P3-5.md) (headers) | High (server), Medium (full attack) |
| P3-6 | Anyone who can reach the dashboard can block all logins | **Low** | `runner/src/web/auth.rs:30-34`, `:123-146`, `:181-207`, `:388` | [PoC](poc/P3-6.md) | High |
| P3-7 | Another website can log the operator out; there is no logout, and old sessions stay valid | **Low** | `runner/src/web/auth.rs:29`, `:361-377`, `runner/src/web/settings.rs:112-136` | [PoC](poc/P3-7.md) (server part) | High (server), Medium (browser) |
| P3-8 | Unfinished requests are never closed, and connections are not limited | **Low** | `runner/src/run.rs:723-726` | [PoC](poc/P3-8.md) (open connections) | High (connections), Medium (effect) |
| P3-9 | A Type ID with a multi-byte character causes a panic | Info | `runner/src/registry.rs:170` | [PoC](poc/P3-9.md) | High |
| P3-10 | "Add & approve" does not send the service ID shown; only the contract keeps the code the same | Info | `runner/assets/app.js:959`, `runner/src/web/routes.rs:217-231` | Code, contract | High |

## Result

- **I found no way for a remote website to log in, send funds or change settings with the default `127.0.0.1` address.** The
  Host check, the Origin check and the CSRF token stop it. I found no XSS.
- **Fix P3-1 to P3-3 first.** They are small changes. P3-1 breaks decision D25 B, which requires a password for service
  changes. P3-2 and P3-3 are in the same 20 lines of `login` and **need one common fix**: fixing only one leaves the other open.
- **Who can attack.** With the default address, P3-1, P3-2, P3-3, P3-6 and P3-8 need a program on the same machine, for example
  one run by an unprivileged user. If a password is set and the dashboard is open to the LAN, P3-2, P3-3, P3-6 and P3-8 also
  work from the LAN. A reverse proxy may expose them too, depending on its settings. P3-1 works only without a password.
- **Tests:** the **29 existing unit tests** selected for this pass succeed (release build; 15 in `web::`, 13 in `config::`,
  1 in `app::`). The **10 PoC tests for P3-1 to P3-9** also pass. I extracted them from the Markdown files and ran them on a
  clean export. For a PoC, **a pass means that the problem exists**. I did not run the full test suite.

**Severity.** P3-1 is Medium because it bypasses approval, which is the admin's main control over services. It is not High: it
needs a local user and a dashboard without a password, and the code still runs in the sandbox on testnet only. P3-2 is Medium
because the limit fails, but the password must still be weak enough to guess. P3-3 is Medium because it needs no login and
can stop the whole runner, but it does not expose keys or funds. P3-4 is Medium: the result is control of the wallet, but the
operator must open a page on a port that the attacker controls. P3-5 needs an unusual address; P3-6 to P3-8 affect availability or sessions.

---

## Details

### P3-1: "Add & approve" in the catalog works without a dashboard password (Medium)

**Attacker and preconditions.** A local unprivileged user on a testnet runner **without** a dashboard password. This is the
default, and `config.rs:488` allows it on loopback. To run their own code, the attacker also publishes a service manifest on
testnet. The manifest can also be someone else's. The node must answer, and its indexer must be up to date.

**Cause.** `write_needs_password` lists the **protected** paths: settings, wallet, services, registry and update. The catalog
routes came later and are not on the list, so they are open. With `{"approve": true}`, `catalog_add` runs the same
`registry::act(Approve)` as the protected route `/api/services/{hash}/approve`.

**Scenario** (PoC with the real router and a mock node; step 4 was not executed).
1. The attacker calls `GET /api/session`, which gives everyone a session and a CSRF token.
2. `POST /api/services/<id>/approve` correctly returns **403**.
3. `POST /api/catalog/<type id>/add` with `{"approve": true}` returns **200**. The service is then `approved_enabled`, is saved
   in `csr.toml`, and **is in the allowlist used for jobs** (`jobs.rs:268-285`).
4. **Not executed:** if the runtime is on, jobs for this service can run, use the runner's resources and spend fees from its
   wallet. The runtime is off by default, and turning it on in the dashboard needs a password. **The approval is kept, however.**
   It takes effect when the operator later sets a password and turns the runtime on.

**Why existing checks do not stop it.** The Host and Origin checks and the CSRF token stop websites, not local programs. The
unit tests check only the listed paths, not every route. `jobs::allowlist` needs the approval in both the database and the
config, but this route writes both. **Mainnet is not affected:** `manifest_script` returns `None` there (`chain.rs:385-388`).

Without `approve`, the same route adds a service, which also changes services. `/api/catalog/refresh` and `/api/catalog/seen`
are open too. They only start a scan (one at a time) and clear a notice.

**Fix.**
- **Require a password for every write by default**, and list the few exceptions: login, `consent-message` and, if you want
  them open, `catalog/seen` and `catalog/refresh`. New routes are then protected automatically.
- Add a test that goes through **all** write routes and expects 403 without a password, except for the listed exceptions.
- **After the update, check the approved services** on runners that had no password. The fix does not remove old approvals.

### P3-2: Parallel logins bypass the login limit (Medium)

This is the issue from the note for pass 3 in [pass-2.md](pass-2.md). It has its own ID here and was tested again.

**Attacker and preconditions.** Anyone who can reach the dashboard when a password is set: a local user by default, or any LAN
device if the dashboard is open to the LAN. The password must be in the attacker's list of guesses. `set-password` accepts any
password that is not empty (`password.rs:67-69`).

**Cause.** `login` checks the limit (`:388`), **then** waits for one of two Argon2 slots (`:401`), and records a failure only
after the hash (`:407`). Requests that are already waiting are not checked again.

**Scenario** (PoC). One address sent 300 guesses at once, in one anonymous session. **All 300 were checked** in about 8 seconds:
299 returned 401, and the right one returned **200 with a logged-in session**. The limits are 5 failures per client and 50 in
total. Only the next request got 429. With the password, the attacker can send the wallet's funds.

The attacker can send another batch when the 15-minute window ends. I did not measure the largest possible batch. It depends
on the number of open connections, and nothing in the code limits the waiting requests.

**Why existing checks do not stop it.** The two slots limit **how fast** guesses are checked, not **how many**. The 500 ms delay
starts after each check and after its slot is free again, so it does not slow the other requests. A single CSRF token works for
all requests. The limiter's unit tests call `check` and `failed` one after the other, so they do not cover this case.

**Fix (together with P3-3).**
- **Reserve an attempt before the wait**, in one step under the limiter's lock: check the limits, and count the attempt against
  the client and in total. Refuse the request if a limit is reached. If the password is right, remove **only this** reservation.
- **If the client disconnects, the attempt must still count.** Otherwise, disconnecting gives free attempts.
- Limit the number of waiting logins, for example to 4, and answer 429 above that.
- Test it with parallel requests: at most 5 wrong passwords from one address may be checked.

### P3-3: Aborted logins remove the limit on parallel Argon2 hashes (Medium)

**Attacker and preconditions.** As in P3-2, but **the attacker does not need to know or guess the password**. A password must
be set, because `login` returns 400 before any hash if there is none.

**Cause.** The slot (`_permit`) belongs to the request handler. When the client disconnects, the server drops the handler,
**which frees the slot**. The hash in `spawn_blocking` cannot be cancelled and keeps running. The attacker can therefore start
another hash while the old ones are still running. Each hash uses about 19 MiB (the defaults of `argon2` 0.5). The handler never
reaches `failed` (`:407`), so **the login limiter does not count these attempts**.

**Scenario** (PoC; memory of the whole test process, so client and server together).

| Case | Peak memory | Threads |
|---|---|---|
| Control: 100 parallel logins that wait for the answer | 73 MiB | not measured |
| 400 logins, each closed after about 1 ms (3.3 s in total) | **3,777 MiB** | 128 |

- The figures are from a separate run of this test. The other runs reached 3.1 to 3.6 GiB.
- A normal wrong login afterwards returned 401, not 429, so none of the 400 was counted.
- **Under a 256 MiB limit**, the control finished, but the process was **killed (exit 137)** during the aborted logins. The test
  also set `MemorySwapMax=0`, which `config/csr@.service` does not set. With swap, the service may first use swap and become
  slow. I did not measure that case.

**Effect.** If the service is killed, its dashboard, ping answers, job processing and wallet sweep all stop. systemd restarts it
(`Restart=on-failure`), but the attacker can repeat this. That can lower the runner's availability and rank, and it deletes
all sessions. On Windows, I found no memory limit in `scripts/install.ps1`. Tokio allows up to 512 blocking threads by default, so
the limit by calculation is about **9.5 GiB** (512 × 19 MiB). Windows was **not executed**. I did not test what happens if
the service is killed while it is sending a transaction. That belongs to pass 5.

**Why existing checks do not stop it.** The semaphore limits handlers that are waiting, not hashes that are running. The limiter
counts only completed checks. The CSRF check needs only a token from `GET /api/session`. It does stop other websites, because
they cannot read that token.

**Fix (together with P3-2).**
- **Move the slot into the hash task:** use an `Arc<Semaphore>` with `acquire_owned()`, and move the permit into the
  `spawn_blocking` closure. The slot then becomes free only when the hash ends.
- **Reserve the attempt first** (see P3-2), so that a disconnect cannot undo it. Neither change is enough by itself.
- Optionally, set a lower `max_blocking_threads` as a second limit. First check the other uses of `spawn_blocking`.
- Use this PoC as a regression test: after the fix, memory must stay near the control's.

### P3-4: The session cookie alone is enough for every action (Medium)

**Attacker and preconditions.** A local unprivileged user **on the computer where the operator's browser runs**, or anyone who
controls a web server on another port of the host name that the operator uses. With an SSH tunnel, this is the operator's
workstation. The operator must be logged in and open the attacker's page under the same host name, for example
`http://127.0.0.1:9999`. A link or redirect can lead there.

**Cause.**
1. **Cookies do not separate ports** (RFC 6265, section 8.5). The comment at `auth.rs:17-18` says this too, but only as the
   reason for the two cookie names. `SameSite=Strict` also ignores the port.
2. `GET /api/session` returns the **CSRF token to anyone who has the cookie** (`:361-377`). The cookie is therefore the only
   secret, and the CSRF token does not protect a stolen session.

**Scenario.**
1. **Not executed (browser):** the operator opens the attacker's page on `127.0.0.1:9999`. If another website sent them there,
   the first request has no `SameSite=Strict` cookie. The attacker's page then loads something from its own port. That request
   is same-site, so the browser adds `csr_session`. `HttpOnly` stops scripts from reading the cookie, but **not the server that
   receives it**.
2. **PoC:** with only the cookie and from a different address, `GET /api/session` returned `authenticated: true` and the CSRF
   token. `PUT /api/settings` then worked (200). `POST /api/wallet/send` with an empty body returned **400 from the handler**,
   so it had passed every login, CSRF and password check.
3. **Not executed:** a full request sends the wallet's CKB to the attacker. Changing `payout.sweep_address` also redirects
   future sweeps. **The mainnet wallet uses the same routes.** Only registration and jobs are locked there.

**Why existing checks do not stop it.** The attacker's program sends the correct Host header and no Origin header, which is
allowed. Sessions are not tied to anything except the cookie. Sending funds or changing the sweep address does not ask for the
password again. `Secure` is set only for HTTPS, and it does not separate ports either.

**Fix.**
- **Ask for the password again** to send funds, change `payout.sweep_address` or install an update. Use the same limited check as
  login. This protects the wallet even if a session is stolen.
- **Add a second secret that other ports cannot get.** Return the CSRF token of a logged-in session **only in the login
  response**, and require it for **all** logged-in requests, including reads. Keep it in `sessionStorage`, which is separate for
  each port. Each new tab then needs a login. `EventSource` cannot send this header, so use a streaming `fetch` instead.
- **A `__Host-` cookie name does not fix this**, because it does not separate ports. Until there is a fix, the docs can
  recommend a separate browser profile and a logout (P3-7).

### P3-5: The Host check is off for some loopback addresses (Low)

**Attacker and preconditions.** A website that uses DNS rebinding, and an operator who opens it. `dashboard.bind` must be a
loopback address **other than** `127.0.0.1` or `[::1]`, for example `127.0.0.2:8130` or `[0:0:0:0:0:0:0:1]:8130`. This is not
the default. The browser and the DNS resolver must allow rebinding to this address (**not verified**). Reading data needs a
dashboard without a password.

**Cause.** The two checks define loopback differently. `Config::validate` uses `is_loopback()`, so it accepts all of
`127.0.0.0/8` and any spelling of `::1` **without a password**. `host_allowed` compares only three strings, and treats every
other address as public, "protected by its password". Such an address then has **neither** protection.

**Scenario** (PoC; the test sets the headers that a browser would send after rebinding). `Host: evil.example` was refused on
`127.0.0.1` (read and write 421). On `127.0.0.2` and `[0:0:0:0:0:0:0:1]`, **both worked (200)**. After rebinding, the page has
the same origin as the dashboard, so it can read the CSRF token. It can then read the settings, logs and wallet status.
**Together with P3-1, it could also approve a service** (this combination was not executed). With a password, the website gets
no session from the operator, because its host name is different. It can still try to log in.

**Second problem (PoC).** The check uses the **saved** `dashboard.bind`, but a new address is used only after a restart. After
the PoC saved another port, the next request on the open port returned **421**. The operator can then no longer use the
dashboard, even to undo the change, until a restart. The opposite also happens: saving `0.0.0.0` turns the check off at once,
while the server still listens on loopback. Changing settings needs a password, so this alone gives a website no session.

**Why existing checks do not stop it.** After rebinding, the Origin header equals the Host header, so `origin_allowed` accepts
it. The existing tests cover only `127.0.0.1` and `0.0.0.0`.

**Fix.**
- Read the **real address once** from the open listener (`local_addr()`), and use it for all requests until the restart.
- Use `SocketAddr` and `is_loopback()` in both places. For loopback, allow the exact address, `127.0.0.1`, `[::1]` and
  `localhost`, each with the real port. Add tests for `127.0.0.2` and the long form of `::1`.
- For public addresses, consider an optional `dashboard.allowed_hosts` list.

### P3-6: Anyone who can reach the dashboard can block all logins (Low)

**Attacker and preconditions.** Anyone who can reach the dashboard when a password is set. No login is needed.

**Scenario** (PoC).
1. **Same address:** after five wrong passwords, the **right** password from the same address gets 429. All local users share
   `127.0.0.1`. So do users of an SSH tunnel and a reverse proxy on the same machine, because the limiter uses only the
   address of the connection.
2. **All addresses:** a local user can connect from any address in `127.0.0.0/8` on Linux. After 50 failures from ten addresses,
   **an unused address was blocked too**. IPv6 devices often have many addresses as well (**not executed**).
3. **Login page:** 200 requests to `GET /api/session` push out the anonymous session of a login page that is already open. The
   right password then gets **403**. `app.js` does not request a new session, so the operator must reload the page. Other
   websites can send these requests too, without reading the replies. I did not test browser rules for local addresses.

Steps 1 and 2 block login for up to 15 minutes, and the attacker can repeat them. If no session is open, the operator cannot use
protected functions such as sending funds. The CLI and existing sessions still work, so this does not expose funds.

**Why existing checks do not stop it.** This is a side effect of the limits themselves. Separate session pools protect only
**logged-in** sessions, not login pages.

**Fix.**
- **Do not remove the total limit without a replacement.** It also limits guesses from many addresses.
- Login does not need a stored anonymous session. A correct Host header, a required matching Origin header and a JSON body are
  enough, so `GET /api/session` need not store anything. If no Origin header is sent, require a special header.
- Use delays that grow with each failure instead of a fixed 15-minute block. For IPv6, count each `/64` as one client.
- Add a local CLI command that resets the limiter, and document it. Trust `X-Forwarded-For` **only** from configured proxies.
- A local attacker can still cause some delay. Document this as a remaining risk.

### P3-7: Another website can log the operator out, and old sessions stay valid (Low)

**Attacker and preconditions.** For the forced logout: a website that the operator opens while logged in. For the old sessions:
someone who already has a session cookie (see P3-4).

**Scenario.**
1. The website opens `http://127.0.0.1:8130/api/session` as a top-level page. The browser does not send the
   `SameSite=Strict` cookie. The server therefore creates an anonymous session and returns **a new cookie with the same name**
   (PoC). As this is a top-level page, the browser should store the new cookie and **replace the operator's** (**not executed**).
   The operator is then logged out. The website gets no access.
2. The replaced session **still works on the server** (PoC: `authenticated: true`).
3. There is **no logout route**. A session ends after 24 hours, after a restart, or when 50 newer logins push it out.
   Neither the operator nor a password change can end it earlier (see P2-2).
4. `/api/events` checks the session only when it opens. An open stream therefore keeps sending the status **after the 24 hours**
   (`settings.rs:112-136`; code only). It sends status data, not keys, and does not allow changes.

**Why existing checks do not stop it.** Host is correct in this request, and Origin is checked only on writes. `SameSite=Strict`
causes the missing cookie. The 24-hour limit does not cover open streams.

**Fix.**
- Set no cookie on cross-site requests: refuse `/api/*` if `Sec-Fetch-Site` is `cross-site`. If no anonymous sessions are stored
  (P3-6), `GET /api/session` needs no cookie, which **also works in browsers that do not send this header**.
- Add `POST /api/logout`, which needs the CSRF token and deletes the session on the server. Add a "log out everywhere" option.
- End all sessions when the password changes, together with P2-2. Also use a shorter idle limit, for example 30 minutes.
- Check the session again before each event, and close the stream when the session has ended.

### P3-8: Unfinished requests are never closed, and connections are not limited (Low)

**Attacker and preconditions.** Anyone who can connect to the dashboard port. Neither a login nor a correct Host header is
needed, because the request never reaches the Host check.

**Cause.** `csr run` uses `axum::serve` without extra settings. In axum 0.8.9, it sets no timer for reading headers, and CSR adds
no timeout or connection limit. `/api/events` streams are not limited either. Without a password, they need no login.

**Scenario.** The PoC opened 300 connections, and each sent headers that never ended. **After 90 seconds, all 300 were still
open.** Each uses a file descriptor in the server. **Not executed:** with enough connections, the process reaches its file
limit. `config/csr@.service` does not set `LimitNOFILE`, so the limit depends on the system. The ping listener, node RPC,
database and config files use **the same process and the same limit**, so they can fail too. When no file descriptor is free,
axum waits one second before it tries again (`listener.rs:149-157`), but this does not close any connection.

**Why existing checks do not stop it.** The login limiter and the Host check run only after the headers are complete.

**Fix.**
- Serve the dashboard with `hyper-util`, with a **timer and** a `header_read_timeout` of about 10 seconds. Add a timeout for
  reading request bodies. A handler timeout alone does not cover unfinished headers, and it must not stop `/api/events`.
- Limit the total number of connections, and the number of event streams (for example 4 per session and 32 in total). Keep the
  limits well below the file limit, so that the ping listener and the database keep working.
- The ping listener also uses plain `axum::serve` (`run.rs:756`) and may be public. **Check it in pass 4.**

### P3-9: A Type ID with a multi-byte character causes a panic (Info)

`add_from_manifest` checks for 66 **bytes** and then uses `&type_id[2..]`. If the text starts with a three-byte character such
as `€`, byte 2 is inside that character, and Rust panics. Through `/api/catalog/{type_id}/add`, the PoC closed the connection
without an answer. **The server kept running.**

**Why this is only Info.** The release profile uses `panic = "unwind"` (`Cargo.toml`), and the panic ends only that connection.
The handler holds no lock at this point, so no lock is poisoned. It would be more serious with `panic = "abort"`. Because of P3-1,
no password is needed if none is set. The CLI uses the same function, so there it affects only the user's own command.

**Fix.** Use `type_id.strip_prefix("0x")`, and then check for exactly 64 hex characters. Check the Type ID in the route too.

### P3-10: "Add & approve" does not send the service ID shown (Info)

The button sends only the manifest's **Type ID** (`app.js:959`). The server then reads the **current** manifest from the node and
approves the service ID that it calculates. It does not compare this ID with the one from the last scan, which can be 24 hours
old by default. In a test with a mock node, I changed the code but kept the Type ID. The page showed one service ID, and
the server **approved another**.

**Why this is not a vulnerability.** The mock node returned a state that the **real contract does not allow**. For an update,
`csr-service-manifest` requires the same code, code cell, data cells and args, or it fails with error 18. It also requires the
same lock (error 19). New code needs a new Type ID. The contract tests cover changed code, args and locks. I checked this in the
contract's code and did not run those tests again in this pass. I do not include a PoC, because it would show a state that cannot
occur on chain. The publisher **can** still change the name, description, links, `min_csr` and the `deprecated` flag after a scan.

P6-1 is a separate problem: there, the **first** manifest already names the wrong publisher. This check would not fix P6-1.

**Fix (optional, as a second protection).** Send the displayed `service_id` and manifest out point with the request. If either
has changed, return 409 and show the new version. Also check `min_csr` and `deprecated` on the server. The server does not check
`min_csr` when a service is added; only the page disables the button.

---

## Checked without a finding

- **Login on each route.** With a password set, every `/api/*` route needs a logged-in session, except `/api/session` and
  `/api/login`. Every write needs the CSRF token. Outside `/api/`, only the embedded page files and `/healthz` are served, and
  they contain no runner data. The **missing password rule** in P3-1 matters only when no password is set.
- **Reading without a password.** The settings (without the password hash), logs, wallet status and jobs can then be read by any
  local user. This is a **documented decision (D25 B)**, so it is not a finding. The settings include the path of the node key
  file, but not the key.
- **CSRF.** Other websites cannot read the CSRF token. The token needs a special header, and the server sends no CORS headers.
  Writes also check Origin. Requests without Origin are allowed, but they still need the token. The GET routes make no
  transactions and change no settings. `/api/update` only asks GitHub, at most about once per minute after a successful
  answer. A failed check is not cached, so it can be repeated sooner.
- **DNS rebinding** on `127.0.0.1` and `[::1]`: wrong or missing Host headers get 421 for all `/api/*` routes. See P3-5 for other
  addresses. Public addresses have no Host check and need a password.
- **Public address.** `Config::validate` refuses a public address without a password, both at start and when settings are saved.
  The API cannot change or remove the password hash. Over plain HTTP, the password and cookie can be read on the network. The
  docs say so and recommend an SSH tunnel or TLS.
- **Cookie and tokens.** The cookie has `HttpOnly`, `SameSite=Strict` and `Path=/`, and `Secure` when `X-Forwarded-Proto` is
  `https`. A client can fake that header, but this affects only its own cookie. Session IDs and CSRF tokens have 256 random
  bits from the operating system. CSRF tokens are compared in constant time. Login always creates a new session, so an attacker
  cannot set the session ID in advance.
- **XSS.** Text from the chain, monitor, manifests, node and logs is added with `textContent`. The only `innerHTML` is the world
  map (`app.js:656`). It uses fixed shapes, numbers that are checked in both Rust and JavaScript, and escaped labels. The CSP
  allows only scripts from the dashboard itself and no inline scripts. Manifest text can still contain misleading Unicode
  characters, such as right-to-left marks. I did not test how browsers show them.
- **Links and redirects.** The server sends no redirects. Links from manifests must start with `https://`. Update links must
  point to GitHub over HTTPS. Monitor and `peer_url` links come from checked settings that allow only `http` or `https`. The
  links to outside sites use `noopener noreferrer`, except the link to the other local dashboard, which opens in the same tab.
- **Clickjacking.** The page is sent with `frame-ancestors 'none'`. Errors from the login and Host checks do not have this header
  or `nosniff`, because the header layer is inside `guard` (`web/mod.rs:54-62`). They contain only short JSON messages, so I
  found no attack.
- **Sending funds and updates.** Both need a password, a logged-in session and the CSRF token. Amounts and addresses are
  checked by the wallet code (pass 2), and only one wallet transaction runs at a time. The update takes no URL or version from
  the request and checks the signature before it saves the files. **Neither asks for the password again (P3-4).** The Send
  button has no confirmation step. The installer is part of pass 7.
- **Changing settings.** `network` and the password hash are refused, and unknown fields cause an error. A logged-in user can
  change paths such as `storage.path` and `node.p2p_key_file`. This is an admin function. I did not check all effects of these
  paths. The node URL must stay on loopback, and monitor URLs need `https`, except on loopback.

## How this was tested

- **Files read in full:** `web/auth.rs`, `mod.rs`, `operator.rs`, `routes.rs` and `settings.rs`, `app.rs`, `config.rs`, and
  `assets/app.js`. I also read `index.html`, the code in `worldmap.js` (not each country shape), `registry.rs`, `logs.rs`,
  `password.rs`, the existing dashboard tests and the security model. Of `run.rs`, `update.rs`, `catalog.rs`, `jobs.rs`,
  `chain.rs`, `monitor/mod.rs`, `node/rpc.rs`, the manifest contract, the specs and other docs, I read the parts that the
  dashboard uses. Of `app.css`, I searched only for URLs and imports. I did not review the image files.
- **PoC server:** the real router and `axum::serve`, on the same kind of runtime as `csr run` (`current_thread`) in its own
  thread. The PoCs use free loopback ports, an in-memory database and test keys. Only P3-1 and the P3-10 test used a mock node.
  **I never started `csr run`** and contacted no outside host. Cargo ran with `--offline`.
- **Memory (P3-3):** the figures include the client and the server. The control and a separate run show that the increase comes
  from the aborted logins. `systemd-run --user` limited only the test program. I did not use or change any installed service.
- **No real browser was started.** It could have contacted outside hosts in the background, so the browser steps in P3-4, P3-5,
  P3-6 and P3-7 are marked as not executed or not tested.
- `git status` shows only `AGENTS.md` and `review/` as untracked, as before the review. `git diff` is empty. All builds were
  made in this session's scratch folder. To save space, I deleted the first source copy there after the tests.

## Suggested order of fixes

1. **P3-1:** require a password for all writes by default, and add a test for all routes. Then check the existing approvals.
2. **P3-2 and P3-3 together:** reserve the attempt first, and keep the slot until the hash ends. Test both PoCs.
3. **P3-4:** first ask for the password again for funds, the sweep address and updates. Then add the second secret.
4. **P3-7 and P2-2:** add logout, and end sessions after a password change. Remove the stored anonymous sessions, which also
   fixes the login-page part of P3-6.
5. **P3-5 and P3-8:** use the real listener address, and add timeouts and connection limits. Use the same server setup for the
   ping listener (pass 4).
6. **The rest of P3-6, then P3-9 and P3-10:** change the lockout rules, fix the panic and add the extra approval check.

## Not reviewed, and why

- **Real browsers:** cookie storage, cookies sent to other ports, DNS rebinding and browser rules for local network access
  (see above). These can differ between browsers and versions.
- **Windows:** there was no Windows machine. Memory use and local connections were not tested there.
- **Reverse proxies and TLS:** no proxy was set up. Its limits, headers and handling of disconnected clients can change who can
  use P3-2, P3-3, P3-6 and P3-8, and how well they work.
- **A complete running service:** funds, registration, real jobs, update downloads and a restart after a memory kill were not
  tested. Swap use and reaching the file limit were not tested either, because they could affect this machine.
- **Load from many event streams:** each stream builds its status every 500 ms, and this includes database reads. I did not
  measure how this slows the service, which uses one main thread.
- **Libraries:** I did not audit axum, hyper, tokio or `argon2`. I only read the parts of axum's server code needed for P3-8.
  Timing attacks were not measured.
- **Other passes:** ping and monitor limits (4), settlement and the database (5), the installer and update installation (7),
  node checks (8), and `review/tools/` (9). Findings from passes 1, 2 and 6 were not tested again, except the pass 2 login note.

## Confidence per finding

Confidence is about whether the issue exists, not how likely an attack is.

- **High:** P3-1, P3-2, P3-3 (the memory increase and the kill under the test limit), P3-6, P3-9 and P3-10.
- **High for the server part, medium for the full attack:** P3-4 (a browser must send the cookie to the attacker's port), P3-5
  (DNS rebinding must work in the browser) and P3-7 (the browser must replace the cookie; the event stream part is from code).
- **High for connections that stay open, medium for the effect:** P3-8 (the file limit was not reached).
- **Medium for these effects of P3-3:** the result with swap, the effect on Windows and the effect on the ranking.
- **Low:** none.
