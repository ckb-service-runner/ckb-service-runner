# Roadmap

Testnet always comes first. Each phase runs on testnet before mainnet.

## Current phase: Phase 2 – Service Runtime on testnet (A8b polish done)

## Runner release 0.7.2: open security items (planned)

- [ ] Remaining Low and Info findings of the v0.7.0 review (details are published once they are fixed)
- [ ] Low-rated candidates of the Claude Security plugin scan, and the open points found while checking it
- [ ] Remaining review passes (installers and update), with the second AI-assisted review
- [ ] Confirm the Windows installer fixes on a real Windows machine
- [ ] One service account and data folder per network (Linux and Windows), with migration
- [ ] Refuse a non-loopback dashboard bind unless explicitly allowed
- [ ] Dashboard login per tab: a login in a second tab of the same dashboard address replaces the session cookie, and
      the first tab then fails with "missing or invalid session or CSRF token". Keep one session per tab, or tell the
      first tab that it was logged out by a login elsewhere and show the login form
- [ ] `install.sh` as a signed release asset, with verification steps
- [ ] Time limit for the update helper

## Runner release 0.7.1: CrowdCell auto-finalize

- [x] `crowdcell-finalize` service (logic crate `crowdcell-finalize-logic` + RISC-V binary), D54
- [x] Runner sends `approved_services` at check-in (advisory, not signed), D55
- [x] JS SDK `crowdcellFinalizePayload` and `reclaimJob`, TypeScript declarations, CCC example, docs
- [x] Services page: service details and Verify binary (open item #21)
- [ ] Testnet end-to-end test with CrowdCell's contracts
- [ ] Two-keeper test with Ayoub (keeper and runner race; empty run)
- [ ] Publish the testnet manifest
- [ ] Mainnet manifest (who publishes)
- [ ] Monitor endpoints: `GET /v1/<network>/services`, `runtime_unlocked`
- [ ] Measure `max_cycles` of the service

### 0.7.1 also: hardening from the AI-assisted security review of v0.7.0

A structured, AI-assisted security review of v0.7.0 (commit `78a411b`), followed by a Claude Security plugin scan of
the fixed code. CSR has no budget for a paid audit; reviews are done with AI models and the public testnet. Summary:
`docs/security-review.md`; report of the findings fixed in 0.7.1: `docs/security-review-2026-12.md`; what the tests
cover: `docs/security-testing.md`. The open items moved to 0.7.2.

Runner wallet
- [x] Wallet cell selection: query cells by exact lock, keep only cells whose lock equals the runner lock, and refuse to
      sign any input with another lock (send, sweep, registration, settlement)
- [x] One wallet transaction journal shared by the daemon and the CLI, with a lock between processes: inputs stay
      reserved until a transaction is committed or definitely rejected; replaced payments are shown to the operator

- [x] One shared pre-signing check for every transaction CSR signs (settlement, registration create/update/refresh/remove,
      sweep, send, `csr service publish`): verify every input against the transaction that created it (hash computed
      locally) and take capacity, lock, type and data from there; exact expected locks and types per input; the finished
      transaction is checked against its expected outputs, with an absolute fee limit

Node checks (R2)
- [x] Tip age limit (and no timestamps in the future) before a node counts as Synced; `best_known` below the tip treated
      as a wrong answer
- [x] Genesis hash of testnet and mainnet checked at each connection and after an outage
- [x] Whole-poll time limit; Synced results expire; holds read again after waiting for the wallet lock and before a run
- [x] Keeper makes no final decisions (job lost, cell spent) and the consumed-cell watch deletes nothing unless the node is
      currently Synced on the right chain
- [x] One shared node client; a changed RPC URL takes effect only after a restart
- [x] Size limit on node RPC answers; RPC URL limited to `127.0.0.1` / `[::1]`; installers prefer the RPC from the node's
      `ckb.toml`
- [x] Docs: R2 protects an honest operator and is not a remote proof of a full node

Dashboard and password
- [x] `csr set-password` takes effect in the running service and ends all sessions; config saves read the file again
      and change only the requested fields (lock between processes)
- [x] Password prompt uses the OS terminal functions (Windows and Unix), and stops if input cannot be hidden
- [x] Every dashboard write needs the password by default (allow-list of the few exceptions), with a test over all
      routes; after the update, review approved services on runners that had no password
- [x] Login: attempt counted before the password check, Argon2 slot held until the hash ends, limit on waiting logins
- [x] Password asked again to send funds, change the sweep address or install an update; a second per-tab secret so
      a session cookie alone is not enough
- [x] Logout route, sessions ended on password change, shorter idle timeout, event streams re-check the session
- [x] No anonymous sessions stored; lockout with growing delays instead of a fixed block; CLI command to reset it
- [x] Host check uses the real listener address and treats every loopback address correctly
- [x] Header and body read timeouts, connection and event-stream limits (dashboard and ping listener)
- [x] Strict Type ID parsing; "Add & approve" sends the service ID shown and gets 409 if it changed

Service Runtime and sandbox
- [x] Validate every enum value in data that comes from a service (transaction skeleton, `cells_query` script) before use;
      an invalid value fails only that run
- [x] A panic in one run or one service never ends the daemon or aborts other services' runs
- [x] Limits on transaction skeletons (size, inputs, deps, outputs, no repeated out points) checked before any node request
- [x] Wall-time limit also covers host calls (node requests); no indexer wait inside `cells_query`
- [x] Host work charged by its real size (storage reads and writes, data hashes, `chain_read`)
- [x] Revoking a service also stops its runs in the current batch, before signing and sending
- [x] `csr service run-local`: temporary data root by default, manifest files restricted to the manifest folder, service
      ID computed from the code that actually runs

Service storage
- [x] One lock per service (and between processes) for every storage change and for `delete_on_consume`
- [x] Quota counts real disk use per entry, with a limit on the number of entries; totals kept in an index
- [x] `delete_on_consume`: rules handled per service; a key whose cell is already consumed cannot be written again;
      deletion waits a configurable number of confirmations (default 24 blocks)
- [x] Leftover temporary files removed at start; directory sync after rename and delete

Keys and identity
- [x] Node P2P key kept in one erasable buffer and read only when a proof is signed; security model wording updated
- [x] Windows: the installer creates the data folder with its final owner and permissions, and refuses an existing folder
      it cannot trust; the runner refuses key files with an untrusted owner on Windows

Job handling
- [x] The runner skips underfunded jobs and jobs above the payload limit before running them
- [x] Catalog shows the manifest publisher as "not verified" until the new manifest contract is deployed

Jobs and settlement
- [x] Check that a job can be settled before running it: trigger format, exact lock args, funding, size, refund lock,
      fee limit (trial settlement) and an expiry margin; no retries for errors that will not change
- [x] Fair job ranking: minimum `max_cycles` and tip, limit on failed runs per service, places for other services
- [x] Skeleton guard knows the code hashes of all CSR deployments (incl. older testnet versions) and all arg lengths;
      a way to find and remove old registrations with the current release
- [x] `publish --update` builds the output type locally from the deployment and the Type ID; system dep groups built in
- [x] Registration refresh: verified input, payout and endpoint set locally, attestation signature checked
- [x] Run results and logs stored with size limits; the keeper loads only what it needs; cleanup at start
- [x] A dropped settlement in a batch does not drop the others; settlements rebuilt without re-running the service
- [x] A run is marked lost only when the job cell itself was spent by a committed transaction
- [x] Settled only after confirmations (with block hash), reorg handling; interrupted runs counted
- [x] Fewer node requests per job (refund lock found once, watched cells only for approved jobs)
- [x] `csr service run-local` and service approvals respect the mainnet lock; re-approval at unlock

Contracts (one testnet redeploy; old testnet cells keep the old code)
- [x] Service manifest: creation needs an input with the publisher's lock
- [x] Job lock: refund and tip outputs must be plain cells (no type, no data); the refund path checks the refunded amount
- [x] Job type: updates keep the lock and the full funding; payload size limit
- [x] Registry and stake: only locks that need a signature count as authorisation; stake consent v2 with owner, deployment
      and expiry
- [x] Config cell: clock bounded by a header dep; decide and document whether its lock may change
- [x] One tip output per job, so jobs under two job-lock versions cannot share a tip

Ping listener and monitor client
- [x] One size-limited reader for all monitor and node RPC answers (Content-Length check, chunked read), typed parsing
      with list and text limits; random delay and back-off before the first check-in
- [x] Ping listener: header and whole-body timeouts, connection limits when accepted (total and per address), 4 KiB body limit
- [x] Rate limit rebuilt: fixed-size record per address, rejected requests not stored, monitor challenges counted per
      monitor key after the signature check, optional trusted-proxy setting
- [x] Outbound: after a check-in, answer only a challenge signed by that same monitor
- [x] Addresses passed to the node's `add_node` must be public IP addresses
- [x] Text from the monitor: known error codes only, control characters escaped, log entries limited; log rotation
      enforces its size limit
- [x] Overflow-safe challenge time check; inbound requests refused when inbound mode or ranking is off
- [x] Update download: small limits for `SHA256SUMS` and signature, signature checked before the program is downloaded

Dependencies and release
- [x] Update dependencies with security advisories (TLS certificate checks, SQLite, URL parsing, curve25519)
- [x] Fixes from the Claude Security plugin scan of the fixed code (High and Medium candidates checked with tests)
- [x] Publish the review report with the 0.7.1 release

## Runner release 0.7.0: security hardening (merged 27 Nov 2026, release pending)

Community feedback (Telegram, Nov 2026) on the Windows beta: it runs as SYSTEM, reads the node's P2P identity key
and is not code-signed. On Linux CSR already runs as its own `csr` user with systemd sandboxing; 0.7 brings Windows
to the same level and documents the security model for every platform.

Least privilege
- [x] Windows: run CSR as a native Windows service under its own limited account (virtual account
      `NT SERVICE\CSR-<network>`) instead of a scheduled task as SYSTEM; no `RunLevel Highest`.
- [x] Windows installer: grant that account read access to the one node `secret_key` file and full control of
      `%ProgramData%\csr` only (SYSTEM removed from the data root ACL).
- [x] Installer key search: look only in known locations (`-CkbDir`, running `ckb.exe` folders, Neuron's internal
      mainnet node); a wider search only after the operator agrees; print every path read.
- [x] Node P2P key: read only while signing the node-identity proof, then zeroize; not kept in memory.
- [x] Ping: the runner binds no ping listener in outbound mode (already so); the installer opens the inbound firewall rule only for inbound modes.

Signed and verifiable releases
- [ ] Authenticode-signed `csr.exe`, `install.ps1` and `uninstall.ps1` (depends on approval by a code-signing
      provider, e.g. an open-source signing program). Until then: the offline-signed `SHA256SUMS` stays the way to
      verify a download, shown in the README and release notes.
- [x] Build provenance: release binaries built by GitHub Actions from the tag, with a provenance attestation
      (`actions/attest-build-provenance`), so anyone can check a binary came from the published source.

Transparency
- [x] `docs/security-model.md`: what CSR reads (node RPC, the node's P2P key file), what it never touches (wallet
      keystores, including Neuron's), what leaves the machine (signed proof, ping statistics; the monitor stores no
      IP address), privileges per platform, known gaps. Linked from the README; the link on the monitor site follows
      (monitor repo).
- [x] `SECURITY.md` status updated: mainnet runs as a dashboard only; the Service Runtime stays off on mainnet.
- [ ] Second AI-assisted security review with another AI model: cross-check of the v0.7.0 review and Pass 7
      (installers and update). No paid audit is planned (see `docs/security-review.md`).
- [ ] Later, no timeline: independent audit funded through a Community Fund DAO proposal, once enough developers use CSR
      and enough nodes run it.

## Runner release 0.5.4 (merged into 0.6.0)

- [x] Dashboard: show the **Runner ID** (the ID the CSR Network Monitor lists, a hash of the runner's service key)
      on the Overview and Network pages, with a link to the runner's entry on the monitor. Today an operator cannot
      match their node to a row of the public ranking. Shipped in 0.6.0 (with the service catalog, no separate 0.5.4 release).
- Monitor side, no runner release needed (csr-network-monitor D45/D46, Nov 2026): runners without an ok probe for
  3 days are shown as inactive (no rank, not in the gate) and hidden after 30 days; several runners with one peer ID
  count as one node.

## Runner release 0.6.1 (released)

- [x] Dashboard, Runner ID layout (owner feedback on 0.6.0): remove the copy button and the separate
      "View on monitor" link next to the Runner ID. Show the **full** Runner ID on its own line directly below
      **Tip hash** and **Node ID** (same monospace facts block), and make the ID itself the link to the runner's
      row on the monitor (`<monitor>/?runner=<id>`; with several monitors, the first one). Same on the Network
      page. No shortened form.
- [x] Host interface: implement `random_bytes` (7050), required by CRT (CKB Revocable Timelock). The host fills a
      VM buffer with `len` bytes from the operating system's CSPRNG (`len` 1–1024; `11` above 1024, `12` for 0),
      available in every mode including `csr service run-local`, cost `500 + ceil(len / 4)` cycles, the bytes never
      logged or stored by the host. It lets a CRT service create a fresh secret key per switch inside the sandbox,
      which the runner can later destroy. The number is already reserved, so no existing service changes;
      7051 `prekey_decrypt` stays reserved. Includes a `randtest` example service and tests.

## Runner release 0.6.0: on-chain service catalog (released 10 Nov 2026)

- [x] New type script `csr-service-manifest`: a developer publishes one manifest cell per service (name, version,
      description, links, code and data cells, args). Only the lock that owns the code cell can publish its
      manifest. The existing contracts do not change.
- [x] Composite services (program + data cells + args, e.g. JavaScript on ckb-js-vm), identified by a service ID
      (equal to the code hash for single-binary services, so existing job cells keep working).
- [x] The runner reads all manifests from its own node once a day (no monitor), lists them on the Services page
      under "Available on chain" with **Add** and **Add & approve**, lists service IDs that open job cells use
      without a manifest, and shows "New service available" under *Service runtime* on the Overview. Nothing runs
      until the admin approves it.
- [x] `csr service publish` for app developers, and `docs/publishing-a-service.md`.
- [x] JavaScript job builder and app integration guide (first user: CrowdCell): `sdk/js/csr-job.mjs`, `docs/integrating-an-app.md`.
- Goal: **after 0.6.0, new services need no runner update.** Publish a manifest and every runner lists it within a
  day. Only changes to the runner itself (new host calls, trigger kinds, contract versions or limits) need a
  release.

## Phase 0 — Requirements

- [x] Requirements R1–R4, non-goals and the specifications in `spec/`
- [ ] Feedback from CKB / CKB-VM maintainers on the host-interface idea
- [ ] Funding for a prototype (Spark revision or Community Fund DAO proposal)

## Phase 1 — Node Runner dashboard and ranking

- [x] Dashboard (embedded, no build step) with authentication
- [x] Runner process: local node checks (R2: synced, loopback RPC, peers, indexer)
- [x] Settings page, including joining the ranking
- [x] Ranking against the CSR Network Monitor, Network page
- [x] Ping responder (inbound, outbound, both)
- [x] Service Runtime toggle
- [x] Testnet release (Linux x86_64 tarball, systemd unit)
- [ ] Weekly stat cell: not read by the runner; owned by the monitor
- [ ] Mainnet, gated by release (see below)

## Phase 2 — Service Runtime

- [x] CKB-VM sandbox with cycle, memory and wall-time limits
- [x] Host interface (`spec/host-interface.md`) and example services (Rust, C, JS)
- [x] Persistent storage with event-driven deletion
- [x] Job cells, discovery, run transactions, tips (`spec/job-cell-standard.md`)
- [x] Registry with Nervos DAO stake and consent; runner wallet; sweep
- [x] Services, Jobs, Earnings and Wallet & registration pages
- [ ] Mainnet gate by release: each release enables the mainnet runtime only after review findings are closed and the
      monitor unlocks it (`mainnet_runtime_unlocked`)
- [ ] Security before mainnet: AI-assisted review (two models) of the release that unlocks the runtime, and at least
      four months of public testnet without open High or Medium findings
- [ ] Job assignment from the ranking (minimum reputation and diversity per application)
- [ ] Probing decentralised onto the runners themselves
- [ ] Host-interface RFC in nervosnetwork/rfcs (draft in `docs/rfc/`)
- [x] On-chain service catalog and composite services (0.6.0, see above)
- [ ] First service: CRT (CKB Revocable Timelock); needs `random_bytes` (7050), shipped in 0.6.1
