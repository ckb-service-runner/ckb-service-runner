# Security model

For operators and reviewers. It describes what the code does in release 0.7; where something is not done, it says so
under [Known gaps](#known-gaps). Report vulnerabilities as described in [`SECURITY.md`](../SECURITY.md).

## What CSR reads

- **The CKB node's RPC**, on loopback only (`127.0.0.1` or `[::1]`; `localhost` is connected as `127.0.0.1` and
  never resolved): chain tip, sync state, peers, the node ID. CSR does not
  start or configure the node.
- **The node's P2P key file**, the path set in `node.p2p_key_file` (the node's `secret_key`). It is read only when a
  node-identity proof is due: at start-up when `ranking.join` is on (to derive the peer ID), and again for each proof.
  With `ranking.join` off it is not read, and `csr check` reads it only with `--check-key`. The key bytes sit in one
  fixed buffer that is passed by reference; the secret key object is made only inside the one small signing function and
  erased there, and the buffer is erased when the key is dropped. The key is checked against the peer ID stored at
  start-up and against the node ID the node reports. It is erased "as far as possible": the operating system, swap and
  copies made by libraries are outside what CSR can wipe. Between proofs CSR holds only the file path and the derived peer ID. The key is never logged and never sent.
  If the key file is missing, unreadable or holds another key, no proof is signed.
- **Cells from its own node, for Verify binary.** The dashboard's **Verify binary** button (`GET /api/services/{id}/verify`,
  read-only) makes the runner read a service's code cell and data cells from the operator's **own node** only, hash
  them and recompute the service ID. It checks the on-chain bytes against the service ID, not the publisher's source:
  a source link in a manifest is the publisher's claim, not a proof. The **explorer links** in the detail panel are
  plain links the browser opens when the operator clicks; the runner itself never contacts the explorer or any other
  site.
- **Its own files** in the CSR data root (`/var/lib/csr` on Linux, `%ProgramData%\csr` on Windows): configuration,
  its database, the runner's own keys.

## What CSR never touches

- Wallet keystores, including Neuron's wallet files, and any other wallet of the user.
- The node's `ckb.toml` and the node's data directory (chain data, indexer, peer store). The only file of the node CSR
  opens is the P2P key file named above, read-only.

The runner wallet key (used for staking and job transactions) lives in the CSR data root. It belongs to CSR; it is not
a user wallet and is not imported from one.

## What leaves the machine

- **The signed node-identity proof**: peer ID, service public key, network, timestamp, the node's public key and two
  signatures (one by the node key, one by the service key). The node's secret key is never part of it.
- **Ping and check-in statistics** sent to the CSR Network Monitor (reachability, latency, node tip and sync state).
- **The approved service IDs** (sent with the check-in, only when the ranking is joined): the sorted list of the
  service IDs that are approved and enabled on this runner and allowed for this network, at most 64. It is advisory
  and not signed (the check-in signature does not cover it), so the monitor can count how many runners will run a
  service. It reveals which services an operator runs; no names, arguments or outpoints are sent. It is empty on
  mainnet. You can see the same list on the Services page of the dashboard (the approved, enabled services).
- **What the Service Runtime publishes on chain** (job settlements, registrations), which is public by nature.
- According to the monitor's design, the CSR Network Monitor stores no IP address of runners. That is the monitor's
  published design and is not something the runner can enforce or prove.

The updater also contacts GitHub releases to fetch binaries and the signed `SHA256SUMS`.

## Privileges by platform

**Linux.** CSR runs as the system user `csr` (unit `config/csr@.service`, one instance per network) with these
systemd options: `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`,
`ReadWritePaths=/var/lib/csr`, `MemoryMax=256M`, `LimitCORE=0`, plus `Nice=19` and idle I/O and CPU scheduling. The
node's key file is made readable for the `csr` user through an ACL or a group (see `docs/install.md`), not by
changing its owner.

**Windows (0.7).**
- One native Windows service per network, `CSR-<network>`, under the virtual account `NT SERVICE\CSR-<network>`.
  No password, not SYSTEM; the service holds only `SeChangeNotifyPrivilege`.
- The data root `%ProgramData%\csr` has inheritance removed; full control for Administrators and for the service
  accounts only. SYSTEM is not granted.
- The node's P2P key file gets exactly one extra ACE: read-only for that network's service account. The uninstaller
  removes that ACE before it deletes the service and touches nothing else in the node's folders.
- **On Windows the node key is readable by the service account for as long as the installation lasts.**
- The installer searches for key files only in `-CkbDir`, the folders of running `ckb.exe` processes and
  `%APPDATA%\Neuron`; a wider search needs `-SearchWide` and a yes. Each candidate is printed as `key candidate: <path>`.
- Firewall: in `outbound` ping mode (the installer writes it into new configurations; the runner's own default is `inbound`) the runner binds no ping listener and no rule is created (an old
  rule is removed). The inbound rule exists only when `ranking.ping_mode` is `inbound` or `both`.
- The dashboard listens on `127.0.0.1` only and is never opened in the firewall.

## Verifying a download

Two independent checks:

1. **`SHA256SUMS` signature.** Each release carries `SHA256SUMS` and `SHA256SUMS.sig`, an ed25519 signature made
   offline with the release key (never in the repository or in CI). The public key is pinned in the runner
   (`RELEASE_PUBKEY`) and published in `docs/release.md`; the updater verifies it. It proves the file list was approved
   by the holder of the release key.
2. **Build provenance.** Release binaries are built by GitHub Actions from the tag and carry an attestation:
   `gh attestation verify <file> --repo ckb-service-runner/ckb-service-runner`. It proves the file was built by that
   workflow from this repository at that commit. It does not say the source is free of bugs.

Use both: the signature ties a file to the release key, the attestation ties it to the public source.

## R2 (node check)

R2 protects an honest operator from running jobs on a node that is behind or on the wrong chain: genesis hash, tip age
and clock, best known block, peers and indexer. R2 is not a remote proof of a full node: the runner reports its own
result, and a changed runner can report anything. Only the monitor's checks over P2P can show something from outside.

## Signing, sessions and limits (0.7.1)

An AI-assisted review of v0.7.0 led to these rules. The full report, with every finding and its status, is
[`security-review-2026-12.md`](security-review-2026-12.md); the summary is in
[`security-review.md`](security-review.md). It is not a paid, independent audit.

- **Pre-signing check.** Before the runner, wallet, service or publisher key signs a transaction, every input is verified
  against the transaction that created it (fetched from the node, the raw transaction rebuilt and hashed locally, the hash
  compared with the out point). Capacity, lock, type and data come from that verified output only. Each input must have
  the exact lock its role requires, the finished transaction is compared with its expected outputs, and the fee must stay
  below an absolute limit (1 CKB) and, for jobs, below the job's `max_fee_shannons`. Cell searches use exact script
  matching and drop answers that do not match.
- **Jobs.** A job runs only if a trial settlement can be built (well-formed trigger, exact job lock, funding, payload of
  at most 65,536 bytes, refund lock, fee limit, and an expiry margin). A run counts as settled only after
  `confirmations` blocks (default 24) on the main chain; `delete_on_consume` waits the same depth.
- **`csr service run-local`.** Uses a temporary data root with new keys unless `--use-real-data` is given. Manifest
  files must lie inside the manifest folder or a folder given with `--allow-dir`; the data root and the node key file
  are refused. On Linux, files with more than one hard link and other names for a key file (same device and inode) are
  refused too. The service ID is computed from the code that runs. It is refused on mainnet while the lock is on.
- **Run results and debug lines** are stored as plain text, with size limits; services must not put secrets in them.
- **Dashboard sessions.** The CSRF token is returned only in the login answer and kept per browser tab
  (`sessionStorage`); a new tab needs a login. Sending CKB, changing the sweep address and installing an update ask for the
  password again. Failed logins are counted before the check and wait longer each time.
- **Server limits.** The dashboard and the ping listener have header and body timeouts and connection limits; the ping
  listener has a fixed-size rate limit per address and per monitor key. Monitor and node answers are read with size limits
  (16 KiB, 256 KiB, node RPC 32 MiB). Text from the monitor, the node or services is escaped and length-limited before
  it is logged or shown. Addresses given to the node's `add_node` must be public IP addresses.
- **Node checks.** A node is not `Synced` with a stale or future tip, a `best_known` far below the tip, or a wrong
  genesis hash (testnet and mainnet).
- **Contracts.** Registry owner and stake consent count only for signing locks; stake consent v2 names owner, registry and
  expiry. These rules apply since the testnet redeploy on 8 Dec 2026.

## Known gaps

- No Authenticode signature yet. It is planned and depends on a code-signing provider; Windows SmartScreen may warn.
- Pass 7 (installers and update) of the v0.7.0 review could not be completed, and a few Low and Info findings of the
  review are still open (planned for 0.7.2). What the security tests cover: [security-testing.md](security-testing.md).
- No paid, independent audit (open-source project without a budget); one may follow later through Community Fund DAO
  funding, once developer adoption and the number of nodes justify it (no timeline). Security rests on
  AI-assisted reviews with two models, regression tests, a public testnet phase of at least four months and community
  review; see [docs/security-review.md](security-review.md) for the approach and its limits.
- On one machine the testnet and mainnet instances share one service account and one data folder (Linux: user `csr`,
  `/var/lib/csr`), and that account can read both node keys. A fault in the testnet instance, where third-party
  services run, could therefore reach the mainnet instance's files. One account and folder per network is planned for
  0.7.2. Until then, to keep the two fully apart, run the testnet runner on another machine.
- The dashboard uses plain HTTP. For remote access use an SSH tunnel or an HTTPS reverse proxy; never bind the dashboard
  directly to a non-loopback address.
- The monitor is trusted for ranking; CSR cannot verify its ranking.
- A compromised service account can read the node key for as long as CSR is installed.
- CSR does not tighten the permissions of the node's own files. A node folder created in the root of a drive (for
  example `C:\ckb\data`) usually inherits `Users` and `Authenticated Users` entries, so every account on the PC can
  already read the key file, and `Authenticated Users` can even change it. The read entry that the installer adds is
  then redundant. Keep the node's data folder in a location with restricted permissions.
- Mainnet runs as a node dashboard only; the Service Runtime stays off on mainnet.
