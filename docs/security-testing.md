# What the security tests cover

This page is for operators and reviewers. It says how CSR 0.7.1 was tested for security, what the security tests
check, where they are and how to run them, and what they do not cover. The findings themselves are described in
[security-review-2026-12.md](security-review-2026-12.md); the summary is [security-review.md](security-review.md).

CSR has no paid, independent audit. See [How CSR is secured](security-review.md#how-csr-is-secured) for the approach
and its limits.

## How CSR is tested for security

- **AI-assisted review of v0.7.0.** Nine passes over the runner, the contracts and the tools around them (sandbox and
  storage, keys and wallet, dashboard, ping and monitor client, jobs and settlement, contracts, installers and update,
  node checks, and a summary pass). **Pass 7 (installers and update) was not completed.** A finding counted only with
  a proof-of-concept test or a clear code path.
- **Proof-of-concept tests run again after the fixes.** The 57 proofs of concept that are code tests were run against
  0.7.0 (all reproduce) and against the fixed code. Each fix also got regression tests (`audit_…` in the runner).
- **Mutation check.** Nine selected protections were removed on purpose, one at a time, to see whether a test notices.
  Tests were added until eight of the nine removals make a test fail.
- **Claude Security plugin scan of the fixed code.** The plugin proposed 155 candidates. Its own verification stage did
  not finish, so every candidate was checked by hand with a test: a candidate counted as real only when a test failed
  on the unchanged code. The 56 confirmed candidates were fixed or hardened, and each keeps its test (`scan_…`).
- **CodeQL and secret scanning** are enabled on the GitHub repository. All 17 CodeQL alerts open on 1 December 2026
  were checked one by one; the one real alert is fixed and has a test.
- **Tools on the reviewed commit:** `cargo audit`, `cargo deny`, `cargo clippy`, `semgrep` and PSScriptAnalyzer. All
  499 items were classified; the dependencies with security advisories were updated. `cargo clippy` and
  `cargo build --locked` run as part of the release checks.

## What the tests check, by area

"Runner" tests are Rust unit tests of the `csr` crate; "node" tests are JavaScript tests run with `node --test`.
Counts are tests, as run for release 0.7.1.

| Area | What the tests check | Where | Tests |
|---|---|---|---|
| Installer (Linux) | Values from files the `csr` account can write (configs, `ckb.toml`, key paths) are never run as commands; an RPC URL is accepted only as a loopback address with a port; key paths must be plain absolute paths and are written as data; root does not change files in the `csr`-owned data folder by path and follows no links there; `csr` gets read access only to a key given with `--key` or found by the installer itself; the release signature is checked before any checksum is trusted; commands run as root refuse a data folder that another account controls. | `tests/scan/g2-installer.test.mjs`, `tests/scan/g3-root-files.test.mjs`; runner `scan_c57_…`, `scan_c61_…`, `scan_n2_…` | 36 node + 7 runner |
| Self-updater | The update helper works only as the fixed `csr` account and copies staged files with size limits; the checksum list and its signature are downloaded with small limits and checked before the program is downloaded. | `tests/scan/g3-root-files.test.mjs` (`scan_c22_…`, `scan_n1_…`); runner `audit_p4_11_…` | 5 node + 1 runner |
| Installer (Windows) | Paths from the service-writable config or from running processes are used only if they are local absolute paths on a fixed drive; the whole data folder (links, owner and permissions of every item) is checked before any change, with the services stopped; a new data folder gets its final permissions when it is created; PowerShell and system tools are started by full path; the uninstaller does not follow links. These are content tests: they read the scripts. | `tests/scan/g4-windows.test.mjs` | 14 node |
| Dashboard and login | Every write needs the password by default; a session cookie alone is not enough; logins are counted before the password check and wait longer after failures; logout and a password change end sessions; request bodies, connections and waiting times are limited, also per client behind a proxy; the settings body is strict; the page opens only its own pages. | runner `web::…`, `password::…`, `server::…` (`audit_p3_…`, `scan_c3_…`, `scan_c17_…`, `scan_c53_…`, `scan_c56_…`); `acceptance/aiworker-csr-071-audit/p15.test.mjs` | 28 runner + 1 node |
| Ping listener and monitor client | Answers from monitors and the node are size-limited; ping connections are limited and closed after one request; rejected requests are not stored and are summarised in the log; challenge allowances are kept per sender and monitor key; text from a monitor is escaped and limited; only public addresses are passed to the node. | runner `ping::…`, `monitor::…`, `logs::…`, `network::…` (`audit_p4_…`, `audit_c_…`, `scan_c12_…`, `scan_c32_…`, `scan_c33_…`) | 21 runner |
| Wallet, keys and signing | Every input is checked against the transaction that created it before any key signs; inputs must have the exact lock of their role; fees have a hard limit; sent payments keep their inputs reserved; block rewards are used only after they mature; many small cells do not disable the wallet; the node's P2P key is read only to sign a proof and erased afterwards. | runner `presign::…`, `journal::…`, `publish::…`, `identity::…`, parts of `chain::…` (`audit_a_…`, `audit_p2_…`, `audit_p5_1_…`, `audit_p5_2_…`, `audit_p5_10_…`, `audit_p8_1_…`, `scan_c18_…`, `scan_c29_…`, `scan_c37_…`) | 26 runner |
| Chain listings | Job, registry and wallet lookups keep working when strangers create many or large cells; text from the chain is escaped before it is printed in the terminal. | runner `chain::…`, `registry::…` (`scan_c6_…`, `scan_c10_…`, `scan_c55_…`, `scan_c59_…`, `scan_c63_…`) | 5 runner |
| Node checks | A node counts as synced only with a recent tip and the right genesis block; the node is reached only on `127.0.0.1`; node answers are size-limited; a changed RPC URL takes effect only after a restart; attestations need a synced node. | runner `node::…`, `attest::…` (`audit_p8_…`) | 15 runner |
| Keeper and jobs | A job is checked before it runs (trial settlement, funding, fee and size limits, expiry margin); a job that fails under its own limits does not count against the service; settlements count only after confirmations and survive reorgs; the skeleton guard protects all CSR deployments; refund locks of runnable jobs cannot be pushed out; caches hold copies, not whole transactions. | runner `keeper::…`, `chain::audit_guard_tests::…`, `db::…` (`audit_p5_…`, `audit_p1_1_…`, `scan_c4_…`, `scan_c39_…`, `scan_c14_…`, `scan_c19_…`) | 45 runner |
| Service sandbox and storage | An invalid value from a service fails only that run; transaction skeletons are limited before any node request; host work is charged by its size; the storage quota counts real disk use; storage changes of a failed run are rolled back; deletions wait for confirmations and a synced node; `run-local` uses a temporary data root and refuses manifest paths outside its folder, network shares, devices and drives. | runner `storage::…`, `consumed::…`, `runtime::…`, `service::…` (`audit_p1_…`, `audit_p5_13_…`, `scan_c20_…`, `scan_c35_…`, `scan_c36_…`, `scan_c60_…`) | 27 runner |
| Service catalog | The catalog table and lock data are bounded and removed rows expire; the status page does not load the whole table; the services page shows only the manifest the operator approved; catalog text is escaped in the terminal. | runner `catalog::…` (`scan_c6_…`, `scan_c7_…`, `scan_c11_…`, `scan_c40_…`, `scan_c47_…`); `tests/scan/g5-dashboard.test.mjs` | 6 runner + 3 node |
| `csr-dev` | Cell searches are exact and the lock of each cell is checked; input values come from the verified creating transaction; the node must have the testnet genesis; block headers are hashed locally and may not be ahead of the clock; a job-lock change needs a new registry deployment. | `devtools/csr-dev` (`scan_c28_…`, `scan_c41_…`, `scan_c42_…`, `audit_p6_7_…`) | 5 (of 9 `csr-dev` tests) |
| Contracts | A manifest is created only with the publisher's signature; refund and tip outputs are plain cells and the refund pays the full amount; only locks that need a signature count as authorisation; stake consents name owner and deployment and expire within 30 days; job updates keep the lock and the funding; payload size is limited; the config clock is bounded by a block header and its lock cannot change. | `contracts/csr-contract-tests/tests/` (run in `ckb-testtool`) | 223 (the whole contract suite) |

In total, 181 runner tests have the `audit_` or `scan_` prefix (the full runner suite has 455 tests), and 58 node tests
are in `tests/scan/`. The acceptance gates in `acceptance/aiworker-csr-071-audit/` (30 tests) also check the
fixes from the outside: config values, installer content, documents and live dashboard behaviour.

## How to run them

From the repository root, with Node.js 20 or newer and the Rust toolchain:

```sh
# Scan regression tests (installers, self-updater, Windows scripts, services page)
node --test tests/scan/*.test.mjs

# Acceptance gates of the review fixes
node --test acceptance/aiworker-csr-071-audit/p*.test.mjs
node acceptance/aiworker-csr-071-audit/named.mjs runner 11   # every required runner regression test, also in release mode
node acceptance/aiworker-csr-071-audit/named.mjs contracts    # every required contract and csr-dev test

# Full runner suite (includes all audit_ and scan_ tests) and the node identity test
cargo test -p csr
cargo test -p csr --test node_identity

# csr-dev
cargo test -p csr-dev

# Contracts (needs the built contract binaries in contracts/build)
cargo test --manifest-path contracts/Cargo.toml -p csr-contract-tests

# Lints and a locked build
cargo clippy --workspace --all-targets
cargo build --locked
```

To run only the security regression tests of the runner: `cargo test -p csr audit_` and `cargo test -p csr scan_`.
The Linux installer tests run as an ordinary user and need `bash`, `awk` and `openssl`; they do not need root.

## Limits

- **Windows.** The Windows installer and uninstaller fixes are checked by content tests (the tests read the PowerShell
  and command files and check the order of the steps) and by a manual test on a Windows VM (a release step). No automated
  test runs on Windows.
- **Linux installer.** The installer tests run unprivileged: the `csr` account and root are simulated with files and
  links that the test user owns. They do not run a real installation as root.
- **The plugin scan.** The plugin's own verification stage did not finish; every candidate was checked by hand with
  tests instead. The plugin also reached no conclusion for the self-updater and the Windows installer.
- **Open items.** The 90 Low-rated scan candidates and the open points of the review are planned for 0.7.2. They are
  not described here.
- **No fuzzing.** There is no coverage-guided fuzzing.
- **No paid, independent audit.** See [How CSR is secured](security-review.md#how-csr-is-secured).
- Tests show that the cases they try are handled; they do not prove that no other fault exists. Most runner tests use
  mock nodes, and the contract tests run in `ckb-testtool`, not on a real chain.
