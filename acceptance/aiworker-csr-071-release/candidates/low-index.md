# Low candidates (deferred to 0.7.2, not part of this spec)

Listed so that you can recognise them; do not work on them. If a fix in this spec happens to fix one, say so in
`security/scan-verdicts.md` under "Notes".

| ID | Location | Title |
|---|---|---|
| C65 | `runner/src/web/auth.rs:577` | A live reload accepts an empty password hash while the dashboard still listens on a non-loopback address |
| C66 | `runner/src/attest.rs:253` | Attestation requests use a reusable binding signature that never expires and does not cover the stake |
| C67 | `deployments/testnet.json:38` | Shipped testnet deployment pins a registry that accepts an unsigned anyone-can-pay input as owner or stake-owner authorisation |
| C68 | `runner/src/ping/protocol.rs:38` | Monitor challenges do not name the runner and can be replayed to any other runner |
| C69 | `runner/src/server.rs:104` | Trusting one IPv6 proxy exempts its whole /64 from the per-address connection limit |
| C70 | `runner/src/web/auth.rs:149` | Hosts in a trusted IPv6 proxy's /64 can fake X-Forwarded-For and avoid the per-client login limit |
| C71 | `runner/src/node/mod.rs:73` | `csr check` prints text from the RPC port without escaping it, which allows terminal sequences and false result lines that the root installer reads |
| C72 | `contracts/csr-registry/src/main.rs:389` | A service-key holder can replay the public stake consent and attestation to create a second registration with their own payout lock, bypassing the owner-only payout rule |
| C73 | `runner/src/identity.rs:475` | The node-identity proof does not name its monitor, so one monitor can pass it on to another |
| C74 | `runner/src/web/auth.rs:255` | The global login limit lets an unauthenticated client lock out the operator and block password-confirmed actions |
| C75 | `runner/src/main.rs:1098` | `csr service publish` prints error text from the RPC endpoint to the terminal unescaped |
| C76 | `runner/src/attest.rs:101` | Unescaped text from the monitor's /v1/attest answer reaches the operator's terminal and the stored dashboard error |
| C77 | `scripts/install.sh:385` | The installer skips the key identity check and keeps access to an unverified key |
| C78 | `runner/src/node/mod.rs:74` | `csr check` and `csr detect` print text from the RPC port without removing terminal escape sequences |
| C79 | `runner/src/main.rs:1256` | `csr service list` prints service names and languages from on-chain manifests without escaping control sequences |
| C80 | `runner/src/main.rs:586` | Wallet, registration and `tx submit` commands print text from the RPC endpoint to the terminal unescaped |
| C81 | `runner/src/main.rs:746` | `csr detect` prints the node version and chain name from any process on the probed RPC ports unescaped |
| C82 | `runner/assets/app.js:598` | Automatic page refreshes keep the session active, so the 30-minute idle logout does not happen while most dashboard pages are open |
| C83 | `scripts/install-update.sh:39` | The root updater copies staged files of any size into /run, so csr can fill the host's shared tmpfs and keep it full |
| C84 | `runner/src/web/auth.rs:397` | The dashboard's own polling resets the idle timer, so unattended open tabs stay logged in past 30 minutes |
| C85 | `runner/src/ping/protocol.rs:42` | The static binding signature authorises /v1/attest requests for any stake and never expires |
| C86 | `runner/src/ping/protocol.rs:47` | Check-ins do not name the monitor or cover approved_services, so one monitor can relay and alter them |
| C87 | `runner/src/ping/protocol.rs:69` | Answers do not name the monitor, so one monitor can re-sign another's nonce and reuse the answer |
| C88 | `runner/src/ping/inbound.rs:362` | The ping listener reads only the first X-Forwarded-For header, which a client may control |
| C89 | `runner/src/web/auth.rs:789` | A login verified against the old password can create a session after a password change has ended all sessions |
| C90 | `runner/src/server.rs:106` | Sixteen kept-alive connections can block the dashboard for every client that shares the source address |
| C91 | `runner/assets/app.js:954` | Text-direction characters in manifest links can make a link look like a trusted site while it opens the attacker's site |
| C92 | `runner/src/keeper.rs:615` | Jobs that will never run can push a repeating job's refund lock out of the 1,024-entry store, so runners stop serving that job |
| C93 | `runner/src/keeper.rs:695` | Jobs that cannot be settled can use all the trial checks in each block, so honest watched jobs are never checked |
| C94 | `runner/src/keeper.rs:316` | When the node refuses a settlement because its transaction pool is full, the runner gives up the job for good |
| C95 | `runner/src/publish.rs:500` | `csr service publish --dry-run` gives the RPC endpoint a fully signed transaction that can be broadcast |
| C96 | `runner/src/consumed.rs:184` | A process on the node's RPC port can make the runner permanently delete service secrets with a made-up spending transaction |
| C97 | `runner/src/registry.rs:237` | `add-onchain --manifest <out point> --approve` can approve a different manifest from the cell the operator named |
| C98 | `runner/src/runtime/manifest.rs:223` | run-local limits each manifest file to 64 MiB but not the number or total size of data cells |
| C99 | `runner/src/runtime/manifest.rs:133` | Swapping a parent directory after the path check lets run-local read files outside the allowed folders |
| C100 | `runner/src/service.rs:173` | With an absolute `storage.path`, run-local writes to the real service storage without --use-real-data |
| C101 | `runner/src/publish.rs:293` | `csr service publish --dry-run` sends a fully signed transaction to the RPC endpoint, which can broadcast it |
| C102 | `runner/src/ping/outbound.rs:106` | The signed check-in does not name the monitor it is for, so one monitor can replay it to another |
| C103 | `runner/src/network.rs:112` | The 32 MiB node RPC limit does not bound parsed JSON, so a small answer can exceed the service's memory limit |
| C104 | `runner/src/consumed.rs:437` | A process on the RPC port can have all delete_on_consume secrets erased, because a made-up transaction counts as proof of a spend |
| C105 | `runner/src/node/rpc.rs:80` | The 32 MiB limit for RPC answers does not limit the parsed JSON, which can use several GB and put the runner in a crash loop |
| C106 | `deployments/testnet.json:32` | Shipped testnet deployment pins a job type whose update skips the funding and lock checks, so unfunded jobs can fake the catalog's "tips waiting" total |
| C107 | `contracts/csr-job-lock/src/main.rs:306` | The tip has no output of its own, so one payment can satisfy two job locks, or both the tip and the refund |
| C108 | `contracts/csr-job-lock/src/main.rs:289` | Anyone can refund an expired job and keep the unused part of max_fee_shannons |
| C109 | `.github/workflows/release-build.yml:39` | release-build can create accepted provenance for release-named files built from any branch |
| C110 | `devtools/csr-dev/src/main.rs:511` | csr-dev takes private keys as command-line arguments, which other local users can read |
| C111 | `scripts/install.ps1:474` | The Windows installer never reads the key when it checks it, so it accepts the first candidate and gives the service account access to it |
| C112 | `runner/src/catalog.rs:284` | Manifest cells with very large locks can push a catalog page over the 32 MiB RPC limit and stop all catalog scans |
| C113 | `runner/src/chain.rs:1929` | Text from the RPC port is put unescaped into CLI errors, so a process posing as the node can send terminal control sequences |
| C114 | `runner/src/runtime/manifest.rs:171` | A third-party manifest can send terminal escape sequences through its TOML parse error |
| C115 | `runner/src/publish.rs:302` | `csr service publish` prints the node's error text without escaping or a length limit |
| C116 | `runner/src/main.rs:1223` | JSON output of the service commands passes C1 control characters from on-chain manifests to the terminal |
| C117 | `runner/src/keeper.rs:760` | Refused jobs with a high tip rate can use all 24 trial checks by rate in each block, so payable jobs of the same service are not tested or run |
| C118 | `runner/src/ping/inbound.rs:257` | An old monitor challenge can be replayed without limit to show a false clock warning on the dashboard |
| C119 | `scripts/uninstall.ps1:46` | The elevated uninstaller opens a UNC key path from the service-writable config, exposing the administrator's NTLM response |
| C120 | `runner/src/app.rs:97` | Anyone with an old monitor-signed challenge can replay it to trigger false clock warnings, with no rate limit |
| C121 | `runner/src/server.rs:188` | Clients that never read responses can hold every dashboard or ping connection slot without logging in |
| C122 | `runner/src/main.rs:1188` | `csr service add-onchain --manifest --approve` approves the service ID that the RPC endpoint returns, without checking it, so a fake RPC can get attacker code onto the allow-list |
| C123 | `runner/src/runtime/host.rs:455` | tx_skeleton_put stores up to 4 MiB per run with no size cap, and every skeleton in a batch stays in memory until submission, so a service can push the runner past MemoryMax=256M |
| C124 | `runner/src/publish.rs:104` | Publisher's plain-cell search fetches every cell under the publisher's lock with its data, so large cells sent there can break `csr service publish` |
| C125 | `runner/src/publish.rs:102` | Publisher's cell search stops silently after 400 pages, so typed or data cells sent to the publisher's lock can hide the publisher's own funds |
| C126 | `runner/src/ping/inbound.rs:134` | A proxy removed from ranking.trusted_proxies stays trusted by the running ping listener, and no restart is requested |
| C127 | `runner/src/main.rs:1314` | `csr dashboard unlock` run as root follows a symlink that the csr account placed and truncates any file |
| C128 | `runner/src/run.rs:93` | `csr confirm-mainnet` run as root follows a csr-planted symlink and creates a root-owned file anywhere |
| C129 | `runner/src/web/auth.rs:75` | No Host check on a non-loopback dashboard bind lets a DNS-rebinding site send password guesses to a LAN-only dashboard through a visitor's browser |
| C130 | `runner/src/db.rs:816` | Catalog scan does quadratic Vec lookups over attacker-controlled manifest counts while blocking the runner's only async thread and holding the DB mutex |
| C131 | `runner/src/web/settings.rs:108` | A session holder can change dashboard.trusted_proxies without the password, then spoof X-Forwarded-For to get around the per-client limit on password guesses |
| C132 | `runner/assets/app.js:913` | A failed 'Log out everywhere' looks like a successful one, so every other session, including a stolen one, stays valid |
| C133 | `runner/assets/app.js:1042` | Catalog entry with a one-click 'Add & approve' shows the publisher address truncated to a form where 10 of its 18 visible characters are the same for every default-lock address |
| C134 | `runner/src/chain.rs:2422` | A skeleton input that someone else spends between the service run and the first build ends the job for good and counts against the service |
| C135 | `runner/src/main.rs:1032` | `csr service run-local` prints guest debug text without escaping C1 control characters, so a third-party service can send terminal control sequences |
| C136 | `runner/src/storage/mod.rs:434` | A run that reads a value before its rule is applied can write the deleted secret back without a rule |
| C137 | `runner/src/consumed.rs:170` | Watches on old spent cells with long script histories can use up the node request budget and delay other users' jobs and secret deletions |
| C138 | `runner/src/runtime/manifest.rs:168` | The manifest file itself is read without a size or file-type check |
| C139 | `runner/src/runtime/manifest.rs:156` | On Windows, run-local does not reject hard links to key files or check that it opened the file it validated |
| C140 | `services/rust/crowdcell-finalize/src/main.rs:57` | crowdcell-finalize treats an outdated indexer answer as "no campaign": the one-shot job is settled and the tip paid without finalizing |
| C141 | `services/rust/csr-svc/src/lib.rs:133` | The safe csr-svc function `chain_read` does not check the key length, so a short slice makes the host read guest memory past its end |
| C142 | `scripts/release.sh:53` | release.sh --ci-dir adds an existing Windows zip to the signed list without checking where it came from |
| C143 | `devtools/csr-dev/src/main.rs:697` | csr-dev attest signs a default expiry taken from an unverified RPC clock, so a lying node can obtain a postdated attestation |
| C144 | `runner/src/publish.rs:508` | A failed or unclear pre-check records a signed publish transaction as never sent and frees its inputs, although the RPC endpoint already has it |
| C145 | `runner/src/ping/outbound.rs:101` | The service key signs check-ins and answers for any peer ID the RPC port reports, even when the configured P2P key shows a mismatch |
| C146 | `runner/src/keeper.rs:537` | Watched-job checks run first and can use up the one 30 s check window, so no new trial settlement runs and no new or recreated job is picked |
| C147 | `runner/src/web/routes.rs:156` | Unauthenticated Verify route has no per-request or concurrency limit, so a local client can push the runner past its 256M memory cap |
| C148 | `runner/src/chain.rs:2743` | Settlements always pay 1,100 shannons/KB and are never re-priced, so anyone who outbids that rate can stall a runner's job pipeline and, after the 30-block expiry margin, refund jobs the runner already executed |
| C149 | `runner/src/keeper.rs:1562` | Node RPC error text up to 32 MiB is saved as a run's failure note with no length limit or escaping |
| C150 | `runner/src/chain.rs:2467` | chain_read kind 3 gives services pending or proposed mempool transactions as if they were on chain, and does not tell them the status |
| C151 | `services/rust/crowdcell-finalize/src/main.rs:49` | crowdcell-finalize ends the job whenever a prefix search matches more than one cell, instead of keeping only the exact campaign type script |
| C153 | `scripts/install.sh:366` | The installer gives csr search access to every folder above a key and never removes it, even when the key is rejected |
| C154 | `runner/src/web/auth.rs:74` | The Host check is off for non-loopback binds, so a DNS-rebinding website can guess the LAN dashboard password and lock the operator out |
| C155 | `runner/src/web/settings.rs:67` | A stolen session can change dashboard.trusted_proxies without the password and avoid the per-client limit on password guesses |
