# Testing

## Local devnet (`scripts/devnet.sh`)

A throw-away single-node CKB dev chain for the A3b tests and for `csr-dev`.

| Command | Behaviour |
|---|---|
| `start` | Downloads the official `ckb` v0.210.0 (linux x86_64, SHA-256 pinned and checked) into `.tools/` if missing; on first use runs `ckb init --chain dev` in `.devnet/` and patches the config (RPC `127.0.0.1:18114`, P2P `127.0.0.1:18115` on loopback only, no bootnodes, RPC modules incl. `Indexer` and `IntegrationTest`, block assembler for the devnet miner key). Starts `ckb run` in the background (`.devnet/ckb.pid`, log `.devnet/ckb.log`), waits for the RPC, mines one block so the node leaves IBD. Already running → exit 0. Port 18114/18115 held by something else → exit 1. |
| `mine N` | `generate_block` N times. |
| `status` | exit 0 if running, 3 if not. |
| `stop` | stops the node; no error if not running. |
| `reset` | `stop` + delete `.devnet/`. |

`.tools/`, `.devnet/` and `deployments/devnet.json` are gitignored. The harness never touches ports other than 18114/18115. Keep only one devnet node running (~200–300 MB RAM).

### Keys

`devtools/devnet-keys.json` holds **public, well-known test keys – devnet only, never use them anywhere else**:

- `genesis`: dev-chain key from the ckb repo's `specs/dev.toml` (holds 20 billion CKB at genesis); the funding / "operator wallet" account.
- `miner`: second well-known dev key, used as block assembler (receives block rewards).
- `monitor`: devnet monitor key (invented for CSR tests).

### Running the tests

```
bash scripts/devnet.sh reset && bash scripts/devnet.sh start
node --test --test-concurrency=1 acceptance/a3b/p1.test.mjs
bash scripts/devnet.sh stop
```

### `csr-dev`

`target/debug/csr-dev [--rpc URL] [--json] <deploy-contracts|clock-update|attest|fund|dao-deposit|sign-tx|sign-message|reclaim|owner-lock-args|deploy-service|job>` – devnet/testnet only (refuses other chains; testnet needs `CSR_DEV_TESTNET_KEY`). Run `bash scripts/build-contracts.sh` first; `deploy-contracts` writes `deployments/devnet.json` (contracts v3: the six CSR contracts `csr-config-type`, `csr-dual-lock`, `csr-registry`, `csr-job-type`, `csr-job-lock`, `csr-service-manifest` under `scripts.config_type`, `dual_lock`, `registry`, `job_type`, `job_lock`, `service_manifest`; a new monitor config cell of type `csr-config-type` (hash type `data2`, args = its Type ID, the `config_id`); `registry_type_hash` = the registry script with `args = config_id`; on the devnet the vendored anyone-can-pay lock `devtools/vendor/anyone_can_pay`). `--keep-config EXISTING` reuses the config cell of another deployments file, but only a v3 one: its config cell must be of type `csr-config-type` with the same binary as this build (the registry and the job lock embed that code hash); a v2 file (plain Type ID config cell) is refused, deploy without `--keep-config`. `clock-update` sets `clock_ms` to the tip timestamp, never lower than the current value (`csr-config-type` refuses a clock going backwards), with the `csr-config-type` code cell as a dep. `attest --peer-id P --service-pubkey K --stake 0x<tx>:<index> [--network N] [--expiry-ms E] --out F` signs a `CSR-ATTEST-v2` attestation (over peer id, key, network, expiry, the stake and the `registry_type_hash` of the deployments file; default expiry = config clock + 7 days, the contracts accept at most 8 days) and writes `{peer_id, service_pubkey, network, network_id, expiry_ms, stake, registry_type_hash, signature, monitor_pubkey}`.  `dao-deposit --ckb N [--key genesis|0x<key>]` makes a Nervos DAO deposit (output 0). `sign-tx` signs every secp256k1 and anyone-can-pay lock group of the key. `sign-message --text T [--key genesis|0x<key>]` signs like Neuron's "Sign message" (`{signature, lock_args}`; the stake consent). `reclaim --outpoint 0x<tx>:<i> [--outpoint …]` spends plain cells of the key's own lock back to it (refuses typed cells and other locks). `deploy-contracts --keep-config EXISTING --reuse-unchanged` keeps every contract whose binary is unchanged and whose code cell is live. Tests: `node --test --test-concurrency=1 acceptance/a8b/p3.test.mjs` (devnet running).

### Operator flow on devnet (registration end to end)

With the devnet running and `deployments/devnet.json` written (`csr-dev deploy-contracts`), and a debug `csr` with `network = "devnet"`, `[devnet] deployments = "deployments/devnet.json"`:

```
csr identity --json                                   # service_pubkey, runner_lock_args, runner_address
csr-dev fund --lock-args <runner_lock_args> --ckb 600 # the runner wallet; registry cell ≈ 420 CKB (v3, 32-byte lock args) + 61 CKB change
csr-dev dao-deposit --ckb 10000                       # the stake: {tx_hash, index} of a DAO deposit of the genesis key
csr register consent-message --stake 0x<tx>:<index> --json         # the text the stake owner signs, and its expiry_ms
csr-dev sign-message --text '<message>' --key genesis               # = "Sign message" in Neuron
csr-dev attest --peer-id <node id> --service-pubkey <pubkey> --stake 0x<tx>:<index> --network devnet --out att.json
csr register create --stake 0x<tx>:<index> --consent 0x<signature> --consent-expiry <expiry_ms> --attestation att.json --json
csr register status --json
csr wallet status --json
csr register remove --json                           # the registry capacity returns to the wallet
csr wallet send --to <ckt1… address> --ckb 100 --json # by hand
csr wallet sweep --json                               # one sweep now (needs [payout] sweep_address, sweep_threshold_ckb, sweep_amount_ckb)
```

`register create` refuses (in this order) without a Synced R2, on a deployment that is not contracts v3 or whose registry still checks `CSR-STAKE-CONSENT-v1`, for an attestation that is not `CSR-ATTEST-v2` (no `stake` / `registry_type_hash`), whose public key or network differs from this node's, that names another registry deployment, that is already expired by the on-chain clock or lives more than 8 days beyond it, that is not signed by the config cell's monitor key, or that names another stake than `--stake`, for a bad stake (malformed out point, not a live cell, not a Nervos DAO deposit, below 10,000 CKB, not under a standard secp256k1 lock), for a consent that does not recover to the stake owner (the text is rebuilt with the attestation's peer id, this runner as owner, the registry type hash and `--consent-expiry`) or has expired by the on-chain clock, and when the runner wallet cannot pay the cell, the fee and the 61 CKB change (the message names the runner address). The registry cell is output 0 with Registry v3 data (`endpoint` = `ranking.public_endpoint`, empty by default) and dual lock args `runner_lock_hash` (32 bytes, owner = runner; a cell with `runner ‖ runner` is still recognised as runner-owned), the stake is `cell_deps[0]`, and witness 0 carries the runner's signature and the consent (`output_type`). A second `register create` (a new attestation, a new deposit or a new endpoint) updates the same cell. `csr register status --json` also shows `registry_version` (3; 2 for an old cell) and `endpoint`. Run transactions put the recreated job or the refund at output 1, the index of the job input (F-CON-003); a skeleton's inputs and outputs follow. The devnet tests of A8 (`acceptance/a8/…`) were written for contracts v2 and the v1 attestation file. Mine blocks (`scripts/devnet.sh mine N`) if a transaction stays pending. Tests: `node --test --test-concurrency=1 acceptance/a8/p3.test.mjs acceptance/a8/p4.test.mjs`.

### Service catalog on the devnet (csr-service-catalog)

Needs the devnet running, `bash scripts/build-contracts.sh`, `bash scripts/build-services.sh`, debug builds of `csr` and
`csr-dev`, `csr-dev deploy-contracts`, a registered runner (flow above) with `runtime.enabled = true`, and the
publisher key of the genesis account (`devtools/devnet-keys.json`, which also owns the code cells that `csr-dev
deploy-service` creates): `jq -r .genesis.privkey devtools/devnet-keys.json > .devnet/publisher.key`. Mine a few blocks
(`scripts/devnet.sh mine 10`) after every transaction. `bash scripts/devnet.sh catalog-demo` does the chain side
(steps 1, 3, 5, 6) and prints what to check in the dashboard; `CSR_CONFIG` names the runner's config.

1. **Publish `hello-rust`.** `csr-dev deploy-service --elf services/rust/target/riscv64imac-unknown-none-elf/release/hello`, then
   `csr service publish --code-outpoint 0x<tx>:0 --name hello-rust --version 1.0.0 --description "Says hello" --language rust --key .devnet/publisher.key`.
2. **Catalog.** Press "Refresh" on the Services page (or `csr service catalog --refresh`): the catalog lists `hello-rust`
   with its description, and the Overview shows "New service available: hello-rust" under *Service runtime*.
3. **Add & approve**, then `csr-dev job --code-hash <service ID> --tip-ckb 1 --max-fee-shannons 100000 --max-cycles 10000000 --trigger ondemand --runs 1`:
   the job settles (tip in the runner wallet).
4. **Composite service `hello-js`.** Deploy `services/vendor/ckb-js-vm` (code cell) and `services/js/hello/hello.js` (data
   cell) with `csr-dev deploy-service`, publish with `--code-outpoint <ckb-js-vm> --data-outpoint <hello.js> --args 0x0000bbfb00c9cf21861fe697330f2097ddca64922660e94feb4e77a319ddabaa607104 --name hello-js --language js`
   (the args of `services/manifests/hello-js.toml`). The printed **service ID** differs from the code hash. Add & approve
   it, create a job with `--code-hash <service ID>`: it settles (the keeper loads the VM, the data cell and the args from the chain).
5. **Update.** `csr service publish --update <Type ID> --description "Says hello, updated" --key …`, mine, "Refresh": the
   row of the added service shows "Update available" (no new notice on the Overview).
6. **Destroy.** `csr service publish --destroy <Type ID> --key …`, mine, "Refresh": the entry disappears from the catalog;
   the added service stays on the Services page and keeps running jobs.

Also checked there: a second runner (or a restart) does not show the notice again once the Services page was opened, and
`csr --network mainnet service publish …` is refused. The contract rules have their own tests
(`contracts/csr-contract-tests/tests/manifest.rs`).

### Random bytes (`randtest`, 0.6.1)

`node --test acceptance/v0.6.1/randtest.test.mjs` (services built): `randtest` draws 32 random bytes twice with
`random_bytes` (7050), then asks for 1025 and 0 bytes; the two draws differ, neither is all zeros, the return codes
are `0 0 11 12`, and the bytes never appear in the debug capture. Unit tests: `cargo test -p csr random_bytes`.

### Keeper jobs and the race test (A3c)

`node --test --test-concurrency=1 acceptance/a8/p4.test.mjs` (devnet running, `bash scripts/build-services.sh` done): an `every:2` job runs three times and the runner wallet grows by exactly the three tips; two CSR instances with separate data roots share the devnet node and race for one job, exactly one settles (its wallet gains the tip), the other ends in `Lost` at no cost. The A3c float versions of these tests were removed in Oct 2026. Manual demo steps: `docs/milestones/A3c.md`.

### Manual checks on the devnet (`scripts/manual-checks.sh`)

`bash scripts/manual-checks.sh` builds the contracts, the services and the debug binaries, starts a fresh devnet, runs `acceptance/manual-checks/devnet.test.mjs` and prints `PASS`/`FAIL` per check (full output in `manual-checks.log`). It covers the manual phases of the Oct 2026 audit that need a real node: the skeleton guard (a test service, `services/c/skeletontest`, whose skeleton spends the registry cell or a runner wallet cell fails before signing; a normal job settles), delete-on-consume (spending a real cell deletes its entry, also with the service disabled), attestation renewal (a devnet monitor answering `POST /v1/attest`: the automatic renewal near the expiry, its error while the monitor is down, `csr register refresh` by hand) and the cell-consumed trigger (a watched job waits until its cell is spent; a normal job runs at once).

### CrowdCell finalize on testnet (manual)

1. Deploy or reuse CrowdCell's testnet contracts (`campaign`, `campaign-lock`); note the code out points.
2. Create a short campaign (deadline a few dozen blocks ahead).
3. Publish the service: `csr service publish --code-outpoint 0x<tx>:0 …`; note the service ID.
4. Add and approve the service on a testnet runner (`allowed_services`, approve in the admin UI/CLI).
5. Create the job cell `AtBlock(deadline)` with the payload from `crowdcellFinalizePayload` (see
   `sdk/js/examples/crowdcell-create-with-finalize.mjs`).
6. **Stop other keepers during the test.** A keeper finalizes first and the run is then an empty run (tip only);
   test that as a second case.
7. After the deadline check the campaign status (`Success` or `Failed`) and the runner wallet (tip received).

### Manual testnet runbook "with Neuron" (not run by the test suite)

Prerequisites: a synced testnet CKB node (full node with the Indexer module), a funded testnet key, the built contracts.

1. **Deployment.** The testnet deployment is embedded in the runner (`deployments/testnet.json`, compiled in) and `config/networks/testnet.toml` carries the real monitor; nothing to configure. (Developers redeploy with `bash scripts/build-contracts.sh`, free the old cells with `csr-dev reclaim --outpoint 0x<tx>:<i> …` and run `csr-dev deploy-contracts --out deployments/testnet.json`; the v2 → v3 redeploy needs a new config cell, so no `--keep-config` then. Later v3 redeploys may use `--keep-config deployments/testnet.json --reuse-unchanged` as long as `csr-config-type` is unchanged and the registry type hash changes with every new job lock (`docs/release.md`, "Contract deployments"). Until `deployments/testnet.json` is a v3 file the runner refuses `register create` on testnet.)
2. **Clock.** The testnet monitor (`https://csr-monitor.chainsolution.net/testnet`) keeps the on-chain clock fresh; no `csr-dev clock-update` is needed.
3. **Runner wallet.** `csr identity --json` (network `testnet`) shows `runner_address`; send about 700 CKB there from any wallet (the registry cell takes ≈ 540 CKB, 61 CKB stay as change).
4. **Sweep (optional).** Set `[payout] sweep_address` to your own wallet's address; the runner sends `sweep_amount_ckb` there whenever the wallet reaches `sweep_threshold_ckb`.
5. **Stake.** Deposit at least 10,000 CKB into the Nervos DAO with your wallet (Neuron or `ckb-cli dao deposit`); note the deposit's out point `0x<tx hash>:<index>`. CSR never moves it; keep it deposited while registered.
6. **Consent.** `csr register consent-message --stake 0x<tx>:<index>` prints the one-line text and its `expiry_ms`; sign it with the deposit's wallet ("Sign message" in Neuron) and check with `csr register verify-consent --message '<text>' --signature 0x…` (it also shows the terms in the text). Register before the consent expires (7 to 8 days).
7. **Register.** `csr register create --stake 0x<tx>:<index> --consent 0x<signature> --consent-expiry <expiry_ms>` asks the real testnet monitor for the attestation (it needs `[ranking] join = true` and successful checks in the last 24 hours, otherwise `not_eligible`), then builds, signs and submits the registration; `csr register status --json` shows `registered: true`.
8. **Payout.** Tips go into the runner wallet; `csr wallet send --to <address> --ckb N` moves CKB out by hand.

In the dashboard (`#/wallet`, "Wallet & registration") the same steps are: copy the runner address, send the CKB from Neuron, enter the stake out point, "Show text to sign", sign it in Neuron (Tools → Sign/Verify Message, with the deposit's address), paste the signature and press "Register"; set `payout.sweep_address` (Settings) to your Neuron address.
