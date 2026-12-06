# Scan candidates, group g8-catalog-devtools: Service catalog and csr-dev

Unverified output of the Claude Security plugin scan of commit `dfcee63` (6 Dec 2026). Every statement here is a
claim to check against the code, not a fact. Line numbers refer to `dfcee63`.

## C11: Catalog rows have no limit and are never deleted, and the whole table is loaded on every status update and scan

- Location: `runner/src/catalog.rs:378` (apply_scan)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-770 (also CWE-834); reports merged: 3
- Preconditions:
  - Testnet or devnet with the catalog enabled (the default); the catalog is off on mainnet
  - The attacker has enough recoverable testnet CKB and repeats the attack over many scans (24 hours apart by default, plus start-up and manual refreshes)
- Impact: An attacker on chain can gradually slow down every testnet runner and, after enough rows, cause a lasting crash loop. Job execution, settlement, attestation renewal and the dashboard would stop. The table survives restarts and the attacker gets the capacity back.

Rationale: Source: manifest cells that anyone can create, destroy and create again under a new Type ID. Sink: an insert without a limit into a persistent table, which is fully loaded by apply_scan, items, unknown and status_json. I searched for code that deletes catalog rows and found none. The only limit is 204,800 cells per scan. mark_catalog_removed only sets a flag. The unlimited growth and full loads are clear from the code. The memory per row, the row count that triggers the limit and the delay per load are estimates that I did not measure, so confidence is MEDIUM. Also CWE-834: Source: the number of live manifest cells, which any chain user can increase. read_manifests accepts up to 3,200 pages of 64 cells. Sink: apply_scan is synchronous and calls upsert_catalog for every cell, changed or not. Each call is its own transaction. Db::init sets no journal_mode or synchronous pragma, and a search of runner/src found none outside tests, so each commit uses SQLite's default durable rollback-journal mode. mark_catalog_removed also commits once per removed row, and compares every stored ID with the live Vec using contains (quadratic). scan_guarded runs in a task on the current_thread runtime built in main.rs, with no await in the loop, so no other async task can run. The Linux unit also uses idle I/O and CPU scheduling. Not settled: the time per commit and therefore the length of the stall. It depends on the disk and would have to be measured. I checked the transaction boundaries, the runtime type and the cell limit.

Exploit scenario: A minimal manifest occupies about 298 CKB (8 + 53 + 65 + 172 bytes), and destroying it returns that capacity. An attacker creates thousands of manifests, each with a new Type ID, and leaves them live for the daily scan. They then destroy them and reuse the CKB for new ones. Each runner keeps every row for good. One million testnet CKB adds about 3,300 rows per scan for little more than fees.

One open dashboard tab reloads and sorts the whole table twice a second while holding the database mutex. As the table grows, the keeper and other tasks wait longer for the database. I estimate a little over 1 KB of memory per row, so about 200,000 rows would reach the 256 MiB limit of the Linux unit. apply_scan loads the table about a second after each start if the node is synced, so the daemon would be killed again after each restart until someone edits the database.

Evidence (as the scan quoted it, line numbers may have moved):

    catalog.rs:282 a scan reads up to 3200 pages of 64 cells
    catalog.rs:378 one row for each Type ID ever seen, with no limit
    db.rs:817 UPDATE catalog SET removed = 1 ...  (no DELETE FROM catalog exists in the code)
    db.rs:823-830 catalog() loads all rows, "removed ones included"
    catalog.rs:355-359 apply_scan loads the whole table
    catalog.rs:553-555 status_json loads the whole table
    app.rs:117-118,154 status_json does this while it holds the config and node read locks
    web/settings.rs:206-227 each event stream calls status_json() every 500 ms
    db.rs:816 live.contains(i) on a Vec makes the removed check quadratic
    config/csr.service:23 MemoryMax=256M

Snippet:

            db.upsert_catalog(&row)?;

Scan recommendation: Delete removed rows that belong to no added service after a short time. Limit the number of rows and the number of new manifests stored per scan. In status_json, query only the number of unseen entries and the newest one by type_id, outside the config and node locks. Use a HashSet in mark_catalog_removed and one transaction per scan. Use pages for /api/catalog. Also CWE-834: Apply a scan in one transaction, or in bounded batches, on a blocking thread. Write only changed rows and use a HashSet for live IDs. Set a much lower limit on accepted manifest cells, and add a cooldown to manual refreshes.

## C40: Catalog rows are never deleted, and every status request and 500 ms stream tick loads the whole table on the runner's only async thread

- Location: `runner/src/catalog.rs:555` (status_json)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-770; reports merged: 1
- Preconditions:
  - The catalog is enabled (the default) on a network with a manifest script, such as testnet; manifest_script returns None on mainnet
  - The attacker can temporarily lock enough CKB over one or more scans to build up many rows
  - A dashboard client requests the status or keeps the event stream open
- Impact: A lasting denial of service that gets worse over time. Job execution, settlement tracking, node checks, ping answers and the dashboard are slowed or stopped, and the process may be killed repeatedly. Restarts do not help, because the rows stay until someone edits the database by hand. The attacker's CKB is recoverable.

Rationale: Source: service manifest cells, which any chain user can publish under a new Type ID. Sink: status_json loads the whole catalog table, including removed rows, only to find one name. Db::mark_catalog_removed only sets removed = 1, and I found no DELETE on catalog anywhere in runner/src. The table therefore keeps every Type ID ever scanned, even after the publisher destroys the cell and reuses its CKB. Db::catalog has no WHERE or LIMIT, sorts by unindexed columns, builds about 15 strings per row and holds the only database connection. AppState::status_json calls it for GET /api/status, and the /api/events stream calls it every 500 ms per client. Without a dashboard password, both are readable without a login. main.rs builds a current_thread Tokio runtime, so this work blocks the keeper, the R2 guard, the ping responder and the dashboard. The Linux unit sets MemoryMax=256M. Not settled: the row count at which the thread is saturated or memory runs out. I estimate tens of thousands of rows for a saturated thread, and well over 100,000 for the memory limit. I did not measure either.

Exploit scenario: The attacker publishes a large batch of minimal manifests (about 300 CKB of capacity each). After the runners' next scan (at start and every 24 hours by default), the attacker destroys them and publishes new ones with the same CKB. Each scan permanently adds another batch of rows on every runner with the catalog on. Once there are enough rows, an open dashboard tab, or repeated GET /api/status requests where no password is set, keeps the only thread busy. With more rows, the process exceeds its memory limit and is killed. After the restart, the reconnecting dashboard triggers the same load again.

Evidence (as the scan quoted it, line numbers may have moved):

    runner/src/db.rs:817 c.execute("UPDATE catalog SET removed = 1 WHERE type_id = ?1", params![id])
    runner/src/db.rs:828-830 SELECT type_id, service_id, ... removed FROM catalog ORDER BY name, type_id   // no WHERE, no LIMIT
    runner/src/app.rs:154 "catalog": crate::catalog::status_json(&self.db),
    runner/src/web/settings.rs: let v = st.s.status_json(); ... tokio::time::sleep(Duration::from_millis(500)).await;
    runner/src/main.rs:593 tokio::runtime::Builder::new_current_thread()
    runner/src/catalog.rs:282 for _ in 0..3200 {   // pages of 64 cells
    config/csr@.service: MemoryMax=256M, Restart=on-failure

Snippet:

        let rows = db.catalog().unwrap_or_default();

Scan recommendation: Delete removed entries after a short time and set a hard limit on the number of catalog rows. For the status, use a small indexed query (WHERE removed = 0 AND type_id = ? LIMIT 1) or cache the result after each scan. Do not load the table on every stream tick. Run larger database reads on a blocking thread, and page the catalog API.

## C47: Manifest lock args have no size limit, so one on-chain manifest can create a publisher address of about 800 KB that is loaded on every status update

- Location: `runner/src/catalog.rs:223` (parse_raw)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-770; reports merged: 1
- Preconditions:
  - The catalog is enabled on a network with a manifest deployment (testnet)
  - The deployed manifest contract does not limit lock size, as in the 0.6.0 source
  - The attacker locks about 1 CKB per byte of lock args, and can recover it later by destroying the cells
  - For the repeated load, a dashboard is open or status is requested
- Impact: A few manifests can slow the dashboard and other async work, including monitor answers and job handling. With more rows, the runner can run out of memory again after each restart. Confidentiality and integrity are not affected.

Rationale: The source is the lock args of an on-chain manifest cell. The sink is the publisher address built from all of those args and stored in the catalog. Decoding limits only the cell data. The deployed 0.6.0 contract requires the code cell and manifest to have the same lock, but limits neither its type nor its size. The current source requires a short signing lock, but deployments/testnet.json still points to the 0.6.0 deployment. I compared its source at commit 726d1b3 but did not check the binary against its code hash. I also did not measure how many rows would exhaust the memory limit.

Exploit scenario: An attacker creates a code cell with about 500 KB of lock args, then several manifests that reuse its lock. They can use a lock that they can unlock later and recover the CKB. After the next scan, each manifest adds about 800 KB to the catalog. Every status request and open dashboard stream then repeatedly copies all these rows on the only async thread. GET /api/catalog also copies them into JSON. With enough rows, the service reaches its 256 MiB limit and is killed, and the stored rows are still there after a restart.

Evidence (as the scan quoted it, line numbers may have moved):

    Anyone can create a code cell and a manifest cell with the same lock and about 500 KB of args; deployments/testnet.json names the service_manifest deployment added in commit 726d1b3, and check_creation in that commit compares only the lock hashes; runner/src/catalog.rs:283 reads the cell; :208 copies all lock args; :210-217 encodes them as bech32m, about 1.6 characters per byte; :223 keeps the address; :307 and runner/src/db.rs:779 store it; runner/src/catalog.rs:555 loads all rows, including addresses, for status_json at runner/src/app.rs:154; runner/src/web/settings.rs:215 and :227 repeat this every 500 ms per stream; config/csr@.service:23 sets MemoryMax=256M.

Snippet:

    address,

Scan recommendation: In parse_raw, skip cells whose lock args exceed a small limit, such as 128 bytes, before encoding the address. Limit the stored address length and remove oversized rows already in the database. Do not load addresses for status; use a query for only the name and Type ID.

## C28: csr-dev cell search uses the indexer's default prefix mode: one attacker-made dust cell blocks every funded transaction, including contract deployments

- Location: `devtools/csr-dev/src/chain.rs:126` (Chain::plain_cells)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-1023; reports merged: 1
- Preconditions:
  - A maintainer uses csr-dev with the targeted key on a public chain (testnet)
  - The attacker knows the public lock args of that key and can pay for one cell of about 69 CKB
- Impact: An anonymous party on chain stops csr-dev from deploying CSR contracts or making any other funded transaction with that key, until the code is changed. docs/release.md names this tool for contract releases, and the contract fixes still wait for a redeploy, so the attacker can delay them. On testnet one key is both funder and monitor key. A deployment that needs a new config cell therefore cannot simply use another key. No funds are lost.

Rationale: Source: cells on the public chain, which anyone can create. Sink: get_cells without exact mode and without a local lock check, so csr-dev picks cells whose lock args are its own 20 bytes plus extra bytes. A lock does not run when a cell is created, so anyone can make such a cell. The sighash lock needs exactly 20 args bytes, so nobody can ever unlock it. With zero bytes appended, the cell sorts before the real ones in the indexer's key order. I checked that build_funded_with does no later filtering and that all funded commands use it. The runner's equivalent function has both missing checks. I did not run this against a node. The repository's recorded test of the same query in an older runner, on a ckb 0.210.0 node, shows the prefix default and the failed transaction. The result order of the SQL-based RichIndexer is not confirmed.

Exploit scenario: The public lock args of the testnet deployer key appear in the lock of every code cell. An attacker makes one testnet cell of about 69 CKB with the sighash code hash and hash type, and args = deployer args followed by eight zero bytes. It has no type and no data. From then on deploy-contracts, deploy-service, fund, job and dao-deposit with that key always pick this cell first. The node rejects each transaction because the lock script fails. The cell can never be spent, so retries pick it again.

Evidence (as the scan quoted it, line numbers may have moved):

    chain.rs:119-123 key = {script, script_type: "lock", filter}: no script_search_mode, so the node uses its default, prefix
    chain.rs:126 get_cells(key, "asc", "0x400")
    chain.rs:128-135 every answer is pushed; its lock is never compared with the requested lock
    chain.rs:268-274 build_funded_with takes cells in answer order, so the first cell is always an input
    chain.rs:331 all inputs are signed as one lock group
    runner/src/chain.rs:1110-1119, the same helper in the runner: "script_search_mode": "exact" plus cells.retain(|c| c.is_plain(lock))

Snippet:

                .call("get_cells", json!([key, "asc", "0x400", Value::Null]))?;

Scan recommendation: Set "script_search_mode": "exact" in plain_cells and cell_by_type. Also parse each returned lock, type and data, and drop every cell that does not match exactly, as the runner does.

## C41: csr-dev signs transactions whose inputs, capacities and network come unverified from the RPC endpoint

- Location: `devtools/csr-dev/src/chain.rs:331` (Chain::build_funded_with)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-345; reports merged: 1
- Preconditions:
  - The attacker controls the RPC endpoint csr-dev uses: a local process on an unused loopback port, a compromised node, or a changed plain HTTP connection
  - A maintainer runs a signing command with the real testnet key, or with another valuable key in --key
- Impact: The live testnet code cells that shipped runners reference by out point can be destroyed. Registrations and job settlements then stop until the contracts are redeployed and a new runner is released. The key's CKB can be burned as fees, which a miner can collect. A deployment file can also record a config cell that the attacker controls, which would let them forge attestations for that registry. A changed monitor key or lock would show up when the real monitor or a registration is used.

Rationale: Source: answers from the process on the RPC port. Sink: the signature over the whole transaction with the funding key, which on testnet is also the monitor key. Nothing checks that an input is a plain cell, what it holds, what the real fee is, or which chain it is on. A signature unlocks only cells of the key's own lock, and the outputs come from the command line and the change. A liar therefore cannot name a recipient for the funds. It can cause an unlimited fee and the spending of any sighash cell of the key that has no protecting type script. deploy_code (main.rs:265-282) puts every contract code cell under that lock. I could not settle whether maintainers use a remote or shared RPC; the documentation expects their own node. The attacker must control the endpoint while a maintainer runs the tool.

Exploit scenario: The devnet node is stopped. Another local user binds 127.0.0.1:18114 and answers get_blockchain_info with "ckb_testnet". A maintainer who has CSR_DEV_TESTNET_KEY set runs `csr-dev fund` and expects the devnet, but the tool picks the testnet key. For get_cells the fake node returns the out points of the deployed contract code cells with small invented capacities. csr-dev signs, and the attacker sends the transaction to the real testnet. It spends the code cells, and their real capacity becomes the fee. In a second case, during deploy-contracts, the fake node returns an attacker's out point as the first input of the config cell transaction and reports it committed. The config ID written to the file then depends on an input that the attacker can spend, so the attacker can create that config cell with their own monitor key.

Evidence (as the scan quoted it, line numbers may have moved):

    chain.rs:77-84 the network is the name that the node reports ("ckb_dev" / "ckb_testnet"); no genesis hash check
    main.rs:201-205 that name chooses the key: public devnet keys or CSR_DEV_TESTNET_KEY
    main.rs:52 the default RPC is http://127.0.0.1:18114 for every network
    chain.rs:128-135 out points and capacities come straight from get_cells
    chain.rs:282 change = have - need, with the RPC's capacities
    chain.rs:299-302 the Type ID of a new config cell is the hash of inputs[0], which the RPC chose
    chain.rs:370 the transaction hash returned by the RPC is recorded as the deployment's tx_hash
    chain.rs:362 and main.rs:851-863 reclaim trusts the RPC for capacity, lock and "no type script"
    runner/src/presign.rs:1-7 the runner verifies every input against its locally hashed creating transaction; csr-dev has no such check

Snippet:

            sign_sighash(&build(&outs), &(0..inputs.len()).collect::<Vec<_>>(), key)

Scan recommendation: Before signing, fetch each input's creating transaction, hash it locally, and take capacity, lock, type and data only from it. Require plain cells of exactly the key's lock and cap the fee. Add a required --network option and compare the genesis hash with a pinned value before a key is chosen. Compute the transaction hash locally and compare it with the hash the RPC returns.

## C42: clock-update signs an unchecked RPC timestamp; the deployed config type has no upper limit, so a lying node can disable the testnet deployment for good

- Location: `devtools/csr-dev/src/main.rs:592` (clock_update)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-345; reports merged: 1
- Preconditions:
  - The attacker controls the RPC endpoint
  - A maintainer runs clock-update on testnet with the key that locks the config cell
  - The config type named in deployments/testnet.json is still the deployed version without a header check
- Impact: All registrations and job settlements of the testnet deployment stop working permanently. Recovery needs a new config cell, a new registry type hash, new registrations and a runner release. The 10,000 CKB in the config cell, which pays for later clock updates, can also be burned.

Rationale: Source: the timestamp and cell capacity in the RPC's answers. Sink: the monitor key's signature on the config cell update. Nothing compares the timestamp with the local time or with the header that hashes to the header dep. The comment at main.rs:559 says the contract limits the clock, but that is true only for the new source. The deployed type can neither lower the clock nor destroy the cell, so a very large value is permanent. I compared the old and current sources and the history of the deployment file. I did not build the old source to reproduce the deployed code hash. The documentation says the testnet monitor normally updates the clock, so a maintainer must run this command by hand.

Exploit scenario: A maintainer runs `csr-dev --rpc <endpoint> clock-update --deployments deployments/testnet.json` while an attacker controls that endpoint. The attacker returns the real config cell and a real recent block hash, but the timestamp 0xffffffffffffffff. csr-dev signs clock_ms = u64::MAX and the attacker sends the transaction to the real testnet. The deployed config type accepts it. Afterwards no attestation can satisfy expiry_ms > clock_ms, and no update can lower the clock. If the attacker reports a capacity that is too small, the rest of the config cell's balance is burned as a fee.

Evidence (as the scan quoted it, line numbers may have moved):

    main.rs:561 let (tip_time, header) = chain.tip_header()?; hash and timestamp are separate, unchecked RPC fields (chain.rs:97-102)
    main.rs:562 let clock = tip_time.max(old_clock);
    main.rs:564 new_data[33..41] = clock
    main.rs:591-592 fee = fee_for(probe), but the output is the RPC's cell.capacity - fee
    deployments/testnet.json:14 config_type 0x19f9c25e..., unchanged since commit 978379b
    Deployed source (git 726d1b3, csr-config-type run()): an update needs the same monitor key and clock(out) >= clock(in); there is no header check
    Current source adds check_header (clock <= header + 600,000 ms), but its first commit is e63c890, after the deployment

Snippet:

        let tx = sign_sighash(&build(cell.capacity - fee), &[0], &ctx.monitor)?;

Scan recommendation: Fetch the full header, hash it locally and compare it with the header dep. Refuse a clock more than a few minutes ahead of local time. Verify the config cell through its locally hashed creating transaction, and cap the fee. Redeploy the config type with the header limit.
