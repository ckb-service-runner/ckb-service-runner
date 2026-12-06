# Scan candidates, group g6-chain-listings: Chain listings and wallet inputs

Unverified output of the Claude Security plugin scan of commit `dfcee63` (6 Dec 2026). Every statement here is a
claim to check against the code, not a fact. Line numbers refer to `dfcee63`.

## C10: Anyone on chain can stop job discovery on every runner: one get_cells page of large cells under the job lock exceeds the 32 MiB RPC answer limit

- Location: `runner/src/chain.rs:1410` (Chain::job_cells)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-770 (also CWE-400, CWE-755); reports merged: 3
- Preconditions:
  - The Service Runtime is on (testnet or devnet; it is locked off on mainnet in code)
  - The attacker can lock about 16.8 million CKB of capacity (1 CKB per data byte) in cells that fall within one 64-cell page; it may be recoverable later
- Impact: Denial of service for new job execution on all runners of the deployment, harming operators and job creators. It lasts while the cells stay live and survives restarts. Already submitted settlements are still tracked, because track() and rebuild() run before job_cells().

Rationale: Source: any on-chain account can create outputs with the public job lock (code hash and args are in deployments/testnet.json), because CKB does not run the lock script of a new output. Sink: job_cells searches by lock only, with with_data=true, 64 cells per page, and no type-script or output_data_len_range filter. The type check happens only after the whole page has been downloaded. The 65,536-byte payload limit is enforced only in csr-job-type's create(), so it does not apply to a cell without a type script. Every RPC answer is capped at RPC_LIMIT = 32 MiB. The node returns data as hex, so about 16.8 MB of raw cell data in one 64-cell page exceeds the cap (for example 64 cells of about 262 KB). The call then returns a transport error. job_cells has no smaller-page retry and cannot skip the page, so it returns Err, and Keeper::tick returns at keeper.rs:478 before any job is selected. The same page fails on every later block while the cells stay live. I checked all get_cells callers. The runner wallet search has a data-length filter, and registry, config and manifest searches go by type script; job_cells lacks both. docs/decisions.md AD4 sets the 64-cell page size together with the 32 MiB limit but has no byte bound per page. Not settled: (1) the node is outside this repository, so I could not confirm that it sends such a page in full, though the runner also fails if the node takes longer than its 5-second request timeout; (2) page boundaries depend on existing cells, so the attacker may need somewhat more data to fill one page; (3) whether the attacker can recover the capital. The job lock's refund path needs no type script and job::parse has no payload limit, so it looks recoverable after expiry, but I did not check the contract's heap limit for cells this large. Also CWE-400: The input is the set of live cells under the deployment's job lock. That lock is public (code hash plus args = registry_type_hash) and runs only when a cell is spent, never when one is created, so anyone can create cells under it with no type script and up to about a block's worth of data. Chain::job_cells asks for pages of 64 cells with data and no filter on the type script or the data length. Because the node returns the data hex-encoded, about 16.8 MB of attacker data in one page goes over the 32 MiB RPC_LIMIT. read_json_limited then returns an error, job_cells fails, and Keeper::tick stops before it can discover or run any job. The runner skips cells without the job type (lines 1414-1426) only after the whole page has been received. Open point: cost. The attacker must lock about 17M testnet CKB, one CKB per byte of data. I did not check whether the job lock lets anyone spend such cells (it parses job data), so I cannot say whether the cells can ever be cleaned up. Mainnet is not affected because the runtime is off there. Also CWE-755: Source: anyone can create cells with the public job lock and any data. Without the job type script, no contract rule limits their data size, because an output's lock does not run when the cell is created. Sink: job_cells requests pages of 64 cells under that lock with all their data, and has no filter for type script or data length. Cells without the job type are skipped only after the whole page has been received. RpcClient refuses answers above 32 MiB and has a 5 second timeout. The first failed page makes job_cells fail. tick then returns an error at every block, before it creates or runs any job, and the page can be neither made smaller nor skipped. Data is hex-encoded, so about 16.8 MB of data in one page is enough. A cell can hold roughly 500 KB, so at least 33 of the 64 cells must be large. Such cells can never run, because jobs with payloads above 65,536 bytes are excluded. Pages limited to valid job sizes would stay under about 9 MB. If the cells hold valid Job data, the attacker can get their capacity back through the refund path after expiry_block, because the job lock itself has no payload limit. Not settled, because nothing could be run: how fast a real node sends such a page. A slow node could reach the 5 second timeout with less data. Page boundaries move as job cells are spent, so a reliable attack may need about twice as many cells.

Exploit scenario: The attacker creates consecutive cells with the deployment's job lock, no type script and large data, totalling more than about 16.8 MB in one 64-cell indexer page. At the next block, each runner requests that page, hits the 32 MiB limit and gets a transport error. Keeper::tick returns Err before selecting jobs. This repeats on every block, so runners using this deployment execute no new jobs while the cells exist. `csr jobs plan` fails too. If the data is a valid Job table with a refund lock and an expiry, the attacker may be able to get the capacity back after expiry and repeat the attack.

Evidence (as the scan quoted it, line numbers may have moved):

    chain.rs:1399-1404 let key = json!({ "script": lock, "script_type": "lock", "script_search_mode": "exact", "with_data": true });
    chain.rs:1410 .call("get_cells", json!([key, "asc", "0x40", cursor]))
    chain.rs:1411 .await?;
    chain.rs:1414 let Some(t) = c["output"]["type"].as_object() else { continue; }   // only after the download
    network.rs:82 pub const RPC_LIMIT: usize = 32 * 1024 * 1024;
    network.rs:88-89 if resp.content_length().is_some_and(|n| n > limit as u64) { return Err(too_big()); }
    node/rpc.rs:80-82 read_json_limited(resp, crate::network::RPC_LIMIT) ... RpcError::Transport
    keeper.rs:478 let cells = self.chain.job_cells().await?;
    csr-job-type/src/main.rs:84 if job.payload_len > JOB_PAYLOAD_MAX { return Err(ERR_PAYLOAD); }   // type script only

Snippet:

                    .call("get_cells", json!([key, "asc", "0x40", cursor]))

Scan recommendation: Keep untyped and oversized cells out on the node side: search by the job type script, or add a script filter plus an output_data_len_range filter based on the largest valid job. Choose the page size so that a page of maximum-size valid cells, hex-encoded, stays below RPC_LIMIT. Alternatively, list cells with with_data=false and fetch data only for valid jobs. If a page is still too large, retry with a smaller limit, down to one cell, and skip only a cell that cannot be read. Add a regression test with large untyped cells under the job lock. Also CWE-400: Add an indexer filter to the job search key so that only job-type cells of a bounded size come back, for example "filter": {"script": <csr-job-type code hash, prefix mode>, "output_data_len_range": ["0x0", <max job data + 1>]}. Also treat an oversized page as a per-page problem rather than a fatal error, for example by retrying with a smaller limit or skipping past the cursor. Apply the same rule to every get_cells search that sets with_data. Also CWE-755: Add indexer filters for the job type script and for output_data_len_range, with a maximum of JOB_PAYLOAD_MAX plus the fixed Job fields. Cells that can never run are then not downloaded. If a page still fails, retry it with a smaller limit, down to one cell, and skip a single cell that is too large instead of stopping the whole scan. Mark such a list as incomplete.

## C55: Anyone on chain can fill the fixed job-listing cap with old cells under the job lock, so no runner ever discovers newer jobs

- Location: `runner/src/chain.rs:1408` (Chain::job_cells)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-400; reports merged: 1
- Preconditions:
  - The Service Runtime is on for the network (today testnet; off on mainnet)
  - The attacker can spend about 15M CKB of that network, burned for good
  - The flood cells are older than the jobs to be hidden
- Impact: A persistent, network-wide denial of service of the job market of a deployment: no runner discovers or settles new jobs, and users' job cells sit until they expire and are refunded. Each runner also makes 3,200 node requests per block while holding the wallet lock, which delays wallet actions by up to one tick.

Rationale: The untrusted source is any live cell that anyone on chain creates under the deployment's job lock. The sink is the job listing: it reads at most 3,200 pages of 64 cells (204,800 cells), oldest first, and uses only those cells. The search key matches the lock alone, with no type filter. Cells without a type are skipped (1414-1416) but still use up the cap, and the loop then stops with complete=false and logs one warning (1445). Every job cell created after the flood sits beyond the cap. No runner of the deployment lists it, and no other discovery path exists: verified_job only looks up outpoints that are already known. A minimal flood cell is 73 bytes (8 capacity + a 65-byte lock with 32-byte args), so the attack costs about 15.0M CKB. Such a cell has empty data, so job::parse fails and the job lock refuses every spend (contracts/csr-job-lock/src/main.rs:275-276). The flood therefore stays for good. Open points: (1) The oldest-first order comes from the CKB indexer's key layout (lock script, then block number), which is outside this repository. I relied on the known indexer behaviour. (2) The cost is large. The Service Runtime is off on mainnet (docs/security-model.md:143), so today this hits testnet and any network where the runtime is turned on later. The lead's other half does not hold up on its own. The keeper holds wallet_tx for the whole tick (run.rs:578), and the flood makes each tick do 3,200 sequential get_cells calls. tokio's Mutex is FIFO-fair, though, so sweeps, renewals and dashboard sends wait at most one tick. That is a delay, not a denial. The project's notes (docs/decisions.md:426) treat an incomplete list only as 'do not mark runs lost'. They do not consider that an attacker can push every new job past the cap.

Exploit scenario: The attacker sends transactions that create 204,800 cells of 73 CKB each, locked by the deployment's csr-job-lock script (args = the public registry type hash), with no type and no data. From then on, every runner's keeper reads 3,200 pages of these cells at each block, hits the cap, and never reaches the job cells that users create later. Recurring 'Every' jobs move to new outpoints after their next run and drop out of view too. Job execution on that deployment stops for every runner, and the cells cannot be removed because the job lock refuses to spend them.

Evidence (as the scan quoted it, line numbers may have moved):

    runner/src/run.rs:578 keeper loop takes state.wallet_tx -> run.rs:591 Keeper::tick -> runner/src/keeper.rs:478 self.chain.job_cells() -> runner/src/chain.rs:1399-1404 search key is the exact job lock only (args = registry_type_hash, chain.rs:1941), no type filter -> chain.rs:1410 get_cells "asc", 0x40 per page (indexer orders by block number, so oldest cells come first) -> chain.rs:1414-1426 cells without the job type are skipped but count toward the cap -> chain.rs:1408 loop capped at 3,200 pages = 204,800 cells -> chain.rs:1440-1448 returns complete=false with only the jobs among the first 204,800 cells -> keeper.rs:483-503 plan and DB built only from that list -> contracts/csr-job-lock/src/main.rs:275-276 empty-data cells under the job lock can never be spent, so the flood is permanent

Snippet:

    for _ in 0..3200 {

Scan recommendation: Do not let a fixed, oldest-first cap decide which jobs exist. Put the job type in the search key (filter.script with the job type code hash), so that cells without the job type are never returned. Keep the cursor across ticks, so that every cell is reached over several blocks. Add an overall time budget per tick. Read pages without data and fetch data only for cells that pass the type check.

## C59: One attested runner can stop runs, settlements and renewals on every runner by filling the shared registry with 20,480 cheap cells

- Location: `runner/src/chain.rs:1475` (Chain::registry_cell)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-400; reports merged: 1
- Preconditions:
  - The attacker runs a CKB node with CSR and passes the monitor's checks for 24 hours
  - The attacker holds a 10,000 CKB Nervos DAO deposit for one attestation
  - The attacker can lock about 416 CKB per registry cell, about 8.5 million CKB for 20,480 cells minus the existing registrations; the attacker gets this back by destroying the cells
  - The Service Runtime runs on the affected network (testnet today; mainnet is gated)
- Impact: Every runner on the network loses availability: no job runs or settlements, no attestation renewals and no new registrations, and all registrations expire after at most 7-8 days. No data or funds are taken.

Rationale: Each runner looks for its own registration by listing every live cell of the network's shared registry type. That listing has a hard cap: get_cells fails after 320 pages of 64 cells. Any operator who gets one attestation from the monitor can create registry cells without limit, so they can push the list past that cap. The cap error then reaches every caller, so jobs stop running and attestations stop being renewed. Checked: the attestation covers only peer_id, service_pubkey, network, expiry_ms, stake and registry type hash, so one signature fits any number of cells. The contract allows one registry cell per transaction but sets no limit on cells per key or per stake; only the monitor checks for a reused stake, and only when it signs. The stake is a cell dep that is never spent, and the consent text can be reused. The config cell is a Type ID, so an attacker cannot use their own monitor key. Open: the capital needed. At about 416 bytes per minimum cell, the attack locks about 8.5 million CKB. The attacker can get it back by destroying the cells. I could not judge whether that amount is realistic on testnet, where the runtime runs.

Exploit scenario: An operator registers once and receives a 7-day attestation from the monitor. Over the next days they send about 20,000 transactions. Each one creates a minimum-size registry cell, runner-owned (32-byte dual-lock args) and with empty endpoint and prekeys, reusing the same attestation, stake dep and consent. When the network's registry type holds 20,480 or more live cells, every runner's registry_cell returns 'get_cells: more than 320 pages of cells'. Job runs are refused as RunnerNotReady, and refresh, create and remove fail. Within about 7 days every honest registration expires and cannot be renewed. The attacker can keep this going as long as they leave the capacity locked, and can then destroy the cells to get it back.

Evidence (as the scan quoted it, line numbers may have moved):

    spec/monitor-public-api.md:78 the monitor attests any node with a successful check in the last 24 h and a live 10,000 CKB DAO deposit -> contracts/csr-registry/src/attest.rs:41-42,97 the attestation message omits the lock, payout, endpoint and prekeys, so it can be reused across cells -> contracts/csr-registry/src/main.rs:432-433,479-485 creation checks the attestation, the runner key input and the stake given as an unspent cell dep, with no limit on how many cells -> spec/registry.md:266,382 duplicate cells per stake or key are only ignored off-chain (F8) -> runner/src/chain.rs:1475 registry_cell lists every cell of the shared registry type -> chain.rs:1124-1131 cells_of_type -> chain.rs:1093-1106 get_cells returns Err after 320 full pages (20,480 cells) -> chain.rs:2001-2004 run_deps -> keeper.rs:520-530 every open job is marked RunnerNotReady and nothing is settled -> chain.rs:1794 renewal_state -> run.rs:239-245 and renew.rs:19-22 the automatic renewal fails, so every registration expires within about 7 days; chain.rs:1744, 1818, 1866 and 1505 (register create, refresh, remove, status) fail as well

Snippet:

            let cells = self.cells_of_type(&self.registry_type()).await?;

Scan recommendation: Do not list the whole shared registry to find your own cell. Search for the runner's own registry cell by lock: the exact runner-owned dual lock, with a filter on the registry type script. For owner-runner (64-byte) locks, use an indexer output_data partial filter on service_pubkey, or keep the out point from create and refresh and look it up with get_live_cell. Treat a cut-off listing as 'not found yet', not as a fatal error, and limit page size by bytes as well as by count.

## C63: Registrations with large prekeys can push the registry listing over the 32 MiB RPC limit and stop settlements and renewals on every runner

- Location: `runner/src/chain.rs:1095` (Chain::get_cells)
- Scan severity / confidence: MEDIUM / LOW (unverified); CWE-770; reports merged: 1
- Preconditions:
  - The attacker controls about 33 registrations, each with a valid monitor attestation and a 10,000 CKB stake
  - The attacker temporarily locks about 17 million CKB for the larger registry cells
  - The large cells fall on the same page of 64
- Impact: All runners using that registry stop starting and settling jobs. They also cannot check, create, renew or remove registrations through CSR, and their attestations can expire. Wallet sends do not use this listing and still work.

Rationale: The source is the prekeys field, which each registration owner controls and the registry contract does not limit. The sink is the shared 64-cell request with full cell data, whose answer must fit the RPC client's 32 MiB limit. To find its own registration, each runner reads all registrations. One oversized page therefore stops the lookup. Open point: an attacker needs about 33 valid registrations. I checked that the contract requires a monitor attestation and a 10,000 CKB stake for creation, but the monitor's limit per operator is not in this repository.

Exploit scenario: An attacker with about 33 attested registrations increases each prekeys field to about 500 KB using normal update transactions. JSON hex doubles the size. If the cells are on one page, its answer exceeds 32 MiB. If that page comes before the end of the list, every runner's lookup fails, even when its own cell was on an earlier page. Each runner marks its jobs not ready and cannot check or renew its registration. If this continues, attestations expire.

Evidence (as the scan quoted it, line numbers may have moved):

    A registration owner can update prekeys; contracts/csr-registry/src/attest.rs:69 checks the encoding but not the length, and commit 2af2806, which added the v3 testnet deployment, has the same check; contracts/csr-registry/src/main.rs:457 and :463-471 let the runner change prekeys without a new stake check; runner/src/chain.rs:1474 registry_cell -> :1124 cells_of_type, which searches the shared registry type and does not set with_data to false; :1095 requests 64 cells; runner/src/node/rpc.rs:80 rejects an answer over 32 MiB. The error stops run_deps at :2002, renewal_state at :1794, register_create at :1744, register_refresh at :1818, register_remove at :1866 and register_status at :1505.

Snippet:

    .call("get_cells", json!([key, "asc", "0x40", cursor]))

Scan recommendation: Retry from the same cursor with smaller pages when an answer is too large, and skip a single cell that is still too large. Remember the runner's own registration out point and check that cell directly, instead of downloading every registration. Also set a small prekeys limit in the registry contract.

## C29: Anyone can disable the runner wallet by sending it 20,480 minimum-size cells, because every wallet action needs a complete listing

- Location: `runner/src/chain.rs:1106` (Chain::get_cells)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-770; reports merged: 1
- Preconditions:
  - The attacker spends about 1.25 million CKB, which goes to the runner's own lock
- Impact: The wallet and job settlement stop working until someone spends the cells with the service key in another tool. Renewal also fails, so the node's attestation can expire. The funds are not stolen, but CSR cannot spend them.

Rationale: The source is the number of plain cells under the public runner lock, which anyone can increase. The sink is the hard error after 320 full pages of 64 cells, which discards every cell already read. All wallet functions load this full list first, including those that could merge the cells. CSR therefore cannot recover by itself.

Exploit scenario: The attacker takes the runner's public key from its registry cell and derives the wallet lock. In ordinary transactions, they send 20,480 plain cells of 61 CKB to it, about 1.25 million CKB in total. On testnet these coins have no market value. Each listing now fills all 320 pages and returns an error. Status, send, sweep and settlement all fail, and so does attestation renewal, so the registration expires. Merging the cells with CSR needs the same listing, so that fails too.

Evidence (as the scan quoted it, line numbers may have moved):

    Anyone can send plain cells to the runner lock, which is derived from the service_pubkey published in the registry cell; runner/src/chain.rs:1136 runner_cells -> :1110 plain_cells -> :1089 get_cells; :1093-1105 reads at most 320 pages of 64 cells and returns only after a short page or a null cursor; :1106 returns an error and discards the list. Callers that then fail: :1218 wallet_tx (send, sweep, register, refresh, remove), :1153 wallet_capacity, :1158 spendable_capacity and :2033 free_wallet_cell. The last is called by run_context at :1994, and runner/src/keeper.rs:526 then marks all open jobs RunnerNotReady.

Snippet:

    Err("get_cells: more than 320 pages of cells, the list would be incomplete".into())

Scan recommendation: Read wallet cells page by page and stop once enough free verified cells are found. Do not require a complete list to spend. Show partial totals as incomplete, and add a consolidation action that works on one page with a limited number of inputs.

## C18: An immature block reward sent to the runner address becomes the wallet input, so every settlement is refused and executed jobs are lost

- Location: `runner/src/chain.rs:2036` (Chain::free_wallet_cell)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-754; reports merged: 2
- Preconditions:
  - The attacker can mine a block, or have a block reward paid to the runner lock, and gives up that reward
  - The runner settles at least once after the reward cell appears, or has no older free wallet cell
  - The Service Runtime is enabled, for the effect on jobs
- Impact: For about 16 hours per reward, the runner settles no jobs and works unpaid, and it never tries the affected jobs again. Sends, sweeps and attestation refreshes also fail when they use that cell. Repeating the attack through the refresh window can let the registration expire.

Rationale: Source: anyone can create a plain cell under the runner's public lock. A miner can create one as a cellbase output by using that lock for the block reward. Sink: free_wallet_cell takes the first free cell in ascending block order and never checks whether it is a cellbase output or has matured. Each settlement recreates the main wallet cell in a newer block, so an attacker's older cell comes first from then on. CKB refuses to spend a cellbase output until 4 epochs (about 16 hours) have passed. verified_claim, presign::check and the trial settlement do not check maturity, so the job passes the trial, the service runs, and send_transaction is refused. A search for cellbase, immature and maturity in runner/, docs/, spec/, acceptance/, devtools/ and sdk/ found nothing. after_refusal then finds no out point and no conflict keyword, and the job cell is live. It marks the run REJECTED and calls record_failure(ended = true), so this runner never tries the job again. journal_end frees the cell, and the next batch picks it again. wallet_tx also takes the oldest free cells first (line 1235), so sends, sweeps and registration refreshes fail in the same way. Not settled, because nothing could be run: the node's exact refusal. From my knowledge of CKB it is a verification error such as 'Transaction(CellbaseImmaturity(Inputs[0]))' with no OutPoint(0x...), and its indexer lists immature cellbase outputs in block order.

Exploit scenario: The attacker mines one block whose reward pays the victim's runner lock, which is visible on chain. At the victim's next settlement the main wallet cell moves to a newer block, and the immature reward becomes the oldest free cell. From the next batch on, each chosen job runs, its settlement spends the immature cell, and the node refuses it. That job is marked ended for this runner. After six refusals within 100 blocks the service is also skipped. This continues until the reward matures, and another reward starts it again.

Evidence (as the scan quoted it, line numbers may have moved):

    runner/src/chain.rs:2033 let cells = self.runner_cells().await?;   // get_cells ... "asc", no cellbase filter
    runner/src/chain.rs:2036 let runner = match cells.iter().find(|c| free(c)) {
    runner/src/chain.rs:1235 for c in &free {   // wallet_tx: oldest cells first as well
    runner/src/keeper.rs:313 if !is_conflict(error) && chain.is_live(outpoint).await.unwrap_or(true) {
    runner/src/keeper.rs:315 db.set_run_state(id, REJECTED, Some(&text))?;
    runner/src/keeper.rs:316 db.record_failure(id, tip, true)?;

Snippet:

            let runner = match cells.iter().find(|c| free(c)) {

Scan recommendation: Skip immature cellbase cells when choosing wallet inputs, in both free_wallet_cell and wallet_tx. Use the creating transaction's index (0 means cellbase) and its epoch compared with the tip plus 4 epochs. Treat a maturity refusal as temporary: choose another wallet cell and rebuild, without ending the job or counting a service failure. Consider preferring the output of the runner's own last transaction over cells other people send.

## C34: Wallet cell selection accepts immature block rewards, so one reward sent to the runner address can block the wallet and all settlements for about 16 hours

- Location: `runner/src/chain.rs:1119` (Chain::plain_cells)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-754; reports merged: 1
- Preconditions:
  - The attacker can mine a block, or get a miner to pay a block reward to the runner's lock
  - At least one wallet transaction takes place after the reward appears, so that the reward becomes the oldest free wallet cell. The attacker can cause this with a job
- Impact: For about 16 hours per reward, the runner cannot settle jobs and wallet transactions fail. It does unpaid work, and the affected jobs stay ended on this runner even after the reward matures. Sends and sweeps also work on mainnet, so they are affected there too. The same missing check in publish.rs (`plain_cells`) lets a miner block a publisher's transactions.

Rationale: Source: a block reward (cellbase output). A miner chooses its lock, so it can be the runner's lock. Sink: the filter that decides which wallet cells may be spent. A block reward has no type script and no data, so it passes `is_plain`, and verification against its creating transaction succeeds too. CKB consensus refuses an input from a block reward until 4 epochs have passed (about 16 hours), with the error CellbaseImmaturity. A search of runner/, spec/ and docs/ found no check for block rewards or their maturity. Cells are read in ascending order, and both `wallet_tx` and `free_wallet_cell` start with the first free one. After the next wallet transaction, its change is newer than the reward, so the reward comes first. A refusal frees the reward, and the next attempt chooses it again. The CKB error names no out point, so `after_refusal` blames the job and ends it. Two steps depend on the CKB node and need a run to confirm: that its indexer lists immature rewards in block order, and that send_transaction answers with this verification error. Both match documented CKB behaviour, but the mock node does not model them.

Exploit scenario: An attacker mines one block with the victim's public runner address as the reward lock. This takes little mining power on testnet. When the reward is paid, it appears as a plain wallet cell. The runner's next settlement uses its older cell, and the change is newer than the reward. The attacker can cause this settlement with one cheap job. From then on, every settlement spends the immature reward first, and the node refuses it. The service has already run by then. Each such job is marked Rejected and never tried again by this runner, and six failures also make it skip the service for 100 blocks. Sends, sweeps and registration changes that start with this cell are refused as well. Further rewards can block the wallet again after the first one matures.

Evidence (as the scan quoted it, line numbers may have moved):

    chain.rs:1111-1119  get_cells(script = runner lock, exact, no type, no data) ... cells.retain(|c| c.is_plain(lock));
    chain.rs:190-207  parse_cell reads neither tx_index nor block_number, so a block reward is not recognised
    chain.rs:1235-1243  for c in &free { if !cells.is_empty() && have >= need { break; } ... cells.push(input); }   // oldest first, always includes the first free cell
    chain.rs:2036  let runner = match cells.iter().find(|c| free(c)) {   // first free cell for every settlement
    chain.rs:2651-2654  Refused => journal_end(REFUSED) frees the cell, so the next attempt chooses it again
    keeper.rs:313-317  a refusal without an out point while the job is live => REJECTED, record_failure(id, tip, true)

Snippet:

            cells.retain(|c| c.is_plain(lock));

Scan recommendation: Read `tx_index` and `block_number` from each cell and check that a cell from transaction 0 of a block has matured (4 epochs) before `plain_cells` returns it; otherwise leave it out. Do the same in publish.rs. A transaction verified locally can also be recognised as a block reward by its single input with a null out point. If the node reports immaturity, put that wallet cell aside for a while, choose another one, and do not count the failure against the job or the service.
