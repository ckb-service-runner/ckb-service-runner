# Scan candidates, group g9-contracts: Testnet contracts and deployment

Unverified output of the Claude Security plugin scan of commit `dfcee63` (6 Dec 2026). Every statement here is a
claim to check against the code, not a fact. Line numbers refer to `dfcee63`.

## C5: Shipped testnet deployment pins a job lock that allows theft of expired jobs with ACP refund locks and lets runners freeze refunds

- Location: `deployments/testnet.json:26` (scripts.job_lock)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-863 (also CWE-20); reports merged: 4
- Preconditions:
  - The job uses the job lock pinned for testnet
  - For theft: the job has expired, its refund lock can be used without a signature (such as anyone-can-pay), and a cell with that lock is available
  - For a frozen refund: the attacker has a valid registration with an attestation and a 10,000 CKB testnet deposit, and settles the last run
- Impact: Anyone can take the full capacity of an expired job with a refund lock that needs no signature. A malicious registered runner can also freeze the remaining capacity of a job on its last run, whatever refund lock the job uses, and demand payment to release it.

Rationale: Source: the author of a refund or settlement transaction controls its inputs and outputs. Sink: this file selects the job-lock code for the runner (`runner/src/chain.rs:304`) and for apps that follow the SDK README example. The pinned code predates the refund fixes.

Checked:
- Commit 978379b added this hash. The job-lock source did not change from that commit until e63c890, and e63c890 did not update the deployment file.
- In the source at 978379b, the refund path returns success after `expiry_block` if any input has `refund_lock_hash`. It does not check the outputs or whether that input's lock required a signature. An anyone-can-pay (ACP) cell can meet this condition without its owner's signature.
- On the last run, the old run path checks the refund output's lock hash and capacity, but not its type script or data. A registered runner can therefore add a type script that prevents the refund from being spent without the runner's cooperation. The current `check_refund` requires a plain cell, but the pinned hash does not include that check.
- The current SDK README says that cells of the older deployment keep its refund-lock-input rule. It does not warn about these two effects.

Not settled: the on-chain binary was not fetched or hashed, so its link to the source rests on git history. No transaction was executed. Also CWE-20: Source: the outputs of a settlement transaction, which a registered runner builds. Sink: the job lock that the shipped deployment file selects, which accepts a refund output without reading its type script or data. The file is compiled into the runner, and the SDK example loads it to build job cells. A data2 code hash cannot pick up later source changes. Git history shows this hash entered the file before the is_plain checks existed. The csr-job-lock, csr-job-type and csr-registry sources did not change between 978379b and e63c890^. The current source fixes this in check_refund, but the file was not changed. Not settled: I could not hash a build of the old source or query the chain. The link to the old source rests on the git history, the changelog, and the statement in acceptance/aiworker-csr-071-audit/review/pass-6.md that the v0.7.0 builds match these hashes.

Exploit scenario: (a) A user creates a job with an anyone-can-pay refund lock. After `expiry_block`, an attacker spends the job cell together with one of the user's ACP cells. The attacker recreates the ACP cell with the minimum extra payment and sends the job's capacity to their own lock. The pinned job lock accepts the transaction without the user's signature.

(b) A registered runner settles the last run of any job. The runner puts the refund at the required index with the correct lock and capacity, but adds a type script that only the runner can satisfy when the cell is spent. The user's refund is then frozen, and the runner can demand payment to release it.

Evidence (as the scan quoted it, line numbers may have moved):

    git 978379b contracts/csr-job-lock/src/main.rs (run):
      // Refund path: absolute block >= expiry_block and a refund-lock input -> anything allowed.
      if flags == SINCE_ABS_BLOCK && value >= job.expiry_block && input_with_lock_hash(&job.refund_lock_hash)? { return Ok(()); }
      ...
      match load_cell_by_field(.., at, Source::Output, CellField::LockHash) { Ok(_) if lock_hash == job.refund_lock_hash => {} ... }
      if capacity(at, Source::Output)? < min_cap { return Err(ERR_OUTPUT_INDEX); }   // no type or data check
    runner/src/chain.rs:304  include_str!("../../deployments/testnet.json")
    sdk/js/README.md:38  csr.loadDeployment(await (await fetch('/deployments/testnet.json')).json())

Snippet:

          "code_hash": "0x74f086bb31e2499b0674667639049a8e866e9fdb96fb8986b67d51a1356517c7",

Scan recommendation: Deploy the current job lock, whose refund checks require plain outputs at the job input's index, together with a new registry type hash. Publish the new deployment file in the same release. Until then, have the SDK and documentation warn against creating jobs under this hash, and have the SDK reject ACP refund locks. Tell job creators to refund their old jobs promptly after expiry. Also CWE-20: Deploy the current csr-job-lock with a new registry type hash and update deployments/testnet.json before the release. Until then, have the SDK and runner mark this deployment as unsafe for new jobs. Tell job creators to refund their old jobs after expiry.

## C9: The shipped testnet deployment pins a manifest contract that lets anyone publish a service manifest in another publisher's name

- Location: `deployments/testnet.json:44` (scripts.service_manifest.code_hash)
- Scan severity / confidence: MEDIUM / HIGH (unverified); CWE-345 (also CWE-862); reports merged: 3
- Preconditions:
  - The runner uses the testnet deployment embedded in the binary
  - For the service to run, an operator must add and approve the forged manifest despite the 'not verified' label
- Impact: Anyone who can send a transaction can make every testnet runner's catalog attribute their service, text and links to another publisher's address. That can lead an operator to approve the attacker's code. Approval and the sandbox still apply, and the dashboard labels the address as not verified, so the impact is bounded.

Rationale: Source: an on-chain transaction author controls the manifest output's lock, its data and the cells it references. Sink: the embedded deployment pins the manifest contract the catalog relies on, and the source that contract was built from accepts the output lock as the publisher without any input from that publisher. Git history shows that the pin was set on 2026-11-10 and the signature check was first added on 2026-11-30, so the pinned binary cannot contain the check. The current source does include it. The dashboard says the address does not prove who published the manifest. The CLI command 'csr service add-onchain --manifest' shows no such warning. Not settled: the live chain was not queried. Also CWE-862: Source: a transaction from anyone on chain. Sink: the manifest type script that the shipped file selects. It compares only the new manifest's lock with the code cell's lock. An output's lock does not run when the output is created, so the named publisher signs nothing. The attacker chooses the data cells, args, name and links. I checked that the fix is only in newer source and that the file still has the old hash. I could not reproduce the hash because that needs a build. The dashboard marks the publisher as not verified, and each service must still be approved by its ID. This limits the harm but does not stop the false manifest.

Exploit scenario: 1. The attacker picks a victim publisher with a live code cell, for example a script interpreter. Alternatively, the attacker creates a cell that holds their own binary under the victim's lock, which needs no signature. 2. The attacker puts their own script in a data cell; data cells may belong to anyone. 3. They send a transaction funded only by their own inputs. Its output has the victim's lock and the pinned manifest type script, and it names the code cell together with the attacker's data cells, args, name and links. 4. The pinned contract only compares the code cell's lock with the output's lock. An output lock never runs, so the transaction is valid without the victim. 5. Each testnet runner lists the manifest with the victim's address as its publisher. If an operator approves it on that basis, the attacker's code or script runs in the sandbox.

Evidence (as the scan quoted it, line numbers may have moved):

    deployments/testnet.json:44 pins service_manifest 0xa902ab75...; this value was added by commit 726d1b3 (2026-11-10) and has not changed since.
    runner/src/chain.rs:304 const TESTNET_DEPLOYMENTS: &str = include_str!("../../deployments/testnet.json");
    runner/src/chain.rs:444-452 manifest_script() returns the pinned script as the catalog's search key.
    contracts/csr-service-manifest/src/main.rs at 726d1b3, check_creation():
        if cell_hash(code, Source::CellDep, CellField::LockHash)? != *out_lock_hash { return Err(ERR_PUBLISHER); }
        for (op, h) in m.data_cells.chunks(36).zip(m.data_hashes.chunks(32)) { find_dep(&deps, op, h)?.ok_or(ERR_DATA_DEP)?; }
        Ok(())   // no input of the publisher is required
    Current source, main.rs:306-308, added only by e63c890 (2026-11-30): if !signing::signed_by(out_lock_hash)... { return Err(ERR_NOT_SIGNED); }
    runner/src/catalog.rs:203-217 and 306-307 take the publisher address and lock hash from the manifest cell's output lock.

Snippet:

          "code_hash": "0xa902ab7562f645741ff6e95cb6d1f0f0d30f5361f10de750d412fd9927b58e18",

Scan recommendation: Deploy the current csr-service-manifest, then update the code hash and out point in deployments/testnet.json. Until then, do not present the manifest lock as the publisher. Alternatively, have the runner check that the transaction that created the Type ID spent an input with that lock, and that it is a known signing lock. Show the warning in the CLI add command too. Also CWE-862: Deploy the current csr-service-manifest, which requires a signed input of the publisher, and update this entry. Until then, do not show the address as a publisher, or verify in the runner that the creating transaction has a signed input with that lock.

## C21: The shipped testnet deployment pins a config contract with no upper limit on the clock, so one update can disable the deployment for good

- Location: `deployments/testnet.json:14` (scripts.config_type.code_hash)
- Scan severity / confidence: MEDIUM / MEDIUM (unverified); CWE-1284; reports merged: 2
- Preconditions:
  - The attacker can authorise a spend of the live config cell, as a rogue monitor or someone with its key can
- Impact: Permanent loss of registration, renewal and job settlement for every runner and job creator on this deployment. Job refunds and destroying registrations do not depend on the clock and still work. Recovery needs a new config cell, a new registry deployment and new registrations. Brief control of the lock is enough to cause it.

Rationale: Source: whoever can unlock the config cell controls clock_ms in the new output. Sink: the pinned contract sets no upper limit on clock_ms and does not require the lock to stay the same. The registry and job lock both reject any attestation with an expiry that is not above that clock. The monitor needs to update the time, but the old code also lets it set a value that can never be undone. Git history shows that the hash was pinned a month before the clock and lock checks were added, and the code hash recorded by the existing local build of the current source is different. The current source limits the clock to 10 minutes after a header dep and fixes the lock. Not settled: I did not query the live cell, so I do not know whether its lock uses a single key, a multisig or the online attestation key. The current cell contents are also unknown.

Exploit scenario: Someone who controls the config cell's lock even briefly, such as a rogue monitor or an attacker with its key, sends one update that sets clock_ms to u64::MAX. The pinned contract accepts it. A later update cannot lower the clock (error 9), and the cell cannot be destroyed and recreated (error 10). Since no attestation's expiry_ms can be greater than u64::MAX, registrations, refreshes and job settlements fail from then on. The old contract also does not fix the lock, so the same attacker can move the config cell to their own lock and keep control after the original key is secured.

Evidence (as the scan quoted it, line numbers may have moved):

    deployments/testnet.json:14 pins config_type 0x19f9c25e..., added by 978379b (2026-10-31).
    contracts/csr-config-type/src/main.rs at 2af2806, run(): the only update checks are
        if inp[..33] != out[..33] { return Err(ERR_MONITOR_KEY); }
        if clock(&out) < clock(&inp) { return Err(ERR_CLOCK_BACKWARD); }
    If there is no output: return Err(ERR_DESTROY);
    Current source, main.rs:136-143: the lock-hash comparison and check_header(), both added by e63c890 (2026-11-30).
    The existing contracts/build output records the current CONFIG_TYPE_CODE_HASH as [227,14,37,253,...] (0xe30e25fd...), which differs from the pin.
    contracts/csr-registry/src/attest.rs:180-183: if expiry <= clock_ms { return Err(AttestError::Expired); }

Snippet:

          "code_hash": "0x19f9c25e4cb49cf0e57379f9fc8ec3dd2e5a07c26eec33eca0c041e4e0c05b22",

Scan recommendation: Deploy the current csr-config-type together with the registry and job lock that embed its hash. Create the new config cell under a multisig or cold-key lock, and update deployments/testnet.json. Make sure the monitor adds a recent header dep to each clock update before switching over.

## L8: review lead

- Location: `contracts/csr-registry/src/main.rs:337`
- Noted as a possible flaw; never followed up.

## L9: review lead

- Location: `contracts/csr-registry/src/main.rs:351`
- Noted as a possible flaw; never followed up.

## L10: review lead

- Location: `contracts/csr-registry/src/attest.rs:50`
- Noted as a possible flaw; never followed up.

## L11: review lead

- Location: `contracts/csr-job-lock/src/main.rs:97`
- Noted as a possible flaw; never followed up.
