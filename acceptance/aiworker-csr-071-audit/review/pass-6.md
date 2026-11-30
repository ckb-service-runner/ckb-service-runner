# Pass 6: contracts

Commit `78a411b` (v0.7.0). Built and tested offline in scratch copies made with `git archive`. No existing file was changed.

## Findings

| ID | Title | Severity | Location | Evidence | Confidence |
|---|---|---|---|---|---|
| P6-1 | Anyone can publish a manifest in another publisher's name, with their own data cells and args | **High** | `contracts/csr-service-manifest/src/main.rs:291-301`, `:303-333` | [PoC](poc/P6-1.md) | High |
| P6-2 | A registered runner can freeze a job's refund and demand a ransom, by adding a type script to the refund output | **High** | `contracts/csr-job-lock/src/main.rs:285-297` | [PoC](poc/P6-2.md) | High |
| P6-3 | Anyone-can-pay (ACP) locks count as authorisation: expired jobs and operator-owned registrations can be taken without a signature | **Medium** | `contracts/csr-job-lock/src/main.rs:252-256`, `contracts/csr-registry/src/main.rs:155-162`, `:249-251`, `:365-368`, `contracts/csr-dual-lock/src/main.rs:63` | [PoC](poc/P6-3.md) (real ACP binary; job and owner paths) | High |
| P6-4 | The job funding check can be bypassed by an update into the job lock; unfunded jobs with high tips then go first | **Medium** | `contracts/csr-job-type/src/main.rs:67-79`, `:93` | [PoC](poc/P6-4.md) (contract part) | High (contract), Medium (runner impact) |
| P6-5 | One clock update can disable a whole deployment for good | **Medium** | `contracts/csr-config-type/src/main.rs:98-100`, `contracts/csr-registry/src/attest.rs` (`check_attestation`) | [PoC](poc/P6-5.md) | High |
| P6-6 | A stake consent never expires and can be reused for a new owner or a new registration | **Low** | `contracts/csr-registry/src/consent.rs:56-78`, `contracts/csr-registry/src/main.rs:365-383`, `:428` | [PoC](poc/P6-6.md) | High |
| P6-7 | Jobs under two job-lock versions can share one tip (F-CON-003 is only partly fixed) | **Low** | `contracts/csr-job-lock/src/main.rs:178-182`, `:238`, `:267` | [PoC](poc/P6-7.md) | High |
| P6-8 | Large `Every` jobs can be created but not settled | **Low** | `contracts/csr-job-lock/src/main.rs:28`, `:206`, `:246`, `contracts/csr-job-type/src/main.rs:50-65` | [PoC](poc/P6-8.md) | High (behaviour), Medium (cause) |
| P6-9 | The config type does not fix the config cell's lock | Info | `contracts/csr-config-type/src/main.rs:81-103` | Code | High |
| P6-10 | Publisher binding proves ownership of one copy of the code, not authorship | Info | `contracts/csr-service-manifest/src/main.rs:291-296` | Code | High |
| P6-11 | Two statements in the specs do not match the contracts | Info | `spec/service-manifest.md:69`, `spec/job-cell-standard.md:226` | Code | High |

## Result

- **Fix P6-1 and P6-2 before the audit.** P6-1 breaks the publisher check that admins are told to rely on. P6-2 breaks the job
  creator's refund guarantee. Neither needs a compromised key. P6-1 needs no registration; P6-2 needs a registered runner.
- **These findings apply to the testnet contracts.** The data hashes of my six contract builds equal the `code_hash` values in
  `deployments/testnet.json`. I did not query the chain. Contract fixes change code hashes, so they need a redeploy. Changing
  `csr-config-type` also changes the registry and the job lock, which embed its hash. Existing cells keep their old code.
- **Tests:** all **196 existing tests pass** (config 11, harness 1, job 63, manifest 20, registry 101). The **10 PoC tests in 8
  files** also pass. I extracted them from the Markdown files and ran them on a clean export. For a PoC, **a pass means the
  problem exists**. All PoCs use `ckb-testtool` (real scripts in CKB-VM), not a devnet. It does not enforce `since` against a
  chain, and it does not replace the node's other transaction checks. Where a PoC has several steps, the cells between the
  steps are placed directly in the test context.

**Severity.** P6-1 is High because it defeats the publisher identity shown at the approval step. It does not bypass approval or
the sandbox. P6-2 is High because it affects ordinary jobs and can freeze the whole refund. The mainnet runtime is locked and
the checked-in deployment is testnet, so the job findings affect testnet funds today. P6-3 needs an ACP lock, which is not the
default for registrations made by the current runner. P6-5 needs control of the config cell's lock, or a faulty monitor update.

---

## Details

### P6-1: Anyone can publish a manifest in another publisher's name (High)

**Attacker and preconditions.** Anyone who can pay for the manifest cell. The victim has a live code cell. No key of the victim
is needed. The attack is strongest when that code cell is an interpreter such as `ckb-js-vm`. JavaScript services on it are a
documented setup (`docs/publishing-a-service.md:15-16`).

**Scenario.**
1. The attacker puts their own script in a data cell. Data cells may belong to anyone.
2. They create a manifest with the **victim's lock on the output**, the victim's code cell as `code_cell`, and their own data
   cell, args, name and links. All inputs are the attacker's.
3. `check_creation` compares the code cell's lock with the **output's** lock. An output's lock does not run, so nobody has to
   sign for it. The PoC is accepted with only the attacker's signature.
4. The catalog takes the publisher from the manifest cell's lock (`catalog.rs:294-295`). The dashboard shows the victim's
   address with "Published by the address shown ... Approve only code you trust." (`app.js`, catalog items).
5. If the admin approves it, the victim's interpreter runs the attacker's script. For a service without args or data cells, the
   code is really the victim's, and only the text and links are forged.

Steps 1 to 3 were executed with placeholder bytes. Steps 4 and 5 come from the code and were **not executed**.

**Why existing checks do not stop it.**
- Error 16 only stops an output with *another* lock (the PoC's control). `manifest_create_other_publisher_rejected` tests only
  that case.
- The Type ID makes the cell unique. It does not identify the creator.
- `add_from_manifest` checks the hashes of the code and data, and those are correct. The service ID includes the attacker's args
  and data, so it is a new ID. This does not replace a service that is already approved.
- Approval and the sandbox still apply. The victim can destroy the forged cell and keep its capacity, but anyone can create
  another one.

**Fix.** On creation, also require an **input** whose lock hash equals the manifest output's lock hash, and add a test where only
the attacker signs. `csr service publish` already spends the publisher's cells. This is only as strong as the lock: an ACP lock
must not count (P6-3). Until the redeploy, the runner should not present the lock as a verified publisher. It could check the
inputs of the transaction that **created** the Type ID. The latest update is not enough, because it does not prove who
created the manifest.

### P6-2: A runner can freeze the refund with a type script (High)

**Attacker and preconditions.** A registered runner with a valid attestation that uses its own software. Registration needs a
DAO deposit of 10,000 CKB, which CSR cannot slash. The job is on its last run, which includes every one-run job.

**Scenario.**
1. The runner settles the job. The refund output has the right index, lock and capacity, plus **a type script that the runner
   chose**.
2. The PoC uses the deployed `csr-dual-lock` code as that type script, with the runner's lock hash as its args. It passes at
   settlement because the runner's wallet cell is an input.
3. Each later spend of the refund runs that type script again and needs an input from the runner. The creator alone gets error 6.
   With the runner's signature, the same spend succeeds. The runner can therefore demand a ransom or never sign. In the PoC,
   **all of the 257 CKB refund** is frozen.

**Why existing checks do not stop it.** The net-sum check (13) and the index check (19) look at lock hashes and capacity. Neither
reads the output's type. The refund tests only use outputs without a type. The recreated job of an `Every` run is not affected:
its type must equal the input's type.

**Fix.** Require output *i* to have **no type script and empty data**, with a new error code, and count only such cells towards the
refund. Add tests for a typed refund and for one with data. Apply the same rule to tip outputs: the tip check also ignores
types, so a compromised runner key could pay an **operator's** tip into a trapped cell. That variant was not executed.

### P6-3: ACP locks count as authorisation (Medium)

**Attacker and preconditions.** Anyone, if one of these lock hashes belongs to an ACP lock:
- **Job:** `refund_lock_hash`, after `expiry_block`.
- **Registry:** the owner in the dual lock.
- **Stake:** the owner of the DAO deposit (first branch of the consent check). This variant was **not executed**.

The attacker can create the ACP cell that they need, because anyone can create a cell with any lock.

**Scenario.** CSR treats "an input has lock hash X" as "X agreed". An ACP input can be spent without a signature if its
capacity grows.
- **Job (PoC a).** The transaction spends the expired job and an ACP cell of the victim. The ACP cell gets 1 shannon more, and
  the attacker gets the rest of the job's capacity except the fee. No input needs a signature. Before expiry it fails (14).
- **Registry (PoC b).** The same trick takes the owner path. It can **replace `payout_lock_hash`**, so later tips go to the
  attacker. The old attestation stays valid because it does not cover that field. It can also **destroy the registration and
  take its capacity**. The attacker signs only for their own fee cell.

**Why existing checks do not stop it.**
- `docs/decisions.md:138-140` says that the net sums protect ACP refund locks. That is true on the **run** path. The refund path
  returns `Ok` at line 255, before those checks.
- `spec/dual-lock.md:10` allows "any lock". A script only sees the lock's hash, so it cannot tell whether that lock needs a
  signature.
- The current runner creates registrations that it owns itself, with a sighash lock. PoC b therefore needs an operator-owned
  registration made with other tools. Only the repository's ACP binary was tested.

**Fix.**
- **Job:** on the refund path, require a plain output at the job's index (no type, no data) with the refund lock. Require a net
  inflow to that lock of at least the job capacity minus a bounded fee. The refund is then safe even if anyone can trigger it.
  Update the SDK guide to match.
- **Registry and stake:** accept only lock types that are known to need a signature, or require a signature over the action.
  Checking that the owner's balance does not fall is **not enough**, because it does not stop the payout change. Until then,
  replace "any lock" in the spec with a clear warning, and make the tools refuse ACP locks.

### P6-4: The job funding check can be bypassed by an update (Medium)

**Attacker and preconditions.** A job creator who can fund two runs for a short time. They get that money back in step 2, apart
from fees and the capacity of the small job cell. For the effect on the runner, the service must be approved and the job must
pass the runner's other filters.

**Scenario.**
1. Create a fully funded `Every` job with 2 runs under the attacker's **own lock**. The type script accepts it.
2. Spend it as an "update" to 1 run. The output has `csr-job-lock`, and the attacker takes the funding back. `update()` checks the
   trigger, the data and the run counter, but **neither the lock nor the capacity**.
3. The PoC ends with a normal-looking job: **269 CKB of capacity and an advertised tip of 10,000 CKB**. Creating that job
   directly fails (8).
4. The runner sorts jobs by advertised tip rate and does not compare the tip with the capacity (`jobs.rs:286-328`). It only
   finds the problem **after running the job**, in `build_run` ("the job cell cannot pay tip and fee", `chain.rs:1813-1817`).
   Each such cell can use up to three attempts (`keeper.rs`, `queue`) and takes batch places from paying jobs. The catalog's
   "tips waiting" total also includes these tips. With several cells, the attacker can repeat this.

Steps 1 to 3 were executed. Step 4 comes from the code and was **not executed**. The runner does not lose funds, because it
fails before it signs a settlement.

**Why existing checks do not stop it.** `spec/job-cell-standard.md:71` says that an update is only reachable because the job lock
forces it. That is wrong when the **input** has another lock. The documented limit F7 covers cells *without* the job type. This
cell has both scripts, so it passes the runner's discovery rule.

**Fix.** In `update()`, require the same lock on input and output. Also require output capacity ≥ occupied capacity +
`remaining_runs × (tip + max_fee)`. A correct run of a funded job still passes: the data size does not change, and the run
removes at most one tip and one fee. In the runner, skip underfunded jobs **before** running them. That needs no redeploy.

### P6-5: One clock update can disable a deployment for good (Medium)

**Attacker and preconditions.** Whoever controls the lock of the config cell, such as a compromised monitor. A unit error in the
monitor (for example, microseconds instead of milliseconds) can have the same effect without an attacker. The key that signs
attestations is not enough if the config cell's lock uses another key.

**Scenario.** One update sets `clock_ms` to `u64::MAX`. It cannot be undone: a lower value fails (9) and destroying the cell fails
(10). An attestation needs `expiry_ms > clock_ms`, which is now impossible. The PoC shows that the update is accepted, the repair
is rejected, and a settlement with `expiry_ms = u64::MAX` fails (17). Registry creation and updates, including refreshes, use
the same check (code; not executed). A smaller jump, such as one year, blocks the deployment until real time catches up.

**Why existing checks do not stop it.** D24 stops the clock from going back and limits an attestation to 8 days after the clock.
Nothing limits how far the clock can go **forward**. Job refunds after expiry and destroying a registration do not use the
config cell, so these exits still work. Recovery needs a new config cell, a new registry type hash and new registrations. New
jobs must then use the new hash, because the job lock's args contain it.

**Fix.** On creation and on each update that raises the clock, require a header dep and `clock_ms` ≤ its timestamp plus a small
tolerance (for example, 10 minutes). A header dep must be a block on the chain, so an old header only makes the limit stricter.
The monitor must add this header dep. Add tests for a missing header and for values at and above the limit.

### P6-6: A stake consent can be reused (Low)

**Attacker and preconditions.** Someone with the service key and, for an existing registration, control of its owner path. They
need a past consent signature, which is public in a witness. The deposit must still be live, and the registration needs a
valid attestation for the same node, key and stake.

**Scenario.** The signed text has the network, stake, service key and peer ID. It has **no owner, registry deployment, expiry or
nonce**. In the PoC, the old signature is accepted for a **new owner**, where no consent fails (21). It is also accepted for a
new registration. The stake owner can only withdraw consent by spending the deposit. Even then, D22 lets an existing registration
run until its attestation expires.

**Why existing checks do not stop it.** A change of owner does start the consent check (`new_owner`, line 428). The signed text
does not include the owner, so an old signature passes. `spec/registry.md:404-406` describes consent for an owner change, but the
signature does not show agreement to that owner. The tests cover a *missing* consent, not a reused one. The attestation limits
this to the same node, key, stake and deployment. CSR does not move or slash the deposit, so the impact is Low.

**Fix.** Use a `CSR-STAKE-CONSENT-v2` text that adds the owner lock hash, the registry type hash and an expiry that the contract
checks. An expiry limits reuse but does not make a consent single-use. For that, also bind it to something used only once,
such as an input out point. If reuse is intended, state in the spec and in the signing dialog that consent lasts until the
deposit is spent.

### P6-7: Jobs under two lock versions can share one tip (Low)

**Attacker and preconditions.** A compromised runner key for an **operator-owned** registration, whose payout lock the runner
does not control. There must be live jobs under two job-lock builds with the same `registry_type_hash`, and both builds must
accept the registration. This can happen when only the job lock is redeployed.

**Scenario.** Each lock counts only inputs with its own code hash. Each one then checks the **same** net inflow to the payout
lock. In the PoC, two jobs with a 2 CKB tip each pay the operator 2 CKB in total. The other 2 CKB go to the runner. Each refund
has its own output, so the job creators get the correct refunds. With different tips, the operator only needs to get the higher
one.

**Why existing checks do not stop it.** Error 7 works within one code hash. Error 19 (F-CON-003) separates the refund and the
recreated job, but not the tip. `job_two_lock_versions_share_refund_rejected` always pays **both** tips, so it does not test
this. If the payout goes to the runner's own wallet (the current default), the runner gains nothing.

**Fix.** Give each job its own tip output, and make sure that two versions can never claim the same one. For example, fix its
position from the job's input index in a layout that all versions share. Keep the net-inflow check. A new lock **cannot** fix
old locks that are already deployed. During a migration, let the old jobs finish first, or use a new registry type hash so that
one registration cannot serve both versions.

### P6-8: Large `Every` jobs can be created but not settled (Low)

**Attacker and preconditions.** A job creator who can lock about 1 CKB per payload byte, so more than 130,000 CKB. Most of it
can be refunded after expiry. It can also happen to an honest creator by accident. To waste the runner's work, the service must
be approved and the job must pass the runner's other filters.

**Scenario.** The limits below are for the PoC's job layout. A search found them to within 64 bytes, assuming one cutoff per step:

| Step | Largest payload that worked |
|---|---|
| Create or refund (1 or 2 runs left), or settle the last run | about 262,000 bytes |
| Settle with 2 runs left (the job is recreated) | about **130,900 bytes** |

The PoC checks 100,000 and 200,000 bytes. With 200,000 bytes and 2 runs left, the job lock exits with code -1, so the job can
only be refunded. From the code, the runner would run such a job and then fail to submit it, up to three times per cell. That
was **not executed**.

**Cause (likely).** The lock holds the input data and output data in memory together. `default_alloc!()` gives it a 516 KiB buddy
heap. The limits are close to 128 KiB and 256 KiB, which fits the power-of-two blocks of such a heap. I did not isolate the
failing allocation.

**Why existing checks do not stop it.** Job creation has no explicit payload limit and only loads the data once. **I found no
typed job whose funds get stuck:** for one-run jobs, I tested payloads from 120,000 to 298,000 bytes in 2,000-byte steps, and
every size that could be created could also be refunded. A cell *without* the job type skips the creation check. At 300,000 bytes
and above, the refund also failed in my probe, which used typed cells. The job lock does the same work without the type, so such
a cell would probably stay locked. That is the creator's own risk under F7.

**Fix.** Set a payload limit in `csr-job-type` that leaves a clear margin (for example, 64 KiB), put it in the spec and the SDK,
and test settlement at that limit. Comparing the data in small chunks also removes the double allocation. The runner should
skip jobs above the limit before running them.

### P6-9: The config type does not fix the cell's lock (Info)

The contract compares the monitor key and the clock, but not the lock. The current lock must approve an update, so this does not
bypass authorisation. **But one approved or stolen signature can move control of the clock to another lock for good.**
`spec/registry.md:9` only says that the lock is the monitor's. This is Info because a lock change may be wanted for key rotation.
Decide whether to allow it, document the choice, and add a test. If it is allowed, use a multisig or cold key for this lock. It
should be separate from the attestation key.

### P6-10: Publisher binding does not prove authorship (Info)

Anyone can copy a public binary into a cell with their own lock and publish a manifest for it. Without args or data cells, the
copy has the **same service ID** as the original. The contract works as written here: the lock does own *that* code cell. The
bytes are the same, so this does not put different code under that ID. It is Info because the claim is easy to misread. Even
after P6-1 is fixed, call the address the "manifest publisher", not the author, and show when several publishers use one ID.

### P6-11: Two statements in the specs do not match the contracts (Info)

- **Manifest error 7 cannot occur.** `check_type_id` runs first and reports a second group cell as error 6. The transaction is
  still rejected. `manifest_two_outputs_rejected` does not check the error code.
- **The "Last Every run" example fails as written.** `job-cell-standard.md:226` puts the refund at output 0, but says "as above",
  where the job is input 1. The lock then needs the refund at **output 1**. With the example's order, it returns error 19 if
  the earlier checks pass. The runner itself uses the right index.

P6-1, P6-3, P6-4 and P6-6 list their own differences between spec and code.

---

## Checked and not reported

| Suspected problem | What stops it |
|---|---|
| Trigger an `AtEpoch` job early with an epoch `since` whose index is not below its length | Consensus rejects it: `is_well_formed_increment` in `ckb-verification` 1.2.1 (`transaction_verifier.rs:690`). |
| Use a dep group to make the stake or manifest check read the wrong cell | Only code deps count, and the search stops at the first dep that is not code. Tested for the stake, not for manifests. |
| Forge or duplicate the config cell | Type ID, the embedded code hash, `data2`, and the rule that only one matching dep is allowed. |
| Reuse an attestation for another stake, node, network or deployment | All are in the signed message. The registry and the job lock both check it. |
| Register another node's service key | Rule 6 needs an input with that key's sighash lock. |
| Turn one registration into another in a 1-to-1 update | A new identity, stake or owner starts the stake check, and a new service key or runner lock also needs the new runner's input. P6-6 is the gap for an owner change. |
| Change fixed fields, reduce capacity or destroy the cell on the runner path | Errors 14, 15 and 16. |
| Use a fake registry dep | Its type hash must equal the job lock's args, and creating such a cell runs the registry script. |
| Malformed Molecule data | The parsers check field counts, sizes and bounds. I found no accepted malformed case that helps an attacker. I did not fuzz them. |
| Overflow in job capacity | The sums use `u128`, the occupied-capacity multiplication is checked, and the release profile enables overflow checks. |
| Set the payout lock to the job's refund lock so that one inflow passes both checks | This does pass both checks, but the creator still gets the full refund. The runner could have kept that tip anyway. |

These limits are documented, so I did not report them as new: no proof that a job was executed, fees to any output (F6), job lock
without job type (F7), several registrations per key (F8), the stake window (D22), and runs after expiry.

## Important missing tests

| Area | Missing case |
|---|---|
| Manifest | Only the attacker signs, and the output has the victim's lock (**P6-1**) |
| Manifest | Codes 5, 8, 14 and 20; the exact code for two group cells; a dep group before the code or data dep; an update with invalid new fields |
| Job lock | A refund or tip output with a type script; a refund with data (**P6-2**) |
| Job lock | A refund with a real ACP lock; registry owner and stake consent with ACP locks (**P6-3**) |
| Job type | An update that changes the lock or removes funding (**P6-4**) |
| Job lock | Two lock versions with only one tip paid (**P6-7**); payloads near the size limit (**P6-8**) |
| Config | Large forward jumps of the clock (**P6-5**); a lock change (**P6-9**) |
| Registry | Reused consents: new owner, new registration, another deployment (**P6-6**) |
| Parsers | Fuzzing or a comparison with the generated Molecule readers; wrong offsets in each table |
| Chain rules | Each `since` type on a devnet, including malformed epochs, because `ckb-testtool` does not check them against a chain |

## Areas not reviewed, and limits

- **Live chain:** not contacted, because the network is off. I compared the builds with the deployment file, not with live cells.
  I also did not check who can spend the code cells or which lock the config cell has. References by data hash stop code from
  being replaced, but spending a code cell makes its out point unusable as a dep until the code is deployed again.
- **Monitor:** its code is not in the listed files. I did not check key storage, the limit of one registration per stake, or how
  it handles withdrawn stakes.
- **Dependencies:** I read ckb-std's Type ID code and the relevant `since` checks. I did not audit `k256`, `blake2b-ref`, the rest
  of ckb-std, the compiler, the system lock or the ACP and DAO scripts. `cargo-audit-contracts.txt` lists a timing issue in
  `crypto-bigint`. The contracts use `k256` only to recover **public** keys and hold no secret keys, so I see no key leak
  there. Pass 9 covers the full list.
- **Runner:** I only read the parts needed to judge the impact of P6-1, P6-3, P6-4 and P6-8. I ran no part of the runner. Passes
  3 and 5 cover the dashboard and the keeper. **For pass 5:** the job filter has no margin before `expiry_block`
  (`jobs.rs`, `select`). Check whether a creator can get a run and then refund the job before it is settled.
- **Other methods:** no formal verification, no fuzzing, no mempool or fee-race tests, and no reorg tests.
- **Fixes:** the proposed fixes are designs. I did not implement or test them.

**Confidence** is listed per finding in the table. "High" for a PoC finding covers the contract behaviour that the PoC ran.
Steps marked "not executed" come from reading the code.
