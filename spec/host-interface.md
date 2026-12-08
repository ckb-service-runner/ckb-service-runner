# CSR host interface (A2)

Services are RISC-V programs run in CKB-VM (`ckb-vm` 0.24.15, ISA `IMC|B|MOP`, VM version 2 as for
`hash_type = data2`). The host answers the standard CKB syscalls from a **virtual transaction** and
adds the **service calls 7001–7099**. Syscall convention: number in `a7`, arguments in `a0..a5`,
return value in `a0`.

**Cycle cost.** Every syscall costs 500 cycles, plus 1 cycle per 4 bytes moved between the VM and the
host (rounded up; the CKB load syscalls, `kv_get`, `kv_put` key plus value, results, `sign`, and the
`chain_read` and `cells_query` answers), plus 100,000 cycles (`NODE_CALL_CYCLES`) per node call
(`chain_read`, `cells_query`). The extra charge counts against the cycle limit like VM instructions.

Where the host works on a whole object, its **full size** is charged (1 cycle per 4 bytes, rounded up), however
small the buffer or the `offset` part is. The charge comes before the work when the size is known:

| Call | Charged in addition to 500 cycles and the key or arguments read |
|---|---|
| `kv_get` | the full stored value, before it is read (copying it is included) |
| `kv_put` | 100,000 (`STORAGE_WRITE_CYCLES`), the old value, the size of the service's rules file, the key and the new value |
| `kv_mark_secret` | 100,000, and twice the stored value (read and written) |
| `kv_delete`, `delete_on_consume` | 100,000, and the size of the service's rules file |
| `load_cell_by_field` (data hash) | the full cell data at the first load; the hash is computed once per cell |
| `chain_read` | 100,000 per node call, and the full object after it was fetched (copying it is included) |

Read a large value with one call, not in many small parts: each `kv_get` or `chain_read` pays for the whole object.

## Virtual transaction

* one input, the virtual job cell, whose **type script** is the service script: `code_hash` = data
  hash of the program run in the VM, `hash_type = data2`, `args` from the manifest. The service
  runs as the script group of input 0;
* cell deps: the program (index 0), then every manifest `data_cells` file;
* `witnesses[0]` = the raw job payload.

## CKB syscalls answered

`vm_version` (2041, returns 2), `current_cycles` (2042), `load_script` (2052), `load_tx_hash` (2061),
`load_script_hash` (2062), `load_cell` (2071), `load_header` (2072, always index-out-of-bound), `load_input` (2073),
`load_witness` (2074), `load_cell_by_field` (2081), `load_header_by_field` (2082), `load_input_by_field` (2083),
`load_cell_data_as_code` (2091), `load_cell_data` (2092), `load_block_extension` (2104), `debug` (2177),
`exit` (93, by the VM). Not provided (`unknown_syscall`): `load_transaction`, `exec`, `spawn` and the process/pipe family.

## Return codes of service calls

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | item missing |
| 2 | not supported (reserved / local mode) |
| 10 | quota exceeded, or no storage writes left in this run |
| 11 | too large |
| 12 | invalid argument |
| 13 | consumed: a `delete_on_consume` rule for this key was applied before the key existed (`kv_put` only) |

Buffer-out calls follow CKB's partial loading: `len_ptr` points to a u64 holding the buffer size on
entry and the full data length on return; at most `size` bytes starting at `offset` are written.

## Calls

| No. | Call | Behaviour |
|---|---|---|
| 7001 | `job_payload(addr, len_ptr, offset)` | the payload (same bytes as witness 0) |
| 7002 | `block_info(addr)` | 24 bytes LE: tip number, packed epoch, median time (ms); local runs: `--block-info` or zeros |
| 7003 | `chain_read(kind, key, addr, len_ptr, offset)` | reads from the node (job runs only; 2 in local mode), see below |
| 7004 | `cells_query(script, script_len, script_type, addr, len_ptr, offset)` | indexer query (job runs only; 2 in local mode), see below |
| 7010 | `kv_get(key, key_len, addr, len_ptr, offset)` | 0, or 1 missing; 12 for an empty key or one over 256 B |
| 7011 | `kv_put(key, key_len, val, val_len)` | 0; 10 quota exceeded; 11 key > 256 B or value > 1 MiB; 12 empty key; 13 consumed (see [Deletion rules](#deletion-rules)) |
| 7012 | `kv_delete(key, key_len)` | 0 / 1 missing; also drops the rules and the consumed marker of the key |
| 7013 | `kv_mark_secret(key, key_len)` | entry is excluded from any export/backup; 0 / 1 missing |
| 7014 | `delete_on_consume(key, key_len, outpoint)` | `outpoint` = 36 bytes (tx hash ‖ index u32 LE); the entry is deleted when that outpoint is consumed, even if the service is disabled. The key need not exist yet, but store it first (see [Deletion rules](#deletion-rules)) |
| 7020 | `sign(msg32, sig_out64)` | see below |
| 7030 | `tx_skeleton_put(addr, len)` | stores the transaction skeleton (see below); the last call wins |
| 7031 | `result_put(addr, len)` | result bytes; more than **65,536** bytes stops the run with `result_too_large` |
| 7050 | `random_bytes(addr, len)` | writes `len` bytes from the operating system's CSPRNG to `addr`; 0, 11 when `len` > 1024, 12 when `len` = 0; works in every mode, including `csr service run-local`; see below |
| 7051 | `prekey_decrypt` | reserved, returns 2 |

Other numbers in 7001–7099 return 2. Numbers outside CKB's set and 7001–7099 stop the run with
status `unknown_syscall`. The CKB `debug` syscall output is collected (max 64 lines, 1 KB each); `debug` scans at most 1024 bytes (`MAX_DEBUG_SCAN`) for the terminating zero, so a longer line is cut.

## Chain calls (A3c)

Available when CSR runs an on-chain job (`csr run`); `csr service run-local` returns 2.

* `chain_read(kind, key, addr, len_ptr, offset)` – `kind` 0: live cell output (molecule `CellOutput`), 1: live
  cell data, both with `key` = 36-byte out point (tx hash ‖ index u32 LE); 2: header (molecule `Header`), 3:
  transaction (molecule `Transaction`), both with `key` = 32-byte hash. Returns 0, 1 (dead / unknown), 11 (the
  object is larger than 1 MiB, `MAX_CHAIN_READ_BYTES`) or 12 (unknown kind). Partial loading as above.
* `cells_query(script, script_len, script_type, addr, len_ptr, offset)` – `script` is a molecule `Script`
  (at most 4096 bytes), `script_type` 0 = lock, 1 = type; the args are matched as a **prefix**. Writes a
  molecule `OutPointVec` (u32 LE count, then 36-byte out points) of at most **64** live cells, in indexer
  order. Returns 0, or 12 for a malformed script, an invalid `hash_type` or an unknown script type. The call
  does not wait for an indexer that is behind the tip: that is a failing node request.

A failing node request stops the run (`script_error`). The time spent waiting for the node counts
towards the wall-time limit, and a call that is still waiting at the limit is ended there (`timeout`).

## Random bytes (7050, since 0.6.1)

The host fills `len` bytes (1–1024) from the operating system's CSPRNG (`OsRng`); there is no seeded or
deterministic fallback. Cost: 500 + ceil(`len` / 4) cycles. An unwritable address stops the run like any other
memory fault. The bytes are never logged, captured as debug output or stored by the host; a service that keeps
them stores them itself (`kv_put` + `kv_mark_secret`). Use: a fresh secret only this runner knows, for example
a key the runner can later destroy (CRT).

## Transaction skeleton (A3c)

`tx_skeleton_put` takes a molecule `Transaction` (CKB's own, as built by ckb-types / ckb-std). Empty (or
never called) = the job needs no extra cells. CSR appends the skeleton's inputs (with their `since`), cell
deps, header deps, outputs with data and witnesses after its own: the run transaction is inputs
`[runner wallet cell, job cell, skeleton inputs…]`, outputs `[runner wallet cell + tip, recreated
job | refund, skeleton outputs…]`, witnesses `[runner wallet signature, empty, skeleton witnesses…]`.
The skeleton must bring the capacity of its outputs (Σ outputs ≤ Σ of its live inputs). Any surplus goes to the
miner and counts as part of the fee: the whole fee of the run transaction (all inputs − all outputs) must not be
above the job's `max_fee_shannons` or 1 CKB, otherwise the run fails and nothing is signed. So return the surplus
in a skeleton output. The skeleton may not contain a job cell (the job lock allows exactly one).

A skeleton is checked by itself before any node request and before anything is signed. The run fails if one of
these does not hold:

* at most **65536 bytes** (64 KiB), **64 inputs**, **64 outputs**, **32 cell deps** and **32 header deps**;
* as many `outputs_data` as outputs;
* no out point twice among the inputs or among the cell deps, and no input is the job cell of this run;
* every `dep_type` and every lock and type `hash_type` in it is valid;
* the sum of the output capacities fits 64 bits;
* the fee for the skeleton's size alone (1,100 shannons per 1,000 bytes) is not above the job's `max_fee_shannons`.

Building the transaction, with all its node requests, may take at most 60 seconds.

A skeleton input must not be a runner-owned cell: a cell with the runner wallet lock, a dual lock naming the
runner lock hash (32- or 64-byte args), a dual lock with args of any other length, a job cell, or a registry cell.
This holds for **all CSR deployments**, also earlier ones, and for every cell of the first deployment's float lock.
Only the code hash is compared. Such a skeleton is rejected before signing and the run fails.

## Result

The last `result_put` wins. If a service never calls it, the host uses the last debug line of the
form `CSR-RESULT:0x<hex>`; else the result is empty. This is how JavaScript services on ckb-js-vm
(which cannot issue raw syscalls) return results; a debug line is cut at 1 KB, so the fallback
carries at most 505 bytes.

**Results and debug lines are stored as plain text** (unencrypted) in the runner's database and shown on its
dashboard. `kv_mark_secret` and `delete_on_consume` do not cover them, so a service must never return or print a
secret. The runner keeps at most the first 16 KiB of a result and 16 KiB of debug output per run, 8 MiB per
service and 64 MiB in total. Above that the oldest are removed. The stored copies have no effect on the settlement.
The transaction skeleton of a run (below 64 KiB) is stored in the same way until its settlement is final, so that
the settlement can be built again without running the service again.

## Signing (7020)

The host signs with the service key (`keys/service.key`): ECDSA secp256k1 over the SHA-256 digest of

    "CSR-SERVICE-SIGN-v1\n" ‖ code_hash (32 B) ‖ msg32

and writes the 64-byte compact (r ‖ s) low-S signature. The prefix and the code hash make sure that
a service can never get the service key to sign a transaction, a ping answer or another service's
message.

## Storage

Per service under `<data-root>/<network>/service_data/<code_hash without 0x>/`. Storage
format version 2: the service key is `HMAC-SHA256(storage.key, "csr-storage-service-v2" ‖ code_hash hex)`; each
entry is a file named `HMAC-SHA256(service key, "csr-storage-name-v2" ‖ key)` holding
`nonce(12) ‖ ChaCha20-Poly1305(secret flag ‖ key_len u16 LE ‖ key ‖ value)` sealed with the service key
(random nonce per write, AAD `"v2:" ‖ code_hash hex ‖ ":" ‖ file name`, atomic temp-file + rename), so an
entry cannot be copied into another service. `csr run` migrates version 1 data at start.

**Quotas.** `storage.per_service_quota_mb` and `storage.total_quota_mb` count each file, also `rules.bin`, as its size
**rounded up to 4 KiB**. A service can have at most **10,000** entries, all services together **100,000**. A
`kv_put` or rule that needs more than that returns 10. A service above a limit can still read and delete, and
replace an entry without using more space. The used space is kept in `service_data/index.json`; `csr run`,
`csr service run-local` and `csr storage simulate-consumed` build it again from the files when they start, and
remove temporary files that an interrupted write left behind.

**Locks.** Each change holds the lock of its service (a mutex and an OS lock on `storage.lock` in the service's
folder) from the first read to the last write, so several processes can use the storage at the same time. The lock
of the index (`service_data/index.lock`) is only taken after it. The lock files are never renamed or deleted: do
not remove them while CSR runs. On Unix the folder is synced after renames and deletions.

### Deletion rules

`delete_on_consume` rules are kept encrypted in `rules.bin`. A service can have at most **256** rules and consumed
markers together; one more rule returns 10. Deleting a key with `kv_delete` drops its rules and its marker. Rules
do not expire, and they also apply to disabled services.

**Safe order:** first `kv_put`, then `delete_on_consume`, both in the **same run**. If a rule is applied while its
key does not exist, the runner stores a **consumed marker** for the key. After that, `kv_put` to this key returns 13
and stores nothing, until the service calls `kv_delete` for the key. The key then has no rule: register it again
after storing a new value. A key whose entry was deleted by a rule gets no marker and can be written again.

**When a rule is applied.** For each new block, `csr run` checks at most 64 out points; services, and the out points
of each service, take turns. An out point that stays unknown is checked less often (up to 100 blocks apart). One
that cannot exist, because its transaction has no such output, is checked once per start. An entry is deleted only
if all of this is true, and it is all checked again directly before the deletion:

1. The node is Synced on the right chain, according to the R2 guard and to the connection used for the check.
2. The cell is not live, and the transaction that spent it is known. The runner computes its hash itself and finds
   the out point in its inputs. `dead` or `unknown` alone is not enough. The search needs the node's indexer.
3. That transaction is `runtime.confirmations` (default 24) blocks deep, and its block is on the main chain.

The block is stored when the spend is first seen. If the cell is live again, or the transaction is in another block,
the count starts again. Any error keeps the rule. So a secret stays on the disk for at least this many blocks after
the spend. The hashes of the block headers are not checked: the runner still relies on its own node for the blocks.

**Unreadable rules.** If `rules.bin` of a service cannot be read, its rules are not applied, its values cannot be
changed, and its jobs are not run (`storage_unreadable`); the Services page and the log show the error. Other
services are not affected, and CSR never replaces the file. The operator decides: stop CSR, then either restore
`rules.bin` from a backup, or move it away and accept that its rules and markers are lost.

`csr storage simulate-consumed --outpoint 0x<64 hex>:<index>` applies the rules of an out point at once, without
asking the node. Deletions are appended as `time service outpoint` (never content) to `service_data/deletions.log`.

## Limits

Cycles (`limits.max_cycles_per_job`, `--max-cycles`), memory (fixed 4 MiB in the pinned ckb-vm), wall
time (`limits.max_job_wall_seconds`, enforced through ckb-vm's pause flag; host calls neither start nor wait for
the node after it). At most **256** storage write calls per run (`MAX_STORAGE_WRITES`: `kv_put`, `kv_delete`,
`kv_mark_secret`, `delete_on_consume`), then they return 10. A run is also stopped when its service is no longer
approved and enabled. No network, filesystem,
process or wall-clock access for services.
