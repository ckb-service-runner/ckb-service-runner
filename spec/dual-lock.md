# CSR dual lock (`csr-dual-lock`)

Status: contracts v3 (32-byte args for a runner-owned cell, decision D20 A). Earlier: A7 (the float lock was
removed, decision D-A7-1). Reference: CSR-SPEC-v0.2 §9/§10.

## 1. Authorisation by key cell

No CSR lock verifies an ECDSA signature itself. A path is **authorised when the transaction has an input whose
lock hash equals the authorising lock hash** (`load_cell_by_field(.., Source::Input, CellField::LockHash)`).
That input's own lock does the signature check. The dual lock only compares lock hashes.

**Warning:** an owner or runner lock must need a signature for every spend. The **registry** accepts an owner only
with a known **signing lock** (`registry.md` §4.3): `secp256k1_blake160_sighash_all` (Neuron's single-key
addresses) or `secp256k1_blake160_multisig_all`, both with `hash_type type`. Every other owner lock, such as
anyone-can-pay, JoyID or Omnilock, leaves the registration without an owner path. Never use the dual lock on
its own with such a lock.

* **Owner lock hash** – lock hash of the operator's wallet (for the registry: a signing lock).
* **Runner lock hash** – lock hash of `secp256k1_blake160_sighash_all` with `args = blake160(service pubkey)`.
  CSR keeps a small **runner wallet cell** under this lock and spends/recreates it in each transaction that uses
  the runner path.

Consequence: the lock only proves "an input with lock hash X is in this transaction"; it
therefore must be combined with rules on the outputs (below) wherever the runner path exists.

## 2. `csr-dual-lock`

Script args: `owner_lock_hash (32) ‖ runner_lock_hash (32)` (64 bytes), or `lock_hash (32)` (32 bytes) for a
cell owned by its runner (owner = runner = `lock_hash`; 32 bytes = 32 CKB less than `runner ‖ runner`).

Unlocks if an input with lock hash `owner_lock_hash` **or** `runner_lock_hash` is present. It is used only
together with a type script that decides what each path may do (the registry, see `registry.md`); on its own
it is not safe. The type script must check again who signs: the registry requires a signing lock for the owner
path and the runner's input for the runner path.

| code | meaning |
|-----:|---------|
| 5 | args length is neither 32 nor 64 |
| 6 | neither key cell present |

Worked example: a registry cell (`lock = dual-lock`) is spent with inputs `[registry cell, runner wallet cell]` →
the lock passes, the registry type script enforces runner-path rules.

Implementation note: the dual lock uses only `ckb_std::syscalls` (no `high_level`), like all CSR contracts, because
the `ckb-types` feature is not enabled in the contracts' build (see `docs/decisions.md`).

## 3. Tips and the payout cell

Tips are not held by a CSR lock. They go to the lock named by the registry's `payout_lock_hash`, as plain cells
(no type script, empty data). Since A8 this is the runner wallet. It may also be another lock: receiving a
payment does not give consent, so an anyone-can-pay cell is fine here, but not as an owner. See `job-cell-standard.md` and `registry.md`.
