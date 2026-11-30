//! Test harness for the CSR contracts: deploys the five binaries, the system
//! secp256k1-blake160 lock and a `csr-config-type` config cell, creates Nervos DAO deposit cells (stakes),
//! and builds/signs transactions.
//!
//! Contract binaries come from `contracts/build/release/` (run `scripts/build-contracts.sh`); the test-only
//! job lock variant from `contracts/build/test/`.

use ckb_testtool::bytes::Bytes;
use ckb_testtool::ckb_crypto::secp::{Generator, Privkey};
use ckb_testtool::ckb_error::Error as CkbError;
use ckb_testtool::ckb_hash::{blake2b_256, new_blake2b};
use ckb_testtool::ckb_types::core::{Capacity, DepType, HeaderBuilder, ScriptHashType, TransactionBuilder, TransactionView};
use ckb_testtool::ckb_types::packed::{self, Byte32, CellInput, CellOutput, OutPoint, Script};
use ckb_testtool::ckb_types::prelude::*;
use ckb_testtool::context::Context;
use std::path::PathBuf;

/// The contract's own consent text, digest and signature parsing (`csr-registry`), so the vectors test its code.
#[path = "../../csr-registry/src/consent.rs"]
pub mod consent;
/// The contracts' molecule readers and their registry v3 parser / attestation check (`csr-registry`).
#[path = "../../csr-registry/src/mol.rs"]
pub mod mol;
#[path = "../../csr-registry/src/attest.rs"]
pub mod attest;

pub const MAX_CYCLES: u64 = 70_000_000;
pub const CKB: u64 = 100_000_000;

/// Minimum stake of a registration (`csr-registry` `MIN_STAKE`): 10,000 CKB.
pub const MIN_STAKE: u64 = 10_000 * CKB;
/// Type script code hash of the Nervos DAO (hash type `type`, empty args).
pub const DAO_TYPE_CODE_HASH: [u8; 32] = [
    0x82, 0xd7, 0x6d, 0x1b, 0x75, 0xfe, 0x2f, 0xd9, 0xa2, 0x7d, 0xfb, 0xaa, 0x65, 0xa0, 0x39, 0x22, 0x1a, 0x38, 0x0d,
    0x76, 0xc9, 0x26, 0xf3, 0x78, 0xd3, 0xf8, 0x1c, 0xf3, 0xe7, 0xe1, 0x3f, 0x2e,
];

pub const CONTRACT_NAMES: [&str; 6] = [
    "csr-dual-lock",
    "csr-config-type",
    "csr-service-manifest",
    "csr-registry",
    "csr-job-type",
    "csr-job-lock",
];

/// Path of a built contract binary.
pub fn contract_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../build/release").join(name)
}

/// The test-only, byte-different build of `csr-job-lock` (another embedded constant; `scripts/build-contracts.sh`).
pub fn load_job_lock_variant() -> Bytes {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../build/test/csr-job-lock-variant");
    std::fs::read(&p)
        .unwrap_or_else(|e| panic!("cannot read {} ({e}); run scripts/build-contracts.sh", p.display()))
        .into()
}

pub fn load_contract(name: &str) -> Bytes {
    let p = contract_path(name);
    std::fs::read(&p)
        .unwrap_or_else(|e| panic!("cannot read {} ({e}); run scripts/build-contracts.sh", p.display()))
        .into()
}

/// The system secp256k1_blake160_sighash_all lock (ckb-system-scripts 0.5.4).
pub fn load_secp256k1_lock() -> Bytes {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/secp256k1_blake160_sighash_all");
    std::fs::read(p).expect("secp256k1 fixture").into()
}

/// blake160 of arbitrary bytes (first 20 bytes of blake2b-256 with the ckb personalization).
pub fn blake160(data: &[u8]) -> [u8; 20] {
    let mut out = [0u8; 20];
    out.copy_from_slice(&blake2b_256(data)[..20]);
    out
}

/// A key pair with the corresponding system lock script.
pub struct Key {
    pub privkey: Privkey,
    /// Compressed (33 byte) public key.
    pub pubkey: [u8; 33],
    pub lock: Script,
}

impl Key {
    pub fn lock_hash(&self) -> [u8; 32] {
        self.lock.calc_script_hash().unpack()
    }
}

/// Everything a test needs: a context with all contracts deployed.
pub struct Env {
    pub ctx: Context,
    pub dual_lock: OutPoint,
    pub config_type: OutPoint,
    pub manifest_type: OutPoint,
    pub registry: OutPoint,
    pub job_type: OutPoint,
    pub job_lock: OutPoint,
    pub secp: OutPoint,
    /// Precomputed tables the system lock loads as a cell dep.
    pub secp_data: OutPoint,
    pub always_success: OutPoint,
    /// Counter for unique out points of fresh cells.
    seed: u64,
}

impl Env {
    pub fn new() -> Self {
        let mut ctx = Context::new_with_deterministic_rng();
        let dual_lock = ctx.deploy_cell(load_contract("csr-dual-lock"));
        let config_type = ctx.deploy_cell(load_contract("csr-config-type"));
        let manifest_type = ctx.deploy_cell(load_contract("csr-service-manifest"));
        let registry = ctx.deploy_cell(load_contract("csr-registry"));
        let job_type = ctx.deploy_cell(load_contract("csr-job-type"));
        let job_lock = ctx.deploy_cell(load_contract("csr-job-lock"));
        // under the Type ID of the genesis deployment, so that its type hash is the one of every CKB chain
        let secp = ctx.create_cell(output(u64::MAX, Script::default(), Some(secp_type_id())), load_secp256k1_lock());
        let secp_data = ctx.deploy_cell(
            std::fs::read(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/secp256k1_data")).expect("secp data").into(),
        );
        let always_success = ctx.deploy_cell(ckb_testtool::builtin::ALWAYS_SUCCESS.clone());
        Env { ctx, dual_lock, config_type, manifest_type, registry, job_type, job_lock, secp, secp_data, always_success, seed: 1 }
    }

    /// Script referencing a deployed binary by data hash (hash type data1).
    pub fn script(&mut self, code: &OutPoint, args: Bytes) -> Script {
        self.ctx.build_script_with_hash_type(code, ScriptHashType::Data1, args).expect("deployed")
    }

    pub fn always_success_script(&mut self, args: &[u8]) -> Script {
        let op = self.always_success.clone();
        self.script(&op, Bytes::copy_from_slice(args))
    }

    /// Fresh key with a system lock `secp256k1_blake160_sighash_all` (hash type `type`, args = blake160(pubkey)).
    pub fn new_key(&mut self) -> Key {
        self.seed += 1;
        let (privkey, pubkey) = Generator::non_crypto_safe_prng(self.seed).gen_keypair();
        let compressed: [u8; 33] = pubkey.serialize().try_into().expect("compressed pubkey");
        Key { privkey, pubkey: compressed, lock: sighash_lock(&compressed) }
    }

    /// `key` with its system lock referenced by data hash (`data1`): the same code, but no known signing lock.
    pub fn data_hash_key(&mut self, key: &Key) -> Key {
        let secp = self.secp.clone();
        let lock = self.script(&secp, Bytes::copy_from_slice(&blake160(&key.pubkey)));
        Key { privkey: key.privkey.clone(), pubkey: key.pubkey, lock }
    }

    /// The real anyone-can-pay lock (`devtools/vendor`), args = blake160 of `key`'s public key.
    pub fn acp_lock(&mut self, key: &Key) -> Script {
        let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../devtools/vendor/anyone_can_pay");
        let op = self.ctx.deploy_cell(std::fs::read(p).expect("anyone_can_pay").into());
        self.script(&op, Bytes::copy_from_slice(&blake160(&key.pubkey)))
    }

    /// Registers a block header with this timestamp (ms) in the context. Returns its hash, for a header dep.
    pub fn header(&mut self, timestamp_ms: u64) -> Byte32 {
        let header = HeaderBuilder::default().timestamp(packed::Uint64::from(timestamp_ms)).build();
        let hash = header.hash();
        self.ctx.insert_header(header);
        hash
    }

    pub fn dual_lock_script(&mut self, owner: &[u8; 32], runner: &[u8; 32]) -> Script {
        let mut args = Vec::with_capacity(64);
        args.extend_from_slice(owner);
        args.extend_from_slice(runner);
        let op = self.dual_lock.clone();
        self.script(&op, args.into())
    }

    /// Dual lock with 32-byte args (runner-owned: owner = runner = `hash`).
    pub fn dual_lock_script_short(&mut self, hash: &[u8; 32]) -> Script {
        let op = self.dual_lock.clone();
        self.script(&op, Bytes::copy_from_slice(hash))
    }

    /// `csr-config-type` with `args = id`, hash type data2 (`spec/registry.md` §1).
    pub fn config_type_script(&mut self, id: &[u8; 32]) -> Script {
        self.ctx
            .build_script_with_hash_type(&self.config_type, ScriptHashType::Data2, Bytes::copy_from_slice(id))
            .expect("deployed")
    }

    /// `csr-service-manifest` with `args = id` (the manifest's Type ID).
    pub fn manifest_type_script(&mut self, id: &[u8; 32]) -> Script {
        self.ctx
            .build_script_with_hash_type(&self.manifest_type, ScriptHashType::Data2, Bytes::copy_from_slice(id))
            .expect("deployed")
    }

    /// `csr-registry` with `args = config_id` (the config cell's `csr-config-type` args).
    pub fn registry_type_script(&mut self, config_id: &[u8; 32]) -> Script {
        let op = self.registry.clone();
        self.script(&op, Bytes::copy_from_slice(config_id))
    }

    pub fn job_type_script(&mut self, service_code_hash: &[u8; 32]) -> Script {
        let op = self.job_type.clone();
        self.script(&op, Bytes::copy_from_slice(service_code_hash))
    }

    pub fn job_lock_script(&mut self, registry_type_hash: &[u8; 32]) -> Script {
        let op = self.job_lock.clone();
        self.script(&op, Bytes::copy_from_slice(registry_type_hash))
    }

    /// Creates a live cell with exactly `capacity` shannons (no occupied-capacity check here).
    pub fn cell(&mut self, capacity: u64, lock: Script, type_: Option<Script>, data: Bytes) -> OutPoint {
        let out = output(capacity, lock, type_);
        self.ctx.create_cell(out, data)
    }

    /// Creates a cell with the smallest capacity that satisfies the occupied-capacity rule, plus `extra`.
    pub fn min_cell(&mut self, extra: u64, lock: Script, type_: Option<Script>, data: Bytes) -> OutPoint {
        let cap = min_capacity(&lock, type_.as_ref(), data.len()) + extra;
        self.cell(cap, lock, type_, data)
    }

    /// A Nervos DAO deposit cell (DAO type script, data = 8 zero bytes) of `capacity` owned by `lock`.
    /// The DAO type script does not run for a cell dep, so no DAO binary is deployed.
    pub fn deposit(&mut self, capacity: u64, lock: Script) -> OutPoint {
        self.cell(capacity, lock, Some(dao_type_script()), deposit_data())
    }

    /// The standard stake: a deposit of `MIN_STAKE` owned by `lock`.
    pub fn stake(&mut self, lock: Script) -> OutPoint {
        self.deposit(MIN_STAKE, lock)
    }

    /// A dep group cell (data = `OutPointVec`) listing `members`.
    pub fn dep_group(&mut self, members: &[OutPoint]) -> OutPoint {
        let data = packed::OutPointVec::new_builder().set(members.to_vec()).build().as_bytes();
        let lock = self.always_success_script(b"dep group");
        self.min_cell(0, lock, None, data)
    }

    /// A fresh 32-byte id (e.g. the Type ID args of a config cell placed directly into the context).
    pub fn fresh_id(&mut self) -> [u8; 32] {
        self.seed += 1;
        blake2b_256(format!("csr test id {}", self.seed))
    }

    /// Creates the monitor config cell (`csr-config-type` type script with a fresh id, data = pubkey ‖ clock_ms)
    /// directly in the context. Returns (out point, `config_id` = the type script args = the registry args).
    pub fn config_cell(&mut self, monitor_pubkey: &[u8; 33], clock_ms: u64, monitor_lock: Script) -> (OutPoint, [u8; 32]) {
        let id = self.fresh_id();
        let type_ = self.config_type_script(&id);
        let data = config_data(monitor_pubkey, clock_ms);
        let op = self.min_cell(0, monitor_lock, Some(type_), data);
        (op, id)
    }

    /// A key from a 32-byte secret (e.g. the monitor of the shared vector).
    pub fn key_from_secret(&mut self, secret: &[u8; 32]) -> Key {
        let privkey = Privkey::from_slice(secret);
        let compressed: [u8; 33] = privkey.pubkey().expect("pubkey").serialize().try_into().expect("compressed pubkey");
        Key { privkey, pubkey: compressed, lock: sighash_lock(&compressed) }
    }

    /// Registry creation (`spec/registry.md` §6): inputs `[wallet cell of wallet, runner key cell of runner_key]`,
    /// outputs `[registry cell (minimal capacity), change, runner key cell]`, cell deps `[stake, config cell]`.
    /// The stake is the out point in `data` (field `stake`; none if `data` is no 10-field table); if no cell
    /// exists there yet, a deposit of `MIN_STAKE` owned by `wallet` is created at it. The config cell is added
    /// if given.
    /// Rule 6 requires the runner key cell; pass `None` only to test its absence. Sign with both keys.
    pub fn registry_create_tx(
        &mut self,
        wallet: &Key,
        runner_key: Option<&Key>,
        reg_lock: Script,
        reg_type: Script,
        data: Bytes,
        config: Option<&OutPoint>,
    ) -> TransactionView {
        const WALLET: u64 = 1000 * CKB;
        const KEY_CELL: u64 = 100 * CKB;
        const FEE: u64 = 100_000;
        let stake = registry_stake(&data);
        if let Some(stake) = &stake {
            if self.ctx.get_cell(stake).is_none() {
                let out = output(MIN_STAKE, wallet.lock.clone(), Some(dao_type_script()));
                self.ctx.create_cell_with_out_point(stake.clone(), out, deposit_data());
            }
        }
        let w = self.min_cell(WALLET, wallet.lock.clone(), None, Bytes::new());
        let wallet_cap = min_capacity(&wallet.lock, None, 0) + WALLET;
        let reg_cap = min_capacity(&reg_lock, Some(&reg_type), data.len());
        let mut inputs = vec![self.input(&w, 0)];
        let mut outputs = vec![
            (output(reg_cap, reg_lock, Some(reg_type)), data),
            (output(wallet_cap - reg_cap - FEE, wallet.lock.clone(), None), Bytes::new()),
        ];
        if let Some(k) = runner_key {
            let kc = self.cell(KEY_CELL, k.lock.clone(), None, Bytes::new());
            inputs.push(self.input(&kc, 0));
            outputs.push((output(KEY_CELL, k.lock.clone(), None), Bytes::new()));
        }
        let mut tx = tx_with(inputs, outputs);
        if let Some(stake) = &stake {
            tx = tx.as_advanced_builder().cell_dep(cell_dep(stake)).build();
        }
        match config {
            Some(c) => tx.as_advanced_builder().cell_dep(cell_dep(c)).build(),
            None => tx,
        }
    }

    /// A runner wallet cell: a plain cell of the runner's own system lock (`runner.lock`).
    pub fn runner_wallet_cell(&mut self, runner: &Key, capacity: u64) -> OutPoint {
        self.cell(capacity, runner.lock.clone(), None, Bytes::new())
    }

    /// Registration owned by the runner (`spec/registry.md` "Runner wallet"): inputs `[runner wallet cell]`,
    /// outputs `[registry cell (minimal capacity, dual lock `reg_lock`), wallet change]`, cell deps
    /// `[stake of the data, config cell]`, and `consent` (if any) in `WitnessArgs.output_type` of witness 0.
    /// The stake deposit must exist. Sign with the runner key only.
    pub fn registry_create_runner_owned_tx(
        &mut self,
        runner: &Key,
        reg_lock: Script,
        reg_type: Script,
        data: Bytes,
        config: &OutPoint,
        consent: Option<&[u8]>,
    ) -> TransactionView {
        const WALLET: u64 = 1000 * CKB;
        const FEE: u64 = 100_000;
        let stake = registry_stake(&data).expect("registry v3 data");
        let w = self.runner_wallet_cell(runner, WALLET);
        let reg_cap = min_capacity(&reg_lock, Some(&reg_type), data.len());
        let tx = tx_with(
            vec![self.input(&w, 0)],
            vec![
                (output(reg_cap, reg_lock, Some(reg_type)), data),
                (output(WALLET - reg_cap - FEE, runner.lock.clone(), None), Bytes::new()),
            ],
        )
        .as_advanced_builder()
        .cell_dep(cell_dep(&stake))
        .cell_dep(cell_dep(config))
        .build();
        match consent {
            Some(sig) => with_consent(tx, sig),
            None => tx,
        }
    }

    /// Builds an input for a live cell with the given `since` (0 = none).
    pub fn input(&self, op: &OutPoint, since: u64) -> CellInput {
        CellInput::new_builder().previous_output(op.clone()).since(ckb_testtool::ckb_types::packed::Uint64::from(since)).build()
    }

    /// Completes cell deps (code of all scripts plus the secp256k1 data cell), then verifies.
    pub fn verify(&mut self, tx: TransactionView) -> Result<u64, CkbError> {
        let tx = self.complete(tx);
        self.ctx.verify_tx(&tx, MAX_CYCLES)
    }

    fn complete(&mut self, tx: TransactionView) -> TransactionView {
        let dep = packed::CellDep::new_builder().out_point(self.secp_data.clone()).build();
        self.ctx.complete_tx(tx.as_advanced_builder().cell_dep(dep).build())
    }

    /// Completes cell deps, signs the inputs locked by `keys`, then verifies.
    pub fn verify_signed(&mut self, tx: TransactionView, keys: &[&Key]) -> Result<u64, CkbError> {
        let tx = self.complete(tx);
        let tx = sign_tx(&self.ctx, tx, keys);
        self.ctx.verify_tx(&tx, MAX_CYCLES)
    }
}

/// Type ID of a cell created at output `index` of a transaction whose first input is `first_input`.
pub fn type_id(first_input: &CellInput, index: u64) -> [u8; 32] {
    let mut h = new_blake2b();
    h.update(first_input.as_slice());
    h.update(&index.to_le_bytes());
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// Type script of the genesis cell of `secp256k1_blake160_sighash_all`; its hash is `signing::SIGHASH_ALL`.
pub fn secp_type_id() -> Script {
    let mut code_hash = [0u8; 32];
    code_hash[25..].copy_from_slice(b"TYPE_ID");
    let args: [u8; 32] = [
        0x85, 0x36, 0xc9, 0xd5, 0xd9, 0x08, 0xbd, 0x89, 0xfc, 0x70, 0x09, 0x9e, 0x42, 0x84, 0x87, 0x07, 0x08, 0xb6, 0x63,
        0x23, 0x56, 0xaa, 0xd9, 0x87, 0x34, 0xfc, 0xf4, 0x3f, 0x6f, 0x71, 0xc3, 0x04,
    ];
    Script::new_builder()
        .code_hash(code_hash.pack())
        .hash_type(ScriptHashType::Type)
        .args(Bytes::copy_from_slice(&args).pack())
        .build()
}

/// The system lock of a public key as used on chain (hash type `type`).
pub fn sighash_lock(pubkey: &[u8; 33]) -> Script {
    Script::new_builder()
        .code_hash(secp_type_id().calc_script_hash())
        .hash_type(ScriptHashType::Type)
        .args(Bytes::copy_from_slice(&blake160(pubkey)).pack())
        .build()
}

/// The Nervos DAO type script (hash type `type`, empty args).
pub fn dao_type_script() -> Script {
    Script::new_builder().code_hash(DAO_TYPE_CODE_HASH.pack()).hash_type(ScriptHashType::Type).build()
}

/// Data of a DAO deposit cell: 8 zero bytes.
pub fn deposit_data() -> Bytes {
    Bytes::from(vec![0u8; 8])
}

/// `stake` out point of `molecule(RegistryV3)` data (field 5); `None` if the data is no 10-field table.
pub fn registry_stake(data: &[u8]) -> Option<OutPoint> {
    let u = |at: usize| Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?) as usize);
    if u(4)? != 44 {
        return None;
    }
    OutPoint::from_slice(data.get(u(24)?..u(28)?)?).ok()
}

/// `tx` with the cell dep on `op` removed.
pub fn without_dep(tx: TransactionView, op: &OutPoint) -> TransactionView {
    let deps: Vec<_> = tx.cell_deps().into_iter().filter(|d| d.out_point() != *op).collect();
    tx.as_advanced_builder().set_cell_deps(deps).build()
}

/// `tx` with `deps` inserted before its existing cell deps.
pub fn with_deps_first(tx: TransactionView, deps: Vec<packed::CellDep>) -> TransactionView {
    let mut all = deps;
    all.extend(tx.cell_deps());
    tx.as_advanced_builder().set_cell_deps(all).build()
}

impl Default for Env {
    fn default() -> Self {
        Self::new()
    }
}

/// Config cell data: `monitor_pubkey (33) ‖ clock_ms (u64 LE) ‖ reserved`.
pub fn config_data(monitor_pubkey: &[u8; 33], clock_ms: u64) -> Bytes {
    let mut d = Vec::with_capacity(41);
    d.extend_from_slice(monitor_pubkey);
    d.extend_from_slice(&clock_ms.to_le_bytes());
    d.into()
}

pub fn output(capacity: u64, lock: Script, type_: Option<Script>) -> CellOutput {
    CellOutput::new_builder()
        .capacity(ckb_testtool::ckb_types::packed::Uint64::from(capacity))
        .lock(lock)
        .type_(type_.pack())
        .build()
}

/// Occupied capacity (shannons) of a cell with this lock/type/data length.
pub fn min_capacity(lock: &Script, type_: Option<&Script>, data_len: usize) -> u64 {
    let out = CellOutput::new_builder().lock(lock.clone()).type_(type_.cloned().pack()).build();
    out.occupied_capacity(Capacity::bytes(data_len).unwrap()).unwrap().as_u64()
}

/// Signs every input whose lock is the system secp256k1 lock of one of `keys`
/// (all inputs of one key form one script group; sighash_all rules).
/// Existing witnesses are kept; missing ones are created.
pub fn sign_tx(ctx: &Context, tx: TransactionView, keys: &[&Key]) -> TransactionView {
    let n_in = tx.inputs().len();
    let mut witnesses: Vec<Bytes> = tx.witnesses().into_iter().map(|w| w.unpack()).collect();
    while witnesses.len() < n_in {
        witnesses.push(Bytes::new());
    }
    let lock_hash_of = |i: usize| -> Byte32 {
        let (cell, _) = ctx.get_cell(&tx.inputs().get(i).unwrap().previous_output()).expect("input cell");
        cell.lock().calc_script_hash()
    };
    for key in keys {
        let want = key.lock.calc_script_hash();
        let group: Vec<usize> = (0..n_in).filter(|&i| lock_hash_of(i) == want).collect();
        let Some(&first) = group.first() else { continue };
        // An existing `WitnessArgs` (e.g. with the consent in `output_type`) keeps its other fields: sighash_all
        // covers them, the lock is zeroed while hashing.
        let existing = packed::WitnessArgs::from_slice(&witnesses[first]).unwrap_or_default();
        let zero_lock = existing.clone().as_builder().lock(Some(Bytes::from(vec![0u8; 65])).pack()).build();
        let mut hasher = new_blake2b();
        hasher.update(tx.hash().as_slice());
        let w0 = zero_lock.as_bytes();
        hasher.update(&(w0.len() as u64).to_le_bytes());
        hasher.update(&w0);
        for &i in &group[1..] {
            hasher.update(&(witnesses[i].len() as u64).to_le_bytes());
            hasher.update(&witnesses[i]);
        }
        for w in &witnesses[n_in..] {
            hasher.update(&(w.len() as u64).to_le_bytes());
            hasher.update(w);
        }
        let mut msg = [0u8; 32];
        hasher.finalize(&mut msg);
        let sig = key
            .privkey
            .sign_recoverable(&msg.into())
            .expect("sign")
            .serialize();
        witnesses[first] = existing.as_builder().lock(Some(Bytes::from(sig)).pack()).build().as_bytes();
    }
    tx.as_advanced_builder().set_witnesses(witnesses.into_iter().map(|w| w.pack()).collect()).build()
}

/// `tx` with witness `i` set to a `WitnessArgs` whose `output_type` (or `input_type` with `in_input_type`) is
/// `bytes`; other fields of an existing `WitnessArgs` are kept, missing witnesses are created empty.
pub fn with_witness_type(tx: TransactionView, i: usize, bytes: &[u8], in_input_type: bool) -> TransactionView {
    let mut witnesses: Vec<Bytes> = tx.witnesses().into_iter().map(|w| w.unpack()).collect();
    while witnesses.len() <= i {
        witnesses.push(Bytes::new());
    }
    let w = packed::WitnessArgs::from_slice(&witnesses[i]).unwrap_or_default().as_builder();
    let field = Some(Bytes::copy_from_slice(bytes)).pack();
    let w = if in_input_type { w.input_type(field) } else { w.output_type(field) };
    witnesses[i] = w.build().as_bytes();
    tx.as_advanced_builder().set_witnesses(witnesses.into_iter().map(|w| w.pack()).collect()).build()
}

/// `tx` with the consent signature in `WitnessArgs.output_type` of witness 0 (the registry output is output 0).
pub fn with_consent(tx: TransactionView, sig: &[u8]) -> TransactionView {
    with_witness_type(tx, 0, sig, false)
}

/// 65-byte recoverable signature `r ‖ s ‖ v` (v 0/1, low-S) of `key` over `digest`.
pub fn sign_digest(key: &Key, digest: &[u8; 32]) -> [u8; 65] {
    key.privkey.sign_recoverable(&(*digest).into()).expect("sign").serialize().try_into().unwrap()
}

/// The same signature with `s → n − s` and the recovery id's low bit flipped (high-S form).
pub fn to_high_s(sig: &[u8; 65]) -> [u8; 65] {
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc,
        0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
    ];
    let mut out = *sig;
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = N[i] as i16 - sig[32 + i] as i16 - borrow;
        borrow = (d < 0) as i16;
        out[32 + i] = (d + 256 * borrow) as u8;
    }
    out[64] ^= 1;
    out
}

/// Compressed public key recovered from a 65-byte `r ‖ s ‖ v` signature (v 0/1) over `digest`.
pub fn recover_pubkey(digest: &[u8; 32], sig: &[u8]) -> [u8; 33] {
    let sig = ckb_testtool::ckb_crypto::secp::Signature::from_slice(sig).expect("signature");
    sig.recover(&(*digest).into()).expect("recover").serialize().try_into().unwrap()
}

/// Minimal transaction skeleton with the given inputs/outputs (no cell deps; `Env::verify` adds them).
pub fn tx_with(inputs: Vec<CellInput>, outputs: Vec<(CellOutput, Bytes)>) -> TransactionView {
    let (outs, datas): (Vec<_>, Vec<_>) = outputs.into_iter().unzip();
    TransactionBuilder::default()
        .inputs(inputs)
        .outputs(outs)
        .outputs_data(datas.into_iter().map(|d| d.pack()).collect::<Vec<_>>())
        .build()
}

// --- registry -----------------------------------------------------------------------------------

/// Domain separator of the monitor attestation (`spec/registry.md` §3).
pub const ATTEST_DOMAIN: &[u8] = b"CSR-ATTEST-v2";

pub fn mol_bytes(b: &[u8]) -> csr_schemas::Bytes {
    let mut v = Vec::with_capacity(4 + b.len());
    v.extend_from_slice(&(b.len() as u32).to_le_bytes());
    v.extend_from_slice(b);
    csr_schemas::Bytes::new_unchecked(v.into())
}

/// Fields signed by the monitor (`AttestationBodyV2`).
#[derive(Clone, Debug)]
pub struct AttestationFields {
    pub peer_id: Vec<u8>,
    pub service_pubkey: [u8; 33],
    pub network: u8,
    pub expiry_ms: u64,
    pub stake: OutPoint,
    pub registry_type_hash: [u8; 32],
}

/// A signed attestation as stored in the registry cell: `expiry_ms` and `attestation_sig`.
#[derive(Clone, Debug)]
pub struct Attestation {
    pub expiry_ms: u64,
    pub signature: [u8; 65],
}

impl AttestationFields {
    /// `molecule(AttestationBodyV2)`.
    pub fn body(&self) -> csr_schemas::AttestationBodyV2 {
        csr_schemas::AttestationBodyV2::new_builder()
            .peer_id(mol_bytes(&self.peer_id))
            .service_pubkey(csr_schemas::Byte33::new_unchecked(Bytes::copy_from_slice(&self.service_pubkey)))
            .network(packed::Byte::new(self.network))
            .expiry_ms(mol_u64(self.expiry_ms))
            .stake(csr_schemas::OutPoint::new_unchecked(self.stake.as_bytes()))
            .registry_type_hash(csr_schemas::Byte32::new_unchecked(Bytes::copy_from_slice(&self.registry_type_hash)))
            .build()
    }

    /// blake2b-256("CSR-ATTEST-v2" ‖ molecule(AttestationBodyV2)).
    pub fn message(&self) -> [u8; 32] {
        let mut h = new_blake2b();
        h.update(ATTEST_DOMAIN);
        h.update(self.body().as_slice());
        let mut out = [0u8; 32];
        h.finalize(&mut out);
        out
    }

    /// Signs the attestation with `monitor` (65 byte recoverable signature `r ‖ s ‖ recid`).
    pub fn sign(&self, monitor: &Key) -> Attestation {
        Attestation { expiry_ms: self.expiry_ms, signature: sign_digest(monitor, &self.message()) }
    }

    pub fn with_signature(&self, signature: [u8; 65]) -> Attestation {
        Attestation { expiry_ms: self.expiry_ms, signature }
    }
}

/// Registry cell data (`molecule(RegistryV3)`) without the attestation, plus the registry type hash the
/// attestation is signed for (not stored in the data).
#[derive(Clone, Debug)]
pub struct RegistryFields {
    pub peer_id: Vec<u8>,
    pub service_pubkey: [u8; 33],
    pub payout_lock_hash: [u8; 32],
    pub network: u8,
    /// Out point of the owner's DAO deposit.
    pub stake: OutPoint,
    pub endpoint: Vec<u8>,
    pub prekeys: Vec<u8>,
    /// Hash of the registry cell's type script (signed in the attestation).
    pub registry_type_hash: [u8; 32],
}

impl RegistryFields {
    pub fn data(&self, attestation: &Attestation) -> Bytes {
        self.data_with_version(3, attestation)
    }

    pub fn data_with_version(&self, version: u8, attestation: &Attestation) -> Bytes {
        csr_schemas::RegistryV3::new_builder()
            .version(packed::Byte::new(version))
            .peer_id(mol_bytes(&self.peer_id))
            .service_pubkey(csr_schemas::Byte33::new_unchecked(Bytes::copy_from_slice(&self.service_pubkey)))
            .payout_lock_hash(csr_schemas::Byte32::new_unchecked(Bytes::copy_from_slice(&self.payout_lock_hash)))
            .network(packed::Byte::new(self.network))
            .stake(csr_schemas::OutPoint::new_unchecked(self.stake.as_bytes()))
            .expiry_ms(mol_u64(attestation.expiry_ms))
            .attestation_sig(csr_schemas::Signature::new_unchecked(Bytes::copy_from_slice(&attestation.signature)))
            .endpoint(mol_bytes(&self.endpoint))
            .prekeys(mol_bytes(&self.prekeys))
            .build()
            .as_bytes()
    }

    /// Attestation fields matching this entry.
    pub fn attestation_fields(&self, expiry_ms: u64) -> AttestationFields {
        AttestationFields {
            peer_id: self.peer_id.clone(),
            service_pubkey: self.service_pubkey,
            network: self.network,
            expiry_ms,
            stake: self.stake.clone(),
            registry_type_hash: self.registry_type_hash,
        }
    }

    /// Data with a valid attestation signed by `monitor`.
    pub fn signed_data(&self, monitor: &Key, expiry_ms: u64) -> Bytes {
        self.data(&self.attestation_fields(expiry_ms).sign(monitor))
    }

    /// Calls `f` with the contract's `Consent` of this entry for a registry cell owned by `owner`.
    fn with_consent_fields<T>(&self, owner: &[u8; 32], expiry_ms: u64, f: impl FnOnce(&consent::Consent) -> T) -> T {
        let stake: [u8; 36] = self.stake.as_slice().try_into().unwrap();
        f(&consent::Consent {
            network: self.network,
            stake: &stake,
            service_pubkey: &self.service_pubkey,
            owner_lock_hash: owner,
            registry_type_hash: &self.registry_type_hash,
            expiry_ms,
            peer_id: &self.peer_id,
        })
    }

    /// The consent text of this entry (`spec/registry.md` §4.2), built by the contract's `consent.rs`.
    pub fn consent_text(&self, owner: &[u8; 32], expiry_ms: u64) -> Vec<u8> {
        let mut text = Vec::new();
        self.with_consent_fields(owner, expiry_ms, |c| consent::consent_text(c, &mut |p| text.extend_from_slice(p)))
            .expect("known network");
        text
    }

    /// The digest the stake owner signs: blake2b-256("Nervos Message:" ‖ text).
    pub fn consent_digest(&self, owner: &[u8; 32], expiry_ms: u64) -> [u8; 32] {
        self.with_consent_fields(owner, expiry_ms, consent::consent_digest).expect("known network")
    }

    /// The stake owner's consent for the registry owner `owner` as it goes into the witness: signature (as
    /// Neuron's "Sign message" makes it) ‖ `expiry_ms` (u64 LE).
    pub fn consent_until(&self, stake_owner: &Key, owner: &[u8; 32], expiry_ms: u64) -> [u8; 73] {
        consent_witness(&sign_digest(stake_owner, &self.consent_digest(owner, expiry_ms)), expiry_ms)
    }

    /// `consent_until` with `CONSENT_EXPIRY_MS`.
    pub fn consent_signature(&self, stake_owner: &Key, owner: &[u8; 32]) -> [u8; 73] {
        self.consent_until(stake_owner, owner, CONSENT_EXPIRY_MS)
    }
}

/// Expiry of the tests' consents.
pub const CONSENT_EXPIRY_MS: u64 = 1_760_086_400_000;

/// Signature ‖ `expiry_ms` (u64 LE), the content of `output_type`.
pub fn consent_witness(sig: &[u8; 65], expiry_ms: u64) -> [u8; 73] {
    let mut w = [0u8; 73];
    w[..65].copy_from_slice(sig);
    w[65..].copy_from_slice(&expiry_ms.to_le_bytes());
    w
}

/// Cell dep on a live cell (e.g. the config cell), dep type code.
pub fn cell_dep(op: &OutPoint) -> packed::CellDep {
    packed::CellDep::new_builder().out_point(op.clone()).build()
}

/// Cell dep with dep type `dep_group`.
pub fn dep_group_dep(op: &OutPoint) -> packed::CellDep {
    packed::CellDep::new_builder().out_point(op.clone()).dep_type(DepType::DepGroup).build()
}

// --- job ----------------------------------------------------------------------------------------

pub fn mol_u64(v: u64) -> csr_schemas::Uint64 {
    csr_schemas::Uint64::new_unchecked(Bytes::copy_from_slice(&v.to_le_bytes()))
}

/// Job trigger (`spec/job-cell-standard.md` §2).
#[derive(Clone, Copy, Debug)]
pub enum Trigger {
    OnDemand,
    AtBlock(u64),
    /// Packed epoch (`EpochNumberWithFraction` full value).
    AtEpoch(u64),
    /// Milliseconds.
    AtTimestamp(u64),
    Every(u64),
}

impl Trigger {
    pub fn mol(&self) -> csr_schemas::Trigger {
        use csr_schemas::*;
        let u: TriggerUnion = match *self {
            Self::OnDemand => OnDemand::default().into(),
            Self::AtBlock(n) => AtBlock::new_builder().block(mol_u64(n)).build().into(),
            Self::AtEpoch(e) => AtEpoch::new_builder().epoch(mol_u64(e)).build().into(),
            Self::AtTimestamp(t) => AtTimestamp::new_builder().timestamp_ms(mol_u64(t)).build().into(),
            Self::Every(k) => Every::new_builder().blocks(mol_u64(k)).build().into(),
        };
        csr_schemas::Trigger::new_builder().set(u).build()
    }
}

/// Job cell data (`molecule(Job)`).
#[derive(Clone, Debug)]
pub struct JobFields {
    pub trigger: Trigger,
    pub tip_shannons: u64,
    pub max_fee_shannons: u64,
    pub max_cycles: u64,
    pub payload: Vec<u8>,
    pub expiry_block: u64,
    pub refund_lock_hash: [u8; 32],
    pub remaining_runs: u32,
}

impl JobFields {
    pub fn data(&self) -> Bytes {
        csr_schemas::Job::new_builder()
            .trigger(self.trigger.mol())
            .tip_shannons(mol_u64(self.tip_shannons))
            .max_fee_shannons(mol_u64(self.max_fee_shannons))
            .max_cycles(mol_u64(self.max_cycles))
            .payload(mol_bytes(&self.payload))
            .expiry_block(mol_u64(self.expiry_block))
            .refund_lock_hash(csr_schemas::Byte32::new_unchecked(Bytes::copy_from_slice(&self.refund_lock_hash)))
            .remaining_runs(csr_schemas::Uint32::new_unchecked(Bytes::copy_from_slice(&self.remaining_runs.to_le_bytes())))
            .build()
            .as_bytes()
    }

    /// The same job after one run.
    pub fn next_run(&self) -> Self {
        JobFields { remaining_runs: self.remaining_runs - 1, ..self.clone() }
    }

    /// Capacity the job type requires on creation: occupied + runs × (tip + max_fee).
    pub fn required_capacity(&self, lock: &Script, type_: &Script) -> u64 {
        min_capacity(lock, Some(type_), self.data().len())
            + self.remaining_runs as u64 * (self.tip_shannons + self.max_fee_shannons)
    }
}

/// `since` values (CKB RFC 0017).
pub mod since {
    pub fn abs_block(n: u64) -> u64 {
        n
    }
    pub fn abs_epoch(packed: u64) -> u64 {
        0x2000_0000_0000_0000 | packed
    }
    pub fn abs_timestamp_secs(t: u64) -> u64 {
        0x4000_0000_0000_0000 | t
    }
    pub fn rel_block(n: u64) -> u64 {
        0x8000_0000_0000_0000 | n
    }
    /// Packed epoch `number ‖ index ‖ length`.
    pub fn epoch(number: u64, index: u64, length: u64) -> u64 {
        number | (index << 24) | (length << 40)
    }
}
