//! Tests for `csr-job-type` and `csr-job-lock`.
use ckb_testtool::bytes::Bytes;
use ckb_testtool::ckb_error::Error as CkbError;
use ckb_testtool::ckb_types::core::TransactionView;
use ckb_testtool::ckb_types::packed::{CellOutput, OutPoint, Script};
use ckb_testtool::ckb_types::prelude::*;
use csr_contract_tests::*;

/// A molecule table of the given (already encoded) fields.
fn mol_table(fields: &[&[u8]]) -> Vec<u8> {
    let header = 4 * (fields.len() + 1);
    let total = header + fields.iter().map(|f| f.len()).sum::<usize>();
    let mut out = (total as u32).to_le_bytes().to_vec();
    let mut off = header;
    for f in fields {
        out.extend_from_slice(&(off as u32).to_le_bytes());
        off += f.len();
    }
    for f in fields {
        out.extend_from_slice(f);
    }
    out
}

const CLOCK_MS: u64 = 1_760_000_000_000;
const EXPIRY_MS: u64 = CLOCK_MS + 7 * 24 * 3600 * 1000;
const TIP: u64 = 2 * CKB;
const MAX_FEE: u64 = 1_000_000;
const PAYOUT: u64 = 1000 * CKB;
const KEY_CELL: u64 = 100 * CKB;
const WALLET: u64 = 1000 * CKB;
const FEE: u64 = 100_000;
const EXPIRY_BLOCK: u64 = 50_000;
const SERVICE_CODE_HASH: [u8; 32] = [0x5e; 32];

/// Asserts that verification failed in script `script` (e.g. `Inputs[0].Lock`) with error code `code`.
fn assert_script_error(res: Result<u64, CkbError>, script: &str, code: i8) {
    let err = res.expect_err("transaction must be rejected");
    let s = format!("{err:?}");
    assert!(s.contains(script), "not rejected by {script}: {s}");
    assert!(s.contains(&format!("error code {code} ")), "expected error code {code}: {s}");
}

fn assert_lock_error(res: Result<u64, CkbError>, code: i8) {
    assert_script_error(res, "Inputs[0].Lock", code);
}

struct S {
    env: Env,
    /// The runner's service key: its system lock is the runner lock of the registry.
    service: Key,
    /// The job's creator; its system lock is `refund_lock_hash`.
    user: Key,
    monitor: Key,
    /// Fields of the registry cell.
    fields: RegistryFields,
    /// Live registry cell (cell dep of every run).
    registry: OutPoint,
    /// Monitor config cell (cell dep of every run; `clock_ms = CLOCK_MS`).
    config: OutPoint,
    owner: Key,
    reg_type: Script,
    /// The registered payout cell lock (always-success: the job lock only compares lock hashes).
    payout: Script,
    job_lock: Script,
    job_type: Script,
}

fn setup() -> S {
    let mut env = Env::new();
    let owner = env.new_key();
    let service = env.new_key();
    let monitor = env.new_key();
    let user = env.new_key();
    let (config, config_id) = env.config_cell(&monitor.pubkey, CLOCK_MS, monitor.lock.clone());
    let reg_type = env.registry_type_script(&config_id);
    let dual = env.dual_lock_script(&owner.lock_hash(), &service.lock_hash());
    let payout = env.always_success_script(b"payout of the owner");
    let stake = env.stake(owner.lock.clone());
    let fields = RegistryFields {
        peer_id: b"12D3KooWExamplePeerIdForTheJobTests".to_vec(),
        service_pubkey: service.pubkey,
        payout_lock_hash: payout.calc_script_hash().unpack(),
        network: 2,
        stake,
        endpoint: Vec::new(),
        prekeys: Vec::new(),
        registry_type_hash: reg_type.calc_script_hash().unpack(),
    };
    let data = fields.signed_data(&monitor, EXPIRY_MS);
    let registry = env.min_cell(10 * CKB, dual, Some(reg_type.clone()), data);
    let reg_hash: [u8; 32] = reg_type.calc_script_hash().unpack();
    let job_lock = env.job_lock_script(&reg_hash);
    let job_type = env.job_type_script(&SERVICE_CODE_HASH);
    S { env, service, user, monitor, fields, registry, config, owner, reg_type, payout, job_lock, job_type }
}

impl S {
    fn job(&self, trigger: Trigger, runs: u32) -> JobFields {
        JobFields {
            trigger,
            tip_shannons: TIP,
            max_fee_shannons: MAX_FEE,
            max_cycles: 70_000_000,
            payload: b"hello job".to_vec(),
            expiry_block: EXPIRY_BLOCK,
            refund_lock_hash: self.user.lock_hash(),
            remaining_runs: runs,
        }
    }

    fn required(&self, j: &JobFields) -> u64 {
        j.required_capacity(&self.job_lock, &self.job_type)
    }

    /// Creation: user wallet in, job cell with `capacity` + change out.
    fn create(&mut self, j: &JobFields, capacity: u64) -> Result<u64, CkbError> {
        let wallet = self.env.cell(WALLET, self.user.lock.clone(), None, Bytes::new());
        let tx = tx_with(
            vec![self.env.input(&wallet, 0)],
            vec![
                (output(capacity, self.job_lock.clone(), Some(self.job_type.clone())), j.data()),
                (output(WALLET - capacity - FEE, self.user.lock.clone(), None), Bytes::new()),
            ],
        );
        let user = &self.user;
        self.env.verify_signed(tx, &[user])
    }

    /// A live job cell with exactly the required capacity. Returns (out point, capacity).
    fn live_job(&mut self, j: &JobFields) -> (OutPoint, u64) {
        let cap = self.required(j);
        let op = self.env.cell(cap, self.job_lock.clone(), Some(self.job_type.clone()), j.data());
        (op, cap)
    }

    fn job_output(&self, cap: u64, j: &JobFields) -> (CellOutput, Bytes) {
        (output(cap, self.job_lock.clone(), Some(self.job_type.clone())), j.data())
    }

    fn refund_output(&self, cap: u64) -> (CellOutput, Bytes) {
        (output(cap, self.user.lock.clone(), None), Bytes::new())
    }

    /// Run transaction of the registered runner: inputs `[job (since), payout cell, runner key cell]`, outputs
    /// `outs ++ [payout cell + tip_paid, runner key cell + key_gain]` (the refund / recreated job of `outs` first,
    /// at the job input's index 0), cell deps: the registry cell and the config cell.
    fn run_tx(&mut self, job: &OutPoint, since: u64, tip_paid: u64, key_gain: u64, outs: Vec<(CellOutput, Bytes)>) -> TransactionView {
        let payout = self.payout.clone();
        let key_lock = self.service.lock.clone();
        let f = self.env.cell(PAYOUT, payout.clone(), None, Bytes::new());
        let k = self.env.cell(KEY_CELL, key_lock.clone(), None, Bytes::new());
        let mut outputs = outs;
        outputs.push((output(PAYOUT + tip_paid, payout, None), Bytes::new()));
        outputs.push((output(KEY_CELL + key_gain, key_lock, None), Bytes::new()));
        tx_with(vec![self.env.input(job, since), self.env.input(&f, 0), self.env.input(&k, 0)], outputs)
            .as_advanced_builder()
            .cell_dep(cell_dep(&self.registry))
            .cell_dep(cell_dep(&self.config))
            .build()
    }

    /// `tx` with cell dep `old` replaced by `new` (`None` = removed).
    fn replace_dep(tx: TransactionView, old: &OutPoint, new: Option<&OutPoint>) -> TransactionView {
        let deps: Vec<_> = tx.cell_deps().into_iter().filter(|d| d.out_point() != *old).collect();
        let b = tx.as_advanced_builder().set_cell_deps(deps);
        match new {
            Some(n) => b.cell_dep(cell_dep(n)).build(),
            None => b.build(),
        }
    }

    /// A copy of the config cell (same Type ID type script) whose clock reads `clock_ms`.
    fn config_at(&mut self, clock_ms: u64) -> OutPoint {
        let (cell, data) = self.env.ctx.get_cell(&self.config).unwrap();
        let mut d = data.to_vec();
        d[33..41].copy_from_slice(&clock_ms.to_le_bytes());
        self.env.ctx.create_cell(cell, d.into())
    }

    /// A cell with the registry type script and the registry data, but locked by `dual_lock(owner, runner)`
    /// (not created through the registry type script).
    fn registry_with_runner(&mut self, runner: &[u8; 32]) -> OutPoint {
        let (cell, data) = self.env.ctx.get_cell(&self.registry).unwrap();
        let owner = self.owner.lock_hash();
        let dual = self.env.dual_lock_script(&owner, runner);
        self.env.ctx.create_cell(cell.as_builder().lock(dual).build(), data)
    }

    fn run(&mut self, job: &OutPoint, since: u64, tip_paid: u64, key_gain: u64, outs: Vec<(CellOutput, Bytes)>) -> Result<u64, CkbError> {
        let tx = self.run_tx(job, since, tip_paid, key_gain, outs);
        let service = &self.service;
        self.env.verify_signed(tx, &[service])
    }

    /// Single run that refunds the remainder (capacity − tip − max_fee) to the user.
    fn run_single(&mut self, trigger: Trigger, since: u64) -> Result<u64, CkbError> {
        let j = self.job(trigger, 1);
        let (op, cap) = self.live_job(&j);
        let refund = self.refund_output(cap - TIP - MAX_FEE);
        self.run(&op, since, TIP, 0, vec![refund])
    }

    /// Refund transaction: inputs `[job (since), key cell of `key`]`, everything goes to `key` in output 0; no
    /// registry dep.
    fn refund(&mut self, since: u64, user_signs: bool) -> Result<u64, CkbError> {
        let j = self.job(Trigger::OnDemand, 1);
        let (op, cap) = self.live_job(&j);
        let key = if user_signs { &self.user } else { &self.service };
        let lock = key.lock.clone();
        let k = self.env.cell(KEY_CELL, lock.clone(), None, Bytes::new());
        let tx = tx_with(
            vec![self.env.input(&op, since), self.env.input(&k, 0)],
            vec![(output(KEY_CELL + cap - FEE, lock, None), Bytes::new())],
        );
        let key = if user_signs { &self.user } else { &self.service };
        self.env.verify_signed(tx, &[key])
    }
}

// --- creation (csr-job-type) --------------------------------------------------------------------

#[test]
fn job_create_ondemand_ok() {
    let mut s = setup();
    let j = s.job(Trigger::OnDemand, 1);
    let cap = s.required(&j);
    s.create(&j, cap).expect("create");
}

#[test]
fn job_create_every_multi_run_ok() {
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 5);
    let cap = s.required(&j);
    s.create(&j, cap).expect("create");
}

#[test]
fn job_create_underfunded_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 5);
    let cap = s.required(&j) - 1;
    assert_script_error(s.create(&j, cap), "Outputs[0].Type", 8);
}

#[test]
fn job_create_multi_run_non_every_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::OnDemand, 2);
    let cap = s.required(&j);
    assert_script_error(s.create(&j, cap), "Outputs[0].Type", 7);
}

#[test]
fn job_create_zero_runs_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 0);
    let cap = s.required(&j) + 10 * CKB;
    assert_script_error(s.create(&j, cap), "Outputs[0].Type", 7);
}

#[test]
fn job_create_malformed_data_rejected() {
    let mut s = setup();
    let wallet = s.env.cell(WALLET, s.user.lock.clone(), None, Bytes::new());
    let data = Bytes::from_static(b"not a job");
    let cap = min_capacity(&s.job_lock, Some(&s.job_type), data.len()) + 10 * CKB;
    let tx = tx_with(
        vec![s.env.input(&wallet, 0)],
        vec![
            (output(cap, s.job_lock.clone(), Some(s.job_type.clone())), data),
            (output(WALLET - cap - FEE, s.user.lock.clone(), None), Bytes::new()),
        ],
    );
    assert_script_error(s.env.verify_signed(tx, &[&s.user]), "Outputs[0].Type", 6);
}

// --- csr-job-type update rules on their own (always-success lock) --------------------------------

fn type_update(s: &mut S, inp: &JobFields, out: &JobFields) -> Result<u64, CkbError> {
    let anyone = s.env.always_success_script(b"job");
    let cap = 1000 * CKB;
    let op = s.env.cell(cap, anyone.clone(), Some(s.job_type.clone()), inp.data());
    let tx = tx_with(vec![s.env.input(&op, 0)], vec![(output(cap - FEE, anyone, Some(s.job_type.clone())), out.data())]);
    s.env.verify(tx)
}

#[test]
fn job_type_update_every_ok() {
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 3);
    type_update(&mut s, &j, &j.next_run()).expect("update");
}

#[test]
fn job_type_update_changed_payload_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 3);
    let mut out = j.next_run();
    out.payload = b"other".to_vec();
    assert_script_error(type_update(&mut s, &j, &out), "Inputs[0].Type", 10);
}

#[test]
fn job_type_update_same_runs_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 3);
    assert_script_error(type_update(&mut s, &j, &j.clone()), "Inputs[0].Type", 10);
}

#[test]
fn job_type_update_non_every_rejected() {
    let mut s = setup();
    let mut j = s.job(Trigger::AtBlock(5), 1);
    j.remaining_runs = 2; // only possible if created without the job type
    assert_script_error(type_update(&mut s, &j, &j.next_run()), "Inputs[0].Type", 9);
}

// --- run path: tip -------------------------------------------------------------------------------

#[test]
fn job_ondemand_run_tip_to_registered_payout_ok() {
    let mut s = setup();
    let cycles = s.run_single(Trigger::OnDemand, 0).expect("run");
    println!("OnDemand run: {cycles} cycles (whole transaction incl. system lock)");
}

#[test]
fn job_lock_cycles_of_run() {
    // Cycles of the job lock alone: the tip is a new payout cell paid from an always-success wallet,
    // and the job cell has no type script.
    let mut s = setup();
    let mut j = s.job(Trigger::OnDemand, 1);
    j.tip_shannons = 200 * CKB;
    let cap = s.required(&j);
    let op = s.env.cell(cap, s.job_lock.clone(), None, j.data());
    let anyone = s.env.always_success_script(b"wallet");
    let w = s.env.cell(WALLET, anyone.clone(), None, Bytes::new());
    // The runner key cell is the always-success wallet, so no system lock runs.
    let reg = s.registry_with_runner(&anyone.calc_script_hash().unpack());
    let tx = tx_with(
        vec![s.env.input(&op, 0), s.env.input(&w, 0)],
        vec![
            s.refund_output(cap - 200 * CKB - MAX_FEE),
            (output(200 * CKB, s.payout.clone(), None), Bytes::new()),
            (output(WALLET, anyone, None), Bytes::new()),
        ],
    )
    .as_advanced_builder()
    .cell_dep(cell_dep(&reg))
    .cell_dep(cell_dep(&s.config))
    .build();
    let cycles = s.env.verify(tx).expect("run");
    println!("job lock (OnDemand run, without job type): {cycles} cycles");
}

#[test]
fn job_tip_to_unregistered_payout_rejected() {
    // The tip goes to the payout cell of another operator, which is not the one in the registry cell dep.
    let mut s = setup();
    let impostor = s.env.new_key();
    let other_payout = s.env.always_success_script(b"payout of an impostor");
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let f = s.env.cell(PAYOUT, other_payout.clone(), None, Bytes::new());
    let k = s.env.cell(KEY_CELL, impostor.lock.clone(), None, Bytes::new());
    let tx = tx_with(
        vec![s.env.input(&op, 0), s.env.input(&f, 0), s.env.input(&k, 0)],
        vec![
            (output(PAYOUT + TIP, other_payout, None), Bytes::new()),
            (output(KEY_CELL, impostor.lock.clone(), None), Bytes::new()),
            s.refund_output(cap - TIP - MAX_FEE),
        ],
    )
    .as_advanced_builder()
    .cell_dep(cell_dep(&s.registry))
    .cell_dep(cell_dep(&s.config))
    .build();
    assert_lock_error(s.env.verify_signed(tx, &[&impostor]), 11);
}

#[test]
fn job_tip_too_small_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    assert_lock_error(s.run(&op, 0, TIP - 1, 1, vec![refund]), 11);
}

#[test]
fn job_run_with_fake_registry_dep_rejected() {
    // A cell with registry data but another type script is no registry cell: no path applies.
    let mut s = setup();
    let (reg_cell, reg_data) = s.env.ctx.get_cell(&s.registry).unwrap();
    let fake_type = s.env.always_success_script(b"fake registry");
    let fake = s.env.ctx.create_cell(reg_cell.as_builder().type_(Some(fake_type).pack()).build(), reg_data);
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    let tx = s.run_tx(&op, 0, TIP, 0, vec![refund]);
    // replace the registry dep by the fake one
    let tx = S::replace_dep(tx, &s.registry, Some(&fake));
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 14);
}

#[test]
fn job_run_with_v2_registry_dep_rejected() {
    // A registry cell dep with v2 data (7 fields, nested attestation): its payout lock hash is not read.
    let mut s = setup();
    let (reg_cell, _) = s.env.ctx.get_cell(&s.registry).unwrap();
    let f = &s.fields;
    let peer_id = mol_bytes(&f.peer_id);
    let att = mol_table(&[peer_id.as_slice(), &f.service_pubkey, &[f.network], &EXPIRY_MS.to_le_bytes(), &[0u8; 65]]);
    let v2 = mol_table(&[peer_id.as_slice(), &f.service_pubkey, &f.payout_lock_hash, &[f.network], &att, mol_bytes(&[]).as_slice(), f.stake.as_slice()]);
    let old = s.env.ctx.create_cell(reg_cell, v2.into());
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    let tx = s.run_tx(&op, 0, TIP, 0, vec![refund]);
    let tx = S::replace_dep(tx, &s.registry, Some(&old));
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 10);
}

#[test]
fn job_run_with_two_registry_deps_rejected() {
    let mut s = setup();
    let (reg_cell, reg_data) = s.env.ctx.get_cell(&s.registry).unwrap();
    let dup = s.env.ctx.create_cell(reg_cell, reg_data);
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    let tx = s.run_tx(&op, 0, TIP, 0, vec![refund]).as_advanced_builder().cell_dep(cell_dep(&dup)).build();
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 10);
}

#[test]
fn job_two_job_inputs_rejected() {
    // Two jobs cannot share one tip.
    let mut s = setup();
    let j = s.job(Trigger::OnDemand, 1);
    let (a, cap) = s.live_job(&j);
    let (b, _) = s.live_job(&j);
    let refund = s.refund_output(2 * (cap - TIP - MAX_FEE));
    let tx = s.run_tx(&a, 0, TIP, 0, vec![refund]);
    let tx = tx.as_advanced_builder().input(s.env.input(&b, 0)).build();
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 7);
}

// --- run path: registered runner (F2) and attestation expiry (F5) ---------------------------------

#[test]
fn job_run_with_valid_attestation_ok() {
    // Clock 1 ms before expiry: still valid.
    let mut s = setup();
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    let tx = s.run_tx(&op, 0, TIP, 0, vec![refund]);
    let late = s.config_at(EXPIRY_MS - 1);
    let tx = S::replace_dep(tx, &s.config, Some(&late));
    s.env.verify_signed(tx, &[&s.service]).expect("run");
}

#[test]
fn job_run_without_registered_runner_key_rejected() {
    // An impostor pays the tip to the registered payout cell, but spends only its own key cell.
    let mut s = setup();
    let impostor = s.env.new_key();
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let w = s.env.cell(WALLET, impostor.lock.clone(), None, Bytes::new());
    let tx = tx_with(
        vec![s.env.input(&op, 0), s.env.input(&w, 0)],
        vec![
            (output(100 * CKB, s.payout.clone(), None), Bytes::new()),
            (output(WALLET - 100 * CKB, impostor.lock.clone(), None), Bytes::new()),
            s.refund_output(cap - TIP - MAX_FEE),
        ],
    )
    .as_advanced_builder()
    .cell_dep(cell_dep(&s.registry))
    .cell_dep(cell_dep(&s.config))
    .build();
    assert_lock_error(s.env.verify_signed(tx, &[&impostor]), 15);
}

#[test]
fn job_run_with_forged_registry_rejected() {
    // The registry dep names the real payout cell, but its runner hash belongs to a key that is not in the tx;
    // the registered node's runner key cell does not help.
    let mut s = setup();
    let stranger = s.env.new_key();
    let forged = s.registry_with_runner(&stranger.lock_hash());
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    let tx = s.run_tx(&op, 0, TIP, 0, vec![refund]);
    let tx = S::replace_dep(tx, &s.registry, Some(&forged));
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 15);
}

#[test]
fn job_run_with_malformed_registry_lock_rejected() {
    // A registry dep whose lock args are neither 32 nor 64 bytes.
    let mut s = setup();
    let (cell, data) = s.env.ctx.get_cell(&s.registry).unwrap();
    let short = s.env.always_success_script(&[s.service.lock_hash().as_slice(), &[0]].concat());
    let bad = s.env.ctx.create_cell(cell.as_builder().lock(short).build(), data);
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    let tx = s.run_tx(&op, 0, TIP, 0, vec![refund]);
    let tx = S::replace_dep(tx, &s.registry, Some(&bad));
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 10);
}

#[test]
fn job_run_with_expired_attestation_rejected() {
    // The monitor clock has advanced to expiry_ms (expiry_ms > clock_ms no longer holds).
    let mut s = setup();
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    let tx = s.run_tx(&op, 0, TIP, 0, vec![refund]);
    let advanced = s.config_at(EXPIRY_MS);
    let tx = S::replace_dep(tx, &s.config, Some(&advanced));
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 17);
}

#[test]
fn job_run_without_config_dep_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    let tx = s.run_tx(&op, 0, TIP, 0, vec![refund]);
    let tx = S::replace_dep(tx, &s.config, None);
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 16);
}

#[test]
fn job_run_with_two_config_deps_rejected() {
    // An old (valid) and a new (expired) clock together: ambiguous, rejected.
    let mut s = setup();
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    let advanced = s.config_at(EXPIRY_MS);
    let tx = s.run_tx(&op, 0, TIP, 0, vec![refund]).as_advanced_builder().cell_dep(cell_dep(&advanced)).build();
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 16);
}

// --- run path: triggers --------------------------------------------------------------------------

#[test]
fn job_at_block_before_trigger_rejected() {
    let mut s = setup();
    assert_lock_error(s.run_single(Trigger::AtBlock(1000), since::abs_block(999)), 9);
}

#[test]
fn job_at_block_without_since_rejected() {
    let mut s = setup();
    assert_lock_error(s.run_single(Trigger::AtBlock(1000), 0), 9);
}

#[test]
fn job_at_block_after_trigger_ok() {
    let mut s = setup();
    s.run_single(Trigger::AtBlock(1000), since::abs_block(1000)).expect("run");
}

#[test]
fn job_at_block_with_relative_since_rejected() {
    let mut s = setup();
    assert_lock_error(s.run_single(Trigger::AtBlock(1000), since::rel_block(1000)), 8);
}

#[test]
fn job_at_epoch_after_trigger_ok() {
    let mut s = setup();
    // epoch 10 1/2 ≥ epoch 10 250/1000
    let t = Trigger::AtEpoch(since::epoch(10, 250, 1000));
    s.run_single(t, since::abs_epoch(since::epoch(10, 1, 2))).expect("run");
}

#[test]
fn job_at_epoch_before_trigger_rejected() {
    let mut s = setup();
    // epoch 10 1/5 < epoch 10 250/1000
    let t = Trigger::AtEpoch(since::epoch(10, 250, 1000));
    assert_lock_error(s.run_single(t, since::abs_epoch(since::epoch(10, 1, 5))), 9);
}

#[test]
fn job_at_timestamp_before_trigger_rejected() {
    let mut s = setup();
    // trigger at 1_800_000_000_500 ms; since 1_800_000_000 s is 500 ms too early
    let t = Trigger::AtTimestamp(1_800_000_000_500);
    assert_lock_error(s.run_single(t, since::abs_timestamp_secs(1_800_000_000)), 9);
}

#[test]
fn job_at_timestamp_after_trigger_ok() {
    let mut s = setup();
    let t = Trigger::AtTimestamp(1_800_000_000_500);
    s.run_single(t, since::abs_timestamp_secs(1_800_000_001)).expect("run");
}

#[test]
fn job_at_timestamp_with_block_since_rejected() {
    let mut s = setup();
    let t = Trigger::AtTimestamp(1_800_000_000_000);
    assert_lock_error(s.run_single(t, since::abs_block(1_800_000_000_000)), 8);
}

// --- run path: Every / anti-siphon ---------------------------------------------------------------

#[test]
fn job_every_run_recreates_with_runs_minus_one_ok() {
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 3);
    let (op, cap) = s.live_job(&j);
    let next = s.job_output(cap - TIP - MAX_FEE, &j.next_run());
    let cycles = s.run(&op, since::rel_block(10), TIP, 0, vec![next]).expect("run");
    println!("Every run with recreation: {cycles} cycles (whole transaction)");
}

#[test]
fn job_every_run_too_early_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 3);
    let (op, cap) = s.live_job(&j);
    let next = s.job_output(cap - TIP - MAX_FEE, &j.next_run());
    assert_lock_error(s.run(&op, since::rel_block(9), TIP, 0, vec![next]), 9);
}

#[test]
fn job_every_run_with_absolute_since_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 3);
    let (op, cap) = s.live_job(&j);
    let next = s.job_output(cap - TIP - MAX_FEE, &j.next_run());
    assert_lock_error(s.run(&op, since::abs_block(10), TIP, 0, vec![next]), 8);
}

#[test]
fn job_every_run_without_recreation_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 3);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    assert_lock_error(s.run(&op, since::rel_block(10), TIP, 0, vec![refund]), 12);
}

#[test]
fn job_every_run_with_changed_payload_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 3);
    let (op, cap) = s.live_job(&j);
    let mut changed = j.next_run();
    changed.payload = b"evil job".to_vec();
    let next = s.job_output(cap - TIP - MAX_FEE, &changed);
    assert_lock_error(s.run(&op, since::rel_block(10), TIP, 0, vec![next]), 12);
}

#[test]
fn job_every_run_without_decrement_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 3);
    let (op, cap) = s.live_job(&j);
    let next = s.job_output(cap - TIP - MAX_FEE, &j);
    assert_lock_error(s.run(&op, since::rel_block(10), TIP, 0, vec![next]), 12);
}

#[test]
fn job_every_run_siphons_capacity_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 3);
    let (op, cap) = s.live_job(&j);
    let next = s.job_output(cap - TIP - MAX_FEE - 1, &j.next_run());
    assert_lock_error(s.run(&op, since::rel_block(10), TIP, 1, vec![next]), 12);
}

#[test]
fn job_every_run_two_recreations_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 3);
    let (op, cap) = s.live_job(&j);
    let half = (cap - TIP - MAX_FEE) / 2;
    let a = s.job_output(cap - TIP - MAX_FEE, &j.next_run());
    let b = s.job_output(half, &j.next_run());
    let tx = s.run_tx(&op, since::rel_block(10), TIP, 0, vec![a, b]);
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 12);
}

#[test]
fn job_last_run_refunds_remainder_ok() {
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 1);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    s.run(&op, since::rel_block(10), TIP, 0, vec![refund]).expect("last run");
}

#[test]
fn job_last_run_without_refund_rejected() {
    // The remainder goes to the runner instead of the refund lock.
    let mut s = setup();
    let j = s.job(Trigger::Every(10), 1);
    let (op, cap) = s.live_job(&j);
    assert_lock_error(s.run(&op, since::rel_block(10), TIP, cap - TIP - MAX_FEE, vec![]), 13);
}

#[test]
fn job_single_run_refund_short_by_one_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE - 1);
    assert_lock_error(s.run(&op, 0, TIP, 1, vec![refund]), 13);
}

// --- refund path ---------------------------------------------------------------------------------

#[test]
fn job_refund_after_expiry_ok() {
    let mut s = setup();
    s.refund(since::abs_block(EXPIRY_BLOCK), true).expect("refund");
}

#[test]
fn job_refund_before_expiry_rejected() {
    let mut s = setup();
    assert_lock_error(s.refund(since::abs_block(EXPIRY_BLOCK - 1), true), 14);
}

#[test]
fn job_refund_with_relative_since_rejected() {
    let mut s = setup();
    assert_lock_error(s.refund(since::rel_block(EXPIRY_BLOCK), true), 14);
}

#[test]
fn job_refund_without_refund_lock_input_rejected() {
    // After expiry, but the runner (not the refund lock) tries to take the job capacity. (A refund does not need
    // an input of the refund lock, but its outputs must pay it: `job_lock_refund_path_full_refund_ok`.)
    let mut s = setup();
    assert_lock_error(s.refund(since::abs_block(EXPIRY_BLOCK), false), 13);
}

#[test]
fn job_registry_type_hash_is_lock_args() {
    // Sanity: the job lock args are the hash of the registry type script used in the tests.
    let s = setup();
    let want: [u8; 32] = s.reg_type.calc_script_hash().unpack();
    assert_eq!(s.job_lock.args().raw_data().as_ref(), &want);
}

// --- tips into the runner wallet (A8) -----------------------------------------------------------

impl S {
    /// A registry cell dep like `self.registry`, but owned by the runner (dual lock `runner ‖ runner`) with
    /// `payout_lock_hash` = the runner lock (the runner wallet).
    fn runner_wallet_registry(&mut self) -> OutPoint {
        let (cell, data) = self.env.ctx.get_cell(&self.registry).unwrap();
        let runner = self.service.lock_hash();
        let data = csr_schemas::RegistryV3::new_unchecked(data)
            .as_builder()
            .payout_lock_hash(csr_schemas::Byte32::new_unchecked(Bytes::copy_from_slice(&runner)))
            .build()
            .as_bytes();
        let dual = self.env.dual_lock_script(&runner, &runner);
        self.env.ctx.create_cell(cell.as_builder().lock(dual).build(), data)
    }

    /// Settlement into the runner wallet: inputs `[job, runner wallet cell]`, outputs
    /// `[refund of `refund`, runner wallet cell + wallet_gain]`.
    fn run_into_wallet(&mut self, wallet_gain: u64, refund: u64) -> Result<u64, CkbError> {
        let registry = self.runner_wallet_registry();
        let j = self.job(Trigger::OnDemand, 1);
        let (op, _) = self.live_job(&j);
        let w = self.env.runner_wallet_cell(&self.service, WALLET);
        let tx = tx_with(
            vec![self.env.input(&op, 0), self.env.input(&w, 0)],
            vec![self.refund_output(refund), (output(WALLET + wallet_gain, self.service.lock.clone(), None), Bytes::new())],
        )
        .as_advanced_builder()
        .cell_dep(cell_dep(&registry))
        .cell_dep(cell_dep(&self.config))
        .build();
        let service = &self.service;
        self.env.verify_signed(tx, &[service])
    }
}

#[test]
fn job_tip_to_runner_wallet_ok() {
    // The fee comes from the job (refund = capacity − tip − max_fee); the wallet grows by exactly the tip.
    let mut s = setup();
    let j = s.job(Trigger::OnDemand, 1);
    let cap = s.required(&j);
    let cycles = s.run_into_wallet(TIP, cap - TIP - MAX_FEE).expect("tip into the runner wallet");
    println!("settlement into the runner wallet: {cycles} cycles");
}

#[test]
fn job_tip_to_runner_wallet_paying_fee_rejected() {
    // The job refunds everything but the tip and the wallet cell pays the fee: net inflow = tip − fee < tip.
    let mut s = setup();
    let j = s.job(Trigger::OnDemand, 1);
    let cap = s.required(&j);
    assert_lock_error(s.run_into_wallet(TIP - FEE, cap - TIP), 11);
}

// --- contracts v3: attestation cap, refund index (F-CON-003), argument and data checks (F-CON-008) -------

#[test]
fn job_lock_attestation_lifetime_over_cap_rejected() {
    // A registry dep (placed directly, as no registry would accept it) whose valid monitor signature expires
    // more than 8 days after the clock; exactly 8 days is accepted.
    let mut s = setup();
    for (lifetime, want) in [(8 * 86_400_000u64, None), (8 * 86_400_000 + 1, Some(18))] {
        let (cell, _) = s.env.ctx.get_cell(&s.registry).unwrap();
        let data = s.fields.signed_data(&s.monitor, CLOCK_MS + lifetime);
        let reg = s.env.ctx.create_cell(cell, data);
        let j = s.job(Trigger::OnDemand, 1);
        let (op, cap) = s.live_job(&j);
        let refund = s.refund_output(cap - TIP - MAX_FEE);
        let tx = s.run_tx(&op, 0, TIP, 0, vec![refund]);
        let tx = S::replace_dep(tx, &s.registry, Some(&reg));
        let res = s.env.verify_signed(tx, &[&s.service]);
        match want {
            None => {
                res.expect("8 days");
            }
            Some(code) => assert_lock_error(res, code),
        }
    }
}

#[test]
fn job_lock_registry_signature_checked() {
    // A registry dep (placed directly) whose attestation is signed by another key, or for another registry type.
    let mut s = setup();
    let impostor = s.env.new_key();
    let mut other_type = s.fields.clone();
    other_type.registry_type_hash = [0x4e; 32];
    for data in [s.fields.signed_data(&impostor, EXPIRY_MS), other_type.signed_data(&s.monitor, EXPIRY_MS)] {
        let (cell, _) = s.env.ctx.get_cell(&s.registry).unwrap();
        let reg = s.env.ctx.create_cell(cell, data);
        let j = s.job(Trigger::OnDemand, 1);
        let (op, cap) = s.live_job(&j);
        let refund = s.refund_output(cap - TIP - MAX_FEE);
        let tx = s.run_tx(&op, 0, TIP, 0, vec![refund]);
        let tx = S::replace_dep(tx, &s.registry, Some(&reg));
        assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 10);
    }
}

impl S {
    /// Run with the job at input index 1: inputs `[payout cell, job (since), runner key cell]`, outputs
    /// `[payout + tip] ++ outs ++ [runner key cell + key_gain]`.
    fn run_at_index_1(&mut self, job: &OutPoint, since: u64, key_gain: u64, outs: Vec<(CellOutput, Bytes)>) -> Result<u64, CkbError> {
        let payout = self.payout.clone();
        let key_lock = self.service.lock.clone();
        let f = self.env.cell(PAYOUT, payout.clone(), None, Bytes::new());
        let k = self.env.cell(KEY_CELL, key_lock.clone(), None, Bytes::new());
        let mut outputs = vec![(output(PAYOUT + TIP, payout, None), Bytes::new())];
        outputs.extend(outs);
        outputs.push((output(KEY_CELL + key_gain, key_lock, None), Bytes::new()));
        let tx = tx_with(vec![self.env.input(&f, 0), self.env.input(job, since), self.env.input(&k, 0)], outputs)
            .as_advanced_builder()
            .cell_dep(cell_dep(&self.registry))
            .cell_dep(cell_dep(&self.config))
            .build();
        let service = &self.service;
        self.env.verify_signed(tx, &[service])
    }
}

#[test]
fn job_lock_refund_at_input_index_ok() {
    let mut s = setup();
    // job at input 0, refund at output 0 (run_tx)
    s.run_single(Trigger::OnDemand, 0).expect("refund at index 0");
    // job at input 1, refund at output 1
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    s.run_at_index_1(&op, 0, 0, vec![refund]).expect("refund at index 1");
    // Every: the recreated job at the job input's index
    let j = s.job(Trigger::Every(10), 3);
    let (op, cap) = s.live_job(&j);
    let next = s.job_output(cap - TIP - MAX_FEE, &j.next_run());
    s.run_at_index_1(&op, since::rel_block(10), 0, vec![next]).expect("recreation at index 1");
}

#[test]
fn job_lock_refund_at_other_index_rejected() {
    let mut s = setup();
    // job at input 0, refund at output 2 (after the payout and key cells)
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let tx = s.run_tx(&op, 0, TIP, 0, vec![]);
    let tx = tx.as_advanced_builder().output(output(cap - TIP - MAX_FEE, s.user.lock.clone(), None)).output_data(Bytes::new().pack()).build();
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 19);
    // the refund split: a dust part at the job's index, the rest elsewhere
    let (op, cap) = s.live_job(&j);
    let rest = cap - TIP - MAX_FEE - 61 * CKB;
    let tx = s.run_tx(&op, 0, TIP, 0, vec![s.refund_output(61 * CKB)]);
    let tx = tx.as_advanced_builder().output(output(rest, s.user.lock.clone(), None)).output_data(Bytes::new().pack()).build();
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 19);
    // Every: the recreated job at another index
    let j = s.job(Trigger::Every(10), 3);
    let (op, cap) = s.live_job(&j);
    let next = s.job_output(cap - TIP - MAX_FEE, &j.next_run());
    let tx = s.run_tx(&op, since::rel_block(10), TIP, 0, vec![]);
    let tx = tx.as_advanced_builder().output(next.0).output_data(next.1.pack()).build();
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 19);
}

#[test]
fn job_two_lock_versions_share_refund_rejected() {
    // Two jobs of the same user, one under the job lock and one under a second, byte-different build of it
    // (another code hash, so each sees one job input of its own code). One refund for both is rejected;
    // a refund for each at its job's index is accepted.
    let mut s = setup();
    let variant = s.env.ctx.deploy_cell(load_job_lock_variant());
    let reg_hash: [u8; 32] = s.reg_type.calc_script_hash().unpack();
    let lock_b = s.env.script(&variant, Bytes::copy_from_slice(&reg_hash));
    assert_ne!(lock_b.code_hash(), s.job_lock.code_hash());
    let type_b = s.env.job_type_script(&[0x5f; 32]);
    let j = s.job(Trigger::OnDemand, 1);
    let rest = s.required(&j) - TIP - MAX_FEE;
    for shared in [true, false] {
        let (a, cap_a) = s.live_job(&j);
        let cap_b = j.required_capacity(&lock_b, &type_b);
        let b = s.env.cell(cap_b, lock_b.clone(), Some(type_b.clone()), j.data());
        assert_eq!(cap_a - TIP - MAX_FEE, rest);
        let payout = s.payout.clone();
        let f = s.env.cell(PAYOUT, payout.clone(), None, Bytes::new());
        let k = s.env.cell(KEY_CELL, s.service.lock.clone(), None, Bytes::new());
        let mut outputs = Vec::new();
        if shared {
            // output 0 refunds both jobs; output 1 is the payout cell
            outputs.push(s.refund_output(2 * rest));
        } else {
            outputs.push(s.refund_output(rest));
            outputs.push(s.refund_output(cap_b - TIP - MAX_FEE));
        }
        outputs.push((output(PAYOUT + 2 * TIP, payout, None), Bytes::new()));
        outputs.push((output(KEY_CELL - (cap_b - cap_a), s.service.lock.clone(), None), Bytes::new()));
        let tx = tx_with(vec![s.env.input(&a, 0), s.env.input(&b, 0), s.env.input(&f, 0), s.env.input(&k, 0)], outputs)
            .as_advanced_builder()
            .cell_dep(cell_dep(&s.registry))
            .cell_dep(cell_dep(&s.config))
            .build();
        let res = s.env.verify_signed(tx, &[&s.service]);
        if shared {
            assert_script_error(res, "Inputs[1].Lock", 19);
        } else {
            res.expect("one refund per job, each at its job's index");
        }
    }
}

#[test]
fn job_lock_args_length_rejected() {
    let mut s = setup();
    for len in [31usize, 33] {
        let op = s.env.job_lock.clone();
        let lock = s.env.script(&op, Bytes::from(vec![1u8; len]));
        let j = s.job(Trigger::OnDemand, 1);
        let cap = j.required_capacity(&lock, &s.job_type);
        let job = s.env.cell(cap, lock, Some(s.job_type.clone()), j.data());
        let refund = s.refund_output(cap - TIP - MAX_FEE);
        assert_lock_error(s.run(&job, 0, TIP, 0, vec![refund]), 5);
    }
}

#[test]
fn job_lock_bad_job_data_rejected() {
    // A job-lock cell without the job type (so its data was never checked) and data that is no `Job`.
    let mut s = setup();
    let data = Bytes::from_static(b"not a job");
    let cap = min_capacity(&s.job_lock, None, data.len()) + 10 * CKB;
    let job = s.env.cell(cap, s.job_lock.clone(), None, data);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    assert_lock_error(s.run(&job, 0, TIP, 0, vec![refund]), 6);
    // a truncated job
    let j = s.job(Trigger::OnDemand, 1);
    let d = j.data();
    let job = s.env.cell(cap, s.job_lock.clone(), None, d.slice(0..d.len() - 1));
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    assert_lock_error(s.run(&job, 0, TIP, 0, vec![refund]), 6);
}

#[test]
fn job_lock_short_config_data_rejected() {
    let mut s = setup();
    let (cell, data) = s.env.ctx.get_cell(&s.config).unwrap();
    let short = s.env.ctx.create_cell(cell, data.slice(0..40));
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    let tx = s.run_tx(&op, 0, TIP, 0, vec![refund]);
    let tx = S::replace_dep(tx, &s.config, Some(&short));
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 16);
}

#[test]
fn job_registry_dep_short_args_ok() {
    // The registry dep is runner-owned with 32-byte dual-lock args (owner = runner).
    let mut s = setup();
    let (cell, data) = s.env.ctx.get_cell(&s.registry).unwrap();
    let short = s.env.dual_lock_script_short(&s.service.lock_hash());
    let reg = s.env.ctx.create_cell(cell.as_builder().lock(short).build(), data);
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    let tx = s.run_tx(&op, 0, TIP, 0, vec![refund]);
    let tx = S::replace_dep(tx, &s.registry, Some(&reg));
    s.env.verify_signed(tx, &[&s.service]).expect("32-byte registry lock args");
}

#[test]
fn job_type_args_length_rejected() {
    let mut s = setup();
    let op = s.env.job_type.clone();
    let job_type = s.env.script(&op, Bytes::from(vec![0x5e; 31]));
    let j = s.job(Trigger::OnDemand, 1);
    let cap = j.required_capacity(&s.job_lock, &job_type);
    let wallet = s.env.cell(WALLET, s.user.lock.clone(), None, Bytes::new());
    let tx = tx_with(
        vec![s.env.input(&wallet, 0)],
        vec![
            (output(cap, s.job_lock.clone(), Some(job_type)), j.data()),
            (output(WALLET - cap - FEE, s.user.lock.clone(), None), Bytes::new()),
        ],
    );
    assert_script_error(s.env.verify_signed(tx, &[&s.user]), "Outputs[0].Type", 5);
}

#[test]
fn job_type_two_new_jobs_one_group_rejected() {
    // F-CON-007: one job input or output per service group in a transaction; two new jobs of one service
    // must be created in separate transactions.
    let mut s = setup();
    let j = s.job(Trigger::OnDemand, 1);
    let cap = s.required(&j);
    let wallet = s.env.cell(WALLET, s.user.lock.clone(), None, Bytes::new());
    let tx = tx_with(
        vec![s.env.input(&wallet, 0)],
        vec![
            s.job_output(cap, &j),
            s.job_output(cap, &j),
            (output(WALLET - 2 * cap - FEE, s.user.lock.clone(), None), Bytes::new()),
        ],
    );
    assert_script_error(s.env.verify_signed(tx, &[&s.user]), "Outputs[0].Type", 9);
}

// --- plain refund and tip outputs -----------------------------------------------------------------------

impl S {
    /// A type script that needs an input of the runner on every spend (`csr-dual-lock` used as a type script).
    fn runner_type(&mut self) -> Script {
        let runner = self.service.lock_hash();
        self.env.dual_lock_script_short(&runner)
    }
}

#[test]
fn job_lock_refund_with_type_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let rest = cap - TIP - MAX_FEE;
    let t = s.runner_type();
    let typed = (output(rest, s.user.lock.clone(), Some(t.clone())), Bytes::new());
    assert_lock_error(s.run(&op, 0, TIP, 0, vec![typed]), 20);
    // a typed cell at the job's index, and a plain one that alone covers the refund sum
    let (op, _) = s.live_job(&j);
    let user = s.user.lock.clone();
    let w = s.env.cell(WALLET, s.service.lock.clone(), None, Bytes::new());
    let tx = s.run_tx(&op, 0, TIP, 0, vec![(output(rest, user.clone(), Some(t)), Bytes::new())]);
    let tx = tx
        .as_advanced_builder()
        .input(s.env.input(&w, 0))
        .output(output(rest, user, None))
        .output_data(Bytes::new().pack())
        .build();
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 20);
}

#[test]
fn job_lock_refund_with_data_rejected() {
    let mut s = setup();
    let j = s.job(Trigger::OnDemand, 1);
    for len in [1usize, 100] {
        let (op, cap) = s.live_job(&j);
        let with_data = (output(cap - TIP - MAX_FEE, s.user.lock.clone(), None), Bytes::from(vec![1u8; len]));
        assert_lock_error(s.run(&op, 0, TIP, 0, vec![with_data]), 20);
    }
}

#[test]
fn job_lock_tip_with_type_rejected() {
    // Only plain cells count as a tip.
    let mut s = setup();
    let t = s.runner_type();
    let j = s.job(Trigger::OnDemand, 1);
    for (type_, data) in [(Some(t), Bytes::new()), (None, Bytes::from_static(b"x"))] {
        let (op, cap) = s.live_job(&j);
        let refund = s.refund_output(cap - TIP - MAX_FEE);
        let tx = s.run_tx(&op, 0, TIP, 0, vec![refund]);
        let mut outs: Vec<_> = tx.outputs().into_iter().collect();
        let mut datas: Vec<_> = tx.outputs_data().into_iter().collect();
        outs[1] = output(PAYOUT + TIP, s.payout.clone(), type_);
        datas[1] = data.pack();
        let tx = tx.as_advanced_builder().set_outputs(outs).set_outputs_data(datas).build();
        assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 21);
    }
}

#[test]
fn job_lock_tip_by_unwrapping_typed_cell_rejected() {
    // The payout's total must grow, not only its plain cells.
    let mut s = setup();
    let j = s.job(Trigger::OnDemand, 1);
    let (op, cap) = s.live_job(&j);
    let t = s.env.always_success_script(b"any type");
    let typed = s.env.cell(PAYOUT, s.payout.clone(), Some(t.clone()), Bytes::new());
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    let tx = s.run_tx(&op, 0, 0, TIP, vec![refund]);
    let unwrap = tx.as_advanced_builder().input(s.env.input(&typed, 0));
    let tx = unwrap.output(output(PAYOUT, s.payout.clone(), None)).output_data(Bytes::new().pack()).build();
    assert_lock_error(s.env.verify_signed(tx, &[&s.service]), 11);
    // control: a typed cell that stays typed does not disturb a plain tip
    let (op, cap) = s.live_job(&j);
    let refund = s.refund_output(cap - TIP - MAX_FEE);
    let tx = s.run_tx(&op, 0, TIP, 0, vec![refund]);
    let keep = tx.as_advanced_builder().input(s.env.input(&typed, 0));
    let tx = keep.output(output(PAYOUT, s.payout.clone(), Some(t))).output_data(Bytes::new().pack()).build();
    s.env.verify_signed(tx, &[&s.service]).expect("typed cell kept, plain tip");
}

// --- refund path: the outputs protect the refund, no signature needed -----------------------------------------

#[test]
fn job_lock_refund_path_short_refund_rejected() {
    // The outputs must pay the whole refund, also when a cell of the refund lock (here anyone-can-pay) is an input.
    let mut s = setup();
    let other = s.env.new_key();
    let acp = s.env.acp_lock(&s.user);
    let mut j = s.job(Trigger::OnDemand, 1);
    j.refund_lock_hash = acp.calc_script_hash().unpack();
    let payable = 100 * CKB;
    for (since, code) in [(EXPIRY_BLOCK - 1, 14), (EXPIRY_BLOCK, 13)] {
        let (op, cap) = s.live_job(&j);
        let c = s.env.cell(payable, acp.clone(), None, Bytes::new());
        let tx = tx_with(
            vec![s.env.input(&op, since::abs_block(since)), s.env.input(&c, 0)],
            vec![
                (output(payable + 1, acp.clone(), None), Bytes::new()),
                (output(cap - 1 - FEE, other.lock.clone(), None), Bytes::new()),
            ],
        );
        assert_lock_error(s.env.verify(tx), code);
    }
    // 1 shannon short, typed, with data, at another index
    let user = s.user.lock.clone();
    let t = s.env.always_success_script(b"any type");
    let j = s.job(Trigger::OnDemand, 1);
    let cap = s.required(&j);
    let full = cap - MAX_FEE;
    let other_out = (output(61 * CKB, other.lock.clone(), None), Bytes::new());
    for (outs, code) in [
        (vec![(output(full - 1, user.clone(), None), Bytes::new())], 13),
        (vec![(output(full, user.clone(), Some(t)), Bytes::new())], 20),
        (vec![(output(full, user.clone(), None), Bytes::from_static(b"x"))], 20),
        (vec![other_out, (output(full, user.clone(), None), Bytes::new())], 19),
    ] {
        let (op, _) = s.live_job(&j);
        let payer = s.env.cell(WALLET, other.lock.clone(), None, Bytes::new());
        let inputs = vec![s.env.input(&op, since::abs_block(EXPIRY_BLOCK)), s.env.input(&payer, 0)];
        assert_lock_error(s.env.verify_signed(tx_with(inputs, outs), &[&other]), code);
    }
}

#[test]
fn job_lock_refund_path_full_refund_ok() {
    // No input of the refund lock and no signature at all: exactly the capacity minus the fee limit comes back.
    let mut s = setup();
    for trigger in [Trigger::OnDemand, Trigger::Every(10)] {
        let j = s.job(trigger, 1);
        let (op, cap) = s.live_job(&j);
        let tx = tx_with(vec![s.env.input(&op, since::abs_block(EXPIRY_BLOCK))], vec![s.refund_output(cap - MAX_FEE)]);
        s.env.verify(tx).expect("refund without a signature");
    }
    // several runs left: everything is refunded
    let j = s.job(Trigger::Every(10), 3);
    let (op, cap) = s.live_job(&j);
    let tx = tx_with(vec![s.env.input(&op, since::abs_block(EXPIRY_BLOCK))], vec![s.refund_output(cap - FEE)]);
    s.env.verify(tx).expect("refund of the remaining runs");
}

// --- job type: updates and payload size --------------------------------------------------------------------

#[test]
fn job_type_update_lock_change_rejected() {
    // The output of an update has the lock of the input.
    let mut s = setup();
    let j = s.job(Trigger::Every(0), 2);
    let cap = s.required(&j) + 10 * CKB;
    let op = s.env.cell(cap, s.user.lock.clone(), Some(s.job_type.clone()), j.data());
    let tx = tx_with(vec![s.env.input(&op, 0)], vec![s.job_output(cap - FEE, &j.next_run())]);
    assert_script_error(s.env.verify_signed(tx, &[&s.user]), "Inputs[0].Type", 12);
}

#[test]
fn job_type_update_unfunded_rejected() {
    // The output of an update holds the full funding of its remaining runs.
    let mut s = setup();
    let mut j = s.job(Trigger::Every(0), 2);
    j.tip_shannons = 10_000 * CKB;
    let user = s.user.lock.clone();
    let next = j.next_run();
    let need = next.required_capacity(&user, &s.job_type);
    let bare = min_capacity(&user, Some(&s.job_type), next.data().len());
    for (cap_out, ok) in [(bare, false), (need - 1, false), (need, true)] {
        let cap = j.required_capacity(&user, &s.job_type);
        let op = s.env.cell(cap, user.clone(), Some(s.job_type.clone()), j.data());
        let tx = tx_with(
            vec![s.env.input(&op, 0)],
            vec![
                (output(cap_out, user.clone(), Some(s.job_type.clone())), next.data()),
                (output(cap - cap_out - FEE, user.clone(), None), Bytes::new()),
            ],
        );
        let res = s.env.verify_signed(tx, &[&s.user]);
        if ok {
            res.expect("exactly funded");
        } else {
            assert_script_error(res, "Inputs[0].Type", 8);
        }
    }
}

#[test]
fn job_type_update_funded_run_ok() {
    // Every run of a job with exactly the required capacity takes the whole tip and fee and still passes.
    let mut s = setup();
    let mut j = s.job(Trigger::Every(10), 3);
    let mut cap = s.required(&j);
    while j.remaining_runs > 1 {
        let op = s.env.cell(cap, s.job_lock.clone(), Some(s.job_type.clone()), j.data());
        cap -= TIP + MAX_FEE;
        j = j.next_run();
        assert_eq!(cap, s.required(&j));
        let next = s.job_output(cap, &j);
        s.run(&op, since::rel_block(10), TIP, 0, vec![next]).expect("funded run");
    }
}

/// `csr-job-type`'s payload limit, from its own source.
#[path = "../../csr-job-type/src/job.rs"]
#[allow(dead_code)]
mod job_source;
use csr_contract_tests::mol;

/// A job of `user` with a payload of `len` bytes that differ from each other.
fn large_job(s: &S, trigger: Trigger, runs: u32, len: usize) -> JobFields {
    JobFields { payload: (0..len).map(|i| (i % 251) as u8).collect(), ..s.job(trigger, runs) }
}

#[test]
fn job_type_payload_over_limit_rejected() {
    let mut s = setup();
    for (extra, ok) in [(0, true), (1, false), (134_464, false)] {
        let j = large_job(&s, Trigger::Every(1), 2, job_source::JOB_PAYLOAD_MAX + extra);
        let cap = s.required(&j);
        let w = s.env.cell(cap + WALLET, s.user.lock.clone(), None, Bytes::new());
        let change = (output(WALLET - FEE, s.user.lock.clone(), None), Bytes::new());
        let tx = tx_with(vec![s.env.input(&w, 0)], vec![s.job_output(cap, &j), change]);
        let res = s.env.verify_signed(tx, &[&s.user]);
        if ok {
            res.expect("payload at the limit");
        } else {
            assert_script_error(res, "Outputs[0].Type", 11);
        }
    }
}

#[test]
fn job_lock_settle_at_payload_limit_ok() {
    let mut s = setup();
    // twice the limit still works, so the limit leaves a margin
    for len in [job_source::JOB_PAYLOAD_MAX, 2 * job_source::JOB_PAYLOAD_MAX] {
        let j = large_job(&s, Trigger::Every(1), 2, len);
        let (op, cap) = s.live_job(&j);
        let rest = cap - TIP - MAX_FEE;
        let next = s.job_output(rest, &j.next_run());
        let cycles = s.run(&op, since::rel_block(1), TIP, 0, vec![next]).expect("run with recreation");
        println!("Every run with recreation, payload {len} bytes: {cycles} cycles");
        let j = j.next_run();
        let (op, cap) = s.live_job(&j);
        let refund = s.refund_output(cap - TIP - MAX_FEE);
        s.run(&op, since::rel_block(1), TIP, 0, vec![refund]).expect("last run");
    }
    // every byte is compared, also the last one before `remaining_runs` and those at chunk borders
    let j = large_job(&s, Trigger::Every(1), 2, job_source::JOB_PAYLOAD_MAX);
    let data = j.next_run().data().to_vec();
    for at in [0, 1023, 1024, 1025, data.len() / 2, data.len() - 5] {
        let (op, cap) = s.live_job(&j);
        let mut changed = data.clone();
        changed[at] ^= 1;
        let out = (output(cap - TIP - MAX_FEE, s.job_lock.clone(), Some(s.job_type.clone())), Bytes::from(changed));
        assert_lock_error(s.run(&op, since::rel_block(1), TIP, 0, vec![out]), 12);
    }
}
