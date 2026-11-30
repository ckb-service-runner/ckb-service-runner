// CKB-VM part of the pass 5 PoCs: checks transactions from the runner tests with the real scripts. Cells are placed
// at the out points that the transactions name. Amounts are the real ones, not the ones the RPC claimed.
#![allow(dead_code)]
use ckb_testtool::bytes::Bytes;
use ckb_testtool::ckb_crypto::secp::Privkey;
use ckb_testtool::ckb_hash::{blake2b_256, new_blake2b};
use ckb_testtool::ckb_types::core::{Capacity, ScriptHashType, TransactionBuilder};
use ckb_testtool::ckb_types::packed::{Byte, CellDep, CellInput, CellOutput, OutPoint, OutPointVec, Script, Transaction, WitnessArgs};
use ckb_testtool::ckb_types::{prelude::*, H256};
use csr_contract_tests::*;

fn hexv(s: &str) -> Vec<u8> {
    let s = s.trim_start_matches("0x");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// A hex field of the flat JSON file that the runner test wrote.
fn field(json: &str, k: &str) -> Vec<u8> {
    let at = json.find(&format!("\"{k}\":\"")).unwrap() + k.len() + 4;
    hexv(json[at..].split('"').next().unwrap())
}

fn op(b: u8) -> OutPoint {
    OutPoint::new_builder().tx_hash([b; 32].pack()).build()
}

fn out(cap: u64, lock: &Script, ty: Option<Script>) -> CellOutput {
    CellOutput::new_builder().capacity(Capacity::shannons(cap).pack()).lock(lock.clone()).type_(ty.pack()).build()
}

fn script(code_hash: [u8; 32], ht: ScriptHashType, args: Vec<u8>) -> Script {
    Script::new_builder().code_hash(code_hash.pack()).hash_type(Byte::new(ht as u8)).args(Bytes::from(args).pack()).build()
}

/// Puts the system lock (with its real type hash) and its data at 0xa1 and 0xa2, and `extra` at 0xa3.
fn system_cells(env: &mut Env, any: &Script, extra: Bytes) {
    let mut type_id = [0u8; 32];
    type_id[25..].copy_from_slice(b"TYPE_ID");
    let args = hexv("8536c9d5d908bd89fc70099e4284870708b6632356aad98734fcf43f6f71c304");
    let ty = script(type_id, ScriptHashType::Type, args);
    let data = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/secp256k1_data")).unwrap();
    env.ctx.create_cell_with_out_point(op(0xa1), out(1, any, Some(ty)), load_secp256k1_lock());
    env.ctx.create_cell_with_out_point(op(0xa2), out(1, any, None), data.into());
    env.ctx.create_cell_with_out_point(op(0xa3), out(1, any, None), extra);
}

fn group_data() -> Bytes {
    OutPointVec::new_builder().push(op(0xa1)).push(op(0xa2)).push(op(0xa3)).build().as_bytes()
}

/// Puts the cells that the deps of `tx` name; `code` is the data of code deps.
fn dep_cells(env: &mut Env, tx: &Transaction, any: &Script, code: Bytes) {
    for d in tx.raw().cell_deps() {
        let data = if d.dep_type() == Byte::new(1) { group_data() } else { code.clone() };
        env.ctx.create_cell_with_out_point(d.out_point(), out(1, any, None), data);
    }
}

fn short(e: impl std::fmt::Debug) -> String {
    format!("{e:?}").chars().take(130).collect()
}

/// Signs input group `0..1` with a system lock key.
fn sign0(tx: Transaction, key: &Privkey) -> Transaction {
    let w = |l: Vec<u8>| WitnessArgs::new_builder().lock(Some(Bytes::from(l)).pack()).build().as_bytes();
    let empty = w(vec![0; 65]);
    let mut h = new_blake2b();
    h.update(tx.calc_tx_hash().as_slice());
    h.update(&(empty.len() as u64).to_le_bytes());
    h.update(&empty);
    let mut d = [0u8; 32];
    h.finalize(&mut d);
    let sig = key.sign_recoverable(&H256::from(d)).unwrap().serialize();
    let mut ws: Vec<_> = tx.witnesses().into_iter().collect();
    if ws.is_empty() {
        ws.push(Bytes::new().pack());
    }
    ws[0] = w(sig).pack();
    tx.as_builder().witnesses(ws.pack()).build()
}

#[test]
fn p5_1_the_real_locks_accept_the_theft() {
    let json = std::fs::read_to_string(std::env::var("P5_1_OUT").unwrap()).unwrap();
    let tx = Transaction::from_slice(&field(&json, "tx")).unwrap();
    let runner = Script::from_slice(&field(&json, "runner")).unwrap();
    let attacker = Script::from_slice(&field(&json, "attacker")).unwrap();
    let verify = |tx: &Transaction| {
        let mut env = Env::new();
        env.ctx.create_cell_with_out_point(op(0x11), out(100_000 * CKB, &runner, None), Bytes::new());
        env.ctx.create_cell_with_out_point(op(0x21), out(200 * CKB, &attacker, None), Bytes::new());
        system_cells(&mut env, &runner, Bytes::new());
        dep_cells(&mut env, tx, &runner, Bytes::new());
        env.ctx.verify_tx(&tx.clone().into_view(), MAX_CYCLES)
    };
    let sum: u64 = tx.raw().outputs().into_iter().map(|o| -> u64 { o.capacity().unpack() }).sum();
    assert!(sum < 100_200 * CKB);
    let cycles = verify(&tx).expect("both locks accept");
    println!("accepted with {cycles} cycles; outputs {sum} of {} shannons", 100_200 * CKB);
    // Control: without the attacker's own signature, the attacker's input is refused.
    let mut w: Vec<_> = tx.witnesses().into_iter().collect();
    w[1] = Bytes::new().pack();
    let e = verify(&tx.as_builder().witnesses(w.pack()).build()).unwrap_err();
    println!("control without the attacker's signature: {}", short(&e));
    assert!(short(&e).contains("Inputs[1].Lock"));
}

#[test]
fn p5_2_the_new_cell_cannot_be_spent_by_its_owner() {
    let json = std::fs::read_to_string(std::env::var("P5_2_OUT").unwrap()).unwrap();
    let trap: Bytes = std::fs::read(std::env::var("CSR_POC_TRAP").unwrap()).unwrap().into();
    let tx = Transaction::from_slice(&field(&json, "tx")).unwrap();
    let owner = Script::from_slice(&field(&json, "owner")).unwrap();
    let manifest_code = load_contract("csr-service-manifest");
    let manifest_type = script(blake2b_256(&manifest_code), ScriptHashType::Data2, vec![0x44; 32]);
    let mut env = Env::new();
    env.ctx.create_cell_with_out_point(op(0x51), out(1_000 * CKB, &owner, Some(manifest_type)), field(&json, "manifest").into());
    env.ctx.create_cell_with_out_point(op(0x52), out(50_000 * CKB, &owner, None), Bytes::new());
    system_cells(&mut env, &owner, trap);
    dep_cells(&mut env, &tx, &owner, manifest_code);
    let sum: u64 = tx.raw().outputs().into_iter().map(|o| -> u64 { o.capacity().unpack() }).sum();
    assert!(sum < 51_000 * CKB);
    let cycles = env.ctx.verify_tx(&tx.clone().into_view(), MAX_CYCLES).expect("accepted");
    println!("publish transaction accepted with {cycles} cycles");

    // The publisher spends output `i` of that transaction with a correct signature.
    let key = Privkey::from_slice(&[0x33; 32]);
    let hash = tx.calc_tx_hash();
    let group = tx.raw().cell_deps().into_iter().find(|d| d.dep_type() == Byte::new(1)).unwrap();
    for i in [1u32, 0] {
        let cell = OutPoint::new_builder().tx_hash(hash.clone()).index(i).build();
        let o = tx.raw().outputs().get(i as usize).unwrap();
        let data = tx.raw().outputs_data().get(i as usize).unwrap().raw_data();
        env.ctx.create_cell_with_out_point(cell.clone(), o, data);
        let spend = TransactionBuilder::default()
            .cell_dep(CellDep::new_builder().out_point(group.out_point()).dep_type(Byte::new(1)).build())
            .input(CellInput::new(cell, 0))
            .output(out(900 * CKB, &owner, None))
            .output_data(Bytes::new().pack())
            .build()
            .data();
        let r = env.ctx.verify_tx(&sign0(spend, &key).into_view(), MAX_CYCLES);
        println!("owner spends output {i}: {}", r.as_ref().map(|c| format!("accepted ({c} cycles)")).unwrap_or_else(short));
        assert_eq!(r.is_ok(), i == 1);
    }
}

#[test]
fn p5_4_the_a8_contracts_accept_the_spend() {
    let dir = std::env::var("A8_DIR").unwrap();
    let load = |n: &str| -> Bytes { std::fs::read(format!("{dir}/{n}")).unwrap().into() };
    let (dual, registry) = (load("csr-dual-lock"), load("csr-registry"));
    let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    // The code hashes of runner/src/testdata/deployments-testnet-a8.json.
    assert_eq!(hex(blake2b_256(&dual)), "e81c8076b9fd9e18e2394a5933f841b6ce924d398d52bdcd26f876378a7feb76");
    assert_eq!(hex(blake2b_256(&registry)), "411aceb357a61684226169902cab2ccf64f470f0aaf93687d7cd2904f3c741d8");

    let mut env = Env::new();
    let key = Privkey::from_slice(&[0x33; 32]);
    let pubkey = key.pubkey().unwrap().serialize();
    let sighash: [u8; 32] = hexv("9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8").try_into().unwrap();
    let runner = script(sighash, ScriptHashType::Type, blake160(&pubkey).to_vec());
    let h: [u8; 32] = runner.calc_script_hash().unpack();
    let reg_lock = script(blake2b_256(&dual), ScriptHashType::Data2, [h, h].concat());
    let reg_type = script(blake2b_256(&registry), ScriptHashType::Data2, vec![0x58; 32]);
    let attacker = script(sighash, ScriptHashType::Type, vec![0x66; 20]);
    env.ctx.create_cell_with_out_point(op(0x11), out(1_000 * CKB, &runner, None), Bytes::new());
    env.ctx.create_cell_with_out_point(op(0x61), out(545 * CKB, &reg_lock, Some(reg_type)), vec![0u8; 373].into());
    env.ctx.create_cell_with_out_point(op(0x71), out(1, &runner, None), dual);
    env.ctx.create_cell_with_out_point(op(0x72), out(1, &runner, None), registry);
    system_cells(&mut env, &runner, Bytes::new());
    env.ctx.create_cell_with_out_point(op(0x73), out(1, &runner, None), group_data());
    let code = |b: u8, t: u8| CellDep::new_builder().out_point(op(b)).dep_type(Byte::new(t)).build();
    // The part of the settlement that concerns the registration: the runner's wallet input and the registration in,
    // the wallet and the attacker's output out. The job cell is left out.
    let tx = TransactionBuilder::default()
        .cell_deps(vec![code(0x73, 1), code(0x71, 0), code(0x72, 0)])
        .inputs(vec![CellInput::new(op(0x11), 0), CellInput::new(op(0x61), 0)])
        .output(out(1_000 * CKB - 1000, &runner, None))
        .output_data(Bytes::new().pack())
        .output(out(545 * CKB, &attacker, None))
        .output_data(Bytes::new().pack())
        .build()
        .data();
    let signed = sign0(tx.clone(), &key);
    let cycles = env.ctx.verify_tx(&signed.into_view(), MAX_CYCLES).expect("accepted");
    println!("A8 registration spent with only the wallet signature: {cycles} cycles");
    // Control: without the wallet input nothing allows the spend.
    let alone = tx.as_builder().raw(
        TransactionBuilder::default()
            .cell_deps(vec![code(0x73, 1), code(0x71, 0), code(0x72, 0)])
            .input(CellInput::new(op(0x61), 0))
            .output(out(545 * CKB - 1000, &attacker, None))
            .output_data(Bytes::new().pack())
            .build().data().raw(),
    ).build();
    let e = env.ctx.verify_tx(&alone.into_view(), MAX_CYCLES).unwrap_err();
    println!("control without the wallet input: {}", short(&e));
}
