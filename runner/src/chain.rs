//! On-chain flows: the runner wallet, the registration, job runs and transaction submission.
//!
//! The runner wallet is the set of plain cells of the runner's own secp256k1 lock (`blake160` of the
//! service key). CSR builds and signs every transaction itself with the service key (decision D-A8-1); the
//! operator only funds the wallet and signs the stake consent text in its own wallet.

use crate::config::Config;
use crate::db::Db;
use crate::failure::Failure;
use crate::jobs::Exclusion;
use crate::journal;
use crate::node::r2::expected_chain;
use crate::node::rpc::{hex_u64, RpcClient, RpcError};
use crate::presign;
use ckb_hash::blake2b_256;
use ckb_jsonrpc_types as json;
use ckb_types::{
    bytes::Bytes,
    core::{DepType, ScriptHashType, TransactionBuilder, TransactionView},
    h256,
    packed::{self, CellDep, CellInput, CellOutput, OutPoint, Script, WitnessArgs},
    prelude::*,
    H256,
};
use serde_json::{json, Value};
use std::path::Path;

pub const CKB: u64 = 100_000_000;
/// Fee reserve when picking runner wallet cells; the exact fee comes out of the change.
pub(crate) const FEE_RESERVE: u64 = 1_000_000;

const SIGHASH_CODE_HASH: H256 =
    h256!("0x9bd7e06f3ecf4be0f2fcd2188b23f1b9fcc88e5d4b65a8637b17723bbda3cce8");

pub fn sighash_lock(args: &[u8]) -> Script {
    Script::new_builder()
        .code_hash(SIGHASH_CODE_HASH.pack())
        .hash_type(packed::Byte::new(ScriptHashType::Type as u8))
        .args(Bytes::copy_from_slice(args).pack())
        .build()
}

fn script_hash(s: &Script) -> H256 {
    s.calc_script_hash().unpack()
}

fn hx(b: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(b))
}

/// Occupied capacity in shannons (1 byte = 1 CKB shannon-unit of 1e8).
pub(crate) fn occupied(lock: &Script, type_: Option<&Script>, data_len: usize) -> u64 {
    let script = |s: &Script| 32 + 1 + s.args().raw_data().len() as u64;
    (8 + script(lock) + type_.map(script).unwrap_or(0) + data_len as u64).saturating_mul(CKB)
}

/// `N` or `N.NNNNNNNN` CKB to shannons.
pub fn ckb_to_shannons(s: &str) -> Result<u64, String> {
    let bad = || format!("bad CKB amount '{s}'");
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    if frac.len() > 8 || (int.is_empty() && frac.is_empty()) {
        return Err(bad());
    }
    let int: u64 = if int.is_empty() {
        0
    } else {
        int.parse().map_err(|_| bad())?
    };
    let frac: u64 = if frac.is_empty() {
        0
    } else {
        format!("{frac:0<8}").parse().map_err(|_| bad())?
    };
    int.checked_mul(CKB)
        .and_then(|v| v.checked_add(frac))
        .ok_or_else(bad)
}

/// Longest attestation lifetime beyond the monitor clock the contracts accept (D24 A): 8 days.
pub const MAX_ATTESTATION_LIFETIME_MS: u64 = 8 * 86_400_000;

/// Minimum registration stake (`spec/registry.md`, stake rule 3): 10,000 CKB.
pub const MIN_STAKE: u64 = 1_000_000_000_000;

/// Type script code hash of the Nervos DAO (hash type `type`, empty args; the same on every chain).
const DAO_TYPE_CODE_HASH: H256 =
    h256!("0x82d76d1b75fe2fd9a27dfbaa65a039221a380d76c926f378d3f81cf3e7e13f2e");

/// A stake out point `0x<64 hex>:<index decimal>` (hex in any case) → the lower-case form.
pub fn parse_stake(s: &str) -> Result<String, String> {
    let bad = || format!("bad stake out point '{s}': expected 0x<64 hex tx hash>:<index>");
    let (h, i) = s.trim().split_once(':').ok_or_else(bad)?;
    let h = h.strip_prefix("0x").ok_or_else(bad)?;
    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad());
    }
    if i.is_empty() || !i.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let i: u32 = i.parse().map_err(|_| bad())?;
    Ok(format!("0x{}:{i}", h.to_ascii_lowercase()))
}

/// Why a cell is not a valid stake (stake rules 2–3: a Nervos DAO deposit of at least `MIN_STAKE`), or
/// `None` if it is. Who owns it is checked by the consent (rule 4).
fn stake_problem(out: &CellOutput, data: &[u8]) -> Option<String> {
    let dao = out.type_().to_opt().is_some_and(|t| {
        t.code_hash().as_slice() == DAO_TYPE_CODE_HASH.as_bytes()
            && t.hash_type().as_slice() == [ScriptHashType::Type as u8]
            && t.args().raw_data().is_empty()
    });
    if !dao || data != [0u8; 8] {
        return Some("the stake is not a Nervos DAO deposit".into());
    }
    let cap: u64 = out.capacity().unpack();
    if cap < MIN_STAKE {
        return Some(format!(
            "the stake holds {} CKB, below the minimum of {} CKB",
            cap as f64 / CKB as f64,
            MIN_STAKE / CKB
        ));
    }
    None
}

/// The 20 lock args of a `secp256k1_blake160_sighash_all` lock in the `type` form (what a wallet's
/// "Sign message" key controls); `None` for any other lock.
fn sighash_args(lock: &Script) -> Option<[u8; 20]> {
    (lock.code_hash().as_slice() == SIGHASH_CODE_HASH.as_bytes()
        && lock.hash_type().as_slice() == [ScriptHashType::Type as u8])
    .then(|| lock.args().raw_data().as_ref().try_into().ok())
    .flatten()
}

pub(crate) fn out_point_str(op: &OutPoint) -> String {
    let i: u32 = op.index().unpack();
    format!("{}:{i}", hx(op.tx_hash().as_slice()))
}

pub(crate) fn out_point_from(tx_hash: &str, index: u32) -> Result<OutPoint, String> {
    let hash: H256 = tx_hash
        .trim_start_matches("0x")
        .parse()
        .map_err(|e| format!("bad tx hash {tx_hash}: {e}"))?;
    Ok(OutPoint::new_builder()
        .tx_hash(hash.pack())
        .index(Pack::<packed::Uint32>::pack(&index))
        .build())
}

/// How cell listings are read. No function may need a complete listing of cells that strangers can create:
/// pages are small, a page that is too big is read again with fewer cells, a listing stops after `pages`
/// pages, and a caller that has found what it needs stops earlier.
#[derive(Clone, Copy, Debug)]
pub struct ListLimits {
    /// Cells per request.
    pub page: u64,
    /// Pages of a wallet or registry listing.
    pub pages: usize,
    /// Pages of the job listing (newest cells first).
    pub job_pages: usize,
}

impl Default for ListLimits {
    fn default() -> ListLimits {
        ListLimits { page: 64, pages: 320, job_pages: 400 }
    }
}

/// The largest data of a job cell that is listed. A job above `JOB_PAYLOAD_MAX` is shown with its reason but
/// never run; cells beyond this size are not listed at all. A page of such cells is read in smaller pages.
const JOB_DATA_MAX: usize = 1024 * 1024;

/// A cell as the node's indexer reports it. It is only a claim: before a key signs, `verified_claim` replaces
/// it by the verified cell.
#[derive(Clone)]
pub struct Cell {
    pub out_point: OutPoint,
    pub capacity: u64,
    pub lock: Script,
    pub type_: Option<Script>,
    pub data: Vec<u8>,
    /// Block that created the cell, and the index of the creating transaction in it (0 = block reward).
    pub block_number: u64,
    pub tx_index: Option<u64>,
}

impl Cell {
    /// A plain cell (no type, no data) with exactly this lock.
    pub(crate) fn is_plain(&self, lock: &Script) -> bool {
        self.lock == *lock && self.type_.is_none() && self.data.is_empty()
    }
}

/// The verified cell at `c.out_point`. A report that differs from it is an error, so that nothing is built on
/// answers of a node that contradicts itself.
pub(crate) async fn verified_claim(
    rpc: &RpcClient,
    c: &Cell,
) -> Result<presign::VerifiedCell, String> {
    let v = presign::verify(rpc, &c.out_point).await?;
    if v.capacity() != c.capacity
        || v.lock() != c.lock
        || v.type_() != c.type_
        || v.data().as_ref() != c.data.as_slice()
    {
        return Err(format!(
            "the node reports the cell {} differently from the transaction that created it; nothing is \
             signed (check the node behind node.rpc_url)",
            out_point_str(&c.out_point)
        ));
    }
    Ok(v)
}

pub(crate) fn parse_cell(c: &Value) -> Result<Cell, String> {
    let lock: json::Script =
        serde_json::from_value(c["output"]["lock"].clone()).map_err(|e| e.to_string())?;
    let type_: Option<json::Script> =
        serde_json::from_value(c["output"]["type"].clone()).map_err(|e| e.to_string())?;
    Ok(Cell {
        out_point: out_point_from(
            c["out_point"]["tx_hash"].as_str().unwrap_or(""),
            hex_u64(&c["out_point"]["index"]).ok_or("bad cell index")? as u32,
        )?,
        capacity: hex_u64(&c["output"]["capacity"]).ok_or("bad cell capacity")?,
        lock: lock.into(),
        type_: type_.map(Into::into),
        data: c["output_data"]
            .as_str()
            .map(|d| hex::decode(d.trim_start_matches("0x")).unwrap_or_default())
            .unwrap_or_default(),
        block_number: hex_u64(&c["block_number"]).unwrap_or(0),
        tx_index: hex_u64(&c["tx_index"]),
    })
}

/// A block reward (output of transaction 0 of a block) cannot be spent before this many epochs have passed.
const CELLBASE_MATURITY_EPOCHS: u64 = 4;

/// Whether a block reward of a block in `block_epoch` (packed `number | index << 24 | length << 40`) can be
/// spent when the tip is in `tip_epoch`. An epoch without a length is never mature.
fn cellbase_mature(block_epoch: u64, tip_epoch: u64) -> bool {
    let parts = |e: u64| (i128::from(e & 0xff_ffff), i128::from((e >> 24) & 0xffff), i128::from(e >> 40));
    let ((bn, bi, bl), (tn, ti, tl)) = (parts(block_epoch), parts(tip_epoch));
    if bl == 0 || tl == 0 {
        return false;
    }
    // tip >= block + 4 epochs, as fractions n + i / l.
    (tn - bn - i128::from(CELLBASE_MATURITY_EPOCHS)) * tl * bl + ti * bl - bi * tl >= 0
}

/// `cells` without the block rewards that cannot be spent yet (or whose block cannot be read). Other cells
/// pass: a plain cell is spendable at once.
pub(crate) async fn mature_cells(rpc: &RpcClient, cells: Vec<Cell>) -> Result<Vec<Cell>, String> {
    if cells.iter().all(|c| c.tx_index != Some(0)) {
        return Ok(cells);
    }
    let tip = rpc
        .call("get_tip_header", json!([]))
        .await
        .map_err(|e| format!("get_tip_header: {e}"))?;
    let tip = hex_u64(&tip["epoch"]).ok_or("bad tip epoch")?;
    let mut known: std::collections::HashMap<u64, bool> = Default::default();
    let mut out = Vec::new();
    for c in cells {
        if c.tx_index != Some(0) {
            out.push(c);
            continue;
        }
        let ok = match known.get(&c.block_number) {
            Some(ok) => *ok,
            None => {
                let h = rpc
                    .call("get_header_by_number", json!([format!("0x{:x}", c.block_number)]))
                    .await
                    .map_err(|e| format!("get_header_by_number: {e}"))?;
                let ok = hex_u64(&h["epoch"]).is_some_and(|e| cellbase_mature(e, tip));
                known.insert(c.block_number, ok);
                ok
            }
        };
        if ok {
            out.push(c);
        }
    }
    Ok(out)
}

/// A deployed script: how to reference it and where its code cell (or dep group) is.
struct Deployed {
    code_hash: H256,
    hash_type: ScriptHashType,
    code_cell: OutPoint,
    dep_type: DepType,
}

impl Deployed {
    fn cell_dep(&self) -> CellDep {
        CellDep::new_builder()
            .out_point(self.code_cell.clone())
            .dep_type(packed::Byte::new(self.dep_type as u8))
            .build()
    }

    fn script(&self, args: &[u8]) -> Script {
        Script::new_builder()
            .code_hash(self.code_hash.pack())
            .hash_type(packed::Byte::new(self.hash_type as u8))
            .args(Bytes::copy_from_slice(args).pack())
            .build()
    }
}

struct Deployments {
    dual: Deployed,
    registry: Deployed,
    job_type: Deployed,
    job_lock: Deployed,
    /// `csr-config-type` (contracts v3); `None` in a v2 deployment, whose config cell is a plain Type ID
    /// cell and whose registry takes the config type hash as args.
    config_type: Option<Deployed>,
    /// `csr-service-manifest`; `None` when the deployment has no manifest script (the catalog is off).
    service_manifest: Option<Deployed>,
    /// Type hash of the registry script of this deployment (args of the job lock).
    registry_type_hash: Vec<u8>,
    /// Args of the config cell's type script (its Type ID, the `config_id`).
    config_type_args: Vec<u8>,
    config_type_hash: H256,
}

impl Deployments {
    /// The type script of the monitor config cell.
    fn config_type_script(&self) -> Script {
        match &self.config_type {
            Some(d) => d.script(&self.config_type_args),
            None => type_id_script(&self.config_type_args),
        }
    }

    /// Args of the registry type script: `config_id` since v3, the config type hash in v2.
    fn registry_args(&self) -> Vec<u8> {
        match self.config_type {
            Some(_) => self.config_type_args.clone(),
            None => self.config_type_hash.as_bytes().to_vec(),
        }
    }
}

fn load_deployed(v: &Value, name: &str, file: &str) -> Result<Deployed, String> {
    let s = &v["scripts"][name];
    let code_hash: H256 = s["code_hash"]
        .as_str()
        .unwrap_or("")
        .trim_start_matches("0x")
        .parse()
        .map_err(|_| format!("{file}: bad {name}.code_hash"))?;
    let hash_type = match s["hash_type"].as_str().unwrap_or("") {
        "data" => ScriptHashType::Data,
        "data1" => ScriptHashType::Data1,
        "data2" => ScriptHashType::Data2,
        "type" => ScriptHashType::Type,
        _ => return Err(format!("{file}: bad {name}.hash_type")),
    };
    let code_cell = out_point_from(
        s["tx_hash"].as_str().unwrap_or(""),
        s["index"].as_u64().unwrap_or(0) as u32,
    )?;
    // `dep_type` is optional and means `code` when absent.
    let dep_type = match s["dep_type"].as_str() {
        None | Some("code") => DepType::Code,
        Some("dep_group") => DepType::DepGroup,
        Some(_) => return Err(format!("{file}: bad {name}.dep_type")),
    };
    Ok(Deployed {
        code_hash,
        hash_type,
        code_cell,
        dep_type,
    })
}

/// The CSR testnet deployment shipped with the runner.
const TESTNET_DEPLOYMENTS: &str = include_str!("../../deployments/testnet.json");

fn load_deployments(cfg: &Config) -> Result<Deployments, String> {
    match cfg.network.as_str() {
        "testnet" => parse_deployments(TESTNET_DEPLOYMENTS, "deployments/testnet.json"),
        "devnet" => {
            let dev = cfg
                .devnet
                .as_ref()
                .ok_or_else(|| "the CSR scripts are not deployed on devnet yet".to_string())?;
            let f = &dev.deployments;
            let text = std::fs::read_to_string(f).map_err(|e| format!("cannot read {f}: {e}"))?;
            parse_deployments(&text, f)
        }
        other => Err(format!("the CSR scripts are not deployed on {other} yet")),
    }
}

fn parse_deployments(text: &str, source: &str) -> Result<Deployments, String> {
    let f = source;
    let v: Value = serde_json::from_str(text).map_err(|e| format!("{f} is not JSON: {e}"))?;
    let hex32 = |x: &Value, what: &str| -> Result<Vec<u8>, String> {
        hex::decode(x.as_str().unwrap_or("").trim_start_matches("0x"))
            .ok()
            .filter(|b| b.len() == 32)
            .ok_or_else(|| format!("{f}: bad {what}"))
    };
    let config_type = if v["scripts"]["config_type"].is_null() {
        None
    } else {
        Some(load_deployed(&v, "config_type", f)?)
    };
    let service_manifest = if v["scripts"]["service_manifest"].is_null() {
        None
    } else {
        Some(load_deployed(&v, "service_manifest", f)?)
    };
    let d = Deployments {
        service_manifest,
        dual: load_deployed(&v, "dual_lock", f)?,
        registry: load_deployed(&v, "registry", f)?,
        job_type: load_deployed(&v, "job_type", f)?,
        job_lock: load_deployed(&v, "job_lock", f)?,
        config_type,
        registry_type_hash: hex32(&v["registry_type_hash"], "registry_type_hash")?,
        config_type_args: hex32(&v["config_cell"]["type_args"], "config_cell.type_args")?,
        config_type_hash: H256::from_slice(&hex32(
            &v["config_cell"]["type_hash"],
            "config_cell.type_hash",
        )?)
        .map_err(|_| format!("{f}: bad config_cell.type_hash"))?,
    };
    // A v3 deployment is checked for consistency: the hashes follow from the scripts and the config id.
    if d.config_type.is_some() {
        if script_hash(&d.config_type_script()) != d.config_type_hash {
            return Err(format!(
                "{f}: config_cell.type_hash is not the hash of csr-config-type with config_cell.type_args"
            ));
        }
        let registry = d.registry.script(&d.registry_args());
        if script_hash(&registry).as_bytes() != d.registry_type_hash.as_slice() {
            return Err(format!(
                "{f}: registry_type_hash is not the hash of the registry script with config_cell.type_args"
            ));
        }
    }
    Ok(d)
}

/// Transaction 1 of the testnet genesis block; output 0 is the secp256k1_blake160_sighash_all dep group.
const TESTNET_SECP_DEP_GROUP: H256 =
    h256!("0xf8de3bb47d055cdf460d93a2a6e1b05f7432f9777c8c474abf4eec1d4aee5d37");
/// Transaction 1 of the mainnet genesis block; output 0 is the secp256k1_blake160_sighash_all dep group.
const MAINNET_SECP_DEP_GROUP: H256 =
    h256!("0x71a7ba8fc96349fea0ed3a5c47992e3b4084b031a42264a018e0072e8172e46c");

fn dep_group(tx_hash: packed::Byte32, index: u32) -> CellDep {
    CellDep::new_builder()
        .out_point(
            OutPoint::new_builder()
                .tx_hash(tx_hash)
                .index(Pack::<packed::Uint32>::pack(&index))
                .build(),
        )
        .dep_type(packed::Byte::new(DepType::DepGroup as u8))
        .build()
}

/// Cell dep of the secp256k1_blake160 dep group: built in for testnet and mainnet (the node is not asked).
/// Every devnet has its own genesis block, so there it is found in that block.
pub(crate) async fn secp_dep_of(rpc: &RpcClient, network: &str) -> Result<CellDep, String> {
    match network {
        "testnet" => return Ok(dep_group(TESTNET_SECP_DEP_GROUP.pack(), 0)),
        "mainnet" => return Ok(dep_group(MAINNET_SECP_DEP_GROUP.pack(), 0)),
        "devnet" => {}
        other => return Err(format!("no secp256k1_blake160 dep group is known for {other}")),
    }
    let call = |m: &'static str, p: Value| async move {
        rpc.call(m, p).await.map_err(|e| format!("{m}: {e}"))
    };
    let block = call("get_block_by_number", json!(["0x0"])).await?;
    let block: json::BlockView = serde_json::from_value(block).map_err(|e| e.to_string())?;
    for tx in &block.transactions {
        for (i, data) in tx.inner.outputs_data.iter().enumerate() {
            let Ok(vec) = packed::OutPointVec::from_slice(data.as_bytes()) else {
                continue;
            };
            for member in vec.into_iter() {
                let r = call(
                    "get_live_cell",
                    json!([json::OutPoint::from(member), false]),
                )
                .await?;
                let ty = r["cell"]["output"]["type"].clone();
                let Ok(ty) = serde_json::from_value::<json::Script>(ty) else {
                    continue;
                };
                if script_hash(&Script::from(ty)) == SIGHASH_CODE_HASH {
                    let hash = packed::Transaction::from(tx.inner.clone()).calc_tx_hash();
                    return Ok(dep_group(hash, i as u32));
                }
            }
        }
    }
    Err("secp256k1_blake160 dep group not found in the genesis block".into())
}

/// The manifest type script (empty args) and the cell dep of its code, for the publishing tool.
/// `None` when the deployment has no manifest script (mainnet until it is deployed).
pub fn manifest_deployment(cfg: &Config) -> Result<Option<(Script, CellDep)>, String> {
    if cfg.network == "mainnet" {
        return Ok(None);
    }
    Ok(load_deployments(cfg)?
        .service_manifest
        .map(|d| (d.script(&[]), d.cell_dep())))
}

/// The `csr-service-manifest` type script of the configured deployment (empty args: the search prefix of the
/// catalog scan). `None` when the deployment has no manifest script (mainnet until it is deployed).
pub fn manifest_script(cfg: &Config) -> Result<Option<json::Script>, String> {
    if cfg.network == "mainnet" {
        return Ok(None);
    }
    Ok(load_deployments(cfg)?
        .service_manifest
        .map(|d| json::Script::from(d.script(&[]))))
}

/// Type hash of the configured registry deployment (`registry_type_hash` of `CSR-ATTEST-v2`).
pub fn registry_type_hash(cfg: &Config) -> Result<[u8; 32], String> {
    let d = load_deployments(cfg)?;
    d.registry_type_hash
        .as_slice()
        .try_into()
        .map_err(|_| "bad registry_type_hash".to_string())
}

fn type_id_script(args: &[u8]) -> Script {
    let mut code = [0u8; 32];
    code[25..32].copy_from_slice(b"TYPE_ID");
    Script::new_builder()
        .code_hash(packed::Byte32::from_slice(&code).unwrap())
        .hash_type(packed::Byte::new(ScriptHashType::Type as u8))
        .args(Bytes::copy_from_slice(args).pack())
        .build()
}

/// An output of a prepared transaction.
struct Out {
    lock: Script,
    type_: Option<Script>,
    data: Bytes,
    cap: u64,
}

impl Out {
    fn cell(&self) -> presign::Output {
        (
            CellOutput::new_builder()
                .capacity(Pack::<packed::Uint64>::pack(&self.cap))
                .lock(self.lock.clone())
                .type_(self.type_.clone().pack())
                .build(),
            self.data.clone(),
        )
    }

    fn plain(lock: Script, cap: u64) -> Out {
        Out {
            lock,
            type_: None,
            data: Bytes::new(),
            cap,
        }
    }
}

/// Molecule table: header (total size, field offsets) followed by the fields.
fn mol_table(fields: &[Vec<u8>]) -> Vec<u8> {
    let header = 4 + 4 * fields.len();
    let total = header + fields.iter().map(Vec::len).sum::<usize>();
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

fn mol_bytes(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

/// Registry cell data v3 (molecule `RegistryV3`, `contracts/schemas/csr.mol`, decision D20 A).
#[derive(Debug, Clone, PartialEq)]
pub struct RegistryV3 {
    pub peer_id: String,
    pub service_pubkey: [u8; 33],
    pub payout_lock_hash: [u8; 32],
    pub network: u8,
    /// Out point of the stake deposit: `tx_hash (32) ‖ index (u32 LE)`.
    pub stake: [u8; 36],
    pub expiry_ms: u64,
    /// `r ‖ s ‖ recid` by the monitor over `CSR-ATTEST-v2`.
    pub attestation_sig: [u8; 65],
    /// Empty or `https://host:port` / `http://host:port` (at most 128 bytes).
    pub endpoint: String,
    pub prekeys: Vec<u8>,
}

/// Number of fields of the molecule `RegistryV3` table.
const REGISTRY_V3_FIELDS: usize = 10;

/// The fields of a molecule table with exactly `n` fields (total size and offsets checked).
fn mol_fields(d: &[u8], n: usize) -> Option<Vec<&[u8]>> {
    let u32_at = |o: usize| -> Option<usize> {
        Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?) as usize)
    };
    if u32_at(0)? != d.len() || u32_at(4)? != 4 + 4 * n {
        return None;
    }
    let mut offsets = (0..n)
        .map(|i| u32_at(4 + 4 * i))
        .collect::<Option<Vec<_>>>()?;
    offsets.push(d.len());
    offsets
        .windows(2)
        .map(|w| (w[0] <= w[1]).then(|| d.get(w[0]..w[1])).flatten())
        .collect()
}

/// The content of a molecule `Bytes` (length prefix checked).
fn mol_bytes_of(f: &[u8]) -> Option<&[u8]> {
    let n = u32::from_le_bytes(f.get(..4)?.try_into().ok()?) as usize;
    (f.len() == 4 + n).then(|| &f[4..])
}

impl RegistryV3 {
    pub fn encode(&self) -> Vec<u8> {
        mol_table(&[
            vec![3],
            mol_bytes(self.peer_id.as_bytes()),
            self.service_pubkey.to_vec(),
            self.payout_lock_hash.to_vec(),
            vec![self.network],
            self.stake.to_vec(),
            self.expiry_ms.to_le_bytes().to_vec(),
            self.attestation_sig.to_vec(),
            mol_bytes(self.endpoint.as_bytes()),
            mol_bytes(&self.prekeys),
        ])
    }

    /// Refuses anything but a complete 10-field table with `version = 3` and the schema's field sizes.
    pub fn decode(data: &[u8]) -> Option<RegistryV3> {
        let f = mol_fields(data, REGISTRY_V3_FIELDS)?;
        if f[0] != [3] || f[4].len() != 1 {
            return None;
        }
        Some(RegistryV3 {
            peer_id: String::from_utf8(mol_bytes_of(f[1])?.to_vec()).ok()?,
            service_pubkey: f[2].try_into().ok()?,
            payout_lock_hash: f[3].try_into().ok()?,
            network: f[4][0],
            stake: f[5].try_into().ok()?,
            expiry_ms: u64::from_le_bytes(f[6].try_into().ok()?),
            attestation_sig: f[7].try_into().ok()?,
            endpoint: String::from_utf8(mol_bytes_of(f[8])?.to_vec()).ok()?,
            prekeys: mol_bytes_of(f[9])?.to_vec(),
        })
    }
}

/// A monitor attestation (`CSR-ATTEST-v2`) as written by `csr-dev attest` (and the monitor).
#[derive(Debug)]
pub struct Attestation {
    peer_id: Vec<u8>,
    pubkey: Vec<u8>,
    network: u8,
    expiry_ms: u64,
    stake: [u8; 36],
    registry_type_hash: [u8; 32],
    signature: [u8; 65],
}

fn network_id(name: &str) -> Option<u8> {
    match name {
        "mainnet" => Some(0),
        "testnet" => Some(1),
        "devnet" => Some(2),
        _ => None,
    }
}

impl Attestation {
    pub fn parse(v: &Value) -> Result<Attestation, String> {
        let hex_field = |k: &str, len: usize| -> Result<Vec<u8>, String> {
            let b = hex::decode(v[k].as_str().unwrap_or("").trim_start_matches("0x"))
                .map_err(|_| format!("attestation: {k} is not hex"))?;
            if b.len() != len {
                return Err(format!("attestation: {k} must be {len} bytes"));
            }
            Ok(b)
        };
        let peer_id = v["peer_id"]
            .as_str()
            .filter(|p| !p.is_empty())
            .ok_or("attestation: peer_id missing")?
            .as_bytes()
            .to_vec();
        let network = v["network"]
            .as_str()
            .and_then(network_id)
            .ok_or("attestation: network must be mainnet, testnet or devnet")?;
        let stake = v["stake"]
            .as_str()
            .and_then(crate::attest::stake_bytes)
            .ok_or(
            "attestation: stake missing (0x<tx hash>:<index>); a v1 attestation cannot be used, \
                 the registry needs CSR-ATTEST-v2",
        )?;
        Ok(Attestation {
            peer_id,
            pubkey: hex_field("service_pubkey", 33)?,
            network,
            expiry_ms: v["expiry_ms"]
                .as_u64()
                .ok_or("attestation: expiry_ms missing")?,
            stake,
            registry_type_hash: hex_field("registry_type_hash", 32)?
                .try_into()
                .expect("32 bytes"),
            signature: hex_field("signature", 65)?.try_into().expect("65 bytes"),
        })
    }

    /// Registry v3 data of this attestation, paying to `payout_lock_hash`, prekeys empty.
    fn registry_v3(&self, payout_lock_hash: &H256, endpoint: &str) -> Result<RegistryV3, String> {
        Ok(RegistryV3 {
            peer_id: String::from_utf8(self.peer_id.clone())
                .map_err(|_| "attestation: peer_id is not UTF-8".to_string())?,
            service_pubkey: self.pubkey.as_slice().try_into().expect("33 bytes"),
            payout_lock_hash: payout_lock_hash.0,
            network: self.network,
            stake: self.stake,
            expiry_ms: self.expiry_ms,
            attestation_sig: self.signature,
            endpoint: endpoint.to_string(),
            prekeys: Vec::new(),
        })
    }
}

/// Decoded fields of a registry cell (v3, or v1/v2 of cells written before the v3 migration).
struct RegistryData {
    peer_id: String,
    service_pubkey: Vec<u8>,
    payout_lock_hash: Vec<u8>,
    expiry_ms: u64,
    /// `stake`; `None` for a 6-field (v1) cell.
    stake: Option<OutPoint>,
    /// 1, 2 or 3.
    version: u8,
    /// The public endpoint of a v3 cell (empty before v3).
    endpoint: String,
}

/// Parses registry cell data: `RegistryV3`, or the molecule `Registry` of v1 (6 fields) or v2 (7 fields,
/// with the `stake` out point).
fn parse_registry_data(d: &[u8]) -> Option<RegistryData> {
    if let Some(r) = RegistryV3::decode(d) {
        return Some(RegistryData {
            peer_id: r.peer_id,
            service_pubkey: r.service_pubkey.to_vec(),
            payout_lock_hash: r.payout_lock_hash.to_vec(),
            expiry_ms: r.expiry_ms,
            stake: Some(OutPoint::from_slice(&r.stake).ok()?),
            version: 3,
            endpoint: r.endpoint,
        });
    }
    parse_registry_v2(d)
}

/// Sum of capacities; an overflow is an error, never a wrapped value.
pub fn sum_capacity(it: impl IntoIterator<Item = u64>) -> Result<u64, String> {
    it.into_iter()
        .try_fold(0u64, |a, c| a.checked_add(c))
        .ok_or_else(|| "capacity sum overflows".to_string())
}

/// Parses a molecule `Registry` v1/v2 (6 fields, or 7 with the `stake` out point of registry v2).
fn parse_registry_v2(d: &[u8]) -> Option<RegistryData> {
    let u32_at = |o: usize| -> Option<usize> {
        Some(u32::from_le_bytes(d.get(o..o + 4)?.try_into().ok()?) as usize)
    };
    let header = u32_at(4)?;
    if u32_at(0)? != d.len() || (header != 28 && header != 32) {
        return None;
    }
    let last = header / 4 - 2;
    let field = |i: usize| -> Option<&[u8]> {
        let start = u32_at(4 + 4 * i)?;
        let end = if i == last {
            d.len()
        } else {
            u32_at(8 + 4 * i)?
        };
        d.get(start..end)
    };
    let peer = field(0)?;
    let peer = std::str::from_utf8(peer.get(4..)?).ok()?.to_string();
    let att = field(4)?;
    // Attestation table: 5 offsets; expiry is field 3.
    let a_off = |i: usize| -> Option<usize> {
        Some(u32::from_le_bytes(att.get(4 + 4 * i..8 + 4 * i)?.try_into().ok()?) as usize)
    };
    let expiry = att.get(a_off(3)?..a_off(3)? + 8)?;
    let stake = if last == 6 {
        Some(OutPoint::from_slice(field(6)?).ok()?)
    } else {
        None
    };
    Some(RegistryData {
        peer_id: peer,
        service_pubkey: field(1)?.to_vec(),
        payout_lock_hash: field(2)?.to_vec(),
        expiry_ms: u64::from_le_bytes(expiry.try_into().ok()?),
        version: if last == 6 { 2 } else { 1 },
        stake,
        endpoint: String::new(),
    })
}

/// Renew this long before the attestation expires (chain clock of the config cell).
pub const RENEW_BEFORE_MS: u64 = 2 * 86_400_000;

/// Whether the attestation is within `RENEW_BEFORE_MS` of its expiry (or past it).
pub fn renewal_due(expiry_ms: u64, clock_ms: u64) -> bool {
    clock_ms.saturating_add(RENEW_BEFORE_MS) >= expiry_ms
}

/// The registry data (Registry v3) with only the attestation replaced: same node, key, payout, stake,
/// endpoint and prekeys; a later expiry and the new signature.
pub fn refresh_registry_data(existing: &[u8], attestation: &Value) -> Result<Vec<u8>, String> {
    let old = RegistryV3::decode(existing).ok_or(
        "the registry cell is not a Registry v3 cell; register again with `csr register create`",
    )?;
    let att = Attestation::parse(attestation)?;
    if att.peer_id != old.peer_id.as_bytes() {
        return Err("the attestation is for a different peer ID than the registration".into());
    }
    if att.pubkey != old.service_pubkey {
        return Err("the attestation is for a different service key than the registration".into());
    }
    if att.network != old.network {
        return Err("the attestation is for a different network than the registration".into());
    }
    if att.stake != old.stake {
        return Err("the attestation names a different stake than the registration".into());
    }
    if att.expiry_ms <= old.expiry_ms {
        return Err(format!(
            "the new attestation expires at {} ms, not later than the current one ({} ms)",
            att.expiry_ms, old.expiry_ms
        ));
    }
    let payout = H256::from_slice(&old.payout_lock_hash)
        .map_err(|_| "the registry cell has a malformed payout lock hash".to_string())?;
    let mut new = att.registry_v3(&payout, &old.endpoint)?;
    new.prekeys = old.prekeys;
    Ok(new.encode())
}

/// Signs the sighash group made of inputs `0..group` with `key`. Only a transaction that passed
/// `presign::check` can be signed, and only if the verified lock of exactly these inputs is the lock of `key`.
/// Witness 0 keeps its other fields (the consent in `output_type` is covered by the signature).
pub(crate) fn sign_wallet_inputs(
    checked: &presign::Checked,
    group: usize,
    key: &secp256k1::SecretKey,
) -> Result<TransactionView, String> {
    let tx = checked.tx();
    let pubkey = secp256k1::PublicKey::from_secret_key(&secp256k1::Secp256k1::new(), key);
    let own = sighash_lock(&blake2b_256(pubkey.serialize())[..20]);
    if group == 0 || group > checked.inputs().len() {
        return Err("there is no input to sign".into());
    }
    for (i, cell) in checked.inputs().iter().enumerate() {
        if (cell.lock() == own) != (i < group) {
            return Err(format!(
                "input {i} ({}): its verified lock does not fit the signature of this key; nothing is signed",
                out_point_str(cell.out_point())
            ));
        }
    }
    let mut witnesses: Vec<Bytes> = tx.witnesses().into_iter().map(|w| w.raw_data()).collect();
    let n_inputs = tx.inputs().len();
    while witnesses.len() < n_inputs {
        witnesses.push(Bytes::new());
    }
    let args = if witnesses[0].is_empty() {
        WitnessArgs::default()
    } else {
        WitnessArgs::from_slice(&witnesses[0]).map_err(|e| format!("bad witness 0: {e}"))?
    };
    let placeholder = args
        .clone()
        .as_builder()
        .lock(Some(Bytes::from(vec![0u8; 65])).pack())
        .build();
    let mut h = ckb_hash::new_blake2b();
    h.update(tx.hash().as_slice());
    h.update(&(placeholder.as_bytes().len() as u64).to_le_bytes());
    h.update(&placeholder.as_bytes());
    for w in witnesses
        .iter()
        .take(group)
        .skip(1)
        .chain(witnesses.iter().skip(n_inputs))
    {
        h.update(&(w.len() as u64).to_le_bytes());
        h.update(w);
    }
    let mut digest = [0u8; 32];
    h.finalize(&mut digest);
    let (rec, compact) = secp256k1::Secp256k1::new()
        .sign_ecdsa_recoverable(&secp256k1::Message::from_digest(digest), key)
        .serialize_compact();
    let mut sig = compact.to_vec();
    sig.push(rec.to_i32() as u8);
    witnesses[0] = args
        .as_builder()
        .lock(Some(Bytes::from(sig)).pack())
        .build()
        .as_bytes();
    Ok(tx
        .as_advanced_builder()
        .set_witnesses(witnesses.into_iter().map(|w| w.pack()).collect())
        .build())
}

pub(crate) fn code_dep(op: OutPoint) -> CellDep {
    CellDep::new_builder()
        .out_point(op)
        .dep_type(packed::Byte::new(DepType::Code as u8))
        .build()
}

pub struct Chain {
    rpc: RpcClient,
    network: String,
    dual: Deployed,
    registry: Deployed,
    job_type: Deployed,
    job_lock: Deployed,
    registry_type_hash: Vec<u8>,
    /// Args of the registry type script (`config_id` since v3).
    registry_args: Vec<u8>,
    /// Type script of the monitor config cell (`csr-config-type` since v3).
    config_type: Script,
    /// How cell listings are paged.
    limits: ListLimits,
    /// The deployment is contracts v3 (`csr-config-type`, Registry v3, `CSR-ATTEST-v2`).
    v3: bool,
    /// `ranking.public_endpoint`, written into the registry cell.
    endpoint: String,
    runner_lock: Script,
    service_key: Option<secp256k1::SecretKey>,
    service_pubkey: Vec<u8>,
    /// The database with the wallet journal. Without it nothing is sent from the wallet.
    db: Option<Db>,
}

/// Why a transaction may not have been accepted.
#[derive(Debug, Clone, PartialEq)]
pub enum SendError {
    /// The node gave no usable answer. It may have accepted the transaction.
    Unclear(String),
    /// The node refused it.
    Refused(String),
}

/// The node's `get_transaction` status: `pending`, `proposed`, `committed`, `rejected` or `unknown`.
pub struct TxStatus {
    pub status: String,
    /// Number and hash of the block, if committed.
    pub block: Option<(u64, String)>,
    /// Why it was rejected.
    pub reason: String,
}

/// The search for the transaction that spent a cell (`consumed::Round::find_spender`), one page per call.
#[derive(Default)]
pub struct SpenderSearch {
    pub(crate) cursor: Value,
}

impl SpenderSearch {
    /// The last call did not read the last page.
    pub fn has_more(&self) -> bool {
        !self.cursor.is_null()
    }
}

/// One `get_cells` answer.
struct Page {
    objects: Vec<Value>,
    cursor: Value,
    end: bool,
}

/// Wallet cells read; `complete` is false when the listing stopped before its end.
struct Listing {
    cells: Vec<Cell>,
    complete: bool,
}

pub struct TipInfo {
    pub number: u64,
    /// Packed epoch (`number | index << 24 | length << 40`).
    pub epoch: u64,
    pub median_ms: u64,
}

/// The job cells read from the chain; `complete` is false when the list was cut off.
pub struct JobCells {
    pub jobs: Vec<RawJob>,
    pub complete: bool,
}

static JOB_LIST_WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A live cell with job lock and job type, data not yet decoded.
pub struct RawJob {
    pub outpoint: String,
    pub service_code_hash: String,
    pub capacity: u64,
    /// Block that created the cell.
    pub block: u64,
    pub data: Vec<u8>,
}

impl Chain {
    /// Connects to the configured node; the chain must be the network's chain.
    pub async fn connect(cfg: &Config, service_pubkey: &str) -> Result<Chain, String> {
        let dep = load_deployments(cfg)?;
        Self::connect_with(cfg, service_pubkey, dep).await
    }

    /// As `connect`, for the runner wallet only: works on every network, also where the CSR scripts are
    /// not deployed (the registry and job functions of such a chain must not be used).
    pub async fn connect_wallet(cfg: &Config, service_pubkey: &str) -> Result<Chain, String> {
        let none = || Deployed {
            code_hash: H256::default(),
            hash_type: ScriptHashType::Data1,
            code_cell: OutPoint::default(),
            dep_type: DepType::Code,
        };
        let dep = Deployments {
            dual: none(),
            registry: none(),
            job_type: none(),
            job_lock: none(),
            config_type: None,
            service_manifest: None,
            registry_type_hash: vec![],
            config_type_args: vec![],
            config_type_hash: H256::default(),
        };
        Self::connect_with(cfg, service_pubkey, dep).await
    }

    async fn connect_with(
        cfg: &Config,
        service_pubkey: &str,
        dep: Deployments,
    ) -> Result<Chain, String> {
        let rpc = RpcClient::new(&cfg.node.rpc_url);
        let info = rpc
            .call("get_blockchain_info", json!([]))
            .await
            .map_err(|e| format!("cannot reach the node: {e}"))?;
        let chain = info["chain"].as_str().unwrap_or("");
        if chain != expected_chain(&cfg.network) {
            return Err(format!(
                "node is on chain '{chain}', expected '{}'",
                expected_chain(&cfg.network)
            ));
        }
        let pk = hex::decode(service_pubkey.trim_start_matches("0x")).map_err(|e| e.to_string())?;
        Ok(Chain {
            rpc,
            network: cfg.network.clone(),
            config_type: dep.config_type_script(),
            registry_args: dep.registry_args(),
            v3: dep.config_type.is_some(),
            endpoint: cfg.ranking.public_endpoint.clone(),
            dual: dep.dual,
            registry: dep.registry,
            job_type: dep.job_type,
            job_lock: dep.job_lock,
            registry_type_hash: dep.registry_type_hash,
            runner_lock: sighash_lock(&blake2b_256(&pk)[..20]),
            service_key: None,
            service_pubkey: pk,
            db: None,
            limits: ListLimits::default(),
        })
    }

    /// The database with the wallet journal, needed for every transaction from the wallet.
    pub fn with_db(mut self, db: Db) -> Chain {
        self.db = Some(db);
        self
    }

    fn journal(&self) -> Result<&Db, String> {
        self.db
            .as_ref()
            .ok_or_else(|| "the wallet journal is not available, nothing is sent".into())
    }

    /// The wallet cells that the transactions in the journal use.
    fn reserved(&self) -> Result<std::collections::HashMap<String, String>, String> {
        self.db.as_ref().map_or(Ok(Default::default()), Db::reserved_cells)
    }

    /// The service key signs the runner wallet inputs of every transaction CSR builds.
    pub fn with_service_key(mut self, key: secp256k1::SecretKey) -> Chain {
        self.service_key = Some(key);
        self
    }

    pub fn runner_lock_hash(&self) -> H256 {
        script_hash(&self.runner_lock)
    }

    /// The runner address: full-format address of the runner wallet lock.
    pub fn runner_address(&self) -> String {
        crate::address::sighash_address(&self.network, &self.runner_lock.args().raw_data())
    }

    pub fn network(&self) -> &str {
        &self.network
    }

    async fn call(&self, method: &str, params: Value) -> Result<Value, Failure> {
        self.rpc
            .call(method, params)
            .await
            .map_err(|e| Failure::rpc(method, &e))
    }

    async fn wait_indexer(&self) -> Result<(), String> {
        for _ in 0..100 {
            if self.indexer_caught_up().await? {
                return Ok(());
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        Err("the node's indexer does not catch up with the tip".into())
    }

    async fn indexer_caught_up(&self) -> Result<bool, Failure> {
        let tip = hex_u64(&self.call("get_tip_header", json!([])).await?["number"]);
        let it = self.call("get_indexer_tip", json!([])).await?;
        Ok(match (tip, hex_u64(&it["block_number"])) {
            (Some(tip), Some(idx)) => indexer_ready(tip, idx),
            _ => false,
        })
    }

    /// Another page size or page count, for tests.
    #[cfg(test)]
    pub(crate) fn with_list_limits(mut self, limits: ListLimits) -> Chain {
        self.limits = limits;
        self
    }

    /// One `get_cells` page. An answer over the RPC limit is requested again with half the cells; a single
    /// cell that is still too big is skipped (its data is not asked for, and the cell is not returned).
    async fn get_page(
        &self,
        key: &Value,
        order: &str,
        limit: &mut u64,
        cursor: &Value,
    ) -> Result<Page, String> {
        let too_big = |e: &Failure| e.text.contains("larger than the limit");
        loop {
            let asked = *limit;
            match self.call("get_cells", json!([key, order, format!("0x{asked:x}"), cursor])).await {
                Ok(r) => {
                    let objects = r["objects"].as_array().ok_or("get_cells: no objects")?.clone();
                    let cursor = r["last_cursor"].clone();
                    let end = (objects.len() as u64) < asked || cursor.is_null();
                    return Ok(Page { objects, cursor, end });
                }
                Err(e) if too_big(&e) && asked > 1 => *limit = asked / 2,
                Err(e) if too_big(&e) => {
                    let mut k = key.clone();
                    k["with_data"] = json!(false);
                    let r = self.call("get_cells", json!([k, order, "0x1", cursor])).await?;
                    let n = r["objects"].as_array().ok_or("get_cells: no objects")?.len();
                    let cursor = r["last_cursor"].clone();
                    tracing::warn!("a cell that is too big to read was skipped");
                    return Ok(Page { objects: vec![], end: n < 1 || cursor.is_null(), cursor });
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Live cells matching the search key, at most `pages` pages. `complete` is false when the cursor had not
    /// ended by then. Cells that cannot be parsed are dropped.
    async fn list_cells(
        &self,
        key: Value,
        order: &str,
        pages: usize,
    ) -> Result<(Vec<Cell>, bool), String> {
        self.wait_indexer().await?;
        let mut cells = Vec::new();
        let mut cursor = Value::Null;
        let mut limit = self.limits.page;
        for _ in 0..pages {
            let page = self.get_page(&key, order, &mut limit, &cursor).await?;
            cells.extend(page.objects.iter().filter_map(|c| parse_cell(c).ok()));
            cursor = page.cursor;
            if page.end {
                return Ok((cells, true));
            }
        }
        Ok((cells, false))
    }

    /// Spendable cells without type script and data under exactly this lock, oldest first; any other cell in
    /// the answer is dropped, and so is a block reward that has not matured. With `enough = (need, taken)` the
    /// listing stops as soon as the cells not in `taken` add up to `need`; otherwise, or when that never
    /// happens, after `pages` pages (`complete` = false).
    async fn plain_cells(
        &self,
        lock: &Script,
        enough: Option<(u64, &std::collections::HashMap<String, String>)>,
    ) -> Result<Listing, String> {
        self.wait_indexer().await?;
        let key = json!({
            "script": json::Script::from(lock.clone()),
            "script_type": "lock",
            "script_search_mode": "exact",
            "filter": {"script_len_range": ["0x0", "0x1"], "output_data_len_range": ["0x0", "0x1"]},
        });
        let mut cells: Vec<Cell> = Vec::new();
        let mut free = 0u64;
        let mut cursor = Value::Null;
        let mut limit = self.limits.page;
        for _ in 0..self.limits.pages {
            let page = self.get_page(&key, "asc", &mut limit, &cursor).await?;
            let found: Vec<Cell> = page
                .objects
                .iter()
                .filter_map(|c| parse_cell(c).ok())
                .filter(|c| c.is_plain(lock))
                .collect();
            for c in mature_cells(&self.rpc, found).await? {
                if let Some((_, taken)) = enough {
                    if !taken.contains_key(&out_point_str(&c.out_point)) {
                        free = free.saturating_add(c.capacity);
                    }
                }
                cells.push(c);
            }
            cursor = page.cursor;
            if page.end {
                return Ok(Listing { cells, complete: true });
            }
            if enough.is_some_and(|(need, _)| free >= need) {
                return Ok(Listing { cells, complete: false });
            }
        }
        Ok(Listing { cells, complete: false })
    }

    /// Cells with exactly this type script (at most `pages` pages); any other cell in the answer is dropped.
    /// `filter` is an indexer filter that only makes the node answer less; the cells are checked here.
    async fn cells_of_type(
        &self,
        type_: &Script,
        filter: Option<Value>,
        pages: usize,
    ) -> Result<(Vec<Cell>, bool), String> {
        let mut key = json!({
            "script": json::Script::from(type_.clone()),
            "script_type": "type",
            "script_search_mode": "exact",
        });
        if let Some(f) = filter {
            key["filter"] = f;
        }
        let (mut cells, complete) = self.list_cells(key, "asc", pages).await?;
        cells.retain(|c| c.type_.as_ref() == Some(type_));
        Ok((cells, complete))
    }

    /// The wallet cells that can be spent now, from the start of the listing (see `plain_cells`).
    async fn wallet_listing(&self) -> Result<Listing, String> {
        self.plain_cells(&self.runner_lock, None).await
    }

    pub async fn runner_cell_status(&self) -> Result<Value, String> {
        let Listing { cells, complete } = self.wallet_listing().await?;
        let total = sum_capacity(cells.iter().map(|c| c.capacity))?;
        Ok(json!({
            "found": !cells.is_empty(),
            "outpoint": cells.first().map(|c| out_point_str(&c.out_point)),
            "capacity_shannons": total,
            // When the cell list was cut off the total is a lower bound.
            "incomplete": !complete,
            "runner_address": self.runner_address(),
        }))
    }

    /// Capacity of the runner wallet: the sum of the plain runner-lock cells that can be spent, as far as the
    /// listing goes (a lower bound if it was cut off).
    pub async fn wallet_capacity(&self) -> Result<u64, String> {
        sum_capacity(self.wallet_listing().await?.cells.iter().map(|c| c.capacity))
    }

    /// The part of the wallet that no transaction in the journal uses.
    pub async fn spendable_capacity(&self) -> Result<u64, String> {
        let cells = self.wallet_listing().await?.cells;
        let taken = self.reserved()?;
        let free = cells.iter().filter(|c| !taken.contains_key(&out_point_str(&c.out_point)));
        sum_capacity(free.map(|c| c.capacity))
    }

    /// Cell dep of the secp256k1_blake160 dep group.
    async fn secp_dep(&self) -> Result<CellDep, String> {
        secp_dep_of(&self.rpc, &self.network).await
    }

    /// The refusal when the runner wallet cannot pay a transaction.
    fn wallet_short(&self, have: u64, need: u64) -> String {
        format!(
            "the runner wallet has {} CKB, but this transaction needs {} CKB (including the {} CKB \
             that stay in the wallet and the fee); send at least {} CKB to the runner address {}",
            have as f64 / CKB as f64,
            need as f64 / CKB as f64,
            occupied(&self.runner_lock, None, 0) / CKB,
            need.saturating_sub(have).div_ceil(CKB).max(1),
            self.runner_address()
        )
    }

    /// Builds, signs and broadcasts a runner wallet transaction; returns its hash. Inputs: `[runner wallet
    /// cells…, extra…]`, outputs: `[fixed…, wallet change]`. The wallet pays what the outputs need beyond the
    /// extra inputs, plus the fee, and keeps at least 61 CKB. All amounts come from verified cells, and
    /// `presign::check` accepts the finished transaction before it is signed. `stake_dep` becomes
    /// `cell_deps[0]`; `consent` goes into `WitnessArgs.output_type` of witness 0 (output 0 is then the
    /// registry cell). The cells are chosen, and the signed transaction is stored, in one transaction of the
    /// wallet journal. Only then it is broadcast.
    #[allow(clippy::too_many_arguments)]
    async fn wallet_tx(
        &self,
        kind: &'static str,
        amount: Option<u64>,
        extra: Vec<presign::Input>,
        fixed: Vec<Out>,
        mut deps: Vec<CellDep>,
        stake_dep: Option<CellDep>,
        consent: Option<Vec<u8>>,
    ) -> Result<String, String> {
        let key = self
            .service_key
            .as_ref()
            .ok_or("the service key is not available")?;
        let db = self.journal()?;
        deps.insert(0, self.secp_dep().await?);
        if let Some(stake) = stake_dep {
            // First, so only code deps precede it (`spec/registry.md`, stake rule 1).
            deps.insert(0, stake);
        }
        let in_extra = sum_capacity(extra.iter().map(|i| i.cell.capacity()))?;
        let out_fixed = sum_capacity(fixed.iter().map(|o| o.cap))?;
        let change_min = occupied(&self.runner_lock, None, 0);
        let need = sum_capacity([out_fixed, FEE_RESERVE, change_min])?.saturating_sub(in_extra);
        let sent_block = self.tip_number().await?;
        // Again if another process takes one of the cells before they are chosen.
        for _ in 0..WALLET_TRIES {
            let taken = self.reserved()?;
            // Stops at the first page that has enough: stranger cells further on do not matter.
            let Listing { cells: mut free, complete } = self.plain_cells(&self.runner_lock, Some((need, &taken))).await?;
            let total = sum_capacity(free.iter().map(|c| c.capacity))?;
            free.retain(|c| !taken.contains_key(&out_point_str(&c.out_point)));
            let free_total = sum_capacity(free.iter().map(|c| c.capacity))?;
            if free.is_empty() || free_total < need {
                let mut short = self.wallet_short(free_total, need.max(change_min));
                if !complete {
                    short.push_str(" (only the first cells of the wallet were read)");
                }
                return Err(match total.saturating_sub(free_total) {
                    0 => short,
                    used => format!(
                        "{short}. Another {} CKB are in cells used by transactions that are not final yet \
                         (see `csr wallet status`)",
                        used as f64 / CKB as f64
                    ),
                });
            }
            let mut cells: Vec<presign::Input> = Vec::new();
            let mut have = 0u64;
            for c in &free {
                if !cells.is_empty() && have >= need {
                    break;
                }
                let input = self.wallet_input(verified_claim(&self.rpc, c).await?)?;
                have = have
                    .checked_add(input.cell.capacity())
                    .ok_or("capacity sum overflows")?;
                cells.push(input);
            }
            let tx = db.wallet_transaction(kind, |taken| {
                cells.retain(|i| !taken.contains_key(&out_point_str(i.cell.out_point())));
                let have = sum_capacity(cells.iter().map(|i| i.cell.capacity()))?;
                if cells.is_empty() || have < need {
                    return Ok(None);
                }
                let tx = self.sign_wallet_tx(key, cells, &extra, &fixed, &deps, consent.as_ref())?;
                let new = journal_entry(&tx, kind, None, amount, sent_block);
                Ok(Some((tx, new)))
            })?;
            if let Some(tx) = tx {
                return self.broadcast(&tx).await;
            }
        }
        Err("other transactions keep using the cells of the runner wallet; try again later".into())
    }

    /// The signed transaction of `wallet_tx` that spends all of `picked`.
    fn sign_wallet_tx(
        &self,
        key: &secp256k1::SecretKey,
        picked: Vec<presign::Input>,
        extra: &[presign::Input],
        fixed: &[Out],
        deps: &[CellDep],
        consent: Option<&Vec<u8>>,
    ) -> Result<TransactionView, String> {
        let owner = &self.runner_lock;
        let change_min = occupied(owner, None, 0);
        let in_extra = sum_capacity(extra.iter().map(|i| i.cell.capacity()))?;
        let out_fixed = sum_capacity(fixed.iter().map(|o| o.cap))?;
        let have = sum_capacity(picked.iter().map(|i| i.cell.capacity()))?;
        let group = picked.len();
        let all: Vec<presign::Input> = picked.into_iter().chain(extra.iter().cloned()).collect();
        let inputs: Vec<CellInput> = all
            .iter()
            .map(|i| CellInput::new(i.cell.out_point().clone(), 0))
            .collect();
        let mut witnesses = vec![Bytes::new(); inputs.len()];
        witnesses[0] = WitnessArgs::new_builder()
            .lock(Some(Bytes::from(vec![0u8; 65])).pack())
            .output_type(consent.cloned().map(Bytes::from).pack())
            .build()
            .as_bytes();
        let outputs = |change: u64| -> Vec<presign::Output> {
            let change_out = Out::plain(owner.clone(), change);
            fixed.iter().chain([&change_out]).map(Out::cell).collect()
        };
        let build = |change: u64| -> TransactionView {
            let mut b = TransactionBuilder::default()
                .cell_deps(deps.to_vec())
                .inputs(inputs.clone())
                .witnesses(witnesses.iter().map(|w| w.pack()).collect::<Vec<_>>());
            for (o, d) in outputs(change) {
                b = b.output(o).output_data(d.pack());
            }
            b.build()
        };
        let gross = have
            .checked_add(in_extra)
            .and_then(|v| v.checked_sub(out_fixed))
            .ok_or("capacity sum overflows")?;
        // 2 shannons per byte (the node's minimum is 1) plus a constant.
        let fee = (build(gross).data().as_slice().len() as u64)
            .saturating_mul(2)
            .saturating_add(1000);
        let change = gross.saturating_sub(fee);
        if change < change_min {
            let need = sum_capacity([out_fixed, change_min, fee])?.saturating_sub(in_extra);
            return Err(self.wallet_short(have, need));
        }
        let checked = presign::check(build(change), all, &outputs(change), None)?;
        sign_wallet_inputs(&checked, group, key)
    }

    /// The cell as a wallet input: exactly the runner lock, no type, no data.
    fn wallet_input(&self, cell: presign::VerifiedCell) -> Result<presign::Input, String> {
        presign::Input::new(
            cell,
            presign::Role::plain("runner wallet cell", &self.runner_lock),
        )
    }

    /// The registration as a transaction input: verified, exactly the registry type, one of the locks of a
    /// runner-owned registration, and this runner's service key in its data.
    async fn registry_input(&self, cell: &Cell) -> Result<presign::Input, String> {
        let v = verified_claim(&self.rpc, cell).await?;
        let op = out_point_str(v.out_point());
        let lock = self
            .runner_owned_locks()
            .into_iter()
            .find(|l| *l == v.lock())
            .ok_or_else(|| format!("the registry cell {op} is not owned by the runner wallet"))?;
        if parse_registry_data(v.data()).is_none_or(|r| r.service_pubkey != self.service_pubkey) {
            return Err(format!("the registry cell {op} is not of this runner's service key"));
        }
        let role = presign::Role::Exact {
            name: "registration",
            lock,
            type_: Some(self.registry_type()),
            data: None,
        };
        presign::Input::new(v, role)
    }

    /// Broadcasts a transaction that is stored in the journal; returns its hash.
    async fn broadcast(&self, tx: &TransactionView) -> Result<String, String> {
        after_broadcast(self.journal()?, tx, self.send(tx).await)
    }

    /// Sends exactly `amount` shannons from the runner wallet to `to` (the fee comes from the wallet).
    /// `kind` is the one in the journal.
    pub async fn wallet_send(
        &self,
        kind: &'static str,
        to: Script,
        amount: u64,
    ) -> Result<String, String> {
        let min = occupied(&to, None, 0).max(61 * CKB);
        if amount < min {
            return Err(format!(
                "the amount must be at least {} CKB (a cell needs it)",
                min / CKB
            ));
        }
        self.wallet_tx(kind, Some(amount), vec![], vec![Out::plain(to, amount)], vec![], None, None)
            .await
    }

    /// Tip block number, packed epoch and median time (ms) for trigger checks.
    pub async fn tip_info(&self) -> Result<TipInfo, String> {
        let h = self.call("get_tip_header", json!([])).await?;
        let number = hex_u64(&h["number"]).ok_or("bad tip number")?;
        let epoch = hex_u64(&h["epoch"]).ok_or("bad tip epoch")?;
        let hash = h["hash"].as_str().unwrap_or("").to_string();
        let median_ms = hex_u64(&self.call("get_block_median_time", json!([hash])).await?)
            .ok_or("bad median time")?;
        Ok(TipInfo {
            number,
            epoch,
            median_ms,
        })
    }

    pub async fn tip_number(&self) -> Result<u64, Failure> {
        let n = self.call("get_tip_block_number", json!([])).await?;
        hex_u64(&n).ok_or_else(|| "bad tip number".into())
    }

    /// Live cells with this deployment's job lock, restricted to the job type, newest first. The node is
    /// asked only for cells with the job type and a size a job can have, so cells that strangers put under
    /// the job lock without a job (or with huge data) do not come back, and jobs that are created later are
    /// always among the first cells read. At most `job_pages` pages; `complete` is false when the cursor had
    /// not ended by then.
    pub async fn job_cells(&self) -> Result<JobCells, String> {
        self.wait_indexer().await?;
        let lock = self.job_lock_script();
        let type_prefix = Script::new_builder()
            .code_hash(self.job_type.code_hash.pack())
            .hash_type(packed::Byte::new(self.job_type.hash_type as u8))
            .build();
        let key = json!({
            "script": json::Script::from(lock.clone()),
            "script_type": "lock",
            "script_search_mode": "exact",
            "filter": {
                "script": json::Script::from(type_prefix),
                "output_data_len_range": ["0x0", format!("0x{:x}", JOB_DATA_MAX + 1)],
            },
            "with_data": true,
        });
        let mut out = Vec::new();
        let mut cursor = Value::Null;
        let mut limit = self.limits.page;
        let mut complete = false;
        for _ in 0..self.limits.job_pages {
            let page = self.get_page(&key, "desc", &mut limit, &cursor).await?;
            for c in &page.objects {
                // The node's answer is checked again: it may not apply the filter.
                let Some(t) = c["output"]["type"].as_object() else {
                    continue;
                };
                let Ok(ty) = serde_json::from_value::<json::Script>(Value::Object(t.clone())) else {
                    continue;
                };
                let ty: Script = ty.into();
                let args = ty.args().raw_data();
                if ty.code_hash() != self.job_type.code_hash.pack()
                    || ty.hash_type() != packed::Byte::new(self.job_type.hash_type as u8)
                    || args.len() != 32
                {
                    continue;
                }
                let Ok(cell) = parse_cell(c) else {
                    continue;
                };
                if cell.lock != lock || cell.data.len() > JOB_DATA_MAX {
                    continue;
                }
                out.push(RawJob {
                    outpoint: out_point_str(&cell.out_point),
                    service_code_hash: hx(&args),
                    capacity: cell.capacity,
                    block: cell.block_number,
                    data: cell.data,
                });
            }
            cursor = page.cursor;
            if page.end {
                complete = true;
                break;
            }
        }
        if !complete && !JOB_LIST_WARNED.swap(true, std::sync::atomic::Ordering::Relaxed) {
            tracing::warn!(
                "job discovery: more than {} pages of job cells, only the newest were read",
                self.limits.job_pages
            );
        }
        Ok(JobCells { jobs: out, complete })
    }

    fn registry_type(&self) -> Script {
        Script::new_builder()
            .code_hash(self.registry.code_hash.pack())
            .hash_type(packed::Byte::new(self.registry.hash_type as u8))
            .args(Bytes::copy_from_slice(&self.registry_args).pack())
            .build()
    }

    /// The monitor config cell (found by its type script, `csr-config-type` since v3) and its `clock_ms`.
    async fn config_cell(&self) -> Result<(Cell, u64), String> {
        let (cells, _) = self.cells_of_type(&self.config_type, None, 4).await?;
        let cell = cells
            .into_iter()
            .next()
            .ok_or("the monitor config cell was not found on chain")?;
        if cell.data.len() < 41 {
            return Err("the monitor config cell is malformed".into());
        }
        let clock = u64::from_le_bytes(cell.data[33..41].try_into().unwrap());
        Ok((cell, clock))
    }

    /// Registry cells of this service key; the one with the latest attestation wins (audit F8).
    async fn registry_cell(&self) -> Result<Option<(Cell, RegistryData)>, String> {
        // Only the cells that hold this runner's key are asked for. A node that ignores the filter returns
        // other cells too; they are dropped below, and a cut-off listing is not a failure if the cell was found.
        let filter = json!({"output_data": hx(&self.service_pubkey), "output_data_filter_mode": "partial"});
        let (cells, complete) = self
            .cells_of_type(&self.registry_type(), Some(filter), self.limits.pages)
            .await?;
        let mine = &self.service_pubkey;
        let found = cells
            .into_iter()
            .filter_map(|c| {
                let r = parse_registry_data(&c.data)?;
                (r.service_pubkey == *mine).then_some((c, r))
            })
            .max_by_key(|(_, r)| r.expiry_ms);
        if found.is_none() && !complete {
            return Err("the registry list was cut off before this runner's registration was found".into());
        }
        Ok(found)
    }

    /// The registration's stake now: `deposited` (stake rules 2–3 hold), `withdrawn` (the cell is dead)
    /// or `invalid` (live but not a deposit of at least 10,000 CKB).
    async fn stake_status(&self, stake: &OutPoint) -> Result<Value, String> {
        let op = out_point_str(stake);
        Ok(match self.live_cell(&op).await? {
            None => json!({"outpoint": op, "status": "withdrawn", "capacity_shannons": null}),
            Some((out, data)) => {
                let cap: u64 = out.capacity().unpack();
                let status = if stake_problem(&out, &data).is_none() {
                    "deposited"
                } else {
                    "invalid"
                };
                json!({"outpoint": op, "status": status, "capacity_shannons": cap})
            }
        })
    }

    pub async fn register_status(&self) -> Result<Value, String> {
        Ok(match self.registry_cell().await? {
            Some((c, r)) => {
                let stake = match &r.stake {
                    Some(op) => self.stake_status(op).await?,
                    None => Value::Null,
                };
                json!({
                    "registered": true,
                    "outpoint": out_point_str(&c.out_point),
                    "peer_id": r.peer_id,
                    "attestation_expiry_ms": r.expiry_ms,
                    "payout_lock_hash": hx(&r.payout_lock_hash),
                    "stake": stake,
                    "registry_version": r.version,
                    "endpoint": r.endpoint,
                })
            }
            None => json!({
                "registered": false,
                "outpoint": null,
                "peer_id": null,
                "attestation_expiry_ms": null,
                "payout_lock_hash": null,
                "stake": null,
                "registry_version": null,
                "endpoint": null,
            }),
        })
    }

    /// The registry lock owned by the runner wallet: dual lock with the 32-byte args `runner_lock_hash`
    /// (owner = runner, D20 A). A v2 deployment's dual lock only knows `runner ‖ runner`.
    fn runner_owned_lock(&self) -> Script {
        let h = self.runner_lock_hash();
        let mut args = h.as_bytes().to_vec();
        if !self.v3 {
            args.extend_from_slice(h.as_bytes());
        }
        self.dual.script(&args)
    }

    /// The dual locks owned by the runner wallet: 32-byte args, or `runner ‖ runner`.
    fn runner_owned_locks(&self) -> [Script; 2] {
        let h = self.runner_lock_hash();
        let h = h.as_bytes();
        [self.dual.script(h), self.dual.script(&[h, h].concat())]
    }

    fn is_runner_owned(&self, lock: &Script) -> bool {
        self.runner_owned_locks().contains(lock)
    }

    /// The stake as a live, valid deposit: `(out point, lock args of its sighash owner)`.
    async fn checked_stake(&self, stake: &str) -> Result<(OutPoint, [u8; 20]), String> {
        let stake = parse_stake(stake)?;
        let (out, data) = self
            .live_cell(&stake)
            .await?
            .ok_or_else(|| format!("the stake {stake} is not a live cell"))?;
        if let Some(p) = stake_problem(&out, &data) {
            return Err(format!("{p} ({stake})"));
        }
        let owner = sighash_args(&out.lock()).ok_or_else(|| {
            format!(
                "the stake {stake} is not locked by a standard secp256k1_blake160 wallet lock, so its \
                 owner cannot consent by a signed message"
            )
        })?;
        let (h, i) = parse_out_point(&stake)?;
        Ok((out_point_from(&h, i)?, owner))
    }

    /// The registry of this deployment must check the consent text of this runner (v2).
    fn check_consent_version(&self) -> Result<(), String> {
        if self.registry.code_hash == V1_CONSENT_REGISTRY {
            return Err(
                "this network's CSR registry still expects the older stake consent \
                 (CSR-STAKE-CONSENT-v1); this runner supports only CSR-STAKE-CONSENT-v2. Wait \
                 for the redeployment of the contracts and update the runner"
                    .into(),
            );
        }
        Ok(())
    }

    /// The consent text of a registration owned by this runner.
    fn consent_text(
        &self,
        stake: &OutPoint,
        peer_id: &str,
        expiry_ms: u64,
    ) -> Result<String, String> {
        crate::consent::message(&crate::consent::Terms {
            network: &self.network,
            stake: stake.as_slice().try_into().expect("36-byte out point"),
            service_pubkey: &self.service_pubkey,
            owner_lock_hash: &self.runner_lock_hash().0,
            registry_type_hash: &self.registry_type_hash,
            expiry_ms,
            peer_id,
        })
    }

    /// The text the stake owner signs for registering this runner with `stake` on the local node, and its
    /// expiry, which `register_create` needs again.
    pub async fn consent_message(&self, stake: &str) -> Result<Value, String> {
        self.check_consent_version()?;
        let (stake, owner) = self.checked_stake(stake).await?;
        let info = self.call("local_node_info", json!([])).await?;
        let peer_id = info["node_id"]
            .as_str()
            .ok_or("the node reported no node_id")?;
        let (_, clock) = self.config_cell().await?;
        let expiry_ms = crate::consent::expiry(clock)?;
        Ok(json!({
            "message": self.consent_text(&stake, peer_id, expiry_ms)?,
            "expiry_ms": expiry_ms,
            "stake_owner_lock_args": hx(owner),
            "stake_owner_address": crate::address::sighash_address(&self.network, &owner),
        }))
    }

    /// The rules the registry sets for an attestation: this service key, network and registry deployment, not
    /// expired, at most `MAX_ATTESTATION_LIFETIME_MS` beyond the monitor clock, and signed by the monitor key
    /// of the config cell.
    fn check_attestation(&self, att: &Attestation, config: &Cell, clock: u64) -> Result<(), String> {
        if att.pubkey != self.service_pubkey {
            return Err("the attestation is for a different service key".into());
        }
        if Some(att.network) != network_id(&self.network) {
            return Err(format!(
                "the attestation is for another network, this node is on {}",
                self.network
            ));
        }
        if att.registry_type_hash != self.registry_type_hash.as_slice() {
            return Err(format!(
                "the attestation is for another registry deployment (registry_type_hash {}, this \
                 runner uses {})",
                hx(att.registry_type_hash),
                hx(&self.registry_type_hash)
            ));
        }
        if att.expiry_ms <= clock {
            return Err("the attestation has expired".into());
        }
        if att.expiry_ms - clock > MAX_ATTESTATION_LIFETIME_MS {
            return Err(
                "the attestation lives more than 8 days beyond the monitor clock; the registry refuses it"
                    .into(),
            );
        }
        let msg = crate::attest::attestation_message_v2(
            &att.peer_id,
            &att.pubkey,
            att.network,
            att.expiry_ms,
            &att.stake,
            &att.registry_type_hash,
        );
        if crate::attest::recover(&msg, &att.signature)
            .as_ref()
            .map(|k| &k[..])
            != Some(&config.data[..33])
        {
            return Err(
                "the attestation is not signed by the monitor key of the config cell (CSR-ATTEST-v2)"
                    .into(),
            );
        }
        Ok(())
    }

    /// Registers this node with `stake` and the stake owner's `consent` signature, which is valid until
    /// `consent_expiry_ms` (both as in the signed text; `spec/registry.md` §9):
    /// creates the runner-owned registry cell, or updates the existing one (new stake and attestation).
    /// Paid from and signed by the runner wallet.
    pub async fn register_create(
        &self,
        attestation: &Value,
        stake: &str,
        consent: &str,
        consent_expiry_ms: u64,
    ) -> Result<Value, String> {
        let polled = crate::node::poll(&self.rpc, &self.network).await;
        if polled.report.state != crate::node::r2::R2State::Synced {
            return Err(format!(
                "the node is not synced (R2: {}); registration needs a synced node",
                polled.report.state.as_str()
            ));
        }
        if !self.v3 {
            return Err(
                "this network's CSR deployment is still contracts v2; the runner registers only with \
                 the v3 contracts (Registry v3, CSR-ATTEST-v2). Wait for the v3 redeployment and \
                 update the runner (docs/install.md, \"Testnet migration to contracts v3\")"
                    .into(),
            );
        }
        self.check_consent_version()?;
        let att = Attestation::parse(attestation)?;
        let (config, clock) = self.config_cell().await?;
        self.check_attestation(&att, &config, clock)?;
        let (stake_point, owner) = self.checked_stake(stake).await?;
        if att.stake != stake_point.as_slice() {
            return Err(format!(
                "the attestation is for stake {}, this registration stakes {}",
                out_point_str(&OutPoint::from_slice(&att.stake).expect("36 bytes")),
                out_point_str(&stake_point)
            ));
        }
        // The consent: the text of this registration (the attestation's peer id), signed by the stake owner.
        let sig = crate::consent::parse_signature_hex(consent)
            .map_err(|e| format!("bad consent: {e}"))?;
        let peer_id = std::str::from_utf8(&att.peer_id)
            .map_err(|_| "attestation: peer_id is not UTF-8".to_string())?;
        let text = self.consent_text(&stake_point, peer_id, consent_expiry_ms)?;
        let signer =
            crate::consent::recover_signer(&text, &sig).map_err(|e| format!("bad consent: {e}"))?;
        if signer != owner {
            return Err(format!(
                "the consent is not the stake owner's: the signature recovers to lock args {}, the \
                 stake belongs to {}; the owner must sign exactly the text of `csr register \
                 consent-message`, and the expiry must be the one in that text",
                hx(signer),
                hx(owner)
            ));
        }
        crate::consent::check_lifetime(consent_expiry_ms, clock)?;
        if consent_expiry_ms <= clock {
            return Err(
                "the consent has expired; the stake owner must sign a new text (`csr register \
                 consent-message`)"
                    .into(),
            );
        }

        let lock = self.runner_owned_lock();
        let existing = self
            .registry_cell()
            .await?
            .filter(|(c, _)| self.is_runner_owned(&c.lock))
            .map(|(c, _)| c);
        let existing = match existing {
            Some(c) => Some(self.registry_input(&c).await?),
            None => None,
        };
        let type_ = self.registry_type();
        let data = Bytes::from(
            att.registry_v3(&self.runner_lock_hash(), &self.endpoint)?
                .encode(),
        );
        let cap = occupied(&lock, Some(&type_), data.len());
        let registry = Out {
            lock,
            type_: Some(type_),
            data,
            cap,
        };
        let mut deps = vec![
            code_dep(self.registry.code_cell.clone()),
            code_dep(config.out_point),
        ];
        if existing.is_some() {
            deps.push(self.dual.cell_dep());
        }
        let updated = existing.is_some();
        let tx_hash = self
            .wallet_tx(
                journal::REGISTER,
                None,
                existing.into_iter().collect(),
                vec![registry],
                deps,
                Some(code_dep(stake_point)),
                Some(crate::consent::witness(&sig, consent_expiry_ms)),
            )
            .await?;
        Ok(json!({
            "tx_hash": tx_hash,
            "outpoint": format!("{tx_hash}:0"),
            "stake_owner_lock_args": hx(owner),
            "updated": updated,
        }))
    }

    /// What renewal needs: `(runner-owned, attestation expiry ms, chain clock ms, stake out point)` of the
    /// registry cell, or `None` when this node is not registered.
    pub async fn renewal_state(&self) -> Result<Option<(bool, u64, u64, Option<String>)>, String> {
        let Some((cell, r)) = self.registry_cell().await? else {
            return Ok(None);
        };
        let (_, clock) = self.config_cell().await?;
        let owned = cell.lock == self.runner_owned_lock();
        Ok(Some((
            owned,
            r.expiry_ms,
            clock,
            r.stake.as_ref().map(out_point_str),
        )))
    }

    /// Renews the attestation of the runner-owned registry cell: the cell goes in, the same cell with the new
    /// attestation comes out. No stake cell dep and no consent (`spec/registry.md` §9).
    pub async fn register_refresh(&self, attestation: &Value) -> Result<Value, String> {
        let polled = crate::node::poll(&self.rpc, &self.network).await;
        if polled.report.state != crate::node::r2::R2State::Synced {
            return Err(format!(
                "the node is not synced (R2: {}); renewal needs a synced node",
                polled.report.state.as_str()
            ));
        }
        let (cell, _) = self
            .registry_cell()
            .await?
            .ok_or("this node is not registered")?;
        if !self.is_runner_owned(&cell.lock) {
            return Err(
                "the registry cell is not owned by the runner wallet; only the owner's wallet can \
                 refresh it"
                    .into(),
            );
        }
        let att = Attestation::parse(attestation)?;
        let (config, clock) = self.config_cell().await?;
        self.check_attestation(&att, &config, clock)?;
        let input = self.registry_input(&cell).await?;
        // Keep the cell's own lock (32- or 64-byte dual-lock args) and, from the verified data, its identity,
        // stake and prekeys. The payout and the endpoint are always the local ones.
        let lock = input.cell.lock();
        let renewed = refresh_registry_data(input.cell.data(), attestation)?;
        let mut reg = RegistryV3::decode(&renewed).ok_or("the renewed registration is malformed")?;
        reg.payout_lock_hash = self.runner_lock_hash().0;
        reg.endpoint = self.endpoint.clone();
        let data = Bytes::from(reg.encode());
        let type_ = self.registry_type();
        let cap = occupied(&lock, Some(&type_), data.len());
        let registry = Out {
            lock,
            type_: Some(type_),
            data,
            cap,
        };
        let deps = vec![
            code_dep(self.registry.code_cell.clone()),
            code_dep(config.out_point),
            self.dual.cell_dep(),
        ];
        let tx_hash = self
            .wallet_tx(journal::REFRESH, None, vec![input], vec![registry], deps, None, None)
            .await?;
        Ok(json!({
            "tx_hash": tx_hash,
            "outpoint": format!("{tx_hash}:0"),
            "expiry_ms": att.expiry_ms,
        }))
    }

    /// Destroys the runner-owned registry cell; its capacity returns to the runner wallet.
    pub async fn register_remove(&self) -> Result<Value, String> {
        let (cell, _) = self
            .registry_cell()
            .await?
            .ok_or("this node is not registered")?;
        if !self.is_runner_owned(&cell.lock) {
            return Err(
                "the registry cell is not owned by the runner wallet (an A7 registration); only its \
                 owner's wallet can remove it"
                    .into(),
            );
        }
        let (config, _) = self.config_cell().await?;
        let input = self.registry_input(&cell).await?;
        let capacity = input.cell.capacity();
        let deps = vec![
            self.dual.cell_dep(),
            code_dep(self.registry.code_cell.clone()),
            code_dep(config.out_point),
        ];
        let tx_hash = self
            .wallet_tx(journal::REMOVE, None, vec![input], vec![], deps, None, None)
            .await?;
        Ok(json!({"tx_hash": tx_hash, "capacity_shannons": capacity}))
    }

    /// The cells under the registries of earlier deployments whose dual lock names the runner. `owned` =
    /// the runner is the owner, so the release of that deployment can remove the cell. Read only.
    pub async fn old_registrations(&self) -> Result<Value, String> {
        let current = self.registry_type();
        let me = self.runner_lock_hash();
        let mut found = Vec::new();
        for registry in known_registry_types().filter(|r| *r != current) {
            // Read only; a list cut off at the page limit shows what was read.
            for c in self.cells_of_type(&registry, None, self.limits.pages).await?.0 {
                let lock = script_ref(&c.lock);
                let args = &lock.args;
                if !KNOWN_DUAL_LOCKS.iter().any(|k| k.0 == lock.code_hash)
                    || !matches!(args.len(), 32 | 64)
                    || !args.chunks(32).any(|h| h == me.as_bytes())
                {
                    continue;
                }
                found.push(json!({
                    "outpoint": out_point_str(&c.out_point),
                    "capacity_shannons": c.capacity,
                    "registry_code_hash": hx(registry.code_hash().as_slice()),
                    "owned": &args[..32] == me.as_bytes(),
                }));
            }
        }
        Ok(json!({"old_registrations": found}))
    }

    /// Broadcasts a signed transaction file (ckb-cli tx file or a bare transaction).
    pub async fn submit(&self, file: &Value) -> Result<Value, String> {
        let raw = file.get("transaction").unwrap_or(file).clone();
        let tx: json::Transaction =
            serde_json::from_value(raw).map_err(|e| format!("not a transaction: {e}"))?;
        match self
            .rpc
            .call("send_transaction", json!([tx, "passthrough"]))
            .await
        {
            Ok(h) => Ok(json!({"tx_hash": h})),
            Err(RpcError::Rpc { message, .. }) => {
                Err(format!("the node rejected the transaction: {message}"))
            }
            Err(e) => Err(format!("cannot submit: {e}")),
        }
    }

    // ---- Job runs (A3c) ----

    fn job_lock_script(&self) -> Script {
        Script::new_builder()
            .code_hash(self.job_lock.code_hash.pack())
            .hash_type(packed::Byte::new(self.job_lock.hash_type as u8))
            .args(Bytes::copy_from_slice(&self.registry_type_hash).pack())
            .build()
    }

    fn job_type_script(&self, service_code_hash: &[u8]) -> Script {
        Script::new_builder()
            .code_hash(self.job_type.code_hash.pack())
            .hash_type(packed::Byte::new(self.job_type.hash_type as u8))
            .args(Bytes::copy_from_slice(service_code_hash).pack())
            .build()
    }

    /// A live cell (output and data); `None` if it is dead or unknown.
    pub async fn live_cell(&self, outpoint: &str) -> Result<Option<(CellOutput, Vec<u8>)>, Failure> {
        let (h, i) = parse_out_point(outpoint)?;
        let r = self
            .call(
                "get_live_cell",
                json!([{"tx_hash": h, "index": format!("0x{i:x}")}, true]),
            )
            .await?;
        if r["status"] != "live" {
            return Ok(None);
        }
        let out: json::CellOutput =
            serde_json::from_value(r["cell"]["output"].clone()).map_err(|e| e.to_string())?;
        let data = r["cell"]["data"]["content"]
            .as_str()
            .and_then(|d| hex::decode(d.trim_start_matches("0x")).ok())
            .unwrap_or_default();
        Ok(Some((out.into(), data)))
    }

    /// Is the cell consumed (see `cell_consumed`)?
    pub async fn is_dead(&self, outpoint: &str) -> Result<bool, String> {
        let (h, i) = parse_out_point(outpoint)?;
        cell_consumed(&self.rpc, &h, i).await
    }

    /// Is the cell live? The cell data is not requested.
    pub async fn is_live(&self, outpoint: &str) -> Result<bool, Failure> {
        let (h, i) = parse_out_point(outpoint)?;
        let point = json!({"tx_hash": h, "index": format!("0x{i:x}")});
        let r = self.call("get_live_cell", json!([point, false])).await?;
        Ok(r["status"] == "live")
    }

    /// Everything a run transaction needs besides the job: a runner wallet cell and the deps. The
    /// registration must pay its tips into the runner wallet (`payout_lock_hash = runner_lock_hash`).
    pub async fn run_context(&self) -> Result<RunContext, String> {
        // First the registration, so that its error is the one that is shown.
        let deps = self.run_deps().await?;
        Ok(RunContext {
            runner: self.free_wallet_cell().await?,
            deps,
        })
    }

    /// The cell deps of a run transaction, with the current registration and config cell.
    async fn run_deps(&self) -> Result<Vec<CellDep>, String> {
        let (registry, reg) = self
            .registry_cell()
            .await?
            .ok_or("this node is not registered")?;
        if reg.payout_lock_hash != self.runner_lock_hash().as_bytes() {
            return Err(
                "the registry cell pays the tips to another lock (an A7 payout cell); register \
                 again (csr register create) so that they go into the runner wallet"
                    .into(),
            );
        }
        let (config, clock_ms) = self.config_cell().await?;
        attestation_usable(reg.expiry_ms, clock_ms)?;
        Ok(vec![
            self.secp_dep().await?,
            code_dep(self.job_lock.code_cell.clone()),
            code_dep(self.job_type.code_cell.clone()),
            code_dep(registry.out_point),
            code_dep(config.out_point),
        ])
    }

    /// `ctx` with the current registration and config cell.
    pub async fn reload_deps(&self, ctx: &RunContext) -> Result<RunContext, String> {
        Ok(RunContext {
            runner: ctx.runner.clone(),
            deps: self.run_deps().await?,
        })
    }

    /// The first wallet cell, verified, that no transaction in the journal uses.
    async fn free_wallet_cell(&self) -> Result<presign::VerifiedCell, String> {
        let taken = self.reserved()?;
        let cells = self.plain_cells(&self.runner_lock, Some((1, &taken))).await?.cells;
        let free = |c: &Cell| !taken.contains_key(&out_point_str(&c.out_point));
        let runner = match cells.iter().find(|c| free(c)) {
            Some(c) => c.clone(),
            None if cells.is_empty() => {
                return Err(format!(
                    "the runner wallet is empty; send CKB to the runner address {}",
                    self.runner_address()
                ))
            }
            None => {
                return Err("all cells of the runner wallet are used by transactions that are not \
                            final yet"
                    .into())
            }
        };
        Ok(self
            .wallet_input(verified_claim(&self.rpc, &runner).await?)?
            .cell)
    }

    /// Finds the script with lock hash `want` among the cells around the transaction that created
    /// `outpoint`: its outputs and spent inputs, following earlier job cells backwards. Each transaction is
    /// requested once, with at most `REFUND_LOCK_REQUESTS` requests; then the script counts as not found.
    /// The node's answers are not trusted: only the hash of the script counts.
    pub async fn find_lock(&self, outpoint: &str, want: &[u8]) -> Result<Option<Script>, Failure> {
        let job_lock = self.job_lock_script();
        let fits = |l: &Script| {
            l.as_slice().len() <= REFUND_LOCK_MAX_BYTES && script_hash(l).as_bytes() == want
        };
        let mut txs = TxReader::new(self);
        let (h, i) = parse_out_point(outpoint)?;
        let mut job = out_point_from(&h, i)?;
        // Each step reads one more transaction, unless the node's answers form a circle.
        for _ in 0..REFUND_LOCK_REQUESTS {
            let Some(tx) = txs.get(&job.tx_hash()).await? else {
                return Ok(None);
            };
            if let Some(l) = tx.raw().outputs().into_iter().map(|o| o.lock()).find(|l| fits(l)) {
                return Ok(owned_script(&l));
            }
            // A recreated job cell is at the index of the job input, so that input is looked at first. The
            // transaction of an earlier run has only the runner's other inputs.
            let index: u32 = job.index().unpack();
            let mut spent: Vec<OutPoint> =
                tx.raw().inputs().into_iter().map(|i| i.previous_output()).collect();
            if (index as usize) < spent.len() {
                spent[..=index as usize].rotate_right(1);
            }
            let mut previous_job = None;
            for point in spent {
                let Some(lock) = txs.lock_of(&point).await? else {
                    continue;
                };
                if fits(&lock) {
                    return Ok(owned_script(&lock));
                }
                if lock == job_lock {
                    previous_job = Some(point);
                    break;
                }
            }
            match previous_job {
                Some(p) => job = p,
                None => return Ok(None),
            }
        }
        Ok(None)
    }

    /// A trial settlement of `job` without a skeleton: checked like a real one, but not signed. An error
    /// says why the job must not be run.
    pub async fn trial_settlement(&self, ctx: &RunContext, job: &RunJob) -> Result<(), Exclusion> {
        let refuse = |why: Exclusion, text: &str| {
            let text = presign::printable(text);
            tracing::debug!("job {} is not run ({}): {text}", job.outpoint, why.as_str());
            Err(why)
        };
        let left = match (&job.refund_lock, job.remaining_runs <= 1) {
            (None, _) => return refuse(Exclusion::RefundLockUnknown, "no refund lock"),
            (Some(l), true) => occupied(l, None, 0),
            (Some(_), false) => occupied(
                &self.job_lock_script(),
                Some(&self.job_type_script(&job.service_code_hash)),
                job.data.len(),
            ),
        };
        let draft = match self.draft_run(ctx, job).await {
            Ok(d) => d,
            Err(f) if f.temporary => return refuse(Exclusion::CheckFailed, &f),
            Err(f) => return refuse(Exclusion::NotVerified, &f),
        };
        // `draft_run` has compared the capacity with the verified cell.
        let after = job
            .capacity
            .checked_sub(job.tip_shannons)
            .and_then(|c| c.checked_sub(job.max_fee_shannons));
        if after.is_none_or(|c| c < left) {
            return refuse(Exclusion::Underfunded, "it cannot pay for the output it leaves");
        }
        if draft.fee > job.max_fee_shannons.min(presign::MAX_FEE_SHANNONS) {
            return refuse(Exclusion::FeeAboveLimit, &format!("the fee is {} shannons", draft.fee));
        }
        match draft.check(job.max_fee_shannons) {
            Ok(_) => Ok(()),
            Err(e) => refuse(Exclusion::NotVerified, &e),
        }
    }

    /// Builds and signs the run transaction of `job` on top of `ctx` (see `job-cell-standard.md`
    /// §5, `registry.md` §9): inputs `[runner wallet cell, job, skeleton inputs…]`, outputs `[runner
    /// wallet cell + tip, recreated job | refund, skeleton outputs…]`. The recreated job or the refund
    /// sits at the **same index** as the job input (`JOB_INDEX`, F-CON-003); the skeleton's inputs and
    /// outputs follow it. The fee comes from the job, so the wallet grows by exactly the tip. All amounts come
    /// from verified cells, and `presign::check` accepts the finished transaction before it is signed.
    /// `may_sign` is asked directly before the signature; its error is returned and nothing is signed.
    pub async fn build_run(
        &self,
        ctx: &RunContext,
        job: &RunJob,
        may_sign: &(dyn Fn() -> Result<(), Failure> + Sync),
    ) -> Result<BuiltRun, Failure> {
        let key = self
            .service_key
            .as_ref()
            .ok_or("the service key is not available")?;
        let checked = self.draft_run(ctx, job).await?.check(job.max_fee_shannons)?;
        may_sign()?;
        let tx = sign_wallet_inputs(&checked, 1, key)?;
        let next = RunContext {
            runner: presign::own_output(&tx, 0)?,
            deps: ctx.deps.clone(),
        };
        Ok(BuiltRun {
            tx_hash: hx(tx.hash().as_slice()),
            tx,
            fee: checked.fee(),
            next,
        })
    }

    /// The unsigned transaction of `build_run` with the fee for its size, not yet checked.
    async fn draft_run(&self, ctx: &RunContext, job: &RunJob) -> Result<Draft, Failure> {
        // Before any node request.
        if let Some(t) = &job.skeleton {
            let (h, i) = parse_out_point(&job.outpoint)?;
            check_skeleton(t, &out_point_from(&h, i)?, job.max_fee_shannons)?;
        }
        let wallet = self.wallet_input(ctx.runner.clone())?;
        let job_input = self.job_input(job).await?;
        let mut all = vec![wallet, job_input];
        debug_assert_eq!(all.len(), JOB_INDEX + 1);
        let sk = &job.skeleton;
        if let Some(t) = sk {
            let cells = self.skeleton_inputs(t).await?;
            let sk_in = sum_capacity(cells.iter().map(|c| c.capacity()))?;
            let sk_out = sum_capacity(
                t.raw()
                    .outputs()
                    .into_iter()
                    .map(|o| Unpack::<u64>::unpack(&o.capacity())),
            )?;
            if sk_out > sk_in {
                return Err("the transaction skeleton creates capacity it does not bring".into());
            }
            all.extend(cells.into_iter().map(|cell| presign::Input {
                cell,
                role: presign::Role::Skeleton,
            }));
        }
        let wallet_cap = all[0]
            .cell
            .capacity()
            .checked_add(job.tip_shannons)
            .ok_or("capacity overflow")?;
        let job_cap = all[JOB_INDEX].cell.capacity();
        let mut data = all[JOB_INDEX].cell.data().to_vec();
        let job_lock = self.job_lock_script();
        let job_type = self.job_type_script(&job.service_code_hash);
        // The job's output without its capacity: the refund after the last run, else the recreated job.
        let (third, third_data) = if job.remaining_runs <= 1 {
            let refund = job.refund_lock.clone().ok_or(
                "the refund lock of the job is not known (its script is not found on chain)",
            )?;
            (CellOutput::new_builder().lock(refund), Bytes::new())
        } else {
            let runs = data.len().checked_sub(4).ok_or("the job data is malformed")?;
            data[runs..].copy_from_slice(&(job.remaining_runs - 1).to_le_bytes());
            let o = CellOutput::new_builder()
                .lock(job_lock)
                .type_(Some(job_type).pack());
            (o, Bytes::from(data))
        };
        let mut inputs = vec![
            CellInput::new(all[0].cell.out_point().clone(), 0),
            CellInput::new(all[JOB_INDEX].cell.out_point().clone(), job.since),
        ];
        let mut deps = ctx.deps.clone();
        let mut header_deps = Vec::new();
        let mut witnesses = vec![
            WitnessArgs::new_builder()
                .lock(Some(Bytes::from(vec![0u8; 65])).pack())
                .build()
                .as_bytes(),
            Bytes::new(),
        ];
        let mut extra_outputs: Vec<presign::Output> = Vec::new();
        if let Some(t) = sk {
            let raw = t.raw();
            inputs.extend(raw.inputs());
            deps.extend(raw.cell_deps());
            header_deps.extend(raw.header_deps());
            for (o, d) in raw.outputs().into_iter().zip(raw.outputs_data()) {
                extra_outputs.push((o, d.raw_data()));
            }
            witnesses.extend(t.witnesses().into_iter().map(|w| w.raw_data()));
        }
        let outputs = |fee: u64| -> Result<Vec<presign::Output>, String> {
            let job_out = job_cap
                .checked_sub(job.tip_shannons)
                .and_then(|c| c.checked_sub(fee))
                .ok_or("the job cell cannot pay tip and fee")?;
            // Output JOB_INDEX (after the wallet output) is the job's: the job lock wants the recreated
            // job or the refund at the index of the job input.
            let mut v = vec![
                Out::plain(self.runner_lock.clone(), wallet_cap).cell(),
                (
                    third
                        .clone()
                        .capacity(Pack::<packed::Uint64>::pack(&job_out))
                        .build(),
                    third_data.clone(),
                ),
            ];
            v.extend(extra_outputs.iter().cloned());
            Ok(v)
        };
        let build = |fee: u64| -> Result<TransactionView, String> {
            let mut b = TransactionBuilder::default()
                .cell_deps(deps.clone())
                .header_deps(header_deps.clone())
                .inputs(inputs.clone());
            for (o, d) in outputs(fee)? {
                b = b.output(o).output_data(d.pack());
            }
            Ok(
                b.witnesses(witnesses.iter().map(|w| w.pack()).collect::<Vec<_>>())
                    .build(),
            )
        };
        let fee = fee_for_size(build(0)?.data().as_slice().len())?;
        Ok(Draft {
            tx: build(fee)?,
            inputs: all,
            outputs: outputs(fee)?,
            fee,
        })
    }

    /// The job cell as an input: verified, exactly this deployment's job lock and the job type of the service
    /// that ran, with the data that was run. The terms in `job` are the ones in that data.
    async fn job_input(&self, job: &RunJob) -> Result<presign::Input, Failure> {
        let (h, i) = parse_out_point(&job.outpoint)?;
        let cell = presign::verify(&self.rpc, &out_point_from(&h, i)?).await?;
        let input = presign::Input::new(
            cell,
            presign::Role::Exact {
                name: "job cell",
                lock: self.job_lock_script(),
                type_: Some(self.job_type_script(&job.service_code_hash)),
                data: Some(Bytes::copy_from_slice(&job.data)),
            },
        )?;
        let differs = |what: &str| {
            Err(Failure::from(format!(
                "the {what} of job {} is not the one of its verified cell; nothing is signed",
                job.outpoint
            )))
        };
        if input.cell.capacity() != job.capacity {
            return differs("capacity");
        }
        let terms = crate::jobs::decode(&RawJob {
            outpoint: job.outpoint.clone(),
            service_code_hash: hx(&job.service_code_hash),
            capacity: job.capacity,
            block: 0,
            data: job.data.clone(),
        })
        .ok_or("the job data is malformed")?;
        if terms.tip_shannons != job.tip_shannons
            || terms.max_fee_shannons != job.max_fee_shannons
            || terms.remaining_runs != job.remaining_runs
        {
            return differs("tip, fee limit or number of runs");
        }
        if let Some(l) = &job.refund_lock {
            if script_hash(l).as_bytes() != terms.refund_lock_hash.as_slice() {
                return differs("refund lock");
            }
        }
        Ok(input)
    }

    /// Broadcasts a transaction. A node that already has it counts as success.
    pub async fn send(&self, tx: &TransactionView) -> Result<(), SendError> {
        send_transaction(&self.rpc, tx.data()).await
    }

    /// Broadcasts a stored transaction again (molecule).
    pub async fn send_raw(&self, raw: &[u8]) -> Result<(), SendError> {
        match packed::Transaction::from_slice(raw) {
            Ok(tx) => send_transaction(&self.rpc, tx).await,
            Err(e) => Err(SendError::Unclear(format!("the stored transaction is damaged: {e}"))),
        }
    }

    /// The hash of the main chain's block `number`; `None` above the tip.
    pub async fn block_hash(&self, number: u64) -> Result<Option<String>, Failure> {
        let h = self.call("get_block_hash", json!([format!("0x{number:x}")])).await?;
        Ok(h.as_str().map(str::to_string))
    }

    pub async fn tx_status(&self, tx_hash: &str) -> Result<TxStatus, Failure> {
        let r = self.call("get_transaction", json!([tx_hash])).await?;
        self.status_of(&r).await
    }

    /// The status in a `get_transaction` answer.
    async fn status_of(&self, answer: &Value) -> Result<TxStatus, Failure> {
        let st = &answer["tx_status"];
        let status = st["status"].as_str().unwrap_or("unknown").to_string();
        let mut number = hex_u64(&st["block_number"]);
        let hash = st["block_hash"].as_str().map(str::to_string);
        if status == "committed" && number.is_none() {
            if let Some(h) = &hash {
                number = hex_u64(&self.call("get_header", json!([h])).await?["number"]);
            }
        }
        Ok(TxStatus {
            block: number.zip(hash).filter(|_| status == "committed"),
            reason: st["reason"].as_str().unwrap_or("").to_string(),
            status,
        })
    }

    /// The requests of one round of checks of spent cells.
    pub fn round(&self) -> crate::consumed::Round<'_> {
        crate::consumed::Round::new(&self.rpc)
    }

    /// The committed transaction that spent the cell (see `Round::find_spender`).
    pub async fn find_spender(
        &self,
        outpoint: &str,
        search: &mut SpenderSearch,
    ) -> Result<Option<String>, Failure> {
        let (h, i) = parse_out_point(outpoint)?;
        let spend = self.round().find_spender(&out_point_from(&h, i)?, search).await?;
        Ok(spend.map(|s| s.tx_hash))
    }

    /// The job cell at `outpoint` as `job_cells` lists it, from its verified content.
    pub async fn verified_job(&self, outpoint: &str) -> Result<RawJob, Failure> {
        let (h, i) = parse_out_point(outpoint)?;
        let cell = presign::verify(&self.rpc, &out_point_from(&h, i)?).await?;
        let service = cell.type_().ok_or("the job cell has no type script")?.args();
        Ok(RawJob {
            outpoint: outpoint.to_string(),
            service_code_hash: hx(service.raw_data()),
            capacity: cell.capacity(),
            block: 0,
            data: cell.data().to_vec(),
        })
    }

    /// The verified inputs of a skeleton (all of them must be live). Rejects a skeleton that spends a
    /// runner-owned cell (`check_skeleton_input` on the verified lock and type).
    async fn skeleton_inputs(
        &self,
        tx: &packed::Transaction,
    ) -> Result<Vec<presign::VerifiedCell>, Failure> {
        let policy = self.skeleton_policy();
        let mut cells = Vec::new();
        for (index, i) in tx.raw().inputs().into_iter().enumerate() {
            let point = i.previous_output();
            let op = out_point_str(&point);
            if !self.is_live(&op).await? {
                return Err(format!("skeleton input {op} is not live").into());
            }
            let cell = presign::verify(&self.rpc, &point).await?;
            let type_script = cell.type_().map(|t| script_ref(&t));
            check_skeleton_input(&policy, index, &script_ref(&cell.lock()), type_script.as_ref())?;
            cells.push(cell);
        }
        Ok(cells)
    }

    fn skeleton_policy(&self) -> SkeletonPolicy {
        let d = |x: &Deployed| (x.code_hash.0, x.hash_type as u8);
        SkeletonPolicy {
            runner_lock: script_ref(&self.runner_lock),
            runner_lock_hash: self.runner_lock_hash().0,
            dual_lock: d(&self.dual),
            job_lock: d(&self.job_lock),
            registry_type: d(&self.registry),
        }
    }

    /// Molecule `CellOutput` and data of a live cell, molecule `Header` or `Transaction` for the
    /// `chain_read` service call.
    pub async fn read_for_service(&self, kind: u64, key: &[u8]) -> Result<Option<Vec<u8>>, Failure> {
        match kind {
            0 | 1 => {
                let h = hx(&key[..32]);
                let i = u32::from_le_bytes(key[32..36].try_into().unwrap());
                Ok(self.live_cell(&format!("{h}:{i}")).await?.map(|(o, d)| {
                    if kind == 0 {
                        o.as_slice().to_vec()
                    } else {
                        d
                    }
                }))
            }
            2 => {
                let r = self.call("get_header", json!([hx(key)])).await?;
                if r.is_null() {
                    return Ok(None);
                }
                let h: json::HeaderView = serde_json::from_value(r).map_err(|e| e.to_string())?;
                Ok(Some(packed::Header::from(h.inner).as_slice().to_vec()))
            }
            _ => {
                let r = self.call("get_transaction", json!([hx(key)])).await?;
                if r["transaction"].is_null() {
                    return Ok(None);
                }
                let t: json::TransactionView =
                    serde_json::from_value(r["transaction"].clone()).map_err(|e| e.to_string())?;
                Ok(Some(packed::Transaction::from(t.inner).as_slice().to_vec()))
            }
        }
    }

    /// Out points of live cells whose lock (`script_type` 0) or type (1) starts with `script`
    /// (args as prefix), at most `limit`.
    pub async fn query_for_service(
        &self,
        script: &Script,
        script_type: u64,
        limit: usize,
    ) -> Result<Vec<OutPoint>, Failure> {
        // A service does not wait for an indexer that is behind.
        check_script(script)?;
        if !self.indexer_caught_up().await? {
            return Err(Failure::temporary("the node's indexer is behind the tip"));
        }
        let key = json!({
            "script": json::Script::from(script.clone()),
            "script_type": if script_type == 0 { "lock" } else { "type" },
            "script_search_mode": "prefix",
            "with_data": false,
        });
        let r = self
            .call(
                "get_cells",
                json!([key, "asc", format!("0x{limit:x}"), Value::Null]),
            )
            .await?;
        let mut out = Vec::new();
        for c in r["objects"].as_array().into_iter().flatten().take(limit) {
            let op: json::OutPoint =
                serde_json::from_value(c["out_point"].clone()).map_err(|e| e.to_string())?;
            out.push(op.into());
        }
        Ok(out)
    }
}

/// How often a wallet transaction chooses its cells again because other transactions took them.
const WALLET_TRIES: usize = 5;

/// Index of the job input in a run transaction, and of the recreated job or refund output (the job lock's
/// same-index rule, F-CON-003): the runner wallet cell is input and output 0.
pub const JOB_INDEX: usize = 1;

/// Runner wallet cell and cell deps of run transactions; advanced after each submitted run so that
/// runs of one batch chain on each other's outputs.
#[derive(Clone)]
pub struct RunContext {
    pub runner: presign::VerifiedCell,
    deps: Vec<CellDep>,
}

impl RunContext {
    /// Whether this wallet cell or cell dep is part of the context.
    pub fn uses(&self, outpoint: &str) -> bool {
        let deps = self.deps.iter().map(|d| d.out_point());
        deps.chain([self.runner.out_point().clone()])
            .any(|p| out_point_str(&p) == outpoint)
    }
}

/// A job ready for its run transaction.
pub struct RunJob {
    pub outpoint: String,
    pub service_code_hash: Vec<u8>,
    pub capacity: u64,
    pub data: Vec<u8>,
    pub since: u64,
    pub tip_shannons: u64,
    pub max_fee_shannons: u64,
    pub remaining_runs: u32,
    pub refund_lock: Option<Script>,
    pub skeleton: Option<packed::Transaction>,
}

/// The most node requests and the largest script of a search for a refund lock (`Chain::find_lock`).
pub const REFUND_LOCK_REQUESTS: usize = 16;
pub const REFUND_LOCK_MAX_BYTES: usize = 4096;

/// Reads transactions for `Chain::find_lock`: each one once, up to the request limit.
struct TxReader<'a> {
    chain: &'a Chain,
    seen: std::collections::HashMap<packed::Byte32, Option<packed::Transaction>>,
}

impl<'a> TxReader<'a> {
    fn new(chain: &'a Chain) -> TxReader<'a> {
        TxReader {
            chain,
            seen: Default::default(),
        }
    }

    /// `None` if the node does not know the transaction, or no request is left.
    async fn get(&mut self, hash: &packed::Byte32) -> Result<Option<packed::Transaction>, Failure> {
        if let Some(t) = self.seen.get(hash) {
            return Ok(t.clone());
        }
        if self.seen.len() >= REFUND_LOCK_REQUESTS {
            return Ok(None);
        }
        let answer = self.chain.call("get_transaction", json!([hx(hash.as_slice())])).await?;
        let tx = presign::transaction_of(&answer);
        self.seen.insert(hash.clone(), tx.clone());
        Ok(tx)
    }

    async fn lock_of(&mut self, point: &OutPoint) -> Result<Option<Script>, Failure> {
        let i: u32 = point.index().unpack();
        let tx = self.get(&point.tx_hash()).await?;
        Ok(tx.and_then(|t| t.raw().outputs().get(i as usize)).map(|o| o.lock()))
    }
}

/// An unsigned run transaction: what `presign::check` needs, and the fee for its size.
struct Draft {
    tx: TransactionView,
    inputs: Vec<presign::Input>,
    outputs: Vec<presign::Output>,
    fee: u64,
}

impl Draft {
    fn check(self, max_fee: u64) -> Result<presign::Checked, String> {
        presign::check(self.tx, self.inputs, &self.outputs, Some(max_fee))
    }
}

/// A transaction as it is stored in the wallet journal.
pub(crate) fn journal_entry(
    tx: &TransactionView,
    kind: &'static str,
    job: Option<String>,
    amount: Option<u64>,
    sent_block: u64,
) -> journal::New {
    journal::New {
        tx_hash: hx(tx.hash().as_slice()),
        kind,
        job,
        amount,
        inputs: tx.input_pts_iter().map(|p| out_point_str(&p)).collect(),
        raw: tx.data().as_slice().to_vec(),
        sent_block,
    }
}

pub(crate) async fn send_transaction(rpc: &RpcClient, tx: packed::Transaction) -> Result<(), SendError> {
    let t = json::Transaction::from(tx);
    match rpc.call("send_transaction", json!([t, "passthrough"])).await {
        Ok(_) => Ok(()),
        Err(RpcError::Rpc { code, message }) => {
            let m = message.to_ascii_lowercase();
            if code == -1107 || m.contains("duplicated") {
                Ok(())
            } else if code == -32603 || m.contains("timeout") || m.contains("timed out") {
                // An internal error: the transaction may have been accepted before it.
                Err(SendError::Unclear(message))
            } else {
                Err(SendError::Refused(message))
            }
        }
        Err(e) => Err(SendError::Unclear(e.to_string())),
    }
}

/// Records the first broadcast of a stored transaction; returns its hash. Only a refusal frees its cells.
pub(crate) fn after_broadcast(
    db: &Db,
    tx: &TransactionView,
    sent: Result<(), SendError>,
) -> Result<String, String> {
    let hash = hx(tx.hash().as_slice());
    match sent {
        Ok(()) => Ok(hash),
        Err(SendError::Refused(m)) => {
            let m = presign::printable(&m);
            db.journal_end(&hash, journal::REFUSED, 0, Some(&m), None)?;
            Err(format!("the node rejected the transaction: {m}"))
        }
        Err(SendError::Unclear(m)) => Err(format!(
            "the node gave no clear answer ({}). The transaction {hash} may have been sent. It stays \
             recorded as pending, its cells stay reserved, and it is sent again if the node does not know \
             it. Do not repeat the action; see `csr wallet status`",
            presign::printable(&m)
        )),
    }
}

pub struct BuiltRun {
    pub tx: TransactionView,
    pub tx_hash: String,
    pub fee: u64,
    pub next: RunContext,
}

/// `0x<tx hash>:<index>` → (tx hash, index).
pub fn parse_out_point(s: &str) -> Result<(String, u32), String> {
    let (h, i) = s
        .split_once(':')
        .ok_or_else(|| format!("bad outpoint {s}"))?;
    let i: u32 = i.parse().map_err(|_| format!("bad outpoint {s}"))?;
    Ok((h.to_string(), i))
}

pub fn read_json(p: &Path) -> Result<Value, String> {
    let t = std::fs::read_to_string(p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
    serde_json::from_str(&t).map_err(|e| format!("{} is not JSON: {e}", p.display()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScriptRef {
    pub code_hash: [u8; 32],
    pub hash_type: u8,
    pub args: Vec<u8>,
}

fn script_ref(s: &Script) -> ScriptRef {
    ScriptRef {
        code_hash: Unpack::<H256>::unpack(&s.code_hash()).0,
        hash_type: s.hash_type().as_slice()[0],
        args: s.args().raw_data().to_vec(),
    }
}

/// Whether a cell was consumed. A current CKB node answers `get_live_cell` with `unknown` (not
/// `dead`) for a spent cell, so `unknown` counts as consumed when the transaction that created the
/// cell is committed and has that output; a cell of an unknown or uncommitted transaction is not.
pub async fn cell_consumed(rpc: &RpcClient, tx_hash: &str, index: u32) -> Result<bool, String> {
    let live = rpc
        .call(
            "get_live_cell",
            json!([{"tx_hash": tx_hash, "index": format!("0x{index:x}")}, false]),
        )
        .await
        .map_err(|e| e.to_string())?;
    match live["status"].as_str() {
        Some("dead") => return Ok(true),
        Some("unknown") => {}
        _ => return Ok(false),
    }
    let tx = rpc
        .call("get_transaction", json!([tx_hash]))
        .await
        .map_err(|e| e.to_string())?;
    Ok(created_and_committed(&tx, index))
}

/// The `get_transaction` answer shows a committed transaction with an output at `index`.
pub fn created_and_committed(tx: &Value, index: u32) -> bool {
    tx["tx_status"]["status"] == "committed"
        && tx["transaction"]["outputs"]
            .as_array()
            .is_some_and(|o| (index as usize) < o.len())
}

/// Limits of a service's transaction skeleton (`spec/host-interface.md`). `SKELETON_MAX_DEPS` holds for the cell
/// deps and for the header deps.
pub const SKELETON_MAX_BYTES: usize = 65536;
pub const SKELETON_MAX_INPUTS: usize = 64;
pub const SKELETON_MAX_OUTPUTS: usize = 64;
pub const SKELETON_MAX_DEPS: usize = 32;

/// The fee of a transaction of `len` bytes: 1,100 shannons per KB of its size in a block (the node's minimum
/// is 1,000).
fn fee_for_size(len: usize) -> Result<u64, String> {
    let size = (len as u64).checked_add(4).ok_or("size overflow")?;
    Ok(size.checked_mul(1100).ok_or("fee overflow")?.div_ceil(1000))
}

/// A script whose `hash_type` has a JSON form.
pub(crate) fn check_script(s: &Script) -> Result<(), String> {
    ScriptHashType::try_from(s.hash_type())
        .map(|_| ())
        .map_err(|_| "invalid hash_type in a script".to_string())
}

/// Checks a service's skeleton by itself, before any node request and before anything is signed: its size and
/// counts, its enum values, its inputs (none twice, not the job cell) and the sum of its outputs.
pub(crate) fn validate_skeleton(
    tx: &packed::Transaction,
    job_out_point: &packed::OutPoint,
) -> Result<(), String> {
    let bad = |why: String| Err(format!("invalid transaction skeleton: {why}"));
    let raw = tx.raw();
    for (what, n, max) in [
        ("bytes", tx.as_slice().len(), SKELETON_MAX_BYTES),
        ("inputs", raw.inputs().len(), SKELETON_MAX_INPUTS),
        ("outputs", raw.outputs().len(), SKELETON_MAX_OUTPUTS),
        ("cell deps", raw.cell_deps().len(), SKELETON_MAX_DEPS),
        ("header deps", raw.header_deps().len(), SKELETON_MAX_DEPS),
    ] {
        if n > max {
            return bad(format!("{n} {what}, at most {max} are allowed"));
        }
    }
    if raw.outputs().len() != raw.outputs_data().len() {
        return bad("the numbers of outputs and outputs_data differ".into());
    }
    let mut seen = std::collections::HashSet::new();
    for (n, input) in raw.inputs().into_iter().enumerate() {
        let point = input.previous_output();
        if point.as_slice() == job_out_point.as_slice() {
            return bad(format!("input {n} is the job cell"));
        }
        if !seen.insert(point.as_bytes()) {
            return bad(format!("input {n} repeats an out point"));
        }
    }
    let mut seen = std::collections::HashSet::new();
    for (n, dep) in raw.cell_deps().into_iter().enumerate() {
        if DepType::try_from(dep.dep_type()).is_err() {
            return bad(format!("cell dep {n} has an invalid dep_type"));
        }
        if !seen.insert(dep.out_point().as_bytes()) {
            return bad(format!("cell dep {n} repeats an out point"));
        }
    }
    for (n, o) in raw.outputs().into_iter().enumerate() {
        for (what, script) in [("lock", Some(o.lock())), ("type", o.type_().to_opt())] {
            if script.is_some_and(|s| check_script(&s).is_err()) {
                return bad(format!("output {n} has an invalid {what} hash_type"));
            }
        }
    }
    sum_capacity(raw.outputs().into_iter().map(|o| Unpack::<u64>::unpack(&o.capacity())))
        .map_err(|e| format!("invalid transaction skeleton: {e}"))?;
    Ok(())
}

/// `validate_skeleton`, and the fee for the skeleton's size alone must fit `max_fee`.
fn check_skeleton(
    tx: &packed::Transaction,
    job_out_point: &packed::OutPoint,
    max_fee: u64,
) -> Result<(), String> {
    validate_skeleton(tx, job_out_point)?;
    let min = fee_for_size(tx.as_slice().len())?;
    if min > max_fee {
        return Err(format!(
            "the fee for the transaction skeleton alone ({min} shannons) is above the job's max_fee_shannons ({max_fee})"
        ));
    }
    Ok(())
}

/// The skeleton a service stored with `tx_skeleton_put`, decoded and checked (no node request).
pub(crate) fn parse_skeleton(
    bytes: &[u8],
    job_outpoint: &str,
    max_fee: u64,
) -> Result<packed::Transaction, String> {
    if bytes.len() > SKELETON_MAX_BYTES {
        return Err(format!(
            "invalid transaction skeleton: {} bytes, at most {SKELETON_MAX_BYTES} are allowed",
            bytes.len()
        ));
    }
    let tx = packed::Transaction::from_slice(bytes)
        .map_err(|_| "the transaction skeleton is not a molecule Transaction")?;
    let (h, i) = parse_out_point(job_outpoint)?;
    check_skeleton(&tx, &out_point_from(&h, i)?, max_fee)?;
    Ok(tx)
}

/// The testnet deployments of the CSR contracts (all `data2`). A skeleton never spends a cell of any of
/// them. Hashes are only added to these lists: cells of an old deployment can still be live.
const KNOWN_DUAL_LOCKS: [H256; 2] = [
    h256!("0xe81c8076b9fd9e18e2394a5933f841b6ce924d398d52bdcd26f876378a7feb76"),
    h256!("0x1d934fbd6f1e7bf0bfe39119f321c625659e61c479f2b1740f30d790ebf1c2d5"),
];
const KNOWN_REGISTRIES: [H256; 5] = [
    h256!("0x47fee83ea91eabdfc8827045f63fe051b8fee5c05b9280a35f42f2e3597d3f36"),
    h256!("0x4796879ebfc99db2cfd6205545382ab81a662bfdac7cc276d438f8aaef1788eb"),
    h256!("0x411aceb357a61684226169902cab2ccf64f470f0aaf93687d7cd2904f3c741d8"),
    h256!("0xc047d4036a79f38535eb8560f17b79aea100f9e27c2f9267c9fa333d4ebd5067"),
    h256!("0xfc793a6a201037498630f6c8ce5aa263316f44d032d44889553d3c14384e13c9"),
];
/// The registry (contracts v3) that checks `CSR-STAKE-CONSENT-v1`; later ones check v2.
const V1_CONSENT_REGISTRY: H256 =
    h256!("0xc047d4036a79f38535eb8560f17b79aea100f9e27c2f9267c9fa333d4ebd5067");
const KNOWN_JOB_LOCKS: [H256; 4] = [
    h256!("0x7dc04432bf57078a8865e119aae43644adee88f3098467375939eb4c9364a66b"),
    h256!("0x93122d3717533f248c22b7a4cf208f1bcf5226799b890fc758dc494e9d3d0657"),
    h256!("0x74f086bb31e2499b0674667639049a8e866e9fdb96fb8986b67d51a1356517c7"),
    h256!("0x53acb984728884282457ac353173bb806a96e14e26a58d0af6ad23565b5fae2b"),
];
/// The float lock of the first deployment; its args can name the runner as well.
const KNOWN_FLOAT_LOCK: H256 =
    h256!("0x12e08905bf148b00a0a492b709deb88a46c08e5fb9c80be6395034867543dd37");

/// The type args of the registry cells: the config cell's type hash before contracts v3, its Type ID since.
const REGISTRY_ARGS_V2: H256 =
    h256!("0x581bc7bfe6c621361d665f79452e4ce3c8644d134980c0d29ca5302cd6b37439");
const REGISTRY_ARGS_V3: H256 =
    h256!("0x912124d6e825500f3ef8b5d91f213d637e4b23ddf9f44a8142ed9a5e70678bc2");
/// The config Type ID of the 0.7.1 redeploy (Dec 2026), which has a new config cell.
const REGISTRY_ARGS_V3_071: H256 =
    h256!("0x72358e59950186239e9f45bc8bf2c7e3121486130ca871a5ad401076c9004f80");
/// The registry args of each entry of `KNOWN_REGISTRIES`, in the same order.
const KNOWN_REGISTRY_ARGS: [H256; 5] = [
    REGISTRY_ARGS_V2,
    REGISTRY_ARGS_V2,
    REGISTRY_ARGS_V2,
    REGISTRY_ARGS_V3,
    REGISTRY_ARGS_V3_071,
];

/// The registry type scripts of the testnet deployments, oldest first.
fn known_registry_types() -> impl Iterator<Item = Script> {
    KNOWN_REGISTRIES.iter().zip(KNOWN_REGISTRY_ARGS.iter()).map(|(code_hash, args)| {
        Script::new_builder()
            .code_hash(code_hash.pack())
            .hash_type(packed::Byte::new(ScriptHashType::Data2 as u8))
            .args(Bytes::copy_from_slice(args.as_bytes()).pack())
            .build()
    })
}

/// What a skeleton input must not be: a cell owned by the runner. The hashes of the current deployment are
/// here; `check_skeleton_input` also knows the earlier ones.
pub struct SkeletonPolicy {
    pub runner_lock: ScriptRef,
    pub runner_lock_hash: [u8; 32],
    pub dual_lock: ([u8; 32], u8),
    pub job_lock: ([u8; 32], u8),
    pub registry_type: ([u8; 32], u8),
}

/// Rejects a skeleton input that is a runner-owned cell (F-SEC-001): the runner wallet lock, a dual lock
/// naming the runner (or with malformed args), a job cell or a registry cell, of any CSR deployment. Only
/// the code hash is compared: each hash names one program, whatever the hash type.
pub fn check_skeleton_input(
    p: &SkeletonPolicy,
    index: usize,
    lock: &ScriptRef,
    type_script: Option<&ScriptRef>,
) -> Result<(), String> {
    let is = |s: &ScriptRef, current: &([u8; 32], u8), known: &[H256]| {
        s.code_hash == current.0 || known.iter().any(|k| k.0 == s.code_hash)
    };
    let names_runner = || match lock.args.len() {
        32 | 64 => lock.args.chunks(32).any(|h| h == p.runner_lock_hash),
        _ => true,
    };
    let reason = if *lock == p.runner_lock {
        "is a cell of the runner wallet"
    } else if is(lock, &p.dual_lock, &KNOWN_DUAL_LOCKS) && names_runner() {
        "is locked by a dual lock naming the runner"
    } else if is(lock, &p.job_lock, &KNOWN_JOB_LOCKS) {
        "is a job cell"
    } else if lock.code_hash == KNOWN_FLOAT_LOCK.0 {
        "is a cell of an old CSR deployment"
    } else if type_script.is_some_and(|t| is(t, &p.registry_type, &KNOWN_REGISTRIES)) {
        "is a registry cell"
    } else {
        return Ok(());
    };
    Err(format!("skeleton input {index} {reason}: a skeleton must not spend runner-owned cells"))
}

/// A copy of the script with its own buffer: a script read from a transaction is a view that keeps the
/// whole transaction alive for as long as it is held.
fn owned_script(s: &Script) -> Option<Script> {
    Script::from_slice(s.as_slice()).ok()
}

#[cfg(test)]
mod audit_guard_tests {
    use super::*;

    #[test]
    fn scan_c19_found_refund_lock_is_not_a_view_into_the_transaction() {
        let lock = Script::new_builder().args(Bytes::from(vec![5u8; 20]).pack()).build();
        let tx = packed::Transaction::new_builder()
            .raw(
                packed::RawTransaction::new_builder()
                    .outputs(vec![packed::CellOutput::new_builder().lock(lock.clone()).build()].pack())
                    .build(),
            )
            .witnesses(vec![Bytes::from(vec![9u8; 100_000]).pack()].pack())
            .build();
        let inside = |s: &Script| {
            let (p, w) = (s.as_slice().as_ptr() as usize, tx.as_slice().as_ptr() as usize);
            p >= w && p + s.as_slice().len() <= w + tx.as_slice().len()
        };
        let view = tx.raw().outputs().get(0).unwrap().lock();
        assert!(inside(&view), "premise: a script read from a transaction is a view");
        let owned = owned_script(&view).unwrap();
        assert_eq!(owned, lock);
        assert!(!inside(&owned));
    }
    use crate::testnode::{deployed, deployment, hx as hex0x, job_data, key, output, rig, script_json, Rig};

    /// The scripts of the A8 deployment.
    fn a8(name: &str, args: &str) -> Script {
        let d: Value = serde_json::from_str(include_str!("testdata/deployments-testnet-a8.json")).unwrap();
        let s = &d["scripts"][name];
        crate::testnode::script_of(
            json!({"code_hash": s["code_hash"], "hash_type": s["hash_type"], "args": args}),
        )
    }

    fn data2(code_hash: &H256, args: &[u8]) -> Script {
        Script::new_builder()
            .code_hash(code_hash.pack())
            .hash_type(packed::Byte::new(ScriptHashType::Data2 as u8))
            .args(Bytes::copy_from_slice(args).pack())
            .build()
    }

    fn other() -> Script {
        key(0x42).1
    }

    /// Builds the settlement of a real job whose skeleton spends a real cell with these scripts and pays
    /// another lock. `Err` = why nothing was signed.
    async fn settle(r: &Rig, lock: &Script, type_: Option<&Script>) -> Result<TransactionView, String> {
        let cap = 545 * CKB;
        let live = r.w.lock().unwrap().add(output(cap, lock, type_), &[0; 373]);
        let (h, i) = parse_out_point(&live).unwrap();
        let skeleton = TransactionBuilder::default()
            .input(CellInput::new(out_point_from(&h, i).unwrap(), 0))
            .output(output(cap, &other(), None))
            .output_data(Bytes::new().pack())
            .build()
            .data();
        let data = job_data(CKB, 10_000_000, 70_000_000, 5000, &other(), 1);
        let chain = r.chain().await;
        let ctx = chain.run_context().await.unwrap();
        let job = RunJob {
            outpoint: r.add_job(400 * CKB, &data, &other()),
            service_code_hash: hex::decode(&r.service[2..]).unwrap(),
            capacity: 400 * CKB,
            data,
            since: 0,
            tip_shannons: CKB,
            max_fee_shannons: 10_000_000,
            remaining_runs: 1,
            refund_lock: Some(other()),
            skeleton: Some(skeleton),
        };
        let asked = std::sync::atomic::AtomicBool::new(false);
        let may_sign = || {
            asked.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        };
        let built = chain.build_run(&ctx, &job, &may_sign).await;
        // Refused before anything was about to be signed.
        assert_eq!(asked.into_inner(), built.is_ok());
        built.map(|b| b.tx).map_err(String::from)
    }

    async fn ready() -> Rig {
        let r = rig().await;
        r.add_registration(&r.registration());
        r.add_wallet(1000 * CKB);
        r
    }

    #[tokio::test]
    async fn audit_p5_4_guard_protects_old_deployments() {
        let r = ready().await;
        let me = r.runner_lock.calc_script_hash();
        let me = me.as_slice();
        let twice = hex0x([me, me].concat());
        let config = REGISTRY_ARGS_V2.to_string();
        let config = format!("0x{}", config.trim_start_matches("0x"));

        // An A8 registration that the runner owns, and the current one (control).
        let old = (a8("dual_lock", &twice), a8("registry", &config));
        let now = (deployed("dual_lock", &twice), crate::testnode::registry_type());
        for (lock, type_) in [&old, &now] {
            for t in [Some(type_), None] {
                let e = settle(&r, lock, t).await.unwrap_err();
                assert!(e.contains("skeleton input 0 is locked by a dual lock naming the runner"), "{e}");
            }
            let e = settle(&r, &other(), Some(type_)).await.unwrap_err();
            assert!(e.contains("is a registry cell"), "{e}");
        }
        // Every deployment.
        for registry in &KNOWN_REGISTRIES {
            let e = settle(&r, &other(), Some(&data2(registry, &[1; 32]))).await.unwrap_err();
            assert!(e.contains("is a registry cell"), "{e}");
        }
        for job_lock in &KNOWN_JOB_LOCKS {
            let e = settle(&r, &data2(job_lock, &[1; 32]), None).await.unwrap_err();
            assert!(e.contains("is a job cell"), "{e}");
        }
        let e = settle(&r, &data2(&KNOWN_FLOAT_LOCK, &[1; 72]), None).await.unwrap_err();
        assert!(e.contains("old CSR deployment"), "{e}");
        // The lists contain the current deployment.
        let hash = |name: &str| -> H256 {
            serde_json::from_value(deployment()["scripts"][name]["code_hash"].clone()).unwrap()
        };
        assert!(KNOWN_DUAL_LOCKS.contains(&hash("dual_lock")));
        assert!(KNOWN_REGISTRIES.contains(&hash("registry")));
        assert!(KNOWN_JOB_LOCKS.contains(&hash("job_lock")));
        // ... with the args of the current deployment, so `list-old` leaves it out.
        assert!(known_registry_types().any(|t| t == crate::testnode::registry_type()));

        // Control: a cell that has nothing to do with CSR can be spent.
        let tx = settle(&r, &other(), None).await.unwrap();
        assert_eq!(script_json(&tx.outputs().get(2).unwrap().lock()), script_json(&other()));
    }

    #[tokio::test]
    async fn audit_p5_4_guard_protects_32_byte_dual_lock_args() {
        let r = ready().await;
        let me = r.runner_lock.calc_script_hash().as_slice().to_vec();
        let foreign = vec![0x55u8; 32];
        for dual in &KNOWN_DUAL_LOCKS {
            let protected = [
                me.clone(),
                [me.clone(), foreign.clone()].concat(),
                [foreign.clone(), me.clone()].concat(),
                // Malformed args.
                vec![],
                vec![0x55; 20],
                vec![0x55; 33],
                [me.clone(), vec![0]].concat(),
                vec![0x55; 96],
            ];
            for args in protected {
                let e = settle(&r, &data2(dual, &args), None).await.unwrap_err();
                assert!(e.contains("dual lock"), "{} bytes: {e}", args.len());
            }
            // Control: dual locks of others.
            for args in [foreign.clone(), vec![0x55; 64]] {
                assert!(settle(&r, &data2(dual, &args), None).await.is_ok());
            }
        }
    }

    #[tokio::test]
    async fn list_old_finds_only_own_cells_of_old_registries() {
        let r = ready().await;
        let me = r.runner_lock.calc_script_hash().as_slice().to_vec();
        let foreign = vec![0x55u8; 32];
        // Every deployment before the current one, the Oct 2026 contracts v3 included.
        let old: Vec<Script> = known_registry_types().take(KNOWN_REGISTRIES.len() - 1).collect();
        let add = |args: Vec<u8>, type_: &Script| {
            let lock = data2(&KNOWN_DUAL_LOCKS[0], &args);
            r.w.lock().unwrap().add(output(543 * CKB, &lock, Some(type_)), &[0; 10])
        };
        let mine = add([me.clone(), me.clone()].concat(), &old[2]);
        let operated = add([foreign.clone(), me.clone()].concat(), &old[0]);
        add([foreign.clone(), foreign].concat(), &old[2]);
        let v3 = add([me.clone(), me.clone()].concat(), &old[3]);
        let found = r.chain().await.old_registrations().await.unwrap();
        let found = found["old_registrations"].as_array().unwrap().clone();
        let seen: Vec<_> = found.iter().map(|c| (c["outpoint"].clone(), c["owned"].clone())).collect();
        assert_eq!(
            seen,
            [(json!(operated), json!(false)), (json!(mine), json!(true)), (json!(v3), json!(true))]
        );
        assert_eq!(found[1]["capacity_shannons"], 543 * CKB);
    }
}

#[cfg(test)]
mod audit_sum_tests {
    #[test]
    fn audit_p1_16_checked_capacity_sums() {
        assert_eq!(super::sum_capacity([1, 2, 3]).unwrap(), 6);
        assert_eq!(super::sum_capacity(Vec::new()).unwrap(), 0);
        assert!(super::sum_capacity([u64::MAX, 1]).is_err());
        assert!(super::sum_capacity([u64::MAX / 2 + 1, u64::MAX / 2 + 1]).is_err());
    }
}

#[cfg(test)]
mod consumed_tests {
    use super::created_and_committed;
    use serde_json::json;

    // Integration (Oct 2026): CKB answers `unknown` for a spent cell; the creating transaction decides.
    #[test]
    fn unknown_cell_of_a_committed_output_is_consumed() {
        let tx = json!({"tx_status": {"status": "committed"}, "transaction": {"outputs": [{}, {}]}});
        assert!(created_and_committed(&tx, 0));
        assert!(created_and_committed(&tx, 1));
        assert!(!created_and_committed(&tx, 2), "no such output: never existed");
        let pending = json!({"tx_status": {"status": "pending"}, "transaction": {"outputs": [{}]}});
        assert!(!created_and_committed(&pending, 0));
        let unknown = json!({"tx_status": {"status": "unknown"}, "transaction": null});
        assert!(!created_and_committed(&unknown, 0));
        assert!(!created_and_committed(&serde_json::Value::Null, 0));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn embedded_testnet_deployment_parses() {
        let d = parse_deployments(TESTNET_DEPLOYMENTS, "deployments/testnet.json").unwrap();
        // contracts v3 on testnet, 0.7.1 redeploy (Dec 2026)
        assert_eq!(
            format!("{:x}", d.registry.code_hash),
            "fc793a6a201037498630f6c8ce5aa263316f44d032d44889553d3c14384e13c9"
        );
        assert_eq!(d.registry.dep_type, DepType::Code);
        assert!(d.config_type.is_some(), "the testnet file is a contracts v3 deployment");
        assert_eq!(d.registry_args(), d.config_type_args);
    }

    #[test]
    fn deployments_reject_unknown_dep_type() {
        let mut v: Value = serde_json::from_str(TESTNET_DEPLOYMENTS).unwrap();
        v["scripts"]["registry"]["dep_type"] = json!("group");
        assert!(parse_deployments(&v.to_string(), "x").is_err());
    }

    use super::*;

    #[test]
    fn amounts() {
        assert_eq!(ckb_to_shannons("1").unwrap(), CKB);
        assert_eq!(ckb_to_shannons("0.5").unwrap(), CKB / 2);
        assert!(ckb_to_shannons("1.123456789").is_err());
        assert!(ckb_to_shannons("x").is_err());
        assert!(ckb_to_shannons("").is_err());
    }

    fn v2_attestation_json() -> Value {
        json!({
            "peer_id": "QmPeer", "service_pubkey": format!("0x02{}", "11".repeat(32)),
            "network": "devnet", "expiry_ms": 12345, "signature": format!("0x{}", "22".repeat(65)),
            "stake": format!("0x{}:3", "5a".repeat(32)),
            "registry_type_hash": format!("0x{}", "4e".repeat(32)),
        })
    }

    #[test]
    fn registry_data_roundtrip() {
        let att = Attestation::parse(&v2_attestation_json()).unwrap();
        let reg = att
            .registry_v3(
                &H256::from_slice(&[7u8; 32]).unwrap(),
                "https://h.example:8131",
            )
            .unwrap();
        let data = reg.encode();
        assert_eq!(RegistryV3::decode(&data).unwrap(), reg);
        let r = parse_registry_data(&data).unwrap();
        assert_eq!(r.peer_id, "QmPeer");
        assert_eq!(r.service_pubkey.len(), 33);
        assert_eq!(r.payout_lock_hash, vec![7u8; 32]);
        assert_eq!(r.expiry_ms, 12345);
        assert_eq!(r.version, 3);
        assert_eq!(r.endpoint, "https://h.example:8131");
        let stake = out_point_from(&format!("0x{}", "5a".repeat(32)), 3).unwrap();
        assert_eq!(r.stake.unwrap(), stake);
    }

    #[test]
    fn registry_v3_decode_refusals() {
        let att = Attestation::parse(&v2_attestation_json()).unwrap();
        let data = att
            .registry_v3(&H256::from_slice(&[7u8; 32]).unwrap(), "")
            .unwrap()
            .encode();
        // trailing byte, wrong total size, a field count other than 10, a bad Bytes length
        let mut longer = data.clone();
        longer.push(0);
        assert!(RegistryV3::decode(&longer).is_none());
        let mut total = data.clone();
        total[0] ^= 1;
        assert!(RegistryV3::decode(&total).is_none());
        let mut fields11 = data.clone();
        fields11[4..8].copy_from_slice(&48u32.to_le_bytes());
        assert!(RegistryV3::decode(&fields11).is_none());
        let mut peer_len = data.clone();
        peer_len[45] ^= 1;
        assert!(RegistryV3::decode(&peer_len).is_none());
        assert!(RegistryV3::decode(&[]).is_none());
    }

    #[test]
    fn attestation_needs_stake_and_registry() {
        for k in ["stake", "registry_type_hash"] {
            let mut v = v2_attestation_json();
            v.as_object_mut().unwrap().remove(k);
            assert!(Attestation::parse(&v).unwrap_err().contains(k), "{k}");
        }
    }

    #[test]
    fn registry_v2_vector() {
        // Cells written before the v3 migration stay readable.
        let v = "7501000020000000540000007500000095000000960000004d0100005101000030000000516d5465737450656572313233343536373839306162636465666768696a6b6c6d6e6f707172737475767778797a414202466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27777777777777777777777777777777777777777777777777777777777777777701b7000000180000004c0000006d0000006e0000007600000030000000516d5465737450656572313233343536373839306162636465666768696a6b6c6d6e6f707172737475767778797a414202466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f270100505c18a301000004d5db9878eceb46d700d0c55677777b3b1d2a401773b24dae15789c071ef7d36794160555e176e0b1ca6b997892e7c9ce7320b2a2016e3102c46a495421ed5f01000000005a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a03000000";
        let data = hex::decode(v).unwrap();
        assert!(RegistryV3::decode(&data).is_none());
        let r = parse_registry_data(&data).unwrap();
        assert_eq!(
            r.peer_id,
            "QmTestPeer1234567890abcdefghijklmnopqrstuvwxyzAB"
        );
        assert_eq!(r.service_pubkey[0], 2);
        assert_eq!(r.payout_lock_hash, vec![0x77u8; 32]);
        assert_eq!(r.expiry_ms, 1_800_000_000_000);
        assert_eq!(r.version, 2);
        let stake = r.stake.unwrap();
        assert_eq!(out_point_str(&stake), format!("0x{}:3", "5a".repeat(32)));
    }

    /// The A8 (contracts v2) testnet deployment, replaced by contracts v3 in Oct 2026.
    const TESTNET_A8_DEPLOYMENTS: &str = include_str!("testdata/deployments-testnet-a8.json");

    /// A v3 deployments file: the A8 testnet file plus `scripts.config_type`, hashes made consistent.
    fn v3_deployments() -> Value {
        let mut v: Value = serde_json::from_str(TESTNET_A8_DEPLOYMENTS).unwrap();
        let mut d3 = parse_deployments(&v.to_string(), "x").unwrap();
        v["scripts"]["config_type"] = json!({
            "code_hash": format!("0x{}", "c1".repeat(32)), "hash_type": "data2",
            "tx_hash": format!("0x{}", "c2".repeat(32)), "index": 0,
        });
        d3.config_type = Some(load_deployed(&v, "config_type", "x").unwrap());
        v["config_cell"]["type_hash"] = json!(hx(script_hash(&d3.config_type_script()).as_bytes()));
        let reg = d3.registry.script(&d3.config_type_args);
        v["registry_type_hash"] = json!(hx(script_hash(&reg).as_bytes()));
        v
    }

    #[test]
    fn v3_deployments_use_csr_config_type() {
        let v = v3_deployments();
        let d = parse_deployments(&v.to_string(), "x").unwrap();
        let ct = d.config_type_script();
        assert_eq!(ct.code_hash().as_slice(), [0xc1; 32]);
        assert_eq!(
            ct.hash_type(),
            packed::Byte::new(ScriptHashType::Data2 as u8)
        );
        assert_eq!(d.registry_args(), d.config_type_args);
        // the A8 testnet file (contracts v2) still parses, with the Type ID config cell
        let v2 = parse_deployments(TESTNET_A8_DEPLOYMENTS, "t").unwrap();
        assert!(v2.config_type.is_none());
        assert_eq!(v2.registry_args(), v2.config_type_hash.as_bytes());
        // inconsistent hashes are refused
        let mut bad = v.clone();
        bad["registry_type_hash"] = json!(format!("0x{}", "00".repeat(32)));
        assert!(parse_deployments(&bad.to_string(), "x")
            .err()
            .unwrap()
            .contains("registry_type_hash"));
        let mut bad = v;
        bad["config_cell"]["type_hash"] = json!(format!("0x{}", "00".repeat(32)));
        assert!(parse_deployments(&bad.to_string(), "x")
            .err()
            .unwrap()
            .contains("type_hash"));
    }

    fn test_chain() -> Chain {
        let d = parse_deployments(&v3_deployments().to_string(), "x").unwrap();
        let key = secp256k1::SecretKey::from_slice(&[3u8; 32]).unwrap();
        let pk = secp256k1::PublicKey::from_secret_key(&secp256k1::Secp256k1::new(), &key)
            .serialize()
            .to_vec();
        Chain {
            rpc: RpcClient::new("http://127.0.0.1:1"),
            network: "devnet".into(),
            config_type: d.config_type_script(),
            registry_args: d.registry_args(),
            v3: true,
            endpoint: String::new(),
            dual: d.dual,
            registry: d.registry,
            job_type: d.job_type,
            job_lock: d.job_lock,
            registry_type_hash: d.registry_type_hash,
            runner_lock: sighash_lock(&blake2b_256(&pk)[..20]),
            service_key: Some(key),
            service_pubkey: pk,
            db: None,
            limits: ListLimits::default(),
        }
    }

    #[test]
    fn runner_owned_lock_has_32_byte_args() {
        let c = test_chain();
        let lock = c.runner_owned_lock();
        assert_eq!(
            lock.args().raw_data().as_ref(),
            c.runner_lock_hash().as_bytes()
        );
        assert!(c.is_runner_owned(&lock));
        let mut long = c.runner_lock_hash().as_bytes().to_vec();
        long.extend_from_slice(c.runner_lock_hash().as_bytes());
        assert!(c.is_runner_owned(&c.dual.script(&long)));
        assert!(!c.is_runner_owned(&c.dual.script(&[1u8; 32])));
        // 125 CKB less than v2 (373-byte data, 64-byte args) for the vector entry
        let reg = c.registry_type();
        let v2 = occupied(&c.dual.script(&long), Some(&reg), 373);
        assert_eq!(v2 - occupied(&lock, Some(&reg), 280), 125 * CKB);
    }

    #[tokio::test]
    async fn run_output_sits_at_the_job_input_index() {
        use crate::testnode::{job_data, output};
        let r = crate::testnode::rig().await;
        r.add_registration(&r.registration());
        r.add_wallet(100 * CKB);
        let c = r.chain().await;
        let ctx = c.run_context().await.unwrap();
        let sk_lock = sighash_lock(&[8u8; 20]);
        let sk_in = r.w.lock().unwrap().add(output(80 * CKB, &sk_lock, None), &[]);
        let sk_point = {
            let (h, i) = parse_out_point(&sk_in).unwrap();
            out_point_from(&h, i).unwrap()
        };
        let skeleton = |out: u64| {
            TransactionBuilder::default()
                .input(CellInput::new(sk_point.clone(), 0))
                .output(output(out, &sk_lock, None))
                .output_data(Bytes::new().pack())
                .build()
                .data()
        };
        let refund = sighash_lock(&[7u8; 20]);
        for (runs, recreated) in [(1u32, false), (3, true)] {
            let data = job_data(CKB, CKB, 1000, 5000, &refund, runs);
            let job_op = r.add_job(500 * CKB, &data, &refund);
            let job = |sk_out: u64| RunJob {
                outpoint: job_op.clone(),
                service_code_hash: hex::decode(&r.service[2..]).unwrap(),
                capacity: 500 * CKB,
                data: data.clone(),
                since: 0,
                tip_shannons: CKB,
                max_fee_shannons: CKB,
                remaining_runs: runs,
                refund_lock: Some(refund.clone()),
                skeleton: Some(skeleton(sk_out)),
            };
            let built = c.build_run(&ctx, &job(80 * CKB), &|| Ok(())).await.unwrap();
            let tx = built.tx;
            let input = tx.inputs().get(JOB_INDEX).unwrap();
            assert_eq!(out_point_str(&input.previous_output()), job_op);
            let out = tx.outputs().get(JOB_INDEX).unwrap();
            if recreated {
                assert_eq!(out.lock(), c.job_lock_script());
                assert!(out.type_().to_opt().is_some());
            } else {
                assert_eq!(out.lock(), refund);
            }
            // the runner wallet first, the skeleton after the job
            assert_eq!(tx.outputs().get(0).unwrap().lock(), c.runner_lock);
            assert_eq!(tx.inputs().get(2).unwrap().previous_output(), sk_point);
            assert_eq!(tx.outputs().get(2).unwrap().lock(), sk_lock);
            assert_eq!(tx.outputs().len(), 3);
            // the next run of the batch spends the new wallet cell, verified from the transaction itself
            assert_eq!(out_point_str(built.next.runner.out_point()), format!("{}:0", built.tx_hash));
            assert_eq!(built.next.runner.capacity(), 101 * CKB);
            // capacity that the skeleton does not use is part of the fee
            let e = c.build_run(&ctx, &job(70 * CKB), &|| Ok(())).await.err().unwrap();
            assert!(e.contains("the fee"), "{e}");
        }
    }

    #[test]
    fn stake_out_points() {
        let h = "ab".repeat(32);
        assert_eq!(
            parse_stake(&format!("0x{}:2", h.to_uppercase())).unwrap(),
            format!("0x{h}:2")
        );
        for bad in [
            "0x12:0".to_string(),
            format!("0x{h}"),
            format!("0x{h}:x"),
            format!("0x{h}:"),
            format!("0x{h}:-1"),
            format!("{h}:0"),
            format!("0x{h}:4294967296"),
        ] {
            assert!(parse_stake(&bad).unwrap_err().contains("stake"), "{bad}");
        }
    }

    #[test]
    fn stake_rules() {
        let owner = sighash_lock(&[1u8; 20]);
        let dao = Script::new_builder()
            .code_hash(DAO_TYPE_CODE_HASH.pack())
            .hash_type(packed::Byte::new(ScriptHashType::Type as u8))
            .build();
        let cell = |cap: u64, lock: &Script, ty: Option<Script>| {
            CellOutput::new_builder()
                .capacity(Pack::<packed::Uint64>::pack(&cap))
                .lock(lock.clone())
                .type_(ty.pack())
                .build()
        };
        let ok = cell(MIN_STAKE, &owner, Some(dao.clone()));
        assert_eq!(stake_problem(&ok, &[0; 8]), None);
        let p = |o: &CellOutput, d: &[u8]| stake_problem(o, d).unwrap();
        assert!(p(&ok, &[1, 0, 0, 0, 0, 0, 0, 0]).contains("DAO"));
        assert!(p(&ok, &[]).contains("DAO"));
        assert!(p(&cell(MIN_STAKE, &owner, None), &[0; 8]).contains("DAO"));
        assert!(p(&cell(MIN_STAKE - 1, &owner, Some(dao)), &[0; 8]).contains("minimum"));
        // The owner may be any wallet; only the sighash `type` form can consent by a signed message.
        assert_eq!(sighash_args(&owner), Some([1u8; 20]));
        let data_form = owner
            .clone()
            .as_builder()
            .hash_type(packed::Byte::new(ScriptHashType::Data1 as u8))
            .build();
        assert_eq!(sighash_args(&data_form), None);
        let long = sighash_lock(&[1u8; 21]);
        assert_eq!(sighash_args(&long), None);
    }

    /// A checked transaction that spends two plain cells with these locks and pays everything to `to`.
    fn checked_spend(locks: [&Script; 2], to: &Script, witness: Option<Bytes>) -> presign::Checked {
        use crate::testnode::output;
        let mut b = TransactionBuilder::default();
        for l in locks {
            b = b.output(output(100 * CKB, l, None)).output_data(Bytes::new().pack());
        }
        let parent = b.build();
        let inputs: Vec<presign::Input> = (0..2u32)
            .map(|i| {
                let cell = presign::own_output(&parent, i).unwrap();
                presign::Input::new(cell, presign::Role::plain("cell", locks[i as usize])).unwrap()
            })
            .collect();
        let out = output(200 * CKB - 1000, to, None);
        let mut b = TransactionBuilder::default()
            .output(out.clone())
            .output_data(Bytes::new().pack())
            .witness(witness.unwrap_or_default().pack())
            .witness(Bytes::new().pack());
        for i in &inputs {
            b = b.input(CellInput::new(i.cell.out_point().clone(), 0));
        }
        presign::check(b.build(), inputs, &[(out, Bytes::new())], None).unwrap()
    }

    /// The registry of the embedded testnet file checks another consent text: refused before anyone signs. With
    /// another registry the text is built, with the runner as owner and an expiry after the chain clock.
    #[tokio::test]
    async fn consent_needs_a_v2_registry() {
        use crate::testnode::output;
        let r = crate::testnode::rig().await;
        let mut c = r.chain().await;
        c.registry.code_hash = V1_CONSENT_REGISTRY;
        let stake = format!("0x{}:0", "11".repeat(32));
        assert!(c.consent_message(&stake).await.unwrap_err().contains("CSR-STAKE-CONSENT-v2"));

        c.registry.code_hash = H256([9; 32]);
        let (_, owner) = crate::testnode::key(5);
        let dao = Script::new_builder()
            .code_hash(DAO_TYPE_CODE_HASH.pack())
            .hash_type(packed::Byte::new(ScriptHashType::Type as u8))
            .build();
        let stake = r.w.lock().unwrap().add(output(10_000 * CKB, &owner, Some(&dao)), &[0; 8]);
        let m = c.consent_message(&stake).await.unwrap();
        let (_, clock) = c.config_cell().await.unwrap();
        let terms = crate::consent::terms_of(m["message"].as_str().unwrap()).unwrap().unwrap();
        assert_eq!(terms["expiry_ms"], m["expiry_ms"]);
        assert!(m["expiry_ms"].as_u64().unwrap() > clock);
        assert_eq!(terms["owner_lock_hash"], hx(c.runner_lock_hash()));
        assert_eq!(terms["registry_type_hash"], hx(&c.registry_type_hash));
        assert_eq!(terms["stake"], stake);
    }

    #[test]
    fn wallet_signature_covers_the_consent() {
        let (key, own) = crate::testnode::key(3);
        let lock_of = |consent: u8| {
            let w = WitnessArgs::new_builder()
                .output_type(Some(Bytes::from(crate::consent::witness(&[consent; 65], 1))).pack())
                .build();
            let checked = checked_spend([&own, &own], &own, Some(w.as_bytes()));
            let signed = sign_wallet_inputs(&checked, 2, &key).unwrap();
            let w0 =
                WitnessArgs::from_slice(&signed.witnesses().get(0).unwrap().raw_data()).unwrap();
            assert_eq!(w0.output_type().to_opt().unwrap().raw_data().len(), 73);
            assert_eq!(w0.lock().to_opt().unwrap().raw_data().len(), 65);
            w0.lock()
        };
        // another consent gives another signature
        assert_ne!(lock_of(9).as_slice(), lock_of(8).as_slice());
    }

    /// The lock of `lock` with eight more args bytes.
    fn longer(lock: &Script) -> Script {
        let args = [lock.args().raw_data().as_ref(), &[0u8; 8]].concat();
        sighash_lock(&args)
    }

    #[test]
    fn audit_p2_1_foreign_lock_input_not_signed() {
        let (key, own) = crate::testnode::key(3);
        let (other_key, other) = crate::testnode::key(4);
        let long = longer(&own);
        let sign = |locks: [&Script; 2], group: usize, k: &secp256k1::SecretKey| {
            sign_wallet_inputs(&checked_spend(locks, &own, None), group, k)
        };
        for foreign in [&long, &other] {
            assert!(sign([foreign, &own], 2, &key).unwrap_err().contains("nothing is signed"));
            assert!(sign([&own, foreign], 2, &key).unwrap_err().contains("nothing is signed"));
        }
        // a wallet cell outside the signed group, no group, another key
        assert!(sign([&own, &own], 1, &key).is_err());
        assert!(sign([&own, &own], 0, &key).is_err());
        assert!(sign([&own, &own], 3, &key).is_err());
        assert!(sign([&own, &own], 2, &other_key).is_err());
        assert!(sign([&own, &own], 2, &key).is_ok());
        assert!(sign([&own, &long], 1, &key).is_ok());
    }

    #[tokio::test]
    async fn audit_p2_1_cell_with_longer_args_ignored() {
        use crate::testnode::output;
        // `wrong_node` also returns cells with longer args for an exact search.
        for wrong_node in [false, true] {
            let r = crate::testnode::rig().await;
            r.add_registration(&r.registration());
            // The cell with longer args comes first in the node's order.
            let strange = {
                let mut w = r.w.lock().unwrap();
                w.ignore_search_mode = wrong_node;
                w.add(output(69 * CKB, &longer(&r.runner_lock), None), &[])
            };
            let mine = r.add_wallet(5000 * CKB);
            let c = r.chain().await;
            assert_eq!(c.wallet_capacity().await.unwrap(), 5000 * CKB);
            let ctx = c.run_context().await.unwrap();
            assert_eq!(out_point_str(ctx.runner.out_point()), mine);
            c.wallet_send(journal::SEND, sighash_lock(&[9u8; 20]), 100 * CKB).await.unwrap();
            let tx = r.sent()[0].clone();
            let inputs: Vec<String> = tx["inputs"].as_array().unwrap().iter()
                .map(|i| format!("{}:0", i["previous_output"]["tx_hash"].as_str().unwrap()))
                .collect();
            assert_eq!(inputs, [mine]);
            assert!(!inputs.contains(&strange));
            // The same for job cells.
            let refund = sighash_lock(&[7u8; 20]);
            let data = crate::testnode::job_data(CKB, CKB, 1000, 5000, &refund, 1);
            let job = r.add_job(500 * CKB, &data, &refund);
            let real = r.job_output(500 * CKB);
            let args = [real.lock().args().raw_data().as_ref(), &[0u8; 8]].concat();
            let lock = real.lock().as_builder().args(Bytes::from(args).pack()).build();
            r.w.lock().unwrap().add(real.as_builder().lock(lock).build(), &data);
            let jobs = c.job_cells().await.unwrap().jobs;
            assert_eq!(jobs.iter().map(|j| &j.outpoint).collect::<Vec<_>>(), [&job]);
        }
    }

    /// A `CSR-ATTEST-v2` attestation for the registration of `r`, signed by `signer`.
    fn attestation(r: &crate::testnode::Rig, expiry_ms: u64, signer: &secp256k1::SecretKey) -> Value {
        let reg = r.registration();
        let rth = registry_type_hash(&r.cfg).unwrap();
        let msg = crate::attest::attestation_message_v2(
            reg.peer_id.as_bytes(),
            &reg.service_pubkey,
            1,
            expiry_ms,
            &reg.stake,
            &rth,
        );
        let (id, sig) = secp256k1::Secp256k1::new()
            .sign_ecdsa_recoverable(&secp256k1::Message::from_digest(msg), signer)
            .serialize_compact();
        let mut sig = sig.to_vec();
        sig.push(id.to_i32() as u8);
        json!({
            "peer_id": reg.peer_id, "service_pubkey": r.st.service_pubkey, "network": "testnet",
            "expiry_ms": expiry_ms, "stake": out_point_str(&OutPoint::from_slice(&reg.stake).unwrap()),
            "registry_type_hash": hx(rth), "signature": hx(sig),
        })
    }

    const DAY: u64 = 86_400_000;

    #[tokio::test]
    async fn audit_p5_10_refresh_keeps_local_payout_and_endpoint() {
        use crate::testnode::CLOCK;
        let mut r = crate::testnode::rig().await;
        r.cfg.ranking.public_endpoint = "https://203.0.113.7:8131".into();
        r.add_wallet(1000 * CKB);
        // Payout and endpoint always come from local values, the prekeys from the verified cell.
        let mut reg = r.registration();
        reg.payout_lock_hash = [0x66; 32];
        reg.endpoint = "https://198.51.100.9:8131".into();
        reg.prekeys = vec![1, 2, 3];
        reg.expiry_ms = CLOCK + 1000;
        r.add_registration(&reg);
        let att = attestation(&r, CLOCK + 7 * DAY, &r.monitor);
        let c = r.chain().await;
        c.register_refresh(&att).await.unwrap();
        let tx = r.sent()[0].clone();
        let data = hex::decode(&tx["outputs_data"][0].as_str().unwrap()[2..]).unwrap();
        let out = RegistryV3::decode(&data).unwrap();
        assert_eq!(out.payout_lock_hash, r.registration().payout_lock_hash);
        assert_eq!(out.endpoint, "https://203.0.113.7:8131");
        assert_eq!(out.prekeys, [1, 2, 3]);
        assert_eq!(out.expiry_ms, CLOCK + 7 * DAY);
        assert_eq!(out.stake, reg.stake);
        let type_ = crate::testnode::script_json(&crate::testnode::registry_type());
        assert_eq!(tx["outputs"][0]["type"], type_);

        // The cells of a refresh that is not committed are not used again, so the rest is a new setup.
        let e = c.register_remove().await.unwrap_err();
        assert!(e.contains("not final yet") || e.contains("still pending"), "{e}");
        let mut r = crate::testnode::rig().await;
        r.cfg.ranking.public_endpoint = "https://203.0.113.7:8131".into();
        r.add_wallet(1000 * CKB);
        reg.service_pubkey = r.registration().service_pubkey;
        let op = r.add_registration(&reg);
        let att = attestation(&r, CLOCK + 7 * DAY, &r.monitor);
        let c = r.chain().await;
        // The listed data, lock and capacity must be the verified ones.
        let mut shown = reg.clone();
        shown.prekeys = vec![0; 500];
        let owner64 = hx([c.runner_lock_hash().as_bytes(); 2].concat());
        let lock = crate::testnode::script_json(&crate::testnode::deployed("dual_lock", &owner64));
        let honest = r.w.lock().unwrap().listed(&op).clone();
        for (field, value) in [
            ("/output_data", json!(hx(shown.encode()))),
            ("/output/lock", lock),
            ("/output/capacity", json!("0x1")),
        ] {
            *r.w.lock().unwrap().listed(&op).pointer_mut(field).unwrap() = value;
            let e = c.register_refresh(&att).await.unwrap_err();
            assert!(e.contains("nothing is signed"), "{field}: {e}");
            let e = c.register_remove().await.unwrap_err();
            assert!(e.contains("nothing is signed"), "{field}: {e}");
            *r.w.lock().unwrap().listed(&op) = honest.clone();
        }
        assert!(r.sent().is_empty());
        c.register_remove().await.unwrap();
        assert_eq!(r.sent().len(), 1);
    }

    #[tokio::test]
    async fn audit_p5_10_refresh_checks_attestation_signature() {
        use crate::testnode::CLOCK;
        let r = crate::testnode::rig().await;
        r.add_wallet(1000 * CKB);
        let mut reg = r.registration();
        reg.expiry_ms = CLOCK + 1000;
        r.add_registration(&reg);
        let c = r.chain().await;
        let good = attestation(&r, CLOCK + 7 * DAY, &r.monitor);
        // a placeholder, another signer, an expiry that was not signed
        let mut placeholder = good.clone();
        placeholder["signature"] = json!(hx([0x22; 65]));
        let other = attestation(&r, CLOCK + 7 * DAY, &crate::testnode::key(9).0);
        let mut changed = good.clone();
        changed["expiry_ms"] = json!(CLOCK + 6 * DAY);
        for att in [placeholder, other, changed] {
            let e = c.register_refresh(&att).await.unwrap_err();
            assert!(e.contains("not signed by the monitor key"), "{e}");
        }
        // validly signed, but too long or over
        let long = attestation(&r, CLOCK + MAX_ATTESTATION_LIFETIME_MS + 1, &r.monitor);
        assert!(c.register_refresh(&long).await.unwrap_err().contains("8 days"));
        let over = attestation(&r, CLOCK, &r.monitor);
        assert!(c.register_refresh(&over).await.unwrap_err().contains("expired"));
        assert!(r.sent().is_empty());
        c.register_refresh(&good).await.unwrap();
        assert_eq!(r.sent().len(), 1);
    }

    #[test]
    fn attestation_needs_known_network() {
        let v = json!({"peer_id": "Qm", "service_pubkey": format!("0x02{}", "11".repeat(32)),
            "network": "moon", "expiry_ms": 1, "signature": format!("0x{}", "22".repeat(65))});
        assert!(Attestation::parse(&v).is_err());
    }

    #[test]
    fn wallet_cell_occupies_61_ckb() {
        let l = sighash_lock(&[0; 20]);
        assert_eq!(occupied(&l, None, 0), 61 * CKB);
    }

    // ---- scan group 6: listings of cells that strangers can create, and wallet inputs ----

    fn small_lists() -> ListLimits {
        ListLimits { page: 4, pages: 3, job_pages: 2 }
    }

    /// A cell under the job lock that is no job: no type script, `bytes` of data.
    fn flood_under_job_lock(r: &crate::testnode::Rig, n: usize, bytes: usize) {
        let o = crate::testnode::output(300 * CKB, &r.job_output(1).lock(), None);
        let mut w = r.w.lock().unwrap();
        for i in 0..n {
            let mut data = vec![7u8; bytes];
            data.extend((i as u32).to_le_bytes());
            w.add(o.clone(), &data);
        }
    }

    fn a_job(r: &crate::testnode::Rig) -> String {
        let refund = sighash_lock(&[7u8; 20]);
        let data = crate::testnode::job_data(CKB, CKB, 1000, 5000, &refund, 1);
        r.add_job(500 * CKB, &data, &refund)
    }

    #[tokio::test]
    async fn scan_c10_large_untyped_cells_do_not_stop_job_discovery() {
        for ignore_filter in [false, true] {
            let r = crate::testnode::rig().await;
            // Cells of 9000 bytes: a page of four is over the answer limit of this node.
            flood_under_job_lock(&r, 12, 9000);
            let job = a_job(&r);
            {
                let mut w = r.w.lock().unwrap();
                w.answer_limit = Some(30_000);
                w.ignore_filter = ignore_filter;
            }
            let c = r.chain().await.with_list_limits(ListLimits { page: 4, pages: 3, job_pages: 20 });
            let jobs = c.job_cells().await.unwrap().jobs;
            assert_eq!(jobs.iter().map(|j| &j.outpoint).collect::<Vec<_>>(), [&job], "{ignore_filter}");
        }
    }

    #[tokio::test]
    async fn scan_c55_old_cells_under_the_job_lock_do_not_hide_new_jobs() {
        for ignore_filter in [false, true] {
            let r = crate::testnode::rig().await;
            // Far more old cells than the listing reads (2 pages of 4); the job is newer than all of them.
            flood_under_job_lock(&r, 30, 0);
            let job = a_job(&r);
            r.w.lock().unwrap().ignore_filter = ignore_filter;
            let c = r.chain().await.with_list_limits(small_lists());
            let jobs = c.job_cells().await.unwrap();
            assert_eq!(jobs.jobs.iter().map(|j| &j.outpoint).collect::<Vec<_>>(), [&job], "{ignore_filter}");
            // With a node that ignores the filter the listing is cut off, which the keeper is told.
            assert_eq!(jobs.complete, !ignore_filter);
        }
    }

    /// A registration of another runner.
    fn other_registration(r: &crate::testnode::Rig, i: u8, endpoint: &str) -> Vec<u8> {
        let mut reg = r.registration();
        reg.service_pubkey = [i; 33];
        reg.endpoint = endpoint.into();
        reg.encode()
    }

    #[tokio::test]
    async fn scan_c59_many_registry_cells_do_not_stop_the_registration_lookup() {
        for ignore_filter in [false, true] {
            let r = crate::testnode::rig().await;
            let mine = r.add_registration(&r.registration());
            {
                let owner = hx(r.runner_lock.calc_script_hash().as_slice());
                let o = crate::testnode::output(
                    500 * CKB,
                    &crate::testnode::deployed("dual_lock", &owner),
                    Some(&crate::testnode::registry_type()),
                );
                let mut w = r.w.lock().unwrap();
                // More cells than the 320 pages of 64 that a complete listing used to allow.
                for i in 0..20_500u32 {
                    let data = other_registration(&r, 10 + (i % 200) as u8, "");
                    w.list(&format!("0x{:064x}", i + 1), 0, &o, &data);
                }
                w.ignore_filter = ignore_filter;
            }
            let c = r.chain().await;
            let (cell, _) = c.registry_cell().await.unwrap().expect("own registration found");
            assert_eq!(out_point_str(&cell.out_point), mine, "{ignore_filter}");
        }
    }

    #[tokio::test]
    async fn scan_c63_large_registry_cells_do_not_stop_the_registration_lookup() {
        for ignore_filter in [false, true] {
            let r = crate::testnode::rig().await;
            let mine = r.add_registration(&r.registration());
            {
                let owner = hx(r.runner_lock.calc_script_hash().as_slice());
                let o = crate::testnode::output(
                    500 * CKB,
                    &crate::testnode::deployed("dual_lock", &owner),
                    Some(&crate::testnode::registry_type()),
                );
                let mut w = r.w.lock().unwrap();
                let big = "x".repeat(9000);
                for i in 0..6u8 {
                    w.add(o.clone(), &other_registration(&r, 10 + i, &big));
                }
                w.answer_limit = Some(30_000);
                w.ignore_filter = ignore_filter;
            }
            let c = r.chain().await.with_list_limits(ListLimits { page: 4, pages: 10, job_pages: 2 });
            let (cell, _) = c.registry_cell().await.unwrap().expect("own registration found");
            assert_eq!(out_point_str(&cell.out_point), mine, "{ignore_filter}");
        }
    }

    #[tokio::test]
    async fn scan_c29_many_small_wallet_cells_do_not_disable_the_wallet() {
        let r = crate::testnode::rig().await;
        r.add_registration(&r.registration());
        // 30 minimal cells; the wallet reads 3 pages of 4 and needs only what it spends.
        for _ in 0..30 {
            r.add_wallet(61 * CKB);
        }
        let c = r.chain().await.with_list_limits(small_lists());
        assert_eq!(c.wallet_capacity().await.unwrap(), 12 * 61 * CKB);
        assert_eq!(c.runner_cell_status().await.unwrap()["incomplete"], true);
        c.wallet_send(journal::SEND, sighash_lock(&[9u8; 20]), 100 * CKB).await.unwrap();
        assert_eq!(r.sent().len(), 1);
        c.run_context().await.expect("settlement can still pick a wallet cell");
    }

    #[tokio::test]
    async fn scan_c29_wallet_listing_stops_when_enough_cells_are_found() {
        let r = crate::testnode::rig().await;
        for _ in 0..30 {
            r.add_wallet(500 * CKB);
        }
        let c = r.chain().await.with_list_limits(ListLimits { page: 4, pages: 50, job_pages: 2 });
        let before = r.w.lock().unwrap().calls.get("get_cells").copied().unwrap_or(0);
        c.wallet_send(journal::SEND, sighash_lock(&[9u8; 20]), 100 * CKB).await.unwrap();
        let used = r.w.lock().unwrap().calls["get_cells"] - before;
        assert!(used <= 2, "{used} get_cells requests");
    }

    #[test]
    fn scan_c18_cellbase_maturity_is_four_epochs() {
        let e = |n: u64, i: u64, l: u64| n | i << 24 | l << 40;
        assert!(!cellbase_mature(e(10, 0, 1800), e(13, 1799, 1800)));
        assert!(cellbase_mature(e(10, 0, 1800), e(14, 0, 1800)));
        assert!(!cellbase_mature(e(10, 900, 1800), e(14, 0, 1800)));
        assert!(cellbase_mature(e(10, 900, 1800), e(14, 900, 1800)));
        assert!(!cellbase_mature(e(10, 0, 0), e(40, 0, 1800)), "no length: never mature");
    }

    /// Makes the listed cell `op` the output of the block reward of block 5, in epoch 10.
    fn make_block_reward(r: &crate::testnode::Rig, op: &str) {
        let mut w = r.w.lock().unwrap();
        let c = w.listed(op);
        c["tx_index"] = json!("0x0");
        c["block_number"] = json!("0x5");
        w.block_epochs.insert(5, 10 | 1800 << 40);
    }

    #[tokio::test]
    async fn scan_c18_immature_block_reward_is_not_a_wallet_input() {
        let r = crate::testnode::rig().await;
        r.add_registration(&r.registration());
        // The reward is the oldest cell, as in the attack: the wallet starts with it.
        let reward = r.add_wallet(500 * CKB);
        let own = r.add_wallet(5000 * CKB);
        make_block_reward(&r, &reward);
        // Epoch 13 of the tip: 3 epochs after the reward's block.
        r.w.lock().unwrap().tip_epoch = 13 | 1800 << 40;
        let c = r.chain().await;
        assert_eq!(c.wallet_capacity().await.unwrap(), 5000 * CKB);
        let ctx = c.run_context().await.unwrap();
        assert_eq!(out_point_str(ctx.runner.out_point()), own);
        c.wallet_send(journal::SEND, sighash_lock(&[9u8; 20]), 100 * CKB).await.unwrap();
        let tx = r.sent()[0].clone();
        let inputs: Vec<String> = tx["inputs"].as_array().unwrap().iter()
            .map(|i| format!("{}:0", i["previous_output"]["tx_hash"].as_str().unwrap()))
            .collect();
        assert_eq!(inputs, [own]);
    }

    #[tokio::test]
    async fn scan_c34_one_immature_block_reward_does_not_block_the_wallet() {
        let r = crate::testnode::rig().await;
        // Only the reward is there: nothing can be spent, and the message says so.
        let reward = r.add_wallet(500 * CKB);
        make_block_reward(&r, &reward);
        r.w.lock().unwrap().tip_epoch = 13 | 1800 << 40;
        let c = r.chain().await;
        assert!(c.wallet_send(journal::SEND, sighash_lock(&[9u8; 20]), 100 * CKB).await.is_err());
        assert!(r.sent().is_empty());
        // Four epochs later it is an ordinary cell.
        r.w.lock().unwrap().tip_epoch = 14 | 1800 << 40;
        assert_eq!(c.wallet_capacity().await.unwrap(), 500 * CKB);
        c.wallet_send(journal::SEND, sighash_lock(&[9u8; 20]), 100 * CKB).await.unwrap();
        assert_eq!(r.sent().len(), 1);
    }
}

#[cfg(test)]
#[path = "../../acceptance/aiworker-fix-runner-skeleton-guard/skeleton_guard_tests.rs"]
mod aiworker_skeleton_guard_tests;
/// The indexer is usable when it is at most `LAG_LIMIT` blocks behind the node tip (as in R2).
pub fn indexer_ready(tip: u64, indexer_tip: u64) -> bool {
    tip.saturating_sub(indexer_tip) <= crate::node::r2::LAG_LIMIT
}

/// The attestation may be used while its expiry lies after the chain clock.
pub fn attestation_usable(expiry_ms: u64, clock_ms: u64) -> Result<(), String> {
    if expiry_ms > clock_ms {
        Ok(())
    } else {
        Err(format!(
            "attestation expired (expiry {expiry_ms} ms, chain time {clock_ms} ms)"
        ))
    }
}
#[cfg(test)]
#[path = "../../acceptance/aiworker-csr-attestation-renewal/renewal_tests.rs"]
mod aiworker_renewal_tests;
#[cfg(test)]
#[path = "../../acceptance/aiworker-contracts-v3/registry_v3_tests.rs"]
mod aiworker_registry_v3_tests;
