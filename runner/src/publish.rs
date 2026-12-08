//! `csr service publish`: the developer side of the service catalog. Builds, checks and sends the transaction
//! that creates, updates, deprecates or destroys a `csr-service-manifest` cell. It uses the publisher's own
//! key file, never the runner wallet.

use crate::catalog::{self, Manifest};
use crate::chain::{self, Cell, CKB};
use crate::config::Config;
use crate::db::Db;
use crate::journal;
use crate::node::rpc::{RpcClient, RpcError};
use crate::presign::{self, VerifiedCell};
use std::collections::HashMap;
use ckb_hash::blake2b_256;
use ckb_jsonrpc_types as json;
use ckb_types::{
    bytes::Bytes,
    core::{TransactionBuilder, TransactionView},
    packed::{self, CellDep, CellInput, CellOutput, Script, WitnessArgs},
    prelude::*,
};
use serde_json::{json, Value};
use std::path::PathBuf;

pub enum Mode {
    Create,
    /// Update (or deprecate) the manifest with this Type ID.
    Update(String),
    /// Destroy the manifest with this Type ID.
    Destroy(String),
}

pub struct PublishArgs {
    pub mode: Mode,
    pub code_outpoint: Option<String>,
    pub data_outpoints: Vec<String>,
    pub args: Option<String>,
    pub name: Option<String>,
    pub version: Option<String>,
    pub description: Option<String>,
    pub description_file: Option<PathBuf>,
    pub url: Option<String>,
    pub source: Option<String>,
    pub language: Option<String>,
    pub min_csr: Option<String>,
    pub deprecate: bool,
    pub key: PathBuf,
    pub dry_run: bool,
}

#[derive(Clone)]
struct Out {
    cap: u64,
    lock: Script,
    type_: Option<Script>,
    data: Vec<u8>,
}

fn hx(b: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(b))
}

fn read_key(path: &PathBuf) -> Result<secp256k1::SecretKey, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read the key file {}: {e}", path.display()))?;
    let raw = hex::decode(text.trim().trim_start_matches("0x"))
        .map_err(|_| "the key file must hold the 32-byte secp256k1 key as hex".to_string())?;
    secp256k1::SecretKey::from_slice(&raw)
        .map_err(|_| "the key file must hold the 32-byte secp256k1 key as hex".to_string())
}

fn rpc_err(m: &str, e: RpcError) -> String {
    format!("{m}: {e}")
}

/// The verified cell at `outpoint` (`0x<tx hash>:<index>`), which must be live.
async fn live(rpc: &RpcClient, outpoint: &str) -> Result<VerifiedCell, String> {
    let (tx, i) = chain::parse_out_point(outpoint)?;
    let r = rpc
        .call(
            "get_live_cell",
            json!([{"tx_hash": tx, "index": format!("0x{i:x}")}, false]),
        )
        .await
        .map_err(|e| rpc_err("get_live_cell", e))?;
    if r["status"] != "live" {
        return Err(format!("{outpoint} is not a live cell"));
    }
    Ok(presign::verify(rpc, &point(outpoint)?).await?)
}

/// Plain cells (no type script, no data) of exactly the publisher's lock; other cells are dropped.
async fn plain_cells(rpc: &RpcClient, lock: &Script) -> Result<Vec<Cell>, String> {
    catalog::wait_indexer(rpc).await?;
    let key = json!({
        "script": json::Script::from(lock.clone()),
        "script_type": "lock",
        "script_search_mode": "exact",
        "filter": {"script_len_range": ["0x0", "0x1"], "output_data_len_range": ["0x0", "0x1"]},
        "with_data": true,
    });
    let mut out = Vec::new();
    let mut cursor = Value::Null;
    // The list may stop at the page limit: the publisher needs enough cells, not all of them.
    for _ in 0..400 {
        let r = rpc
            .call("get_cells", json!([key, "asc", "0x40", cursor]))
            .await
            .map_err(|e| rpc_err("get_cells", e))?;
        let page = r["objects"].as_array().ok_or("get_cells: no objects")?;
        let found: Vec<Cell> = page
            .iter()
            .filter_map(|c| chain::parse_cell(c).ok())
            .filter(|c| c.is_plain(lock))
            .collect();
        // A block reward that has not matured cannot be spent.
        out.extend(chain::mature_cells(rpc, found).await?);
        cursor = r["last_cursor"].clone();
        if page.len() < 0x40 || cursor.is_null() {
            break;
        }
    }
    Ok(out)
}

/// What a publish transaction is made of. Inputs: `first` (the manifest cell for an update or a destroy), then
/// verified publisher cells as needed; outputs: `fixed`, then the change. With `type_id`, `fixed[0]` is a new
/// manifest whose Type ID comes from the first input.
struct Draft {
    deps: Vec<CellDep>,
    first: Vec<presign::Input>,
    fixed: Vec<Out>,
    type_id: bool,
    /// The publisher's plain cells.
    pool: Vec<Cell>,
}

fn short(have: u64, need: u64, change_min: u64) -> String {
    format!(
        "the publisher's lock holds {} CKB in free plain cells, but this transaction needs {} CKB \
         (including the fee and {} CKB for the change cell)",
        have as f64 / CKB as f64,
        need as f64 / CKB as f64,
        change_min / CKB
    )
}

/// Chooses the cells, then builds, checks (`presign::check`) and signs the transaction. Cells that other
/// transactions in the journal use are not chosen. With `store` this happens in one transaction of the
/// journal, which also stores the result before it is sent.
async fn assemble(
    rpc: &RpcClient,
    db: &Db,
    draft: Draft,
    owner: &Script,
    key: &secp256k1::SecretKey,
    store: bool,
) -> Result<(TransactionView, u64), String> {
    let change_min = chain::occupied(owner, None, 0);
    let in_first = chain::sum_capacity(draft.first.iter().map(|i| i.cell.capacity()))?;
    let out_fixed = chain::sum_capacity(draft.fixed.iter().map(|o| o.cap))?;
    let need = chain::sum_capacity([out_fixed, chain::FEE_RESERVE, change_min])?
        .saturating_sub(in_first);
    let sent_block = tip(rpc).await?;
    let name = |p: &packed::OutPoint| chain::out_point_str(p);
    // Again if another process takes one of the cells before they are chosen.
    for _ in 0..5 {
        let taken = db.reserved_cells()?;
        let mut cells: Vec<presign::Input> = Vec::new();
        let mut have = 0u64;
        for c in draft.pool.iter().filter(|c| !taken.contains_key(&name(&c.out_point))) {
            if have >= need && !(cells.is_empty() && draft.first.is_empty()) {
                break;
            }
            let cell = chain::verified_claim(rpc, c).await?;
            have = have
                .checked_add(cell.capacity())
                .ok_or("capacity sum overflows")?;
            cells.push(presign::Input::new(
                cell,
                presign::Role::plain("publisher cell", owner),
            )?);
        }
        if have < need || (cells.is_empty() && draft.first.is_empty()) {
            return Err(short(have, need, change_min));
        }
        let choose = |taken: &HashMap<String, String>| {
            if cells.iter().any(|i| taken.contains_key(&name(i.cell.out_point()))) {
                return Ok(None);
            }
            let (tx, fee) = sign(&draft, cells, owner, key)?;
            let new = chain::journal_entry(&tx, journal::PUBLISH, None, None, sent_block);
            Ok(Some(((tx, fee), new)))
        };
        let signed = if store {
            db.wallet_transaction(journal::PUBLISH, choose)?
        } else {
            choose(&db.reserved_cells()?)?.map(|(signed, _)| signed)
        };
        if let Some(signed) = signed {
            return Ok(signed);
        }
    }
    Err("other transactions keep using the publisher's cells; try again later".into())
}

async fn tip(rpc: &RpcClient) -> Result<u64, String> {
    let r = rpc.call("get_tip_block_number", json!([])).await;
    let tip = r.map_err(|e| rpc_err("get_tip_block_number", e))?;
    crate::node::rpc::hex_u64(&tip).ok_or_else(|| "bad tip number".to_string())
}

/// The checked and signed transaction that spends `draft.first` and all of `cells`, and its fee.
fn sign(
    draft: &Draft,
    cells: Vec<presign::Input>,
    owner: &Script,
    key: &secp256k1::SecretKey,
) -> Result<(TransactionView, u64), String> {
    let change_min = chain::occupied(owner, None, 0);
    let all: Vec<presign::Input> = draft.first.iter().cloned().chain(cells).collect();
    let total = chain::sum_capacity(all.iter().map(|i| i.cell.capacity()))?;
    let out_fixed = chain::sum_capacity(draft.fixed.iter().map(|o| o.cap))?;
    let mut fixed = draft.fixed.clone();
    let inputs: Vec<CellInput> = all
        .iter()
        .map(|i| CellInput::new(i.cell.out_point().clone(), 0))
        .collect();
    if draft.type_id {
        let mut h = ckb_hash::new_blake2b();
        h.update(inputs[0].as_slice());
        h.update(&0u64.to_le_bytes());
        let mut id = [0u8; 32];
        h.finalize(&mut id);
        let t = fixed[0].type_.take().ok_or("manifest output has no type")?;
        fixed[0].type_ = Some(t.as_builder().args(Bytes::copy_from_slice(&id).pack()).build());
    }
    let mut witnesses = vec![Bytes::new(); inputs.len()];
    witnesses[0] = WitnessArgs::new_builder()
        .lock(Some(Bytes::from(vec![0u8; 65])).pack())
        .build()
        .as_bytes();
    let outputs = |change: u64| -> Vec<presign::Output> {
        let change_out = Out {
            cap: change,
            lock: owner.clone(),
            type_: None,
            data: vec![],
        };
        fixed
            .iter()
            .chain([&change_out])
            .map(|o| {
                (
                    CellOutput::new_builder()
                        .capacity(Pack::<packed::Uint64>::pack(&o.cap))
                        .lock(o.lock.clone())
                        .type_(o.type_.clone().pack())
                        .build(),
                    Bytes::from(o.data.clone()),
                )
            })
            .collect()
    };
    let build = |change: u64| -> TransactionView {
        let mut b = TransactionBuilder::default()
            .cell_deps(draft.deps.clone())
            .inputs(inputs.clone())
            .witnesses(witnesses.iter().map(|w| w.pack()).collect::<Vec<_>>());
        for (o, d) in outputs(change) {
            b = b.output(o).output_data(d.pack());
        }
        b.build()
    };
    let gross = total
        .checked_sub(out_fixed)
        .ok_or("the cells hold less than the outputs need")?;
    // 2 shannons per byte plus 1,000
    let fee = (build(gross).data().as_slice().len() as u64)
        .saturating_mul(2)
        .saturating_add(1000);
    let change = gross.saturating_sub(fee);
    if change < change_min {
        let need = chain::sum_capacity([out_fixed, change_min, fee])?;
        return Err(short(total, need, change_min));
    }
    let group = all.len();
    let checked = presign::check(build(change), all, &outputs(change), None)?;
    let tx = chain::sign_wallet_inputs(&checked, group, key)?;
    Ok((tx, checked.fee()))
}

/// Checks the transaction with the node (`test_tx_pool_accept`, else `dry_run_transaction`).
async fn check(rpc: &RpcClient, tx: &TransactionView) -> Result<(), String> {
    let t = json::TransactionView::from(tx.clone()).inner;
    match rpc
        .call("test_tx_pool_accept", json!([t, "passthrough"]))
        .await
    {
        Ok(_) => Ok(()),
        Err(e) if e.is_method_not_found() => rpc
            .call("dry_run_transaction", json!([t]))
            .await
            .map(|_| ())
            .map_err(|e| format!("the node would reject the transaction: {e}")),
        Err(e) => Err(format!("the node would reject the transaction: {e}")),
    }
}

fn arg_bytes(a: &Option<String>) -> Result<Vec<u8>, String> {
    hex::decode(
        a.as_deref()
            .unwrap_or("")
            .trim_start_matches("0x"),
    )
    .map_err(|_| "--args must be hex".to_string())
}

fn description(a: &PublishArgs) -> Result<Option<String>, String> {
    match (&a.description, &a.description_file) {
        (Some(_), Some(_)) => Err("use --description or --description-file, not both".into()),
        (Some(d), None) => Ok(Some(d.clone())),
        (None, Some(f)) => {
            let t = std::fs::read_to_string(f)
                .map_err(|e| format!("cannot read {}: {e}", f.display()))?;
            Ok(Some(t.trim_end().to_string()))
        }
        (None, None) => Ok(None),
    }
}

fn apply_text(m: &mut Manifest, a: &PublishArgs) -> Result<(), String> {
    if let Some(v) = &a.name {
        m.name = v.clone();
    }
    if let Some(v) = &a.version {
        m.version = v.clone();
    }
    if let Some(v) = description(a)? {
        m.description = v;
    }
    if let Some(v) = &a.url {
        m.url = v.clone();
    }
    if let Some(v) = &a.source {
        m.source = v.clone();
    }
    if let Some(v) = &a.language {
        m.language = v.clone();
    }
    if let Some(v) = &a.min_csr {
        m.min_csr = v.clone();
    }
    Ok(())
}

/// Encodes and re-checks the manifest with the same decoder the runners use.
fn encoded(m: &Manifest) -> Result<Vec<u8>, String> {
    let data = catalog::encode_manifest(m);
    catalog::decode(&data).map_err(|e| format!("invalid manifest: {e}"))?;
    Ok(data)
}

/// Like the runner wallet, it stores the transaction in the journal before it is sent.
pub async fn run(cfg: &Config, db: &Db, a: &PublishArgs) -> Result<Value, String> {
    let (type_script, manifest_dep) = chain::manifest_deployment(cfg)?.ok_or(format!(
        "publishing is refused on {}: the manifest script is not deployed there yet",
        cfg.network
    ))?;
    let key = read_key(&a.key)?;
    let pubkey = secp256k1::PublicKey::from_secret_key(&secp256k1::Secp256k1::new(), &key);
    let owner = chain::sighash_lock(&blake2b_256(pubkey.serialize())[..20]);
    let rpc = RpcClient::new(&cfg.node.rpc_url);
    let secp = chain::secp_dep_of(&rpc, &cfg.network).await?;
    let scan_script = json::Script::from(type_script.clone());
    // The new manifest's type script: the Type ID (32 bytes) is filled in once the first input is known.
    let type_script = type_script
        .as_builder()
        .args(Bytes::from(vec![0u8; 32]).pack())
        .build();
    let mut result = json!({"network": cfg.network, "dry_run": a.dry_run});

    let draft = match &a.mode {
        Mode::Create => {
            let code_op = a.code_outpoint.as_deref().ok_or("--code-outpoint is required")?;
            if a.name.is_none() || a.version.is_none() {
                return Err("--name and --version are required".into());
            }
            let args = arg_bytes(&a.args)?;
            let code = live(&rpc, code_op).await?;
            if code.lock() != owner {
                return Err(format!(
                    "the key does not own the code cell {code_op}: its lock is not the key's \
                     secp256k1 lock (the manifest must be published by the lock that owns the code)"
                ));
            }
            let mut data_hashes = Vec::new();
            let mut deps = vec![manifest_dep, chain::code_dep(point(code_op)?)];
            for d in &a.data_outpoints {
                data_hashes.push(blake2b_256(live(&rpc, d).await?.data()));
                deps.push(chain::code_dep(point(d)?));
            }
            deps.push(secp);
            let mut m = Manifest {
                code_hash: blake2b_256(code.data()),
                code_cell: normalise(code_op)?,
                data_hashes,
                data_cells: a
                    .data_outpoints
                    .iter()
                    .map(|d| normalise(d))
                    .collect::<Result<_, _>>()?,
                args,
                name: String::new(),
                version: String::new(),
                description: String::new(),
                url: String::new(),
                source: String::new(),
                language: String::new(),
                min_csr: String::new(),
                deprecated: false,
            };
            apply_text(&mut m, a)?;
            let data = encoded(&m)?;
            result["service_id"] = json!(hx(m.service_id()));
            let manifest_out = Out {
                cap: chain::occupied(&owner, Some(&type_script), data.len()),
                lock: owner.clone(),
                type_: Some(type_script.clone()),
                data,
            };
            let pool: Vec<Cell> = plain_cells(&rpc, &owner).await?;
            Draft { deps, first: vec![], fixed: vec![manifest_out], type_id: true, pool }
        }
        Mode::Update(id) | Mode::Destroy(id) => {
            // The manifest's type script: the deployment's script with the requested Type ID.
            let id_bytes: [u8; 32] = hex::decode(id.trim_start_matches("0x"))
                .ok()
                .and_then(|b| b.try_into().ok())
                .ok_or("the Type ID must be 32 bytes as hex")?;
            let ty = type_script
                .as_builder()
                .args(Bytes::copy_from_slice(&id_bytes).pack())
                .build();
            let (raws, _) =
                catalog::read_manifests(&rpc, &scan_script, &cfg.network, Some(&hx(id_bytes)))
                    .await?;
            let raw = raws
                .into_iter()
                .find(|r| r.type_id.eq_ignore_ascii_case(&hx(id_bytes)))
                .ok_or(format!("no live manifest with Type ID {}", hx(id_bytes)))?;
            let cell = live(&rpc, &raw.outpoint).await?;
            if cell.lock() != owner {
                return Err("the key does not own this manifest (its lock is not the key's lock)".into());
            }
            let manifest = presign::Input::new(
                cell,
                presign::Role::Exact {
                    name: "manifest cell",
                    lock: owner.clone(),
                    type_: Some(ty.clone()),
                    data: Some(Bytes::from(raw.data)),
                },
            )?;
            let cap = manifest.cell.capacity();
            let mut m = catalog::decode(manifest.cell.data())?;
            result["service_id"] = json!(hx(m.service_id()));
            let deps = vec![manifest_dep, secp];
            let pool = plain_cells(&rpc, &owner).await?;
            if let Mode::Destroy(_) = a.mode {
                Draft { deps, first: vec![manifest], fixed: vec![], type_id: false, pool }
            } else {
                apply_text(&mut m, a)?;
                if a.deprecate {
                    m.deprecated = true;
                }
                let data = encoded(&m)?;
                let out = Out {
                    cap: cap.max(chain::occupied(&owner, Some(&ty), data.len())),
                    lock: owner.clone(),
                    type_: Some(ty),
                    data,
                };
                Draft { deps, first: vec![manifest], fixed: vec![out], type_id: false, pool }
            }
        }
    };

    let (tx, fee) = assemble(&rpc, db, draft, &owner, &key, !a.dry_run).await?;
    let out_type = tx.output(0).and_then(|o| o.type_().to_opt());
    if !matches!(a.mode, Mode::Destroy(_)) {
        let ty = out_type.ok_or("no manifest output")?;
        result["type_id"] = json!(hx(ty.args().raw_data()));
        result["manifest_outpoint"] = json!(format!("{}:0", hx(tx.hash().as_slice())));
    }
    if let Mode::Update(id) | Mode::Destroy(id) = &a.mode {
        result["type_id"] = json!(id);
    }
    result["tx_hash"] = json!(hx(tx.hash().as_slice()));
    result["fee_shannons"] = json!(fee);
    if a.dry_run {
        result["outputs"] = outputs_json(&tx);
    }
    let checked = check(&rpc, &tx).await;
    if a.dry_run {
        checked?;
        return Ok(result);
    }
    if let Err(e) = checked {
        // It was not sent.
        let hash = hx(tx.hash().as_slice());
        db.journal_end(&hash, journal::REFUSED, 0, Some(&presign::printable(&e)), None)?;
        return Err(e);
    }
    let sent = chain::send_transaction(&rpc, tx.data()).await;
    chain::after_broadcast(db, &tx, sent)?;
    Ok(result)
}

/// The outputs of the transaction, for `--dry-run`.
fn outputs_json(tx: &TransactionView) -> Value {
    tx.outputs_with_data_iter()
        .map(|(o, data)| {
            json!({
                "capacity_shannons": Unpack::<u64>::unpack(&o.capacity()),
                "lock": json::Script::from(o.lock()),
                "type": o.type_().to_opt().map(json::Script::from),
                "data_bytes": data.len(),
            })
        })
        .collect()
}

fn point(s: &str) -> Result<packed::OutPoint, String> {
    let (t, i) = chain::parse_out_point(s)?;
    chain::out_point_from(&t, i)
}

/// `0x<64 hex>:<index>` in lower case.
fn normalise(s: &str) -> Result<String, String> {
    let (t, i) = chain::parse_out_point(s)?;
    Ok(format!("{}:{i}", t.to_lowercase()))
}

#[cfg(test)]
mod audit_presign_tests {
    use super::*;
    use crate::testnode::{cap, deployed, key, output, rig, script_json, Rig};

    const TESTNET_DEP_GROUP: &str =
        "0xf8de3bb47d055cdf460d93a2a6e1b05f7432f9777c8c474abf4eec1d4aee5d37";
    const REAL_MANIFEST: u64 = 1_000 * CKB;
    const REAL_PLAIN: u64 = 50_000 * CKB;

    fn args(r: &Rig, mode: Mode) -> PublishArgs {
        let key = r.tmp.path().join("publisher.key");
        std::fs::write(&key, hex::encode([0x33; 32])).unwrap();
        PublishArgs {
            mode,
            code_outpoint: None,
            data_outpoints: vec![],
            args: None,
            name: None,
            version: Some("1.0.1".into()),
            description: None,
            description_file: None,
            url: None,
            source: None,
            language: None,
            min_csr: None,
            deprecate: false,
            key,
            dry_run: false,
        }
    }

    struct Setup {
        r: Rig,
        id: String,
        ty: Script,
        owner: Script,
        manifest: String,
        plain: String,
    }

    /// A 1,000 CKB manifest cell with type `actual` (default: the right one) and a 50,000 CKB plain cell.
    async fn setup(actual: Option<&Script>) -> Setup {
        let r = rig().await;
        let (_, owner) = key(0x33);
        let id = hx([0x44; 32]);
        let ty = deployed("service_manifest", &id);
        let data = catalog::encode_manifest(&catalog::sample_manifest("svc"));
        let (manifest, plain) = {
            let mut w = r.w.lock().unwrap();
            let real = output(REAL_MANIFEST, &owner, Some(actual.unwrap_or(&ty)));
            let m = w.add(real, &data);
            w.listed(&m)["output"]["type"] = script_json(&ty);
            (m, w.add(output(REAL_PLAIN, &owner, None), &[]))
        };
        Setup { r, id, ty, owner, manifest, plain }
    }

    /// A type script that is not of the deployment.
    fn foreign() -> Script {
        Script::new_builder()
            .code_hash(packed::Byte32::from_slice(&[0x66; 32]).unwrap())
            .hash_type(packed::Byte::new(4))
            .build()
    }

    #[tokio::test]
    async fn audit_p5_2_publish_update_type_built_locally() {
        let foreign = foreign();

        // Listed capacities must be the verified ones.
        let s = setup(None).await;
        {
            let mut w = s.r.w.lock().unwrap();
            w.listed(&s.manifest)["output"]["capacity"] = json!(format!("0x{REAL_PLAIN:x}"));
            w.listed(&s.plain)["output"]["capacity"] = json!(format!("0x{REAL_MANIFEST:x}"));
            let mut out = w.listed(&s.manifest)["output"].clone();
            out["type"] = script_json(&foreign);
            w.live.insert(s.manifest.clone(), json!({"status": "live", "cell": {"output": out}}));
        }
        let e = run(&s.r.cfg, &s.r.st.db, &args(&s.r, Mode::Update(s.id.clone()))).await.unwrap_err();
        assert!(e.contains("nothing is signed"), "{e}");
        assert!(s.r.sent().is_empty());
        assert!(!s.r.w.lock().unwrap().calls.contains_key("test_tx_pool_accept"));

        // The output has the locally built type and the verified capacity.
        let s = setup(None).await;
        {
            let mut w = s.r.w.lock().unwrap();
            let mut out = w.listed(&s.manifest)["output"].clone();
            out["type"] = script_json(&foreign);
            w.live.insert(s.manifest.clone(), json!({"status": "live", "cell": {"output": out}}));
        }
        // The dry run lists all outputs with their lock and type, and sends nothing.
        let mut dry = args(&s.r, Mode::Update(s.id.clone()));
        dry.dry_run = true;
        let shown = run(&s.r.cfg, &s.r.st.db, &dry).await.unwrap()["outputs"].clone();
        assert!(s.r.sent().is_empty());
        run(&s.r.cfg, &s.r.st.db, &args(&s.r, Mode::Update(s.id.clone()))).await.unwrap();
        let tx = s.r.sent()[0].clone();
        let outs = tx["outputs"].as_array().unwrap();
        assert_eq!(outs.len(), 2);
        assert_eq!(outs[0]["type"], script_json(&s.ty));
        assert_eq!(cap(&outs[0]), REAL_MANIFEST);
        assert!(outs[1]["type"].is_null());
        assert!(outs.iter().all(|o| o["lock"] == script_json(&s.owner)));
        let total: u64 = outs.iter().map(cap).sum();
        assert!(REAL_MANIFEST + REAL_PLAIN - total <= presign::MAX_FEE_SHANNONS);
        assert_eq!(shown.as_array().unwrap().len(), 2);
        for (o, shown) in outs.iter().zip(shown.as_array().unwrap()) {
            assert_eq!((&shown["lock"], &shown["type"]), (&o["lock"], &o["type"]));
            assert_eq!(shown["capacity_shannons"], json!(cap(o)));
        }

        // The verified cell must have the manifest type, for an update and for a destroy.
        for destroy in [false, true] {
            let s = setup(Some(&foreign)).await;
            let mode = if destroy { Mode::Destroy(s.id.clone()) } else { Mode::Update(s.id.clone()) };
            let e = run(&s.r.cfg, &s.r.st.db, &args(&s.r, mode)).await.unwrap_err();
            assert!(e.contains("type script"), "{e}");
            assert!(s.r.sent().is_empty());
        }

        // Destroying the real manifest returns everything to the owner.
        let s = setup(None).await;
        run(&s.r.cfg, &s.r.st.db, &args(&s.r, Mode::Destroy(s.id.clone()))).await.unwrap();
        let outs = s.r.sent()[0]["outputs"].as_array().unwrap().clone();
        assert_eq!((outs.len(), &outs[0]["lock"]), (1, &script_json(&s.owner)));
    }

    #[tokio::test]
    async fn publish_uses_the_wallet_journal() {
        let s = setup(None).await;
        let db = s.r.st.db.clone();
        // A dry run and a failed check leave nothing reserved.
        let mut dry = args(&s.r, Mode::Update(s.id.clone()));
        dry.dry_run = true;
        run(&s.r.cfg, &db, &dry).await.unwrap();
        assert!(db.journal_open().unwrap().is_empty());
        s.r.w.lock().unwrap().refuse = Some("PoolIsFull".into());
        assert!(run(&s.r.cfg, &db, &args(&s.r, Mode::Update(s.id.clone()))).await.is_err());
        assert!(db.reserved_cells().unwrap().is_empty());
        s.r.w.lock().unwrap().refuse = None;
        // The second update must not replace the first one, which is not committed.
        let first = run(&s.r.cfg, &db, &args(&s.r, Mode::Update(s.id.clone()))).await.unwrap();
        let hash = first["tx_hash"].as_str().unwrap();
        assert_eq!(db.reserved_cells().unwrap().get(&s.manifest).unwrap(), hash);
        let mut other = args(&s.r, Mode::Update(s.id.clone()));
        other.version = Some("1.0.2".into());
        let e = run(&s.r.cfg, &db, &other).await.unwrap_err();
        assert!(e.contains("not final yet") || e.contains("free plain cells"), "{e}");
        assert_eq!(s.r.sent().len(), 1);
    }

    #[tokio::test]
    async fn audit_p5_2_system_dep_group_built_in() {
        // The genesis block of the node has another dep group; only devnet uses that block.
        let s = setup(None).await;
        {
            let mut w = s.r.w.lock().unwrap();
            let secp_type = crate::testnode::script_of(json!({
                "code_hash": "0x00000000000000000000000000000000000000000000000000545950455f4944",
                "hash_type": "type",
                "args": "0x8536c9d5d908bd89fc70099e4284870708b6632356aad98734fcf43f6f71c304",
            }));
            let member = w.add(output(CKB, &s.owner, Some(&secp_type)), &[]);
            let group = packed::OutPointVec::new_builder().push(point(&member).unwrap()).build();
            let tx = TransactionBuilder::default()
                .output(CellOutput::new_builder().build())
                .output_data(group.as_bytes().pack())
                .build();
            let block = ckb_types::core::BlockBuilder::default().transaction(tx).build();
            w.genesis = serde_json::to_value(json::BlockView::from(block)).unwrap();
        }
        let rpc = RpcClient::new(&s.r.cfg.node.rpc_url);
        let from_node = chain::secp_dep_of(&rpc, "devnet").await.unwrap();
        let hash_of = |d: &CellDep| hx(d.out_point().tx_hash().as_slice());
        assert_ne!(hash_of(&from_node), TESTNET_DEP_GROUP);
        s.r.w.lock().unwrap().calls.clear();

        run(&s.r.cfg, &s.r.st.db, &args(&s.r, Mode::Update(s.id.clone()))).await.unwrap();
        let groups: Vec<Value> = s.r.sent()[0]["cell_deps"].as_array().unwrap().iter()
            .filter(|d| d["dep_type"] == "dep_group").cloned().collect();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["out_point"], json!({"tx_hash": TESTNET_DEP_GROUP, "index": "0x0"}));
        let mainnet = chain::secp_dep_of(&rpc, "mainnet").await.unwrap();
        assert_eq!(
            hash_of(&mainnet),
            "0x71a7ba8fc96349fea0ed3a5c47992e3b4084b031a42264a018e0072e8172e46c"
        );
        assert!(!s.r.w.lock().unwrap().calls.contains_key("get_block_by_number"));
    }
}
