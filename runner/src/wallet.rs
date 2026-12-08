//! The runner wallet (`csr wallet …`, `/api/wallet…`): status, manual send and the automatic sweep to the
//! operator's `payout.sweep_address`.

use crate::chain::{ckb_to_shannons, Chain, CKB};
use crate::config::Config;
use crate::db::Db;
use crate::journal;
use ckb_types::{bytes::Bytes, core::ScriptHashType, packed, prelude::*};
use serde_json::{json, Value};
use std::path::Path;

/// Whether a registry refresh is not committed yet.
pub fn refresh_pending(db: &Db) -> bool {
    !matches!(db.journal_pending(journal::REFRESH), Ok(None))
}

/// Whether a sweep is not committed yet.
pub fn sweep_pending(db: &Db) -> bool {
    !matches!(db.journal_pending(journal::SWEEP), Ok(None))
}

/// Why the runner wallet is in use right now (keeper submission, sweep or registry refresh), read from the
/// wallet journal; `None` when it is free. The journal itself keeps two transactions from using one cell.
pub fn busy_reason(db: &Db) -> Option<String> {
    if refresh_pending(db) {
        return Some("an attestation refresh is pending".into());
    }
    wallet_busy(db.settlements_pending().unwrap_or(1), sweep_pending(db))
}

/// Follows the wallet's transactions in the CLI, which may run without the daemon. `resend` = the ones that the
/// node does not know are sent again. Without the node's answers everything stays reserved.
pub async fn follow(chain: &Chain, cfg: &Config, db: &Db, resend: bool) -> Result<(), String> {
    if !db.journal_active()? {
        return Ok(());
    }
    let client = crate::node::rpc::RpcClient::new(&cfg.node.rpc_url);
    let polled = crate::node::poll(&client, &cfg.network).await;
    let follow = journal::Follow {
        tip: chain.tip_number().await?,
        confirmations: cfg.runtime.confirmations,
        synced: polled.report.state == crate::node::r2::R2State::Synced,
        resend,
    };
    journal::follow(db, chain, follow).await.map(|_| ())
}

/// File in the network's data directory that remembers the last sweep.
const LAST_SWEEP: &str = "last_sweep.json";

fn lock_of(network: &str, address: &str) -> Result<packed::Script, String> {
    let l = crate::address::decode(network, address)?;
    let hash_type = match l.hash_type {
        0 => ScriptHashType::Data,
        1 => ScriptHashType::Type,
        2 => ScriptHashType::Data1,
        _ => ScriptHashType::Data2,
    };
    Ok(packed::Script::new_builder()
        .code_hash(packed::Byte32::from_slice(&l.code_hash).expect("32 bytes"))
        .hash_type(packed::Byte::new(hash_type as u8))
        .args(Bytes::from(l.args).pack())
        .build())
}

/// `{"tx_hash", "amount_shannons", "at_ms"}` of the last sweep, or `null`. It is in the journal; earlier
/// versions wrote a file.
pub fn last_sweep(db: &Db, net_dir: &Path) -> Value {
    if let Ok(Some(e)) = db.journal_last(journal::SWEEP) {
        if let Some(amount) = e.amount {
            let at_ms = e.t.saturating_mul(1000);
            return json!({"tx_hash": e.tx_hash, "amount_shannons": amount, "at_ms": at_ms});
        }
    }
    std::fs::read_to_string(net_dir.join(LAST_SWEEP))
        .ok()
        .and_then(|t| serde_json::from_str::<Value>(&t).ok())
        .filter(Value::is_object)
        .unwrap_or(Value::Null)
}

/// Warning when earnings pile up on the hot key and no sweep address is set.
pub fn sweep_warning(sweep_address: Option<&str>, capacity_shannons: u64, threshold_ckb: u64) -> Option<String> {
    if sweep_address.is_some() || capacity_shannons < threshold_ckb.saturating_mul(CKB) {
        return None;
    }
    Some(format!(
        "the runner wallet holds {} CKB and no sweep address is set: earnings stay on the runner's hot key. Set payout.sweep_address in the settings to sweep them to your own wallet",
        capacity_shannons / CKB
    ))
}

/// Why the runner wallet cannot be used for a dashboard action now: a keeper transaction (a run in state
/// `Submitting`) or a sweep is still pending. `None` when the wallet is free.
pub fn wallet_busy(submitting_runs: usize, sweep_pending: bool) -> Option<String> {
    if sweep_pending {
        Some("a wallet sweep is pending".into())
    } else if submitting_runs > 0 {
        Some(format!(
            "{submitting_runs} job transaction(s) are pending"
        ))
    } else {
        None
    }
}

/// `csr wallet status` / `GET /api/wallet`. `pending` are the transactions that are not final, `lost` the
/// ones that were replaced or rejected after they may have been reported as sent.
pub async fn status(chain: &Chain, cfg: &Config, db: &Db, net_dir: &Path) -> Result<Value, String> {
    let capacity = chain.wallet_capacity().await?;
    let sweep_warning = sweep_warning(
        cfg.payout.sweep_address(),
        capacity,
        cfg.payout.sweep_threshold_ckb,
    );
    let lost = db.journal_lost(crate::run::now())?;
    let pending = db.journal_open()?;
    let pending = pending.iter().filter(|e| e.kind != journal::SETTLEMENT);
    Ok(json!({
        "address": chain.runner_address(),
        "capacity_shannons": capacity,
        "spendable_shannons": chain.spendable_capacity().await?,
        "sweep_warning": sweep_warning,
        "sweep_address": cfg.payout.sweep_address(),
        "sweep_threshold_ckb": cfg.payout.sweep_threshold_ckb,
        "sweep_amount_ckb": cfg.payout.sweep_amount_ckb,
        "last_sweep": last_sweep(db, net_dir),
        "pending": pending.map(|e| e.to_json()).collect::<Vec<_>>(),
        "lost": lost.iter().map(|e| e.to_json()).collect::<Vec<_>>(),
        "lost_warnings": lost.iter().map(journal::lost_warning).collect::<Vec<_>>(),
    }))
}

/// `csr wallet send` / `POST /api/wallet/send`: exactly `ckb` CKB to a full-format address of this network.
pub async fn send(chain: &Chain, to: &str, ckb: &str) -> Result<Value, String> {
    let lock = lock_of(chain.network(), to)?;
    let amount = ckb_to_shannons(ckb)?;
    if amount < 61 * CKB {
        return Err("the amount must be at least 61 CKB (a cell needs 61 CKB)".into());
    }
    let tx_hash = chain.wallet_send(journal::SEND, lock, amount).await?;
    tracing::info!(
        "runner wallet: sent {} CKB to {to} in {tx_hash}",
        amount as f64 / CKB as f64
    );
    Ok(json!({"tx_hash": tx_hash}))
}

/// One sweep: with a sweep address and at least `sweep_threshold_ckb` in the wallet, sends exactly
/// `sweep_amount_ckb` there. Cells that other transactions use do not count.
pub async fn sweep(chain: &Chain, cfg: &Config) -> Result<Value, String> {
    let none = json!({"swept": false, "tx_hash": null, "amount_shannons": null});
    let Some(addr) = cfg.payout.sweep_address() else {
        return Ok(none);
    };
    let lock = lock_of(chain.network(), addr)?;
    let have = chain.spendable_capacity().await?;
    let threshold = cfg
        .payout
        .sweep_threshold_ckb
        .checked_mul(CKB)
        .ok_or("payout.sweep_threshold_ckb is too large")?;
    if have < threshold {
        return Ok(none);
    }
    let amount = cfg
        .payout
        .sweep_amount_ckb
        .checked_mul(CKB)
        .ok_or("payout.sweep_amount_ckb is too large")?;
    let tx_hash = chain.wallet_send(journal::SWEEP, lock, amount).await?;
    tracing::info!(
        "runner wallet: swept {} CKB to {addr} in {tx_hash} (wallet held {} CKB)",
        cfg.payout.sweep_amount_ckb,
        have as f64 / CKB as f64
    );
    Ok(json!({"swept": true, "tx_hash": tx_hash, "amount_shannons": amount}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_sweep_comes_from_the_journal() {
        let tmp = crate::test_tmp();
        let db = Db::open_memory();
        assert_eq!(last_sweep(&db, tmp.path()), Value::Null);
        // Of an earlier version.
        let old = json!({"tx_hash": "0xab", "amount_shannons": 5, "at_ms": 7});
        std::fs::write(tmp.path().join(LAST_SWEEP), old.to_string()).unwrap();
        assert_eq!(last_sweep(&db, tmp.path()), old);
        let new = journal::New {
            tx_hash: "0xcd".into(),
            kind: journal::SWEEP,
            job: None,
            amount: Some(6),
            inputs: vec![],
            raw: vec![],
            sent_block: 1,
        };
        db.wallet_transaction(journal::SWEEP, |_| Ok(Some(((), new)))).unwrap();
        let v = last_sweep(&db, tmp.path());
        assert_eq!((&v["tx_hash"], &v["amount_shannons"]), (&json!("0xcd"), &json!(6)));
        assert!(v["at_ms"].as_u64().unwrap() > 0);
        assert!(sweep_pending(&db) && busy_reason(&db).unwrap().contains("sweep"));
        // The next one waits.
        let e = db.wallet_transaction(journal::SWEEP, |_| Ok(None::<((), _)>)).unwrap_err();
        assert!(e.contains("still pending"), "{e}");
    }

    #[test]
    fn address_locks() {
        let addr = crate::address::sighash_address("devnet", &[7u8; 20]);
        let l = lock_of("devnet", &addr).unwrap();
        assert_eq!(l, crate::chain::sighash_lock(&[7u8; 20]));
        assert!(lock_of("mainnet", &addr).is_err());
    }
}
