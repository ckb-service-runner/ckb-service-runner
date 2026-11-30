//! Renewal of the monitor's attestation in the runner-owned registry cell (`spec/registry.md` §9):
//! `csr register refresh`, `POST /api/registry/refresh` and the background task.

use crate::chain::Chain;
use crate::config::Config;
use serde_json::Value;

/// Settings key of the last renewal error (shown on the dashboard).
pub const RENEWAL_ERROR: &str = "renewal_error";

/// Asks the monitor for a new attestation (same node, key and stake) and sends the refresh transaction.
/// The wallet journal stores it before it is sent, so that the runner's other transactions wait for it.
pub async fn renew(
    chain: &Chain,
    cfg: &Config,
    service_key: &secp256k1::SecretKey,
    service_pubkey: &str,
) -> Result<Value, String> {
    let (owned, _, _, stake) = chain
        .renewal_state()
        .await?
        .ok_or("this node is not registered")?;
    if !owned {
        return Err(
            "the registry cell is not owned by the runner wallet; only the owner's wallet can refresh it"
                .into(),
        );
    }
    let stake = stake.ok_or("the registration has no stake (v1 cell); register again with `csr register create`")?;
    let att = crate::attest::request(cfg, service_key, service_pubkey, &stake).await?;
    chain.register_refresh(&att).await
}
