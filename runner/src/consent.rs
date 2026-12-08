//! Stake consent (`spec/registry.md` §4.2): the text the stake owner signs in its wallet and the recovery of
//! the signer. Text and digest come from the contract's own `consent.rs`.

#[allow(dead_code)]
#[path = "../../contracts/csr-registry/src/consent.rs"]
mod shared;

use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use secp256k1::{Message, Secp256k1};

const DAY_MS: u64 = 86_400_000;

/// Expiry of a new consent: 7 to 8 days after the chain clock, at a full day, so that the text stays the same
/// during a day.
pub fn expiry(clock_ms: u64) -> Result<u64, String> {
    (clock_ms / DAY_MS)
        .checked_add(8)
        .and_then(|d| d.checked_mul(DAY_MS))
        .ok_or_else(|| "the chain clock is out of range".to_string())
}

/// Refuses an expiry further ahead of the chain clock than the registry accepts.
pub fn check_lifetime(expiry_ms: u64, clock_ms: u64) -> Result<(), String> {
    if expiry_ms.saturating_sub(clock_ms) > shared::MAX_CONSENT_LIFETIME_MS {
        return Err("the consent is valid for more than 30 days; the registry does not accept it".into());
    }
    Ok(())
}

/// What the stake owner signs for (`CSR-STAKE-CONSENT-v2`).
pub struct Terms<'a> {
    pub network: &'a str,
    /// The deposit's out point (`tx_hash ‖ index` u32 LE).
    pub stake: &'a [u8; 36],
    /// The service key (33 bytes).
    pub service_pubkey: &'a [u8],
    /// Owner lock hash of the registry cell.
    pub owner_lock_hash: &'a [u8; 32],
    pub registry_type_hash: &'a [u8],
    pub expiry_ms: u64,
    pub peer_id: &'a str,
}

/// The consent text of these terms.
pub fn message(t: &Terms) -> Result<String, String> {
    let net = match t.network {
        "mainnet" => 0,
        "testnet" => 1,
        "devnet" => 2,
        other => return Err(format!("unknown network {other}")),
    };
    let consent = shared::Consent {
        network: net,
        stake: t.stake,
        service_pubkey: t
            .service_pubkey
            .try_into()
            .map_err(|_| "the service key must be 33 bytes".to_string())?,
        owner_lock_hash: t.owner_lock_hash,
        registry_type_hash: t
            .registry_type_hash
            .try_into()
            .map_err(|_| "the registry type hash must be 32 bytes".to_string())?,
        expiry_ms: t.expiry_ms,
        peer_id: t.peer_id.as_bytes(),
    };
    let mut text = Vec::new();
    shared::consent_text(&consent, &mut |p| text.extend_from_slice(p)).ok_or("unknown network")?;
    String::from_utf8(text).map_err(|_| "the peer id is not UTF-8".to_string())
}

/// The terms in a consent text, for display: `None` for any other text, an error for a consent text that is not
/// v2 (the registry refuses it).
pub fn terms_of(text: &str) -> Option<Result<serde_json::Value, String>> {
    if !text.starts_with("CSR-STAKE-CONSENT-") {
        return None;
    }
    let f: Vec<&str> = text.splitn(8, '|').collect();
    let [version, network, stake, key, owner, registry, expiry, peer_id] = f[..] else {
        return Some(Err(NOT_V2.into()));
    };
    let Some(expiry) = expiry.parse::<u64>().ok().filter(|_| version.as_bytes() == shared::CONSENT_PREFIX) else {
        return Some(Err(NOT_V2.into()));
    };
    Some(Ok(serde_json::json!({
        "network": network,
        "stake": stake,
        "service_pubkey": key,
        "owner_lock_hash": owner,
        "registry_type_hash": registry,
        "expiry_ms": expiry,
        "peer_id": peer_id,
    })))
}

const NOT_V2: &str = "this is not a CSR-STAKE-CONSENT-v2 text, so the registry refuses it; get a new one with \
                      `csr register consent-message`";

/// The content of `output_type` in the registry output's witness: signature (65 bytes) ‖ `expiry_ms` (u64 LE).
pub fn witness(signature: &[u8], expiry_ms: u64) -> Vec<u8> {
    [signature, &expiry_ms.to_le_bytes()].concat()
}

/// Parses `0x` + 130 hex digits (65 bytes `r ‖ s ‖ v`).
pub fn parse_signature_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim();
    let h = s
        .strip_prefix("0x")
        .ok_or("the signature must start with 0x (65 bytes r ‖ s ‖ v in hex)")?;
    let b = hex::decode(h).map_err(|_| "the signature is not hex".to_string())?;
    if b.len() != 65 {
        return Err(format!(
            "the signature must be 65 bytes (r ‖ s ‖ v), got {}",
            b.len()
        ));
    }
    Ok(b)
}

/// `blake160` of the compressed key that signed `text` ("Sign message" format of Neuron).
pub fn recover_signer(text: &str, signature: &[u8]) -> Result<[u8; 20], String> {
    let (rs, recid) = shared::parse_signature(signature)
        .ok_or("malformed signature: expected 65 bytes r ‖ s ‖ v with v 0–3 or 27–30")?;
    let digest = shared::message_digest(text.as_bytes());
    let key = RecoveryId::from_i32(recid as i32)
        .and_then(|rec| RecoverableSignature::from_compact(&rs, rec))
        .and_then(|sig| {
            Secp256k1::verification_only().recover_ecdsa(&Message::from_digest(digest), &sig)
        })
        .map_err(|_| "invalid signature: no public key can be recovered from it".to_string())?;
    let h = ckb_hash::blake2b_256(key.serialize());
    Ok(h[..20].try_into().expect("20 bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NEURON_SIG: &str = "0xc0fee686c87c2f398a83ef0ab8ddcc462b0acd552411674b3d1cf8e9ce6a86563204ffd3e2b82a6dfa9be40c58e1d670faf8ea8656db45e1d05d4265912877f401";

    /// The vector of `registry_consent_text_vector` (contract tests) and `spec/registry.md` §4.2.
    #[test]
    fn text_vector() {
        let mut stake = [0x5au8; 36];
        stake[32..].copy_from_slice(&3u32.to_le_bytes());
        let pk = hex::decode("02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27")
            .unwrap();
        let t = message(&Terms {
            network: "testnet",
            stake: &stake,
            service_pubkey: &pk,
            owner_lock_hash: &[0x77; 32],
            registry_type_hash: &[0x4e; 32],
            expiry_ms: 1_800_000_000_000,
            peer_id: "QmTestPeer1234567890abcdefghijklmnopqrstuvwxyzAB",
        })
        .unwrap();
        assert_eq!(
            t,
            format!(
                "CSR-STAKE-CONSENT-v2|testnet|0x{}:3|0x02466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27|0x{}|0x{}|1800000000000|QmTestPeer1234567890abcdefghijklmnopqrstuvwxyzAB",
                "5a".repeat(32),
                "77".repeat(32),
                "4e".repeat(32)
            )
        );
        assert_eq!(
            hex::encode(shared::message_digest(t.as_bytes())),
            "9e680b0224e929188b119b0c752729827c051b9d45523dcb066bde505d5eadd7"
        );
    }

    #[test]
    fn terms_are_read_back_from_the_text() {
        let t = Terms {
            network: "testnet",
            stake: &[1; 36],
            service_pubkey: &[2; 33],
            owner_lock_hash: &[3; 32],
            registry_type_hash: &[4; 32],
            expiry_ms: 5,
            peer_id: "Qm|x",
        };
        let terms = terms_of(&message(&t).unwrap()).unwrap().unwrap();
        assert_eq!(terms["owner_lock_hash"], format!("0x{}", "03".repeat(32)));
        assert_eq!(terms["registry_type_hash"], format!("0x{}", "04".repeat(32)));
        assert_eq!(terms["expiry_ms"], 5);
        assert_eq!(terms["peer_id"], "Qm|x");
        assert!(terms_of("Message from CSR").is_none());
        let v1 = "CSR-STAKE-CONSENT-v1|testnet|0x5a:3|0x02|Qm";
        assert!(terms_of(v1).unwrap().unwrap_err().contains("v2"));
        let relabelled = message(&t).unwrap().replace("-v2|", "-v1|");
        assert!(terms_of(&relabelled).unwrap().is_err());
    }

    #[test]
    fn witness_is_what_the_contract_parses() {
        let sig = [7u8; 65];
        let w = witness(&sig, 1_800_000_000_000);
        assert_eq!(shared::parse_witness(&w), Some((&sig[..], 1_800_000_000_000)));
        assert_eq!(shared::parse_witness(&sig), None);
    }

    #[test]
    fn expiry_is_a_full_day_a_week_ahead() {
        for clock in [0, 1, DAY_MS - 1, 1_760_000_000_000] {
            let e = expiry(clock).unwrap();
            assert_eq!(e % DAY_MS, 0);
            assert!(e - clock > 7 * DAY_MS && e - clock <= 8 * DAY_MS, "{clock}");
        }
        assert!(expiry(u64::MAX).is_err());
        assert!(check_lifetime(5 + shared::MAX_CONSENT_LIFETIME_MS, 5).is_ok());
        assert!(check_lifetime(6 + shared::MAX_CONSENT_LIFETIME_MS, 5).is_err());
    }

    #[test]
    fn neuron_vector() {
        let sig = parse_signature_hex(NEURON_SIG).unwrap();
        assert_eq!(
            hex::encode(recover_signer("Message from CSR", &sig).unwrap()),
            "89c04afd2ded4725e915020cb757a20d353f1094"
        );
        // v + 27 is the same signature
        let mut v27 = sig.clone();
        v27[64] += 27;
        assert_eq!(
            recover_signer("Message from CSR", &v27).unwrap(),
            recover_signer("Message from CSR", &sig).unwrap()
        );
        let mut bad = sig.clone();
        bad[64] = 5;
        assert!(recover_signer("Message from CSR", &bad)
            .unwrap_err()
            .contains("signature"));
        assert!(parse_signature_hex("0x1234")
            .unwrap_err()
            .contains("signature"));
        assert!(parse_signature_hex(&NEURON_SIG[2..]).is_err());
    }
}
