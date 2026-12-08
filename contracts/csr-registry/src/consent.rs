//! Stake consent (`spec/registry.md` §4.2): the text the stake owner signs, its digest (Neuron's "Sign message"
//! format) and the signature format. `no_std`, no allocation; shared with the contract tests via `#[path]`.
//!
//! Text: `CSR-STAKE-CONSENT-v2|<network>|0x<stake tx hash>:<stake index>|0x<service_pubkey>|
//! 0x<owner lock hash>|0x<registry type hash>|<expiry_ms>|<peer_id>` (one line). `peer_id` is last because it is the
//! only field of free form.
//! Digest: `blake2b-256("Nervos Message:" ‖ text)`, personalization `ckb-default-hash`.

/// First field of the consent text.
pub const CONSENT_PREFIX: &[u8] = b"CSR-STAKE-CONSENT-v2";
/// `output_type` of the registry output's witness: signature (65) ‖ `expiry_ms` (u64 LE).
pub const CONSENT_WITNESS_LEN: usize = 73;
/// Longest consent lifetime beyond the config clock: `expiry_ms − clock_ms ≤ 30 days`.
pub const MAX_CONSENT_LIFETIME_MS: u64 = 30 * 86_400_000;
/// Prefix Neuron puts before a message it signs (no space after the colon).
pub const MESSAGE_MAGIC: &[u8] = b"Nervos Message:";

/// Order `n` of the secp256k1 group (big endian).
const N: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe, 0xba, 0xae, 0xdc, 0xe6,
    0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
];
/// `n / 2` (big endian): a signature with `s > n / 2` is high-S.
const HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x5d, 0x57, 0x6e, 0x73,
    0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa0,
];

/// Network name of the registry `network` byte (0 mainnet, 1 testnet, 2 devnet).
pub fn network_name(network: u8) -> Option<&'static [u8]> {
    match network {
        0 => Some(b"mainnet"),
        1 => Some(b"testnet"),
        2 => Some(b"devnet"),
        _ => None,
    }
}

fn hex_into<'a>(bytes: &[u8], out: &'a mut [u8]) -> &'a [u8] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, b) in bytes.iter().enumerate() {
        out[2 * i] = HEX[(b >> 4) as usize];
        out[2 * i + 1] = HEX[(b & 15) as usize];
    }
    &out[..2 * bytes.len()]
}

fn decimal_into(mut v: u64, out: &mut [u8; 20]) -> &[u8] {
    let mut i = out.len();
    loop {
        i -= 1;
        out[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            return &out[i..];
        }
    }
}

/// What the stake owner agrees to.
pub struct Consent<'a> {
    pub network: u8,
    /// The deposit's molecule `OutPoint` (`tx_hash (32) ‖ index (u32 LE)`).
    pub stake: &'a [u8; 36],
    pub service_pubkey: &'a [u8; 33],
    /// Owner lock hash of the registry output's dual lock.
    pub owner_lock_hash: &'a [u8; 32],
    /// Hash of the registry cell's type script.
    pub registry_type_hash: &'a [u8; 32],
    /// The consent is valid while this is above the config clock.
    pub expiry_ms: u64,
    /// The raw peer id bytes.
    pub peer_id: &'a [u8],
}

/// Emits the consent text piece by piece to `sink`. `None` for an unknown network.
pub fn consent_text(c: &Consent, sink: &mut dyn FnMut(&[u8])) -> Option<()> {
    let name = network_name(c.network)?;
    let stake = c.stake;
    let mut tx_hash = [0u8; 64];
    let mut index = [0u8; 20];
    let mut pubkey = [0u8; 66];
    let mut owner = [0u8; 64];
    let mut registry = [0u8; 64];
    let mut expiry = [0u8; 20];
    let idx = u32::from_le_bytes([stake[32], stake[33], stake[34], stake[35]]);
    let parts: [&[u8]; 17] = [
        CONSENT_PREFIX,
        b"|",
        name,
        b"|0x",
        hex_into(&stake[..32], &mut tx_hash),
        b":",
        decimal_into(idx as u64, &mut index),
        b"|0x",
        hex_into(c.service_pubkey, &mut pubkey),
        b"|0x",
        hex_into(c.owner_lock_hash, &mut owner),
        b"|0x",
        hex_into(c.registry_type_hash, &mut registry),
        b"|",
        decimal_into(c.expiry_ms, &mut expiry),
        b"|",
        c.peer_id,
    ];
    for p in parts {
        sink(p);
    }
    Some(())
}

fn hasher() -> blake2b_ref::Blake2b {
    blake2b_ref::Blake2bBuilder::new(32).personal(b"ckb-default-hash").build()
}

/// Digest Neuron signs for a message: `blake2b-256("Nervos Message:" ‖ text)`.
#[allow(dead_code)] // used by the contract tests (Neuron vector)
pub fn message_digest(text: &[u8]) -> [u8; 32] {
    let mut h = hasher();
    h.update(MESSAGE_MAGIC);
    h.update(text);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// Splits the content of `output_type` into `(signature, expiry_ms)`; `None` for any other length.
pub fn parse_witness(b: &[u8]) -> Option<(&[u8], u64)> {
    if b.len() != CONSENT_WITNESS_LEN {
        return None;
    }
    let (sig, expiry) = b.split_at(65);
    Some((sig, u64::from_le_bytes(expiry.try_into().ok()?)))
}

/// Digest of the consent text (`None` for an unknown network).
pub fn consent_digest(c: &Consent) -> Option<[u8; 32]> {
    let mut h = hasher();
    h.update(MESSAGE_MAGIC);
    consent_text(c, &mut |p| h.update(p))?;
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    Some(out)
}

/// Parses a 65-byte `r ‖ s ‖ v` signature: `v` 0–3 or 27–30 (minus 27). A high-S signature is normalised to
/// `s → n − s` with the low bit of the recovery id flipped. Returns `(r ‖ s (low-S), recovery id 0–3)`.
/// Range checks of `r` and `s` (non-zero, below `n`) are left to the signature library.
pub fn parse_signature(sig: &[u8]) -> Option<([u8; 64], u8)> {
    if sig.len() != 65 {
        return None;
    }
    let mut recid = match sig[64] {
        v @ 0..=3 => v,
        v @ 27..=30 => v - 27,
        _ => return None,
    };
    let mut rs = [0u8; 64];
    rs.copy_from_slice(&sig[..64]);
    let s: [u8; 32] = rs[32..].try_into().ok()?;
    if s > HALF_N && s < N {
        // n − s (big endian subtraction; s < n so there is no final borrow)
        let mut borrow = 0i16;
        for i in (0..32).rev() {
            let d = N[i] as i16 - s[i] as i16 - borrow;
            borrow = (d < 0) as i16;
            rs[32 + i] = (d + 256 * borrow) as u8;
        }
        recid ^= 1;
    }
    Some((rs, recid))
}
