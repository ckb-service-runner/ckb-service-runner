//! Service and storage keys: generated on the first run per network, never printed or logged.
//! The CKB node's P2P key (`node.p2p_key_file`): read only, and only while signing the node-identity proof (then erased).

use blake2b_ref::Blake2bBuilder;
use rand::RngCore;
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

// The secret keys are used by the ping and service code in later phases.
#[allow(dead_code)]
pub struct Identity {
    pub service_key: SecretKey,
    pub storage_key: [u8; 32],
    /// `0x` + 66 hex chars, compressed.
    pub service_pubkey: String,
}

fn read_key(path: &Path) -> Result<[u8; 32], String> {
    let text = Zeroizing::new(
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?,
    );
    let bad = || format!("{} does not hold 64 hex characters", path.display());
    let bytes = Zeroizing::new(hex::decode(text.trim()).map_err(|_| bad())?);
    let mut key = [0u8; 32];
    if bytes.len() != 32 {
        return Err(bad());
    }
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn create_key(path: &Path, valid: impl Fn(&[u8; 32]) -> bool) -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    loop {
        rand::rngs::OsRng.fill_bytes(&mut key);
        if valid(&key) {
            break;
        }
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts
        .open(path)
        .map_err(|e| format!("cannot create {}: {e}", path.display()))?;
    let line = Zeroizing::new(format!("{}\n", hex::encode(key)));
    f.write_all(line.as_bytes())
        .and_then(|_| f.sync_all())
        .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(key)
}

/// True when a key file's mode gives anything to group or others. A pure check of Unix mode bits; only called
/// on Unix, but compiled everywhere so the tests run on Windows too.
#[cfg_attr(not(unix), allow(dead_code))]
pub fn key_mode_too_open(mode: u32) -> bool {
    mode & 0o077 != 0
}

fn load_or_create(path: &Path, valid: impl Fn(&[u8; 32]) -> bool) -> Result<[u8; 32], String> {
    if path.exists() {
        #[cfg(unix)]
        if let Ok(m) = fs::metadata(path) {
            if key_mode_too_open(m.permissions().mode()) {
                tracing::warn!("{} had mode {:o}; restricting it to 0600", path.display(), m.permissions().mode() & 0o777);
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
        }
        let key = read_key(path)?;
        if !valid(&key) {
            return Err(format!("{} holds an invalid key", path.display()));
        }
        Ok(key)
    } else {
        create_key(path, valid)
    }
}

/// Code hash of `secp256k1_blake160_sighash_all` (hash type `type`) on every CKB chain.
const SIGHASH_CODE_HASH: [u8; 32] = [
    0x9b, 0xd7, 0xe0, 0x6f, 0x3e, 0xcf, 0x4b, 0xe0, 0xf2, 0xfc, 0xd2, 0x18, 0x8b, 0x23, 0xf1, 0xb9,
    0xfc, 0xc8, 0x8e, 0x5d, 0x4b, 0x65, 0xa8, 0x63, 0x7b, 0x17, 0x72, 0x3b, 0xbd, 0xa3, 0xcc, 0xe8,
];

fn ckb_hash(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2bBuilder::new(32)
        .personal(b"ckb-default-hash")
        .build();
    h.update(data);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// The ID the CSR Network Monitor lists: `0x` + hex of the CKB hash of the 33-byte compressed service key.
pub fn runner_id_from_pubkey_hex(service_pubkey: &str) -> Result<String, String> {
    let h = service_pubkey.strip_prefix("0x").or_else(|| service_pubkey.strip_prefix("0X")).unwrap_or(service_pubkey);
    let bytes = hex::decode(h).map_err(|_| "service pubkey is not hex".to_string())?;
    if bytes.len() != 33 || PublicKey::from_slice(&bytes).is_err() {
        return Err("service pubkey is not a 33-byte compressed secp256k1 key".into());
    }
    Ok(format!("0x{}", hex::encode(ckb_hash(&bytes))))
}

impl Drop for Identity {
    fn drop(&mut self) {
        self.storage_key.zeroize();
    }
}

impl Identity {
    /// The runner ID shown by the dashboard and the monitor.
    pub fn runner_id(&self) -> String {
        runner_id_from_pubkey_hex(&self.service_pubkey).unwrap_or_default()
    }

    /// `(runner_lock_args, runner_lock_hash)`: the sighash lock of `blake160(service_pubkey)`, hex with `0x`.
    pub fn runner_lock(&self) -> Result<(String, String), String> {
        let pk =
            hex::decode(self.service_pubkey.trim_start_matches("0x")).map_err(|e| e.to_string())?;
        let args = ckb_hash(&pk)[..20].to_vec();
        // Molecule `Script`: total size, 3 offsets, code_hash, hash_type (type = 1), args as Bytes.
        let mut script = Vec::with_capacity(73);
        script.extend_from_slice(&73u32.to_le_bytes());
        for off in [16u32, 48, 49] {
            script.extend_from_slice(&off.to_le_bytes());
        }
        script.extend_from_slice(&SIGHASH_CODE_HASH);
        script.push(1);
        script.extend_from_slice(&20u32.to_le_bytes());
        script.extend_from_slice(&args);
        Ok((
            format!("0x{}", hex::encode(&args)),
            format!("0x{}", hex::encode(ckb_hash(&script))),
        ))
    }

    pub fn load_or_create(net_dir: &Path) -> Result<Identity, String> {
        Self::load_or_create_as(net_dir, crate::safe_fs::running_as_root())
    }

    /// `load_or_create`; `as_root` = the process runs as root. Root does not create or change key files in a
    /// directory that another account can change (the data root of the service account): it refuses.
    pub fn load_or_create_as(net_dir: &Path, as_root: bool) -> Result<Identity, String> {
        crate::safe_fs::refuse_foreign_as_root(net_dir, as_root)?;
        let dir = net_dir.join("keys");
        fs::create_dir_all(&dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        #[cfg(unix)]
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot restrict {}: {e}", dir.display()))?;
        let mut sk = load_or_create(&dir.join("service.key"), |k| {
            SecretKey::from_slice(k).is_ok()
        })?;
        let storage_key = load_or_create(&dir.join("storage.key"), |_| true)?;
        let service_key = SecretKey::from_slice(&sk).map_err(|e| e.to_string());
        sk.zeroize();
        let service_key = service_key?;
        let public = PublicKey::from_secret_key(&Secp256k1::new(), &service_key);
        Ok(Identity {
            service_key,
            storage_key,
            service_pubkey: format!("0x{}", hex::encode(public.serialize())),
        })
    }
}

/// The CKB node's P2P secret key. Never logged, printed or serialised; erased on drop.
/// The 32 bytes live in one heap buffer that is never copied: a `SecretKey` is made from it only inside
/// `with_secret`, for one operation, and erased there.
pub struct P2pKey {
    bytes: Box<[u8; 32]>,
}

/// Whether each place that held the P2P key was erased, per test thread. Only the result is kept, never the
/// bytes: a copy here would be found by the memory scan.
#[cfg(test)]
mod erased {
    use std::cell::RefCell;
    thread_local!(static SEEN: RefCell<Vec<(&'static str, bool)>> = const { RefCell::new(Vec::new()) });

    /// `fill` is the value an erase leaves in every byte: 1 for `non_secure_erase`, 0 for `zeroize`.
    pub fn record(what: &'static str, left: &[u8], fill: u8) {
        let ok = left.iter().all(|b| *b == fill);
        SEEN.with(|s| s.borrow_mut().push((what, ok)));
    }

    pub fn take() -> Vec<(&'static str, bool)> {
        SEEN.with(|s| std::mem::take(&mut *s.borrow_mut()))
    }
}

impl Drop for P2pKey {
    fn drop(&mut self) {
        self.bytes.zeroize();
        #[cfg(test)]
        erased::record("buffer", &self.bytes[..], 0);
    }
}

impl std::fmt::Debug for P2pKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "P2pKey({})", self.peer_id())
    }
}

impl P2pKey {
    /// Runs `f` with the secret key made from the buffer, and erases the secret key afterwards.
    fn with_secret<T>(bytes: &[u8; 32], f: impl FnOnce(&SecretKey) -> T) -> Option<T> {
        let mut secret = SecretKey::from_slice(bytes).ok()?;
        let out = f(&secret);
        secret.non_secure_erase();
        std::hint::black_box(&secret);
        #[cfg(test)]
        erased::record("secret", secret.as_ref(), 1);
        Some(out)
    }

    /// Compressed (33 bytes).
    pub fn public_key_bytes(&self) -> [u8; 33] {
        Self::with_secret(&self.bytes, |s| PublicKey::from_secret_key(&Secp256k1::new(), s).serialize())
            .expect("the key was validated when it was read")
    }

    pub fn peer_id(&self) -> String {
        peer_id_from_pubkey(&self.public_key_bytes())
    }

    /// The one signing function: the signature of `message` (see `ping::protocol::sign`).
    fn sign(&self, message: &str) -> String {
        Self::with_secret(&self.bytes, |s| crate::ping::protocol::sign(s, message))
            .expect("the key was validated when it was read")
    }
}

const BASE58_ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_encode(data: &[u8]) -> String {
    let zeros = data.iter().take_while(|b| **b == 0).count();
    // Base-58 digits, least significant first.
    let mut digits: Vec<u8> = Vec::with_capacity(data.len() * 138 / 100 + 1);
    for &b in &data[zeros..] {
        let mut carry = b as u32;
        for d in digits.iter_mut() {
            carry += (*d as u32) << 8;
            *d = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    out.extend(std::iter::repeat('1').take(zeros));
    out.extend(digits.iter().rev().map(|d| BASE58_ALPHABET[*d as usize] as char));
    out
}

fn base58_decode(s: &str) -> Option<Vec<u8>> {
    let zeros = s.bytes().take_while(|b| *b == b'1').count();
    // Bytes, least significant first.
    let mut bytes: Vec<u8> = Vec::with_capacity(s.len());
    for c in s.bytes().skip(zeros) {
        let mut carry = BASE58_ALPHABET.iter().position(|a| *a == c)? as u32;
        for b in bytes.iter_mut() {
            carry += (*b as u32) * 58;
            *b = (carry & 0xff) as u8;
            carry >>= 8;
        }
        while carry > 0 {
            bytes.push((carry & 0xff) as u8);
            carry >>= 8;
        }
    }
    let mut out = vec![0u8; zeros];
    out.extend(bytes.iter().rev());
    Some(out)
}

/// CKB peer ID: `base58(0x12 ‖ 0x20 ‖ SHA-256(compressed public key))` (tentacle `PeerId::from_public_key`).
pub fn peer_id_from_pubkey(pk: &[u8; 33]) -> String {
    let mut inner = Vec::with_capacity(34);
    inner.extend_from_slice(&[0x12, 0x20]);
    inner.extend_from_slice(&Sha256::digest(pk));
    base58_encode(&inner)
}

/// True for a well-formed CKB peer ID (a base58 SHA-256 multihash).
pub fn valid_peer_id(s: &str) -> bool {
    base58_decode(s).is_some_and(|b| b.len() == 34 && b[0] == 0x12 && b[1] == 0x20)
}

/// 32 raw bytes, or 64 hex characters (optional 0x, surrounding whitespace); a valid secp256k1 secret.
pub fn parse_p2p_key(bytes: &[u8]) -> Result<P2pKey, String> {
    let bad = || "the P2P key is neither 32 raw bytes nor 64 hex characters".to_string();
    let mut raw = Box::new([0u8; 32]);
    if bytes.len() == 32 {
        raw.copy_from_slice(bytes);
    } else {
        let text = std::str::from_utf8(bytes).map_err(|_| bad())?;
        let t = text.trim();
        let t = t.strip_prefix("0x").unwrap_or(t);
        if t.len() != 64 || hex::decode_to_slice(t, &mut raw[..]).is_err() {
            raw.zeroize();
            return Err(bad());
        }
    }
    if P2pKey::with_secret(&raw, |_| ()).is_none() {
        raw.zeroize();
        return Err("the P2P key is not a valid secp256k1 secret key".into());
    }
    Ok(P2pKey { bytes: raw })
}

/// Why the P2P key file could not be used.
#[derive(Debug, Clone, PartialEq)]
pub enum P2pKeyError {
    /// Missing, not readable by this user, readable by "other", or not a key.
    Unreadable(String),
}

impl std::fmt::Display for P2pKeyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            P2pKeyError::Unreadable(m) => f.write_str(m),
        }
    }
}

/// Reads `node.p2p_key_file`: no write, no chmod, no change of owner. Refuses a file readable by "other".
pub fn load_p2p_key_file(path: &Path) -> Result<P2pKey, P2pKeyError> {
    let err = |m: String| P2pKeyError::Unreadable(m);
    let meta = fs::metadata(path).map_err(|e| err(format!("cannot read {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(err(format!("{} is not a file", path.display())));
    }
    #[cfg(unix)]
    if meta.permissions().mode() & 0o004 != 0 {
        return Err(err(format!(
            "{} is readable by every user (mode {:o}): remove the read bit for \"other\" on the node \
             (`chmod o-r`) and grant the csr user access with an ACL or a group (see docs/install.md)",
            path.display(),
            meta.permissions().mode() & 0o777
        )));
    }
    #[cfg(not(unix))]
    tracing::info!("permission checks for {} are skipped on Windows", path.display());
    // One fixed buffer, erased after use; a longer file is not a key.
    let mut buf = [0u8; 256];
    let n = read_up_to(path, &mut buf).map_err(|e| err(format!("cannot read {}: {e}", path.display())));
    let key = match n {
        Ok(n) => parse_p2p_key(&buf[..n]).map_err(|e| err(format!("{}: {e}", path.display()))),
        Err(e) => Err(e),
    };
    buf.zeroize();
    std::hint::black_box(&buf);
    #[cfg(test)]
    erased::record("file", &buf, 0);
    key
}

/// Reads the file into `buf`; fails if it is longer.
fn read_up_to(path: &Path, buf: &mut [u8; 256]) -> std::io::Result<usize> {
    use std::io::Read;
    let mut f = fs::File::open(path)?;
    let mut n = 0;
    loop {
        if n == buf.len() {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "the file is too long for a key"));
        }
        let r = f.read(&mut buf[n..])?;
        if r == 0 {
            return Ok(n);
        }
        n += r;
    }
}

/// The P2P key as configured: off (`node.p2p_key_file` empty), not read yet, unreadable, or known by path and
/// peer ID. No variant holds the key: the file is read again for each proof and the key is erased at once.
pub enum ConfiguredP2pKey {
    Off,
    /// Configured, but the file has not been read: no proof is due (`ranking.join` is off, or `csr check`
    /// without `--check-key`).
    NotRead,
    Unreadable(String),
    Known { path: std::path::PathBuf, peer_id: String },
}

impl ConfiguredP2pKey {
    /// Like `load`, but reads the key file only when `proof_due`.
    pub fn load_if(p2p_key_file: &str, proof_due: bool) -> ConfiguredP2pKey {
        if proof_due || p2p_key_file.trim().is_empty() {
            Self::load(p2p_key_file)
        } else {
            ConfiguredP2pKey::NotRead
        }
    }

    pub fn load(p2p_key_file: &str) -> ConfiguredP2pKey {
        if p2p_key_file.trim().is_empty() {
            return ConfiguredP2pKey::Off;
        }
        let path = Path::new(p2p_key_file.trim());
        match load_p2p_key_file(path) {
            Ok(k) => {
                let peer_id = k.peer_id();
                drop(k);
                ConfiguredP2pKey::Known { path: path.to_path_buf(), peer_id }
            }
            Err(e) => ConfiguredP2pKey::Unreadable(e.to_string()),
        }
    }

    /// The identity state against the node ID the node reports (`None` = not known yet).
    pub fn status(&self, node_id: Option<&str>) -> IdentityStatus {
        let (state, message) = match (self, node_id) {
            (ConfiguredP2pKey::Off, _) => ("off", None),
            (ConfiguredP2pKey::NotRead, _) => (
                "not_read",
                Some("the key file is read only when a node-identity proof is due".to_string()),
            ),
            (ConfiguredP2pKey::Unreadable(e), _) => ("unreadable", Some(e.clone())),
            (ConfiguredP2pKey::Known { .. }, None) => {
                ("unknown", Some("the node does not report its node ID yet".to_string()))
            }
            (ConfiguredP2pKey::Known { peer_id, .. }, Some(id)) if peer_id == id => ("proven", None),
            (ConfiguredP2pKey::Known { peer_id, .. }, Some(id)) => (
                "mismatch",
                Some(format!(
                    "node.p2p_key_file derives peer ID {peer_id}, but the node reports {id}: \
                     wrong key file (another node?); no identity proof is sent"
                )),
            ),
        };
        IdentityStatus { state, message }
    }

    /// Signs the identity proof: reads the key file again, checks it still derives the stored peer ID (which
    /// must be the node ID the node reports), signs and erases the key. Signs nothing in any other case.
    pub fn sign_identity_proof(
        &self,
        node_id: Option<&str>,
        service: &SecretKey,
        service_pubkey: &str,
        network: &str,
        ts: i64,
    ) -> Result<serde_json::Value, String> {
        let ConfiguredP2pKey::Known { path, peer_id } = self else {
            return Err("no readable node.p2p_key_file is configured".into());
        };
        match node_id {
            Some(id) if id == peer_id => {}
            Some(_) => return Err("the node ID the node reports is not the one of node.p2p_key_file".into()),
            None => return Err("the node does not report its node ID yet".into()),
        }
        let key = load_p2p_key_file(path).map_err(|e| e.to_string())?;
        if key.peer_id() != *peer_id {
            return Err(format!("{} no longer holds the key it held at start", path.display()));
        }
        let proof = identity_proof(&key, service, service_pubkey, network, ts);
        drop(key);
        Ok(proof)
    }
}

/// `state`: `off`, `proven`, `mismatch`, `unreadable`, or `unknown` (key loaded, node ID not known yet).
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct IdentityStatus {
    pub state: &'static str,
    pub message: Option<String>,
}

pub fn identity_message(peer_id: &str, service_pubkey: &str, network: &str, ts: i64) -> String {
    format!("CSR-NODE-IDENTITY-v1\n{peer_id}\n{service_pubkey}\n{network}\n{ts}")
}

/// {"peer_id", "service_pubkey", "network", "ts", "p2p_pubkey": "0x…", "p2p_sig", "service_sig"}
pub fn identity_proof(
    p2p: &P2pKey,
    service: &SecretKey,
    service_pubkey: &str,
    network: &str,
    ts: i64,
) -> serde_json::Value {
    let peer_id = p2p.peer_id();
    let msg = identity_message(&peer_id, service_pubkey, network, ts);
    serde_json::json!({
        "peer_id": peer_id,
        "service_pubkey": service_pubkey,
        "network": network,
        "ts": ts,
        "p2p_pubkey": format!("0x{}", hex::encode(p2p.public_key_bytes())),
        "p2p_sig": p2p.sign(&msg),
        "service_sig": crate::ping::protocol::sign(service, &msg),
    })
}

/// Whether `ip` is a public address the node may be asked to connect to: not loopback, private, link-local,
/// shared (100.64.0.0/10), multicast, unspecified, documentation, benchmarking or otherwise reserved.
/// IPv4 inside IPv6 is checked as IPv4.
pub fn is_public_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(o[0] == 0
                || o[0] == 10
                || o[0] == 127
                || (o[0] == 100 && (64..128).contains(&o[1]))
                || (o[0] == 169 && o[1] == 254)
                || (o[0] == 172 && (16..32).contains(&o[1]))
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 192 && o[1] == 0 && o[2] == 2)
                || (o[0] == 192 && o[1] == 88 && o[2] == 99)
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || (o[0] == 198 && o[1] == 51 && o[2] == 100)
                || (o[0] == 203 && o[1] == 0 && o[2] == 113)
                || o[0] >= 224)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            // Only global unicast (2000::/3), without the special ranges inside it.
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && s[1] < 0x0200) // protocol assignments, Teredo, ORCHID
                && !(s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                && s[0] != 0x2002 // 6to4
                && (s[0] & 0xfff0) != 0x3ff0 // 3fff::/20 documentation
        }
    }
}

/// "/ip4/…/tcp/8115/p2p/Qm…" (or /ip6) → (peer_id, address without /p2p/…). Only public IP addresses are
/// accepted; DNS names are refused (they could point somewhere else when the node resolves them).
pub fn parse_monitor_p2p(multiaddr: &str) -> Option<(String, String)> {
    let (addr, peer_id) = multiaddr.trim().rsplit_once("/p2p/")?;
    let parts: Vec<&str> = addr.split('/').collect();
    // "", proto, host, "tcp", port
    let [empty, proto, host, tcp, port] = parts[..] else {
        return None;
    };
    let ok = empty.is_empty()
        && match proto {
            "ip4" => host.parse::<std::net::Ipv4Addr>().is_ok_and(|a| is_public_ip(a.into())),
            "ip6" => host.parse::<std::net::Ipv6Addr>().is_ok_and(|a| is_public_ip(a.into())),
            _ => false,
        }
        && tcp == "tcp"
        && port.parse::<u16>().is_ok_and(|p| p > 0)
        && valid_peer_id(peer_id);
    ok.then(|| (peer_id.to_string(), addr.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runner_lock_of_genesis_key_matches_known_args() {
        // The well-known dev key 0xd00c06…: pubkey -> args 0xc8328aab… (secp256k1_blake160).
        let sk = SecretKey::from_slice(
            &hex::decode("d00c06bfd800d27397002dca6fb0993d5ba6399b4238b2f29ee9deb97593d2bc")
                .unwrap(),
        )
        .unwrap();
        let public = PublicKey::from_secret_key(&Secp256k1::new(), &sk);
        let id = Identity {
            service_key: sk,
            storage_key: [0; 32],
            service_pubkey: format!("0x{}", hex::encode(public.serialize())),
        };
        let (args, hash) = id.runner_lock().unwrap();
        assert_eq!(args, "0xc8328aabcd9b9e8e64fbc566c4385c3bdeb219d7");
        assert_eq!(hash.len(), 66);
    }

    #[cfg(unix)]
    #[test]
    fn scan_n2_identity_as_root_refuses_a_foreign_dir() {
        let tmp = crate::test_tmp();
        let victim = tmp.path().join("victimdir");
        fs::create_dir(&victim).unwrap();
        fs::set_permissions(&victim, fs::Permissions::from_mode(0o755)).unwrap();
        let net = tmp.path().join("testnet");
        fs::create_dir(&net).unwrap();
        std::os::unix::fs::symlink(&victim, net.join("keys")).unwrap();
        // As root (injected) in a directory that belongs to another user (this test user): refused.
        let e = Identity::load_or_create_as(&net, true).err().expect("refused");
        assert!(e.contains("another account"), "{e}");
        assert_eq!(fs::metadata(&victim).unwrap().permissions().mode() & 0o777, 0o755);
        assert_eq!(fs::read_dir(&victim).unwrap().count(), 0, "keys were written through the link");
    }

    #[cfg(unix)]
    #[test]
    fn creates_once_with_modes_and_reloads() {
        let tmp = crate::test_tmp();
        let a = Identity::load_or_create(tmp.path()).unwrap();
        let b = Identity::load_or_create(tmp.path()).unwrap();
        assert_eq!(a.service_pubkey, b.service_pubkey);
        assert_eq!(a.service_pubkey.len(), 68);
        let f = tmp.path().join("keys/service.key");
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(tmp.path().join("keys"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        let text = fs::read_to_string(f).unwrap();
        assert_eq!(text.len(), 65);
        assert!(text.ends_with('\n'));
    }

    #[test]
    fn base58_roundtrip_and_peer_id_check() {
        for data in [&[][..], &[0, 0, 1][..], &[0x12, 0x20, 0xff, 0x00, 0x7f][..]] {
            assert_eq!(base58_decode(&base58_encode(data)).unwrap(), data);
        }
        assert_eq!(base58_encode(&[0, 0, 0x01, 0x00]), "115R");
        let k = parse_p2p_key(&[7u8; 32]).unwrap();
        assert!(valid_peer_id(&k.peer_id()));
        assert!(!valid_peer_id("Qm0OIl"));
        assert!(!valid_peer_id("QmS7sX"));
        assert!(!format!("{k:?}").contains("0707"));
    }

    #[cfg(unix)]
    #[test]
    fn p2p_key_file_modes_and_read_only() {
        let tmp = crate::test_tmp();
        let f = tmp.path().join("secret_key");
        fs::write(&f, [7u8; 32]).unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o640)).unwrap();
        let before = fs::metadata(&f).unwrap().modified().unwrap();
        let k = load_p2p_key_file(&f).unwrap();
        assert_eq!(k.peer_id(), "QmS7sXpV62pY1jHiAkiVkftGxJvimJZTLdLuzerj7yafdS");
        let m = fs::metadata(&f).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o640);
        assert_eq!(m.modified().unwrap(), before);
        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        let e = load_p2p_key_file(&f).unwrap_err().to_string();
        assert!(e.contains("readable by every user"), "{e}");
        assert_eq!(fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o644);
        assert!(load_p2p_key_file(&tmp.path().join("missing")).is_err());
        fs::write(&f, "0x0707").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        let e = load_p2p_key_file(&f).unwrap_err().to_string();
        assert!(!e.contains("0707"), "{e}");
    }

    #[test]
    fn configured_key_states() {
        let id = "QmS7sXpV62pY1jHiAkiVkftGxJvimJZTLdLuzerj7yafdS";
        assert_eq!(ConfiguredP2pKey::load("").status(Some(id)).state, "off");
        let tmp = crate::test_tmp();
        let f = tmp.path().join("secret_key");
        fs::write(&f, format!("{}\n", hex::encode([7u8; 32]))).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        let k = ConfiguredP2pKey::load(f.to_str().unwrap());
        assert_eq!(k.status(Some(id)).state, "proven");
        let sk = SecretKey::from_slice(&[7u8; 32]).unwrap();
        assert!(k.sign_identity_proof(Some(id), &sk, "0x02", "testnet", 1).is_ok());
        assert_eq!(k.status(None).state, "unknown");
        let m = k.status(Some("QmOther"));
        assert_eq!(m.state, "mismatch");
        assert!(m.message.unwrap().contains("QmOther"));
        assert!(k.sign_identity_proof(Some("QmOther"), &sk, "0x02", "testnet", 1).is_err());
        let u = ConfiguredP2pKey::load(tmp.path().join("none").to_str().unwrap());
        assert_eq!(u.status(Some(id)).state, "unreadable");
        assert!(u.sign_identity_proof(Some(id), &sk, "0x02", "testnet", 1).is_err());
    }

    #[test]
    fn audit_p2_8_key_not_read_without_proof() {
        let tmp = crate::test_tmp();
        let f = tmp.path().join("secret_key");
        fs::write(&f, [7u8; 32]).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        let path = f.to_str().unwrap();
        // No proof due (`ranking.join` off, `csr check` without `--check-key`): the file is not opened at all.
        // A file that cannot be a key shows it: it is not reported as unreadable.
        let k = ConfiguredP2pKey::load_if(path, false);
        assert_eq!(k.status(Some("QmAny")).state, "not_read");
        fs::remove_file(&f).unwrap();
        let k = ConfiguredP2pKey::load_if(path, false);
        assert_eq!(k.status(None).state, "not_read");
        let sk = SecretKey::from_slice(&[7u8; 32]).unwrap();
        assert!(k.sign_identity_proof(Some("QmAny"), &sk, "0x02", "testnet", 1).is_err());
        // When a proof is due the file is read (and a missing one is reported).
        assert_eq!(ConfiguredP2pKey::load_if(path, true).status(None).state, "unreadable");
        assert_eq!(ConfiguredP2pKey::load_if("", false).status(None).state, "off");
        // A file longer than a key is refused without reading it all into one buffer.
        fs::write(&f, vec![b'a'; 10_000]).unwrap();
        #[cfg(unix)]
        fs::set_permissions(&f, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(load_p2p_key_file(&f).is_err());
    }

    #[test]
    fn monitor_p2p_rejects_bad_hosts() {
        let id = "QmS7sXpV62pY1jHiAkiVkftGxJvimJZTLdLuzerj7yafdS";
        assert!(parse_monitor_p2p(&format!("/ip6/2606:4700::1111/tcp/8115/p2p/{id}")).is_some());
        assert!(parse_monitor_p2p(&format!("/ip4/999.1.1.1/tcp/8115/p2p/{id}")).is_none());
        assert!(parse_monitor_p2p(&format!("/ip4/1.2.3.4/udp/8115/p2p/{id}")).is_none());
        assert!(parse_monitor_p2p("/ip4/1.2.3.4/tcp/8115/p2p/Qmshort").is_none());
    }
}

#[cfg(all(test, target_os = "linux"))]
mod audit_p2p_key_tests {
    use super::*;

    /// A key file whose key is never in this process's memory: only the masked form is (every byte XOR 0x5a).
    fn key_file(path: &Path) -> [u8; 32] {
        let mut masked = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut masked);
        masked[0] = 0x5a ^ 0x11; // always a valid secret key
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).unwrap();
        for b in masked {
            f.write_all(&[b ^ 0x5a]).unwrap();
        }
        masked
    }

    /// Addresses of the key in the writable memory of this process. The read buffer is skipped and wiped.
    fn find(masked: &[u8; 32]) -> Vec<String> {
        use std::os::unix::fs::FileExt;
        const PAGE: usize = 4096;
        let maps = fs::read_to_string("/proc/self/maps").unwrap();
        let mem = fs::File::open("/proc/self/mem").unwrap();
        let mut buf = vec![0u8; PAGE + 31];
        let own = buf.as_ptr() as usize..buf.as_ptr() as usize + buf.len();
        let mut hits = Vec::new();
        for l in maps.lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            if !f[1].starts_with("rw") {
                continue;
            }
            let (a, b) = f[0].split_once('-').unwrap();
            let (a, b) = (usize::from_str_radix(a, 16).unwrap(), usize::from_str_radix(b, 16).unwrap());
            for page in (a..b).step_by(PAGE) {
                // A guard page gives an error and is skipped.
                let n = mem
                    .read_at(&mut buf, page as u64)
                    .or_else(|_| mem.read_at(&mut buf[..PAGE], page as u64))
                    .unwrap_or(0);
                for o in 0..n.saturating_sub(31).min(PAGE) {
                    if buf[o] == masked[0] ^ 0x5a
                        && !own.contains(&(page + o))
                        && (1..32).all(|i| buf[o + i] == masked[i] ^ 0x5a)
                    {
                        hits.push(format!("{:#x} ({})", page + o, f.get(5).unwrap_or(&"anonymous")));
                    }
                }
                // The slice: zeroizing the `Vec` would also empty it.
                buf[..].zeroize();
            }
        }
        hits
    }

    /// Runs `f` deeper in the stack, so that the scan afterwards does not overwrite its old frames.
    #[inline(never)]
    fn deep<T>(f: impl FnOnce() -> T) -> T {
        let pad = std::hint::black_box([0u8; 65536]);
        let r = f();
        std::hint::black_box(&pad);
        r
    }

    #[test]
    fn audit_p2_5_p2p_key_erased_after_each_use() {
        let tmp = crate::test_tmp();
        let path = tmp.path().join("p2p");
        key_file(&path);
        let service = SecretKey::from_slice(&[7u8; 32]).unwrap();
        let check = |what: &str, secrets: usize| {
            let seen = erased::take();
            for (kind, ok) in &seen {
                assert!(*ok, "{what}: the {kind} is not erased");
            }
            let n = |k: &str| seen.iter().filter(|(x, _)| *x == k).count();
            assert_eq!((n("file"), n("buffer")), (1, 1), "{what}: the key is read once and dropped");
            assert!(n("secret") >= secrets, "{what}: {seen:?}");
        };
        erased::take();
        let k = ConfiguredP2pKey::load(path.to_str().unwrap());
        check("start", 2);
        let ConfiguredP2pKey::Known { peer_id, .. } = &k else { panic!("not loaded") };
        let proof = k.sign_identity_proof(Some(peer_id), &service, "0x02aa", "testnet", 1).unwrap();
        assert_eq!(proof["peer_id"], json_str(peer_id));
        check("proof", 3);
        // Between two proofs only the path and the peer ID are kept: without the file nothing is signed.
        fs::remove_file(&path).unwrap();
        assert!(k.sign_identity_proof(Some(peer_id), &service, "0x02aa", "testnet", 1).is_err());
    }

    fn json_str(s: &str) -> serde_json::Value {
        serde_json::Value::String(s.to_string())
    }

    /// Also run in the release profile, because the compiler decides which copies it makes (`named.mjs`).
    #[test]
    fn audit_p2_5_no_p2p_key_copy_in_memory() {
        let tmp = crate::test_tmp();
        let path = tmp.path().join("p2p");
        let masked = key_file(&path);
        let file = path.to_str().unwrap();
        let service = SecretKey::from_slice(&[7u8; 32]).unwrap();
        assert_eq!(find(&masked), Vec::<String>::new(), "before the key file is read");
        let k = deep(|| ConfiguredP2pKey::load(file));
        assert_eq!(find(&masked), Vec::<String>::new(), "after the read at start");
        let ConfiguredP2pKey::Known { peer_id, .. } = &k else { panic!("not loaded") };
        deep(|| k.sign_identity_proof(Some(peer_id), &service, "0x02aa", "testnet", 1)).unwrap();
        assert_eq!(find(&masked), Vec::<String>::new(), "after a proof");
        // Control: the scan finds a key that is in memory.
        let live = load_p2p_key_file(&path).unwrap();
        assert!(!find(&masked).is_empty(), "the scan does not work");
        drop(std::hint::black_box(live));
    }
}

#[cfg(test)]
#[path = "../../acceptance/aiworker-node-identity-runner/node_identity_tests.rs"]
mod aiworker_node_identity_tests;

#[cfg(test)]
#[path = "../../acceptance/aiworker-csr-runner-id/runner_id_tests.rs"]
mod aiworker_runner_id_tests;

#[cfg(test)]
#[path = "../../acceptance/aiworker-csr-07-security/identity_tests.rs"]
mod aiworker_07_identity_tests;
