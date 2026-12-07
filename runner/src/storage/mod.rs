//! Encrypted per-service key/value storage.
//!
//! Format version 2. Layout: `<root>/<code_hash hex>/<HMAC-SHA256(service key, "csr-storage-name-v2"
//! ‖ key) hex>.e`, where the service key is `HMAC-SHA256(storage key, "csr-storage-service-v2" ‖
//! code_hash hex)`. Each file holds `nonce (12) ‖ ChaCha20-Poly1305(secret flag (1) ‖ key length
//! u16 LE ‖ key ‖ value)` sealed with the service key and `"v2:" ‖ code_hash hex ‖ ":" ‖ file name`
//! as associated data, so an entry cannot be moved to another service. File names are keyed
//! hashes, so they reveal nothing about keys. `migrate_v1` converts version 1 data.
//! Quotas count each file as its size rounded up to 4 KiB, and the number of entries (`disk.rs`). Every
//! change holds the service's lock from the first read to the last write; `get` needs no lock, because files
//! are only replaced as a whole.

mod disk;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hmac::{Hmac, Mac};
use rand::RngCore;
use disk::{dir_name, service_dirs, Limits, Lock, Usage};
pub use disk::start;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub const MAX_KEY_BYTES: usize = 256;
pub const MAX_VALUE_BYTES: usize = 1024 * 1024;
const NONCE_LEN: usize = 12;
/// nonce + tag + secret flag + key length.
const FILE_OVERHEAD: u64 = (NONCE_LEN + 16 + 1 + 2) as u64;
const RULES_FILE: &str = "rules.bin";
/// The most `delete_on_consume` rules and consumed markers of one service together.
pub const MAX_RULES_PER_SERVICE: usize = 256;

#[derive(Debug, PartialEq, Eq)]
pub enum Put {
    Ok,
    QuotaExceeded,
    TooLarge,
    InvalidArgument,
    /// A rule for this key was applied before the key existed.
    Consumed,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
struct Rule {
    outpoint: String,
    key: String,
}

/// The content of `rules.bin`. Each applied rule becomes at most one marker, so a marker always fits.
#[derive(Clone, Default, PartialEq, Debug, Serialize)]
struct Rules {
    rules: Vec<Rule>,
    /// Keys (hex) that had no entry when one of their rules was applied. They cannot be written any more.
    consumed: std::collections::BTreeSet<String>,
}

impl Rules {
    fn parse(plain: &[u8]) -> Result<Rules, String> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Stored {
            /// Without markers, as in all versions up to 0.7.0.
            List(Vec<Rule>),
            Full { rules: Vec<Rule>, consumed: std::collections::BTreeSet<String> },
        }
        let bad = |_| "corrupt rules".to_string();
        let r = match serde_json::from_slice(plain).map_err(bad)? {
            Stored::List(rules) => Rules { rules, ..Rules::default() },
            Stored::Full { rules, consumed } => Rules { rules, consumed },
        };
        for rule in &r.rules {
            rule.outpoint()?;
            hex::decode(&rule.key).map_err(|_| "corrupt rule")?;
        }
        Ok(r)
    }

    fn to_bytes(&self) -> Result<Vec<u8>, String> {
        if self.consumed.is_empty() {
            serde_json::to_vec(&self.rules)
        } else {
            serde_json::to_vec(self)
        }
        .map_err(|e| e.to_string())
    }

    /// Drops the rules of a key (hex); true if there were any.
    fn drop_key(&mut self, key: &str) -> bool {
        let before = self.rules.len();
        self.rules.retain(|r| r.key != key);
        self.rules.len() != before
    }
}

impl Rule {
    fn outpoint(&self) -> Result<[u8; 36], String> {
        let bytes = hex::decode(&self.outpoint).ok().and_then(|b| b.try_into().ok());
        bytes.ok_or_else(|| "corrupt rule".to_string())
    }
}

/// A file as a run first found it, and what the run left there last (hash; `None` = removed).
struct Change {
    name: String,
    before: Option<Vec<u8>>,
    last: Option<[u8; 32]>,
}

/// The changes of one run, so that a run that does not end well leaves nothing behind.
type Journal = std::sync::Arc<std::sync::Mutex<Vec<Change>>>;

#[derive(Clone)]
pub struct Store {
    root: PathBuf,
    code_hash: String,
    key: [u8; 32],
    per_service_quota: u64,
    total_quota: u64,
    journal: Option<Journal>,
}

fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(key.into())
}

fn seal(key: &[u8; 32], aad: &str, plain: &[u8]) -> Result<Vec<u8>, String> {
    let mut nonce = [0u8; NONCE_LEN];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ct = cipher(key)
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "encryption failed".to_string())?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

fn open(key: &[u8; 32], aad: &str, data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < NONCE_LEN + 16 {
        return Err("storage entry too short".into());
    }
    cipher(key)
        .decrypt(
            Nonce::from_slice(&data[..NONCE_LEN]),
            Payload {
                msg: &data[NONCE_LEN..],
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| "storage entry failed authentication".to_string())
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

fn service_key(key: &[u8; 32], code_hash: &str) -> [u8; 32] {
    hmac(key, &[b"csr-storage-service-v2", code_hash.as_bytes()])
}

fn name_v2(skey: &[u8; 32], key: &[u8]) -> String {
    format!(
        "{}.e",
        hex::encode(hmac(skey, &[b"csr-storage-name-v2", key]))
    )
}

fn name_v1(key: &[u8; 32], k: &[u8]) -> String {
    format!(
        "{}.e",
        hex::encode(hmac(key, &[b"csr-storage-name-v1", k]))
    )
}

fn aad_v2(code_hash: &str, name: &str) -> String {
    format!("v2:{code_hash}:{name}")
}

/// The space a service uses, as the quotas count it (0 when it has no data).
pub fn service_usage(root: &Path, code_hash_hex: &str) -> u64 {
    disk::usage(&root.join(code_hash_hex)).bytes
}

/// Why the rules of a service cannot be read. Its jobs are not run until the operator has decided: restore
/// `rules.bin` from a backup, or move it away and accept that its rules are lost. CSR never replaces it.
pub fn rules_error(root: &Path, code_hash_hex: &str, key: &[u8; 32]) -> Option<String> {
    Store::new(root, code_hash_hex, *key, 0, 0).load_rules().err()
}

impl Store {
    pub fn new(
        root: &Path,
        code_hash_hex: &str,
        key: [u8; 32],
        per_service_quota_mb: u64,
        total_quota_mb: u64,
    ) -> Store {
        Store {
            root: root.to_path_buf(),
            code_hash: code_hash_hex.to_string(),
            key,
            per_service_quota: per_service_quota_mb.saturating_mul(1024 * 1024),
            total_quota: total_quota_mb.saturating_mul(1024 * 1024),
            journal: None,
        }
    }

    /// The same store, with a journal of its changes (shared by its clones): `rollback` on one of them undoes
    /// them. Storage changes of a run are kept only if the run ends with status `ok`.
    pub fn journaled(mut self) -> Store {
        self.journal = Some(Journal::default());
        self
    }

    /// Undoes the journaled changes, except for files that something else changed after the run (a rule
    /// applied for a spent cell is not undone). Errors are returned after all files were tried.
    pub fn rollback(&self) -> Result<(), String> {
        let Some(journal) = &self.journal else { return Ok(()) };
        let changes = std::mem::take(&mut *journal.lock().unwrap_or_else(|e| e.into_inner()));
        if changes.is_empty() {
            return Ok(());
        }
        let s = self.lock()?;
        let mut failed = None;
        for c in changes.into_iter().rev() {
            let now = fs::read(self.dir().join(&c.name)).ok().map(|d| ckb_hash::blake2b_256(d));
            if now != c.last {
                continue;
            }
            let done = match &c.before {
                Some(d) => s.write_raw(&c.name, d).map(|_| ()),
                None => s.remove_raw(&c.name).map(|_| ()),
            };
            if let Err(e) = done {
                failed = Some(e);
            }
        }
        failed.map_or(Ok(()), Err)
    }

    fn dir(&self) -> PathBuf {
        self.root.join(&self.code_hash)
    }

    fn skey(&self) -> [u8; 32] {
        service_key(&self.key, &self.code_hash)
    }

    fn file_name(&self, key: &[u8]) -> String {
        name_v2(&self.skey(), key)
    }

    fn read_entry(&self, key: &[u8]) -> Result<Option<(bool, Vec<u8>)>, String> {
        let name = self.file_name(key);
        let data = match fs::read(self.dir().join(&name)) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("cannot read storage entry: {e}")),
        };
        let p = open(&self.skey(), &aad_v2(&self.code_hash, &name), &data)?;
        if p.len() < 3 {
            return Err("corrupt storage entry".into());
        }
        let klen = u16::from_le_bytes([p[1], p[2]]) as usize;
        if p.len() < 3 + klen {
            return Err("corrupt storage entry".into());
        }
        Ok(Some((p[0] != 0, p[3 + klen..].to_vec())))
    }

    /// Length of the stored value, from the file's metadata only (nothing is read or decrypted); 0 if missing.
    pub fn value_len(&self, key: &[u8]) -> u64 {
        let overhead = FILE_OVERHEAD.saturating_add(key.len() as u64);
        fs::metadata(self.dir().join(self.file_name(key)))
            .map(|m| m.len().saturating_sub(overhead))
            .unwrap_or(0)
    }

    /// Size of the service's rules file, from its metadata only; 0 if missing.
    pub fn rules_len(&self) -> u64 {
        fs::metadata(self.dir().join(RULES_FILE))
            .map(|m| m.len())
            .unwrap_or(0)
    }

    pub fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, String> {
        Ok(self.read_entry(key)?.map(|(_, v)| v))
    }

    pub fn put(&self, key: &[u8], value: &[u8]) -> Result<Put, String> {
        if key.is_empty() {
            return Ok(Put::InvalidArgument);
        }
        if key.len() > MAX_KEY_BYTES || value.len() > MAX_VALUE_BYTES {
            return Ok(Put::TooLarge);
        }
        let s = self.lock()?;
        if self.load_rules()?.consumed.contains(&hex::encode(key)) {
            return Ok(Put::Consumed);
        }
        let secret = self.read_entry(key)?.is_some_and(|(s, _)| s);
        s.write_entry(key, secret, value, Some(self.limits()))
    }

    /// Deletes the entry, its rules and its consumed marker. True if there was an entry.
    pub fn delete(&self, key: &[u8]) -> Result<bool, String> {
        let Some(s) = self.lock_existing()? else {
            return Ok(false);
        };
        let mut rules = self.load_rules()?;
        let found = s.remove(&self.file_name(key))?;
        let hk = hex::encode(key);
        let dropped = rules.drop_key(&hk);
        if rules.consumed.remove(&hk) || dropped {
            s.save_rules(&rules, None)?;
        }
        Ok(found)
    }

    pub fn mark_secret(&self, key: &[u8]) -> Result<bool, String> {
        let Some(s) = self.lock_existing()? else {
            return Ok(false);
        };
        match self.read_entry(key)? {
            Some((_, v)) => {
                s.write_entry(key, true, &v, None)?;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Registers a rule: the entry for `key` is deleted when `outpoint` (36 bytes) is consumed.
    /// At most `MAX_RULES_PER_SERVICE` rules and markers per service; `rules.bin` counts in the quotas.
    pub fn delete_on_consume(&self, key: &[u8], outpoint: &[u8; 36]) -> Result<Put, String> {
        let s = self.lock()?;
        let mut rules = self.load_rules()?;
        let rule = Rule {
            outpoint: hex::encode(outpoint),
            key: hex::encode(key),
        };
        if rules.rules.contains(&rule) {
            return Ok(Put::Ok);
        }
        if rules.rules.len().saturating_add(rules.consumed.len()) >= MAX_RULES_PER_SERVICE {
            return Ok(Put::QuotaExceeded);
        }
        rules.rules.push(rule);
        s.save_rules(&rules, Some(self.limits()))
    }

    fn limits(&self) -> Limits {
        Limits {
            service_bytes: self.per_service_quota,
            total_bytes: self.total_quota,
        }
    }

    fn load_rules(&self) -> Result<Rules, String> {
        match fs::read(self.dir().join(RULES_FILE)) {
            Ok(d) => Rules::parse(&open(&self.skey(), &rules_aad(&self.code_hash), &d)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Rules::default()),
            Err(e) => Err(format!("cannot read rules: {e}")),
        }
    }

    /// Locks the service, creating its folder if needed.
    fn lock(&self) -> Result<Locked<'_>, String> {
        disk::create_dir(&self.dir())?;
        Ok(Locked { store: self, _lock: Lock::service(&self.dir())? })
    }

    /// As `lock`, but `None` if the service has no folder (and so no data).
    fn lock_existing(&self) -> Result<Option<Locked<'_>>, String> {
        if !self.dir().is_dir() {
            return Ok(None);
        }
        self.lock().map(Some)
    }
}

/// A service whose lock is held. All changes of its files go through this; nothing here takes that lock.
struct Locked<'a> {
    store: &'a Store,
    _lock: Lock,
}

impl Locked<'_> {
    /// Writes a file. More space is reserved first, within the limits if given.
    fn write(&self, name: &str, data: &[u8], limits: Option<Limits>) -> Result<Put, String> {
        let before = self.before(name);
        let put = self.write_raw_limited(name, data, limits)?;
        if put == Put::Ok {
            self.record(name, before, Some(ckb_hash::blake2b_256(data)));
        }
        Ok(put)
    }

    /// The file as it is now, if a journal is kept and the file is not in it yet.
    fn before(&self, name: &str) -> Option<Option<Vec<u8>>> {
        let journal = self.store.journal.as_ref()?;
        if journal.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|c| c.name == name) {
            return None;
        }
        Some(fs::read(self.store.dir().join(name)).ok())
    }

    fn record(&self, name: &str, before: Option<Option<Vec<u8>>>, last: Option<[u8; 32]>) {
        let Some(journal) = &self.store.journal else { return };
        let mut j = journal.lock().unwrap_or_else(|e| e.into_inner());
        match (j.iter_mut().find(|c| c.name == name), before) {
            (Some(c), _) => c.last = last,
            (None, Some(before)) => j.push(Change { name: name.to_string(), before, last }),
            (None, None) => {}
        }
    }

    /// Puts a file back as it was; not journaled.
    fn write_raw(&self, name: &str, data: &[u8]) -> Result<Put, String> {
        self.write_raw_limited(name, data, None)
    }

    fn remove_raw(&self, name: &str) -> Result<bool, String> {
        self.remove_unjournaled(name)
    }

    fn write_raw_limited(&self, name: &str, data: &[u8], limits: Option<Limits>) -> Result<Put, String> {
        let dir = self.store.dir();
        let path = dir.join(name);
        let old = disk::file_cost(&path);
        let (was, now) = (old.unwrap_or(0), disk::cost(data.len() as u64));
        let more = Usage {
            bytes: now.saturating_sub(was),
            entries: u64::from(old.is_none() && name.ends_with(".e")),
        };
        if more != Usage::default() && !disk::reserve(&dir, more, limits)? {
            return Ok(Put::QuotaExceeded);
        }
        if let Err(e) = disk::write_atomic(&path, data) {
            disk::recount(&dir);
            return Err(e);
        }
        if was > now {
            disk::release(&dir, Usage { bytes: was.saturating_sub(now), entries: 0 });
        }
        Ok(Put::Ok)
    }

    /// Deletes a file; false if there is none.
    fn remove(&self, name: &str) -> Result<bool, String> {
        let before = self.before(name);
        let removed = self.remove_unjournaled(name)?;
        if removed {
            self.record(name, before, None);
        }
        Ok(removed)
    }

    fn remove_unjournaled(&self, name: &str) -> Result<bool, String> {
        let dir = self.store.dir();
        let path = dir.join(name);
        let bytes = disk::file_cost(&path).unwrap_or(0);
        let removed = disk::remove(&path);
        match removed {
            Ok(true) => {
                disk::release(&dir, Usage { bytes, entries: u64::from(name.ends_with(".e")) });
            }
            Ok(false) => {}
            Err(_) => disk::recount(&dir),
        }
        removed
    }

    fn write_entry(
        &self,
        key: &[u8],
        secret: bool,
        value: &[u8],
        limits: Option<Limits>,
    ) -> Result<Put, String> {
        let name = self.store.file_name(key);
        let mut p = Vec::with_capacity(3 + key.len() + value.len());
        p.push(u8::from(secret));
        p.extend_from_slice(&(key.len() as u16).to_le_bytes());
        p.extend_from_slice(key);
        p.extend_from_slice(value);
        let aad = aad_v2(&self.store.code_hash, &name);
        self.write(&name, &seal(&self.store.skey(), &aad, &p)?, limits)
    }

    fn save_rules(&self, rules: &Rules, limits: Option<Limits>) -> Result<Put, String> {
        if *rules == Rules::default() {
            return self.remove(RULES_FILE).map(|_| Put::Ok);
        }
        let aad = rules_aad(&self.store.code_hash);
        self.write(RULES_FILE, &seal(&self.store.skey(), &aad, &rules.to_bytes()?)?, limits)
    }

    /// Applies the rules for a consumed out point: deletes their entries. A key without an entry gets a
    /// marker, so that it cannot be written later. `deleted` counts the deleted entries. If a step fails,
    /// its rule is kept and the others are still applied.
    /// `mark` = false: a key without an entry gets no marker (used for a cell that can never exist, where no
    /// later write needs to be refused, and the rule must not leave anything in the shared slots).
    fn apply(&self, outpoint: &[u8; 36], deleted: &mut usize, mark: bool) -> Result<(), String> {
        let mut rules = self.store.load_rules()?;
        let op_hex = hex::encode(outpoint);
        let keys: std::collections::BTreeSet<String> =
            rules.rules.iter().filter(|r| r.outpoint == op_hex).map(|r| r.key.clone()).collect();
        if keys.is_empty() {
            return Ok(());
        }
        let mut failed = None;
        for hk in keys {
            let key = hex::decode(&hk).map_err(|_| "corrupt rule")?;
            match self.remove(&self.store.file_name(&key)) {
                Ok(true) => *deleted += 1,
                Ok(false) => {
                    if mark {
                        rules.consumed.insert(hk.clone());
                    }
                }
                Err(e) => {
                    failed = Some(e);
                    continue;
                }
            }
            rules.drop_key(&hk);
        }
        self.save_rules(&rules, None)?;
        failed.map_or(Ok(()), Err)
    }
}

fn rules_aad(code_hash: &str) -> String {
    aad_v2(code_hash, RULES_FILE)
}

/// Migrates version 1 storage (one key for all services, no service binding) to version 2.
/// Returns the number of migrated entries; version 2 files are left alone.
pub fn migrate_v1(root: &Path, key: &[u8; 32]) -> Result<usize, String> {
    let mut n = 0;
    for dir in service_dirs(root) {
        let store = Store::new(root, &dir_name(&dir), *key, 0, 0);
        let locked = store.lock()?;
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        files.sort();
        for path in files {
            let name = dir_name(&path);
            let is_rules = name == RULES_FILE;
            if !is_rules && !name.ends_with(".e") {
                continue;
            }
            let data = fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            let aad = if is_rules { RULES_FILE } else { name.as_str() };
            let Ok(plain) = open(key, aad, &data) else {
                continue; // already version 2 (or foreign)
            };
            if is_rules {
                let sealed = seal(&store.skey(), &rules_aad(&store.code_hash), &plain)?;
                locked.write(RULES_FILE, &sealed, None)?;
                continue;
            }
            if plain.len() < 3 {
                return Err(format!("corrupt storage entry {}", path.display()));
            }
            let klen = u16::from_le_bytes([plain[1], plain[2]]) as usize;
            if plain.len() < 3 + klen {
                return Err(format!("corrupt storage entry {}", path.display()));
            }
            let k = &plain[3..3 + klen];
            if name_v1(key, k) != name {
                continue;
            }
            locked.write_entry(k, plain[0] != 0, &plain[3 + klen..], None)?;
            locked.remove(&name)?;
            n += 1;
        }
    }
    Ok(n)
}

/// Applies the rules of every service for a consumed out point. Returns the number of deleted entries, and
/// the errors by service: a failing service does not stop the others, and its rules are kept. Deletions are
/// logged (time, service, out point) without content.
pub fn apply_outpoint(
    root: &Path,
    key: &[u8; 32],
    outpoint: &[u8; 36],
    log: &mut dyn Write,
) -> (usize, Vec<String>) {
    apply_outpoint_as(root, key, outpoint, log, true)
}

/// As `apply_outpoint` for a cell that can never exist (its creating transaction has no such output): the
/// rules are removed and their entries deleted, but no marker is left, so nothing keeps a shared slot.
pub fn apply_unspendable(
    root: &Path,
    key: &[u8; 32],
    outpoint: &[u8; 36],
    log: &mut dyn Write,
) -> (usize, Vec<String>) {
    apply_outpoint_as(root, key, outpoint, log, false)
}

fn apply_outpoint_as(
    root: &Path,
    key: &[u8; 32],
    outpoint: &[u8; 36],
    log: &mut dyn Write,
    mark: bool,
) -> (usize, Vec<String>) {
    let (mut all, mut errors) = (0, Vec::new());
    for dir in service_dirs(root) {
        let code_hash = dir_name(&dir);
        let store = Store::new(root, &code_hash, *key, 0, 0);
        let mut deleted = 0;
        let applied = store.lock().and_then(|s| s.apply(outpoint, &mut deleted, mark));
        for _ in 0..deleted {
            let now = crate::run::now();
            let op_hex = hex::encode(outpoint);
            let _ = writeln!(log, "{now} delete_on_consume service=0x{code_hash} outpoint=0x{op_hex}");
        }
        all += deleted;
        if let Err(e) = applied {
            errors.push(format!("service 0x{code_hash}: {e}"));
        }
    }
    (all, errors)
}

/// `apply_outpoint` for `csr storage simulate-consumed`: an error if any service failed, after all the
/// others were handled.
pub fn simulate_consumed(
    root: &Path,
    key: &[u8; 32],
    outpoint: &[u8; 36],
    log: &mut dyn Write,
) -> Result<usize, String> {
    match apply_outpoint(root, key, outpoint, log) {
        (n, errors) if errors.is_empty() => Ok(n),
        (n, errors) => Err(format!("{n} entries deleted, but: {}", errors.join("; "))),
    }
}

/// The out points of the rules by service (each list sorted, without duplicates; services without rules are
/// left out), or why a service's rules cannot be read.
pub fn rules_by_service(
    root: &Path,
    key: &[u8; 32],
) -> Vec<(String, Result<Vec<[u8; 36]>, String>)> {
    let mut out = Vec::new();
    for dir in service_dirs(root) {
        let service = dir_name(&dir);
        let rules = Store::new(root, &service, *key, 0, 0).load_rules().and_then(|r| {
            let ops: Result<std::collections::BTreeSet<_>, _> = r.rules.iter().map(Rule::outpoint).collect();
            Ok(ops?.into_iter().collect::<Vec<_>>())
        });
        if !rules.as_ref().is_ok_and(Vec::is_empty) {
            out.push((service, rules));
        }
    }
    out
}

/// Out points of all readable rules of all services, sorted ascending, without duplicates.
#[cfg(test)]
pub fn rule_outpoints(root: &Path, key: &[u8; 32]) -> Result<Vec<[u8; 36]>, String> {
    let all = rules_by_service(root, key).into_iter().filter_map(|(_, r)| r.ok()).flatten();
    Ok(all.collect::<std::collections::BTreeSet<_>>().into_iter().collect())
}

/// For every rule out point asks `is_live`; for `Ok(false)` applies the rules, for `Ok(true)` or `Err(_)`
/// keeps them. Returns the number of deleted entries. Tests use it; `consumed.rs` is the real watch.
#[cfg(test)]
pub fn apply_consumed(
    root: &Path,
    key: &[u8; 32],
    is_live: &mut dyn FnMut(&[u8; 36]) -> Result<bool, String>,
    log: &mut dyn Write,
) -> Result<usize, String> {
    let mut deleted = 0;
    for op in rule_outpoints(root, key)? {
        if let Ok(false) = is_live(&op) {
            deleted += apply_outpoint(root, key, &op, log).0;
        }
    }
    Ok(deleted)
}

#[cfg(test)]
#[path = "../../../acceptance/aiworker-csr-sandbox-storage/sandbox_storage_tests.rs"]
mod aiworker_sandbox_storage_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn store(root: &Path, per: u64) -> Store {
        Store::new(root, &"ab".repeat(32), [7; 32], per, 10)
    }

    #[test]
    fn put_get_delete_and_no_plaintext() {
        let tmp = crate::test_tmp();
        let s = store(tmp.path(), 1);
        assert_eq!(s.get(b"counter").unwrap(), None);
        assert_eq!(s.put(b"counter", b"secret-val").unwrap(), Put::Ok);
        assert_eq!(s.get(b"counter").unwrap().unwrap(), b"secret-val");
        for e in fs::read_dir(s.dir()).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            assert!(!name.contains("counter"));
            let data = fs::read(e.path()).unwrap();
            assert!(!data.windows(7).any(|w| w == b"counter"));
            assert!(!data.windows(10).any(|w| w == b"secret-val"));
        }
        assert!(s.delete(b"counter").unwrap());
        assert!(!s.delete(b"counter").unwrap());
    }

    #[test]
    fn scan_c20_rollback_restores_and_never_undoes_later_changes() {
        let tmp = crate::test_tmp();
        let s = store(tmp.path(), 1);
        s.put(b"old", b"before").unwrap();
        let run = s.clone().journaled();
        run.put(b"old", b"during").unwrap();
        run.put(b"new", b"x").unwrap();
        run.delete_on_consume(b"new", &[9; 36]).unwrap();
        run.rollback().unwrap();
        assert_eq!(s.get(b"old").unwrap().unwrap(), b"before");
        assert_eq!(s.get(b"new").unwrap(), None);
        assert_eq!(s.rules_len(), 0);
        // A rule applied for a spent cell after the run's write is not undone by the rollback.
        let run = s.clone().journaled();
        run.put(b"k", b"v").unwrap();
        run.delete_on_consume(b"k", &[8; 36]).unwrap();
        let mut log = Vec::new();
        apply_outpoint(tmp.path(), &[7; 32], &[8; 36], &mut log);
        run.rollback().unwrap();
        assert_eq!(s.get(b"k").unwrap(), None);
    }

    #[test]
    fn limits_and_quota() {
        let tmp = crate::test_tmp();
        let s = store(tmp.path(), 1);
        assert_eq!(s.put(&[1; 257], b"x").unwrap(), Put::TooLarge);
        assert_eq!(
            s.put(b"k", &vec![0; MAX_VALUE_BYTES + 1]).unwrap(),
            Put::TooLarge
        );
        assert_eq!(s.put(b"", b"x").unwrap(), Put::InvalidArgument);
        assert_eq!(s.put(b"a", &vec![0; 900_000]).unwrap(), Put::Ok);
        assert_eq!(s.put(b"b", &vec![0; 200_000]).unwrap(), Put::QuotaExceeded);
        // overwriting replaces the old size
        assert_eq!(s.put(b"a", &vec![0; 1000]).unwrap(), Put::Ok);
        assert_eq!(s.put(b"b", &vec![0; 200_000]).unwrap(), Put::Ok);
    }

    #[test]
    fn tampering_is_detected() {
        let tmp = crate::test_tmp();
        let s = store(tmp.path(), 1);
        s.put(b"k", b"v").unwrap();
        let f = s.dir().join(s.file_name(b"k"));
        let mut d = fs::read(&f).unwrap();
        *d.last_mut().unwrap() ^= 1;
        fs::write(&f, d).unwrap();
        assert!(s.get(b"k").is_err());
    }

    #[test]
    fn delete_on_consume_rules() {
        let tmp = crate::test_tmp();
        let s = store(tmp.path(), 1);
        s.put(b"secret", b"v").unwrap();
        assert_eq!(s.delete_on_consume(b"secret", &[9; 36]).unwrap(), Put::Ok);
        let mut log = Vec::new();
        assert_eq!(
            simulate_consumed(tmp.path(), &[7; 32], &[1; 36], &mut log).unwrap(),
            0
        );
        assert_eq!(
            simulate_consumed(tmp.path(), &[7; 32], &[9; 36], &mut log).unwrap(),
            1
        );
        assert_eq!(s.get(b"secret").unwrap(), None);
        let l = String::from_utf8(log).unwrap();
        assert!(l.contains("delete_on_consume") && !l.contains("secret"));
    }

    #[test]
    fn mark_secret_keeps_value() {
        let tmp = crate::test_tmp();
        let s = store(tmp.path(), 1);
        assert!(!s.mark_secret(b"k").unwrap());
        s.put(b"k", b"v").unwrap();
        assert!(s.mark_secret(b"k").unwrap());
        assert_eq!(s.get(b"k").unwrap().unwrap(), b"v");
        assert_eq!(s.put(b"k", b"w").unwrap(), Put::Ok);
        assert!(s.read_entry(b"k").unwrap().unwrap().0);
    }
}

#[cfg(test)]
#[path = "../../../acceptance/aiworker-fix-runner-delete-on-consume/consumed_watch_tests.rs"]
mod aiworker_consumed_watch_tests;

#[cfg(test)]
mod audit_storage_tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    const KEY: [u8; 32] = [7; 32];

    fn service(root: &Path, c: &str, per_mb: u64, total_mb: u64) -> Store {
        Store::new(root, &c.repeat(32), KEY, per_mb, total_mb)
    }

    /// `n` more entry files in the store's folder, copies of one real entry (written without sync).
    fn copies(s: &Store, n: u32) {
        s.put(&[0, 0, 0], b"").unwrap();
        let bytes = fs::read(s.dir().join(s.file_name(&[0, 0, 0]))).unwrap();
        for i in 0..n {
            fs::write(s.dir().join(format!("{i:064x}.e")), &bytes).unwrap();
        }
    }

    fn names(dir: &Path) -> Vec<String> {
        fs::read_dir(dir).unwrap().flatten().map(|e| dir_name(&e.path())).collect()
    }

    #[test]
    fn audit_p1_6_rule_kept_under_concurrent_watch() {
        for round in 0..300 {
            let tmp = crate::test_tmp();
            let root = tmp.path().to_path_buf();
            let s = service(&root, "aa", 1, 10);
            s.put(b"old", b"1").unwrap();
            s.put(b"new", b"SECRET").unwrap();
            s.delete_on_consume(b"old", &[1; 36]).unwrap();
            let barrier = Arc::new(Barrier::new(3));
            let (b2, r2) = (barrier.clone(), root.clone());
            let watch = std::thread::spawn(move || {
                b2.wait();
                apply_outpoint(&r2, &KEY, &[1; 36], &mut Vec::new())
            });
            // An entry that is marked or written again while it is deleted must not come back.
            let (b3, r3) = (barrier.clone(), root.clone());
            let mark = std::thread::spawn(move || {
                b3.wait();
                service(&r3, "aa", 1, 10).mark_secret(b"old")
            });
            barrier.wait();
            assert_eq!(s.delete_on_consume(b"new", &[2; 36]), Ok(Put::Ok));
            assert_eq!(watch.join().unwrap(), (1, vec![]));
            assert!(mark.join().unwrap().is_ok());
            assert_eq!(rule_outpoints(&root, &KEY), Ok(vec![[2; 36]]), "round {round}");
            assert_eq!(s.get(b"old"), Ok(None), "round {round}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn another_process_is_kept_out_by_the_lock_file() {
        use std::os::fd::AsRawFd;
        let tmp = crate::test_tmp();
        let s = service(tmp.path(), "aa", 1, 10);
        s.put(b"k", b"1").unwrap();
        // As another process would: an own descriptor, without the mutex.
        let f = fs::File::open(s.dir().join(disk::LOCK_FILE)).unwrap();
        assert_eq!(unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) }, 0);
        let root = tmp.path().to_path_buf();
        let (tx, rx) = std::sync::mpsc::channel();
        let t = std::thread::spawn(move || {
            tx.send(service(&root, "aa", 1, 10).put(b"k", b"2")).unwrap();
        });
        assert!(rx.recv_timeout(std::time::Duration::from_millis(300)).is_err());
        assert_eq!(s.get(b"k").unwrap().unwrap(), b"1");
        // Other services go on.
        assert_eq!(service(tmp.path(), "bb", 1, 10).put(b"k", b"1"), Ok(Put::Ok));
        drop(f);
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(10)), Ok(Ok(Put::Ok)));
        t.join().unwrap();
        assert_eq!(s.get(b"k").unwrap().unwrap(), b"2");
    }

    #[test]
    fn audit_p1_5_quota_counts_disk_cost_per_entry() {
        // 1 MiB has room for 256 entries of 4 KiB, however small they are.
        let tmp = crate::test_tmp();
        let a = service(tmp.path(), "aa", 1, 1024);
        for i in 0..256u32 {
            assert_eq!(a.put(&i.to_le_bytes(), b""), Ok(Put::Ok), "entry {i}");
        }
        assert_eq!(a.put(b"one-more", b""), Ok(Put::QuotaExceeded));
        assert_eq!(service_usage(tmp.path(), &a.code_hash), 1024 * 1024);
        assert_eq!(a.put(&0u32.to_le_bytes(), &[1; 4000]), Ok(Put::Ok), "same cost");
        assert_eq!(a.put(&0u32.to_le_bytes(), &[1; 4096]), Ok(Put::QuotaExceeded));
        assert_eq!(a.delete(&1u32.to_le_bytes()), Ok(true));
        assert_eq!(a.put(b"one-more", b""), Ok(Put::Ok));

        // A service with 50,000 tiny entries from an earlier version.
        let tmp = crate::test_tmp();
        let a = service(tmp.path(), "aa", 1, 1024);
        let b = service(tmp.path(), "bb", 1, 1024);
        b.put(b"k", b"v").unwrap();
        copies(&a, 49_999);
        assert_eq!(start(tmp.path()), Vec::<String>::new());
        assert_eq!(service_usage(tmp.path(), &a.code_hash), 50_000 * 4096);
        assert_eq!(a.put(b"one-more", b""), Ok(Put::QuotaExceeded));
        // Reading, deleting and replacing with the same size still work.
        assert_eq!(a.get(&[0, 0, 0]), Ok(Some(vec![])));
        assert_eq!(a.put(&[0, 0, 0], b"x"), Ok(Put::Ok));
        assert_eq!(a.delete(&[0, 0, 0]), Ok(true));
        assert_eq!(service_usage(tmp.path(), &a.code_hash), 49_999 * 4096);
        // A write reads the index, not the files: a file added without it is not counted until the start.
        fs::write(a.dir().join("added.e"), [0; 34]).unwrap();
        assert_eq!(b.put(b"k", b"w"), Ok(Put::Ok));
        assert_eq!(b.put(b"k2", b"w"), Ok(Put::Ok));
        assert_eq!(service_usage(tmp.path(), &a.code_hash), 49_999 * 4096);
        start(tmp.path());
        assert_eq!(service_usage(tmp.path(), &a.code_hash), 50_000 * 4096);
    }

    #[test]
    fn audit_p1_5_entry_count_limited() {
        let tmp = crate::test_tmp();
        let a = service(tmp.path(), "aa", 1024, 2048);
        copies(&a, disk::MAX_ENTRIES as u32 - 2);
        start(tmp.path());
        assert_eq!(a.put(b"last", b""), Ok(Put::Ok));
        assert_eq!(a.put(b"one-more", b""), Ok(Put::QuotaExceeded));
        // The size was not the reason. Existing entries may grow, rules are not entries, others can write.
        assert_eq!(a.put(b"last", &[1; 10_000]), Ok(Put::Ok));
        assert_eq!(a.delete_on_consume(b"last", &[1; 36]), Ok(Put::Ok));
        assert_eq!(service(tmp.path(), "bb", 1024, 2048).put(b"k", b"v"), Ok(Put::Ok));
        assert_eq!(a.delete(b"last"), Ok(true));
        assert_eq!(a.put(b"one-more", b""), Ok(Put::Ok));
        assert_eq!(a.put(b"two-more", b""), Ok(Put::QuotaExceeded));
    }

    #[test]
    fn audit_p1_7_unreadable_rules_affect_only_their_service() {
        let tmp = crate::test_tmp();
        let [a, b, c] = ["aa", "bb", "cc"].map(|s| service(tmp.path(), s, 1, 10));
        for s in [&a, &b, &c] {
            s.put(b"s", b"SECRET").unwrap();
            s.delete_on_consume(b"s", &[1; 36]).unwrap();
        }
        // In the middle: services before and after it must be handled.
        let rules = b.dir().join(RULES_FILE);
        fs::write(&rules, b"damaged").unwrap();
        assert_eq!(apply_consumed(tmp.path(), &KEY, &mut |_| Ok(false), &mut Vec::new()), Ok(2));
        assert_eq!([&a, &b, &c].map(|s| s.get(b"s").unwrap().is_some()), [false, true, false]);
        let (n, errors) = apply_outpoint(tmp.path(), &KEY, &[1; 36], &mut Vec::new());
        assert!(n == 0 && errors.len() == 1 && errors[0].contains(&b.code_hash), "{errors:?}");
        assert!(simulate_consumed(tmp.path(), &KEY, &[1; 36], &mut Vec::new()).is_err());
        assert!(rules_error(tmp.path(), &b.code_hash, &KEY).is_some());
        assert!(rules_error(tmp.path(), &a.code_hash, &KEY).is_none());

        // Nothing replaces the damaged file, and nothing is changed without its rules.
        assert!(b.delete_on_consume(b"t", &[2; 36]).is_err());
        assert!(b.put(b"t", b"1").is_err() && b.delete(b"s").is_err());
        start(tmp.path());
        migrate_v1(tmp.path(), &KEY).unwrap();
        assert_eq!(fs::read(&rules).unwrap(), b"damaged");
        assert_eq!(b.get(b"s").unwrap().unwrap(), b"SECRET");

        // The operator moves the file away: the service works again.
        fs::rename(&rules, tmp.path().join("rules.old")).unwrap();
        assert!(rules_error(tmp.path(), &b.code_hash, &KEY).is_none());
        assert_eq!(b.put(b"t", b"1"), Ok(Put::Ok));
    }

    #[test]
    fn audit_p1_8_put_after_consume_refused() {
        let tmp = crate::test_tmp();
        let s = service(tmp.path(), "aa", 1, 10);
        assert_eq!(s.delete_on_consume(b"later", &[1; 36]), Ok(Put::Ok));
        assert_eq!(apply_outpoint(tmp.path(), &KEY, &[1; 36], &mut Vec::new()), (0, vec![]));
        assert_eq!(rule_outpoints(tmp.path(), &KEY), Ok(vec![]));
        assert_eq!(s.put(b"later", b"SECRET"), Ok(Put::Consumed));
        assert_eq!(s.get(b"later"), Ok(None));
        // It stays so, also when a new rule is registered. Other keys and other services are not affected.
        start(tmp.path());
        assert_eq!(s.delete_on_consume(b"later", &[2; 36]), Ok(Put::Ok));
        assert_eq!(s.put(b"later", b"SECRET"), Ok(Put::Consumed));
        assert_eq!(s.put(b"other", b"1"), Ok(Put::Ok));
        assert_eq!(service(tmp.path(), "bb", 1, 10).put(b"later", b"1"), Ok(Put::Ok));
        // In the safe order the entry is deleted, without a marker.
        assert_eq!(s.delete_on_consume(b"other", &[3; 36]), Ok(Put::Ok));
        assert_eq!(apply_outpoint(tmp.path(), &KEY, &[3; 36], &mut Vec::new()).0, 1);
        assert_eq!(s.put(b"other", b"2"), Ok(Put::Ok));
        // Only the service itself can end it, by deleting the key.
        assert_eq!(s.delete(b"later"), Ok(false));
        assert_eq!(s.put(b"later", b"1"), Ok(Put::Ok));

        // Rules and markers have one common limit, so every rule can become a marker.
        let s = service(tmp.path(), "cc", 1, 10);
        for i in 0..MAX_RULES_PER_SERVICE as u32 {
            assert_eq!(s.delete_on_consume(&i.to_le_bytes(), &[4; 36]), Ok(Put::Ok));
        }
        assert_eq!(apply_outpoint(tmp.path(), &KEY, &[4; 36], &mut Vec::new()), (0, vec![]));
        assert_eq!(s.load_rules().unwrap().consumed.len(), MAX_RULES_PER_SERVICE);
        assert_eq!(s.delete_on_consume(b"new", &[5; 36]), Ok(Put::QuotaExceeded));
        assert_eq!(s.put(&9u32.to_le_bytes(), b"1"), Ok(Put::Consumed));
    }

    #[test]
    fn audit_p1_14_tmp_files_removed_at_start() {
        let tmp = crate::test_tmp();
        let s = service(tmp.path(), "aa", 1, 10);
        s.put(b"k", b"SECRET").unwrap();
        s.delete_on_consume(b"k", &[1; 36]).unwrap();
        let entry = s.file_name(b"k");
        let bytes = fs::read(s.dir().join(&entry)).unwrap();
        let mut before = names(&s.dir());
        before.sort();
        // What a crash leaves behind: with the name of earlier versions, and with a unique one.
        let old = entry.replace(".e", ".tmp");
        for name in [old.as_str(), "rules.tmp", &format!("{entry}.0123456789abcdef.tmp")] {
            fs::write(s.dir().join(name), &bytes).unwrap();
        }
        fs::write(tmp.path().join("index.json.0123456789abcdef.tmp"), b"{}").unwrap();
        // The start waits for the lock, because a file could belong to a write in another process.
        let lock = s.lock().unwrap();
        let root = tmp.path().to_path_buf();
        let t = std::thread::spawn(move || start(&root));
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(s.dir().join(&old).exists() && !t.is_finished());
        drop(lock);
        assert_eq!(t.join().unwrap(), Vec::<String>::new());
        let mut after = names(&s.dir());
        after.sort();
        assert_eq!(after, before);
        assert!(names(tmp.path()).iter().all(|n| !n.ends_with(".tmp")));
        assert_eq!(s.get(b"k").unwrap().unwrap(), b"SECRET");
        assert_eq!(service_usage(tmp.path(), &s.code_hash), 2 * 4096);
        // After the deletion no copy is left.
        assert_eq!(apply_outpoint(tmp.path(), &KEY, &[1; 36], &mut Vec::new()).0, 1);
        assert_eq!(names(&s.dir()), [disk::LOCK_FILE]);
    }

    #[test]
    fn audit_p1_15_total_quota_reserved() {
        // 16 services write 600 KiB at the same time. The total of 4 MiB has room for six.
        for _ in 0..5 {
            let tmp = crate::test_tmp();
            let barrier = Arc::new(Barrier::new(16));
            let threads: Vec<_> = (0..16u8)
                .map(|n| {
                    let (barrier, root) = (barrier.clone(), tmp.path().to_path_buf());
                    std::thread::spawn(move || {
                        let s = Store::new(&root, &format!("{n:02x}").repeat(32), KEY, 4, 4);
                        barrier.wait();
                        s.put(b"k", &vec![n; 600 * 1024]).unwrap()
                    })
                })
                .collect();
            let results: Vec<Put> = threads.into_iter().map(|t| t.join().unwrap()).collect();
            assert_eq!(results.iter().filter(|r| **r == Put::Ok).count(), 6, "{results:?}");
            let on_disk: u64 = service_dirs(tmp.path())
                .iter()
                .flat_map(|d| fs::read_dir(d).unwrap().flatten())
                .map(|e| e.metadata().unwrap().len().div_ceil(4096) * 4096)
                .sum();
            assert!(on_disk <= 4 * 1024 * 1024, "{on_disk}");
            let counted = || -> u64 {
                (0..16u8).map(|n| service_usage(tmp.path(), &format!("{n:02x}").repeat(32))).sum()
            };
            assert_eq!(counted(), on_disk);
            start(tmp.path());
            assert_eq!(counted(), on_disk);
        }
    }
}
