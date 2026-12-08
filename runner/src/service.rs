//! `csr service ...` commands.

use crate::config::Config;
use crate::identity::Identity;
use crate::runtime::host::HostState;
use crate::runtime::manifest::{FileRules, Manifest};
use crate::runtime::vtx::VirtualTx;
use crate::runtime::{self, Limits};
use crate::storage::{self, Store};
use serde_json::json;
use std::path::{Path, PathBuf};

pub struct RunLocalArgs<'a> {
    /// Use the real data root (real keys and storage) instead of a temporary one.
    pub use_real_data: bool,
    /// Folders besides the manifest folder that the manifest's files may come from.
    pub allow_dirs: &'a [PathBuf],
    pub manifest: &'a Path,
    pub payload: &'a str,
    pub max_cycles: Option<u64>,
    pub max_memory_mb: Option<u32>,
    pub max_wall_seconds: Option<u32>,
    pub block_info: Option<&'a str>,
}

/// Parses a `0x`-prefixed hex string.
pub fn parse_hex(s: &str, what: &str) -> Result<Vec<u8>, String> {
    let h = s
        .strip_prefix("0x")
        .ok_or_else(|| format!("{what} must start with 0x"))?;
    hex::decode(h).map_err(|_| format!("{what} is not valid hex"))
}

fn parse_u64(s: &str) -> Result<u64, String> {
    let r = match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16),
        None => s.parse(),
    };
    r.map_err(|_| format!("invalid number {s:?}"))
}

/// `TIP:EPOCH:MEDIAN_MS` (decimal or 0x hex).
pub fn parse_block_info(s: &str) -> Result<[u64; 3], String> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 3 {
        return Err("--block-info must be TIP:EPOCH:MEDIAN_MS".into());
    }
    Ok([
        parse_u64(parts[0])?,
        parse_u64(parts[1])?,
        parse_u64(parts[2])?,
    ])
}

/// `<data-root>/<network>/<storage.path>`.
pub fn storage_root(cfg: &Config, data_root: &Path) -> std::path::PathBuf {
    data_root.join(&cfg.network).join(&cfg.storage.path)
}

/// `storage::start` for commands. It takes the locks, so `csr run` can be running at the same time.
fn start_storage(root: &Path) {
    for e in storage::start(root) {
        eprintln!("storage: {e}");
    }
}

/// `csr storage simulate-consumed`: applies the `delete_on_consume` rules for an outpoint.
pub fn simulate_consumed(cfg: &Config, data_root: &Path, outpoint: &str) -> Result<usize, String> {
    simulate_consumed_as(cfg, data_root, outpoint, crate::safe_fs::running_as_root())
}

/// `simulate_consumed`; `as_root` = the process runs as root. Root refuses a data root that belongs to another
/// account (it would delete and write files below paths that account controls).
fn simulate_consumed_as(cfg: &Config, data_root: &Path, outpoint: &str, as_root: bool) -> Result<usize, String> {
    crate::safe_fs::refuse_foreign_as_root(&data_root.join(&cfg.network), as_root)?;
    let (hash, index) = outpoint
        .split_once(':')
        .ok_or("--outpoint must be 0x<64 hex>:<index>")?;
    let hash = parse_hex(hash, "outpoint hash")?;
    let index: u32 = index.parse().map_err(|_| "invalid outpoint index")?;
    if hash.len() != 32 {
        return Err("outpoint hash must be 32 bytes".into());
    }
    let mut op = hash;
    op.extend_from_slice(&index.to_le_bytes());
    let op: [u8; 36] = op.try_into().expect("36 bytes");
    let net_dir = data_root.join(&cfg.network);
    let identity = Identity::load_or_create(&net_dir)?;
    let root = storage_root(cfg, data_root);
    std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;
    start_storage(&root);
    let mut log = crate::safe_fs::open_append_nofollow(&root.join("deletions.log"), 0o600)
        .map_err(|e| format!("cannot open deletion log: {e}"))?;
    storage::simulate_consumed(&root, &identity.storage_key, &op, &mut log)
}

/// A fresh data root in the temporary folder (mode 0700); removed when dropped.
struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Result<TempRoot, String> {
        use rand::RngCore;
        let mut r = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut r);
        let dir = std::env::temp_dir().join(format!("csr-run-local-{}", hex::encode(r)));
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(&dir)
            .map_err(|e| format!("cannot create a temporary data root {}: {e}", dir.display()))?;
        Ok(TempRoot(dir))
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Runs a service once in the sandbox and returns the JSON object to print.
/// Without `use_real_data` the run has its own temporary data root with new keys and storage.
pub fn run_local(
    cfg: &Config,
    data_root: &Path,
    a: &RunLocalArgs,
) -> Result<serde_json::Value, String> {
    if cfg.network == "mainnet" && !crate::network::mainnet_runtime_unlocked() {
        return Err(format!(
            "run-local is not available on mainnet while the service runtime is locked. {}",
            crate::network::MAINNET_LOCKED_MSG
        ));
    }
    let payload = parse_hex(a.payload, "--payload")?;
    let block_info = match a.block_info {
        Some(b) => parse_block_info(b)?,
        None => [0; 3],
    };
    let temp = if a.use_real_data {
        eprintln!(
            "warning: --use-real-data: this run uses the real keys and storage of {}; only run manifests you trust",
            data_root.display()
        );
        None
    } else {
        Some(TempRoot::new()?)
    };
    let root = temp.as_ref().map(|t| t.0.as_path()).unwrap_or(data_root);
    // The data root and the node's P2P key are never readable through a manifest.
    let refused = [
        data_root.to_path_buf(),
        root.to_path_buf(),
        PathBuf::from(cfg.node.p2p_key_file.trim()),
    ];
    let rules = FileRules::new(a.manifest, a.allow_dirs, &refused)?;
    let service = Manifest::load(a.manifest)?.read_files_checked(&rules)?;
    let limits = Limits {
        max_cycles: a.max_cycles.unwrap_or(cfg.limits.max_cycles_per_job),
        max_memory_mb: a.max_memory_mb.unwrap_or(cfg.limits.max_vm_memory_mb),
        max_wall_seconds: a
            .max_wall_seconds
            .unwrap_or(cfg.limits.max_job_wall_seconds),
    };
    let net_dir = root.join(&cfg.network);
    let identity = Identity::load_or_create(&net_dir)?;

    // The storage and the signature belong to the code that runs.
    let service_id = service.service_id;
    let vtx = VirtualTx::new(
        service.elf.clone(),
        service.data_cells,
        service.manifest.args,
        payload,
    );
    start_storage(&storage_root(cfg, root));
    let store = Store::new(
        &storage_root(cfg, root),
        &hex::encode(service_id),
        identity.storage_key,
        cfg.storage.per_service_quota_mb,
        cfg.storage.total_quota_mb,
    )
    .journaled();
    let undo = store.clone();
    let state = HostState::new(vtx, block_info)
        .with_store(store)
        .with_signer(identity.service_key, service_id);
    let ran = runtime::run(&service.elf, state, limits);
    // Storage changes stay only if the run ends with status `ok`.
    if !ran.as_ref().is_ok_and(|(o, _)| o.status == runtime::Status::Ok) {
        undo.rollback()?;
    }
    let (out, _) = ran?;
    if let Some(e) = &out.error {
        eprintln!("vm: {e}");
    }
    Ok(json!({
        "status": out.status.as_str(),
        "exit_code": out.exit_code,
        "cycles": out.cycles,
        "result_hex": format!("0x{}", hex::encode(&out.result)),
        "code_hash": format!("0x{}", hex::encode(service.code_hash)),
        "service_id": format!("0x{}", hex::encode(service_id)),
        "debug": out.debug,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn scan_c61_deletion_log_link_is_not_followed() {
        let d = crate::test_tmp();
        let cfg = Config::default();
        let root = storage_root(&cfg, d.path());
        std::fs::create_dir_all(&root).unwrap();
        let target = d.path().join("created-through-log");
        std::os::unix::fs::symlink(&target, root.join("deletions.log")).unwrap();
        let op = format!("0x{}:0", "00".repeat(32));
        let _ = simulate_consumed(&cfg, d.path(), &op);
        assert!(!target.exists(), "the deletion log link was followed");
    }

    #[cfg(unix)]
    #[test]
    fn scan_c61_root_refuses_a_foreign_data_root() {
        let d = crate::test_tmp();
        let cfg = Config::default();
        let net = d.path().join(&cfg.network);
        std::fs::create_dir_all(&net).unwrap();
        let victim = d.path().join("victimdir");
        std::fs::create_dir(&victim).unwrap();
        std::os::unix::fs::symlink(&victim, net.join(&cfg.storage.path)).unwrap();
        let op = format!("0x{}:0", "00".repeat(32));
        // As root (injected) on a data root that belongs to another user (this test user): nothing is done.
        let e = simulate_consumed_as(&cfg, d.path(), &op, true).unwrap_err();
        assert!(e.contains("another account"), "{e}");
        assert_eq!(std::fs::read_dir(&victim).unwrap().count(), 0);
        assert!(!net.join("keys").exists(), "no key was created");
    }

    #[test]
    fn block_info_parsing() {
        assert_eq!(parse_block_info("10:0x20:30").unwrap(), [10, 32, 30]);
        assert!(parse_block_info("1:2").is_err());
        assert!(parse_block_info("a:b:c").is_err());
    }

    #[test]
    fn hex_parsing() {
        assert_eq!(parse_hex("0x0102", "p").unwrap(), vec![1, 2]);
        assert!(parse_hex("0102", "p").is_err());
        assert!(parse_hex("0xzz", "p").is_err());
    }

    fn manifest_in(dir: &Path, name: &str, body: &str) -> PathBuf {
        let m = dir.join(name);
        std::fs::write(&m, format!("name = \"x\"\nlanguage = \"rust\"\n{body}")).unwrap();
        m
    }

    fn args<'a>(m: &'a Path, allow: &'a [PathBuf], real: bool) -> RunLocalArgs<'a> {
        RunLocalArgs {
            use_real_data: real,
            allow_dirs: allow,
            manifest: m,
            payload: "0x",
            max_cycles: Some(1000),
            max_memory_mb: None,
            max_wall_seconds: Some(5),
            block_info: None,
        }
    }

    #[test]
    fn audit_p1_4_run_local_uses_temporary_data_root() {
        let tmp = crate::test_tmp();
        let root = tmp.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(tmp.path().join("prog.bin"), b"not an elf").unwrap();
        let m = manifest_in(tmp.path(), "m.toml", "elf = \"prog.bin\"\n");
        let cfg = Config::default();
        let out = run_local(&cfg, &root, &args(&m, &[], false)).unwrap();
        assert_eq!(out["status"], "invalid_elf");
        // The real data root got no keys and no storage.
        assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
        // With the explicit option the real root is used.
        run_local(&cfg, &root, &args(&m, &[], true)).unwrap();
        assert!(root.join(&cfg.network).join("keys").join("service.key").exists());
    }

    #[test]
    fn audit_p1_4_manifest_paths_restricted() {
        let tmp = crate::test_tmp();
        let root = tmp.path().join("root");
        let dir = tmp.path().join("m");
        let other = tmp.path().join("other");
        for d in [&dir, &other] {
            std::fs::create_dir_all(d).unwrap();
        }
        let cfg = Config::default();
        // Real keys exist in the data root.
        let m0 = manifest_in(&dir, "prog.toml", "elf = \"prog.bin\"\n");
        std::fs::write(dir.join("prog.bin"), b"x").unwrap();
        run_local(&cfg, &root, &args(&m0, &[], true)).unwrap();
        let key = root.join(&cfg.network).join("keys").join("service.key");
        assert!(key.exists());

        // Paths go into the manifest as TOML literal strings. Relative paths reach outside the manifest folder the
        // same way on every platform; an absolute path is a drive path on Windows, refused there by the text rule.
        let cells = |p: &str| format!("elf = \"prog.bin\"\ndata_cells = [{}]\n", crate::toml_str(p));
        let rel_key = format!("../root/{}/keys/service.key", cfg.network);

        // service.key as a data cell is refused, with a relative and an absolute path and through a link.
        for (name, p) in [("steal.toml", rel_key.clone()), ("steal-abs.toml", key.display().to_string())] {
            let m = manifest_in(&dir, name, &cells(&p));
            let e = run_local(&cfg, &root, &args(&m, &[], false)).unwrap_err();
            assert!(e.contains("not allowed") || e.contains("outside"), "{p}: {e}");
            let e = run_local(&cfg, &root, &args(&m, &[tmp.path().to_path_buf()], true)).unwrap_err();
            assert!(e.contains("not allowed"), "{p}: {e}");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&key, dir.join("k.bin")).unwrap();
            let m = manifest_in(&dir, "link.toml", &cells("k.bin"));
            let e = run_local(&cfg, &root, &args(&m, &[], false)).unwrap_err();
            assert!(e.contains("outside") || e.contains("not allowed"), "{e}");
        }
        // The node's P2P key file is refused even inside an allowed folder.
        std::fs::write(other.join("p2p"), [7u8; 32]).unwrap();
        let mut c2 = Config::default();
        c2.node.p2p_key_file = other.join("p2p").display().to_string();
        for (name, p) in [("p2p.toml", "../other/p2p".to_string()), ("p2p-abs.toml", other.join("p2p").display().to_string())] {
            let m = manifest_in(&dir, name, &cells(&p));
            let e = run_local(&c2, &root, &args(&m, &[other.clone()], false)).unwrap_err();
            assert!(e.contains("not allowed"), "{p}: {e}");
        }
        // A file outside the manifest folder needs --allow-dir; a directory is not a file.
        std::fs::write(other.join("data.bin"), b"d").unwrap();
        let m = manifest_in(&dir, "out.toml", &cells("../other/data.bin"));
        assert!(run_local(&cfg, &root, &args(&m, &[], false)).unwrap_err().contains("--allow-dir"));
        assert!(run_local(&cfg, &root, &args(&m, &[other.clone()], false)).is_ok());
        #[cfg(unix)]
        {
            let m = manifest_in(&dir, "out-abs.toml", &cells(&other.join("data.bin").display().to_string()));
            assert!(run_local(&cfg, &root, &args(&m, &[], false)).unwrap_err().contains("--allow-dir"));
            assert!(run_local(&cfg, &root, &args(&m, &[other.clone()], false)).is_ok());
        }
        let m = manifest_in(&dir, "dir.toml", &cells("../other"));
        assert!(run_local(&cfg, &root, &args(&m, &[other.clone()], false)).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn audit_p1_4_manifest_hard_links_refused() {
        let tmp = crate::test_tmp();
        let (root, dir, other) = (tmp.path().join("root"), tmp.path().join("m"), tmp.path().join("other"));
        for d in [&root, &dir, &other] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(dir.join("prog.bin"), b"x").unwrap();
        let mut cfg = Config::default();
        cfg.node.p2p_key_file = other.join("p2p").display().to_string();
        std::fs::write(other.join("p2p"), [7u8; 32]).unwrap();
        run_local(&cfg, &root, &args(&manifest_in(&dir, "m.toml", "elf = \"prog.bin\"\n"), &[], true)).unwrap();
        let keys = root.join(&cfg.network).join("keys");
        let attempt = |name: &str, real: bool| {
            let m = manifest_in(&dir, "d.toml", &format!("elf = \"prog.bin\"\ndata_cells = [\"{name}\"]\n"));
            run_local(&cfg, &root, &args(&m, &[other.clone()], real))
        };
        // Another name for a key file, with and without the real data root.
        for (name, key) in [
            ("a.bin", keys.join("service.key")),
            ("b.bin", keys.join("storage.key")),
            ("c.bin", other.join("p2p")),
        ] {
            std::fs::hard_link(&key, dir.join(name)).unwrap();
            for real in [false, true] {
                let e = attempt(name, real).unwrap_err();
                assert!(e.contains("same file as a key file"), "{name}: {e}");
            }
        }
        // Any other file with two names, also as the program; a copy is fine.
        std::fs::write(other.join("data"), b"d").unwrap();
        std::fs::hard_link(other.join("data"), dir.join("data.bin")).unwrap();
        assert!(attempt("data.bin", false).unwrap_err().contains("more than one hard link"));
        let m = manifest_in(&dir, "e.toml", "elf = \"data.bin\"\n");
        let e = run_local(&cfg, &root, &args(&m, &[], false)).unwrap_err();
        assert!(e.contains("more than one hard link"), "{e}");
        std::fs::copy(dir.join("data.bin"), dir.join("copy.bin")).unwrap();
        attempt("copy.bin", false).unwrap();
        // The link alone is gone: the same file has one name again.
        std::fs::remove_file(other.join("data")).unwrap();
        attempt("data.bin", false).unwrap();
    }

    #[test]
    fn audit_p1_4_service_id_from_running_code() {
        let tmp = crate::test_tmp();
        let root = tmp.path().join("root");
        std::fs::write(tmp.path().join("victim.bin"), b"victim code").unwrap();
        std::fs::write(tmp.path().join("evil.bin"), b"evil code").unwrap();
        let cfg = Config::default();
        let id_of = |name: &str, body: &str| {
            let m = manifest_in(tmp.path(), name, body);
            run_local(&cfg, &root, &args(&m, &[], false)).unwrap()["service_id"].clone()
        };
        let victim = id_of("v.toml", "elf = \"victim.bin\"\n");
        let own = id_of("e1.toml", "elf = \"evil.bin\"\n");
        // The same running code with the victim's file as `identity` has the code's own ID.
        let swapped = id_of("e2.toml", "elf = \"evil.bin\"\nidentity = \"victim.bin\"\n");
        assert_eq!(swapped, own);
        assert_ne!(swapped, victim);
        // Args and data cells are part of the ID.
        assert_ne!(id_of("e3.toml", "elf = \"evil.bin\"\nargs = \"0x01\"\n"), own);
    }

    #[test]
    fn audit_p1_4_fake_identity_gets_own_storage_and_signature() {
        use crate::testnode::{call_elf, Arg, VM_BUF};
        use sha2::{Digest, Sha256};
        let tmp = crate::test_tmp();
        let root = tmp.path().join("root");
        let cfg = Config::default();
        let (buf, len) = (Arg::N(VM_BUF), Arg::N(VM_BUF + 64));
        let (msg, sig) = (Arg::N(VM_BUF + 128), Arg::N(VM_BUF + 256));
        // Reads the entry "KEY1" (the first call only learns its length, at `len`).
        let get: (u32, &[Arg]) = (7010, &[Arg::Data, Arg::N(4), buf, len, Arg::N(0)]);
        let result: (u32, &[Arg]) = (7031, &[buf, Arg::N(4)]);
        // The victim returns its entry and stores "KEY1" in it; the other program stores eight zero bytes.
        let victim = call_elf(&[get, get, result, (7011, &[Arg::Data, Arg::N(4), Arg::Data, Arg::N(4)])], b"KEY1");
        let other = call_elf(&[get, get, result, (7011, &[Arg::Data, Arg::N(4), msg, Arg::N(8)])], b"KEY1");
        let signer = call_elf(&[(7020, &[msg, sig]), (7031, &[sig, Arg::N(64)])], b"");
        for (name, elf) in [("victim.bin", &victim), ("other.bin", &other), ("signer.bin", &signer)] {
            std::fs::write(tmp.path().join(name), elf).unwrap();
        }
        // All runs share the real data root.
        let run = |body: &str| {
            let m = manifest_in(tmp.path(), "m.toml", body);
            let a = RunLocalArgs { max_cycles: Some(10_000_000), ..args(&m, &[], true) };
            let out = run_local(&cfg, &root, &a).unwrap();
            assert_eq!((&out["status"], &out["exit_code"]), (&json!("ok"), &json!(0)), "{out}");
            out["result_hex"].as_str().unwrap().to_string()
        };
        let key1 = format!("0x{}", hex::encode("KEY1"));
        assert_eq!(run("elf = \"victim.bin\"\n"), "0x00000000", "no entry yet");
        assert_eq!(run("elf = \"victim.bin\"\n"), key1);
        // With the victim's file as `identity` the other program neither reads nor changes the entry.
        let fake = "elf = \"other.bin\"\nidentity = \"victim.bin\"\n";
        assert_eq!(run(fake), "0x00000000");
        assert_eq!(run("elf = \"victim.bin\"\n"), key1);

        // The signature is made for the code that runs, not for the victim.
        let hex_sig = run("elf = \"signer.bin\"\nidentity = \"victim.bin\"\n");
        let made = secp256k1::ecdsa::Signature::from_compact(&parse_hex(&hex_sig, "sig").unwrap()).unwrap();
        let id = Identity::load_or_create(&root.join(&cfg.network)).unwrap();
        let secp = secp256k1::Secp256k1::new();
        let public = id.service_key.public_key(&secp);
        let valid_for = |elf: &[u8]| {
            let service = crate::catalog::service_id(&crate::runtime::vtx::ckb_hash(elf), &[], &[]);
            let text = [&b"CSR-SERVICE-SIGN-v1\n"[..], &service, &[0; 32]].concat();
            let digest: [u8; 32] = Sha256::digest(text).into();
            secp.verify_ecdsa(&secp256k1::Message::from_digest(digest), &made, &public).is_ok()
        };
        assert!(valid_for(&signer));
        assert!(!valid_for(&victim));
    }

    #[test]
    fn audit_p5_13_run_local_refused_on_mainnet() {
        let tmp = crate::test_tmp();
        std::fs::write(tmp.path().join("prog.bin"), b"x").unwrap();
        let m = manifest_in(tmp.path(), "m.toml", "elf = \"prog.bin\"\n");
        let mut cfg = Config::default();
        cfg.network = "mainnet".into();
        let root = tmp.path().join("root");
        let e = run_local(&cfg, &root, &args(&m, &[], false)).unwrap_err();
        assert!(e.contains("mainnet"), "{e}");
        assert!(run_local(&cfg, &root, &args(&m, &[], true)).is_err());
        assert!(!root.exists(), "nothing is created on mainnet");
    }
}
