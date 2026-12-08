//! Service manifests (`services/manifests/<name>.toml`).

use super::vtx::ckb_hash;
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    name: String,
    language: String,
    elf: String,
    #[serde(default)]
    identity: String,
    #[serde(default)]
    data_cells: Vec<String>,
    #[serde(default)]
    args: String,
}

// `name` and `language` are used by the services registry (later phases).
#[allow(dead_code)]
#[derive(Debug, Clone)]
pub struct Manifest {
    pub name: String,
    pub language: String,
    pub elf: PathBuf,
    pub identity: PathBuf,
    pub data_cells: Vec<PathBuf>,
    pub args: Vec<u8>,
}

/// A manifest with its files read.
pub struct LoadedService {
    pub manifest: Manifest,
    pub elf: Vec<u8>,
    pub data_cells: Vec<Vec<u8>>,
    /// CKB data hash of the program that runs.
    pub code_hash: [u8; 32],
    /// The service ID of the code that runs (program, args and data cells). The `identity` file is display only.
    pub service_id: [u8; 32],
}

/// The most bytes read from one manifest file.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;

/// Rule for every path in a manifest, on every platform, checked on the text before the file system is touched
/// (opening a network or device path can start a network login): refuse paths that start with two slashes or
/// backslashes (network shares, `\\?\` and `\\.\` device paths), that carry a drive or stream prefix (`X:`), or
/// that contain a NUL byte.
pub fn check_path_text(path: &Path) -> Result<(), String> {
    let text = path.to_string_lossy();
    let show = path.display();
    let b = text.as_bytes();
    let two = |c: u8| b.len() >= 2 && b[0] == c && b[1] == c;
    let slash = |c: u8| c == b'/' || c == b'\\';
    if (b.len() >= 2 && slash(b[0]) && slash(b[1])) || two(b'/') || two(b'\\') {
        return Err(format!("{show} is a network or device path and is not allowed in a manifest"));
    }
    if text.contains('\0') || text.contains(':') {
        return Err(format!("{show} has a drive, device or stream prefix and is not allowed in a manifest"));
    }
    Ok(())
}

/// Rule for a path after it was resolved (joined with the manifest folder), checked before the file system is
/// touched. On Windows a resolved path always starts with a drive, so a plain drive prefix `X:\` or `X:/` at
/// the very start is allowed; refused are network and device forms (two leading slashes or backslashes, which
/// covers `\\server\`, `\\?\`, `\\.\` and `//`), any other colon (a stream or a drive-relative `X:name`) and NUL.
/// The strict [`check_path_text`] rule is for the text as written in the manifest.
pub fn check_resolved_path(path: &Path) -> Result<(), String> {
    let text = path.to_string_lossy();
    let show = path.display();
    let b = text.as_bytes();
    let slash = |c: u8| c == b'/' || c == b'\\';
    if b.len() >= 2 && slash(b[0]) && slash(b[1]) {
        return Err(format!("{show} is a network or device path and is not allowed in a manifest"));
    }
    let drive = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && slash(b[2]);
    let rest = if drive { &text[2..] } else { &text[..] };
    if text.contains('\0') || rest.contains(':') {
        return Err(format!("{show} has a device or stream prefix and is not allowed in a manifest"));
    }
    Ok(())
}

/// Where a manifest may read files from: regular files inside the manifest folder or an allowed folder, never
/// inside a refused path (the data root, the node's P2P key file).
#[derive(Debug, Clone, Default)]
pub struct FileRules {
    pub manifest_dir: PathBuf,
    pub allow_dirs: Vec<PathBuf>,
    pub refused: Vec<PathBuf>,
}

impl FileRules {
    /// `manifest` is the manifest file; `allow_dirs` and `refused` are resolved here. A refused path that does
    /// not exist yet is kept as given.
    pub fn new(manifest: &Path, allow_dirs: &[PathBuf], refused: &[PathBuf]) -> Result<FileRules, String> {
        let dir = manifest.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or_else(|| Path::new("."));
        let manifest_dir = dir
            .canonicalize()
            .map_err(|e| format!("cannot resolve the manifest folder {}: {e}", dir.display()))?;
        let allow_dirs = allow_dirs
            .iter()
            .map(|d| d.canonicalize().map_err(|e| format!("cannot resolve --allow-dir {}: {e}", d.display())))
            .collect::<Result<Vec<_>, _>>()?;
        let refused = refused
            .iter()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.canonicalize().unwrap_or_else(|_| p.clone()))
            .collect();
        Ok(FileRules { manifest_dir, allow_dirs, refused })
    }

    /// The protected files that exist, as (device, inode): the refused files, and `<network>/keys/*` in the
    /// refused data roots. A second name or mount of such a file has the same numbers.
    #[cfg(unix)]
    fn protected_ids(&self) -> Result<Vec<(u64, u64)>, String> {
        use std::os::unix::fs::MetadataExt;
        let missing = |e: &std::io::Error| matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory);
        let list = |dir: &Path| -> Result<Vec<PathBuf>, String> {
            let fail = |e: std::io::Error| format!("cannot list {}: {e}", dir.display());
            match std::fs::read_dir(dir) {
                Ok(entries) => entries.map(|x| x.map(|x| x.path()).map_err(fail)).collect(),
                Err(e) if missing(&e) => Ok(Vec::new()),
                Err(e) => Err(fail(e)),
            }
        };
        let mut files = Vec::new();
        for r in &self.refused {
            if r.is_dir() {
                for network in list(r)? {
                    files.extend(list(&network.join("keys"))?);
                }
            } else {
                files.push(r.clone());
            }
        }
        let mut ids = Vec::new();
        for f in files {
            match std::fs::metadata(&f) {
                Ok(m) => ids.push((m.dev(), m.ino())),
                Err(e) if missing(&e) => {}
                Err(e) => return Err(format!("cannot check {}: {e}", f.display())),
            }
        }
        Ok(ids)
    }

    /// Reads `path` if the rules allow it. The path is resolved first (links included), checked, and opened
    /// without following a link; the opened file must be a regular file and the same file that was checked.
    /// On Unix it must also have only one hard link and must not be a protected file under another name.
    pub fn read(&self, path: &Path) -> Result<Vec<u8>, String> {
        use std::io::Read;
        let show = path.display();
        check_resolved_path(path)?;
        let real = path.canonicalize().map_err(|e| format!("cannot read {show}: {e}"))?;
        if self.refused.iter().any(|r| real.starts_with(r)) {
            return Err(format!("{show} is not allowed in a manifest (data root or node key)"));
        }
        if !(real.starts_with(&self.manifest_dir) || self.allow_dirs.iter().any(|d| real.starts_with(d))) {
            return Err(format!(
                "{show} is outside the manifest folder; allow its folder with --allow-dir"
            ));
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let file = opts.open(&real).map_err(|e| format!("cannot read {show}: {e}"))?;
        let meta = file.metadata().map_err(|e| format!("cannot read {show}: {e}"))?;
        if !meta.is_file() {
            return Err(format!("{show} is not a regular file"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let now = std::fs::symlink_metadata(&real).map_err(|e| format!("cannot read {show}: {e}"))?;
            if now.dev() != meta.dev() || now.ino() != meta.ino() {
                return Err(format!("{show} changed while it was opened"));
            }
            if self.protected_ids()?.contains(&(meta.dev(), meta.ino())) {
                return Err(format!("{show} is not allowed in a manifest (the same file as a key file)"));
            }
            if meta.nlink() > 1 {
                return Err(format!(
                    "{show} has more than one hard link and is not allowed in a manifest; use a copy \
                     (cargo links its build outputs: `cp f f.tmp && mv f.tmp f`)"
                ));
            }
        }
        let mut out = Vec::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut out)
            .map_err(|e| format!("cannot read {show}: {e}"))?;
        if out.len() as u64 > MAX_FILE_BYTES {
            return Err(format!("{show} is larger than {MAX_FILE_BYTES} bytes"));
        }
        Ok(out)
    }
}

impl Manifest {
    pub fn load(path: &Path) -> Result<Manifest, String> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("cannot read manifest {}: {e}", path.display()))?;
        let raw: Raw = toml::from_str(&text)
            .map_err(|e| format!("invalid manifest {}: {e}", path.display()))?;
        if !matches!(raw.language.as_str(), "rust" | "c" | "js") {
            return Err(format!(
                "manifest language must be rust, c or js, got {:?}",
                raw.language
            ));
        }
        if raw.name.is_empty() {
            return Err("manifest name must not be empty".into());
        }
        // the rule is applied to the text as written, before it is joined to the manifest folder
        for p in std::iter::once(&raw.elf).chain(std::iter::once(&raw.identity)).chain(raw.data_cells.iter()) {
            if !p.is_empty() {
                check_path_text(Path::new(p))?;
            }
        }
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let resolve = |p: &str| {
            let p = Path::new(p);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                dir.join(p)
            }
        };
        let elf = resolve(&raw.elf);
        let identity = if raw.identity.is_empty() {
            elf.clone()
        } else {
            resolve(&raw.identity)
        };
        let args_text = raw.args.trim();
        let args_hex = args_text.strip_prefix("0x").unwrap_or(args_text);
        let args = hex::decode(args_hex)
            .map_err(|_| format!("manifest args must be 0x-prefixed hex, got {:?}", raw.args))?;
        Ok(Manifest {
            name: raw.name,
            language: raw.language,
            elf,
            identity,
            data_cells: raw.data_cells.iter().map(|p| resolve(p)).collect(),
            args,
        })
    }

    /// Reads the files without folder rules (registering a local manifest). The `identity` file is not read.
    pub fn read_files(self) -> Result<LoadedService, String> {
        let read = |p: &Path| -> Result<Vec<u8>, String> {
            use std::io::Read;
            check_resolved_path(p)?;
            let show = p.display();
            let file = std::fs::File::open(p).map_err(|e| format!("cannot read {show}: {e}"))?;
            let meta = file.metadata().map_err(|e| format!("cannot read {show}: {e}"))?;
            if !meta.is_file() {
                return Err(format!("{show} is not a regular file"));
            }
            let mut out = Vec::new();
            file.take(MAX_FILE_BYTES + 1).read_to_end(&mut out).map_err(|e| format!("cannot read {show}: {e}"))?;
            if out.len() as u64 > MAX_FILE_BYTES {
                return Err(format!("{show} is larger than {MAX_FILE_BYTES} bytes"));
            }
            Ok(out)
        };
        self.read_with(read)
    }

    /// Reads the files under `rules` (running a manifest from somewhere else).
    pub fn read_files_checked(self, rules: &FileRules) -> Result<LoadedService, String> {
        self.read_with(|p| rules.read(p))
    }

    fn read_with(self, read: impl Fn(&Path) -> Result<Vec<u8>, String>) -> Result<LoadedService, String> {
        let elf = read(&self.elf)?;
        let data_cells = self.data_cells.iter().map(|p| read(p)).collect::<Result<Vec<_>, _>>()?;
        let code_hash = ckb_hash(&elf);
        let data_hashes: Vec<[u8; 32]> = data_cells.iter().map(|d| ckb_hash(d)).collect();
        let service_id = crate::catalog::service_id(&code_hash, &self.args, &data_hashes);
        Ok(LoadedService { code_hash, service_id, manifest: self, elf, data_cells })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_relative_paths_and_hashes_identity() {
        let tmp = crate::test_tmp();
        std::fs::write(tmp.path().join("prog.bin"), b"abc").unwrap();
        let m = tmp.path().join("m.toml");
        std::fs::write(
            &m,
            "name = \"x\"\nlanguage = \"rust\"\nelf = \"prog.bin\"\nargs = \"0x0102\"\n",
        )
        .unwrap();
        let loaded = Manifest::load(&m).unwrap().read_files().unwrap();
        assert_eq!(loaded.manifest.args, vec![1, 2]);
        assert_eq!(loaded.code_hash, ckb_hash(b"abc"));
    }

    #[test]
    fn rejects_bad_language_and_unknown_fields() {
        let tmp = crate::test_tmp();
        let m = tmp.path().join("m.toml");
        std::fs::write(&m, "name = \"x\"\nlanguage = \"go\"\nelf = \"a\"\n").unwrap();
        assert!(Manifest::load(&m).is_err());
        std::fs::write(&m, "name = \"x\"\nlanguage = \"c\"\nelf = \"a\"\nfoo = 1\n").unwrap();
        assert!(Manifest::load(&m).is_err());
    }

    fn bad_paths() -> Vec<&'static str> {
        vec![
            "\\\\host\\share\\x", "//host/share/x", "\\\\?\\C:\\x", "\\\\.\\pipe\\x", "//./pipe/x", "//?/C:/x",
            "\\/host/x", "C:\\x", "c:/x", "C:x", "x:y", "a\0b",
        ]
    }

    fn is_drive_absolute(p: &str) -> bool {
        let b = p.as_bytes();
        b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'/' || b[2] == b'\\')
    }

    #[test]
    fn scan_c35_text_check_refuses_network_device_and_drive_paths() {
        for p in bad_paths() {
            assert!(check_path_text(Path::new(p)).is_err(), "{p:?} must be refused");
        }
        for p in ["prog.bin", "../vendor/ckb-js-vm", "sub/dir/x.elf", "/tmp/abs/x.elf", "a b/c"] {
            assert!(check_path_text(Path::new(p)).is_ok(), "{p:?} must be allowed");
        }
    }

    #[test]
    fn scan_c35_run_local_rules_refuse_before_opening() {
        let tmp = crate::test_tmp();
        // the manifest folder is a subfolder of the temp root, so the root holds a file outside it on every platform
        let dir = tmp.path().join("manifest");
        std::fs::create_dir(&dir).unwrap();
        let m = dir.join("m.toml");
        std::fs::write(&m, "").unwrap();
        let outside = tmp.path().join("outside.bin");
        std::fs::write(&outside, b"secret").unwrap();
        let rules = FileRules::new(&m, &[], &[]).unwrap();
        for p in bad_paths() {
            let e = rules.read(Path::new(p)).unwrap_err();
            // an absolute drive path is a normal resolved path on Windows: it is refused by the manifest text
            // rule (Manifest::load) and, here, by the folder rule or because it does not exist
            if !is_drive_absolute(p) {
                assert!(e.contains("not allowed in a manifest"), "{p:?}: {e}");
            }
        }
        // a path inside the folder still works, one outside is still refused
        std::fs::write(dir.join("ok.bin"), b"x").unwrap();
        assert_eq!(rules.read(&dir.join("ok.bin")).unwrap(), b"x");
        let e = rules.read(&outside).unwrap_err();
        assert!(e.contains("outside"), "{e}");
        let e = rules.read(&dir.join("..").join("outside.bin")).unwrap_err();
        assert!(e.contains("outside"), "{e}");
        #[cfg(unix)]
        assert!(rules.read(Path::new("/etc/hostname")).unwrap_err().contains("outside"));
    }

    #[test]
    fn scan_c35_manifest_with_network_path_is_refused_in_both_modes() {
        let tmp = crate::test_tmp();
        let m = tmp.path().join("m.toml");
        for field in ["elf = '\\\\host\\s\\x'\n", "elf = 'a'\ndata_cells = ['//host/s/x']\n", "elf = 'C:\\x'\n"] {
            std::fs::write(&m, format!("name = \"x\"\nlanguage = \"c\"\n{field}")).unwrap();
            // add-local and run-local both go through Manifest::load first
            let e = Manifest::load(&m).err().expect("the manifest must be refused");
            assert!(e.contains("not allowed in a manifest"), "{e}");
        }
    }

    #[test]
    fn scan_c36_add_local_reads_only_regular_files() {
        let tmp = crate::test_tmp();
        let m = tmp.path().join("m.toml");
        // `/dev/zero` is an absolute Unix path; on Windows it would be joined to the manifest folder
        #[cfg(unix)]
        {
            std::fs::write(&m, "name = \"x\"\nlanguage = \"c\"\nelf = \"/dev/zero\"\n").unwrap();
            let e = Manifest::load(&m).unwrap().read_files().err().expect("a device must be refused");
            assert!(e.contains("not a regular file"), "{e}");
        }
        std::fs::write(&m, "name = \"x\"\nlanguage = \"c\"\nelf = \".\"\n").unwrap();
        assert!(Manifest::load(&m).unwrap().read_files().is_err());
    }

    #[test]
    fn relative_manifest_path_under_drive_folder_is_accepted() {
        // string level, so it runs on every platform: the manifest text is checked strictly, the path joined
        // with a drive-letter manifest folder is checked with the resolved-path rule
        for dir in ["D:\\a\\csr\\target\\unit-tmp\\.tmpX", "C:/work/manifests"] {
            for raw in ["prog.bin", "sub/x.elf", "..\\vendor\\ckb-js-vm"] {
                assert!(check_path_text(Path::new(raw)).is_ok(), "{raw:?}");
                let joined = format!("{dir}\\{raw}");
                assert!(check_resolved_path(Path::new(&joined)).is_ok(), "{joined:?} must be allowed");
            }
        }
        for p in ["/tmp/abs/x.elf", "rel/x.elf", "D:\\x", "d:/x"] {
            assert!(check_resolved_path(Path::new(p)).is_ok(), "{p:?} must be allowed");
        }
    }

    #[test]
    fn scan_c35_resolved_path_refuses_network_device_and_stream_forms() {
        for p in [
            "\\\\server\\share\\x", "\\\\?\\D:\\x", "\\\\.\\pipe\\x", "//host/x", "//?/D:/x", "\\/host/x",
            "D:\\dir\\prog.bin:stream", "D:\\dir\\x:y", "/tmp/x:y", "C:x", "x:y", "D:\\a\0b", ":x",
        ] {
            assert!(check_resolved_path(Path::new(p)).is_err(), "{p:?} must be refused");
        }
        // manifest text keeps the strict rule on every platform
        for raw in ["C:\\x", "\\\\host\\share\\x", "x:stream", "//host/x"] {
            assert!(check_path_text(Path::new(raw)).is_err(), "{raw:?} must be refused in a manifest");
        }
    }
}
