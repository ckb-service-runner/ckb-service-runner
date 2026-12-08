//! File writes for commands that root may run on files of another account (normally the data root of the `csr`
//! service account, which that account can change at any time).
//!
//! Rule: when the effective user is root and the file or one of its parent directories belongs to another
//! user, files are never opened through a symbolic link. New contents go to a new file with a random name in the
//! same directory (`create_new`, `O_NOFOLLOW`), which is then renamed over the target, so a link at the target is
//! replaced and never followed. Helper files (`.lock`, `.bak`, temporary files) are handled this way for every
//! user. Whether the process runs as root is a parameter of the functions that decide, so tests can set it.

use std::io::Write;
use std::path::Path;

/// Whether this process runs with the effective user root (Unix). Always `false` elsewhere.
pub fn running_as_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

#[cfg(unix)]
fn absolute(path: &Path) -> std::path::PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Whether `path` (if it exists) or one of its parent directories belongs to another user than root (Unix).
pub fn owned_by_other_than_root(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        absolute(path)
            .ancestors()
            .any(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.uid() != 0))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

/// Whether writes to `path` must not follow links: running as root on a path another account can change.
pub fn guarded(path: &Path, as_root: bool) -> bool {
    as_root && owned_by_other_than_root(path)
}

/// Refuses work in `dir` as root when `dir` or a parent belongs to another account.
pub fn refuse_foreign_as_root(dir: &Path, as_root: bool) -> Result<(), String> {
    if guarded(dir, as_root) {
        return Err(format!(
            "{} belongs to another account than root; run this command as that account \
             (for example: sudo -u csr csr ...)",
            dir.display()
        ));
    }
    Ok(())
}

/// Owner (uid, gid) and kind of an existing `path` without following a link at it.
/// `Ok(None)` when it does not exist; an error when it is a link or not a regular file.
pub fn regular_file_owner(path: &Path) -> Result<Option<(u32, u32)>, String> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() || !m.is_file() => Err(format!(
            "{} is a symbolic link or not a regular file; refusing to use it as root",
            path.display()
        )),
        #[cfg(unix)]
        Ok(m) => {
            use std::os::unix::fs::MetadataExt;
            Ok(Some((m.uid(), m.gid())))
        }
        #[cfg(not(unix))]
        Ok(_) => Ok(Some((0, 0))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("cannot read {}: {e}", path.display())),
    }
}

/// `OpenOptions` that never open a link at the last path component (Unix: `O_NOFOLLOW`).
pub fn nofollow(opts: &mut std::fs::OpenOptions) -> &mut std::fs::OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW)
    }
    #[cfg(not(unix))]
    {
        opts
    }
}

/// Reads a file without following a link at it.
pub fn read_nofollow(path: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let mut f = nofollow(std::fs::OpenOptions::new().read(true)).open(path)?;
    let mut v = Vec::new();
    f.read_to_end(&mut v)?;
    Ok(v)
}

/// Opens `path` for appending (created with `mode` if missing) without following a link at it.
pub fn open_append_nofollow(path: &Path, mode: u32) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.append(true).create(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, mode);
    #[cfg(not(unix))]
    let _ = mode;
    nofollow(&mut opts).open(path)
}

/// Writes `data` to `path` atomically: a new file with a random name in the same directory (never through a link),
/// then a rename over `path` (a link at `path` is replaced). `owner` (uid, gid) is set on the new file first.
pub fn replace_file(path: &Path, data: &[u8], mode: u32, owner: Option<(u32, u32)>) -> std::io::Result<()> {
    use rand::RngCore;
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let mut attempt = 0;
    let (tmp, mut f) = loop {
        let mut r = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut r);
        let tmp = dir.join(format!(".{name}.{}.tmp", hex::encode(r)));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, mode);
        match nofollow(&mut opts).open(&tmp) {
            Ok(f) => break (tmp, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 16 => attempt += 1,
            Err(e) => return Err(e),
        }
    };
    let result = (|| {
        #[cfg(unix)]
        if let Some((uid, gid)) = owner {
            std::os::unix::fs::fchown(&f, Some(uid), Some(gid))?;
        }
        #[cfg(not(unix))]
        let _ = owner;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn replace_file_replaces_a_link_and_leaves_its_target() {
        let d = crate::test_tmp();
        let victim = d.path().join("victim");
        std::fs::write(&victim, "V").unwrap();
        let p = d.path().join("f");
        std::os::unix::fs::symlink(&victim, &p).unwrap();
        replace_file(&p, b"new", 0o600, None).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "V");
        assert!(std::fs::symlink_metadata(&p).unwrap().is_file());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "new");
        assert_eq!(std::fs::read_dir(d.path()).unwrap().count(), 2, "no temporary file left");
    }

    #[cfg(unix)]
    #[test]
    fn scratch_dirs_count_as_foreign_for_root() {
        let d = crate::test_tmp();
        // The test runs as an ordinary user: its scratch directory belongs to another user than root.
        if !running_as_root() {
            assert!(owned_by_other_than_root(d.path()));
        }
        assert!(!guarded(d.path(), false));
        assert!(refuse_foreign_as_root(d.path(), false).is_ok());
    }
}
