//! Files of the service storage: locks, safe writes and the index of the used space.
//!
//! Locks are always taken in this order: one service lock (`<service folder>/storage.lock`), then the index
//! lock (`<root>/index.lock`). Nothing waits for a service lock while it holds another lock.

use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex, MutexGuard};

/// The lock file in each service folder. It is never renamed or deleted.
pub const LOCK_FILE: &str = "storage.lock";
const INDEX_LOCK: &str = "index.lock";
const INDEX_FILE: &str = "index.json";
const TMP_SUFFIX: &str = ".tmp";
/// Each file counts as its size rounded up to this.
const BLOCK: u64 = 4096;
/// Most entries of one service, and of all services together.
pub const MAX_ENTRIES: u64 = 10_000;
pub const MAX_TOTAL_ENTRIES: u64 = 100_000;

/// One mutex per lock file. They are kept for the life of the process: there are only as many as services.
static MUTEXES: LazyLock<Mutex<HashMap<PathBuf, &'static Mutex<()>>>> = LazyLock::new(Default::default);

/// Holds a lock file against other threads and other processes until it is dropped.
pub struct Lock {
    // Dropped in this order: closing the file releases the lock between processes.
    _file: File,
    _thread: MutexGuard<'static, ()>,
}

impl Lock {
    fn take(path: &Path) -> Result<Lock, String> {
        let mutex: &'static Mutex<()> = {
            let mut all = MUTEXES.lock().unwrap_or_else(|e| e.into_inner());
            all.entry(path.to_path_buf()).or_insert_with(|| Box::leak(Box::default()))
        };
        // The mutex guards no data, so a panic of its last holder changes nothing.
        let thread = mutex.lock().unwrap_or_else(|e| e.into_inner());
        let file = File::options()
            .create(true)
            .truncate(false)
            .write(true)
            .open(path)
            .and_then(|f| lock_file(&f).map(|()| f))
            .map_err(|e| format!("cannot lock {}: {e}", path.display()))?;
        Ok(Lock { _file: file, _thread: thread })
    }

    /// Locks a service folder, which must exist.
    pub fn service(dir: &Path) -> Result<Lock, String> {
        Lock::take(&dir.join(LOCK_FILE))
    }
}

/// Waits for the exclusive lock of an open file.
#[cfg(unix)]
fn lock_file(f: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    loop {
        // SAFETY: the descriptor belongs to `f`, which is open during the call.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Waits for the exclusive lock of an open file (`LockFileEx`).
#[cfg(not(unix))]
fn lock_file(f: &File) -> io::Result<()> {
    f.lock()
}

/// Makes renames, new files and deletions in `dir` durable, where the platform supports it.
pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}

/// Creates a service folder and makes it durable.
pub fn create_dir(dir: &Path) -> Result<(), String> {
    if dir.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(dir)
        .and_then(|()| dir.parent().map_or(Ok(()), sync_dir))
        .map_err(|e| format!("cannot create {}: {e}", dir.display()))
}

/// Writes through a temporary file with a unique name and a rename. The temporary file is deleted if that
/// fails. With `durable`, the new content is on the disk afterwards.
fn write_via_tmp(path: &Path, data: &[u8], durable: bool) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let mut id = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut id);
    let tmp = dir.join(format!("{name}.{}{TMP_SUFFIX}", hex::encode(id)));
    let write = || {
        let mut f = File::options().write(true).create_new(true).open(&tmp)?;
        f.write_all(data)?;
        if durable {
            f.sync_all()?;
        }
        drop(f);
        fs::rename(&tmp, path)
    };
    if let Err(e) = write() {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if durable {
        sync_dir(dir)?;
    }
    Ok(())
}

pub fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    write_via_tmp(path, data, true).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Deletes a file durably; false if there is none.
pub fn remove(path: &Path) -> Result<bool, String> {
    let removed = match fs::remove_file(path) {
        Ok(()) => path.parent().map_or(Ok(()), sync_dir).map(|()| true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    };
    removed.map_err(|e| format!("cannot delete {}: {e}", path.display()))
}

/// Deletes leftover temporary files in `dir`. The caller holds the lock under which they are written.
fn remove_tmp(dir: &Path) -> Result<(), String> {
    let failed = |e: io::Error| format!("cannot remove temporary files in {}: {e}", dir.display());
    let mut found = false;
    for e in fs::read_dir(dir).map_err(failed)? {
        let e = e.map_err(failed)?;
        let is_file = e.file_type().map_err(failed)?.is_file();
        if is_file && e.file_name().to_string_lossy().ends_with(TMP_SUFFIX) {
            fs::remove_file(e.path()).map_err(failed)?;
            found = true;
        }
    }
    if found {
        sync_dir(dir).map_err(failed)?;
    }
    Ok(())
}

/// The space a file of `len` bytes counts as.
pub fn cost(len: u64) -> u64 {
    len.div_ceil(BLOCK).saturating_mul(BLOCK)
}

/// The space the file at `path` counts as; `None` if there is none.
pub fn file_cost(path: &Path) -> Option<u64> {
    fs::metadata(path).ok().map(|m| cost(m.len()))
}

/// The used space of one service, or of all.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Usage {
    pub bytes: u64,
    pub entries: u64,
}

/// What is used in a service folder, read from its files: all files but the lock file, also temporary ones.
fn scan(dir: &Path) -> Usage {
    let mut u = Usage::default();
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if let Some(m) = e.metadata().ok().filter(|m| m.is_file() && name != LOCK_FILE) {
            u.bytes = u.bytes.saturating_add(cost(m.len()));
            u.entries = u.entries.saturating_add(u64::from(name.ends_with(".e")));
        }
    }
    u
}

pub fn service_dirs(root: &Path) -> Vec<PathBuf> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_dir())
        .collect();
    dirs.sort();
    dirs
}

pub fn dir_name(dir: &Path) -> String {
    dir.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// The limits for a change that needs more space.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub service_bytes: u64,
    pub total_bytes: u64,
}

/// The used space by service. It is a file, so that all processes share it. Only the holder of a service's
/// lock changes the numbers of that service, and space is added before it is used and subtracted after it
/// is free. So an interrupted change can only make the numbers too high, until `start`.
#[derive(Default, Serialize, Deserialize)]
struct Index(BTreeMap<String, Usage>);

impl Index {
    fn read(root: &Path) -> Option<Index> {
        serde_json::from_slice(&fs::read(root.join(INDEX_FILE)).ok()?).ok()
    }

    /// The caller holds the index lock. A missing or damaged index is built from the files.
    fn load(root: &Path) -> Index {
        Index::read(root).unwrap_or_else(|| {
            Index(service_dirs(root).iter().map(|d| (dir_name(d), scan(d))).collect())
        })
    }

    /// Not synced to the disk: `start` builds the numbers again.
    fn save(&self, root: &Path) -> Result<(), String> {
        let path = root.join(INDEX_FILE);
        let data = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        write_via_tmp(&path, &data, false).map_err(|e| format!("cannot write {}: {e}", path.display()))
    }

    fn total(&self) -> Usage {
        self.0.values().fold(Usage::default(), |a, u| Usage {
            bytes: a.bytes.saturating_add(u.bytes),
            entries: a.entries.saturating_add(u.entries),
        })
    }
}

/// Adds `more` to the numbers of the service in `dir`; false (and no change) if that is over a limit. The
/// caller holds the lock of the service and uses the space only after this.
pub fn reserve(dir: &Path, more: Usage, limits: Option<Limits>) -> Result<bool, String> {
    let root = dir.parent().ok_or("no storage root")?;
    let _lock = Lock::take(&root.join(INDEX_LOCK))?;
    let mut index = Index::load(root);
    let own = *index.0.entry(dir_name(dir)).or_insert_with(|| scan(dir));
    let total = index.total();
    let sum = |a: Usage| -> Option<Usage> {
        Some(Usage {
            bytes: a.bytes.checked_add(more.bytes)?,
            entries: a.entries.checked_add(more.entries)?,
        })
    };
    let (Some(own), Some(total)) = (sum(own), sum(total)) else {
        return Ok(false);
    };
    let fits = |l: Limits| {
        own.bytes <= l.service_bytes
            && total.bytes <= l.total_bytes
            && (more.entries == 0 || own.entries <= MAX_ENTRIES && total.entries <= MAX_TOTAL_ENTRIES)
    };
    if !limits.is_none_or(fits) {
        return Ok(false);
    }
    index.0.insert(dir_name(dir), own);
    index.save(root)?;
    Ok(true)
}

/// Updates the numbers of the service in `dir` after a change. The caller holds the lock of the service. An
/// error does not undo the change: until the next `start`, the numbers are only too high.
fn update(dir: &Path, change: impl FnOnce(Usage) -> Usage) {
    let write = || -> Result<(), String> {
        let root = dir.parent().ok_or("no storage root")?;
        let _lock = Lock::take(&root.join(INDEX_LOCK))?;
        let known = Index::read(root).and_then(|i| i.0.get(&dir_name(dir)).copied());
        let mut index = Index::load(root);
        // Numbers that are not in the index are read from the files, which have changed already.
        index.0.insert(dir_name(dir), known.map_or_else(|| scan(dir), change));
        index.save(root)
    };
    if let Err(e) = write() {
        tracing::warn!("storage: the used space may be counted too high until the next start: {e}");
    }
}

/// Subtracts `less` after the space was freed.
pub fn release(dir: &Path, less: Usage) {
    update(dir, |own| Usage {
        bytes: own.bytes.saturating_sub(less.bytes),
        entries: own.entries.saturating_sub(less.entries),
    });
}

/// Reads the numbers from the files again, after a failed change.
pub fn recount(dir: &Path) {
    update(dir, |_| scan(dir));
}

/// The numbers of one service.
pub fn usage(dir: &Path) -> Usage {
    let known = dir.parent().and_then(Index::read).and_then(|i| i.0.get(&dir_name(dir)).copied());
    known.unwrap_or_else(|| scan(dir))
}

/// Removes leftover temporary files and builds the numbers from the files, each service under its lock. One
/// failing service does not stop the others. Returns the errors.
pub fn start(root: &Path) -> Vec<String> {
    if !root.is_dir() {
        return Vec::new();
    }
    let dirs = service_dirs(root);
    let mut errors = Vec::new();
    let prepare = || -> Result<(), String> {
        let _lock = Lock::take(&root.join(INDEX_LOCK))?;
        remove_tmp(root)?;
        let mut index = Index::load(root);
        index.0.retain(|name, _| root.join(name).is_dir());
        index.save(root)
    };
    errors.extend(prepare().err());
    for dir in dirs {
        let rebuild = || -> Result<(), String> {
            let _service = Lock::service(&dir)?;
            let removed = remove_tmp(&dir);
            let _lock = Lock::take(&root.join(INDEX_LOCK))?;
            let mut index = Index::load(root);
            index.0.insert(dir_name(&dir), scan(&dir));
            index.save(root)?;
            removed
        };
        errors.extend(rebuild().err());
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_write_leaves_no_file() {
        let tmp = crate::test_tmp();
        // The rename fails: the target is a folder that is not empty.
        let target = tmp.path().join("x.e");
        fs::create_dir_all(target.join("sub")).unwrap();
        assert!(write_atomic(&target, b"data").is_err());
        let names: Vec<_> = fs::read_dir(tmp.path()).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(names, ["x.e"]);
    }

    #[test]
    fn total_entry_count_is_limited() {
        let tmp = crate::test_tmp();
        let dir = tmp.path().join("aa");
        fs::create_dir(&dir).unwrap();
        // Eleven other services, together at the limit.
        let mut index = Index::default();
        for n in 0..11 {
            let entries = if n < 10 { 9_999 } else { 10 };
            index.0.insert(format!("s{n}"), Usage { bytes: 0, entries });
        }
        assert_eq!(index.total().entries, MAX_TOTAL_ENTRIES);
        index.save(tmp.path()).unwrap();
        let limits = Some(Limits { service_bytes: 1 << 30, total_bytes: 1 << 30 });
        let one = Usage { bytes: BLOCK, entries: 1 };
        assert!(!reserve(&dir, one, limits).unwrap());
        // Larger content of an existing entry is no new entry.
        assert!(reserve(&dir, Usage { bytes: BLOCK, entries: 0 }, limits).unwrap());
        release(&tmp.path().join("s0"), Usage { bytes: 0, entries: 1 });
        assert!(reserve(&dir, one, limits).unwrap());
        assert!(!reserve(&dir, one, limits).unwrap());
    }

    #[test]
    fn a_damaged_index_is_built_again() {
        let tmp = crate::test_tmp();
        let dir = tmp.path().join("aa");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("1.e"), [0; 5000]).unwrap();
        fs::write(tmp.path().join(INDEX_FILE), b"{").unwrap();
        let limits = Some(Limits { service_bytes: 3 * BLOCK, total_bytes: 3 * BLOCK });
        let one = Usage { bytes: BLOCK, entries: 1 };
        assert!(reserve(&dir, one, limits).unwrap());
        assert_eq!(usage(&dir), Usage { bytes: 3 * BLOCK, entries: 2 });
        assert!(!reserve(&dir, one, limits).unwrap());
    }
}
