//! File + stderr logging and reading the log back for the dashboard.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use tracing::level_filters::LevelFilter;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::reload;
use tracing_subscriber::util::SubscriberInitExt;

/// The longest log entry (one event) in bytes.
pub const MAX_ENTRY_BYTES: usize = 4096;

/// Text that comes from outside (a monitor, a node, a service) made safe for a log line or a message:
/// control characters are written as `\u{..}` escapes and at most `max` characters are kept.
pub fn clean(s: &str, max: usize) -> String {
    let mut out = String::new();
    for (n, ch) in s.chars().enumerate() {
        if n >= max {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            out.push_str(&format!("\\u{{{:x}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

/// Text from outside (a manifest on chain, a service) for a terminal: like `clean`, and the characters that
/// change how text is shown (line and paragraph separators, zero-width and bidirectional controls, the
/// byte order mark) are written as escapes as well.
pub fn terminal_text(s: &str, max: usize) -> String {
    let mut out = String::new();
    for (n, ch) in s.chars().enumerate() {
        if n >= max {
            out.push_str("...");
            break;
        }
        let shaping = matches!(ch as u32, 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x206F | 0xFEFF | 0xFFF9..=0xFFFB);
        if ch.is_control() || shaping {
            out.push_str(&format!("\\u{{{:x}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

/// A monitor error code: `[a-z0-9_]{1,64}`, otherwise `invalid_error_code`.
pub fn error_code(s: &str) -> String {
    let ok = !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if ok { s.to_string() } else { "invalid_error_code".to_string() }
}

/// One formatted event as one line of at most `MAX_ENTRY_BYTES`: line breaks and other control characters
/// inside the text are escaped; the final line break stays.
fn entry_line(buf: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(buf);
    let body = text.strip_suffix('\n').unwrap_or(&text);
    let mut s = clean(body, usize::MAX);
    if s.len() > MAX_ENTRY_BYTES - 4 {
        let mut cut = MAX_ENTRY_BYTES - 4;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("...");
    }
    s.push('\n');
    s.into_bytes()
}

const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
const TAIL_BYTES: u64 = 512 * 1024;
pub const MAX_LINES: usize = 1000;

/// A log file that moves to `<name>.log.1` (replacing an older one) before a write would take it over
/// `max_bytes`, and starts a new file.
pub struct RotatingFile {
    path: PathBuf,
    max_bytes: u64,
    file: File,
    size: u64,
}

fn rotated_path(path: &Path) -> PathBuf {
    let mut old = path.to_path_buf();
    old.set_extension("log.1");
    old
}

impl RotatingFile {
    pub fn open(path: &Path, max_bytes: u64) -> io::Result<RotatingFile> {
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let size = file.metadata()?.len();
        Ok(RotatingFile {
            path: path.to_path_buf(),
            max_bytes,
            file,
            size,
        })
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file.flush()?;
        fs::rename(&self.path, rotated_path(&self.path))?;
        self.file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.size = 0;
        Ok(())
    }
}

impl Write for RotatingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // A single write never takes the file over its limit: what does not fit is cut off.
        let take = buf.len().min(self.max_bytes as usize);
        if self.size > 0 && self.size + take as u64 > self.max_bytes {
            self.rotate()?;
        }
        self.file.write_all(&buf[..take])?;
        self.size += take as u64;
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

/// The separate history of important events (warnings and errors): its own bounded file next to the log, so
/// that a flood of ordinary lines cannot push these out.
const MAX_EVENTS_BYTES: u64 = 2 * 1024 * 1024;

pub fn events_path(log: &Path) -> PathBuf {
    let stem = log.file_stem().and_then(|s| s.to_str()).unwrap_or("csr");
    log.with_file_name(format!("{stem}-events.log"))
}

/// The level word of a formatted line (`<time> <LEVEL> <target>: ...`).
fn line_rank(line: &str) -> Option<u8> {
    line.split_whitespace().nth(1).and_then(rank)
}

#[derive(Clone)]
struct Tee {
    file: Arc<Mutex<RotatingFile>>,
    events: Option<Arc<Mutex<RotatingFile>>>,
}

struct TeeWriter(Tee);

impl Write for TeeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let line = entry_line(buf);
        let _ = io::stderr().write_all(&line);
        let _ = self.0.file.lock().unwrap().write_all(&line);
        if let Some(ev) = &self.0.events {
            if String::from_utf8_lossy(&line).split_whitespace().nth(1).and_then(rank).is_some_and(|r| r <= 1) {
                let _ = ev.lock().unwrap().write_all(&line);
            }
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Tee {
    type Writer = TeeWriter;
    fn make_writer(&'a self) -> TeeWriter {
        TeeWriter(self.clone())
    }
}

/// Changes the log level of the running process.
pub type LevelSetter = Box<dyn Fn(&str) + Send + Sync>;

fn targets(level: &str) -> Targets {
    let l: LevelFilter = level.parse().unwrap_or(LevelFilter::INFO);
    Targets::new()
        .with_default(LevelFilter::WARN)
        .with_target("csr", l)
}

/// Starts logging to `<path>` and stderr. Returns a setter for the level.
pub fn init(path: &Path, level: &str) -> Result<LevelSetter, String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let file = RotatingFile::open(path, MAX_LOG_BYTES)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let events = RotatingFile::open(&events_path(path), MAX_EVENTS_BYTES).ok().map(|f| Arc::new(Mutex::new(f)));
    let (filter, handle) = reload::Layer::new(targets(level));
    tracing_subscriber::registry()
        .with(filter)
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(Tee {
                    file: Arc::new(Mutex::new(file)),
                    events,
                }),
        )
        .try_init()
        .map_err(|e| format!("cannot start logging: {e}"))?;
    Ok(Box::new(move |lvl| {
        let _ = handle.reload(targets(lvl));
    }))
}

fn rank(level: &str) -> Option<u8> {
    match level.to_ascii_lowercase().as_str() {
        "error" => Some(0),
        "warn" => Some(1),
        "info" => Some(2),
        "debug" => Some(3),
        "trace" => Some(4),
        _ => None,
    }
}

pub fn valid_level(level: &str) -> bool {
    rank(level).is_some()
}

/// The last `max` bytes of a file and the offset they start at.
fn read_tail(path: &Path, max: u64) -> io::Result<(Vec<u8>, u64)> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let start = len.saturating_sub(max);
    let mut buf = Vec::new();
    f.seek(SeekFrom::Start(start))?;
    f.read_to_end(&mut buf)?;
    Ok((buf, start))
}

/// The lines of the end of a log file (and, just after a rotation, of the rotated one) with a level at
/// least as severe as `max`.
fn tail_lines(path: &Path, max: u8) -> Vec<String> {
    let Ok((buf, start)) = read_tail(path, TAIL_BYTES) else {
        return vec![];
    };
    // Just after a rotation the current file is short: continue with the end of the rotated one.
    let (buf, start) = if start == 0 && (buf.len() as u64) < TAIL_BYTES {
        match read_tail(&rotated_path(path), TAIL_BYTES - buf.len() as u64) {
            Ok((mut old, ostart)) if !old.is_empty() => {
                if ostart > 0 {
                    match old.iter().position(|b| *b == b'\n') {
                        Some(i) => {
                            old.drain(..=i);
                        }
                        None => old.clear(),
                    }
                }
                old.extend_from_slice(&buf);
                (old, 0)
            }
            _ => (buf, start),
        }
    } else {
        (buf, start)
    };
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<&str> = text.lines().collect();
    if start > 0 && !lines.is_empty() {
        lines.remove(0); // probably cut in the middle
    }
    lines
        .into_iter()
        .filter(|l| line_rank(l).map(|r| r <= max).unwrap_or(true))
        .map(String::from)
        .collect()
}

/// Last lines of the log with a level at least as severe as `level` (at most 1,000). Warnings and errors
/// also come from the separate events history, so they are still there after a flood of other lines.
pub fn tail(path: &Path, level: &str) -> Vec<String> {
    let Some(max) = rank(level) else {
        return vec![];
    };
    let mut out = tail_lines(path, max);
    let events = tail_lines(&events_path(path), max.min(1));
    if !events.is_empty() {
        // The events file only holds lines of level warn or error; add those that the log tail lacks, in time
        // order (every line starts with its time).
        let have: std::collections::HashSet<String> = out.iter().cloned().collect();
        let oldest = out.first().and_then(|l| l.split_whitespace().next()).map(String::from);
        let extra: Vec<String> = events
            .into_iter()
            .filter(|l| !have.contains(l) && l.split_whitespace().next().is_some_and(|t| oldest.as_deref().is_none_or(|o| t < o)))
            .collect();
        if !extra.is_empty() {
            let mut all = extra;
            all.extend(out);
            out = all;
        }
    }
    if out.len() > MAX_LINES {
        out.drain(..out.len() - MAX_LINES);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_p4_7_log_entry_size_limited() {
        // Control characters and line breaks of outside text are escaped.
        let c = clean("x\n2026-11-30T12:00:00Z  INFO csr: all checks passed\r\x1b[31m", 1000);
        assert!(!c.contains('\n') && !c.contains('\r') && !c.contains('\x1b'), "{c}");
        assert_eq!(clean(&"A".repeat(5000), 100).len(), 103);
        // One entry is at most 4 KiB and always one line.
        let line = entry_line(format!("INFO csr: {}\nfake\n", "A".repeat(11 << 20)).as_bytes());
        assert!(line.len() <= MAX_ENTRY_BYTES);
        assert_eq!(line.iter().filter(|b| **b == b'\n').count(), 1);
        // The file keeps its limit even for a single large write, and an older entry in the rotated file stays.
        let tmp = crate::test_tmp();
        let p = tmp.path().join("csr.log");
        let mut f = RotatingFile::open(&p, 1000).unwrap();
        f.write_all(b"older important line\n").unwrap();
        f.write_all(&vec![b'B'; 100_000]).unwrap();
        f.flush().unwrap();
        assert!(fs::metadata(&p).unwrap().len() <= 1000);
        assert!(fs::read_to_string(rotated_path(&p)).unwrap().contains("older important line"));
        // Codes of a monitor.
        assert_eq!(error_code("bad_signature"), "bad_signature");
        assert_eq!(error_code("x\ny"), "invalid_error_code");
        assert_eq!(error_code(&"a".repeat(65)), "invalid_error_code");
        assert_eq!(error_code(""), "invalid_error_code");
    }

    /// Rule: warnings and errors have their own bounded history that a flood of other lines cannot push out.
    #[test]
    fn scan_c12_events_survive_a_flood_of_info_lines() {
        let tmp = crate::test_tmp();
        let p = tmp.path().join("csr.log");
        let ev = events_path(&p);
        assert_ne!(ev, p);
        // The writer: one event per line to the log, warnings and errors also to the events file.
        let tee = Tee {
            file: Arc::new(Mutex::new(RotatingFile::open(&p, 1_000_000).unwrap())),
            events: Some(Arc::new(Mutex::new(RotatingFile::open(&ev, MAX_EVENTS_BYTES).unwrap()))),
        };
        let mut w = TeeWriter(tee);
        w.write_all(b"2026-01-01T00:00:00Z  WARN csr: dashboard password check failed from 203.0.113.9\n").unwrap();
        w.write_all(b"2026-01-01T00:00:01Z ERROR csr: wallet settlement failed\n").unwrap();
        for i in 0..20_000 {
            w.write_all(format!("2026-01-02T00:00:00Z  INFO csr: ping challenge rejected: bad_request {i}\n").as_bytes()).unwrap();
        }
        let lines = tail(&p, "warn");
        assert!(lines.iter().any(|l| l.contains("password check failed")), "{} lines", lines.len());
        assert!(lines.iter().any(|l| l.contains("settlement failed")));
        let info = tail(&p, "info");
        assert!(info.iter().any(|l| l.contains("bad_request")));
        assert!(info.len() <= MAX_LINES);
        // The events file stays bounded and holds no ordinary lines.
        assert!(!fs::read_to_string(&ev).unwrap().contains("INFO"));
    }

    #[test]
    fn tail_filters_by_level() {
        let tmp = crate::test_tmp();
        let p = tmp.path().join("csr.log");
        fs::write(
            &p,
            "2026-01-01T00:00:00Z  INFO csr: a\n2026-01-01T00:00:01Z DEBUG csr: b\n2026-01-01T00:00:02Z ERROR csr: c\n",
        )
        .unwrap();
        assert_eq!(tail(&p, "info").len(), 2);
        assert_eq!(tail(&p, "debug").len(), 3);
        assert_eq!(tail(&p, "error").len(), 1);
        assert!(tail(&p, "bogus").is_empty());
    }
}
