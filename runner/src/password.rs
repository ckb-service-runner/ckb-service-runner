//! Dashboard password: argon2id hashing and `csr set-password`.

use argon2::password_hash::{
    rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
};
use argon2::Argon2;
use std::io::{BufRead, Write};
use std::path::Path;

pub fn hash(password: &str) -> Result<String, String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| format!("hashing failed: {e}"))
}

use zeroize::Zeroizing;

fn read_line() -> Result<Zeroizing<String>, String> {
    let mut line = Zeroizing::new(String::new());
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|e| format!("cannot read password: {e}"))?;
    let end = line.trim_end_matches(['\n', '\r']).len();
    line.truncate(end);
    Ok(line)
}

const NO_HIDE: &str = "cannot hide the input on this terminal: use --password-stdin instead";

/// Terminal echo is off while this guard lives; dropping it restores the saved mode, also after an error.
#[cfg(unix)]
struct NoEcho {
    fd: libc::c_int,
    saved: libc::termios,
}

#[cfg(unix)]
impl NoEcho {
    fn new(fd: libc::c_int) -> Result<NoEcho, String> {
        // SAFETY: plain libc calls on a file descriptor with a zero-initialised termios that tcgetattr fills.
        unsafe {
            if libc::isatty(fd) != 1 {
                return Err(NO_HIDE.into());
            }
            let mut t: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut t) != 0 {
                return Err(NO_HIDE.into());
            }
            let saved = t;
            t.c_lflag &= !libc::ECHO;
            t.c_lflag |= libc::ECHONL;
            if libc::tcsetattr(fd, libc::TCSAFLUSH, &t) != 0 {
                return Err(NO_HIDE.into());
            }
            Ok(NoEcho { fd, saved })
        }
    }
}

#[cfg(unix)]
impl Drop for NoEcho {
    fn drop(&mut self) {
        // SAFETY: restores the mode saved in `new`.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSAFLUSH, &self.saved);
        }
    }
}

#[cfg(windows)]
mod console {
    use std::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        pub fn GetStdHandle(n: u32) -> *mut c_void;
        pub fn GetConsoleMode(h: *mut c_void, mode: *mut u32) -> i32;
        pub fn SetConsoleMode(h: *mut c_void, mode: u32) -> i32;
    }
    pub const STD_INPUT_HANDLE: u32 = -10i32 as u32;
    pub const ENABLE_ECHO_INPUT: u32 = 0x0004;
}

/// Console echo is off while this guard lives (Windows).
#[cfg(windows)]
struct NoEcho {
    handle: *mut std::ffi::c_void,
    saved: u32,
}

#[cfg(windows)]
impl NoEcho {
    fn new() -> Result<NoEcho, String> {
        // SAFETY: kernel32 calls on the standard input handle.
        unsafe {
            let handle = console::GetStdHandle(console::STD_INPUT_HANDLE);
            let mut saved = 0u32;
            if handle.is_null() || console::GetConsoleMode(handle, &mut saved) == 0 {
                return Err(NO_HIDE.into());
            }
            if console::SetConsoleMode(handle, saved & !console::ENABLE_ECHO_INPUT) == 0 {
                return Err(NO_HIDE.into());
            }
            Ok(NoEcho { handle, saved })
        }
    }
}

#[cfg(windows)]
impl Drop for NoEcho {
    fn drop(&mut self) {
        // SAFETY: restores the mode saved in `new`.
        unsafe {
            console::SetConsoleMode(self.handle, self.saved);
        }
    }
}

/// Hides the typed input with the terminal functions of the operating system (no other program is started).
/// If the input cannot be hidden it stops and points to `--password-stdin`.
fn prompt(label: &str) -> Result<Zeroizing<String>, String> {
    #[cfg(unix)]
    let guard = NoEcho::new(0)?;
    #[cfg(windows)]
    let guard = NoEcho::new()?;
    #[cfg(not(any(unix, windows)))]
    return Err(NO_HIDE.into());
    #[cfg(any(unix, windows))]
    {
        eprint!("{label}");
        let _ = std::io::stderr().flush();
        let r = read_line();
        drop(guard);
        eprintln!();
        r
    }
}

/// Stores an argon2id hash of a new password in the config file.
pub fn set_password(config_path: &Path, from_stdin: bool) -> Result<(), String> {
    let pw = if from_stdin {
        read_line()?
    } else {
        let a = prompt("New dashboard password: ")?;
        let b = prompt("Repeat password: ")?;
        if *a != *b {
            return Err("passwords do not match".into());
        }
        a
    };
    if pw.is_empty() {
        return Err("the password must not be empty".into());
    }
    let new_hash = hash(&pw)?;
    drop(pw);
    let saved = store_hash(config_path, &new_hash)?;
    eprintln!("password stored in {}", config_path.display());
    if dashboard_is_listening(&saved.dashboard.bind) {
        eprintln!(
            "CSR is running: it loads the new password within a few seconds and ends all dashboard sessions \
             (log in again). If it still accepts the old password after a minute, restart the service."
        );
    }
    Ok(())
}

/// Stores a password hash: the file is read again under the lock between processes, and only the hash changes.
pub fn store_hash(config_path: &Path, new_hash: &str) -> Result<crate::config::Config, String> {
    crate::config::Config::update_file(config_path, |c| {
        c.dashboard.password_hash = new_hash.to_string();
        Ok(())
    })
}

/// A dashboard answers on the configured address (a running service). Loopback and wildcard addresses are
/// tried on loopback; nothing is sent.
fn dashboard_is_listening(bind: &str) -> bool {
    let Ok(mut addr) = bind.parse::<std::net::SocketAddr>() else {
        return false;
    };
    if addr.ip().is_unspecified() {
        addr.set_ip(std::net::Ipv4Addr::LOCALHOST.into());
    }
    std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(300)).is_ok()
}

pub fn verify(password: &str, phc: &str) -> bool {
    #[cfg(test)]
    let _running = gauge::start(phc);
    PasswordHash::new(phc)
        .map(|h| {
            Argon2::default()
                .verify_password(password.as_bytes(), &h)
                .is_ok()
        })
        .unwrap_or(false)
}

/// Counts the password checks that really run, per stored hash, so that parallel tests do not mix.
#[cfg(test)]
pub mod gauge {
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default, Clone, Copy, Debug)]
    pub struct Counts {
        pub running: usize,
        pub peak: usize,
        pub started: usize,
    }

    static ALL: Mutex<Option<HashMap<String, Counts>>> = Mutex::new(None);

    pub struct Running(String);

    pub fn start(phc: &str) -> Running {
        let mut g = ALL.lock().unwrap();
        let c = g.get_or_insert_with(HashMap::new).entry(phc.to_string()).or_default();
        c.running += 1;
        c.started += 1;
        c.peak = c.peak.max(c.running);
        Running(phc.to_string())
    }

    impl Drop for Running {
        fn drop(&mut self) {
            ALL.lock().unwrap().as_mut().unwrap().get_mut(&self.0).unwrap().running -= 1;
        }
    }

    pub fn of(phc: &str) -> Counts {
        ALL.lock().unwrap().as_ref().and_then(|m| m.get(phc).copied()).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_p2_7_prompt_uses_no_external_program() {
        // The prompt source starts no process: the program names are built here so that this text does not match itself.
        let src = include_str!("password.rs");
        let body = &src[..src.find("#[cfg(test)]").unwrap()];
        for bad in ["Command", &format!("{}{}", "st", "ty"), "process::"] {
            assert!(!body.contains(bad), "password.rs must not use {bad}");
        }
        assert!(body.contains("tcsetattr") && body.contains("SetConsoleMode"));
        assert!(body.contains("--password-stdin"));
    }

    #[cfg(unix)]
    #[test]
    fn audit_p2_7_prompt_hides_input_and_restores_the_terminal() {
        // A pseudo terminal stands in for the user's terminal.
        let (mut master, mut slave) = (0, 0);
        // SAFETY: openpty fills the two descriptors; they are closed at the end.
        unsafe {
            assert_eq!(
                libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null(), std::ptr::null()),
                0
            );
            let echo = |fd| {
                let mut t: libc::termios = std::mem::zeroed();
                libc::tcgetattr(fd, &mut t);
                t.c_lflag & libc::ECHO != 0
            };
            assert!(echo(slave));
            {
                let _g = NoEcho::new(slave).unwrap();
                assert!(!echo(slave), "echo is off while the guard lives");
            }
            assert!(echo(slave), "echo is restored when the guard ends");
            // A descriptor that is not a terminal is refused with a pointer to --password-stdin.
            let mut p = [0; 2];
            assert_eq!(libc::pipe(p.as_mut_ptr()), 0);
            let e = NoEcho::new(p[0]).err().unwrap();
            assert!(e.contains("--password-stdin"));
            for fd in [master, slave, p[0], p[1]] {
                libc::close(fd);
            }
        }
    }

    #[test]
    fn hash_and_verify() {
        let h = hash("secret").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify("secret", &h));
        assert!(!verify("other", &h));
        assert!(!verify("secret", ""));
    }
}
