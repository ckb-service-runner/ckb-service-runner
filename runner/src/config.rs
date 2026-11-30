//! Config model (`csr.toml`) and validation.

use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    pub network: String,
    pub node: NodeCfg,
    pub dashboard: DashboardCfg,
    pub ranking: RankingCfg,
    pub monitor: MonitorCfg,
    /// Several monitors (`[[monitors]]`); excludes the old one-entry `[monitor]` section.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub monitors: Vec<MonitorCfg>,
    pub runtime: RuntimeCfg,
    pub limits: LimitsCfg,
    pub storage: StorageCfg,
    pub logging: LoggingCfg,
    pub payout: PayoutCfg,
    pub registry: RegistryCfg,
    pub catalog: CatalogCfg,
    /// Only valid with `network = "devnet"` (debug builds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub devnet: Option<DevnetCfg>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DevnetCfg {
    /// Path to `deployments/devnet.json` written by `csr-dev deploy-contracts`.
    pub deployments: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct NodeCfg {
    pub rpc_url: String,
    pub node_type: String,
    /// The CKB node's P2P secret key (`<ckb data dir>/network/secret_key`), read only; empty = off.
    pub p2p_key_file: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct DashboardCfg {
    pub bind: String,
    pub password_hash: String,
    /// Dashboard URL of this machine's other instance (testnet <-> mainnet, D32); empty = none.
    pub peer_url: String,
    /// Addresses of reverse proxies whose `X-Forwarded-For` header is believed (empty = the header is ignored).
    pub trusted_proxies: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct RankingCfg {
    pub join: bool,
    pub ping_mode: String,
    pub ping_bind: String,
    /// Public URL of the ping listener (`https://host:port` or `http://host:port`, at most 128 bytes),
    /// written into the registry cell (`endpoint`) so that the monitor can call the runner; empty = none.
    pub public_endpoint: String,
    /// Addresses of reverse proxies in front of the ping listener (empty = none). Only for connections from
    /// these addresses the client address is taken from `X-Forwarded-For`.
    pub trusted_proxies: Vec<String>,
}

fn check_monitor(name: &str, m: &MonitorCfg) -> Result<(), String> {
    if !m.url.is_empty() {
        let bad = || {
            format!(
                "{name}.url must use https (http only for loopback hosts), got \"{}\"",
                m.url
            )
        };
        let mu = url::Url::parse(&m.url).map_err(|_| bad())?;
        let ok = match mu.scheme() {
            "https" => mu.host_str().is_some(),
            "http" => is_loopback_host(mu.host_str().unwrap_or("")),
            _ => false,
        };
        if !ok {
            return Err(bad());
        }
    }
    if !m.pubkey.is_empty() {
        parse_pubkey(&m.pubkey).map_err(|e| format!("{name}.pubkey: {e}"))?;
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Default)]
#[serde(deny_unknown_fields, default)]
pub struct MonitorCfg {
    pub url: String,
    pub pubkey: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct RuntimeCfg {
    pub enabled: bool,
    pub allowed_services: Vec<String>,
    pub min_ckb_per_mcycle: f64,
    /// A run starts only while `tip + expiry_margin < expiry_block` (blocks).
    pub expiry_margin: u64,
    /// The tip rate of a job counts at least this many cycles.
    pub min_job_cycles: u64,
    /// A transaction is final when its block is this deep and still on the main chain (blocks).
    pub confirmations: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsCfg {
    pub max_concurrent_jobs: u32,
    pub max_cycles_per_job: u64,
    pub max_vm_memory_mb: u32,
    pub max_job_wall_seconds: u32,
    pub pause_above_cpu_percent: u32,
    pub min_free_ram_mb: u64,
    pub min_free_disk_gb: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct StorageCfg {
    pub path: String,
    pub total_quota_mb: u64,
    pub per_service_quota_mb: u64,
}

/// Tips go into the runner wallet; `[payout]` only configures the automatic sweep to the operator.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct PayoutCfg {
    /// A7's anyone-can-pay args: still accepted so that A7 configs load, but ignored.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub lock_args: String,
    /// Full-format address (of the configured network) the sweep sends to; empty = no sweep.
    pub sweep_address: String,
    /// The sweep runs when the runner wallet holds at least this much.
    pub sweep_threshold_ckb: u64,
    /// What one sweep sends.
    pub sweep_amount_ckb: u64,
}

/// `[registry]`: the runner-owned registration.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct RegistryCfg {
    /// Renew the monitor's attestation automatically, 2 days before it expires (on by default; works
    /// whether the service runtime is on or off).
    pub auto_renew: bool,
}

impl Default for RegistryCfg {
    fn default() -> Self {
        RegistryCfg { auto_renew: true }
    }
}

impl Default for PayoutCfg {
    fn default() -> Self {
        PayoutCfg {
            lock_args: String::new(),
            sweep_address: String::new(),
            sweep_threshold_ckb: 1500,
            sweep_amount_ckb: 1000,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct LoggingCfg {
    pub level: String,
}

/// The on-chain service catalog (`catalog.rs`).
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields, default)]
pub struct CatalogCfg {
    pub enabled: bool,
    pub scan_hours: u64,
}

impl Default for CatalogCfg {
    fn default() -> Self {
        CatalogCfg {
            enabled: true,
            scan_hours: 24,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            network: "testnet".into(),
            node: NodeCfg::default(),
            dashboard: DashboardCfg::default(),
            ranking: RankingCfg::default(),
            monitor: MonitorCfg::default(),
            monitors: Vec::new(),
            runtime: RuntimeCfg::default(),
            limits: LimitsCfg::default(),
            storage: StorageCfg::default(),
            logging: LoggingCfg::default(),
            payout: PayoutCfg::default(),
            registry: RegistryCfg::default(),
            catalog: CatalogCfg::default(),
            devnet: None,
        }
    }
}
impl Default for NodeCfg {
    fn default() -> Self {
        NodeCfg {
            rpc_url: "http://127.0.0.1:8114".into(),
            node_type: "auto".into(),
            p2p_key_file: String::new(),
        }
    }
}
impl Default for DashboardCfg {
    fn default() -> Self {
        DashboardCfg {
            bind: "127.0.0.1:8130".into(),
            password_hash: String::new(),
            peer_url: String::new(),
            trusted_proxies: Vec::new(),
        }
    }
}
impl Default for RankingCfg {
    fn default() -> Self {
        RankingCfg {
            join: true,
            ping_mode: "inbound".into(),
            ping_bind: "0.0.0.0:8131".into(),
            public_endpoint: String::new(),
            trusted_proxies: Vec::new(),
        }
    }
}
impl Default for RuntimeCfg {
    fn default() -> Self {
        RuntimeCfg {
            enabled: false,
            allowed_services: Vec::new(),
            min_ckb_per_mcycle: 0.0,
            expiry_margin: 30,
            min_job_cycles: 1_000_000,
            confirmations: 24,
        }
    }
}
impl Default for LimitsCfg {
    fn default() -> Self {
        LimitsCfg {
            max_concurrent_jobs: 2,
            max_cycles_per_job: 70_000_000,
            max_vm_memory_mb: 4,
            max_job_wall_seconds: 30,
            pause_above_cpu_percent: 85,
            min_free_ram_mb: 1024,
            min_free_disk_gb: 10,
        }
    }
}
impl Default for StorageCfg {
    fn default() -> Self {
        StorageCfg {
            path: "service_data".into(),
            total_quota_mb: 256,
            per_service_quota_mb: 64,
        }
    }
}
impl Default for LoggingCfg {
    fn default() -> Self {
        LoggingCfg {
            level: "info".into(),
        }
    }
}

/// `dashboard.peer_url`: empty, or `http://` / `https://` with a non-empty rest, no whitespace, ≤ 200 bytes.
pub fn validate_peer_url(u: &str) -> Result<(), String> {
    if u.is_empty() {
        return Ok(());
    }
    let rest = u
        .strip_prefix("http://")
        .or_else(|| u.strip_prefix("https://"));
    if u.len() > 200 || u.chars().any(char::is_whitespace) || rest.map_or(true, str::is_empty) {
        return Err(format!(
            "dashboard.peer_url must be empty or an http(s) URL of at most 200 bytes, got \"{u}\""
        ));
    }
    Ok(())
}

fn one_of(what: &str, v: &str, allowed: &[&str]) -> Result<(), String> {
    if allowed.contains(&v) {
        Ok(())
    } else {
        Err(format!(
            "{what} must be one of {}, got \"{v}\"",
            allowed.join(", ")
        ))
    }
}

fn range(what: &str, v: u64, lo: u64, hi: u64) -> Result<(), String> {
    if (lo..=hi).contains(&v) {
        Ok(())
    } else {
        Err(format!("{what} must be in {lo}..={hi}, got {v}"))
    }
}

/// Longest `endpoint` the registry accepts (`spec/registry.md` §2).
pub const MAX_ENDPOINT_LEN: usize = 128;

/// `ranking.public_endpoint`: empty, or an `https://host:port` / `http://host:port` URL of at most 128
/// bytes without user info, path, query or fragment.
fn check_public_endpoint(e: &str) -> Result<(), String> {
    if e.is_empty() {
        return Ok(());
    }
    let bad = |why: &str| format!("ranking.public_endpoint {why}, got \"{e}\"");
    if e.len() > MAX_ENDPOINT_LEN {
        return Err(bad("must be at most 128 bytes"));
    }
    if !e.starts_with("https://") && !e.starts_with("http://") {
        return Err(bad("must start with https:// or http://"));
    }
    let u = url::Url::parse(e).map_err(|err| bad(&format!("is not a valid URL ({err})")))?;
    if u.host_str().unwrap_or("").is_empty()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
        || e.ends_with('/')
        || !matches!(u.path(), "" | "/")
    {
        return Err(bad("must be scheme://host:port only"));
    }
    Ok(())
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

impl Config {
    /// True when `new` differs in a setting that only takes effect after a restart.
    pub fn needs_restart(&self, new: &Config) -> bool {
        self.network != new.network
            || self.dashboard.bind != new.dashboard.bind
            || self.node.rpc_url != new.node.rpc_url
            || self.node.p2p_key_file != new.node.p2p_key_file
            || self.ranking.ping_bind != new.ranking.ping_bind
            || self.ranking.join != new.ranking.join
            || self.ranking.ping_mode != new.ranking.ping_mode
    }

    /// Parses TOML text and validates it.
    /// The effective monitor list: `[[monitors]]`, else the old `[monitor]` values, else the
    /// network's reference monitor. Empty fields of an entry take the network default.
    pub fn monitors(&self) -> Vec<MonitorCfg> {
        let d = crate::network::NetworkDefaults::for_network(&self.network);
        let list = if self.monitors.is_empty() {
            vec![self.monitor.clone()]
        } else {
            self.monitors.clone()
        };
        list.into_iter()
            .map(|m| MonitorCfg {
                url: if m.url.is_empty() { d.monitor_url.clone() } else { m.url },
                pubkey: if m.pubkey.is_empty() { d.monitor_pubkey.clone() } else { m.pubkey },
            })
            .collect()
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let cfg: Config = toml::from_str(text).map_err(|e| format!("invalid config: {e}"))?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Loads a config file; a missing file yields the defaults.
    pub fn load(path: &Path) -> Result<Config, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => Config::parse(&text),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let cfg = Config::default();
                cfg.validate()?;
                Ok(cfg)
            }
            Err(e) => Err(format!("cannot read {}: {e}", path.display())),
        }
    }

    /// Reads a config file without validating it (missing file = defaults).
    pub fn load_unvalidated(path: &Path) -> Result<Config, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|e| format!("invalid config: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("cannot read {}: {e}", path.display())),
        }
    }

    /// Atomically writes the config (mode 0600, it may hold the password hash).
    /// An existing file is kept as `<path>.bak`.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;
        let text =
            toml::to_string_pretty(self).map_err(|e| format!("cannot serialise config: {e}"))?;
        let err = |what: &str, e: std::io::Error| format!("{what} {}: {e}", path.display());
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|e| err("cannot create directory for", e))?;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let tmp = path.with_file_name(format!("{name}.tmp"));
        let mut bak = path.as_os_str().to_owned();
        bak.push(".bak");
        let write = || -> std::io::Result<()> {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            opts.mode(0o600);
            let mut f = opts.open(&tmp)?;
            f.write_all(text.as_bytes())?;
            f.sync_all()?;
            if path.exists() {
                std::fs::copy(path, &bak)?;
            }
            std::fs::rename(&tmp, path)
        };
        write().map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            err("cannot write", e)
        })
    }

    /// Changes the config file under a lock that works between processes: the file is read again after the lock
    /// is taken, `change` edits only what it needs, and the result is validated and saved. Returns what was saved.
    /// Every writer (CLI, dashboard, service actions) goes through here, so one writer never restores
    /// values another one changed.
    pub fn update_file(
        path: &Path,
        change: impl FnOnce(&mut Config) -> Result<(), String>,
    ) -> Result<Config, String> {
        let _lock = FileLock::take(path)?;
        let mut cfg = Config::load_unvalidated(path)?;
        change(&mut cfg)?;
        cfg.validate()?;
        cfg.save(path)?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), String> {
        if cfg!(debug_assertions) {
            one_of("network", &self.network, &["testnet", "mainnet", "devnet"])?;
        } else {
            one_of("network", &self.network, &["testnet", "mainnet"])?;
        }
        match (&self.devnet, self.network == "devnet") {
            (Some(d), true) if d.deployments.trim().is_empty() => {
                return Err("devnet.deployments must not be empty".into());
            }
            (Some(_), false) => {
                return Err("[devnet] is only valid with network = \"devnet\"".into());
            }
            _ => {}
        }
        one_of(
            "node.node_type",
            &self.node.node_type,
            &["auto", "ckb", "neuron"],
        )?;
        one_of(
            "ranking.ping_mode",
            &self.ranking.ping_mode,
            &["inbound", "outbound", "both"],
        )?;
        validate_peer_url(&self.dashboard.peer_url)?;
        if self.dashboard.trusted_proxies.len() > 16 {
            return Err("dashboard.trusted_proxies has at most 16 entries".into());
        }
        for p in &self.dashboard.trusted_proxies {
            if p.parse::<std::net::IpAddr>().is_err() {
                return Err(format!("dashboard.trusted_proxies: \"{}\" is not an IP address", p.chars().take(64).collect::<String>()));
            }
        }
        if self.ranking.trusted_proxies.len() > 16 {
            return Err("ranking.trusted_proxies has at most 16 entries".into());
        }
        for p in &self.ranking.trusted_proxies {
            if p.parse::<std::net::IpAddr>().is_err() {
                return Err(format!("ranking.trusted_proxies: \"{}\" is not an IP address", p.chars().take(64).collect::<String>()));
            }
        }
        one_of(
            "logging.level",
            &self.logging.level,
            &["error", "warn", "info", "debug", "trace"],
        )?;

        let u = url::Url::parse(&self.node.rpc_url)
            .map_err(|e| format!("node.rpc_url is not a valid URL: {e}"))?;
        let host = u.host_str().unwrap_or("");
        if u.scheme() != "http" || !is_loopback_host(host) {
            return Err(format!(
                "node.rpc_url must be http and point to localhost (127.0.0.1, localhost or [::1]), got \"{}\"",
                self.node.rpc_url
            ));
        }

        let dash: SocketAddr = self
            .dashboard
            .bind
            .parse()
            .map_err(|e| format!("dashboard.bind is not a valid address: {e}"))?;
        if !dash.ip().is_loopback() && self.dashboard.password_hash.is_empty() {
            return Err("dashboard.bind is not loopback: a dashboard password is required (csr set-password)".into());
        }
        self.ranking
            .ping_bind
            .parse::<SocketAddr>()
            .map_err(|e| format!("ranking.ping_bind is not a valid address: {e}"))?;
        check_public_endpoint(&self.ranking.public_endpoint)?;

        if !self.monitors.is_empty() && self.monitor != MonitorCfg::default() {
            return Err("set either [monitor] or [[monitors]], not both".into());
        }
        check_monitor("monitor", &self.monitor)?;
        for (i, m) in self.monitors.iter().enumerate() {
            check_monitor(&format!("monitors[{i}]"), m)?;
        }

        if !self.runtime.min_ckb_per_mcycle.is_finite() || self.runtime.min_ckb_per_mcycle < 0.0 {
            return Err("runtime.min_ckb_per_mcycle must be >= 0".into());
        }
        range("runtime.expiry_margin", self.runtime.expiry_margin, 10, 100_000)?;
        range("runtime.min_job_cycles", self.runtime.min_job_cycles, 1, 1_000_000_000_000)?;
        range("runtime.confirmations", self.runtime.confirmations, 1, 1000)?;

        let l = &self.limits;
        range(
            "limits.max_concurrent_jobs",
            l.max_concurrent_jobs.into(),
            1,
            64,
        )?;
        range(
            "limits.max_cycles_per_job",
            l.max_cycles_per_job,
            1,
            u64::MAX,
        )?;
        if l.max_vm_memory_mb != 4 {
            return Err("limits.max_vm_memory_mb must be 4 (only 4 MiB is supported)".into());
        }
        range(
            "limits.max_job_wall_seconds",
            l.max_job_wall_seconds.into(),
            1,
            3600,
        )?;
        range(
            "limits.pause_above_cpu_percent",
            l.pause_above_cpu_percent.into(),
            1,
            100,
        )?;

        range("limits.min_free_ram_mb", l.min_free_ram_mb, 0, 1_048_576)?;
        range("limits.min_free_disk_gb", l.min_free_disk_gb, 0, 100_000)?;
        range("storage.total_quota_mb", self.storage.total_quota_mb, 1, 1_000_000)?;
        range(
            "storage.per_service_quota_mb",
            self.storage.per_service_quota_mb,
            1,
            u64::MAX,
        )?;
        range("catalog.scan_hours", self.catalog.scan_hours, 1, 168)?;
        for h in &self.runtime.allowed_services {
            let ok = h.strip_prefix("0x").is_some_and(|x| {
                x.len() == 64 && x.bytes().all(|b| b.is_ascii_hexdigit())
            });
            if !ok {
                return Err(format!(
                    "runtime.allowed_services entries must be 0x + 64 hex chars (a service ID), got \"{h}\""
                ));
            }
        }
        if self.storage.per_service_quota_mb > self.storage.total_quota_mb {
            return Err("storage.per_service_quota_mb must be <= storage.total_quota_mb".into());
        }
        self.payout.validate(&self.network)?;
        Ok(())
    }
}

impl PayoutCfg {
    fn validate(&self, network: &str) -> Result<(), String> {
        if !self.sweep_address.is_empty() {
            crate::address::decode(network, &self.sweep_address)
                .map_err(|e| format!("payout.sweep_address: {e}"))?;
        }
        if self.sweep_amount_ckb < 61 {
            return Err(format!(
                "payout.sweep_amount_ckb must be at least 61 (a cell needs 61 CKB), got {}",
                self.sweep_amount_ckb
            ));
        }
        if self.sweep_amount_ckb > 1_000_000_000 {
            return Err(format!(
                "payout.sweep_amount_ckb must be at most 1000000000, got {}",
                self.sweep_amount_ckb
            ));
        }
        if self.sweep_threshold_ckb < self.sweep_amount_ckb.saturating_add(100) {
            return Err(format!(
                "payout.sweep_threshold_ckb must be at least payout.sweep_amount_ckb + 100 ({}), got {}",
                self.sweep_amount_ckb.saturating_add(100),
                self.sweep_threshold_ckb
            ));
        }
        if self.sweep_threshold_ckb > 2_000_000_000 {
            return Err(format!(
                "payout.sweep_threshold_ckb must be at most 2000000000, got {}",
                self.sweep_threshold_ckb
            ));
        }
        Ok(())
    }

    /// The sweep target, `None` when no sweep address is set.
    pub fn sweep_address(&self) -> Option<&str> {
        Some(self.sweep_address.as_str()).filter(|s| !s.is_empty())
    }
}

/// Parses `0x` + 66 hex chars as a compressed secp256k1 public key.
pub fn parse_pubkey(s: &str) -> Result<secp256k1::PublicKey, String> {
    let h = s.strip_prefix("0x").ok_or("must start with 0x")?;
    if h.len() != 66 {
        return Err("must be 0x + 66 hex chars (compressed key)".into());
    }
    let bytes = hex::decode(h).map_err(|e| format!("invalid hex: {e}"))?;
    secp256k1::PublicKey::from_slice(&bytes).map_err(|e| format!("not a valid secp256k1 key: {e}"))
}

/// A lock between processes, held next to the config file while it is changed (`<config>.lock`).
struct FileLock {
    #[cfg(unix)]
    _file: std::fs::File,
    #[cfg(not(unix))]
    path: std::path::PathBuf,
}

impl FileLock {
    fn take(config: &Path) -> Result<FileLock, String> {
        let name = config.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let path = config.with_file_name(format!("{name}.lock"));
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }
        let err = |e: std::io::Error| format!("cannot lock {}: {e}", path.display());
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::OpenOptionsExt;
            let file = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(&path)
                .map_err(err)?;
            // SAFETY: flock on a descriptor that stays open as long as the guard lives.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } != 0 {
                return Err(err(std::io::Error::last_os_error()));
            }
            Ok(FileLock { _file: file })
        }
        #[cfg(not(unix))]
        {
            let start = std::time::Instant::now();
            loop {
                match std::fs::OpenOptions::new().write(true).create_new(true).open(&path) {
                    Ok(_) => return Ok(FileLock { path }),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        // A lock older than a minute was left by a process that died.
                        let stale = std::fs::metadata(&path)
                            .and_then(|m| m.modified())
                            .ok()
                            .and_then(|t| t.elapsed().ok())
                            .is_some_and(|a| a > std::time::Duration::from_secs(60));
                        if stale {
                            let _ = std::fs::remove_file(&path);
                        } else if start.elapsed() > std::time::Duration::from_secs(15) {
                            return Err(format!("{} is locked by another process", path.display()));
                        } else {
                            std::thread::sleep(std::time::Duration::from_millis(50));
                        }
                    }
                    Err(e) => return Err(err(e)),
                }
            }
        }
    }
}

#[cfg(not(unix))]
impl Drop for FileLock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn peer_url_validation() {
        for ok in ["", "http://127.0.0.1:8140", "https://node.example:8140/"] {
            assert!(validate_peer_url(ok).is_ok(), "{ok}");
        }
        let long = format!("http://{}:1", "a".repeat(200));
        for bad in ["ftp://x:1", "127.0.0.1:8140", "http://", "https://", "http://a b:1", long.as_str()] {
            assert!(validate_peer_url(bad).is_err(), "{bad}");
        }
        let c = Config::parse("[dashboard]\npeer_url = \"http://127.0.0.1:8140\"").unwrap();
        assert_eq!(c.dashboard.peer_url, "http://127.0.0.1:8140");
        assert!(Config::parse("[dashboard]\npeer_url = \"nope\"").is_err());
    }

    #[test]
    fn auto_renew_is_on_by_default_and_can_be_switched_off() {
        assert!(Config::default().registry.auto_renew);
        assert!(Config::parse("").unwrap().registry.auto_renew);
        assert!(!Config::parse("[registry]\nauto_renew = false").unwrap().registry.auto_renew);
        assert!(Config::parse("[registry]\nauto_renw = false").is_err(), "unknown keys are refused");
    }
    use super::*;

    fn err(text: &str) -> String {
        Config::parse(text).unwrap_err()
    }

    #[test]
    fn defaults_are_valid() {
        Config::default().validate().unwrap();
        assert_eq!(Config::parse("").unwrap(), Config::default());
    }

    #[test]
    fn example_is_valid() {
        Config::parse(include_str!("../../config/csr.example.toml")).unwrap();
    }

    #[test]
    fn network_defaults_parse() {
        for n in ["testnet", "mainnet"] {
            let d = crate::network::NetworkDefaults::for_network(n);
            // D34: both networks ship their monitor (mainnet since 0.5.0).
            parse_pubkey(&d.monitor_pubkey).unwrap();
            assert!(d.monitor_url.starts_with("https://"), "{n}");
        }
    }

    #[test]
    fn unknown_keys_rejected() {
        assert!(Config::parse("foo = 1").is_err());
        assert!(Config::parse("[node]\nr2_guard = false").is_err());
        assert!(Config::parse("[guard]\nenabled = false").is_err());
    }

    #[test]
    fn rpc_url_rules() {
        assert!(err("[node]\nrpc_url = \"http://10.0.0.1:8114\"").contains("localhost"));
        assert!(err("[node]\nrpc_url = \"https://127.0.0.1:8114\"").contains("localhost"));
        Config::parse("[node]\nrpc_url = \"http://[::1]:8114\"").unwrap();
        Config::parse("[node]\nrpc_url = \"http://localhost:8114\"").unwrap();
    }

    #[test]
    fn public_endpoint_rules() {
        assert_eq!(Config::parse("").unwrap().ranking.public_endpoint, "");
        for ok in [
            "https://203.0.113.7:8131",
            "http://node.example.org:8131",
            "https://[2001:db8::1]:8131",
        ] {
            Config::parse(&format!("[ranking]\npublic_endpoint = \"{ok}\"")).unwrap();
        }
        let long = format!("https://{}.org:8131", "a".repeat(120));
        for bad in [
            "ftp://h:1",
            "203.0.113.7:8131",
            "https://h:8131/path",
            "https://h:8131?x=1",
            "https://user@h:8131",
            "https://",
            long.as_str(),
        ] {
            assert!(
                err(&format!("[ranking]\npublic_endpoint = \"{bad}\"")).contains("public_endpoint"),
                "{bad}"
            );
        }
    }

    #[test]
    fn enums_and_ranges() {
        assert!(Config::parse("network = \"regtest\"").is_err());
        assert!(Config::parse("[ranking]\nping_mode = \"x\"").is_err());
        assert!(Config::parse("[logging]\nlevel = \"loud\"").is_err());
        assert!(Config::parse("[node]\nnode_type = \"light\"").is_err());
        assert!(Config::parse("[limits]\nmax_concurrent_jobs = 0").is_err());
        assert!(Config::parse("[limits]\nmax_vm_memory_mb = 8").is_err());
        assert!(Config::parse("[limits]\nmax_job_wall_seconds = 3601").is_err());
        assert!(Config::parse("[limits]\npause_above_cpu_percent = 101").is_err());
        assert!(Config::parse("[limits]\nmax_cycles_per_job = 0").is_err());
        assert!(Config::parse("[runtime]\nmin_ckb_per_mcycle = -0.5").is_err());
        assert!(Config::parse("[runtime]\nexpiry_margin = 9").is_err());
        assert!(Config::parse("[runtime]\nexpiry_margin = 10\nmin_job_cycles = 1").is_ok());
        assert!(Config::parse("[runtime]\nmin_job_cycles = 0").is_err());
        assert_eq!(Config::default().runtime.confirmations, 24);
        assert!(Config::parse("[runtime]\nconfirmations = 0").is_err());
        assert!(Config::parse("[runtime]\nconfirmations = 1").is_ok());
        assert!(Config::parse("[storage]\nper_service_quota_mb = 999").is_err());
    }

    #[test]
    fn devnet_rules() {
        let dev = "network = \"devnet\"\n[devnet]\ndeployments = \"d.json\"";
        assert_eq!(Config::parse(dev).is_ok(), cfg!(debug_assertions));
        assert!(Config::parse("[devnet]\ndeployments = \"d.json\"").is_err());
        assert!(Config::parse("network = \"mainnet\"\n[devnet]\ndeployments = \"x\"").is_err());
    }

    #[test]
    fn payout_sweep_rules() {
        // A7's lock_args is still accepted (any value) and ignored.
        let c = Config::parse("[payout]\nlock_args = \"0x1234\"").unwrap();
        assert_eq!(c.payout.sweep_address(), None);
        assert_eq!(
            (c.payout.sweep_threshold_ckb, c.payout.sweep_amount_ckb),
            (1500, 1000)
        );
        let addr = "ckt1qzda0cr08m85hc8jlnfp3zer7xulejywt49kt2rr0vthywaa50xwsqvfcp906t0dguj7j9gzpjm40gsdx5l3p9qutm6yg";
        let c = Config::parse(&format!("[payout]\nsweep_address = \"{addr}\"")).unwrap();
        assert_eq!(c.payout.sweep_address(), Some(addr));
        for (text, key) in [
            (
                format!("network = \"mainnet\"\n[payout]\nsweep_address = \"{addr}\""),
                "payout.sweep_address",
            ),
            (
                "[payout]\nsweep_address = \"0x89c04afd2ded4725e915020cb757a20d353f1094\"".into(),
                "payout.sweep_address",
            ),
            (
                "[payout]\nsweep_amount_ckb = 60".into(),
                "payout.sweep_amount_ckb",
            ),
            (
                "[payout]\nsweep_threshold_ckb = 1099".into(),
                "payout.sweep_threshold_ckb",
            ),
        ] {
            let e = err(&text);
            assert!(e.contains(key), "{e}");
        }
        Config::parse("[payout]\nsweep_threshold_ckb = 1100").unwrap();
        // lock_args is not written back when empty
        assert!(!toml::to_string(&Config::default())
            .unwrap()
            .contains("lock_args"));
    }

    #[test]
    fn dashboard_password_rule() {
        assert!(err("[dashboard]\nbind = \"0.0.0.0:8130\"").contains("password"));
        Config::parse("[dashboard]\nbind = \"0.0.0.0:8130\"\npassword_hash = \"x\"").unwrap();
    }

    #[test]
    fn monitor_rules() {
        assert!(err("[monitor]\nurl = \"http://10.1.2.3:9\"").contains("https"));
        Config::parse("[monitor]\nurl = \"http://127.0.0.1:9\"").unwrap();
        Config::parse("[monitor]\nurl = \"https://m.example.org\"").unwrap();
        assert!(Config::parse("[monitor]\npubkey = \"0x1234\"").is_err());
        let g = "0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        Config::parse(&format!("[monitor]\npubkey = \"{g}\"")).unwrap();
    }
}
