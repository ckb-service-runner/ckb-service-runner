mod address;
mod app;
mod attest;
mod catalog;
mod chain;
mod config;
mod consent;
mod consumed;
mod db;
mod failure;
mod identity;
mod jobs;
mod journal;
mod keeper;
mod logs;
mod monitor;
mod network;
mod node;
mod password;
mod ping;
mod presign;
mod publish;
mod registry;
mod renew;
mod resources;
mod run;
mod safe_fs;
mod server;
mod runtime;
mod service;
mod storage;
#[cfg(test)]
mod testnode;
mod update;
mod verify;
mod wallet;
mod web;
mod winservice;

/// Scratch directory for unit tests (`/tmp` may be read-only).
#[cfg(test)]
fn test_tmp() -> tempfile::TempDir {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/unit-tmp");
    std::fs::create_dir_all(&base).unwrap();
    tempfile::Builder::new().tempdir_in(base).unwrap()
}

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "csr",
    about = "CSR - CKB Service Runner",
    version
)]
struct Cli {
    /// Data root directory (default: $HOME/.csr on Unix, %ProgramData%\csr on Windows)
    #[arg(long, global = true)]
    data_root: Option<PathBuf>,
    /// Config file (default: <data-root>/csr.toml)
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// Network override: testnet or mainnet (devnet in debug builds)
    #[arg(long, global = true, value_parser = NETWORKS)]
    network: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[cfg(debug_assertions)]
const NETWORKS: [&str; 3] = ["testnet", "mainnet", "devnet"];
#[cfg(not(debug_assertions))]
const NETWORKS: [&str; 2] = ["testnet", "mainnet"];

#[derive(Subcommand)]
enum DashboardAction {
    /// Reset the dashboard login limits of a running service (it notices within a few seconds)
    Unlock,
}

#[derive(Subcommand)]
enum Command {
    /// Print the version
    Version,
    /// Confirm that this instance runs on mainnet (what `run --confirm-mainnet` does once)
    ConfirmMainnet,
    /// Config tools
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },
    /// One R2 check against the node
    Check {
        #[arg(long)]
        json: bool,
        /// Also read the node's P2P key file to derive its peer ID (the key is read only for this)
        #[arg(long)]
        check_key: bool,
    },
    /// Inspect the configured node
    Detect {
        #[arg(long)]
        json: bool,
        #[arg(long)]
        probe: bool,
    },
    /// Show the network, the dashboard password state and the approved services
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Store a dashboard password hash in the config
    SetPassword {
        #[arg(long)]
        password_stdin: bool,
    },
    /// Dashboard tools
    Dashboard {
        #[command(subcommand)]
        action: DashboardAction,
    },
    /// Service tools
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Storage tools
    Storage {
        #[command(subcommand)]
        action: StorageAction,
    },
    /// Print the node's service identity (creates the keys if missing)
    Identity {
        #[arg(long)]
        json: bool,
    },
    /// The runner key cell
    RunnerCell {
        #[command(subcommand)]
        action: RunnerCellAction,
    },
    /// The runner wallet: pays the registration and fees, receives the tips
    Wallet {
        #[command(subcommand)]
        action: WalletAction,
    },
    /// The registry cell
    Register {
        #[command(subcommand)]
        action: RegisterAction,
    },
    /// Transactions
    Tx {
        #[command(subcommand)]
        action: TxAction,
    },
    /// Keeper jobs
    Jobs {
        #[command(subcommand)]
        action: JobsAction,
    },
    /// Check for, stage and verify updates (signed GitHub releases)
    Update {
        #[command(subcommand)]
        action: UpdateAction,
    },
    /// Run the service
    Run {
        #[arg(long)]
        confirm_mainnet: bool,
    },
    /// Entry point for the Windows service manager (not for console use)
    #[command(hide = true)]
    WindowsService,
}

#[derive(Subcommand)]
enum UpdateAction {
    /// Ask GitHub for the latest release and compare it with this version
    Check {
        #[arg(long)]
        json: bool,
    },
    /// Download and verify the latest release and stage it in <data root>/<network>/update/
    Stage {
        #[arg(long)]
        json: bool,
    },
    /// Check staged files with this binary's release key and version (no network); exit 0 if valid
    Verify {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum JobsAction {
    /// Discover job cells on chain and show what would run and what is excluded
    Plan {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum RunnerCellAction {
    /// Show the cell(s) under the runner lock
    Status {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum WalletAction {
    /// Address, balance and sweep settings of the runner wallet
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Send CKB from the runner wallet to a full-format address of this network
    Send {
        #[arg(long)]
        to: String,
        #[arg(long)]
        ckb: String,
        #[arg(long)]
        json: bool,
    },
    /// Sweep sweep_amount_ckb to payout.sweep_address if the wallet holds sweep_threshold_ckb
    Sweep {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum RegisterAction {
    /// The text the stake owner signs in its wallet ("Sign message") to consent to this registration
    ConsentMessage {
        /// The Nervos DAO deposit staked for this registration: 0x<tx hash>:<index>
        #[arg(long)]
        stake: String,
        #[arg(long)]
        json: bool,
    },
    /// Who signed a message (lock args and address of the signer) and, for a consent text, what it says; a
    /// consent text of an older version is refused; needs no node
    VerifyConsent {
        #[arg(long)]
        message: String,
        #[arg(long)]
        signature: String,
        #[arg(long)]
        json: bool,
    },
    /// Register (or update the registration) with the stake and the stake owner's consent signature
    Create {
        /// The Nervos DAO deposit staked for this registration: 0x<tx hash>:<index>
        #[arg(long)]
        stake: String,
        /// The stake owner's signature of the consent message (0x + 65 bytes)
        #[arg(long)]
        consent: String,
        /// The expiry in the consent message (`expiry_ms` of `csr register consent-message`)
        #[arg(long)]
        consent_expiry: u64,
        /// The monitor's attestation (file); without it the monitor is asked
        #[arg(long)]
        attestation: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Renew the monitor's attestation of the registry cell (no stake owner consent needed)
    Refresh {
        #[arg(long)]
        json: bool,
    },
    /// Remove the registry cell; its capacity returns to the runner wallet
    Remove {
        #[arg(long)]
        json: bool,
    },
    /// List this runner's cells under the registries of earlier deployments (read only)
    ListOld {
        #[arg(long)]
        json: bool,
    },
    /// Request the monitor's attestation for this node and write it to a file
    Attest {
        /// The Nervos DAO deposit staked for this registration: 0x<tx hash>:<index>
        #[arg(long)]
        stake: String,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Show the registry cell of this node
    Status {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum TxAction {
    /// Broadcast a signed transaction file through the local node
    Submit {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ServiceAction {
    /// Run a service once in the sandbox (developer tool, ignores approval)
    RunLocal {
        #[arg(long)]
        manifest: PathBuf,
        /// Job payload as 0x-prefixed hex
        #[arg(long)]
        payload: String,
        /// Use the real keys and storage instead of a temporary data root (trusted manifests only)
        #[arg(long)]
        use_real_data: bool,
        /// A folder besides the manifest folder that the manifest's files may come from (repeatable)
        #[arg(long = "allow-dir")]
        allow_dir: Vec<PathBuf>,
        #[arg(long)]
        max_cycles: Option<u64>,
        #[arg(long)]
        max_memory_mb: Option<u32>,
        #[arg(long)]
        max_wall_seconds: Option<u32>,
        /// TIP:EPOCH:MEDIAN_MS
        #[arg(long)]
        block_info: Option<String>,
    },
    /// Register a local service (prints {code_hash, name})
    AddLocal {
        #[arg(long)]
        manifest: PathBuf,
    },
    /// Register a service from its code cell (prints {code_hash, name}) or from a manifest of the catalog
    AddOnchain {
        /// Code cell of a single-binary service: 0x<tx hash>:<index>
        #[arg(long, required_unless_present = "manifest", conflicts_with = "manifest")]
        outpoint: Option<String>,
        /// Manifest of the catalog: its Type ID (0x + 64 hex) or the out point of the manifest cell
        #[arg(long)]
        manifest: Option<String>,
        /// With --manifest: also approve the service
        #[arg(long, requires = "manifest")]
        approve: bool,
    },
    /// Publish, update, deprecate or destroy a service manifest on chain (developer tool; uses --key, not the
    /// runner wallet)
    Publish {
        /// Code cell of the program: 0x<tx hash>:<index>
        #[arg(long)]
        code_outpoint: Option<String>,
        /// Data cell (repeat, at most 4, in the order the service loads them)
        #[arg(long)]
        data_outpoint: Vec<String>,
        /// Script args of the service as hex (at most 64 bytes)
        #[arg(long)]
        args: Option<String>,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        version: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        description_file: Option<PathBuf>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        source: Option<String>,
        #[arg(long)]
        language: Option<String>,
        /// First runner version that can run the service (X.Y.Z)
        #[arg(long)]
        min_csr: Option<String>,
        /// Update the manifest with this Type ID (only the given fields change)
        #[arg(long, value_name = "TYPE_ID", conflicts_with_all = ["destroy", "code_outpoint", "data_outpoint", "args"])]
        update: Option<String>,
        /// With --update: mark the service deprecated
        #[arg(long, requires = "update")]
        deprecate: bool,
        /// Destroy the manifest with this Type ID (the capacity returns to the publisher)
        #[arg(long, value_name = "TYPE_ID")]
        destroy: Option<String>,
        /// File with the publisher's secp256k1 key (hex)
        #[arg(long)]
        key: PathBuf,
        /// Build and check the transaction, do not send it
        #[arg(long)]
        dry_run: bool,
    },
    /// List the on-chain service catalog (read from your own node)
    Catalog {
        /// Scan the node now
        #[arg(long)]
        refresh: bool,
        #[arg(long)]
        json: bool,
    },
    /// List registered services
    List {
        #[arg(long)]
        json: bool,
    },
    /// Approve a service (adds it to runtime.allowed_services)
    Approve { code_hash: String },
    /// Revoke the approval of a service
    Revoke { code_hash: String },
    /// Enable an approved service
    Enable { code_hash: String },
    /// Disable an approved service
    Disable { code_hash: String },
}

#[derive(Subcommand)]
enum StorageAction {
    /// Apply the delete_on_consume rules as if the outpoint had been consumed
    SimulateConsumed {
        /// 0x<64 hex>:<index>
        #[arg(long)]
        outpoint: String,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Validate the config file
    Validate,
}

/// Where the data lives without `--data-root`. Unix: `$HOME/.csr` (the installer and the systemd units pass
/// `--data-root /var/lib/csr` explicitly). Windows: `%ProgramData%\csr`, or `C:\ProgramData\csr` when unset.
#[cfg(unix)]
pub fn default_data_root() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".csr")
}

#[cfg(windows)]
pub fn default_data_root() -> PathBuf {
    windows_data_root(std::env::var_os("ProgramData"))
}

#[cfg(any(windows, test))]
fn windows_data_root(program_data: Option<std::ffi::OsString>) -> PathBuf {
    match program_data.filter(|v| !v.is_empty()) {
        Some(p) => PathBuf::from(p).join("csr"),
        None => PathBuf::from(r"C:\ProgramData\csr"),
    }
}

fn data_root(cli: &Cli) -> PathBuf {
    cli.data_root.clone().unwrap_or_else(default_data_root)
}

#[cfg(test)]
mod data_root_tests {
    use super::*;

    #[test]
    fn default_root_for_this_platform() {
        let p = default_data_root();
        #[cfg(unix)]
        assert!(p.ends_with(".csr"), "{}", p.display());
        #[cfg(windows)]
        assert!(p.ends_with("csr"), "{}", p.display());
    }

    #[test]
    fn windows_root_uses_program_data_with_fallback() {
        assert_eq!(
            windows_data_root(Some(r"D:\PD".into())),
            PathBuf::from(r"D:\PD").join("csr")
        );
        assert_eq!(windows_data_root(None), PathBuf::from(r"C:\ProgramData\csr"));
        assert_eq!(windows_data_root(Some("".into())), PathBuf::from(r"C:\ProgramData\csr"));
    }
}

fn load_config(cli: &Cli) -> Result<config::Config, String> {
    let path = cli
        .config
        .clone()
        .unwrap_or_else(|| data_root(cli).join("csr.toml"));
    let mut cfg = config::Config::load(&path)?;
    if let Some(n) = &cli.network {
        cfg.network = n.clone();
        cfg.validate()?;
    }
    Ok(cfg)
}

/// Runs a chain command: loads the config and identity, connects to the node and prints the result.
fn chain_cmd<F, Fut>(cli: &Cli, json: bool, f: F) -> ExitCode
where
    F: FnOnce(chain::Chain) -> Fut,
    Fut: std::future::Future<Output = Result<serde_json::Value, String>>,
{
    node_cmd(cli, json, |c, _, _| f(c))
}

/// As `chain_cmd`, also handing over the config, the identity and the network's data directory.
fn node_cmd<F, Fut>(cli: &Cli, json: bool, f: F) -> ExitCode
where
    F: FnOnce(chain::Chain, config::Config, (identity::Identity, PathBuf)) -> Fut,
    Fut: std::future::Future<Output = Result<serde_json::Value, String>>,
{
    node_cmd_with(cli, json, false, f)
}

/// As `node_cmd` for the runner wallet commands, which work before the CSR scripts are deployed.
fn wallet_cmd<F, Fut>(cli: &Cli, json: bool, f: F) -> ExitCode
where
    F: FnOnce(chain::Chain, config::Config, (identity::Identity, PathBuf)) -> Fut,
    Fut: std::future::Future<Output = Result<serde_json::Value, String>>,
{
    node_cmd_with(cli, json, true, f)
}

fn node_cmd_with<F, Fut>(cli: &Cli, json: bool, wallet: bool, f: F) -> ExitCode
where
    F: FnOnce(chain::Chain, config::Config, (identity::Identity, PathBuf)) -> Fut,
    Fut: std::future::Future<Output = Result<serde_json::Value, String>>,
{
    let r = (|| -> Result<serde_json::Value, String> {
        let cfg = load_config(cli)?;
        let net_dir = data_root(cli).join(&cfg.network);
        std::fs::create_dir_all(&net_dir)
            .map_err(|e| format!("cannot create {}: {e}", net_dir.display()))?;
        let id = identity::Identity::load_or_create(&net_dir)?;
        runtime().block_on(async {
            let c = if wallet {
                chain::Chain::connect_wallet(&cfg, &id.service_pubkey).await?
            } else {
                chain::Chain::connect(&cfg, &id.service_pubkey).await?
            }
            .with_service_key(id.service_key)
            .with_db(db::Db::open(&net_dir.join("csr.db"))?);
            f(c, cfg, (id, net_dir)).await
        })
    })();
    print_result(r, json)
}

/// Before a command that sends from the wallet: frees the cells of transactions that have ended, also when no
/// daemon runs.
async fn follow_wallet(
    c: &chain::Chain,
    cfg: &config::Config,
    net_dir: &std::path::Path,
) -> Result<(), String> {
    let db = db::Db::open(&net_dir.join("csr.db"))?;
    wallet::follow(c, cfg, &db, true).await
}

/// Prints a command result (one JSON line, or `key: value` lines); errors go to stderr.
fn print_result(r: Result<serde_json::Value, String>, json: bool) -> ExitCode {
    match r {
        Ok(j) => {
            if json {
                println!("{j}");
            } else if let Some(o) = j.as_object() {
                for (k, v) in o {
                    match v {
                        serde_json::Value::String(s) => println!("{k}: {s}"),
                        v => println!("{k}: {v}"),
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(1)
        }
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime")
}

/// The hint shown when `csr.exe` is started without arguments from the unpacked Windows zip (double-click in
/// Explorer): there `install.cmd` lies next to the binary, and a console window would otherwise only flash the
/// CLI help. `None` anywhere else (an installed binary, Linux), where the normal help is right.
#[cfg(any(windows, test))]
fn install_hint(exe_dir: &std::path::Path) -> Option<String> {
    if !exe_dir.join("install.cmd").is_file() {
        return None;
    }
    Some(format!(
        "CSR - CKB Service Runner {}\n\n\
         This is the program itself; it is not installed yet.\n\
         To install CSR, double-click install.cmd in this folder:\n  {}\n\n\
         It finds your CKB full node, installs CSR as a background task and opens the dashboard.\n\
         Command-line help: csr.exe --help",
        env!("CARGO_PKG_VERSION"),
        exe_dir.join("install.cmd").display()
    ))
}

/// Windows: `csr.exe` started without arguments next to `install.cmd` (double-click from the unpacked zip)
/// prints the install hint and waits for Enter, so the window does not just flash and close.
#[cfg(windows)]
fn double_click_hint() -> Option<ExitCode> {
    if std::env::args_os().len() != 1 {
        return None;
    }
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let hint = install_hint(&dir)?;
    println!("{hint}\n\nPress Enter to close.");
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    Some(ExitCode::SUCCESS)
}

#[cfg(not(windows))]
fn double_click_hint() -> Option<ExitCode> {
    None
}

fn main() -> ExitCode {
    if let Some(code) = double_click_hint() {
        return code;
    }
    // Every file the runner creates (data, database, logs, keys) is private to its user, whatever the
    // caller's umask; this runs before anything is written.
    #[cfg(unix)]
    unsafe {
        libc::umask(0o077);
    }
    let cli = Cli::parse();
    match &cli.command {
        Command::ConfirmMainnet => {
            let cfg = match load_config(&cli) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            if cfg.network != "mainnet" {
                eprintln!(
                    "confirm-mainnet: this config is for {}, not mainnet; nothing written",
                    cfg.network
                );
                return ExitCode::from(1);
            }
            let dir = data_root(&cli).join("mainnet");
            let marker = dir.join(run::MAINNET_MARKER);
            if !marker.exists() {
                if let Err(e) = std::fs::create_dir_all(&dir)
                    .map_err(|e| format!("cannot create {}: {e}", dir.display()))
                    .and_then(|_| run::write_marker(&marker))
                {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            }
            println!("mainnet confirmed: {}", marker.display());
            ExitCode::SUCCESS
        }
        Command::Version => {
            println!("csr {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::Config {
            action: ConfigAction::Validate,
        } => match load_config(&cli) {
            Ok(_) => {
                println!("config ok");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        },
        Command::Check { json, check_key } => {
            let cfg = match load_config(&cli) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            let res = runtime().block_on(node::check(&cfg, *check_key));
            if *json {
                println!("{}", res.json);
            } else {
                node::print_check_human(&res.json, &res.report);
            }
            if res.report.state == node::r2::R2State::Synced {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Command::Detect { json, probe } => {
            let cfg = match load_config(&cli) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            let rt = runtime();
            let mut res = rt.block_on(node::detect_url(&cfg, &cfg.node.rpc_url));
            let mut probes = Vec::new();
            if *probe {
                for url in ["http://127.0.0.1:8114", "http://127.0.0.1:8124"] {
                    probes.push(rt.block_on(node::detect_url(&cfg, url)).json);
                }
                res.json["probes"] = serde_json::Value::Array(probes.clone());
            }
            if *json {
                println!("{}", res.json);
            } else {
                for j in std::iter::once(&res.json).chain(probes.iter()) {
                    let s = |k: &str| match &j[k] {
                        serde_json::Value::Null => "-".to_string(),
                        serde_json::Value::String(s) => s.clone(),
                        v => v.to_string(),
                    };
                    println!(
                        "{}: reachable={} chain={} version={} type={} indexer={}",
                        s("rpc_url"),
                        s("reachable"),
                        s("chain"),
                        s("node_version"),
                        s("node_type"),
                        s("indexer_enabled")
                    );
                    if !j["hint"].is_null() {
                        println!("  hint: {}", s("hint"));
                    }
                }
            }
            if res.ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(2)
            }
        }
        Command::WindowsService => {
            let path = cli
                .config
                .clone()
                .unwrap_or_else(|| data_root(&cli).join("csr.toml"));
            winservice::run(load_config(&cli), path, data_root(&cli))
        }
        Command::Run { confirm_mainnet } => {
            let cfg = match load_config(&cli) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            let path = cli
                .config
                .clone()
                .unwrap_or_else(|| data_root(&cli).join("csr.toml"));
            match runtime().block_on(run::run(cfg, path, data_root(&cli), *confirm_mainnet)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        Command::Status { json } => match load_config(&cli) {
            Ok(cfg) => {
                let password_set = !cfg.dashboard.password_hash.is_empty();
                let approved = &cfg.runtime.allowed_services;
                if *json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "network": cfg.network,
                            "dashboard_password_set": password_set,
                            "approved_services": approved,
                        })
                    );
                } else {
                    println!("network: {}", cfg.network);
                    println!("dashboard password: {}", if password_set { "set" } else { "not set" });
                    println!("approved services: {}", approved.len());
                    for a in approved {
                        println!("  {a}");
                    }
                    if !approved.is_empty() {
                        println!("Check that you approved each of them (approvals made while no password was set can come from other local users); revoke the others with `csr service revoke`.");
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        },
        Command::Identity { json } => {
            let r = (|| -> Result<serde_json::Value, String> {
                let cfg = load_config(&cli)?;
                let net_dir = data_root(&cli).join(&cfg.network);
                std::fs::create_dir_all(&net_dir)
                    .map_err(|e| format!("cannot create {}: {e}", net_dir.display()))?;
                let id = identity::Identity::load_or_create(&net_dir)?;
                let (args, hash) = id.runner_lock()?;
                let raw = hex::decode(args.trim_start_matches("0x")).map_err(|e| e.to_string())?;
                Ok(serde_json::json!({
                    "network": cfg.network,
                    "service_pubkey": id.service_pubkey,
                    "runner_id": id.runner_id(),
                    "runner_lock_args": args,
                    "runner_lock_hash": hash,
                    "runner_address": address::sighash_address(&cfg.network, &raw),
                }))
            })();
            match r {
                Ok(j) => {
                    if *json {
                        println!("{j}");
                    } else {
                        for k in [
                            "network",
                            "service_pubkey",
                            "runner_id",
                            "runner_lock_args",
                            "runner_lock_hash",
                            "runner_address",
                        ] {
                            println!("{k}: {}", j[k].as_str().unwrap_or(""));
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        Command::Update { action } => match action {
            UpdateAction::Check { json } => {
                let cache = update::Cache::default();
                print_result(runtime().block_on(cache.check()), *json)
            }
            UpdateAction::Stage { json } => {
                let r = load_config(&cli).and_then(|cfg| {
                    let dir = data_root(&cli).join(&cfg.network).join("update");
                    runtime().block_on(update::Cache::default().stage(&dir))
                });
                print_result(r, *json)
            }
            UpdateAction::Verify { dir, json } => print_result(update::verify_dir(dir), *json),
        },
        Command::RunnerCell {
            action: RunnerCellAction::Status { json },
        } => chain_cmd(&cli, *json, |c| async move { c.runner_cell_status().await }),
        Command::Wallet { action } => match action {
            WalletAction::Status { json } => wallet_cmd(&cli, *json, |c, cfg, (_, dir)| async move {
                let db = db::Db::open(&dir.join("csr.db"))?;
                if let Err(e) = wallet::follow(&c, &cfg, &db, false).await {
                    eprintln!("cannot update the pending transactions: {e}");
                }
                wallet::status(&c, &cfg, &db, &dir).await
            }),
            WalletAction::Send { to, ckb, json } => wallet_cmd(&cli, *json, |c, cfg, (_, dir)| async move {
                follow_wallet(&c, &cfg, &dir).await?;
                wallet::send(&c, to, ckb).await
            }),
            WalletAction::Sweep { json } => wallet_cmd(&cli, *json, |c, cfg, (_, dir)| async move {
                follow_wallet(&c, &cfg, &dir).await?;
                wallet::sweep(&c, &cfg).await
            }),
        },
        Command::Register { action }
            if !matches!(action, RegisterAction::Status { .. } | RegisterAction::VerifyConsent { .. })
                && load_config(&cli)
                    .ok()
                    .and_then(|c| network::registration_locked(&c.network))
                    .is_some() =>
        {
            eprintln!("{}", network::MAINNET_LOCKED_MSG);
            ExitCode::from(1)
        }
        Command::Register { action } => match action {
            RegisterAction::Status { json } => {
                chain_cmd(&cli, *json, |c| async move { c.register_status().await })
            }
            RegisterAction::VerifyConsent {
                message,
                signature,
                json,
            } => {
                let r = (|| {
                    let cfg = load_config(&cli)?;
                    let sig = consent::parse_signature_hex(signature)?;
                    let args = consent::recover_signer(message, &sig)?;
                    let mut v = serde_json::json!({
                        "lock_args": format!("0x{}", hex::encode(args)),
                        "address": address::sighash_address(&cfg.network, &args),
                    });
                    if let Some(terms) = consent::terms_of(message) {
                        v["consent"] = terms?;
                    }
                    Ok(v)
                })();
                print_result(r, *json)
            }
            RegisterAction::ConsentMessage { stake, json } => {
                if let Err(e) = chain::parse_stake(stake) {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
                chain_cmd(
                    &cli,
                    *json,
                    |c| async move { c.consent_message(stake).await },
                )
            }
            RegisterAction::Create {
                stake,
                consent,
                consent_expiry,
                attestation,
                json,
            } => {
                if let Err(e) = chain::parse_stake(stake) {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
                node_cmd(&cli, *json, |c, cfg, (id, net_dir)| async move {
                    follow_wallet(&c, &cfg, &net_dir).await?;
                    let att = match attestation {
                        Some(f) => chain::read_json(f)?,
                        None => {
                            let stake = chain::parse_stake(stake)?;
                            attest::request(&cfg, &id.service_key, &id.service_pubkey, &stake)
                                .await?
                        }
                    };
                    let r = c.register_create(&att, stake, consent, *consent_expiry).await?;
                    // A new attestation is in the cell: an error of an earlier renewal no longer applies.
                    if let Ok(db) = db::Db::open(&net_dir.join("csr.db")) {
                        let _ = db.put_setting(crate::renew::RENEWAL_ERROR, "");
                    }
                    Ok(r)
                })
            }
            RegisterAction::Refresh { json } => node_cmd(&cli, *json, |c, cfg, (id, net_dir)| async move {
                follow_wallet(&c, &cfg, &net_dir).await?;
                renew::renew(&c, &cfg, &id.service_key, &id.service_pubkey).await
            }),
            RegisterAction::Remove { json } => {
                node_cmd(&cli, *json, |c, cfg, (_, net_dir)| async move {
                    follow_wallet(&c, &cfg, &net_dir).await?;
                    c.register_remove().await
                })
            }
            RegisterAction::ListOld { json } => {
                chain_cmd(&cli, *json, |c| async move { c.old_registrations().await })
            }
            RegisterAction::Attest { stake, out, json } => {
                let r = (|| {
                    let stake = chain::parse_stake(stake)?;
                    let cfg = load_config(&cli)?;
                    let net_dir = data_root(&cli).join(&cfg.network);
                    std::fs::create_dir_all(&net_dir)
                        .map_err(|e| format!("cannot create {}: {e}", net_dir.display()))?;
                    let id = identity::Identity::load_or_create(&net_dir)?;
                    runtime().block_on(attest::run(&cfg, &id, &stake, out))
                })();
                print_result(r, *json)
            }
        },
        Command::Tx {
            action: TxAction::Submit { file, json },
        } => chain_cmd(&cli, *json, |c| async move {
            c.submit(&chain::read_json(file)?).await
        }),
        Command::Service {
            action:
                ServiceAction::RunLocal {
                    manifest,
                    payload,
                    use_real_data,
                    allow_dir,
                    max_cycles,
                    max_memory_mb,
                    max_wall_seconds,
                    block_info,
                },
        } => {
            let cfg = match load_config(&cli) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            let args = service::RunLocalArgs {
                use_real_data: *use_real_data,
                allow_dirs: allow_dir,
                manifest,
                payload,
                max_cycles: *max_cycles,
                max_memory_mb: *max_memory_mb,
                max_wall_seconds: *max_wall_seconds,
                block_info: block_info.as_deref(),
            };
            match service::run_local(&cfg, &data_root(&cli), &args) {
                Ok(j) => {
                    println!("{j}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        Command::Service {
            action:
                ServiceAction::Publish {
                    code_outpoint,
                    data_outpoint,
                    args,
                    name,
                    version,
                    description,
                    description_file,
                    url,
                    source,
                    language,
                    min_csr,
                    update,
                    deprecate,
                    destroy,
                    key,
                    dry_run,
                },
        } => {
            let r = (|| -> Result<serde_json::Value, String> {
                let cfg = load_config(&cli)?;
                let mode = match (update, destroy) {
                    (Some(id), _) => publish::Mode::Update(id.clone()),
                    (None, Some(id)) => publish::Mode::Destroy(id.clone()),
                    (None, None) => publish::Mode::Create,
                };
                let a = publish::PublishArgs {
                    mode,
                    code_outpoint: code_outpoint.clone(),
                    data_outpoints: data_outpoint.clone(),
                    args: args.clone(),
                    name: name.clone(),
                    version: version.clone(),
                    description: description.clone(),
                    description_file: description_file.clone(),
                    url: url.clone(),
                    source: source.clone(),
                    language: language.clone(),
                    min_csr: min_csr.clone(),
                    deprecate: *deprecate,
                    key: key.clone(),
                    dry_run: *dry_run,
                };
                let net_dir = data_root(&cli).join(&cfg.network);
                // root does not open the database in a data root of another account
                safe_fs::refuse_foreign_as_root(&net_dir, safe_fs::running_as_root())?;
                std::fs::create_dir_all(&net_dir)
                    .map_err(|e| format!("cannot create {}: {e}", net_dir.display()))?;
                let db = db::Db::open(&net_dir.join("csr.db"))?;
                runtime().block_on(publish::run(&cfg, &db, &a))
            })();
            match r {
                Ok(v) => {
                    println!("{v}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        Command::Jobs {
            action: JobsAction::Plan { json },
        } => {
            let r = (|| -> Result<(), String> {
                let cfg = load_config(&cli)?;
                let net_dir = data_root(&cli).join(&cfg.network);
                std::fs::create_dir_all(&net_dir)
                    .map_err(|e| format!("cannot create {}: {e}", net_dir.display()))?;
                let id = identity::Identity::load_or_create(&net_dir)?;
                let db = db::Db::open(&net_dir.join("csr.db"))?;
                let plan = runtime().block_on(async {
                    let c = chain::Chain::connect(&cfg, &id.service_pubkey).await?;
                    jobs::plan_now(&c, &db, &cfg).await
                })?;
                // As in the keeper: what a node that is not synced lists is shown, but not stored.
                let client = node::rpc::RpcClient::new(&cfg.node.rpc_url);
                let polled = runtime().block_on(node::poll(&client, &cfg.network));
                if polled.report.state == node::r2::R2State::Synced {
                    jobs::store(&db, &plan)?;
                }
                let j = plan.to_json();
                if *json {
                    println!("{j}");
                } else {
                    println!("{}", serde_json::to_string_pretty(&j).unwrap_or_default());
                }
                Ok(())
            })();
            match r {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        Command::Service { action } => {
            let r = (|| -> Result<(), String> {
                let mut cfg = load_config(&cli)?;
                let net_dir = data_root(&cli).join(&cfg.network);
                // root does not open the database in a data root of another account
                safe_fs::refuse_foreign_as_root(&net_dir, safe_fs::running_as_root())?;
                std::fs::create_dir_all(&net_dir)
                    .map_err(|e| format!("cannot create {}: {e}", net_dir.display()))?;
                let db = db::Db::open(&net_dir.join("csr.db"))?;
                let root = service::storage_root(&cfg, &data_root(&cli));
                let cfg_path = cli
                    .config
                    .clone()
                    .unwrap_or_else(|| data_root(&cli).join("csr.toml"));
                let (hash, act) = match action {
                    ServiceAction::AddLocal { manifest } => {
                        println!("{}", registry::add_local(&db, manifest)?);
                        return Ok(());
                    }
                    ServiceAction::AddOnchain {
                        outpoint,
                        manifest,
                        approve,
                    } => {
                        let Some(target) = manifest else {
                            let v = runtime().block_on(registry::add_onchain(
                                &db,
                                &cfg.node.rpc_url,
                                outpoint.as_deref().unwrap_or(""),
                            ))?;
                            println!("{v}");
                            return Ok(());
                        };
                        let script = chain::manifest_script(&cfg)?
                            .ok_or(catalog::NO_SCRIPT.to_string())?;
                        let rpc = node::rpc::RpcClient::new(&cfg.node.rpc_url);
                        let v = runtime().block_on(registry::add_from_manifest(
                            &db,
                            &rpc,
                            &script,
                            &cfg.network,
                            target,
                            None,
                            *approve,
                        ))
                        .map_err(|e| e.message())?;
                        if !*approve {
                            println!("{v}");
                            return Ok(());
                        }
                        let id = v["service_id"].as_str().unwrap_or("").to_string();
                        let e = registry::act(
                            &db,
                            &mut cfg,
                            &cfg_path,
                            &root,
                            &id,
                            registry::Action::Approve,
                        )
                        .map_err(|e| e.message())?;
                        println!("{e}");
                        return Ok(());
                    }
                    ServiceAction::Catalog { refresh, json } => {
                        if let Some(why) = catalog::off_reason(&cfg)? {
                            return Err(format!("the catalog is off: {why}"));
                        }
                        if *refresh {
                            let client = node::rpc::RpcClient::new(&cfg.node.rpc_url);
                            let polled = runtime().block_on(node::poll(&client, &cfg.network));
                            if polled.report.state != node::r2::R2State::Synced {
                                return Err(format!(
                                    "node not synced (R2: {}), cannot scan",
                                    polled.report.state.as_str()
                                ));
                            }
                            let r = runtime().block_on(catalog::scan(&db, &cfg))?;
                            eprintln!(
                                "{} manifest(s) on chain, {} new, {} invalid",
                                r.live,
                                r.new.len(),
                                r.invalid
                            );
                        }
                        let v = catalog::catalog_json(&db, &cfg)?;
                        if *json {
                            println!("{v}");
                        } else {
                            for i in v["items"].as_array().into_iter().flatten() {
                                println!(
                                    "{} {} {} {} added={} jobs={} {}",
                                    i["type_id"].as_str().unwrap_or(""),
                                    i["name"].as_str().unwrap_or(""),
                                    i["version"].as_str().unwrap_or(""),
                                    i["service_id"].as_str().unwrap_or(""),
                                    i["added"],
                                    i["open_jobs"],
                                    i["description"].as_str().unwrap_or("")
                                );
                            }
                            for u in v["unknown"].as_array().into_iter().flatten() {
                                println!(
                                    "{} (seen on chain, no manifest) jobs={}",
                                    u["service_id"].as_str().unwrap_or(""),
                                    u["open_jobs"]
                                );
                            }
                        }
                        return Ok(());
                    }
                    ServiceAction::List { json } => {
                        let list = registry::list(&db, &root)?;
                        if *json {
                            println!("{}", serde_json::Value::Array(list));
                        } else {
                            for s in &list {
                                println!(
                                    "{} {} {} {} storage={}B",
                                    s["code_hash"].as_str().unwrap_or(""),
                                    s["name"].as_str().unwrap_or(""),
                                    s["language"].as_str().unwrap_or(""),
                                    s["status"].as_str().unwrap_or(""),
                                    s["storage_bytes"]
                                );
                            }
                        }
                        return Ok(());
                    }
                    ServiceAction::Approve { code_hash } => (code_hash, registry::Action::Approve),
                    ServiceAction::Revoke { code_hash } => (code_hash, registry::Action::Revoke),
                    ServiceAction::Enable { code_hash } => (code_hash, registry::Action::Enable),
                    ServiceAction::Disable { code_hash } => (code_hash, registry::Action::Disable),
                    ServiceAction::RunLocal { .. } | ServiceAction::Publish { .. } => {
                        unreachable!("handled above")
                    }
                };
                let e = registry::act(&db, &mut cfg, &cfg_path, &root, hash, act)
                    .map_err(|e| e.message())?;
                println!("{e}");
                Ok(())
            })();
            match r {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        Command::Storage {
            action: StorageAction::SimulateConsumed { outpoint },
        } => {
            let cfg = match load_config(&cli) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(1);
                }
            };
            match service::simulate_consumed(&cfg, &data_root(&cli), outpoint) {
                Ok(n) => {
                    println!("{}", serde_json::json!({ "deleted": n }));
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
        Command::Dashboard { action: DashboardAction::Unlock } => {
            let path = cli
                .config
                .clone()
                .unwrap_or_else(|| data_root(&cli).join("csr.toml"));
            let file = web::unlock_path(&path);
            let stamp = format!("{}\n", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos()));
            match std::fs::write(&file, stamp) {
                Ok(()) => {
                    eprintln!("login limits reset: a running service notices within a few seconds");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("cannot write {}: {e}", file.display());
                    ExitCode::from(1)
                }
            }
        }
        Command::SetPassword { password_stdin } => {
            let path = cli
                .config
                .clone()
                .unwrap_or_else(|| data_root(&cli).join("csr.toml"));
            match password::set_password(&path, *password_stdin) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(1)
                }
            }
        }
    }
}

#[cfg(test)]
mod install_hint_tests {
    use super::install_hint;

    #[test]
    fn no_hint_without_install_cmd() {
        let d = super::test_tmp();
        assert!(install_hint(d.path()).is_none());
    }

    #[test]
    fn hint_points_to_install_cmd() {
        let d = super::test_tmp();
        std::fs::write(d.path().join("install.cmd"), "@echo off\r\n").unwrap();
        let h = install_hint(d.path()).expect("hint");
        assert!(h.contains("install.cmd"));
        assert!(h.contains(env!("CARGO_PKG_VERSION")));
        assert!(h.contains("--help"));
    }
}
