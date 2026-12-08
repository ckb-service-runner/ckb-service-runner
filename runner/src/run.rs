//! `csr run`: startup checks, background loops and the dashboard server.

use crate::app::AppState;
use crate::config::Config;
use crate::db::{Db, Sample};
use crate::identity::{ConfiguredP2pKey, Identity};
use crate::node::{self, Polled};
use crate::resources::Monitor;
use crate::{logs, ping, web};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicI64;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, watch};
use tokio::time::{interval_at, Instant as TokioInstant, MissedTickBehavior};

const R2_INTERVAL: Duration = Duration::from_secs(10);
const SAMPLE_INTERVAL: Duration = Duration::from_secs(60);
const DISCOVERY_INTERVAL: Duration = Duration::from_secs(2);
const RESOURCE_INTERVAL: Duration = Duration::from_secs(5);
const SWEEP_INTERVAL: Duration = Duration::from_secs(60);
const CATALOG_INTERVAL: Duration = Duration::from_secs(60);
const RENEW_INTERVAL: Duration = Duration::from_secs(30 * 60);
/// The consumed-cell watch asks for the tip at this pace (a new block is ~8–10 s apart).
const CONSUMED_INTERVAL: Duration = Duration::from_secs(10);
pub const MAINNET_MARKER: &str = ".mainnet-confirmed";

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Debug builds only: `CSR_TEST_FAST_TICK=1` speeds the loops up for tests.
#[cfg(debug_assertions)]
pub fn fast_tick() -> bool {
    std::env::var("CSR_TEST_FAST_TICK").as_deref() == Ok("1")
}
#[cfg(not(debug_assertions))]
pub fn fast_tick() -> bool {
    false
}

pub fn period(normal: Duration) -> Duration {
    if fast_tick() {
        Duration::from_secs(1)
    } else {
        normal
    }
}

static SHUTDOWN_REQUEST: std::sync::OnceLock<tokio::sync::Notify> = std::sync::OnceLock::new();

fn shutdown_notify() -> &'static tokio::sync::Notify {
    SHUTDOWN_REQUEST.get_or_init(tokio::sync::Notify::new)
}

/// Asks `run()` to shut down (the Windows service stop). Works even before `shutdown_signal()` is awaited.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn request_shutdown() {
    shutdown_notify().notify_one();
}

/// True when the ping port must be bound: joined, and the mode includes inbound.
pub(crate) fn ping_listener_wanted(join: bool, mode: &str) -> bool {
    join && (mode == "inbound" || mode == "both")
}

#[cfg(windows)]
async fn shutdown_signal() {
    let mut brk = tokio::signal::windows::ctrl_break().expect("Ctrl-Break handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
        _ = brk.recv() => {},
        _ = shutdown_notify().notified() => {},
    }
}

#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let mut term = signal(SignalKind::terminate()).expect("SIGTERM handler");
    let mut int = signal(SignalKind::interrupt()).expect("SIGINT handler");
    tokio::select! {
        _ = term.recv() => {},
        _ = int.recv() => {},
        _ = shutdown_notify().notified() => {},
    }
}

pub fn write_marker(path: &Path) -> Result<(), String> {
    std::fs::write(path, format!("confirmed {}\n", now()))
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Whether the keeper waits for a pending sweep or attestation refresh. After `SWEEP_PENDING_AFTER_BLOCKS`
/// blocks it no longer does: the transaction is still followed, and the journal keeps its cells reserved.
fn holds_jobs(db: &Db, tip: Option<u64>) -> bool {
    use crate::journal::{REFRESH, SWEEP};
    [SWEEP, REFRESH].iter().any(|kind| {
        let entry = db.journal_pending(kind).and_then(|tx| match tx {
            Some(tx) => db.journal_entry(&tx),
            None => Ok(None),
        });
        match entry {
            Ok(Some(e)) => !tip.is_some_and(|t| crate::keeper::sweep_given_up(e.sent_block, t)),
            Ok(None) => false,
            Err(_) => true,
        }
    })
}

/// Why new runs must not start now: the R2 state and the resources; no resource data is a hold.
pub fn run_hold(state: &AppState, cfg: &Config, r2: crate::node::r2::R2State) -> Option<String> {
    match state.resources.read().unwrap_or_else(|e| e.into_inner()).as_ref() {
        Some(r) => crate::resources::hold_reason(&cfg.limits, r, r2),
        None => Some("no resource data yet".to_string()),
    }
}

/// Follows the transactions in the wallet journal at every new block, on every network and also while the
/// runtime is off.
#[derive(Default)]
struct Follower {
    tip: Option<u64>,
}

impl Follower {
    async fn step(&mut self, state: &AppState, cfg: &Config) {
        if !state.db.journal_active().unwrap_or(false) {
            return;
        }
        let follow = async {
            let chain = crate::chain::Chain::connect_wallet(cfg, &state.service_pubkey).await?;
            let tip = chain.tip_number().await?;
            if self.tip == Some(tip) {
                return Ok(());
            }
            let r2 = state.r2_state();
            let follow = crate::journal::Follow {
                tip,
                confirmations: cfg.runtime.confirmations,
                synced: r2 == crate::node::r2::R2State::Synced,
                resend: true,
            };
            crate::journal::follow(&state.db, &chain, follow).await?;
            self.tip = Some(tip);
            Ok::<_, String>(())
        };
        if let Err(e) = follow.await {
            tracing::debug!("cannot follow the wallet transactions: {e}");
        }
    }
}

/// The automatic sweep of the runner wallet (`payout.sweep_*`).
#[derive(Default)]
struct Sweeper {
    /// When the last sweep check ran (the first one runs as soon as the node is reachable).
    checked: Option<Instant>,
    warned: bool,
    /// The "no sweep address" warning was checked for this start.
    sweep_warned: bool,
}

impl Sweeper {
    async fn step(&mut self, state: &Arc<AppState>, cfg: &Config) {
        let due = self
            .checked
            .is_none_or(|t| t.elapsed() >= period(SWEEP_INTERVAL));
        // At most one wallet look-up per sweep interval (60 s) while the warning is not settled, so that a
        // node without an indexer is not asked every 2 s.
        if !self.sweep_warned && due && cfg.payout.sweep_address().is_none() {
            self.checked = Some(Instant::now());
            if let Ok(c) = crate::chain::Chain::connect_wallet(cfg, &state.service_pubkey).await {
                if let Ok(cap) = c.wallet_capacity().await {
                    self.sweep_warned = true;
                    if let Some(w) = crate::wallet::sweep_warning(
                        cfg.payout.sweep_address(),
                        cap,
                        cfg.payout.sweep_threshold_ckb,
                    ) {
                        tracing::warn!("{w}");
                    }
                }
            }
        }
        if !due || cfg.payout.sweep_address().is_none() {
            return;
        }
        let chain = match crate::chain::Chain::connect_wallet(cfg, &state.service_pubkey).await {
            Ok(c) => c.with_service_key(state.service_key).with_db(state.db.clone()),
            Err(e) => {
                if !self.warned {
                    tracing::warn!("runner wallet sweep unavailable: {e}");
                    self.warned = true;
                }
                return;
            }
        };
        self.checked = Some(Instant::now());
        // Like the renewal, only on a synced node (R2 checks the chain and the tip), never on what a stand-in on
        // the RPC port says.
        if state.r2_state() != crate::node::r2::R2State::Synced {
            return;
        }
        let _wallet = state.wallet_tx.lock().await;
        // One runner transaction at a time: not while keeper transactions, a sweep or a refresh are pending.
        if crate::wallet::busy_reason(&state.db).is_some() {
            return;
        }
        if let Err(e) = crate::wallet::sweep(&chain, cfg).await {
            tracing::warn!("runner wallet sweep failed: {e}");
        }
    }
}

/// The background renewal: every 30 minutes, two days before the expiry.
#[derive(Default)]
struct Renewer {
    checked: Option<Instant>,
}

impl Renewer {
    async fn step(&mut self, state: &AppState, cfg: &Config) {
        let every = period(RENEW_INTERVAL);
        if self.checked.is_some_and(|t| t.elapsed() < every) {
            return;
        }
        // Auto renew is its own setting (on by default), independent of the service runtime; the
        // node must be synced for the refresh transaction.
        let r2 = state.r2_state();
        if !cfg.registry.auto_renew
            || r2 != crate::node::r2::R2State::Synced
            || crate::wallet::busy_reason(&state.db).is_some()
        {
            return;
        }
        let chain = match crate::chain::Chain::connect(cfg, &state.service_pubkey).await {
            Ok(c) => c.with_service_key(state.service_key).with_db(state.db.clone()),
            Err(_) => return,
        };
        let due = match chain.renewal_state().await {
            Ok(Some((true, expiry, clock, _))) => crate::chain::renewal_due(expiry, clock),
            Ok(_) => false,
            Err(e) => {
                tracing::warn!("attestation renewal check failed: {e}");
                self.checked = Some(Instant::now());
                return;
            }
        };
        self.checked = Some(Instant::now());
        if !due {
            return;
        }
        let _wallet = state.wallet_tx.lock().await;
        // Checked again: a transaction may have been sent before the lock was free.
        if crate::wallet::busy_reason(&state.db).is_some() {
            self.checked = None;
            return;
        }
        match crate::renew::renew(&chain, cfg, &state.service_key, &state.service_pubkey).await {
            Ok(v) => {
                let _ = state.db.put_setting(crate::renew::RENEWAL_ERROR, "");
                tracing::info!(
                    "attestation renewed in {}, new expiry {} ms",
                    v["tx_hash"],
                    v["expiry_ms"]
                );
            }
            Err(e) => {
                tracing::warn!("attestation renewal failed, trying again in 30 minutes: {e}");
                let _ = state.db.put_setting(crate::renew::RENEWAL_ERROR, &e);
            }
        }
    }
}

pub async fn run(
    cfg: Config,
    config_path: PathBuf,
    data_root: PathBuf,
    confirm_mainnet: bool,
) -> Result<(), String> {
    cfg.validate()?;
    let net_dir = data_root.join(&cfg.network);
    let marker = net_dir.join(MAINNET_MARKER);
    if cfg.network == "mainnet" && !confirm_mainnet && !marker.exists() {
        return Err(
            "mainnet requires explicit confirmation: start once with `csr run --confirm-mainnet`"
                .into(),
        );
    }

    // First contact with the node happens before anything is written to disk.
    // The one node client of this run: its URL and network stay as they are until a restart.
    let client = Arc::new(node::NodeClient::new(&cfg.node.rpc_url, &cfg.network));
    let first = client.poll().await;
    let mut contacted = node::first_contact(&first.snap, &cfg.network)?;

    std::fs::create_dir_all(&net_dir)
        .map_err(|e| format!("cannot create {}: {e}", net_dir.display()))?;
    if cfg.network == "mainnet" && !marker.exists() {
        write_marker(&marker)?;
    }
    let set_log_level = logs::init(&net_dir.join("logs").join("csr.log"), &cfg.logging.level)?;
    let identity = Identity::load_or_create(&net_dir)?;
    // Read now (for its peer ID) only when `ranking.join` is on, i.e. when proofs are due; the key is read again
    // (and erased) for each proof. Never logged.
    let p2p_key = ConfiguredP2pKey::load_if(&cfg.node.p2p_key_file, cfg.ranking.join);
    let identity_status = p2p_key.status(first.snap.node_id.as_deref());
    let db = Db::open(&net_dir.join("csr.db"))?;
    let monitor = Arc::new(Monitor::new(data_root.clone()));
    let bind = cfg.dashboard.bind.clone();
    let listener = tokio::net::TcpListener::bind(&bind)
        .await
        .map_err(|e| format!("cannot listen on {bind}: {e}"))?;

    let state = Arc::new(AppState {
        config_path,
        net_dir,
        started: Instant::now(),
        service_pubkey: identity.service_pubkey.clone(),
        service_key: identity.service_key,
        storage_key: identity.storage_key,
        ping_nonces: Mutex::new(Default::default()),
        db,
        set_log_level,
        peer_id: RwLock::new(first.snap.node_id.clone()),
        node: RwLock::new(first),
        node_client: client.clone(),
        resources: RwLock::new(Some(monitor.sample())),
        last_check_ok_at: AtomicI64::new(0),
        clock_skew_at: AtomicI64::new(0),
        clock_skew_warned_at: AtomicI64::new(0),
        config_write: Mutex::new(()),
        wallet_tx: Default::default(),
        monitor_cache: Default::default(),
        sessions: Default::default(),
        login_limiter: Default::default(),
        update: Default::default(),
        config: RwLock::new(cfg),
        p2p_key,
        identity_status: RwLock::new(identity_status.clone()),
        identity_proofs: Default::default(),
        net_rpc_missing: Default::default(),
        catalog_busy: Default::default(),
        bound_addr: Default::default(),
    });
    if let Ok(a) = listener.local_addr() {
        let _ = state.bound_addr.set(a);
    }
    tracing::info!(
        "csr {} started on {} ({}), service key {}",
        env!("CARGO_PKG_VERSION"),
        bind,
        state.config.read().unwrap().network,
        state.service_pubkey
    );
    match identity_status.state {
        "off" => tracing::info!(
            "node identity: off (node.p2p_key_file not set; monitors will not rank the node once they require the proof)"
        ),
        "not_read" => tracing::info!("node identity: key file not read (ranking.join is off)"),
        "proven" | "unknown" => tracing::info!(
            "node identity: P2P key loaded ({})",
            identity_status.state
        ),
        _ => tracing::error!(
            "node identity: {}: {}",
            identity_status.state,
            identity_status.message.as_deref().unwrap_or("")
        ),
    }
    if !state.config.read().unwrap().payout.lock_args.is_empty() {
        tracing::warn!(
            "payout.lock_args is set but ignored: since A8 the tips go into the runner wallet \
             (see `csr wallet status`); remove it from the config"
        );
    }

    // Before anything reads or deletes entries: remove leftover temporary files, count the used space, and
    // convert old entries to storage format version 2.
    {
        let root = crate::service::storage_root(&state.config.read().unwrap(), &data_root);
        let key = state.storage_key;
        for e in crate::storage::start(&root) {
            tracing::warn!("storage: {e}");
        }
        let n = crate::storage::migrate_v1(&root, &key)
            .map_err(|e| format!("storage migration failed: {e}"))?;
        tracing::info!("storage: migrated {n} version 1 entries");
    }

    let (stop_tx, stop_rx) = watch::channel(false);
    let (fatal_tx, mut fatal_rx) = mpsc::channel::<String>(1);
    // The background tasks; if one ends while no shutdown was requested, the process ends too.
    let mut tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
    let mut names: std::collections::HashMap<tokio::task::Id, &'static str> = Default::default();

    // R2 guard.
    {
        let state = state.clone();
        let mut stop = stop_rx.clone();
        let client = state.node_client.clone();
        let network = client.network().to_string();
        let h = tasks.spawn(async move {
            let p = period(R2_INTERVAL);
            let mut tick = interval_at(TokioInstant::now() + p, p);
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = tick.tick() => {},
                    _ = stop.changed() => return,
                }
                let polled: Polled = client.poll().await;
                if !contacted {
                    match node::first_contact(&polled.snap, &network) {
                        Ok(c) => contacted = c,
                        Err(e) => {
                            let _ = fatal_tx.send(e).await;
                            return;
                        }
                    }
                }
                if let Some(id) = &polled.snap.node_id {
                    *state.peer_id.write().unwrap() = Some(id.clone());
                }
                let old = state.node.read().unwrap().report.state;
                if old != polled.report.state {
                    tracing::info!(
                        "R2 state {} -> {} {:?}",
                        old.as_str(),
                        polled.report.state.as_str(),
                        polled.report.reasons
                    );
                }
                if !state.set_polled(polled) {
                    tracing::warn!("a node result of another client was refused");
                }
            }
        });
        names.insert(h.id(), "R2 guard");
    }

    // Resource refresh (every 5 s) and metric samples into SQLite.
    {
        let state = state.clone();
        let mut stop = stop_rx.clone();
        let h = tasks.spawn(async move {
            let refresh = if fast_tick() {
                Duration::from_secs(1)
            } else {
                RESOURCE_INTERVAL
            };
            let every = period(SAMPLE_INTERVAL);
            let mut tick = interval_at(TokioInstant::now() + Duration::from_millis(500), refresh);
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let mut last_saved: Option<Instant> = None;
            loop {
                tokio::select! {
                    _ = tick.tick() => {},
                    _ = stop.changed() => return,
                }
                let m = monitor.clone();
                let Ok(r) = tokio::task::spawn_blocking(move || m.sample()).await else {
                    continue;
                };
                *state.resources.write().unwrap() = Some(r.clone());
                if last_saved.map(|t| t.elapsed() >= every).unwrap_or(true) {
                    last_saved = Some(Instant::now());
                    let tip_lag = state.node.read().unwrap().report.tip_lag;
                    let sample = Sample {
                        t: now(),
                        cpu_percent: r.cpu.total_percent,
                        ram_free_mb: r.ram.free_mb,
                        tip_lag,
                        disk_free_gb: Some(r.disk.free_gb),
                    };
                    if let Err(e) = state.db.add_sample(&sample) {
                        tracing::warn!("storing metric sample failed: {e}");
                    }
                }
            }
        });
        names.insert(h.id(), "resource sampler");
    }

    // Keeper: on every new block discover jobs (runtime on), run a batch and track settlements.
    // The same task sweeps the runner wallet (every 60 s, independent of the runtime), so that the
    // runner's own transactions go out one at a time.
    if let Ok(n) = state.db.requeue_interrupted() {
        if n > 0 {
            tracing::info!("{n} interrupted job run(s) queued again");
        }
    }
    {
        let state = state.clone();
        let mut stop = stop_rx.clone();
        let h = tasks.spawn(async move {
            let p = period(DISCOVERY_INTERVAL);
            let mut tick = interval_at(TokioInstant::now() + Duration::from_millis(500), p);
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let mut keeper: Option<crate::keeper::Keeper> = None;
            let mut last_tip = None;
            let mut warned = false;
            let mut follower = Follower::default();
            let mut sweeper = Sweeper::default();
            let mut last_prune: Option<Instant> = None;
            let mut renewer = Renewer::default();
            loop {
                tokio::select! {
                    _ = tick.tick() => {},
                    _ = stop.changed() => return,
                }
                if last_prune.is_none_or(|t| t.elapsed() >= Duration::from_secs(3600)) {
                    last_prune = Some(Instant::now());
                    match state.db.prune_runs(now(), 30 * 86400) {
                        Ok(n) => tracing::debug!("pruned {n} old job run(s)"),
                        Err(e) => tracing::warn!("cannot prune old job runs: {e}"),
                    }
                    if let Err(e) = state.db.prune_journal(now()) {
                        tracing::warn!("cannot prune the wallet journal: {e}");
                    }
                }
                let cfg = state.config.read().unwrap().clone();
                follower.step(&state, &cfg).await;
                sweeper.step(&state, &cfg).await;
                renewer.step(&state, &cfg).await;
                // Never start keeper transactions while a sweep is pending: both spend the wallet.
                // Submitted transactions are still followed.
                // The same holds for a pending attestation refresh.
                let tip = state.node.read().unwrap().report.tip;
                if holds_jobs(&state.db, tip) {
                    if let Some(k) = keeper.as_mut() {
                        if let Err(e) = k.follow(&state, &cfg).await {
                            tracing::warn!("job tracking: {e}");
                        }
                    }
                    continue;
                }
                let r2 = state.r2_state();
                let (rt, _) = crate::app::runtime_state(cfg.runtime.enabled, &cfg.network, r2);
                let submitting = state
                    .db
                    .runs_in(&[crate::keeper::SUBMITTING, crate::keeper::COMMITTED])
                    .map(|r| !r.is_empty())
                    .unwrap_or(false);
                // Off / mainnet-gated: nothing runs; only transactions already submitted are followed.
                if (rt == "off" || rt == "inactive") && !submitting {
                    continue;
                }
                if keeper.is_none() {
                    match crate::chain::Chain::connect(&cfg, &state.service_pubkey).await {
                        Ok(c) => {
                            keeper = Some(crate::keeper::Keeper::new(
                                c.with_service_key(state.service_key).with_db(state.db.clone()),
                            ))
                        }
                        Err(e) => {
                            if !warned {
                                tracing::warn!("job discovery unavailable: {e}");
                                warned = true;
                            }
                            continue;
                        }
                    }
                }
                let k = keeper.as_mut().expect("connected");
                let chain_tip = match k.tip().await {
                    Ok(t) => t,
                    Err(e) => {
                        tracing::warn!("job discovery failed: {e}");
                        continue;
                    }
                };
                if last_tip == Some(chain_tip) {
                    continue;
                }
                // Errors are retried at the next block.
                last_tip = Some(chain_tip);
                let _wallet = state.wallet_tx.lock().await;
                // Read again after the wallet lock: the lock can be held for a long time.
                let (r2, rt, reason) = {
                    let r2 = state.r2_state();
                    let (rt, reason) = crate::app::runtime_state(cfg.runtime.enabled, &cfg.network, r2);
                    (r2, rt, reason)
                };
                let hold = if rt == "on" {
                    run_hold(&state, &cfg, r2)
                } else {
                    reason
                };
                match k
                    .tick(&state, &cfg, rt != "off" && rt != "inactive", hold)
                    .await
                {
                    Ok(summary) => tracing::debug!("{summary}"),
                    Err(e) => tracing::warn!("job scheduler: {e}"),
                }
            }
        });
        names.insert(h.id(), "keeper loop");
    }

    // Catalog: scan the node for service manifests at start, every `catalog.scan_hours` and on demand
    // (also while the runtime is off). The R2 guard must be Synced; otherwise try again in 30 minutes.
    {
        let state = state.clone();
        let mut stop = stop_rx.clone();
        let h = tasks.spawn(async move {
            let p = period(CATALOG_INTERVAL);
            let mut tick = interval_at(TokioInstant::now() + Duration::from_secs(1), p);
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let mut retry_at: i64 = 0;
            let mut first = true;
            let mut off_logged = false;
            loop {
                tokio::select! {
                    _ = tick.tick() => {},
                    _ = stop.changed() => return,
                }
                let cfg = state.config.read().unwrap().clone();
                match crate::catalog::off_reason(&cfg) {
                    Ok(None) => {}
                    other => {
                        if !off_logged {
                            off_logged = true;
                            tracing::info!(
                                "service catalog is off: {}",
                                other.unwrap_or_else(|e| Some(e)).unwrap_or_default()
                            );
                        }
                        continue;
                    }
                }
                let now_ms = crate::catalog::now_ms();
                let last: i64 = state
                    .db
                    .get_setting(crate::catalog::LAST_SCAN)
                    .ok()
                    .flatten()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let due = first || now_ms >= last + cfg.catalog.scan_hours as i64 * 3_600_000;
                if !due || now_ms < retry_at {
                    continue;
                }
                first = false;
                if let Err(e) = crate::catalog::scan_guarded(&state, &cfg).await {
                    if e != "busy" {
                        tracing::warn!("service catalog scan failed, trying again in 30 minutes: {e}");
                        retry_at = now_ms + crate::catalog::RETRY_MS;
                    }
                }
            }
        });
        names.insert(h.id(), "catalog scan");
    }

    // Consumed-cell watch: on every new block check out points of the delete_on_consume rules (all services,
    // also disabled ones, independent of the runtime) and apply those whose spend is final.
    {
        let state = state.clone();
        let mut stop = stop_rx.clone();
        let h = tasks.spawn(async move {
            let p = period(CONSUMED_INTERVAL);
            let mut tick = interval_at(TokioInstant::now() + Duration::from_millis(750), p);
            tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
            let mut last_tip: Option<u64> = None;
            let mut rules = crate::consumed::RuleWatch::new();
            loop {
                tokio::select! {
                    _ = tick.tick() => {},
                    _ = stop.changed() => return,
                }
                let cfg = state.config.read().unwrap().clone();
                let client = state.node_client.rpc().clone();
                let tip = match client.call("get_tip_block_number", serde_json::json!([])).await {
                    Ok(v) => match node::rpc::hex_u64(&v) {
                        Some(t) => t,
                        None => continue,
                    },
                    Err(_) => continue,
                };
                if last_tip == Some(tip) {
                    continue;
                }
                last_tip = Some(tip);
                if let Err(e) = rules.round(&state, &cfg, &client).await {
                    tracing::warn!("delete_on_consume check failed: {e}");
                }
            }
        });
        names.insert(h.id(), "consumed-cell watch");
    }

    let app = web::router(state.clone());
    let dash_proxies: Vec<std::net::IpAddr> = state
        .config
        .read()
        .unwrap()
        .dashboard
        .trusted_proxies
        .iter()
        .filter_map(|p| p.parse().ok())
        .collect();
    let mut srv_stop = stop_rx.clone();
    let h = tasks.spawn(async move {
        if let Err(e) = crate::server::serve_with_limits(
            listener,
            app,
            crate::server::ServerLimits::dashboard().with_proxies(dash_proxies),
            async move {
                let _ = srv_stop.changed().await;
            },
        )
        .await
        {
            tracing::error!("dashboard server failed: {e}");
        }
    });
    names.insert(h.id(), "dashboard server");

    // Ping port: only when ranking is joined and the mode includes inbound.
    {
        let (join, mode, pbind) = {
            let c = state.config.read().unwrap();
            (
                c.ranking.join,
                c.ranking.ping_mode.clone(),
                c.ranking.ping_bind.clone(),
            )
        };
        if ping_listener_wanted(join, &mode) {
            let l = tokio::net::TcpListener::bind(&pbind)
                .await
                .map_err(|e| format!("cannot listen on {pbind}: {e}"))?;
            tracing::info!("ping responder listening on {pbind}");
            let responder = ping::inbound::Responder::new(state.clone());
            let limits = crate::server::ServerLimits::ping(responder.trusted());
            let app = ping::inbound::router(responder);
            let mut st = stop_rx.clone();
            let h = tasks.spawn(async move {
                let _ = crate::server::serve_with_limits(l, app, limits, async move {
                    let _ = st.changed().await;
                })
                .await;
            });
            names.insert(h.id(), "ping responder");
        }
    }

    let h = tasks.spawn(web::watch_password(state.clone(), stop_rx.clone()));
    names.insert(h.id(), "password watch");
    let h = tasks.spawn(ping::outbound::run(state.clone(), stop_rx.clone()));
    names.insert(h.id(), "outbound check-in");
    let h = tasks.spawn(ping::outbound::identity_loop(state.clone(), stop_rx.clone()));
    names.insert(h.id(), "node identity proofs");
    let h = tasks.spawn(crate::monitor::add_node_loop(state.clone(), stop_rx.clone()));
    names.insert(h.id(), "add_node");
    let h = tasks.spawn(crate::update::background(state.clone(), stop_rx.clone()));
    names.insert(h.id(), "update check");

    let result = tokio::select! {
        biased;
        _ = shutdown_signal() => {
            tracing::info!("shutting down");
            Ok(())
        }
        Some(e) = fatal_rx.recv() => Err(e),
        Some(ended) = tasks.join_next_with_id() => {
            let id = match &ended {
                Ok((id, _)) => *id,
                Err(e) => e.id(),
            };
            let name = names.get(&id).copied().unwrap_or("a background task");
            let how = match ended {
                Ok(_) => "ended".to_string(),
                Err(e) => format!("failed: {e}"),
            };
            tracing::error!("{name} {how} without a shutdown request, exiting");
            Err(format!("{name} {how}"))
        }
    };
    let _ = stop_tx.send(true);
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    if result.is_ok() {
        // A requested stop: end the keeper (its drop stops the sandbox), then do not count the runs it
        // interrupted. After a crash or an error they stay counted.
        let _ = tokio::time::timeout(Duration::from_secs(1), tasks.shutdown()).await;
        if let Err(e) = state.db.end_all_run_starts() {
            tracing::warn!("cannot update the interrupted job runs: {e}");
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pending_sweep_survives_a_restart() {
        let tmp = crate::test_tmp();
        let file = tmp.path().join("csr.db");
        let db = Db::open(&file).unwrap();
        assert!(!crate::wallet::sweep_pending(&db));
        // The marker of an earlier version moves into the journal at the next start.
        db.put_setting("sweep_pending", "0xabc:1234").unwrap();
        db.put_setting("refresh_pending", "0xdef:1235").unwrap();
        drop(db);
        for _ in 0..2 {
            let db = Db::open(&file).unwrap();
            assert!(crate::wallet::sweep_pending(&db) && crate::wallet::refresh_pending(&db));
            let sweep = db.journal_entry("0xabc").unwrap().unwrap();
            assert_eq!((sweep.sent_block, sweep.state.as_str()), (1234, crate::journal::SENT));
            assert_eq!(db.get_setting("sweep_pending").unwrap(), None);
        }
        let db = Db::open(&file).unwrap();
        // It holds back the jobs for 500 blocks. After that it stays pending, but the jobs go on.
        db.journal_end("0xdef", crate::journal::REJECTED, 1300, None, None).unwrap();
        assert!(holds_jobs(&db, None) && holds_jobs(&db, Some(1733)) && !holds_jobs(&db, Some(1734)));
        assert!(crate::wallet::sweep_pending(&db));
        db.journal_end("0xabc", crate::journal::REJECTED, 1300, None, None).unwrap();
        assert!(!crate::wallet::sweep_pending(&Db::open(&file).unwrap()));
    }

    #[test]
    fn garbage_sweep_setting_is_ignored() {
        let tmp = crate::test_tmp();
        let file = tmp.path().join("csr.db");
        Db::open(&file).unwrap().put_setting("sweep_pending", "nonsense").unwrap();
        assert!(!crate::wallet::sweep_pending(&Db::open(&file).unwrap()));
    }
}

#[cfg(test)]
#[path = "../../acceptance/aiworker-csr-07-security/run_tests.rs"]
mod aiworker_07_run_tests;

#[cfg(test)]
mod audit_presign_tests {
    use crate::chain::CKB;
    use crate::testnode::{cap, rig, Rig};
    use serde_json::json;

    /// A testnet runner with a sweep address, the default sweep amounts and one 100,000 CKB wallet cell.
    async fn sweep_rig() -> (Rig, String) {
        let mut r = rig().await;
        r.cfg.payout.sweep_address = crate::address::sighash_address("testnet", &[7u8; 20]);
        r.cfg.validate().unwrap();
        *r.st.config.write().unwrap() = r.cfg.clone();
        let op = r.add_wallet(100_000 * CKB);
        (r, op)
    }

    async fn sweep(r: &Rig) -> usize {
        super::Sweeper::default().step(&r.st, &r.cfg).await;
        r.sent().len()
    }

    #[tokio::test]
    async fn audit_p8_1_understated_wallet_capacity_not_signed() {
        let claimed = json!(format!("0x{:x}", 1_600 * CKB));

        // The listed capacity must be the one of the creating transaction.
        let (r, op) = sweep_rig().await;
        r.w.lock().unwrap().listed(&op)["output"]["capacity"] = claimed.clone();
        assert_eq!(r.chain().await.wallet_capacity().await.unwrap(), 1_600 * CKB);
        assert_eq!(sweep(&r).await, 0);

        // The creating transaction must have the hash of the out point.
        let (r, op) = sweep_rig().await;
        let hash = crate::chain::parse_out_point(&op).unwrap().0;
        {
            let mut w = r.w.lock().unwrap();
            w.listed(&op)["output"]["capacity"] = claimed.clone();
            w.txs.get_mut(&hash).unwrap()["transaction"]["outputs"][0]["capacity"] = claimed.clone();
        }
        assert_eq!(sweep(&r).await, 0);

        // The creating transaction must be known.
        let (r, op) = sweep_rig().await;
        {
            let mut w = r.w.lock().unwrap();
            w.listed(&op)["output"]["capacity"] = claimed;
            w.txs.clear();
        }
        assert_eq!(sweep(&r).await, 0);

        // Control: the same sweep with an honest node is sent, and its real fee is small.
        let (r, _) = sweep_rig().await;
        assert_eq!(sweep(&r).await, 1);
        let out: u64 = r.sent()[0]["outputs"].as_array().unwrap().iter().map(cap).sum();
        assert!(100_000 * CKB - out < crate::presign::MAX_FEE_SHANNONS);
    }
}
