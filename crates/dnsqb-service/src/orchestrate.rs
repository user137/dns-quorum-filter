//! `dnsqb-service` binary orchestration (T-143) — TCP accept loop + TLS
//! termination only; `DoH` GET/POST request/response logic lives in
//! [`crate::dispatch`] (unit-tested there without a live socket). [`run`]
//! itself is deliberately not unit-tested, same "hardcoded real resource,
//! untested by design" precedent as [`crate::paths::app_data_dir`]/
//! [`crate::cert::write_cert_and_key_to_app_data`] — see the manual
//! smoke-test step recorded for T-143 in `TASKS-DONE.md` instead.
//!
//! **T-210 (moved here from `dnsqb-service/src/main.rs`):** that binary is
//! a separate crate linking this lib externally, so keeping this
//! orchestration there forced ~20 internal helpers (`run_*`/`load_*`
//! persistence and updater entry points, `serve`, `AppState`, …) to be
//! `pub` at the crate root for no reason other than that one file. `main.rs`
//! is now a three-line shim calling [`run`]; the helpers below that only
//! [`run`] itself calls no longer need to be reachable from outside this
//! crate at all.
//!
//! Батч 3.3 adds the service side of the watchdog (SPEC.md §7): the channel-1
//! heartbeat pipe server, the `service.hb` touch loop (channel 2), and the
//! `service -> watcher` decision loop, all detached `tokio` tasks
//! ([`spawn_watchdog_tasks`]). Two interpretations of §7.1 worth naming: (a)
//! the service sends no channel-1 ping frame of its own — a regularly-arriving
//! ping from the watcher *is* its channel-1 liveness evidence (§7.1 #1's "both
//! directions multiplexed"); (b) the `service -> watcher` direction is never
//! written to `watchdog-state.json` — `dnsqb-watcher` is its sole writer
//! (§7.1 #7) — so this side acts and logs loudly but does not persist. The
//! decision logic itself is the pure `watchdog::loop_driver`, unit-tested
//! there; these task shells stay untested by the precedent above.
//!
//! **§7.1 #7 boundary (T-210):** [`run_service_to_watcher_watchdog`] below is
//! reachable only from [`run`], and only `dnsqb-service`'s own `main.rs`
//! calls [`run`] — `dnsqb-watcher` links this same lib but must never call
//! [`run`] or [`run_service_to_watcher_watchdog`] directly. Before this
//! module existed that boundary was physical (two separate `main.rs`
//! files); now that both binaries link one lib, it is enforced only by "who
//! actually calls this," so it is named here explicitly rather than left to
//! be discovered by whoever next reads this file from `dnsqb-watcher`'s
//! side.

use crate::blocklist_updater::run_blocklist_updater;
use crate::bootstrap::ResolverMode;
use crate::cache::Cache;
use crate::cache_persist::{load_persisted_cache, run_cache_persister, CacheInit};
use crate::cert_watch::run_cert_trust_watch;
use crate::config::{LimitsConfig, ResolverConfig};
use crate::dispatch::{
    AppState, CacheState, GeoipInit, GeoipState, OverridesState, PersistPaths, PersistTarget,
    RuntimeInit,
};
use crate::events::run_status_sampler;
use crate::geoip::GeoipReader;
use crate::geoip_credentials::{load as load_maxmind_credentials, migrate_legacy_credentials_file};
use crate::geoip_updater::{run_geoip_updater, GeoipSource};
use crate::jobs::JobId;
use crate::listener::{bind_listener, BindError};
use crate::log_persist::{load_persisted_query_log, run_query_log_persister, QueryLogInit};
use crate::log_throttle::WarnThrottle;
use crate::logging::init as init_logging;
use crate::overrides::{InvalidEntry, OverrideLists};
use crate::paths::app_data_dir;
use crate::pause_watch::run_pause_watcher;
use crate::personal_zone_persist::{
    load_persisted_personal_zone, run_personal_zone_task, PersonalZoneInit,
};
use crate::personal_zone_stats::PersonalZoneStats;
use crate::query_log::QueryLogPolicy;
use crate::rating_filter::ZoneLists;
use crate::reachability::run_reachability_prober;
use crate::run_mode::RunMode;
use crate::startup_failure::{self, StartupFailure};
use crate::timeout::TimeoutConfig;
use crate::tls::load_or_generate_server_config;
use crate::topn_updater::{load_zone_from_disk, run_topn_updater};
use crate::upstream::ReqwestDohClient;
use crate::watchdog::instance::{
    acquire as acquire_instance_guard, write_pid_file, GuardError, InstanceGuard,
    Role as InstanceRole,
};
use crate::zone_removal_persist::{
    load_persisted_zone_removals, run_zone_removal_persister, ZoneRemovalsInit,
};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use hyper_util::server::graceful::GracefulShutdown;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

// Batch 3.3 — the watchdog wiring (SPEC.md §7). Windows-only for now, the same
// `#[cfg(windows)]` seam `watchdog::pipe` already sits behind; the Фаза 6 port
// lifts both together.
#[cfg(windows)]
use crate::watchdog::heartbeat_file::{
    is_stale, read as read_heartbeat_file, touch as touch_heartbeat_file,
};
#[cfg(windows)]
use crate::watchdog::instance::read_pid_file;
#[cfg(windows)]
use crate::watchdog::loop_driver::{ChannelObs, Direction, Effect, LoopDriver};
#[cfg(windows)]
use crate::watchdog::pid_check::verify_pid_alive;
#[cfg(windows)]
use crate::watchdog::pipe::HeartbeatPipeServer;
#[cfg(windows)]
use crate::watchdog::spawn::spawn_sibling;
#[cfg(windows)]
use crate::watchdog::state::WatchdogState;
#[cfg(windows)]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(windows)]
use std::time::SystemTime;

/// The `DoH` listener's TLS acceptor from the certificate in `app_data`
/// (generated on a first run). No app-data directory or no usable
/// certificate ends startup with `CertificateUnavailable`.
fn load_tls_acceptor(app_data: Option<&Path>) -> TlsAcceptor {
    let Some(dir) = app_data else {
        tracing::error!(
            "failed to obtain a TLS certificate: no app-data directory (%LOCALAPPDATA% is not set)"
        );
        fail_startup(None, StartupFailure::CertificateUnavailable);
    };
    match load_or_generate_server_config(dir) {
        Ok(config) => TlsAcceptor::from(Arc::new(config)),
        Err(err) => {
            tracing::error!("failed to obtain a TLS certificate: {err}");
            fail_startup(Some(dir), StartupFailure::CertificateUnavailable);
        }
    }
}

/// `dnsqb-service`'s whole startup + serve-until-shutdown sequence. Called
/// once from `dnsqb-service/src/main.rs`'s `#[tokio::main] async fn main`
/// (T-210) — see the module doc's §7.1 #7 note for why `dnsqb-watcher` must
/// never call this. Returns after a clean shutdown; a failed start exits the
/// process with a non-zero code.
pub async fn run(mode: RunMode) {
    run_with(mode, None).await;
}

/// What the Windows service manager adds to a supervised run (T-305 batch
/// 7b): its stop request, which may come before the service is up, and the
/// "it is up" report once the listeners are bound.
pub(crate) struct ServiceHooks {
    pub(crate) stop: Arc<tokio::sync::Notify>,
    pub(crate) ready: Box<dyn FnOnce() + Send>,
}

pub(crate) async fn run_with(mode: RunMode, hooks: Option<ServiceHooks>) {
    let supervised = matches!(mode, RunMode::Supervised(_));
    // T-305 batch 7b: before any key is read.
    #[cfg(all(windows, feature = "server"))]
    if supervised {
        crate::key_store::use_server_files();
    }
    let (stop, ready) = hooks.map(|hooks| (hooks.stop, hooks.ready)).unzip();
    let app_data = resolve_data_dir(&mode);

    // T-92: take the single-instance lock *before* `load_or_generate_server_config`
    // (SPEC.md §7.1 #2) - on a first run two concurrently-started services would
    // otherwise both reach `GeneratedFirstRun`, each writing `cert.pem` and each
    // `store_secret`-ing its key into the same app-data-derived entry, leaving a
    // `cert.pem` on disk that doesn't match the key the surviving process serves
    // (the mismatch class T-67's discard ordering exists to avoid). Held for the
    // whole process lifetime; the OS frees the handle on exit.
    let _instance_guard = acquire_service_guard(app_data.as_deref(), supervised);

    let acceptor = load_tls_acceptor(app_data.as_deref());

    let resolver_config = load_resolver_config(app_data.as_deref());

    let listener = bind_doh_listener(app_data.as_deref(), resolver_config.port).await;

    let admin = bind_admin_listener(&mode, &resolver_config).await;
    let lan = bind_lan_listeners(&mode, &resolver_config);

    let resolver_mode = initial_resolver_mode(&resolver_config, lan.is_some());
    let client = build_doh_client(app_data.as_deref(), &resolver_mode);

    let (overrides, invalid_overrides) = load_overrides(app_data.as_deref());

    let runtime = RuntimeInit {
        providers: resolver_config.providers.clone(),
        timeout: TimeoutConfig {
            mode: resolver_config.timeout_mode,
            duration: Duration::from_millis(resolver_config.timeout_ms.into()),
        },
        serve_baseline_when_filters_unreachable: resolver_config
            .serve_baseline_when_filters_unreachable,
        domain_sharing_consent: resolver_config.domain_sharing_consent,
        resolver_mode,
        plain_dns_port: crate::plain_dns::PLAIN_DNS_PORT,
        lan_active: lan.is_some(),
    };
    // T-52/T-149: the admin channel persists a config change back to
    // whichever path it was loaded from - see `build_persist_target`'s own
    // doc for the `None`-app-data-dir tolerance and the `paths` invariant.
    let persist = build_persist_target(&resolver_config, app_data.as_deref());

    // T-75: a database a previous run already downloaded is loaded
    // synchronously here so a restart doesn't lose GeoIP filtering until the
    // background updater's next periodic check completes - `geoip_path` is
    // `None` under the same "no app-data directory" tolerance every other
    // persisted file in this function already applies.
    let geoip_path = app_data.as_deref().map(|dir| dir.join("geoip.mmdb"));
    // `GeoipInit` bundles the startup filter state `AppState::new` splits
    // into its own fields (see that type's doc): T-76 blocked-country list,
    // T-163 database source, T-124 the rating-filter zone from disk.
    let geoip = build_geoip_init(app_data.as_deref(), geoip_path.as_deref(), &resolver_config);

    // T-146/T-291: build the query log with the configured window and seed
    // it from the encrypted day files when `persist_query_log` is set.
    let QueryLogInit {
        log: query_log,
        disk: query_log_disk,
    } = load_persisted_query_log(app_data.as_deref(), query_log_policy(&resolver_config));

    // T-97: decrypt `cache.enc` for a warm-cache restart when `persist_cache`
    // is set. The cache itself is built inside `AppState::new`, so the restored
    // entries are applied just after the state exists; `flusher` feeds the
    // background persister.
    let CacheInit {
        restore: cache_restore,
        flusher: cache_flusher,
    } = load_persisted_cache(app_data.as_deref(), resolver_config.persist_cache);

    // T-108/T-138: `zone-removals.enc` / `personal-zone.enc`, see below.
    let RatingFilterPersistenceInit {
        zone_removals: zone_removals_restore,
        zone_removals_flusher,
        personal_stats: personal_zone_stats_restore,
        personal_zone: personal_zone_restore,
        personal_zone_flusher,
    } = load_rating_filter_persistence(app_data.as_deref(), &resolver_config);

    // Cache config is live-editable (T-153); built from the `[cache]` table.
    let state = Arc::new(AppState::new(
        client,
        OverridesState {
            lists: overrides,
            invalid: invalid_overrides,
        },
        runtime,
        CacheState {
            cache: Cache::new(&resolver_config.cache),
            config: resolver_config.cache,
        },
        geoip,
        query_log,
        persist,
    ));
    state.set_server_edition(supervised);
    record_cert_fingerprint(&mode, &state);

    // T-97: seed the cache from `cache.enc` before the listener accepts
    // traffic, then start its persister (no-op when `persist_cache` is off).
    state.restore_cache(cache_restore).await;
    // T-108/T-138: seed the overlay/personal zone too, same as the cache above.
    state.restore_rating_filter_removed(zone_removals_restore);
    // T-221: `resolver_config.personal_zone` must be threaded through here
    // explicitly - `AppState::new` never sees it (it always constructs
    // `PersonalZoneConfig::default()`, see that call's own comment), and
    // this was the missing call that left `[personal_zone].enabled` from
    // `resolver_config.toml` unobserved until an `/admin/reset`.
    state.restore_personal_zone(
        personal_zone_stats_restore,
        personal_zone_restore,
        resolver_config.personal_zone,
    );
    seed_live_settings(&state, &resolver_config);
    state.install_query_log_disk(query_log_disk);
    let persisters: Vec<JoinHandle<()>> = [
        spawn_query_log_persister(&state, app_data.is_some()),
        spawn_cache_persister(&state, cache_flusher),
        spawn_zone_removal_persister(&state, zone_removals_flusher),
        spawn_personal_zone_task(&state, personal_zone_flusher),
    ]
    .into_iter()
    .flatten()
    .collect();
    spawn_public_http_tasks(&state, geoip_path, app_data.clone());
    spawn_status_sampler(&state);

    let port = resolver_config.port;
    tracing::info!("dns-quorum-filter listening on https://127.0.0.1:{port}/dns-query");

    spawn_mode_tasks(supervised, stop, &state, app_data.as_deref());
    spawn_admin_socket(&mode, &state, admin.as_ref(), &acceptor);
    // T-305 batch 3b: plain DNS starts where DoH does, after the flag
    // watchers are spawned, not before them. A failed bind is a status
    // (`BIND_FAILED`), never a startup failure — `DoH` keeps working.
    // Nothing is listening yet, so nothing can be stopped here.
    state.install_plain_dns_resolver();
    drop(state.apply_plain_dns(resolver_config.plain_dns.enabled));
    let lan_doh = serve_lan_listeners(&state, lan);

    // Every listener is bound by now: a start that was going to fail has.
    if let Some(ready) = ready {
        ready();
    }
    let limits = resolver_config.limits;
    serve_listeners(listener, admin, acceptor, state, limits, lan_doh).await;
    await_final_flushes(persisters, FINAL_FLUSH_LIMIT).await;
}

/// Which listener a connection came in on, so the right gate serves it.
#[derive(Clone)]
enum Channel {
    /// The desktop app's one listener: `DoH` and `/admin/*` on one port,
    /// `/admin/*` for the owner only (T-307).
    Desktop(Arc<crate::desktop_auth::DesktopAuth>),
    /// The server edition's `DoH` port: `/dns-query` and `/health` only.
    #[cfg(feature = "server")]
    ServerDns,
    /// The server edition's signed-in admin port.
    #[cfg(feature = "server")]
    ServerAdmin(Arc<crate::admin_gate::AdminGate>),
    /// T-312: the server edition's LAN `DoH` port, `/dns-query` only, for
    /// one connection from `peer`.
    #[cfg(feature = "server")]
    LanDoh(Arc<dyn crate::plain_dns::SourceGate>, std::net::IpAddr),
}

async fn serve_on(
    channel: Channel,
    req: hyper::Request<hyper::body::Incoming>,
    state: Arc<AppState<ReqwestDohClient>>,
) -> Result<hyper::Response<crate::events::EventBody>, std::convert::Infallible> {
    match channel {
        Channel::Desktop(auth) => crate::desktop_auth::serve_desktop(req, state, auth).await,
        #[cfg(feature = "server")]
        Channel::ServerDns => crate::admin_gate::serve_dns(req, state).await,
        #[cfg(feature = "server")]
        Channel::ServerAdmin(gate) => crate::admin_gate::serve_admin(req, state, gate).await,
        #[cfg(feature = "server")]
        Channel::LanDoh(gate, peer) => {
            use http_body_util::BodyExt;
            let response = crate::dispatch::serve_lan_doh(req, &state, &*gate, peer).await;
            Ok(response.map(BodyExt::boxed))
        }
    }
}

/// The server edition's admin listener and its sign-in state, shared with the
/// local admin socket.
#[cfg(feature = "server")]
struct ServerAdmin {
    listener: tokio::net::TcpListener,
    port: u16,
    auth: Arc<crate::admin_auth::AdminAuth>,
}

/// No admin listener without the `server` feature.
#[cfg(not(feature = "server"))]
enum ServerAdmin {}

/// T-305 batch 6: the server edition's LAN listeners, bound but not yet
/// served.
#[cfg(feature = "server")]
struct LanListeners {
    sockets: crate::plain_dns::Sockets,
    allow_from: Vec<crate::ip_prefix::IpPrefix>,
    /// T-312: `DoH`/`DoT` when `[lan]` sets a port for them.
    encrypted: Option<crate::dispatch::LanEncrypted>,
    handshake_timeout: Duration,
}

/// Seeds the live settings `AppState::new` leaves at placeholders.
fn seed_live_settings(state: &AppState<ReqwestDohClient>, resolver_config: &ResolverConfig) {
    // T-218 Фаза 7, Батч 7.3: seed the live `[blocklist_bundles]` config the
    // same way — `AppState::new` always constructs the placeholder `Default`
    // (see that field's own doc), so this call is what actually observes a
    // hand-edited `resolver_config.toml` value until an `/admin/reset`. No
    // disk-warm-start here (see `blocklist_updater::load_blocklist_bundles_from_disk`'s
    // own doc for why that stays deferred) — `run_blocklist_updater`'s first
    // cycle, spawned below, fills `AppState.blocklist_bundles` instead.
    state.update_blocklist_bundles_config(resolver_config.blocklist_bundles.clone());
    // Фаза 5, T-115: seed the live `[cctld_block]` list the same way —
    // `AppState::new` always constructs the empty placeholder (see that
    // field's own doc), so this call is what actually observes a
    // hand-edited `resolver_config.toml` value until an `/admin/reset`.
    state.update_cctld_block(resolver_config.cctld_block.blocked_codes.clone());
    // T-318: the background-task intervals, before any task starts.
    state.update_job_intervals(resolver_config.jobs);
}

/// The `DoH` listener on `127.0.0.1:port`; a failure ends startup.
async fn bind_doh_listener(app_data: Option<&Path>, port: u16) -> tokio::net::TcpListener {
    match bind_listener(port).await {
        Ok(listener) => listener,
        Err(BindError::AddrInUse(port)) => {
            // SPEC.md §1: an already-used port is an explicit error, never a
            // silent fallback to a different port.
            tracing::error!(
                "port {port} is already in use - not falling back to a different port \
                 (SPEC.md §1); stop the conflicting process, or edit resolver_config.toml"
            );
            fail_startup(app_data, StartupFailure::PortInUse { port });
        }
        Err(err) => {
            tracing::error!("failed to bind the DoH listener: {err}");
            fail_startup(app_data, StartupFailure::from_bind_error(&err));
        }
    }
}

/// T-305 batch 6: the supervised service's certificate fingerprint, read
/// once from the `cert.pem` it serves, for `status`.
#[cfg(feature = "server")]
fn record_cert_fingerprint(mode: &RunMode, state: &AppState<ReqwestDohClient>) {
    let RunMode::Supervised(options) = mode else {
        return;
    };
    if let Some(fingerprint) = crate::cert::sha256_fingerprint(&options.data_dir().join("cert.pem"))
    {
        state.set_cert_sha256(fingerprint);
    } else {
        tracing::warn!("cert.pem could not be read; status shows no fingerprint");
    }
}

#[cfg(not(feature = "server"))]
fn record_cert_fingerprint(_mode: &RunMode, _state: &AppState<ReqwestDohClient>) {}

/// No LAN listeners without the `server` feature.
#[cfg(not(feature = "server"))]
enum LanListeners {}

/// T-305 batch 6: binds `[lan] listen` on port 53, next to the admin
/// listener and before anything starts — only under `--supervised`. Any
/// address that fails to bind ends startup, naming the address: the
/// operator asked for it, so a silent half-listening service is worse.
#[cfg(feature = "server")]
fn bind_lan_listeners(mode: &RunMode, config: &ResolverConfig) -> Option<LanListeners> {
    let RunMode::Supervised(options) = mode else {
        return None;
    };
    if !config.lan.is_active() {
        return None;
    }
    let dir = options.data_dir();
    let port = crate::plain_dns::PLAIN_DNS_PORT;
    let sockets = match crate::plain_dns::bind_addrs(&config.lan.listen, port) {
        Ok(sockets) => sockets,
        Err((ip, err)) => fail_lan_bind(dir, ip, port, &err),
    };
    let bind_tls = |port: Option<u16>| {
        port.map(
            |port| match crate::plain_dns::bind_tcp_addrs(&config.lan.listen, port) {
                Ok(listeners) => (port, listeners),
                Err((ip, err)) => fail_lan_bind(dir, ip, port, &err),
            },
        )
    };
    let dot = bind_tls(config.lan.dot_port);
    let doh = bind_tls(config.lan.doh_port);
    let encrypted =
        (dot.is_some() || doh.is_some()).then(|| {
            match crate::lan_tls::load_or_generate(
                dir,
                &config.lan.listen,
                std::time::SystemTime::now(),
            ) {
                Ok(tls) => crate::dispatch::LanEncrypted { tls, dot, doh },
                Err(err) => {
                    tracing::error!("failed to obtain the LAN TLS certificate: {err}");
                    fail_startup(Some(dir), StartupFailure::CertificateUnavailable);
                }
            }
        });
    Some(LanListeners {
        sockets,
        allow_from: config.lan.allow_from.clone(),
        encrypted,
        handshake_timeout: config.limits.handshake_timeout,
    })
}

/// Ends startup over a `[lan]` address that did not bind, naming it.
#[cfg(feature = "server")]
fn fail_lan_bind(dir: &Path, ip: std::net::IpAddr, port: u16, err: &std::io::Error) -> ! {
    tracing::error!("[lan] listen {ip} port {port}: {err}");
    let reason = if err.kind() == std::io::ErrorKind::AddrInUse {
        StartupFailure::PortInUse { port }
    } else {
        StartupFailure::BindFailed
    };
    fail_startup(Some(dir), reason);
}

#[cfg(not(feature = "server"))]
fn bind_lan_listeners(_mode: &RunMode, _config: &ResolverConfig) -> Option<LanListeners> {
    None
}

/// T-305 batch 6: starts serving what [`bind_lan_listeners`] bound. The LAN
/// `DoH` listeners (T-312) come back for [`serve_listeners`]' HTTP loops.
#[cfg(feature = "server")]
fn serve_lan_listeners(
    state: &AppState<ReqwestDohClient>,
    lan: Option<LanListeners>,
) -> Option<LanDoh> {
    let lan = lan?;
    state.serve_lan(
        lan.sockets,
        lan.allow_from,
        lan.encrypted,
        lan.handshake_timeout,
    )
}

#[cfg(not(feature = "server"))]
fn serve_lan_listeners(
    _state: &AppState<ReqwestDohClient>,
    lan: Option<LanListeners>,
) -> Option<LanDoh> {
    if let Some(never) = lan {
        match never {}
    }
    None
}

#[cfg(feature = "server")]
use crate::dispatch::LanDoh;

/// No LAN `DoH` without the `server` feature.
#[cfg(not(feature = "server"))]
enum LanDoh {}

/// Connections the admin listener holds at once — its own gate, so a flood on
/// the `DoH` port can't lock the operator out.
#[cfg(feature = "server")]
const ADMIN_MAX_CONNECTIONS: u32 = 32;

/// T-305 batch 5b: a supervised service's admin listener on
/// `127.0.0.1:[admin] port`, bound next to the `DoH` port, before anything
/// starts. Its port must differ from `port`; a port in use ends startup, as
/// for `DoH`.
#[cfg(feature = "server")]
async fn bind_admin_listener(mode: &RunMode, config: &ResolverConfig) -> Option<ServerAdmin> {
    use crate::admin_auth::{AdminAuth, SignInUnavailable};
    let RunMode::Supervised(options) = mode else {
        return None;
    };
    let dir = Some(options.data_dir());
    if let Err(err) = config.check_admin_port() {
        tracing::error!("resolver_config.toml: {err}");
        fail_startup(dir, StartupFailure::from_config_error(&err));
    }
    let port = config.admin.port;
    let listener = match bind_listener(port).await {
        Ok(listener) => listener,
        Err(BindError::AddrInUse(port)) => {
            tracing::error!("admin port {port} is already in use; set [admin] port");
            fail_startup(dir, StartupFailure::PortInUse { port });
        }
        Err(err) => {
            tracing::error!("failed to bind the admin listener: {err}");
            fail_startup(dir, StartupFailure::from_bind_error(&err));
        }
    };
    let auth = Arc::new(AdminAuth::load(options.data_dir()));
    tracing::info!("admin pages at https://127.0.0.1:{port}/admin/ui (sign-in required)");
    if auth.unavailable() == Some(SignInUnavailable::NoPassword) {
        tracing::info!(
            "no admin password yet: open the link `dnsqb-service admin setup-link --data-dir {}` \
             prints, or set one with `admin password set --password-stdin`",
            options.data_dir().display()
        );
    }
    Some(ServerAdmin {
        listener,
        port,
        auth,
    })
}

#[cfg(not(feature = "server"))]
#[allow(clippy::unused_async)]
async fn bind_admin_listener(_mode: &RunMode, _config: &ResolverConfig) -> Option<ServerAdmin> {
    None
}

/// Serves until shutdown: the desktop's one listener, or the server
/// edition's `DoH` and admin listeners side by side (both drain together).
async fn serve_listeners(
    listener: tokio::net::TcpListener,
    admin: Option<ServerAdmin>,
    acceptor: TlsAcceptor,
    state: Arc<AppState<ReqwestDohClient>>,
    limits: LimitsConfig,
    lan_doh: Option<LanDoh>,
) {
    let Some(admin) = admin else {
        // The LAN listeners need `--supervised`, and so does the admin one.
        #[cfg(feature = "server")]
        drop(lan_doh);
        #[cfg(not(feature = "server"))]
        if let Some(never) = lan_doh {
            match never {}
        }
        let app_data = state.app_data_dir();
        let auth = Arc::new(crate::desktop_auth::DesktopAuth::load(app_data.as_deref()));
        serve_until_shutdown(
            listener,
            acceptor,
            state,
            limits,
            Channel::Desktop(auth),
            ListenerGates::default(),
        )
        .await;
        return;
    };
    #[cfg(feature = "server")]
    {
        let gate = Arc::new(crate::admin_gate::AdminGate::new(admin.auth));
        let lan_loops = futures_util::future::join_all(lan_doh.into_iter().flat_map(|lan| {
            let LanDoh {
                listeners,
                acceptor,
                gate,
                connections,
            } = lan;
            let state = Arc::clone(&state);
            let gate: Arc<dyn crate::plain_dns::SourceGate> = gate;
            listeners.into_iter().map(move |listener| {
                serve_until_shutdown(
                    listener,
                    acceptor.clone(),
                    Arc::clone(&state),
                    limits,
                    Channel::LanDoh(Arc::clone(&gate), std::net::Ipv4Addr::UNSPECIFIED.into()),
                    ListenerGates {
                        connections: Some(Arc::clone(&connections)),
                        source: Some(Arc::clone(&gate)),
                    },
                )
            })
        }));
        tokio::join!(
            lan_loops,
            serve_until_shutdown(
                listener,
                acceptor.clone(),
                Arc::clone(&state),
                limits,
                Channel::ServerDns,
                ListenerGates::default(),
            ),
            serve_until_shutdown(
                admin.listener,
                acceptor,
                state,
                limits,
                Channel::ServerAdmin(gate),
                ListenerGates {
                    connections: Some(Arc::new(crate::admission::ConnectionGate::new(
                        ADMIN_MAX_CONNECTIONS,
                    ))),
                    ..ListenerGates::default()
                },
            ),
        );
    }
    #[cfg(not(feature = "server"))]
    match admin {}
}

/// What a listener checks on `accept` besides TLS (T-312 made it a struct).
#[derive(Default)]
struct ListenerGates {
    /// Own connection limit; `None`: the state's shared one.
    connections: Option<Arc<crate::admission::ConnectionGate>>,
    /// T-312: who may connect (the LAN listeners); `None`: anyone (loopback).
    source: Option<Arc<SourceGateType>>,
}

#[cfg(feature = "server")]
type SourceGateType = dyn crate::plain_dns::SourceGate;
/// No source gates without the `server` feature.
#[cfg(not(feature = "server"))]
type SourceGateType = ();

/// Concurrent requests one LAN `DoH` connection may have open (T-312).
const LAN_DOH_STREAMS: u32 = 16;
/// The longest a LAN `DoH` connection lives (T-312): then it is closed
/// gracefully and the client opens a new one.
const LAN_DOH_MAX_AGE: Duration = Duration::from_mins(10);
/// How long a connection closed by a deadline may take to finish its last
/// requests before it is dropped.
const DEADLINE_GRACE: Duration = Duration::from_secs(10);

impl Channel {
    /// The channel for one connection from `peer`.
    #[cfg_attr(not(feature = "server"), allow(unused_variables))]
    fn for_peer(&self, peer: std::net::IpAddr) -> Self {
        match self {
            #[cfg(feature = "server")]
            Self::LanDoh(gate, _) => Self::LanDoh(Arc::clone(gate), peer),
            _ => self.clone(),
        }
    }

    fn is_lan(&self) -> bool {
        match self {
            #[cfg(feature = "server")]
            Self::LanDoh(..) => true,
            _ => false,
        }
    }
}

/// What the source gate said about a new connection.
enum SourceAdmission {
    /// Close it.
    #[cfg_attr(not(feature = "server"), allow(dead_code))]
    Refused,
    /// Serve it; the source's slot (if a gate applies) lives as long.
    Admitted(Option<Box<dyn Send>>),
}

/// Asks `gate` (if any) whether `peer` may open a connection now.
#[cfg(feature = "server")]
fn admit_source(gate: Option<&SourceGateType>, peer: std::net::IpAddr) -> SourceAdmission {
    let Some(gate) = gate else {
        return SourceAdmission::Admitted(None);
    };
    match gate.admit_connection(peer) {
        Some(slot) if gate.admit_query(peer) => SourceAdmission::Admitted(Some(slot)),
        _ => SourceAdmission::Refused,
    }
}

#[cfg(not(feature = "server"))]
fn admit_source(_gate: Option<&SourceGateType>, _peer: std::net::IpAddr) -> SourceAdmission {
    SourceAdmission::Admitted(None)
}

/// When a deadline-bound connection is closed.
#[derive(Clone, Copy)]
struct Deadlines {
    idle: Duration,
    max_age: Duration,
}

/// Drives `conn` until it ends, closing it gracefully once `deadlines.idle`
/// passed since the last request began (`last_request`), at
/// `deadlines.max_age`, or on shutdown; one that still hasn't ended
/// [`DEADLINE_GRACE`] later is dropped (`None`). `_drain` keeps the
/// listener's graceful shutdown waiting for this connection.
async fn serve_with_deadlines<C>(
    conn: C,
    _drain: hyper_util::server::graceful::Watcher,
    last_request: &parking_lot::Mutex<tokio::time::Instant>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
    deadlines: Deadlines,
) -> Option<C::Output>
where
    C: hyper_util::server::graceful::GracefulConnection,
{
    let started = tokio::time::Instant::now();
    tokio::pin!(conn);
    loop {
        let idle_at = *last_request.lock() + deadlines.idle;
        let deadline = idle_at.min(started + deadlines.max_age);
        tokio::select! {
            output = conn.as_mut() => return Some(output),
            () = tokio::time::sleep_until(deadline) => {
                let now = tokio::time::Instant::now();
                let idle = now >= *last_request.lock() + deadlines.idle;
                if idle || now >= started + deadlines.max_age {
                    break;
                }
            }
            _ = shutdown.wait_for(|stop| *stop) => break,
        }
    }
    conn.as_mut().graceful_shutdown();
    tokio::time::timeout(DEADLINE_GRACE, conn).await.ok()
}

/// Pause after a listener-level `accept` error (see `serve_until_shutdown`).
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// How long shutdown waits for the persisters' last write.
const FINAL_FLUSH_LIMIT: Duration = Duration::from_secs(10);

/// Waits (up to `limit`) for each persister's final flush. The persisters
/// stop on the shutdown signal, but returning from `run` drops the runtime,
/// which cancels a task not yet polled and a `spawn_blocking` write not yet
/// started: an idle service would exit 0 with up to a minute of log, cache
/// and zone state unwritten.
async fn await_final_flushes(tasks: Vec<JoinHandle<()>>, limit: Duration) {
    let all = async {
        for task in tasks {
            if let Err(err) = task.await {
                tracing::warn!("a persister ended abnormally: {err}");
            }
        }
    };
    if tokio::time::timeout(limit, all).await.is_err() {
        tracing::warn!(
            "final writes did not finish within {} s; the newest state may be lost",
            limit.as_secs()
        );
    }
}

/// The data directory, and logging set up for the mode. Desktop: resolved
/// once (a pure env read) and used for the guard, resolver config and
/// override lists below (T-144) — a missing app-data directory
/// (`%LOCALAPPDATA%` unset) isn't fatal for any of them: they fall back to
/// defaults/empty with a warning; the log goes to
/// `<app-data>/logs/dnsqb-service.log` (T-184; release has no console since
/// T-181, debug also keeps stdout). Supervised (T-305 batch 5): `--data-dir`,
/// created if missing, and a directory that can't be created ends startup;
/// the log goes to stderr.
fn resolve_data_dir(mode: &RunMode) -> Option<PathBuf> {
    match mode {
        RunMode::Desktop => {
            let app_data = app_data_dir().ok();
            init_logging("dnsqb-service", app_data.as_deref());
            app_data
        }
        RunMode::Supervised(options) if options.windows_service() => {
            // A Windows service has no stderr: the log goes to a file in the
            // data directory. That directory comes only from the installer,
            // which sets its access list: one created here would inherit
            // %ProgramData%'s, readable by every user. This checks only that
            // it exists and is no link, not its owner or access list (that
            // needs Win32 calls): a plain directory someone else made after an
            // administrator deleted ours is still used (KNOWN-LIMITATIONS.md).
            // Unlogged failure here is still visible: SCM records an
            // unexpected termination.
            let dir = options.data_dir();
            if !is_plain_existing_dir(dir) {
                std::process::exit(1);
            }
            init_logging("dnsqb-service", Some(dir));
            Some(dir.to_path_buf())
        }
        RunMode::Supervised(options) => {
            crate::logging::init_stderr();
            let dir = options.data_dir();
            if let Err(err) = create_private_dir(dir) {
                tracing::error!("cannot create the data directory {}: {err}", dir.display());
                std::process::exit(1);
            }
            warn_if_shared(dir);
            Some(dir.to_path_buf())
        }
    }
}

/// The supervised data directory, created owner-only (0700 on Unix): it holds
/// the config, the domain lists and the instance lock, and another account
/// holding that lock would keep the service from starting. An existing
/// directory keeps its mode (the supervisor may have set it).
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// `dir` exists and is a directory itself, not a link (reparse point) to one.
fn is_plain_existing_dir(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir).is_ok_and(|meta| {
        #[cfg(windows)]
        let is_link = {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
            meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        };
        #[cfg(not(windows))]
        let is_link = meta.file_type().is_symlink();
        meta.is_dir() && !is_link
    })
}

/// A data directory other accounts can enter is named once in the log.
fn warn_if_shared(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        match std::fs::metadata(dir) {
            Ok(meta) if meta.permissions().mode() & 0o077 != 0 => tracing::warn!(
                "the data directory {} is open to other accounts (mode {:o}); 0700 is expected",
                dir.display(),
                meta.permissions().mode() & 0o777
            ),
            Ok(_) => {}
            Err(err) => tracing::warn!("cannot read the data directory's mode: {err}"),
        }
    }
    #[cfg(not(unix))]
    let _ = dir; // Windows: the ACL comes from the parent directory.
}

/// What runs beside the accept loop besides the shared tasks.
///
/// Desktop — batch 3.3: the heartbeat producers (pipe server + `service.hb`
/// touch) and the `service -> watcher` decision loop. Detached — they run
/// alongside the accept loop and are dropped on shutdown (the watchdog is a
/// UX mechanism, not graceful-shutdown-critical). The `watcher -> service`
/// direction lives in `dnsqb-watcher`; this process is not a writer of
/// `watchdog-state.json` (SPEC.md §7.1 #7), so the service-side direction
/// acts and logs but never persists. Then the tray's flag watchers.
///
/// Supervised — none of those (no watcher, no tray, no trust store to
/// poll): the supervisor restarts the process, and SIGTERM/SIGINT end it.
fn spawn_mode_tasks(
    supervised: bool,
    service_stop: Option<Arc<tokio::sync::Notify>>,
    state: &Arc<AppState<ReqwestDohClient>>,
    app_data: Option<&Path>,
) {
    if let Some(stop) = service_stop {
        // `notify_one` keeps a stop that came before this task waits.
        let state = Arc::clone(state);
        tokio::spawn(async move {
            stop.notified().await;
            tracing::info!("the service manager asked to stop - shutting down");
            state.request_shutdown();
        });
    } else if supervised {
        spawn_shutdown_on_signal(state);
    } else {
        spawn_watchdog_tasks(state, app_data);
        spawn_flag_watchers(state, app_data);
    }
}

/// SIGTERM (Unix) or Ctrl+C asks for the same graceful shutdown as
/// `/admin/shutdown`. Only a `server` build has the supervised mode; a
/// handler that can't be installed ends startup, since the supervisor could
/// then only kill the process.
#[cfg(feature = "server")]
fn spawn_shutdown_on_signal(state: &Arc<AppState<ReqwestDohClient>>) {
    #[cfg(unix)]
    let mut terminate =
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(err) => {
                tracing::error!("cannot install the SIGTERM handler: {err}");
                std::process::exit(1);
            }
        };
    let state = Arc::clone(state);
    tokio::spawn(async move {
        #[cfg(unix)]
        let first = tokio::select! {
            _ = terminate.recv() => None,
            result = tokio::signal::ctrl_c() => Some(result),
        };
        #[cfg(unix)]
        let received = match first {
            None => "SIGTERM",
            Some(Ok(())) => "SIGINT",
            Some(Err(err)) => {
                tracing::warn!("Ctrl+C handler failed: {err}; SIGTERM still stops the service");
                // SIGTERM's default action is already replaced: keep waiting
                // for it, or it would be swallowed. `None` = the stream
                // closed, which tokio never does while the runtime lives.
                match terminate.recv().await {
                    Some(()) => "SIGTERM",
                    None => return,
                }
            }
        };
        #[cfg(not(unix))]
        let received = match tokio::signal::ctrl_c().await {
            Ok(()) => "Ctrl+C",
            Err(err) => {
                tracing::error!("Ctrl+C handler failed: {err}");
                return;
            }
        };
        tracing::info!("{received} received - shutting down");
        state.request_shutdown();
    });
}

/// T-305 batch 5b: the supervised service's local admin socket (Unix), bound
/// while the instance lock is held. A socket that can't be bound ends
/// startup: on a server it is how the service is administered.
#[cfg(all(unix, feature = "server"))]
fn spawn_admin_socket(
    mode: &RunMode,
    state: &Arc<AppState<ReqwestDohClient>>,
    admin: Option<&ServerAdmin>,
    _acceptor: &TlsAcceptor,
) {
    let (RunMode::Supervised(options), Some(admin)) = (mode, admin) else {
        return;
    };
    let auth = Arc::clone(&admin.auth);
    let info = crate::admin_local::SocketInfo {
        admin_port: admin.port,
        cert: options.data_dir().join("cert.pem"),
    };
    let path = options.admin_socket();
    match crate::admin_socket::bind(&path) {
        Ok(socket) => {
            tracing::info!("admin socket at {}", path.display());
            tokio::spawn(crate::admin_socket::serve(
                socket,
                Arc::clone(state),
                auth,
                info,
            ));
        }
        Err(err) => {
            tracing::error!("cannot open the admin socket {}: {err}", path.display());
            std::process::exit(1);
        }
    }
}

/// T-305 batch 7b: on Windows the local admin channel is a named pipe
/// carrying TLS with the service's certificate (`admin_pipe`). Same rule as
/// the socket: one that can't be created ends startup.
#[cfg(all(windows, feature = "server"))]
fn spawn_admin_socket(
    mode: &RunMode,
    state: &Arc<AppState<ReqwestDohClient>>,
    admin: Option<&ServerAdmin>,
    acceptor: &TlsAcceptor,
) {
    let (RunMode::Supervised(options), Some(admin)) = (mode, admin) else {
        return;
    };
    let info = crate::admin_local::SocketInfo {
        admin_port: admin.port,
        cert: options.data_dir().join("cert.pem"),
    };
    match crate::admin_pipe::bind(options.data_dir()) {
        Ok((pipe, first)) => {
            tracing::info!("admin pipe named in {}", crate::admin_pipe::PIPE_NAME_FILE);
            tokio::spawn(crate::admin_pipe::serve(
                pipe,
                first,
                acceptor.clone(),
                Arc::clone(state),
                Arc::clone(&admin.auth),
                info,
            ));
        }
        Err(err) => {
            tracing::error!("cannot open the admin pipe: {err}");
            std::process::exit(1);
        }
    }
}

/// No local admin channel without the `server` feature, or on a platform
/// that is neither Unix nor Windows.
#[cfg(not(all(any(unix, windows), feature = "server")))]
fn spawn_admin_socket(
    _mode: &RunMode,
    _state: &Arc<AppState<ReqwestDohClient>>,
    _admin: Option<&ServerAdmin>,
    _acceptor: &TlsAcceptor,
) {
}

/// No supervised mode without the `server` feature: [`RunMode::Supervised`]
/// can't be built from the command line there.
#[cfg(not(feature = "server"))]
fn spawn_shutdown_on_signal(_state: &Arc<AppState<ReqwestDohClient>>) {}

/// The two detached loops that poll an app-data marker and publish a `Copy`
/// value onto [`AppState`], read once per query on the hot path:
///
/// - T-193 — `run_pause_watcher` observes the tray's "Призупинити фільтрацію"
///   flag (`stop.flag`) so `handle_query` serves the unfiltered baseline while
///   paused (the service stays up).
/// - T-211 — `run_cert_trust_watch` keeps the cert-trust reading warm so `GET
///   /admin/cert-status` (and the `/admin/ui` hero, T-204) never spawn
///   `certutil` on the request path.
///
/// Not in [`spawn_public_http_tasks`] — neither talks to a third party over a
/// `reqwest::Client`. Both are skipped with no app-data directory (an
/// in-memory dev run).
fn spawn_flag_watchers(state: &Arc<AppState<ReqwestDohClient>>, app_data: Option<&Path>) {
    let Some(dir) = app_data else {
        tracing::warn!(
            "no app-data directory — tray pause (stop.flag) and cert-trust status \
             will not be observed"
        );
        return;
    };
    spawn_job(
        state,
        JobId::PauseWatch,
        run_pause_watcher(dir.to_path_buf(), Arc::clone(state)),
    );
    spawn_job(
        state,
        JobId::CertTrustWatch,
        run_cert_trust_watch(dir.join("cert.pem"), Arc::clone(state)),
    );
}

/// The shared heartbeat tick for both watchdog directions (SPEC.md §7.1 #8).
#[cfg(windows)]
pub(crate) const WATCHDOG_INTERVAL: Duration = Duration::from_secs(5);

/// A peer channel counts as silent for one tick once its last signal is older
/// than two intervals — one missed beat is jitter, two is a real miss. The
/// `loop_driver`'s own three-consecutive-miss threshold then decides the vote.
#[cfg(windows)]
const WATCHDOG_CHANNEL_FRESH: Duration = Duration::from_secs(10);

/// Milliseconds since the Unix epoch, saturating at `u64::MAX` — only ever
/// compared as a freshness delta, never converted back for display.
#[cfg(windows)]
fn watchdog_now_millis() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(u64::MAX)
}

/// Builds the admin channel's cross-field-read snapshot (T-52/T-149) —
/// pulled out of [`run`] purely to keep that function under
/// `clippy::too_many_lines`. `/admin/reset` reloads from the same two
/// `paths`, `None` (no app-data dir) means a live change still applies
/// in-memory but can't survive a restart (and reset has nothing to reload
/// from, 500) — the same tolerance `load_resolver_config`/`load_overrides`
/// already apply. Both paths are always resolved together from the same
/// `app_data_dir()` call — never independently `Some`/`None`.
fn build_persist_target(
    resolver_config: &ResolverConfig,
    app_data: Option<&Path>,
) -> PersistTarget {
    PersistTarget {
        port: resolver_config.port,
        persist_query_log: resolver_config.persist_query_log,
        query_log_retention: resolver_config.query_log_retention,
        persist_cache: resolver_config.persist_cache,
        limits: resolver_config.limits,
        admin: resolver_config.admin,
        lan: resolver_config.lan.clone(),
        rating_filter: resolver_config.rating_filter.clone(),
        paths: app_data.map(|dir| PersistPaths {
            config: dir.join("resolver_config.toml"),
            overrides: dir.join("overrides.toml"),
        }),
    }
}

/// Bundles the two Батч 4.5 startup persistence loads (T-108's removal
/// overlay, T-138's personal zone) — pulled out of [`run`] purely to keep
/// that function under `clippy::too_many_lines`, not because the two loads
/// have anything else in common (they use different keys, different
/// on-disk files, different enable flags).
struct RatingFilterPersistenceInit {
    zone_removals: HashSet<String>,
    zone_removals_flusher: Option<(PathBuf, Zeroizing<[u8; 32]>)>,
    personal_stats: PersonalZoneStats,
    personal_zone: ZoneLists,
    personal_zone_flusher: Option<(PathBuf, Zeroizing<[u8; 32]>)>,
}

fn load_rating_filter_persistence(
    app_data: Option<&Path>,
    resolver_config: &ResolverConfig,
) -> RatingFilterPersistenceInit {
    let ZoneRemovalsInit {
        removed: zone_removals,
        flusher: zone_removals_flusher,
    } = load_persisted_zone_removals(app_data, resolver_config.rating_filter.enabled);
    let PersonalZoneInit {
        stats: personal_stats,
        zone: personal_zone,
        flusher: personal_zone_flusher,
    } = load_persisted_personal_zone(
        app_data,
        resolver_config.personal_zone,
        std::time::SystemTime::now(),
    );
    RatingFilterPersistenceInit {
        zone_removals,
        zone_removals_flusher,
        personal_stats,
        personal_zone,
        personal_zone_flusher,
    }
}

/// The startup query-log policy from `resolver_config.toml` (T-291).
fn query_log_policy(config: &ResolverConfig) -> QueryLogPolicy {
    QueryLogPolicy {
        retention: config.query_log_retention,
        persist: config.persist_query_log,
    }
}

/// T-146/T-291: spawns the encrypted query-log persister (a 60 s flush loop,
/// woken early by a policy change, plus a final flush on shutdown) whenever
/// an app-data directory exists — persistence can be switched on at runtime,
/// and a flush is a no-op while it is off.
fn spawn_query_log_persister(
    state: &Arc<AppState<ReqwestDohClient>>,
    has_app_data: bool,
) -> Option<JoinHandle<()>> {
    has_app_data.then(|| {
        spawn_job(
            state,
            JobId::QueryLogPersister,
            run_query_log_persister(Arc::clone(state)),
        )
    })
}

/// T-97: spawns the encrypted cache persister (a 60 s flush loop plus a final
/// flush on shutdown) when [`load_persisted_cache`] resolved a key — a no-op
/// otherwise.
fn spawn_cache_persister(
    state: &Arc<AppState<ReqwestDohClient>>,
    flusher: Option<(PathBuf, Zeroizing<[u8; 32]>)>,
) -> Option<JoinHandle<()>> {
    flusher.map(|(path, key)| {
        spawn_job(
            state,
            JobId::CachePersister,
            run_cache_persister(Arc::clone(state), path, key),
        )
    })
}

/// T-108 (Батч 4.5): spawns the encrypted zone-removal-overlay persister
/// (a 60 s flush loop plus a final flush on shutdown) when
/// [`load_persisted_zone_removals`] resolved a key — a no-op otherwise.
fn spawn_zone_removal_persister(
    state: &Arc<AppState<ReqwestDohClient>>,
    flusher: Option<(PathBuf, Zeroizing<[u8; 32]>)>,
) -> Option<JoinHandle<()>> {
    flusher.map(|(path, key)| {
        spawn_job(
            state,
            JobId::ZoneRemovalPersister,
            run_zone_removal_persister(Arc::clone(state), path, key),
        )
    })
}

/// T-138 (Батч 4.5): spawns the personal-zone task (rotate/republish/persist
/// every 60 s or on a config-reload wake, plus a final flush on shutdown)
/// when [`load_persisted_personal_zone`] resolved a key — a no-op otherwise.
fn spawn_personal_zone_task(
    state: &Arc<AppState<ReqwestDohClient>>,
    flusher: Option<(PathBuf, Zeroizing<[u8; 32]>)>,
) -> Option<JoinHandle<()>> {
    flusher.map(|(path, key)| {
        spawn_job(
            state,
            JobId::PersonalZoneTask,
            run_personal_zone_task(Arc::clone(state), path, key),
        )
    })
}

/// Spawns the background tasks that talk to public third parties over
/// their own plainly-configured `reqwest::Client` (public-CA validation, no
/// pool shared with the pinned-cert admin channel or the `DoH` client):
///
/// - the `GeoIP` database updater (T-75 — `db-ip.com` / `download.maxmind.com`),
///   skipped with a warning if no app-data directory resolved `geoip_path`;
/// - the top-N availability-zone list updater (T-124/T-127 —
///   `raw.githubusercontent.com`), spawned whenever an app-data directory
///   exists. It parks idle while `[rating_filter]` is disabled (each cycle
///   re-reads the config snapshot and no-ops), so `POST /admin/rating-filter`
///   can turn the bubble on without a service restart — the enable route
///   wakes it and the first real download follows within seconds;
/// - the network-reachability prober (T-152 — a few `generate_204`-class
///   markers), deliberately **not** wired to `/health` or any watchdog
///   channel, so a network outage can never read as a dead service;
/// - the public blocklist-bundle updater (T-218 Фаза 7, Батч 7.3 —
///   `raw.githubusercontent.com`/`adguardteam.github.io`), spawned whenever
///   an app-data directory exists. Same "always spawned, config decides"
///   posture as the top-N updater above: `refresh_all_sources` re-reads
///   `[blocklist_bundles]` each cycle and no-ops while disabled/empty.
fn spawn_public_http_tasks(
    state: &Arc<AppState<ReqwestDohClient>>,
    geoip_path: Option<PathBuf>,
    app_data: Option<PathBuf>,
) {
    match (
        geoip_path,
        crate::http_client::public_https_client(state.resolver_mode()),
    ) {
        (Some(path), Ok(client)) => {
            spawn_job(
                state,
                JobId::GeoipUpdater,
                run_geoip_updater(client, path, Arc::clone(state)),
            );
        }
        (Some(_), Err(err)) => {
            tracing::error!("failed to build the GeoIP update HTTP client: {err}");
        }
        (None, _) => {
            tracing::warn!("no app-data directory available, GeoIP database updates are disabled");
        }
    }
    match (
        app_data.clone(),
        crate::http_client::public_https_client(state.resolver_mode()),
    ) {
        (Some(dir), Ok(client)) => {
            spawn_job(
                state,
                JobId::TopnUpdater,
                run_topn_updater(client, dir, Arc::clone(state)),
            );
        }
        (Some(_), Err(err)) => {
            tracing::error!("failed to build the top-N list update HTTP client: {err}");
        }
        (None, _) => {
            tracing::warn!(
                "no app-data directory available, top-N availability-zone lists cannot refresh"
            );
        }
    }
    match crate::http_client::public_https_client(state.resolver_mode()) {
        Ok(client) => {
            spawn_job(
                state,
                JobId::ReachabilityProber,
                run_reachability_prober(client, Arc::clone(state)),
            );
        }
        Err(err) => {
            tracing::error!("failed to build the reachability probe HTTP client: {err}");
        }
    }
    match (
        app_data,
        crate::http_client::public_https_client(state.resolver_mode()),
    ) {
        (Some(dir), Ok(client)) => {
            spawn_job(
                state,
                JobId::BlocklistUpdater,
                run_blocklist_updater(client, dir, Arc::clone(state)),
            );
        }
        (Some(_), Err(err)) => {
            tracing::error!("failed to build the blocklist-bundle update HTTP client: {err}");
        }
        (None, _) => {
            tracing::warn!(
                "no app-data directory available, public blocklist bundles cannot refresh"
            );
        }
    }
}

/// T-277: the `/admin/events` status sampler; parks until an `/admin/ui`
/// page subscribes.
fn spawn_status_sampler(state: &Arc<AppState<ReqwestDohClient>>) {
    spawn_job(
        state,
        JobId::StatusSampler,
        run_status_sampler(Arc::clone(state)),
    );
}

/// T-230: starts a background task and lists it in `GET /admin/jobs` — one
/// call, so a task can neither run unlisted nor be listed without running.
fn spawn_job<F>(state: &Arc<AppState<ReqwestDohClient>>, job: JobId, task: F) -> JoinHandle<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    state.jobs.register(job);
    tokio::spawn(task)
}

/// Starts the three background watchdog tasks (SPEC.md §7): the channel-1
/// heartbeat pipe server, this process's own `service.hb` touch loop (channel
/// 2), and the `service -> watcher` decision loop. A missing app-data directory
/// disables all three — the same tolerance every other persisted artefact in
/// this file applies.
fn spawn_watchdog_tasks(state: &Arc<AppState<ReqwestDohClient>>, app_data: Option<&Path>) {
    #[cfg(windows)]
    {
        let Some(dir) = app_data.map(Path::to_path_buf) else {
            tracing::warn!("no app-data directory - watchdog heartbeat disabled");
            return;
        };
        let last_ping_at = Arc::new(AtomicU64::new(watchdog_now_millis()));
        spawn_job(
            state,
            JobId::HeartbeatPipe,
            run_heartbeat_pipe_server(dir.clone(), Arc::clone(&last_ping_at)),
        );
        spawn_job(
            state,
            JobId::HeartbeatTouch,
            run_service_heartbeat_touch(dir.clone()),
        );
        spawn_job(
            state,
            JobId::ServiceToWatcherWatchdog,
            run_service_to_watcher_watchdog(dir, last_ping_at),
        );
    }
    #[cfg(not(windows))]
    {
        let _ = (state, app_data);
    }
}

/// Channel 1 server (SPEC.md §7.1 #1): answers the watcher's ping/pong on the
/// one duplex pipe and records the arrival time of every ping. The service
/// sends no ping frame of its own — a regularly-arriving ping *is* the
/// service's channel-1 evidence that the watcher is alive ("both directions
/// multiplexed on the one pipe"). After a client disconnects, the next pipe
/// instance is opened and the loop waits again.
#[cfg(windows)]
async fn run_heartbeat_pipe_server(dir: std::path::PathBuf, last_ping_at: Arc<AtomicU64>) {
    let mut server = match HeartbeatPipeServer::bind(&dir) {
        Ok(server) => server,
        Err(err) => {
            tracing::error!("watchdog: heartbeat pipe server bind failed: {err}");
            return;
        }
    };
    loop {
        match server.accept().await {
            Ok(()) => {
                while server.respond_once(watchdog_now_millis()).await.is_ok() {
                    last_ping_at.store(watchdog_now_millis(), Ordering::Relaxed);
                }
                tracing::debug!("watchdog: heartbeat pipe client disconnected");
            }
            Err(err) => {
                tracing::warn!("watchdog: heartbeat pipe accept failed: {err}");
                tokio::time::sleep(WATCHDOG_INTERVAL).await;
            }
        }
        if let Err(err) = server.recreate() {
            tracing::error!("watchdog: heartbeat pipe recreate failed: {err}");
            return;
        }
    }
}

/// Channel 2 producer (SPEC.md §7.1 #4): re-touch `service.hb` every interval so
/// the watcher's file channel stays fresh.
#[cfg(windows)]
async fn run_service_heartbeat_touch(dir: std::path::PathBuf) {
    loop {
        if let Err(err) = touch_heartbeat_file(&dir, InstanceRole::Service) {
            tracing::warn!("watchdog: service.hb touch failed: {err}");
        }
        tokio::time::sleep(WATCHDOG_INTERVAL).await;
    }
}

/// The `service -> watcher` decision loop (SPEC.md §7): a unanimous vote over
/// channel 1 (age of the last ping received) and channel 2 (`watcher.hb` age);
/// on a confirmed-dead watcher, respawn it by absolute sibling path
/// ([`spawn_sibling`], never `PATH`). In-memory only — this direction is never
/// persisted (§7.1 #7). **Reachable only from [`run`]** — see the module
/// doc's §7.1 #7 boundary note.
#[cfg(windows)]
async fn run_service_to_watcher_watchdog(dir: std::path::PathBuf, last_ping_at: Arc<AtomicU64>) {
    let mut driver = LoopDriver::new(Direction::ServiceToWatcher);
    let watcher_hb = dir.join(format!("{}.hb", InstanceRole::Watcher.as_str()));
    loop {
        tokio::time::sleep(WATCHDOG_INTERVAL).await;
        let now = SystemTime::now();

        let last_ping = SystemTime::UNIX_EPOCH
            .checked_add(Duration::from_millis(last_ping_at.load(Ordering::Relaxed)))
            .unwrap_or(now);
        let ipc_signal = !is_stale(now, last_ping, WATCHDOG_CHANNEL_FRESH);

        let file_signal = match read_heartbeat_file(&watcher_hb) {
            Ok(hb) => hb.marker_ok && !is_stale(now, hb.mtime, WATCHDOG_CHANNEL_FRESH),
            Err(_) => false,
        };

        let pid = if driver.state() == WatchdogState::VerifyingPid {
            read_pid_file(&dir, InstanceRole::Watcher)
                .ok()
                .map(|record| verify_pid_alive(record.pid, &record.exe_path))
        } else {
            None
        };

        let obs = ChannelObs {
            ipc_signal,
            file_signal,
            health_signal: None,
            pid,
            startup_failed: false,
        };
        for effect in driver.tick(now, &obs).effects {
            match effect {
                Effect::Spawn => match spawn_sibling(InstanceRole::Watcher) {
                    Ok(_child) => tracing::warn!("watchdog: respawned dnsqb-watcher"),
                    Err(err) => {
                        tracing::error!("watchdog: failed to respawn dnsqb-watcher: {err}");
                    }
                },
                Effect::LogGaveUp => tracing::error!(
                    "watchdog: gave up restarting dnsqb-watcher after the retry budget - \
                     manual recovery needed"
                ),
                // VerifyPid: the pid file is re-read next tick, driven by
                // `driver.state()`. WriteState: never emitted for the
                // service -> watcher direction (§7.1 #7).
                Effect::VerifyPid | Effect::WriteState(_) => {}
            }
        }
    }
}

/// T-303: a service started while a quit or a full removal drains must not
/// recreate the keyring secrets `remove_all_local_state` is deleting. Runs
/// after `service.pid` is written and before anything in [`run`] mints a key:
/// the tray writes the flags *then* reads the pid file, so either this check
/// sees a flag or the tray sees this process and waits for it to exit.
fn exit_if_quitting(dir: &Path) {
    let quitting = crate::lifecycle::quit_flag_is_set(dir);
    if quitting || crate::lifecycle::removal_in_progress(dir, std::time::SystemTime::now()) {
        tracing::info!("quit.flag or removing.flag present - not starting (quitting: {quitting})");
        std::process::exit(0);
    }
}

/// T-92: take the `dnsqb-service` single-instance lock (SPEC.md §7.1 #2) and
/// write the pid file. A same-role process already holding the lock, or any
/// other lock-open failure, exits the process rather than racing the first over
/// the listener port and the config files. A missing app-data directory
/// (nowhere to place the lockfile) logs a warning and returns `None`, the same
/// tolerance `load_resolver_config`/`load_overrides` already apply.
///
/// Supervised (T-305 batch 5): no flag files (`quit`/`removing`/
/// `reset-config` belong to the tray), and a second instance is a failure
/// for the supervisor to see, not a quiet exit 0.
fn acquire_service_guard(app_data: Option<&Path>, supervised: bool) -> Option<InstanceGuard> {
    let Some(dir) = app_data else {
        tracing::warn!("%LOCALAPPDATA% is unset - starting without a single-instance guard");
        return None;
    };
    match acquire_instance_guard(dir, InstanceRole::Service) {
        Ok(guard) => {
            if let Err(err) = write_pid_file(dir, InstanceRole::Service) {
                tracing::warn!("could not write the pid file: {err}");
            }
            if supervised {
                // No tray to read or reset it; just never let an old failure
                // record outlive a good start.
                startup_failure::clear(dir);
            } else {
                exit_if_quitting(dir);
                // Хвиля 13b: only the guard holder clears the last failure
                // record and may honour reset-config.flag (never a second
                // instance).
                startup_failure::begin_attempt(dir);
            }
            Some(guard)
        }
        // T-246 (хвиля 13b): not a failure - the running instance is the one
        // that serves; exit 0 and leave its startup record alone.
        Err(GuardError::AlreadyRunning(role)) => {
            tracing::info!(
                "another {role} instance is already running on this app-data directory - \
                 not starting a second one (SPEC.md §7.1 #2)"
            );
            std::process::exit(i32::from(supervised));
        }
        Err(GuardError::Io(err)) => {
            tracing::error!("could not acquire the single-instance lock: {err}");
            fail_startup(Some(dir), StartupFailure::InstanceLockFailed);
        }
    }
}

/// Хвиля 13b (ARCH-03): record why this start failed, then `exit(1)`. The
/// watcher reads the record and does not spend its restart budget on a
/// failure a restart cannot fix; the tray shows the reason and the one
/// action. A failed write is only logged - the watchdog then falls back to
/// its pre-13b behaviour (restarts until `GaveUp`).
/// The upstream `DoH` client; a failure ends startup.
/// T-305 batch 3a: one lookup-mode handle for the `DoH` client and every
/// other outbound client, so the plain-DNS route flips them together. Set
/// from the config before any client exists: with `[plain_dns]` on, the OS
/// may already point at our port 53 (batch 3b). Batch 4: the
/// `[local_forwarder]` travels with it.
fn initial_resolver_mode(config: &ResolverConfig, lan_active: bool) -> ResolverMode {
    let resolver_mode = ResolverMode::default();
    // Batch 6: the same rule as `AppState::refresh_bootstrap`.
    resolver_mode.set_bootstrap(config.plain_dns.enabled || lan_active);
    let local_forwarder =
        crate::local_forward::LocalForwarder::from_config(&config.local_forwarder);
    if local_forwarder.active_suffixes() > 0 {
        // The count only: the suffixes are domain names.
        tracing::info!(
            "local forwarder active for {} suffixes",
            local_forwarder.active_suffixes()
        );
    }
    resolver_mode.set_local_forwarder(local_forwarder);
    resolver_mode
}

fn build_doh_client(app_data: Option<&Path>, mode: &ResolverMode) -> ReqwestDohClient {
    match ReqwestDohClient::with_mode(mode) {
        Ok(client) => client,
        Err(err) => {
            tracing::error!("failed to build the upstream DoH client: {err}");
            fail_startup(app_data, StartupFailure::UpstreamClientFailed);
        }
    }
}

fn fail_startup(app_data: Option<&Path>, reason: StartupFailure) -> ! {
    if let Some(dir) = app_data {
        if let Err(err) = startup_failure::write(dir, reason) {
            tracing::warn!("could not record the startup failure: {err}");
        }
    }
    std::process::exit(1)
}

/// Loads a `GeoIP` database a previous run already persisted, if any (T-75).
/// A missing file is the ordinary first-run state, not an error - the
/// background updater's first successful check fills it in. A present but
/// unreadable/corrupt file is also non-fatal (same tolerance
/// `load_overrides`/`load_resolver_config` apply to their own files) -
/// worst case, filtering starts with no `GeoIP` database until the next
/// periodic refresh replaces the bad file.
fn load_geoip_state(path: Option<&Path>) -> GeoipState {
    let Some(path) = path else {
        return GeoipState::default();
    };
    match GeoipReader::open(path) {
        Ok(reader) => {
            tracing::info!("loaded existing GeoIP database from {}", path.display());
            // The database's own embedded build time, not this file's disk
            // mtime - see `GeoipReader::build_time`'s own doc comment for
            // why that distinction matters for T-78's future "how stale is
            // this" indicator.
            let updated_at = reader.build_time();
            GeoipState {
                reader: Some(Arc::new(reader)),
                updated_at,
            }
        }
        Err(_) => GeoipState::default(),
    }
}

/// Decides which upstream the `GeoIP` database updater pulls from (T-80/T-163).
/// DB-IP Lite (SPEC.md §3.5's registration-free default) unless the operator
/// stored `MaxMind` credentials (via `POST /admin/geoip/maxmind`, held in the
/// OS credential store since T-163). A missing app-data dir, no stored
/// credentials, or a *malformed* stored blob all fall back to DB-IP Lite — a
/// broken entry is logged (payload-free) and non-fatal, same posture as
/// [`load_overrides`]/[`load_geoip_state`]. The log line never contains the
/// credentials.
///
/// Runs the one-time pre-T-163 `geoip_maxmind.toml` → credential-store
/// migration first; a migration failure is logged and non-fatal (the load
/// below then simply finds no stored credentials).
/// Builds the startup [`GeoipInit`] bundle (T-76 / T-163 / T-124). Also
/// emits the Fork-B warning once: an `enabled` rating filter with no lists is
/// inert, not a block-everything mode (SPEC.md §5.3).
fn build_geoip_init(
    app_data: Option<&Path>,
    geoip_path: Option<&Path>,
    resolver_config: &ResolverConfig,
) -> GeoipInit {
    let rf = &resolver_config.rating_filter;
    if rf.enabled && rf.lists.is_empty() {
        tracing::warn!(
            "[rating_filter] is enabled but its `lists` is empty - the filter is inert until at \
             least one country/global list is selected"
        );
    }
    GeoipInit {
        database: load_geoip_state(geoip_path),
        blocked_countries: resolver_config.geoip.blocked_countries.clone(),
        source: load_geoip_source(app_data),
        rating_filter_config: rf.clone(),
        rating_filter_zone: load_zone_from_disk(app_data, rf),
        system_region: crate::install_region::detect_system_region(),
    }
}

/// T-226(б): `user-country` (`sapics/ip-location-db`, PDDL/public-domain, no
/// registration) is the fresh-install default since 2026-09-12 — replacing
/// DB-IP Lite in that role. **`GeoipSource::DbIpLite` is not selectable by
/// any of the three branches below any more** (advisor-caught on closing
/// review) — there is no persisted `GeoipSource` config field, so this
/// function (plus its two `dispatch.rs` mirrors,
/// `apply_admin_reset`/`serve_admin_geoip_maxmind_clear`) is the *entire*
/// decision; the variant is kept in the enum only as a cheap revert path
/// (see `geoip_updater.rs`'s own doc comment), not as a live option today.
/// All three "no working `MaxMind` credentials" branches below
/// intentionally agree on the same fallback value — three branches silently
/// disagreeing on the default would be its own latent bug.
fn load_geoip_source(app_data: Option<&Path>) -> GeoipSource {
    let Some(dir) = app_data else {
        return GeoipSource::UserCountry;
    };
    if let Err(err) = migrate_legacy_credentials_file(dir) {
        tracing::warn!("MaxMind credentials migration failed ({err}), using stored/none");
    }
    match load_maxmind_credentials(dir) {
        Ok(Some(creds)) => {
            tracing::info!("GeoIP source: MaxMind GeoLite2 (stored credentials)");
            GeoipSource::Maxmind(creds)
        }
        Ok(None) => {
            tracing::info!("GeoIP source: user-country (default; no MaxMind credentials stored)");
            GeoipSource::UserCountry
        }
        Err(err) => {
            tracing::warn!("ignoring stored MaxMind credentials ({err}), using user-country");
            GeoipSource::UserCountry
        }
    }
}

/// Accepts connections until `/admin/shutdown` signals (T-149), then drains
/// whatever's already in flight before returning. Split out of [`run`] to
/// stay under `clippy::too_many_lines` — same "extract a helper, not
/// `#[allow(...)]`" precedent T-147/T-148 already established for
/// `handle_query`/`resolve`.
///
/// `/admin/shutdown`'s only effect is sending `true` on `state`'s shutdown
/// channel - one long-lived receiver here, `tokio::select!`ed against
/// `listener.accept()` on every loop iteration. `graceful` gets one
/// `Watcher` per accepted connection (`graceful.watcher()`, not the
/// `GracefulShutdown` itself - it's deliberately not `Clone`, see its own doc
/// comment) so a connection accepted just before shutdown still gets watched
/// and drained rather than dropped mid-response.
///
/// T-169 (SPEC.md §1.1): each accepted connection must take a permit from
/// `state.connection_gate()` before it is spawned — at the ceiling the TCP
/// stream is dropped before TLS (reject, not queue). The permit is held for
/// the connection's whole life and released on drop, so `limits`'
/// handshake/idle deadlines (the `tokio::time::timeout` around
/// `acceptor.accept`, and the `auto::Builder` HTTP/1 `header_read_timeout` +
/// HTTP/2 `keep_alive_interval`) also free the slot: a bare cap without those
/// deadlines is itself a slow-loris `DoS`.
async fn serve_until_shutdown(
    listener: tokio::net::TcpListener,
    acceptor: TlsAcceptor,
    state: Arc<AppState<ReqwestDohClient>>,
    limits: LimitsConfig,
    channel: Channel,
    gates: ListenerGates,
) {
    let mut shutdown_rx = state.shutdown_handle();
    let graceful = GracefulShutdown::new();
    // T-312: with LAN listeners every line below can be one per connection,
    // and the Windows service's log file rotates only at startup.
    let warnings = ConnectionWarnings::default();
    let mut accept_warn = WarnThrottle::default();

    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    // A peer that reset before we accepted is its own
                    // problem; only a listener-level error backs off.
                    Err(err) if matches!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                    ) => continue,
                    // EMFILE/ENFILE (out of descriptors — Linux's default
                    // soft limit, 1024, is below the connection ceiling)
                    // fails every accept at once: without the pause this is
                    // a hot loop flooding the log.
                    Err(err) => {
                        if let Some(suppressed) = accept_warn.admit(Instant::now()) {
                            tracing::warn!(
                                "failed to accept a connection: {err} ({suppressed} more suppressed)"
                            );
                        }
                        tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                        continue;
                    }
                };
                // T-169 / SPEC.md §1.1: the concurrency backstop. At the
                // ceiling, close the TCP connection before TLS — zero bytes,
                // zero CPU on a rejected connection, no deep queue.
                // T-312: a LAN source passes the ACL, its own connection cap
                // and one query token (a handshake costs more than a query)
                // before anything else.
                let SourceAdmission::Admitted(source_slot) =
                    admit_source(gates.source.as_deref(), peer.ip())
                else {
                    drop(stream);
                    continue;
                };
                let gate = gates.connections.as_deref().unwrap_or_else(|| state.connection_gate());
                let Some(permit) = gate.try_admit() else {
                    drop(stream);
                    continue;
                };
                let connection = Connection {
                    acceptor: acceptor.clone(),
                    state: Arc::clone(&state),
                    channel: channel.for_peer(peer.ip()),
                    watcher: graceful.watcher(),
                    warnings: warnings.clone(),
                    limits,
                    permit,
                    source_slot,
                };
                tokio::spawn(serve_connection(stream, connection));
            }
            // `wait_for` checks the current value first: a shutdown requested
            // before this loop subscribed (`pause_watch` seeing quit.flag
            // during startup, T-303) still ends it. `changed()` would not -
            // `subscribe` marks the current value as seen.
            // The `Ref` it returns is dropped inside: held in `select!`'s
            // output it would make this future `!Send`.
            () = async { drop(shutdown_rx.wait_for(|stop| *stop).await) } => {
                tracing::info!(
                    "shutdown requested (/admin/shutdown or quit.flag) - draining active connections"
                );
                break;
            }
        }
    }

    // Stop accepting new connections immediately - `graceful.shutdown()`
    // below only drains what's already been accepted.
    drop(listener);

    // Never `std::process::exit()` here - that would kill the still-running
    // `/admin/shutdown` handler's own connection before its 200 response
    // finishes writing. A 5s cap bounds a connection that never closes on
    // its own (e.g. a browser tab left open on `/admin/ui`) - draining is
    // best-effort past that point, not a promise every connection finished
    // cleanly.
    tokio::select! {
        () = graceful.shutdown() => {
            tracing::info!("graceful shutdown complete");
        }
        () = tokio::time::sleep(Duration::from_secs(5)) => {
            tracing::warn!("graceful shutdown timed out after 5s - exiting anyway");
        }
    }
}

/// One admitted connection, moved into its task. The permit and the
/// source slot are taken before the spawn and held until the task ends.
struct Connection {
    acceptor: TlsAcceptor,
    state: Arc<AppState<ReqwestDohClient>>,
    channel: Channel,
    watcher: hyper_util::server::graceful::Watcher,
    warnings: ConnectionWarnings,
    limits: LimitsConfig,
    permit: tokio::sync::OwnedSemaphorePermit,
    source_slot: Option<Box<dyn Send>>,
}

/// Log throttles shared by every connection of one listener.
#[derive(Clone, Default)]
struct ConnectionWarnings {
    handshake: Arc<parking_lot::Mutex<WarnThrottle>>,
    timeout: Arc<parking_lot::Mutex<WarnThrottle>>,
    connection: Arc<parking_lot::Mutex<WarnThrottle>>,
}

async fn serve_connection(stream: tokio::net::TcpStream, connection: Connection) {
    let Connection {
        acceptor,
        state,
        channel,
        watcher,
        warnings,
        limits,
        permit,
        source_slot,
    } = connection;
    let handshake_warn = warnings.handshake;
    let timeout_warn = warnings.timeout;
    let connection_warn = warnings.connection;
    let shutdown = state.shutdown_handle();
    // Permit acquired before the spawn (above) and moved in
    // here: held for the whole connection, released on drop
    // (RAII) — including on the handshake timeout below, so a
    // stalled peer can't pin a slot. Acquiring it inside the
    // task would re-open that hole.
    let _permit = permit;
    let _source_slot = source_slot;

    // T-169: a peer that opens TCP but never completes the
    // TLS handshake would otherwise hold this task (and its
    // permit) forever.
    let tls_stream =
        match tokio::time::timeout(limits.handshake_timeout, acceptor.accept(stream)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => {
                let admitted = handshake_warn.lock().admit(Instant::now());
                if let Some(suppressed) = admitted {
                    tracing::warn!(
                        "TLS handshake failed: {err} \
                     ({suppressed} more suppressed since the last such line)"
                    );
                }
                return;
            }
            Err(_elapsed) => {
                let admitted = timeout_warn.lock().admit(Instant::now());
                if let Some(suppressed) = admitted {
                    tracing::warn!(
                        "TLS handshake timed out \
                     ({suppressed} more suppressed since the last such line)"
                    );
                }
                return;
            }
        };
    let io = TokioIo::new(tls_stream);
    let activity = Arc::new(parking_lot::Mutex::new(tokio::time::Instant::now()));
    let lan = channel.is_lan();
    let seen = Arc::clone(&activity);
    let service = service_fn(move |req| {
        *seen.lock() = tokio::time::Instant::now();
        serve_on(channel.clone(), req, Arc::clone(&state))
    });
    // T-169: idle/read deadlines so a peer that finishes the
    // handshake but never sends a request is reaped too —
    // HTTP/1 header-read timeout, plus HTTP/2 keep-alive PINGs
    // (the h2 equivalent; `header_read_timeout` "does not
    // affect HTTP/2"). Each protocol needs its own `timer`
    // set or the builder panics on this serve path.
    // `keep_alive_timeout` (the PING-ACK deadline) is left at
    // hyper's own 20s default rather than tied to a `[limits]`
    // field, so neither knob silently changes the other.
    let mut builder = auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.idle_timeout)
        .http2()
        .timer(TokioTimer::new())
        .keep_alive_interval(limits.idle_timeout);
    if lan {
        builder.http2().max_concurrent_streams(LAN_DOH_STREAMS);
    }
    let conn = builder.serve_connection(io, service);
    // T-312: PINGs only catch a dead peer; a live one that
    // sends nothing would hold its slot for ever. A LAN
    // connection ends after `idle_timeout` without a request,
    // and at `LAN_DOH_MAX_AGE` whatever it does.
    let outcome = if lan {
        let deadlines = Deadlines {
            idle: limits.idle_timeout,
            max_age: LAN_DOH_MAX_AGE,
        };
        serve_with_deadlines(conn, watcher, &activity, shutdown, deadlines).await
    } else {
        Some(watcher.watch(conn).await)
    };
    if let Some(Err(err)) = outcome {
        let admitted = connection_warn.lock().admit(Instant::now());
        if let Some(suppressed) = admitted {
            tracing::warn!(
                "connection error: {err} \
                 ({suppressed} more suppressed since the last such line)"
            );
        }
    }
}

/// Loads `overrides.toml` from `app_data` (SPEC.md §5: a plain,
/// manually-edited TOML file, T-145; T-47 added a live UI writer on top).
/// `OverrideLists::load` already treats a missing file as "no overrides
/// yet," so a first run with no file present starts empty rather than
/// failing. A missing `app_data` (the app-data directory couldn't be
/// resolved) is not fatal either: there is no file to lose.
///
/// A file that is there but can't be read or parsed **is** fatal
/// (DECISIONS.md 2026-12-26): starting with empty lists ran the service
/// without the user's own blocklist, said so only in the log, and the next
/// admin edit's save overwrote their file. Same rule as
/// [`load_resolver_config`].
///
/// Returns the invalid (unparseable) lines alongside the parsed lists
/// (T-47) — `AppState` keeps both so a later admin-channel edit's `save()`
/// writes them back verbatim instead of silently deleting them.
fn load_overrides(app_data: Option<&Path>) -> (OverrideLists, Vec<InvalidEntry>) {
    let Some(dir) = app_data else {
        tracing::warn!("no app-data directory available, starting with empty override lists");
        return (OverrideLists::empty(), Vec::new());
    };
    match try_load_overrides(dir) {
        Ok(loaded) => loaded,
        Err(reason) => fail_startup(Some(dir), reason),
    }
}

fn try_load_overrides(dir: &Path) -> Result<(OverrideLists, Vec<InvalidEntry>), StartupFailure> {
    let toml_path = dir.join("overrides.toml");
    warn_if_legacy_json_sibling_exists(&toml_path, &dir.join("overrides.json"));
    match OverrideLists::load(&toml_path) {
        Ok((overrides, invalid)) => {
            if !invalid.is_empty() {
                tracing::warn!(
                    "{} override-list entr{} rejected as invalid, kept for the next save",
                    invalid.len(),
                    if invalid.len() == 1 { "y" } else { "ies" }
                );
            }
            Ok((overrides, invalid))
        }
        Err(err) => {
            tracing::error!(
                "failed to load overrides.toml ({err}); fix it or move it aside, then start again"
            );
            Err(StartupFailure::ConfigUnreadable)
        }
    }
}

/// Loads `resolver_config.toml` from `app_data` (T-144, format switched to
/// TOML by T-145). A missing `app_data` falls back to
/// [`ResolverConfig::default`] with a warning, same tolerance as
/// [`load_overrides`]. Unlike override lists, a present-but-malformed config
/// file is **fatal** — SPEC.md §1's explicit "never a silent fallback on
/// port" rule means silently substituting the default port for a corrupted
/// `resolver_config.toml` could restart the service on a different port than
/// the one the user's browser is actually pointed at, invisibly.
/// `ResolverConfig::load` already validates `port`/`timeout_ms` aren't `0`
/// internally, so any `Err` here is a config the user needs to actually fix,
/// not a routine startup condition.
fn load_resolver_config(app_data: Option<&Path>) -> ResolverConfig {
    let Some(dir) = app_data else {
        tracing::warn!("no app-data directory available, using default resolver config");
        return ResolverConfig::default();
    };
    let toml_path = dir.join("resolver_config.toml");
    warn_if_legacy_json_sibling_exists(&toml_path, &dir.join("resolver_config.json"));
    match ResolverConfig::load(&toml_path) {
        Ok(config) => config,
        Err(err) => {
            tracing::error!("failed to load resolver_config.toml: {err}");
            fail_startup(Some(dir), StartupFailure::from_config_error(&err));
        }
    }
}

/// T-145: the config file format switched from JSON to TOML with a hard
/// cutover, no dual-format loading — but a hard cutover on its own would make
/// an existing populated `overrides.json` silently invisible (`load()` sees
/// no `overrides.toml`, returns empty, and the caller only warns on `Err`,
/// never on a merely-missing file). A user with a real blocklist would go
/// silently unfiltered — worse off than before, with no indication why
/// (Три Б, user safety). This only logs the two file *paths*, never file
/// contents, so it carries no domain-name exposure risk.
fn warn_if_legacy_json_sibling_exists(toml_path: &Path, json_path: &Path) {
    if !toml_path.exists() && json_path.exists() {
        tracing::warn!(
            "found {} but not {} - the config file format changed to TOML (T-145); \
             rename/recreate it in the new format, the old file is being ignored",
            json_path.display(),
            toml_path.display()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::await_final_flushes;

    // A present overrides.toml the service can't use must stop the start,
    // not run it unfiltered by the user's own blocklist (and let the next
    // save overwrite their file). A missing file is a first run.
    #[test]
    fn an_unusable_overrides_file_fails_the_start_and_a_missing_one_does_not() {
        use crate::startup_failure::StartupFailure;
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        match super::try_load_overrides(dir.path()) {
            Ok((lists, invalid)) => {
                assert!(lists.entries().is_empty() && invalid.is_empty());
            }
            Err(reason) => panic!("a missing file failed the start: {reason:?}"),
        }
        let path = dir.path().join("overrides.toml");
        if let Err(err) = std::fs::write(&path, "blocklist = [\"blocked.test\"]\n") {
            panic!("write: {err}");
        }
        assert!(super::try_load_overrides(dir.path()).is_ok());
        if let Err(err) = std::fs::write(&path, "blocklist = [\"unterminated\n") {
            panic!("write: {err}");
        }
        assert_eq!(
            super::try_load_overrides(dir.path()).err(),
            Some(StartupFailure::ConfigUnreadable)
        );
        // A directory where the file should be: a read error, not "missing".
        if let Err(err) = std::fs::remove_file(&path).and_then(|()| std::fs::create_dir(&path)) {
            panic!("replace with a directory: {err}");
        }
        assert_eq!(
            super::try_load_overrides(dir.path()).err(),
            Some(StartupFailure::ConfigUnreadable)
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_new_data_dir_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let Ok(root) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let dir = root.path().join("state").join("dnsqb");
        if let Err(err) = super::create_private_dir(&dir) {
            panic!("{err}");
        }
        match std::fs::metadata(&dir) {
            Ok(meta) => assert_eq!(meta.permissions().mode() & 0o777, 0o700),
            Err(err) => panic!("{err}"),
        }
    }

    // T-305 batch 7b: the Windows service uses only a data directory the
    // installer made — never a missing one, a file, or a link.
    #[test]
    fn only_a_plain_existing_directory_is_a_service_data_directory() {
        let Ok(root) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        assert!(super::is_plain_existing_dir(root.path()));
        assert!(!super::is_plain_existing_dir(&root.path().join("missing")));
        let file = root.path().join("file");
        if let Err(err) = std::fs::write(&file, b"x") {
            panic!("{err}");
        }
        assert!(!super::is_plain_existing_dir(&file));
    }

    #[cfg(windows)]
    #[test]
    fn a_junction_is_not_a_service_data_directory() {
        let Ok(root) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let target = root.path().join("target");
        let link = root.path().join("link");
        if let Err(err) = std::fs::create_dir(&target) {
            panic!("{err}");
        }
        // mklink /J needs no privilege, unlike a directory symlink.
        let cmd = std::path::Path::new(&std::env::var_os("SystemRoot").unwrap_or_default())
            .join("System32")
            .join("cmd.exe");
        match std::process::Command::new(cmd)
            .args(["/C", "mklink", "/J"])
            .arg(&link)
            .arg(&target)
            .output()
        {
            Ok(out) if out.status.success() => {}
            Ok(out) => panic!("mklink: {}", String::from_utf8_lossy(&out.stderr)),
            Err(err) => panic!("{err}"),
        }
        assert!(super::is_plain_existing_dir(&target));
        assert!(!super::is_plain_existing_dir(&link));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_is_not_a_service_data_directory() {
        let Ok(root) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let target = root.path().join("target");
        let link = root.path().join("link");
        if let Err(err) = std::fs::create_dir(&target) {
            panic!("{err}");
        }
        if let Err(err) = std::os::unix::fs::symlink(&target, &link) {
            panic!("{err}");
        }
        assert!(!super::is_plain_existing_dir(&link));
    }
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    #[tokio::test(start_paused = true)]
    async fn shutdown_waits_for_a_slow_final_flush() {
        let flushed = Arc::new(AtomicBool::new(false));
        let done = Arc::clone(&flushed);
        let task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(3)).await;
            done.store(true, Ordering::SeqCst);
        });
        await_final_flushes(vec![task], Duration::from_secs(10)).await;
        assert!(flushed.load(Ordering::SeqCst));
    }

    #[tokio::test(start_paused = true)]
    async fn a_stuck_flush_does_not_hold_shutdown_past_the_limit() {
        let stuck = tokio::spawn(std::future::pending::<()>());
        let started = tokio::time::Instant::now();
        await_final_flushes(vec![stuck], Duration::from_secs(10)).await;
        assert_eq!(started.elapsed(), Duration::from_secs(10));
    }

    // T-305 batch 6: only `--supervised` binds `[lan]`, even in a server
    // build — a server binary started as the desktop service never does.
    #[cfg(feature = "server")]
    #[tokio::test]
    async fn without_supervised_no_lan_listener_is_bound() {
        let config = crate::config::ResolverConfig {
            lan: crate::config::LanConfig {
                listen: vec![std::net::IpAddr::from([192, 168, 1, 10])],
                ..crate::config::LanConfig::default()
            },
            ..crate::config::ResolverConfig::default()
        };
        assert!(super::bind_lan_listeners(&crate::run_mode::RunMode::Desktop, &config).is_none());
    }
    // T-312: the LAN `DoH` channel.

    #[cfg(feature = "server")]
    mod lan_doh {
        use super::super::{serve_until_shutdown, Channel, ListenerGates};
        use crate::config::LimitsConfig;
        use crate::dispatch::{
            AppState, CacheState, GeoipInit, GeoipState, OverridesState, PersistTarget, RuntimeInit,
        };
        use crate::plain_dns::SourceGate;
        use bytes::Bytes;
        use http_body_util::{BodyExt, Full};
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::time::Duration;

        /// Admits every connection, and `queries` queries in all.
        struct Budget(AtomicUsize);

        impl SourceGate for Budget {
            fn admit_query(&self, _peer: IpAddr) -> bool {
                self.0
                    .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                        left.checked_sub(1)
                    })
                    .is_ok()
            }

            fn admit_connection(&self, _peer: IpAddr) -> Option<Box<dyn Send>> {
                Some(Box::new(()))
            }
        }

        fn state() -> Arc<AppState<crate::upstream::ReqwestDohClient>> {
            let runtime = RuntimeInit {
                domain_sharing_consent: crate::config::DomainSharingConsent::Given,
                ..RuntimeInit::default()
            };
            let lists = crate::overrides::OverrideLists::empty()
                .with_entry_added("blocked.test", crate::overrides::ListKind::Blocklist);
            let Ok(lists) = lists else {
                panic!("fixture blocklist entry");
            };
            let client = match crate::upstream::ReqwestDohClient::with_mode(&runtime.resolver_mode)
            {
                Ok(client) => client,
                Err(err) => panic!("client: {err}"),
            };
            Arc::new(AppState::new(
                client,
                OverridesState {
                    lists,
                    invalid: Vec::new(),
                },
                runtime,
                CacheState {
                    cache: crate::cache::Cache::new(&crate::cache::CacheConfig::default()),
                    config: crate::cache::CacheConfig::default(),
                },
                GeoipInit {
                    database: GeoipState::default(),
                    blocked_countries: Vec::new(),
                    source: crate::geoip_updater::GeoipSource::UserCountry,
                    rating_filter_config: crate::config::RatingFilterConfig::default(),
                    rating_filter_zone: crate::rating_filter::ZoneLists::default(),
                    system_region: None,
                },
                crate::query_log::QueryLog::default(),
                PersistTarget {
                    port: 8443,
                    persist_query_log: false,
                    query_log_retention: crate::query_log::LogRetention::Day,
                    persist_cache: false,
                    rating_filter: crate::config::RatingFilterConfig::default(),
                    limits: LimitsConfig::default(),
                    admin: crate::config::AdminConfig::default(),
                    lan: crate::config::LanConfig::default(),
                    paths: None,
                },
            ))
        }

        struct Served {
            _dir: tempfile::TempDir,
            dir: std::path::PathBuf,
            addr: SocketAddr,
            state: Arc<AppState<crate::upstream::ReqwestDohClient>>,
        }

        /// Refuses every connection, as the ACL does an unlisted source.
        struct Unlisted;

        impl SourceGate for Unlisted {
            fn admit_query(&self, _peer: IpAddr) -> bool {
                true
            }

            fn admit_connection(&self, _peer: IpAddr) -> Option<Box<dyn Send>> {
                None
            }
        }

        async fn served(queries: usize, idle: Duration) -> Served {
            served_with(Arc::new(Budget(AtomicUsize::new(queries))), idle).await
        }

        async fn served_with(gate: Arc<dyn SourceGate>, idle: Duration) -> Served {
            let Ok(dir) = tempfile::tempdir() else {
                panic!("tempdir");
            };
            let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
            let tls = match crate::lan_tls::load_or_generate(
                dir.path(),
                &[localhost],
                std::time::SystemTime::now(),
            ) {
                Ok(tls) => tls,
                Err(err) => panic!("LAN certificate: {err}"),
            };
            let listener = match tokio::net::TcpListener::bind((localhost, 0)).await {
                Ok(listener) => listener,
                Err(err) => panic!("bind: {err}"),
            };
            let Ok(addr) = listener.local_addr() else {
                panic!("local addr");
            };
            let state = state();
            let limits = LimitsConfig {
                idle_timeout: idle,
                handshake_timeout: Duration::from_secs(2),
                ..LimitsConfig::default()
            };
            tokio::spawn(serve_until_shutdown(
                listener,
                tokio_rustls::TlsAcceptor::from(Arc::clone(&tls.doh)),
                Arc::clone(&state),
                limits,
                Channel::LanDoh(Arc::clone(&gate), Ipv4Addr::UNSPECIFIED.into()),
                ListenerGates {
                    connections: Some(Arc::new(crate::admission::ConnectionGate::new(64))),
                    source: Some(gate),
                },
            ));
            Served {
                dir: dir.path().to_path_buf(),
                _dir: dir,
                addr,
                state,
            }
        }

        type Sender = hyper::client::conn::http2::SendRequest<Full<Bytes>>;

        /// An HTTP/2 client connection; the task ends when the server
        /// closes it. Hyper answers the server's PINGs on its own.
        async fn connect(served: &Served) -> (Sender, tokio::task::JoinHandle<()>) {
            let tls = match crate::lan_tls::test_client(&served.dir, &[b"h2"], served.addr).await {
                Ok(tls) => tls,
                Err(err) => panic!("handshake: {err}"),
            };
            let io = hyper_util::rt::TokioIo::new(tls);
            let handshake =
                hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
                    .timer(hyper_util::rt::TokioTimer::new())
                    .handshake(io)
                    .await;
            let (sender, conn) = match handshake {
                Ok(pair) => pair,
                Err(err) => panic!("h2 handshake: {err}"),
            };
            let task = tokio::spawn(async move {
                // The test only cares that the connection ended.
                drop(conn.await);
            });
            (sender, task)
        }

        /// A blocklisted name: answered and logged with no upstream.
        fn blocked_query() -> Vec<u8> {
            let mut query = hickory_proto::op::Message::query();
            let Ok(name) = hickory_proto::rr::Name::from_ascii("blocked.test.") else {
                panic!("name");
            };
            query.add_query(hickory_proto::op::Query::query(
                name,
                hickory_proto::rr::RecordType::A,
            ));
            match crate::wire::encode_wire_message(&query) {
                Ok(bytes) => bytes,
                Err(err) => panic!("encode: {err}"),
            }
        }

        async fn send(sender: &mut Sender, method: &str, path: &str) -> (u16, Bytes) {
            let body = if method == "POST" {
                Bytes::from(blocked_query())
            } else {
                Bytes::new()
            };
            let request = http::Request::builder()
                .method(method)
                .uri(format!("https://127.0.0.1{path}"))
                .header(http::header::CONTENT_TYPE, "application/dns-message")
                .body(Full::new(body));
            let Ok(request) = request else {
                panic!("request");
            };
            let response = match sender.send_request(request).await {
                Ok(response) => response,
                Err(err) => panic!("send: {err}"),
            };
            let status = response.status().as_u16();
            let body = match response.into_body().collect().await {
                Ok(collected) => collected.to_bytes(),
                Err(err) => panic!("body: {err}"),
            };
            (status, body)
        }

        // SECURITY.md: a refused source never reaches the TLS handshake,
        // whether the ACL refuses it or its query budget is spent.
        #[tokio::test]
        async fn a_refused_source_never_reaches_the_doh_handshake() {
            let unlisted = served_with(Arc::new(Unlisted), Duration::from_secs(5)).await;
            let spent = served(0, Duration::from_secs(5)).await;
            for served in [&unlisted, &spent] {
                let handshake = tokio::time::timeout(
                    Duration::from_secs(5),
                    crate::lan_tls::test_client(&served.dir, &[b"h2"], served.addr),
                )
                .await;
                assert!(
                    matches!(handshake, Ok(Err(_))),
                    "the connection must close before TLS"
                );
            }
        }

        #[tokio::test]
        async fn only_dns_query_is_served_and_logged_as_plain() {
            let served = served(100, Duration::from_secs(30)).await;
            let (mut sender, _conn) = connect(&served).await;
            let (status, body) = send(&mut sender, "POST", "/dns-query").await;
            assert_eq!(status, 200);
            let reply = match crate::wire::decode_wire_message(&body) {
                Ok(reply) => reply,
                Err(err) => panic!("decode: {err}"),
            };
            assert!(!reply.answers.is_empty(), "the block answer");
            for path in ["/health", "/admin/status", "/admin/ui"] {
                assert_eq!(send(&mut sender, "GET", path).await.0, 404, "{path}");
            }
            let logged = served
                .state
                .query_log_for_test()
                .snapshot(std::time::SystemTime::now());
            assert_eq!(logged.len(), 1);
            assert!(
                logged
                    .iter()
                    .all(|entry| entry.transport == crate::query_log::Transport::Plain),
                "the LAN is not the desktop browser"
            );
        }

        #[tokio::test]
        async fn a_source_over_its_rate_gets_429_on_the_stream_not_a_dead_connection() {
            // One token for the connection, one for the first request.
            let served = served(2, Duration::from_secs(30)).await;
            let (mut sender, conn) = connect(&served).await;
            assert_eq!(send(&mut sender, "POST", "/dns-query").await.0, 200);
            let (status, body) = send(&mut sender, "POST", "/dns-query").await;
            assert_eq!(status, 429);
            assert!(body.is_empty());
            assert!(!conn.is_finished(), "only the stream is refused");
        }

        #[tokio::test]
        async fn a_connection_that_answers_pings_but_asks_nothing_is_closed() {
            let served = served(100, Duration::from_millis(300)).await;
            let (mut sender, conn) = connect(&served).await;
            assert_eq!(send(&mut sender, "POST", "/dns-query").await.0, 200);
            let ended = tokio::time::timeout(Duration::from_secs(5), conn).await;
            assert!(
                ended.is_ok(),
                "an idle LAN connection must not hold its slot"
            );
        }
    }
}
