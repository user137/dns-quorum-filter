//! `DoH` GET/POST → `pipeline::handle_query` request dispatch (T-143) — RFC 8484
//! (SPEC.md §1, §3). `main.rs`'s TCP accept loop and TLS handshake hand each
//! connection off to [`serve`], the piece of this module `main.rs`
//! (a separate crate — the `[[bin]]` target) calls directly; [`RuntimeSettings`]/
//! [`PersistTarget`] (T-52) are `pub` too, since `main.rs` constructs both to
//! build the [`AppState`] it hands to `serve`. Everything else here is
//! `pub(crate)` or private, independently unit-tested with a mock
//! [`DohClient`] and a hand-built [`Request`], no live TCP/TLS needed.
//! [`serve`] itself is generic over the request body type (not hardcoded to
//! `hyper::body::Incoming`, which can't be constructed outside a real
//! connection) for exactly that reason — `main.rs` calls it with `Incoming`,
//! tests call it with `http_body_util::Full`.
//!
//! Endpoint is fixed to `/dns-query` (SPEC.md §1 line 84) — any other path is
//! a 404, except `/admin/status`/`/admin/config` (T-52), `/admin/reset`
//! (T-149, soft reset — see `apply_admin_reset`), `/admin/shutdown` (T-149,
//! graceful process exit — see `serve_admin_shutdown` and `main.rs`'s accept
//! loop, its only consumer is the `dnsqb-tray` crate), and `/admin/ui`/
//! `/admin/ui/main.js`/`/admin/ui/style.css` (T-149, the embedded web UI —
//! see `admin_ui.rs`), all added on this same listener rather than a new
//! one, the same "extend the existing port" pattern. `/health` (T-86,
//! watchdog channel 3 — SPEC.md §7.1 #10) is on this listener too.

use crate::admin::{
    category_filter_views, compute_hero_state, compute_stats, master_switch_targets, unix_millis,
    AdminConfigUpdate, AdminErrorReason, AdminErrorResponse, AdminStats, AdminStatusResponse,
    BaselineEndpointView, BlocklistBundlesConfigUpdate, BlocklistBundlesStatusView,
    BlocklistSourceStatusView, CacheConfigUpdate, CacheConfigView, CctldBlockConfigUpdate,
    CctldBlockStatusView, CertStatusResponse, CertTrustView, ConsentStorageView, ConsentUpdate,
    DatabaseSource, EncryptedPersistenceView, GeoipCountriesResponse, GeoipCountryRequest,
    HealthGeoip, HealthResponse, InstallCertResponse, LogEntryView, LogQueryResponse,
    MaxmindCredentialCheck, MaxmindCredentialsRequest, MaxmindCredentialsView, NetworkStatusView,
    OverrideAddRequest, OverrideDomainView, OverrideListsResponse, OverrideRemoveRequest,
    PlainDnsBindFailureView, PlainDnsConfigUpdate, PlainDnsStateView, PlainDnsStatusView,
    ProviderStatusView, QueryLogDiskView, QueryLogPolicyUpdate, RatingFilterConfigUpdate,
    RatingFilterStatusView, RemoveAllRequestOutcomeView, RemoveAllRequestResponse,
    WatchdogStatusView, ZoneListStatusView, ADMIN_DTO_SCHEMA_VERSION,
};
use crate::admin_ui;
use crate::admission::ConnectionGate;
use crate::baseline_selector::BaselineSelector;
use crate::blocklist_download::BLOCKLIST_SOURCES;
use crate::blocklist_updater::BlocklistBundleState;
use crate::bootstrap::ResolverMode;
use crate::cache::{Cache, CacheConfig, CacheConfigError, CacheEntry, CacheKey};
use crate::change_bus::{ChangeBus, Topic};
use crate::config::DomainSharingConsent;
use crate::config::{
    validate_cctld_codes, validate_country_code, BlocklistBundlesConfig, CctldBlockConfig,
    ConfigError, GeoipConfig, LimitsConfig, PersonalZoneConfig, RatingFilterConfig, ResolverConfig,
};
use crate::geoip::GeoipReader;
use crate::geoip_credentials::{self, CredentialsError};
use crate::geoip_updater::{
    check_maxmind_credentials, GeoipSource, GeoipUpdateError, MaxmindHealth,
};
use crate::log_persist::{DiskHealth, QueryLogDisk};
use crate::overrides::{InvalidEntry, InvalidReason, ListKind, OverrideError, OverrideLists};
use crate::personal_zone_stats::{DayIndex, PersonalZoneStats};
use crate::pipeline::{
    handle_query, invalidate_changed, proxy_to_single_upstream, CacheContext, GeoipFilter,
    PipelineOutcome, RatingFilterView, UpstreamContext,
};
use crate::query_log::{
    Decision, DecisionSource, LogEntry, LogFilter, LogRetention, QueryLog, QueryLogPolicy,
    Transport,
};
use crate::rating_filter::{ZoneLists, ZoneSource, ZoneSourceKind};
use crate::reachability::NetworkReachability;
use crate::timeout::TimeoutConfig;
use crate::topn_download::AVAILABLE_TOPN_LISTS;
use crate::upstream::{
    all_builtin_presets, builtin_preset, BlockSignature, DohClient, ProviderEntry, ProviderSpec,
    EMPTY_ADULT_CATEGORY_DEFAULT_PRESET,
};
use crate::watchdog::heartbeat_file::is_stale;
use crate::watchdog::state::{
    read as read_watchdog_state, WatchdogState, STATE_FILE_NAME, WATCHDOG_STATE_STALE_AFTER,
};
use crate::wire::{build_servfail_response, decode_wire_message, QueryPrecheck};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use bytes::Bytes;
use hickory_proto::op::Message;
use hickory_proto::rr::RecordType;
use hickory_proto::ProtoError;
use http::{header, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Body;
use parking_lot::{Mutex, MutexGuard, RwLock};
use serde::Serialize;
use std::collections::HashSet;
use std::convert::Infallible;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};
use tokio::sync::{watch, Notify, Semaphore};

/// The largest a DNS wire message is allowed to be, GET or POST alike — the
/// classic DNS-over-TCP 2-byte length prefix this project doesn't use still
/// names the right upper bound (a real DNS message can't legally exceed it),
/// and rejecting anything larger here is what actually bounds allocation
/// (SPEC.md §8.1: "ліміт розміру, не необмежена алокація").
pub(crate) const MAX_MESSAGE_SIZE: usize = 65_535;

pub(crate) const DNS_QUERY_PATH: &str = "/dns-query";
const DNS_MESSAGE_CONTENT_TYPE: &str = "application/dns-message";
/// Watchdog channel 3 (T-86) — a peer of `/dns-query`, not an `/admin/*`
/// route.
pub(crate) const HEALTH_PATH: &str = "/health";
/// A syntactically valid name that can never resolve (RFC 2606 `.invalid`),
/// run through the local pipeline prefix by [`serve_health`] to prove that
/// path executes without a network call.
const HEALTH_SENTINEL_DOMAIN: &str = "health-probe.dnsqb.invalid";

const ADMIN_STATUS_PATH: &str = "/admin/status";
const ADMIN_CONFIG_PATH: &str = "/admin/config";
const ADMIN_RESET_PATH: &str = "/admin/reset";
pub(crate) const ADMIN_SHUTDOWN_PATH: &str = "/admin/shutdown";
const ADMIN_OVERRIDES_PATH: &str = "/admin/overrides";
const ADMIN_OVERRIDES_ADD_PATH: &str = "/admin/overrides/add";
const ADMIN_OVERRIDES_REMOVE_PATH: &str = "/admin/overrides/remove";
const ADMIN_CACHE_CONFIG_PATH: &str = "/admin/cache-config";
const ADMIN_CACHE_CONFIG_APPLY_PATH: &str = "/admin/cache-config/apply";
const ADMIN_GEOIP_PATH: &str = "/admin/geoip";
const ADMIN_GEOIP_ADD_PATH: &str = "/admin/geoip/add";
const ADMIN_GEOIP_REMOVE_PATH: &str = "/admin/geoip/remove";
const ADMIN_GEOIP_MAXMIND_PATH: &str = "/admin/geoip/maxmind";
const ADMIN_GEOIP_MAXMIND_CLEAR_PATH: &str = "/admin/geoip/maxmind/clear";
const ADMIN_RATING_FILTER_PATH: &str = "/admin/rating-filter";
const ADMIN_BLOCKLIST_BUNDLES_PATH: &str = "/admin/blocklist-bundles";
const ADMIN_CCTLD_BLOCK_PATH: &str = "/admin/cctld-block";
const ADMIN_PLAIN_DNS_PATH: &str = "/admin/plain-dns";
const ADMIN_CONSENT_PATH: &str = "/admin/consent";
const ADMIN_QUERY_LOG_POLICY_PATH: &str = "/admin/query-log-policy";
const ADMIN_PROVIDERS_PATH: &str = "/admin/providers";
const ADMIN_PROVIDERS_ADD_PATH: &str = "/admin/providers/add";
const ADMIN_PROVIDERS_REMOVE_PATH: &str = "/admin/providers/remove";
const ADMIN_PROVIDERS_SET_ENABLED_PATH: &str = "/admin/providers/set-enabled";
const ADMIN_PROVIDERS_SET_CATEGORY_ENABLED_PATH: &str = "/admin/providers/set-category-enabled";
const ADMIN_LOG_PATH: &str = "/admin/log";
const ADMIN_LOG_CLEAR_PATH: &str = "/admin/log/clear";
pub(crate) const ADMIN_REQUEST_REMOVE_ALL_PATH: &str = "/admin/request-remove-all";
const ADMIN_SELFTEST_PATH: &str = "/admin/selftest";
const ADMIN_CERT_STATUS_PATH: &str = "/admin/cert-status";
const ADMIN_JOBS_PATH: &str = "/admin/jobs";
pub(crate) const ADMIN_INSTALL_CERT_PATH: &str = "/admin/install-cert";
pub(crate) const ADMIN_UI_PATH: &str = "/admin/ui";
pub(crate) const ADMIN_UI_JS_PATH: &str = "/admin/ui/main.js";
pub(crate) const ADMIN_UI_CSS_PATH: &str = "/admin/ui/style.css";
pub(crate) const ADMIN_UI_FAVICON_PATH: &str = "/admin/ui/favicon.png";
/// T-277 — the `/admin/ui` push stream. Served by
/// `events::serve_streaming` before [`serve`] is reached; [`serve`]'s own
/// arm only answers a caller that bypasses that wrapper (tests, fuzzing).
pub(crate) const ADMIN_EVENTS_PATH: &str = "/admin/events";

/// T-53/T-59: the single source of truth for which paths [`serve`] routes at
/// all and which method(s) each one accepts — `serve` checks a request
/// against this table *before* the handler-dispatch `match` below ever runs,
/// so a path/method pair not listed here can never reach a handler no matter
/// what arm someone later adds to that `match`. This is what makes
/// `dispatch::tests::serve_matches_the_documented_admin_route_allowlist`
/// (an independent, hand-written copy of this same table) an actual proof
/// that the exposed surface is exactly this list, not just a test that
/// happens to pass today.
pub(crate) const ROUTES: &[(&str, &[Method])] = &[
    (DNS_QUERY_PATH, &[Method::GET, Method::POST]),
    (HEALTH_PATH, &[Method::GET]),
    (ADMIN_STATUS_PATH, &[Method::GET]),
    (ADMIN_CONFIG_PATH, &[Method::POST]),
    (ADMIN_RESET_PATH, &[Method::POST]),
    (ADMIN_SHUTDOWN_PATH, &[Method::POST]),
    (ADMIN_OVERRIDES_PATH, &[Method::GET]),
    (ADMIN_OVERRIDES_ADD_PATH, &[Method::POST]),
    (ADMIN_OVERRIDES_REMOVE_PATH, &[Method::POST]),
    (ADMIN_CACHE_CONFIG_PATH, &[Method::GET]),
    (ADMIN_CACHE_CONFIG_APPLY_PATH, &[Method::POST]),
    (ADMIN_GEOIP_PATH, &[Method::GET]),
    (ADMIN_GEOIP_ADD_PATH, &[Method::POST]),
    (ADMIN_GEOIP_REMOVE_PATH, &[Method::POST]),
    (ADMIN_GEOIP_MAXMIND_PATH, &[Method::GET, Method::POST]),
    (ADMIN_GEOIP_MAXMIND_CLEAR_PATH, &[Method::POST]),
    (ADMIN_RATING_FILTER_PATH, &[Method::POST]),
    (ADMIN_BLOCKLIST_BUNDLES_PATH, &[Method::POST]),
    (ADMIN_CCTLD_BLOCK_PATH, &[Method::POST]),
    (ADMIN_PLAIN_DNS_PATH, &[Method::POST]),
    (ADMIN_CONSENT_PATH, &[Method::POST]),
    (ADMIN_QUERY_LOG_POLICY_PATH, &[Method::POST]),
    (ADMIN_PROVIDERS_PATH, &[Method::GET]),
    (ADMIN_PROVIDERS_ADD_PATH, &[Method::POST]),
    (ADMIN_PROVIDERS_REMOVE_PATH, &[Method::POST]),
    (ADMIN_PROVIDERS_SET_ENABLED_PATH, &[Method::POST]),
    (ADMIN_PROVIDERS_SET_CATEGORY_ENABLED_PATH, &[Method::POST]),
    (ADMIN_LOG_PATH, &[Method::GET]),
    (ADMIN_LOG_CLEAR_PATH, &[Method::POST]),
    (ADMIN_REQUEST_REMOVE_ALL_PATH, &[Method::POST]),
    (ADMIN_SELFTEST_PATH, &[Method::POST]),
    (ADMIN_CERT_STATUS_PATH, &[Method::GET]),
    (ADMIN_JOBS_PATH, &[Method::GET, Method::POST]),
    (ADMIN_INSTALL_CERT_PATH, &[Method::POST]),
    (ADMIN_UI_PATH, &[Method::GET]),
    (ADMIN_UI_JS_PATH, &[Method::GET]),
    (ADMIN_UI_CSS_PATH, &[Method::GET]),
    (ADMIN_UI_FAVICON_PATH, &[Method::GET]),
    (ADMIN_EVENTS_PATH, &[Method::GET]),
];

/// T-236 — the i18n locale routes live in their own table, not spliced into
/// [`ROUTES`] itself: `ROUTES` is one hand-written literal array, and Rust
/// macro expansion can't splice N generated elements into an *existing*
/// array literal (only ever produce one complete node at its own call site),
/// so this is a second, self-contained `&[(&str, &[Method])]` built by one
/// `macro_rules!` invocation over the locale-code list — deliberately
/// re-typed once more here rather than shared with `admin_ui::I18N_DICTS`'s
/// own macro invocation, so the two sides stay independently reviewable.
/// Every consumer that needs "all admin routes" chains this onto `ROUTES`
/// (`serve`'s membership check, `fuzzable_routes`,
/// `every_json_post_route_rejects_a_missing_or_wrong_content_type`) rather
/// than the two tables ever being merged into one.
macro_rules! i18n_routes {
    ($($code:literal),+ $(,)?) => {
        pub(crate) const I18N_ROUTES: &[(&str, &[Method])] = &[
            $((concat!("/admin/ui/i18n/", $code, ".json"), &[Method::GET] as &[Method])),+
        ];
    };
}
i18n_routes!(
    "ar", "bg", "cs", "da", "de", "el", "en", "es", "et", "fi", "fr", "he", "hi", "hr", "hu", "id",
    "it", "ja", "ko", "lt", "lv", "nb", "nl", "pl", "pt", "ro", "sk", "sl", "sr-Latn", "sv", "sw",
    "th", "tr", "uk", "ur", "vi", "zh",
);

/// `POST /admin/config`'s body is two bools and a short enum — this bound
/// exists for the same reason `MAX_MESSAGE_SIZE` does (SPEC.md §8.1: "ліміт
/// розміру, не необмежена алокація"), just a much smaller one, since nothing
/// legitimate ever needs more than a few dozen bytes here.
pub(crate) const MAX_ADMIN_BODY_SIZE: usize = 4096;

/// A malformed `DoH` HTTP request — never carries the request's own bytes or
/// the decoded message, only a closed, coarse reason (same discipline as
/// `overrides::InvalidReason`/`upstream::UpstreamError::error_kind()`: no
/// domain names, and here, no arbitrary client-supplied bytes, in
/// logs/diagnostics).
#[derive(Debug, thiserror::Error)]
pub(crate) enum DohRequestError {
    /// GET request had no `dns=` query parameter (RFC 8484 §4.1.1).
    #[error("missing dns query parameter")]
    MissingDnsParam,
    /// The `dns=` parameter wasn't valid unpadded base64url.
    #[error("dns query parameter is not valid unpadded base64url")]
    InvalidBase64,
    /// Decoded/POSTed message exceeds [`MAX_MESSAGE_SIZE`].
    #[error("dns message exceeds the maximum allowed size")]
    MessageTooLarge,
    /// POST request's `Content-Type` wasn't `application/dns-message` (RFC
    /// 8484 §6).
    #[error("unsupported content-type for a DoH POST request")]
    UnsupportedContentType,
    /// Reading the POST body itself failed for a reason other than
    /// exceeding [`MAX_MESSAGE_SIZE`] (e.g. the client disconnected
    /// mid-body) — kept distinct from `MessageTooLarge` so a 413 always
    /// means what it says.
    #[error("failed to read the request body")]
    BodyReadError,
}

/// RFC 8484 §4.1.1: extract the wire message from a GET request's raw query
/// string. No percent-decoding — base64url's alphabet (`A-Za-z0-9-_`) is
/// already URL-safe, matching `upstream::doh_get_url`'s own encoder; a
/// client that percent-encodes anyway fails to decode safely rather than
/// being silently mishandled.
pub(crate) fn wire_bytes_from_get(query_string: &str) -> Result<Vec<u8>, DohRequestError> {
    let encoded = query_string
        .split('&')
        .find_map(|pair| pair.strip_prefix("dns="))
        .ok_or(DohRequestError::MissingDnsParam)?;
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| DohRequestError::InvalidBase64)?;
    if decoded.len() > MAX_MESSAGE_SIZE {
        return Err(DohRequestError::MessageTooLarge);
    }
    Ok(decoded)
}

/// RFC 7231: media-type comparison is ASCII-case-insensitive and may carry
/// parameters (`application/dns-message; charset=utf-8` is still
/// `application/dns-message`) — a byte-equality check would reject a
/// conforming client whose `Content-Type` isn't byte-identical to Chrome's.
fn content_type_matches(content_type: Option<&str>, expected: &str) -> bool {
    content_type
        .and_then(|value| value.split(';').next())
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case(expected))
}

/// Whether `content_type` is `application/dns-message` (RFC 8484 §6),
/// ignoring case and any trailing parameters.
pub(crate) fn content_type_is_dns_message(content_type: Option<&str>) -> bool {
    content_type_matches(content_type, DNS_MESSAGE_CONTENT_TYPE)
}

/// **Not** an implementation detail — this is the whole CSRF defense for
/// `POST /admin/config` (T-52). `application/json` is not a CORS "simple"
/// content type, so a cross-origin `fetch()` (e.g. from a page the browser
/// happens to be rendering once `cert.pem` is trust-store-installed, T-49)
/// must preflight; the preflight `OPTIONS` isn't routed to anything here and
/// gets a bare 404/405 with no CORS headers, so the browser never sends the
/// real request. Without this check, a `text/plain` (or missing)
/// `Content-Type` is a CORS *simple* request — no preflight — and the write
/// already lands before the browser even enforces same-origin on reading the
/// response: silent, persisted, unfiltered DNS with zero on-screen
/// indication, the Три Б failure mode by name. Caught by advisor review of
/// the diff before commit, not a test — `serve_dns_query`'s own
/// `content_type_is_dns_message` gate was the precedent this admin route
/// should have matched from the start.
///
/// **DNS rebinding is a separate obvious worry here and is already closed,
/// not by this check** — `cert.rs`'s leaf SANs are exactly `IP:127.0.0.1`/
/// `IP:::1`/`DNS:localhost` (T-48), so a rebound attacker-controlled hostname
/// fails TLS certificate validation before any request to this route could
/// even complete. Widening that SAN set in the future would reopen this —
/// don't, without re-litigating this comment.
pub(crate) fn content_type_is_json(content_type: Option<&str>) -> bool {
    content_type_matches(content_type, "application/json")
}

/// The admin-mutable timeout config (T-52). Since T-72/T-73 the provider
/// list is its own [`AppState::providers`] `RwLock<Arc<Vec<ProviderEntry>>>`
/// slice (edited via `/admin/providers/*`, not `/admin/config`), so this is
/// down to one field — kept as a struct for a stable `AppState` shape and in
/// case another admin-mutable scalar joins it.
#[derive(Debug, Clone, Copy)]
pub struct RuntimeSettings {
    /// Current timeout mode/duration.
    pub timeout: TimeoutConfig,
    /// T-155 — serve the unfiltered baseline answer when *every* enabled
    /// voter failed to respond (`false` = the timeout mode decides, only
    /// the log label changes).
    pub serve_baseline_when_filters_unreachable: bool,
    /// T-286 — [`crate::ResolverConfig::domain_sharing_consent`]: `NotGiven`
    /// answers every `DoH` query `SERVFAIL` before the pipeline runs.
    pub domain_sharing_consent: DomainSharingConsent,
    /// T-286 — a withdrawal is live but `resolver_config.toml` still says
    /// `given` (its save failed). Cleared by the next successful save; while
    /// set, `/admin/reset` keeps the withdrawal instead of re-reading it.
    pub consent_withdrawal_unsaved: bool,
}

/// The admin-mutable resolver settings handed to [`AppState::new`] (T-72/T-73)
/// — bundles `timeout` with the configured `providers` list so the
/// constructor stays under `clippy::too_many_arguments`. `AppState::new`
/// immediately splits it: `timeout` into [`AppState::runtime`], `providers`
/// into [`AppState::providers`] (its own `RwLock<Arc<_>>`, swapped only by
/// `/admin/providers/*` and `/admin/reset`).
#[derive(Debug, Clone)]
pub struct RuntimeInit {
    /// Current timeout mode/duration.
    pub timeout: TimeoutConfig,
    /// T-155 — see [`RuntimeSettings::serve_baseline_when_filters_unreachable`].
    pub serve_baseline_when_filters_unreachable: bool,
    /// T-286 — see [`RuntimeSettings::domain_sharing_consent`].
    pub domain_sharing_consent: DomainSharingConsent,
    /// The configured voter list, in order.
    pub providers: Vec<ProviderEntry>,
    /// T-305 batch 3a — the lookup mode shared with every outbound client
    /// (the `DoH` client is built from the same handle).
    pub resolver_mode: ResolverMode,
    /// T-305 batch 3b — the port the plain-DNS listener binds when enabled
    /// (53; tests use 0).
    pub plain_dns_port: u16,
    /// T-305 batch 6 — whether LAN listeners were bound for this start
    /// (server edition): bootstrap mode stays on whatever `[plain_dns]` says.
    pub lan_active: bool,
}

impl Default for RuntimeInit {
    fn default() -> Self {
        Self {
            timeout: TimeoutConfig::default(),
            serve_baseline_when_filters_unreachable: false,
            domain_sharing_consent: DomainSharingConsent::NotGiven,
            providers: ProviderEntry::default_active_set(),
            resolver_mode: ResolverMode::default(),
            plain_dns_port: crate::plain_dns::PLAIN_DNS_PORT,
            lan_active: false,
        }
    }
}

/// Where (if anywhere) admin-channel config changes should be persisted,
/// plus the immutable `port` / `persist_query_log` / `persist_cache` values
/// needed to reconstruct a full [`ResolverConfig`] for that write. None is
/// admin-mutable — `port` needs a listener re-bind, and the two persistence
/// flags (T-146 / T-97) are deliberately hand-edit-only (no admin route) —
/// but every route that re-serializes `resolver_config.toml` must carry their
/// live values or an unrelated toggle would blank them on save (the
/// cross-field-read bug class, T-57/T-139/T-149/T-47/T-77).
#[derive(Debug, Clone)]
pub struct PersistTarget {
    /// The local `DoH` listener's port (unchanging at runtime).
    pub port: u16,
    /// T-146 — whether the query log is persisted to `query-log.enc`
    /// (SPEC.md §6). Set once from `resolver_config.toml` at startup; carried
    /// through every config rewrite so an admin change doesn't wipe it.
    pub persist_query_log: bool,
    /// T-291 — the configured query-log window. Like `persist_query_log`
    /// above, only the startup seed of `AppState`'s live query-log policy:
    /// `POST /admin/query-log-policy` changes both at runtime, so no config
    /// writer reads either field from here.
    pub query_log_retention: LogRetention,
    /// T-97 — whether the quorum-verdict cache is persisted to `cache.enc`
    /// (SPEC.md §4). Same hand-edit-only, carried-through-every-rewrite
    /// treatment as `persist_query_log`.
    pub persist_cache: bool,
    /// T-169 — the `[limits]` connection-admission table (SPEC.md §1.1). Not
    /// admin-mutable (takes an `AppState` rebuild, like `port`), but every
    /// route that re-serializes `resolver_config.toml` must carry its live
    /// value or an unrelated toggle would blank the operator's hand-edited
    /// `[limits]` table on save — the same cross-field-read requirement the
    /// three fields above already have.
    pub limits: LimitsConfig,
    /// T-305 batch 5b — the `[admin]` table: a re-bind like `port`, carried
    /// through every config rewrite like `limits`.
    pub admin: crate::config::AdminConfig,
    /// T-305 batch 6 — the `[lan]` table: bound at startup only, carried
    /// through every config rewrite like `admin`.
    pub lan: crate::config::LanConfig,
    /// T-124/T-126 — the `[rating_filter]` table (SPEC.md §5.3), set once at
    /// startup. T-127 later gave it a live admin route
    /// (`POST /admin/rating-filter`), so — unlike `limits` above — every
    /// config-rewrite site now reads `rating_filter_config_snapshot()`
    /// instead of this field (T-217; same live-read pattern `[personal_zone]`
    /// uses, which was never added here at all for exactly this reason).
    /// Kept as the startup seed and for the ~35 test fixtures that construct
    /// a `PersistTarget` directly; not read anywhere else in production code
    /// — a deliberate, documented state, not a TODO.
    pub rating_filter: RatingFilterConfig,
    /// Where `resolver_config.toml`/`overrides.toml` live, or `None` if no
    /// app-data directory was available at startup (same tolerance
    /// `main.rs` already applies to loading them) — an admin write with no
    /// target still live-applies, just can't persist ([`AdminStatusResponse::
    /// persisted`] reports `false`) and `/admin/reset` (T-149) has nowhere
    /// to reload from (500).
    pub paths: Option<PersistPaths>,
}

/// The parsed override lists plus the raw lines that failed to parse when
/// they were last loaded from disk (T-47) — bundled so a swap into
/// [`AppState::overrides`] is atomic across both, and so [`OverrideLists::
/// save`] can write `invalid` back verbatim instead of silently deleting a
/// user's own (typo'd) filtering intent the next time any entry is added or
/// removed through the admin channel. `OverrideLists` alone only ever holds
/// successfully-parsed entries — without this bundle, nothing downstream of
/// `load()`/`/admin/reset` would even know an invalid line still exists.
///
/// `pub` (same reasoning as [`PersistTarget`]/[`RuntimeSettings`]): `main.rs`
/// builds one from [`OverrideLists::load`]'s own return value and hands it to
/// [`AppState::new`] — bundling it here is also what keeps that constructor
/// under `clippy::too_many_arguments` without an `#[allow(...)]`, same
/// structural fix T-147/T-148 already established for this file.
pub struct OverridesState {
    /// The successfully-parsed entries.
    pub lists: OverrideLists,
    /// Lines that failed to parse, kept only so a later [`OverrideLists::
    /// save`] can write them back verbatim.
    pub invalid: Vec<InvalidEntry>,
}

/// The live cache instance plus the config it was built from (T-153) —
/// bundled because a cache-config change can't be applied to an existing
/// `moka::Cache` in place: `moka::future::Cache::policy()` only exposes a
/// read-only snapshot (confirmed by reading `moka` 0.12.16's own source,
/// `policy.rs`/`future/cache.rs` — `Policy::max_capacity` is a getter, no
/// setter anywhere in the crate, and the `Expiry` policy is baked into the
/// `CacheBuilder` at construction with no equivalent live-swap API). A
/// config change always builds a brand-new `Cache` and swaps both fields
/// atomically (via [`AppState::cache`]'s `RwLock<Arc<_>>`), so the instance
/// and the config it reports via `/admin/cache-config` never disagree, and a
/// query holding an `Arc::clone` of the old value finishes safely against
/// the orphaned instance rather than racing a live mutation.
///
/// `pub` (same reasoning as [`PersistTarget`]/[`OverridesState`]): `main.rs`
/// builds one to hand to [`AppState::new`].
pub struct CacheState {
    /// The live cache.
    pub cache: Cache,
    /// The config it was built from.
    pub config: CacheConfig,
}

/// The currently-loaded `GeoIP` country database, if any, plus when it was
/// last (re)loaded (T-75). `reader: None` is the pre-first-download state
/// (a fresh install, before `geoip_updater`'s first successful check
/// completes) — same "empty ⇒ no-op, not disabled/error" framing SPEC.md
/// §3.5 already uses for an empty blocked-country list, extended here to
/// cover "no database at all" too, not just "database present but no
/// countries configured."
///
/// `pub` (same reasoning as [`CacheState`]/[`OverridesState`]): `main.rs`
/// builds the initial value (from an on-disk database a previous run left
/// behind, if any) to hand to [`AppState::new`], and
/// `geoip_updater::run_geoip_updater` builds each subsequent value after a
/// successful refresh.
#[derive(Default)]
pub struct GeoipState {
    /// The loaded database, or `None` before the first successful download.
    pub reader: Option<Arc<GeoipReader>>,
    /// When `reader` was last (re)loaded — `None` alongside `reader: None`.
    pub updated_at: Option<SystemTime>,
}

// Hand-written and terse: a derived `Debug` would recurse into
// `maxminddb::Reader`'s own `Debug`, which prints the whole mmdb byte
// buffer. Only the presence of a database and its load time are useful
// here.
impl std::fmt::Debug for GeoipState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeoipState")
            .field(
                "reader",
                &if self.reader.is_some() {
                    "present"
                } else {
                    "absent"
                },
            )
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

/// `AppState::new`'s `geoip` parameter (T-76) — the initially-loaded
/// filter-data bundle, so the constructor doesn't grow one parameter per
/// filter (same `clippy::too_many_arguments` reasoning as
/// `pipeline::CacheContext`/`GeoipFilter`). Despite the name it now also
/// carries the T-124 rating-filter zone: `AppState::new` immediately splits
/// every field here into its own independently-swappable `RwLock<Arc<_>>`
/// — see [`AppState::geoip`]/[`AppState::geoip_countries`]/
/// [`AppState::rating_filter_zone`]'s own doc comments for why each has a
/// single distinct writer (a `GeoIP` database refresh must not wipe the
/// country list, a top-N list refresh must not wipe the lazy-hygiene
/// removals, and so on).
pub struct GeoipInit {
    /// The initially-loaded `GeoIP` database state (reader + when it was
    /// last refreshed).
    pub database: GeoipState,
    /// The initially-configured blocked-country list.
    pub blocked_countries: Vec<String>,
    /// The initial database source (T-163) — DB-IP Lite, or `MaxMind` if the
    /// operator has stored credentials. `AppState::new` puts this behind its
    /// own `RwLock<Arc<_>>` so `run_geoip_updater` reads a fresh snapshot each
    /// cycle rather than holding the value it was spawned with.
    pub source: GeoipSource,
    /// T-124/T-126 — the `[rating_filter]` table as loaded. `AppState`
    /// carries it behind its own `RwLock<Arc<_>>` so `/admin/reset` can swap
    /// it; the `run_topn_updater` task reads a fresh snapshot each cycle.
    pub rating_filter_config: RatingFilterConfig,
    /// T-124 — the availability-zone bubble built from whatever
    /// `data/topn/*.txt` files were already on disk at startup (empty on a
    /// fresh install, exactly like `database` before the first download).
    pub rating_filter_zone: ZoneLists,
    /// T-227 — the machine's own system region
    /// (`install_region::detect_system_region`), read once here rather than
    /// inside `AppState::new` itself so the OS call stays in the impure shell
    /// (`orchestrate::build_geoip_init`) and every test can inject a fixed
    /// value instead of depending on the real registry. Feeds only
    /// [`AppState::system_region`] → `rating_filter_status_view`'s
    /// `suggested_list` hint.
    pub system_region: Option<String>,
}

/// The two on-disk config files' paths, always resolved together from one
/// `app_data_dir()` call in `main.rs` — bundled as one field on
/// [`PersistTarget`] rather than two independent `Option<PathBuf>`s so
/// "config path present but overrides path absent" (or vice versa) is
/// unrepresentable, not just unreachable in practice (T-149, advisor-caught:
/// rust.md "Make Illegal States Unrepresentable").
#[derive(Debug, Clone)]
pub struct PersistPaths {
    /// `resolver_config.toml`'s path.
    pub config: PathBuf,
    /// `overrides.toml`'s path.
    pub overrides: PathBuf,
}

impl PersistPaths {
    /// The app-data directory the config files live in — `resolver_config.toml`'s
    /// parent. Used to derive the `keyring` entry for the `MaxMind` credentials
    /// (T-163, [`crate::key_store::maxmind_credentials_entry`]) and to locate a
    /// leftover pre-T-163 `geoip_maxmind.toml` for one-time migration. Derived
    /// rather than stored as a third field: all config artefacts live in the one
    /// `app_data_dir()` directory (the invariant this struct's own doc comment
    /// already relies on), so this avoids threading a new field through every
    /// `PersistPaths` construction site.
    #[must_use]
    pub fn app_data_dir(&self) -> PathBuf {
        // `config` is always `<app-data dir>/resolver_config.toml` — built that
        // way in `main.rs` and in every test `PersistPaths` — so `parent()` is
        // always `Some`. The fallback keeps the full path (not `"."`) so a
        // hypothetical parentless `config` still yields an install-unique
        // keyring entry rather than one shared across every install.
        self.config
            .parent()
            .map_or_else(|| self.config.clone(), std::path::Path::to_path_buf)
    }
}

/// Decode `wire_bytes`, run it through [`resolve_message`], and encode
/// whatever comes back — the `DoH` transport's wrapper (T-305: plain DNS on
/// port 53 shares [`resolve_message`], not this).
///
/// # Errors
///
/// Returns `Err` if `wire_bytes` is not a query header or doesn't decode as
/// a DNS message (HTTP 400, RFC 8484 §4.2.1), or if (practically
/// unreachable) the resolved response somehow fails to re-encode.
pub(crate) async fn resolve_doh_request<C: DohClient + Sync>(
    wire_bytes: &[u8],
    state: &AppState<C>,
    transport: Transport,
) -> Result<Vec<u8>, ProtoError> {
    match crate::wire::precheck_raw(wire_bytes) {
        crate::wire::RawPrecheck::Drop => return Err(ProtoError::from("not a DNS query")),
        crate::wire::RawPrecheck::Reply(bytes) => return Ok(bytes),
        crate::wire::RawPrecheck::Decode => {}
    }
    let query = decode_wire_message(wire_bytes)?;
    match resolve_message(&query, state, transport).await {
        // T-312: RFC 7830 §3 — a padded query gets a padded response.
        Some(response) => crate::wire::encode_padded(&query, &response),
        None => Err(ProtoError::from("a DNS response is not a query")),
    }
}

/// T-138 (Батч 4.5, SPEC.md §5.1.1): the personal-zone learning signal is
/// exactly "already-ALLOW-and-Quorum-passed" — `Quorum` (a fresh resolution)
/// and `Cache` (a cache hit of an earlier quorum verdict) are the only two
/// `DecisionSource`s that mean that; every other source (`Allowlist` bypassed
/// quorum, `Blocklist`/`RatingFilter`/`Geoip`/`BaselineFallback` are not a
/// clean quorum ALLOW) must never feed the learner. NXDOMAIN is an ALLOW too,
/// but not a visit (T-305 batch 3a: the OS search suffixes would flood the
/// zone with names that don't exist). Only the browser's `DoH` teaches it
/// (T-305 batch 3c): on port 53 every program's background lookups recur
/// daily and would pass the regularity rule without a visit.
fn is_personal_visit(
    transport: Transport,
    decision: Decision,
    decision_source: DecisionSource,
    message: &Message,
) -> bool {
    transport == Transport::Doh
        && decision == Decision::Allowed
        && message.metadata.response_code == hickory_proto::op::ResponseCode::NoError
        && matches!(
            decision_source,
            DecisionSource::Quorum | DecisionSource::Cache
        )
}

/// Run one decoded query through the pipeline, transport-independent (T-305).
/// `PipelineOutcome::ProxyToSingleUpstream` (T-25 — a non-A/AAAA query
/// `handle_query` does not filter: paused, no voters, or a type outside
/// T-299's list) is handled here, not left to the caller: this is the one place that actually
/// has an upstream `client` to proxy through.
///
/// Takes `&AppState<C>` rather than its seven fields as separate parameters
/// (T-147 added the seventh, `query_log`, tripping `clippy::too_many_arguments`)
/// — every one of those fields already lives in `state`, and this function
/// only ever runs against the shared per-service state `serve` already holds.
///
/// `None` = [`QueryPrecheck::Drop`]: the transport sends nothing back.
pub(crate) async fn resolve_message<C: DohClient + Sync>(
    query: &Message,
    state: &AppState<C>,
    transport: Transport,
) -> Option<Message> {
    // T-305 batch 4: a name under a `[local_forwarder]` suffix goes to the
    // LAN server — before consent (no third party sees it) and unlogged,
    // like the names answered locally.
    let forwarder = state.resolver_mode.local_forwarder();
    match crate::wire::precheck_query_with(query, Some(&forwarder)) {
        QueryPrecheck::Drop => return None,
        QueryPrecheck::Reply(response) => return Some(response),
        QueryPrecheck::Forward => return Some(forwarder.answer(query).await),
        QueryPrecheck::Resolve => {}
    }
    // Counted only once the request is a real DNS query - a malformed
    // request never enters resolution, so it's never "in flight" in the
    // sense the tray tooltip/admin dashboard means (T-149). RAII, not a
    // manual inc/dec pair - this function (and handle_query below it) has
    // several return points, and a forgotten decrement on a future one
    // would leak the counter upward forever (the same class of bug T-147's
    // own notes already flag for this exact function).
    let _in_flight = InFlightGuard::new(&state.in_flight);
    let started = Instant::now();
    // Snapshot-read once, not re-read per field below - a `Copy` value, and
    // the lock is never held across the `.await` this call makes (T-52,
    // same "no `.await` under the lock" precedent `query_log.rs` already
    // established for its own `RwLock`).
    let settings = *state.runtime.read();
    // T-286 — no consent, no third party: answered before any pipeline step,
    // since even the allowlist and the non-A/AAAA proxy go to the baseline.
    // Not logged — nothing was decided, and a domain looked up before consent
    // is better not kept at all.
    if !settings.domain_sharing_consent.is_given() {
        return Some(build_servfail_response(query));
    }
    // Same snapshot discipline as `settings` above, but `OverridesState`
    // isn't `Copy` (Vec-backed) - `Arc::clone` bumps a refcount under the
    // lock instead of either holding the lock across the `.await` below or
    // cloning the whole list on every query (T-149).
    let overrides_state = Arc::clone(&state.overrides.read());
    // Same snapshot discipline as `overrides_state` above (T-153) - a config
    // change swaps in a whole new `CacheState` (see its own doc comment for
    // why a live in-place update isn't possible), so this must be one
    // `Arc::clone` under the lock, not two separate field reads that could
    // straddle a swap and pair a stale `Cache` with a fresh `CacheConfig` or
    // vice versa.
    let cache_state = Arc::clone(&state.cache.read());
    // Same snapshot discipline as `cache_state` above (T-76) - two
    // independent `RwLock`s (`geoip`/`geoip_countries`, see their own doc
    // comments for why they're separate), each `Arc::clone`d once, never
    // held across the `.await` below.
    let geoip_state = Arc::clone(&state.geoip.read());
    let geoip_countries = Arc::clone(&state.geoip_countries.read());
    // Same snapshot discipline (T-72/T-73) — `Arc::clone` under the lock,
    // never held across the `.await`.
    let providers = Arc::clone(&state.providers.read());
    // T-154(b): one `Arc::clone` snapshot, same discipline as the others —
    // the reachability prober is the sole writer, this path only reads which
    // baseline URL is currently active.
    let baseline = Arc::clone(&state.baseline.read());
    // T-124: two independent `Arc::clone` snapshots (the zone `Arc` and the
    // lazy-hygiene removal overlay have different single writers — the
    // top-N refresher vs `record_zone_removal` — see their `AppState` doc
    // comments), never held across the `.await`.
    let rating_filter_config = state.rating_filter_config_snapshot();
    let rating_filter_zone = state.rating_filter_zone_snapshot();
    let rating_filter_removed = state.rating_filter_removed_snapshot();
    // T-138: the personal zone is a fully independent `Arc<ZoneLists>` (own
    // writer, own cadence — see `rating_filter`'s module doc) and
    // deliberately does NOT participate in `rating_filter_is_active` — an
    // `enabled` rating filter with an empty downloaded `lists` but a
    // non-empty personal zone must stay inert, not silently start blocking
    // almost the whole internet from personal-zone entries alone (SPEC.md
    // §5.3 п.8). It only ever *widens* an already-active bubble.
    let rating_filter_personal_zone = state.rating_filter_personal_zone_snapshot();
    // T-218 Фаза 7, Батч 7.4: same `Arc::clone` snapshot discipline as the
    // rating-filter fields above — one snapshot each of the bundle and its
    // config, never held across the `.await` below.
    let blocklist_bundles_state = state.blocklist_bundles_snapshot();
    let blocklist_bundles_config = state.blocklist_bundles_config_snapshot();
    // Фаза 5, T-115: same `Arc::clone` snapshot discipline, one per query,
    // never held across the `.await` below.
    let cctld_block = state.cctld_block_snapshot();
    let cache_context = CacheContext {
        cache: &cache_state.cache,
        config: &cache_state.config,
    };
    let geoip_filter = GeoipFilter {
        reader: geoip_state.reader.as_deref(),
        blocked_countries: &geoip_countries,
    };
    // `Some` only when the filter is enabled *and* has a non-empty bubble
    // (Fork B: an `enabled` filter with no lists loaded is inert, not a
    // block-everything mode — the startup warning names that case). The
    // predicate is `rating_filter_is_active`, the one function
    // `RatingFilterStatusView` also reports through, so the status badge can
    // never claim "active" while this passes `None`.
    let rating_filter_view = rating_filter_is_active(&rating_filter_config, &rating_filter_zone)
        .then_some(RatingFilterView {
            lists: &rating_filter_zone,
            personal: &rating_filter_personal_zone,
            removed: &rating_filter_removed,
        });
    // T-218 Фаза 7, Батч 7.4: `Some` only when `blocklist_bundles_is_active`
    // (the bundle's own `enabled && !is_empty()` authority, mirroring
    // `rating_filter_is_active` above) passes — same "one predicate, never
    // duplicated at the call site" discipline.
    let blocklist_bundles_view =
        blocklist_bundles_is_active(&blocklist_bundles_config, &blocklist_bundles_state)
            .then_some(&*blocklist_bundles_state);
    let upstream_context = UpstreamContext {
        timeout: &settings.timeout,
        baseline_url: baseline.current(),
        serve_baseline_fallback: settings.serve_baseline_when_filters_unreachable,
        reachability: state.reachability_snapshot(),
        filtering_paused: state.filtering_paused_snapshot(),
        rating_filter: rating_filter_view,
        blocklist_bundles: blocklist_bundles_view,
        cctld_block: &cctld_block,
    };
    let response = match handle_query(
        query,
        &state.client,
        &overrides_state.lists,
        &providers,
        &cache_context,
        &upstream_context,
        &geoip_filter,
    )
    .await
    {
        (PipelineOutcome::Response(message), meta) => {
            // T-147: the one place both the Response and proxy paths are
            // visible, and the natural point to bracket total latency - see
            // `pipeline::QueryLogMeta`'s own doc comment for why the push
            // isn't inside `handle_query` itself.
            if let Some(meta) = meta {
                // T-108 lazy hygiene: quorum blocked an exact in-zone
                // registrable — drop it from the local bubble so the next
                // lookup is a rating-filter BLOCK. Idempotent; not a log
                // field (see `pipeline::QueryLogMeta::zone_removal`).
                if let Some(registrable) = meta.zone_removal {
                    state.record_zone_removal(registrable);
                }
                // By reference, before `meta.domain` moves into `LogEntry`
                // below — no extra allocation on an already-tracked domain.
                if is_personal_visit(transport, meta.decision, meta.decision_source, &message) {
                    state.record_personal_visit(&meta.domain);
                }
                let latency_ms = started.elapsed().as_millis().try_into().unwrap_or(u64::MAX);
                state.query_log.push(LogEntry {
                    timestamp: SystemTime::now(),
                    domain: meta.domain,
                    qtype: meta.qtype,
                    decision: meta.decision,
                    decision_source: meta.decision_source,
                    voters: meta.voters,
                    geoip_country: meta.geoip_country,
                    resolved_ip_country: meta.resolved_ip_country,
                    latency_ms,
                    transport,
                });
                state.change_bus.bump(Topic::Log);
            }
            message
        }
        // Non-A/AAAA proxy path while filtering is paused, with no voters, or
        // for a type no name verdict covers (T-299 filters the rest inside
        // handle_query): not logged - no decision_source describes a proxy
        // pass-through (T-147).
        (PipelineOutcome::ProxyToSingleUpstream, _) => {
            proxy_to_single_upstream(&state.client, query, &settings.timeout, baseline.current())
                .await
        }
    };
    Some(response)
}

/// Everything one connection's worth of [`serve`] calls need — one instance
/// built at startup and shared (via `Arc`) across every accepted connection.
/// Generic over the same `C: DohClient` bound `pipeline::handle_query` uses,
/// so tests can substitute a mock client instead of a real
/// `upstream::ReqwestDohClient`.
pub struct AppState<C: DohClient + Sync> {
    client: C,
    overrides: RwLock<Arc<OverridesState>>,
    runtime: RwLock<RuntimeSettings>,
    /// The configured voter list (T-72/T-73) — swapped by `/admin/providers/*`
    /// and `apply_admin_reset`, read once per query as an `Arc::clone` under
    /// the lock (never held across `.await`), same shape as `cache`/`geoip`.
    providers: RwLock<Arc<Vec<ProviderEntry>>>,
    cache: RwLock<Arc<CacheState>>,
    /// T-75 — swapped by `geoip_updater::run_geoip_updater` after each
    /// successful database refresh, read by `pipeline::handle_query`'s
    /// `GeoIP` filtering step (T-76). `RwLock<Arc<_>>`, same
    /// snapshot-read-under-a-clone shape as `cache`/`overrides` — a query
    /// must never hold this lock across an `.await`. Deliberately doesn't
    /// carry the blocked-country list too — see [`GeoipInit`]'s own doc
    /// comment for why that's a separate field ([`AppState::geoip_countries`]).
    geoip: RwLock<Arc<GeoipState>>,
    /// T-76 — the `GeoIP` blocked-country list (SPEC.md §3.5), swapped by
    /// config load / `/admin/reset` / `POST /admin/geoip/add`/`remove`
    /// (T-77) — never by `geoip_updater`, which only ever touches `geoip`
    /// above. Same `RwLock<Arc<_>>` snapshot-read shape as every other
    /// per-query state here.
    geoip_countries: RwLock<Arc<Vec<String>>>,
    /// Фаза 5, T-115 — the `[cctld_block]` blocked-code list (SPEC.md §5.2),
    /// swapped by config load / `/admin/reset` / `POST /admin/cctld-block`.
    /// `AppState::new` always constructs the empty `Default` — the real
    /// `resolver_config.toml` value is observed by an explicit
    /// `update_cctld_block` call in `orchestrate::run`, same deferred-init
    /// shape as `blocklist_bundles_config` (not passed in as a constructor
    /// parameter like `geoip_countries` is, to avoid touching `AppState::new`'s
    /// signature for a field with no other constructor-time dependency).
    /// Same `RwLock<Arc<_>>` snapshot-read shape as every other per-query
    /// state here — a query must never hold this lock across an `.await`.
    cctld_block: RwLock<Arc<Vec<String>>>,
    /// T-291 — the live query-log retention + persistence choice. Seeded
    /// from [`PersistTarget`] at construction; written only under
    /// `persist_lock` and then `query_log_disk` (`POST
    /// /admin/query-log-policy`, `/admin/reset`).
    query_log_policy: RwLock<QueryLogPolicy>,
    /// T-291 — the query log's encrypted disk copy. This mutex is the io
    /// lock: every flush, erase and clear runs under it, so a flush that
    /// read `persist: true` can never write after a clear or a switch-off.
    /// Lock order: `persist_lock` → `query_log_disk`, never the reverse.
    query_log_disk: Mutex<QueryLogDisk>,
    /// The disk copy's health as of its last operation — what the status
    /// view reads, so a 1 Hz status build never waits on a running flush.
    query_log_disk_health: RwLock<DiskHealth>,
    /// Wakes `log_persist::run_query_log_persister` (a policy change).
    query_log_flush_wake: Arc<Notify>,
    /// T-163 — which upstream `geoip_updater::run_geoip_updater` pulls from
    /// (DB-IP Lite or `MaxMind`). Swapped by `apply_admin_reset` and the
    /// `/admin/geoip/maxmind[/clear]` routes; the updater reads a fresh
    /// `Arc::clone` snapshot at the top of every cycle, so a credentials
    /// change takes effect with no `dnsqb-service` restart. Same
    /// `RwLock<Arc<_>>` shape as `geoip`; never held across `.await`.
    geoip_source: RwLock<Arc<GeoipSource>>,
    /// T-163 — wakes `run_geoip_updater` out of its inter-cycle sleep the
    /// moment `geoip_source` changes, so a new/cleared key triggers a fresh
    /// download within seconds instead of up to `GEOIP_CHECK_INTERVAL` later.
    /// `Notify::notify_one` before the updater parks on `notified()` is
    /// remembered (one permit), so a change *during* an in-flight refresh
    /// still wakes the next park; several rapid changes coalesce to one extra
    /// refresh.
    geoip_refresh_wake: Arc<Notify>,
    /// T-163 — whether the stored `MaxMind` credentials are still being
    /// accepted at the scheduled background refresh (the signal the save-time
    /// probe can't give). Written by `run_geoip_updater` after each refresh
    /// and reset by `update_geoip_source` when the source changes; surfaced on
    /// the `/admin/ui` `#geoip-maxmind` card via `MaxmindCredentialsView`.
    maxmind_health: RwLock<Arc<MaxmindHealth>>,
    /// T-154(b) — which baseline (non-filtering) resolver URL to use, plus
    /// its failover/recovery state. Read once per query as an `Arc::clone`
    /// snapshot (`pipeline::UpstreamContext::baseline_url`), never held
    /// across `.await`; the *writer* is the reachability prober task
    /// (`run_reachability_prober`), which health-checks the active URL each
    /// cycle and swaps this `Arc`. Same `RwLock<Arc<_>>` shape as every
    /// other per-query state here.
    baseline: RwLock<Arc<BaselineSelector>>,
    /// T-152 — whether the machine has any internet connectivity, published
    /// by `run_reachability_prober` and read once per query
    /// (`pipeline::handle_query`'s offline fast path). A plain
    /// `RwLock<NetworkReachability>` — the value is a `Copy` 1-byte enum, so
    /// the `Arc<_>` wrapper the bigger per-query state uses would be pure
    /// overhead. Never held across `.await`.
    reachability: RwLock<NetworkReachability>,
    /// T-193 — whether the user paused filtering from the tray ("Призупинити
    /// фільтрацію", `lifecycle::stop.flag`). Published by
    /// `pause_watch::run_pause_watcher`, read once per query
    /// (`pipeline::handle_query`'s pause fast path — every A/AAAA query goes
    /// through the unfiltered baseline while it is `true`, `dnsqb-service`
    /// stays up). Plain `RwLock<bool>` for the same reason as `reachability`.
    /// Never held across `.await`.
    filtering_paused: RwLock<bool>,
    /// T-211 — the last observed trust state of the local `cert.pem` in
    /// `CurrentUser\Root`, refreshed on a slow background poll
    /// (`cert_watch::run_cert_trust_watch`) so `GET /admin/cert-status` and
    /// `admin::compute_hero_state` (T-204) read a cached value instead of
    /// spawning two `certutil` processes per call. `None` = never checked
    /// (fresh start; an in-memory `AppState` with no `cert.pem` path) —
    /// distinct from `Some(Unknown)` ("checked, `certutil` could not
    /// answer"), the same "unknown ≠ not-yet-known" contract the tray's
    /// `status::TrustState::is_confirmed` keeps (T-188). Plain
    /// `RwLock<Option<_>>` — a `Copy` enum, like `reachability` /
    /// `filtering_paused`. Never held across `.await`.
    cert_trust: RwLock<Option<CertTrustView>>,
    /// T-230 — the background tasks started so far (`GET /admin/jobs`);
    /// filled by `orchestrate::spawn_job`, read-only after startup.
    pub(crate) jobs: crate::jobs::JobRegistry,
    /// T-318 — the live `[jobs]` intervals. A `watch` so a sleeping loop
    /// (`jobs::sleep_until_due`) notices a change; read with `borrow()`,
    /// never held across `.await`. Written under `persist_lock`.
    job_intervals: watch::Sender<crate::jobs::JobIntervals>,
    /// T-124/T-126 — the `[rating_filter]` table as last loaded (SPEC.md
    /// §5.3). Swapped only by `apply_admin_reset` after a config reload;
    /// `run_topn_updater` reads a fresh snapshot each cycle. Same
    /// `RwLock<Arc<_>>` shape as every other per-query state; never held
    /// across `.await`.
    rating_filter_config: RwLock<Arc<RatingFilterConfig>>,
    /// T-124 — the availability-zone bubble (SPEC.md §5.3 step 5). Swapped
    /// **only** by `topn_updater::run_topn_updater` after a successful list
    /// refresh; read once per query by `pipeline::handle_query`. Kept
    /// separate from `rating_filter_removed` below because the two have
    /// different single writers — the same `geoip` / `geoip_countries`
    /// split, for the same reason (a list refresh must not wipe the
    /// lazy-hygiene removals).
    rating_filter_zone: RwLock<Arc<ZoneLists>>,
    /// T-108 — the lazy-hygiene overlay: registrable domains dropped from
    /// the bubble because quorum blocked them at browse time (DECISIONS.md
    /// 2026-09-09). **Only** writer is `record_zone_removal` (from
    /// `resolve_doh_request` after a fresh quorum block of an in-zone
    /// registrable); read once per query alongside `rating_filter_zone`.
    /// In-memory only this phase — rebuilt lazily after a restart; a durable
    /// store is Батч 4.5's job. Never held across `.await`.
    rating_filter_removed: RwLock<Arc<HashSet<String>>>,
    /// T-124 — wakes `run_topn_updater` out of its inter-cycle sleep when
    /// `apply_admin_reset` reloads a hand-edited `[rating_filter]` table, so
    /// new lists download within seconds rather than up to
    /// `TOPN_CHECK_INTERVAL` later. Same one-permit `Notify` semantics as
    /// `geoip_refresh_wake`.
    rating_filter_refresh_wake: Arc<Notify>,
    /// T-138 (Батч 4.5) — live `[personal_zone]` config snapshot, mirrors
    /// `rating_filter_config`. Written only through `update_personal_zone_config`,
    /// called from two places: `apply_admin_reset` (a hand-edited reload — no
    /// dedicated admin route this batch, same as `rating_filter` before
    /// T-127) and, since T-221, `restore_personal_zone` (startup — see that
    /// function's own doc for why the field otherwise never left its
    /// `AppState::new` default).
    personal_zone_config: RwLock<Arc<PersonalZoneConfig>>,
    /// T-138 — the raw per-domain daily-count aggregate: the hot path writes
    /// to it on every already-ALLOW-and-Quorum-passed query
    /// (`record_personal_visit`), and the personal-zone task reads/rotates
    /// it once a cycle. A `parking_lot::RwLock` around the struct itself
    /// (not `Arc`-swapped) — many small in-place mutations, the shape
    /// `query_log`'s own ring buffer already uses, not the "whole-value
    /// swap" shape `rating_filter_zone` uses.
    personal_zone_stats: RwLock<PersonalZoneStats>,
    /// T-138 — the *derived* personal zone (one `ZoneSourceKind::Personal`
    /// source), republished by the personal-zone task from
    /// `personal_zone_stats`. An independent `Arc<ZoneLists>` from
    /// `rating_filter_zone` — different writers on different cadences (see
    /// `rating_filter`'s own module doc) — matched by
    /// `pipeline::rating_filter_step` as a second, separate `zone_match` call.
    rating_filter_personal_zone: RwLock<Arc<ZoneLists>>,
    /// T-138 — wakes the personal-zone task out of its inter-cycle sleep
    /// when `apply_admin_reset` reloads a hand-edited `[personal_zone]`
    /// table. Same one-permit `Notify` semantics as `rating_filter_refresh_wake`.
    personal_zone_refresh_wake: Arc<Notify>,
    /// T-227 — the machine's own system region, as supplied at construction
    /// via [`GeoipInit::system_region`] (the OS read itself lives in
    /// `orchestrate::build_geoip_init`, not here — see that field's own doc).
    /// The OS region doesn't change while the process runs, so this is a
    /// plain `Option<String>`, not a `RwLock`-wrapped or per-request read
    /// like the state above. Feeds only `rating_filter_status_view`'s
    /// `suggested_list` hint — never written into `rating_filter_config`.
    system_region: Option<String>,
    /// T-218 Фаза 7, Батч 7.2 — the public blocklist-bundle set (SPEC.md §5
    /// step 2 extension). Same `RwLock<Arc<_>>` whole-value-swap shape as
    /// `rating_filter_zone`. **Batch 7.3**: `run_blocklist_updater` is now
    /// spawned (`orchestrate::spawn_public_http_tasks`) and swaps this on
    /// every successful cycle — but starts empty (`AppState::new`'s
    /// `Default`) until that task's first cycle completes; no disk-warm-start
    /// this batch (advisor review, Батч 7.3 — `load_blocklist_bundles_from_disk`
    /// stays uncalled, see its own doc). Not yet read by the pipeline —
    /// pipeline wiring is 7.4+.
    blocklist_bundles: RwLock<Arc<BlocklistBundleState>>,
    /// T-218 Фаза 7, Батч 7.3 — the live `[blocklist_bundles]` config
    /// snapshot. Same shape/role as `rating_filter_config`: set once at
    /// startup (`orchestrate::run`), reloaded by `apply_admin_reset`,
    /// re-read fresh every `run_blocklist_updater` cycle. Persisted from
    /// here by [`AppState::live_resolver_config`] (ARCH-09), never from
    /// `state.persist` — this field was never added to `PersistTarget`.
    blocklist_bundles_config: RwLock<Arc<BlocklistBundlesConfig>>,
    /// T-218 Фаза 7, Батч 7.3 — wakes `run_blocklist_updater` out of its
    /// inter-cycle sleep when `apply_admin_reset` reloads a hand-edited
    /// `[blocklist_bundles]` table. Same one-permit `Notify` semantics as
    /// `rating_filter_refresh_wake`.
    blocklist_bundles_refresh_wake: Arc<Notify>,
    query_log: QueryLog,
    persist: PersistTarget,
    /// How many requests are currently between "decoded" and "answered"
    /// (T-149) — a live counter surfaced in [`AdminStats::in_flight`],
    /// maintained by [`InFlightGuard`], never read/written directly outside
    /// [`resolve_doh_request`]/[`admin_status`]/[`apply_admin_config`]/
    /// [`apply_admin_reset`].
    in_flight: AtomicU64,
    /// T-169 — the connection-admission backstop (SPEC.md §1.1). Built once
    /// in [`AppState::new`] from `persist.limits.max_concurrent_connections`.
    /// `main.rs`'s accept loop calls [`ConnectionGate::try_admit`] before
    /// spawning each connection task ([`AppState::connection_gate`]);
    /// `live_stats` reads [`ConnectionGate::rejected_count`] for
    /// [`AdminStats::rejected_connections`]. A plain field — the `Arc` it
    /// needs is internal to the gate (around its `Semaphore`), not a second
    /// wrapper here.
    gate: ConnectionGate,
    /// T-305 batch 3a — see [`RuntimeInit::resolver_mode`].
    resolver_mode: ResolverMode,
    /// T-305 batch 3b — the plain-DNS listener. Lock order: `persist_lock`
    /// → this; never held across an `.await` (bind and spawn are sync).
    plain_dns: parking_lot::Mutex<PlainDnsRuntime>,
    /// T-305 batch 3b — how the listener resolves a query; set once by
    /// [`AppState::install_plain_dns_resolver`] after the state is in its
    /// `Arc`. Unset (tests that don't need it): enabling fails as `OTHER`.
    plain_dns_resolve: std::sync::OnceLock<crate::plain_dns::Resolve>,
    /// T-305 batch 5b — set once by a supervised start, before any request.
    server_edition: std::sync::atomic::AtomicBool,
    /// T-314 — held for a whole `POST /admin/selftest` run (one at a time);
    /// holds when the last run that sent the live query out started.
    selftest: tokio::sync::Mutex<Option<tokio::time::Instant>>,
    /// T-314 — the running `/admin/selftest`'s random marker; its own `DoH`
    /// queries carry it ([`doh_transport`]).
    selftest_marker: parking_lot::Mutex<Option<String>>,
    plain_dns_counters: Arc<crate::plain_dns::Counters>,
    /// T-305 batch 6 — the server's certificate fingerprint, set once at a
    /// supervised start ([`AdminStatusResponse::cert_sha256`]).
    cert_sha256: std::sync::OnceLock<String>,
    /// T-305 batch 6 — whether the LAN listeners run (set once, at start).
    /// Bootstrap mode follows `[plain_dns] enabled || this`.
    lan_active: std::sync::atomic::AtomicBool,
    /// T-305 batch 6 — the LAN listeners, set once by a supervised start.
    #[cfg(feature = "server")]
    lan: std::sync::OnceLock<LanListening>,
    /// T-277 — per-topic change versions behind `GET /admin/events`. Bumped
    /// centrally in [`serve`] after every accepted write route
    /// ([`route_topics`]) and by the setters of state that changes without a
    /// route (updater swaps, `MaxMind` health, the personal zone). Setters
    /// that run on a timer whether or not anything changed (reachability,
    /// pause flag, cert trust, baseline) never bump: their data reaches the
    /// page through the sampled `Status` topic.
    change_bus: ChangeBus,
    /// T-277 — the latest sampled `AdminStatusResponse` JSON, written only by
    /// `events::run_status_sampler`; each open `/admin/events` stream holds a
    /// receiver (so `receiver_count() == 0` parks the sampler). Empty until
    /// the first sample.
    status_feed: watch::Sender<Arc<str>>,
    /// T-277 — wakes the parked status sampler when a stream opens.
    status_subscriber_arrived: Notify,
    /// T-277 — one permit per open `/admin/events` stream,
    /// `events::MAX_EVENT_SUBSCRIBERS` in total.
    event_slots: Arc<Semaphore>,
    /// The shutdown signal `POST /admin/shutdown` sends (T-149) — `false`
    /// until that route fires `send(true)`. `main.rs`'s accept loop holds
    /// the one long-lived [`watch::Receiver`] it `tokio::select!`s against
    /// ([`AppState::shutdown_handle`]); a plain `tokio::sync::Notify` was
    /// considered and rejected (see the T-149 plan) because its stored-
    /// permit/fresh-future semantics on every `select!` iteration are exactly
    /// the kind of claim this project verifies empirically before relying on
    /// — `watch` has no equivalent ambiguity, so no probe was needed.
    shutdown_tx: watch::Sender<bool>,
    /// Orders `POST /admin/config`'s, `POST /admin/cache-config/apply`'s
    /// (T-153), and `POST /admin/geoip/add`/`remove`'s (T-77) live-write +
    /// disk-persist sequences across concurrent requests (T-58) —
    /// `ResolverConfig::save` is a plain `fs::write`, not atomic, and happens
    /// *after* `runtime`'s (or `cache`'s, or `geoip_countries`'s) write lock
    /// is released (deliberately: holding any of them across a blocking disk
    /// write would stall every in-flight query's own read of that field
    /// too). **Shared by all three routes, not independent locks, because
    /// all three write into the *same* physical file**
    /// (`resolver_config.toml` carries `providers`/`timeout_mode`,
    /// `[cache]` (T-153), and `[geoip]` (T-77)) — separate locks guarding
    /// writes into one file would reproduce the exact disk-vs-live
    /// divergence this lock exists to prevent, just between three routes
    /// instead of two. Each handler's `save()` call snapshots **all three**
    /// fields (not just the one it's changing) while still holding this
    /// lock, so the file it writes always reflects the other fields'
    /// current live values too, never stale/default ones. Without this, two
    /// near-simultaneous admin POSTs (e.g. two quick clicks in the web UI)
    /// can persist to disk in the opposite order from the order their
    /// in-memory writes landed, leaving the on-disk file not matching the
    /// live settings. **Invariant: `persist_lock` is always acquired before
    /// `runtime`/`cache`/`geoip_countries`, never after.**
    /// **`apply_admin_reset` also takes this lock (T-153) across its whole
    /// load-then-commit sequence** — reset writes `runtime`, `cache`, *and*
    /// `geoip_countries` in memory after reading the same file this lock
    /// guards, so without it a concurrent admin POST could commit its own
    /// disk write between reset's read and reset's memory-write, leaving
    /// memory holding stale values while disk holds the new ones until
    /// restart (the same class of bug `overrides_persist_lock` below already
    /// exists to prevent for `overrides.toml`, now true here too because
    /// reset writes multiple in-memory fields sharing one on-disk file). No
    /// deadlock
    /// risk from `apply_admin_reset` holding both `persist_lock` and
    /// `overrides_persist_lock` at once: it is the only function that ever
    /// holds both, always acquired in the same order, and no other function
    /// holds either concurrently with the other.
    persist_lock: Mutex<()>,
    /// Same purpose as `persist_lock`, for `POST /admin/overrides/add`/
    /// `remove` (T-47) — a **separate** lock, not a shared one:
    /// `overrides.toml`/`resolver_config.toml` are independent resources
    /// with independent files, and sharing one lock would make an override
    /// edit block behind an unrelated config toggle (or vice versa) for no
    /// reason. Same invariant: always acquired before `overrides`'s own
    /// `RwLock`, never after. **Unlike `persist_lock`, `apply_admin_reset`
    /// *does* take this one** (advisor-caught before commit) — reset's new
    /// `OverrideLists` comes from disk, not from a read of `state.overrides`,
    /// but its write to that field still races a concurrent add/remove's own
    /// read-modify-write unless both go through the same lock; `persist_lock`
    /// has no equivalent concern because reset never writes
    /// `resolver_config.toml` back to disk, only `state.runtime` in memory.
    overrides_persist_lock: Mutex<()>,
    /// Orders the *read-decide-write* of `geoip_source` + `maxmind_health`
    /// across its three writers — `apply_admin_reset` and the two
    /// `/admin/geoip/maxmind[/clear]` routes (T-163). Each reads the stored
    /// credentials, decides the new `GeoipSource`, then calls
    /// `update_geoip_source`; without this lock two near-simultaneous edits
    /// (a `/reset` racing a `/maxmind` POST — "two quick clicks") can commit
    /// in the opposite order from their reads, leaving the credential store
    /// holding a key while the live source is DB-IP Lite until the next
    /// reset/restart — the same live-vs-stored divergence class
    /// `persist_lock` / `overrides_persist_lock` guard for their own files
    /// (T-57 / T-139 / T-149 / T-47 / T-77). A **separate** lock, not
    /// `persist_lock`: the credentials aren't in `resolver_config.toml`, and
    /// sharing would make a key edit block behind an unrelated config save.
    /// Acquired **outermost** — before `persist_lock` in `apply_admin_reset`
    /// (which is the only function that holds it alongside the other two);
    /// the maxmind routes hold only this one. Never held across an `.await`
    /// (the routes drop it before the credential probe).
    geoip_source_lock: Mutex<()>,
}

impl<C: DohClient + Sync> AppState<C> {
    /// Builds the shared per-service state `serve` reads from on every
    /// request. `runtime`'s two fields (T-52) are the admin channel's
    /// live-mutable settings — passed as plain values here and wrapped in
    /// the internal lock by this constructor, so existing call sites barely
    /// change shape even though the storage underneath now supports live
    /// updates. `overrides` is likewise wrapped (`RwLock<Arc<_>>`, T-149) so
    /// `/admin/reset` can swap the whole list atomically without forcing
    /// every per-query read to clone it — taken as one [`OverridesState`]
    /// (T-47), not two separate parameters, so that swap stays atomic across
    /// both fields (not just the parsed list) and this constructor stays
    /// under `clippy::too_many_arguments`. `cache` is taken as one
    /// [`CacheState`] (T-153) for the same reason — a cache-config change
    /// can only ever be applied by rebuilding the whole `Cache` instance
    /// alongside its config, never one field alone (see [`CacheState`]'s own
    /// doc comment).
    #[must_use]
    pub fn new(
        client: C,
        overrides: OverridesState,
        runtime: RuntimeInit,
        cache: CacheState,
        geoip: GeoipInit,
        query_log: QueryLog,
        persist: PersistTarget,
    ) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        // T-163: a MaxMind source starts `Pending` (no background refresh has
        // run yet); DB-IP Lite/user-country are `NotApplicable`.
        let initial_health = match &geoip.source {
            GeoipSource::Maxmind(_) => MaxmindHealth::Pending,
            GeoipSource::DbIpLite | GeoipSource::UserCountry => MaxmindHealth::NotApplicable,
        };
        Self {
            client,
            overrides: RwLock::new(Arc::new(overrides)),
            runtime: RwLock::new(RuntimeSettings {
                timeout: runtime.timeout,
                serve_baseline_when_filters_unreachable: runtime
                    .serve_baseline_when_filters_unreachable,
                domain_sharing_consent: runtime.domain_sharing_consent,
                consent_withdrawal_unsaved: false,
            }),
            providers: RwLock::new(Arc::new(runtime.providers)),
            resolver_mode: runtime.resolver_mode,
            plain_dns: parking_lot::Mutex::new(PlainDnsRuntime {
                enabled: false,
                port: runtime.plain_dns_port,
                listener: PlainDnsListener::Off,
            }),
            plain_dns_resolve: std::sync::OnceLock::new(),
            server_edition: std::sync::atomic::AtomicBool::new(false),
            selftest: tokio::sync::Mutex::new(None),
            selftest_marker: parking_lot::Mutex::new(None),
            plain_dns_counters: Arc::default(),
            cert_sha256: std::sync::OnceLock::new(),
            lan_active: std::sync::atomic::AtomicBool::new(runtime.lan_active),
            #[cfg(feature = "server")]
            lan: std::sync::OnceLock::new(),
            cache: RwLock::new(Arc::new(cache)),
            geoip: RwLock::new(Arc::new(geoip.database)),
            geoip_countries: RwLock::new(Arc::new(geoip.blocked_countries)),
            cctld_block: RwLock::new(Arc::new(Vec::new())),
            query_log_policy: RwLock::new(QueryLogPolicy {
                retention: persist.query_log_retention,
                persist: persist.persist_query_log,
            }),
            query_log_disk: Mutex::new(QueryLogDisk::detached(
                persist.paths.as_ref().map(PersistPaths::app_data_dir),
            )),
            query_log_disk_health: RwLock::new(DiskHealth::default()),
            query_log_flush_wake: Arc::new(Notify::new()),
            geoip_source: RwLock::new(Arc::new(geoip.source)),
            geoip_refresh_wake: Arc::new(Notify::new()),
            rating_filter_config: RwLock::new(Arc::new(geoip.rating_filter_config)),
            rating_filter_zone: RwLock::new(Arc::new(geoip.rating_filter_zone)),
            rating_filter_removed: RwLock::new(Arc::new(HashSet::new())),
            rating_filter_refresh_wake: Arc::new(Notify::new()),
            // T-138: real values come in via `restore_personal_zone`, called
            // once at startup before the listener accepts traffic (the same
            // "construct empty, restore separately" shape `restore_cache`
            // already uses) — a fresh, empty store is a safe placeholder in
            // the meantime. (T-221: before 2026-09-13, `restore_personal_zone`
            // didn't yet take a `config` argument, so this default was, in
            // practice, the only value this field ever held at runtime unless
            // `apply_admin_reset` happened to run later — see that function's
            // own doc comment for the fix.)
            personal_zone_config: RwLock::new(Arc::new(PersonalZoneConfig::default())),
            personal_zone_stats: RwLock::new(PersonalZoneStats::new(
                1,
                DayIndex::from_system_time(SystemTime::now()),
            )),
            rating_filter_personal_zone: RwLock::new(Arc::new(ZoneLists::default())),
            personal_zone_refresh_wake: Arc::new(Notify::new()),
            blocklist_bundles: RwLock::new(Arc::new(BlocklistBundleState::default())),
            blocklist_bundles_config: RwLock::new(Arc::new(BlocklistBundlesConfig::default())),
            blocklist_bundles_refresh_wake: Arc::new(Notify::new()),
            system_region: geoip.system_region,
            maxmind_health: RwLock::new(Arc::new(initial_health)),
            baseline: RwLock::new(Arc::new(BaselineSelector::new())),
            reachability: RwLock::new(NetworkReachability::default()),
            filtering_paused: RwLock::new(false),
            cert_trust: RwLock::new(None),
            jobs: crate::jobs::JobRegistry::default(),
            job_intervals: watch::Sender::new(crate::jobs::JobIntervals::default()),
            query_log,
            // Read the `Copy` cap out of `persist` before it moves on the next line.
            gate: ConnectionGate::new(persist.limits.max_concurrent_connections),
            change_bus: ChangeBus::default(),
            status_feed: watch::Sender::new(Arc::from("")),
            status_subscriber_arrived: Notify::new(),
            event_slots: Arc::new(Semaphore::new(crate::events::MAX_EVENT_SUBSCRIBERS)),
            persist,
            in_flight: AtomicU64::new(0),
            shutdown_tx,
            persist_lock: Mutex::new(()),
            overrides_persist_lock: Mutex::new(()),
            geoip_source_lock: Mutex::new(()),
        }
    }

    /// Swaps in a newly-downloaded `GeoIP` database (T-75) — called only by
    /// `geoip_updater::run_geoip_updater` after the new database has
    /// already been validated and durably written to disk. Never called
    /// with `reader: None` to represent a failed refresh: a failed refresh
    /// simply doesn't call this at all, leaving the last-known-good
    /// database (if any) in place (see `geoip_updater`'s own module doc
    /// comment for the reasoning). Never touches `geoip_countries` — see
    /// that field's own doc comment.
    /// Whether a `GeoIP` database is loaded in memory (ARCH-10: the updater
    /// only skips a refresh when the file on disk actually loaded).
    pub(crate) fn geoip_loaded(&self) -> bool {
        self.geoip.read().reader.is_some()
    }

    pub(crate) fn update_geoip(&self, new: GeoipState) {
        *self.geoip.write() = Arc::new(new);
        self.change_bus.bump(Topic::Geoip);
    }

    /// Swaps in a new `GeoIP` blocked-country list — called by
    /// `apply_admin_reset` after a successful `resolver_config.toml` reload
    /// (T-76), and by `apply_geoip_change` after a live add/remove (T-77) —
    /// the single writer of `geoip_countries` both call sites share, rather
    /// than either writing the `RwLock` directly. Never touches `geoip`
    /// (the loaded database) — see that field's own doc comment.
    pub(crate) fn update_geoip_countries(&self, blocked_countries: Vec<String>) {
        *self.geoip_countries.write() = Arc::new(blocked_countries);
        self.change_bus.bump(Topic::Geoip);
    }

    /// One `Arc::clone` snapshot of the live `[cctld_block]` blocked-code
    /// list (Фаза 5, T-115) — read once per query by
    /// `pipeline::UpstreamContext::cctld_block`, never held across `.await`.
    /// The live query-log policy (T-291).
    #[must_use]
    pub fn query_log_policy(&self) -> QueryLogPolicy {
        *self.query_log_policy.read()
    }

    #[cfg(all(test, feature = "server"))]
    pub(crate) fn query_log_for_test(&self) -> &QueryLog {
        &self.query_log
    }

    /// Applies `policy` live (T-291): the log takes the new window at once
    /// (a shorter one trims it). Switching persistence off erases the disk
    /// copy; switching it on fetches the key now (a failure shows in this
    /// very response) and wakes the persister for the first write. Callers
    /// hold `persist_lock`; the io lock is taken here, after it.
    ///
    /// # Errors
    ///
    /// The erase failure when switching persistence off (also recorded in
    /// the disk health the status shows).
    fn set_query_log_policy(&self, policy: QueryLogPolicy) -> std::io::Result<()> {
        let mut disk = self.query_log_disk.lock();
        let was = *self.query_log_policy.read();
        self.query_log
            .set_retention(policy.retention, SystemTime::now());
        *self.query_log_policy.write() = policy;
        // Off → erase: on a switch-off, and also while off when an earlier
        // run's history is still on disk (the card's "erase" for LEFTOVER).
        let outcome = if !policy.persist && (was.persist || disk.health().leftover) {
            disk.erase()
        } else {
            if policy.persist {
                disk.prepare();
            }
            Ok(())
        };
        *self.query_log_disk_health.write() = disk.health();
        drop(disk);
        if policy.persist {
            self.query_log_flush_wake.notify_one();
        }
        outcome
    }

    /// Installs the disk state [`crate::log_persist::load_persisted_query_log`]
    /// built at startup (T-291).
    pub fn install_query_log_disk(&self, disk: QueryLogDisk) {
        *self.query_log_disk_health.write() = disk.health();
        *self.query_log_disk.lock() = disk;
    }

    /// One persister flush (T-291) — blocking file I/O under the io lock;
    /// `log_persist::run_query_log_persister` runs it on a blocking thread.
    pub fn flush_query_log(&self) {
        let mut disk = self.query_log_disk.lock();
        let policy = *self.query_log_policy.read();
        disk.flush(&self.query_log, policy, SystemTime::now());
        *self.query_log_disk_health.write() = disk.health();
    }

    /// The persister's wake handle (T-291).
    #[must_use]
    pub fn query_log_flush_wake(&self) -> Arc<Notify> {
        Arc::clone(&self.query_log_flush_wake)
    }

    /// Empties the log **and** erases its disk copy in one io-locked step
    /// (T-291) — `/admin/log/clear` and `/admin/reset`. Without the erase a
    /// cleared log would come back at the next start.
    ///
    /// # Errors
    ///
    /// The erase failure; memory is cleared regardless.
    fn clear_query_log(&self) -> std::io::Result<()> {
        let mut disk = self.query_log_disk.lock();
        self.query_log.clear();
        let outcome = disk.erase();
        *self.query_log_disk_health.write() = disk.health();
        outcome
    }

    /// The `/admin/ui` log card's disk indicator (T-291).
    fn query_log_disk_view(&self) -> QueryLogDiskView {
        let health = *self.query_log_disk_health.read();
        let persist = self.query_log_policy.read().persist;
        if health.failed {
            QueryLogDiskView::Failed
        } else if persist {
            QueryLogDiskView::Active
        } else if health.leftover {
            QueryLogDiskView::Leftover
        } else {
            QueryLogDiskView::Off
        }
    }

    pub(crate) fn cctld_block_snapshot(&self) -> Arc<Vec<String>> {
        Arc::clone(&self.cctld_block.read())
    }

    /// T-318: the live background-task intervals.
    pub(crate) fn job_intervals_snapshot(&self) -> crate::jobs::JobIntervals {
        *self.job_intervals.borrow()
    }

    /// T-318: a receiver for `jobs::sleep_until_due`.
    pub(crate) fn job_intervals_watch(&self) -> watch::Receiver<crate::jobs::JobIntervals> {
        self.job_intervals.subscribe()
    }

    /// T-318: swaps the intervals; wakes the sleeping loops and the page only
    /// when something actually changed.
    pub(crate) fn update_job_intervals(&self, intervals: crate::jobs::JobIntervals) {
        let changed = self.job_intervals.send_if_modified(|current| {
            let differs = *current != intervals;
            *current = intervals;
            differs
        });
        if changed {
            self.change_bus.bump(Topic::Jobs);
        }
    }

    /// `GET /admin/jobs` body (T-230, T-318).
    pub(crate) fn jobs_response(&self, persisted: Option<bool>) -> crate::jobs::JobsResponse {
        crate::jobs::JobsResponse {
            jobs: self.jobs.views(&self.job_intervals_snapshot()),
            persisted,
            other_processes: crate::jobs::OtherProcessesView::of(&self.jobs),
        }
    }

    /// Swaps in a new `[cctld_block]` blocked-code list — called by
    /// `orchestrate::run` (initial load), `apply_admin_reset` (after a
    /// successful `resolver_config.toml` reload), and `apply_cctld_block_change`
    /// (after a live `POST /admin/cctld-block`) — the single writer this
    /// field's three call sites share, rather than any of them writing the
    /// `RwLock` directly.
    pub(crate) fn update_cctld_block(&self, blocked_codes: Vec<String>) {
        *self.cctld_block.write() = Arc::new(blocked_codes);
        self.change_bus.bump(Topic::Cctld);
    }

    /// A snapshot of the current `GeoIP` database source (T-163) —
    /// `run_geoip_updater` calls this at the top of every cycle so a
    /// runtime credentials change is picked up without a restart.
    pub(crate) fn geoip_source_snapshot(&self) -> Arc<GeoipSource> {
        Arc::clone(&self.geoip_source.read())
    }

    /// Swaps in a new `GeoIP` database source (T-163) — the single writer
    /// `apply_admin_reset` and the `/admin/geoip/maxmind[/clear]` routes
    /// share. Callers pair this with [`Self::wake_geoip_refresh`] so the
    /// background updater acts on the change immediately. Also resets the
    /// `MaxMind` health signal: a fresh `Maxmind` source is `Pending` (the
    /// woken refresh's outcome resolves it), a `DbIpLite`/`UserCountry`
    /// source is `NotApplicable`.
    pub(crate) fn update_geoip_source(&self, source: GeoipSource) {
        let health = match &source {
            GeoipSource::Maxmind(_) => MaxmindHealth::Pending,
            GeoipSource::DbIpLite | GeoipSource::UserCountry => MaxmindHealth::NotApplicable,
        };
        *self.geoip_source.write() = Arc::new(source);
        self.change_bus.bump(Topic::Maxmind);
        self.update_maxmind_health(health);
    }

    /// A snapshot of the current `MaxMind` credential-health signal (T-163) —
    /// read by `maxmind_view` for the `/admin/ui` card.
    pub(crate) fn maxmind_health_snapshot(&self) -> MaxmindHealth {
        **self.maxmind_health.read()
    }

    /// Sets the `MaxMind` health signal (T-163) — written by
    /// `run_geoip_updater` after each refresh and by [`Self::update_geoip_source`]
    /// on a source change.
    pub(crate) fn update_maxmind_health(&self, health: MaxmindHealth) {
        // Written after every scheduled refresh; only a real change is news
        // to the `/admin/ui` card (T-277).
        let previous = std::mem::replace(&mut *self.maxmind_health.write(), Arc::new(health));
        if *previous != health {
            self.change_bus.bump(Topic::Maxmind);
        }
    }

    /// Publishes the latest network-reachability verdict (T-152) — the sole
    /// writer is `run_reachability_prober`.
    pub(crate) fn update_reachability(&self, reachability: NetworkReachability) {
        *self.reachability.write() = reachability;
    }

    /// The current network-reachability verdict (T-152) — read once per
    /// query by `resolve_doh_request`, never held across `.await`.
    pub(crate) fn reachability_snapshot(&self) -> NetworkReachability {
        *self.reachability.read()
    }

    /// Publishes the tray's pause state (T-193) — the sole writer is
    /// `pause_watch::run_pause_watcher`.
    pub(crate) fn update_filtering_paused(&self, paused: bool) {
        *self.filtering_paused.write() = paused;
    }

    /// Whether the user has paused filtering from the tray (T-193) — read
    /// once per query by `resolve_doh_request` and once per `/admin/status`,
    /// never held across `.await`.
    pub(crate) fn filtering_paused_snapshot(&self) -> bool {
        *self.filtering_paused.read()
    }

    /// Publishes a fresh cert-trust reading (T-211). The sole background
    /// writer is `cert_watch::run_cert_trust_watch`; `/admin/install-cert`
    /// also pokes it synchronously with the outcome it just produced, so the
    /// `/admin/ui` hero doesn't lag a poll cycle behind an action taken on
    /// this channel.
    pub(crate) fn update_cert_trust(&self, trust: CertTrustView) {
        *self.cert_trust.write() = Some(trust);
    }

    /// The last cert-trust reading, or `None` if the background poll hasn't
    /// completed one yet (T-211). `admin::compute_hero_state` treats `None`
    /// as "surface no cert warning"; `GET /admin/cert-status` collapses it to
    /// [`CertTrustView::Unknown`] on the wire — a caller can't act on "not
    /// yet checked" any differently from "checked, inconclusive".
    pub(crate) fn cert_trust_snapshot(&self) -> Option<CertTrustView> {
        *self.cert_trust.read()
    }

    /// One `Arc::clone` snapshot of the `[rating_filter]` table (T-124) —
    /// `run_topn_updater` reads it at the top of every cycle so a
    /// `/admin/reset` of a hand-edited table is picked up without a restart.
    pub(crate) fn rating_filter_config_snapshot(&self) -> Arc<RatingFilterConfig> {
        Arc::clone(&self.rating_filter_config.read())
    }

    /// Swaps in a `[rating_filter]` table (T-124/T-127). Two writers:
    /// `apply_admin_reset` (after reloading a hand-edited `resolver_config.toml`)
    /// and `apply_rating_filter_change` (the `POST /admin/rating-filter`
    /// route). Both hold `persist_lock` across the swap-then-`config.save`, so
    /// their in-memory and on-disk writes stay ordered the same way (see
    /// `persist_lock`'s own doc comment). Never touches the zone or the
    /// removal overlay — each has its own single writer.
    pub(crate) fn update_rating_filter_config(&self, config: RatingFilterConfig) {
        *self.rating_filter_config.write() = Arc::new(config);
        self.change_bus.bump(Topic::RatingFilter);
    }

    /// One `Arc::clone` snapshot of the availability-zone bubble (T-124) —
    /// read once per query by `resolve_doh_request`, never held across
    /// `.await`.
    pub(crate) fn rating_filter_zone_snapshot(&self) -> Arc<ZoneLists> {
        Arc::clone(&self.rating_filter_zone.read())
    }

    /// Swaps in a freshly-refreshed availability-zone bubble (T-124) — the
    /// sole writer is `topn_updater::run_topn_updater`, after the new list
    /// files have been verified and durably written. Never touches
    /// `rating_filter_removed` (its own separate writer).
    pub(crate) fn update_rating_filter_zone(&self, zone: ZoneLists) {
        *self.rating_filter_zone.write() = Arc::new(zone);
        self.change_bus.bump(Topic::RatingFilter);
    }

    /// One `Arc::clone` snapshot of the public blocklist-bundle set (T-218
    /// Батч 7.2). Called by `blocklist_updater::refresh_all_sources` (to
    /// carry a source's `last_updated` forward across a fallback) — no
    /// pipeline reader yet (7.4+).
    pub(crate) fn blocklist_bundles_snapshot(&self) -> Arc<BlocklistBundleState> {
        Arc::clone(&self.blocklist_bundles.read())
    }

    /// Swaps in a freshly-built [`BlocklistBundleState`] — the sole writer is
    /// `blocklist_updater::refresh_all_sources`, spawned by
    /// `orchestrate::spawn_public_http_tasks` as of Батч 7.3.
    pub(crate) fn update_blocklist_bundles(&self, bundle: BlocklistBundleState) {
        *self.blocklist_bundles.write() = Arc::new(bundle);
        self.change_bus.bump(Topic::BlocklistBundles);
    }

    /// One `Arc::clone` snapshot of the live `[blocklist_bundles]` config
    /// (T-218 Батч 7.3) — read once per `run_blocklist_updater` cycle and by
    /// [`AppState::live_resolver_config`].
    pub(crate) fn blocklist_bundles_config_snapshot(&self) -> Arc<BlocklistBundlesConfig> {
        Arc::clone(&self.blocklist_bundles_config.read())
    }

    /// Swaps in a freshly-loaded `[blocklist_bundles]` config — written at
    /// startup (`orchestrate::run`) and by `apply_admin_reset`.
    pub(crate) fn update_blocklist_bundles_config(&self, config: BlocklistBundlesConfig) {
        *self.blocklist_bundles_config.write() = Arc::new(config);
        self.change_bus.bump(Topic::BlocklistBundles);
    }

    /// Wakes `run_blocklist_updater` out of its inter-cycle sleep (T-218
    /// Батч 7.3) — called by `apply_admin_reset` after a config reload, same
    /// pattern as `wake_rating_filter_refresh`.
    pub(crate) fn wake_blocklist_bundles_refresh(&self) {
        self.blocklist_bundles_refresh_wake.notify_one();
    }

    /// The `Notify` handle `run_blocklist_updater` parks on between cycles
    /// (T-218 Батч 7.3), paired with [`Self::wake_blocklist_bundles_refresh`].
    pub(crate) fn blocklist_bundles_refresh_wake_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.blocklist_bundles_refresh_wake)
    }

    /// One `Arc::clone` snapshot of the lazy-hygiene removal overlay
    /// (T-108) — read once per query alongside the zone, never held across
    /// `.await`.
    pub(crate) fn rating_filter_removed_snapshot(&self) -> Arc<HashSet<String>> {
        Arc::clone(&self.rating_filter_removed.read())
    }

    /// Records that quorum blocked an in-zone registrable, so the next
    /// lookup treats it as out-of-zone (T-108, DECISIONS.md 2026-09-09).
    /// Sole writer; idempotent (a set insert). `Arc::make_mut` clones the
    /// set only on the rare call that actually adds a new entry.
    pub(crate) fn record_zone_removal(&self, registrable: String) {
        let mut guard = self.rating_filter_removed.write();
        if guard.contains(&registrable) {
            return;
        }
        Arc::make_mut(&mut guard).insert(registrable);
    }

    /// Re-seeds the T-108 removal overlay from a persisted `zone-removals.enc`
    /// snapshot (Батч 4.5), once at startup before the listener accepts
    /// traffic. Not a "sole writer" method like [`Self::record_zone_removal`]
    /// — called exactly once, before any query can reach the hot path.
    pub(crate) fn restore_rating_filter_removed(&self, removed: HashSet<String>) {
        *self.rating_filter_removed.write() = Arc::new(removed);
    }

    /// Wakes `run_topn_updater` out of its inter-cycle sleep (T-124/T-127) —
    /// fired by `apply_admin_reset` after a config reload and by
    /// `apply_rating_filter_change` after a `POST /admin/rating-filter`, so a
    /// fresh enable / list change downloads within seconds. Safe to call with
    /// no updater running; the permit is simply never consumed.
    pub(crate) fn wake_rating_filter_refresh(&self) {
        self.rating_filter_refresh_wake.notify_one();
    }

    /// The `Notify` handle `run_topn_updater` parks on between cycles
    /// (T-124), paired with [`Self::wake_rating_filter_refresh`].
    pub(crate) fn rating_filter_refresh_wake_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.rating_filter_refresh_wake)
    }

    /// One `Arc::clone` snapshot of the live `[personal_zone]` config
    /// (T-138) — read once per query alongside the other rating-filter
    /// snapshots, and by `personal_zone_persist`'s task each cycle.
    pub(crate) fn personal_zone_config_snapshot(&self) -> Arc<PersonalZoneConfig> {
        Arc::clone(&self.personal_zone_config.read())
    }

    /// Swaps in a freshly-reloaded `[personal_zone]` config (T-138) — sole
    /// writer is `apply_admin_reset`. Never touches `personal_zone_stats`/
    /// `rating_filter_personal_zone` directly; the personal-zone task picks
    /// up the new thresholds on its own next cycle after being woken.
    pub(crate) fn update_personal_zone_config(&self, config: PersonalZoneConfig) {
        *self.personal_zone_config.write() = Arc::new(config);
        self.change_bus.bump(Topic::RatingFilter);
    }

    /// Wakes the personal-zone task out of its inter-cycle sleep (T-138),
    /// mirrors [`Self::wake_rating_filter_refresh`].
    pub(crate) fn wake_personal_zone_refresh(&self) {
        self.personal_zone_refresh_wake.notify_one();
    }

    /// The `Notify` handle the personal-zone task parks on (T-138), paired
    /// with [`Self::wake_personal_zone_refresh`].
    pub(crate) fn personal_zone_refresh_wake_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.personal_zone_refresh_wake)
    }

    /// One `Arc::clone` snapshot of the derived personal zone (T-138) —
    /// read once per query by `resolve_doh_request`, alongside
    /// `rating_filter_zone`.
    pub(crate) fn rating_filter_personal_zone_snapshot(&self) -> Arc<ZoneLists> {
        Arc::clone(&self.rating_filter_personal_zone.read())
    }

    /// The hot-path entry point (T-138, SPEC.md §5.1.1): records one
    /// already-ALLOW-and-Quorum-passed resolution of `host`. A no-op while
    /// `[personal_zone].enabled` is `false` — checked here, not left to
    /// every caller, so there is exactly one place this gate can be
    /// forgotten. Cheap either way (`parking_lot::RwLock`, no clone unless
    /// `host` is genuinely new — see [`PersonalZoneStats::record_visit`]'s
    /// own doc).
    pub(crate) fn record_personal_visit(&self, host: &str) {
        if !self.personal_zone_config.read().enabled {
            return;
        }
        let today = DayIndex::from_system_time(SystemTime::now());
        self.personal_zone_stats.write().record_visit(host, today);
    }

    /// Re-seeds the personal-zone stats/derived-zone/config triple at
    /// startup (Батч 4.5), once before the listener accepts traffic — the
    /// same "construct empty in `new`, restore separately" shape
    /// [`Self::restore_cache`]/[`Self::restore_rating_filter_removed`] use.
    ///
    /// **`config` (T-221, added 2026-09-13):** before this parameter
    /// existed, `AppState::new` always left `personal_zone_config` at
    /// `PersonalZoneConfig::default()` (`enabled: false`) and nothing at
    /// startup ever called [`Self::update_personal_zone_config`] to correct
    /// it — the on-disk `[personal_zone]` table's `enabled`/threshold
    /// fields were silently ignored until an operator happened to trigger
    /// `apply_admin_reset` (the only other caller of that method). The
    /// stats/zone restore above was never affected — this fixes the
    /// config half of the same "restore separately" step, not a new bug in
    /// it.
    pub(crate) fn restore_personal_zone(
        &self,
        stats: PersonalZoneStats,
        zone: ZoneLists,
        config: PersonalZoneConfig,
    ) {
        *self.personal_zone_stats.write() = stats;
        *self.rating_filter_personal_zone.write() = Arc::new(zone);
        self.change_bus.bump(Topic::RatingFilter);
        self.update_personal_zone_config(config);
    }

    /// Rolls the personal-zone stats forward to `today`, re-derives the
    /// qualifying set from the *current* `[personal_zone]` config, and
    /// republishes it — the personal-zone task's one per-cycle unit of
    /// work, called unconditionally every cycle (cheap even as a no-op: a
    /// `rotate_day` that finds nothing to shift, then a re-sort over at
    /// most `personal_zone_stats::MAX_TRACKED_DOMAINS` entries). Returns a
    /// clone of the rotated stats for the caller to persist — taken from
    /// the same locked section that just rotated it, so the persisted
    /// snapshot and the republished zone can never disagree about which
    /// rotation they reflect.
    pub(crate) fn rotate_and_republish_personal_zone(&self, today: DayIndex) -> PersonalZoneStats {
        let cfg = self.personal_zone_config_snapshot();
        let mut guard = self.personal_zone_stats.write();
        guard.rotate_day(today);
        let qualifying = guard.derive_qualifying_domains(&cfg);
        let zone = ZoneLists::new(vec![ZoneSource::new(ZoneSourceKind::Personal, qualifying)]);
        // T-277: this runs every cycle; the `/admin/ui` rating card shows only
        // the personal zone's size, so only a size change is pushed.
        let zone_size = |z: &ZoneLists| z.sources().iter().map(ZoneSource::len).sum::<usize>();
        let previous = std::mem::replace(
            &mut *self.rating_filter_personal_zone.write(),
            Arc::new(zone),
        );
        if zone_size(&previous) != zone_size(&self.rating_filter_personal_zone_snapshot()) {
            self.change_bus.bump(Topic::RatingFilter);
        }
        guard.clone()
    }

    /// One `Arc::clone` snapshot of the baseline selector (T-154) — the hot
    /// path reads `current()` off it; the reachability prober both reads and
    /// (via [`Self::update_baseline`]) writes it.
    pub(crate) fn baseline_snapshot(&self) -> Arc<BaselineSelector> {
        Arc::clone(&self.baseline.read())
    }

    /// Swaps in a baseline selector the reachability prober advanced after a
    /// failover / recovery (T-154). Sole writer.
    pub(crate) fn update_baseline(&self, selector: Arc<BaselineSelector>) {
        *self.baseline.write() = selector;
    }

    /// The live `DoH` client (T-154) — the reachability prober reuses it for
    /// its baseline health probe rather than encoding a `DoH` GET by hand.
    pub(crate) fn doh_client(&self) -> &C {
        &self.client
    }

    /// Wakes `run_geoip_updater` out of its inter-cycle sleep (T-163). Safe
    /// to call with no updater running (e.g. no app-data dir) — the permit is
    /// simply never consumed.
    pub(crate) fn wake_geoip_refresh(&self) {
        self.geoip_refresh_wake.notify_one();
    }

    /// The wake handle `run_geoip_updater` parks on (T-163) — taken once
    /// before its loop.
    pub(crate) fn geoip_refresh_wake_handle(&self) -> Arc<Notify> {
        Arc::clone(&self.geoip_refresh_wake)
    }

    /// Swaps in a new configured voter list (T-72/T-73) — the single writer
    /// `apply_provider_change` (the `/admin/providers/*` routes) and
    /// `apply_admin_reset` both go through, rather than writing the `RwLock`
    /// directly.
    pub(crate) fn update_providers(&self, providers: Vec<ProviderEntry>) {
        *self.providers.write() = Arc::new(providers);
        self.change_bus.bump(Topic::Providers);
    }

    /// A snapshot of the configured voter list, for a handler that needs to
    /// read-modify-write it or re-serialize it to disk.
    pub(crate) fn providers_snapshot(&self) -> Vec<ProviderEntry> {
        self.providers.read().as_ref().clone()
    }

    /// Every `resolver_config.toml` field as it is live right now (ARCH-09).
    /// A full struct literal on purpose: a new `ResolverConfig` field fails to
    /// compile here, in the one place every config writer reads from.
    /// `port`/`limits`/`persist_cache` come from [`PersistTarget`] — they
    /// change only with a restart.
    fn live_resolver_config(&self) -> ResolverConfig {
        let runtime = *self.runtime.read();
        let log_policy = self.query_log_policy();
        ResolverConfig {
            port: self.persist.port,
            timeout_mode: runtime.timeout.mode,
            timeout_ms: timeout_ms(runtime.timeout.duration),
            providers: self.providers_snapshot(),
            cache: self.cache.read().config,
            geoip: GeoipConfig {
                blocked_countries: self.geoip_countries.read().as_ref().clone(),
            },
            limits: self.persist.limits,
            serve_baseline_when_filters_unreachable: runtime
                .serve_baseline_when_filters_unreachable,
            domain_sharing_consent: runtime.domain_sharing_consent,
            persist_query_log: log_policy.persist,
            query_log_retention: log_policy.retention,
            persist_cache: self.persist.persist_cache,
            rating_filter: (*self.rating_filter_config_snapshot()).clone(),
            personal_zone: *self.personal_zone_config_snapshot(),
            blocklist_bundles: (*self.blocklist_bundles_config_snapshot()).clone(),
            cctld_block: CctldBlockConfig {
                blocked_codes: (*self.cctld_block_snapshot()).clone(),
            },
            plain_dns: crate::config::PlainDnsConfig {
                enabled: self.plain_dns_enabled(),
            },
            local_forwarder: self.resolver_mode.local_forwarder().config().clone(),
            admin: self.persist.admin,
            lan: self.persist.lan.clone(),
            jobs: self.job_intervals_snapshot(),
        }
    }

    /// The one `resolver_config.toml` write path (ARCH-09): saves
    /// [`Self::live_resolver_config`]. Every caller live-applies its own change
    /// first, under the same `persist_lock`, so the file gets that change plus
    /// every other writer's current value — no per-route field list to go
    /// stale. `held` must be this state's `persist_lock` guard; `what` names
    /// the change in the warning. Returns the `persisted` flag.
    fn persist_live_config(&self, held: &MutexGuard<'_, ()>, what: &'static str) -> bool {
        if !std::ptr::eq(MutexGuard::mutex(held), &raw const self.persist_lock) {
            tracing::warn!("not persisting {what}: persist_lock is not held");
            return false;
        }
        let Some(paths) = self.persist.paths.as_ref() else {
            return false;
        };
        match self.live_resolver_config().save(&paths.config) {
            Ok(()) => {
                // The file now holds the live consent, whatever it is.
                self.runtime.write().consent_withdrawal_unsaved = false;
                true
            }
            Err(err) => {
                tracing::warn!("failed to persist {what} to disk: {err}");
                false
            }
        }
    }

    /// Ask the accept loop to drain and exit — the same signal `/admin/shutdown`
    /// sends. T-303: `pause_watch` calls it when `quit.flag` appears, possibly
    /// before the accept loop has subscribed, so the value is stored even with
    /// no receiver (`send` would drop it then).
    pub fn request_shutdown(&self) {
        self.shutdown_tx.send_replace(true);
    }

    /// Subscribes a new receiver for the shutdown signal (T-149) — each call
    /// returns an independent [`watch::Receiver`] starting from the current
    /// value, per `watch::Sender::subscribe`'s own semantics. `main.rs` calls
    /// this exactly once at startup and holds the result for the lifetime of
    /// the accept loop.
    #[must_use]
    pub fn shutdown_handle(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// The connection-admission gate (T-169, SPEC.md §1.1). `main.rs`'s accept
    /// loop calls [`ConnectionGate::try_admit`] on it before spawning each
    /// per-connection task, so the field itself stays private to this module.
    #[must_use]
    pub fn connection_gate(&self) -> &ConnectionGate {
        &self.gate
    }

    /// T-305 batch 3a — the lookup mode every outbound client follows.
    pub(crate) fn resolver_mode(&self) -> &ResolverMode {
        &self.resolver_mode
    }

    /// T-305 batch 3b — turns the plain-DNS listener on or off, live. The
    /// caller holds `persist_lock` when it persists afterwards. Order keeps
    /// the outbound clients off the OS resolver whenever the OS might point
    /// here: on → bootstrap mode first, then bind; off → leave bootstrap mode
    /// and hand back the listener's tasks (their sockets close once they are
    /// shut down or dropped — a stopped listener answers nothing, so the
    /// order on this side does not matter).
    /// A failed bind keeps `enabled` (and bootstrap mode): the next start or
    /// toggle tries again, and `DoH` is unaffected.
    ///
    /// Returns the tasks of a listener this call stopped. Dropping them only
    /// *requests* the abort — the sockets close when the runtime drops the
    /// futures — so a caller that answers a user (the route) awaits
    /// `shutdown()` first: an immediate re-enable then finds port 53 free.
    #[must_use = "await shutdown() before answering, or drop to close later"]
    pub(crate) fn apply_plain_dns(&self, enabled: bool) -> Option<tokio::task::JoinSet<()>> {
        let mut runtime = self.plain_dns.lock();
        runtime.enabled = enabled;
        if !enabled {
            let stopped = match std::mem::replace(&mut runtime.listener, PlainDnsListener::Off) {
                PlainDnsListener::Listening { tasks, .. } => Some(tasks),
                PlainDnsListener::Off | PlainDnsListener::BindFailed(_) => None,
            };
            self.refresh_bootstrap(false);
            return stopped;
        }
        if matches!(runtime.listener, PlainDnsListener::Listening { .. }) {
            return None;
        }
        self.refresh_bootstrap(true);
        let Some(resolve) = self.plain_dns_resolve.get() else {
            tracing::warn!("plain DNS: no resolver installed, not listening");
            runtime.listener = PlainDnsListener::BindFailed(crate::plain_dns::BindFailure::Other);
            return None;
        };
        runtime.listener = match crate::plain_dns::bind(runtime.port) {
            Ok(sockets) => {
                let addrs = sockets.local_addrs();
                let tasks =
                    crate::plain_dns::spawn(sockets, resolve, &self.plain_dns_counters, &None);
                tracing::info!("plain DNS: listening on {} address(es)", addrs.len());
                self.prewarm_providers();
                PlainDnsListener::Listening { tasks, addrs }
            }
            Err(failure) => PlainDnsListener::BindFailed(failure),
        };
        None
    }

    /// T-305 batch 6 — the one place bootstrap mode is decided: on while
    /// any plain-DNS listener may be the OS's resolver, the loopback one
    /// (`plain_dns_enabled`) or the LAN ones.
    fn refresh_bootstrap(&self, plain_dns_enabled: bool) {
        let lan = self.lan_active.load(std::sync::atomic::Ordering::Relaxed);
        self.resolver_mode.set_bootstrap(plain_dns_enabled || lan);
    }

    /// One bootstrap lookup per enabled voter's host, so the first query
    /// after a listener starts doesn't wait on it (batch 3b, 10a).
    fn prewarm_providers(&self) {
        let providers = Arc::clone(&self.providers.read());
        let hosts: Vec<&str> = providers
            .iter()
            .filter(|entry| entry.enabled)
            .filter_map(|entry| crate::upstream::https_url_host(&entry.spec.doh_url))
            .collect();
        self.client.prewarm(&hosts);
    }

    /// T-305 batch 6 — serves the LAN listeners bound at startup, behind a
    /// [`crate::lan_gate::LanGate`] for `allow_from`. Call once, after
    /// [`Self::install_plain_dns_resolver`]; `RuntimeInit::lan_active` must
    /// already have been `true`, so bootstrap mode was on before any client
    /// was built. A second call, or one without a resolver, serves nothing.
    ///
    /// T-312: `encrypted` adds `DoT` on its port, served here, and returns
    /// the `DoH` listeners for the caller's HTTP accept loop. One
    /// [`LAN_TLS_CONNECTIONS`] limit covers both, beside each source's own.
    #[cfg(feature = "server")]
    pub(crate) fn serve_lan(
        &self,
        sockets: crate::plain_dns::Sockets,
        allow_from: Vec<crate::ip_prefix::IpPrefix>,
        encrypted: Option<LanEncrypted>,
        handshake_timeout: std::time::Duration,
    ) -> Option<LanDoh> {
        let Some(resolve) = self.plain_dns_resolve.get() else {
            tracing::error!("LAN listeners: no resolver installed, not serving");
            return None;
        };
        self.lan_active
            .store(true, std::sync::atomic::Ordering::Relaxed);
        self.refresh_bootstrap(self.plain_dns_enabled());
        let addrs = sockets.local_addrs();
        let gate = Arc::new(crate::lan_gate::LanGate::new(allow_from.clone()));
        let dyn_gate: crate::plain_dns::Gate = Some(gate.clone());
        // Own counters: a LAN drop must not show as the loopback card's.
        let counters = Arc::new(crate::plain_dns::Counters::default());
        let tasks = crate::plain_dns::spawn(sockets, resolve, &counters, &dyn_gate);
        let mut dot_tasks = tokio::task::JoinSet::new();
        tracing::info!("LAN listeners: plain DNS on {} address(es)", addrs.len());
        let mut encrypted_view = LanEncryptedView::default();
        let mut doh = None;
        if let Some(encrypted) = encrypted {
            let connections = Arc::new(crate::admission::ConnectionGate::new(LAN_TLS_CONNECTIONS));
            encrypted_view.cert = Some((encrypted.tls.sha256.clone(), encrypted.tls.expires));
            if let Some((port, listeners)) = encrypted.dot {
                let source_gate: Arc<dyn crate::plain_dns::SourceGate> = gate.clone();
                let dot = crate::plain_dns::DotTls {
                    acceptor: tokio_rustls::TlsAcceptor::from(Arc::clone(&encrypted.tls.dot)),
                    handshake_timeout,
                    connections: Arc::clone(&connections),
                };
                dot_tasks = crate::plain_dns::spawn_dot(listeners, resolve, &source_gate, &dot);
                encrypted_view.dot_port = Some(port);
                tracing::info!("LAN listeners: DoT on port {port}");
            }
            if let Some((port, listeners)) = encrypted.doh {
                encrypted_view.doh_port = Some(port);
                doh = Some(LanDoh {
                    listeners,
                    acceptor: tokio_rustls::TlsAcceptor::from(Arc::clone(&encrypted.tls.doh)),
                    gate: Arc::clone(&gate),
                    connections,
                });
            }
        }
        self.prewarm_providers();
        let listening = LanListening {
            _tasks: tasks,
            _dot_tasks: dot_tasks,
            addrs,
            allow_from,
            gate,
            counters,
            encrypted: encrypted_view,
        };
        if self.lan.set(listening).is_err() {
            tracing::error!("LAN listeners started twice; the second set was dropped");
            return None;
        }
        doh
    }

    /// T-305 batch 6 — whether `server` is a LAN listener this process runs.
    pub(crate) fn is_own_lan_listener(&self, server: Option<std::net::SocketAddr>) -> bool {
        #[cfg(feature = "server")]
        {
            server.is_some_and(|server| {
                self.lan.get().is_some_and(|lan| {
                    lan.addrs.iter().any(|addr| {
                        addr.port() == server.port()
                            && addr.ip().to_canonical() == server.ip().to_canonical()
                    })
                })
            })
        }
        #[cfg(not(feature = "server"))]
        {
            let _ = (self, server); // no LAN listeners without the `server` feature
            false
        }
    }

    /// T-305 batch 3b — the resolve function the plain-DNS listener calls:
    /// [`resolve_message`] on this state, through a `Weak` so the listener
    /// (owned by this state) never keeps it alive. Call once, after the
    /// state is in its `Arc`; a second call keeps the first.
    pub(crate) fn install_plain_dns_resolver(self: &Arc<Self>)
    where
        C: Send + 'static,
    {
        let weak = Arc::downgrade(self);
        let resolve: crate::plain_dns::Resolve = Arc::new(move |query: Message| {
            let weak = weak.clone();
            Box::pin(async move {
                let state = weak.upgrade()?;
                resolve_message(&query, &state, Transport::Plain).await
            })
        });
        // Already installed: the first resolver stays, it is the same one.
        let _ = self.plain_dns_resolve.set(resolve);
    }

    /// The app-data directory, when the service has one.
    pub(crate) fn app_data_dir(&self) -> Option<PathBuf> {
        self.persist.paths.as_ref().map(PersistPaths::app_data_dir)
    }

    /// T-305 batch 5b — whether this process is the server edition.
    pub(crate) fn set_server_edition(&self, server: bool) {
        self.server_edition
            .store(server, std::sync::atomic::Ordering::Relaxed);
    }

    /// T-305 batch 6 — records the served certificate's fingerprint; a
    /// second call keeps the first (it is the same certificate).
    #[cfg(feature = "server")]
    pub(crate) fn set_cert_sha256(&self, fingerprint: String) {
        // Already set: the certificate doesn't change while the process runs.
        let _ = self.cert_sha256.set(fingerprint);
    }

    /// T-305 batch 5b — [`AdminStatusResponse::edition`].
    pub(crate) fn edition(&self) -> crate::admin::EditionView {
        if self
            .server_edition
            .load(std::sync::atomic::Ordering::Relaxed)
        {
            crate::admin::EditionView::Server
        } else {
            crate::admin::EditionView::Desktop
        }
    }

    /// T-305 batch 3b — tests bind port 0, never the real 53.
    #[cfg(test)]
    pub(crate) fn set_plain_dns_port(&self, port: u16) {
        self.plain_dns.lock().port = port;
    }

    /// T-305 batch 3b — the addresses the plain-DNS listener is bound to
    /// (empty unless listening).
    #[cfg(test)]
    pub(crate) fn plain_dns_addrs(&self) -> Vec<std::net::SocketAddr> {
        match &self.plain_dns.lock().listener {
            PlainDnsListener::Listening { addrs, .. } => addrs.clone(),
            PlainDnsListener::Off | PlainDnsListener::BindFailed(_) => Vec::new(),
        }
    }

    fn plain_dns_enabled(&self) -> bool {
        self.plain_dns.lock().enabled
    }

    /// T-277 — the change-version bus the `/admin/events` stream subscribes to.
    pub(crate) fn change_bus(&self) -> &ChangeBus {
        &self.change_bus
    }

    /// T-277 — see the `status_feed` field.
    pub(crate) fn status_feed(&self) -> &watch::Sender<Arc<str>> {
        &self.status_feed
    }

    /// T-277 — see the `status_subscriber_arrived` field.
    pub(crate) fn status_subscriber_arrived(&self) -> &Notify {
        &self.status_subscriber_arrived
    }

    /// T-277 — see the `event_slots` field.
    pub(crate) fn event_slots(&self) -> &Arc<Semaphore> {
        &self.event_slots
    }

    /// T-277 — the same JSON `GET /admin/status` returns, for the status
    /// sampler. `None` only if serialization fails (not expected for this DTO).
    pub(crate) fn status_json(&self) -> Option<String> {
        serde_json::to_string(&admin_status(self, true)).ok()
    }

    /// A point-in-time copy of the live quorum-verdict cache (T-97) — the
    /// snapshot `cache_persist::run_cache_persister` seals to `cache.enc`.
    /// `Arc::clone`s the current [`CacheState`] and drops the lock before
    /// returning; the scan itself is synchronous, no lock held across the
    /// caller's `.await`.
    #[must_use]
    pub fn cache_snapshot(&self) -> Vec<(CacheKey, CacheEntry)> {
        Arc::clone(&self.cache.read()).cache.snapshot()
    }

    /// Re-seeds the live cache from a persisted `cache.enc` snapshot (T-97),
    /// once at startup before the listener accepts traffic. `Arc::clone`s the
    /// current [`CacheState`] and releases the lock before the `.await`, the
    /// same discipline as every other `AppState` reader.
    pub async fn restore_cache(&self, entries: Vec<(CacheKey, CacheEntry)>) {
        let cache_state = Arc::clone(&self.cache.read());
        cache_state.cache.restore(entries).await;
    }
}

/// RAII in-flight counter guard (T-149) — increments on construction,
/// decrements on `Drop`. See [`resolve_doh_request`]'s own comment for why
/// this is RAII and not a manual increment/decrement pair.
struct InFlightGuard<'a> {
    counter: &'a AtomicU64,
}

impl<'a> InFlightGuard<'a> {
    fn new(counter: &'a AtomicU64) -> Self {
        counter.fetch_add(1, Ordering::Relaxed);
        Self { counter }
    }
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A fixed-`status`, empty-body response — used for every non-2xx outcome
/// below (`serve` never has a meaningful body to return alongside an error
/// status: RFC 8484 doesn't define one, and the request may not have parsed
/// far enough to have a query ID worth answering). Built via `Response::new`
/// and `status_mut`, not `Response::builder()...body(...)` — the builder
/// path returns a `Result` only because it also handles header/URI
/// validation this function never exercises, so unlike the
/// `resolved`-response builder below (a real `Content-Type` header, worth
/// double-checking), there is no failure mode here to handle at all.
pub(crate) fn status_response(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
}

/// `duration` rounded down to whole milliseconds, saturating at `u32::MAX`
/// rather than panicking or truncating silently — a per-query timeout will
/// never legitimately be anywhere near that large.
fn timeout_ms(duration: Duration) -> u32 {
    u32::try_from(duration.as_millis()).unwrap_or(u32::MAX)
}

/// Reads `watchdog-state.json` (written by `dnsqb-watcher`, SPEC.md §7.1 #7)
/// and projects it to the UI-relevant [`WatchdogStatusView`] for
/// [`AdminStatusResponse::watchdog`]. `None` when the file is absent,
/// unreadable, stale (`now - mtime > WATCHDOG_STATE_STALE_AFTER`), or in a
/// state the indicator doesn't surface. `now` is a parameter for testability —
/// the callers pass `SystemTime::now()`.
///
/// A synchronous sub-KB read on the ~2 s-polled status path. Deliberately not
/// cached: the read is cheap and a cache would add a staleness window of its
/// own (T-160 filing pattern — a small measured cost, recorded not optimised).
fn read_watchdog_view(paths: Option<&PersistPaths>, now: SystemTime) -> Option<WatchdogStatusView> {
    let dir = paths?.app_data_dir();
    let mtime = std::fs::metadata(dir.join(STATE_FILE_NAME))
        .and_then(|meta| meta.modified())
        .ok()?;
    if is_stale(now, mtime, WATCHDOG_STATE_STALE_AFTER) {
        return None;
    }
    match read_watchdog_state(&dir).ok()?.state {
        WatchdogState::Restarting | WatchdogState::BackoffWait => {
            Some(WatchdogStatusView::Restarting)
        }
        WatchdogState::GaveUp => Some(WatchdogStatusView::GaveUp),
        WatchdogState::Healthy
        | WatchdogState::ChannelDegraded
        | WatchdogState::SuspectDead
        | WatchdogState::VerifyingPid => None,
    }
}

/// Whether the rating-filter «bubble» (SPEC.md §5.3 step 5) is actually
/// gating queries: the toggle is on **and** the loaded bubble contributes at
/// least one domain. The single authority for this — [`resolve_doh_request`]
/// calls it to decide whether `handle_query` gets a
/// [`RatingFilterView`] at all, and [`rating_filter_status_view`] calls it
/// for `GET /admin/status`, so the header badge and the pipeline can never
/// disagree. `enabled && !active` is Fork B (on, but no list downloaded yet
/// — inert, with a startup `tracing::warn`).
pub(crate) fn rating_filter_is_active(config: &RatingFilterConfig, zone: &ZoneLists) -> bool {
    config.enabled && !zone.is_empty()
}

/// The single authority for whether the public blocklist-bundle layer
/// (T-218 Фаза 7, Батч 7.4) is live — mirrors [`rating_filter_is_active`]
/// exactly, including its "the bundle can be stuck non-empty-but-stale
/// after `enabled` or `sources` shrinks to nothing" compromise:
/// `blocklist_updater::refresh_all_sources` (like `topn_updater::
/// refresh_all_lists`) returns before touching the bundle while disabled or
/// while every source is deselected, so a *previously* populated bundle
/// isn't cleared on its own — same already-accepted class of staleness the
/// rating filter has, not a new gap this batch introduces.
pub(crate) fn blocklist_bundles_is_active(
    config: &BlocklistBundlesConfig,
    bundle: &BlocklistBundleState,
) -> bool {
    config.enabled && !bundle.is_empty()
}

/// Builds the always-present [`RatingFilterStatusView`] from `state`'s live
/// `[rating_filter]` config and loaded bubble — shared by every
/// [`AdminStatusResponse`] builder.
fn rating_filter_status_view<C: DohClient + Sync>(state: &AppState<C>) -> RatingFilterStatusView {
    let config = state.rating_filter_config_snapshot();
    let zone = state.rating_filter_zone_snapshot();
    // T-138 (Батч 4.5): the personal zone is a fully independent `ZoneLists`
    // (its own writer/cadence), so it never counts toward `active` — see
    // `rating_filter_is_active`'s own doc for why — but its one source
    // still belongs in `loaded`, the same "what's actually contributing"
    // disclosure every other source gets.
    let personal_zone = state.rating_filter_personal_zone_snapshot();
    let loaded = zone
        .sources()
        .iter()
        .chain(personal_zone.sources())
        .map(|source| ZoneListStatusView {
            list: source.kind().list_code(),
            domains: source.len(),
        })
        .collect();
    let available_lists: Vec<String> = AVAILABLE_TOPN_LISTS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    // T-227: only suggest while the picker is still unconfigured — once the
    // user has picked anything, `lists` is their own choice and must never
    // be second-guessed by a hint again.
    let suggested_list = if config.lists.is_empty() {
        crate::install_region::suggested_list(state.system_region.as_deref(), &available_lists)
    } else {
        None
    };
    RatingFilterStatusView {
        enabled: config.enabled,
        active: rating_filter_is_active(&config, &zone),
        lists: config.lists.clone(),
        available_lists,
        loaded,
        personal_zone_enabled: state.personal_zone_config_snapshot().enabled,
        suggested_list,
    }
}

/// Builds the always-present [`BlocklistBundlesStatusView`] from `state`'s
/// live `[blocklist_bundles]` config and loaded bundle — mirrors
/// [`rating_filter_status_view`]. `sources` is carried through **unresolved**
/// (see [`BlocklistBundlesStatusView::sources`]'s own doc) — this function
/// must never turn `None` into a concrete id list.
fn blocklist_bundles_status_view<C: DohClient + Sync>(
    state: &AppState<C>,
) -> BlocklistBundlesStatusView {
    let config = state.blocklist_bundles_config_snapshot();
    let bundle = state.blocklist_bundles_snapshot();
    let loaded = bundle
        .sources
        .iter()
        .map(|source| BlocklistSourceStatusView {
            id: source.id.to_string(),
            group: source.group.to_string(),
            entry_count: source.entry_count,
            last_updated: source.last_updated.map(unix_millis),
            last_error: source.last_error.map(str::to_string),
        })
        .collect();
    let available_sources: Vec<String> =
        BLOCKLIST_SOURCES.iter().map(|s| s.id.to_string()).collect();
    BlocklistBundlesStatusView {
        enabled: config.enabled,
        active: blocklist_bundles_is_active(&config, &bundle),
        sources: config.sources.clone(),
        available_sources,
        loaded,
    }
}

/// Builds the always-present [`CctldBlockStatusView`] from `state`'s live
/// `[cctld_block]` config — mirrors [`blocklist_bundles_status_view`], but
/// with no `active`/`loaded` fields (no separate `enabled` toggle, no
/// background fetch — `blocked_codes` non-empty already means "active", and
/// the list itself *is* the loaded state, `config::CctldBlockConfig`'s own
/// doc).
fn cctld_block_status_view<C: DohClient + Sync>(state: &AppState<C>) -> CctldBlockStatusView {
    CctldBlockStatusView {
        blocked_codes: (*state.cctld_block_snapshot()).clone(),
    }
}

/// T-305 batch 3b — [`PlainDnsStatusView`] from the live listener.
fn plain_dns_status_view<C: DohClient + Sync>(state: &AppState<C>) -> PlainDnsStatusView {
    use crate::plain_dns::BindFailure;
    let runtime = state.plain_dns.lock();
    let (listener_state, bind_failure) = match &runtime.listener {
        PlainDnsListener::Off => (PlainDnsStateView::Off, None),
        PlainDnsListener::Listening { .. } => (PlainDnsStateView::Listening, None),
        PlainDnsListener::BindFailed(failure) => (
            PlainDnsStateView::BindFailed,
            Some(match *failure {
                BindFailure::PortInUse => PlainDnsBindFailureView::PortInUse,
                BindFailure::PermissionDenied => PlainDnsBindFailureView::PermissionDenied,
                BindFailure::Other => PlainDnsBindFailureView::Other,
            }),
        ),
    };
    PlainDnsStatusView {
        enabled: runtime.enabled,
        state: listener_state,
        bind_failure,
        udp_dropped: state
            .plain_dns_counters
            .udp_dropped
            .load(std::sync::atomic::Ordering::Relaxed),
        listening_on: match &runtime.listener {
            PlainDnsListener::Listening { addrs, .. } => {
                addrs.iter().map(ToString::to_string).collect()
            }
            PlainDnsListener::Off | PlainDnsListener::BindFailed(_) => Vec::new(),
        },
        lan: lan_status_view(state),
    }
}

/// T-305 batch 6 — the LAN listeners, alive as long as the state.
#[cfg(feature = "server")]
struct LanListening {
    /// Dropping it stops the listeners.
    _tasks: tokio::task::JoinSet<()>,
    /// T-312: the `DoT` listeners, likewise.
    _dot_tasks: tokio::task::JoinSet<()>,
    addrs: Vec<std::net::SocketAddr>,
    allow_from: Vec<crate::ip_prefix::IpPrefix>,
    gate: Arc<crate::lan_gate::LanGate>,
    counters: Arc<crate::plain_dns::Counters>,
    encrypted: LanEncryptedView,
}

/// T-312: TLS connections the LAN `DoH` and `DoT` listeners hold at once, all
/// sources together (each source also has its own cap, shared with TCP 53).
#[cfg(feature = "server")]
pub(crate) const LAN_TLS_CONNECTIONS: u32 = 64;

/// T-312: the LAN `DoH`/`DoT` listeners bound beside port 53, and their
/// certificate. A port is `None` when `[lan]` doesn't set it.
#[cfg(feature = "server")]
pub(crate) struct LanEncrypted {
    pub(crate) tls: crate::lan_tls::LanTls,
    pub(crate) dot: Option<(u16, Vec<tokio::net::TcpListener>)>,
    pub(crate) doh: Option<(u16, Vec<tokio::net::TcpListener>)>,
}

/// T-312: what the LAN `DoH` accept loops need.
#[cfg(feature = "server")]
pub(crate) struct LanDoh {
    pub(crate) listeners: Vec<tokio::net::TcpListener>,
    pub(crate) acceptor: tokio_rustls::TlsAcceptor,
    pub(crate) gate: Arc<crate::lan_gate::LanGate>,
    pub(crate) connections: Arc<crate::admission::ConnectionGate>,
}

/// T-312: what the status shows of the encrypted LAN listeners.
#[cfg(feature = "server")]
#[derive(Debug, Default)]
struct LanEncryptedView {
    doh_port: Option<u16>,
    dot_port: Option<u16>,
    cert: Option<(String, std::time::SystemTime)>,
}

/// T-305 batch 6 — [`crate::admin::LanStatusView`] of `state`.
fn lan_status_view<C: DohClient + Sync>(
    state: &AppState<C>,
) -> Option<crate::admin::LanStatusView> {
    #[cfg(feature = "server")]
    {
        state.lan.get().map(|lan| crate::admin::LanStatusView {
            listening_on: lan.addrs.iter().map(ToString::to_string).collect(),
            allow_from: lan.allow_from.iter().map(ToString::to_string).collect(),
            acl_dropped: lan.gate.acl_dropped(),
            rate_limited: lan.gate.rate_limited(),
            udp_dropped: lan
                .counters
                .udp_dropped
                .load(std::sync::atomic::Ordering::Relaxed),
            doh_port: lan.encrypted.doh_port,
            dot_port: lan.encrypted.dot_port,
            lan_cert_sha256: lan.encrypted.cert.as_ref().map(|(sha, _)| sha.clone()),
            lan_cert_expires_unix: lan.encrypted.cert.as_ref().map(|(_, expires)| {
                expires
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |since| since.as_secs())
            }),
        })
    }
    #[cfg(not(feature = "server"))]
    {
        let _ = state; // no LAN listeners without the `server` feature
        None
    }
}

/// T-305 batch 3b — the plain-DNS listener's live state on [`AppState`].
struct PlainDnsRuntime {
    /// `[plain_dns] enabled` as last applied (persisted from here).
    enabled: bool,
    /// The port bound when enabled.
    port: u16,
    listener: PlainDnsListener,
}

enum PlainDnsListener {
    Off,
    /// Dropping `tasks` stops the listener and closes its sockets.
    Listening {
        tasks: tokio::task::JoinSet<()>,
        addrs: Vec<std::net::SocketAddr>,
    },
    BindFailed(crate::plain_dns::BindFailure),
}

/// Builds the current [`AdminStatusResponse`] from `state` — shared by
/// `GET /admin/status` and the response [`apply_admin_config`] echoes back
/// after a `POST /admin/config`. `persisted` is the caller's to state
/// (always `true` for a plain status read, since nothing changed).
fn admin_status<C: DohClient + Sync>(state: &AppState<C>, persisted: bool) -> AdminStatusResponse {
    let settings = *state.runtime.read();
    let active_providers = ProviderStatusView::active_from(&state.providers.read());
    let network = NetworkStatusView::from(state.reachability_snapshot());
    let paused = state.filtering_paused_snapshot();
    let watchdog = read_watchdog_view(state.persist.paths.as_ref(), SystemTime::now());
    let log_stats = live_stats(state);
    let plain_dns = plain_dns_status_view(state);
    AdminStatusResponse {
        schema_version: ADMIN_DTO_SCHEMA_VERSION,
        hero_state: compute_hero_state(&crate::admin::HeroInputs {
            watchdog,
            consent: settings.domain_sharing_consent.is_given(),
            network,
            paused,
            has_active_provider: !active_providers.is_empty(),
            plain_dns: plain_dns.state,
            stats: &log_stats,
            cert: state.cert_trust_snapshot(),
        }),
        active_providers,
        timeout_mode: settings.timeout.mode,
        timeout_ms: timeout_ms(settings.timeout.duration),
        serve_baseline_when_filters_unreachable: settings.serve_baseline_when_filters_unreachable,
        network,
        paused,
        domain_sharing_consent: settings.domain_sharing_consent,
        consent_storage: if settings.consent_withdrawal_unsaved {
            ConsentStorageView::WithdrawalUnsaved
        } else {
            ConsentStorageView::Saved
        },
        baseline_endpoint: BaselineEndpointView::from_active_index(
            state.baseline.read().active_index(),
        ),
        port: state.persist.port,
        stats: log_stats,
        watchdog,
        persisted,
        encrypted_persistence: EncryptedPersistenceView {
            query_log: state.query_log_policy().persist,
            cache: state.persist.persist_cache,
        },
        query_log_retention: state.query_log_policy().retention,
        query_log_disk: state.query_log_disk_view(),
        rating_filter: rating_filter_status_view(state),
        blocklist_bundles: blocklist_bundles_status_view(state),
        cctld_block: cctld_block_status_view(state),
        plain_dns,
        edition: state.edition(),
        cert_sha256: state.cert_sha256.get().cloned(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        startup_task: crate::startup_task::read_startup_task(),
    }
}

/// [`compute_stats`] plus the live in-flight counter [`compute_stats`]
/// itself has no access to (it only ever sees the log) — the one merge
/// point every [`AdminStatusResponse`] builder below shares (T-149).
fn live_stats<C: DohClient + Sync>(state: &AppState<C>) -> AdminStats {
    AdminStats {
        in_flight: state.in_flight.load(Ordering::Relaxed),
        rejected_connections: state.gate.rejected_count(),
        active_connections: u64::from(state.gate.active()),
        ..state
            .query_log
            .inspect(SystemTime::now(), |entries| compute_stats(entries))
    }
}

/// Applies `update` to `state`'s live runtime settings (one atomic write —
/// see [`RuntimeSettings`]'s own doc comment for why this is one lock, not
/// two), persists it to `state.persist.config_path` if one is configured,
/// and returns the resulting status. A persistence failure is
/// `tracing::warn!`'d and reflected as `persisted: false` — it never
/// discards the live change that already took effect (T-52 plan: an
/// in-memory update must not be reported as failed just because the disk
/// write was).
///
/// `state.persist_lock` (T-58, shared with the cache-config route since
/// T-153 — see the field's own doc comment) is held for the whole
/// write-then-persist sequence, acquired *before* `runtime`'s own lock — see
/// its own doc comment for why this is what keeps concurrent admin-channel
/// POSTs' disk-write order matching their in-memory-write order, without
/// holding `runtime` itself across the blocking `fs::write`. The file is
/// written by [`AppState::persist_live_config`] while the lock is still held,
/// so it carries every other field's live value too (ARCH-09).
fn apply_admin_config<C: DohClient + Sync>(
    state: &AppState<C>,
    update: AdminConfigUpdate,
) -> AdminStatusResponse {
    // Read the watchdog file *before* taking `persist_lock` — it is a blocking
    // `fs::metadata` + `fs::read` with nothing to do with the config write, and
    // `persist_lock` is the one lock that orders every concurrent admin write.
    let watchdog = read_watchdog_view(state.persist.paths.as_ref(), SystemTime::now());
    let persist_guard = state.persist_lock.lock();
    // Captured inside the write guard's own scope, not re-read via a second
    // lock acquisition afterward — advisor-caught: re-reading opened a
    // window where a concurrent `POST` could persist *its* values under
    // *this* request's response, however unlikely with a single local UI
    // client. This way the values persisted/echoed are provably the exact
    // ones just written, not "whatever the lock currently holds."
    let settings = {
        let mut guard = state.runtime.write();
        guard.timeout.mode = update.timeout_mode;
        guard.serve_baseline_when_filters_unreachable =
            update.serve_baseline_when_filters_unreachable;
        *guard
    };
    let persisted = state.persist_live_config(&persist_guard, "an admin config change");
    let active_providers = ProviderStatusView::active_from(&state.providers.read());
    let network = NetworkStatusView::from(state.reachability_snapshot());
    let paused = state.filtering_paused_snapshot();
    let log_stats = live_stats(state);
    let plain_dns = plain_dns_status_view(state);
    AdminStatusResponse {
        schema_version: ADMIN_DTO_SCHEMA_VERSION,
        hero_state: compute_hero_state(&crate::admin::HeroInputs {
            watchdog,
            consent: settings.domain_sharing_consent.is_given(),
            network,
            paused,
            has_active_provider: !active_providers.is_empty(),
            plain_dns: plain_dns.state,
            stats: &log_stats,
            cert: state.cert_trust_snapshot(),
        }),
        active_providers,
        timeout_mode: settings.timeout.mode,
        timeout_ms: timeout_ms(settings.timeout.duration),
        serve_baseline_when_filters_unreachable: settings.serve_baseline_when_filters_unreachable,
        network,
        paused,
        domain_sharing_consent: settings.domain_sharing_consent,
        consent_storage: if settings.consent_withdrawal_unsaved {
            ConsentStorageView::WithdrawalUnsaved
        } else {
            ConsentStorageView::Saved
        },
        baseline_endpoint: BaselineEndpointView::from_active_index(
            state.baseline.read().active_index(),
        ),
        port: state.persist.port,
        stats: log_stats,
        watchdog,
        persisted,
        encrypted_persistence: EncryptedPersistenceView {
            query_log: state.query_log_policy().persist,
            cache: state.persist.persist_cache,
        },
        query_log_retention: state.query_log_policy().retention,
        query_log_disk: state.query_log_disk_view(),
        rating_filter: rating_filter_status_view(state),
        blocklist_bundles: blocklist_bundles_status_view(state),
        cctld_block: cctld_block_status_view(state),
        plain_dns,
        edition: state.edition(),
        cert_sha256: state.cert_sha256.get().cloned(),
        app_version: env!("CARGO_PKG_VERSION").to_string(),
        startup_task: crate::startup_task::read_startup_task(),
    }
}

/// A `200 OK` JSON response, or `500` if `value` somehow fails to serialize
/// (not expected for these DTOs — no non-representable floats, no map keys
/// — but `serde_json::to_vec` returns a real `Result`, so this handles it
/// rather than unwrapping, same discipline as `config::ResolverConfig::save`).
pub(crate) fn json_response<T: Serialize>(value: &T) -> Response<Full<Bytes>> {
    let Ok(bytes) = serde_json::to_vec(value) else {
        // Not expected for these DTOs, but a silent 500 gives an operator
        // nothing to act on. The label stays a fixed string — `T: Serialize`
        // here is this service's own config/status data, not browsing data,
        // but there is no reason to widen it.
        tracing::debug!("status response serialization failed");
        return status_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(bytes)))
        .unwrap_or_else(|_| status_response(StatusCode::INTERNAL_SERVER_ERROR))
}

/// `400` with an [`AdminErrorResponse`] body naming only `reason` (T-280).
fn bad_request(reason: AdminErrorReason) -> Response<Full<Bytes>> {
    rejection_response(&AdminErrorResponse {
        reason,
        field: None,
        max: None,
    })
}

/// `400` carrying `body` — a serialization failure degrades to the bare
/// `400` the UI already falls back on, never to a different status.
fn rejection_response(body: &AdminErrorResponse) -> Response<Full<Bytes>> {
    let Ok(bytes) = serde_json::to_vec(body) else {
        return status_response(StatusCode::BAD_REQUEST);
    };
    Response::builder()
        .status(StatusCode::BAD_REQUEST)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Full::new(Bytes::from(bytes)))
        .unwrap_or_else(|_| status_response(StatusCode::BAD_REQUEST))
}

/// The reason a refused `/admin/cache-config/apply` reports — the field and
/// cap of [`CacheConfigError::ValueTooLarge`] are server constants, so they
/// ride along; the rejected number does not.
fn cache_config_rejection(err: CacheConfigError) -> Response<Full<Bytes>> {
    match err {
        CacheConfigError::ValueTooLarge { field, max } => rejection_response(&AdminErrorResponse {
            reason: AdminErrorReason::ValueTooLarge,
            field: Some(field.to_string()),
            max: Some(max),
        }),
        CacheConfigError::ClampMinExceedsMax => bad_request(AdminErrorReason::ClampMinExceedsMax),
    }
}

fn override_rejection_reason(reason: InvalidReason) -> AdminErrorReason {
    match reason {
        InvalidReason::UnexpectedWildcard => AdminErrorReason::UnexpectedWildcard,
        InvalidReason::EmptyDomain => AdminErrorReason::EmptyDomain,
        InvalidReason::InvalidDomain => AdminErrorReason::InvalidDomain,
    }
}

/// Maps the validation errors the geoip / rating-filter / blocklist-bundle /
/// ccTLD routes can raise. The wildcard arm covers load-time-only variants
/// (I/O, TOML, provider table) no admin route produces.
fn config_rejection_reason(err: &ConfigError) -> AdminErrorReason {
    match err {
        ConfigError::InvalidCountryCode(_) => AdminErrorReason::InvalidCountryCode,
        ConfigError::InvalidRatingFilterList(_) => AdminErrorReason::InvalidZoneList,
        ConfigError::UnknownRatingFilterList(_) => AdminErrorReason::UnknownZoneList,
        ConfigError::UnknownBlocklistBundleSource(_) => AdminErrorReason::UnknownBlocklistSource,
        ConfigError::InvalidCctldCode(_) => AdminErrorReason::InvalidCctldCode,
        _ => AdminErrorReason::InvalidValue,
    }
}

/// `GET /admin/status` — method allowlisting for this path happens once,
/// centrally, in [`serve`]'s `ROUTES` check before this is ever called; this
/// function itself trusts that and doesn't re-check.
fn serve_admin_status<C: DohClient + Sync>(state: &AppState<C>) -> Response<Full<Bytes>> {
    json_response(&admin_status(state, true))
}

/// `GET /health` — watchdog channel 3 (T-86, SPEC.md §7.1 #4/#10). Method
/// allowlisting happens centrally in [`serve`]'s `ROUTES` check. Deeper than
/// "the process exists" but makes **no** upstream call: it runs the local
/// pipeline prefix (override lookup + cache lookup) for a sentinel domain —
/// proving that code path executes and no writer is holding a lock — then
/// reports the assembled pipeline state. The health signal is the 200 itself;
/// the body is informational (SPEC.md §3: `0` active providers is legal).
async fn serve_health<C: DohClient + Sync>(state: &AppState<C>) -> Response<Full<Bytes>> {
    let overrides_state = Arc::clone(&state.overrides.read());
    // Discarded — running it is the check, not the answer. Local, no network.
    let _ = overrides_state.lists.decision(HEALTH_SENTINEL_DOMAIN);

    if let Ok(key) = CacheKey::new(HEALTH_SENTINEL_DOMAIN, RecordType::A) {
        let cache_state = Arc::clone(&state.cache.read());
        // `moka::future::Cache::get` — a local map lookup, no network.
        let _ = cache_state.cache.get(&key).await;
    }

    let active_providers = state
        .providers
        .read()
        .iter()
        .filter(|entry| entry.enabled)
        .count();
    let geoip = if state.geoip.read().reader.is_some() {
        HealthGeoip::Loaded
    } else {
        HealthGeoip::Absent
    };
    json_response(&HealthResponse {
        active_providers,
        geoip,
    })
}

/// `POST /admin/config` — method allowlisting happens centrally in
/// [`serve`]'s `ROUTES` check, not re-checked here; a body that exceeds
/// [`MAX_ADMIN_BODY_SIZE`], fails to read, or doesn't decode as
/// [`AdminConfigUpdate`] is 400.
async fn serve_admin_config<C, B>(req: Request<B>, state: &AppState<C>) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    // See `content_type_is_json`'s own doc comment - this is not a format
    // nicety, it's the whole CSRF defense for this route.
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(collected) = limited.collect().await else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    let Ok(update) = serde_json::from_slice::<AdminConfigUpdate>(&collected.to_bytes()) else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    json_response(&apply_admin_config(state, update))
}

/// Errors reloading state from disk for `POST /admin/reset` (T-149).
#[derive(Debug, thiserror::Error)]
enum AdminResetError {
    /// No app-data directory was resolved at startup — nothing to reload
    /// from (same condition [`PersistTarget::paths`] being `None` already
    /// means for persisting an admin config change).
    #[error("no app-data directory available to reload from")]
    NoAppData,
    /// `resolver_config.toml` failed to reload.
    #[error("failed to reload resolver_config.toml: {0}")]
    Config(#[source] crate::config::ConfigError),
    /// `overrides.toml` failed to reload.
    #[error("failed to reload overrides.toml: {0}")]
    Overrides(#[source] OverrideError),
}

/// Soft-resets `state` (T-149): reloads both TOML files from disk into
/// local values first, and only swaps them into the live state once *both*
/// succeed (prepare-then-commit — same discipline as T-50's cert TOCTOU
/// fix) — a malformed file on disk must never leave `state` half-updated.
///
/// Overrides are swapped **before** the cache is cleared, not after — the
/// reverse order leaves a window where a query racing this reset could
/// repopulate the cache from the *old* overrides between the clear and the
/// swap; swap-then-clear can't produce that.
///
/// **`state.overrides_persist_lock` is held for the whole reload-then-commit
/// sequence (T-47, advisor-caught before commit)** — reset's new value comes
/// from disk, not from a read of `state.overrides`, but the lock still has
/// to cover this function's own write to that field: without it, a
/// concurrent `POST /admin/overrides/add` could read the *pre-reset*
/// `OverrideLists` as its `before`, then swap in `pre-reset-base +
/// new-entry` after reset already committed a freshly-loaded list — silently
/// discarding the reset the user just asked for (the same lost-update shape
/// [`apply_overrides_change`] itself guards against between two adds, just
/// between this route and that one).
///
/// **`state.persist_lock` is also held for this same sequence (T-153,
/// advisor-caught before commit — the mirror-image gap of the catch above,
/// one field over)** — reset now writes both `state.runtime` and
/// `state.cache` in memory from a `resolver_config.toml` read, and
/// `persist_lock` is what orders every other writer of that same file
/// (`apply_admin_config`, the new cache-config route). Without it: reset
/// reads the file, then (gap) a concurrent admin POST commits its own
/// memory-write and disk-write under `persist_lock`, then reset's own
/// memory-write lands *after* — leaving memory holding reset's stale values
/// while disk holds the concurrent POST's new ones, diverged until restart.
///
/// **`state.geoip_source_lock` is held outermost (T-163 closing review)** —
/// across the credential re-read → `update_geoip_source`, so a concurrent
/// `/admin/geoip/maxmind[/clear]` POST can't commit its own source change in
/// the gap. Acquisition order is always `geoip_source_lock` → `persist_lock`
/// → `overrides_persist_lock`; `apply_admin_reset` is the only holder of all
/// three, the maxmind routes hold only `geoip_source_lock`, and no other
/// function holds any of them concurrently with another — so no deadlock.
fn apply_admin_reset<C: DohClient + Sync>(
    state: &AppState<C>,
) -> Result<AdminStatusResponse, AdminResetError> {
    let paths = state
        .persist
        .paths
        .as_ref()
        .ok_or(AdminResetError::NoAppData)?;
    // T-163: `geoip_source_lock` is acquired **outermost** and held across
    // this whole function's read-of-credentials → `update_geoip_source`, so a
    // concurrent `/admin/geoip/maxmind[/clear]` POST can't commit its own
    // source change in the gap between reset's read and reset's write (which
    // would leave the store holding a key while the live source is the
    // default until the next reset/restart). The credential read itself is a
    // synchronous Credential Manager round-trip and stays **outside**
    // `persist_lock` — the source isn't part of the `resolver_config.toml`
    // cross-field-read invariant that lock protects.
    let _geoip_source_guard = state.geoip_source_lock.lock();
    let geoip_source = match geoip_credentials::load(&paths.app_data_dir()) {
        Ok(Some(creds)) => GeoipSource::Maxmind(creds),
        // T-226(б): mirrors `orchestrate::load_geoip_source`'s own default.
        Ok(None) => GeoipSource::UserCountry,
        Err(err) => {
            tracing::warn!(
                "MaxMind credentials reload failed on reset ({err}), keeping the current GeoIP source"
            );
            state.geoip_source_snapshot().as_ref().clone()
        }
    };
    let _persist_guard = state.persist_lock.lock();
    let _overrides_persist_guard = state.overrides_persist_lock.lock();
    let config = ResolverConfig::load(&paths.config).map_err(AdminResetError::Config)?;
    let (overrides, invalid) =
        OverrideLists::load(&paths.overrides).map_err(AdminResetError::Overrides)?;
    if !invalid.is_empty() {
        // Not dropped (T-47) - kept in `OverridesState.invalid` below so a
        // later `save()` (triggered by an unrelated admin-channel edit)
        // writes these raw lines back verbatim instead of silently losing
        // them. Still warned here - the operator should know a line in the
        // file they just asked to reload from didn't parse.
        tracing::warn!(
            "{} override-list entr{} rejected as invalid on reset, kept for the next save",
            invalid.len(),
            if invalid.len() == 1 { "y" } else { "ies" }
        );
    }
    if config.port != state.persist.port {
        // Live-apply only, never a rebind - the same "port isn't
        // admin-mutable" boundary `PersistTarget::port`'s own doc comment
        // already states, just reachable here from a different direction
        // (the file changed under the running service, not an admin POST).
        tracing::warn!(
            "resolver_config.toml's port ({}) differs from the running listener's port ({}) - \
             /admin/reset never rebinds, ignored",
            config.port,
            state.persist.port
        );
    }
    let keep_unsaved_withdrawal = state.runtime.read().consent_withdrawal_unsaved;
    *state.runtime.write() = RuntimeSettings {
        timeout: TimeoutConfig {
            mode: config.timeout_mode,
            duration: Duration::from_millis(config.timeout_ms.into()),
        },
        serve_baseline_when_filters_unreachable: config.serve_baseline_when_filters_unreachable,
        // A withdrawal that never reached the disk must not be undone by
        // re-reading the file that still says `given`.
        domain_sharing_consent: if keep_unsaved_withdrawal {
            DomainSharingConsent::NotGiven
        } else {
            config.domain_sharing_consent
        },
        consent_withdrawal_unsaved: keep_unsaved_withdrawal,
    };
    // T-72/T-73: reset reloads the `[[providers]]` list too — without this a
    // hand-edited provider list would only take effect at the next process
    // restart (the same completeness gap `overrides`/`cache`/`geoip_countries`
    // above already close).
    state.update_providers(config.providers);
    // T-305 batch 3b: a hand-edited `[plain_dns]` takes effect too. A
    // stopped listener's sockets close as the runtime drops its tasks.
    drop(state.apply_plain_dns(config.plain_dns.enabled));
    if config.lan != state.persist.lan {
        // Bound at startup only, and every config write carries the running
        // table (`PersistTarget::lan`): say so, or the next write puts the
        // old ACL back without a word.
        tracing::warn!(
            "resolver_config.toml's [lan] differs from the running LAN listeners - they change \
             only on restart, and a config write before then restores the running [lan]"
        );
    }
    // T-305 batch 4: a hand-edited `[local_forwarder]` too — unless it now
    // names one of our own running LAN listeners (load only checks the
    // file's `[lan]`, which may no longer be what is bound): that would
    // forward to ourselves.
    if state.is_own_lan_listener(config.local_forwarder.server) {
        tracing::warn!(
            "[local_forwarder] server is one of the running LAN listeners - kept the current \
             forwarder"
        );
    } else {
        state
            .resolver_mode
            .set_local_forwarder(crate::local_forward::LocalForwarder::from_config(
                &config.local_forwarder,
            ));
    }
    *state.overrides.write() = Arc::new(OverridesState {
        lists: overrides,
        invalid,
    });
    // A fresh `Cache::new(&config.cache)` swap (T-153), not the plain
    // `Cache::clear()` this used before — strictly safer, not just
    // equivalent: a query racing the old `clear()` could still insert into
    // the live cache in the gap between clearing and the racing query's own
    // insert; a query racing this swap either finishes against the `Arc`-
    // cloned old `CacheState` it already snapshotted (simply dropped once
    // unreferenced) or observes the new one, never a torn mix. Rebuilding
    // unconditionally (even when `config.cache` didn't actually change) is
    // simpler than branching on whether it did, for no real cost — reset is
    // already a full state reload, not a per-query hot path.
    *state.cache.write() = Arc::new(CacheState {
        cache: Cache::new(&config.cache),
        config: config.cache,
    });
    // T-76: reset reloads resolver_config.toml's whole [geoip] table too -
    // without this, a hand-edited blocked-country list would only take
    // effect at the next process restart, not on the very next reset (the
    // same completeness gap `overrides`/`cache` above already close).
    state.update_geoip_countries(config.geoip.blocked_countries);
    // T-163: apply the credentials re-read from the top of this function and
    // wake the background updater so a source change takes effect now, not at
    // the next 24h check or a restart.
    state.update_geoip_source(geoip_source);
    state.wake_geoip_refresh();
    // T-124: reload the `[rating_filter]` table too and wake `run_topn_updater`
    // so a hand-edited list set takes effect on the next refresh, not at a
    // restart — the same completeness gap the reloads above close. The zone
    // itself and the lazy-hygiene removals are left untouched (the updater
    // rebuilds the zone; a removal must survive a reload).
    state.update_rating_filter_config(config.rating_filter);
    state.wake_rating_filter_refresh();
    // T-138: reload the `[personal_zone]` table too and wake the personal-
    // zone task, the same completeness gap the reloads above close. The
    // stats/derived zone are left untouched here (the task rebuilds them
    // from the new thresholds on its own next cycle) — same split as
    // `rating_filter_zone` above.
    state.update_personal_zone_config(config.personal_zone);
    state.wake_personal_zone_refresh();
    // T-218 Батч 7.3: reload the `[blocklist_bundles]` table too and wake
    // `run_blocklist_updater`, the same completeness gap the reloads above
    // close. The built set itself is left untouched (the updater rebuilds it
    // on its own next woken cycle) — same split as `rating_filter_zone`.
    state.update_blocklist_bundles_config(config.blocklist_bundles);
    state.wake_blocklist_bundles_refresh();
    // Фаза 5, T-115: reload `[cctld_block]` too, the same completeness gap
    // the reloads above close. No wake call — this list has no background
    // updater, `pipeline::overrides_step` reads `cctld_block_snapshot()`
    // fresh on every query.
    state.update_cctld_block(config.cctld_block.blocked_codes);
    // T-318: and the background-task intervals; a sleeping loop picks the
    // new one up at once (`jobs::sleep_until_due`).
    state.update_job_intervals(config.jobs);
    // T-291: reload the query-log policy too (a hand-edited window or
    // persistence flag takes effect on reset, like every table above), then
    // clear the log and its disk copy. An erase failure is already in the
    // disk health this response carries (`query_log_disk: FAILED`).
    let policy_outcome = state.set_query_log_policy(QueryLogPolicy {
        retention: config.query_log_retention,
        persist: config.persist_query_log,
    });
    let clear_outcome = state.clear_query_log();
    if let Err(err) = policy_outcome.and(clear_outcome) {
        tracing::warn!("reset could not erase the persisted query log: {err}");
    }
    // `persisted: true` is correct here in its documented, admin-mutable-
    // subset sense (providers/timeout) even when `config.port` differed
    // above - `port` was never part of that promise (see
    // `apply_admin_config`'s own `persisted` handling, which never
    // considers port either).
    Ok(admin_status(state, true))
}

/// `POST /admin/reset` (T-149) — method allowlisting happens centrally in
/// [`serve`]'s `ROUTES` check, not re-checked here. Same CSRF gate and
/// body-size cap as `/admin/config`. A malformed/missing on-disk file is 500
/// (the caller didn't cause it); everything else about the request shape is
/// 400, same convention as every other route here.
async fn serve_admin_reset<C, B>(req: Request<B>, state: &AppState<C>) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    if limited.collect().await.is_err() {
        return bad_request(AdminErrorReason::MalformedBody);
    }
    match apply_admin_reset(state) {
        Ok(response) => json_response(&response),
        Err(err) => {
            tracing::warn!("admin reset failed: {err}");
            status_response(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

/// Builds the current [`OverrideListsResponse`] from `overrides` (T-47) —
/// shared by `GET /admin/overrides` and the response the two mutating routes
/// below echo back after applying a change, same "always return the fresh
/// live state" shape as [`admin_status`]. `persisted` is the caller's to
/// state, same convention as `admin_status`'s own parameter — always `true`
/// for a plain `GET` (nothing changed, so nothing could fail to persist).
fn overrides_view(overrides: &OverrideLists, persisted: bool) -> OverrideListsResponse {
    let view_of = |list: ListKind| {
        overrides
            .entries()
            .iter()
            .filter(|entry| entry.list == list)
            .map(|entry| OverrideDomainView {
                domain: entry.domain.clone(),
                is_wildcard: entry.is_wildcard,
            })
            .collect()
    };
    OverrideListsResponse {
        allowlist: view_of(ListKind::Allowlist),
        blocklist: view_of(ListKind::Blocklist),
        conflicts: overrides
            .conflicts()
            .into_iter()
            .map(str::to_string)
            .collect(),
        persisted,
    }
}

/// `GET /admin/overrides` (T-47) — method allowlisting happens centrally in
/// [`serve`]'s `ROUTES` check, not re-checked here. Read-only, no CSRF gate
/// needed (same as `GET /admin/status`).
fn serve_admin_overrides<C: DohClient + Sync>(state: &AppState<C>) -> Response<Full<Bytes>> {
    json_response(&overrides_view(&state.overrides.read().lists, true))
}

/// Applies `compute_new` to `state`'s live override lists (T-47) and returns
/// the fresh view — shared by `POST /admin/overrides/add` and `POST
/// /admin/overrides/remove`, which differ only in how the new list is
/// computed. `state.overrides_persist_lock` is held for the whole
/// swap-then-persist sequence, acquired *before* `overrides`'s own lock —
/// same reasoning as [`apply_admin_config`]'s `persist_lock`. [`apply_admin_reset`]
/// takes the same lock across its own swap of this field, so the two routes
/// can never interleave their reads and writes of `state.overrides` (see
/// that function's own doc comment).
///
/// Swap-then-invalidate, not the reverse — same reasoning
/// [`apply_admin_reset`]'s own doc comment already states: a query racing
/// this change must never repopulate the cache from the stale list in a gap
/// between clearing and swapping.
///
/// `after` is built locally and never re-read from `state.overrides`
/// (advisor-caught before commit) — a re-read after releasing the write
/// guard would only coincidentally match what this call just computed; under
/// the lock it's redundant, and without it (if a future writer ever touched
/// `state.overrides` without taking `overrides_persist_lock`) it would let
/// `invalidate_changed`/`save`/the returned view silently operate on a value
/// this request never produced — same class of bug T-52's own
/// `apply_admin_config` already fixed once for `runtime`.
fn apply_overrides_change<C: DohClient + Sync>(
    state: &AppState<C>,
    compute_new: impl FnOnce(&OverrideLists) -> Result<OverrideLists, InvalidReason>,
) -> Result<OverrideListsResponse, InvalidReason> {
    let _persist_guard = state.overrides_persist_lock.lock();
    let before = Arc::clone(&state.overrides.read());
    let new_lists = compute_new(&before.lists)?;
    let after = Arc::new(OverridesState {
        lists: new_lists,
        invalid: before.invalid.clone(),
    });
    *state.overrides.write() = Arc::clone(&after);
    invalidate_changed(&state.cache.read().cache, &before.lists, &after.lists);
    let persisted = match state.persist.paths.as_ref() {
        Some(paths) => match after.lists.save(&paths.overrides, &after.invalid) {
            Ok(()) => true,
            Err(err) => {
                tracing::warn!("failed to persist an admin override-list change to disk: {err}");
                false
            }
        },
        None => false,
    };
    Ok(overrides_view(&after.lists, persisted))
}

/// `POST /admin/overrides/add` (T-47) — method allowlisting happens
/// centrally in [`serve`]'s `ROUTES` check, not re-checked here. Same CSRF
/// gate and body-size cap as `/admin/config`. An unparseable `pattern` is
/// `400`; the add itself is idempotent
/// (see [`OverrideLists::with_entry_added`]).
async fn serve_admin_overrides_add<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(collected) = limited.collect().await else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    let Ok(request) = serde_json::from_slice::<OverrideAddRequest>(&collected.to_bytes()) else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    match apply_overrides_change(state, |current| {
        current.with_entry_added(&request.pattern, request.list)
    }) {
        Ok(response) => json_response(&response),
        Err(reason) => bad_request(override_rejection_reason(reason)),
    }
}

/// `POST /admin/overrides/remove` (T-47) — method allowlisting happens
/// centrally in [`serve`]'s `ROUTES` check, not re-checked here. Same CSRF
/// gate and body-size cap as `/admin/config`. Removal is infallible
/// (see [`OverrideLists::with_entry_removed`]) — the `Err` arm below is
/// structurally unreachable for this call site, kept only because
/// [`apply_overrides_change`]'s signature is shared with the add route.
async fn serve_admin_overrides_remove<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(collected) = limited.collect().await else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    let Ok(request) = serde_json::from_slice::<OverrideRemoveRequest>(&collected.to_bytes()) else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    match apply_overrides_change(state, |current| {
        Ok(current.with_entry_removed(&request.domain, request.is_wildcard, request.list))
    }) {
        Ok(response) => json_response(&response),
        Err(reason) => bad_request(override_rejection_reason(reason)),
    }
}

/// `GET /admin/cache-config` (T-153) — method allowlisting happens centrally
/// in [`serve`]'s `ROUTES` check, not re-checked here. Read-only, no CSRF
/// gate needed (same as `GET /admin/status`/`/admin/overrides`).
fn serve_admin_cache_config<C: DohClient + Sync>(state: &AppState<C>) -> Response<Full<Bytes>> {
    json_response(&CacheConfigView::from_config(
        &state.cache.read().config,
        true,
    ))
}

/// Applies `update` to `state`'s live cache config (T-153): validates,
/// rebuilds the whole `Cache` (see [`CacheState`]'s own doc comment for why
/// a config change can't be applied to an existing `moka::Cache` in place),
/// swaps it in, persists to `state.persist.paths.config` if configured, and
/// returns the resulting view.
///
/// `state.persist_lock` is held for the whole validate-swap-persist
/// sequence, acquired *before* `cache`'s own lock — same shared-file
/// reasoning as [`apply_admin_config`], see `persist_lock`'s own doc
/// comment. Also reads `state.runtime`'s current settings and
/// `state.geoip_countries`'s current list (not just `cache`) while still
/// holding the lock, so the file this writes reflects all of their live
/// values too, not stale/default ones — same cross-field-read requirement
/// `apply_admin_config` has in the other direction (T-76 extended it here
/// too, same reasoning as that function's own doc comment).
fn apply_cache_config<C: DohClient + Sync>(
    state: &AppState<C>,
    update: CacheConfigUpdate,
) -> Result<CacheConfigView, CacheConfigError> {
    let persist_guard = state.persist_lock.lock();
    let new_config = update.into_config()?;
    *state.cache.write() = Arc::new(CacheState {
        cache: Cache::new(&new_config),
        config: new_config,
    });
    let persisted = state.persist_live_config(&persist_guard, "an admin cache-config change");
    Ok(CacheConfigView::from_config(&new_config, persisted))
}

/// `POST /admin/cache-config/apply` (T-153) — method allowlisting happens
/// centrally in [`serve`]'s `ROUTES` check, not re-checked here. Same CSRF
/// gate and body-size cap as `/admin/config`. A `clamp_min_secs >
/// clamp_max_secs` update is `400` (see [`CacheConfigUpdate::into_config`]).
async fn serve_admin_cache_config_apply<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(collected) = limited.collect().await else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    let Ok(update) = serde_json::from_slice::<CacheConfigUpdate>(&collected.to_bytes()) else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    match apply_cache_config(state, update) {
        Ok(response) => json_response(&response),
        Err(err) => cache_config_rejection(err),
    }
}

/// Shared view builder for `GET /admin/geoip` and the two mutating routes
/// below (T-77/T-78) — same "always return the fresh live state" shape as
/// [`overrides_view`]/[`CacheConfigView::from_config`]. `database` is read
/// fresh by each caller (never cached in this function) so
/// `database_loaded`/`database_built_at_ms` reflect the live
/// `GeoipState`, not a snapshot from whenever the list last changed — a
/// database refresh (`geoip_updater`) and a country-list edit are two
/// independent swaps (see `AppState::geoip`'s own doc comment) that can
/// interleave in either order.
fn geoip_view(
    blocked_countries: &[String],
    persisted: bool,
    database: &GeoipState,
) -> GeoipCountriesResponse {
    GeoipCountriesResponse {
        blocked_countries: blocked_countries.to_vec(),
        persisted,
        database_loaded: database.reader.is_some(),
        database_built_at_ms: database.updated_at.map(unix_millis),
        // Classified from the loaded reader's own metadata, never from the
        // configured `GeoipSource` (T-162) — those diverge exactly when
        // MaxMind credentials are set but rejected and the live file is still
        // DB-IP Lite.
        database_source: database
            .reader
            .as_deref()
            .map(|reader| DatabaseSource::classify(reader.database_type())),
    }
}

/// `GET /admin/geoip` (T-77) — method allowlisting happens centrally in
/// [`serve`]'s `ROUTES` check, not re-checked here. Read-only, no CSRF gate
/// needed (same as `GET /admin/status`/`/admin/overrides`/`/admin/cache-config`).
fn serve_admin_geoip<C: DohClient + Sync>(state: &AppState<C>) -> Response<Full<Bytes>> {
    json_response(&geoip_view(
        &state.geoip_countries.read(),
        true,
        &state.geoip.read(),
    ))
}

/// Applies `compute_new` to `state`'s live `GeoIP` blocked-country list
/// (T-77) and returns the fresh view — shared by `POST /admin/geoip/add`/
/// `remove`, which differ only in how the new list is computed.
///
/// `state.persist_lock` is held for the whole swap-then-persist sequence —
/// **shared with `POST /admin/config`/`POST /admin/cache-config/apply`, not
/// an independent lock**, because all three write into the same
/// `resolver_config.toml` (see `persist_lock`'s own doc comment). Also
/// reads `state.runtime`'s current settings and `state.cache`'s current
/// config (not just `geoip_countries`) while still holding the lock, so the
/// file this writes reflects all three fields' live values, not
/// stale/default ones — the same cross-field-read requirement
/// `apply_admin_config`/`apply_cache_config` already apply in the other two
/// directions. Also reads `state.geoip` (T-78) for the returned view's
/// `database_loaded`/`database_built_at_ms` — that field is never written
/// here (only `geoip_updater` swaps it after a database refresh), so this
/// read needs no lock ordering against `persist_lock`, just a fresh
/// snapshot for the response.
///
/// **No cache-invalidation call here, unlike [`apply_overrides_change`]** —
/// a `GeoIP` verdict is never cached (SPEC.md §3.5's own stated reason: it's
/// applied live on every read, cached or fresh, specifically so a
/// country-list change takes effect on the very next lookup with no
/// invalidation logic at all). Swaps via [`AppState::update_geoip_countries`],
/// the single writer this field shares with `apply_admin_reset`, rather
/// than writing the `RwLock` directly.
///
/// `after` is built locally by `compute_new` and never re-read from
/// `state.geoip_countries` — same "provably the exact value just written,
/// not whatever the lock currently holds" discipline
/// [`apply_overrides_change`]'s own doc comment already states.
fn apply_geoip_change<C: DohClient + Sync>(
    state: &AppState<C>,
    compute_new: impl FnOnce(&[String]) -> Result<Vec<String>, ConfigError>,
) -> Result<GeoipCountriesResponse, ConfigError> {
    let persist_guard = state.persist_lock.lock();
    let before = state.geoip_countries.read().as_ref().clone();
    let after = compute_new(&before)?;
    state.update_geoip_countries(after.clone());
    let persisted = state.persist_live_config(&persist_guard, "an admin geoip change");
    Ok(geoip_view(&after, persisted, &state.geoip.read()))
}

/// `POST /admin/geoip/add` (T-77) — method allowlisting happens centrally
/// in [`serve`]'s `ROUTES` check, not re-checked here. Same CSRF gate and
/// body-size cap as `/admin/overrides/add`. An invalid country code is
/// `400` (see [`validate_country_code`]). Idempotent: adding an
/// already-present code is a no-op, not a duplicate entry (mirrors
/// [`crate::overrides::OverrideLists::with_entry_added`]'s own idempotency).
async fn serve_admin_geoip_add<C, B>(req: Request<B>, state: &AppState<C>) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(collected) = limited.collect().await else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    let Ok(request) = serde_json::from_slice::<GeoipCountryRequest>(&collected.to_bytes()) else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    match apply_geoip_change(state, |current| {
        let code = validate_country_code(&request.country)?;
        let mut new_list = current.to_vec();
        if !new_list.iter().any(|c| c == &code) {
            new_list.push(code);
        }
        Ok(new_list)
    }) {
        Ok(response) => json_response(&response),
        Err(err) => bad_request(config_rejection_reason(&err)),
    }
}

/// `POST /admin/geoip/remove` (T-77) — same gates as add. **`country` is
/// validated and normalized the exact same way add's is, not compared
/// as-is** (advisor-caught during this task's own planning): the stored
/// list is always uppercase, so a lowercase or malformed request must be
/// rejected the same way add rejects one, not silently no-op against a
/// case-sensitive match — the same "correct only by an invariant enforced
/// elsewhere" trap `geoip::blocking_country`'s own `eq_ignore_ascii_case`
/// comparison already exists to guard against one layer down. Removal
/// itself is infallible once the code is valid (a not-present code is a
/// no-op, not an error) — mirrors
/// [`crate::overrides::OverrideLists::with_entry_removed`].
async fn serve_admin_geoip_remove<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(collected) = limited.collect().await else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    let Ok(request) = serde_json::from_slice::<GeoipCountryRequest>(&collected.to_bytes()) else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    match apply_geoip_change(state, |current| {
        let code = validate_country_code(&request.country)?;
        Ok(current.iter().filter(|c| **c != code).cloned().collect())
    }) {
        Ok(response) => json_response(&response),
        Err(err) => bad_request(config_rejection_reason(&err)),
    }
}

/// Applies a `POST /admin/rating-filter` update (T-127): validates the list
/// codes, swaps in the new `[rating_filter]` table, wakes `run_topn_updater`
/// so the selection downloads within seconds, and — when the filter ends up
/// **on** after a change that altered `enabled` or `lists` — rebuilds the
/// verdict cache so an already-cached ALLOW can't outlive the tightened
/// bubble until its TTL (cache is step 4, above the filter's step 5). Then
/// persists the whole `resolver_config.toml` (cross-field read, exactly as
/// [`apply_geoip_change`]) and returns the resulting status.
///
/// `state.persist_lock` is held for the whole validate-swap-persist sequence
/// — shared with every other writer of `resolver_config.toml` (see
/// `persist_lock`'s own doc comment). The cache rebuild happens inside that
/// guard too: it is a cheap `Arc` swap, and keeping it there makes "config
/// changed" and "cache cleared" atomic to a concurrent reader. The response
/// is built by [`admin_status`] *after* the guard drops — every field it
/// reports was already committed, and it avoids a blocking watchdog-file read
/// under the lock (the reason [`apply_admin_config`] reads that file first).
fn apply_rating_filter_change<C: DohClient + Sync>(
    state: &AppState<C>,
    update: &RatingFilterConfigUpdate,
) -> Result<AdminStatusResponse, ConfigError> {
    let lists = crate::config::validate_rating_filter_lists(&update.lists)?;
    let new_config = RatingFilterConfig {
        enabled: update.enabled,
        lists,
    };

    let persisted = {
        let persist_guard = state.persist_lock.lock();
        let old_config = state.rating_filter_config_snapshot();
        let changed =
            new_config.enabled != old_config.enabled || new_config.lists != old_config.lists;
        state.update_rating_filter_config(new_config.clone());
        state.wake_rating_filter_refresh();
        // One rule, no asymmetry to explain: clear on any change that leaves
        // the filter on (a turn-on, or a `lists` edit while already on). A
        // no-op POST or a turn-off leaves the cache untouched. `Arc` swap,
        // not `Cache::clear()` — same "a racing query can't tear a
        // half-cleared cache" reasoning as `apply_admin_reset`.
        if new_config.enabled && changed {
            let cache_config = state.cache.read().config;
            *state.cache.write() = Arc::new(CacheState {
                cache: Cache::new(&cache_config),
                config: cache_config,
            });
        }
        state.persist_live_config(&persist_guard, "an admin rating-filter change")
    };
    Ok(admin_status(state, persisted))
}

/// `POST /admin/rating-filter` (T-127) — method allowlisting happens
/// centrally in [`serve`]'s `ROUTES` check. Same CSRF gate and body-size cap
/// as the other admin writes; a malformed list code is `400`
/// ([`crate::config::validate_rating_filter_lists`]).
async fn serve_admin_rating_filter<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(collected) = limited.collect().await else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    let Ok(update) = serde_json::from_slice::<RatingFilterConfigUpdate>(&collected.to_bytes())
    else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    match apply_rating_filter_change(state, &update) {
        Ok(response) => json_response(&response),
        Err(err) => bad_request(config_rejection_reason(&err)),
    }
}

/// Applies a validated `POST /admin/blocklist-bundles` update — mirrors
/// [`apply_rating_filter_change`], **without** a cache-rebuild branch. Not
/// because bundle verdicts aren't cached (that alone wouldn't rule out a
/// stale cached `ALLOW` for a domain a newly-enabled bundle would now
/// block) — it's the pipeline's step *order*: the blocklist bundle is
/// consulted inside `pipeline::overrides_step` (steps 1-2), which runs
/// *before* the step-4 cache read, while the rating filter's own step 5
/// runs *after* it (`pipeline::rating_filter_step`'s own doc: "below the
/// cache read"). A query can therefore never have been cached in a way that
/// bypassed the bundle check, enabled or not, so there is nothing stale to
/// invalidate here.
///
/// `update.sources` is validated only when `Some` — [`crate::config::
/// BlocklistBundlesConfig`]'s own doc: `None` means "track every published
/// source" and is never subject to the known-id check.
fn apply_blocklist_bundles_change<C: DohClient + Sync>(
    state: &AppState<C>,
    update: &BlocklistBundlesConfigUpdate,
) -> Result<AdminStatusResponse, ConfigError> {
    let sources = match &update.sources {
        Some(raw) => Some(crate::config::validate_blocklist_bundle_sources(raw)?),
        None => None,
    };
    let new_config = BlocklistBundlesConfig {
        enabled: update.enabled,
        sources,
    };

    let persisted = {
        let persist_guard = state.persist_lock.lock();
        state.update_blocklist_bundles_config(new_config.clone());
        state.wake_blocklist_bundles_refresh();
        state.persist_live_config(&persist_guard, "an admin blocklist-bundles change")
    };
    Ok(admin_status(state, persisted))
}

/// `POST /admin/blocklist-bundles` (T-218 Фаза 7, Батч 7.4 частина 2) —
/// method allowlisting happens centrally in [`serve`]'s `ROUTES` check. Same
/// CSRF gate and body-size cap as [`serve_admin_rating_filter`]; an unknown
/// source id is `400` ([`crate::config::validate_blocklist_bundle_sources`]).
async fn serve_admin_blocklist_bundles<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(collected) = limited.collect().await else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    let Ok(update) = serde_json::from_slice::<BlocklistBundlesConfigUpdate>(&collected.to_bytes())
    else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    match apply_blocklist_bundles_change(state, &update) {
        Ok(response) => json_response(&response),
        Err(err) => bad_request(config_rejection_reason(&err)),
    }
}

/// Applies a full-replace `[cctld_block]` update (Фаза 5, T-118) — same
/// skeleton as [`apply_blocklist_bundles_change`]/[`apply_geoip_change`]:
/// holds `persist_lock` across validate→swap→persist
/// ([`AppState::persist_live_config`]). No wake call, unlike
/// the blocklist-bundles/rating-filter siblings — this list has no
/// background updater to notify.
fn apply_cctld_block_change<C: DohClient + Sync>(
    state: &AppState<C>,
    update: &CctldBlockConfigUpdate,
) -> Result<AdminStatusResponse, ConfigError> {
    let blocked_codes = validate_cctld_codes(&update.blocked_codes)?;

    let persisted = {
        let persist_guard = state.persist_lock.lock();
        state.update_cctld_block(blocked_codes.clone());
        state.persist_live_config(&persist_guard, "an admin cctld-block change")
    };
    Ok(admin_status(state, persisted))
}

/// T-318: one task's new interval, live-applied then persisted under
/// `persist_lock` (ARCH-09). A task outside [`crate::jobs::Tunable`] or a
/// value outside its bounds is a `400`.
fn apply_job_interval_change<C: DohClient + Sync>(
    state: &AppState<C>,
    update: &crate::jobs::JobIntervalUpdate,
) -> Result<crate::jobs::JobsResponse, AdminErrorReason> {
    let tunable = update
        .id
        .tunable()
        .ok_or(AdminErrorReason::JobNotEditable)?;
    let interval = tunable
        .checked(update.secs)
        .ok_or(AdminErrorReason::JobIntervalOutOfRange)?;
    let persisted = {
        let persist_guard = state.persist_lock.lock();
        state.update_job_intervals(state.job_intervals_snapshot().with(tunable, interval));
        state.persist_live_config(&persist_guard, "an admin job-interval change")
    };
    Ok(state.jobs_response(Some(persisted)))
}

/// `POST /admin/jobs` (T-318) — same CSRF gate and body-size cap as
/// [`serve_admin_cctld_block`].
async fn serve_admin_jobs_update<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(collected) = limited.collect().await else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    let Ok(update) =
        serde_json::from_slice::<crate::jobs::JobIntervalUpdate>(&collected.to_bytes())
    else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    match apply_job_interval_change(state, &update) {
        Ok(response) => json_response(&response),
        Err(reason) => bad_request(reason),
    }
}

/// `POST /admin/cctld-block` (Фаза 5, T-118) — method allowlisting happens
/// centrally in [`serve`]'s `ROUTES` check. Same CSRF gate and body-size cap
/// as [`serve_admin_blocklist_bundles`]; a malformed code is `400`
/// ([`crate::config::validate_cctld_codes`]).
async fn serve_admin_cctld_block<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(collected) = limited.collect().await else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    let Ok(update) = serde_json::from_slice::<CctldBlockConfigUpdate>(&collected.to_bytes()) else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    match apply_cctld_block_change(state, &update) {
        Ok(response) => json_response(&response),
        Err(err) => bad_request(config_rejection_reason(&err)),
    }
}

/// Applies a `[plain_dns]` change (T-305 batch 3b) under `persist_lock`:
/// bind or unbind live ([`AppState::apply_plain_dns`]), then persist. An
/// `enabled: true` whose bind failed is persisted on purpose — the same as a
/// start with that config: `BIND_FAILED` in the status, the next start or
/// toggle tries again.
fn apply_plain_dns_change<C: DohClient + Sync>(
    state: &AppState<C>,
    update: PlainDnsConfigUpdate,
) -> (AdminStatusResponse, Option<tokio::task::JoinSet<()>>) {
    let (persisted, stopped) = {
        let persist_guard = state.persist_lock.lock();
        let stopped = state.apply_plain_dns(update.enabled);
        let persisted = state.persist_live_config(&persist_guard, "an admin plain-dns change");
        (persisted, stopped)
    };
    (admin_status(state, persisted), stopped)
}

/// `POST /admin/plain-dns` (T-305 batch 3b) — same CSRF gate and body cap
/// as [`serve_admin_cctld_block`].
async fn serve_admin_plain_dns<C, B>(req: Request<B>, state: &AppState<C>) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(collected) = limited.collect().await else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    let Ok(update) = serde_json::from_slice::<PlainDnsConfigUpdate>(&collected.to_bytes()) else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    let (status, stopped) = apply_plain_dns_change(state, update);
    // Answer only once the old sockets are closed, so a switch back on
    // right after finds the port free.
    if let Some(mut tasks) = stopped {
        tasks.shutdown().await;
    }
    json_response(&status)
}

/// Applies a consent change (T-286) under `persist_lock`: live-apply, then
/// persist the live config. A failed write still leaves the live change in
/// effect and reads as `persisted: false` — for a withdrawal the client must
/// say so loudly, since the next restart would read the old `true` back.
fn apply_consent_change<C: DohClient + Sync>(
    state: &AppState<C>,
    update: ConsentUpdate,
) -> AdminStatusResponse {
    let persisted = {
        let persist_guard = state.persist_lock.lock();
        state.runtime.write().domain_sharing_consent =
            DomainSharingConsent::from_granted(update.granted);
        let persisted = state.persist_live_config(&persist_guard, "a consent change");
        // Without an app-data dir a restart reads the default (`not_given`),
        // so an unsaved withdrawal there is not undone by anything.
        state.runtime.write().consent_withdrawal_unsaved =
            !update.granted && !persisted && state.persist.paths.is_some();
        persisted
    };
    admin_status(state, persisted)
}

/// `POST /admin/consent` (T-286) — method allowlisting happens centrally in
/// [`serve`]'s `ROUTES` check; same CSRF gate and body-size cap as every
/// other write route.
async fn serve_admin_consent<C, B>(req: Request<B>, state: &AppState<C>) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(collected) = limited.collect().await else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    let Ok(update) = serde_json::from_slice::<ConsentUpdate>(&collected.to_bytes()) else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    json_response(&apply_consent_change(state, update))
}

impl<C: DohClient + Sync> AppState<C> {
    /// Whether the user agreed to send domains to the providers (T-286) —
    /// read by the reachability prober before its baseline heartbeat.
    pub(crate) fn domain_sharing_consent_snapshot(&self) -> bool {
        self.runtime.read().domain_sharing_consent.is_given()
    }
}

/// Why `POST /admin/query-log-policy` refused an update (T-291).
#[derive(Debug, PartialEq, Eq)]
enum QueryLogPolicyRejection {
    /// A window past 24 h with `persist: false` — it would silently end at
    /// the next restart (every boot, for this app), so the route refuses it;
    /// a hand-edited file may still choose it.
    RetentionNeedsDisk,
}

/// Validates and applies a query-log policy change (T-291) under
/// `persist_lock`: live-apply (trim, erase or key fetch), then persist the
/// live config. A failed erase or config write both read as `persisted:
/// false`; the disk health in the response says which.
fn apply_query_log_policy_change<C: DohClient + Sync>(
    state: &AppState<C>,
    update: QueryLogPolicyUpdate,
) -> Result<AdminStatusResponse, QueryLogPolicyRejection> {
    if update.retention.needs_disk() && !update.persist {
        return Err(QueryLogPolicyRejection::RetentionNeedsDisk);
    }
    let persisted = {
        let persist_guard = state.persist_lock.lock();
        let applied = state.set_query_log_policy(QueryLogPolicy {
            retention: update.retention,
            persist: update.persist,
        });
        let saved = state.persist_live_config(&persist_guard, "an admin query-log policy change");
        if let Err(err) = &applied {
            tracing::warn!("could not erase the persisted query log: {err}");
        }
        applied.is_ok() && saved
    };
    Ok(admin_status(state, persisted))
}

/// `POST /admin/query-log-policy` (T-291) — method allowlisting happens
/// centrally in [`serve`]'s `ROUTES` check. Same CSRF gate and body-size cap
/// as [`serve_admin_cctld_block`].
async fn serve_admin_query_log_policy<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(collected) = limited.collect().await else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    let Ok(update) = serde_json::from_slice::<QueryLogPolicyUpdate>(&collected.to_bytes()) else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    match apply_query_log_policy_change(state, update) {
        Ok(response) => json_response(&response),
        Err(QueryLogPolicyRejection::RetentionNeedsDisk) => {
            bad_request(AdminErrorReason::QueryLogRetentionNeedsDisk)
        }
    }
}

/// Builds the current [`MaxmindCredentialsView`] from the stored credentials
/// (T-162) — shared by the GET route and the two mutating routes' echo-back.
/// A missing app-data dir or no stored credentials read as `configured:
/// false`. `check` is always [`MaxmindCredentialCheck::Skipped`] here — only
/// `POST` runs the probe. `refresh_health` reflects the live
/// `AppState::maxmind_health` (T-163).
fn maxmind_view<C: DohClient + Sync>(
    state: &AppState<C>,
    persisted: bool,
) -> MaxmindCredentialsView {
    let account_id = state
        .persist
        .paths
        .as_ref()
        .and_then(|paths| {
            geoip_credentials::load(&paths.app_data_dir())
                .ok()
                .flatten()
        })
        .map(|creds| creds.account_id);
    MaxmindCredentialsView {
        configured: account_id.is_some(),
        account_id,
        check: MaxmindCredentialCheck::Skipped,
        refresh_health: state.maxmind_health_snapshot().into(),
        persisted,
    }
}

/// Maps [`check_maxmind_credentials`]'s coarse `Result` onto the wire enum —
/// `401`/`403` is the one actionable case (`Rejected`), everything else the
/// operator can't fix by retyping the key (`Unverified`).
fn credential_check(result: &Result<(), GeoipUpdateError>) -> MaxmindCredentialCheck {
    match result {
        Ok(()) => MaxmindCredentialCheck::Verified,
        Err(GeoipUpdateError::MaxmindAuthRejected) => MaxmindCredentialCheck::Rejected,
        Err(_) => MaxmindCredentialCheck::Unverified,
    }
}

/// `/admin/geoip/maxmind` (T-162) — one handler for both methods (like
/// [`serve_dns_query`]), branching on `req.method()`; the `ROUTES` table
/// already rejected anything but `GET`/`POST` before this runs.
///
/// - `GET`: read-only, no CSRF gate — the current [`MaxmindCredentialsView`]
///   (never the license key).
/// - `POST`: same CSRF gate and body-size cap as `/admin/geoip/add`. Stores
///   the credentials in the OS credential store **first**, then runs one
///   authenticated probe against `MaxMind` and reports the outcome in
///   [`MaxmindCredentialsView::check`]. A blank field is `400`; a failed store
///   write is `persisted: false` in the body (the recurring "surface a
///   failed save" rule), never a `5xx`. On success the new credentials become
///   the live `GeoIP` source and the background updater is woken — no
///   `dnsqb-service` restart needed (T-163).
async fn serve_admin_geoip_maxmind<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if req.method() == Method::GET {
        return json_response(&maxmind_view(state, true));
    }

    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(collected) = limited.collect().await else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    let Ok(request) = serde_json::from_slice::<MaxmindCredentialsRequest>(&collected.to_bytes())
    else {
        return bad_request(AdminErrorReason::MalformedBody);
    };

    let Some(paths) = state.persist.paths.as_ref() else {
        // No app-data dir — nothing to persist to, and the credentials file
        // *is* the state (no live-apply half like `apply_geoip_change` has).
        return json_response(&MaxmindCredentialsView {
            configured: false,
            account_id: Some(request.account_id),
            check: MaxmindCredentialCheck::Skipped,
            refresh_health: state.maxmind_health_snapshot().into(),
            persisted: false,
        });
    };

    // T-163 closing review: hold `geoip_source_lock` across store →
    // read-back → `update_geoip_source` so a concurrent `/admin/reset` can't
    // interleave and clobber the source. Dropped before the credential
    // probe's `.await` (the `parking_lot` guard is `!Send`); the probe
    // doesn't touch the source.
    let save_outcome = {
        let _geoip_source_guard = state.geoip_source_lock.lock();
        let outcome = geoip_credentials::save(
            &paths.app_data_dir(),
            &request.account_id,
            &request.license_key,
        );
        if outcome.is_ok() {
            // The stored credentials are now the live GeoIP source. Read them
            // back (also a store round-trip check) and wake the updater so
            // the new key is used within seconds, no restart. A read-back
            // miss here is not fatal — it just leaves the previous source
            // until the next reset/restart.
            match geoip_credentials::load(&paths.app_data_dir()) {
                Ok(Some(creds)) => {
                    state.update_geoip_source(GeoipSource::Maxmind(creds));
                    state.wake_geoip_refresh();
                }
                other => tracing::warn!(
                    "MaxMind credentials saved but not readable back for runtime pickup: {other:?}"
                ),
            }
        }
        outcome
    };

    match save_outcome {
        Err(CredentialsError::Malformed) => bad_request(AdminErrorReason::MalformedCredentials),
        Err(err) => {
            tracing::warn!("failed to persist MaxMind credentials to the store: {err}");
            json_response(&MaxmindCredentialsView {
                configured: false,
                account_id: Some(request.account_id),
                check: MaxmindCredentialCheck::Skipped,
                refresh_health: state.maxmind_health_snapshot().into(),
                persisted: false,
            })
        }
        Ok(()) => {
            // A one-off, operator-initiated outbound call — not the
            // status-poll hot path the "don't rebuild a TLS client 30x/min"
            // concern (T-149) was about. Talks to the public
            // `download.maxmind.com`, so no cert pinning.
            let check = match crate::http_client::public_https_client(state.resolver_mode()) {
                Ok(client) => credential_check(
                    &check_maxmind_credentials(&client, &request.account_id, &request.license_key)
                        .await,
                ),
                Err(_) => MaxmindCredentialCheck::Unverified,
            };
            json_response(&MaxmindCredentialsView {
                configured: true,
                account_id: Some(request.account_id),
                check,
                refresh_health: state.maxmind_health_snapshot().into(),
                persisted: true,
            })
        }
    }
}

/// `POST /admin/geoip/maxmind/clear` (T-162) — same gate; deletes the stored
/// credentials, reverting to the default DB-IP Lite source and waking the
/// background updater immediately (T-163). A missing entry is not an error.
async fn serve_admin_geoip_maxmind_clear<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    if limited.collect().await.is_err() {
        return bad_request(AdminErrorReason::MalformedBody);
    }
    // T-163 closing review: `geoip_source_lock` across clear →
    // `update_geoip_source` for the same reason the POST route holds it —
    // ordering against a concurrent `/admin/reset`. All sync, no `.await`
    // inside.
    let persisted = {
        let _geoip_source_guard = state.geoip_source_lock.lock();
        let persisted = match state.persist.paths.as_ref() {
            Some(paths) => match geoip_credentials::clear(&paths.app_data_dir()) {
                Ok(()) => true,
                Err(err) => {
                    tracing::warn!("failed to remove stored MaxMind credentials: {err}");
                    false
                }
            },
            None => false,
        };
        // Back to the default source (T-226(б): user-country) as the live
        // source, effective now.
        state.update_geoip_source(GeoipSource::UserCountry);
        state.wake_geoip_refresh();
        persisted
    };
    json_response(&MaxmindCredentialsView {
        configured: false,
        account_id: None,
        check: MaxmindCredentialCheck::Skipped,
        refresh_health: state.maxmind_health_snapshot().into(),
        persisted,
    })
}

/// Builds the current [`crate::admin::ProvidersResponse`] from `entries` (T-72/T-73) —
/// shared by `GET /admin/providers` and the three mutating routes' echo-back.
fn providers_view(entries: &[ProviderEntry], persisted: bool) -> crate::admin::ProvidersResponse {
    let enabled_count = entries.iter().filter(|entry| entry.enabled).count();
    crate::admin::ProvidersResponse {
        active: entries.iter().map(crate::admin::ProviderView::of).collect(),
        available_presets: all_builtin_presets()
            .iter()
            .map(|spec| crate::admin::ProviderView {
                id: spec.id.clone(),
                display_name: spec.display_name.clone(),
                doh_url: spec.doh_url.clone(),
                category: spec.category,
                block_signature: spec.block_signature,
                enabled: false,
                is_builtin: true,
            })
            .collect(),
        // enabled voters + 1 baseline resolver — the fan-out the user's
        // browsing history is exposed to (CLAUDE.md: keep this visible).
        third_party_count: enabled_count + 1,
        filtering_active: enabled_count > 0,
        // T-204: the basic-view category folds + master-switch guard, computed
        // here so `main.js` renders them rather than re-deriving the logic.
        category_states: category_filter_views(entries),
        master_switch_targets: master_switch_targets(entries),
        persisted,
    }
}

/// A refused `/admin/providers/*` request: a non-`400` status (`415`, the
/// `500` invariant break) or a `400` with its reason (T-280).
enum ProviderRejection {
    Status(StatusCode),
    BadRequest(AdminErrorReason),
}

impl ProviderRejection {
    fn into_response(self) -> Response<Full<Bytes>> {
        match self {
            Self::Status(code) => status_response(code),
            Self::BadRequest(reason) => bad_request(reason),
        }
    }
}

/// Applies `compute` to the live voter list (T-72/T-73), swaps the result in,
/// re-serializes `resolver_config.toml` (reading the other live fields first,
/// same cross-field discipline as `apply_geoip_change`), and returns the
/// fresh view. Shares `state.persist_lock` with every other
/// `resolver_config.toml` writer. `Err` is a rejected request, surfaced as
/// its reason only (T-280), never the submitted id or URL.
fn apply_provider_change<C, F>(
    state: &AppState<C>,
    compute: F,
) -> Result<crate::admin::ProvidersResponse, ProviderRejection>
where
    C: DohClient + Sync,
    F: FnOnce(Vec<ProviderEntry>) -> Result<Vec<ProviderEntry>, ProviderRejection>,
{
    let persist_guard = state.persist_lock.lock();
    let before = state.providers_snapshot();
    let after = compute(before.clone())?;
    if after != before {
        // A changed voter set can flip a cached quorum verdict in either
        // direction (a disabled voter's BLOCK no longer applies; a newly
        // enabled voter's BLOCK isn't reflected in an old cached ALLOW) — the
        // cache holds no per-entry record of which voters produced it, so a
        // full clear is the only correct invalidation here (same primitive
        // `/admin/reset` already exposes manually; found live in smoke-testing
        // 2026-09-22 — a disabled category's cached BLOCK persisted for its
        // full `block_verdict_ttl_secs`, up to 24h, with no way to tell the
        // user why the "off" toggle didn't take effect).
        state.cache.read().cache.clear();
    }
    state.update_providers(after.clone());
    let persisted = state.persist_live_config(&persist_guard, "an admin provider change");
    Ok(providers_view(&after, persisted))
}

/// `GET /admin/providers` (T-72/T-73) — read-only, no CSRF gate (same as
/// `GET /admin/geoip`).
fn serve_admin_providers<C: DohClient + Sync>(state: &AppState<C>) -> Response<Full<Bytes>> {
    json_response(&providers_view(&state.providers_snapshot(), true))
}

/// Shared CSRF-gate + body-cap + JSON-decode preamble for the three
/// `/admin/providers/*` POST routes — returns the decoded body, or `Err` with
/// the HTTP status to send back instead.
async fn read_provider_body<B, T>(req: Request<B>) -> Result<T, ProviderRejection>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    T: serde::de::DeserializeOwned,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return Err(ProviderRejection::Status(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ));
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(collected) = limited.collect().await else {
        return Err(ProviderRejection::BadRequest(
            AdminErrorReason::MalformedBody,
        ));
    };
    serde_json::from_slice::<T>(&collected.to_bytes())
        .map_err(|_| ProviderRejection::BadRequest(AdminErrorReason::MalformedBody))
}

/// `POST /admin/providers/add` (T-72/T-73) — a built-in preset (`{id}` only)
/// or a custom `https` endpoint (`id` + `url` + `display_name` + `category`).
/// A malformed request, a duplicate id, an invalid id shape, or a
/// non-public/non-`https` URL is `400` (payload-free).
async fn serve_admin_providers_add<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let request: crate::admin::ProviderAddRequest = match read_provider_body(req).await {
        Ok(request) => request,
        Err(rejection) => return rejection.into_response(),
    };
    let result = apply_provider_change(state, |mut entries| {
        if !crate::upstream::is_valid_provider_id(&request.id) {
            return Err(ProviderRejection::BadRequest(
                AdminErrorReason::InvalidProviderId,
            ));
        }
        if entries.iter().any(|entry| entry.spec.id == request.id) {
            return Err(ProviderRejection::BadRequest(
                AdminErrorReason::DuplicateProviderId,
            ));
        }
        let spec = if let Some(preset) = builtin_preset(&request.id) {
            preset
        } else {
            let (Some(url), Some(display_name), Some(category)) = (
                request.url.as_deref(),
                request.display_name.as_deref(),
                request.category,
            ) else {
                return Err(ProviderRejection::BadRequest(
                    AdminErrorReason::IncompleteCustomProvider,
                ));
            };
            if crate::upstream::validate_provider_url(url).is_err() {
                return Err(ProviderRejection::BadRequest(
                    AdminErrorReason::InvalidProviderUrl,
                ));
            }
            ProviderSpec {
                id: request.id.clone(),
                display_name: display_name.to_string(),
                doh_url: url.to_string(),
                category,
                block_signature: request
                    .block_signature
                    .unwrap_or(BlockSignature::NullIpOrNxdomain),
            }
        };
        entries.push(ProviderEntry {
            spec,
            enabled: true,
        });
        Ok(entries)
    });
    match result {
        Ok(response) => json_response(&response),
        Err(rejection) => rejection.into_response(),
    }
}

/// `POST /admin/providers/remove` (T-72/T-73) — a **custom** entry only; a
/// built-in preset can only be disabled (`400` if `id` names one, or names
/// nothing configured).
async fn serve_admin_providers_remove<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let request: crate::admin::ProviderRemoveRequest = match read_provider_body(req).await {
        Ok(request) => request,
        Err(rejection) => return rejection.into_response(),
    };
    let result = apply_provider_change(state, |mut entries| {
        if builtin_preset(&request.id).is_some() {
            return Err(ProviderRejection::BadRequest(
                AdminErrorReason::BuiltinProviderNotRemovable,
            ));
        }
        let before = entries.len();
        entries.retain(|entry| entry.spec.id != request.id);
        if entries.len() == before {
            return Err(ProviderRejection::BadRequest(
                AdminErrorReason::UnknownProvider,
            ));
        }
        Ok(entries)
    });
    match result {
        Ok(response) => json_response(&response),
        Err(rejection) => rejection.into_response(),
    }
}

/// `POST /admin/providers/set-enabled` (T-72/T-73) — toggles one configured
/// entry (`400` if `id` isn't configured).
async fn serve_admin_providers_set_enabled<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let request: crate::admin::ProviderSetEnabledRequest = match read_provider_body(req).await {
        Ok(request) => request,
        Err(rejection) => return rejection.into_response(),
    };
    let result = apply_provider_change(state, |mut entries| {
        let Some(entry) = entries.iter_mut().find(|entry| entry.spec.id == request.id) else {
            return Err(ProviderRejection::BadRequest(
                AdminErrorReason::UnknownProvider,
            ));
        };
        entry.enabled = request.enabled;
        Ok(entries)
    });
    match result {
        Ok(response) => json_response(&response),
        Err(rejection) => rejection.into_response(),
    }
}

/// `POST /admin/providers/set-category-enabled` (T-176) — enables or disables
/// every configured voter in one [`crate::upstream::Category`] in a **single**
/// `resolver_config.toml` write (all-or-nothing), so the basic-view category
/// toggle can't leave a half-applied state on disk the way N separate
/// `set-enabled` calls could (the recurring persist bug class:
/// T-57/T-139/T-149/T-47/T-77). Switching on an *empty* `ADULT_CONTENT` (the
/// first-run default has no adult voter) adds
/// [`EMPTY_ADULT_CATEGORY_DEFAULT_PRESET`] in the same transaction; the other
/// two categories always carry their `DEFAULT_PROVIDER_IDS` voters and
/// built-ins can't be removed, so they are never empty. `500` only if that
/// preset has gone missing from `BUILTIN_PRESETS` (an internal invariant
/// break, not a client error). Same CSRF gate / body cap as the other
/// `/admin/providers/*` routes.
async fn serve_admin_providers_set_category_enabled<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let request: crate::admin::SetCategoryEnabledRequest = match read_provider_body(req).await {
        Ok(request) => request,
        Err(rejection) => return rejection.into_response(),
    };
    let result = apply_provider_change(state, |mut entries| {
        let has_any = entries
            .iter()
            .any(|entry| entry.spec.category == request.category);
        if !has_any && request.enabled {
            let Some(spec) = builtin_preset(EMPTY_ADULT_CATEGORY_DEFAULT_PRESET) else {
                return Err(ProviderRejection::Status(StatusCode::INTERNAL_SERVER_ERROR));
            };
            // The constant and its category must agree — a future edit that
            // points it at a non-adult preset would otherwise misfile it into
            // whatever empty category was toggled. Reject rather than guess.
            if spec.category != request.category {
                return Err(ProviderRejection::BadRequest(
                    AdminErrorReason::InvalidValue,
                ));
            }
            entries.push(ProviderEntry {
                spec,
                enabled: true,
            });
            return Ok(entries);
        }
        // An empty category being switched *off* falls through here and the
        // filter matches nothing — an idempotent no-op that just echoes the
        // current list.
        for entry in entries
            .iter_mut()
            .filter(|entry| entry.spec.category == request.category)
        {
            entry.enabled = request.enabled;
        }
        Ok(entries)
    });
    match result {
        Ok(response) => json_response(&response),
        Err(rejection) => rejection.into_response(),
    }
}

/// `GET /admin/log`'s default result cap (T-54) — a value a user actually
/// reads in one screen, not the whole ring (up to [`crate::query_log::MAX_LOG_ENTRIES`]): every other
/// input/output boundary in this crate is explicitly bounded, and a JSON
/// response whose size scales with live user traffic is no exception
/// (advisor-caught during planning). A client may ask for more via `?limit=`,
/// up to [`MAX_LOG_LIMIT`].
const DEFAULT_LOG_LIMIT: usize = 200;
/// The hard cap `?limit=` can't exceed. Once the ring buffer itself (T-291:
/// up to 100 000 entries) — now an explicit page size: older entries are
/// reached through `?before_seq=`, never one unbounded response.
pub(crate) const MAX_LOG_LIMIT: usize = 1000;

/// `GET /admin/log`'s parsed query-string facets (T-54) — mirrors
/// [`LogFilter`]'s three fields plus the result-count cap above. Derives
/// `Debug` for test-failure messages only — `domain_contains` carries
/// caller-supplied search text, so (same discipline as [`LogEntry`]) never
/// pass a `LogQuery` to `tracing`/a diagnostic-log context.
#[derive(Debug, Default)]
struct LogQuery {
    domain_contains: Option<String>,
    decision: Option<Decision>,
    /// Raw `?voter=` value, still unvalidated here (T-72/T-73 — the set of
    /// valid provider ids is runtime state `parse_log_query` has no access
    /// to). [`serve_admin_log`] checks it against the configured + built-in
    /// preset ids and returns `400` on a value matching neither, staying
    /// payload-free (the raw text is never echoed back).
    voter: Option<String>,
    limit: usize,
    /// T-291 `?before_seq=` — only entries that arrived before the one with
    /// this `LogEntryView::seq`, so a pager can ask for the next older page.
    before_seq: Option<u64>,
}

/// A malformed `GET /admin/log` query string — closed and coarse (no
/// arbitrary client-supplied text echoed back), same discipline as
/// [`DohRequestError`]/`overrides::InvalidReason`.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
enum LogQueryError {
    /// A `domain_contains` value wasn't valid percent-encoded UTF-8.
    #[error("domain_contains is not valid percent-encoded UTF-8")]
    BadEncoding,
    /// `decision` was present but didn't match any [`Decision`] variant's
    /// wire name. Never silently treated as "no filter" (`None`, i.e. the
    /// facet's own `ALL`) - a typo'd `?decision=BLOCKD` must not silently
    /// widen a request for blocked-only entries into every entry
    /// (advisor-caught during planning, the same class of trap T-148's
    /// disabled-provider-defaults-to-`TimedOut` bug already named for this
    /// crate).
    #[error("decision does not match a known value")]
    UnknownDecision,
    /// Same reasoning as `UnknownDecision`, for `voter`.
    #[error("voter does not match a known provider identifier")]
    UnknownVoter,
    /// `limit` was present but didn't parse as a positive integer, or parsed
    /// as `0` — a request for zero results isn't a meaningful "give me
    /// fewer," it's almost certainly a client bug (an empty/`0`-valued form
    /// field), so it's rejected the same as a non-numeric value rather than
    /// silently returning an empty, indistinguishable-from-"no matches"
    /// success (advisor-caught on the closing review of this route).
    #[error("limit is not a valid positive integer")]
    BadLimit,
    /// `before_seq` was present but not a non-negative integer (T-291).
    #[error("before_seq is not a valid sequence number")]
    BadBefore,
}

/// Parses `GET /admin/log`'s raw query string (RFC 3986 `application/
/// x-www-form-urlencoded`-style `key=value&key2=value2` pairs, percent-
/// decoded per key) into a [`LogQuery`]. `None`/an absent query string is
/// "no filters, default limit" - the same "missing means default, present-
/// but-wrong means 400" split [`LogQueryError`]'s own doc comments describe
/// per field.
fn parse_log_query(query_string: Option<&str>) -> Result<LogQuery, LogQueryError> {
    let mut parsed = LogQuery {
        limit: DEFAULT_LOG_LIMIT,
        ..LogQuery::default()
    };
    let Some(query_string) = query_string else {
        return Ok(parsed);
    };
    for pair in query_string.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, raw_value) = pair.split_once('=').unwrap_or((pair, ""));
        let value = percent_encoding::percent_decode_str(raw_value)
            .decode_utf8()
            .map_err(|_| LogQueryError::BadEncoding)?;
        match key {
            "domain_contains" => parsed.domain_contains = Some(value.into_owned()),
            "decision" => {
                parsed.decision = Some(match value.as_ref() {
                    "ALLOWED" => Decision::Allowed,
                    "BLOCKED" => Decision::Blocked,
                    "FAILED" => Decision::Failed,
                    _ => return Err(LogQueryError::UnknownDecision),
                });
            }
            "voter" => {
                if value.is_empty() {
                    return Err(LogQueryError::UnknownVoter);
                }
                parsed.voter = Some(value.into_owned());
            }
            "limit" => {
                let limit = value
                    .parse::<usize>()
                    .map_err(|_| LogQueryError::BadLimit)?;
                if limit == 0 {
                    return Err(LogQueryError::BadLimit);
                }
                parsed.limit = limit.min(MAX_LOG_LIMIT);
            }
            "before_seq" => {
                parsed.before_seq =
                    Some(value.parse::<u64>().map_err(|_| LogQueryError::BadBefore)?);
            }
            // An unrecognized key is ignored, not fatal - forward-compatible
            // with a future UI param this route doesn't know about yet,
            // unlike an unrecognized *value* for a key this route does
            // recognize (see LogQueryError's own doc comments for why those
            // two cases are handled differently).
            _ => {}
        }
    }
    Ok(parsed)
}

/// `GET /admin/log` (T-54) — method allowlisting happens centrally in
/// [`serve`]'s `ROUTES` check, not re-checked here. Read-only, no CSRF gate
/// needed (same as `GET /admin/status`/`GET /admin/overrides`). A malformed
/// query string is `400`, never silently widened to "no filter" (see
/// [`LogQueryError`]).
fn serve_admin_log<C: DohClient + Sync>(
    query_string: Option<&str>,
    state: &AppState<C>,
) -> Response<Full<Bytes>> {
    let Ok(parsed) = parse_log_query(query_string) else {
        // Coarse, static label — a `?domain_contains=` substring must never
        // reach a log line (SPEC.md, Наскрізні вимоги). `LogQueryError`'s own
        // messages are fixed strings, but the label doesn't lean on that.
        tracing::debug!("admin log query parse failed");
        return bad_request(AdminErrorReason::InvalidLogQuery);
    };
    // Validate `?voter=` against the ids a log entry could plausibly carry:
    // currently-configured voters plus every built-in preset — so a preset
    // that was toggled off (still in `all_builtin_presets`) stays filterable
    // against its historical rows. A *removed custom* id matches neither and
    // is rejected 400; its historical rows become unfilterable by voter (a
    // stated limitation, CLAUDE.md — not worth a full log scan for the id).
    // A value matching neither is otherwise a typo → 400, never silently
    // narrowed to an empty result.
    if let Some(voter) = parsed.voter.as_deref() {
        let known = state
            .providers
            .read()
            .iter()
            .any(|entry| entry.spec.id == voter)
            || all_builtin_presets()
                .iter()
                .any(|preset| preset.id == voter);
        if !known {
            return bad_request(AdminErrorReason::UnknownProvider);
        }
    }
    let filter = LogFilter {
        domain_contains: parsed.domain_contains.as_deref(),
        decision: parsed.decision,
        voter: parsed.voter.as_deref(),
    };
    // The *newest* `limit` matches older than `before` (oldest-first in the
    // page) — `QueryLog::search` walks from the tail, so a filter matching
    // most of a 100 000-entry window still clones only `limit` entries.
    let page = state
        .query_log
        .search(SystemTime::now(), &filter, parsed.limit, parsed.before_seq);
    json_response(&LogQueryResponse {
        entries: page
            .entries
            .iter()
            .map(|paged| LogEntryView {
                seq: paged.seq,
                ..LogEntryView::from_entry(&paged.entry)
            })
            .collect(),
        truncated: page.truncated,
    })
}

/// `POST /admin/log/clear` (T-54) — same CSRF gate and body-size cap as
/// every other admin `POST`. No body fields to parse (same `{}`-body
/// convention `AdminClient::reset`/`shutdown` already use); the body is
/// still bounded and read, not ignored outright, so an oversized body is
/// rejected the same way every other admin `POST` rejects one, not silently
/// accepted because this route happens not to need it.
async fn serve_admin_log_clear<C, B>(req: Request<B>, state: &AppState<C>) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    if limited.collect().await.is_err() {
        return bad_request(AdminErrorReason::MalformedBody);
    }
    // T-291: a cleared log is erased from disk too; a failed erase is a 500
    // so the card says so instead of showing "cleared".
    match state.clear_query_log() {
        Ok(()) => status_response(StatusCode::OK),
        Err(err) => {
            tracing::warn!("could not erase the persisted query log: {err}");
            status_response(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

/// `POST /admin/request-remove-all` (хвиля 14, T-268) — the `/admin/ui`
/// danger-zone button. Removes nothing itself: it writes
/// `lifecycle::remove-all.flag`, and the running tray shows its own native
/// confirm and then runs the same «Повністю видалити» path as its menu item
/// (stop the app, clear the cert + secrets, wipe app-data, open Windows
/// Settings) — one name, one action. The service still manages no processes
/// (DECISIONS.md T-195): with no live tray it answers `TRAY_NOT_RUNNING` and
/// writes nothing. Same CSRF gate and body-size cap as every other admin
/// `POST`; no config file touched, so no `persist_lock`.
async fn serve_admin_request_remove_all<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    if limited.collect().await.is_err() {
        return bad_request(AdminErrorReason::MalformedBody);
    }
    let Some(app_data_dir) = state.persist.paths.as_ref().map(PersistPaths::app_data_dir) else {
        return status_response(StatusCode::SERVICE_UNAVAILABLE);
    };
    let outcome = tokio::task::spawn_blocking(move || {
        let tray_alive = tray_is_running(&app_data_dir);
        request_remove_all(&app_data_dir, tray_alive)
    })
    .await;
    match outcome {
        Ok(Ok(outcome)) => json_response(&RemoveAllRequestResponse { outcome }),
        Ok(Err(err)) => {
            tracing::warn!("could not write the remove-all request flag: {err}");
            status_response(StatusCode::INTERNAL_SERVER_ERROR)
        }
        Err(err) => {
            tracing::warn!("remove-all request task failed: {err}");
            status_response(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

/// How often `POST /admin/selftest` may send its live query out: one run asks
/// every enabled provider and the baseline once, like one browser lookup.
const SELFTEST_LIVE_INTERVAL: Duration = Duration::from_secs(30);

/// `POST /admin/selftest`'s body: `{}`, nothing else.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SelftestRequest {}

/// How long a run that would send the live query must still wait; `None`:
/// it may go. A run that stays on this machine never waits.
fn selftest_wait(
    last_live: Option<tokio::time::Instant>,
    now: tokio::time::Instant,
    sends_live: bool,
) -> Option<Duration> {
    let last = last_live.filter(|_| sends_live)?;
    let ready = last + SELFTEST_LIVE_INTERVAL;
    (ready > now).then(|| ready - now)
}

/// `POST /admin/selftest` (T-314): the checks of `dnsqb-service selftest`,
/// run by the service itself. 409 while a run is going, 429 + `Retry-After`
/// within [`SELFTEST_LIVE_INTERVAL`] of a run that queried the providers. A
/// failed check is still a 200: the route worked, the installation did not.
async fn serve_admin_selftest<C, B>(req: Request<B>, state: &AppState<C>) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    let Ok(body) = limited.collect().await else {
        return bad_request(AdminErrorReason::MalformedBody);
    };
    if serde_json::from_slice::<SelftestRequest>(&body.to_bytes()).is_err() {
        return bad_request(AdminErrorReason::MalformedBody);
    }
    let Ok(mut last_live) = state.selftest.try_lock() else {
        return status_response(StatusCode::CONFLICT);
    };
    let facts = selftest_facts(state);
    let sends_live = crate::selftest::sends_live_query(&facts);
    let now = tokio::time::Instant::now();
    if let Some(wait) = selftest_wait(*last_live, now, sends_live) {
        let mut response = status_response(StatusCode::TOO_MANY_REQUESTS);
        let secs = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, http::HeaderValue::from(secs.max(1)));
        return response;
    }
    let Ok(marker) = crate::selftest::random_marker() else {
        return status_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let _marked = SelftestMarkerGuard::set(&state.selftest_marker, marker.clone());
    // Set before the run, so a client that hangs up after the query went out
    // still started the interval; restored below when nothing went out.
    let previous = *last_live;
    if sends_live {
        *last_live = Some(now);
    }
    let collected = crate::selftest::collect_in_service(facts, &marker, |label| {
        let filter = LogFilter {
            domain_contains: Some(label),
            decision: None,
            voter: None,
        };
        state
            .query_log
            .search(SystemTime::now(), &filter, 1, None)
            .entries
            .first()
            .map(|paged| LogEntryView::from_entry(&paged.entry))
    })
    .await;
    let inputs = match collected {
        Ok(inputs) => inputs,
        Err(err) => {
            *last_live = previous;
            tracing::warn!("selftest: the local checks did not finish: {err}");
            return status_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    if inputs.live.is_none() {
        *last_live = previous;
    }
    drop(last_live);
    let (checks, _) = crate::selftest::evaluate(&inputs);
    json_response(&crate::admin::SelftestResponse {
        checks: checks
            .into_iter()
            .map(crate::selftest::Check::into_view)
            .collect(),
    })
}

/// Holds a run's marker in [`AppState`] for exactly as long as the run: the
/// slot is cleared on drop, so a run the client abandons leaves no marker.
struct SelftestMarkerGuard<'a> {
    slot: &'a parking_lot::Mutex<Option<String>>,
}

impl<'a> SelftestMarkerGuard<'a> {
    fn set(slot: &'a parking_lot::Mutex<Option<String>>, marker: String) -> Self {
        *slot.lock() = Some(marker);
        Self { slot }
    }
}

impl Drop for SelftestMarkerGuard<'_> {
    fn drop(&mut self) {
        *self.slot.lock() = None;
    }
}

/// How a `/dns-query` request arrived: [`Transport::SelfTest`] only when it
/// carries the marker of the run going on now, so no outside client can
/// hide its queries from the "browser connected" signal for longer than a
/// run it can't see the marker of.
fn doh_transport<C: DohClient + Sync>(headers: &http::HeaderMap, state: &AppState<C>) -> Transport {
    let Some(sent) = headers.get(crate::admin::SELFTEST_MARKER_HEADER) else {
        return Transport::Doh;
    };
    match state.selftest_marker.lock().as_deref() {
        Some(marker) if marker.as_bytes() == sent.as_bytes() => Transport::SelfTest,
        _ => Transport::Doh,
    }
}

/// What a `/admin/selftest` run reads from `state` before it starts.
fn selftest_facts<C: DohClient + Sync>(state: &AppState<C>) -> crate::selftest::ServiceFacts {
    crate::selftest::ServiceFacts {
        status: admin_status(state, true),
        app_data: state.persist.paths.as_ref().map(PersistPaths::app_data_dir),
        server_edition: state.edition() == crate::admin::EditionView::Server,
        cert_trust: state.cert_trust_snapshot(),
        overrides: overrides_view(&state.overrides.read().lists, true),
        forwarder_suffixes: state.live_resolver_config().local_forwarder.suffixes,
    }
}

/// The request half of [`serve_admin_request_remove_all`], with the tray's
/// liveness passed in: no live tray → nothing written, since no one would
/// consume the flag and a later tray must never find a pending request.
fn request_remove_all(
    app_data_dir: &Path,
    tray_alive: bool,
) -> std::io::Result<RemoveAllRequestOutcomeView> {
    if !tray_alive {
        return Ok(RemoveAllRequestOutcomeView::TrayNotRunning);
    }
    crate::lifecycle::set_remove_all_flag(app_data_dir)?;
    tracing::info!("full removal requested from /admin/ui; waiting for the tray's confirm");
    Ok(RemoveAllRequestOutcomeView::Requested)
}

/// A live, identity-matching `dnsqb-tray` holds `tray.pid` — the same check
/// `watchdog::launcher::ensure_sibling_running` makes before a spawn.
fn tray_is_running(app_data_dir: &Path) -> bool {
    crate::watchdog::instance::read_pid_file(app_data_dir, crate::watchdog::instance::Role::Tray)
        .is_ok_and(|record| {
            crate::watchdog::pid_check::verify_pid_alive(record.pid, &record.exe_path)
                == crate::watchdog::pid_check::PidCheck::Alive
        })
}

/// `<app-data>/cert.pem`, when this service has a persisted config location at
/// all — it always does in a real deployment (the cert it serves TLS with
/// lives there); an in-memory test [`AppState`] does not.
fn cert_pem_path<C: DohClient + Sync>(state: &AppState<C>) -> Option<PathBuf> {
    state
        .persist
        .paths
        .as_ref()
        .map(PersistPaths::app_data_dir)
        .map(|dir| dir.join("cert.pem"))
}

/// `GET /admin/cert-status` (T-188) — is the local `cert.pem` the certificate
/// currently trusted in `CurrentUser\Root`? Read-only, no CSRF gate (same as
/// `GET /admin/status`). Method allowlisting happens centrally in [`serve`]'s
/// `ROUTES` check.
///
/// Since T-211 this is a pure read of [`AppState::cert_trust_snapshot`] — the
/// cache the background `cert_watch::run_cert_trust_watch` poll (and a
/// synchronous poke from `/admin/install-cert`) keeps warm — so it no longer spawns a
/// `certutil` process per call, which is why it's no longer in
/// `FUZZ_EXCLUDED_ROUTES`.
///
/// Three-state on the wire, never a bare bool: [`crate::trust_store::is_trusted`]'s
/// contract says an unreadable `cert.pem` (a fresh install before the poll has
/// run, or a broken `certutil`) is "unknown", never "untrusted" — collapsing
/// them would tell a user whose check is broken to reinstall a cert that may
/// already be trusted. The cache's `None` ("no reading yet") collapses to
/// [`CertTrustView::Unknown`] here too — a caller can't act on it any
/// differently.
fn serve_admin_cert_status<C: DohClient + Sync>(state: &AppState<C>) -> Response<Full<Bytes>> {
    let trusted = state
        .cert_trust_snapshot()
        .unwrap_or(CertTrustView::Unknown);
    json_response(&CertStatusResponse { trusted })
}

/// `POST /admin/install-cert` (T-188) — installs the local `cert.pem` into
/// `CurrentUser\Root` (`certutil -addstore -user Root`, no elevation) if it
/// isn't already trusted; an already-trusted cert returns
/// [`crate::admin::InstallCertOutcomeView::AlreadyInstalled`] with no
/// mutation. Same CSRF gate and body-size cap as every other admin `POST`; no
/// config file touched, so no `persist_lock`.
///
/// [`crate::trust_store::ensure_installed`] is a synchronous `certutil` call
/// that can sit behind a crypt32 confirmation dialog — run on `spawn_blocking`
/// so it never stalls this listener, which also serves `/health` (watchdog
/// channel 3).
async fn serve_admin_install_cert<C, B>(
    req: Request<B>,
    state: &AppState<C>,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    if limited.collect().await.is_err() {
        return bad_request(AdminErrorReason::MalformedBody);
    }
    let Some(cert_path) = cert_pem_path(state) else {
        return status_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    match tokio::task::spawn_blocking(move || crate::trust_store::ensure_installed(&cert_path))
        .await
    {
        Ok(Ok(outcome)) => {
            // T-211: both `Installed` and `AlreadyInstalled` mean the cert is
            // now trusted — poke the cache so the `/admin/ui` hero flips
            // immediately instead of waiting up to `CERT_TRUST_POLL_INTERVAL`.
            state.update_cert_trust(CertTrustView::Trusted);
            json_response(&InstallCertResponse {
                outcome: outcome.into(),
            })
        }
        // A `certutil` failure or a join error — both map to 500; the UI copy
        // tells the user to fall back to the tray's own "Встановити
        // сертифікат" item, which surfaces the underlying error in a dialog.
        Ok(Err(_)) | Err(_) => status_response(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// `POST /admin/shutdown` (T-149) — the highest blast-radius endpoint on
/// this channel: its only consumer is `dnsqb-tray`'s "Зупинити фільтрацію"
/// menu item, which gates it behind a confirm dialog that names the
/// consequence before ever sending this request. Method allowlisting happens
/// centrally in [`serve`]'s `ROUTES` check, not re-checked here. Same CSRF
/// gate and body-size cap as `/admin/config`/`/admin/reset`.
///
/// Sends the shutdown signal and returns `200` immediately — the actual
/// process exit happens asynchronously in `main.rs`'s accept loop, driven by
/// [`AppState::shutdown_handle`]. This response is written by the same
/// per-connection task that keeps running regardless of when the accept loop
/// notices the signal, so "answer 200, then the process later exits" needs
/// no manual ordering here.
async fn serve_admin_shutdown<C, B>(req: Request<B>, state: &AppState<C>) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let limited = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE);
    if limited.collect().await.is_err() {
        return bad_request(AdminErrorReason::MalformedBody);
    }
    // `Err` means every receiver has already been dropped - reachable if a
    // second `/admin/shutdown` arrives after the accept loop already exited
    // its `select!` and dropped its receiver, mid-drain. Not a failure from
    // this request's point of view: shutdown was already requested and is
    // already underway, so the same 200 is still correct.
    let _ = state.shutdown_tx.send(true);
    status_response(StatusCode::OK)
}

/// `/dns-query`'s `GET`/`POST` handling (SPEC.md §1 line 84) — everything
/// [`serve`] routed here after confirming the path. Decodes the request into
/// wire bytes and hands off to [`resolve_doh_request`]; every failure mode
/// maps to an HTTP status, never a panic.
async fn serve_dns_query<C, B>(req: Request<B>, state: &AppState<C>) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let transport = doh_transport(req.headers(), state);
    serve_dns_query_as(req, state, transport).await
}

/// T-312: the server edition's LAN `DoH` port. Each request costs its
/// source a query token, whatever the path (over the rate → `429`, no
/// body: that stream only, not the connection); only `/dns-query` is
/// served, logged as [`Transport::Plain`] — not the desktop browser.
#[cfg(feature = "server")]
pub(crate) async fn serve_lan_doh<C, B>(
    req: Request<B>,
    state: &AppState<C>,
    gate: &dyn crate::plain_dns::SourceGate,
    peer: std::net::IpAddr,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if !gate.admit_query(peer) {
        return status_response(StatusCode::TOO_MANY_REQUESTS);
    }
    if req.uri().path() != DNS_QUERY_PATH {
        return status_response(StatusCode::NOT_FOUND);
    }
    serve_dns_query_as(req, state, Transport::Plain).await
}

async fn serve_dns_query_as<C, B>(
    req: Request<B>,
    state: &AppState<C>,
    transport: Transport,
) -> Response<Full<Bytes>>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let wire_bytes = match *req.method() {
        Method::GET => wire_bytes_from_get(req.uri().query().unwrap_or_default()),
        Method::POST => {
            let content_type = req
                .headers()
                .get(header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok());
            if content_type_is_dns_message(content_type) {
                let limited = Limited::new(req.into_body(), MAX_MESSAGE_SIZE);
                match limited.collect().await {
                    Ok(collected) => Ok(collected.to_bytes().to_vec()),
                    // `Limited<B>::Error` is `Box<dyn Error + Send + Sync>` and
                    // carries either a `LengthLimitError` or `B`'s own
                    // underlying error (e.g. the client disconnected
                    // mid-body) - only the former is genuinely "too large".
                    Err(err) if err.downcast_ref::<LengthLimitError>().is_some() => {
                        Err(DohRequestError::MessageTooLarge)
                    }
                    Err(_) => Err(DohRequestError::BodyReadError),
                }
            } else {
                Err(DohRequestError::UnsupportedContentType)
            }
        }
        // Unreachable via `serve()` - `ROUTES` only allows GET/POST for this
        // path, so this arm's response never actually goes out. Kept because
        // the two real arms above are branching on *behavior*, not just
        // permission, so this match can't be replaced by a `ROUTES` check
        // the way the four `serve_admin_*` handlers' checks were.
        _ => return status_response(StatusCode::METHOD_NOT_ALLOWED),
    };

    let wire_bytes = match wire_bytes {
        Ok(bytes) => bytes,
        Err(DohRequestError::MessageTooLarge) => {
            return status_response(StatusCode::PAYLOAD_TOO_LARGE)
        }
        Err(_) => return status_response(StatusCode::BAD_REQUEST),
    };

    let resolved = resolve_doh_request(&wire_bytes, state, transport).await;

    match resolved {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, DNS_MESSAGE_CONTENT_TYPE)
            .body(Full::new(Bytes::from(bytes)))
            .unwrap_or_else(|_| status_response(StatusCode::INTERNAL_SERVER_ERROR)),
        Err(_) => status_response(StatusCode::BAD_REQUEST),
    }
}

/// The `hyper` request handler `main.rs` hands every accepted, TLS-terminated
/// connection to. Routes `/dns-query` (SPEC.md §1 line 84) to
/// [`serve_dns_query`], `/admin/status`/`/admin/config` (T-52) to their own
/// handlers, and any other path to a 404 with no further processing.
///
/// Generic over the request body type `B` rather than hardcoded to
/// `hyper::body::Incoming` — `Incoming` can only be produced by a real
/// `hyper` connection, so a generic bound is what lets this function be unit
/// tested with a plain `http_body_util::Full` request instead of needing a
/// live socket. `main.rs` calls this with `Incoming`; the type is inferred
/// from context there, never spelled out.
///
/// # Errors
///
/// Never returns `Err` — every failure mode maps to an HTTP status instead,
/// which is what lets this be a `hyper` `Service` (`Infallible` is the
/// required error type for a connection that must never itself fail).
pub async fn serve<C, B>(
    req: Request<B>,
    state: Arc<AppState<C>>,
) -> Result<Response<Full<Bytes>>, Infallible>
where
    C: DohClient + Sync,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let path = req.uri().path();
    let Some(&(_, allowed_methods)) = ROUTES
        .iter()
        .chain(I18N_ROUTES.iter())
        .find(|(route_path, _)| *route_path == path)
    else {
        return Ok(status_response(StatusCode::NOT_FOUND));
    };
    if !allowed_methods.contains(req.method()) {
        return Ok(status_response(StatusCode::METHOD_NOT_ALLOWED));
    }
    let changed_topics = if req.method() == Method::POST {
        route_topics(path)
    } else {
        None
    };
    let response = match path {
        DNS_QUERY_PATH => serve_dns_query(req, &state).await,
        HEALTH_PATH => serve_health(&state).await,
        ADMIN_STATUS_PATH => serve_admin_status(&state),
        ADMIN_CONFIG_PATH => serve_admin_config(req, &state).await,
        ADMIN_RESET_PATH => serve_admin_reset(req, &state).await,
        ADMIN_SHUTDOWN_PATH => serve_admin_shutdown(req, &state).await,
        ADMIN_OVERRIDES_PATH => serve_admin_overrides(&state),
        ADMIN_OVERRIDES_ADD_PATH => serve_admin_overrides_add(req, &state).await,
        ADMIN_OVERRIDES_REMOVE_PATH => serve_admin_overrides_remove(req, &state).await,
        ADMIN_CACHE_CONFIG_PATH => serve_admin_cache_config(&state),
        ADMIN_CACHE_CONFIG_APPLY_PATH => serve_admin_cache_config_apply(req, &state).await,
        ADMIN_GEOIP_PATH => serve_admin_geoip(&state),
        ADMIN_GEOIP_ADD_PATH => serve_admin_geoip_add(req, &state).await,
        ADMIN_GEOIP_REMOVE_PATH => serve_admin_geoip_remove(req, &state).await,
        ADMIN_GEOIP_MAXMIND_PATH => serve_admin_geoip_maxmind(req, &state).await,
        ADMIN_GEOIP_MAXMIND_CLEAR_PATH => serve_admin_geoip_maxmind_clear(req, &state).await,
        ADMIN_RATING_FILTER_PATH => serve_admin_rating_filter(req, &state).await,
        ADMIN_BLOCKLIST_BUNDLES_PATH => serve_admin_blocklist_bundles(req, &state).await,
        ADMIN_CCTLD_BLOCK_PATH => serve_admin_cctld_block(req, &state).await,
        ADMIN_PLAIN_DNS_PATH => serve_admin_plain_dns(req, &state).await,
        ADMIN_CONSENT_PATH => serve_admin_consent(req, &state).await,
        ADMIN_QUERY_LOG_POLICY_PATH => serve_admin_query_log_policy(req, &state).await,
        ADMIN_PROVIDERS_PATH => serve_admin_providers(&state),
        ADMIN_PROVIDERS_ADD_PATH => serve_admin_providers_add(req, &state).await,
        ADMIN_PROVIDERS_REMOVE_PATH => serve_admin_providers_remove(req, &state).await,
        ADMIN_PROVIDERS_SET_ENABLED_PATH => serve_admin_providers_set_enabled(req, &state).await,
        ADMIN_PROVIDERS_SET_CATEGORY_ENABLED_PATH => {
            serve_admin_providers_set_category_enabled(req, &state).await
        }
        ADMIN_LOG_PATH => serve_admin_log(req.uri().query(), &state),
        ADMIN_LOG_CLEAR_PATH => serve_admin_log_clear(req, &state).await,
        ADMIN_REQUEST_REMOVE_ALL_PATH => serve_admin_request_remove_all(req, &state).await,
        ADMIN_SELFTEST_PATH => serve_admin_selftest(req, &state).await,
        ADMIN_CERT_STATUS_PATH => serve_admin_cert_status(&state),
        ADMIN_JOBS_PATH if req.method() == Method::POST => {
            serve_admin_jobs_update(req, &state).await
        }
        ADMIN_JOBS_PATH => json_response(&state.jobs_response(None)),
        ADMIN_INSTALL_CERT_PATH => serve_admin_install_cert(req, &state).await,
        ADMIN_UI_PATH => {
            admin_ui::serve_html(req.method(), req.headers().get(header::ACCEPT_LANGUAGE))
        }
        ADMIN_UI_JS_PATH => admin_ui::serve_js(req.method()),
        ADMIN_UI_CSS_PATH => admin_ui::serve_css(req.method()),
        ADMIN_UI_FAVICON_PATH => admin_ui::serve_favicon(req.method()),
        // The stream needs a streaming body this function's `Full<Bytes>`
        // can't carry; the accept loop answers it in `events::serve_streaming`.
        ADMIN_EVENTS_PATH => status_response(StatusCode::BAD_REQUEST),
        // T-236 — one guard arm for all of I18N_ROUTES, not 37 literal arms:
        // the guard is a membership check against the same compile-time
        // table `I18N_ROUTES` itself is built from (still exact-string
        // matching under the hood, never a prefix/suffix parse of `path`),
        // and the nested match it delegates to is itself built by one
        // `macro_rules!` invocation over literal patterns - so this stays
        // "exact string, no path parameters", just organized as two match
        // levels instead of one flat one. Keep the locale-code list here in
        // sync with `i18n_routes!`'s own invocation above (both macro calls
        // must list the same codes) - drift is caught by
        // `every_i18n_json_file_is_registered_and_vice_versa` below.
        p if I18N_ROUTES.iter().any(|(route_path, _)| *route_path == p) => {
            macro_rules! i18n_dispatch {
                ($($code:literal),+ $(,)?) => {
                    match p {
                        $(concat!("/admin/ui/i18n/", $code, ".json") => {
                            admin_ui::serve_i18n(req.method(), $code)
                        })+
                        // Unreachable: the guard above already proved `p` is
                        // in I18N_ROUTES, and this macro is invoked with the
                        // exact same locale list I18N_ROUTES was built from.
                        _ => status_response(StatusCode::NOT_FOUND),
                    }
                };
            }
            i18n_dispatch!(
                "ar", "bg", "cs", "da", "de", "el", "en", "es", "et", "fi", "fr", "he", "hi", "hr",
                "hu", "id", "it", "ja", "ko", "lt", "lv", "nb", "nl", "pl", "pt", "ro", "sk", "sl",
                "sr-Latn", "sv", "sw", "th", "tr", "uk", "ur", "vi", "zh",
            )
        }
        // Unreachable: `path` already matched a `ROUTES`/`I18N_ROUTES` entry
        // above, and every entry has a corresponding arm here - kept as an
        // explicit, safe (404) fallback because the match itself has no way
        // to prove that correspondence to the compiler.
        _ => status_response(StatusCode::NOT_FOUND),
    };
    // T-277: a 4xx (CSRF gate, oversize body, validation) was rejected before
    // any change; everything else - `persisted: false` and 5xx included -
    // may have changed live state, and a spurious bump costs one re-fetch
    // where a missed one is the stale card this exists to fix. Every write
    // can move the hero/counters too, so `Status` is always bumped with it
    // (the stream then samples it at once instead of on its next tick).
    if let Some(topics) = changed_topics {
        if !response.status().is_client_error() {
            for &topic in topics {
                state.change_bus.bump(topic);
            }
            state.change_bus.bump(Topic::Status);
        }
    }
    Ok(response)
}

/// T-277 — the `/admin/events` topics a `POST` to `path` changes, or `None`
/// for a write that changes nothing a page shows (`/admin/shutdown`) or that
/// bumps at its own write site (`/dns-query` → `Topic::Log` where the entry
/// is pushed). Consulted by [`serve`] for `POST` only — `GET` on a dual-method
/// route never bumps. `dispatch::tests::every_post_route_has_its_topics`
/// fails a new `POST` route until it is listed here or deliberately exempted.
fn route_topics(path: &str) -> Option<&'static [Topic]> {
    match path {
        ADMIN_CONFIG_PATH | ADMIN_INSTALL_CERT_PATH | ADMIN_CONSENT_PATH | ADMIN_PLAIN_DNS_PATH => {
            Some(&[Topic::Status])
        }
        ADMIN_RESET_PATH => Some(&Topic::ALL),
        ADMIN_OVERRIDES_ADD_PATH | ADMIN_OVERRIDES_REMOVE_PATH => Some(&[Topic::Overrides]),
        ADMIN_CACHE_CONFIG_APPLY_PATH => Some(&[Topic::CacheConfig]),
        ADMIN_GEOIP_ADD_PATH | ADMIN_GEOIP_REMOVE_PATH => Some(&[Topic::Geoip]),
        // The GeoIP card names the database source the credentials select.
        ADMIN_GEOIP_MAXMIND_PATH | ADMIN_GEOIP_MAXMIND_CLEAR_PATH => {
            Some(&[Topic::Maxmind, Topic::Geoip])
        }
        ADMIN_RATING_FILTER_PATH => Some(&[Topic::RatingFilter]),
        ADMIN_BLOCKLIST_BUNDLES_PATH => Some(&[Topic::BlocklistBundles]),
        ADMIN_CCTLD_BLOCK_PATH => Some(&[Topic::Cctld]),
        ADMIN_JOBS_PATH => Some(&[Topic::Jobs]),
        ADMIN_PROVIDERS_ADD_PATH
        | ADMIN_PROVIDERS_REMOVE_PATH
        | ADMIN_PROVIDERS_SET_ENABLED_PATH
        | ADMIN_PROVIDERS_SET_CATEGORY_ENABLED_PATH => Some(&[Topic::Providers]),
        // A self-test run writes its own queries into the log.
        ADMIN_LOG_CLEAR_PATH | ADMIN_QUERY_LOG_POLICY_PATH | ADMIN_SELFTEST_PATH => {
            Some(&[Topic::Log])
        }
        _ => None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{
        admin_status, blocklist_bundles_is_active, blocklist_bundles_status_view,
        content_type_is_dns_message, parse_log_query, rating_filter_is_active, read_watchdog_view,
        resolve_doh_request, serve, wire_bytes_from_get, AdminErrorReason, AdminErrorResponse,
        AppState, CacheState, DohRequestError, GeoipInit, GeoipSource, GeoipState, LogQueryError,
        LogRetention, OverridesState, PersistPaths, PersistTarget, QueryLogPolicy, RuntimeInit,
        WatchdogState, ZoneLists, ADMIN_CERT_STATUS_PATH, ADMIN_INSTALL_CERT_PATH,
        ADMIN_REQUEST_REMOVE_ALL_PATH, BLOCKLIST_SOURCES, DEFAULT_LOG_LIMIT, DNS_QUERY_PATH,
        I18N_ROUTES, MAX_LOG_LIMIT, MAX_MESSAGE_SIZE, ROUTES,
    };
    use super::{
        doh_transport, request_remove_all, route_topics, selftest_facts, selftest_wait,
        SelftestMarkerGuard, ADMIN_RESET_PATH, ADMIN_SELFTEST_PATH, ADMIN_SHUTDOWN_PATH,
        SELFTEST_LIVE_INTERVAL,
    };
    use crate::admin::{
        AdminConfigUpdate, AdminStatusResponse, BlocklistSourceStatusView, CacheConfigUpdate,
        CacheConfigView, CategoryToggleState, CertStatusResponse, CertTrustView, DecisionView,
        GeoipCountriesResponse, GeoipCountryRequest, HeroStateView, LogQueryResponse,
        MaxmindCredentialCheck, MaxmindCredentialsRequest, MaxmindCredentialsView,
        OverrideAddRequest, OverrideListsResponse, OverrideRemoveRequest, ProvidersResponse,
        RemoveAllRequestOutcomeView, RemoveAllRequestResponse, WatchdogStatusView,
        ZoneListStatusView,
    };
    use crate::admin::{SelftestCheckView, SelftestOutcomeView, SelftestResponse};
    use crate::blocklist_updater::{BlocklistBundleState, BlocklistSourceStatus};
    use crate::cache::{Cache, CacheConfig, CacheEntry, CacheKey, Verdict};
    use crate::change_bus::Topic;
    use crate::config::{
        BlocklistBundlesConfig, LimitsConfig, PersonalZoneConfig, RatingFilterConfig,
        ResolverConfig,
    };
    use crate::geoip_updater::MaxmindHealth;
    use crate::overrides::{ListKind, OverrideEntry, OverrideLists};
    use crate::query_log::Transport;
    use crate::query_log::{DecisionSource, LogEntry, QueryLog};
    use crate::quorum::{VoterRecord, VoterVerdict};
    use crate::reachability::NetworkReachability;
    use crate::upstream::{doh_get_url, Category, DohClient, ProviderEntry, UpstreamError};
    use crate::watchdog::state::{WatchdogStateFile, WatchdogTarget, STATE_SCHEMA_VERSION};
    use crate::write_watchdog_state;
    use bytes::Bytes;
    use hickory_proto::op::{Message, Query, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use http::{header, Method, Request, Response, StatusCode};
    use http_body_util::Full;
    use std::net::Ipv4Addr;
    use std::str::FromStr;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, SystemTime};

    fn query_bytes(domain: &str, qtype: RecordType) -> Vec<u8> {
        let Ok(name) = Name::from_str(domain) else {
            panic!("valid fixture domain");
        };
        let mut question = Query::new();
        question.set_name(name);
        question.set_query_type(qtype);
        let mut message = Message::query();
        message.add_query(question);
        let Ok(bytes) = crate::wire::encode_wire_message(&message) else {
            panic!("fixture message must encode");
        };
        bytes
    }

    // T-54: `GET /admin/log`/`POST /admin/log/clear` fixtures.

    fn sample_log_entry(domain: &str, decision: crate::query_log::Decision) -> LogEntry {
        LogEntry {
            timestamp: std::time::SystemTime::now(),
            domain: domain.to_string(),
            qtype: RecordType::A,
            decision,
            decision_source: crate::query_log::DecisionSource::Quorum,
            voters: vec![VoterRecord {
                provider_id: "quad9".to_string(),
                verdict: VoterVerdict::Allow,
                allow_ip_count: Some(1),
                error_message: None,
            }],
            geoip_country: None,
            resolved_ip_country: None,
            latency_ms: 5,
            transport: Transport::default(),
        }
    }

    fn admin_log_request(query: Option<&str>) -> Request<Full<Bytes>> {
        let uri = match query {
            Some(query) => format!("/admin/log?{query}"),
            None => "/admin/log".to_string(),
        };
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        req
    }

    fn admin_log_clear_request() -> Request<Full<Bytes>> {
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/log/clear")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{}")))
        else {
            panic!("fixture request must build");
        };
        req
    }

    /// [`RuntimeInit::default`] with consent given (T-286) — the shape every
    /// pre-T-286 test assumed; a test about the consent gate itself builds
    /// its own.
    fn consented_runtime() -> RuntimeInit {
        RuntimeInit {
            domain_sharing_consent: crate::config::DomainSharingConsent::Given,
            ..RuntimeInit::default()
        }
    }
    #[test]
    fn wire_bytes_from_get_round_trips_doh_get_urls_own_encoder() {
        let message_bytes = query_bytes("example.com.", RecordType::A);
        let url = doh_get_url("https://example.test/dns-query", &message_bytes);
        let Some(query_string) = url.split('?').nth(1) else {
            panic!("fixture URL must have a query string");
        };
        let decoded = match wire_bytes_from_get(query_string) {
            Ok(bytes) => bytes,
            Err(err) => panic!("a doh_get_url-encoded query string must decode: {err}"),
        };
        assert_eq!(decoded, message_bytes);
    }

    #[test]
    fn wire_bytes_from_get_rejects_a_missing_dns_param() {
        assert!(matches!(
            wire_bytes_from_get("other=1"),
            Err(DohRequestError::MissingDnsParam)
        ));
    }

    #[test]
    fn wire_bytes_from_get_rejects_invalid_base64() {
        assert!(matches!(
            wire_bytes_from_get("dns=not!valid!base64"),
            Err(DohRequestError::InvalidBase64)
        ));
    }

    #[test]
    fn wire_bytes_from_get_rejects_an_oversized_message() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine;
        let oversized = vec![0u8; MAX_MESSAGE_SIZE + 1];
        let query_string = format!("dns={}", URL_SAFE_NO_PAD.encode(oversized));
        assert!(matches!(
            wire_bytes_from_get(&query_string),
            Err(DohRequestError::MessageTooLarge)
        ));
    }

    // T-58 fuzz pass: RFC 8484 §4.1.1's GET decode path is the first thing an
    // arbitrary, untrusted query string reaches - never a decoded DNS
    // message, since it's rejected or produces bytes before the `hickory-
    // proto` decoder ever sees them, but this function's own base64/length
    // handling must never panic regardless of input shape.
    proptest::proptest! {
        #[test]
        fn wire_bytes_from_get_never_panics_on_arbitrary_query_strings(query in "\\PC{0,256}") {
            // Ok/Err outcome is deliberately not asserted here - the exact
            // decode/reject behavior is already covered by the targeted
            // tests above; this property only proves the absence of a panic.
            let _ = wire_bytes_from_get(&query);
        }
    }

    // T-58 fuzz pass: exercises the whole `/admin/config` route (CSRF gate,
    // body-size limit, JSON decode, live-apply) against arbitrary bytes, not
    // just `AdminConfigUpdate`'s deserializer in isolation - proves the path
    // `serve()` actually routes requests through is panic-free end to end.
    // `proptest!` has no native async support, so each case builds its own
    // single-threaded runtime rather than reusing `#[tokio::test]`.
    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(64))]
        #[test]
        fn serve_admin_config_never_panics_on_arbitrary_bodies(
            body in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096)
        ) {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
                panic!("must be able to build a current-thread runtime");
            };
            rt.block_on(async {
                let Ok(req) = Request::builder()
                    .method(Method::POST)
                    .uri("/admin/config")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(body)))
                else {
                    panic!("fixture request must build");
                };
                // Response status is deliberately not asserted here - the
                // real status-code behavior is already covered by the
                // targeted tests above; this property only proves the
                // absence of a panic anywhere in the routing/decode path.
                let _ = serve(req, state_with(no_op_client())).await;
            });
        }
    }

    // T-58 fuzz bar, redefined as data (TASKS.md's Ф1 closure plan,
    // 2026-08-29): the property above proves `/admin/config` alone is
    // panic-free, but a hardcoded list of individually-fuzzed routes can't
    // prove anything about a route *added later* - the same shape T-59's own
    // `ROUTES`-table fix already had to solve for route *dispatch* (see
    // `ROUTES`'s own doc comment). This property generates its (path,
    // method) pair from `ROUTES` itself via `route_method_at`/
    // `route_method_count` below, so a new route *or* a new method on an
    // existing route is automatically exercised the moment it's added to
    // `ROUTES`, with no second test to remember to write - `/dns-query`'s
    // POST specifically is only reachable this way, since `route_method_at`
    // flattens every method per path rather than picking just the first.
    // Uses a benign `Instant`-answering client, not `no_op_client()`'s
    // `Panic` responses - `/dns-query` is one of the routes this property
    // can select, and while an arbitrary byte buffer decoding into a valid,
    // allowlist/blocklist/cache-missing query is astronomically unlikely,
    // "unlikely" isn't the same as "provably never" the way it is for the
    // admin-only property above, which never reaches `handle_query` at all.

    /// Routes this property deliberately never selects, because their real
    /// handler spawns a real `certutil.exe` subprocess and/or mutates
    /// whatever this project's fixed `CommonName` has in the machine's actual
    /// `CurrentUser\Root` store — the same real-external-resource side effect
    /// `trust_store`'s and `cert_rotation`'s own tests already refuse to
    /// trigger (see `local_state.rs`'s `remove_all` doc comment):
    ///
    /// - `/admin/install-cert` (T-188) — `trust_store::ensure_installed`
    ///   mutates `CurrentUser\Root`.
    /// - `/admin/selftest` (T-314) — probes the service's own listeners and,
    ///   on a state with a data directory, sends a query to the providers;
    ///   one run at a time (409), so a fuzz case would mostly measure that.
    ///
    /// `/admin/uninstall-local-state` (T-70) was here too until хвиля 14
    /// replaced it with `/admin/request-remove-all`, which removes nothing
    /// and, on this property's path-less state, answers 503 before touching
    /// the disk.
    ///
    /// `/admin/cert-status` (T-188) *used* to be here for the same reason —
    /// its handler spawned two `certutil` processes per case — but since T-211
    /// it is a pure read of `AppState::cert_trust_snapshot()`, so the fuzz
    /// property now covers it like any other GET.
    ///
    /// Method-gating is proven by
    /// `serve_matches_the_documented_admin_route_allowlist` +
    /// `serve_enforces_the_route_table_it_matched_above`, plus each route's
    /// own gate tests below.
    const FUZZ_EXCLUDED_ROUTES: &[&str] = &[ADMIN_INSTALL_CERT_PATH, ADMIN_SELFTEST_PATH];

    fn fuzzable_routes() -> impl Iterator<Item = &'static (&'static str, &'static [Method])> {
        ROUTES
            .iter()
            .chain(I18N_ROUTES.iter())
            .filter(|(path, _)| !FUZZ_EXCLUDED_ROUTES.contains(path))
    }

    /// Total `(path, method)` pairs across every fuzzable [`ROUTES`] entry -
    /// a plain module-level fn, not a captured closure, since `proptest!`'s
    /// generated `#[test] fn` can only reference items, not locals from an
    /// enclosing block.
    fn route_method_count() -> usize {
        fuzzable_routes().map(|(_, methods)| methods.len()).sum()
    }

    /// The `index`-th `(path, method)` pair, flattening the fuzzable subset
    /// of `ROUTES` in declaration order. Panics on an out-of-range `index` -
    /// callers only ever pass `0..route_method_count()`, so this is a real
    /// invariant violation, not untrusted input.
    fn route_method_at(index: usize) -> (&'static str, Method) {
        let mut remaining = index;
        for (path, methods) in fuzzable_routes() {
            if remaining < methods.len() {
                return (path, methods[remaining].clone());
            }
            remaining -= methods.len();
        }
        panic!("route_method_at index out of range - route_method_count() and this must stay consistent");
    }

    proptest::proptest! {
        #![proptest_config(proptest::test_runner::Config::with_cases(64))]
        #[test]
        fn serve_never_panics_on_arbitrary_input_for_any_documented_route(
            pair_index in 0..route_method_count(),
            body in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4096),
            // A real key name from *some* GET route's own param set, not an
            // arbitrary one - see the `query_key`/`query_value` comment
            // below for why an arbitrary key would defeat the point of this
            // property (advisor-caught before commit, first draft used a
            // single arbitrary blob and never actually reached either
            // param-parsing function it claimed to fuzz).
            query_key in proptest::prop_oneof![
                proptest::prelude::Just("dns"),
                proptest::prelude::Just("domain_contains"),
                proptest::prelude::Just("decision"),
                proptest::prelude::Just("voter"),
                proptest::prelude::Just("limit"),
            ],
            query_value in "\\PC{0,128}",
        ) {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() else {
                panic!("must be able to build a current-thread runtime");
            };
            rt.block_on(async {
                let (path, method) = route_method_at(pair_index);
                // GET routes get a fuzzed `key=value` query pair appended
                // (this is the one path a GET request can carry untrusted
                // input on - /dns-query's own `?dns=`, /admin/log's
                // filters); non-GET routes get the fuzzed bytes as the body
                // instead, matching how each method actually carries input
                // in this API.
                //
                // **Advisor-caught, empirically confirmed (not assumed) —
                // two real gaps in the first draft, neither a production
                // bug, both "the property never reaches the code it claims
                // to":**
                // (1) percent-encoding the *whole* arbitrary query string
                // with `NON_ALPHANUMERIC` also encodes `=`/`&`, so no GET
                // case ever produced a real `key=value` pair -
                // `wire_bytes_from_get`/`parse_log_query` always took their
                // "no recognized param" early-return. Fixed by building the
                // pair explicitly (`query_key` from the real per-route
                // param-name set, only `query_value` percent-encoded) so
                // the key is always recognizable while the value stays
                // arbitrary.
                // (2) POST requests all carried `Content-Type: application/
                // json`, so `/dns-query`'s POST case always 415'd before
                // `content_type_is_dns_message`'s body-decode branch ever
                // ran. Fixed by making the content-type route-dependent.
                // Confirmed by temporarily inserting `panic!()` at the top
                // of `parse_log_query`'s `for pair in ...` loop body and at
                // the top of `serve_dns_query`'s `if content_type_is_dns_
                // message(...)` block: both fixes applied -> red (proving
                // this property does reach them); both temporary panics
                // reverted -> green again (295 total, this test included).
                let is_dns_query = path == DNS_QUERY_PATH;
                let (uri, body_bytes, content_type) = if method == Method::GET {
                    let encoded_value = percent_encoding::utf8_percent_encode(
                        &query_value,
                        percent_encoding::NON_ALPHANUMERIC,
                    );
                    (
                        format!("{path}?{query_key}={encoded_value}"),
                        Bytes::new(),
                        "application/json",
                    )
                } else {
                    (
                        path.to_string(),
                        Bytes::from(body),
                        if is_dns_query { "application/dns-message" } else { "application/json" },
                    )
                };
                let Ok(req) = Request::builder()
                    .method(method)
                    .uri(uri)
                    .header(header::CONTENT_TYPE, content_type)
                    .body(Full::new(body_bytes))
                else {
                    panic!("fixture request must build");
                };
                let client = MockClient {
                    baseline: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(9, 9, 9, 9))),
                    quorum: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(9, 9, 9, 9))),
                    calls: AtomicU32::new(0),
                };
                // Status/body content deliberately not asserted - every
                // route's real behavior is already covered by its own
                // targeted tests; this property only proves the absence of
                // a panic, for every path `serve()` documents, not just the
                // ones someone remembered to fuzz individually.
                let _ = serve(req, state_with(client)).await;
            });
        }
    }

    #[test]
    fn content_type_accepts_the_exact_media_type() {
        assert!(content_type_is_dns_message(Some("application/dns-message")));
    }

    #[test]
    fn content_type_accepts_different_case() {
        assert!(content_type_is_dns_message(Some("Application/DNS-Message")));
    }

    #[test]
    fn content_type_accepts_a_charset_parameter() {
        assert!(content_type_is_dns_message(Some(
            "application/dns-message; charset=utf-8"
        )));
    }

    #[test]
    fn content_type_rejects_the_wrong_type() {
        assert!(!content_type_is_dns_message(Some("application/json")));
    }

    #[test]
    fn content_type_rejects_a_missing_header() {
        assert!(!content_type_is_dns_message(None));
    }

    #[derive(Clone)]
    pub(crate) enum MockResponse {
        Instant(Message),
        Panic,
        /// Never resolves (T-56) — same idea as `quorum.rs`'s own
        /// `MockResponse::Pending`, added here so `MockClient` can force a
        /// real `VoterVerdict::Timeout` under `#[tokio::test(start_paused =
        /// true)]`. Needs `query` to have a genuine `.await` inside, hence
        /// the `async fn` below instead of the previous plain `fn` +
        /// `std::future::ready(...)` (which had no `.await` at all) —
        /// `quorum.rs`'s `MockDohClient::query` already establishes this
        /// exact `async fn` shape against the same trait.
        Pending,
    }

    pub(crate) struct MockClient {
        baseline: MockResponse,
        quorum: MockResponse,
        calls: AtomicU32,
    }

    impl DohClient for MockClient {
        async fn query(&self, url: &str, _query: &Message) -> Result<Message, UpstreamError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let response = if url == crate::upstream::BASELINE_DOH_URL {
                &self.baseline
            } else {
                &self.quorum
            };
            match response {
                MockResponse::Instant(message) => Ok(message.clone()),
                MockResponse::Panic => panic!("unexpected upstream call to {url}"),
                MockResponse::Pending => std::future::pending().await,
            }
        }
    }

    fn allow_message_with_ip(ip: Ipv4Addr) -> Message {
        let mut message = Message::query();
        message.metadata.response_code = ResponseCode::NoError;
        message
            .answers
            .push(Record::from_rdata(Name::root(), 300, RData::A(A(ip))));
        message
    }

    #[tokio::test]
    async fn resolve_doh_request_answers_an_a_query_via_quorum() {
        // An A/AAAA Allow verdict queries baseline too, not just the two
        // filtering voters (quorum::resolve's own representative-answer
        // logic) - same three-way fixture pipeline.rs's own
        // cache_miss_allow_with_records_is_cached_and_reused test uses.
        let ip = Ipv4Addr::new(1, 1, 1, 1);
        let client = MockClient {
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            quorum: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };
        let wire_bytes = query_bytes("example.com.", RecordType::A);
        let state = state_with(client);

        let response_bytes = match resolve_doh_request(&wire_bytes, &state, Transport::Doh).await {
            Ok(bytes) => bytes,
            Err(err) => panic!("must resolve: {err}"),
        };
        let Ok(decoded) = crate::wire::decode_wire_message(&response_bytes) else {
            panic!("response must decode");
        };
        assert_eq!(decoded.metadata.response_code, ResponseCode::NoError);
    }

    // T-305 batch 1: the prechecks run before consent and the pipeline, so
    // a local reply or a drop never reaches an upstream or the log.
    #[tokio::test]
    async fn resolve_doh_request_answers_prechecks_locally() {
        let ip = Ipv4Addr::new(1, 1, 1, 1);
        let client = MockClient {
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            quorum: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };
        let state = state_with(client);

        let Ok(mut query) =
            crate::wire::decode_wire_message(&query_bytes("example.com.", RecordType::A))
        else {
            panic!("fixture must decode");
        };
        query.queries.clear();
        let Ok(no_question) = crate::wire::encode_wire_message(&query) else {
            panic!("fixture must encode");
        };
        let response_bytes = match resolve_doh_request(&no_question, &state, Transport::Doh).await {
            Ok(bytes) => bytes,
            Err(err) => panic!("FORMERR is an answer, not an error: {err}"),
        };
        let Ok(decoded) = crate::wire::decode_wire_message(&response_bytes) else {
            panic!("response must decode");
        };
        assert_eq!(decoded.metadata.response_code, ResponseCode::FormErr);

        query.metadata.message_type = hickory_proto::op::MessageType::Response;
        let Ok(a_response) = crate::wire::encode_wire_message(&query) else {
            panic!("fixture must encode");
        };
        assert!(resolve_doh_request(&a_response, &state, Transport::Doh)
            .await
            .is_err());

        assert_eq!(state.client.calls.load(Ordering::SeqCst), 0);
        assert!(state
            .query_log
            .snapshot(std::time::SystemTime::now())
            .is_empty());
    }

    // T-305 batch 3a: the OS appends search suffixes, so names that don't
    // exist would otherwise flood the personal zone. NXDOMAIN is an ALLOW
    // but not a visit; a NoError answer still is.
    #[tokio::test]
    async fn an_nxdomain_answer_is_not_a_personal_zone_visit() {
        let mut nxdomain = Message::query();
        nxdomain.metadata.response_code = ResponseCode::NXDomain;
        let client = MockClient {
            baseline: MockResponse::Instant(nxdomain.clone()),
            quorum: MockResponse::Instant(nxdomain),
            calls: AtomicU32::new(0),
        };
        let state = state_with(client);
        state.update_personal_zone_config(crate::config::PersonalZoneConfig {
            enabled: true,
            ..crate::config::PersonalZoneConfig::default()
        });
        let wire = query_bytes("missing.example.", RecordType::A);
        if let Err(err) = resolve_doh_request(&wire, &state, Transport::Doh).await {
            panic!("NXDOMAIN is an answer: {err}");
        }
        assert_eq!(state.personal_zone_stats.read().tracked_domain_count(), 0);

        let ip = Ipv4Addr::new(1, 1, 1, 1);
        let client = MockClient {
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            quorum: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };
        let state = state_with(client);
        state.update_personal_zone_config(crate::config::PersonalZoneConfig {
            enabled: true,
            ..crate::config::PersonalZoneConfig::default()
        });
        let wire = query_bytes("present.example.", RecordType::A);
        if let Err(err) = resolve_doh_request(&wire, &state, Transport::Doh).await {
            panic!("must resolve: {err}");
        }
        assert_eq!(state.personal_zone_stats.read().tracked_domain_count(), 1);
    }

    // T-305 batch 3c: a port-53 query is logged as Plain and teaches the
    // personal zone nothing (every program's background lookups arrive
    // there); the same query over DoH still does.
    #[tokio::test]
    async fn a_plain_dns_query_is_logged_as_plain_and_is_not_a_personal_visit() {
        let ip = Ipv4Addr::new(1, 1, 1, 1);
        let client = MockClient {
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            quorum: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };
        let state = state_with(client);
        state.update_personal_zone_config(crate::config::PersonalZoneConfig {
            enabled: true,
            ..crate::config::PersonalZoneConfig::default()
        });
        let wire = query_bytes("present.example.", RecordType::A);
        let query = match decode_wire_message(&wire) {
            Ok(query) => query,
            Err(err) => panic!("decode: {err}"),
        };
        assert!(super::resolve_message(&query, &state, Transport::Plain)
            .await
            .is_some());
        assert_eq!(state.personal_zone_stats.read().tracked_domain_count(), 0);
        let logged: Vec<crate::query_log::Transport> = state
            .query_log
            .snapshot(std::time::SystemTime::now())
            .iter()
            .map(|entry| entry.transport)
            .collect();
        assert_eq!(logged, [Transport::Plain]);

        let other = query_bytes("other.example.", RecordType::A);
        if let Err(err) = resolve_doh_request(&other, &state, Transport::Doh).await {
            panic!("must resolve: {err}");
        }
        assert_eq!(state.personal_zone_stats.read().tracked_domain_count(), 1);
    }

    // T-305 batch 3a: local names are answered before consent and the
    // pipeline — nothing reaches a provider or the log, consent or not.
    #[tokio::test]
    async fn local_names_are_answered_without_a_provider_or_a_log_entry() {
        let client = MockClient {
            baseline: MockResponse::Panic,
            quorum: MockResponse::Panic,
            calls: AtomicU32::new(0),
        };
        let state = state_with(client);
        state.runtime.write().domain_sharing_consent =
            crate::config::DomainSharingConsent::NotGiven;
        for (name, qtype, code) in [
            ("localhost.", RecordType::A, ResponseCode::NoError),
            ("printer.local.", RecordType::A, ResponseCode::NXDomain),
            ("printer.", RecordType::AAAA, ResponseCode::NXDomain),
            (
                "1.1.168.192.in-addr.arpa.",
                RecordType::PTR,
                ResponseCode::NXDomain,
            ),
        ] {
            let wire = query_bytes(name, qtype);
            let response_bytes = match resolve_doh_request(&wire, &state, Transport::Doh).await {
                Ok(bytes) => bytes,
                Err(err) => panic!("{name}: {err}"),
            };
            let Ok(decoded) = crate::wire::decode_wire_message(&response_bytes) else {
                panic!("{name}: response must decode");
            };
            assert_eq!(decoded.metadata.response_code, code, "{name}");
        }
        assert_eq!(state.client.calls.load(Ordering::SeqCst), 0);
        assert!(state
            .query_log
            .snapshot(std::time::SystemTime::now())
            .is_empty());
    }

    // T-305 batch 4: a name under a `[local_forwarder]` suffix is answered by
    // the LAN server — no provider, no log entry, consent or not; other
    // local names keep their local answer.
    #[tokio::test]
    async fn forwarded_names_reach_the_lan_server_only() {
        use crate::local_forward::tests::{fake_server, Script};
        let client = MockClient {
            baseline: MockResponse::Panic,
            quorum: MockResponse::Panic,
            calls: AtomicU32::new(0),
        };
        let state = state_with(client);
        state.runtime.write().domain_sharing_consent =
            crate::config::DomainSharingConsent::NotGiven;
        let server = fake_server(vec![Script::Answer]).await;
        state
            .resolver_mode
            .set_local_forwarder(crate::local_forward::LocalForwarder::from_config(
                &crate::config::LocalForwarderConfig {
                    server: Some(server),
                    suffixes: vec!["corp.local".to_owned()],
                },
            ));
        let wire = query_bytes("dc1.corp.local.", RecordType::A);
        let response_bytes = match resolve_doh_request(&wire, &state, Transport::Doh).await {
            Ok(bytes) => bytes,
            Err(err) => panic!("forwarded: {err}"),
        };
        let Ok(decoded) = crate::wire::decode_wire_message(&response_bytes) else {
            panic!("response must decode");
        };
        assert_eq!(decoded.metadata.response_code, ResponseCode::NoError);
        assert_eq!(decoded.answers.len(), 1);
        let wire = query_bytes("printer.local.", RecordType::A);
        let response_bytes = match resolve_doh_request(&wire, &state, Transport::Doh).await {
            Ok(bytes) => bytes,
            Err(err) => panic!("local: {err}"),
        };
        let Ok(decoded) = crate::wire::decode_wire_message(&response_bytes) else {
            panic!("response must decode");
        };
        assert_eq!(decoded.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(state.client.calls.load(Ordering::SeqCst), 0);
        assert!(state
            .query_log
            .snapshot(std::time::SystemTime::now())
            .is_empty());
        // The table survives the config writer.
        assert_eq!(
            state.live_resolver_config().local_forwarder.suffixes,
            ["corp.local"]
        );
    }

    #[tokio::test]
    async fn a_doh_header_claiming_many_questions_is_formerr_before_decoding() {
        let client = MockClient {
            baseline: MockResponse::Panic,
            quorum: MockResponse::Panic,
            calls: AtomicU32::new(0),
        };
        let state = state_with(client);
        let header = [0x12, 0x34, 0x01, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0];
        let response_bytes = match resolve_doh_request(&header, &state, Transport::Doh).await {
            Ok(bytes) => bytes,
            Err(err) => panic!("FORMERR is an answer: {err}"),
        };
        let Ok(decoded) = crate::wire::decode_wire_message(&response_bytes) else {
            panic!("response must decode");
        };
        assert_eq!(decoded.metadata.id, 0x1234);
        assert_eq!(decoded.metadata.response_code, ResponseCode::FormErr);
        assert!(resolve_doh_request(&header[..11], &state, Transport::Doh)
            .await
            .is_err());
        assert_eq!(state.client.calls.load(Ordering::SeqCst), 0);
    }

    // T-149: catches a broken/missing decrement (e.g. a `fetch_add` paired
    // with the wrong field, or a guard that never actually drops) - doesn't
    // prove the *increment* happened mid-flight, which needs a
    // never-resolving mock future to observe (not worth the complexity
    // here; the RAII shape itself, not this test, is what makes the
    // increment/decrement pairing provable).
    #[tokio::test]
    async fn resolve_doh_request_leaves_in_flight_at_zero_after_completing() {
        let ip = Ipv4Addr::new(1, 1, 1, 1);
        let client = MockClient {
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            quorum: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };
        let wire_bytes = query_bytes("example.com.", RecordType::A);
        let state = state_with(client);

        if let Err(err) = resolve_doh_request(&wire_bytes, &state, Transport::Doh).await {
            panic!("must resolve: {err}");
        }

        assert_eq!(state.in_flight.load(Ordering::SeqCst), 0);
    }

    // T-147: resolve_doh_request is the one place that pushes a LogEntry -
    // a test at pipeline.rs's level can prove the metadata is computed
    // correctly, but only this layer can prove it actually reaches the log.
    #[tokio::test]
    async fn resolve_doh_request_pushes_a_log_entry_for_a_resolved_a_query() {
        let ip = Ipv4Addr::new(1, 1, 1, 1);
        let client = MockClient {
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            quorum: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };
        let wire_bytes = query_bytes("example.com.", RecordType::A);
        let state = state_with(client);

        if let Err(err) = resolve_doh_request(&wire_bytes, &state, Transport::Doh).await {
            panic!("must resolve: {err}");
        }

        let entries = state.query_log.snapshot(std::time::SystemTime::now());
        assert_eq!(entries.len(), 1, "exactly one query must have been logged");
        assert_eq!(
            state.change_bus().version(crate::change_bus::Topic::Log),
            1,
            "the new entry must be pushed to open log cards (T-277)"
        );
        assert_eq!(entries[0].domain, "example.com");
        assert_eq!(entries[0].decision, crate::query_log::Decision::Allowed);
        assert_eq!(
            entries[0].decision_source,
            crate::query_log::DecisionSource::Quorum
        );
    }

    // T-56: proves a real Timeout voter reaches both the log and
    // AdminStats's degraded_* counters through the actual production
    // wiring (resolve_doh_request -> pipeline::handle_query -> quorum::
    // resolve -> query_with_timeout -> LogEntry.voters -> compute_stats),
    // not just admin::degraded_counts in isolation - same bar T-153's own
    // closing note already sets for this crate.
    #[tokio::test(start_paused = true)]
    async fn resolve_doh_request_records_a_real_timeout_voter_and_marks_admin_stats_degraded() {
        let client = MockClient {
            baseline: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(9, 9, 9, 9))),
            quorum: MockResponse::Pending,
            calls: AtomicU32::new(0),
        };
        let wire_bytes = query_bytes("example.com.", RecordType::A);
        let state = state_with(client);

        if let Err(err) = resolve_doh_request(&wire_bytes, &state, Transport::Doh).await {
            panic!("must resolve: {err}");
        }

        let entries = state.query_log.snapshot(std::time::SystemTime::now());
        assert_eq!(entries.len(), 1, "exactly one query must have been logged");
        // T-155: *both* filtering voters time out here, so this is the
        // `BASELINE_FALLBACK` row (served via baseline under the default
        // `fail_open` toggle-off behaviour) — `degraded_counts` counts it
        // like a `QUORUM` row since it carries the same voter timeout data.
        assert_eq!(entries[0].decision_source, DecisionSource::BaselineFallback);
        // Assert the actual recorded mechanism first, not just the derived
        // stat below (advisor review: a `degraded_events > 0`-only
        // assertion could pass for the wrong reason - this crate's own
        // gotchas already record this exact "test doesn't prove its own
        // named property" shape three times before this one; a fourth,
        // empirically checked here: with both filtering voters Pending and
        // no Block signal ever produced, nothing triggers T-30's early-
        // return/cancellation path, so both voters genuinely run out
        // query_with_timeout's own timeout rather than getting dropped as
        // Canceled - confirmed by temporarily asserting `Canceled` instead
        // and watching it fail with `[Timeout, Timeout]`, then reverting).
        assert!(
            entries[0]
                .voters
                .iter()
                .any(|v| v.verdict == VoterVerdict::Timeout),
            "expected a real Timeout voter, got {:?}",
            entries[0]
                .voters
                .iter()
                .map(|v| v.verdict)
                .collect::<Vec<_>>()
        );

        // Exact equality, not `>= 1` - exactly one query was logged above,
        // so the counts are fully known, not just bounded.
        let status = admin_status(&state, true);
        assert_eq!(status.stats.degraded_window, 1);
        assert_eq!(status.stats.degraded_events, 1);
    }

    // T-147: the proxy path is a named, still-open gap - not logged yet.
    #[tokio::test]
    async fn resolve_doh_request_does_not_log_a_proxied_non_a_aaaa_query() {
        let client = MockClient {
            baseline: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(9, 9, 9, 9))),
            quorum: MockResponse::Panic,
            calls: AtomicU32::new(0),
        };
        let wire_bytes = query_bytes("example.com.", RecordType::TXT);
        let state = state_with(client);

        if let Err(err) = resolve_doh_request(&wire_bytes, &state, Transport::Doh).await {
            panic!("must resolve: {err}");
        }

        assert!(state
            .query_log
            .snapshot(std::time::SystemTime::now())
            .is_empty());
    }

    #[tokio::test]
    async fn resolve_doh_request_proxies_a_non_a_aaaa_query_to_a_single_upstream() {
        // T-25: TXT never consults quorum - proving the baseline mock was
        // called (not the quorum branch, which panics on any call) is what
        // distinguishes "proxied" from "coincidentally also NOERROR".
        let client = MockClient {
            baseline: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(9, 9, 9, 9))),
            quorum: MockResponse::Panic,
            calls: AtomicU32::new(0),
        };
        let wire_bytes = query_bytes("example.com.", RecordType::TXT);
        let state = state_with(client);

        if let Err(err) = resolve_doh_request(&wire_bytes, &state, Transport::Doh).await {
            panic!("must resolve: {err}");
        }
        assert_eq!(state.client.calls.load(Ordering::SeqCst), 1);
    }

    pub(crate) fn state_with(client: MockClient) -> Arc<AppState<MockClient>> {
        state_with_persist(
            client,
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: None,
            },
        )
    }

    // NB: a test that drives `POST /admin/reset` against a state built here
    // with `paths: Some(..)` must also take `crate::key_store::STORE_TEST_GUARD`
    // — `apply_admin_reset` reads the OS credential store (T-163), and that
    // backend races under concurrent access from one process.
    fn state_with_persist(client: MockClient, persist: PersistTarget) -> Arc<AppState<MockClient>> {
        state_with_overrides_and_persist(client, OverrideLists::empty(), persist)
    }

    /// Like [`state_with_persist`], but with pre-populated override lists
    /// (T-47) — tests exercising `/admin/overrides` need an existing entry
    /// to remove/observe conflicts against, not just an empty starting list.
    fn state_with_overrides_and_persist(
        client: MockClient,
        overrides: OverrideLists,
        persist: PersistTarget,
    ) -> Arc<AppState<MockClient>> {
        Arc::new(AppState::new(
            client,
            OverridesState {
                lists: overrides,
                invalid: Vec::new(),
            },
            consented_runtime(),
            CacheState {
                cache: Cache::new(&CacheConfig::default()),
                config: CacheConfig::default(),
            },
            GeoipInit {
                database: GeoipState::default(),
                blocked_countries: Vec::new(),
                source: GeoipSource::DbIpLite,
                rating_filter_config: RatingFilterConfig::default(),
                rating_filter_zone: ZoneLists::default(),
                system_region: None,
            },
            QueryLog::default(),
            persist,
        ))
    }

    /// Like [`state_with`], but with a caller-supplied `GeoipState` (T-78) —
    /// `state_with`'s own `GeoipState::default()` (`reader: None`) can only
    /// ever exercise the "no database loaded" branch of
    /// `GeoipCountriesResponse::database_loaded`/`database_built_at_ms`.
    fn state_with_geoip_database(
        client: MockClient,
        database: GeoipState,
    ) -> Arc<AppState<MockClient>> {
        Arc::new(AppState::new(
            client,
            OverridesState {
                lists: OverrideLists::empty(),
                invalid: Vec::new(),
            },
            consented_runtime(),
            CacheState {
                cache: Cache::new(&CacheConfig::default()),
                config: CacheConfig::default(),
            },
            GeoipInit {
                database,
                blocked_countries: Vec::new(),
                source: GeoipSource::DbIpLite,
                rating_filter_config: RatingFilterConfig::default(),
                rating_filter_zone: ZoneLists::default(),
                system_region: None,
            },
            QueryLog::default(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: None,
            },
        ))
    }

    /// Like [`state_with`], but with a caller-supplied `system_region` (T-227)
    /// — `state_with`'s own `None` can only exercise the "no suggestion"
    /// branch of `rating_filter_status_view`'s `suggested_list` gating.
    fn state_with_system_region(
        client: MockClient,
        system_region: Option<String>,
    ) -> Arc<AppState<MockClient>> {
        Arc::new(AppState::new(
            client,
            OverridesState {
                lists: OverrideLists::empty(),
                invalid: Vec::new(),
            },
            consented_runtime(),
            CacheState {
                cache: Cache::new(&CacheConfig::default()),
                config: CacheConfig::default(),
            },
            GeoipInit {
                database: GeoipState::default(),
                blocked_countries: Vec::new(),
                source: GeoipSource::DbIpLite,
                rating_filter_config: RatingFilterConfig::default(),
                rating_filter_zone: ZoneLists::default(),
                system_region,
            },
            QueryLog::default(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: None,
            },
        ))
    }

    pub(crate) fn no_op_client() -> MockClient {
        MockClient {
            baseline: MockResponse::Panic,
            quorum: MockResponse::Panic,
            calls: AtomicU32::new(0),
        }
    }

    #[tokio::test]
    async fn serve_returns_404_for_a_path_other_than_dns_query() {
        let req = match Request::builder()
            .method(Method::GET)
            .uri("/other")
            .body(Full::new(Bytes::new()))
        {
            Ok(req) => req,
            Err(err) => panic!("fixture request must build: {err}"),
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    // T-86: `/health` runs the local pipeline prefix and reports assembled
    // state; the default provider set (quad9 + cloudflare-malware + adguard,
    // T-170) is 3 enabled voters, and the test state has no GeoIP database.
    #[tokio::test]
    async fn serve_health_returns_200_with_pipeline_status() {
        let req = match Request::builder()
            .method(Method::GET)
            .uri("/health")
            .body(Full::new(Bytes::new()))
        {
            Ok(req) => req,
            Err(err) => panic!("fixture request must build: {err}"),
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);

        let bytes = body_bytes(response).await;
        let health: crate::admin::HealthResponse = match serde_json::from_slice(&bytes) {
            Ok(health) => health,
            Err(err) => panic!("/health body must decode: {err}"),
        };
        assert_eq!(health.active_providers, 3);
        assert_eq!(health.geoip, crate::admin::HealthGeoip::Absent);
    }

    #[tokio::test]
    async fn serve_returns_405_for_an_unsupported_method_on_dns_query() {
        let req = match Request::builder()
            .method(Method::DELETE)
            .uri("/dns-query")
            .body(Full::new(Bytes::new()))
        {
            Ok(req) => req,
            Err(err) => panic!("fixture request must build: {err}"),
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn serve_returns_400_for_a_malformed_get_query_string() {
        let req = match Request::builder()
            .method(Method::GET)
            .uri("/dns-query?other=1")
            .body(Full::new(Bytes::new()))
        {
            Ok(req) => req,
            Err(err) => panic!("fixture request must build: {err}"),
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn serve_returns_400_for_a_post_with_the_wrong_content_type() {
        let req = match Request::builder()
            .method(Method::POST)
            .uri("/dns-query")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"irrelevant")))
        {
            Ok(req) => req,
            Err(err) => panic!("fixture request must build: {err}"),
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn serve_returns_413_for_an_oversized_post_body() {
        let oversized = vec![0u8; MAX_MESSAGE_SIZE + 1];
        let req = match Request::builder()
            .method(Method::POST)
            .uri("/dns-query")
            .header(header::CONTENT_TYPE, "application/dns-message")
            .body(Full::new(Bytes::from(oversized)))
        {
            Ok(req) => req,
            Err(err) => panic!("fixture request must build: {err}"),
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn serve_answers_a_valid_get_request_with_200_and_the_encoded_response() {
        let wire_bytes = query_bytes("example.com.", RecordType::A);
        let url = doh_get_url("/dns-query", &wire_bytes);
        let req = match Request::builder()
            .method(Method::GET)
            .uri(url)
            .body(Full::new(Bytes::new()))
        {
            Ok(req) => req,
            Err(err) => panic!("fixture request must build: {err}"),
        };
        let ip = Ipv4Addr::new(1, 1, 1, 1);
        let client = MockClient {
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            quorum: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };
        let response = match serve(req, state_with(client)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE),
            Some(&header::HeaderValue::from_static("application/dns-message"))
        );
    }

    #[tokio::test]
    async fn serve_answers_a_valid_post_request_with_200() {
        let wire_bytes = query_bytes("example.com.", RecordType::A);
        let req = match Request::builder()
            .method(Method::POST)
            .uri("/dns-query")
            .header(header::CONTENT_TYPE, "application/dns-message")
            .body(Full::new(Bytes::from(wire_bytes)))
        {
            Ok(req) => req,
            Err(err) => panic!("fixture request must build: {err}"),
        };
        let ip = Ipv4Addr::new(1, 1, 1, 1);
        let client = MockClient {
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            quorum: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };
        let response = match serve(req, state_with(client)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
    }

    async fn body_bytes(response: http::Response<Full<Bytes>>) -> Bytes {
        use http_body_util::BodyExt;
        match response.into_body().collect().await {
            Ok(collected) => collected.to_bytes(),
            Err(err) => match err {},
        }
    }

    fn admin_config_request(body: AdminConfigUpdate) -> Request<Full<Bytes>> {
        let Ok(json) = serde_json::to_vec(&body) else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/config")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        req
    }

    #[tokio::test]
    async fn serve_admin_status_returns_the_default_live_settings() {
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("/admin/status")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(status) = serde_json::from_slice::<AdminStatusResponse>(&bytes) else {
            panic!("response body must decode as AdminStatusResponse");
        };
        let active_ids: Vec<&str> = status
            .active_providers
            .iter()
            .map(|p| p.id.as_str())
            .collect();
        assert_eq!(active_ids, vec!["quad9", "cloudflare-malware", "adguard"]);
        assert_eq!(
            status.schema_version,
            crate::admin::ADMIN_DTO_SCHEMA_VERSION,
            "T-205: the builder stamps the live DTO schema version"
        );
        assert!(status.persisted);
        assert!(!status.paused, "T-193: a fresh AppState is not paused");
        assert!(
            !status.encrypted_persistence.query_log,
            "T-96: the default fixture has persist_query_log off"
        );
        assert!(
            !status.encrypted_persistence.cache,
            "T-97: the default fixture has persist_cache off"
        );
        assert_eq!(status.stats.total, 0);
        assert_eq!(
            status.stats.rejected_connections, 0,
            "T-169: a fresh gate has rejected nothing"
        );
        assert_eq!(
            status.stats.active_connections, 0,
            "T-169: no connection permits are held in a unit test"
        );
        // `state_with` uses `paths: None`, so there is nowhere to read a
        // watchdog state file from (T-95).
        assert_eq!(status.watchdog, None);
    }

    // T-193: `GET /admin/status.paused` tracks the live flag the tray's
    // pause writes (via `pause_watch`), so `/admin/ui`'s hero can show a
    // dedicated "paused" state instead of a misleading green one.
    #[tokio::test]
    async fn serve_admin_status_reports_the_live_filtering_paused_flag() {
        let state = state_with(no_op_client());
        state.update_filtering_paused(true);

        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("/admin/status")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        let bytes = body_bytes(response).await;
        let Ok(status) = serde_json::from_slice::<AdminStatusResponse>(&bytes) else {
            panic!("response body must decode as AdminStatusResponse");
        };
        assert!(status.paused);
    }

    // T-204: the `admin_status` builder wires `admin::compute_hero_state` — its
    // ladder is unit-tested in `admin::hero_and_category_tests`, but nothing
    // there proves this route feeds it the live `paused` / cert-trust values.
    // (`state_with` has `paths: None` ⇒ `cert_trust` is `None` ⇒ the fresh
    // reading is `Protected`, not a cert warning.)
    #[tokio::test]
    async fn serve_admin_status_hero_state_tracks_the_live_pause_and_cert_flags() {
        async fn hero_of(state: Arc<AppState<MockClient>>) -> HeroStateView {
            let Ok(req) = Request::builder()
                .method(Method::GET)
                .uri("/admin/status")
                .body(Full::new(Bytes::new()))
            else {
                panic!("fixture request must build");
            };
            let response = match serve(req, state).await {
                Ok(response) => response,
                Err(err) => match err {},
            };
            let bytes = body_bytes(response).await;
            match serde_json::from_slice::<AdminStatusResponse>(&bytes) {
                Ok(status) => status.hero_state,
                Err(err) => panic!("must decode: {err}"),
            }
        }

        let state = state_with(no_op_client());
        assert_eq!(
            hero_of(Arc::clone(&state)).await,
            HeroStateView::Protected,
            "default fixture: providers active, not paused, cert unread"
        );

        // T-254: the route feeds the live log's degraded counts into the ladder.
        let mut timed_out = sample_log_entry("dead.example", crate::query_log::Decision::Allowed);
        timed_out.voters[0].verdict = VoterVerdict::Timeout;
        state.query_log.push(timed_out);
        assert_eq!(
            hero_of(Arc::clone(&state)).await,
            HeroStateView::FiltersDegraded,
            "every recent quorum query had a voter time out"
        );

        state.update_cert_trust(CertTrustView::NotTrusted);
        assert_eq!(
            hero_of(Arc::clone(&state)).await,
            HeroStateView::CertNotTrusted,
            "an untrusted cert outranks the degraded reading"
        );

        state.update_filtering_paused(true);
        assert_eq!(
            hero_of(state).await,
            HeroStateView::Paused,
            "pause outranks the cert branch"
        );
    }

    // T-204: `providers_view` wires `admin::{category_filter_views,
    // master_switch_targets}` into `GET /admin/providers`. The pure fns are
    // unit-tested in `admin::hero_and_category_tests`; this proves the route
    // carries them, with the default voter set (Security + Ads enabled, no
    // adult voter).
    #[tokio::test]
    async fn serve_admin_providers_carries_the_category_folds_and_master_switch_targets() {
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("/admin/providers")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        let bytes = body_bytes(response).await;
        let Ok(providers) = serde_json::from_slice::<ProvidersResponse>(&bytes) else {
            panic!("response body must decode as ProvidersResponse");
        };
        assert_eq!(
            providers
                .category_states
                .iter()
                .map(|view| (view.category, view.state))
                .collect::<Vec<_>>(),
            vec![
                (Category::Security, CategoryToggleState::On),
                (Category::AdsTrackers, CategoryToggleState::On),
                (Category::AdultContent, CategoryToggleState::Off),
            ]
        );
        assert_eq!(
            providers.master_switch_targets,
            vec![Category::Security, Category::AdsTrackers],
            "no adult voter configured ⇒ the master switch can't touch ADULT_CONTENT"
        );
    }

    // T-169: `GET /admin/status` surfaces the live `ConnectionGate` reject
    // count through `AdminStats.rejected_connections` (not a log-derived
    // value — a rejected connection never produces a `LogEntry`).
    #[tokio::test]
    async fn serve_admin_status_reports_the_connection_reject_count_from_the_live_gate() {
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig {
                    max_concurrent_connections: 2,
                    ..LimitsConfig::default()
                },
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: None,
            },
        );

        // Fill the ceiling of 2, then push three connections past it.
        let p1 = state.connection_gate().try_admit();
        let _p2 = state.connection_gate().try_admit();
        for _ in 0..3 {
            assert!(state.connection_gate().try_admit().is_none());
        }
        assert_eq!(state.connection_gate().active(), 2);
        drop(p1);
        assert_eq!(state.connection_gate().active(), 1);
        // Re-fill so the status call sees a full gate again.
        let _p3 = state.connection_gate().try_admit();

        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("/admin/status")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(status) = serde_json::from_slice::<AdminStatusResponse>(&bytes) else {
            panic!("response body must decode as AdminStatusResponse");
        };
        assert_eq!(status.stats.rejected_connections, 3);
        assert_eq!(
            status.stats.active_connections, 2,
            "two permits are held (p2 + p3) against a ceiling of 2"
        );
    }

    // T-96 / T-97: `GET /admin/status` echoes both persistence flags from the
    // live `PersistTarget`, so each passive `/admin/ui` warning reflects the
    // actual state.
    #[tokio::test]
    async fn serve_admin_status_reports_the_persistence_flags_when_they_are_set() {
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: true,
                query_log_retention: LogRetention::Day,
                persist_cache: true,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: None,
            },
        );
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("/admin/status")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        let bytes = body_bytes(response).await;
        let Ok(status) = serde_json::from_slice::<AdminStatusResponse>(&bytes) else {
            panic!("response body must decode as AdminStatusResponse");
        };
        assert!(status.encrypted_persistence.query_log);
        assert!(status.encrypted_persistence.cache);
    }

    fn watchdog_test_paths(dir: &std::path::Path) -> PersistPaths {
        PersistPaths {
            config: dir.join("resolver_config.toml"),
            overrides: dir.join("overrides.toml"),
        }
    }

    fn write_watchdog_fixture(dir: &std::path::Path, state: WatchdogState) {
        let file = WatchdogStateFile {
            schema_version: STATE_SCHEMA_VERSION,
            state,
            target: WatchdogTarget::Service,
            restart_attempts_in_window: 0,
            window_started_at: None,
            last_transition_at: SystemTime::UNIX_EPOCH,
            last_error: None,
        };
        if let Err(err) = write_watchdog_state(dir, &file) {
            panic!("write_watchdog_state must succeed: {err}");
        }
    }

    // Happy + boundary: the two UI-surfaced states, and BackoffWait folding into
    // Restarting (T-95).
    #[test]
    fn read_watchdog_view_projects_the_ui_relevant_states() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir must be creatable");
        };
        let paths = watchdog_test_paths(dir.path());

        for state in [WatchdogState::Restarting, WatchdogState::BackoffWait] {
            write_watchdog_fixture(dir.path(), state);
            assert_eq!(
                read_watchdog_view(Some(&paths), SystemTime::now()),
                Some(WatchdogStatusView::Restarting),
                "{state:?} -> RESTARTING"
            );
        }

        write_watchdog_fixture(dir.path(), WatchdogState::GaveUp);
        assert_eq!(
            read_watchdog_view(Some(&paths), SystemTime::now()),
            Some(WatchdogStatusView::GaveUp)
        );
    }

    // The four internal automaton steps are not shown — they map to `None`, not
    // a fabricated "healthy" reading.
    #[test]
    fn read_watchdog_view_hides_the_internal_states() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir must be creatable");
        };
        let paths = watchdog_test_paths(dir.path());
        for state in [
            WatchdogState::Healthy,
            WatchdogState::ChannelDegraded,
            WatchdogState::SuspectDead,
            WatchdogState::VerifyingPid,
        ] {
            write_watchdog_fixture(dir.path(), state);
            assert_eq!(
                read_watchdog_view(Some(&paths), SystemTime::now()),
                None,
                "{state:?} is an internal step"
            );
        }
    }

    // Misuse: a state file the watcher has stopped rewriting (its `mtime` is
    // old) reads as `None` — "watchdog not running" — never the recorded state.
    #[test]
    fn read_watchdog_view_is_none_for_a_stale_file() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir must be creatable");
        };
        let paths = watchdog_test_paths(dir.path());
        write_watchdog_fixture(dir.path(), WatchdogState::Restarting);
        let long_after = SystemTime::now() + Duration::from_secs(3600);
        assert_eq!(read_watchdog_view(Some(&paths), long_after), None);
    }

    // Error: no persist paths, no file, and a corrupt file all yield `None`,
    // never a panic or a 500.
    #[test]
    fn read_watchdog_view_is_none_for_absent_missing_or_corrupt() {
        assert_eq!(read_watchdog_view(None, SystemTime::now()), None);

        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir must be creatable");
        };
        let paths = watchdog_test_paths(dir.path());
        assert_eq!(
            read_watchdog_view(Some(&paths), SystemTime::now()),
            None,
            "no state file yet"
        );

        if let Err(err) = std::fs::write(dir.path().join(crate::STATE_FILE_NAME), b"{ not json") {
            panic!("fixture write must succeed: {err}");
        }
        assert_eq!(
            read_watchdog_view(Some(&paths), SystemTime::now()),
            None,
            "a corrupt file must not panic or 500"
        );
    }

    #[tokio::test]
    async fn serve_admin_status_rejects_non_get_methods() {
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/status")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn serve_admin_config_rejects_non_post_methods() {
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("/admin/config")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn serve_admin_config_rejects_a_malformed_body() {
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/config")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"not json")))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    // T-52, advisor-caught before commit: without this gate, a `text/plain`
    // (or missing) Content-Type is a CORS *simple* request - no preflight -
    // so any page the browser is rendering could silently flip filtering off
    // for the whole machine the moment cert.pem is trust-store-installed
    // (T-49). This test is the CSRF defense's own regression test, not a
    // format nicety - see `content_type_is_json`'s doc comment.
    #[tokio::test]
    async fn serve_admin_config_rejects_a_missing_content_type_even_with_a_valid_json_body() {
        let update = AdminConfigUpdate {
            timeout_mode: crate::timeout::TimeoutMode::FailOpen,
            serve_baseline_when_filters_unreachable: false,
        };
        let Ok(json) = serde_json::to_vec(&update) else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/config")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn serve_admin_config_rejects_a_non_json_content_type_even_with_a_valid_json_body() {
        let update = AdminConfigUpdate {
            timeout_mode: crate::timeout::TimeoutMode::FailOpen,
            serve_baseline_when_filters_unreachable: false,
        };
        let Ok(json) = serde_json::to_vec(&update) else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/config")
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    // T-52/T-72: both providers disabled (now via `/admin/providers/set-enabled`)
    // is a live-reachable state - the exact regression shape T-148 proved at
    // the quorum::resolve level
    // (quad9_disabled_under_fail_closed_is_still_allow_not_falsely_blocked),
    // re-proven here at the HTTP admin-channel level: under fail_closed it
    // must still resolve via pass-through, never fail-closed-block, and must
    // never call the quorum-branch mock at all.
    #[tokio::test]
    async fn disabling_every_provider_is_pass_through_not_fail_closed() {
        let ip = Ipv4Addr::new(9, 9, 9, 9);
        let client = MockClient {
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            quorum: MockResponse::Panic,
            calls: AtomicU32::new(0),
        };
        let state = state_with(client);

        let update = AdminConfigUpdate {
            timeout_mode: crate::timeout::TimeoutMode::FailClosed,
            serve_baseline_when_filters_unreachable: false,
        };
        let config_response = match serve(admin_config_request(update), Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(config_response.status(), StatusCode::OK);
        for id in ["quad9", "cloudflare-malware", "adguard"] {
            let response = match serve(
                admin_post_json(
                    "/admin/providers/set-enabled",
                    &serde_json::json!({"id": id, "enabled": false}),
                ),
                Arc::clone(&state),
            )
            .await
            {
                Ok(response) => response,
                Err(err) => match err {},
            };
            assert_eq!(response.status(), StatusCode::OK);
        }

        let providers = providers_json(Arc::clone(&state)).await;
        assert!(
            !providers.filtering_active,
            "no voter enabled — the UI must be told filtering is off"
        );
        assert_eq!(providers.third_party_count, 1, "baseline only");

        let wire_bytes = query_bytes("example.com.", RecordType::A);
        let query_req = match Request::builder()
            .method(Method::POST)
            .uri("/dns-query")
            .header(header::CONTENT_TYPE, "application/dns-message")
            .body(Full::new(Bytes::from(wire_bytes)))
        {
            Ok(req) => req,
            Err(err) => panic!("fixture request must build: {err}"),
        };
        let response = match serve(query_req, state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "pass-through must still resolve, not fail-closed-block"
        );
    }

    #[tokio::test]
    async fn serve_admin_config_persists_a_change_to_disk_when_a_config_path_is_set() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );

        let update = AdminConfigUpdate {
            timeout_mode: crate::timeout::TimeoutMode::FailClosed,
            serve_baseline_when_filters_unreachable: false,
        };
        let response = match serve(admin_config_request(update), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(status) = serde_json::from_slice::<AdminStatusResponse>(&bytes) else {
            panic!("response body must decode as AdminStatusResponse");
        };
        assert!(status.persisted);

        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the saved file must load back: {err}"),
        };
        assert_eq!(loaded.timeout_mode, update.timeout_mode);
        // T-72/T-73 cross-field read: a timeout-only change must still write
        // the live provider list, not blank `[[providers]]`.
        assert_eq!(loaded.providers, ProviderEntry::default_active_set());
    }

    // T-155: the new toggle round-trips through POST /admin/config -> the
    // echoed status, the live runtime, and resolver_config.toml, and a
    // change to it doesn't blank the timeout mode or provider list.
    #[tokio::test]
    async fn serve_admin_config_round_trips_the_baseline_fallback_toggle() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );

        let update = AdminConfigUpdate {
            timeout_mode: crate::timeout::TimeoutMode::Degraded,
            serve_baseline_when_filters_unreachable: true,
        };
        let response = match serve(admin_config_request(update), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(status) = serde_json::from_slice::<AdminStatusResponse>(&bytes) else {
            panic!("response body must decode as AdminStatusResponse");
        };
        assert!(status.serve_baseline_when_filters_unreachable);
        assert_eq!(status.timeout_mode, crate::timeout::TimeoutMode::Degraded);
        assert!(status.persisted);

        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the saved file must load back: {err}"),
        };
        assert!(loaded.serve_baseline_when_filters_unreachable);
        assert_eq!(loaded.timeout_mode, crate::timeout::TimeoutMode::Degraded);
        assert_eq!(loaded.providers, ProviderEntry::default_active_set());
    }

    // T-146 / T-97 cross-field read: neither `persist_query_log` nor
    // `persist_cache` has an admin route, but an unrelated POST /admin/config
    // still re-serializes the whole file - so both live values (from
    // PersistTarget) must survive the write, not reset to `false`.
    #[tokio::test]
    async fn serve_admin_config_preserves_persist_flags_on_an_unrelated_write() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: true,
                query_log_retention: LogRetention::Day,
                persist_cache: true,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );

        let update = AdminConfigUpdate {
            timeout_mode: crate::timeout::TimeoutMode::FailClosed,
            serve_baseline_when_filters_unreachable: false,
        };
        match serve(admin_config_request(update), state).await {
            Ok(response) => assert_eq!(response.status(), StatusCode::OK),
            Err(err) => match err {},
        }

        match ResolverConfig::load(&path) {
            Ok(loaded) => {
                assert!(
                    loaded.persist_query_log,
                    "an unrelated config write must not blank persist_query_log"
                );
                assert!(
                    loaded.persist_cache,
                    "an unrelated config write must not blank persist_cache"
                );
            }
            Err(err) => panic!("the saved file must load back: {err}"),
        }
    }

    // T-138 (Батч 4.5) cross-field read, closing-advisor-requested: unlike
    // `rating_filter` (a `PersistTarget` snapshot, T-217's known staleness
    // gap), `personal_zone` was deliberately *not* added to `PersistTarget` -
    // every write site reads `state.personal_zone_config_snapshot()` live
    // instead. This test is the empirical proof that design choice actually
    // works, not just "read the code and all 5 sites use the live snapshot"
    // (the T-57/T-139/T-149/T-47/T-77/T-217 class this project keeps
    // re-hitting): hand-edit `[personal_zone]` to a non-default value via
    // `update_personal_zone_config` (the same path `apply_admin_reset` uses),
    // then call a *completely unrelated* write route
    // (`/admin/cache-config/apply`) and confirm the table survives on disk.
    #[tokio::test]
    async fn serve_admin_cache_config_apply_preserves_a_hand_edited_personal_zone() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        state.update_personal_zone_config(PersonalZoneConfig {
            enabled: true,
            frequency_window_days: 21,
            frequency_top_n: 77,
            regularity_window_days: 9,
            regularity_min_days: 3,
        });

        let cache_update = non_default_cache_config_update();
        match serve(admin_cache_config_apply_request(cache_update), state).await {
            Ok(response) => assert_eq!(response.status(), StatusCode::OK),
            Err(err) => match err {},
        }

        match ResolverConfig::load(&path) {
            Ok(loaded) => {
                assert_eq!(
                    loaded.personal_zone,
                    PersonalZoneConfig {
                        enabled: true,
                        frequency_window_days: 21,
                        frequency_top_n: 77,
                        regularity_window_days: 9,
                        regularity_min_days: 3,
                    },
                    "an unrelated cache-config write must not blank or reset \
                     a hand-edited [personal_zone] table"
                );
            }
            Err(err) => panic!("the saved file must load back: {err}"),
        }
    }

    // T-217 fix, empirical proof (same shape as the T-138 `personal_zone`
    // test right above, which this test's own doc comment already forward-
    // references as "T-217, a known staleness gap"): `apply_cache_config`
    // used to read `state.persist.rating_filter.clone()` - a `PersistTarget`
    // snapshot fixed at `state_with_persist()` construction time above, never
    // updated by `POST /admin/rating-filter` (T-127)'s live
    // `update_rating_filter_config`. Set a non-default `[rating_filter]` live
    // (the same call `serve_admin_rating_filter` makes), then call a
    // *completely unrelated* write route and confirm the live value survives
    // on disk instead of being reset back to `RatingFilterConfig::default()`.
    #[tokio::test]
    async fn serve_admin_cache_config_apply_preserves_a_live_rating_filter_change() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        let live_rating_filter = RatingFilterConfig {
            enabled: true,
            lists: vec!["ua".to_string(), "global".to_string()],
        };
        state.update_rating_filter_config(live_rating_filter.clone());

        let cache_update = non_default_cache_config_update();
        match serve(admin_cache_config_apply_request(cache_update), state).await {
            Ok(response) => assert_eq!(response.status(), StatusCode::OK),
            Err(err) => match err {},
        }

        match ResolverConfig::load(&path) {
            Ok(loaded) => {
                assert_eq!(
                    loaded.rating_filter, live_rating_filter,
                    "an unrelated cache-config write must not reset a live \
                     [rating_filter] change back to the stale PersistTarget snapshot"
                );
            }
            Err(err) => panic!("the saved file must load back: {err}"),
        }
    }

    /// One `resolver_config.toml` writer for the ARCH-09 route-pair table:
    /// its name, a call that sets its field(s) to a non-default value, and a
    /// check that a reloaded file still holds that value.
    type ConfigWriter = (
        &'static str,
        fn(&AppState<MockClient>),
        fn(&ResolverConfig) -> bool,
    );

    fn config_writers() -> [ConfigWriter; 9] {
        [
            (
                "config",
                |s| {
                    let _ = super::apply_admin_config(
                        s,
                        AdminConfigUpdate {
                            timeout_mode: crate::timeout::TimeoutMode::FailClosed,
                            serve_baseline_when_filters_unreachable: true,
                        },
                    );
                },
                |c| {
                    c.timeout_mode == crate::timeout::TimeoutMode::FailClosed
                        && c.serve_baseline_when_filters_unreachable
                },
            ),
            (
                "cache-config",
                |s| {
                    assert!(
                        super::apply_cache_config(s, non_default_cache_config_update()).is_ok()
                    );
                },
                |c| matches!(non_default_cache_config_update().into_config(), Ok(want) if c.cache == want),
            ),
            (
                "geoip",
                |s| assert!(super::apply_geoip_change(s, |_| Ok(vec!["RU".to_string()])).is_ok()),
                |c| c.geoip.blocked_countries == ["RU"],
            ),
            (
                "rating-filter",
                |s| {
                    let update = crate::admin::RatingFilterConfigUpdate {
                        enabled: true,
                        lists: vec!["ua".to_string()],
                    };
                    assert!(super::apply_rating_filter_change(s, &update).is_ok());
                },
                |c| c.rating_filter.enabled && c.rating_filter.lists == ["ua"],
            ),
            (
                "blocklist-bundles",
                |s| {
                    let update = crate::admin::BlocklistBundlesConfigUpdate {
                        enabled: true,
                        sources: Some(vec!["hagezi-multi-pro".to_string()]),
                    };
                    assert!(super::apply_blocklist_bundles_change(s, &update).is_ok());
                },
                |c| {
                    c.blocklist_bundles.enabled
                        && c.blocklist_bundles.sources == Some(vec!["hagezi-multi-pro".to_string()])
                },
            ),
            (
                "cctld-block",
                |s| {
                    let update = crate::admin::CctldBlockConfigUpdate {
                        blocked_codes: vec!["ru".to_string()],
                    };
                    assert!(super::apply_cctld_block_change(s, &update).is_ok());
                },
                |c| c.cctld_block.blocked_codes == ["ru"],
            ),
            (
                "plain-dns",
                |s| {
                    let update = crate::admin::PlainDnsConfigUpdate { enabled: true };
                    assert!(super::apply_plain_dns_change(s, update).0.persisted);
                },
                |c| c.plain_dns.enabled,
            ),
            ("jobs", write_jobs, |c| {
                c.jobs.get(crate::jobs::Tunable::GeoipUpdater) == Duration::from_hours(48)
            }),
            ("providers", write_providers, |c| {
                c.providers
                    .iter()
                    .any(|p| p.spec.id == "opendns-familyshield")
            }),
        ]
    }

    fn write_jobs(s: &AppState<MockClient>) {
        let update = crate::jobs::JobIntervalUpdate {
            id: crate::jobs::JobId::GeoipUpdater,
            secs: 172_800,
        };
        assert!(matches!(
            super::apply_job_interval_change(s, &update),
            Ok(r) if r.persisted == Some(true)
        ));
    }

    fn write_providers(s: &AppState<MockClient>) {
        let added = super::apply_provider_change(s, |mut list| {
            let Some(spec) = crate::upstream::builtin_preset("opendns-familyshield") else {
                return Err(super::ProviderRejection::Status(StatusCode::BAD_REQUEST));
            };
            list.push(ProviderEntry {
                spec,
                enabled: true,
            });
            Ok(list)
        });
        assert!(added.is_ok());
    }

    fn assert_config_writers_preserve_each_other(reverse: bool) {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let limits = LimitsConfig {
            max_concurrent_connections: 100,
            handshake_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(20),
        };
        let personal_zone = PersonalZoneConfig {
            enabled: true,
            frequency_window_days: 21,
            frequency_top_n: 77,
            regularity_window_days: 9,
            regularity_min_days: 3,
        };
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 9443,
                persist_query_log: true,
                query_log_retention: LogRetention::Day,
                persist_cache: true,
                rating_filter: RatingFilterConfig::default(),
                limits,
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        state.update_personal_zone_config(personal_zone);

        let mut writers = config_writers();
        if reverse {
            writers.reverse();
        }
        for (step, (name, write, _)) in writers.iter().enumerate() {
            write(&state);
            let loaded = match ResolverConfig::load(&path) {
                Ok(loaded) => loaded,
                Err(err) => panic!("the file saved by {name} must load back: {err}"),
            };
            for (earlier, _, holds) in &writers[..=step] {
                assert!(
                    holds(&loaded),
                    "{earlier}'s value was lost by the {name} write (reverse = {reverse})"
                );
            }
            assert_eq!(loaded.port, 9443, "{name} lost port");
            assert_eq!(loaded.limits, limits, "{name} lost [limits]");
            assert!(loaded.persist_query_log, "{name} lost persist_query_log");
            assert!(loaded.persist_cache, "{name} lost persist_cache");
            assert_eq!(
                loaded.personal_zone, personal_zone,
                "{name} lost [personal_zone]"
            );
        }
    }

    // ARCH-09 (wave 16): `live_resolver_config` and `apply_admin_reset` agree
    // on every field — a field reset seeds but the helper misses (or the
    // reverse) fails here. Full literal, no `..`: a new field must be added.
    #[test]
    fn live_resolver_config_matches_a_fully_non_default_file_after_reset() {
        // `persist_query_log: true` makes the reset mint a persistence key in
        // the OS store for this dir (T-311); StoreTestDir removes it again.
        let dir = crate::key_store::StoreTestDir::new();
        let path = dir.path().join("resolver_config.toml");
        let Ok(cache) = non_default_cache_config_update().into_config() else {
            panic!("fixture cache config must be valid");
        };
        let Some(familyshield) = crate::upstream::builtin_preset("opendns-familyshield") else {
            panic!("fixture preset must exist");
        };
        let limits = LimitsConfig {
            max_concurrent_connections: 100,
            handshake_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(20),
        };
        let on_disk = ResolverConfig {
            port: 9443,
            timeout_mode: crate::timeout::TimeoutMode::Degraded,
            timeout_ms: 3000,
            providers: vec![ProviderEntry {
                spec: familyshield,
                enabled: false,
            }],
            cache,
            geoip: crate::config::GeoipConfig {
                blocked_countries: vec!["RU".to_string()],
            },
            limits,
            serve_baseline_when_filters_unreachable: true,
            domain_sharing_consent: crate::config::DomainSharingConsent::Given,
            persist_query_log: true,
            query_log_retention: LogRetention::Day,
            persist_cache: true,
            rating_filter: RatingFilterConfig {
                enabled: true,
                lists: vec!["ua".to_string()],
            },
            personal_zone: PersonalZoneConfig {
                enabled: true,
                frequency_window_days: 21,
                frequency_top_n: 77,
                regularity_window_days: 9,
                regularity_min_days: 3,
            },
            blocklist_bundles: BlocklistBundlesConfig {
                enabled: true,
                sources: Some(vec!["hagezi-multi-pro".to_string()]),
            },
            cctld_block: crate::config::CctldBlockConfig {
                blocked_codes: vec!["ru".to_string()],
            },
            plain_dns: crate::config::PlainDnsConfig { enabled: true },
            local_forwarder: crate::config::LocalForwarderConfig::default(),
            admin: crate::config::AdminConfig { port: 9444 },
            lan: crate::config::LanConfig::default(),
            jobs: crate::jobs::JobIntervals::default()
                .with(
                    crate::jobs::Tunable::GeoipUpdater,
                    std::time::Duration::from_hours(72),
                )
                .with(
                    crate::jobs::Tunable::CachePersister,
                    std::time::Duration::from_secs(15),
                ),
        };
        if let Err(err) = on_disk.save(&path) {
            panic!("must be able to save the fixture config: {err}");
        }
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 9443,
                persist_query_log: true,
                query_log_retention: LogRetention::Day,
                persist_cache: true,
                rating_filter: RatingFilterConfig::default(),
                limits,
                admin: crate::config::AdminConfig { port: 9444 },
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );

        assert!(super::apply_admin_reset(&state).is_ok());
        assert_eq!(state.live_resolver_config(), on_disk);
    }

    // ARCH-09 (wave 16): every `resolver_config.toml` writer must carry every
    // other writer's live value and the no-route fields. Forward then reverse
    // order covers every ordered pair (A then B, B then A).
    #[test]
    fn every_config_writer_preserves_every_other_writers_field() {
        assert_config_writers_preserve_each_other(false);
        assert_config_writers_preserve_each_other(true);
    }

    // T-76, advisor-caught before commit: an unrelated `POST /admin/config`
    // (providers/timeout-mode only) must not silently wipe a hand-edited
    // `[geoip] blocked_countries` on save - the same "backend snapshots the
    // *other* field's live value too" discipline `persist_lock`'s own doc
    // comment already documents for `providers`/`timeout_mode`/`cache`,
    // extended here to `geoip_countries`. Without the cross-field read this
    // test would fail (the saved file's `[geoip]` table would come back
    // empty).
    #[tokio::test]
    async fn serve_admin_config_does_not_wipe_a_preexisting_geoip_blocked_country_list() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        state.update_geoip_countries(vec!["SE".to_string()]);

        let update = AdminConfigUpdate {
            timeout_mode: crate::timeout::TimeoutMode::FailClosed,
            serve_baseline_when_filters_unreachable: false,
        };
        let response = match serve(admin_config_request(update), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);

        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the saved file must load back: {err}"),
        };
        assert_eq!(
            loaded.geoip.blocked_countries,
            vec!["SE".to_string()],
            "an unrelated providers/timeout-mode change must not wipe the geoip country list"
        );
    }

    // T-58, SPEC.md §8.1's "rapid toggle race" misuse example. Several
    // `POST /admin/config` calls run concurrently (real OS-thread
    // parallelism, `flavor = "multi_thread"` - a current-thread runtime
    // could never interleave these at all, since `apply_admin_config` itself
    // has no `.await` point to yield at) and every one must complete
    // successfully. This is a genuine, empirically-confirmed regression test,
    // not a vacuous one (same discipline T-59's `ROUTES` fix established -
    // verified by watching it fail, not assumed from reading the code): with
    // `state.persist_lock` reverted, this test failed 16/20 runs on this dev
    // machine (`cargo test -- --test-threads=1`, looped); with the lock in
    // place, 20/20 passed. The race window around one small `fs::write` is
    // real and reliably hits under actual thread contention, not just a
    // theoretical concern. What this test proves: no deadlock under real
    // contention, and after every call finishes, the live in-memory settings
    // and the on-disk file agree with each other on *some* one of the applied
    // updates - never a value that matches neither (which a broken
    // read-modify-write, not just a persist-ordering race, could produce).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_admin_config_posts_leave_disk_matching_live_settings() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let config_path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: config_path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );

        let updates = [
            AdminConfigUpdate {
                timeout_mode: crate::timeout::TimeoutMode::FailOpen,
                serve_baseline_when_filters_unreachable: false,
            },
            AdminConfigUpdate {
                timeout_mode: crate::timeout::TimeoutMode::FailClosed,
                serve_baseline_when_filters_unreachable: false,
            },
            AdminConfigUpdate {
                timeout_mode: crate::timeout::TimeoutMode::Degraded,
                serve_baseline_when_filters_unreachable: false,
            },
        ];

        let mut handles = Vec::new();
        for update in updates {
            let state = Arc::clone(&state);
            handles.push(tokio::spawn(async move {
                match serve(admin_config_request(update), state).await {
                    Ok(response) => response.status(),
                    Err(err) => match err {},
                }
            }));
        }
        for handle in handles {
            match handle.await {
                Ok(status) => assert_eq!(status, StatusCode::OK),
                Err(err) => panic!("admin config task must not panic: {err}"),
            }
        }

        let live = *state.runtime.read();
        let loaded = match ResolverConfig::load(&config_path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the persisted file must still load: {err}"),
        };
        assert_eq!(
            loaded.timeout_mode, live.timeout.mode,
            "disk must match the live settings after concurrent admin config writes"
        );
        assert!(
            updates.iter().any(|u| u.timeout_mode == live.timeout.mode),
            "final live settings must match one of the applied updates exactly, not a mix"
        );
    }

    #[tokio::test]
    async fn serve_admin_config_reports_not_persisted_when_no_config_path_is_set() {
        let state = state_with(no_op_client());
        let update = AdminConfigUpdate {
            timeout_mode: crate::timeout::TimeoutMode::FailOpen,
            serve_baseline_when_filters_unreachable: false,
        };
        let response = match serve(admin_config_request(update), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(status) = serde_json::from_slice::<AdminStatusResponse>(&bytes) else {
            panic!("response body must decode as AdminStatusResponse");
        };
        assert!(!status.persisted);
    }

    #[tokio::test]
    async fn serve_admin_reset_rejects_non_post_methods() {
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("/admin/reset")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    // T-149, mirrors serve_admin_config_rejects_a_missing_content_type_even_with_a_valid_json_body
    // - same CSRF gate, same regression risk: a nominally-no-body mutating
    // route is exactly the one a naive implementation forgets to gate
    // (advisor-caught in the plan review, not a test written first).
    #[tokio::test]
    async fn serve_admin_reset_rejects_a_missing_content_type() {
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/reset")
            .body(Full::new(Bytes::from_static(b"{}")))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    fn admin_reset_request() -> Request<Full<Bytes>> {
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/reset")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{}")))
        else {
            panic!("fixture request must build");
        };
        req
    }

    #[tokio::test]
    async fn serve_admin_reset_returns_500_with_no_app_data_configured() {
        let response = match serve(admin_reset_request(), state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    // T-58, SPEC.md §8.1's "malformed override file" misuse example:
    // apply_admin_reset's prepare-then-commit discipline (its own doc
    // comment) means a malformed overrides.toml must leave live state
    // untouched, not half-updated - proven here via Arc pointer identity
    // (the exact same Arc, not just an equal-looking one) rather than value
    // equality, the strongest available proof that no swap happened at all.
    #[tokio::test]
    async fn serve_admin_reset_returns_500_for_a_malformed_overrides_file_and_leaves_state_untouched(
    ) {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let config_path = dir.path().join("resolver_config.toml");
        let overrides_path = dir.path().join("overrides.toml");
        if let Err(err) = std::fs::write(
            &config_path,
            "port = 8443\ntimeout_mode = \"fail_open\"\ntimeout_ms = 2000\n",
        ) {
            panic!("must be able to write the fixture config: {err}");
        }
        if let Err(err) = std::fs::write(&overrides_path, "not valid toml ===") {
            panic!("must be able to write the fixture overrides file: {err}");
        }

        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: config_path,
                    overrides: overrides_path,
                }),
            },
        );
        let before_overrides = std::sync::Arc::as_ptr(&state.overrides.read());
        let before_runtime = *state.runtime.read();
        let before_providers = std::sync::Arc::as_ptr(&state.providers.read());

        let response = match serve(admin_reset_request(), Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            std::sync::Arc::as_ptr(&state.overrides.read()),
            before_overrides,
            "a malformed overrides file must never swap in a new (even empty) OverrideLists"
        );
        assert_eq!(
            std::sync::Arc::as_ptr(&state.providers.read()),
            before_providers,
            "a failed reset must not swap in a new provider list"
        );
        let after_runtime = *state.runtime.read();
        assert_eq!(after_runtime.timeout.mode, before_runtime.timeout.mode);
        assert_eq!(
            after_runtime.timeout.duration,
            before_runtime.timeout.duration
        );
    }

    // T-58, SPEC.md §8.1's "huge override file" misuse example, at the
    // config-file sibling instead: config::MAX_CONFIG_FILE_SIZE's own
    // rejection (unit-tested directly in config.rs) must actually surface as
    // a real 500 through the admin-reset route, not get lost in translation.
    #[tokio::test]
    async fn serve_admin_reset_returns_500_for_an_oversized_resolver_config_file() {
        // `apply_admin_reset` reads the OS credential store (T-163); serialize
        // like every other credential-store test in this crate.
        let _store_guard = store_test_guard();
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let config_path = dir.path().join("resolver_config.toml");
        let oversized = "#".repeat(70 * 1024);
        if let Err(err) = std::fs::write(&config_path, oversized) {
            panic!("must be able to write the fixture config: {err}");
        }
        let overrides_path = dir.path().join("overrides.toml");

        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: config_path,
                    overrides: overrides_path,
                }),
            },
        );

        let response = match serve(admin_reset_request(), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[tokio::test]
    async fn serve_admin_reset_reloads_settings_and_clears_state() {
        let _store_guard = store_test_guard();
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let config_path = dir.path().join("resolver_config.toml");
        let overrides_path = dir.path().join("overrides.toml");
        if let Err(err) = std::fs::write(
            &config_path,
            concat!(
                "port = 8443\ntimeout_mode = \"fail_closed\"\ntimeout_ms = 3000\n",
                "domain_sharing_consent = \"given\"\n\n",
                "[[providers]]\nid = \"quad9\"\nenabled = false\n\n",
                "[[providers]]\nid = \"adguard\"\nenabled = true\n"
            ),
        ) {
            panic!("must be able to write the fixture config: {err}");
        }
        // A real entry, not an empty file - an empty→empty overrides swap
        // would pass even if the load path/swap itself were broken
        // (advisor-caught: same shape as `IsCa::NoCa`'s own "passes because
        // the extension is absent, not because the bytes say so" gotcha).
        // The post-reset query below proves this landed end to end, not
        // just that `state.overrides` holds *some* value.
        if let Err(err) = std::fs::write(&overrides_path, "blocklist = [\"reset-fixture.test\"]\n")
        {
            panic!("must be able to write the fixture overrides file: {err}");
        }

        let ip = Ipv4Addr::new(1, 1, 1, 1);
        let client = MockClient {
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            quorum: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };
        let state = state_with_persist(
            client,
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: config_path,
                    overrides: overrides_path,
                }),
            },
        );

        // Prime the query log with one entry so the test can prove reset
        // actually clears it, not just that it returns 200.
        let wire_bytes = query_bytes("example.com.", RecordType::A);
        if let Err(err) = resolve_doh_request(&wire_bytes, &state, Transport::Doh).await {
            panic!("priming query must resolve: {err}");
        }
        assert_eq!(
            state.query_log.snapshot(std::time::SystemTime::now()).len(),
            1,
            "priming query must have been logged"
        );

        let response = match serve(admin_reset_request(), Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(status) = serde_json::from_slice::<AdminStatusResponse>(&bytes) else {
            panic!("response body must decode as AdminStatusResponse");
        };
        let active_ids: Vec<&str> = status
            .active_providers
            .iter()
            .map(|p| p.id.as_str())
            .collect();
        assert_eq!(
            active_ids,
            vec!["adguard"],
            "reset must reload providers from the fixture file (quad9 disabled)"
        );
        assert_eq!(
            status.timeout_mode,
            crate::timeout::TimeoutMode::FailClosed,
            "reset must reload timeout_mode from the fixture file"
        );
        assert_eq!(status.stats.total, 0, "reset must clear the query log");
        assert!(status.persisted);

        assert!(
            state
                .query_log
                .snapshot(std::time::SystemTime::now())
                .is_empty(),
            "the live query log must actually be empty, not just reported as 0"
        );

        // Proves the overrides swap itself actually took effect (not just
        // that *some* `OverrideLists` value is present) - a fresh query for
        // the fixture's blocklisted domain must be blocked without ever
        // reaching the quorum mock (which would panic if called, since
        // `resolve-fixture.test` was never part of the Instant-response
        // fixtures above).
        let blocklisted_wire_bytes = query_bytes("reset-fixture.test.", RecordType::A);
        if let Err(err) = resolve_doh_request(&blocklisted_wire_bytes, &state, Transport::Doh).await
        {
            panic!("post-reset blocklisted query must still resolve: {err}");
        }
        let entries = state.query_log.snapshot(std::time::SystemTime::now());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].domain, "reset-fixture.test");
        assert_eq!(entries[0].decision, crate::query_log::Decision::Blocked);
        assert_eq!(
            entries[0].decision_source,
            crate::query_log::DecisionSource::Blocklist
        );
    }

    // T-153, advisor-caught gap: `serve_admin_reset_reloads_settings_and_clears_state`
    // above proves `providers`/`timeout_mode` reload, but reset's own new
    // behaviour this slice added - rebuilding `state.cache` from the
    // fixture's `[cache]` table, not just clearing it - had no test at all.
    // `serve_admin_reset_reloads_settings_and_clears_state`'s own log-clear
    // assertion would pass identically whether or not `[cache]` was ever
    // read, since a plain `Cache::clear()` looks the same from outside as a
    // config-driven rebuild unless the *config* values themselves are
    // checked. Values chosen to differ from every field of
    // `CacheConfig::default()` (30s/24h/24h/24h/10_000), so a silently
    // unread `[cache]` table would fail every assertion below, not just one.
    #[tokio::test]
    async fn serve_admin_reset_reloads_cache_config_from_the_fixture_file() {
        let _store_guard = store_test_guard();
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let config_path = dir.path().join("resolver_config.toml");
        let overrides_path = dir.path().join("overrides.toml");
        if let Err(err) = std::fs::write(
            &config_path,
            "port = 8443\ntimeout_mode = \"fail_open\"\ntimeout_ms = 2000\n\n\
             [cache]\nclamp_min_secs = 45\nclamp_max_secs = 1800\n\
             block_verdict_ttl_secs = 1800\nstale_grace_secs = 43200\n\
             max_capacity = 2500\n",
        ) {
            panic!("must be able to write the fixture config: {err}");
        }
        if let Err(err) = std::fs::write(&overrides_path, "") {
            panic!("must be able to write the fixture overrides file: {err}");
        }

        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: config_path,
                    overrides: overrides_path,
                }),
            },
        );

        let response = match serve(admin_reset_request(), Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);

        let cache_config = state.cache.read().config;
        let Ok(expected) = CacheConfig::from_secs(45, 1800, 1800, 43_200, 2_500) else {
            panic!("fixture values must be a valid CacheConfig");
        };
        assert_eq!(
            cache_config, expected,
            "reset must reload [cache] from the fixture file, not just clear the cache"
        );
    }

    // T-76, advisor-caught gap: /admin/reset must reload [geoip]
    // blocked_countries too, same completeness requirement as
    // `serve_admin_reset_reloads_cache_config_from_the_fixture_file` above -
    // a hand-edited country list must take effect on the next reset, not
    // wait for a process restart. Built with a real, loaded GeoipReader
    // (the vendored fixture geoip.rs's own tests use), not
    // `GeoipState::default()` - a `reader: None` state would make this
    // test's whole subject (`blocks_any`) short-circuit to false regardless
    // of whether the reload actually happened, proving nothing.
    #[tokio::test]
    async fn serve_admin_reset_reloads_the_geoip_blocked_country_list_from_the_fixture_file() {
        let _store_guard = store_test_guard();
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let config_path = dir.path().join("resolver_config.toml");
        let overrides_path = dir.path().join("overrides.toml");
        if let Err(err) = std::fs::write(
            &config_path,
            "port = 8443\ntimeout_mode = \"fail_open\"\ntimeout_ms = 2000\n\n\
             [geoip]\nblocked_countries = [\"se\"]\n",
        ) {
            panic!("must be able to write the fixture config: {err}");
        }
        if let Err(err) = std::fs::write(&overrides_path, "") {
            panic!("must be able to write the fixture overrides file: {err}");
        }
        let fixture_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/geoip/GeoIP2-Country-Test.mmdb");
        let Ok(reader) = crate::geoip::GeoipReader::open(&fixture_path) else {
            panic!("geoip fixture must load");
        };

        let state = Arc::new(AppState::new(
            no_op_client(),
            OverridesState {
                lists: OverrideLists::empty(),
                invalid: Vec::new(),
            },
            consented_runtime(),
            CacheState {
                cache: Cache::new(&CacheConfig::default()),
                config: CacheConfig::default(),
            },
            GeoipInit {
                database: GeoipState {
                    reader: Some(Arc::new(reader)),
                    updated_at: None,
                },
                // Starts empty - the reset below is what must populate it
                // from the fixture file's own [geoip] table.
                blocked_countries: Vec::new(),
                source: GeoipSource::DbIpLite,
                rating_filter_config: RatingFilterConfig::default(),
                rating_filter_zone: ZoneLists::default(),
                system_region: None,
            },
            QueryLog::default(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: config_path,
                    overrides: overrides_path,
                }),
            },
        ));

        let response = match serve(admin_reset_request(), Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);

        // ResolverConfig::load normalizes to uppercase - the swapped-in live
        // value must reflect that, not the raw lowercase file text.
        assert_eq!(
            **state.geoip_countries.read(),
            vec!["SE".to_string()],
            "reset must reload [geoip] blocked_countries from the fixture file"
        );
        // And the reload is real, not just a stored string - the actual
        // filter this crate ships (geoip::blocking_country) must now block
        // the fixture's own known-good SE address.
        let se_ip: std::net::IpAddr = match "89.160.20.112".parse() {
            Ok(ip) => ip,
            Err(err) => panic!("valid IPv4 literal: {err}"),
        };
        let geoip_snapshot = Arc::clone(&state.geoip.read());
        let countries_snapshot = Arc::clone(&state.geoip_countries.read());
        assert_eq!(
            crate::geoip::blocking_country(
                geoip_snapshot.reader.as_deref(),
                &countries_snapshot,
                &[se_ip]
            ),
            Some("SE".to_string()),
            "the reloaded country list must actually block the fixture's known SE address"
        );
    }

    fn admin_overrides_add_request(pattern: &str, list: ListKind) -> Request<Full<Bytes>> {
        let Ok(json) = serde_json::to_vec(&OverrideAddRequest {
            pattern: pattern.to_string(),
            list,
        }) else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/overrides/add")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        req
    }

    fn admin_overrides_remove_request(
        domain: &str,
        is_wildcard: bool,
        list: ListKind,
    ) -> Request<Full<Bytes>> {
        let Ok(json) = serde_json::to_vec(&OverrideRemoveRequest {
            domain: domain.to_string(),
            is_wildcard,
            list,
        }) else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/overrides/remove")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        req
    }

    #[tokio::test]
    async fn serve_admin_overrides_returns_the_current_lists_and_conflicts() {
        let overrides = OverrideLists::from_entries_for_test(vec![
            OverrideEntry {
                domain: "example.com".to_string(),
                is_wildcard: false,
                list: ListKind::Allowlist,
            },
            OverrideEntry {
                domain: "example.com".to_string(),
                is_wildcard: false,
                list: ListKind::Blocklist,
            },
        ]);
        let state = state_with_overrides_and_persist(
            no_op_client(),
            overrides,
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: None,
            },
        );
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("/admin/overrides")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<OverrideListsResponse>(&bytes) else {
            panic!("response body must decode as OverrideListsResponse");
        };
        assert_eq!(body.allowlist.len(), 1);
        assert_eq!(body.blocklist.len(), 1);
        assert_eq!(body.conflicts, vec!["example.com".to_string()]);
    }

    #[tokio::test]
    async fn serve_admin_overrides_add_appends_a_new_entry_and_it_is_visible_on_the_next_get() {
        let state = state_with(no_op_client());
        let response = match serve(
            admin_overrides_add_request("example.com", ListKind::Blocklist),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<OverrideListsResponse>(&bytes) else {
            panic!("response body must decode as OverrideListsResponse");
        };
        assert_eq!(body.blocklist.len(), 1);
        assert_eq!(body.blocklist[0].domain, "example.com");
        assert!(!body.blocklist[0].is_wildcard);
        // T-47, advisor-caught: `state_with` sets `paths: None`, so this
        // change live-applies but can't persist - the response must say so,
        // the same "in-memory change succeeded, disk write didn't" honesty
        // `AdminConfigUpdate`'s own `persisted` field already established.
        assert!(!body.persisted);
    }

    #[tokio::test]
    async fn serve_admin_overrides_add_rejects_an_invalid_pattern() {
        let state = state_with(no_op_client());
        let response = match serve(
            admin_overrides_add_request("*.*.broken.example", ListKind::Blocklist),
            state,
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    // Same CSRF concern as `/admin/config` (T-52) - see
    // `content_type_is_json`'s own doc comment. A missing/`text/plain`
    // `Content-Type` is a CORS *simple* request with no preflight, so this
    // gate is the whole defense, not a format nicety.
    #[tokio::test]
    async fn serve_admin_overrides_add_rejects_a_missing_content_type() {
        let Ok(json) = serde_json::to_vec(&OverrideAddRequest {
            pattern: "example.com".to_string(),
            list: ListKind::Blocklist,
        }) else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/overrides/add")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn serve_admin_overrides_remove_removes_the_matching_entry() {
        let overrides = OverrideLists::from_entries_for_test(vec![OverrideEntry {
            domain: "example.com".to_string(),
            is_wildcard: false,
            list: ListKind::Blocklist,
        }]);
        let state = state_with_overrides_and_persist(
            no_op_client(),
            overrides,
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: None,
            },
        );
        let response = match serve(
            admin_overrides_remove_request("example.com", false, ListKind::Blocklist),
            state,
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<OverrideListsResponse>(&bytes) else {
            panic!("response body must decode as OverrideListsResponse");
        };
        assert!(body.blocklist.is_empty());
    }

    // T-47, advisor-caught before implementing: `OverrideLists` only ever
    // holds successfully-*parsed* entries - a save() triggered by an
    // unrelated add must not silently delete a pre-existing line that failed
    // to parse. Proves the raw line survives a save()+reload round trip
    // through the actual admin route, not just through `OverrideLists::save`
    // directly (already covered in `overrides.rs`'s own unit test).
    #[tokio::test]
    async fn serve_admin_overrides_add_persists_and_preserves_a_pre_existing_invalid_line() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let overrides_path = dir.path().join("overrides.toml");
        if let Err(err) = std::fs::write(
            &overrides_path,
            "blocklist = [\"already-here.test\", \"*.*.broken.example\"]\n",
        ) {
            panic!("must be able to write the fixture overrides file: {err}");
        }
        let (overrides, invalid) = match OverrideLists::load(&overrides_path) {
            Ok(result) => result,
            Err(err) => panic!("fixture file must load: {err}"),
        };
        assert_eq!(invalid.len(), 1, "fixture must contain one invalid line");
        let state = Arc::new(AppState::new(
            no_op_client(),
            OverridesState {
                lists: overrides,
                invalid,
            },
            consented_runtime(),
            CacheState {
                cache: Cache::new(&CacheConfig::default()),
                config: CacheConfig::default(),
            },
            GeoipInit {
                database: GeoipState::default(),
                blocked_countries: Vec::new(),
                source: GeoipSource::DbIpLite,
                rating_filter_config: RatingFilterConfig::default(),
                rating_filter_zone: ZoneLists::default(),
                system_region: None,
            },
            QueryLog::default(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: dir.path().join("resolver_config.toml"),
                    overrides: overrides_path.clone(),
                }),
            },
        ));

        let response = match serve(
            admin_overrides_add_request("new.example.com", ListKind::Allowlist),
            state,
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<OverrideListsResponse>(&bytes) else {
            panic!("response body must decode as OverrideListsResponse");
        };
        assert!(body.persisted, "a real path is set, so this must persist");

        let (reloaded, reloaded_invalid) = match OverrideLists::load(&overrides_path) {
            Ok(result) => result,
            Err(err) => panic!("the saved file must load back: {err}"),
        };
        let block_decision = match reloaded.decision("already-here.test") {
            Ok(decision) => decision,
            Err(err) => panic!("expected Ok: {err}"),
        };
        assert_eq!(
            block_decision,
            Some(ListKind::Blocklist),
            "the pre-existing valid entry must survive"
        );
        let allow_decision = match reloaded.decision("new.example.com") {
            Ok(decision) => decision,
            Err(err) => panic!("expected Ok: {err}"),
        };
        assert_eq!(allow_decision, Some(ListKind::Allowlist));
        assert_eq!(
            reloaded_invalid.len(),
            1,
            "the pre-existing invalid line must survive the save, not be silently dropped"
        );
        assert_eq!(reloaded_invalid[0].raw, "*.*.broken.example");
    }

    #[tokio::test]
    async fn serve_admin_overrides_add_invalidates_a_cached_verdict_for_the_newly_blocked_domain() {
        let state = state_with(no_op_client());
        let Ok(key) = CacheKey::new("cache-inval.test", RecordType::A) else {
            panic!("valid fixture domain");
        };
        let cache_state = Arc::clone(&state.cache.read());
        cache_state
            .cache
            .insert(
                key.clone(),
                CacheEntry::new(
                    Verdict::Allow(vec![Ipv4Addr::new(1, 2, 3, 4).into()]),
                    std::time::Duration::from_secs(300),
                ),
            )
            .await;
        assert!(cache_state.cache.get(&key).await.is_some());

        let response = match serve(
            admin_overrides_add_request("cache-inval.test", ListKind::Blocklist),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            cache_state.cache.get(&key).await.is_none(),
            "adding a blocklist entry must invalidate the domain's cached verdict"
        );
    }

    // Same discipline as `concurrent_admin_config_posts_leave_disk_matching_
    // live_settings` (T-58), applied to `overrides_persist_lock` - but the
    // property this asserts is the *stronger* one an advisor review flagged
    // as the actual risk here: without the lock, two concurrent adds both
    // read the same base list, each computes base+own-entry, and the second
    // swap silently discards the first add - a genuine lost update, not just
    // a disk/memory mismatch (both would still consistently show the losing
    // state, so a weaker "disk matches live" assertion wouldn't catch it).
    // Empirically confirmed, not assumed: with `overrides_persist_lock`
    // temporarily reverted to a no-op, this test failed most runs under
    // real OS-thread contention; with the lock in place, it passes
    // consistently.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_admin_overrides_add_posts_lose_no_updates() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let overrides_path = dir.path().join("overrides.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: dir.path().join("resolver_config.toml"),
                    overrides: overrides_path.clone(),
                }),
            },
        );

        let domains = ["a.example.com", "b.example.com", "c.example.com"];
        let mut handles = Vec::new();
        for domain in domains {
            let state = Arc::clone(&state);
            handles.push(tokio::spawn(async move {
                match serve(
                    admin_overrides_add_request(domain, ListKind::Blocklist),
                    state,
                )
                .await
                {
                    Ok(response) => response.status(),
                    Err(err) => match err {},
                }
            }));
        }
        for handle in handles {
            match handle.await {
                Ok(status) => assert_eq!(status, StatusCode::OK),
                Err(err) => panic!("admin overrides add task must not panic: {err}"),
            }
        }

        let live = Arc::clone(&state.overrides.read());
        let (reloaded, _) = match OverrideLists::load(&overrides_path) {
            Ok(result) => result,
            Err(err) => panic!("the persisted file must still load: {err}"),
        };
        for domain in domains {
            let live_decision = match live.lists.decision(domain) {
                Ok(decision) => decision,
                Err(err) => panic!("expected Ok: {err}"),
            };
            assert_eq!(
                live_decision,
                Some(ListKind::Blocklist),
                "{domain} must be present in the live list - a lost update if missing"
            );
            let disk_decision = match reloaded.decision(domain) {
                Ok(decision) => decision,
                Err(err) => panic!("expected Ok: {err}"),
            };
            assert_eq!(
                disk_decision,
                Some(ListKind::Blocklist),
                "{domain} must be present in the persisted file"
            );
        }
    }

    #[tokio::test]
    async fn serve_routes_admin_ui_to_the_embedded_html_document() {
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("/admin/ui")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE),
            Some(&header::HeaderValue::from_static(
                "text/html; charset=utf-8"
            ))
        );
    }

    fn admin_cache_config_apply_request(update: CacheConfigUpdate) -> Request<Full<Bytes>> {
        let Ok(json) = serde_json::to_vec(&update) else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/cache-config/apply")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        req
    }

    fn non_default_cache_config_update() -> CacheConfigUpdate {
        CacheConfigUpdate {
            clamp_min_secs: 45,
            clamp_max_secs: 1800,
            block_verdict_ttl_secs: 1800,
            stale_grace_secs: 43_200,
            max_capacity: 2_500,
        }
    }

    #[tokio::test]
    async fn serve_admin_cache_config_returns_the_default_live_settings() {
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("/admin/cache-config")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(view) = serde_json::from_slice::<CacheConfigView>(&bytes) else {
            panic!("response body must decode as CacheConfigView");
        };
        let defaults = CacheConfig::default().to_secs();
        assert_eq!(view.clamp_min_secs, defaults.clamp_min_secs);
        assert_eq!(view.clamp_max_secs, defaults.clamp_max_secs);
        assert_eq!(view.max_capacity, defaults.max_capacity);
        assert!(view.persisted);
    }

    #[tokio::test]
    async fn serve_admin_cache_config_apply_updates_the_live_settings() {
        let state = state_with(no_op_client());
        let update = non_default_cache_config_update();
        let response = match serve(admin_cache_config_apply_request(update), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(view) = serde_json::from_slice::<CacheConfigView>(&bytes) else {
            panic!("response body must decode as CacheConfigView");
        };
        assert_eq!(view.clamp_min_secs, update.clamp_min_secs);
        assert_eq!(view.clamp_max_secs, update.clamp_max_secs);
        assert_eq!(view.block_verdict_ttl_secs, update.block_verdict_ttl_secs);
        assert_eq!(view.stale_grace_secs, update.stale_grace_secs);
        assert_eq!(view.max_capacity, update.max_capacity);
    }

    #[tokio::test]
    async fn serve_admin_cache_config_apply_rejects_an_inverted_clamp_range() {
        let state = state_with(no_op_client());
        let update = CacheConfigUpdate {
            clamp_min_secs: 100,
            clamp_max_secs: 10,
            ..non_default_cache_config_update()
        };
        let response = match serve(admin_cache_config_apply_request(update), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    // T-256 — Security & Boundary: a value past its cap is a 400, and the
    // live cache config and the file on disk stay as they were; the cap
    // itself is accepted.
    #[tokio::test]
    async fn serve_admin_cache_config_apply_rejects_a_value_past_its_cap_and_changes_nothing() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        let accepted = CacheConfigUpdate {
            stale_grace_secs: 604_800,
            ..non_default_cache_config_update()
        };
        let response = match serve(
            admin_cache_config_apply_request(accepted),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK, "the cap itself is valid");
        let live_before = state.cache.read().config;
        let Ok(file_before) = std::fs::read(&path) else {
            panic!("the accepted change must be on disk");
        };

        for update in [
            CacheConfigUpdate {
                stale_grace_secs: u64::MAX,
                ..non_default_cache_config_update()
            },
            CacheConfigUpdate {
                block_verdict_ttl_secs: 604_801,
                ..non_default_cache_config_update()
            },
            CacheConfigUpdate {
                max_capacity: 1_000_001,
                ..non_default_cache_config_update()
            },
        ] {
            let response =
                match serve(admin_cache_config_apply_request(update), Arc::clone(&state)).await {
                    Ok(response) => response,
                    Err(err) => match err {},
                };
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{update:?}");
            assert_eq!(state.cache.read().config, live_before, "{update:?}");
            match std::fs::read(&path) {
                Ok(now) => assert_eq!(now, file_before, "{update:?}"),
                Err(err) => panic!("config file must still be readable: {err}"),
            }
        }
    }

    // Same CSRF concern as `/admin/config`/`/admin/overrides/add` (T-52/T-47)
    // - see `content_type_is_json`'s own doc comment.
    #[tokio::test]
    async fn serve_admin_cache_config_apply_rejects_a_missing_content_type() {
        let Ok(json) = serde_json::to_vec(&non_default_cache_config_update()) else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/cache-config/apply")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn serve_admin_cache_config_apply_persists_a_change_to_disk_when_a_config_path_is_set() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        let update = non_default_cache_config_update();
        let response = match serve(admin_cache_config_apply_request(update), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(view) = serde_json::from_slice::<CacheConfigView>(&bytes) else {
            panic!("response body must decode as CacheConfigView");
        };
        assert!(view.persisted);

        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the saved file must load back: {err}"),
        };
        let loaded_secs = loaded.cache.to_secs();
        assert_eq!(loaded_secs.clamp_min_secs, update.clamp_min_secs);
        assert_eq!(loaded_secs.max_capacity, update.max_capacity);
    }

    // T-76, same cross-field-read requirement as `serve_admin_config_does_
    // not_wipe_a_preexisting_geoip_blocked_country_list` above, mirrored for
    // this route (`apply_cache_config` reads `state.geoip_countries` too).
    #[tokio::test]
    async fn serve_admin_cache_config_apply_does_not_wipe_a_preexisting_geoip_blocked_country_list()
    {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        state.update_geoip_countries(vec!["DE".to_string()]);

        let update = non_default_cache_config_update();
        let response = match serve(admin_cache_config_apply_request(update), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);

        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the saved file must load back: {err}"),
        };
        assert_eq!(
            loaded.geoip.blocked_countries,
            vec!["DE".to_string()],
            "an unrelated cache-config change must not wipe the geoip country list"
        );
    }

    #[tokio::test]
    async fn serve_admin_cache_config_apply_reports_not_persisted_when_no_config_path_is_set() {
        let state = state_with(no_op_client());
        let response = match serve(
            admin_cache_config_apply_request(non_default_cache_config_update()),
            state,
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(view) = serde_json::from_slice::<CacheConfigView>(&bytes) else {
            panic!("response body must decode as CacheConfigView");
        };
        assert!(!view.persisted);
    }

    // The real flush property (T-153, advisor-caught before implementing: a
    // naive "insert then apply then assert cache.get is None" test would
    // pass trivially against any brand-new empty Cache and prove only that
    // the swap happened, nothing about whether a query actually stops being
    // served from cache). Runs the same query twice via the real
    // resolve_doh_request/handle_query path against a MockClient whose
    // `calls` counter (already used elsewhere in this file to prove
    // cancellation/pass-through) increments once per upstream query: the
    // second identical query must re-query upstream
    // (quad9+cloudflare-malware+adguard+baseline, 4 calls) after a
    // cache-config apply, not silently hit a cache entry that survived the
    // swap.
    #[tokio::test]
    async fn serve_admin_cache_config_apply_forces_a_fresh_upstream_query_not_a_stale_cache_hit() {
        let ip = Ipv4Addr::new(5, 6, 7, 8);
        let client = MockClient {
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            quorum: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };
        let state = state_with(client);
        let wire_bytes = query_bytes("cache-flush.test", RecordType::A);

        let first = match resolve_doh_request(&wire_bytes, &state, Transport::Doh).await {
            Ok(bytes) => bytes,
            Err(err) => panic!("must resolve: {err}"),
        };
        let _ = first;
        let calls_after_first = state.client.calls.load(Ordering::SeqCst);
        assert!(calls_after_first > 0, "the first query must hit upstream");

        // Same domain again, still no config change - must be a cache hit,
        // no new upstream calls.
        let second = match resolve_doh_request(&wire_bytes, &state, Transport::Doh).await {
            Ok(bytes) => bytes,
            Err(err) => panic!("must resolve: {err}"),
        };
        let _ = second;
        assert_eq!(
            state.client.calls.load(Ordering::SeqCst),
            calls_after_first,
            "an unchanged cache-config must still serve the second identical query from cache"
        );

        let apply_response = match serve(
            admin_cache_config_apply_request(non_default_cache_config_update()),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(apply_response.status(), StatusCode::OK);

        let third = match resolve_doh_request(&wire_bytes, &state, Transport::Doh).await {
            Ok(bytes) => bytes,
            Err(err) => panic!("must resolve: {err}"),
        };
        let _ = third;
        assert!(
            state.client.calls.load(Ordering::SeqCst) > calls_after_first,
            "a cache-config apply must flush the cache - the same query afterward must \
             re-query upstream, not silently hit an entry that survived the swap"
        );
    }

    // Same discipline as `concurrent_admin_config_posts_leave_disk_matching_
    // live_settings` (T-58) and `concurrent_admin_overrides_add_posts_lose_
    // no_updates` (T-47), applied one level up: `/admin/config` and
    // `/admin/cache-config/apply` now write into the *same* file
    // (`resolver_config.toml`) via the *same* shared `persist_lock` (T-153).
    // Empirically confirmed the same way those two were, not assumed from
    // the lock alone: with the cache-config route's `_persist_guard` acquire
    // temporarily removed, this test failed 1/20 runs on this dev machine
    // (looped, `cargo test -- --exact` per run) - a narrower window than
    // T-58's 16/20 (this handler does far less work between the two
    // independent lock acquisitions it would otherwise race on, so the
    // interleaving is rarer, not absent); with the shared lock restored,
    // 20/20 passed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_admin_config_and_cache_config_posts_leave_disk_matching_both_live_fields() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let config_path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: config_path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );

        let config_update = AdminConfigUpdate {
            timeout_mode: crate::timeout::TimeoutMode::FailClosed,
            serve_baseline_when_filters_unreachable: false,
        };
        let cache_update = non_default_cache_config_update();

        let config_state = Arc::clone(&state);
        let config_handle = tokio::spawn(async move {
            match serve(admin_config_request(config_update), config_state).await {
                Ok(response) => response.status(),
                Err(err) => match err {},
            }
        });
        let cache_state = Arc::clone(&state);
        let cache_handle = tokio::spawn(async move {
            match serve(admin_cache_config_apply_request(cache_update), cache_state).await {
                Ok(response) => response.status(),
                Err(err) => match err {},
            }
        });
        match config_handle.await {
            Ok(status) => assert_eq!(status, StatusCode::OK),
            Err(err) => panic!("admin config task must not panic: {err}"),
        }
        match cache_handle.await {
            Ok(status) => assert_eq!(status, StatusCode::OK),
            Err(err) => panic!("cache config task must not panic: {err}"),
        }

        let loaded = match ResolverConfig::load(&config_path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the persisted file must still load: {err}"),
        };
        assert_eq!(
            loaded.timeout_mode, config_update.timeout_mode,
            "the timeout-mode change must survive a concurrent cache-config write"
        );
        assert_eq!(
            loaded.providers,
            ProviderEntry::default_active_set(),
            "the provider list must survive a concurrent cache-config write"
        );
        let loaded_cache_secs = loaded.cache.to_secs();
        assert_eq!(
            loaded_cache_secs.clamp_min_secs, cache_update.clamp_min_secs,
            "the cache-config change must survive a concurrent admin-config write"
        );
        assert_eq!(
            loaded_cache_secs.max_capacity, cache_update.max_capacity,
            "the cache-config change must survive a concurrent admin-config write"
        );
    }

    // T-153, advisor-caught gap: `apply_admin_reset` also now writes
    // `state.cache` (rebuilt from `resolver_config.toml`'s own `[cache]`
    // table) and shares `persist_lock` with the cache-config route for
    // exactly this reason (see `apply_admin_reset`'s own doc comment) - but
    // that guard had never been verified empirically to actually matter,
    // the same "confirmed, not assumed" bar
    // `concurrent_admin_config_and_cache_config_posts_leave_disk_matching_
    // both_live_fields` above was held to. Property asserted is symmetric
    // (live matches disk), not "reset wins" or "cache-config wins" - either
    // outcome of the race is legitimate, a *divergence* between the two is
    // not. With `apply_admin_reset`'s `_persist_guard` acquire temporarily
    // removed, this test failed 20/20 runs on this dev machine (looped,
    // `cargo test -- --exact` per run - a wider window than the sibling
    // admin-config/cache-config test's 1/20, since reset does real disk I/O
    // for two files between reading and committing, not just a few in-memory
    // field reads); with the shared lock restored, 20/20 passed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_admin_reset_and_cache_config_apply_leave_disk_matching_live_cache_config() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let config_path = dir.path().join("resolver_config.toml");
        let overrides_path = dir.path().join("overrides.toml");
        if let Err(err) = std::fs::write(
            &config_path,
            "port = 8443\ntimeout_mode = \"fail_open\"\ntimeout_ms = 2000\n",
        ) {
            panic!("must be able to write the fixture config: {err}");
        }
        if let Err(err) = std::fs::write(&overrides_path, "") {
            panic!("must be able to write the fixture overrides file: {err}");
        }
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: config_path.clone(),
                    overrides: overrides_path,
                }),
            },
        );
        let cache_update = non_default_cache_config_update();

        let reset_state = Arc::clone(&state);
        let reset_handle = tokio::spawn(async move {
            match serve(admin_reset_request(), reset_state).await {
                Ok(response) => response.status(),
                Err(err) => match err {},
            }
        });
        let cache_state = Arc::clone(&state);
        let cache_handle = tokio::spawn(async move {
            match serve(admin_cache_config_apply_request(cache_update), cache_state).await {
                Ok(response) => response.status(),
                Err(err) => match err {},
            }
        });
        match reset_handle.await {
            Ok(status) => assert_eq!(status, StatusCode::OK),
            Err(err) => panic!("admin reset task must not panic: {err}"),
        }
        match cache_handle.await {
            Ok(status) => assert_eq!(status, StatusCode::OK),
            Err(err) => panic!("cache config task must not panic: {err}"),
        }

        let loaded = match ResolverConfig::load(&config_path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the persisted file must still load: {err}"),
        };
        let live = state.cache.read().config;
        assert_eq!(
            live, loaded.cache,
            "live cache config must match what's actually on disk after a concurrent \
             reset and cache-config apply - a divergence here is the exact \
             disk-vs-live split apply_admin_reset's persist_lock exists to prevent"
        );
    }

    // T-77: `GET /admin/geoip`/`POST /admin/geoip/add`/`remove`.

    fn admin_geoip_add_request(country: &str) -> Request<Full<Bytes>> {
        let Ok(json) = serde_json::to_vec(&GeoipCountryRequest {
            country: country.to_string(),
        }) else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/geoip/add")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        req
    }

    fn admin_geoip_remove_request(country: &str) -> Request<Full<Bytes>> {
        let Ok(json) = serde_json::to_vec(&GeoipCountryRequest {
            country: country.to_string(),
        }) else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/geoip/remove")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        req
    }

    fn admin_geoip_get_request() -> Request<Full<Bytes>> {
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("/admin/geoip")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        req
    }

    /// The vendored fixture `geoip.rs`/`pipeline.rs`'s own tests already
    /// use (T-74) — a real, structurally valid `MaxMind` database, not a
    /// hand-built one.
    fn open_geoip_fixture() -> crate::geoip::GeoipReader {
        let fixture_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/geoip/GeoIP2-Country-Test.mmdb");
        let Ok(reader) = crate::geoip::GeoipReader::open(&fixture_path) else {
            panic!("geoip fixture must load");
        };
        reader
    }

    // T-78: `database_loaded`/`database_built_at_ms` have three reachable
    // combinations (`AppState::geoip`'s own doc comment) - this test and
    // the two below each cover one, advisor-caught during this task's own
    // planning as needing to stay distinguishable rather than collapsing
    // into a single `Option<u64>` ("date unknown" must not read the same
    // as "GeoIP filtering isn't happening at all").
    #[tokio::test]
    async fn serve_admin_geoip_reports_no_database_loaded_when_none_is_configured() {
        let state = state_with(no_op_client());
        let response = match serve(admin_geoip_get_request(), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<GeoipCountriesResponse>(&bytes) else {
            panic!("response body must decode as GeoipCountriesResponse");
        };
        assert!(!body.database_loaded);
        assert_eq!(body.database_built_at_ms, None);
        assert_eq!(
            body.database_source, None,
            "no reader loaded → no source to classify (T-162)"
        );
    }

    #[tokio::test]
    async fn serve_admin_geoip_reports_the_loaded_databases_build_time() {
        let built_at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
        let state = state_with_geoip_database(
            no_op_client(),
            GeoipState {
                reader: Some(Arc::new(open_geoip_fixture())),
                updated_at: Some(built_at),
            },
        );
        let response = match serve(admin_geoip_get_request(), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<GeoipCountriesResponse>(&bytes) else {
            panic!("response body must decode as GeoipCountriesResponse");
        };
        assert!(body.database_loaded);
        assert_eq!(body.database_built_at_ms, Some(1_700_000_000_000));
    }

    #[tokio::test]
    async fn serve_admin_geoip_reports_a_loaded_database_with_no_known_build_time() {
        let state = state_with_geoip_database(
            no_op_client(),
            GeoipState {
                reader: Some(Arc::new(open_geoip_fixture())),
                updated_at: None,
            },
        );
        let response = match serve(admin_geoip_get_request(), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<GeoipCountriesResponse>(&bytes) else {
            panic!("response body must decode as GeoipCountriesResponse");
        };
        assert!(
            body.database_loaded,
            "a loaded reader must report database_loaded even without a known build time"
        );
        assert_eq!(body.database_built_at_ms, None);
        assert!(
            body.database_source.is_some(),
            "a loaded reader must classify to some DatabaseSource (T-162); the exact \
             DB-IP/GeoLite2/Other mapping is unit-tested in admin.rs"
        );
    }

    /// Holds [`crate::key_store::STORE_TEST_GUARD`] behind an opaque type so
    /// an `async` test can keep it alive across `.await` without tripping
    /// `clippy::await_holding_lock` (which only tracks bare `MutexGuard`
    /// locals) — the same mechanism `MaxmindTestDir`'s `_guard` field relies
    /// on. For credential-store tests that don't build a `MaxmindTestDir`.
    struct StoreTestGuard(#[allow(dead_code)] parking_lot::MutexGuard<'static, ()>);

    fn store_test_guard() -> StoreTestGuard {
        StoreTestGuard(crate::key_store::STORE_TEST_GUARD.lock())
    }

    /// A scratch app-data dir plus a `Drop` that deletes the `MaxMind`
    /// credentials keyring entry derived from it — so these tests, which now
    /// hit the real OS credential store (T-163), never leak an entry into the
    /// dev machine's or CI runner's Credential Manager. Also holds
    /// [`crate::key_store::STORE_TEST_GUARD`] so credential-store tests across
    /// the whole crate run serially (the Windows backend races under
    /// concurrent access even on distinct entries).
    struct MaxmindTestDir {
        dir: tempfile::TempDir,
        _guard: parking_lot::MutexGuard<'static, ()>,
    }

    impl MaxmindTestDir {
        #[cfg(windows)]
        fn path(&self) -> &std::path::Path {
            self.dir.path()
        }
    }

    impl Drop for MaxmindTestDir {
        fn drop(&mut self) {
            let entry = crate::key_store::maxmind_credentials_entry(self.dir.path());
            let _ = crate::key_store::delete_secret(&entry);
        }
    }

    fn maxmind_state_with_tempdir() -> (MaxmindTestDir, Arc<AppState<MockClient>>) {
        let guard = crate::key_store::STORE_TEST_GUARD.lock();
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: dir.path().join("resolver_config.toml"),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        (MaxmindTestDir { dir, _guard: guard }, state)
    }

    fn admin_maxmind_get_request() -> Request<Full<Bytes>> {
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("/admin/geoip/maxmind")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        req
    }

    fn admin_maxmind_post_request(account_id: &str, license_key: &str) -> Request<Full<Bytes>> {
        let Ok(json) = serde_json::to_vec(&MaxmindCredentialsRequest {
            account_id: account_id.to_string(),
            license_key: license_key.to_string(),
        }) else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/geoip/maxmind")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        req
    }

    async fn maxmind_view_via_get(state: Arc<AppState<MockClient>>) -> MaxmindCredentialsView {
        let response = match serve(admin_maxmind_get_request(), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(view) = serde_json::from_slice::<MaxmindCredentialsView>(&bytes) else {
            panic!("response must decode as MaxmindCredentialsView");
        };
        view
    }

    #[tokio::test]
    async fn maxmind_get_reports_not_configured_on_a_fresh_state() {
        let (_dir, state) = maxmind_state_with_tempdir();
        let view = maxmind_view_via_get(state).await;
        assert!(!view.configured);
        assert_eq!(view.account_id, None);
        assert_eq!(view.check, MaxmindCredentialCheck::Skipped);
    }

    // The save-time probe reaches the real `download.maxmind.com`, so the
    // *write* path is exercised without going through the POST handler
    // (`geoip_credentials::save` directly, then a plain GET) — same "network
    // behind `#[ignore]`" discipline the rest of this crate keeps. The
    // `check` result plumbing is covered by `geoip_updater`'s own
    // `#[ignore]`d live test.
    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[tokio::test]
    async fn maxmind_get_echoes_the_account_id_after_a_save_and_never_the_key() {
        let (dir, state) = maxmind_state_with_tempdir();
        if let Err(err) =
            crate::geoip_credentials::save(dir.path(), "acct-987", "a-very-secret-license-key")
        {
            panic!("save fixture must succeed: {err}");
        }
        let view = maxmind_view_via_get(Arc::clone(&state)).await;
        assert!(view.configured);
        assert_eq!(view.account_id.as_deref(), Some("acct-987"));

        let response = match serve(admin_maxmind_get_request(), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        let raw = String::from_utf8_lossy(&body_bytes(response).await).into_owned();
        assert!(
            !raw.contains("a-very-secret-license-key") && !raw.contains("license"),
            "the GET response must never carry the license key in any form: {raw}"
        );
    }

    #[tokio::test]
    async fn maxmind_post_with_a_blank_field_is_400_before_any_probe() {
        let (_dir, state) = maxmind_state_with_tempdir();
        // A blank `license_key` — `geoip_credentials::save` rejects it as
        // `Malformed` before the handler ever builds a client, so this stays
        // network-free.
        let response = match serve(admin_maxmind_post_request("acct", "   "), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[tokio::test]
    async fn maxmind_clear_removes_the_credentials_and_reports_not_configured() {
        let (dir, state) = maxmind_state_with_tempdir();
        if let Err(err) = crate::geoip_credentials::save(dir.path(), "acct", "key") {
            panic!("save fixture must succeed: {err}");
        }
        let Ok(clear_req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/geoip/maxmind/clear")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{}")))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(clear_req, Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(view) = serde_json::from_slice::<MaxmindCredentialsView>(&bytes) else {
            panic!("clear response must decode as MaxmindCredentialsView");
        };
        assert!(!view.configured);
        assert!(
            view.persisted,
            "removing existing credentials must report persisted"
        );
        match crate::geoip_credentials::load(dir.path()) {
            Ok(None) => {}
            Ok(Some(_)) => {
                panic!("the stored credentials must be gone after /clear, got Ok(Some(_))")
            }
            Err(err) => panic!("the stored credentials must be gone after /clear, got Err({err})"),
        }
        assert!(!maxmind_view_via_get(state).await.configured);
    }

    #[test]
    fn update_geoip_source_is_visible_on_the_next_snapshot() {
        let state = state_with(no_op_client());
        assert!(matches!(
            *state.geoip_source_snapshot(),
            GeoipSource::DbIpLite
        ));
        state.update_geoip_source(GeoipSource::Maxmind(
            crate::geoip_credentials::MaxmindCredentials {
                account_id: "acct".to_string(),
                license_key: crate::geoip_credentials::LicenseKey::new("k".to_string()),
            },
        ));
        assert!(matches!(
            *state.geoip_source_snapshot(),
            GeoipSource::Maxmind(_)
        ));
    }

    // The wake channel's "no lost wake" property is tested against the real
    // `geoip_updater::park_until_due`, not re-implemented here. This test only
    // covers that `AppState::wake_geoip_refresh` reaches the same `Notify` the
    // updater parks on.
    #[tokio::test(start_paused = true)]
    async fn wake_geoip_refresh_leaves_a_permit_on_the_handle_the_updater_parks_on() {
        let state = state_with(no_op_client());
        let wake = state.geoip_refresh_wake_handle();
        state.wake_geoip_refresh();
        let start = tokio::time::Instant::now();
        wake.notified().await;
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "wake_geoip_refresh must leave a permit on geoip_refresh_wake_handle()"
        );
    }

    // T-124: the same "wake reaches the updater's Notify" property for the
    // top-N list refresher.
    #[tokio::test(start_paused = true)]
    async fn wake_rating_filter_refresh_reaches_the_handle_the_updater_parks_on() {
        let state = state_with(no_op_client());
        let wake = state.rating_filter_refresh_wake_handle();
        state.wake_rating_filter_refresh();
        let start = tokio::time::Instant::now();
        wake.notified().await;
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    // T-218 Фаза 7, Батч 7.3: the same "wake reaches the updater's Notify"
    // property for the blocklist-bundle refresher.
    #[tokio::test(start_paused = true)]
    async fn wake_blocklist_bundles_refresh_reaches_the_handle_the_updater_parks_on() {
        let state = state_with(no_op_client());
        let wake = state.blocklist_bundles_refresh_wake_handle();
        state.wake_blocklist_bundles_refresh();
        let start = tokio::time::Instant::now();
        wake.notified().await;
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn update_blocklist_bundles_config_is_observed_by_the_next_snapshot() {
        let state = state_with(no_op_client());
        assert!(
            !state.blocklist_bundles_config_snapshot().enabled,
            "sanity: AppState::new's own placeholder must start disabled"
        );
        state.update_blocklist_bundles_config(BlocklistBundlesConfig {
            enabled: true,
            sources: Some(vec!["hagezi-multi-pro".to_string()]),
        });
        let snapshot = state.blocklist_bundles_config_snapshot();
        assert!(snapshot.enabled);
        assert_eq!(snapshot.sources, Some(vec!["hagezi-multi-pro".to_string()]));
    }

    // T-108/advisor: the lazy-hygiene overlay and the zone `Arc` have
    // independent single writers on independent locks — a removal recorded
    // concurrently with a zone swap is not lost (the failure mode of folding
    // `removed` into the `ZoneLists` `Arc`).
    #[test]
    fn a_zone_removal_survives_a_concurrent_zone_swap() {
        let state = state_with(no_op_client());
        state.record_zone_removal("a.example".to_string());
        // A full zone refresh lands (updater's sole write) — it must not
        // touch the removal overlay.
        state.update_rating_filter_zone(ZoneLists::new(vec![
            crate::rating_filter::ZoneSource::new(
                crate::rating_filter::ZoneSourceKind::Global,
                ["b.example".to_string()],
            ),
        ]));
        state.record_zone_removal("c.example".to_string());

        let removed = state.rating_filter_removed_snapshot();
        assert!(removed.contains("a.example"), "pre-swap removal survives");
        assert!(removed.contains("c.example"), "post-swap removal recorded");
        // Idempotent — re-recording is a no-op.
        state.record_zone_removal("a.example".to_string());
        assert_eq!(state.rating_filter_removed_snapshot().len(), 2);
    }

    // ---- T-127: POST /admin/rating-filter ----

    /// Seeds `state`'s live bubble with a one-domain `ua` source, so
    /// `rating_filter_is_active` (and the status `active` field) can be
    /// non-`false` in a test with no `run_topn_updater` running.
    fn seed_ua_zone(state: &AppState<MockClient>) {
        state.update_rating_filter_zone(ZoneLists::new(vec![
            crate::rating_filter::ZoneSource::new(
                crate::rating_filter::ZoneSourceKind::CountryTopN("ua".to_string()),
                ["rozetka.com.ua".to_string()],
            ),
        ]));
    }

    async fn rating_filter_post(
        state: Arc<AppState<MockClient>>,
        enabled: bool,
        lists: &[&str],
    ) -> AdminStatusResponse {
        let body = serde_json::json!({
            "enabled": enabled,
            "lists": lists,
        });
        let response = match serve(admin_post_json("/admin/rating-filter", &body), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "a valid POST must be 200"
        );
        let bytes = body_bytes(response).await;
        match serde_json::from_slice::<AdminStatusResponse>(&bytes) {
            Ok(status) => status,
            Err(err) => panic!("response must decode as AdminStatusResponse: {err}"),
        }
    }

    // Happy path: turning the bubble on with a list that is already loaded
    // makes both `enabled` and `active` true, and the status echoes the
    // available list set for the zone-config card to render.
    #[tokio::test]
    async fn serve_admin_rating_filter_enables_the_bubble_and_the_status_reflects_it() {
        let state = state_with(no_op_client());
        seed_ua_zone(&state);
        let status = rating_filter_post(Arc::clone(&state), true, &["ua"]).await;
        assert!(status.rating_filter.enabled);
        assert!(
            status.rating_filter.active,
            "a seeded non-empty bubble + enabled ⇒ active"
        );
        assert_eq!(status.rating_filter.lists, vec!["ua".to_string()]);
        assert!(
            status
                .rating_filter
                .available_lists
                .contains(&"global".to_string()),
            "the card renders its checkboxes from available_lists"
        );
        assert_eq!(
            status.rating_filter.loaded,
            vec![ZoneListStatusView {
                list: "ua".to_string(),
                domains: 1,
            }]
        );
    }

    // T-138 (Батч 4.5): the personal zone's one source shows up in `loaded`
    // alongside the downloaded ones, and `personal_zone_enabled` reflects
    // the config flag independently of `active` (which stays governed by
    // the downloaded lists alone, per `rating_filter_is_active`'s own doc).
    #[test]
    fn rating_filter_status_view_includes_the_personal_zone_source_and_flag() {
        let state = state_with(no_op_client());
        seed_ua_zone(&state);
        let mut config = (*state.rating_filter_config_snapshot()).clone();
        config.enabled = true;
        config.lists = vec!["ua".to_string()];
        state.update_rating_filter_config(config);
        state.restore_personal_zone(
            crate::personal_zone_stats::PersonalZoneStats::new(
                7,
                crate::personal_zone_stats::DayIndex::from_system_time(SystemTime::now()),
            ),
            ZoneLists::new(vec![crate::rating_filter::ZoneSource::new(
                crate::rating_filter::ZoneSourceKind::Personal,
                ["learned.example".to_string()],
            )]),
            crate::config::PersonalZoneConfig {
                enabled: true,
                ..crate::config::PersonalZoneConfig::default()
            },
        );
        let status = admin_status(&state, true);
        assert!(status.rating_filter.personal_zone_enabled);
        assert!(
            status.rating_filter.loaded.contains(&ZoneListStatusView {
                list: "personal".to_string(),
                domains: 1,
            }),
            "the personal source must appear in loaded alongside downloaded ones"
        );
        assert!(
            status.rating_filter.active,
            "the seeded downloaded `ua` list alone must still gate active"
        );
    }

    // T-227: an unconfigured picker (`lists` empty) with a system region
    // that matches a real available list gets suggested.
    #[test]
    fn rating_filter_status_view_suggests_the_matching_system_region() {
        let state = state_with_system_region(no_op_client(), Some("ua".to_string()));
        let status = admin_status(&state, true);
        assert_eq!(status.rating_filter.suggested_list, Some("ua".to_string()));
    }

    // T-227: once the user has picked anything, the hint must never
    // second-guess their own choice again, even if the region still matches.
    #[test]
    fn rating_filter_status_view_stops_suggesting_once_lists_is_non_empty() {
        let state = state_with_system_region(no_op_client(), Some("ua".to_string()));
        let mut config = (*state.rating_filter_config_snapshot()).clone();
        config.lists = vec!["de".to_string()];
        state.update_rating_filter_config(config);
        let status = admin_status(&state, true);
        assert_eq!(status.rating_filter.suggested_list, None);
    }

    // T-227: a region with no matching curated list (or no region detected at
    // all) suggests nothing rather than a list the user can't actually pick.
    #[test]
    fn rating_filter_status_view_suggests_nothing_for_an_uncurated_region() {
        let state = state_with_system_region(no_op_client(), Some("fr".to_string()));
        let status = admin_status(&state, true);
        assert_eq!(status.rating_filter.suggested_list, None);

        let state_no_region = state_with_system_region(no_op_client(), None);
        let status_no_region = admin_status(&state_no_region, true);
        assert_eq!(status_no_region.rating_filter.suggested_list, None);
    }

    // T-221 regression: before this fix, `restore_personal_zone` silently
    // dropped its `config` argument (it didn't even exist as a parameter) —
    // `AppState::new`'s hardcoded `PersonalZoneConfig::default()`
    // (`enabled: false`) was, in practice, the only value the live gate at
    // `record_personal_visit`/the derivation thresholds ever saw at
    // startup, no matter what `[personal_zone].enabled` said in
    // `resolver_config.toml`. This is the same symptom
    // `GET /admin/status`'s `rating_filter.personal_zone_enabled` showed
    // live during the v0.4.0 smoke test.
    #[test]
    fn restore_personal_zone_applies_its_config_argument() {
        let state = state_with(no_op_client());
        assert!(
            !state.personal_zone_config_snapshot().enabled,
            "sanity: AppState::new's own placeholder must start disabled"
        );
        state.restore_personal_zone(
            crate::personal_zone_stats::PersonalZoneStats::new(
                1,
                crate::personal_zone_stats::DayIndex::from_system_time(SystemTime::now()),
            ),
            ZoneLists::default(),
            crate::config::PersonalZoneConfig {
                enabled: true,
                ..crate::config::PersonalZoneConfig::default()
            },
        );
        assert!(
            state.personal_zone_config_snapshot().enabled,
            "restore_personal_zone must apply its config argument - a real \
             startup passes resolver_config.toml's [personal_zone] table here"
        );
    }

    // T-138 (Батч 4.5, advisor-caught): a non-empty personal zone must never
    // make the bubble `active` on its own — SPEC.md §5.3 п.8's "never an
    // unwelcome surprise" guarantee, reached here via an *empty* downloaded
    // `lists` with a *non-empty* personal zone.
    #[test]
    fn a_personal_zone_alone_never_activates_the_bubble() {
        let state = state_with(no_op_client());
        // `rating_filter.enabled = true` but the downloaded zone stays
        // whatever AppState::new default-constructed it as (empty).
        let mut config = (*state.rating_filter_config_snapshot()).clone();
        config.enabled = true;
        state.update_rating_filter_config(config);
        state.restore_personal_zone(
            crate::personal_zone_stats::PersonalZoneStats::new(
                7,
                crate::personal_zone_stats::DayIndex::from_system_time(SystemTime::now()),
            ),
            ZoneLists::new(vec![crate::rating_filter::ZoneSource::new(
                crate::rating_filter::ZoneSourceKind::Personal,
                ["learned.example".to_string()],
            )]),
            crate::config::PersonalZoneConfig::default(),
        );
        let status = admin_status(&state, true);
        assert!(
            !status.rating_filter.active,
            "an empty downloaded `lists` must stay inert even with a \
             non-empty personal zone - it only ever widens an already-active bubble"
        );
    }

    // Security & boundary: the echoed `lists` is the normalized form
    // (lowercased, deduplicated), never the raw request — same discipline as
    // `serve_admin_geoip_remove`.
    #[tokio::test]
    async fn serve_admin_rating_filter_normalizes_and_dedups_the_list() {
        let state = state_with(no_op_client());
        let status = rating_filter_post(state, true, &["UA", "global", "ua"]).await;
        assert_eq!(
            status.rating_filter.lists,
            vec!["ua".to_string(), "global".to_string()]
        );
    }

    // T-127: `validate_rating_filter_lists` gates on `AVAILABLE_TOPN_LISTS`
    // membership, not just shape. A well-formed code for a dataset that isn't
    // distributed (`"fr"`) is a 400 — same as a malformed code — so
    // `lists ⊆ available_lists` holds for every consumer. (main.js still
    // renders the union defensively, for a config file edited before this
    // check existed.)
    #[tokio::test]
    async fn serve_admin_rating_filter_rejects_a_code_with_no_dataset() {
        let state = state_with(no_op_client());
        let body = serde_json::json!({ "enabled": true, "lists": ["fr"] });
        let response = match serve(admin_post_json("/admin/rating-filter", &body), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    // Security & boundary: a malformed list code is a loud 400, not a
    // silently-dropped entry.
    #[tokio::test]
    async fn serve_admin_rating_filter_rejects_a_malformed_list_code() {
        let state = state_with(no_op_client());
        let body = serde_json::json!({ "enabled": true, "lists": ["ukr"] });
        let response = match serve(admin_post_json("/admin/rating-filter", &body), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    // Security & boundary: the JSON content-type gate is the CSRF defense —
    // a request without it never reaches the handler.
    #[tokio::test]
    async fn serve_admin_rating_filter_rejects_a_missing_content_type() {
        let Ok(json) = serde_json::to_vec(&serde_json::json!({ "enabled": true, "lists": [] }))
        else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/rating-filter")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    // Misuse & fool: enabling with no lists is Fork B — inert, not an error.
    // `enabled` is true, `active` is false, and the pipeline gate agrees.
    #[tokio::test]
    async fn serve_admin_rating_filter_enabled_with_no_lists_is_inert_not_an_error() {
        let state = state_with(no_op_client());
        let status = rating_filter_post(Arc::clone(&state), true, &[]).await;
        assert!(status.rating_filter.enabled);
        assert!(
            !status.rating_filter.active,
            "enabled but no list loaded ⇒ inert (Fork B)"
        );
        assert!(
            !rating_filter_is_active(
                &state.rating_filter_config_snapshot(),
                &state.rating_filter_zone_snapshot(),
            ),
            "the status `active` and the pipeline gate must agree"
        );
    }

    // The turn-on clears the verdict cache so an ALLOW cached at step 4
    // (above the filter) can't outlive the new bubble until its TTL.
    #[tokio::test]
    async fn serve_admin_rating_filter_clears_the_cache_when_it_turns_the_filter_on() {
        let state = state_with(no_op_client());
        seed_ua_zone(&state);
        let Ok(key) = CacheKey::new("cached-allow.test", RecordType::A) else {
            panic!("valid fixture domain");
        };
        let before = Arc::clone(&state.cache.read());
        before
            .cache
            .insert(
                key.clone(),
                CacheEntry::new(
                    Verdict::Allow(vec![Ipv4Addr::new(1, 2, 3, 4).into()]),
                    std::time::Duration::from_secs(300),
                ),
            )
            .await;

        let _ = rating_filter_post(Arc::clone(&state), true, &["ua"]).await;

        let after = Arc::clone(&state.cache.read());
        assert!(
            after.cache.get(&key).await.is_none(),
            "turning the bubble on must clear the verdict cache"
        );
    }

    // A turn-*off* leaves the cache alone — there is nothing the bubble now
    // hides, and clearing it would be a gratuitous cold start.
    #[tokio::test]
    async fn serve_admin_rating_filter_does_not_clear_the_cache_on_a_turn_off() {
        let state = state_with(no_op_client());
        let Ok(key) = CacheKey::new("still-cached.test", RecordType::A) else {
            panic!("valid fixture domain");
        };
        let before = Arc::clone(&state.cache.read());
        before
            .cache
            .insert(
                key.clone(),
                CacheEntry::new(
                    Verdict::Allow(vec![Ipv4Addr::new(1, 2, 3, 4).into()]),
                    std::time::Duration::from_secs(300),
                ),
            )
            .await;

        let _ = rating_filter_post(Arc::clone(&state), false, &["ua"]).await;

        let after = Arc::clone(&state.cache.read());
        assert!(
            after.cache.get(&key).await.is_some(),
            "a turn-off must not clear the cache"
        );
    }

    // Error path: the change live-applies and persists to disk when a config
    // path is set, and reloads with the same `[rating_filter]` table.
    #[tokio::test]
    async fn serve_admin_rating_filter_persists_a_change_to_disk_when_a_config_path_is_set() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        let status = rating_filter_post(state, true, &["ua", "global"]).await;
        assert!(
            status.persisted,
            "a config path is set, so the write must land"
        );

        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the saved file must load back: {err}"),
        };
        assert!(loaded.rating_filter.enabled);
        assert_eq!(
            loaded.rating_filter.lists,
            vec!["ua".to_string(), "global".to_string()]
        );
    }

    // The one predicate `resolve_doh_request` and `GET /admin/status` both
    // read: on ⇔ (enabled ∧ non-empty bubble).
    #[test]
    fn rating_filter_is_active_matches_the_enabled_and_non_empty_rule() {
        let on = RatingFilterConfig {
            enabled: true,
            lists: vec!["ua".to_string()],
        };
        let off = RatingFilterConfig::default();
        let empty = ZoneLists::default();
        let full = ZoneLists::new(vec![crate::rating_filter::ZoneSource::new(
            crate::rating_filter::ZoneSourceKind::Global,
            ["example.com".to_string()],
        )]);
        assert!(
            !rating_filter_is_active(&on, &empty),
            "enabled but empty ⇒ inert"
        );
        assert!(rating_filter_is_active(&on, &full));
        assert!(!rating_filter_is_active(&off, &full), "disabled ⇒ inert");
    }

    // ---- T-218 Фаза 7, Батч 7.4 частина 2: POST /admin/blocklist-bundles ----

    /// Builds a non-empty bundle with one source's status attached — the
    /// `BlocklistBundleState::from_domains` `#[cfg(test)]` constructor leaves
    /// `sources` empty (module doc), so a status-view test that wants a
    /// populated `loaded` list pushes one by hand.
    fn seeded_bundle(domain: &'static str) -> BlocklistBundleState {
        let mut bundle = BlocklistBundleState::from_domains([domain]);
        bundle.sources.push(BlocklistSourceStatus {
            id: "hagezi-multi-pro",
            group: "hagezi-multi-pro",
            entry_count: 1,
            last_updated: Some(SystemTime::now()),
            last_error: None,
        });
        bundle
    }

    async fn blocklist_bundles_post(
        state: Arc<AppState<MockClient>>,
        enabled: bool,
        sources: Option<&[&str]>,
    ) -> AdminStatusResponse {
        let body = serde_json::json!({
            "enabled": enabled,
            "sources": sources,
        });
        let response = match serve(admin_post_json("/admin/blocklist-bundles", &body), state).await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "a valid POST must be 200"
        );
        let bytes = body_bytes(response).await;
        match serde_json::from_slice::<AdminStatusResponse>(&bytes) {
            Ok(status) => status,
            Err(err) => panic!("response must decode as AdminStatusResponse: {err}"),
        }
    }

    // Happy path: `blocklist_bundles_status_view` reflects both the live
    // config and the loaded bundle's per-source metadata, with `entry_count`
    // — not `domains` — carrying the pre-dedup caveat (advisor-catch, see
    // `BlocklistSourceStatusView::entry_count`'s own doc).
    #[test]
    fn blocklist_bundles_status_view_reflects_config_and_bundle_state() {
        let state = state_with(no_op_client());
        state.update_blocklist_bundles(seeded_bundle("ads.example"));
        state.update_blocklist_bundles_config(BlocklistBundlesConfig {
            enabled: true,
            sources: Some(vec!["hagezi-multi-pro".to_string()]),
        });

        let view = blocklist_bundles_status_view(&state);
        assert!(view.enabled);
        assert!(view.active, "seeded non-empty bundle + enabled ⇒ active");
        assert_eq!(view.sources, Some(vec!["hagezi-multi-pro".to_string()]));
        assert!(
            view.available_sources.contains(&"1hosts-lite".to_string()),
            "the card renders its checkboxes from available_sources"
        );
        assert_eq!(
            view.available_sources.len(),
            BLOCKLIST_SOURCES.len(),
            "must enumerate the whole table, not a stale hardcoded count"
        );
        assert_eq!(
            view.loaded,
            vec![BlocklistSourceStatusView {
                id: "hagezi-multi-pro".to_string(),
                group: "hagezi-multi-pro".to_string(),
                entry_count: 1,
                last_updated: view.loaded[0].last_updated,
                last_error: None,
            }]
        );
    }

    // Happy path via the real HTTP route: an explicit `sources` subset
    // round-trips through the status response.
    #[tokio::test]
    async fn serve_admin_blocklist_bundles_enables_with_explicit_sources_and_status_reflects_it() {
        let state = state_with(no_op_client());
        let status =
            blocklist_bundles_post(Arc::clone(&state), true, Some(&["hagezi-multi-pro"])).await;
        assert!(status.blocklist_bundles.enabled);
        assert_eq!(
            status.blocklist_bundles.sources,
            Some(vec!["hagezi-multi-pro".to_string()])
        );
    }

    // Misuse & fool: an unknown source id is a loud 400, not a silently
    // ignored entry — mirrors `serve_admin_rating_filter_rejects_a_code_with_no_dataset`.
    #[tokio::test]
    async fn serve_admin_blocklist_bundles_rejects_an_unknown_source_id() {
        let state = state_with(no_op_client());
        let body = serde_json::json!({ "enabled": true, "sources": ["not-a-real-source"] });
        let response = match serve(admin_post_json("/admin/blocklist-bundles", &body), state).await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    // Security & boundary: the JSON content-type gate is the CSRF defense —
    // a request without it never reaches the handler.
    #[tokio::test]
    async fn serve_admin_blocklist_bundles_rejects_a_missing_content_type() {
        let Ok(json) = serde_json::to_vec(&serde_json::json!({ "enabled": true, "sources": [] }))
        else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/blocklist-bundles")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    // Error path: the change live-applies and persists to disk when a config
    // path is set, and reloads with the same `[blocklist_bundles]` table.
    #[tokio::test]
    async fn serve_admin_blocklist_bundles_persists_a_change_to_disk_when_a_config_path_is_set() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        let status =
            blocklist_bundles_post(state, true, Some(&["hagezi-multi-pro", "1hosts-lite"])).await;
        assert!(
            status.persisted,
            "a config path is set, so the write must land"
        );

        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the saved file must load back: {err}"),
        };
        assert!(loaded.blocklist_bundles.enabled);
        assert_eq!(
            loaded.blocklist_bundles.sources,
            Some(vec![
                "hagezi-multi-pro".to_string(),
                "1hosts-lite".to_string()
            ])
        );
    }

    // Critical regression test (advisor-flagged invariant): `sources: null`
    // must round-trip as `None`, never get resolved into today's concrete id
    // list. `crate::config::BlocklistBundlesConfig`'s own doc spells out the
    // footgun this guards against — a client that GETs status, changes
    // something unrelated, and POSTs the echoed `sources` back must not
    // accidentally freeze the "track everything" selection.
    #[tokio::test]
    async fn serve_admin_blocklist_bundles_none_sources_round_trips_without_freezing() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        let status = blocklist_bundles_post(state, true, None).await;
        assert_eq!(
            status.blocklist_bundles.sources, None,
            "the echoed response must not resolve None into a concrete id list"
        );

        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the saved file must load back: {err}"),
        };
        assert_eq!(
            loaded.blocklist_bundles.sources, None,
            "the persisted file must keep tracking every future source, not freeze today's set"
        );
    }

    async fn cctld_block_post(
        state: Arc<AppState<MockClient>>,
        blocked_codes: &[&str],
    ) -> AdminStatusResponse {
        let body = serde_json::json!({ "blocked_codes": blocked_codes });
        let response = match serve(admin_post_json("/admin/cctld-block", &body), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(
            response.status(),
            StatusCode::OK,
            "a valid POST must be 200"
        );
        let bytes = body_bytes(response).await;
        match serde_json::from_slice::<AdminStatusResponse>(&bytes) {
            Ok(status) => status,
            Err(err) => panic!("response must decode as AdminStatusResponse: {err}"),
        }
    }

    // --- T-305 batch 3b: POST /admin/plain-dns ---

    use crate::admin::{PlainDnsBindFailureView, PlainDnsStateView};
    use crate::wire::{decode_wire_message, encode_wire_message};

    async fn plain_dns_post(
        state: Arc<AppState<MockClient>>,
        enabled: bool,
    ) -> AdminStatusResponse {
        let body = serde_json::json!({ "enabled": enabled });
        let response = match serve(admin_post_json("/admin/plain-dns", &body), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        match serde_json::from_slice::<AdminStatusResponse>(&bytes) {
            Ok(status) => status,
            Err(err) => panic!("response must decode as AdminStatusResponse: {err}"),
        }
    }

    fn plain_query(name: &str, id: u16) -> Vec<u8> {
        let mut query = Message::query();
        query.metadata.id = id;
        query.metadata.recursion_desired = true;
        let Ok(name) = Name::from_str(name) else {
            panic!("fixture name");
        };
        query.add_query(Query::query(name, RecordType::A));
        match encode_wire_message(&query) {
            Ok(bytes) => bytes,
            Err(err) => panic!("encode: {err}"),
        }
    }

    async fn udp_ask(addr: std::net::SocketAddr, wire: &[u8]) -> Message {
        let client = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
            Ok(client) => client,
            Err(err) => panic!("client bind: {err}"),
        };
        if let Err(err) = client.send_to(wire, addr).await {
            panic!("send: {err}");
        }
        let mut buf = [0u8; 1500];
        let received =
            tokio::time::timeout(std::time::Duration::from_secs(5), client.recv(&mut buf)).await;
        let Ok(Ok(len)) = received else {
            panic!("no UDP answer");
        };
        match decode_wire_message(buf.get(..len).unwrap_or_default()) {
            Ok(message) => message,
            Err(err) => panic!("decode: {err}"),
        }
    }

    async fn tcp_ask(addr: std::net::SocketAddr, wire: &[u8]) -> Message {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => stream,
            Err(err) => panic!("connect: {err}"),
        };
        let Ok(len) = u16::try_from(wire.len()) else {
            panic!("fixture fits");
        };
        let mut framed = len.to_be_bytes().to_vec();
        framed.extend_from_slice(wire);
        if let Err(err) = stream.write_all(&framed).await {
            panic!("write: {err}");
        }
        let mut len = [0u8; 2];
        if let Err(err) = stream.read_exact(&mut len).await {
            panic!("read length: {err}");
        }
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
        if let Err(err) = stream.read_exact(&mut body).await {
            panic!("read body: {err}");
        }
        match decode_wire_message(&body) {
            Ok(message) => message,
            Err(err) => panic!("decode: {err}"),
        }
    }

    fn plain_dns_state() -> Arc<AppState<MockClient>> {
        let state = state_with(no_op_client());
        state.set_plain_dns_port(0);
        state.install_plain_dns_resolver();
        state
    }

    // Happy path, end to end: on → both transports answer through the real
    // pipeline (a local name, so no provider is needed) and outbound lookups
    // leave the OS resolver; off → the listener is gone and the mode is back.
    #[tokio::test]
    async fn plain_dns_route_listens_answers_and_stops() {
        let state = plain_dns_state();
        let on = plain_dns_post(Arc::clone(&state), true).await;
        assert!(on.plain_dns.enabled);
        assert_eq!(on.plain_dns.state, PlainDnsStateView::Listening);
        assert!(!on.plain_dns.listening_on.is_empty());
        assert!(state.resolver_mode().is_bootstrap());
        let Some(addr) = state
            .plain_dns_addrs()
            .into_iter()
            .find(std::net::SocketAddr::is_ipv4)
        else {
            panic!("127.0.0.1 must be bound");
        };
        let udp = udp_ask(addr, &plain_query("localhost.", 7)).await;
        assert_eq!(udp.metadata.id, 7);
        assert_eq!(udp.answers.len(), 1);
        let tcp = tcp_ask(addr, &plain_query("app.localhost.", 8)).await;
        assert_eq!(tcp.metadata.id, 8);
        assert_eq!(tcp.answers.len(), 1);

        let off = plain_dns_post(Arc::clone(&state), false).await;
        assert!(!off.plain_dns.enabled);
        assert_eq!(off.plain_dns.state, PlainDnsStateView::Off);
        assert!(off.plain_dns.listening_on.is_empty());
        assert!(!state.resolver_mode().is_bootstrap());
        assert!(state.plain_dns_addrs().is_empty());
    }

    /// Records the hosts [`DohClient::prewarm`] was asked for.
    #[derive(Default)]
    struct PrewarmRecorder {
        hosts: std::sync::Mutex<Vec<String>>,
    }

    impl DohClient for PrewarmRecorder {
        fn query(
            &self,
            _url: &str,
            query: &Message,
        ) -> impl std::future::Future<Output = Result<Message, UpstreamError>> + Send {
            std::future::ready(Ok(query.clone()))
        }

        fn prewarm(&self, hosts: &[&str]) {
            if let Ok(mut seen) = self.hosts.lock() {
                seen.extend(hosts.iter().map(|host| (*host).to_owned()));
            }
        }
    }

    // Going live warms the bootstrap cache with each enabled voter's host —
    // and only those (a disabled voter is not looked up).
    #[tokio::test]
    async fn listening_prewarms_the_enabled_voter_hosts() {
        let mut providers = crate::upstream::ProviderEntry::default_active_set();
        if let Some(first) = providers.first_mut() {
            first.enabled = false;
        }
        let expected: Vec<String> = providers
            .iter()
            .filter(|entry| entry.enabled)
            .filter_map(|entry| crate::upstream::https_url_host(&entry.spec.doh_url))
            .map(str::to_owned)
            .collect();
        assert!(!expected.is_empty());
        let state = Arc::new(AppState::new(
            PrewarmRecorder::default(),
            OverridesState {
                lists: OverrideLists::empty(),
                invalid: Vec::new(),
            },
            RuntimeInit {
                providers,
                plain_dns_port: 0,
                ..consented_runtime()
            },
            CacheState {
                cache: Cache::new(&CacheConfig::default()),
                config: CacheConfig::default(),
            },
            GeoipInit {
                database: GeoipState::default(),
                blocked_countries: Vec::new(),
                source: GeoipSource::DbIpLite,
                rating_filter_config: RatingFilterConfig::default(),
                rating_filter_zone: ZoneLists::default(),
                system_region: None,
            },
            QueryLog::default(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: None,
            },
        ));
        state.install_plain_dns_resolver();
        assert!(state.apply_plain_dns(true).is_none());
        let seen = state
            .client
            .hosts
            .lock()
            .map(|h| h.clone())
            .unwrap_or_default();
        assert_eq!(seen, expected);
        // Already listening: no second warm-up.
        assert!(state.apply_plain_dns(true).is_none());
        let again = state
            .client
            .hosts
            .lock()
            .map(|h| h.len())
            .unwrap_or_default();
        assert_eq!(again, expected.len());
    }

    // Persistence + interaction with /admin/reset: `enabled` lands in
    // resolver_config.toml, a reset re-reads it and keeps listening; a
    // hand-edit to `enabled = false` followed by a reset stops the listener
    // and leaves bootstrap mode.
    #[tokio::test]
    async fn plain_dns_persists_and_admin_reset_follows_the_file() {
        let _store_guard = store_test_guard();
        let Ok(dir) = tempfile::tempdir() else {
            panic!("temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        state.set_plain_dns_port(0);
        state.install_plain_dns_resolver();

        let on = plain_dns_post(Arc::clone(&state), true).await;
        assert!(on.persisted);
        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("saved file must load: {err}"),
        };
        assert!(loaded.plain_dns.enabled);

        let response = match serve(admin_reset_request(), Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!state.plain_dns_addrs().is_empty());
        assert!(state.resolver_mode().is_bootstrap());

        let off = ResolverConfig {
            plain_dns: crate::config::PlainDnsConfig { enabled: false },
            ..loaded
        };
        if let Err(err) = off.save(&path) {
            panic!("save: {err}");
        }
        let response = match serve(admin_reset_request(), Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        assert!(state.plain_dns_addrs().is_empty());
        assert!(!state.resolver_mode().is_bootstrap());
    }

    /// T-312: `DoT` on "853" and `DoH` on "443" (really port 0) on loopback, with
    /// the certificate's expiry and fingerprint.
    #[cfg(feature = "server")]
    fn lan_encrypted_on_loopback(
        dir: &std::path::Path,
    ) -> (super::LanEncrypted, std::time::SystemTime, String) {
        let localhost = [std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
        let tls =
            match crate::lan_tls::load_or_generate(dir, &localhost, std::time::SystemTime::now()) {
                Ok(tls) => tls,
                Err(err) => panic!("LAN certificate: {err}"),
            };
        let expires = tls.expires;
        let sha = tls.sha256.clone();
        let tcp = || match crate::plain_dns::bind_tcp_addrs(&localhost, 0) {
            Ok(listeners) => listeners,
            Err((_, err)) => panic!("bind: {err}"),
        };
        let encrypted = super::LanEncrypted {
            tls,
            dot: Some((853, tcp())),
            doh: Some((443, tcp())),
        };
        (encrypted, expires, sha)
    }

    // T-305 batch 6: with LAN listeners up, the loopback toggle never turns
    // bootstrap mode off; every config rewrite keeps `[lan]`; the status
    // shows the LAN listeners.
    #[cfg(feature = "server")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lan_listeners_keep_bootstrap_on_and_survive_config_rewrites() {
        let _store_guard = store_test_guard();
        let Ok(dir) = tempfile::tempdir() else {
            panic!("temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let parse = |text: &str| match text.parse::<crate::ip_prefix::IpPrefix>() {
            Ok(prefix) => prefix,
            Err(err) => panic!("{text}: {err}"),
        };
        let lan = crate::config::LanConfig {
            listen: vec![std::net::IpAddr::from([192, 168, 1, 10])],
            allow_from: vec![parse("192.168.1.0/24")],
            ..crate::config::LanConfig::default()
        };
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: lan.clone(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        state.set_plain_dns_port(0);
        state.install_plain_dns_resolver();
        // The real listeners bind `[lan] listen`; a test binds loopback.
        let sockets = match crate::plain_dns::bind(0) {
            Ok(sockets) => sockets,
            Err(err) => panic!("bind: {err:?}"),
        };
        // T-312: DoT and DoH beside it, on loopback too.
        let (encrypted, expires, sha) = lan_encrypted_on_loopback(dir.path());
        let doh = state.serve_lan(
            sockets,
            vec![parse("127.0.0.0/8")],
            Some(encrypted),
            std::time::Duration::from_secs(5),
        );
        assert!(doh.is_some_and(|doh| doh.listeners.len() == 1));
        assert!(state.resolver_mode().is_bootstrap());
        state.set_cert_sha256("AB:CD".to_owned());

        plain_dns_post(Arc::clone(&state), true).await;
        let off = plain_dns_post(Arc::clone(&state), false).await;
        assert!(
            state.resolver_mode().is_bootstrap(),
            "the LAN listeners still need bootstrap mode"
        );
        let Some(view) = off.plain_dns.lan else {
            panic!("the status must show the LAN listeners");
        };
        assert_eq!(view.allow_from, ["127.0.0.0/8"]);
        assert_eq!(off.cert_sha256.as_deref(), Some("AB:CD"));
        assert_eq!((view.doh_port, view.dot_port), (Some(443), Some(853)));
        assert_eq!(view.lan_cert_sha256.as_deref(), Some(sha.as_str()));
        let expires_unix = expires
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        assert_eq!(view.lan_cert_expires_unix, Some(expires_unix));
        assert_ne!(view.lan_cert_sha256, off.cert_sha256, "its own certificate");
        assert!(!view.listening_on.is_empty());
        // A forwarder pointed at one of these listeners would loop.
        let Ok(own) = view.listening_on[0].parse::<std::net::SocketAddr>() else {
            panic!("listening_on holds socket addresses");
        };
        assert!(state.is_own_lan_listener(Some(own)));
        assert!(!state.is_own_lan_listener(Some(std::net::SocketAddr::from((
            [192, 168, 1, 1],
            own.port()
        )))));
        assert!(!state.is_own_lan_listener(None));

        let consent =
            consent_post(Arc::clone(&state), &serde_json::json!({ "granted": true })).await;
        assert_eq!(consent.status(), StatusCode::OK);
        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("saved file must load: {err}"),
        };
        assert_eq!(loaded.lan, lan, "a config rewrite must keep [lan]");
    }

    // Interaction: off → on right away on the *same* fixed port (as the
    // real 53 is) — the old sockets must be closed by the time `off` returns.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn plain_dns_rebinds_the_same_port_right_after_off() {
        let state = plain_dns_state();
        plain_dns_post(Arc::clone(&state), true).await;
        let Some(port) = state
            .plain_dns_addrs()
            .first()
            .map(std::net::SocketAddr::port)
        else {
            panic!("must listen");
        };
        state.set_plain_dns_port(port);
        for _ in 0..20 {
            plain_dns_post(Arc::clone(&state), false).await;
            let on = plain_dns_post(Arc::clone(&state), true).await;
            assert_eq!(on.plain_dns.state, PlainDnsStateView::Listening, "{on:?}");
        }
    }

    // Interaction: on → on is a no-op (same addresses), off → on binds again.
    #[tokio::test]
    async fn plain_dns_route_toggles_repeatedly() {
        let state = plain_dns_state();
        plain_dns_post(Arc::clone(&state), true).await;
        let first = state.plain_dns_addrs();
        plain_dns_post(Arc::clone(&state), true).await;
        assert_eq!(state.plain_dns_addrs(), first);
        plain_dns_post(Arc::clone(&state), false).await;
        let again = plain_dns_post(Arc::clone(&state), true).await;
        assert_eq!(again.plain_dns.state, PlainDnsStateView::Listening);
    }

    // Error path: a taken port is BIND_FAILED/PORT_IN_USE, still `enabled`
    // (the next start retries), and DoH keeps answering.
    #[tokio::test]
    async fn a_taken_plain_dns_port_is_bind_failed_and_doh_still_answers() {
        let taken = match std::net::UdpSocket::bind("127.0.0.1:0") {
            Ok(socket) => socket,
            Err(err) => panic!("bind: {err}"),
        };
        let port = match taken.local_addr() {
            Ok(addr) => addr.port(),
            Err(err) => panic!("local_addr: {err}"),
        };
        let state = plain_dns_state();
        state.set_plain_dns_port(port);
        let status = plain_dns_post(Arc::clone(&state), true).await;
        assert!(status.plain_dns.enabled);
        assert_eq!(status.plain_dns.state, PlainDnsStateView::BindFailed);
        assert_eq!(
            status.plain_dns.bind_failure,
            Some(PlainDnsBindFailureView::PortInUse)
        );
        let doh = resolve_doh_request(&plain_query("localhost.", 9), &state, Transport::Doh).await;
        assert!(doh.is_ok(), "DoH must keep answering");
    }

    // Without an installed resolver (every other test state) enabling binds
    // nothing — the fuzz property can't open a port.
    #[tokio::test]
    async fn without_a_resolver_enabling_binds_nothing() {
        let state = state_with(no_op_client());
        state.set_plain_dns_port(0);
        let status = plain_dns_post(Arc::clone(&state), true).await;
        assert_eq!(status.plain_dns.state, PlainDnsStateView::BindFailed);
        assert!(state.plain_dns_addrs().is_empty());
    }

    // Misuse: a body that isn't `{ "enabled": bool }` is 400, and a missing
    // JSON content type never reaches the handler.
    #[tokio::test]
    async fn plain_dns_route_rejects_a_malformed_body_or_content_type() {
        let state = plain_dns_state();
        for body in [
            serde_json::json!({ "enabled": "yes" }),
            serde_json::json!({}),
            serde_json::json!(null),
            serde_json::json!({ "enabled": true, "enabeld": false }),
        ] {
            let response = match serve(
                admin_post_json("/admin/plain-dns", &body),
                Arc::clone(&state),
            )
            .await
            {
                Ok(response) => response,
                Err(err) => match err {},
            };
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
        }
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/plain-dns")
            .body(Full::new(Bytes::from_static(b"{\"enabled\":true}")))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(state.plain_dns_addrs().is_empty());
    }

    // Happy path via the real HTTP route: a full-replace list round-trips
    // through the status response, normalized to lowercase.
    #[tokio::test]
    async fn serve_admin_cctld_block_replaces_the_list_and_status_reflects_it() {
        let state = state_with(no_op_client());
        let status = cctld_block_post(Arc::clone(&state), &["RU", "cn"]).await;
        assert_eq!(
            status.cctld_block.blocked_codes,
            vec!["ru".to_string(), "cn".to_string()]
        );
    }

    // Misuse & fool: a malformed code is a loud 400, not a silently ignored
    // entry — mirrors `serve_admin_blocklist_bundles_rejects_an_unknown_source_id`.
    #[tokio::test]
    async fn serve_admin_cctld_block_rejects_a_malformed_code() {
        let state = state_with(no_op_client());
        let body = serde_json::json!({ "blocked_codes": ["rus"] });
        let response = match serve(admin_post_json("/admin/cctld-block", &body), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    // Security & boundary: the JSON content-type gate is the CSRF defense —
    // a request without it never reaches the handler.
    #[tokio::test]
    async fn serve_admin_cctld_block_rejects_a_missing_content_type() {
        let Ok(json) = serde_json::to_vec(&serde_json::json!({ "blocked_codes": [] })) else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/cctld-block")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    // Error path: the change live-applies and persists to disk when a config
    // path is set, and reloads with the same `[cctld_block]` table.
    #[tokio::test]
    async fn serve_admin_cctld_block_persists_a_change_to_disk_when_a_config_path_is_set() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        let status = cctld_block_post(state, &["ru", "cn"]).await;
        assert!(
            status.persisted,
            "a config path is set, so the write must land"
        );

        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the saved file must load back: {err}"),
        };
        assert_eq!(
            loaded.cctld_block.blocked_codes,
            vec!["ru".to_string(), "cn".to_string()]
        );
    }

    // ---- T-286: domain-sharing consent ----

    fn persist_at(path: std::path::PathBuf, overrides: std::path::PathBuf) -> PersistTarget {
        PersistTarget {
            port: 8443,
            persist_query_log: false,
            query_log_retention: LogRetention::Day,
            persist_cache: false,
            rating_filter: RatingFilterConfig::default(),
            limits: LimitsConfig::default(),
            admin: crate::config::AdminConfig::default(),
            lan: crate::config::LanConfig::default(),
            paths: Some(PersistPaths {
                config: path,
                overrides,
            }),
        }
    }

    async fn consent_post(
        state: Arc<AppState<MockClient>>,
        body: &serde_json::Value,
    ) -> Response<Full<Bytes>> {
        match serve(admin_post_json("/admin/consent", body), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        }
    }

    async fn decode_status(response: Response<Full<Bytes>>) -> AdminStatusResponse {
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        match serde_json::from_slice::<AdminStatusResponse>(&bytes) {
            Ok(status) => status,
            Err(err) => panic!("response body must decode as AdminStatusResponse: {err}"),
        }
    }

    async fn response_code_of(state: &AppState<MockClient>, qtype: RecordType) -> ResponseCode {
        let wire_bytes = query_bytes("example.com.", qtype);
        let bytes = match resolve_doh_request(&wire_bytes, state, Transport::Doh).await {
            Ok(bytes) => bytes,
            Err(err) => panic!("must answer: {err}"),
        };
        match crate::wire::decode_wire_message(&bytes) {
            Ok(message) => message.metadata.response_code,
            Err(err) => panic!("response must decode: {err}"),
        }
    }

    fn answering_client() -> MockClient {
        let ip = Ipv4Addr::new(1, 1, 1, 1);
        MockClient {
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            quorum: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        }
    }

    // Security/boundary: without consent no query reaches any upstream — the
    // panicking mock proves it for the quorum path (A, AAAA) and the
    // single-upstream proxy (HTTPS, MX), and nothing is logged.
    #[tokio::test]
    async fn without_consent_every_query_is_servfail_and_no_upstream_is_called() {
        let state = state_with(no_op_client());
        state.runtime.write().domain_sharing_consent =
            crate::config::DomainSharingConsent::NotGiven;
        for qtype in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::HTTPS,
            RecordType::MX,
        ] {
            assert_eq!(
                response_code_of(&state, qtype).await,
                ResponseCode::ServFail
            );
        }
        assert_eq!(state.client.calls.load(Ordering::SeqCst), 0);
        assert!(state
            .query_log
            .snapshot(std::time::SystemTime::now())
            .is_empty());
    }

    // Happy path: granting consent lets the next query through, and the
    // status and hero say so.
    #[tokio::test]
    async fn granting_consent_lets_queries_reach_the_pipeline() {
        let state = state_with(answering_client());
        state.runtime.write().domain_sharing_consent =
            crate::config::DomainSharingConsent::NotGiven;
        let before = admin_status(&state, true);
        assert!(!before.domain_sharing_consent.is_given());
        assert_eq!(before.hero_state, HeroStateView::ConsentRequired);

        let status = decode_status(
            consent_post(Arc::clone(&state), &serde_json::json!({ "granted": true })).await,
        )
        .await;
        assert!(status.domain_sharing_consent.is_given());
        assert_ne!(status.hero_state, HeroStateView::ConsentRequired);
        assert_eq!(
            response_code_of(&state, RecordType::A).await,
            ResponseCode::NoError
        );
        assert!(state.client.calls.load(Ordering::SeqCst) > 0);
    }

    // Interaction: withdrawing after a working session stops the very next
    // query from leaving the machine.
    #[tokio::test]
    async fn withdrawing_consent_stops_the_next_query_from_reaching_an_upstream() {
        let state = state_with(answering_client());
        assert_eq!(
            response_code_of(&state, RecordType::A).await,
            ResponseCode::NoError
        );
        let calls = state.client.calls.load(Ordering::SeqCst);

        let status = decode_status(
            consent_post(Arc::clone(&state), &serde_json::json!({ "granted": false })).await,
        )
        .await;
        assert!(!status.domain_sharing_consent.is_given());
        assert_eq!(
            response_code_of(&state, RecordType::A).await,
            ResponseCode::ServFail
        );
        assert_eq!(state.client.calls.load(Ordering::SeqCst), calls);
    }

    // Happy path + read side: the change lands on disk, and a file written
    // without the key (every pre-T-286 install) reads as no consent.
    #[tokio::test]
    async fn consent_persists_and_a_file_without_the_key_reads_as_not_granted() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            persist_at(path.clone(), dir.path().join("overrides.toml")),
        );
        let status = decode_status(
            consent_post(Arc::clone(&state), &serde_json::json!({ "granted": true })).await,
        )
        .await;
        assert!(status.persisted);
        match ResolverConfig::load(&path) {
            Ok(loaded) => assert!(loaded.domain_sharing_consent.is_given()),
            Err(err) => panic!("the saved file must load back: {err}"),
        }

        let legacy = dir.path().join("legacy.toml");
        if let Err(err) = std::fs::write(&legacy, "port = 8443\n") {
            panic!("must write the legacy fixture: {err}");
        }
        match ResolverConfig::load(&legacy) {
            Ok(loaded) => assert!(!loaded.domain_sharing_consent.is_given()),
            Err(err) => panic!("a pre-T-286 file must still load: {err}"),
        }
    }

    // Error path: a failed write keeps the live withdrawal but says
    // `persisted: false`, so the UI can warn that a restart would undo it.
    #[tokio::test]
    async fn a_withdrawal_that_cannot_be_saved_still_applies_and_reports_not_persisted() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let unwritable = dir.path().join("missing-dir").join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            persist_at(unwritable, dir.path().join("overrides.toml")),
        );
        let status = decode_status(
            consent_post(Arc::clone(&state), &serde_json::json!({ "granted": false })).await,
        )
        .await;
        assert!(!status.persisted);
        assert!(!status.domain_sharing_consent.is_given());
        assert_eq!(
            status.consent_storage,
            crate::admin::ConsentStorageView::WithdrawalUnsaved
        );
        assert_eq!(
            response_code_of(&state, RecordType::A).await,
            ResponseCode::ServFail
        );
    }

    // Happy path, the other direction: a withdrawal lands on disk as
    // `not_given` and leaves nothing flagged as unsaved.
    #[tokio::test]
    async fn a_withdrawal_is_written_to_disk_and_clears_the_unsaved_flag() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            persist_at(path.clone(), dir.path().join("overrides.toml")),
        );
        state.runtime.write().consent_withdrawal_unsaved = true;
        let status = decode_status(
            consent_post(Arc::clone(&state), &serde_json::json!({ "granted": false })).await,
        )
        .await;
        assert!(status.persisted);
        assert_eq!(
            status.consent_storage,
            crate::admin::ConsentStorageView::Saved
        );
        match ResolverConfig::load(&path) {
            Ok(loaded) => assert!(!loaded.domain_sharing_consent.is_given()),
            Err(err) => panic!("the saved file must load back: {err}"),
        }
    }

    // Interaction: `/admin/reset` re-reads a file that still says `given`
    // after a withdrawal failed to save — it must keep the withdrawal.
    #[tokio::test]
    async fn reset_does_not_undo_a_withdrawal_that_was_never_saved() {
        let _store_guard = store_test_guard();
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let config_path = dir.path().join("resolver_config.toml");
        let overrides_path = dir.path().join("overrides.toml");
        if let Err(err) = std::fs::write(
            &config_path,
            "port = 8443\ndomain_sharing_consent = \"given\"\n",
        ) {
            panic!("must be able to write the fixture config: {err}");
        }
        if let Err(err) = std::fs::write(&overrides_path, "") {
            panic!("must be able to write the fixture overrides file: {err}");
        }
        let state = state_with_persist(no_op_client(), persist_at(config_path, overrides_path));
        {
            let mut runtime = state.runtime.write();
            runtime.domain_sharing_consent = crate::config::DomainSharingConsent::NotGiven;
            runtime.consent_withdrawal_unsaved = true;
        }
        let response = match serve(admin_reset_request(), Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        assert!(!state.domain_sharing_consent_snapshot());
        assert!(state.runtime.read().consent_withdrawal_unsaved);
    }

    // T-305 batch 4, Interaction: `[local_forwarder]` has no route — a hand
    // edit takes effect on `/admin/reset`, removing it makes the forwarder
    // inert, and an unrelated admin write keeps it in the file.
    #[tokio::test]
    async fn reset_applies_a_hand_edited_local_forwarder_and_later_writes_keep_it() {
        let _store_guard = store_test_guard();
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let config_path = dir.path().join("resolver_config.toml");
        let overrides_path = dir.path().join("overrides.toml");
        let table = "[local_forwarder]\nserver = \"192.168.1.1\"\nsuffixes = [\"corp.local\"]\n";
        for (path, text) in [(&config_path, table), (&overrides_path, "")] {
            if let Err(err) = std::fs::write(path, text) {
                panic!("must be able to write a fixture file: {err}");
            }
        }
        let state = state_with_persist(
            no_op_client(),
            persist_at(config_path.clone(), overrides_path),
        );
        let covered = |state: &AppState<_>| {
            state
                .resolver_mode
                .local_forwarder()
                .covers_host("dc1.corp.local")
        };
        assert!(!covered(&state));
        let reset = |state: &Arc<AppState<_>>| serve(admin_reset_request(), Arc::clone(state));
        match reset(&state).await {
            Ok(response) => assert_eq!(response.status(), StatusCode::OK),
            Err(err) => match err {},
        }
        assert!(covered(&state));

        let response =
            consent_post(Arc::clone(&state), &serde_json::json!({ "granted": true })).await;
        assert_eq!(response.status(), StatusCode::OK);
        match crate::config::ResolverConfig::load(&config_path) {
            Ok(saved) => assert_eq!(saved.local_forwarder.suffixes, ["corp.local"]),
            Err(err) => panic!("the saved file must load back: {err}"),
        }

        if let Err(err) = std::fs::write(&config_path, "port = 8443\n") {
            panic!("must be able to rewrite the fixture config: {err}");
        }
        match reset(&state).await {
            Ok(response) => assert_eq!(response.status(), StatusCode::OK),
            Err(err) => match err {},
        }
        assert!(!covered(&state));
    }

    // Misuse: a malformed or extended body is a 400 and changes nothing; a
    // non-JSON content type is refused before the body is read.
    #[tokio::test]
    async fn consent_route_rejects_malformed_bodies_and_non_json_requests() {
        let state = state_with(no_op_client());
        for body in [
            serde_json::json!({}),
            serde_json::json!({ "granted": "yes" }),
            serde_json::json!({ "granted": false, "extra": 1 }),
        ] {
            let response = consent_post(Arc::clone(&state), &body).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
        }
        assert!(state.domain_sharing_consent_snapshot());

        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/consent")
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Full::new(Bytes::from_static(b"{\"granted\":false}")))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert!(state.domain_sharing_consent_snapshot());
    }

    // ---- T-291: POST /admin/query-log-policy ----

    fn query_log_state(app_data: Option<&std::path::Path>) -> Arc<AppState<MockClient>> {
        state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: app_data.map(|dir| PersistPaths {
                    config: dir.join("resolver_config.toml"),
                    overrides: dir.join("overrides.toml"),
                }),
            },
        )
    }

    async fn query_log_policy_post(
        state: Arc<AppState<MockClient>>,
        body: &serde_json::Value,
    ) -> http::Response<Full<Bytes>> {
        match serve(admin_post_json("/admin/query-log-policy", body), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        }
    }

    #[tokio::test]
    async fn the_status_names_the_edition_and_an_older_service_reads_as_desktop() {
        let state = state_with(no_op_client());
        let Ok(desktop) = serve(admin_get("/admin/status"), Arc::clone(&state)).await;
        assert_eq!(
            status_body(desktop).await.edition,
            crate::admin::EditionView::Desktop
        );
        state.set_server_edition(true);
        let Ok(server) = serve(admin_get("/admin/status"), Arc::clone(&state)).await;
        let bytes = body_bytes(server).await;
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap_or_default();
        assert_eq!(json["edition"], "SERVER");
        let mut older = json;
        if let Some(map) = older.as_object_mut() {
            map.remove("edition");
        }
        match serde_json::from_value::<AdminStatusResponse>(older) {
            Ok(status) => assert_eq!(status.edition, crate::admin::EditionView::Desktop),
            Err(err) => panic!("{err}"),
        }
    }

    async fn status_body(response: http::Response<Full<Bytes>>) -> AdminStatusResponse {
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        match serde_json::from_slice::<AdminStatusResponse>(&bytes) {
            Ok(status) => status,
            Err(err) => panic!("response must decode as AdminStatusResponse: {err}"),
        }
    }

    #[cfg(windows)]
    fn segments_dir(dir: &std::path::Path) -> std::path::PathBuf {
        dir.join("query-log")
    }

    // Happy path: 7 days + disk applies live, persists, and the next flush
    // writes the encrypted day file.
    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[tokio::test]
    async fn query_log_policy_switches_to_seven_days_on_disk() {
        let dir = crate::key_store::StoreTestDir::new();
        let state = query_log_state(Some(dir.path()));
        let body = serde_json::json!({ "retention": "7d", "persist": true });
        let status = status_body(query_log_policy_post(Arc::clone(&state), &body).await).await;
        assert_eq!(status.query_log_retention, LogRetention::SevenDays);
        assert_eq!(
            status.query_log_disk,
            crate::admin::QueryLogDiskView::Active
        );
        assert!(status.encrypted_persistence.query_log);
        assert!(status.persisted);

        state.query_log.push(sample_log_entry(
            "kept.example",
            crate::query_log::Decision::Allowed,
        ));
        state.flush_query_log();
        assert!(
            segments_dir(dir.path()).is_dir(),
            "the day file was written"
        );

        let loaded = match ResolverConfig::load(&dir.path().join("resolver_config.toml")) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the saved file must load back: {err}"),
        };
        assert_eq!(loaded.query_log_retention, LogRetention::SevenDays);
        assert!(loaded.persist_query_log);
    }

    // Security & boundary: a window past 24 h without the disk is refused
    // with its own reason and changes nothing.
    #[tokio::test]
    async fn query_log_policy_refuses_a_long_window_kept_only_in_memory() {
        let state = query_log_state(None);
        let body = serde_json::json!({ "retention": "30d", "persist": false });
        let (_, rejection) =
            rejection_of(query_log_policy_post(Arc::clone(&state), &body).await).await;
        assert_eq!(
            rejection.reason,
            AdminErrorReason::QueryLogRetentionNeedsDisk
        );
        assert_eq!(state.query_log_policy(), QueryLogPolicy::default());
    }

    // Misuse & fool: an unknown window, an extra field, or no JSON
    // content type never reach the policy.
    #[tokio::test]
    async fn query_log_policy_rejects_malformed_requests() {
        let state = query_log_state(None);
        for body in [
            serde_json::json!({ "retention": "2d", "persist": true }),
            serde_json::json!({ "retention": "7d", "persist": true, "extra": 1 }),
            serde_json::json!({ "retention": "7d" }),
            serde_json::json!({ "persist": true }),
        ] {
            let (_, rejection) =
                rejection_of(query_log_policy_post(Arc::clone(&state), &body).await).await;
            assert_eq!(rejection.reason, AdminErrorReason::MalformedBody, "{body}");
        }
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/query-log-policy")
            .body(Full::new(Bytes::from_static(
                br#"{"retention":"7d","persist":true}"#,
            )))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(state.query_log_policy(), QueryLogPolicy::default());
    }

    // Error path: persistence asked for with nowhere to keep it reads as a
    // failure on the response itself, never a silent "7 days".
    #[tokio::test]
    async fn query_log_policy_without_an_app_data_dir_reports_the_failure() {
        let state = query_log_state(None);
        let body = serde_json::json!({ "retention": "7d", "persist": true });
        let status = status_body(query_log_policy_post(state, &body).await).await;
        assert_eq!(
            status.query_log_disk,
            crate::admin::QueryLogDiskView::Failed
        );
        assert!(!status.persisted);
    }

    // Interaction: switching persistence off erases the disk copy but keeps
    // what memory holds; the shorter window trims memory at once.
    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[tokio::test]
    async fn switching_query_log_persistence_off_erases_the_disk_copy() {
        let dir = crate::key_store::StoreTestDir::new();
        let state = query_log_state(Some(dir.path()));
        let on = serde_json::json!({ "retention": "7d", "persist": true });
        let _ = status_body(query_log_policy_post(Arc::clone(&state), &on).await).await;
        state.query_log.push(sample_log_entry(
            "erase-me.example",
            crate::query_log::Decision::Allowed,
        ));
        state.flush_query_log();
        assert!(segments_dir(dir.path()).is_dir());

        let off = serde_json::json!({ "retention": "24h", "persist": false });
        let status = status_body(query_log_policy_post(Arc::clone(&state), &off).await).await;

        assert!(!segments_dir(dir.path()).exists(), "the day files are gone");
        assert_eq!(status.query_log_disk, crate::admin::QueryLogDiskView::Off);
        assert!(status.persisted);
        assert_eq!(
            state.query_log.snapshot(std::time::SystemTime::now()).len(),
            1
        );
        state.flush_query_log();
        assert!(
            !segments_dir(dir.path()).exists(),
            "a later flush writes nothing"
        );
    }

    // Interaction: /admin/log/clear erases the disk copy too, so the cleared
    // history does not come back at the next start.
    #[tokio::test]
    async fn clearing_the_log_erases_its_disk_copy_for_good() {
        let dir = crate::key_store::StoreTestDir::new();
        let state = query_log_state(Some(dir.path()));
        let on = serde_json::json!({ "retention": "24h", "persist": true });
        let _ = status_body(query_log_policy_post(Arc::clone(&state), &on).await).await;
        state.query_log.push(sample_log_entry(
            "secret.example",
            crate::query_log::Decision::Allowed,
        ));
        state.flush_query_log();

        let response = match serve(admin_log_clear_request(), Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        state.flush_query_log();

        let restarted = crate::log_persist::load_persisted_query_log(
            Some(dir.path()),
            QueryLogPolicy {
                retention: LogRetention::Day,
                persist: true,
            },
        );
        assert!(restarted
            .log
            .snapshot(std::time::SystemTime::now())
            .is_empty());
    }

    #[test]
    fn blocklist_bundles_is_active_matches_the_enabled_and_non_empty_rule() {
        let on = BlocklistBundlesConfig {
            enabled: true,
            sources: None,
        };
        let off = BlocklistBundlesConfig::default();
        let empty = BlocklistBundleState::default();
        let full = BlocklistBundleState::from_domains(["example.com"]);
        assert!(
            !blocklist_bundles_is_active(&on, &empty),
            "enabled but empty ⇒ inert"
        );
        assert!(blocklist_bundles_is_active(&on, &full));
        assert!(
            !blocklist_bundles_is_active(&off, &full),
            "disabled ⇒ inert"
        );
    }

    #[test]
    fn maxmind_health_starts_not_applicable_and_tracks_source_changes() {
        let state = state_with(no_op_client());
        // A DB-IP Lite start (the test helper's default) is NotApplicable.
        assert_eq!(
            state.maxmind_health_snapshot(),
            crate::geoip_updater::MaxmindHealth::NotApplicable
        );
        // Switching to MaxMind resets to Pending (a woken refresh resolves it).
        state.update_geoip_source(GeoipSource::Maxmind(
            crate::geoip_credentials::MaxmindCredentials {
                account_id: "acct".to_string(),
                license_key: crate::geoip_credentials::LicenseKey::new("k".to_string()),
            },
        ));
        assert_eq!(
            state.maxmind_health_snapshot(),
            crate::geoip_updater::MaxmindHealth::Pending
        );
        // A later refresh outcome lands...
        state.update_maxmind_health(crate::geoip_updater::MaxmindHealth::AuthRejected);
        assert_eq!(
            state.maxmind_health_snapshot(),
            crate::geoip_updater::MaxmindHealth::AuthRejected
        );
        // ...and switching back to DB-IP Lite clears it.
        state.update_geoip_source(GeoipSource::DbIpLite);
        assert_eq!(
            state.maxmind_health_snapshot(),
            crate::geoip_updater::MaxmindHealth::NotApplicable
        );
    }

    #[test]
    fn geoip_source_snapshot_debug_never_contains_the_license_key() {
        let state = state_with(no_op_client());
        state.update_geoip_source(GeoipSource::Maxmind(
            crate::geoip_credentials::MaxmindCredentials {
                account_id: "acct".to_string(),
                license_key: crate::geoip_credentials::LicenseKey::new(
                    "super-secret-license-key-value".to_string(),
                ),
            },
        ));
        let debug = format!("{:?}", state.geoip_source_snapshot());
        assert!(!debug.contains("super-secret-license-key-value"));
        assert!(!debug.contains("license-key-value"));
        assert!(
            debug.contains("acct"),
            "the non-secret field is fine to show"
        );
    }

    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[tokio::test]
    async fn admin_reset_picks_up_a_credentials_change_and_wakes_the_updater() {
        let (dir, state) = maxmind_state_with_tempdir();
        // Seed a valid config so `/admin/reset` has something to reload.
        if let Err(err) = std::fs::write(
            dir.path().join("resolver_config.toml"),
            concat!(
                "port = 8443\ntimeout_mode = \"fail_open\"\ntimeout_ms = 3000\n\n",
                "[[providers]]\nid = \"quad9\"\nenabled = true\n"
            ),
        ) {
            panic!("must be able to write the config fixture: {err}");
        }
        if let Err(err) = std::fs::write(dir.path().join("overrides.toml"), "") {
            panic!("must be able to write the overrides fixture: {err}");
        }
        if let Err(err) = crate::geoip_credentials::save(dir.path(), "acct-42", "the-key") {
            panic!("seeding credentials must succeed: {err}");
        }
        assert!(matches!(
            *state.geoip_source_snapshot(),
            GeoipSource::DbIpLite
        ));

        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/reset")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{}")))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            matches!(*state.geoip_source_snapshot(), GeoipSource::Maxmind(_)),
            "reset must re-read the stored MaxMind credentials into the live source"
        );
    }

    #[tokio::test]
    async fn serve_admin_geoip_returns_the_current_list() {
        let state = state_with(no_op_client());
        state.update_geoip_countries(vec!["SE".to_string(), "DE".to_string()]);
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("/admin/geoip")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<GeoipCountriesResponse>(&bytes) else {
            panic!("response body must decode as GeoipCountriesResponse");
        };
        assert_eq!(
            body.blocked_countries,
            vec!["SE".to_string(), "DE".to_string()]
        );
        assert!(body.persisted);
    }

    #[tokio::test]
    async fn serve_admin_geoip_add_appends_a_new_country_and_it_is_visible_on_the_next_get() {
        let state = state_with(no_op_client());
        let response = match serve(admin_geoip_add_request("SE"), Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<GeoipCountriesResponse>(&bytes) else {
            panic!("response body must decode as GeoipCountriesResponse");
        };
        assert_eq!(body.blocked_countries, vec!["SE".to_string()]);
        // `state_with` sets `paths: None`, so this change live-applies but
        // can't persist - same "in-memory change succeeded, disk write
        // didn't" honesty T-47's own equivalent test already established.
        assert!(!body.persisted);
    }

    #[tokio::test]
    async fn serve_admin_geoip_add_normalizes_a_lowercase_code_to_uppercase() {
        let state = state_with(no_op_client());
        let response = match serve(admin_geoip_add_request("se"), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<GeoipCountriesResponse>(&bytes) else {
            panic!("response body must decode as GeoipCountriesResponse");
        };
        assert_eq!(
            body.blocked_countries,
            vec!["SE".to_string()],
            "a lowercase request must be stored uppercase, same as a config-file entry"
        );
    }

    #[tokio::test]
    async fn serve_admin_geoip_add_is_idempotent_for_an_already_present_country() {
        let state = state_with(no_op_client());
        state.update_geoip_countries(vec!["SE".to_string()]);
        let response = match serve(admin_geoip_add_request("SE"), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<GeoipCountriesResponse>(&bytes) else {
            panic!("response body must decode as GeoipCountriesResponse");
        };
        assert_eq!(
            body.blocked_countries,
            vec!["SE".to_string()],
            "re-adding an already-present code must not duplicate it"
        );
    }

    #[tokio::test]
    async fn serve_admin_geoip_add_rejects_an_invalid_code() {
        let state = state_with(no_op_client());
        let response = match serve(admin_geoip_add_request("RUS"), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    // Same CSRF concern as `/admin/overrides/add` (T-47) - see
    // `content_type_is_json`'s own doc comment.
    #[tokio::test]
    async fn serve_admin_geoip_add_rejects_a_missing_content_type() {
        let Ok(json) = serde_json::to_vec(&GeoipCountryRequest {
            country: "SE".to_string(),
        }) else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/geoip/add")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn serve_admin_geoip_remove_removes_the_matching_country() {
        let state = state_with(no_op_client());
        state.update_geoip_countries(vec!["SE".to_string(), "DE".to_string()]);
        let response = match serve(admin_geoip_remove_request("SE"), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<GeoipCountriesResponse>(&bytes) else {
            panic!("response body must decode as GeoipCountriesResponse");
        };
        assert_eq!(body.blocked_countries, vec!["DE".to_string()]);
    }

    // Advisor-caught during this task's own planning: the stored list is
    // always uppercase, so a lowercase remove request must still match the
    // stored entry, not silently no-op (which would look like a broken
    // "Видалити" button in the UI - nothing tells the caller the country is
    // still there).
    #[tokio::test]
    async fn serve_admin_geoip_remove_accepts_a_lowercase_code_matching_the_stored_uppercase_entry()
    {
        let state = state_with(no_op_client());
        state.update_geoip_countries(vec!["SE".to_string()]);
        let response = match serve(admin_geoip_remove_request("se"), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<GeoipCountriesResponse>(&bytes) else {
            panic!("response body must decode as GeoipCountriesResponse");
        };
        assert!(
            body.blocked_countries.is_empty(),
            "a lowercase remove request must match the stored uppercase entry"
        );
    }

    // Mirrors `serve_admin_geoip_add_rejects_an_invalid_code` - a malformed
    // code on remove must be a loud 400, not a silent no-op against a list
    // it can never match (same advisor catch as the lowercase-match test
    // above, the other half of the same "normalize/validate on both
    // routes, not just add" gap).
    #[tokio::test]
    async fn serve_admin_geoip_remove_rejects_an_invalid_code() {
        let state = state_with(no_op_client());
        state.update_geoip_countries(vec!["SE".to_string()]);
        let response = match serve(admin_geoip_remove_request("Sweden"), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn serve_admin_geoip_add_persists_a_change_to_disk_when_a_config_path_is_set() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        let response = match serve(admin_geoip_add_request("SE"), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<GeoipCountriesResponse>(&bytes) else {
            panic!("response body must decode as GeoipCountriesResponse");
        };
        assert!(body.persisted);

        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the saved file must load back: {err}"),
        };
        assert_eq!(loaded.geoip.blocked_countries, vec!["SE".to_string()]);
    }

    // T-77, mirrors `serve_admin_config_does_not_wipe_a_preexisting_geoip_
    // blocked_country_list`/`serve_admin_cache_config_apply_does_not_wipe_a_
    // preexisting_geoip_blocked_country_list` in the other direction: an
    // unrelated `/admin/geoip/add` must not silently wipe already-persisted
    // `providers`/`timeout_mode`/`[cache]` back to their defaults on save -
    // same cross-field-read discipline `persist_lock`'s own doc comment
    // documents for all three fields.
    #[tokio::test]
    async fn serve_admin_geoip_add_does_not_wipe_preexisting_providers_and_cache_config() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: path.clone(),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        let providers_update = AdminConfigUpdate {
            timeout_mode: crate::timeout::TimeoutMode::FailClosed,
            serve_baseline_when_filters_unreachable: false,
        };
        let response = match serve(admin_config_request(providers_update), Arc::clone(&state)).await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let cache_update = non_default_cache_config_update();
        let response = match serve(
            admin_cache_config_apply_request(cache_update),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);

        let response = match serve(admin_geoip_add_request("SE"), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);

        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the saved file must load back: {err}"),
        };
        assert_eq!(
            loaded.providers,
            ProviderEntry::default_active_set(),
            "an unrelated geoip add must not wipe the provider list"
        );
        assert_eq!(
            loaded.timeout_mode, providers_update.timeout_mode,
            "an unrelated geoip add must not wipe the timeout mode"
        );
        let Ok(expected_cache) = cache_update.into_config() else {
            panic!("fixture cache update must be valid");
        };
        assert_eq!(
            loaded.cache, expected_cache,
            "an unrelated geoip add must not wipe the cache config"
        );
    }

    // T-54: `GET /admin/log`/`POST /admin/log/clear`.

    #[tokio::test]
    async fn serve_admin_log_returns_an_empty_array_for_an_empty_log() {
        let state = state_with(no_op_client());
        let response = match serve(admin_log_request(None), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<LogQueryResponse>(&bytes) else {
            panic!("body must decode as LogQueryResponse");
        };
        assert!(body.entries.is_empty());
        assert!(!body.truncated);
    }

    // T-79: proves the whole `GeoIP` block's `geoip_country` survives the
    // full HTTP round-trip (LogEntry -> LogEntryView::from_entry ->
    // serde_json), not just the direct-call unit test already covering
    // `LogEntryView::from_entry` in `admin.rs`.
    #[tokio::test]
    async fn serve_admin_log_reports_the_real_geoip_country_for_a_geoip_sourced_entry() {
        let state = state_with(no_op_client());
        let mut entry = sample_log_entry("blocked.example", crate::query_log::Decision::Blocked);
        entry.decision_source = crate::query_log::DecisionSource::Geoip;
        entry.voters = Vec::new();
        entry.geoip_country = Some("SE".to_string());
        state.query_log.push(entry);

        let response = match serve(admin_log_request(None), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<LogQueryResponse>(&bytes) else {
            panic!("body must decode as LogQueryResponse");
        };
        assert_eq!(body.entries.len(), 1);
        assert_eq!(body.entries[0].geoip_country, Some("SE".to_string()));
    }

    #[tokio::test]
    async fn serve_admin_log_filters_by_domain_contains() {
        let state = state_with(no_op_client());
        state.query_log.push(sample_log_entry(
            "match.example",
            crate::query_log::Decision::Allowed,
        ));
        state.query_log.push(sample_log_entry(
            "other.example",
            crate::query_log::Decision::Allowed,
        ));

        let response = match serve(admin_log_request(Some("domain_contains=match")), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<LogQueryResponse>(&bytes) else {
            panic!("body must decode as LogQueryResponse");
        };
        assert_eq!(body.entries.len(), 1);
        assert_eq!(body.entries[0].domain, "match.example");
    }

    #[tokio::test]
    async fn serve_admin_log_filters_by_decision() {
        let state = state_with(no_op_client());
        state.query_log.push(sample_log_entry(
            "blocked.example",
            crate::query_log::Decision::Blocked,
        ));
        state.query_log.push(sample_log_entry(
            "allowed.example",
            crate::query_log::Decision::Allowed,
        ));

        let response = match serve(admin_log_request(Some("decision=BLOCKED")), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<LogQueryResponse>(&bytes) else {
            panic!("body must decode as LogQueryResponse");
        };
        assert_eq!(body.entries.len(), 1);
        assert_eq!(body.entries[0].domain, "blocked.example");
    }

    #[tokio::test]
    async fn serve_admin_log_filters_by_voter() {
        let state = state_with(no_op_client());
        let mut adguard_entry =
            sample_log_entry("adguard-voted.example", crate::query_log::Decision::Allowed);
        adguard_entry.voters = vec![VoterRecord {
            provider_id: "adguard".to_string(),
            verdict: VoterVerdict::Allow,
            allow_ip_count: Some(1),
            error_message: None,
        }];
        state.query_log.push(adguard_entry);
        state.query_log.push(sample_log_entry(
            "quad9-voted.example",
            crate::query_log::Decision::Allowed,
        ));

        let response = match serve(admin_log_request(Some("voter=adguard")), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<LogQueryResponse>(&bytes) else {
            panic!("body must decode as LogQueryResponse");
        };
        assert_eq!(body.entries.len(), 1);
        assert_eq!(body.entries[0].domain, "adguard-voted.example");
    }

    // Advisor-caught during planning: an unrecognized `decision`/`voter`
    // value must never silently fall back to "no filter" (the facet's own
    // `ALL`) - these three prove the actual HTTP behavior is 400, not just
    // that `parse_log_query` returns an `Err` in isolation.

    #[tokio::test]
    async fn serve_admin_log_rejects_an_unrecognized_decision_value() {
        let response = match serve(
            admin_log_request(Some("decision=BLOCKD")),
            state_with(no_op_client()),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn serve_admin_log_rejects_an_unrecognized_voter_value() {
        let response = match serve(
            admin_log_request(Some("voter=bogus")),
            state_with(no_op_client()),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn serve_admin_log_rejects_a_non_numeric_limit() {
        let response = match serve(
            admin_log_request(Some("limit=abc")),
            state_with(no_op_client()),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn serve_admin_log_caps_the_response_at_the_requested_limit_and_reports_truncated() {
        let state = state_with(no_op_client());
        for i in 0..5 {
            state.query_log.push(sample_log_entry(
                &format!("domain{i}.example"),
                crate::query_log::Decision::Allowed,
            ));
        }

        let response = match serve(admin_log_request(Some("limit=2")), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<LogQueryResponse>(&bytes) else {
            panic!("body must decode as LogQueryResponse");
        };
        assert_eq!(body.entries.len(), 2);
        assert!(body.truncated);
        // The *newest* two, not the oldest two - domain3/domain4 were pushed
        // last.
        assert_eq!(body.entries[0].domain, "domain3.example");
        assert_eq!(body.entries[1].domain, "domain4.example");
    }

    // T-291: `?before_seq=` pages to older entries.
    #[tokio::test]
    async fn serve_admin_log_before_seq_returns_the_next_older_page() {
        let state = state_with(no_op_client());
        for name in ["a", "b", "c", "d"] {
            state.query_log.push(sample_log_entry(
                &format!("{name}.example"),
                crate::query_log::Decision::Allowed,
            ));
        }
        let first = match serve(admin_log_request(Some("limit=2")), Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        let Ok(first) = serde_json::from_slice::<LogQueryResponse>(&body_bytes(first).await) else {
            panic!("body must decode as LogQueryResponse");
        };
        let Some(cursor) = first.entries.first().map(|e| e.seq) else {
            panic!("first page is not empty");
        };
        let query = format!("limit=1&before_seq={cursor}");

        let response = match serve(admin_log_request(Some(&query)), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<LogQueryResponse>(&bytes) else {
            panic!("body must decode as LogQueryResponse");
        };
        let domains: Vec<&str> = body.entries.iter().map(|e| e.domain.as_str()).collect();
        assert_eq!(
            domains,
            vec!["b.example"],
            "the newest entry older than the cursor"
        );
        assert!(body.truncated, "a.example is still older");
    }

    #[tokio::test]
    async fn serve_admin_log_rejects_a_malformed_before_seq() {
        for query in [
            "before_seq=",
            "before_seq=abc",
            "before_seq=-1",
            "before_seq=1.5",
            "before_seq=99999999999999999999",
        ] {
            let response =
                match serve(admin_log_request(Some(query)), state_with(no_op_client())).await {
                    Ok(response) => response,
                    Err(err) => match err {},
                };
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
        }
    }

    #[tokio::test]
    async fn serve_admin_log_clear_rejects_a_missing_content_type() {
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/log/clear")
            .body(Full::new(Bytes::from_static(b"{}")))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn serve_admin_log_clear_actually_empties_the_log() {
        let state = state_with(no_op_client());
        state.query_log.push(sample_log_entry(
            "to-be-cleared.example",
            crate::query_log::Decision::Allowed,
        ));
        assert_eq!(
            state.query_log.snapshot(std::time::SystemTime::now()).len(),
            1
        );

        let response = match serve(admin_log_clear_request(), Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        assert!(state
            .query_log
            .snapshot(std::time::SystemTime::now())
            .is_empty());
    }

    #[test]
    fn parse_log_query_defaults_to_no_filters_and_the_default_limit() {
        let Ok(parsed) = parse_log_query(None) else {
            panic!("None must parse");
        };
        assert!(parsed.domain_contains.is_none());
        assert!(parsed.decision.is_none());
        assert!(parsed.voter.is_none());
        assert_eq!(parsed.limit, DEFAULT_LOG_LIMIT);
    }

    #[test]
    fn parse_log_query_percent_decodes_domain_contains() {
        let Ok(parsed) = parse_log_query(Some("domain_contains=a%20b")) else {
            panic!("must parse")
        };
        assert_eq!(parsed.domain_contains.as_deref(), Some("a b"));
    }

    #[test]
    fn parse_log_query_clamps_a_limit_above_the_hard_cap() {
        let Ok(parsed) = parse_log_query(Some("limit=999999")) else {
            panic!("must parse")
        };
        assert_eq!(parsed.limit, MAX_LOG_LIMIT);
    }

    // Advisor-caught on the closing review: `?limit=0` against a non-empty
    // log would silently return an empty-but-successful result,
    // indistinguishable from "nothing matched the filter" - rejected
    // outright instead, the same "don't silently answer a probably-buggy
    // request" reasoning as the unrecognized-decision/voter checks above.
    #[test]
    fn parse_log_query_rejects_a_zero_limit() {
        match parse_log_query(Some("limit=0")) {
            Err(LogQueryError::BadLimit) => {}
            other => panic!("expected BadLimit, got {other:?}"),
        }
    }

    #[test]
    fn parse_log_query_rejects_invalid_percent_encoding() {
        match parse_log_query(Some("domain_contains=%ff%fe")) {
            Err(LogQueryError::BadEncoding) => {}
            other => panic!("expected BadEncoding, got {other:?}"),
        }
    }

    // Advisor-caught on the closing review: `parse_log_query`'s `"ALLOWED"/
    // "BLOCKED"/"FAILED"` literals are a second, independent copy of the
    // wire strings `DecisionView`'s serde `rename_all` produces - nothing
    // ties them together, so a future casing change to one side could
    // silently desync from the other (the response would emit a value the
    // filter can no longer accept). This test pins both sides against each
    // other, not just against a hardcoded expectation.
    #[test]
    fn parse_log_query_decision_literals_match_decision_views_actual_wire_strings() {
        use crate::query_log::Decision;
        for decision in [Decision::Allowed, Decision::Blocked, Decision::Failed] {
            let Ok(wire) = serde_json::to_string(&DecisionView::from(decision)) else {
                panic!("must serialize")
            };
            let wire = wire.trim_matches('"');
            let Ok(parsed) = parse_log_query(Some(&format!("decision={wire}"))) else {
                panic!("must parse the value DecisionView itself just produced")
            };
            assert_eq!(parsed.decision, Some(decision));
        }
    }

    #[test]
    fn parse_log_query_ignores_an_unrecognized_key() {
        let Ok(parsed) = parse_log_query(Some("nonsense=1&domain_contains=x")) else {
            panic!("must parse")
        };
        assert_eq!(parsed.domain_contains.as_deref(), Some("x"));
    }

    proptest::proptest! {
        // T-54, same discipline as `wire_bytes_from_get_never_panics_on_arbitrary_query_strings`
        // (T-58): the query-string parsing boundary for a second admin GET
        // route must never panic on arbitrary client input, whatever it
        // decides to return.
        #[test]
        fn parse_log_query_never_panics_on_arbitrary_query_strings(query in "\\PC{0,256}") {
            let _ = parse_log_query(Some(&query));
        }
    }

    #[tokio::test]
    async fn serve_admin_shutdown_rejects_non_post_methods() {
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("/admin/shutdown")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    // T-149, same CSRF regression class as serve_admin_reset_rejects_a_missing_content_type
    // - the highest blast-radius route on this channel is exactly the one
    // that must never be reachable via a CORS-simple cross-origin request.
    #[tokio::test]
    async fn serve_admin_shutdown_rejects_a_missing_content_type() {
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/shutdown")
            .body(Full::new(Bytes::from_static(b"{}")))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn serve_admin_shutdown_returns_200_and_signals_the_watch_channel() {
        let state = state_with(no_op_client());
        let mut rx = state.shutdown_handle();
        assert!(!*rx.borrow(), "must start unsignaled");

        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/shutdown")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{}")))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);

        match tokio::time::timeout(std::time::Duration::from_secs(1), rx.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => panic!("sender must not have been dropped: {err}"),
            Err(elapsed) => panic!("shutdown signal must arrive promptly: {elapsed}"),
        }
        assert!(*rx.borrow(), "signaled value must be true");
    }

    // T-303: quit.flag seen while the service is still starting - before the
    // accept loop subscribed - must still stop it.
    #[tokio::test]
    async fn a_shutdown_requested_before_anyone_subscribed_is_not_lost() {
        let state = state_with(no_op_client());
        state.request_shutdown();
        let mut rx = state.shutdown_handle();
        let waited =
            tokio::time::timeout(std::time::Duration::from_secs(1), rx.wait_for(|stop| *stop))
                .await
                .map(|seen| seen.map(|_| ()));
        match waited {
            Ok(Ok(())) => {}
            Ok(Err(err)) => panic!("sender must not have been dropped: {err}"),
            Err(elapsed) => panic!("an early shutdown request was lost: {elapsed}"),
        }
    }

    // A second `/admin/shutdown` after every receiver has already been
    // dropped (main.rs's accept loop, mid-drain) must still answer 200, not
    // fail - see serve_admin_shutdown's own doc comment for why.
    #[tokio::test]
    async fn serve_admin_shutdown_still_returns_200_once_every_receiver_is_dropped() {
        let state = state_with(no_op_client());
        drop(state.shutdown_handle());

        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/shutdown")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{}")))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
    }

    // T-314: `POST /admin/selftest`.

    async fn selftest_response(
        state: &Arc<AppState<MockClient>>,
        req: Request<Full<Bytes>>,
    ) -> http::Response<Full<Bytes>> {
        match serve(req, Arc::clone(state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        }
    }

    fn selftest_post() -> Request<Full<Bytes>> {
        admin_post_json(ADMIN_SELFTEST_PATH, &serde_json::json!({}))
    }

    async fn selftest_checks(response: http::Response<Full<Bytes>>) -> Vec<SelftestCheckView> {
        assert_eq!(response.status(), StatusCode::OK);
        match serde_json::from_slice::<SelftestResponse>(&body_bytes(response).await) {
            Ok(body) => body.checks,
            Err(err) => panic!("selftest body: {err}"),
        }
    }

    #[test]
    fn selftest_waits_only_after_a_run_that_queried_the_providers() {
        let now = tokio::time::Instant::now();
        let ten = Duration::from_secs(10);
        assert_eq!(selftest_wait(None, now, true), None);
        assert_eq!(selftest_wait(Some(now), now, false), None);
        assert_eq!(
            selftest_wait(Some(now), now, true),
            Some(SELFTEST_LIVE_INTERVAL)
        );
        assert_eq!(
            selftest_wait(Some(now), now + ten, true),
            SELFTEST_LIVE_INTERVAL.checked_sub(ten)
        );
        assert_eq!(
            selftest_wait(Some(now), now + SELFTEST_LIVE_INTERVAL, true),
            None
        );
    }

    #[tokio::test]
    async fn selftest_refuses_a_non_json_request_and_any_field() {
        let state = state_with(no_op_client());
        let Ok(plain) = Request::builder()
            .method(Method::POST)
            .uri(ADMIN_SELFTEST_PATH)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Full::new(Bytes::from_static(b"{}")))
        else {
            panic!("fixture request must build");
        };
        assert_eq!(
            selftest_response(&state, plain).await.status(),
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        let extra = admin_post_json(ADMIN_SELFTEST_PATH, &serde_json::json!({"live": true}));
        let (_, rejection) = rejection_of(selftest_response(&state, extra).await).await;
        assert_eq!(rejection.reason, AdminErrorReason::MalformedBody);
        let Ok(get) = Request::builder()
            .method(Method::GET)
            .uri(ADMIN_SELFTEST_PATH)
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        assert_eq!(
            selftest_response(&state, get).await.status(),
            StatusCode::METHOD_NOT_ALLOWED
        );
    }

    #[tokio::test]
    async fn selftest_without_a_data_directory_runs_the_local_checks_only() {
        let state = state_with(no_op_client());
        let checks = selftest_checks(selftest_response(&state, selftest_post()).await).await;
        let by_name = |name: &str| {
            checks
                .iter()
                .find(|c| c.name == name)
                .map(|c| (c.result, c.cause.as_str()))
        };
        assert_eq!(
            by_name("service"),
            Some((SelftestOutcomeView::Ok, "answers"))
        );
        for name in ["configuration", "doh_listener", "filtering", "block"] {
            assert_eq!(
                by_name(name),
                Some((SelftestOutcomeView::Skip, "no_data_dir")),
                "{name}: {checks:?}"
            );
        }
        for absent in ["data_directory", "browser_sign_in", "lan"] {
            assert_eq!(by_name(absent), None, "{absent}");
        }
        assert_eq!(
            by_name("certificate"),
            Some((SelftestOutcomeView::Info, "unknown"))
        );
        // Nothing left the machine, so a second run right away is fine.
        let again = selftest_response(&state, selftest_post()).await;
        assert_eq!(again.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn selftest_answers_409_while_a_run_is_going() {
        let state = state_with(no_op_client());
        let running = state.selftest.lock().await;
        assert_eq!(
            selftest_response(&state, selftest_post()).await.status(),
            StatusCode::CONFLICT
        );
        drop(running);
        assert_eq!(
            selftest_response(&state, selftest_post()).await.status(),
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn selftest_answers_429_within_the_interval_of_a_run_that_went_out() {
        let dir = tempdir();
        let state = state_in(dir.path());
        assert!(
            crate::selftest::sends_live_query(&selftest_facts(&state)),
            "the fixture must be one whose run queries the providers"
        );
        *state.selftest.lock().await = Some(tokio::time::Instant::now());
        let response = selftest_response(&state, selftest_post()).await;
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        let retry = response
            .headers()
            .get(header::RETRY_AFTER)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<u64>().ok());
        assert!(
            retry.is_some_and(|secs| (29..=30).contains(&secs)),
            "{retry:?}"
        );
    }

    #[tokio::test]
    async fn a_run_that_sent_nothing_out_starts_no_interval() {
        // No cert.pem: the own listener can't be asked, so neither can the
        // providers, although the facts say this run would query them.
        let dir = tempdir();
        let state = state_in(dir.path());
        assert!(crate::selftest::sends_live_query(&selftest_facts(&state)));
        let checks = selftest_checks(selftest_response(&state, selftest_post()).await).await;
        let by_name = |name: &str| {
            checks
                .iter()
                .find(|c| c.name == name)
                .map(|c| (c.result, c.cause.as_str()))
        };
        assert_eq!(
            by_name("doh_listener").map(|(result, _)| result),
            Some(SelftestOutcomeView::Fail)
        );
        assert_eq!(
            by_name("filtering"),
            Some((SelftestOutcomeView::Skip, "not_checked"))
        );
        assert_eq!(*state.selftest.lock().await, None);
        let second = selftest_response(&state, selftest_post()).await;
        assert_eq!(second.status(), StatusCode::OK);
    }

    #[test]
    fn only_the_running_selftests_marker_marks_a_doh_query() {
        let state = state_with(no_op_client());
        let with = |value: &str| {
            let mut headers = http::HeaderMap::new();
            if let Ok(value) = http::HeaderValue::from_str(value) {
                headers.insert(crate::admin::SELFTEST_MARKER_HEADER, value);
            }
            headers
        };
        assert_eq!(doh_transport(&with("abc"), &state), Transport::Doh);
        {
            let _run = SelftestMarkerGuard::set(&state.selftest_marker, String::from("abc"));
            assert_eq!(doh_transport(&with("abc"), &state), Transport::SelfTest);
            assert_eq!(doh_transport(&with("abd"), &state), Transport::Doh);
            assert_eq!(
                doh_transport(&http::HeaderMap::new(), &state),
                Transport::Doh
            );
        }
        assert_eq!(doh_transport(&with("abc"), &state), Transport::Doh);
    }

    #[tokio::test]
    async fn selftest_and_reset_run_side_by_side() {
        let state = state_with(no_op_client());
        let reset = || admin_post_json(ADMIN_RESET_PATH, &serde_json::json!({}));
        // Without a data directory a reset has nothing to reread: whatever it
        // answers alone, it must answer the same next to a self-test run.
        let alone = selftest_response(&state, reset()).await.status();
        let (selftest, beside) = tokio::join!(
            selftest_response(&state, selftest_post()),
            selftest_response(&state, reset())
        );
        assert_eq!(selftest.status(), StatusCode::OK);
        assert_eq!(beside.status(), alone);
    }

    // Хвиля 14 (T-268): `/admin/request-remove-all` hands the request to the
    // tray and removes nothing itself.

    fn tempdir() -> tempfile::TempDir {
        match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("tempdir: {err}"),
        }
    }

    fn remove_all_request(content_type: Option<&str>, method: Method) -> Request<Full<Bytes>> {
        let mut builder = Request::builder()
            .method(method)
            .uri("/admin/request-remove-all");
        if let Some(content_type) = content_type {
            builder = builder.header(header::CONTENT_TYPE, content_type);
        }
        match builder.body(Full::new(Bytes::from_static(b"{}"))) {
            Ok(req) => req,
            Err(err) => panic!("fixture request must build: {err}"),
        }
    }

    fn state_in(dir: &std::path::Path) -> Arc<AppState<MockClient>> {
        state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: dir.join("resolver_config.toml"),
                    overrides: dir.join("overrides.toml"),
                }),
            },
        )
    }

    async fn remove_all_response(
        state: Arc<AppState<MockClient>>,
        req: Request<Full<Bytes>>,
    ) -> Response<Full<Bytes>> {
        match serve(req, state).await {
            Ok(response) => response,
            Err(err) => match err {},
        }
    }

    #[tokio::test]
    async fn request_remove_all_rejects_non_post_methods() {
        let response = remove_all_response(
            state_with(no_op_client()),
            remove_all_request(Some("application/json"), Method::GET),
        )
        .await;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn request_remove_all_rejects_a_missing_or_foreign_content_type() {
        for content_type in [None, Some("text/plain")] {
            let dir = tempdir();
            let response = remove_all_response(
                state_in(dir.path()),
                remove_all_request(content_type, Method::POST),
            )
            .await;
            assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
            assert!(
                !dir.path()
                    .join(crate::lifecycle::REMOVE_ALL_FLAG_NAME)
                    .exists(),
                "the CSRF gate answers before any flag is written"
            );
        }
    }

    #[tokio::test]
    async fn request_remove_all_without_an_app_data_dir_is_unavailable() {
        let response = remove_all_response(
            state_with(no_op_client()),
            remove_all_request(Some("application/json"), Method::POST),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn request_remove_all_without_a_tray_writes_nothing() {
        let dir = tempdir();
        let response = remove_all_response(
            state_in(dir.path()),
            remove_all_request(Some("application/json"), Method::POST),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_bytes(response).await;
        let parsed: RemoveAllRequestResponse = match serde_json::from_slice(&body) {
            Ok(parsed) => parsed,
            Err(err) => panic!("body must be a RemoveAllRequestResponse: {err}"),
        };
        assert_eq!(parsed.outcome, RemoveAllRequestOutcomeView::TrayNotRunning);
        assert!(!dir
            .path()
            .join(crate::lifecycle::REMOVE_ALL_FLAG_NAME)
            .exists());
    }

    #[test]
    fn request_remove_all_with_a_live_tray_writes_a_fresh_flag() {
        let dir = tempdir();
        match request_remove_all(dir.path(), true) {
            Ok(outcome) => assert_eq!(outcome, RemoveAllRequestOutcomeView::Requested),
            Err(err) => panic!("request: {err}"),
        }
        assert_eq!(
            crate::lifecycle::take_remove_all_flag(dir.path(), std::time::SystemTime::now()),
            crate::lifecycle::RemoveAllTake::Fresh
        );
    }

    #[test]
    fn request_remove_all_surfaces_a_failed_flag_write() {
        let dir = tempdir();
        let missing = dir.path().join("no-such-dir");
        assert!(request_remove_all(&missing, true).is_err());
    }

    // T-188 / T-211: `/admin/install-cert`'s success path spawns a real
    // `certutil.exe` (see `FUZZ_EXCLUDED_ROUTES`), so — like T-70's route
    // above — only the paths that answer *before* `trust_store` is touched
    // are exercised through `serve()` here. `/admin/cert-status` since T-211
    // is a pure read of the `AppState` cert-trust cache: `None` (never
    // polled — `state_with` never spawns the watch) collapses to `Unknown`
    // on the wire; a poke sets it.

    #[tokio::test]
    async fn serve_admin_cert_status_reads_the_cached_trust_state() {
        let state = state_with(no_op_client());

        let uncached = cert_status_of(&state).await;
        assert_eq!(
            uncached,
            CertTrustView::Unknown,
            "no reading yet ⇒ Unknown on the wire"
        );

        for trust in [
            CertTrustView::Trusted,
            CertTrustView::NotTrusted,
            CertTrustView::Unknown,
        ] {
            state.update_cert_trust(trust);
            assert_eq!(cert_status_of(&state).await, trust);
        }
    }

    /// T-230: `GET /admin/jobs` lists exactly the started tasks, in
    /// declaration order, and an untouched state lists none.
    #[tokio::test]
    async fn serve_admin_jobs_lists_the_started_tasks() {
        async fn jobs_of(state: &Arc<AppState<MockClient>>) -> serde_json::Value {
            let Ok(req) = Request::builder()
                .method(Method::GET)
                .uri(super::ADMIN_JOBS_PATH)
                .body(Full::new(Bytes::new()))
            else {
                panic!("fixture request must build");
            };
            let response = match serve(req, Arc::clone(state)).await {
                Ok(response) => response,
                Err(err) => match err {},
            };
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = body_bytes(response).await;
            let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                panic!("body must be JSON");
            };
            parsed
        }
        let state = state_with(no_op_client());
        assert_eq!(jobs_of(&state).await, serde_json::json!({ "jobs": [] }));

        state.jobs.register(crate::jobs::JobId::StatusSampler);
        state.jobs.register(crate::jobs::JobId::CachePersister);
        let ids: Vec<String> = jobs_of(&state).await["jobs"]
            .as_array()
            .map(|jobs| {
                jobs.iter()
                    .map(|job| job["id"].as_str().unwrap_or_default().to_owned())
                    .collect()
            })
            .unwrap_or_default();
        assert_eq!(ids, ["CACHE_PERSISTER", "STATUS_SAMPLER"]);
    }

    // ---- T-318: `POST /admin/jobs` ----

    async fn jobs_post(
        state: &Arc<AppState<MockClient>>,
        body: serde_json::Value,
    ) -> Response<Full<Bytes>> {
        match serve(
            admin_post_json(super::ADMIN_JOBS_PATH, &body),
            Arc::clone(state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        }
    }

    async fn json_of(response: Response<Full<Bytes>>) -> serde_json::Value {
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(parsed) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
            panic!("body must be JSON");
        };
        parsed
    }

    // Happy path: the new interval is live (GET shows it), persisted, and
    // the file holds only the non-default value; going back to the default
    // drops the `[jobs]` table again.
    #[tokio::test]
    async fn serve_admin_jobs_update_sets_persists_and_resets_an_interval() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let path = dir.path().join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            persist_at(path.clone(), dir.path().join("overrides.toml")),
        );
        state.jobs.register(crate::jobs::JobId::GeoipUpdater);
        let rx = state.job_intervals_watch();
        let topic = state.change_bus.subscribe(Topic::Jobs);

        let body = json_of(
            jobs_post(
                &state,
                serde_json::json!({"id": "GEOIP_UPDATER", "secs": 172_800}),
            )
            .await,
        )
        .await;
        assert_eq!(body["persisted"], serde_json::json!(true));
        assert_eq!(
            body["jobs"][0]["schedule"],
            serde_json::json!({"kind": "EVERY", "secs": 172_800})
        );
        assert!(
            rx.has_changed().unwrap_or(false),
            "a sleeping loop must be woken"
        );
        assert!(
            topic.has_changed().unwrap_or(false),
            "the page must be told"
        );
        assert_eq!(
            state
                .job_intervals_snapshot()
                .get(crate::jobs::Tunable::GeoipUpdater),
            Duration::from_hours(48)
        );
        let Ok(text) = std::fs::read_to_string(&path) else {
            panic!("the config must be written");
        };
        assert!(
            text.contains("[jobs]") && text.contains("geoip_update_secs = 172800"),
            "{text}"
        );
        assert!(!text.contains("cache_flush_secs"), "{text}");
        let Ok(loaded) = ResolverConfig::load(&path) else {
            panic!("the saved file must load back");
        };
        assert_eq!(loaded.jobs, state.job_intervals_snapshot());

        json_of(
            jobs_post(
                &state,
                serde_json::json!({"id": "GEOIP_UPDATER", "secs": 86_400}),
            )
            .await,
        )
        .await;
        let Ok(text) = std::fs::read_to_string(&path) else {
            panic!("the config must be written");
        };
        assert!(!text.contains("[jobs]"), "{text}");
    }

    // Boundary: both ends of a range are accepted, one second past either
    // is a 400 that leaves the live value alone; a value inside the range
    // but not among the page's choices (a hand edit) is accepted.
    #[tokio::test]
    async fn serve_admin_jobs_update_checks_the_bounds() {
        let state = state_with(no_op_client());
        for (id, secs) in [
            ("CACHE_PERSISTER", 15),
            ("CACHE_PERSISTER", 900),
            ("CACHE_PERSISTER", 45),
            ("REACHABILITY_PROBER", 300),
        ] {
            let response = jobs_post(&state, serde_json::json!({"id": id, "secs": secs})).await;
            assert_eq!(response.status(), StatusCode::OK, "{id} {secs}");
        }
        let before = state.job_intervals_snapshot();
        for (id, secs) in [
            ("CACHE_PERSISTER", 14),
            ("CACHE_PERSISTER", 901),
            ("REACHABILITY_PROBER", 59),
            ("REACHABILITY_PROBER", 301),
            ("GEOIP_UPDATER", 86_399),
            ("GEOIP_UPDATER", 604_801),
        ] {
            let (_, body) =
                rejection_of(jobs_post(&state, serde_json::json!({"id": id, "secs": secs})).await)
                    .await;
            assert_eq!(
                body.reason,
                AdminErrorReason::JobIntervalOutOfRange,
                "{id} {secs}"
            );
        }
        assert_eq!(state.job_intervals_snapshot(), before);
    }

    // Misuse: a fixed task, an unknown id, extra fields, a negative or
    // non-integer value — all 400, nothing changes, the value is never echoed.
    #[tokio::test]
    async fn serve_admin_jobs_update_refuses_fixed_and_unknown_tasks() {
        let state = state_with(no_op_client());
        let topic = state.change_bus.subscribe(Topic::Jobs);
        for id in ["PAUSE_WATCH", "STATUS_SAMPLER", "CERT_TRUST_WATCH"] {
            let (_, body) =
                rejection_of(jobs_post(&state, serde_json::json!({"id": id, "secs": 60})).await)
                    .await;
            assert_eq!(body.reason, AdminErrorReason::JobNotEditable, "{id}");
        }
        for bad in [
            serde_json::json!({"id": "NOT_A_JOB", "secs": 60}),
            serde_json::json!({"id": "CACHE_PERSISTER", "secs": 60, "extra": 1}),
            serde_json::json!({"id": "CACHE_PERSISTER", "secs": -60}),
            serde_json::json!({"id": "CACHE_PERSISTER", "secs": 60.5}),
            serde_json::json!({"id": "CACHE_PERSISTER"}),
        ] {
            let (bytes, body) = rejection_of(jobs_post(&state, bad.clone()).await).await;
            assert_eq!(body.reason, AdminErrorReason::MalformedBody, "{bad}");
            assert!(!String::from_utf8_lossy(&bytes).contains("NOT_A_JOB"));
        }
        assert_eq!(
            state.job_intervals_snapshot(),
            crate::jobs::JobIntervals::default()
        );
        assert!(
            !topic.has_changed().unwrap_or(true),
            "a refused change must not wake the page"
        );
    }

    // Security: the JSON content-type gate (the CSRF defense) holds here too.
    #[tokio::test]
    async fn serve_admin_jobs_update_rejects_a_missing_content_type() {
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri(super::ADMIN_JOBS_PATH)
            .body(Full::new(Bytes::from_static(
                b"{\"id\":\"CACHE_PERSISTER\",\"secs\":15}",
            )))
        else {
            panic!("fixture request must build");
        };
        let state = state_with(no_op_client());
        let response = match serve(req, Arc::clone(&state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        assert_eq!(
            state.job_intervals_snapshot(),
            crate::jobs::JobIntervals::default()
        );
    }

    // Error path: a failed write still applies the change live and says
    // `persisted: false`, so the page can warn that a restart undoes it.
    #[tokio::test]
    async fn serve_admin_jobs_update_reports_a_failed_write() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let unwritable = dir.path().join("missing-dir").join("resolver_config.toml");
        let state = state_with_persist(
            no_op_client(),
            persist_at(unwritable, dir.path().join("overrides.toml")),
        );
        let body = json_of(
            jobs_post(
                &state,
                serde_json::json!({"id": "QUERY_LOG_PERSISTER", "secs": 300}),
            )
            .await,
        )
        .await;
        assert_eq!(body["persisted"], serde_json::json!(false));
        assert_eq!(
            state
                .job_intervals_snapshot()
                .get(crate::jobs::Tunable::QueryLogPersister),
            Duration::from_mins(5)
        );
    }

    // The same value again wakes no sleeping loop (`send_if_modified`).
    #[tokio::test]
    async fn serve_admin_jobs_update_with_the_current_value_wakes_no_loop() {
        let state = state_with(no_op_client());
        let rx = state.job_intervals_watch();
        json_of(
            jobs_post(
                &state,
                serde_json::json!({"id": "CACHE_PERSISTER", "secs": 60}),
            )
            .await,
        )
        .await;
        assert!(!rx.has_changed().unwrap_or(true));
    }

    async fn cert_status_of(state: &Arc<AppState<MockClient>>) -> CertTrustView {
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri(ADMIN_CERT_STATUS_PATH)
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, Arc::clone(state)).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(parsed) = serde_json::from_slice::<CertStatusResponse>(&bytes) else {
            panic!("body must decode as CertStatusResponse");
        };
        parsed.trusted
    }

    #[tokio::test]
    async fn serve_admin_cert_status_rejects_non_get_methods() {
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri(ADMIN_CERT_STATUS_PATH)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{}")))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn serve_admin_install_cert_rejects_non_post_methods() {
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri(ADMIN_INSTALL_CERT_PATH)
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    #[tokio::test]
    async fn serve_admin_install_cert_rejects_a_missing_content_type() {
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri(ADMIN_INSTALL_CERT_PATH)
            .body(Full::new(Bytes::from_static(b"{}")))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    /// T-53/T-59: `serve()`'s `ROUTES` table (declared near this module's
    /// `_PATH` consts) is the actual dispatch source — a request is checked
    /// against it *before* the handler-selection `match` in `serve()` ever
    /// runs (see `ROUTES`'s own doc comment). This compares that live table
    /// against an independent, hand-written copy: adding, removing, or
    /// widening a route in `ROUTES` changes what's reachable, so it must
    /// also change here, or this assertion fails — unlike a test that only
    /// ever probes a hardcoded list of paths (which a genuinely new route
    /// would silently sail past), this one fails on that exact case because
    /// it reads the same table `serve()` uses, not a copy of `serve()`'s
    /// `match` arms.
    const EXPECTED_ADMIN_ROUTES: &[(&str, &[Method])] = &[
        ("/dns-query", &[Method::GET, Method::POST]),
        ("/health", &[Method::GET]),
        ("/admin/status", &[Method::GET]),
        ("/admin/config", &[Method::POST]),
        ("/admin/reset", &[Method::POST]),
        ("/admin/shutdown", &[Method::POST]),
        ("/admin/overrides", &[Method::GET]),
        ("/admin/overrides/add", &[Method::POST]),
        ("/admin/overrides/remove", &[Method::POST]),
        ("/admin/cache-config", &[Method::GET]),
        ("/admin/cache-config/apply", &[Method::POST]),
        ("/admin/geoip", &[Method::GET]),
        ("/admin/geoip/add", &[Method::POST]),
        ("/admin/geoip/remove", &[Method::POST]),
        ("/admin/geoip/maxmind", &[Method::GET, Method::POST]),
        ("/admin/geoip/maxmind/clear", &[Method::POST]),
        ("/admin/rating-filter", &[Method::POST]),
        ("/admin/blocklist-bundles", &[Method::POST]),
        ("/admin/cctld-block", &[Method::POST]),
        ("/admin/plain-dns", &[Method::POST]),
        ("/admin/consent", &[Method::POST]),
        ("/admin/query-log-policy", &[Method::POST]),
        ("/admin/providers", &[Method::GET]),
        ("/admin/providers/add", &[Method::POST]),
        ("/admin/providers/remove", &[Method::POST]),
        ("/admin/providers/set-enabled", &[Method::POST]),
        ("/admin/providers/set-category-enabled", &[Method::POST]),
        ("/admin/log", &[Method::GET]),
        ("/admin/log/clear", &[Method::POST]),
        ("/admin/request-remove-all", &[Method::POST]),
        ("/admin/selftest", &[Method::POST]),
        ("/admin/cert-status", &[Method::GET]),
        ("/admin/jobs", &[Method::GET, Method::POST]),
        ("/admin/install-cert", &[Method::POST]),
        ("/admin/ui", &[Method::GET]),
        ("/admin/ui/main.js", &[Method::GET]),
        ("/admin/ui/style.css", &[Method::GET]),
        ("/admin/ui/favicon.png", &[Method::GET]),
        ("/admin/events", &[Method::GET]),
    ];

    #[test]
    fn serve_matches_the_documented_admin_route_allowlist() {
        assert_eq!(super::ROUTES, EXPECTED_ADMIN_ROUTES);
    }

    // T-305 batch 5b: setting the password belongs to the local socket alone.
    // It is not in `ROUTES`, so the TCP listener answers it like any unknown
    // path, before any handler.
    #[cfg(feature = "server")]
    #[tokio::test]
    async fn the_tcp_listener_never_serves_the_local_password_route() {
        let state = state_with(MockClient {
            baseline: MockResponse::Pending,
            quorum: MockResponse::Pending,
            calls: AtomicU32::new(0),
        });
        let request = admin_post_json(
            crate::admin::ADMIN_LOCAL_PASSWORD_PATH,
            &serde_json::json!({ "password": "violet kettle under the stairs" }),
        );
        let response = match serve(request, state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// T-236 — `I18N_ROUTES`' own independent hand-written mirror, same
    /// reasoning as `EXPECTED_ADMIN_ROUTES` immediately above (and
    /// deliberately *not* generated from the same `i18n_routes!` macro call
    /// that builds `I18N_ROUTES` itself — that would make this assertion
    /// tautological by construction, catching nothing). Kept as its own
    /// table, not folded into `EXPECTED_ADMIN_ROUTES`, because `I18N_ROUTES`
    /// is itself a separate table (see `I18N_ROUTES`'s own doc comment for
    /// why it isn't spliced into `ROUTES`).
    const EXPECTED_I18N_ROUTES: &[(&str, &[Method])] = &[
        ("/admin/ui/i18n/ar.json", &[Method::GET]),
        ("/admin/ui/i18n/bg.json", &[Method::GET]),
        ("/admin/ui/i18n/cs.json", &[Method::GET]),
        ("/admin/ui/i18n/da.json", &[Method::GET]),
        ("/admin/ui/i18n/de.json", &[Method::GET]),
        ("/admin/ui/i18n/el.json", &[Method::GET]),
        ("/admin/ui/i18n/en.json", &[Method::GET]),
        ("/admin/ui/i18n/es.json", &[Method::GET]),
        ("/admin/ui/i18n/et.json", &[Method::GET]),
        ("/admin/ui/i18n/fi.json", &[Method::GET]),
        ("/admin/ui/i18n/fr.json", &[Method::GET]),
        ("/admin/ui/i18n/he.json", &[Method::GET]),
        ("/admin/ui/i18n/hi.json", &[Method::GET]),
        ("/admin/ui/i18n/hr.json", &[Method::GET]),
        ("/admin/ui/i18n/hu.json", &[Method::GET]),
        ("/admin/ui/i18n/id.json", &[Method::GET]),
        ("/admin/ui/i18n/it.json", &[Method::GET]),
        ("/admin/ui/i18n/ja.json", &[Method::GET]),
        ("/admin/ui/i18n/ko.json", &[Method::GET]),
        ("/admin/ui/i18n/lt.json", &[Method::GET]),
        ("/admin/ui/i18n/lv.json", &[Method::GET]),
        ("/admin/ui/i18n/nb.json", &[Method::GET]),
        ("/admin/ui/i18n/nl.json", &[Method::GET]),
        ("/admin/ui/i18n/pl.json", &[Method::GET]),
        ("/admin/ui/i18n/pt.json", &[Method::GET]),
        ("/admin/ui/i18n/ro.json", &[Method::GET]),
        ("/admin/ui/i18n/sk.json", &[Method::GET]),
        ("/admin/ui/i18n/sl.json", &[Method::GET]),
        ("/admin/ui/i18n/sr-Latn.json", &[Method::GET]),
        ("/admin/ui/i18n/sv.json", &[Method::GET]),
        ("/admin/ui/i18n/sw.json", &[Method::GET]),
        ("/admin/ui/i18n/th.json", &[Method::GET]),
        ("/admin/ui/i18n/tr.json", &[Method::GET]),
        ("/admin/ui/i18n/uk.json", &[Method::GET]),
        ("/admin/ui/i18n/ur.json", &[Method::GET]),
        ("/admin/ui/i18n/vi.json", &[Method::GET]),
        ("/admin/ui/i18n/zh.json", &[Method::GET]),
    ];

    #[test]
    fn i18n_routes_matches_the_documented_locale_allowlist() {
        assert_eq!(super::I18N_ROUTES, EXPECTED_I18N_ROUTES);
    }

    /// T-236 — a *third*, genuinely independent oracle for the same fact
    /// `EXPECTED_I18N_ROUTES` and `admin_ui::I18N_DICTS` both encode by hand:
    /// what's actually on disk. `admin_ui::I18N_DICTS`/`I18N_ROUTES` are each
    /// built by their own `macro_rules!` invocation over a hand-typed locale
    /// list — a code left off *both* invocations (the file exists, nothing
    /// ever registers it) is exactly the case neither of them can catch,
    /// since both are driven by the same kind of human-typed list. Reading
    /// the real `ui/i18n/` directory is the only check here that doesn't
    /// share that blind spot.
    #[test]
    fn every_i18n_json_file_is_registered_and_vice_versa() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("ui/i18n");
        let Ok(entries) = std::fs::read_dir(&dir) else {
            panic!("ui/i18n/ must exist and be readable: {dir:?}");
        };
        let mut on_disk: Vec<String> = Vec::new();
        for entry in entries {
            let Ok(entry) = entry else {
                panic!("ui/i18n/ directory entry must be readable");
            };
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str() else {
                panic!("ui/i18n/ file name must be valid UTF-8: {file_name:?}");
            };
            let Some(code) = name.strip_suffix(".json") else {
                continue; // GLOSSARY.md and any other non-.json file lives here too.
            };
            on_disk.push(code.to_string());
        }
        on_disk.sort_unstable();
        let mut registered: Vec<&str> = super::admin_ui::I18N_DICTS
            .iter()
            .map(|&(code, _)| code)
            .collect();
        registered.sort_unstable();
        assert_eq!(
            on_disk, registered,
            "every ui/i18n/*.json file must be registered in admin_ui::I18N_DICTS, and vice versa"
        );
        let mut route_codes: Vec<String> = super::I18N_ROUTES
            .iter()
            .filter_map(|&(path, _)| {
                path.strip_prefix("/admin/ui/i18n/")
                    .and_then(|rest| rest.strip_suffix(".json"))
                    .map(str::to_string)
            })
            .collect();
        route_codes.sort_unstable();
        assert_eq!(
            on_disk, route_codes,
            "every ui/i18n/*.json file must have a matching I18N_ROUTES entry, and vice versa"
        );
    }

    /// `HEAD` is deliberately left out of this sweep: RFC 7231 §4.3.2
    /// recommends supporting it wherever GET is supported, which this
    /// project hasn't decided either way for any route yet (SPEC.md's own
    /// "RFC over intuition" rule) — pinning "HEAD is 405 everywhere" as
    /// tested behavior here would silently make that decision by omission.
    const ALL_HTTP_METHODS: &[Method] = &[
        Method::GET,
        Method::POST,
        Method::PUT,
        Method::DELETE,
        Method::PATCH,
        Method::OPTIONS,
        Method::TRACE,
    ];

    /// Complements `serve_matches_the_documented_admin_route_allowlist` +
    /// `i18n_routes_matches_the_documented_locale_allowlist`: those prove
    /// `ROUTES`/`I18N_ROUTES` match their expected lists; this one proves
    /// both are actually *enforced*, not just declared — every listed
    /// (path, method) pair reaches a handler instead of being rejected, and
    /// every method not listed for a given path gets 405.
    #[tokio::test]
    async fn serve_enforces_the_route_table_it_matched_above() {
        for &(path, allowed) in EXPECTED_ADMIN_ROUTES.iter().chain(EXPECTED_I18N_ROUTES) {
            for method in ALL_HTTP_METHODS {
                let Ok(req) = Request::builder()
                    .method(method.clone())
                    .uri(path)
                    .body(Full::new(Bytes::new()))
                else {
                    panic!("fixture request must build");
                };
                let response = match serve(req, state_with(no_op_client())).await {
                    Ok(response) => response,
                    Err(err) => match err {},
                };
                if allowed.contains(method) {
                    assert!(
                        response.status() != StatusCode::NOT_FOUND
                            && response.status() != StatusCode::METHOD_NOT_ALLOWED,
                        "{method} {path} is in the allowlist but got {}",
                        response.status()
                    );
                } else {
                    assert_eq!(
                        response.status(),
                        StatusCode::METHOD_NOT_ALLOWED,
                        "{method} {path} is not in the allowlist but wasn't rejected as 405"
                    );
                }
            }
        }
    }

    /// QA pass (rows `A-*-MF`): a GET route that takes no query parameters
    /// must answer an unknown, repeated and 8 KB query string exactly as it
    /// answers the bare path — same status, same content type, and for the
    /// static `/admin/ui*` assets the same bytes. `/dns-query` and
    /// `/admin/log` are excluded: they parse their query string, and their
    /// own tests cover that (`serve_returns_400_for_a_malformed_get_query_string`,
    /// `parse_log_query_*`).
    #[tokio::test]
    async fn get_routes_ignore_unknown_repeated_and_oversized_query_strings() {
        let junk = format!("qa=1&qa=2&{}=x", "a".repeat(8 * 1024));
        let state = state_with(no_op_client());
        let get_routes = ROUTES
            .iter()
            .chain(I18N_ROUTES.iter())
            .filter(|(path, methods)| {
                methods.contains(&Method::GET)
                    && ![DNS_QUERY_PATH, super::ADMIN_LOG_PATH].contains(path)
            });
        let mut checked = 0;
        for (path, _) in get_routes {
            let mut answers = Vec::new();
            for uri in [(*path).to_owned(), format!("{path}?{junk}")] {
                let Ok(req) = Request::builder()
                    .method(Method::GET)
                    .uri(&uri)
                    .body(Full::new(Bytes::new()))
                else {
                    panic!("fixture request must build");
                };
                let response = match serve(req, Arc::clone(&state)).await {
                    Ok(response) => response,
                    Err(err) => match err {},
                };
                let status = response.status();
                let content_type = response.headers().get(header::CONTENT_TYPE).cloned();
                answers.push((status, content_type, body_bytes(response).await));
            }
            let (bare, junked) = (&answers[0], &answers[1]);
            assert_eq!(
                bare.0, junked.0,
                "{path}: status changed by the query string"
            );
            assert_eq!(
                bare.1, junked.1,
                "{path}: content type changed by the query string"
            );
            if path.starts_with("/admin/ui") {
                assert_eq!(
                    bare.2, junked.2,
                    "{path}: static body changed by the query string"
                );
            }
            checked += 1;
        }
        assert!(
            checked > 40,
            "expected every GET route plus the 37 locales, got {checked}"
        );
    }

    // T-72/T-73: the `/admin/providers/*` route group.

    fn providers_state() -> (tempfile::TempDir, Arc<AppState<MockClient>>) {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        let state = state_with_persist(
            no_op_client(),
            PersistTarget {
                port: 8443,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                limits: LimitsConfig::default(),
                admin: crate::config::AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                paths: Some(PersistPaths {
                    config: dir.path().join("resolver_config.toml"),
                    overrides: dir.path().join("overrides.toml"),
                }),
            },
        );
        (dir, state)
    }

    fn admin_get(uri: &str) -> Request<Full<Bytes>> {
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        req
    }

    pub(crate) fn admin_post_json(uri: &str, body: &serde_json::Value) -> Request<Full<Bytes>> {
        let Ok(json) = serde_json::to_vec(body) else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        req
    }

    async fn rejection_of(response: http::Response<Full<Bytes>>) -> (Bytes, AdminErrorResponse) {
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<AdminErrorResponse>(&bytes) else {
            panic!("a 400 body must decode as AdminErrorResponse");
        };
        (bytes, body)
    }

    async fn assert_rejected_without_echo(
        cases: Vec<(Request<Full<Bytes>>, AdminErrorReason, &str)>,
    ) {
        for (request, expected, canary) in cases {
            let uri = request.uri().to_string();
            let (_dir, state) = providers_state();
            let response = match serve(request, state).await {
                Ok(response) => response,
                Err(err) => match err {},
            };
            let (bytes, body) = rejection_of(response).await;
            assert_eq!(body.reason, expected, "{uri}");
            assert_eq!((body.field, body.max), (None, None), "{uri}");
            assert!(
                !String::from_utf8_lossy(&bytes).contains(canary),
                "{uri}: the 400 body must not echo the submitted value"
            );
        }
    }

    // T-280 — Security & Boundary: every validating `/admin/*` route answers
    // `400` with its closed reason, and the body never carries the submitted
    // value (T-270's no-echo rule) — each case's canary is the value it sent.
    #[tokio::test]
    async fn config_route_400s_name_their_reason_and_never_echo_the_value() {
        use AdminErrorReason as R;
        let post = admin_post_json;
        assert_rejected_without_echo(vec![
            (
                post(
                    "/admin/geoip/add",
                    &serde_json::json!({"country": "zqcanary"}),
                ),
                R::InvalidCountryCode,
                "zqcanary",
            ),
            (
                post(
                    "/admin/geoip/remove",
                    &serde_json::json!({"country": "zqcanary"}),
                ),
                R::InvalidCountryCode,
                "zqcanary",
            ),
            (
                post(
                    "/admin/cctld-block",
                    &serde_json::json!({"blocked_codes": ["zqcanary"]}),
                ),
                R::InvalidCctldCode,
                "zqcanary",
            ),
            (
                post(
                    "/admin/rating-filter",
                    &serde_json::json!({"enabled": true, "lists": ["zqcanary"]}),
                ),
                R::InvalidZoneList,
                "zqcanary",
            ),
            (
                post(
                    "/admin/rating-filter",
                    &serde_json::json!({"enabled": true, "lists": ["zq"]}),
                ),
                R::UnknownZoneList,
                "zq",
            ),
            (
                post(
                    "/admin/blocklist-bundles",
                    &serde_json::json!({"enabled": true, "sources": ["zqcanary"]}),
                ),
                R::UnknownBlocklistSource,
                "zqcanary",
            ),
            (
                post(
                    "/admin/overrides/add",
                    &serde_json::json!({"pattern": "zq*canary.example", "list": "blocklist"}),
                ),
                R::UnexpectedWildcard,
                "canary",
            ),
            (
                post(
                    "/admin/overrides/add",
                    &serde_json::json!({"pattern": "*.", "list": "blocklist"}),
                ),
                R::EmptyDomain,
                "*.",
            ),
            (
                post(
                    "/admin/overrides/add",
                    &serde_json::json!({"pattern": "zq canary.example", "list": "blocklist"}),
                ),
                R::InvalidDomain,
                "canary",
            ),
        ])
        .await;
    }

    #[tokio::test]
    async fn provider_and_log_400s_name_their_reason_and_never_echo_the_value() {
        use AdminErrorReason as R;
        let post = admin_post_json;
        assert_rejected_without_echo(vec![
            (
                post(
                    "/admin/providers/add",
                    &serde_json::json!({"id": "Zq Canary"}),
                ),
                R::InvalidProviderId,
                "Canary",
            ),
            (
                post("/admin/providers/add", &serde_json::json!({"id": "quad9"})),
                R::DuplicateProviderId,
                "quad9",
            ),
            (
                post(
                    "/admin/providers/add",
                    &serde_json::json!({"id": "zqcanary"}),
                ),
                R::IncompleteCustomProvider,
                "zqcanary",
            ),
            (
                post(
                    "/admin/providers/add",
                    &serde_json::json!({"id": "zqcanary", "url": "https://127.0.0.1/zqpath", "display_name": "x", "category": "SECURITY"}),
                ),
                R::InvalidProviderUrl,
                "zq",
            ),
            (
                post(
                    "/admin/providers/remove",
                    &serde_json::json!({"id": "quad9"}),
                ),
                R::BuiltinProviderNotRemovable,
                "quad9",
            ),
            (
                post(
                    "/admin/providers/remove",
                    &serde_json::json!({"id": "zqcanary"}),
                ),
                R::UnknownProvider,
                "zqcanary",
            ),
            (
                post(
                    "/admin/providers/set-enabled",
                    &serde_json::json!({"id": "zqcanary", "enabled": true}),
                ),
                R::UnknownProvider,
                "zqcanary",
            ),
            (
                post(
                    "/admin/providers/set-category-enabled",
                    &serde_json::json!({"category": "zqcanary", "enabled": true}),
                ),
                R::MalformedBody,
                "zqcanary",
            ),
            (
                post(
                    "/admin/config",
                    &serde_json::json!({"timeout_mode": "zqcanary"}),
                ),
                R::MalformedBody,
                "zqcanary",
            ),
            (
                admin_log_request(Some("decision=zqcanary")),
                R::InvalidLogQuery,
                "zqcanary",
            ),
            (
                admin_log_request(Some("voter=zqcanary")),
                R::UnknownProvider,
                "zqcanary",
            ),
        ])
        .await;
    }

    #[tokio::test]
    async fn maxmind_malformed_credentials_400_names_its_reason_without_the_account_id() {
        let (_dir, state) = maxmind_state_with_tempdir();
        let response = match serve(admin_maxmind_post_request("zqcanary", "   "), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        let (bytes, body) = rejection_of(response).await;
        assert_eq!(body.reason, AdminErrorReason::MalformedCredentials);
        assert!(!String::from_utf8_lossy(&bytes).contains("zqcanary"));
    }

    // The one reason that names more than itself: the field and its cap are
    // server constants, so the cache card can say which input is too large —
    // the rejected number itself never comes back.
    #[tokio::test]
    async fn cache_config_value_past_its_cap_names_the_field_and_cap_not_the_value() {
        let (_dir, state) = providers_state();
        let update = CacheConfigUpdate {
            stale_grace_secs: 987_654_321_987,
            ..non_default_cache_config_update()
        };
        let response = match serve(admin_cache_config_apply_request(update), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        let (bytes, body) = rejection_of(response).await;
        assert_eq!(body.reason, AdminErrorReason::ValueTooLarge);
        assert_eq!(body.field.as_deref(), Some("stale_grace_secs"));
        assert_eq!(body.max, Some(604_800));
        assert!(!String::from_utf8_lossy(&bytes).contains("987654321987"));
    }

    #[test]
    fn every_admin_error_reason_is_listed_in_all() {
        // A new variant fails to compile here until it is added to `ALL`
        // (and so reaches the dictionary coverage test in `admin_ui`).
        for reason in AdminErrorReason::ALL {
            match reason {
                AdminErrorReason::MalformedBody
                | AdminErrorReason::ValueTooLarge
                | AdminErrorReason::ClampMinExceedsMax
                | AdminErrorReason::EmptyDomain
                | AdminErrorReason::InvalidDomain
                | AdminErrorReason::UnexpectedWildcard
                | AdminErrorReason::InvalidCountryCode
                | AdminErrorReason::InvalidZoneList
                | AdminErrorReason::UnknownZoneList
                | AdminErrorReason::UnknownBlocklistSource
                | AdminErrorReason::InvalidCctldCode
                | AdminErrorReason::InvalidProviderId
                | AdminErrorReason::DuplicateProviderId
                | AdminErrorReason::IncompleteCustomProvider
                | AdminErrorReason::InvalidProviderUrl
                | AdminErrorReason::BuiltinProviderNotRemovable
                | AdminErrorReason::UnknownProvider
                | AdminErrorReason::MalformedCredentials
                | AdminErrorReason::InvalidLogQuery
                | AdminErrorReason::QueryLogRetentionNeedsDisk
                | AdminErrorReason::JobNotEditable
                | AdminErrorReason::JobIntervalOutOfRange
                | AdminErrorReason::InvalidValue => {}
            }
        }
        let distinct: std::collections::HashSet<_> = AdminErrorReason::ALL.iter().collect();
        assert_eq!(distinct.len(), AdminErrorReason::ALL.len());
    }

    async fn providers_json(state: Arc<AppState<MockClient>>) -> crate::admin::ProvidersResponse {
        let response = match serve(admin_get("/admin/providers"), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<crate::admin::ProvidersResponse>(&bytes) else {
            panic!("body must decode as ProvidersResponse");
        };
        body
    }

    #[tokio::test]
    async fn serve_admin_providers_lists_the_default_three_and_every_preset() {
        let (_dir, state) = providers_state();
        let body = providers_json(state).await;
        let active_ids: Vec<&str> = body.active.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(active_ids, vec!["quad9", "cloudflare-malware", "adguard"]);
        assert!(body.active.iter().all(|p| p.is_builtin && p.enabled));
        assert!(body.available_presets.len() >= 10);
        assert_eq!(body.third_party_count, 4, "3 voters + baseline");
    }

    #[tokio::test]
    async fn serve_admin_providers_add_a_preset_then_it_is_active_and_persisted() {
        let (dir, state) = providers_state();
        let response = match serve(
            admin_post_json(
                "/admin/providers/add",
                &serde_json::json!({"id": "cloudflare-family"}),
            ),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let body = providers_json(state).await;
        assert!(body
            .active
            .iter()
            .any(|p| p.id == "cloudflare-family" && p.enabled));
        assert_eq!(
            body.third_party_count, 5,
            "3 default voters + 1 added + baseline"
        );
        let Ok(loaded) = ResolverConfig::load(&dir.path().join("resolver_config.toml")) else {
            panic!("saved config must load");
        };
        assert!(loaded
            .providers
            .iter()
            .any(|e| e.spec.id == "cloudflare-family"));
    }

    #[tokio::test]
    async fn serve_admin_providers_add_a_custom_https_endpoint() {
        let (_dir, state) = providers_state();
        let response = match serve(
            admin_post_json(
                "/admin/providers/add",
                &serde_json::json!({
                    "id": "my-nextdns",
                    "url": "https://abc123.dns.nextdns.io/dns-query",
                    "display_name": "NextDNS",
                    "category": "SECURITY"
                }),
            ),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let body = providers_json(state).await;
        let Some(custom) = body.active.iter().find(|p| p.id == "my-nextdns") else {
            panic!("the custom entry must be in the active list");
        };
        assert!(!custom.is_builtin);
        assert_eq!(custom.doh_url, "https://abc123.dns.nextdns.io/dns-query");
    }

    #[tokio::test]
    async fn serve_admin_providers_add_rejects_ssrf_and_duplicate_and_bad_id() {
        let (_dir, state) = providers_state();
        for bad in [
            serde_json::json!({"id": "evil", "url": "https://127.0.0.1/dns-query", "display_name": "x", "category": "SECURITY"}),
            serde_json::json!({"id": "quad9"}), // already active
            serde_json::json!({"id": "Bad Id"}),
            serde_json::json!({"id": "mystery"}), // non-preset, no url/name/category
        ] {
            let response = match serve(
                admin_post_json("/admin/providers/add", &bad),
                Arc::clone(&state),
            )
            .await
            {
                Ok(response) => response,
                Err(err) => match err {},
            };
            assert_eq!(
                response.status(),
                StatusCode::BAD_REQUEST,
                "{bad} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn serve_admin_providers_remove_a_custom_entry_but_not_a_builtin() {
        let (_dir, state) = providers_state();
        let _ = serve(
            admin_post_json(
                "/admin/providers/add",
                &serde_json::json!({"id": "my-controld", "url": "https://dns.controld.com/x", "display_name": "ControlD", "category": "ADS_TRACKERS"}),
            ),
            Arc::clone(&state),
        )
        .await;
        // A builtin can't be removed.
        let response = match serve(
            admin_post_json(
                "/admin/providers/remove",
                &serde_json::json!({"id": "quad9"}),
            ),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        // The custom one can.
        let response = match serve(
            admin_post_json(
                "/admin/providers/remove",
                &serde_json::json!({"id": "my-controld"}),
            ),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let body = providers_json(state).await;
        assert!(!body.active.iter().any(|p| p.id == "my-controld"));
    }

    #[tokio::test]
    async fn serve_admin_providers_set_enabled_toggles_and_status_reflects_it() {
        let (_dir, state) = providers_state();
        let response = match serve(
            admin_post_json(
                "/admin/providers/set-enabled",
                &serde_json::json!({"id": "quad9", "enabled": false}),
            ),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let body = providers_json(Arc::clone(&state)).await;
        assert!(body.active.iter().any(|p| p.id == "quad9" && !p.enabled));
        assert_eq!(
            body.third_party_count, 3,
            "cloudflare-malware + adguard + baseline now"
        );

        let status_response = match serve(admin_get("/admin/status"), state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        let bytes = body_bytes(status_response).await;
        let Ok(status) = serde_json::from_slice::<AdminStatusResponse>(&bytes) else {
            panic!("status must decode");
        };
        let active: Vec<&str> = status
            .active_providers
            .iter()
            .map(|p| p.id.as_str())
            .collect();
        assert_eq!(active, vec!["cloudflare-malware", "adguard"]);
    }

    // T-176 — Happy: disabling a populated category flips every one of its
    // voters and persists in a single `resolver_config.toml` write, leaving
    // the other categories untouched.
    #[tokio::test]
    async fn serve_admin_providers_set_category_enabled_disables_a_whole_category_in_one_write() {
        let (dir, state) = providers_state();
        let response = match serve(
            admin_post_json(
                "/admin/providers/set-category-enabled",
                &serde_json::json!({"category": "ADS_TRACKERS", "enabled": false}),
            ),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let body = providers_json(Arc::clone(&state)).await;
        assert!(body.active.iter().any(|p| p.id == "adguard" && !p.enabled));
        assert!(body.active.iter().any(|p| p.id == "quad9" && p.enabled));
        assert!(
            body.filtering_active,
            "the two Security voters are still on"
        );
        assert_eq!(body.third_party_count, 3, "2 security voters + baseline");
        let Ok(loaded) = ResolverConfig::load(&dir.path().join("resolver_config.toml")) else {
            panic!("saved config must load");
        };
        assert!(loaded
            .providers
            .iter()
            .any(|e| e.spec.id == "adguard" && !e.enabled));
    }

    // T-176 — Happy: switching on an empty `ADULT_CONTENT` (no adult voter in
    // the first-run default) adds `opendns-familyshield`, enabled and
    // persisted, in the same transaction.
    #[tokio::test]
    async fn serve_admin_providers_set_category_enabled_adds_the_adult_default_to_an_empty_category(
    ) {
        let (dir, state) = providers_state();
        let before = providers_json(Arc::clone(&state)).await;
        assert!(
            !before
                .active
                .iter()
                .any(|p| p.category == crate::upstream::Category::AdultContent),
            "the fresh-install default has no adult voter"
        );

        let response = match serve(
            admin_post_json(
                "/admin/providers/set-category-enabled",
                &serde_json::json!({"category": "ADULT_CONTENT", "enabled": true}),
            ),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let body = providers_json(Arc::clone(&state)).await;
        assert!(body
            .active
            .iter()
            .any(|p| p.id == "opendns-familyshield" && p.enabled));
        assert_eq!(
            body.third_party_count, 5,
            "3 defaults + opendns-familyshield + baseline"
        );
        let Ok(loaded) = ResolverConfig::load(&dir.path().join("resolver_config.toml")) else {
            panic!("saved config must load");
        };
        assert!(loaded
            .providers
            .iter()
            .any(|e| e.spec.id == "opendns-familyshield" && e.enabled));
    }

    // Found live in smoke-testing 2026-09-22: disabling a category left a
    // cached BLOCK verdict in place for its full `block_verdict_ttl_secs` (up
    // to 24h) since no `/admin/providers/*` route touched the cache. Mirrors
    // `serve_admin_overrides_add_invalidates_a_cached_verdict_for_the_newly_
    // blocked_domain`'s pattern: pre-populate a verdict, drive the route,
    // assert the entry is gone.
    #[tokio::test]
    async fn serve_admin_providers_set_category_enabled_invalidates_the_whole_cache() {
        let (_dir, state) = providers_state();
        let Ok(key) = CacheKey::new("cache-inval-provider.test", RecordType::A) else {
            panic!("valid fixture domain");
        };
        let cache_state = Arc::clone(&state.cache.read());
        cache_state
            .cache
            .insert(
                key.clone(),
                CacheEntry::new(Verdict::Block, std::time::Duration::from_secs(300)),
            )
            .await;
        assert!(cache_state.cache.get(&key).await.is_some());

        let response = match serve(
            admin_post_json(
                "/admin/providers/set-category-enabled",
                &serde_json::json!({"category": "ADS_TRACKERS", "enabled": false}),
            ),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            cache_state.cache.get(&key).await.is_none(),
            "a voter-set change must invalidate the whole cache, not just the toggled category's own verdicts"
        );
    }

    // Companion to the test above: a no-op call (off on an already-empty
    // category) must not clear the cache — there is no reason a client-visible
    // idempotent echo should discard unrelated cached verdicts.
    #[tokio::test]
    async fn serve_admin_providers_set_category_enabled_noop_does_not_clear_the_cache() {
        let (_dir, state) = providers_state();
        let Ok(key) = CacheKey::new("cache-noop-provider.test", RecordType::A) else {
            panic!("valid fixture domain");
        };
        let cache_state = Arc::clone(&state.cache.read());
        cache_state
            .cache
            .insert(
                key.clone(),
                CacheEntry::new(
                    Verdict::Allow(vec![Ipv4Addr::new(1, 2, 3, 4).into()]),
                    std::time::Duration::from_secs(300),
                ),
            )
            .await;

        let response = match serve(
            admin_post_json(
                "/admin/providers/set-category-enabled",
                &serde_json::json!({"category": "ADULT_CONTENT", "enabled": false}),
            ),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            cache_state.cache.get(&key).await.is_some(),
            "a no-op provider-config call must not clear unrelated cached verdicts"
        );
    }

    // T-176 — Misuse & Fool: on/off/on for the adult category must re-enable
    // the *existing* `opendns-familyshield` entry, never append a second copy.
    #[tokio::test]
    async fn serve_admin_providers_set_category_enabled_re_enables_without_duplicating() {
        let (_dir, state) = providers_state();
        for enabled in [true, false, true] {
            let response = match serve(
                admin_post_json(
                    "/admin/providers/set-category-enabled",
                    &serde_json::json!({"category": "ADULT_CONTENT", "enabled": enabled}),
                ),
                Arc::clone(&state),
            )
            .await
            {
                Ok(response) => response,
                Err(err) => match err {},
            };
            assert_eq!(response.status(), StatusCode::OK);
        }
        let body = providers_json(state).await;
        let adult: Vec<&str> = body
            .active
            .iter()
            .filter(|p| p.category == crate::upstream::Category::AdultContent)
            .map(|p| p.id.as_str())
            .collect();
        assert_eq!(
            adult,
            vec!["opendns-familyshield"],
            "exactly one adult voter"
        );
        assert!(body
            .active
            .iter()
            .any(|p| p.id == "opendns-familyshield" && p.enabled));
    }

    // T-176 — Misuse & Fool: switching an already-empty category *off* is an
    // idempotent no-op — it must not error and must not add a voter.
    #[tokio::test]
    async fn serve_admin_providers_set_category_enabled_off_on_an_empty_category_is_a_noop() {
        let (_dir, state) = providers_state();
        let before = providers_json(Arc::clone(&state)).await;
        let response = match serve(
            admin_post_json(
                "/admin/providers/set-category-enabled",
                &serde_json::json!({"category": "ADULT_CONTENT", "enabled": false}),
            ),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let after = providers_json(state).await;
        assert_eq!(
            before.active, after.active,
            "an empty category toggled off changes nothing"
        );
    }

    // T-176 — Error / Boundary: an unknown category enum value is a
    // payload-free 400 (serde rejects it), and the CSRF content-type gate
    // applies here exactly as on every other `/admin/providers/*` POST.
    #[tokio::test]
    async fn serve_admin_providers_set_category_enabled_rejects_unknown_category_and_non_json() {
        let (_dir, state) = providers_state();
        let response = match serve(
            admin_post_json(
                "/admin/providers/set-category-enabled",
                &serde_json::json!({"category": "MISCELLANEOUS", "enabled": true}),
            ),
            Arc::clone(&state),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/providers/set-category-enabled")
            .body(Full::new(Bytes::from_static(
                b"{\"category\":\"SECURITY\",\"enabled\":false}",
            )))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }

    #[tokio::test]
    async fn serve_returns_404_for_every_path_outside_the_documented_allowlist() {
        const UNLISTED_PATHS: &[&str] = &[
            "/",
            "/admin",
            "/admin/",
            "/admin/config/",
            "/dns-query/",
            "/ADMIN/STATUS",
            "/admin/secret",
            "/health/",
        ];
        for path in UNLISTED_PATHS {
            let Ok(req) = Request::builder()
                .method(Method::GET)
                .uri(*path)
                .body(Full::new(Bytes::new()))
            else {
                panic!("fixture request must build");
            };
            let response = match serve(req, state_with(no_op_client())).await {
                Ok(response) => response,
                Err(err) => match err {},
            };
            assert_eq!(
                response.status(),
                StatusCode::NOT_FOUND,
                "{path} unexpectedly matched a route"
            );
        }
    }

    // ---- Coverage hardening (route audit follow-up) --------------------
    // A scrupulous route-vs-tests audit found: the per-handler CSRF gate is
    // copy-pasted into each handler (not centralised in `serve`), so a per-
    // route test list can't see a future route that forgets it; and the
    // `persisted: false` user-safety signal (T-57/T-139/T-149/T-47/T-77) was
    // unverified for the `/admin/providers/*` writes and `set-enabled`'s
    // unknown-id path had no test.

    /// Structural companion to `serve_enforces_the_route_table_it_matched_above`:
    /// every JSON POST route rejects a body sent with no `Content-Type`, and
    /// with a non-JSON one. Sweeps [`ROUTES`] itself, so a route added
    /// tomorrow is covered without touching this test (the T-59 "property as
    /// data" fix). `/dns-query` is excluded - its body is
    /// `application/dns-message`, covered by
    /// `serve_returns_400_for_a_post_with_the_wrong_content_type`.
    #[tokio::test]
    async fn every_json_post_route_rejects_a_missing_or_wrong_content_type() {
        for &(path, methods) in ROUTES.iter().chain(I18N_ROUTES) {
            if !methods.contains(&Method::POST) || path == DNS_QUERY_PATH {
                continue;
            }
            for probe in [None, Some("text/plain"), Some("application/xml")] {
                let mut builder = Request::builder().method(Method::POST).uri(path);
                if let Some(value) = probe {
                    builder = builder.header(header::CONTENT_TYPE, value);
                }
                let Ok(req) = builder.body(Full::new(Bytes::from_static(b"{}"))) else {
                    panic!("fixture request must build");
                };
                let response = match serve(req, state_with(no_op_client())).await {
                    Ok(response) => response,
                    Err(err) => match err {},
                };
                assert_eq!(
                    response.status(),
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "POST {path} with Content-Type {probe:?} must be 415, got {}",
                    response.status()
                );
            }
        }
    }

    /// T-277 — a `POST` route added without a topic would leave its card
    /// stale on every other open page; this fails until it is listed in
    /// `route_topics` or deliberately exempted here.
    #[test]
    fn every_post_route_has_its_topics() {
        // `/admin/request-remove-all` changes no service state: it only
        // hands the request to the tray (хвиля 14).
        const EXEMPT: [&str; 3] = [
            DNS_QUERY_PATH,
            ADMIN_SHUTDOWN_PATH,
            ADMIN_REQUEST_REMOVE_ALL_PATH,
        ];
        for &(path, methods) in ROUTES.iter().chain(I18N_ROUTES) {
            let topics = route_topics(path);
            if EXEMPT.contains(&path) {
                assert!(topics.is_none(), "{path} is exempt, it must not also bump");
            } else if methods.contains(&Method::POST) {
                assert!(
                    topics.is_some_and(|t| !t.is_empty()),
                    "POST {path} must name the topics it changes in route_topics"
                );
            } else {
                assert!(
                    topics.is_none(),
                    "GET-only {path} must not be in route_topics"
                );
            }
        }
    }

    async fn serve_on(state: &Arc<AppState<MockClient>>, req: Request<Full<Bytes>>) -> StatusCode {
        match serve(req, Arc::clone(state)).await {
            Ok(response) => response.status(),
            Err(err) => match err {},
        }
    }

    #[tokio::test]
    async fn an_accepted_post_bumps_its_topic_and_status_only() {
        let state = state_with(no_op_client());
        let status = serve_on(
            &state,
            admin_post_json(
                "/admin/overrides/add",
                &serde_json::json!({ "pattern": "example.com", "list": "blocklist" }),
            ),
        )
        .await;
        assert!(
            status.is_success(),
            "fixture add must be accepted, got {status}"
        );
        let bus = state.change_bus();
        assert_eq!(bus.version(Topic::Overrides), 1);
        assert_eq!(bus.version(Topic::Status), 1);
        for topic in Topic::ALL {
            if !matches!(topic, Topic::Overrides | Topic::Status) {
                assert_eq!(bus.version(topic), 0, "{topic:?} must not move");
            }
        }
    }

    #[tokio::test]
    async fn a_rejected_post_bumps_nothing() {
        let state = state_with(no_op_client());
        let Ok(wrong_type) = Request::builder()
            .method(Method::POST)
            .uri("/admin/overrides/add")
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Full::new(Bytes::from_static(b"{}")))
        else {
            panic!("fixture request must build");
        };
        assert_eq!(
            serve_on(&state, wrong_type).await,
            StatusCode::UNSUPPORTED_MEDIA_TYPE
        );
        let invalid = admin_post_json(
            "/admin/overrides/add",
            &serde_json::json!({ "pattern": "not a domain!", "list": "blocklist" }),
        );
        assert!(serve_on(&state, invalid).await.is_client_error());
        for topic in Topic::ALL {
            assert_eq!(
                state.change_bus().version(topic),
                0,
                "{topic:?} moved on a 4xx"
            );
        }
    }

    #[tokio::test]
    async fn a_get_on_a_dual_method_route_bumps_nothing() {
        let state = state_with(no_op_client());
        let Ok(req) = Request::builder()
            .method(Method::GET)
            .uri("/admin/geoip/maxmind")
            .body(Full::new(Bytes::new()))
        else {
            panic!("fixture request must build");
        };
        assert!(serve_on(&state, req).await.is_success());
        for topic in Topic::ALL {
            assert_eq!(
                state.change_bus().version(topic),
                0,
                "{topic:?} moved on a GET"
            );
        }
    }

    #[tokio::test]
    async fn admin_reset_bumps_every_topic() {
        let state = state_with(no_op_client());
        let status = serve_on(
            &state,
            admin_post_json("/admin/reset", &serde_json::json!({})),
        )
        .await;
        assert!(
            !status.is_client_error(),
            "fixture reset must be accepted, got {status}"
        );
        for topic in Topic::ALL {
            assert!(
                state.change_bus().version(topic) >= 1,
                "{topic:?} not bumped by reset"
            );
        }
    }

    /// Timer-driven setters rewrite the same value over and over; a bump from
    /// any of them would bring the 2 s refresh back through the push stream.
    #[test]
    fn periodic_setters_do_not_bump_unless_the_card_data_changed() {
        let state = state_with(no_op_client());
        state.update_filtering_paused(false);
        state.update_reachability(NetworkReachability::default());
        state.update_cert_trust(CertTrustView::Trusted);
        state.update_maxmind_health(MaxmindHealth::NotApplicable);
        state.rotate_and_republish_personal_zone(
            crate::personal_zone_stats::DayIndex::from_system_time(SystemTime::now()),
        );
        for topic in Topic::ALL {
            assert_eq!(
                state.change_bus().version(topic),
                0,
                "{topic:?} moved on a no-op tick"
            );
        }
        state.update_maxmind_health(MaxmindHealth::Pending);
        assert_eq!(
            state.change_bus().version(Topic::Maxmind),
            1,
            "a real change is pushed"
        );
    }

    /// `state_with` sets `paths: None`, so a live-applied provider change
    /// can't reach disk - the echoed `ProvidersResponse` must say
    /// `persisted: false` (the same honesty
    /// `serve_admin_config_reports_not_persisted_when_no_config_path_is_set`
    /// and `serve_admin_overrides_add_appends_*` already enforce for their
    /// routes).
    #[tokio::test]
    async fn serve_admin_providers_add_reports_not_persisted_when_no_config_path_is_set() {
        assert_not_persisted(admin_post_json(
            "/admin/providers/add",
            &serde_json::json!({ "id": "cloudflare-family" }),
        ))
        .await;
    }

    #[tokio::test]
    async fn serve_admin_providers_set_enabled_reports_not_persisted_when_no_config_path_is_set() {
        assert_not_persisted(admin_post_json(
            "/admin/providers/set-enabled",
            &serde_json::json!({ "id": "quad9", "enabled": false }),
        ))
        .await;
    }

    #[tokio::test]
    async fn serve_admin_providers_set_category_enabled_reports_not_persisted_when_no_config_path_is_set(
    ) {
        assert_not_persisted(admin_post_json(
            "/admin/providers/set-category-enabled",
            &serde_json::json!({ "category": "ADS_TRACKERS", "enabled": false }),
        ))
        .await;
    }

    /// Runs `request` against a no-config-path state and asserts the
    /// `ProvidersResponse` echo is `200` with `persisted: false`.
    async fn assert_not_persisted(request: Request<Full<Bytes>>) {
        let response = match serve(request, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<crate::admin::ProvidersResponse>(&bytes) else {
            panic!("response body must decode as ProvidersResponse");
        };
        assert!(
            !body.persisted,
            "a change with no config path must report persisted:false"
        );
    }

    /// A `set-enabled` for an id that isn't in the configured list is a
    /// client error (400), not a silent 200 that changed nothing.
    #[tokio::test]
    async fn serve_admin_providers_set_enabled_rejects_an_unknown_id() {
        let response = match serve(
            admin_post_json(
                "/admin/providers/set-enabled",
                &serde_json::json!({ "id": "not-a-real-provider", "enabled": false }),
            ),
            state_with(no_op_client()),
        )
        .await
        {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    /// Misuse: the user clicks "remove" on an override that isn't there (a
    /// double click, a stale UI). It must be a safe `200` no-op, not a `500`
    /// or a corrupted list.
    #[tokio::test]
    async fn serve_admin_overrides_remove_is_a_safe_no_op_for_an_absent_entry() {
        let Ok(json) = serde_json::to_vec(&OverrideRemoveRequest {
            domain: "never-added.example".to_string(),
            is_wildcard: false,
            list: ListKind::Blocklist,
        }) else {
            panic!("fixture body must serialize");
        };
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/overrides/remove")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(json)))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(body) = serde_json::from_slice::<OverrideListsResponse>(&bytes) else {
            panic!("response body must decode as OverrideListsResponse");
        };
        assert!(
            body.blocklist.is_empty(),
            "an absent-entry remove must not invent a row"
        );
    }

    /// Misuse: "clear `MaxMind` credentials" with nothing stored (a fresh
    /// install, or a second click). `200`, reports not-configured, no error.
    #[tokio::test]
    async fn serve_admin_geoip_maxmind_clear_is_idempotent_on_a_fresh_state() {
        let Ok(req) = Request::builder()
            .method(Method::POST)
            .uri("/admin/geoip/maxmind/clear")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from_static(b"{}")))
        else {
            panic!("fixture request must build");
        };
        let response = match serve(req, state_with(no_op_client())).await {
            Ok(response) => response,
            Err(err) => match err {},
        };
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = body_bytes(response).await;
        let Ok(view) = serde_json::from_slice::<MaxmindCredentialsView>(&bytes) else {
            panic!("response body must decode as MaxmindCredentialsView");
        };
        assert!(!view.configured);
        assert!(view.account_id.is_none());
    }
}
