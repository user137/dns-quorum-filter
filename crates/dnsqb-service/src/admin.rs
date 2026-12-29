//! Admin channel (T-52) — a minimal control-plane on the same loopback,
//! TLS-terminated listener `dispatch::serve` already owns (SPEC.md's
//! communication-matrix row 3 pattern: extend the existing port, no new
//! listener — the same reasoning already named for the future `/health`,
//! T-86). Lets a locally-running UI (the `dnsqb-ui` Tauri app) read live
//! stats from, and push live config into, an already-running
//! `dnsqb-service` — a gap that didn't exist before this slice (`config.rs`
//! previously only had startup-time `load()`; `query_log::QueryLog` is
//! in-memory-only, no external reader).
//!
//! `AdminClient` pins TLS trust to the exact self-signed leaf `cert.rs`
//! persists to `cert.pem` (T-48/T-50) via `reqwest::Certificate::from_pem` +
//! `.tls_certs_only()` (T-274 — the only trusted root; the OS store is not
//! consulted) — confirmed empirically (a throwaway scratch
//! probe, not assumed) that this validates against a cert built with
//! `IsCa::ExplicitNoCa`: a length-1 chain where the leaf is its own issuer
//! still passes rustls/webpki's path building, despite `cA=FALSE`. Real TLS
//! validation, not disabled cert verification — scoped to trust exactly the
//! one cert this service itself generated, the programmatic equivalent of
//! T-49's manual trust-store import for a first-party local client (a
//! browser can't do this for itself, which is exactly why T-49 is manual).
//!
//! `AdminClient` itself is deliberately **not** unit-tested here — it's thin
//! `reqwest` glue over a real TLS+TCP round trip, which the crate's other
//! "hardcoded real resource, untested by design" modules (`paths::
//! app_data_dir`, `tls::load_or_generate_server_config`) already establish
//! precedent for. The JSON/routing/live-apply logic it talks to is fully
//! covered at the `dispatch::serve` route level instead (hand-built
//! `Request`s, no real socket, same pattern as the existing `/dns-query`
//! tests) — `AdminClient`'s only genuinely novel risk, whether cert pinning
//! validates at all, was proven by the scratch probe above, not left
//! untested. The full chain is covered by T-52's manual end-to-end smoke
//! test (TASKS-DONE.md).

use crate::cache::{CacheConfig, CacheConfigError};
use crate::overrides::ListKind;
use crate::query_log::{Decision, DecisionSource, LogEntry, LogRetention, Transport};
use crate::quorum::{VoterRecord, VoterVerdict};
use crate::reachability::NetworkReachability;
use crate::timeout::TimeoutMode;
use crate::upstream::{Category, ProviderEntry};
use hickory_proto::rr::RecordType;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::time::SystemTime;

/// The `/admin/*` JSON DTO contract version (T-205, finding 3-A). Bump this
/// whenever a field is **added** to [`AdminStatusResponse`] (or a nested
/// `*View`) or an existing field's meaning changes. The other half of the
/// discipline: every additive field carries `#[serde(default)]` so a newer
/// consumer decoding an older service's response falls back to a safe zero
/// instead of a hard "missing field" error. This is the same versioning norm
/// every other cross-process contract in the repo already follows
/// (`watchdog::frame::FRAME_VERSION`, `watchdog::state::STATE_SCHEMA_VERSION`,
/// `persist_dto::PersistedFileV1`, `encrypted_file`'s header byte).
pub const ADMIN_DTO_SCHEMA_VERSION: u32 = 16;

/// [`AdminStatusResponse::domain_sharing_consent`]'s serde default.
const fn consent_absent_reads_as_granted() -> crate::config::DomainSharingConsent {
    crate::config::DomainSharingConsent::Given
}

/// The query log's encrypted disk copy, as the `/admin/ui` log card shows
/// it (T-291).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QueryLogDiskView {
    /// Persistence off, nothing from an earlier run on disk.
    #[default]
    Off,
    /// Persistence on and the last disk operation succeeded.
    Active,
    /// The last flush, key fetch or erase failed — the window may not
    /// survive a restart, or history the user asked to erase is still there.
    Failed,
    /// Persistence off, but an earlier run's history is still on disk.
    Leftover,
}

/// `POST /admin/query-log-policy` (T-291) — full replace of the retention
/// window and the persistence switch. A window past 24 h requires
/// `persist: true` (`400 QUERY_LOG_RETENTION_NEEDS_DISK` otherwise);
/// `persist: false` erases the disk copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryLogPolicyUpdate {
    /// The retention window.
    pub retention: LogRetention,
    /// Whether the log is kept, encrypted, on disk.
    pub persist: bool,
}

/// Why an `/admin/*` request was refused with `400` (T-280) — the whole body
/// of that response is an [`AdminErrorResponse`]. A closed set of fixed
/// labels: a reason never carries the rejected value itself (T-270's no-echo
/// rule — a refused override domain must not come back in a response body).
/// `main.js` maps each to `error.reason.<NAME>`; an unknown or absent reason
/// (an older service) falls back to the bare `HTTP 400` it showed before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AdminErrorReason {
    /// The body was unreadable, over the size cap, or not the route's JSON shape.
    MalformedBody,
    /// A numeric value is above its cap; `field`/`max` name which and the cap.
    ValueTooLarge,
    /// Cache `clamp_min_secs` is above `clamp_max_secs`.
    ClampMinExceedsMax,
    /// An override pattern is empty.
    EmptyDomain,
    /// An override pattern is not a valid domain.
    InvalidDomain,
    /// A `*.` wildcard where only an exact domain is accepted.
    UnexpectedWildcard,
    /// Not a two-letter ISO 3166-1 country code.
    InvalidCountryCode,
    /// A rating-filter list code is not two letters or `global`.
    InvalidZoneList,
    /// A well-formed rating-filter list code with no published list.
    UnknownZoneList,
    /// A blocklist-bundle source id that is not published.
    UnknownBlocklistSource,
    /// Not a valid two-letter ccTLD code.
    InvalidCctldCode,
    /// A provider id outside lowercase letters, digits and hyphens (1-64).
    InvalidProviderId,
    /// A provider with this id is already configured.
    DuplicateProviderId,
    /// A custom provider needs a URL, a display name and a category.
    IncompleteCustomProvider,
    /// A provider URL that is not `https` or points at a non-public host.
    InvalidProviderUrl,
    /// A built-in preset can be disabled but not removed.
    BuiltinProviderNotRemovable,
    /// No configured or built-in provider has this id.
    UnknownProvider,
    /// The `MaxMind` account ID or license key is malformed or blank.
    MalformedCredentials,
    /// A `GET /admin/log` query parameter is malformed.
    InvalidLogQuery,
    /// A query-log window past 24 h without keeping it on disk (T-291).
    QueryLogRetentionNeedsDisk,
    /// A background task whose interval is fixed (T-318).
    JobNotEditable,
    /// A background-task interval outside that task's bounds (T-318).
    JobIntervalOutOfRange,
    /// Any other refused value.
    InvalidValue,
}

impl AdminErrorReason {
    /// Every variant, for the `error.reason.<NAME>` dictionary coverage test.
    #[cfg(test)]
    pub(crate) const ALL: [Self; 23] = [
        Self::MalformedBody,
        Self::ValueTooLarge,
        Self::ClampMinExceedsMax,
        Self::EmptyDomain,
        Self::InvalidDomain,
        Self::UnexpectedWildcard,
        Self::InvalidCountryCode,
        Self::InvalidZoneList,
        Self::UnknownZoneList,
        Self::UnknownBlocklistSource,
        Self::InvalidCctldCode,
        Self::InvalidProviderId,
        Self::DuplicateProviderId,
        Self::IncompleteCustomProvider,
        Self::InvalidProviderUrl,
        Self::BuiltinProviderNotRemovable,
        Self::UnknownProvider,
        Self::MalformedCredentials,
        Self::InvalidLogQuery,
        Self::QueryLogRetentionNeedsDisk,
        Self::JobNotEditable,
        Self::JobIntervalOutOfRange,
        Self::InvalidValue,
    ];
}

/// The body of every `/admin/*` `400` (T-280). `field`/`max` are present only
/// for [`AdminErrorReason::ValueTooLarge`] and are server constants (a config
/// key and its cap), never the rejected input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminErrorResponse {
    /// Why the request was refused.
    pub reason: AdminErrorReason,
    /// The config key whose value is over its cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// The largest accepted value for `field`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<u64>,
}

/// Emits a `tracing::warn!` when a decoded [`AdminStatusResponse`] carries a
/// schema version this build doesn't recognise (T-205). Never fails — the
/// body already decoded on a best-effort basis; this is the operator-visible
/// signal to rebuild the mismatched binary.
fn warn_on_schema_mismatch(service_schema: u32) {
    if service_schema != ADMIN_DTO_SCHEMA_VERSION {
        tracing::warn!(
            service_schema,
            client_schema = ADMIN_DTO_SCHEMA_VERSION,
            "admin DTO schema version differs — response decoded best-effort; rebuild \
             dnsqb-tray / dnsqb-watcher and dnsqb-service from the same source"
        );
    }
}

/// Live resolver state plus a snapshot of log-derived stats — the body of
/// `GET /admin/status`, and echoed back by `POST /admin/config` after
/// applying an update.
///
/// **T-53 DTO audit (2026-08-29), verdict for this file as a whole:**
/// (T-72/T-73 update: the old `providers: quorum::EnabledProviders` reuse is
/// gone — `active_providers` is now a genuine `ProviderStatusView`
/// projection.) `timeout_mode` is the last field in this module that reuses
/// an internal domain type directly (`timeout::TimeoutMode`) rather than
/// going through a `*View` projection — checked by re-reading every DTO in
/// this file against the type it's built from. Deliberate, not an oversight:
/// it is already a flat, `Serialize`-carrying config *value* (T-144/T-148),
/// not an internal implementation type with anything to leak (no
/// `LogEntry`/`VoterRecord`-shaped payload — that type doesn't derive
/// `Serialize` at all, confirmed by grep, so it can't be accidentally handed
/// to `json_response` regardless). Wrapping it in a parallel DTO would
/// recreate exactly the drift risk T-148's own module doc comment already
/// named for `config::ResolverConfig` reusing a config enum — a duplicate
/// type could represent a combination the resolver doesn't actually honor.
/// (`ProviderStatusView` itself reuses the flat `Category` enum, same
/// reasoning.) Every other DTO in
/// this file (`OverrideDomainView`, `CacheConfigView`, `QTypeView`,
/// `DecisionView`, `DecisionSourceView`, `VoterVerdictView`,
/// `VoterResultView`, `LogEntryView`) is a genuine projection with its own
/// `From` conversion, not a reuse — closes T-53's DTO half (the allowlist
/// half was already closed structurally, `dispatch::ROUTES`, TASKS-DONE.md).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminStatusResponse {
    /// [`ADMIN_DTO_SCHEMA_VERSION`] of the service that produced this response
    /// (T-205). `#[serde(default)]` so a response from a service built before
    /// this field existed decodes as `0` — [`warn_on_schema_mismatch`] then
    /// logs a warning, and the consumer proceeds with whatever fields did
    /// decode.
    #[serde(default)]
    pub schema_version: u32,
    /// The currently **enabled** voters, in configured order (T-72/T-73) — a
    /// projection of the enabled entries of `dispatch::AppState::providers`,
    /// enough for the tray tooltip / status indicator (`empty` =
    /// `NoActiveProvider`). The full editable list (including disabled and
    /// custom entries) is `GET /admin/providers`, not this field.
    pub active_providers: Vec<ProviderStatusView>,
    /// Current timeout-interpretation mode. Reuses `timeout::TimeoutMode`
    /// directly — same verdict as `providers` above.
    pub timeout_mode: TimeoutMode,
    /// Current per-query timeout, in milliseconds. Not itself editable via
    /// this slice's `POST /admin/config` (TASKS.md's T-52 line only asks for
    /// timeout-*mode* selection) — carried here read-only so a full
    /// [`crate::ResolverConfig`] can still be reconstructed for
    /// [`crate::ResolverConfig::save`].
    pub timeout_ms: u32,
    /// T-155 — whether an unfiltered baseline answer may be served when every
    /// enabled voter fails. Editable via `POST /admin/config`; mirrored here
    /// so the `/admin/ui` checkbox reflects the live value. `#[serde(default)]`
    /// (T-205): additive since Ф1, safe zero is `false`.
    #[serde(default)]
    pub serve_baseline_when_filters_unreachable: bool,
    /// T-152 — the machine's current internet reachability, published by the
    /// reachability prober. `OFFLINE` is the status indicator's condition #3
    /// (DECISIONS.md 2026-09-03: above "0 active providers", below the
    /// watchdog states). `#[serde(default)]` (T-205): safe zero is `ONLINE`
    /// ("assume reachable" — the prober's own seed).
    #[serde(default)]
    pub network: NetworkStatusView,
    /// T-193 — whether the user paused filtering from the tray
    /// (`lifecycle::stop.flag`). `dnsqb-service` is up and answering, but
    /// every query is going through the unfiltered baseline (quorum + `GeoIP`
    /// bypassed; the user's own allow/blocklist still apply). The `/admin/ui`
    /// hero shows a dedicated grey state for this, ranked below `network`
    /// (offline) and above "0 active providers" — the same order as
    /// `pipeline::handle_query`'s fast paths — so a pause never reads as green
    /// "protected". `#[serde(default)]` (T-205): safe zero is `false`.
    #[serde(default)]
    pub paused: bool,
    /// T-286 — whether the user agreed to send looked-up domains to the
    /// filtering providers and the baseline resolver
    /// ([`crate::ResolverConfig::domain_sharing_consent`]). `not_given` means every
    /// `DoH` query is answered `SERVFAIL` and no domain the user looks up
    /// leaves the machine (background list/GeoIP downloads still run).
    /// Defaults to `given` when absent: a pre-T-286 service has no consent
    /// gate and already sends domains, so that is the honest reading.
    #[serde(default = "consent_absent_reads_as_granted")]
    pub domain_sharing_consent: crate::config::DomainSharingConsent,
    /// T-286 (schema 11) — whether the live consent matches the file. The UI
    /// keeps warning while a withdrawal is unsaved (a restart would bring
    /// consent back) and offers to save it again. `#[serde(default)]` →
    /// `saved`.
    #[serde(default)]
    pub consent_storage: ConsentStorageView,
    /// T-154 — which entry of the baseline failover chain is currently
    /// active. `PRIMARY` unless the primary baseline has been failed over.
    /// Diagnostic only — not part of the status indicator. `#[serde(default)]`
    /// (T-205): safe zero is `PRIMARY`.
    #[serde(default)]
    pub baseline_endpoint: BaselineEndpointView,
    /// The local `DoH` listener's port — read-only here (changing it needs a
    /// re-bind, out of scope for a live-apply admin call).
    pub port: u16,
    /// Counts from the current query-log window.
    pub stats: AdminStats,
    /// The watchdog's UI-relevant state (T-95), read live from
    /// `watchdog-state.json` (`dnsqb-watcher` is its sole writer, SPEC.md
    /// §7.1 #7). `None` when the file is absent, unreadable, **stale** (the
    /// watcher isn't rewriting it — so "watchdog not running"), or in a state
    /// the UI doesn't surface — never a fabricated healthy reading (Три Б).
    /// A projection, not the raw seven-variant `WatchdogState`: see
    /// [`WatchdogStatusView`]. `#[serde(default)]` (T-205): safe zero is
    /// `None` ("watchdog state unknown"), the same value an absent state file
    /// already produces.
    #[serde(default)]
    pub watchdog: Option<WatchdogStatusView>,
    /// Whether the values above were also written to `resolver_config.toml`
    /// on this call. Always `true` for a plain `GET /admin/status` (nothing
    /// changed, so there's nothing to fail to persist). A `POST
    /// /admin/config` that live-applies but fails to persist to disk still
    /// returns `false` here rather than an error — the in-memory change
    /// already took effect and must not be reported as failed, but the
    /// caller needs to know it won't survive a restart.
    pub persisted: bool,
    /// T-96 / T-97 — which encrypted on-disk stores are currently enabled.
    /// Both are hand-edit-only (`persist_query_log` / `persist_cache` in
    /// `resolver_config.toml`, no admin route — enabling either writes
    /// browsing-derived data to disk); `/admin/ui` shows a passive warning
    /// line per enabled store. Grouped into their own view so
    /// [`AdminStatusResponse`] stays under `clippy::struct_excessive_bools`
    /// without an `#[allow]`. `#[serde(default)]` (T-205): safe zero is "both
    /// stores off".
    #[serde(default)]
    pub encrypted_persistence: EncryptedPersistenceView,
    /// T-291 — the query log's retention window. `#[serde(default)]`: an
    /// older service reports nothing, read as the 24 h it always had.
    #[serde(default)]
    pub query_log_retention: LogRetention,
    /// T-291 — the query log's disk copy as the log card shows it.
    /// `#[serde(default)]`: `OFF`, an older service's only state with no
    /// route to change it.
    #[serde(default)]
    pub query_log_disk: QueryLogDiskView,
    /// T-127/T-128 — the rating-filter «bubble» status, always present so the
    /// header badge / tray tooltip can render it without a second fetch.
    /// `#[serde(default)]` (T-205): safe zero is "bubble off, no lists".
    #[serde(default)]
    pub rating_filter: RatingFilterStatusView,
    /// T-218 Фаза 7, Батч 7.4 частина 2 — the public blocklist-bundle layer
    /// status, always present (same "no second fetch" reasoning as
    /// `rating_filter` above). `#[serde(default)]` (T-205): safe zero is
    /// "bundles off, nothing loaded".
    #[serde(default)]
    pub blocklist_bundles: BlocklistBundlesStatusView,
    /// Фаза 5, T-115/T-118 — the ccTLD-block status, always present (same
    /// "no second fetch" reasoning as `rating_filter`/`blocklist_bundles`
    /// above). `#[serde(default)]` (T-205 convention): safe zero is "no
    /// blocked codes".
    #[serde(default)]
    pub cctld_block: CctldBlockStatusView,
    /// T-305 batch 3b — the plain-DNS listener. `#[serde(default)]`: safe
    /// zero is "off".
    #[serde(default)]
    pub plain_dns: PlainDnsStatusView,
    /// T-305 batch 5b — which build answers: the page hides what the server
    /// edition has no route for. `#[serde(default)]`: an older service is
    /// the desktop one.
    #[serde(default)]
    pub edition: EditionView,
    /// T-305 batch 6 — the server edition's TLS certificate as `AB:CD:..`
    /// SHA-256 (what a browser shows), for `dnsqb-service status`; `None` on
    /// the desktop or when `cert.pem` could not be read at start.
    #[serde(default)]
    pub cert_sha256: Option<String>,
    /// T-204 (finding 3-B) — the `/admin/ui` protection-hero state, computed
    /// server-side by [`compute_hero_state`] so its priority ladder is
    /// Rust-tested. `main.js` renders it; it does not re-derive the ordering.
    /// See [`HeroStateView`] for the authority boundary vs. the tray.
    /// `#[serde(default)]` (T-205): its only consumer is same-process
    /// `/admin/ui`, so an absent value (a pre-T-204 service) can only be a
    /// dev/transient-update mismatch — `PROTECTED` (no alarm) is the safe
    /// fallback and `schema_version` carries the real signal.
    #[serde(default)]
    pub hero_state: HeroStateView,
    /// T-241 follow-up — `dnsqb-service`'s own `CARGO_PKG_VERSION`, so a user
    /// with several DNS-QF popups/screenshots open (or filing a support
    /// report) can always see which build the running service actually is,
    /// same reasoning as `dnsqb-tray`'s dialog titles. `#[serde(default)]`
    /// (T-205 convention): an absent value from a pre-T-241 service decodes
    /// as `""`, and `main.js` simply omits the version suffix rather than
    /// showing a placeholder — never a fabricated number.
    #[serde(default)]
    pub app_version: String,
    /// T-243 (хвиля 3) — the MSIX `DnsqbWatcherStartup` task's state, read
    /// from the registry by [`crate::startup_task::read_startup_task`] on
    /// every status build. `/admin/ui` shows a row with a Settings link only
    /// while it is off. `#[serde(default)]` (T-205): an absent value reads as
    /// [`StartupTaskView::Unknown`], which shows nothing.
    #[serde(default)]
    pub startup_task: StartupTaskView,
}

/// T-243 — DTO form of the MSIX startup task's registry `State`
/// (`Windows.ApplicationModel.StartupTaskState`). The task only exists after
/// the app's first launch (Microsoft-documented), and a user can switch it
/// off in Settings → Apps → Startup, which the app itself cannot undo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StartupTaskView {
    /// The service starts at sign-in (`Enabled` or `EnabledByPolicy`).
    Enabled,
    /// Off — by the user in Settings, or never enabled (`Disabled`,
    /// `DisabledByUser`). Settings can turn it back on.
    Disabled,
    /// Off by group policy — Settings cannot turn it on, so `/admin/ui`
    /// offers no Settings link.
    DisabledByPolicy,
    /// Not an installed package (a dev build), the task is not registered
    /// yet, or the value could not be read. Also the `#[default]`: shows
    /// nothing, never a fabricated warning.
    #[default]
    Unknown,
}

/// T-96 / T-97 — the passive "this store is written to disk (encrypted)"
/// indicators. Each field mirrors a `resolver_config.toml` flag with no admin
/// route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EncryptedPersistenceView {
    /// `persist_query_log` — the query log is sealed to `query-log.enc`
    /// (SPEC.md §6).
    pub query_log: bool,
    /// `persist_cache` — the quorum-verdict cache is sealed to `cache.enc`
    /// (SPEC.md §4).
    pub cache: bool,
}

/// T-127/T-128 — the always-present rating-filter «bubble» status
/// (SPEC.md §5.3). `enabled` mirrors the toggle; `active` is the single
/// authoritative "is step 5 gating queries right now?" answer — computed by
/// [`crate::dispatch::rating_filter_is_active`], the same function
/// `resolve_doh_request` uses to decide whether the pipeline gets a
/// `RatingFilterView` at all, so the badge can never disagree with the
/// pipeline. `enabled` without `active` is Fork B (enabled, but no list
/// downloaded yet — inert).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RatingFilterStatusView {
    /// `[rating_filter].enabled` — the toggle's live position (T-128).
    pub enabled: bool,
    /// `enabled` **and** the loaded bubble is non-empty — step 5 is actually
    /// blocking out-of-zone queries.
    pub active: bool,
    /// The selected list codes, normalized (lowercase, deduplicated) exactly
    /// as [`crate::config::validate_rating_filter_lists`] returns them.
    pub lists: Vec<String>,
    /// Every list code a client may select — the T-105 distribution contract
    /// (`crate::topn_download::AVAILABLE_TOPN_LISTS`). The zone-config card
    /// renders its checkboxes from this, so a new dataset is one server-side
    /// const edit, not a client change.
    pub available_lists: Vec<String>,
    /// Per-source domain counts for every currently-loaded zone source —
    /// downloaded/curated (T-124/T-122/T-123) **and**, since T-138 (Батч
    /// 4.5), the personal learned zone (`list == "personal"`) — an exact
    /// count each, never a cross-source sum (a domain in both a country
    /// list and `global` would be double-counted). Empty until each
    /// source's own background task first publishes something.
    pub loaded: Vec<ZoneListStatusView>,
    /// T-138 (Батч 4.5) — `[personal_zone].enabled`'s live position. A
    /// separate flag from `enabled`/`active` above: the personal zone never
    /// activates the bubble on its own (see
    /// [`crate::dispatch::rating_filter_is_active`]'s own doc for why), so
    /// its own Fork-B-style "on but not yet contributing" state is this flag
    /// being `true` with no `"personal"` entry in `loaded` yet.
    /// `#[serde(default)]` (T-205 schema-versioning discipline) so an older
    /// service's response falls back to `false`.
    #[serde(default)]
    pub personal_zone_enabled: bool,
    /// T-227 — a list code matching the machine's own system region
    /// (`install_region::detect_system_region`), present only while `lists`
    /// is still empty **and** the region is one of `available_lists`. A
    /// hint for the zone-picker card to pre-select, never a value the server
    /// writes into `lists` on its own — the user's own save action is still
    /// required. `#[serde(default)]` (T-205): safe zero is "no suggestion".
    #[serde(default)]
    pub suggested_list: Option<String>,
}

/// One loaded availability-zone list in [`RatingFilterStatusView::loaded`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneListStatusView {
    /// The list code (`"ua"` … `"global"`).
    pub list: String,
    /// How many registrable domains this list currently contributes.
    pub domains: usize,
}

/// T-218 Фаза 7, Батч 7.4 частина 2 — the always-present public
/// blocklist-bundle status (SPEC.md §5 step 2), mirroring
/// [`RatingFilterStatusView`]'s shape and reasoning. `active` is the single
/// authoritative "is step 2 actually blocking on the bundle right now?"
/// answer — [`crate::dispatch::blocklist_bundles_is_active`], the same
/// function `overrides_step` uses, so this badge can never disagree with the
/// pipeline. `enabled` without `active` is the same Fork-B shape as the
/// rating filter (on, but nothing downloaded yet, or the whole selection
/// deselected — inert).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct BlocklistBundlesStatusView {
    /// `[blocklist_bundles].enabled` — the toggle's live position.
    pub enabled: bool,
    /// `enabled` **and** the loaded bundle is non-empty.
    pub active: bool,
    /// The live `[blocklist_bundles].sources` value, carried through
    /// **exactly as configured** — `None` (never resolved to a concrete id
    /// list here) means "track every currently published source", `Some(ids)`
    /// an explicit subset. `crate::config::BlocklistBundlesConfig`'s own doc
    /// spells out why resolving `None` into a snapshot here would be a bug:
    /// a client that echoes this field back on an unrelated
    /// `POST /admin/blocklist-bundles` would freeze the selection into
    /// today's id set, defeating the whole point of `None`.
    pub sources: Option<Vec<String>>,
    /// Every source id a client may select — the `BLOCKLIST_SOURCES` table
    /// (`crate::blocklist_download`). **8 entries, not 7** — `hagezi-nrd`/
    /// `hagezi-dga` are two ids sharing one `group` (`loaded`'s own `group`
    /// field is what a UI folds them by; this list is intentionally
    /// ungrouped).
    pub available_sources: Vec<String>,
    /// Per-source status for every currently-tracked source — populated once
    /// the background updater's first cycle completes, empty before that.
    pub loaded: Vec<BlocklistSourceStatusView>,
}

/// One tracked source in [`BlocklistBundlesStatusView::loaded`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistSourceStatusView {
    /// The source id (`"hagezi-multi-pro"` … `"1hosts-lite"`).
    pub id: String,
    /// The logical group this id belongs to — `hagezi-nrd`/`hagezi-dga` share
    /// `"hagezi-nrd-dga"`, every other id is its own singleton group.
    pub group: String,
    /// How many domains this source contributed to the bundle, **counted
    /// before the cross-source dedup pass** — summing this field across every
    /// entry in `loaded` does not equal the bundle's actual deduplicated
    /// size (mirrors `BlocklistSourceStatus::entry_count`'s own doc; kept as
    /// its own field, not named `domains` like [`ZoneListStatusView`]'s
    /// field, precisely because that name already promises an exact
    /// per-source count elsewhere in this file and this value isn't one).
    pub entry_count: usize,
    /// Milliseconds since the Unix epoch this source last refreshed
    /// successfully (via [`unix_millis`]). `None` — never fetched
    /// successfully since this bundle was built.
    pub last_updated: Option<u64>,
    /// Set when this cycle's fetch failed, even if a last-known-good
    /// fallback kept the source's previous data in the bundle.
    pub last_error: Option<String>,
}

/// Фаза 5, T-115/T-118 — the always-present ccTLD-block status (SPEC.md
/// §5.2), mirroring [`BlocklistBundlesStatusView`]'s shape. No `enabled`
/// field, unlike `rating_filter`/`blocklist_bundles` — `[cctld_block]` has
/// no separate toggle (`config::CctldBlockConfig`'s own doc), so
/// `blocked_codes` being non-empty already **is** "active"; a dedicated
/// `active` field would just duplicate `!blocked_codes.is_empty()`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct CctldBlockStatusView {
    /// The live `[cctld_block].blocked_codes` value, normalized (lowercase,
    /// deduplicated) exactly as `crate::config::validate_cctld_codes` returns
    /// them.
    pub blocked_codes: Vec<String>,
}

/// T-305 batch 5b — [`AdminStatusResponse::edition`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EditionView {
    /// The MSIX app: tray, watcher, certificate actions.
    #[default]
    Desktop,
    /// `--supervised`: signed-in admin pages, no tray.
    Server,
}

/// T-305 batch 3b — [`AdminStatusResponse::plain_dns`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PlainDnsStatusView {
    /// `[plain_dns] enabled` as configured (persisted even when the bind
    /// failed, so the next start tries again).
    pub enabled: bool,
    /// What the listener is doing now.
    pub state: PlainDnsStateView,
    /// Why the bind failed; `None` unless `state` is `BIND_FAILED`.
    #[serde(default)]
    pub bind_failure: Option<PlainDnsBindFailureView>,
    /// UDP queries dropped since start because too many were in flight.
    #[serde(default)]
    pub udp_dropped: u64,
    /// The addresses listened on (`127.0.0.1:53`, and `[::1]:53` where IPv6
    /// is on); empty unless `LISTENING`.
    #[serde(default)]
    pub listening_on: Vec<String>,
    /// T-305 batch 6 — the server edition's LAN listeners; `None` when there
    /// are none (always on the desktop).
    #[serde(default)]
    pub lan: Option<LanStatusView>,
}

/// T-305 batch 6 — [`PlainDnsStatusView::lan`]: the LAN listeners bound at
/// startup from `[lan]`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct LanStatusView {
    /// The addresses listened on (`192.168.1.10:53`).
    pub listening_on: Vec<String>,
    /// The source networks answered (`192.168.1.0/24`).
    pub allow_from: Vec<String>,
    /// Queries dropped since start because the source was not allowed.
    pub acl_dropped: u64,
    /// Queries dropped, and TCP connections closed, over a source's limit.
    pub rate_limited: u64,
    /// Allowed UDP queries dropped because too many were already running.
    #[serde(default)]
    pub udp_dropped: u64,
    /// T-312: the LAN `DoH` port, when `[lan] doh_port` is set.
    #[serde(default)]
    pub doh_port: Option<u16>,
    /// T-312: the LAN `DoT` port, when `[lan] dot_port` is set.
    #[serde(default)]
    pub dot_port: Option<u16>,
    /// T-312: `AB:CD:..` SHA-256 of `lan-cert.pem`, with either port set.
    #[serde(default)]
    pub lan_cert_sha256: Option<String>,
    /// T-312: when `lan-cert.pem` expires, Unix seconds.
    #[serde(default)]
    pub lan_cert_expires_unix: Option<u64>,
}

/// T-312: `lan-cert.pem` is re-issued at startup inside its last this many
/// days (the one place; `lan_tls` and the `status` hint both read it).
pub(crate) const LAN_CERT_RENEW_DAYS: u64 = 30;

impl LanStatusView {
    /// T-312: one line on the encrypted LAN listeners for `status` and
    /// `selftest` (`None` without them). `now_unix` dates the expiry; inside
    /// the last 30 days it says a restart renews the certificate.
    #[must_use]
    pub fn encrypted_summary(&self, now_unix: u64) -> Option<String> {
        if self.doh_port.is_none() && self.dot_port.is_none() {
            return None;
        }
        let port = |port: Option<u16>| port.map_or_else(|| "off".to_owned(), |p| p.to_string());
        let sha = self
            .lan_cert_sha256
            .as_ref()
            .map(|sha| format!("; lan-cert.pem SHA-256 {sha}"))
            .unwrap_or_default();
        let expiry = self
            .lan_cert_expires_unix
            .map(|expires| {
                let days = expires.saturating_sub(now_unix) / 86_400;
                let renew = if days < LAN_CERT_RENEW_DAYS {
                    " - restart the service to renew it, then trust the new one"
                } else {
                    ""
                };
                format!(", expires in {days} days{renew}")
            })
            .unwrap_or_default();
        Some(format!(
            "LAN DoH port {}, DoT port {}{sha}{expiry}",
            port(self.doh_port),
            port(self.dot_port)
        ))
    }
}

/// T-305 batch 3b — the plain-DNS listener state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PlainDnsStateView {
    /// Not listening (disabled).
    #[default]
    Off,
    /// Listening on `127.0.0.1:53` (and `[::1]:53` where IPv6 is on).
    Listening,
    /// Enabled, but the port could not be bound; `DoH` is unaffected.
    BindFailed,
}

/// T-305 batch 3b — why the plain-DNS bind failed (closed set, no OS text).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PlainDnsBindFailureView {
    /// Another program holds port 53.
    PortInUse,
    /// The OS refused the bind (Windows WSAEACCES): another program holds
    /// `0.0.0.0:53`, or the port is in an excluded range.
    PermissionDenied,
    /// Any other failure.
    Other,
}

/// `POST /admin/plain-dns`'s body (T-305 batch 3b) — a full replace of the
/// `[plain_dns]` table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlainDnsConfigUpdate {
    /// Whether the plain-DNS listener runs.
    pub enabled: bool,
}

/// The `/admin/ui` protection-hero state, computed **on the server** (T-204,
/// finding 3-B) so the priority ladder — the decisive "is the user protected
/// right now?" logic — is Rust-tested rather than only asserted to textually
/// exist in `main.js` (`admin_ui.rs`'s `MAIN_JS.contains(...)`, the T-59
/// "test passes without proving the property" shape). `main.js` maps this
/// enum to presentation (headline, CSS class, detail copy); the ordering
/// lives in [`compute_hero_state`].
///
/// **Authority boundary:** this is the authority for the `/admin/ui` hero
/// *only*. `dnsqb-tray/status.rs::from_response` keeps its own, deliberately
/// different ranking (Paused above the watchdog states, because a pause makes
/// `watchdog-state.json` go stale by design — DECISIONS.md 2026-09-07 /
/// 2026-09-08); do **not** "unify" the tray onto this field.
///
/// There is no `SERVICE_UNREACHABLE` variant — the server cannot observe its
/// own unreachability (if `/admin/status` answered, the fetch worked);
/// `main.js` synthesises that case client-side when the fetch itself fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HeroStateView {
    /// The watchdog spent its restart budget — the service is stopped,
    /// awaiting manual recovery.
    WatchdogGaveUp,
    /// The watchdog is mid-restart.
    WatchdogRestarting,
    /// T-286 — the user has not agreed (or withdrew agreement) to send domains
    /// to the providers: every query is `SERVFAIL`, nothing is filtered or
    /// resolved. Above `Offline`: online or not, the one fix is the consent
    /// button.
    ConsentRequired,
    /// The machine has no internet — resolution is paused (T-152).
    Offline,
    /// The user paused filtering from the tray (T-193); DNS works, unfiltered.
    Paused,
    /// No voter is enabled — every query goes through the unfiltered baseline
    /// (a legitimate user choice, shown, not treated as failure).
    NoProviders,
    /// T-305 batch 3c — `[plain_dns]` is on but port 53 could not be bound:
    /// programs pointed at 127.0.0.1 get no DNS. The browser (`DoH`) still
    /// works, so below the states where nothing is filtered at all.
    PlainDnsBindFailed,
    /// Filtering is up, but the local `cert.pem` is not trusted, so the
    /// browser may not be sending DNS through this service at all (T-188).
    CertNotTrusted,
    /// T-254 — filtering is up, but every recent quorum-decided query had
    /// at least one filter not answer ([`AdminStats::filters_degraded`], the
    /// same condition the tray turns amber on). Protection may be partial.
    FiltersDegraded,
    /// Filtering is up, but the cert-trust check could not answer (T-188 —
    /// "unknown ≠ untrusted").
    CertUnknown,
    /// Filtering is up and nothing above fired. Also the `#[default]`
    /// (T-205): an absent `hero_state` from a pre-T-204 service reads as
    /// "no alarm" rather than a fabricated warning.
    #[default]
    Protected,
}

/// The `/admin/ui` protection-hero priority ladder (T-204) — the exact order
/// `main.js`'s `computeProtectionState` used before this logic moved to the
/// server, mirroring `pipeline::handle_query`'s own fast-path order
/// (offline → paused → no-voters). T-254 puts [`HeroStateView::FiltersDegraded`]
/// after `CertNotTrusted` (an untrusted cert stops new queries, so the
/// degraded counts could only be stale) and before `CertUnknown` (a real
/// degraded reading beats "couldn't check the cert"). T-286 puts
/// [`HeroStateView::ConsentRequired`] right under the watchdog states: without
/// consent nothing resolves, whatever the network. `cert` is [`None`] until the background
/// [`crate::cert_watch::run_cert_trust_watch`] poll has produced a reading —
/// treated as "surface no cert warning", never a fabricated one (the same
/// "unknown ≠ not-yet-known" contract as the tray's `TrustState`, T-188).
/// What [`compute_hero_state`] decides from — one struct, so a new input
/// does not grow the argument list past `clippy::too_many_arguments`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct HeroInputs<'a> {
    pub(crate) watchdog: Option<WatchdogStatusView>,
    pub(crate) consent: bool,
    pub(crate) network: NetworkStatusView,
    pub(crate) paused: bool,
    pub(crate) has_active_provider: bool,
    /// T-305 batch 3c — `BindFailed`: `[plain_dns]` is on but port 53 is
    /// not bound.
    pub(crate) plain_dns: PlainDnsStateView,
    pub(crate) stats: &'a AdminStats,
    pub(crate) cert: Option<CertTrustView>,
}

#[must_use]
pub(crate) fn compute_hero_state(inputs: &HeroInputs<'_>) -> HeroStateView {
    match inputs.watchdog {
        Some(WatchdogStatusView::GaveUp) => return HeroStateView::WatchdogGaveUp,
        Some(WatchdogStatusView::Restarting) => return HeroStateView::WatchdogRestarting,
        None => {}
    }
    if !inputs.consent {
        return HeroStateView::ConsentRequired;
    }
    if inputs.network == NetworkStatusView::Offline {
        return HeroStateView::Offline;
    }
    if inputs.paused {
        return HeroStateView::Paused;
    }
    if !inputs.has_active_provider {
        return HeroStateView::NoProviders;
    }
    if inputs.plain_dns == PlainDnsStateView::BindFailed {
        return HeroStateView::PlainDnsBindFailed;
    }
    if inputs.cert == Some(CertTrustView::NotTrusted) {
        return HeroStateView::CertNotTrusted;
    }
    if inputs.stats.filters_degraded() {
        return HeroStateView::FiltersDegraded;
    }
    match inputs.cert {
        Some(CertTrustView::Unknown) => HeroStateView::CertUnknown,
        Some(CertTrustView::NotTrusted | CertTrustView::Trusted) | None => HeroStateView::Protected,
    }
}

/// T-152 DTO form of [`NetworkReachability`] — a genuine projection
/// with its own `From`, per this file's DTO-audit discipline, not a reuse of
/// the internal enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NetworkStatusView {
    /// At least one reachability marker answered. Also the `#[default]`
    /// (T-205): "assume reachable" — the same seed
    /// [`NetworkReachability::default`] uses.
    #[default]
    Online,
    /// Every reachability marker failed — the offline fast path is active.
    Offline,
}

impl From<NetworkReachability> for NetworkStatusView {
    fn from(reachability: NetworkReachability) -> Self {
        match reachability {
            NetworkReachability::Online => Self::Online,
            NetworkReachability::Offline => Self::Offline,
        }
    }
}

/// T-154 DTO form of `baseline_selector`'s active-chain position — a small
/// closed enum for the `/admin/status` diagnostic view rather than leaking
/// the raw URL string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum BaselineEndpointView {
    /// `BASELINE_CHAIN[0]` — the primary baseline resolver. Also the
    /// `#[default]` (T-205): a fresh selector is on the primary.
    #[default]
    Primary,
    /// `BASELINE_CHAIN[1]` — the first alternate.
    Secondary,
    /// `BASELINE_CHAIN[2]` — the second alternate.
    Tertiary,
}

impl BaselineEndpointView {
    /// Maps a `baseline_selector::BaselineSelector::active_index` (already
    /// clamped to the chain length) to its view. An out-of-range index —
    /// impossible from `active_index` — is reported as `Tertiary` (the last
    /// entry) rather than panicking.
    #[must_use]
    pub fn from_active_index(index: usize) -> Self {
        match index {
            0 => Self::Primary,
            1 => Self::Secondary,
            _ => Self::Tertiary,
        }
    }
}

/// The UI-relevant projection of the watchdog automaton
/// (`diagrams/watchdog-state.md`, SPEC.md §7.1 #7). Only the two states a user
/// acts on; `Healthy` / `ChannelDegraded` / `SuspectDead` / `VerifyingPid` are
/// sub-second-to-second internal steps the indicator doesn't show, and a
/// stale/absent state file both map to `None` on
/// [`AdminStatusResponse::watchdog`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WatchdogStatusView {
    /// The service is being restarted (`Restarting` / `BackoffWait`).
    Restarting,
    /// The restart budget for the window is spent — the service is stopped,
    /// awaiting manual recovery (`GaveUp`, terminal).
    GaveUp,
}

/// `GET /health`'s body (T-86, watchdog channel 3 — SPEC.md §7.1 #4/#10).
/// The signal of health is the HTTP 200 itself: producing it means the local
/// pipeline prefix (override + cache lookup) ran to completion with no writer
/// holding a lock and no upstream call. These fields are informational
/// context, not a gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthResponse {
    /// How many voters are currently enabled — `0` is a legal pass-through
    /// state (SPEC.md §3), not an error.
    pub active_providers: usize,
    /// Whether a `GeoIP` database is currently loaded.
    pub geoip: HealthGeoip,
}

/// Whether [`HealthResponse`] found a loaded `GeoIP` database.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum HealthGeoip {
    /// A database is loaded.
    Loaded,
    /// No database is loaded (first run, or the file was missing/corrupt).
    Absent,
}

/// Counts derived from [`crate::QueryLog::snapshot`] — no new storage, same
/// principle SPEC.md §8 already names for the later T-139/T-140 UI stats.
/// **Not** a calendar-day count — the log is a bounded ring buffer
/// (1000-entries-or-24h, SPEC.md §6), so `total`/`blocked` describe "the
/// current log window," not "today." The `dnsqb-ui` frontend labels it that
/// way rather than "сьогодні" (same honesty correction T-66 already made
/// relabeling cache buckets "miss/hit" instead of "cold/warm"). **Two
/// different windows in one struct** — `degraded_window`/`degraded_events`
/// (T-56) deliberately use a *smaller, fixed* recent window
/// ([`DEGRADED_LOOKBACK`]), not the same one `total`/`blocked` share; see
/// [`degraded_counts`] for why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminStats {
    /// Every logged query in the current window, any decision.
    pub total: u64,
    /// The subset of `total` with [`Decision::Blocked`] — [`Decision::
    /// Failed`] (SERVFAIL) is a separate outcome, not counted as blocked
    /// filtering (T-147).
    pub blocked: u64,
    /// How many of the most recent [`DEGRADED_LOOKBACK`] *quorum-decided*
    /// entries were actually available — see [`degraded_counts`] for why
    /// this is a different, smaller window than `total`/`blocked` above.
    /// `0` means no quorum-decided entries have been logged yet in that
    /// window — not "healthy," just "no signal" (T-56).
    pub degraded_window: u64,
    /// Of `degraded_window`, how many entries had at least one voter
    /// [`VoterVerdict::Timeout`]/[`VoterVerdict::Error`] (T-56). Reflects
    /// *recent recorded voter failures*, not necessarily current upstream
    /// health — it can stay nonzero for a short while after a real recovery
    /// (the window just hasn't rolled the old failures out yet), and it can
    /// be nonzero even while [`Self::in_flight`] is 0 or every provider is
    /// currently disabled (past failures logged before they were turned
    /// off).
    pub degraded_events: u64,
    /// How many requests are being resolved *right now* (T-149) — a live
    /// counter (`dispatch::AppState`'s `in_flight` field), not derived from
    /// [`crate::QueryLog`] like `total`/`blocked` above: a `LogEntry` is only
    /// written after a query finishes, so the log alone can never answer
    /// "how many are in flight." `compute_stats` itself can't fill this in
    /// (it only ever sees the log) — `dispatch.rs`'s `live_stats` overwrites
    /// it with the live counter via struct-update syntax.
    pub in_flight: u64,
    /// Cumulative count of inbound connections rejected at the concurrency
    /// ceiling since startup (T-169, `admission::ConnectionGate`) — never
    /// resets. Like `in_flight` it is a live counter, not a log-derived one:
    /// a rejected connection is closed before TLS and never produces a
    /// `LogEntry`, so `compute_stats` sets it to `0` and `dispatch.rs`'s
    /// `live_stats` fills the real value. `0` here after uptime means the
    /// backstop has never fired (the healthy case), not "no signal".
    pub rejected_connections: u64,
    /// Connections **currently** admitted by `admission::ConnectionGate` —
    /// permits handed out and not yet dropped (T-169), i.e. how close the
    /// service is to its `[limits].max_concurrent_connections` ceiling right
    /// now. The live counterpart of `rejected_connections`; same live-not-
    /// log-derived treatment (`compute_stats` sets `0`, `live_stats` fills
    /// it from `ConnectionGate::active`).
    pub active_connections: u64,
    /// ARCH-04 (хвиля 3) — Unix-epoch milliseconds of the newest entry in
    /// the current log window, `None` when the window is empty (no query
    /// yet, the log was cleared, or every entry aged out). Only `DoH` queries
    /// write log entries — `/health` and the reachability probe don't — so
    /// this is "when a browser last asked". An absolute time, not an age, so
    /// an idle status stays byte-identical and the 1 s SSE sampler sends
    /// nothing; `main.js` turns it into "N хв тому". `#[serde(default)]`
    /// (T-205).
    #[serde(default)]
    pub last_query_unix_ms: Option<u64>,
    /// T-305 batch 3c — `total` counting only `DoH` queries (the browser);
    /// with the plain-DNS listener on, `total` also counts every program.
    /// `#[serde(default)]`: 0 from an older service — read `total` there.
    #[serde(default)]
    pub doh_total: u64,
    /// T-305 batch 3c — `last_query_unix_ms` for `DoH` queries only.
    #[serde(default)]
    pub last_doh_query_unix_ms: Option<u64>,
}

impl AdminStats {
    /// T-254 — every recent quorum-decided entry had a voter fail, over a
    /// non-empty window. The `/admin/ui` hero's amber condition; the tray's
    /// own `degraded_events == degraded_window` rule is the same reading but
    /// stays the tray's authority (`status.rs`).
    #[must_use]
    pub fn filters_degraded(&self) -> bool {
        self.degraded_window > 0 && self.degraded_events == self.degraded_window
    }
}

/// `POST /admin/config`'s body — always a full replace of every field, never
/// a partial patch. Keeps parsing trivial and matches how the UI actually
/// uses it: the dashboard always has every control's current value on hand
/// and sends them together, so there's no scenario needing
/// `Option<Option<T>>`-style patch semantics for this slice's controls.
/// Since T-72/T-73 the provider list is edited through `/admin/providers/*`,
/// not here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminConfigUpdate {
    /// The desired timeout mode.
    pub timeout_mode: TimeoutMode,
    /// T-155 — see
    /// [`crate::ResolverConfig::serve_baseline_when_filters_unreachable`].
    pub serve_baseline_when_filters_unreachable: bool,
}

/// One enabled voter in [`AdminStatusResponse::active_providers`] (T-72/T-73).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderStatusView {
    /// The voter's lowercase `id`.
    pub id: String,
    /// Its human-readable name.
    pub display_name: String,
    /// Which `/admin/ui` group it belongs to.
    pub category: Category,
}

impl ProviderStatusView {
    /// Projects the **enabled** entries of a configured voter list.
    #[must_use]
    pub fn active_from(entries: &[ProviderEntry]) -> Vec<Self> {
        entries
            .iter()
            .filter(|entry| entry.enabled)
            .map(|entry| Self {
                id: entry.spec.id.clone(),
                display_name: entry.spec.display_name.clone(),
                category: entry.spec.category,
            })
            .collect()
    }
}

/// One configured voter as shown by `GET /admin/providers` (T-72/T-73) — the
/// full editable view (unlike [`ProviderStatusView`], includes disabled and
/// custom entries and the `is_builtin`/`block_signature` a UI needs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderView {
    /// Lowercase wire id.
    pub id: String,
    /// Human-readable name.
    pub display_name: String,
    /// The `DoH` endpoint.
    pub doh_url: String,
    /// `/admin/ui` group.
    pub category: Category,
    /// How the quorum reads this provider's block responses.
    pub block_signature: crate::upstream::BlockSignature,
    /// Whether it's queried this round.
    pub enabled: bool,
    /// `true` for a built-in §3.4 preset, `false` for a user-added custom
    /// entry (the UI offers "remove" only for the latter).
    pub is_builtin: bool,
}

/// The body of `GET /admin/providers`, echoed by the mutating routes after a
/// change (T-72/T-73).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvidersResponse {
    /// The configured voter list, in order.
    pub active: Vec<ProviderView>,
    /// Every built-in §3.4 preset (for the "add a preset" UI), whether or not
    /// it's already in `active`.
    pub available_presets: Vec<ProviderView>,
    /// How many third parties see each uncached query with the current list:
    /// enabled voters + 1 (the baseline resolver). Surfaced so the fan-out
    /// privacy tradeoff stays visible (CLAUDE.md / SPEC.md — "not buried").
    pub third_party_count: usize,
    /// `false` when no voter is enabled — every query then falls through to the
    /// unfiltered baseline resolver (SPEC.md §3 / §8.1: a legitimate,
    /// user-chosen state, not a failure — but the UI must show it, not bury
    /// it). `add`/`remove`/`set-enabled` can all reach it in one request.
    pub filtering_active: bool,
    /// T-204 (finding 3-B) — each filtering category's aggregate toggle state
    /// (`Off`/`Partial`/`On`), computed server-side by [`category_filter_views`]
    /// so `main.js`'s basic-view toggles render it rather than re-derive the
    /// fold. In [`CATEGORY_ORDER`]. `#[serde(default)]` (T-205): additive,
    /// safe zero is an empty list.
    #[serde(default)]
    pub category_states: Vec<CategoryFilterView>,
    /// T-204 (finding 3-B) — the categories the basic-view **master switch** is
    /// allowed to flip: those with ≥1 configured voter, enabled or not
    /// ([`master_switch_targets`]). The switch iterates exactly this set, so
    /// turning it on can never opt a user into adult filtering with a preset
    /// they never chose (T-170 / DECISIONS.md 2026-09-06). `#[serde(default)]`
    /// (T-205): additive, safe zero is an empty list.
    #[serde(default)]
    pub master_switch_targets: Vec<Category>,
    /// Whether the change that produced this response was written to disk —
    /// same convention as [`OverrideListsResponse::persisted`]. Always `true`
    /// for a plain `GET`.
    pub persisted: bool,
}

/// One filtering category's aggregate toggle state for the `/admin/ui` basic
/// view (T-204) — the three-way fold `main.js`'s `categoryState()` did
/// client-side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CategoryToggleState {
    /// No configured voter in this category, or every configured voter is
    /// disabled.
    Off,
    /// Some but not all configured voters are enabled.
    Partial,
    /// Every configured voter is enabled.
    On,
}

/// One row of [`ProvidersResponse::category_states`] (T-204).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CategoryFilterView {
    /// The category.
    pub category: Category,
    /// Its aggregate toggle state, from the live voter list.
    pub state: CategoryToggleState,
}

/// The category display / fold order for the `/admin/ui` basic view — matches
/// `main.js`'s former `PROVIDER_CATEGORY_ORDER` and the [`Category`] enum's
/// own declaration order.
const CATEGORY_ORDER: [Category; 3] = [
    Category::Security,
    Category::AdsTrackers,
    Category::AdultContent,
];

/// Per-category aggregate toggle state (T-204) — the fold `main.js` did
/// client-side in `categoryState()`. In [`CATEGORY_ORDER`].
#[must_use]
pub(crate) fn category_filter_views(entries: &[ProviderEntry]) -> Vec<CategoryFilterView> {
    CATEGORY_ORDER
        .iter()
        .map(|&category| {
            let total = entries
                .iter()
                .filter(|entry| entry.spec.category == category)
                .count();
            let enabled = entries
                .iter()
                .filter(|entry| entry.spec.category == category && entry.enabled)
                .count();
            let state = if total == 0 || enabled == 0 {
                CategoryToggleState::Off
            } else if enabled == total {
                CategoryToggleState::On
            } else {
                CategoryToggleState::Partial
            };
            CategoryFilterView { category, state }
        })
        .collect()
}

/// The categories a bulk "master switch" flip is allowed to touch (T-204) —
/// those with **≥1 configured voter**, enabled or not. The `/admin/ui` master
/// switch iterates exactly this set, so turning it on can never opt a user
/// into adult filtering with a preset they never added (T-170 / DECISIONS.md
/// 2026-09-06 — the empty-`ADULT_CONTENT` auto-add is reserved for the
/// explicit adult toggle). In [`CATEGORY_ORDER`].
#[must_use]
pub(crate) fn master_switch_targets(entries: &[ProviderEntry]) -> Vec<Category> {
    CATEGORY_ORDER
        .iter()
        .copied()
        .filter(|&category| entries.iter().any(|entry| entry.spec.category == category))
        .collect()
}

impl ProviderView {
    /// Full view of one configured entry.
    #[must_use]
    pub fn of(entry: &ProviderEntry) -> Self {
        Self {
            id: entry.spec.id.clone(),
            display_name: entry.spec.display_name.clone(),
            doh_url: entry.spec.doh_url.clone(),
            category: entry.spec.category,
            block_signature: entry.spec.block_signature,
            enabled: entry.enabled,
            is_builtin: crate::upstream::builtin_preset(&entry.spec.id).is_some(),
        }
    }
}

/// `POST /admin/providers/add`'s body (T-72/T-73). For a built-in preset,
/// send just `{ "id": "cloudflare-family" }`; for a custom endpoint, also
/// `url` + `display_name` + `category` (+ optional `block_signature`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderAddRequest {
    /// Lowercase wire id — must be unique in the current list.
    pub id: String,
    /// Required for a non-preset id; must be `https` and not a
    /// loopback/private/link-local literal host.
    #[serde(default)]
    pub url: Option<String>,
    /// Required for a non-preset id.
    #[serde(default)]
    pub display_name: Option<String>,
    /// Required for a non-preset id.
    #[serde(default)]
    pub category: Option<Category>,
    /// Optional for a custom entry — defaults to
    /// `BlockSignature::NullIpOrNxdomain`.
    #[serde(default)]
    pub block_signature: Option<crate::upstream::BlockSignature>,
}

/// `POST /admin/providers/remove`'s body (T-72/T-73) — a built-in preset
/// can't be removed, only disabled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderRemoveRequest {
    /// The custom entry's id.
    pub id: String,
}

/// `POST /admin/providers/set-enabled`'s body (T-72/T-73).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderSetEnabledRequest {
    /// The entry's id.
    pub id: String,
    /// Desired state.
    pub enabled: bool,
}

/// `POST /admin/providers/set-category-enabled`'s body (T-176) — flips every
/// configured voter in one [`Category`] at once, atomically (one
/// `resolver_config.toml` write). Switching on an empty `ADULT_CONTENT` adds
/// the adult default preset in the same transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetCategoryEnabledRequest {
    /// Which `/admin/ui` group to toggle.
    pub category: Category,
    /// Desired state for every voter in that category.
    pub enabled: bool,
}

/// `POST /admin/rating-filter`'s body (T-127) — a full replace of the
/// `[rating_filter]` table, never a partial patch (same convention as
/// [`AdminConfigUpdate`]). `lists` is validated and normalized server-side by
/// [`crate::config::validate_rating_filter_lists`]; a malformed entry is a
/// `400`. Enabling with an empty `lists` is allowed (Fork B — inert, not an
/// error), so the UI can persist the toggle and the list selection
/// independently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RatingFilterConfigUpdate {
    /// Desired position of the «bubble» toggle.
    pub enabled: bool,
    /// The availability-zone list codes to load (two-letter country codes or
    /// `"global"`), in preference order.
    pub lists: Vec<String>,
}

/// `POST /admin/blocklist-bundles`'s body (T-218 Фаза 7, Батч 7.4 частина 2)
/// — a full replace of the `[blocklist_bundles]` table, same
/// full-replace-not-patch convention as [`RatingFilterConfigUpdate`].
/// `sources` carries [`crate::config::BlocklistBundlesConfig::sources`]'s
/// exact `Option<Vec<String>>` shape through unchanged: `null`/absent means
/// "track every currently published source", never resolved to a concrete
/// id list here (see [`BlocklistBundlesStatusView::sources`]'s own doc for
/// why that distinction must survive a round trip). A `Some` list is
/// validated server-side by [`crate::config::validate_blocklist_bundle_sources`];
/// an unknown id is a `400`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistBundlesConfigUpdate {
    /// Desired position of the blocklist-bundle toggle.
    pub enabled: bool,
    /// `None` = track every currently published source; `Some(ids)` = an
    /// explicit, validated subset.
    pub sources: Option<Vec<String>>,
}

/// `POST /admin/cctld-block`'s body (Фаза 5, T-118) — a full replace of the
/// `[cctld_block]` table, same full-replace-not-patch convention as
/// [`RatingFilterConfigUpdate`]/[`BlocklistBundlesConfigUpdate`]. No
/// `enabled` field — `config::CctldBlockConfig`'s own doc explains why an
/// empty `blocked_codes` already means "inert". Validated server-side by
/// [`crate::config::validate_cctld_codes`]; a malformed code is a `400`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CctldBlockConfigUpdate {
    /// The ccTLD codes to block, in caller-supplied order (deduplicated
    /// server-side, first-seen order preserved).
    pub blocked_codes: Vec<String>,
}

/// T-286 — [`AdminStatusResponse::consent_storage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConsentStorageView {
    /// `resolver_config.toml` holds the live consent.
    #[default]
    Saved,
    /// Consent is withdrawn live, but the file still says `given`.
    WithdrawalUnsaved,
}

/// `POST /admin/consent`'s body (T-286): grant (`true`) or withdraw
/// (`false`) consent to send looked-up domains to the providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsentUpdate {
    /// The new consent state.
    pub granted: bool,
}

/// One override-list entry as shown to a client (T-47) — a projection of
/// [`crate::overrides::OverrideEntry`], not a reuse of it directly: once an
/// entry is already split into `OverrideListsResponse::allowlist`/
/// `blocklist`, the internal type's `list` tag is redundant, so this is a
/// genuine shape change (same class of DTO as [`AdminStats`] above), not a
/// duplicate the T-53 open question (whether admin DTOs should ever reuse
/// internal types directly) is about — that question is left exactly as
/// open as it already was.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideDomainView {
    /// Normalized domain (never carries a `*.` prefix — see `is_wildcard`).
    pub domain: String,
    /// Whether this entry also matches subdomains (suffix match).
    pub is_wildcard: bool,
}

/// The body of `GET /admin/overrides`, and echoed back by `POST
/// /admin/overrides/add`/`POST /admin/overrides/remove` after applying a
/// change (T-47) — same "always return the fresh live state" shape as
/// [`AdminStatusResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideListsResponse {
    /// Every current allowlist entry.
    pub allowlist: Vec<OverrideDomainView>,
    /// Every current blocklist entry.
    pub blocklist: Vec<OverrideDomainView>,
    /// Domains present as a literal entry in both lists (SPEC.md §5,
    /// UI-SPEC.md §3.3) — allowlist wins at resolution time, but the UI must
    /// show this, not silently apply it.
    pub conflicts: Vec<String>,
    /// Whether the change that produced this response was also written to
    /// `overrides.toml` on disk. Always `true` for a plain `GET`. A `POST
    /// /admin/overrides/add`/`remove` that live-applies but fails to persist
    /// still returns `false` here rather than an error — the in-memory
    /// change already took effect and must not be reported as failed, but
    /// the caller needs to know it won't survive a restart (advisor-caught
    /// before commit: the first draft omitted this field, the same silent-
    /// data-loss shape `AdminStatusResponse::persisted` already exists to
    /// prevent for `resolver_config.toml`).
    pub persisted: bool,
}

/// `POST /admin/overrides/add`'s body (T-47). `pattern` may carry a leading
/// `*.` (the same wildcard convention `overrides.toml`'s own file format
/// uses) — parsed and normalized server-side by
/// [`crate::overrides::OverrideLists::with_entry_added`], not here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideAddRequest {
    /// A raw domain pattern, e.g. `"example.com"` or `"*.example.com"`.
    pub pattern: String,
    /// Which list to add it to.
    pub list: ListKind,
}

/// `POST /admin/overrides/remove`'s body (T-47) — identifies the entry by
/// the full `(domain, is_wildcard, list)` tuple, not just `domain`, since a
/// domain can legitimately have both an exact and a wildcard entry in the
/// same list at once.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideRemoveRequest {
    /// The normalized domain (as shown in [`OverrideDomainView::domain`]).
    pub domain: String,
    /// Whether the entry to remove is the wildcard one.
    pub is_wildcard: bool,
    /// Which list to remove it from.
    pub list: ListKind,
}

/// The body of `GET /admin/cache-config`, and echoed back by
/// `POST /admin/cache-config/apply` after applying a change (T-153) — same
/// "always return the fresh live state" shape as [`AdminStatusResponse`]/
/// [`OverrideListsResponse`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheConfigView {
    /// Lower clamp bound for upstream-derived TTLs, in seconds.
    pub clamp_min_secs: u64,
    /// Upper clamp bound for upstream-derived TTLs, in seconds.
    pub clamp_max_secs: u64,
    /// Cache lifetime for a `Block` verdict, in seconds.
    pub block_verdict_ttl_secs: u64,
    /// RFC 8767 §5 stale-timer grace window, in seconds.
    pub stale_grace_secs: u64,
    /// Maximum number of entries the cache will hold.
    pub max_capacity: u64,
    /// Whether the values above were also written to `resolver_config.toml`
    /// on this call — same convention as [`AdminStatusResponse::persisted`]/
    /// [`OverrideListsResponse::persisted`].
    pub persisted: bool,
}

impl CacheConfigView {
    /// Builds a view from a live [`CacheConfig`] plus the caller's
    /// `persisted` verdict (the caller's to state — always `true` for a
    /// plain `GET`, same convention `admin_status`/`overrides_view` in
    /// `dispatch.rs` already use).
    #[must_use]
    pub(crate) fn from_config(config: &CacheConfig, persisted: bool) -> Self {
        let secs = config.to_secs();
        Self {
            clamp_min_secs: secs.clamp_min_secs,
            clamp_max_secs: secs.clamp_max_secs,
            block_verdict_ttl_secs: secs.block_verdict_ttl_secs,
            stale_grace_secs: secs.stale_grace_secs,
            max_capacity: secs.max_capacity,
            persisted,
        }
    }
}

/// `POST /admin/cache-config/apply`'s body (T-153) — same 5 fields as
/// [`CacheConfigView`] minus `persisted` (nothing to echo before the change
/// is applied).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheConfigUpdate {
    /// See [`CacheConfigView::clamp_min_secs`].
    pub clamp_min_secs: u64,
    /// See [`CacheConfigView::clamp_max_secs`].
    pub clamp_max_secs: u64,
    /// See [`CacheConfigView::block_verdict_ttl_secs`].
    pub block_verdict_ttl_secs: u64,
    /// See [`CacheConfigView::stale_grace_secs`].
    pub stale_grace_secs: u64,
    /// See [`CacheConfigView::max_capacity`].
    pub max_capacity: u64,
}

impl CacheConfigUpdate {
    /// Validates and converts this update into a live [`CacheConfig`] — the
    /// same [`CacheConfig::from_secs`] boundary `config.rs`'s file loader
    /// goes through, so an admin POST and a hand-edited TOML file are
    /// rejected by exactly the same rule (T-153).
    ///
    /// # Errors
    ///
    /// Returns [`CacheConfigError::ClampMinExceedsMax`] if
    /// `clamp_min_secs > clamp_max_secs`.
    pub(crate) fn into_config(self) -> Result<CacheConfig, CacheConfigError> {
        CacheConfig::from_secs(
            self.clamp_min_secs,
            self.clamp_max_secs,
            self.block_verdict_ttl_secs,
            self.stale_grace_secs,
            self.max_capacity,
        )
    }
}

/// The body of `GET /admin/geoip`, and echoed back by `POST
/// /admin/geoip/add`/`POST /admin/geoip/remove` after applying a change
/// (T-77, SPEC.md §3.5, UI-SPEC.md §3.5) — same "always return the fresh
/// live state" shape as [`OverrideListsResponse`]/[`CacheConfigView`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoipCountriesResponse {
    /// Every currently blocked ISO 3166-1 alpha-2 country code, uppercase
    /// (see [`crate::config::validate_country_code`]). Empty by default —
    /// SPEC.md §3.5's own stated opt-in default, never a shipped policy.
    pub blocked_countries: Vec<String>,
    /// Whether the change that produced this response was also written to
    /// `resolver_config.toml` on disk — same convention as
    /// [`OverrideListsResponse::persisted`]/[`CacheConfigView::persisted`].
    /// Always `true` for a plain `GET`.
    pub persisted: bool,
    /// Whether a `GeoIP` database is currently loaded at all (T-78) —
    /// `false` before the first successful download/refresh
    /// (`geoip_updater`/`main.rs`'s startup load), independent of
    /// `blocked_countries`: a non-empty list with `database_loaded: false`
    /// means `GeoIP` filtering is **not** happening despite the configured
    /// list (`geoip::blocking_country` short-circuits to `None` with no
    /// reader loaded, SPEC.md §3.5) - a state the UI must show honestly,
    /// not collapse into "date unknown" alongside
    /// `database_built_at_ms: None` (advisor-caught while planning this
    /// task: those are two different reasons a date could be absent, one of
    /// them meaning filtering is off).
    pub database_loaded: bool,
    /// When the loaded database was **built** by its publisher (`GeoipReader::
    /// build_time`'s embedded `build_epoch`, not a refresh-poll timestamp -
    /// see the T-75 gotcha in `CLAUDE.md` on why `SystemTime::now()` would
    /// be a wrong, always-"today" value here), milliseconds since the Unix
    /// epoch. `None` when `database_loaded` is `false`, or when a loaded
    /// database's own metadata doesn't carry a build time.
    pub database_built_at_ms: Option<u64>,
    /// Which publisher's database is **actually loaded** right now (T-162) —
    /// classified from the loaded reader's own `database_type` metadata, not
    /// from the configured [`crate::GeoipSource`]: those diverge exactly when
    /// it matters (`MaxMind` credentials configured but rejected → the live
    /// file is still DB-IP Lite). `None` when `database_loaded` is `false`.
    pub database_source: Option<DatabaseSource>,
}

/// Which publisher built the `GeoIP` database currently loaded (T-162,
/// SPEC.md §3.5). A **closed** enum, not the raw `database_type` string from
/// a downloaded third-party `.mmdb` — same "a response type must never
/// round-trip untrusted input verbatim" decision [`QTypeView`]'s own doc
/// comment records for wire record types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DatabaseSource {
    /// DB-IP Lite Country (SPEC.md §3.5's original registration-free
    /// default; kept, not removed, at T-226(б)).
    DbIpLite,
    /// `sapics/ip-location-db`'s `user-country` (T-226(б), SPEC.md §3.5's
    /// fresh-install default since 2026-09-12) — PDDL/public-domain, no
    /// registration.
    UserCountry,
    /// `MaxMind` `GeoLite2` Country (T-80's opt-in advanced mode).
    GeoLite2,
    /// A loaded database whose `database_type` matches neither known
    /// publisher — surfaced honestly rather than guessed either way.
    Other,
}

impl DatabaseSource {
    /// Classifies a raw `maxminddb` `database_type` string. DB-IP Lite
    /// publishes `DBIP-Country-Lite`, `MaxMind` `GeoLite2-Country`,
    /// `sapics/ip-location-db`'s `user-country` publishes `country ipvAll`
    /// (verified directly against the real downloaded file, T-226(б) — not
    /// guessed) and, since late 2026, `Country (compat=GeoLite2-Country)` —
    /// a `GeoLite2`-*compatible* layout that names `GeoLite2` without being
    /// `MaxMind`'s, so `GeoLite2` is matched only as a prefix (`MaxMind`'s own
    /// types are exactly `GeoLite2-Country` / `GeoLite2-City`); anything else
    /// is [`DatabaseSource::Other`].
    #[must_use]
    pub fn classify(database_type: &str) -> Self {
        let lowered = database_type.to_ascii_lowercase();
        if lowered.contains("dbip") {
            Self::DbIpLite
        } else if lowered.contains("ipvall") || lowered.contains("compat=") {
            Self::UserCountry
        } else if lowered.starts_with("geolite2") {
            Self::GeoLite2
        } else {
            Self::Other
        }
    }
}

/// `GET /admin/geoip/maxmind`'s body, and echoed by `POST /admin/geoip/maxmind`
/// / `POST /admin/geoip/maxmind/clear` after applying a change (T-162) — the
/// operator-facing view of the opt-in `MaxMind` `GeoLite2` credentials
/// (`geoip_maxmind.toml`). **Carries no `license_key` field** — the secret is
/// write-only, unrepresentable in a response rather than merely omitted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaxmindCredentialsView {
    /// Whether a complete `geoip_maxmind.toml` is present on disk.
    pub configured: bool,
    /// The stored `MaxMind` account id (the Basic-auth username — not itself
    /// a secret). `None` when `configured` is `false`.
    pub account_id: Option<String>,
    /// Result of the save-time credential probe against `MaxMind` (T-162) —
    /// [`MaxmindCredentialCheck::Skipped`] for a plain `GET` and for
    /// `/clear`.
    pub check: MaxmindCredentialCheck,
    /// Whether the stored credentials are still being accepted at the
    /// scheduled background refresh (T-163) — the signal `check` can't give,
    /// since a key can be revoked *after* it was accepted. `AUTH_REJECTED`
    /// drives the warning line on the `/admin/ui` card.
    pub refresh_health: MaxmindRefreshHealth,
    /// Whether the change that produced this response was written to disk —
    /// same `persisted` convention as [`GeoipCountriesResponse::persisted`] /
    /// [`OverrideListsResponse::persisted`]. Always `true` for a plain `GET`.
    pub persisted: bool,
}

/// Wire form of [`crate::geoip_updater::MaxmindHealth`] on
/// [`MaxmindCredentialsView`] (T-163) — a closed enum, `SCREAMING_SNAKE_CASE`
/// on the wire like [`MaxmindCredentialCheck`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MaxmindRefreshHealth {
    /// The source is DB-IP Lite — no `MaxMind` credentials in play.
    NotApplicable,
    /// `MaxMind` is the source but no background refresh has completed yet.
    Pending,
    /// The most recent background refresh authenticated successfully.
    Accepted,
    /// The most recent background refresh got `401`/`403` — the stored key is
    /// being rejected; the operator must re-enter it.
    AuthRejected,
}

impl From<crate::geoip_updater::MaxmindHealth> for MaxmindRefreshHealth {
    fn from(health: crate::geoip_updater::MaxmindHealth) -> Self {
        use crate::geoip_updater::MaxmindHealth;
        match health {
            MaxmindHealth::NotApplicable => Self::NotApplicable,
            MaxmindHealth::Pending => Self::Pending,
            MaxmindHealth::Accepted => Self::Accepted,
            MaxmindHealth::AuthRejected => Self::AuthRejected,
        }
    }
}

/// Outcome of the one authenticated probe `POST /admin/geoip/maxmind` runs
/// against `MaxMind` right after storing the credentials (T-162) — the acute
/// user-safety signal (Три Б) at the moment of entry. Credentials that break
/// *after* being accepted are caught by [`MaxmindRefreshHealth`] (T-163).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MaxmindCredentialCheck {
    /// No probe was made (a plain `GET`, or `/clear`).
    Skipped,
    /// `MaxMind` answered a success status to an authenticated request.
    Verified,
    /// `MaxMind` answered `401`/`403` — the account id or license key is
    /// wrong, expired, or lacks `GeoLite2` access.
    Rejected,
    /// The probe could not be completed (network error or timeout) — the
    /// file was still saved; the credentials may or may not be valid.
    Unverified,
}

/// `POST /admin/geoip/maxmind`'s request body (T-162). Both fields are
/// mandatory and validated server-side (non-blank); a blank field is `400`,
/// the same shape [`GeoipCountryRequest`] uses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaxmindCredentialsRequest {
    /// The `MaxMind` account id (Basic-auth username).
    pub account_id: String,
    /// The `MaxMind` license key (Basic-auth password). Never echoed back in
    /// any response — see [`MaxmindCredentialsView`].
    pub license_key: String,
}

/// `POST /admin/geoip/add`/`POST /admin/geoip/remove`'s shared body (T-77) —
/// one field is enough, unlike [`OverrideAddRequest`]/[`OverrideRemoveRequest`]'s
/// two different shapes: a country code carries no wildcard/list-kind
/// dimension to disambiguate. Validated server-side by
/// [`crate::config::validate_country_code`] on both routes, not just add —
/// an unnormalized (lowercase, or malformed) `country` on remove must be
/// rejected the same way add rejects one, not silently no-op against the
/// already-uppercase stored list (the exact "correct only by an invariant
/// enforced elsewhere" trap `geoip::blocking_country`'s own
/// `eq_ignore_ascii_case` comparison already exists to guard against one
/// layer down, advisor-caught during this task's own planning).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeoipCountryRequest {
    /// A raw ISO 3166-1 alpha-2 country code, any case (e.g. `"se"` or
    /// `"SE"`) — normalized and validated server-side, not here.
    pub country: String,
}

/// SPEC.md §6 `qtype` column, DTO form (`diagrams/ui-dto-model.md`'s `QType`
/// enum, T-54) — four coarse buckets, not [`RecordType`]'s full range: an
/// unrecognized/unusual wire record type must never round-trip an arbitrary
/// numeric value into this response (advisor-caught during planning — the
/// same "an error/response type echoes untrusted input" shape this crate's
/// own gotchas already record for `toml::de::Error`/`reqwest::Error`,
/// applied here to a record-type number instead of a domain).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum QTypeView {
    A,
    Aaaa,
    HttpsSvcb,
    Other,
}

impl From<RecordType> for QTypeView {
    fn from(qtype: RecordType) -> Self {
        match qtype {
            RecordType::A => Self::A,
            RecordType::AAAA => Self::Aaaa,
            RecordType::HTTPS => Self::HttpsSvcb,
            _ => Self::Other,
        }
    }
}

/// SPEC.md §6 `decision` column, DTO form (T-54/T-147) — three values, not
/// the two `diagrams/ui-dto-model.md`'s draft `Decision` enum still lists;
/// `Failed` (SERVFAIL — no filtering decision was actually made) was added
/// to the internal [`Decision`] at T-147, after that diagram was drawn. This
/// is the ground-truth ritual catching up the diagram, not a new design
/// choice — see `diagrams/ui-dto-model.md`'s own update at this task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DecisionView {
    Allowed,
    Blocked,
    Failed,
}

impl From<Decision> for DecisionView {
    fn from(decision: Decision) -> Self {
        match decision {
            Decision::Allowed => Self::Allowed,
            Decision::Blocked => Self::Blocked,
            Decision::Failed => Self::Failed,
        }
    }
}

/// SPEC.md §6/§8 `decision_source` column, DTO form (T-54) — all the
/// values `UI-SPEC.md` §1's "carry every field from day one" principle
/// requires. All eight (`Allowlist`/`Blocklist`/`Cache`/`Quorum`/`GeoIp`/
/// `BaselineFallback`, the last two added at T-76 / T-155;
/// `BlocklistBundle` at T-218 Батч 7.4; `RatingFilter` at T-124; `CcTldBlock`
/// at Фаза 5/T-116) are now producible — see [`DecisionSourceView::from`]
/// below, a total match over the internal [`DecisionSource`].
///
/// `CcTldBlock`/`GeoIp` need an explicit `#[serde(rename)]` — automatic
/// `SCREAMING_SNAKE_CASE` conversion would produce `CC_TLD_BLOCK`/`GEO_IP`,
/// not SPEC.md's own `CCTLD_BLOCK`/`GEOIP` (verified by hand-tracing serde's
/// case-boundary algorithm before relying on the blanket `rename_all` for
/// these two, not assumed). `BlocklistBundle` needs none — the blanket
/// `rename_all` already produces `BLOCKLIST_BUNDLE`.
///
/// **No `ADMIN_DTO_SCHEMA_VERSION` bump for `BlocklistBundle`** (verified,
/// not assumed): this type lives only on `LogEntryView.decision_source`
/// (`GET /admin/log`), and `AdminClient` has no method that reads the log —
/// the sole consumer is the `include_str!`-embedded `/admin/ui` browser JS,
/// always the same build as the service serving it. A new
/// `DecisionSourceView` variant only needs the bump if some `AdminClient`
/// method could deserialize it across a version boundary — check that
/// before adding the next one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DecisionSourceView {
    Allowlist,
    Blocklist,
    BlocklistBundle,
    #[serde(rename = "CCTLD_BLOCK")]
    CcTldBlock,
    Cache,
    RatingFilter,
    Quorum,
    #[serde(rename = "GEOIP")]
    GeoIp,
    BaselineFallback,
}

impl From<DecisionSource> for DecisionSourceView {
    fn from(source: DecisionSource) -> Self {
        match source {
            DecisionSource::Allowlist => Self::Allowlist,
            DecisionSource::Blocklist => Self::Blocklist,
            DecisionSource::BlocklistBundle => Self::BlocklistBundle,
            DecisionSource::CctldBlock => Self::CcTldBlock,
            DecisionSource::Cache => Self::Cache,
            DecisionSource::Quorum => Self::Quorum,
            DecisionSource::RatingFilter => Self::RatingFilter,
            DecisionSource::Geoip => Self::GeoIp,
            DecisionSource::BaselineFallback => Self::BaselineFallback,
        }
    }
}

/// SPEC.md §6 `voters` column, per-voter value, DTO form (T-54) — seven
/// variants, resolving the SPEC.md §6-vs-§8 discrepancy `diagrams/
/// ui-dto-model.md` already documented and the user already confirmed
/// (DECISIONS.md 2026-08-25): `Pending` stays a legitimate variant, reserved
/// for a future *live*-updating log view this crate doesn't have yet — see
/// [`From<&VoterRecord>`](VoterVerdictView#impl-From<%26VoterRecord>-for-VoterVerdictView)
/// below for why it can never come from an already-completed [`VoterRecord`].
/// `#[serde(tag = "status")]` (internally tagged, T-53/T-54's own "mirror to
/// a discriminated union" ask) rather than the flat, payload-free style every
/// other DTO enum in this file uses — chosen specifically because `Allow`/
/// `Error` carry a payload today and the tagged form lets a future variant
/// gain its own payload later without changing the wire shape of the
/// variants that already exist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VoterVerdictView {
    Pending,
    Block,
    Allow { ip_count: u32 },
    Timeout,
    Error { message: String },
    Canceled,
    Disabled,
}

impl From<&VoterRecord> for VoterVerdictView {
    /// Total over every backend [`VoterVerdict`] variant, no wildcard arm —
    /// if a `Pending`-like transit state is ever added to the backend enum,
    /// this match stops compiling instead of silently falling through
    /// (advisor-caught during planning). `Pending` has no arm here at all:
    /// it's structurally unreachable from this conversion, not just
    /// documented as unused — see this type's own doc comment.
    fn from(record: &VoterRecord) -> Self {
        match record.verdict {
            VoterVerdict::Block => Self::Block,
            VoterVerdict::Allow => Self::Allow {
                ip_count: record.allow_ip_count.unwrap_or(0),
            },
            VoterVerdict::Timeout => Self::Timeout,
            VoterVerdict::Error => Self::Error {
                message: record.error_message.unwrap_or("unknown").to_string(),
            },
            VoterVerdict::Canceled => Self::Canceled,
            VoterVerdict::Disabled => Self::Disabled,
        }
    }
}

/// SPEC.md §8 `VoterResult` DTO (T-54).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VoterResultView {
    /// [`crate::quorum::VoterRecord::provider_id`] — the same lowercase
    /// identifier the `GET /admin/log?voter=` facet matches against, so a
    /// client can round-trip a value from here straight back into that
    /// filter.
    pub provider_name: String,
    pub status: VoterVerdictView,
}

impl From<&VoterRecord> for VoterResultView {
    fn from(record: &VoterRecord) -> Self {
        Self {
            provider_name: record.provider_id.clone(),
            status: VoterVerdictView::from(record),
        }
    }
}

/// Milliseconds since the Unix epoch, saturating rather than panicking on a
/// (practically unreachable) pre-epoch `SystemTime`. `pub(crate)` as of
/// T-78, since `dispatch.rs` reuses it to convert `GeoipState::updated_at`
/// for [`GeoipCountriesResponse::database_built_at_ms`], the same
/// conversion [`LogEntryView::timestamp_ms`] below already applies.
pub(crate) fn unix_millis(time: SystemTime) -> u64 {
    time.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| {
            u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
        })
}

/// SPEC.md §6/§8 `LogEntry` DTO — the body of `GET /admin/log`'s `entries`
/// (T-54). Widens the internal, Phase-1-only [`LogEntry`] (five
/// `decision_source` values as of T-76 — `geoip_country` joined the internal
/// type at T-79) into the full seven-value/placeholder-carrying shape
/// `UI-SPEC.md` §1's "carry every field from day one" principle calls for —
/// `crate::query_log`'s own module doc comment names this widening as this
/// task's job, not something to build into the internal type itself (an
/// illegal state for this phase — a `decision_source` this phase can't
/// produce — stays unrepresentable there). The `voter_scope` field was
/// removed at T-179 (SPEC.md §5.1 dropped — the rating filter never narrows
/// the voter set), so `SECURITY_ONLY` is unproducible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntryView {
    /// T-291 — the pager cursor: pass the oldest shown entry's `seq` as
    /// `?before_seq=` to get the next older page. Process-local, so a
    /// service restart invalidates it (the next page is then empty).
    #[serde(default)]
    pub seq: u64,
    pub timestamp_ms: u64,
    pub domain: String,
    pub qtype: QTypeView,
    pub decision: DecisionView,
    pub decision_source: DecisionSourceView,
    pub voters: Vec<VoterResultView>,
    /// The ISO country code that triggered a `GeoIP` block (T-79) — `Some`
    /// only when `decision_source` is `GeoIp`, a direct passthrough of the
    /// internal [`LogEntry`]'s own field of the same name and rule.
    pub geoip_country: Option<String>,
    /// The ISO country code of the first resolved A/AAAA record (T-161) —
    /// direct passthrough of the internal [`LogEntry`]'s own field of the
    /// same name and rule; independent of `geoip_country` above, see that
    /// field's own doc comment.
    pub resolved_ip_country: Option<String>,
    pub latency_ms: u64,
}

impl LogEntryView {
    #[must_use]
    pub(crate) fn from_entry(entry: &LogEntry) -> Self {
        Self {
            seq: 0,
            timestamp_ms: unix_millis(entry.timestamp),
            domain: entry.domain.clone(),
            qtype: QTypeView::from(entry.qtype),
            decision: DecisionView::from(entry.decision),
            decision_source: DecisionSourceView::from(entry.decision_source),
            voters: entry.voters.iter().map(VoterResultView::from).collect(),
            geoip_country: entry.geoip_country.clone(),
            resolved_ip_country: entry.resolved_ip_country.clone(),
            latency_ms: entry.latency_ms,
        }
    }
}

/// The body of `GET /admin/log` (T-54).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogQueryResponse {
    /// Newest-matching-entries-last (chronological order within the kept
    /// window), capped at the request's `limit` (see `dispatch::
    /// parse_log_query`) — never the full, unbounded search result: every
    /// other input/output boundary in this crate is explicitly bounded
    /// (`MAX_MESSAGE_SIZE`, `MAX_ADMIN_BODY_SIZE`, `MAX_OVERRIDES_FILE_SIZE`),
    /// and a response whose size scales with live user traffic is no
    /// exception (advisor-caught during planning).
    pub entries: Vec<LogEntryView>,
    /// Whether more entries matched the filter than `entries` actually
    /// carries — lets the UI show an honest "showing latest N of M" instead
    /// of silently truncating with no indication.
    pub truncated: bool,
}

/// How many of the most recent *quorum-decided* entries [`degraded_counts`]
/// inspects (T-56, Ф1 closure-plan step 5) — a small, fixed recent window,
/// not the whole (up to 1000-entry/24h) `total`/`blocked` window: one
/// timeout from hours ago must not keep the tray tooltip reading "degraded"
/// long after things recovered. A round, easy-to-reason-about number, not
/// derived from an SLA target SPEC.md doesn't state anywhere.
const DEGRADED_LOOKBACK: usize = 20;

/// Counts how many of the most recent [`DEGRADED_LOOKBACK`] *quorum-decided*
/// entries (only [`DecisionSource::Quorum`] and [`DecisionSource::BaselineFallback`]
/// entries carry voters at all — T-147/T-155; an allowlist/blocklist/cache
/// entry's `voters` is always empty and would just dilute the window, so
/// those are filtered out *before* taking the last N, not counted toward N)
/// had at least one voter [`VoterVerdict::Timeout`]/[`VoterVerdict::Error`].
/// A `BaselineFallback` row is *every* voter timing out, so it always
/// counts as a degraded event.
///
/// Returns `(window, events)` — `window` is how many quorum-decided entries
/// were actually available (can be less than [`DEGRADED_LOOKBACK`] on a
/// freshly started service), `events` is the subset of those with at least
/// one failed voter. Deliberately raw counts, not a pre-computed boolean or
/// percentage — the same "backend returns counts, the caller renders the
/// label" split `AdminStats::blocked`/`total` already use (`main.js` bands
/// `blocked`/`total` client-side, T-139), since no SLA-derived threshold for
/// "too many recent failures" is stated anywhere in SPEC.md and inventing
/// one here would freeze an unverified guess into the wire format.
/// `entries` is expected oldest-first (`QueryLog::snapshot`'s own contract).
#[must_use]
fn degraded_counts<'a, I>(entries: I) -> (u64, u64)
where
    I: IntoIterator<Item = &'a LogEntry>,
    I::IntoIter: DoubleEndedIterator,
{
    let mut window: u64 = 0;
    let mut events: u64 = 0;
    for entry in entries
        .into_iter()
        .rev()
        .filter(|entry| {
            matches!(
                entry.decision_source,
                DecisionSource::Quorum | DecisionSource::BaselineFallback
            )
        })
        .take(DEGRADED_LOOKBACK)
    {
        window += 1;
        if entry
            .voters
            .iter()
            .any(|v| matches!(v.verdict, VoterVerdict::Timeout | VoterVerdict::Error))
        {
            events += 1;
        }
    }
    (window, events)
}

/// Reduces `entries` (oldest first) to [`AdminStats`]. `pub(crate)` — only
/// `dispatch.rs`'s `GET /admin/status`/`POST /admin/config` handlers call
/// this. Takes an iterator, not a slice (T-291): the live buffer is walked in
/// place under `QueryLog::inspect`, never cloned for a status read.
#[must_use]
pub(crate) fn compute_stats<'a, I>(entries: I) -> AdminStats
where
    I: IntoIterator<Item = &'a LogEntry>,
    I::IntoIter: DoubleEndedIterator + ExactSizeIterator + Clone,
{
    let entries = entries.into_iter();
    let total = entries.len();
    let blocked = entries
        .clone()
        .filter(|entry| entry.decision == Decision::Blocked)
        .count();
    let (degraded_window, degraded_events) = degraded_counts(entries.clone());
    AdminStats {
        total: u64::try_from(total).unwrap_or(u64::MAX),
        blocked: u64::try_from(blocked).unwrap_or(u64::MAX),
        degraded_window,
        degraded_events,
        // Filled in by `dispatch.rs`'s `live_stats` from the live counters,
        // which this pure, log-only function has no access to.
        in_flight: 0,
        rejected_connections: 0,
        active_connections: 0,
        last_query_unix_ms: entries
            .clone()
            .map(|entry| entry.timestamp)
            .max()
            .map(unix_millis),
        doh_total: u64::try_from(
            entries
                .clone()
                .filter(|entry| entry.transport == Transport::Doh)
                .count(),
        )
        .unwrap_or(u64::MAX),
        last_doh_query_unix_ms: entries
            .filter(|entry| entry.transport == Transport::Doh)
            .map(|entry| entry.timestamp)
            .max()
            .map(unix_millis),
    }
}

/// T-314 — the header a `/admin/selftest` run's own `DoH` queries carry.
pub(crate) const SELFTEST_MARKER_HEADER: &str = "x-dnsqb-selftest";

/// T-305 batch 5b: the local admin socket's own route. Never in
/// `dispatch::ROUTES`, so no TCP listener can reach it.
#[cfg(feature = "server")]
pub(crate) const ADMIN_LOCAL_PASSWORD_PATH: &str = "/admin/local/password";

/// Body of `POST /admin/local/password` (local socket only).
#[cfg(feature = "server")]
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LocalPasswordUpdate {
    /// The new browser password.
    pub password: String,
    /// Leave an existing password alone (`--if-unset`, for scripts).
    #[serde(default)]
    pub if_unset: bool,
}

#[cfg(feature = "server")]
impl std::fmt::Debug for LocalPasswordUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalPasswordUpdate")
            .field("password", &"<redacted>")
            .field("if_unset", &self.if_unset)
            .finish()
    }
}

/// What `POST /admin/local/password` did.
#[cfg(feature = "server")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum LocalPasswordOutcome {
    /// Saved; every browser session ended.
    Saved,
    /// `if_unset` and a password exists: nothing changed.
    AlreadySet,
    /// The password breaks the rule; `problem` says which part.
    Rejected,
}

/// Response of `POST /admin/local/password`.
#[cfg(feature = "server")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LocalPasswordResponse {
    /// What happened.
    pub outcome: LocalPasswordOutcome,
    /// Present only with [`LocalPasswordOutcome::Rejected`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub problem: Option<crate::admin_auth::PasswordProblem>,
}

/// T-305 batch 5b: a one-time browser setup link (local socket only).
#[cfg(feature = "server")]
pub(crate) const ADMIN_LOCAL_SETUP_LINK_PATH: &str = "/admin/local/setup-link";

/// Response of `POST /admin/local/setup-link`.
#[cfg(feature = "server")]
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct LocalSetupLinkResponse {
    /// The link's token, for `#setup=` (never logged).
    pub token: String,
    /// The admin listener's port, for the link.
    pub admin_port: u16,
    /// How long the link works.
    pub expires_in_secs: u64,
    /// SHA-256 of the admin certificate, `AB:CD:..`, to compare with the
    /// browser's warning. Absent if `cert.pem` can't be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cert_sha256: Option<String>,
}

#[cfg(feature = "server")]
impl std::fmt::Debug for LocalSetupLinkResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalSetupLinkResponse")
            .field("token", &"<redacted>")
            .field("admin_port", &self.admin_port)
            .field("expires_in_secs", &self.expires_in_secs)
            .field("cert_sha256", &self.cert_sha256)
            .finish()
    }
}

/// Errors building or using an [`AdminClient`].
#[derive(Debug, thiserror::Error)]
pub enum AdminClientError {
    /// Couldn't read the persisted TLS certificate (`cert.pem`) — most
    /// likely `dnsqb-service` hasn't been run yet, so no certificate has
    /// been generated.
    #[error("failed to read the persisted TLS certificate: {0}")]
    CertRead(#[source] std::io::Error),
    /// Failed to parse the certificate or build the underlying HTTP client.
    #[error("failed to build the admin HTTP client: {0}")]
    ClientBuild(#[source] reqwest::Error),
    /// The request itself failed (connection refused — the service isn't
    /// running — a non-2xx response, or a response that didn't decode as
    /// the expected JSON shape).
    #[error("admin request failed: {0}")]
    Request(#[source] reqwest::Error),
    /// T-307: the install token could not be read from the credential store.
    #[error("cannot read the admin token: {0}")]
    Token(#[source] crate::key_store::KeyStoreError),
}

/// T-325: the part of an [`AdminClientError`] a person can act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdminFailure {
    /// No certificate yet, or nothing listening: the service isn't running.
    NotRunning,
    /// The service answered 401/403: this client's token isn't accepted.
    Refused,
    /// Anything else; the error's own text is the detail.
    Other,
}

impl AdminClientError {
    /// T-325: the one classification the tray turns into a translated reason.
    #[must_use]
    pub fn failure(&self) -> AdminFailure {
        match self {
            Self::CertRead(err) if err.kind() == std::io::ErrorKind::NotFound => {
                AdminFailure::NotRunning
            }
            Self::Request(err) if err.is_connect() => AdminFailure::NotRunning,
            Self::Request(err)
                if err.status().is_some_and(|status| {
                    status == reqwest::StatusCode::UNAUTHORIZED
                        || status == reqwest::StatusCode::FORBIDDEN
                }) =>
            {
                AdminFailure::Refused
            }
            _ => AdminFailure::Other,
        }
    }
}

/// Where a client's `Authorization` comes from (T-307).
#[derive(Debug, Clone)]
enum TokenSource {
    /// The server edition's local channels: the OS decides who connects.
    #[cfg(feature = "server")]
    None,
    /// The desktop: the install token for this app-data folder, read on
    /// every request, so a watcher started before the service first minted
    /// it still gets in.
    Store(std::path::PathBuf),
    #[cfg(test)]
    Fixed(String),
}

/// A small `reqwest`-based client for `dnsqb-service`'s admin channel,
/// pinned to the exact self-signed leaf certificate this service instance
/// persists (see the module doc comment for why that validates). The whole
/// public surface a caller (`dnsqb-tray`, `dnsqb-watcher`) needs —
/// `reqwest` itself never has to appear in that caller's own dependency
/// graph (T-52 plan: avoids two crates having to track matching `reqwest`
/// versions/features just to pass `Client`/`Certificate` values around).
#[derive(Debug, Clone)]
pub struct AdminClient {
    client: reqwest::Client,
    base_url: String,
    token: TokenSource,
}

impl AdminClient {
    /// T-305 batch 5b: a client for the server edition's local admin socket
    /// (Unix). Plain HTTP: the socket file's permissions are the
    /// authentication, so there is nothing for TLS to add.
    ///
    /// # Errors
    ///
    /// [`AdminClientError::ClientBuild`] if the HTTP client can't be built.
    #[cfg(all(unix, feature = "server"))]
    pub fn over_socket(socket: &Path) -> Result<Self, AdminClientError> {
        let client = reqwest::Client::builder()
            .unix_socket(socket)
            .no_proxy()
            .build()
            .map_err(AdminClientError::ClientBuild)?;
        Ok(Self {
            client,
            base_url: String::from("http://localhost"),
            token: TokenSource::None,
        })
    }

    /// T-305 batch 7b: a client for the server edition's local admin channel
    /// on Windows — TLS over the named pipe `pipe`, pinned to
    /// `data_dir/cert.pem` like [`Self::new`] (the pipe's name proves
    /// nothing; the certificate does). HTTP/1 only, which is all the pipe
    /// serves.
    ///
    /// # Errors
    ///
    /// [`AdminClientError::CertRead`] if `cert.pem` can't be read, or
    /// [`AdminClientError::ClientBuild`].
    #[cfg(all(windows, feature = "server"))]
    pub fn over_pipe(pipe: &str, data_dir: &Path) -> Result<Self, AdminClientError> {
        let cert_pem = fs::read(data_dir.join("cert.pem")).map_err(AdminClientError::CertRead)?;
        let cert =
            reqwest::Certificate::from_pem(&cert_pem).map_err(AdminClientError::ClientBuild)?;
        let client = reqwest::Client::builder()
            .windows_named_pipe(pipe.to_owned())
            .tls_certs_only([cert])
            .http1_only()
            .no_proxy()
            .build()
            .map_err(AdminClientError::ClientBuild)?;
        Ok(Self {
            client,
            base_url: String::from("https://127.0.0.1"),
            token: TokenSource::None,
        })
    }

    /// Builds a client pinned to the certificate persisted at
    /// `app_data_dir/cert.pem`, targeting `https://127.0.0.1:<port>`.
    ///
    /// # Errors
    ///
    /// Returns [`AdminClientError::CertRead`] if `cert.pem` can't be read,
    /// or [`AdminClientError::ClientBuild`] if it doesn't parse as PEM or
    /// the underlying HTTP client fails to build.
    pub fn new(app_data_dir: &Path, port: u16) -> Result<Self, AdminClientError> {
        let cert_pem =
            fs::read(app_data_dir.join("cert.pem")).map_err(AdminClientError::CertRead)?;
        let cert =
            reqwest::Certificate::from_pem(&cert_pem).map_err(AdminClientError::ClientBuild)?;
        // `tls_certs_only`, not `add_root_certificate`: the latter keeps the
        // OS store trusted too (reqwest 0.13's platform verifier with extra
        // roots), so any `127.0.0.1` cert in `CurrentUser\Root` passed the pin
        // (T-274).
        // `no_proxy`: the target is always our own loopback port; an
        // `HTTPS_PROXY` set in a server shell otherwise sent it to the proxy.
        let client = reqwest::Client::builder()
            .tls_certs_only([cert])
            .no_proxy()
            .build()
            .map_err(AdminClientError::ClientBuild)?;
        Ok(Self {
            client,
            base_url: format!("https://127.0.0.1:{port}"),
            token: TokenSource::Store(app_data_dir.to_owned()),
        })
    }

    #[cfg(test)]
    pub(crate) fn with_fixed_token(mut self, token: &str) -> Self {
        self.token = TokenSource::Fixed(token.to_owned());
        self
    }

    /// A request carrying the install token, when there is one.
    fn request(
        &self,
        method: reqwest::Method,
        url: String,
    ) -> Result<reqwest::RequestBuilder, AdminClientError> {
        // `/health` and `/dns-query` are open on every channel: a credential
        // store that can't be read must not fail them (watchdog channel 3).
        let admin = url
            .strip_prefix(self.base_url.as_str())
            .is_some_and(|path| path.starts_with("/admin/"));
        let builder = self.client.request(method, url);
        if !admin {
            return Ok(builder);
        }
        let token = match &self.token {
            #[cfg(feature = "server")]
            TokenSource::None => None,
            TokenSource::Store(dir) => {
                crate::key_store::load_admin_token(dir).map_err(AdminClientError::Token)?
            }
            #[cfg(test)]
            TokenSource::Fixed(token) => Some(zeroize::Zeroizing::new(token.clone())),
        };
        Ok(match token {
            Some(token) => builder.bearer_auth(token.as_str()),
            None => builder,
        })
    }

    /// Fetches the live resolver status.
    ///
    /// # Errors
    ///
    /// Returns [`AdminClientError::Request`] if the service isn't reachable
    /// or the response doesn't decode as [`AdminStatusResponse`].
    pub async fn status(&self) -> Result<AdminStatusResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::GET,
                format!("{}/admin/status", self.base_url),
            )?
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        let status: AdminStatusResponse =
            response.json().await.map_err(AdminClientError::Request)?;
        warn_on_schema_mismatch(status.schema_version);
        Ok(status)
    }

    /// T-307: a one-time code for opening `/admin/ui` in the browser
    /// (`#login=<code>`); needs the install token, so only the owner's tray
    /// gets one.
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable, refuses
    /// the token, or answers something else; [`AdminClientError::Token`].
    pub async fn desktop_login_code(&self) -> Result<String, AdminClientError> {
        #[derive(serde::Deserialize)]
        struct Code {
            code: String,
        }
        let response = self
            .request(
                reqwest::Method::POST,
                format!(
                    "{}{}",
                    self.base_url,
                    crate::desktop_auth::ADMIN_DESKTOP_LOGIN_CODE_PATH
                ),
            )?
            .json(&serde_json::json!({}))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        let Code { code } = response.json().await.map_err(AdminClientError::Request)?;
        Ok(code)
    }

    /// Polls `GET /health` — watchdog channel 3 (SPEC.md §7.1 #10). Uses the
    /// same cert-pinned client as every other call here; never
    /// `danger_accept_invalid_certs`.
    ///
    /// # Errors
    ///
    /// Returns [`AdminClientError::Request`] if the service isn't reachable,
    /// answers non-2xx, or the body doesn't decode as [`HealthResponse`].
    pub async fn health(&self) -> Result<HealthResponse, AdminClientError> {
        let response = self
            .request(reqwest::Method::GET, format!("{}/health", self.base_url))?
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// One DNS message to `POST /dns-query` (RFC 8484) on the same pinned
    /// connection; the raw response. T-310's `selftest` probes the filter
    /// this way.
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable or
    /// answers non-2xx.
    pub async fn dns_query(&self, wire: Vec<u8>) -> Result<Vec<u8>, AdminClientError> {
        self.dns_query_marked(wire, None).await
    }

    /// [`Self::dns_query`] with a `/admin/selftest` run's marker in
    /// [`SELFTEST_MARKER_HEADER`] (T-314), so the service logs it as its own.
    pub(crate) async fn dns_query_marked(
        &self,
        wire: Vec<u8>,
        marker: Option<&str>,
    ) -> Result<Vec<u8>, AdminClientError> {
        const DNS_MESSAGE: &str = "application/dns-message";
        let mut request = self
            .request(
                reqwest::Method::POST,
                format!("{}/dns-query", self.base_url),
            )?
            .header(reqwest::header::CONTENT_TYPE, DNS_MESSAGE)
            .header(reqwest::header::ACCEPT, DNS_MESSAGE);
        if let Some(marker) = marker {
            request = request.header(SELFTEST_MARKER_HEADER, marker);
        }
        let response = request
            .body(wire)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        let body = response.bytes().await.map_err(AdminClientError::Request)?;
        Ok(body.to_vec())
    }

    /// The live allowlist and blocklist (`GET /admin/overrides`).
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable or the
    /// body doesn't decode.
    pub async fn overrides(&self) -> Result<OverrideListsResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::GET,
                format!("{}/admin/overrides", self.base_url),
            )?
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// The newest `limit` query-log entries whose domain contains
    /// `domain_contains` (`GET /admin/log`).
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable, refuses
    /// the query, or the body doesn't decode.
    pub async fn log_matching(
        &self,
        domain_contains: &str,
        limit: u32,
    ) -> Result<LogQueryResponse, AdminClientError> {
        let needle: String =
            url::form_urlencoded::byte_serialize(domain_contains.as_bytes()).collect();
        let response = self
            .request(
                reqwest::Method::GET,
                format!(
                    "{}/admin/log?domain_contains={needle}&limit={limit}",
                    self.base_url
                ),
            )?
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// Applies `update` to the live resolver (and persists it, if the
    /// service has a config file to persist to — see [`AdminStatusResponse::
    /// persisted`]).
    ///
    /// # Errors
    ///
    /// Returns [`AdminClientError::Request`] if the service isn't reachable
    /// or the response doesn't decode as [`AdminStatusResponse`].
    pub async fn apply(
        &self,
        update: AdminConfigUpdate,
    ) -> Result<AdminStatusResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/admin/config", self.base_url),
            )?
            .json(&update)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        let status: AdminStatusResponse =
            response.json().await.map_err(AdminClientError::Request)?;
        warn_on_schema_mismatch(status.schema_version);
        Ok(status)
    }

    /// Soft-resets the live resolver (T-149) — reloads `resolver_config.toml`/
    /// `overrides.toml` from disk and clears the cache and query log. Not a
    /// process restart (SPEC.md §7 leaves that to `dnsqb-watcher`).
    ///
    /// # Errors
    ///
    /// Returns [`AdminClientError::Request`] if the service isn't reachable,
    /// the reset itself failed server-side (a malformed on-disk file), or the
    /// response doesn't decode as [`AdminStatusResponse`].
    pub async fn reset(&self) -> Result<AdminStatusResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/admin/reset", self.base_url),
            )?
            .json(&serde_json::json!({}))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        let status: AdminStatusResponse =
            response.json().await.map_err(AdminClientError::Request)?;
        warn_on_schema_mismatch(status.schema_version);
        Ok(status)
    }

    /// Requests a graceful shutdown of the whole `dnsqb-service` process
    /// (T-149) — the highest blast-radius call on this channel: after this
    /// returns `Ok`, `dnsqb-service` is draining and will exit, and DNS
    /// resolution for the whole machine stops until it's manually restarted
    /// (SPEC.md §7 leaves full process supervision to `dnsqb-watcher`, not
    /// this channel). The only caller is `dnsqb-tray`'s "Зупинити
    /// фільтрацію" menu item, behind a confirm dialog naming that
    /// consequence — never call this without an equivalent, explicit
    /// user confirmation.
    ///
    /// # Errors
    ///
    /// Returns [`AdminClientError::Request`] if the service isn't reachable
    /// or the response wasn't a success status. A success response here has
    /// no meaningful body (the process may already be exiting), unlike
    /// [`AdminClient::reset`]/[`AdminClient::apply`].
    pub async fn shutdown(&self) -> Result<(), AdminClientError> {
        self.request(
            reqwest::Method::POST,
            format!("{}/admin/shutdown", self.base_url),
        )?
        .json(&serde_json::json!({}))
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(AdminClientError::Request)?;
        Ok(())
    }

    /// Reads the live `MaxMind` `GeoLite2` credentials state (T-162) —
    /// whether a `geoip_maxmind.toml` is configured, and the stored account
    /// id if so. Never returns the license key.
    ///
    /// # Errors
    ///
    /// Returns [`AdminClientError::Request`] if the service isn't reachable
    /// or the response doesn't decode as [`MaxmindCredentialsView`].
    pub async fn maxmind_credentials(&self) -> Result<MaxmindCredentialsView, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::GET,
                format!("{}/admin/geoip/maxmind", self.base_url),
            )?
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// Writes `MaxMind` `GeoLite2` credentials to `geoip_maxmind.toml`
    /// (T-162) and runs one authenticated probe against `MaxMind` — the
    /// returned [`MaxmindCredentialsView::check`] reports whether they were
    /// accepted. The new credentials take effect at the next `dnsqb-service`
    /// restart (runtime pickup is T-163).
    ///
    /// # Errors
    ///
    /// Returns [`AdminClientError::Request`] if the service isn't reachable,
    /// a field was blank (`400`), or the response doesn't decode.
    pub async fn set_maxmind_credentials(
        &self,
        account_id: &str,
        license_key: &str,
    ) -> Result<MaxmindCredentialsView, AdminClientError> {
        let body = MaxmindCredentialsRequest {
            account_id: account_id.to_string(),
            license_key: license_key.to_string(),
        };
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/admin/geoip/maxmind", self.base_url),
            )?
            .json(&body)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// Removes `geoip_maxmind.toml` (T-162) — reverts to the default DB-IP
    /// Lite source at the next `dnsqb-service` restart.
    ///
    /// # Errors
    ///
    /// Returns [`AdminClientError::Request`] if the service isn't reachable
    /// or the response doesn't decode as [`MaxmindCredentialsView`].
    pub async fn clear_maxmind_credentials(
        &self,
    ) -> Result<MaxmindCredentialsView, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/admin/geoip/maxmind/clear", self.base_url),
            )?
            .json(&serde_json::json!({}))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// Reads the configured voter list plus the available built-in presets
    /// (T-72/T-73).
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable or the
    /// response doesn't decode as [`ProvidersResponse`].
    pub async fn providers(&self) -> Result<ProvidersResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::GET,
                format!("{}/admin/providers", self.base_url),
            )?
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// Adds a voter — a built-in preset (`id` only) or a custom `https`
    /// endpoint (T-72/T-73).
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable, the
    /// request was rejected (`400`), or the response doesn't decode.
    pub async fn add_provider(
        &self,
        request: &ProviderAddRequest,
    ) -> Result<ProvidersResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/admin/providers/add", self.base_url),
            )?
            .json(request)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// Removes a **custom** voter by id (T-72/T-73) — a built-in preset can
    /// only be disabled.
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable, the id
    /// wasn't a removable custom entry (`400`), or the response doesn't decode.
    pub async fn remove_provider(&self, id: &str) -> Result<ProvidersResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/admin/providers/remove", self.base_url),
            )?
            .json(&ProviderRemoveRequest { id: id.to_string() })
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// Enables or disables a configured voter by id (T-72/T-73).
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable, the id
    /// isn't configured (`400`), or the response doesn't decode.
    pub async fn set_provider_enabled(
        &self,
        id: &str,
        enabled: bool,
    ) -> Result<ProvidersResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/admin/providers/set-enabled", self.base_url),
            )?
            .json(&ProviderSetEnabledRequest {
                id: id.to_string(),
                enabled,
            })
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// Enables or disables every configured voter in one category, in a single
    /// atomic `resolver_config.toml` write (T-176). Switching on an empty
    /// `ADULT_CONTENT` adds the `opendns-familyshield` preset.
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable, the
    /// request was rejected (`400`), or the response doesn't decode.
    pub async fn set_category_enabled(
        &self,
        category: Category,
        enabled: bool,
    ) -> Result<ProvidersResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/admin/providers/set-category-enabled", self.base_url),
            )?
            .json(&SetCategoryEnabledRequest { category, enabled })
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// Asks the service to make sure the local certificate is trusted
    /// (`POST /admin/install-cert`, T-188). Already trusted → no `certutil`
    /// dialog; the service just refreshes its cached trust state, which is
    /// what the tray needs after installing the certificate itself.
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable, the
    /// install failed (`5xx`), or the response doesn't decode.
    pub async fn install_cert(&self) -> Result<InstallCertResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/admin/install-cert", self.base_url),
            )?
            .json(&serde_json::json!({}))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// Sets the browser password over the local socket (T-305 batch 5b).
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable, could
    /// not save (`5xx`), or the response doesn't decode.
    #[cfg(feature = "server")]
    pub(crate) async fn set_local_password(
        &self,
        update: &LocalPasswordUpdate,
    ) -> Result<LocalPasswordResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}{ADMIN_LOCAL_PASSWORD_PATH}", self.base_url),
            )?
            .json(update)
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// Asks the service for a browser setup link over the local socket
    /// (T-305 batch 5b).
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable, failed
    /// (`5xx`), or the response doesn't decode.
    #[cfg(feature = "server")]
    pub(crate) async fn local_setup_link(
        &self,
    ) -> Result<LocalSetupLinkResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}{ADMIN_LOCAL_SETUP_LINK_PATH}", self.base_url),
            )?
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// Grants or withdraws consent to send domains to the providers (T-286,
    /// `POST /admin/consent`). Check `persisted` in the result: a withdrawal
    /// that did not reach the disk is undone by the next restart.
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable or the
    /// response doesn't decode.
    pub async fn set_consent(
        &self,
        granted: bool,
    ) -> Result<AdminStatusResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/admin/consent", self.base_url),
            )?
            .json(&ConsentUpdate { granted })
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// Sets the `[rating_filter]` «bubble» toggle and its list selection in one
    /// `resolver_config.toml` write (T-127). Returns the resulting
    /// [`AdminStatusResponse`] — `rating_filter.active` reflects whether the
    /// selected lists are already loaded.
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable, a list
    /// code is malformed (`400`), or the response doesn't decode.
    pub async fn set_rating_filter(
        &self,
        enabled: bool,
        lists: Vec<String>,
    ) -> Result<AdminStatusResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/admin/rating-filter", self.base_url),
            )?
            .json(&RatingFilterConfigUpdate { enabled, lists })
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// Sets the `[blocklist_bundles]` toggle and its source selection in one
    /// `resolver_config.toml` write (T-218 Фаза 7, Батч 7.4 частина 2).
    /// `sources: None` means "track every currently published source" — pass
    /// it through unchanged, never resolve it to today's concrete id list
    /// before calling ([`BlocklistBundlesConfigUpdate`]'s own doc explains
    /// why). Returns the resulting [`AdminStatusResponse`] —
    /// `blocklist_bundles.active` reflects whether the selected sources are
    /// already loaded.
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable, a
    /// source id is unknown (`400`), or the response doesn't decode.
    pub async fn set_blocklist_bundles(
        &self,
        enabled: bool,
        sources: Option<Vec<String>>,
    ) -> Result<AdminStatusResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/admin/blocklist-bundles", self.base_url),
            )?
            .json(&BlocklistBundlesConfigUpdate { enabled, sources })
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// `POST /admin/cctld-block` (Фаза 5, T-118) — full replace, same shape
    /// as [`Self::set_blocklist_bundles`].
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable, a code
    /// is malformed (`400`), or the response doesn't decode.
    pub async fn set_cctld_block(
        &self,
        blocked_codes: Vec<String>,
    ) -> Result<AdminStatusResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/admin/cctld-block", self.base_url),
            )?
            .json(&CctldBlockConfigUpdate { blocked_codes })
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// `POST /admin/plain-dns` (T-305 batch 3b) — turns the plain-DNS
    /// listener on or off.
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] if the service isn't reachable or the
    /// response doesn't decode.
    pub async fn set_plain_dns(
        &self,
        enabled: bool,
    ) -> Result<AdminStatusResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/admin/plain-dns", self.base_url),
            )?
            .json(&PlainDnsConfigUpdate { enabled })
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }

    /// `POST /admin/selftest` (T-314): runs the checks of `dnsqb-service
    /// selftest` inside the service.
    ///
    /// # Errors
    ///
    /// [`AdminClientError::Request`] on a transport failure or a non-2xx
    /// status (409 while a run is going, 429 too soon after one that queried
    /// the providers).
    pub async fn selftest(&self) -> Result<SelftestResponse, AdminClientError> {
        let response = self
            .request(
                reqwest::Method::POST,
                format!("{}/admin/selftest", self.base_url),
            )?
            .json(&serde_json::json!({}))
            .send()
            .await
            .and_then(reqwest::Response::error_for_status)
            .map_err(AdminClientError::Request)?;
        response.json().await.map_err(AdminClientError::Request)
    }
}

/// One check's result in [`SelftestResponse`] (T-314).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SelftestOutcomeView {
    /// Works.
    Ok,
    /// Broken: the check's advice says what to do.
    Fail,
    /// Works, with a problem worth a look.
    Warn,
    /// Not checked; `cause` says why.
    Skip,
    /// A fact, not a verdict.
    Info,
}

/// One line of `POST /admin/selftest`'s answer. `name` and `cause` are stable
/// `snake_case` identifiers (the same as `dnsqb-service selftest --json`);
/// `/admin/ui` picks its localized text by them. `detail` is a technical
/// English line, never a domain the user queried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelftestCheckView {
    /// Which check.
    pub name: String,
    /// Its result.
    pub result: SelftestOutcomeView,
    /// Why this result.
    pub cause: String,
    /// Technical detail.
    pub detail: String,
}

/// The body of `POST /admin/selftest` (T-314): the checks, in order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelftestResponse {
    /// One entry per check.
    pub checks: Vec<SelftestCheckView>,
}

/// What `POST /admin/request-remove-all` (хвиля 14, T-268) did. The route
/// never removes anything itself: it asks the running tray, which shows its
/// own native confirm and then runs «Повністю видалити».
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RemoveAllRequestOutcomeView {
    /// The request flag is written; the tray will show its confirm dialog.
    Requested,
    /// No live tray holds the role, so nobody would answer the request —
    /// nothing was written; the user starts the app and tries again.
    TrayNotRunning,
}

/// The body of `POST /admin/request-remove-all` (хвиля 14, T-268).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoveAllRequestResponse {
    /// What the request did.
    pub outcome: RemoveAllRequestOutcomeView,
}

/// `GET /admin/cert-status` (T-188) — whether the local `cert.pem` is the
/// certificate currently trusted in `CurrentUser\Root`. Three-state, not a
/// bool: `certutil` can fail to answer — `cert.pem` absent on a fresh install
/// before `dnsqb-service` has generated it, or a broken `certutil` — and
/// [`crate::trust_store::is_trusted`]'s own contract says a caller must treat
/// that as "unknown", never "untrusted". Collapsing the two would tell a user
/// whose check is broken to (re)install a cert that may already be there, with
/// a button that then appears to do nothing. Same closed-projection shape as
/// [`WatchdogStatusView`] / [`InstallCertOutcomeView`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CertTrustView {
    /// `cert.pem` matches the trusted `CurrentUser\Root` entry.
    Trusted,
    /// `certutil` ran and the certificate is not trusted.
    NotTrusted,
    /// `certutil` could not answer — neither trusted nor untrusted.
    Unknown,
}

/// The body of `GET /admin/cert-status` (T-188).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertStatusResponse {
    /// The trust state of the local `cert.pem`.
    pub trusted: CertTrustView,
}

/// Wire form of [`crate::trust_store::TrustStoreOutcome`] — what `POST
/// /admin/install-cert` (T-188) actually did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum InstallCertOutcomeView {
    /// The certificate was installed into `CurrentUser\Root`.
    Installed,
    /// The certificate was already the trusted one — no `certutil` mutation.
    AlreadyInstalled,
}

impl From<crate::trust_store::TrustStoreOutcome> for InstallCertOutcomeView {
    fn from(outcome: crate::trust_store::TrustStoreOutcome) -> Self {
        match outcome {
            crate::trust_store::TrustStoreOutcome::Installed => Self::Installed,
            crate::trust_store::TrustStoreOutcome::AlreadyInstalled => Self::AlreadyInstalled,
        }
    }
}

/// The body of `POST /admin/install-cert` (T-188).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallCertResponse {
    /// What the install attempt did.
    pub outcome: InstallCertOutcomeView,
}

#[cfg(test)]
mod tests {
    // T-325: a missing certificate means the service never started; any
    // other read error is not that.
    #[test]
    fn a_missing_certificate_reads_as_not_running() {
        use super::{AdminClientError, AdminFailure};
        let missing = AdminClientError::CertRead(std::io::ErrorKind::NotFound.into());
        assert_eq!(missing.failure(), AdminFailure::NotRunning);
        let denied = AdminClientError::CertRead(std::io::ErrorKind::PermissionDenied.into());
        assert_eq!(denied.failure(), AdminFailure::Other);
    }

    // T-312: the encrypted LAN line of `status` and `selftest`.
    #[test]
    fn the_encrypted_lan_summary_names_ports_and_warns_near_expiry() {
        let day = 86_400;
        let mut view = super::LanStatusView::default();
        assert_eq!(view.encrypted_summary(0), None, "no encrypted listeners");
        view.dot_port = Some(853);
        view.lan_cert_sha256 = Some("AB:CD".to_owned());
        view.lan_cert_expires_unix = Some(100 * day);
        let Some(far) = view.encrypted_summary(0) else {
            panic!("a DoT port is a line");
        };
        assert!(far.contains("DoH port off, DoT port 853"), "{far}");
        assert!(
            far.contains("AB:CD") && far.contains("in 100 days"),
            "{far}"
        );
        assert!(!far.contains("restart"), "{far}");
        let Some(near) = view.encrypted_summary(71 * day) else {
            panic!("still a line");
        };
        assert!(
            near.contains("in 29 days") && near.contains("restart"),
            "{near}"
        );
        // Past expiry saturates, never wraps.
        let Some(past) = view.encrypted_summary(200 * day) else {
            panic!("still a line");
        };
        assert!(past.contains("in 0 days"), "{past}");
    }

    use super::{compute_stats, degraded_counts, AdminStats, DEGRADED_LOOKBACK};
    use crate::query_log::{Decision, DecisionSource, LogEntry};
    // VoterRecord/VoterVerdict/Provider are already `use`d further down in
    // this same (flat, non-nested) `mod tests` block - Rust `use` applies
    // to the whole module regardless of textual order, so re-importing them
    // here would conflict (E0252), not shadow.
    use hickory_proto::rr::RecordType;
    use std::time::SystemTime;

    fn entry(decision: Decision) -> LogEntry {
        entry_with(decision, DecisionSource::Quorum, Vec::new())
    }

    fn entry_with(
        decision: Decision,
        decision_source: DecisionSource,
        voters: Vec<VoterRecord>,
    ) -> LogEntry {
        LogEntry {
            timestamp: SystemTime::now(),
            domain: "example.com".to_string(),
            qtype: RecordType::A,
            decision,
            decision_source,
            voters,
            geoip_country: None,
            resolved_ip_country: None,
            latency_ms: 1,
            transport: crate::query_log::Transport::default(),
        }
    }

    fn voter(verdict: VoterVerdict) -> VoterRecord {
        VoterRecord {
            provider_id: "quad9".to_string(),
            verdict,
            allow_ip_count: None,
            error_message: None,
        }
    }

    // ARCH-04 — the newest entry's time, independent of slice order.
    #[test]
    fn last_query_unix_ms_is_the_newest_entry_time() {
        let at = |ms: u64| LogEntry {
            timestamp: std::time::UNIX_EPOCH + std::time::Duration::from_millis(ms),
            ..entry(Decision::Allowed)
        };
        assert_eq!(
            compute_stats(&[at(5_000), at(9_000), at(7_000)]).last_query_unix_ms,
            Some(9_000)
        );
    }

    #[test]
    fn compute_stats_counts_blocked_separately_from_allowed_and_failed() {
        let entries = vec![
            entry(Decision::Allowed),
            entry(Decision::Blocked),
            entry(Decision::Blocked),
            entry(Decision::Failed),
        ];
        let newest = entries
            .iter()
            .map(|e| e.timestamp)
            .max()
            .map(super::unix_millis);
        assert_eq!(
            compute_stats(&entries),
            AdminStats {
                total: 4,
                blocked: 2,
                degraded_window: 4,
                degraded_events: 0,
                in_flight: 0,
                rejected_connections: 0,
                active_connections: 0,
                last_query_unix_ms: newest,
                doh_total: 4,
                last_doh_query_unix_ms: newest,
            }
        );
    }

    // T-305 batch 3c: "the browser is connected" counts DoH only.
    #[test]
    fn doh_stats_ignore_plain_dns_entries() {
        let doh = entry(Decision::Allowed);
        let plain = LogEntry {
            timestamp: doh.timestamp + std::time::Duration::from_secs(60),
            transport: crate::query_log::Transport::Plain,
            ..entry(Decision::Allowed)
        };
        let doh_at = super::unix_millis(doh.timestamp);
        let stats = compute_stats(&[doh, plain]);
        assert_eq!(stats.total, 2);
        assert_eq!(stats.doh_total, 1);
        assert_eq!(stats.last_doh_query_unix_ms, Some(doh_at));
        assert!(stats.last_query_unix_ms > stats.last_doh_query_unix_ms);

        let only_plain = LogEntry {
            transport: crate::query_log::Transport::Plain,
            ..entry(Decision::Allowed)
        };
        let stats = compute_stats(&[only_plain]);
        assert_eq!((stats.doh_total, stats.last_doh_query_unix_ms), (0, None));
    }

    #[test]
    fn compute_stats_of_an_empty_log_is_all_zero() {
        assert_eq!(
            compute_stats(&[]),
            AdminStats {
                total: 0,
                blocked: 0,
                degraded_window: 0,
                degraded_events: 0,
                in_flight: 0,
                rejected_connections: 0,
                active_connections: 0,
                last_query_unix_ms: None,
                doh_total: 0,
                last_doh_query_unix_ms: None,
            }
        );
    }

    #[test]
    fn degraded_counts_flags_a_recent_timeout_voter() {
        let entries = vec![
            entry_with(
                Decision::Allowed,
                DecisionSource::Quorum,
                vec![voter(VoterVerdict::Allow)],
            ),
            entry_with(
                Decision::Allowed,
                DecisionSource::Quorum,
                vec![voter(VoterVerdict::Timeout)],
            ),
        ];
        assert_eq!(degraded_counts(&entries), (2, 1));
    }

    #[test]
    fn degraded_counts_flags_a_recent_error_voter() {
        let entries = vec![entry_with(
            Decision::Allowed,
            DecisionSource::Quorum,
            vec![voter(VoterVerdict::Error)],
        )];
        assert_eq!(degraded_counts(&entries), (1, 1));
    }

    #[test]
    fn degraded_counts_of_an_all_healthy_window_is_zero_events() {
        let entries = vec![
            entry_with(
                Decision::Allowed,
                DecisionSource::Quorum,
                vec![voter(VoterVerdict::Allow)],
            ),
            entry_with(
                Decision::Blocked,
                DecisionSource::Quorum,
                vec![voter(VoterVerdict::Block)],
            ),
        ];
        assert_eq!(degraded_counts(&entries), (2, 0));
    }

    #[test]
    fn degraded_counts_excludes_non_quorum_entries_from_the_window() {
        // Allowlist/blocklist/cache entries never carry voters (T-147) -
        // they must not count toward the DEGRADED_LOOKBACK window at all,
        // not even as a zero-signal filler.
        let entries = vec![
            entry_with(Decision::Allowed, DecisionSource::Allowlist, Vec::new()),
            entry_with(
                Decision::Allowed,
                DecisionSource::Quorum,
                vec![voter(VoterVerdict::Allow)],
            ),
            entry_with(Decision::Blocked, DecisionSource::Cache, Vec::new()),
        ];
        assert_eq!(degraded_counts(&entries), (1, 0));
    }

    #[test]
    fn degraded_counts_ignores_a_timeout_outside_the_lookback_window() {
        // Oldest entry (pushed first - LogEntry order is oldest-first,
        // matching QueryLog::snapshot's own contract) carries the Timeout;
        // DEGRADED_LOOKBACK healthy entries after it push it just outside
        // the last-N window.
        let mut entries = vec![entry_with(
            Decision::Allowed,
            DecisionSource::Quorum,
            vec![voter(VoterVerdict::Timeout)],
        )];
        for _ in 0..DEGRADED_LOOKBACK {
            entries.push(entry_with(
                Decision::Allowed,
                DecisionSource::Quorum,
                vec![voter(VoterVerdict::Allow)],
            ));
        }
        assert_eq!(
            degraded_counts(&entries),
            (u64::try_from(DEGRADED_LOOKBACK).unwrap_or(u64::MAX), 0)
        );
    }

    // T-54: LogEntryView and its component enums. The DTO's exact wire
    // strings are asserted via `serde_json::to_string` (not just via the
    // enum variant's `Debug` form) - `SCREAMING_SNAKE_CASE`'s case-boundary
    // behavior on a mixed-case variant name (`CcTldBlock`, `GeoIp`) isn't
    // obvious from reading the derive alone, and this crate's own gotchas
    // record more than one case of an assumed-safe serde behavior turning
    // out wrong when actually run.

    use super::{
        BaselineEndpointView, DecisionSourceView, DecisionView, LogEntryView, NetworkStatusView,
        QTypeView, VoterResultView, VoterVerdictView,
    };
    use crate::quorum::{VoterRecord, VoterVerdict};

    fn json_of<T: serde::Serialize>(value: &T) -> String {
        match serde_json::to_string(value) {
            Ok(json) => json,
            Err(err) => panic!("must serialize: {err}"),
        }
    }

    #[test]
    fn qtype_view_maps_a_aaaa_https_and_buckets_everything_else_as_other() {
        assert_eq!(json_of(&QTypeView::from(RecordType::A)), "\"A\"");
        assert_eq!(json_of(&QTypeView::from(RecordType::AAAA)), "\"AAAA\"");
        assert_eq!(
            json_of(&QTypeView::from(RecordType::HTTPS)),
            "\"HTTPS_SVCB\""
        );
        assert_eq!(json_of(&QTypeView::from(RecordType::TXT)), "\"OTHER\"");
        assert_eq!(json_of(&QTypeView::from(RecordType::MX)), "\"OTHER\"");
    }

    #[test]
    fn decision_view_wire_strings_match_spec() {
        assert_eq!(
            json_of(&DecisionView::from(Decision::Allowed)),
            "\"ALLOWED\""
        );
        assert_eq!(
            json_of(&DecisionView::from(Decision::Blocked)),
            "\"BLOCKED\""
        );
        assert_eq!(json_of(&DecisionView::from(Decision::Failed)), "\"FAILED\"");
    }

    #[test]
    fn decision_source_view_wire_strings_match_spec_including_the_two_renamed_variants() {
        assert_eq!(
            json_of(&DecisionSourceView::from(DecisionSource::Allowlist)),
            "\"ALLOWLIST\""
        );
        assert_eq!(
            json_of(&DecisionSourceView::from(DecisionSource::Blocklist)),
            "\"BLOCKLIST\""
        );
        assert_eq!(
            json_of(&DecisionSourceView::from(DecisionSource::Cache)),
            "\"CACHE\""
        );
        assert_eq!(
            json_of(&DecisionSourceView::from(DecisionSource::Quorum)),
            "\"QUORUM\""
        );
        // T-76: Geoip joined the producible side - asserted through the same
        // From conversion the other four use, not constructed directly like
        // the two still-unbuilt variants below, since it's now a real
        // reachable value, not just a declared wire-format placeholder.
        assert_eq!(
            json_of(&DecisionSourceView::from(DecisionSource::Geoip)),
            "\"GEOIP\""
        );
        // T-155: BaselineFallback is producible — same From conversion.
        assert_eq!(
            json_of(&DecisionSourceView::from(DecisionSource::BaselineFallback)),
            "\"BASELINE_FALLBACK\""
        );
        // T-124: RatingFilter joined the producible side — asserted through
        // the same From conversion.
        assert_eq!(
            json_of(&DecisionSourceView::from(DecisionSource::RatingFilter)),
            "\"RATING_FILTER\""
        );
        // T-218 Батч 7.4: BlocklistBundle joined the producible side —
        // asserted through the same From conversion, and its wire string
        // needs no explicit #[serde(rename)] (unlike CcTldBlock/GeoIp).
        assert_eq!(
            json_of(&DecisionSourceView::from(DecisionSource::BlocklistBundle)),
            "\"BLOCKLIST_BUNDLE\""
        );
        // Фаза 5/T-116: CctldBlock joined the producible side — asserted
        // through the same From conversion; its wire string still needs the
        // explicit #[serde(rename)] override (unlike BlocklistBundle).
        assert_eq!(
            json_of(&DecisionSourceView::from(DecisionSource::CctldBlock)),
            "\"CCTLD_BLOCK\""
        );
    }

    #[test]
    fn network_status_view_wire_strings_and_conversion() {
        assert_eq!(
            json_of(&NetworkStatusView::from(
                crate::reachability::NetworkReachability::Online
            )),
            "\"ONLINE\""
        );
        assert_eq!(
            json_of(&NetworkStatusView::from(
                crate::reachability::NetworkReachability::Offline
            )),
            "\"OFFLINE\""
        );
    }

    #[test]
    fn baseline_endpoint_view_maps_each_chain_position() {
        assert_eq!(
            BaselineEndpointView::from_active_index(0),
            BaselineEndpointView::Primary
        );
        assert_eq!(
            BaselineEndpointView::from_active_index(1),
            BaselineEndpointView::Secondary
        );
        assert_eq!(
            BaselineEndpointView::from_active_index(2),
            BaselineEndpointView::Tertiary
        );
        // Out of range (impossible from `active_index`) clamps to the last.
        assert_eq!(
            BaselineEndpointView::from_active_index(99),
            BaselineEndpointView::Tertiary
        );
        assert_eq!(json_of(&BaselineEndpointView::Primary), "\"PRIMARY\"");
        assert_eq!(json_of(&BaselineEndpointView::Secondary), "\"SECONDARY\"");
    }

    #[test]
    fn voter_verdict_view_is_internally_tagged_with_the_documented_status_key() {
        assert_eq!(json_of(&VoterVerdictView::Block), "{\"status\":\"BLOCK\"}");
        assert_eq!(
            json_of(&VoterVerdictView::Allow { ip_count: 2 }),
            "{\"status\":\"ALLOW\",\"ip_count\":2}"
        );
        assert_eq!(
            json_of(&VoterVerdictView::Error {
                message: "http".to_string()
            }),
            "{\"status\":\"ERROR\",\"message\":\"http\"}"
        );
        assert_eq!(
            json_of(&VoterVerdictView::Pending),
            "{\"status\":\"PENDING\"}"
        );
    }

    fn voter_record(verdict: VoterVerdict) -> VoterRecord {
        VoterRecord {
            provider_id: "quad9".to_string(),
            verdict,
            allow_ip_count: match verdict {
                VoterVerdict::Allow => Some(3),
                _ => None,
            },
            error_message: match verdict {
                VoterVerdict::Error => Some("http"),
                _ => None,
            },
        }
    }

    #[test]
    fn voter_result_view_from_record_carries_the_provider_name_and_payload() {
        let view = VoterResultView::from(&voter_record(VoterVerdict::Allow));
        assert_eq!(view.provider_name, "quad9");
        assert_eq!(view.status, VoterVerdictView::Allow { ip_count: 3 });
    }

    #[test]
    fn voter_result_view_from_record_covers_every_backend_verdict() {
        // Every VoterVerdict variant must map to *some* VoterVerdictView
        // without panicking - a wildcard-free match (see
        // `impl From<&VoterRecord> for VoterVerdictView`) makes this provable
        // at compile time already; this test additionally pins the actual
        // mapping for each one.
        let cases = [
            (VoterVerdict::Block, VoterVerdictView::Block),
            (VoterVerdict::Allow, VoterVerdictView::Allow { ip_count: 3 }),
            (VoterVerdict::Timeout, VoterVerdictView::Timeout),
            (
                VoterVerdict::Error,
                VoterVerdictView::Error {
                    message: "http".to_string(),
                },
            ),
            (VoterVerdict::Canceled, VoterVerdictView::Canceled),
            (VoterVerdict::Disabled, VoterVerdictView::Disabled),
        ];
        for (verdict, expected) in cases {
            let record = voter_record(verdict);
            assert_eq!(VoterVerdictView::from(&record), expected);
        }
    }

    #[test]
    fn log_entry_view_from_entry_widens_decision_source_and_placeholders_the_rest() {
        let mut source_entry = entry(Decision::Blocked);
        source_entry.decision_source = DecisionSource::Blocklist;
        source_entry.voters = vec![voter_record(VoterVerdict::Block)];
        source_entry.qtype = RecordType::AAAA;
        source_entry.latency_ms = 42;

        let view = LogEntryView::from_entry(&source_entry);

        assert_eq!(view.domain, "example.com");
        assert_eq!(view.qtype, QTypeView::Aaaa);
        assert_eq!(view.decision, DecisionView::Blocked);
        assert_eq!(view.decision_source, DecisionSourceView::Blocklist);
        assert_eq!(
            view.geoip_country, None,
            "a Blocklist decision never carries a country, regardless of phase"
        );
        assert_eq!(view.voters.len(), 1);
        assert_eq!(view.latency_ms, 42);
    }

    #[test]
    fn log_entry_view_from_entry_threads_a_real_geoip_country_through_unchanged() {
        // T-79: the internal LogEntry can now genuinely carry a country on a
        // Geoip-sourced entry - proves from_entry passes it through, not
        // just that the always-None case (above) still passes.
        let mut source_entry = entry(Decision::Blocked);
        source_entry.decision_source = DecisionSource::Geoip;
        source_entry.geoip_country = Some("SE".to_string());

        let view = LogEntryView::from_entry(&source_entry);

        assert_eq!(view.decision_source, DecisionSourceView::GeoIp);
        assert_eq!(view.geoip_country, Some("SE".to_string()));
    }
}

#[cfg(test)]
mod maxmind_dto_tests {
    use super::{
        DatabaseSource, MaxmindCredentialCheck, MaxmindCredentialsView, MaxmindRefreshHealth,
    };

    fn json_of<T: serde::Serialize>(value: &T) -> String {
        match serde_json::to_string(value) {
            Ok(json) => json,
            Err(err) => panic!("must serialize: {err}"),
        }
    }

    #[test]
    fn database_source_classifies_both_real_publisher_strings_and_falls_back_to_other() {
        // The exact `database_type` strings each publisher emits, both
        // verified against a real database, not assumed: `"DBIP-Country-Lite"`
        // printed from a live db-ip.com download 2026-08-31 (no separator, so
        // the lowercased `.contains("dbip")` holds); `"GeoLite2-Country"` is
        // `maxminddb`'s own upstream test-fixture value; `"country ipvAll"`
        // (T-226(б)) read directly off a freshly downloaded real
        // `user-country.mmdb` file, 2026-09-12.
        assert_eq!(
            DatabaseSource::classify("DBIP-Country-Lite"),
            DatabaseSource::DbIpLite
        );
        assert_eq!(
            DatabaseSource::classify("country ipvAll"),
            DatabaseSource::UserCountry
        );
        assert_eq!(
            DatabaseSource::classify("GeoLite2-Country"),
            DatabaseSource::GeoLite2
        );
        assert_eq!(
            DatabaseSource::classify("Some-Other-Vendor-DB"),
            DatabaseSource::Other
        );
        // UX-0 (2026-11-15): `user-country` switched its type to this compat
        // string (read off a freshly downloaded file) — the GeoIP card called
        // it "MaxMind GeoLite2" while MaxMind was not configured.
        assert_eq!(
            DatabaseSource::classify("Country (compat=GeoLite2-Country)"),
            DatabaseSource::UserCountry
        );
        assert_eq!(
            DatabaseSource::classify("GeoLite2-City"),
            DatabaseSource::GeoLite2
        );
    }

    #[test]
    fn database_source_wire_strings_are_screaming_snake_case() {
        assert_eq!(json_of(&DatabaseSource::DbIpLite), "\"DB_IP_LITE\"");
        assert_eq!(json_of(&DatabaseSource::UserCountry), "\"USER_COUNTRY\"");
        assert_eq!(json_of(&DatabaseSource::GeoLite2), "\"GEO_LITE2\"");
        assert_eq!(json_of(&DatabaseSource::Other), "\"OTHER\"");
    }

    #[test]
    fn maxmind_credentials_view_has_no_license_key_field_in_its_json() {
        let view = MaxmindCredentialsView {
            configured: true,
            account_id: Some("acct-123".to_string()),
            check: MaxmindCredentialCheck::Verified,
            refresh_health: MaxmindRefreshHealth::Accepted,
            persisted: true,
        };
        let json = json_of(&view);
        assert!(
            !json.contains("license_key") && !json.contains("license"),
            "the response DTO must not carry the secret in any form: {json}"
        );
        assert!(
            json.contains("acct-123"),
            "the non-secret account id is fine"
        );
        assert_eq!(
            json_of(&MaxmindCredentialCheck::Unverified),
            "\"UNVERIFIED\""
        );
        assert_eq!(json_of(&MaxmindCredentialCheck::Skipped), "\"SKIPPED\"");
    }

    #[test]
    fn maxmind_refresh_health_wire_strings_are_screaming_snake_case() {
        assert_eq!(
            json_of(&MaxmindRefreshHealth::NotApplicable),
            "\"NOT_APPLICABLE\""
        );
        assert_eq!(json_of(&MaxmindRefreshHealth::Pending), "\"PENDING\"");
        assert_eq!(json_of(&MaxmindRefreshHealth::Accepted), "\"ACCEPTED\"");
        assert_eq!(
            json_of(&MaxmindRefreshHealth::AuthRejected),
            "\"AUTH_REJECTED\""
        );
    }

    #[test]
    fn maxmind_health_maps_onto_the_wire_enum_variant_for_variant() {
        use crate::geoip_updater::MaxmindHealth;
        assert_eq!(
            MaxmindRefreshHealth::from(MaxmindHealth::NotApplicable),
            MaxmindRefreshHealth::NotApplicable
        );
        assert_eq!(
            MaxmindRefreshHealth::from(MaxmindHealth::Pending),
            MaxmindRefreshHealth::Pending
        );
        assert_eq!(
            MaxmindRefreshHealth::from(MaxmindHealth::Accepted),
            MaxmindRefreshHealth::Accepted
        );
        assert_eq!(
            MaxmindRefreshHealth::from(MaxmindHealth::AuthRejected),
            MaxmindRefreshHealth::AuthRejected
        );
    }
}

/// T-204 (finding 3-B) — the decisive `/admin/ui` logic that used to live only
/// in `main.js` and was checked only by `MAIN_JS.contains(...)`. These tests
/// are the point of the refactor: the priority ladder and the master-switch
/// adult-opt-in guard are now executed, not just asserted to exist as text.
#[cfg(test)]
mod hero_and_category_tests {
    /// The pre-T-305 positional shape, plain DNS fine — keeps the ladder
    /// tests readable.
    fn hero_full(
        watchdog: Option<WatchdogStatusView>,
        consent: bool,
        network: NetworkStatusView,
        paused: bool,
        has_active_provider: bool,
        stats: &AdminStats,
        cert: Option<CertTrustView>,
    ) -> HeroStateView {
        compute_hero_state(&HeroInputs {
            watchdog,
            consent,
            network,
            paused,
            has_active_provider,
            plain_dns: PlainDnsStateView::Off,
            stats,
            cert,
        })
    }

    // T-305 batch 3c: a failed port-53 bind sits under "nothing is filtered"
    // states and above the cert/degraded ones.
    #[test]
    fn hero_state_plain_dns_bind_failed_sits_under_no_providers() {
        let quiet = stats(20, 0);
        let at = |has_active_provider, paused, cert| {
            compute_hero_state(&HeroInputs {
                watchdog: None,
                consent: true,
                network: NetworkStatusView::Online,
                paused,
                has_active_provider,
                plain_dns: PlainDnsStateView::BindFailed,
                stats: &quiet,
                cert,
            })
        };
        assert_eq!(at(true, false, None), HeroStateView::PlainDnsBindFailed);
        assert_eq!(
            at(true, false, Some(CertTrustView::NotTrusted)),
            HeroStateView::PlainDnsBindFailed
        );
        assert_eq!(at(false, false, None), HeroStateView::NoProviders);
        assert_eq!(at(true, true, None), HeroStateView::Paused);
    }

    use super::{
        category_filter_views, compute_hero_state, master_switch_targets, AdminStats,
        AdminStatusResponse, CategoryToggleState, CertTrustView, HeroInputs, HeroStateView,
        NetworkStatusView, PlainDnsStateView, WatchdogStatusView,
    };
    use crate::upstream::{BlockSignature, Category, ProviderEntry, ProviderSpec};

    fn entry(category: Category, enabled: bool) -> ProviderEntry {
        ProviderEntry {
            spec: ProviderSpec {
                id: format!("{category:?}-{enabled}").to_lowercase(),
                display_name: "fixture".to_string(),
                doh_url: "https://example.invalid/dns-query".to_string(),
                category,
                block_signature: BlockSignature::NullIpOrNxdomain,
            },
            enabled,
        }
    }

    fn stats(degraded_window: u64, degraded_events: u64) -> AdminStats {
        AdminStats {
            total: degraded_window,
            blocked: 0,
            degraded_window,
            degraded_events,
            in_flight: 0,
            rejected_connections: 0,
            active_connections: 0,
            last_query_unix_ms: None,
            doh_total: 0,
            last_doh_query_unix_ms: None,
        }
    }

    /// The pre-T-254 ladder with healthy filters — the axis every older test
    /// below leaves alone.
    fn hero(
        watchdog: Option<WatchdogStatusView>,
        network: NetworkStatusView,
        paused: bool,
        has_active_provider: bool,
        cert: Option<CertTrustView>,
    ) -> HeroStateView {
        hero_full(
            watchdog,
            true,
            network,
            paused,
            has_active_provider,
            &stats(20, 0),
            cert,
        )
    }

    fn with_stats(stats: &AdminStats, cert: Option<CertTrustView>) -> HeroStateView {
        hero_full(
            None,
            true,
            NetworkStatusView::Online,
            false,
            true,
            stats,
            cert,
        )
    }

    // T-254 — happy path: every recent query degraded → amber, not "Захищено".
    #[test]
    fn hero_state_is_filters_degraded_when_every_recent_query_degraded() {
        assert_eq!(
            with_stats(&stats(20, 20), Some(CertTrustView::Trusted)),
            HeroStateView::FiltersDegraded
        );
    }

    // T-254 — boundary: one healthy query in the window is a recovered blip.
    #[test]
    fn hero_state_stays_protected_on_a_partial_degraded_count() {
        assert_eq!(
            with_stats(&stats(20, 19), Some(CertTrustView::Trusted)),
            HeroStateView::Protected
        );
    }

    // T-254 — boundary: an empty window is "no signal", never degraded.
    #[test]
    fn hero_state_empty_degraded_window_is_not_degraded() {
        assert_eq!(
            with_stats(&stats(0, 0), Some(CertTrustView::Trusted)),
            HeroStateView::Protected
        );
    }

    // T-254 — ordering: an untrusted cert stops new queries (degraded counts
    // can only be stale), so its one-click fix wins; a real degraded reading
    // beats "couldn't check the cert"; `None` cert still shows degraded.
    #[test]
    fn hero_state_degraded_sits_between_cert_not_trusted_and_cert_unknown() {
        let degraded = stats(5, 5);
        assert_eq!(
            with_stats(&degraded, Some(CertTrustView::NotTrusted)),
            HeroStateView::CertNotTrusted
        );
        assert_eq!(
            with_stats(&degraded, Some(CertTrustView::Unknown)),
            HeroStateView::FiltersDegraded
        );
        assert_eq!(with_stats(&degraded, None), HeroStateView::FiltersDegraded);
    }

    // T-254 — the states above it still win: pause, 0 voters, offline.
    #[test]
    fn hero_state_degraded_is_outranked_by_paused_and_no_providers() {
        let degraded = stats(5, 5);
        let at = |paused, active| {
            hero_full(
                None,
                true,
                NetworkStatusView::Online,
                paused,
                active,
                &degraded,
                None,
            )
        };
        assert_eq!(at(true, true), HeroStateView::Paused);
        assert_eq!(at(false, false), HeroStateView::NoProviders);
    }

    /// The all-clear reading, used as the base each ladder test perturbs one
    /// axis of.
    fn all_clear() -> HeroStateView {
        hero(
            None,
            NetworkStatusView::Online,
            false,
            true,
            Some(CertTrustView::Trusted),
        )
    }

    #[test]
    fn hero_state_protected_when_all_clear() {
        assert_eq!(all_clear(), HeroStateView::Protected);
    }

    // T-286 — no consent: nothing resolves, so it outranks every state below
    // the watchdog (offline, pause, no voters, cert) but not the watchdog.
    #[test]
    fn hero_state_consent_required_sits_right_under_the_watchdog() {
        let without_consent = |watchdog, network, paused, active, cert| {
            hero_full(watchdog, false, network, paused, active, &stats(5, 5), cert)
        };
        assert_eq!(
            without_consent(
                None,
                NetworkStatusView::Offline,
                true,
                false,
                Some(CertTrustView::NotTrusted)
            ),
            HeroStateView::ConsentRequired
        );
        assert_eq!(
            without_consent(None, NetworkStatusView::Online, false, true, None),
            HeroStateView::ConsentRequired
        );
        assert_eq!(
            without_consent(
                Some(WatchdogStatusView::Restarting),
                NetworkStatusView::Online,
                false,
                true,
                None
            ),
            HeroStateView::WatchdogRestarting
        );
    }

    #[test]
    fn hero_state_is_paused_when_filtering_paused_even_if_providers_active() {
        // The regression this whole task exists to prevent: a pause must never
        // read as green "Захищено".
        let state = hero(
            None,
            NetworkStatusView::Online,
            true,
            true,
            Some(CertTrustView::Trusted),
        );
        assert_eq!(state, HeroStateView::Paused);
    }

    #[test]
    fn hero_state_watchdog_gave_up_outranks_everything() {
        // Every lower-priority axis also tripped — GaveUp still wins.
        let state = hero(
            Some(WatchdogStatusView::GaveUp),
            NetworkStatusView::Offline,
            true,
            false,
            Some(CertTrustView::NotTrusted),
        );
        assert_eq!(state, HeroStateView::WatchdogGaveUp);
    }

    #[test]
    fn hero_state_restarting_outranks_offline_and_below() {
        let state = hero(
            Some(WatchdogStatusView::Restarting),
            NetworkStatusView::Offline,
            true,
            false,
            None,
        );
        assert_eq!(state, HeroStateView::WatchdogRestarting);
    }

    #[test]
    fn hero_state_offline_outranks_paused() {
        // Matches `pipeline::handle_query`'s fast-path order (offline > paused).
        let state = hero(
            None,
            NetworkStatusView::Offline,
            true,
            true,
            Some(CertTrustView::Trusted),
        );
        assert_eq!(state, HeroStateView::Offline);
    }

    #[test]
    fn hero_state_no_providers_outranks_the_cert_branch() {
        // A cert problem must not mask "0 voters" — both are is-bad, but the
        // 0-voters copy is the actionable one.
        let state = hero(
            None,
            NetworkStatusView::Online,
            false,
            false,
            Some(CertTrustView::NotTrusted),
        );
        assert_eq!(state, HeroStateView::NoProviders);
    }

    #[test]
    fn hero_state_cert_not_trusted_and_unknown_are_distinct_and_last() {
        assert_eq!(
            hero(
                None,
                NetworkStatusView::Online,
                false,
                true,
                Some(CertTrustView::NotTrusted)
            ),
            HeroStateView::CertNotTrusted
        );
        assert_eq!(
            hero(
                None,
                NetworkStatusView::Online,
                false,
                true,
                Some(CertTrustView::Unknown)
            ),
            HeroStateView::CertUnknown
        );
    }

    #[test]
    fn hero_state_is_protected_before_the_first_cert_check_completes() {
        // `None` = the background poll hasn't produced a reading yet; it must
        // NOT manufacture a `CertUnknown` warn state (T-188's "unknown ≠
        // not-yet-known" — the tray made this exact mistake once).
        let state = hero(None, NetworkStatusView::Online, false, true, None);
        assert_eq!(state, HeroStateView::Protected);
    }

    #[test]
    fn hero_state_view_wire_strings_are_screaming_snake_case() {
        let json = |v: &HeroStateView| match serde_json::to_string(v) {
            Ok(s) => s,
            Err(err) => panic!("must serialize: {err}"),
        };
        assert_eq!(json(&HeroStateView::WatchdogGaveUp), "\"WATCHDOG_GAVE_UP\"");
        assert_eq!(json(&HeroStateView::Paused), "\"PAUSED\"");
        assert_eq!(json(&HeroStateView::CertNotTrusted), "\"CERT_NOT_TRUSTED\"");
        assert_eq!(
            json(&HeroStateView::FiltersDegraded),
            "\"FILTERS_DEGRADED\""
        );
        assert_eq!(json(&HeroStateView::Protected), "\"PROTECTED\"");
    }

    #[test]
    fn admin_status_response_round_trips_the_new_hero_state_field() {
        // A JSON body carrying `hero_state` decodes; the field survives the
        // round trip. (Guards the wire contract `dnsqb-tray`/`dnsqb-watcher`
        // read.)
        let json = serde_json::json!({
            "hero_state": "PAUSED",
            "active_providers": [],
            "timeout_mode": "fail_open",
            "timeout_ms": 2000,
            "serve_baseline_when_filters_unreachable": false,
            "network": "ONLINE",
            "paused": true,
            "baseline_endpoint": "PRIMARY",
            "port": 8443,
            "stats": {
                "total": 0, "blocked": 0, "degraded_window": 0, "degraded_events": 0,
                "in_flight": 0, "rejected_connections": 0, "active_connections": 0
            },
            "watchdog": null,
            "persisted": true,
            "encrypted_persistence": { "query_log": false, "cache": false },
            "rating_filter": {
                "enabled": false, "active": false, "lists": [],
                "available_lists": [], "loaded": []
            }
        });
        let parsed: AdminStatusResponse = match serde_json::from_value(json) {
            Ok(parsed) => parsed,
            Err(err) => panic!("must decode: {err}"),
        };
        assert_eq!(parsed.hero_state, HeroStateView::Paused);
        // Wave 3 (schema 7): fields an older service never sends fall back to
        // their safe zero — no autostart row, no last-query time.
        assert_eq!(parsed.startup_task, super::StartupTaskView::Unknown);
        assert_eq!(parsed.stats.last_query_unix_ms, None);
    }

    #[test]
    fn category_state_is_partial_when_some_but_not_all_voters_enabled() {
        let entries = [
            entry(Category::Security, true),
            entry(Category::Security, false),
        ];
        let views = category_filter_views(&entries);
        let security = views
            .iter()
            .find(|v| v.category == Category::Security)
            .map(|v| v.state);
        assert_eq!(security, Some(CategoryToggleState::Partial));
    }

    #[test]
    fn category_state_is_off_when_no_voters_or_all_disabled() {
        // All-disabled → Off.
        let all_off = [entry(Category::AdsTrackers, false)];
        assert_eq!(
            category_filter_views(&all_off)
                .iter()
                .find(|v| v.category == Category::AdsTrackers)
                .map(|v| v.state),
            Some(CategoryToggleState::Off)
        );
        // No voter at all → Off, and every category is still present in order.
        let views = category_filter_views(&[]);
        assert_eq!(views.len(), 3);
        assert!(views.iter().all(|v| v.state == CategoryToggleState::Off));
        assert_eq!(
            views.iter().map(|v| v.category).collect::<Vec<_>>(),
            vec![
                Category::Security,
                Category::AdsTrackers,
                Category::AdultContent
            ]
        );
    }

    #[test]
    fn category_state_is_on_when_every_configured_voter_is_enabled() {
        let entries = [
            entry(Category::Security, true),
            entry(Category::Security, true),
        ];
        assert_eq!(
            category_filter_views(&entries)
                .iter()
                .find(|v| v.category == Category::Security)
                .map(|v| v.state),
            Some(CategoryToggleState::On)
        );
    }

    #[test]
    fn master_switch_targets_excludes_a_category_with_no_configured_voter() {
        // The adult-opt-in guard: with only Security + Ads voters, a bulk
        // "master switch" flip must never touch ADULT_CONTENT.
        let entries = [
            entry(Category::Security, true),
            entry(Category::AdsTrackers, false),
        ];
        let targets = master_switch_targets(&entries);
        assert_eq!(targets, vec![Category::Security, Category::AdsTrackers]);
        assert!(!targets.contains(&Category::AdultContent));
    }

    #[test]
    fn master_switch_targets_includes_a_category_whose_voters_are_all_disabled() {
        // The guard keys on "configured", not "enabled" — a category the user
        // added but turned off is still a legitimate master-switch target.
        let entries = [entry(Category::AdultContent, false)];
        assert_eq!(
            master_switch_targets(&entries),
            vec![Category::AdultContent]
        );
    }
}

/// T-205 (finding 3-A) — the `/admin/*` DTO contract is now versioned and
/// forward-compatible: a newer consumer decoding an older service's response
/// falls back to safe zeros on additive fields instead of a hard decode
/// error, and `schema_version` carries the signal to rebuild.
#[cfg(test)]
mod dto_versioning_tests {
    use super::{
        AdminStatusResponse, BaselineEndpointView, BlocklistBundlesStatusView,
        EncryptedPersistenceView, HeroStateView, NetworkStatusView, ProvidersResponse,
        RatingFilterStatusView,
    };

    /// The fields the contract has carried since Ф1 (T-52) — no `#[serde(default)]`,
    /// their absence still means "this isn't an [`AdminStatusResponse`]".
    fn load_bearing_status_json() -> serde_json::Value {
        serde_json::json!({
            "active_providers": [],
            "timeout_mode": "fail_open",
            "timeout_ms": 2000,
            "port": 8443,
            "stats": {
                "total": 0, "blocked": 0, "degraded_window": 0, "degraded_events": 0,
                "in_flight": 0, "rejected_connections": 0, "active_connections": 0
            },
            "persisted": true
        })
    }

    #[test]
    fn admin_status_response_decodes_with_every_additive_field_absent() {
        let parsed: AdminStatusResponse = match serde_json::from_value(load_bearing_status_json()) {
            Ok(parsed) => parsed,
            Err(err) => panic!("a pre-versioning response must still decode: {err}"),
        };
        assert_eq!(parsed.schema_version, 0, "absent ⇒ 0, the rebuild signal");
        assert_eq!(parsed.hero_state, HeroStateView::Protected);
        // Wave 3 (schema 7): fields an older service never sends fall back to
        // their safe zero — no autostart row, no last-query time.
        assert_eq!(parsed.startup_task, super::StartupTaskView::Unknown);
        assert_eq!(parsed.stats.last_query_unix_ms, None);
        assert_eq!(parsed.network, NetworkStatusView::Online);
        assert_eq!(parsed.baseline_endpoint, BaselineEndpointView::Primary);
        assert!(!parsed.paused);
        // T-286: a pre-consent service has no gate and already sends domains.
        assert!(parsed.domain_sharing_consent.is_given());
        assert_eq!(parsed.watchdog, None);
        assert!(!parsed.serve_baseline_when_filters_unreachable);
        assert_eq!(
            parsed.encrypted_persistence,
            EncryptedPersistenceView::default()
        );
        assert_eq!(parsed.rating_filter, RatingFilterStatusView::default());
        assert_eq!(
            parsed.blocklist_bundles,
            BlocklistBundlesStatusView::default()
        );
    }

    #[test]
    fn admin_status_response_still_rejects_a_missing_load_bearing_field() {
        let mut json = load_bearing_status_json();
        json.as_object_mut()
            .unwrap_or_else(|| panic!("fixture is an object"))
            .remove("stats");
        assert!(
            serde_json::from_value::<AdminStatusResponse>(json).is_err(),
            "an absent load-bearing field is a real error, not a defaulted zero"
        );
    }

    #[test]
    fn admin_status_response_round_trips_the_schema_version() {
        let mut json = load_bearing_status_json();
        json.as_object_mut()
            .unwrap_or_else(|| panic!("fixture is an object"))
            .insert("schema_version".to_string(), serde_json::json!(7));
        let parsed: AdminStatusResponse = match serde_json::from_value(json) {
            Ok(parsed) => parsed,
            Err(err) => panic!("must decode: {err}"),
        };
        assert_eq!(parsed.schema_version, 7);
    }

    #[test]
    fn providers_response_decodes_without_the_t204_fields() {
        let json = serde_json::json!({
            "active": [],
            "available_presets": [],
            "third_party_count": 1,
            "filtering_active": false,
            "persisted": true
        });
        let parsed: ProvidersResponse = match serde_json::from_value(json) {
            Ok(parsed) => parsed,
            Err(err) => panic!("a pre-T-204 providers response must still decode: {err}"),
        };
        assert!(parsed.category_states.is_empty());
        assert!(parsed.master_switch_targets.is_empty());
    }
}

// T-274 tripwire: the system-store fallback is not reproducible in CI (that
// needs a cert in the user Root store), so this guards the one call that
// brought it back.
#[cfg(test)]
mod pin_tripwire {
    #[test]
    fn admin_client_never_adds_a_root_on_top_of_the_system_store() {
        let source = include_str!("admin.rs");
        let needle = [".add_root", "_certificate("].concat();
        assert!(
            !source.contains(&needle),
            "AdminClient must pin with tls_certs_only (T-274)"
        );
    }
}
