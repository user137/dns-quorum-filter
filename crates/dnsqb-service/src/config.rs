//! Persisted resolver config: port, timeout mode/duration, whether quorum
//! voters are enabled at all (T-144). Mirrors `overrides.rs`'s own load
//! pattern closely (`ResolverConfigFile`/`ConfigError`/`load`).
//!
//! On-disk format is TOML (T-145, superseding T-144's JSON) — chosen over
//! JSON specifically for comment support, closer to the `ssh_config`/`my.cnf`
//! hand-editable style than JSON allows. `ConfigError::Toml` carries only a
//! [`ParseLocation`] (error kind, line, column), never `toml::de::Error`
//! itself (T-252): its `Display` quotes the offending line and serde's
//! message echoes the offending value, and a custom provider URL can carry
//! an account id (e.g. `https://<id>.dns.nextdns.io/dns-query`).
//!
//! Per-provider toggling (T-148) reuses `quorum::EnabledProviders` directly
//! as this struct's `providers` field, rather than a parallel config-only
//! copy — a second type here could drift from what `quorum::resolve`
//! actually honors, the exact footgun T-41's own `Voters` design note
//! originally flagged (a config subset nothing downstream reads). Category
//! toggling (UI-SPEC.md §3.4, beyond the two Phase-1 providers) stays a
//! later-phase gap — this module only persists what `resolve()` can act on
//! today.
//!
//! `save()` (T-52) is this file's first writer — `admin.rs`'s
//! `POST /admin/config` handler calls it to persist a live-applied change.
//! `overrides.toml` (T-37) still has none — no writer and no watcher there
//! yet (T-46/T-47), so *that* sibling file keeps the "load once at startup,
//! no live-reload" precedent this module used to share with it in full.
//!
//! `[geoip]` (T-76, SPEC.md §3.5) is the `GeoIP` blocked-country list —
//! validated (uppercase, two ASCII letters) at load, same "hand-edited file,
//! loud error not a silent no-op" discipline every other field here already
//! has (see [`ConfigError::InvalidCountryCode`]). `dispatch.rs`'s two
//! config-writing routes that predate a dedicated editor for this field
//! still have to read and echo its current value back on every save, or an
//! unrelated `providers`/`timeout`/cache-config change would silently wipe a
//! hand-edited country list, same cross-field-read requirement
//! `AppState::persist_lock`'s own doc comment already documents for
//! `providers`/`timeout_mode`/`cache`. `validate_country_code` itself is
//! `pub(crate)` as of T-77 — `dispatch.rs`'s new `/admin/geoip/*` add/remove
//! routes reuse this exact check rather than a second copy, the same "one
//! validating constructor" precedent `cache::CacheConfig::from_secs`
//! already set (T-153).

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::blocklist_download::BLOCKLIST_SOURCES;
use crate::cache::CacheConfig;
use crate::jobs::{JobIntervals, Tunable};
use crate::query_log::LogRetention;
use crate::timeout::TimeoutMode;
use crate::topn_download::AVAILABLE_TOPN_LISTS;
use crate::upstream::{
    builtin_preset, is_valid_provider_id, validate_provider_url, BlockSignature, Category,
    ProviderEntry, ProviderSpec,
};

/// Where and how `resolver_config.toml` failed to parse (T-252) — the error
/// kind, line, and column only. `toml::de::Error`'s `Display` quotes the
/// offending line and its `message()` echoes the offending value (serde's
/// `invalid type: string "..."`), so neither is kept: this type is
/// structurally incapable of carrying file content into a log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseLocation {
    kind: ParseErrorKind,
    line_column: Option<(usize, usize)>,
}

/// Closed classification of a `toml`/serde parse-error message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseErrorKind {
    UnknownField,
    MissingField,
    DuplicateField,
    InvalidType,
    InvalidValue,
    UnknownVariant,
    Other,
}

impl ParseLocation {
    fn from_toml_error(err: &toml::de::Error, raw: &str) -> Self {
        let message = err.message();
        let kind = [
            ("unknown field", ParseErrorKind::UnknownField),
            ("missing field", ParseErrorKind::MissingField),
            ("duplicate field", ParseErrorKind::DuplicateField),
            ("invalid type", ParseErrorKind::InvalidType),
            ("invalid value", ParseErrorKind::InvalidValue),
            ("unknown variant", ParseErrorKind::UnknownVariant),
        ]
        .into_iter()
        .find(|(prefix, _)| message.starts_with(prefix))
        .map_or(ParseErrorKind::Other, |(_, kind)| kind);
        let line_column = err
            .span()
            .and_then(|span| raw.get(..span.start))
            .map(|before| {
                let line = before.matches('\n').count() + 1;
                let column = before
                    .rsplit('\n')
                    .next()
                    .map_or(0, |last| last.chars().count())
                    + 1;
                (line, column)
            });
        Self { kind, line_column }
    }
}

impl fmt::Display for ParseLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let kind = match self.kind {
            ParseErrorKind::UnknownField => "unknown field",
            ParseErrorKind::MissingField => "missing field",
            ParseErrorKind::DuplicateField => "duplicate field",
            ParseErrorKind::InvalidType => "invalid type",
            ParseErrorKind::InvalidValue => "invalid value",
            ParseErrorKind::UnknownVariant => "unknown variant",
            ParseErrorKind::Other => "syntax or structure error",
        };
        match self.line_column {
            Some((line, column)) => write!(f, "{kind} at line {line}, column {column}"),
            None => write!(f, "{kind} (location unknown)"),
        }
    }
}

/// Errors loading the resolver config.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Failed to read or write the file (anything other than "file does not
    /// exist" on read — a missing file is `Ok`, see [`ResolverConfig::load`]).
    #[error("failed to read or write resolver config file: {0}")]
    Io(#[source] io::Error),
    /// The file's contents are not valid TOML in the expected shape. See
    /// [`ParseLocation`] for why no text from the file is carried (T-252).
    #[error("failed to parse resolver config TOML: {0}")]
    Toml(ParseLocation),
    /// [`ResolverConfig::save`] failed to serialize the config to TOML. Not
    /// expected to ever actually happen for this struct's field types (no
    /// non-representable floats, no map keys), but `toml::to_string` returns
    /// a real `Result`, so this variant exists rather than an `unwrap`
    /// (forbidden, `#![deny(clippy::unwrap_used)]`).
    #[error("failed to serialize resolver config to TOML: {0}")]
    TomlSerialize(#[source] toml::ser::Error),
    /// `port` was `0` — `bind_listener(0)` would bind an OS-chosen ephemeral
    /// port, exactly the silent dynamic-port behavior SPEC.md §1 forbids for
    /// the real listener (Three safety legs, user safety: a browser
    /// re-pointed at a fixed port would silently stop working on the next
    /// restart, with no obvious cause).
    #[error("port must not be 0 - a dynamic port would break manual browser configuration")]
    ZeroPort,
    /// `timeout_ms` was `0` — every voter would time out instantly, so every
    /// query SERVFAILs and filtering silently degrades to "the internet
    /// looks down" with no indication why (Three safety legs, user safety).
    #[error("timeout_ms must not be 0 - every query would time out instantly")]
    ZeroTimeout,
    /// `[limits] max_concurrent_connections` was `0` (T-169, SPEC.md §1.1) — a
    /// zero cap rejects every connection, so the service would be reachable by
    /// nothing and filtering silently stops working with no cause shown (Three
    /// safety legs, user safety), the same discipline `ZeroPort`/`ZeroTimeout`
    /// apply.
    #[error(
        "[limits] max_concurrent_connections must not be 0 - the service would reject every connection"
    )]
    ZeroMaxConnections,
    /// `[limits] max_concurrent_connections` exceeded
    /// [`MAX_CONCURRENT_CONNECTIONS_CEILING`] (T-169) — a multi-million cap is
    /// effectively "no limit at all", which is not the backstop SPEC.md §1.1
    /// asks for; rejected loudly rather than silently behaving as unbounded.
    #[error(
        "[limits] max_concurrent_connections must not exceed {MAX_CONCURRENT_CONNECTIONS_CEILING} - \
         a value that large is effectively no cap at all"
    )]
    MaxConnectionsTooLarge,
    /// `[limits] handshake_timeout_ms` was `0` (T-169) — every connection's
    /// TLS handshake would time out instantly, so nothing could ever connect.
    #[error("[limits] handshake_timeout_ms must not be 0 - every TLS handshake would time out instantly")]
    ZeroHandshakeTimeout,
    /// `[limits] idle_timeout_ms` was `0` (T-169) — every connection would be
    /// dropped before it could send its first request.
    #[error(
        "[limits] idle_timeout_ms must not be 0 - every connection would be dropped before its first request"
    )]
    ZeroIdleTimeout,
    /// The file exceeds [`MAX_CONFIG_FILE_SIZE`] — rejected before being read
    /// into memory (SPEC.md §8.1: "ліміт розміру, не необмежена алокація"),
    /// not after.
    #[error("resolver config file exceeds the {MAX_CONFIG_FILE_SIZE}-byte size limit")]
    TooLarge,
    /// The file exists but is empty or whitespace-only (хвиля 13b, DECISIONS.md
    /// 2026-10-04): a loud error, not a silent reset to defaults — with atomic
    /// saves (ARCH-01) no writer of this project leaves such a file, so it is
    /// damage. A comments-only file is still a valid all-defaults config; a
    /// missing file is still the first-run default.
    #[error("resolver config file is empty")]
    Empty,
    /// The `[cache]` table's `clamp_min_secs` exceeds `clamp_max_secs`
    /// (T-153) — rejected at load, same as `ZeroPort`/`ZeroTimeout` above,
    /// rather than constructing a `CacheConfig` that would later make
    /// `cache::clamp_ttl`'s own `Ord`-based clamp panic on every query. See
    /// `cache::CacheConfig::from_secs`, the single validated path this and
    /// the admin-channel write handler both go through.
    #[error("cache config clamp_min_secs must not exceed clamp_max_secs")]
    CacheClampMinExceedsMax,
    /// A `[cache]` value is above its cap (T-256, `cache::MAX_TTL_SECS` and
    /// siblings) — before the cap, a value near `u64::MAX` panicked on every
    /// cache insert. Names the key and the cap only, never the value (T-252).
    #[error("cache config {field} must not exceed {max}")]
    CacheValueTooLarge {
        /// The `[cache]` key.
        field: &'static str,
        /// The largest accepted value.
        max: u64,
    },
    /// The `[geoip]` table's `blocked_countries` contains an entry that
    /// isn't exactly two ASCII letters (T-76) — rejected at load rather than
    /// silently stored and matching nothing: `"RUS"` or `"Ukraine"` would
    /// never equal any `GeoipReader::country` result (SPEC.md §3.5's country
    /// codes are ISO 3166-1 alpha-2), leaving the operator believing
    /// filtering is active for a country it can never actually match — the
    /// same "hand-edited file, loud error not a silent no-op" discipline
    /// `ZeroPort`/`ZeroTimeout` already apply. The code itself, not a
    /// domain name, so a payload here carries no "no domain names in
    /// service logs" risk.
    #[error("blocked country code {0:?} is not a valid two-letter ISO 3166-1 alpha-2 code")]
    InvalidCountryCode(String),
    /// A legacy `[providers]` table (the pre-T-72 `quad9`/`adguard` bools)
    /// was found — hard cutover, same as T-144/T-145/T-148's own format
    /// changes: the operator must migrate to `[[providers]]` array-of-tables.
    #[error(
        "found a legacy [providers] table - since T-72 the format is an array of tables: \
         [[providers]] with id/enabled (and url/display_name/category for a custom entry)"
    )]
    LegacyProvidersTable,
    /// Two `[[providers]]` entries share an `id` (T-72). A provider id is
    /// this service's own config, not a domain name — safe to echo.
    #[error("duplicate provider id {0:?} in [[providers]]")]
    DuplicateProviderId(String),
    /// A `[[providers]]` `id` isn't lowercase `[a-z0-9-]{{1,64}}` (T-72).
    #[error("provider id {0:?} must be lowercase letters, digits, and hyphens (1-64 chars)")]
    InvalidProviderId(String),
    /// A `[[providers]]` entry whose `id` isn't a built-in preset is missing
    /// a required field (`url`, `display_name`, or `category`) (T-72).
    #[error("custom provider {0:?} needs url, display_name, and category")]
    IncompleteCustomProvider(String),
    /// A `[[providers]]` `url` failed [`validate_provider_url`] (T-72) —
    /// payload is the entry's `id`, never the URL (which can embed a
    /// per-account profile id).
    #[error("provider {0:?} has an invalid or non-public DoH URL")]
    InvalidProviderUrl(String),
    /// A built-in preset `id` carried a `url`/`category`/`block_signature`
    /// that disagrees with the preset table (T-72) — reject rather than
    /// silently letting the file override a shipped preset's endpoint.
    #[error("provider {0:?} is a built-in preset - do not override its url/category/signature")]
    BuiltinPresetOverride(String),
    /// A `[rating_filter]` `lists` entry isn't shaped like a two-letter code
    /// or the literal `"global"` (T-124/T-126, SPEC.md §5.3) — a `"uka"`
    /// typo. Rejected at load for the same reason as
    /// [`ConfigError::InvalidCountryCode`]. A country code, not a domain
    /// name — safe to echo.
    #[error("[rating_filter] list {0:?} is not a two-letter country code or \"global\"")]
    InvalidRatingFilterList(String),
    /// A `[rating_filter]` `lists` entry is well-formed but names no
    /// distributed zone list — it isn't in
    /// [`crate::topn_download::AVAILABLE_TOPN_LISTS`] (T-127, DECISIONS.md
    /// 2026-09-10). `topn_updater` downloads from a fixed URL, so such a code
    /// could only ever be permanent inert Fork B (`enabled`, nothing to
    /// load); a loud rejection beats a config that loads and silently never
    /// filters. Safe to echo.
    #[error("[rating_filter] list {0:?} is not a distributed zone list")]
    UnknownRatingFilterList(String),
    /// A `[blocklist_bundles]` `sources` entry names no published bundle
    /// source (T-218 Фаза 7, Батч 7.3) — not one of
    /// [`crate::blocklist_download::BLOCKLIST_SOURCES`]'s ids. Payload is a
    /// source id (`"hagezi-multi-pro"`), never a domain name — safe to echo,
    /// same class as [`ConfigError::UnknownRatingFilterList`].
    #[error("[blocklist_bundles] source {0:?} is not a published bundle source")]
    UnknownBlocklistBundleSource(String),
    /// A `[cctld_block] blocked_codes` entry isn't exactly two ASCII letters
    /// (T-115, SPEC.md §5.2) — same "hand-edited file, loud error not a
    /// silent no-op" discipline as [`ConfigError::InvalidCountryCode`], the
    /// closest sibling field. The code itself, not a domain name — safe to
    /// echo.
    #[error("[cctld_block] code {0:?} is not a valid two-letter TLD code")]
    InvalidCctldCode(String),
    /// `[local_forwarder] server` refused (T-305 batch 4). The reason only,
    /// never the value.
    #[error("[local_forwarder] server: {0}")]
    InvalidLocalForwarderServer(&'static str),
    /// A `[local_forwarder] suffixes` entry refused (T-305 batch 4). Its
    /// position and the reason, never the entry: it is a domain name.
    #[error("[local_forwarder] suffixes entry {index}: {reason}")]
    InvalidLocalForwarderSuffix {
        /// Zero-based position in the list.
        index: usize,
        /// Why it was refused.
        reason: &'static str,
    },
    /// More `[local_forwarder] suffixes` than
    /// `local_forward::MAX_LOCAL_SUFFIXES` (T-305 batch 4).
    #[error("[local_forwarder] has more than {max} suffixes")]
    TooManyLocalForwarderSuffixes {
        /// The limit.
        max: usize,
    },
    /// `[admin] port` was `0` (T-305 batch 5b).
    #[error("[admin] port must not be 0")]
    ZeroAdminPort,
    /// `[admin] port` equals `port` (T-305 batch 5b). Checked only where the
    /// admin listener runs ([`ResolverConfig::check_admin_port`]): the desktop
    /// app has none, so its `port` may be anything.
    #[error("[admin] port {0} is also the DoH port; give the admin listener its own port")]
    AdminPortIsDohPort(u16),
    /// A `[lan] listen` entry refused (T-305 batch 6). Named by position,
    /// never echoed: the entry may be a host name, and service logs carry
    /// no domains.
    #[error("[lan] listen entry {index}: {reason}")]
    InvalidLanListen {
        /// The entry's position, counting from 1.
        index: usize,
        /// Why it was refused.
        reason: &'static str,
    },
    /// A `[lan] allow_from` entry refused (T-305 batch 6), by position.
    #[error("[lan] allow_from entry {index}: {reason}")]
    InvalidLanAllowFrom {
        /// The entry's position, counting from 1.
        index: usize,
        /// Why it was refused.
        reason: &'static str,
    },
    /// More `[lan]` entries than allowed (T-305 batch 6).
    #[error("[lan] {field} has more than {max} entries")]
    TooManyLanEntries {
        /// `"listen"` or `"allow_from"`.
        field: &'static str,
        /// The limit.
        max: usize,
    },
    /// `[lan] listen` without `allow_from` (T-305 batch 6): there is no
    /// default, an open resolver is never the fallback.
    #[error("[lan] listen is set but allow_from is empty; list the networks that may query")]
    LanListenWithoutAllowFrom,
    /// `[lan] doh_port` / `dot_port` refused (T-312).
    #[error("[lan] {field} {reason}")]
    InvalidLanPort {
        /// Which field.
        field: &'static str,
        /// Why.
        reason: &'static str,
    },
    /// `[local_forwarder] server` is one of our own `[lan] listen` addresses
    /// on port 53 (T-305 batch 6): it would forward to itself.
    #[error("[local_forwarder] server is one of this service's own [lan] listen addresses")]
    LocalForwarderIsLanListener,
    /// `[local_forwarder] suffixes` given without a `server` (T-305 batch 4):
    /// those names would silently stay unanswerable.
    #[error("[local_forwarder] suffixes are set but server is not")]
    LocalForwarderWithoutServer,
    /// A `[jobs]` interval outside its task's bounds (T-318).
    #[error("[jobs] {key} must be between {min_secs} and {max_secs} seconds")]
    JobIntervalOutOfRange {
        /// The `[jobs]` key.
        key: &'static str,
        /// The shortest accepted interval.
        min_secs: u64,
        /// The longest accepted interval.
        max_secs: u64,
    },
    /// A `[personal_zone]` `*_window_days` field was `0` or exceeded
    /// [`MAX_PERSONAL_ZONE_WINDOW_DAYS`] (T-138, Батч 4.5) — `0` would make
    /// every inclusion check vacuously empty, and an unbounded value would
    /// make `personal_zone_stats::PersonalZoneStats`'s per-domain ring grow
    /// without the provable bound its own module doc asks for.
    #[error("[personal_zone] {field} must be between 1 and {MAX_PERSONAL_ZONE_WINDOW_DAYS} days")]
    PersonalZoneWindowOutOfRange {
        /// Which field failed — `"frequency_window_days"` or
        /// `"regularity_window_days"`, never a domain name.
        field: &'static str,
    },
    /// `[personal_zone] frequency_top_n` was `0` (T-138) — the frequency
    /// criterion would never include anything, silently disabling half of
    /// SPEC.md §5.1.1's union.
    #[error("[personal_zone] frequency_top_n must not be 0")]
    ZeroPersonalZoneFrequencyTopN,
    /// `[personal_zone] regularity_min_days` was `0` or exceeded
    /// `regularity_window_days` (T-138) — `0` would count every domain as
    /// "regular", and a `min_days` above the window it's measured over could
    /// never be satisfied by construction.
    #[error("[personal_zone] regularity_min_days must be between 1 and regularity_window_days")]
    PersonalZoneRegularityMinOutOfRange,
}

/// Upper bound on `resolver_config.toml`'s on-disk size, checked in
/// [`ResolverConfig::load`] before any of it is read into memory — reachable
/// live via `POST /admin/reset` (T-149), not just at startup. A separate,
/// much smaller constant than `overrides::MAX_OVERRIDES_FILE_SIZE`
/// deliberately, not a shared one — this file holds a handful of scalar
/// fields plus two small nested tables (`[providers]`, T-148; `[cache]`,
/// T-153), not an open-ended domain list, so 64 KiB (the same order of
/// magnitude as `dispatch::MAX_MESSAGE_SIZE`) is already generous for even a
/// heavily hand-commented file.
pub(crate) const MAX_CONFIG_FILE_SIZE: u64 = 64 * 1024;

/// Upper bound on `[limits] max_concurrent_connections` (T-169). Sits far
/// below `tokio::sync::Semaphore::MAX_PERMITS` (`usize::MAX >> 3`), so
/// `admission::ConnectionGate::new` can never panic on a value that passed
/// [`ResolverConfig::load`]; the real reason for the check is that a
/// multi-million cap is silently indistinguishable from "no cap at all", and
/// SPEC.md §1.1's backstop only means something as a bounded number.
pub(crate) const MAX_CONCURRENT_CONNECTIONS_CEILING: u32 = 1_000_000;

/// The `[limits]` table (T-169, SPEC.md §1.1) — the connection-admission
/// backstop and the two deadlines that stop a bare cap from itself becoming a
/// slow-loris `DoS`. Every field is `Copy`, so this type is `Copy` too (like
/// [`crate::cache::CacheConfig`]); [`ResolverConfig`] stays `Clone`-only
/// because of `geoip.blocked_countries`, never this table. The live type
/// holds real [`Duration`]s; [`LimitsConfigFile`] is the `_ms`-integer
/// on-disk shape, the same split `timeout_ms` ↔ the live `TimeoutConfig`
/// already uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LimitsConfig {
    /// Ceiling on concurrently-served connections
    /// (`admission::ConnectionGate`). A connection past this is closed at the
    /// TCP layer *before* TLS, never queued (SPEC.md §1.1). A generous
    /// backstop against pathological accumulation, not a throughput throttle
    /// — the load test held 3000 fresh connections with linear latency and
    /// zero failures (PERFORMANCE.md). `0` and anything above
    /// [`MAX_CONCURRENT_CONNECTIONS_CEILING`] are rejected at load.
    pub max_concurrent_connections: u32,
    /// Deadline for a connection to finish its TLS handshake after being
    /// accepted (`tokio::time::timeout` around `acceptor.accept`). A peer that
    /// opens TCP and never sends a `ClientHello` is dropped here instead of
    /// holding an admission permit indefinitely.
    pub handshake_timeout: Duration,
    /// Idle/read deadline on a served connection — the HTTP/1 header-read
    /// timeout and the base for the HTTP/2 keep-alive PING interval. A peer
    /// that completes the handshake but never sends a request is dropped here.
    pub idle_timeout: Duration,
}

impl Default for LimitsConfig {
    /// Deliberately generous (SPEC.md §1.1 — "щедро"): the cap is a backstop,
    /// and on a loopback link a real TLS handshake is milliseconds, so the
    /// deadlines only ever fire on a genuinely stalled peer.
    fn default() -> Self {
        Self {
            max_concurrent_connections: 4096,
            handshake_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(30),
        }
    }
}

/// `Duration` → whole milliseconds as `u32`, saturating (T-169). Only ever
/// applied to values that originated as a `u32` millisecond count in
/// [`LimitsConfig`] (from [`ResolverConfig::load`] or [`LimitsConfig::default`]),
/// so the saturation branch is unreachable in practice — it exists because
/// `Duration::as_millis` returns `u128` and `#![deny(clippy::unwrap_used)]`
/// forbids the obvious cast.
fn duration_as_millis_u32(value: Duration) -> u32 {
    u32::try_from(value.as_millis()).unwrap_or(u32::MAX)
}

/// The `[geoip]` table's live-relevant contents (T-76 — SPEC.md §3.5):
/// which countries a resolved IP must never match. `Vec<String>`, not
/// `Copy` (unlike `EnabledProviders`/`CacheConfig`) — that's why
/// [`ResolverConfig`] itself lost its own `Copy` derive at this task; see
/// that type's own doc comment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoipConfig {
    /// Already-validated, uppercased two-letter ISO 3166-1 alpha-2 codes
    /// (see [`ConfigError::InvalidCountryCode`]) — empty by default, SPEC.md
    /// §3.5's own stated default: an opt-in list, not a default policy.
    pub blocked_countries: Vec<String>,
}

/// The `[rating_filter]` table (T-124/T-126, SPEC.md §5.3) — the opt-in
/// availability-zone "bubble". `Vec<String>`, like [`GeoipConfig`], so
/// [`ResolverConfig`] stays `Clone`-not-`Copy`.
///
/// **Default is off, mandatory** (SPEC.md §5.3, Відкриті питання п.8): an
/// enabled-out-of-the-box mode that blocks almost the whole internet is an
/// unacceptable surprise. An `enabled = true` with an empty (or
/// not-yet-downloaded) `lists` is **not** a load error — the filter is
/// simply inert until at least one list is present (same "graceful, warn,
/// don't brick a hand-edited file" posture as `GeoIP`'s `reader: None`
/// before the first successful fetch).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RatingFilterConfig {
    /// Whether the rating filter runs as pipeline step 5 (SPEC.md §5.3).
    /// Default `false`.
    pub enabled: bool,
    /// The availability-zone lists whose union forms the bubble — validated
    /// lowercase two-letter country codes and/or the literal `"global"`
    /// (see [`ConfigError::InvalidRatingFilterList`]), deduplicated, order
    /// preserved. Empty by default.
    pub lists: Vec<String>,
}

/// Upper bound on `[personal_zone] frequency_window_days` /
/// `regularity_window_days` (T-138, Батч 4.5) — the provable cap on
/// `personal_zone_stats::PersonalZoneStats`'s per-domain ring length (see
/// that module's own `MAX_TRACKED_DOMAINS` doc for the sibling bound on
/// domain *count*; this is the bound on how far back one domain's history
/// reaches).
pub(crate) const MAX_PERSONAL_ZONE_WINDOW_DAYS: u32 = 90;

/// The `[personal_zone]` table (T-138, Батч 4.5, SPEC.md §5.1.1) — the
/// fourth, personal-learned availability-zone source. `Copy`, like
/// [`LimitsConfig`] — every field is a plain number/bool.
///
/// **Default is off, mandatory, same as [`RatingFilterConfig`]** (SPEC.md
/// §5.3 п.8): enabling personal learning is a separate, higher-privacy-tier
/// opt-in from the rating filter itself, never implied by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersonalZoneConfig {
    /// Whether already-ALLOW-and-Quorum-passed traffic is aggregated into
    /// the personal zone (SPEC.md §5.1.1). Default `false`.
    pub enabled: bool,
    /// The rolling window (days) the frequency criterion ranks over.
    pub frequency_window_days: u32,
    /// How many top-ranked-by-frequency domains qualify.
    pub frequency_top_n: u32,
    /// The rolling window (days) the regularity criterion counts distinct
    /// visited days over.
    pub regularity_window_days: u32,
    /// Minimum distinct visited days (out of `regularity_window_days`) for
    /// the regularity criterion to qualify a domain.
    pub regularity_min_days: u32,
}

impl Default for PersonalZoneConfig {
    /// SPEC.md §5.1.1 names the two criteria but not their exact
    /// thresholds — these are a reasonable starting point (a month of
    /// frequency ranking, two weeks of regularity, visiting on a third of
    /// those days), not a value pinned by the spec text itself.
    fn default() -> Self {
        Self {
            enabled: false,
            frequency_window_days: 30,
            frequency_top_n: 200,
            regularity_window_days: 14,
            regularity_min_days: 5,
        }
    }
}

/// Validates a `[personal_zone]` table's numeric fields (T-138) — `enabled`
/// needs no validation. Mirrors [`validate_rating_filter_lists`]'s "loud
/// error on a hand-edited mistake, not a silent no-op" discipline.
fn validate_personal_zone(
    file: &PersonalZoneConfigFile,
) -> Result<PersonalZoneConfig, ConfigError> {
    let window_ok = |days: u32| (1..=MAX_PERSONAL_ZONE_WINDOW_DAYS).contains(&days);
    if !window_ok(file.frequency_window_days) {
        return Err(ConfigError::PersonalZoneWindowOutOfRange {
            field: "frequency_window_days",
        });
    }
    if !window_ok(file.regularity_window_days) {
        return Err(ConfigError::PersonalZoneWindowOutOfRange {
            field: "regularity_window_days",
        });
    }
    if file.frequency_top_n == 0 {
        return Err(ConfigError::ZeroPersonalZoneFrequencyTopN);
    }
    if file.regularity_min_days == 0 || file.regularity_min_days > file.regularity_window_days {
        return Err(ConfigError::PersonalZoneRegularityMinOutOfRange);
    }
    Ok(PersonalZoneConfig {
        enabled: file.enabled,
        frequency_window_days: file.frequency_window_days,
        frequency_top_n: file.frequency_top_n,
        regularity_window_days: file.regularity_window_days,
        regularity_min_days: file.regularity_min_days,
    })
}

/// The `[blocklist_bundles]` table (T-218 Фаза 7, Батч 7.3, SPEC.md §5 step 2
/// extension) — the opt-in public blocklist-bundle layer alongside quorum.
///
/// **Default off** (SPEC.md §5.3 п.8's "opt-in, mandatory" posture, same as
/// [`RatingFilterConfig`]/[`PersonalZoneConfig`]). **`sources` is
/// `Option<Vec<String>>`, not a plain `Vec` like [`RatingFilterConfig::lists`]
/// — deliberately, after two rounds of advisor review (Батч 7.3):**
///
/// - Round 1: Артборд F (`mockups/gui-dashboard.html`) shows every source
///   checked immediately on enable, so a hand-edited `enabled = true` with no
///   `sources` key must behave the same way, not silently filter nothing (the
///   footgun a plain empty-by-default `Vec`, mirroring `rating_filter.lists`,
///   would create here).
/// - Round 2: resolving "no key present" to a concrete list of every
///   *current* `BLOCKLIST_SOURCES` id at load time, then writing that
///   resolved list back out on the next [`ResolverConfig::save`] (any of
///   `dispatch.rs`'s 5 write sites, not just a blocklist-bundle-specific
///   route), freezes a snapshot of *today's* id set into the file — a source
///   removed or renamed later (this project already did that once, dropping
///   `HaGeZi`'s Most Abused TLDs in Батч 7.1) then fails
///   [`validate_blocklist_bundle_sources`] on the *next* load for every
///   install that ever triggered a save, even ones that never touched
///   `[blocklist_bundles]` themselves.
///
/// **`None` therefore means "track every currently-published source",
/// resolved fresh each time it's consulted — never frozen by a save.**
/// `Some(ids)` is an explicit operator-chosen subset (still validated per
/// [`ConfigError::UnknownBlocklistBundleSource`] — an explicit choice is held
/// to the normal "hand-edit typo is a loud error" standard); `Some(vec![])`
/// is a valid, explicitly-inert selection, distinct from `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlocklistBundlesConfig {
    /// Whether `blocklist_updater::run_blocklist_updater` fetches and the
    /// (future, Батч 7.4+) pipeline step consults the bundle set. Default
    /// `false`.
    pub enabled: bool,
    /// `None` = every published source, resolved live (struct doc);
    /// `Some(ids)` = an explicit, validated, deduplicated, order-preserving
    /// subset.
    pub sources: Option<Vec<String>>,
}

/// Validates an explicit `[blocklist_bundles] sources` list (T-218 Батч
/// 7.3) — called only when the key is present (`None` skips this entirely,
/// struct doc on [`BlocklistBundlesConfig`]). Each entry must be a known
/// [`crate::blocklist_download::BLOCKLIST_SOURCES`] id (exact, case-sensitive
/// match — these are fixed kebab-case literals, not a two-letter code
/// needing case-folding like [`validate_rating_filter_lists`] handles).
/// Deduplicated, first-seen order preserved.
pub(crate) fn validate_blocklist_bundle_sources(
    raw: &[String],
) -> Result<Vec<String>, ConfigError> {
    let mut out: Vec<String> = Vec::with_capacity(raw.len());
    for entry in raw {
        if !BLOCKLIST_SOURCES.iter().any(|s| s.id == entry) {
            return Err(ConfigError::UnknownBlocklistBundleSource(entry.clone()));
        }
        if !out.contains(entry) {
            out.push(entry.clone());
        }
    }
    Ok(out)
}

/// The `[plain_dns]` table (T-305 batch 3b): plain DNS (UDP + TCP) on
/// `127.0.0.1:53` and `[::1]:53`, besides `DoH`. Default off. The addresses
/// and the port are constants, never config — the desktop app never listens
/// beyond loopback (SECURITY.md).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PlainDnsConfig {
    /// Whether the listeners run.
    pub enabled: bool,
}

/// The admin listener's port when `[admin] port` is absent.
pub const DEFAULT_ADMIN_PORT: u16 = 8444;

/// The `[admin]` table (T-305 batch 5b): the server edition's signed-in
/// admin listener, on `127.0.0.1` only. The desktop app reads the table but
/// has no such listener: its admin pages stay on the `DoH` port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdminConfig {
    /// The admin listener's port.
    pub port: u16,
}

impl Default for AdminConfig {
    fn default() -> Self {
        Self {
            port: DEFAULT_ADMIN_PORT,
        }
    }
}

/// Most `[lan] listen` addresses.
#[cfg(feature = "server")]
const MAX_LAN_LISTEN: usize = 8;
/// Most `[lan] allow_from` prefixes.
#[cfg(feature = "server")]
const MAX_LAN_ALLOW_FROM: usize = 64;

/// The `[lan]` table (T-305 batch 6): the server edition's plain DNS on LAN
/// addresses, answering only sources inside `allow_from`. Only
/// `--supervised` binds it. The desktop build has no such file field, so
/// its `deny_unknown_fields` refuses the table and this stays empty.
/// `allow_from` without `listen` is inert and kept.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LanConfig {
    /// Private unicast addresses of this machine to listen on, port 53.
    pub listen: Vec<std::net::IpAddr>,
    /// The only source networks answered; each inside a private block.
    pub allow_from: Vec<crate::ip_prefix::IpPrefix>,
    /// T-312: `DoH` (RFC 8484) on the same addresses, this port; off when absent.
    pub doh_port: Option<u16>,
    /// T-312: `DoT` (RFC 7858) on the same addresses, this port; off when absent.
    pub dot_port: Option<u16>,
}

impl LanConfig {
    /// Whether any LAN listener is configured.
    #[must_use]
    pub fn is_active(&self) -> bool {
        !self.listen.is_empty()
    }
}

/// The private blocks an `allow_from` prefix must lie inside: RFC 1918,
/// shared CGNAT (RFC 6598), IPv4 link-local, ULA and IPv6 link-local.
#[cfg(feature = "server")]
fn private_blocks() -> [crate::ip_prefix::IpPrefix; 7] {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    let v4 = |a, b, len| (IpAddr::V4(Ipv4Addr::new(a, b, 0, 0)), len);
    let v6 = |seg, len| (IpAddr::V6(Ipv6Addr::new(seg, 0, 0, 0, 0, 0, 0, 0)), len);
    [
        v4(10, 0, 8),
        v4(172, 16, 12),
        v4(192, 168, 16),
        v4(100, 64, 10),
        v4(169, 254, 16),
        v6(0xfc00, 7),
        v6(0xfe80, 10),
    ]
    .map(|(addr, len)| {
        // Every entry above has no host bits, so `new` always accepts it;
        // a typo there would make the block match nothing (fail closed).
        crate::ip_prefix::IpPrefix::new(addr, len).unwrap_or(crate::ip_prefix::IpPrefix::NONE)
    })
}

/// Why a `[lan] listen` address is refused, if it is.
#[cfg(feature = "server")]
fn lan_listen_rejection(ip: std::net::IpAddr) -> Option<&'static str> {
    use std::net::IpAddr;
    if ip.is_unspecified() {
        return Some("a wildcard address; name this machine's LAN address");
    }
    if ip.is_loopback() {
        return Some("loopback; [plain_dns] covers 127.0.0.1 and ::1");
    }
    if ip.is_multicast() {
        return Some("a multicast address");
    }
    if let IpAddr::V6(v6) = ip {
        if v6.to_ipv4_mapped().is_some() {
            return Some("an IPv4-mapped address; write the IPv4 address");
        }
        if (v6.segments()[0] & 0xffc0) == 0xfe80 {
            return Some("IPv6 link-local needs an interface scope; use a ULA address");
        }
    }
    let private = private_blocks().iter().any(|block| block.contains(ip));
    (!private).then_some("not a private address; the LAN listener is for private networks")
}

/// Validates `[lan]` (T-305 batch 6).
#[cfg(feature = "server")]
fn validate_lan(file: &LanConfigFile) -> Result<LanConfig, ConfigError> {
    if file.listen.len() > MAX_LAN_LISTEN {
        return Err(ConfigError::TooManyLanEntries {
            field: "listen",
            max: MAX_LAN_LISTEN,
        });
    }
    if file.allow_from.len() > MAX_LAN_ALLOW_FROM {
        return Err(ConfigError::TooManyLanEntries {
            field: "allow_from",
            max: MAX_LAN_ALLOW_FROM,
        });
    }
    let mut listen = Vec::with_capacity(file.listen.len());
    for (position, raw) in file.listen.iter().enumerate() {
        let invalid = |reason| ConfigError::InvalidLanListen {
            index: position + 1,
            reason,
        };
        let ip: std::net::IpAddr = raw.parse().map_err(|_| invalid("not an IP address"))?;
        if let Some(reason) = lan_listen_rejection(ip) {
            return Err(invalid(reason));
        }
        if listen.contains(&ip) {
            return Err(invalid("listed twice"));
        }
        listen.push(ip);
    }
    let blocks = private_blocks();
    let mut allow_from = Vec::with_capacity(file.allow_from.len());
    for (position, raw) in file.allow_from.iter().enumerate() {
        let invalid = |reason| ConfigError::InvalidLanAllowFrom {
            index: position + 1,
            reason,
        };
        let prefix: crate::ip_prefix::IpPrefix = raw
            .parse()
            .map_err(|err: crate::ip_prefix::IpPrefixError| invalid(err.reason()))?;
        if !blocks.iter().any(|block| block.covers(&prefix)) {
            return Err(invalid(
                "not inside a private block (10/8, 172.16/12, 192.168/16, 100.64/10, \
                 169.254/16, fc00::/7, fe80::/10)",
            ));
        }
        if !allow_from.contains(&prefix) {
            allow_from.push(prefix);
        }
    }
    if !listen.is_empty() && allow_from.is_empty() {
        return Err(ConfigError::LanListenWithoutAllowFrom);
    }
    let encrypted_port = |field: &'static str, port: Option<u16>| match port {
        Some(0 | crate::plain_dns::PLAIN_DNS_PORT) => Err(ConfigError::InvalidLanPort {
            field,
            reason: "must not be 0 or 53",
        }),
        Some(_) if listen.is_empty() => Err(ConfigError::InvalidLanPort {
            field,
            reason: "needs [lan] listen",
        }),
        _ => Ok(port),
    };
    let https_port = encrypted_port("doh_port", file.doh_port)?;
    let tls_port = encrypted_port("dot_port", file.dot_port)?;
    if https_port.is_some() && https_port == tls_port {
        return Err(ConfigError::InvalidLanPort {
            field: "dot_port",
            reason: "must differ from doh_port",
        });
    }
    Ok(LanConfig {
        listen,
        allow_from,
        doh_port: https_port,
        dot_port: tls_port,
    })
}

/// `[lan]` from the file — always empty in the desktop build — and the one
/// cross-table rule: the forwarder must not be one of our LAN listeners.
fn lan_from_file(
    file: &ResolverConfigFile,
    local_forwarder: &LocalForwarderConfig,
) -> Result<LanConfig, ConfigError> {
    #[cfg(feature = "server")]
    let lan = validate_lan(&file.lan)?;
    #[cfg(not(feature = "server"))]
    let lan = {
        let _ = file; // the desktop file has no `[lan]` field
        LanConfig::default()
    };
    if local_forwarder.server.is_some_and(|server| {
        server.port() == crate::plain_dns::PLAIN_DNS_PORT && lan.listen.contains(&server.ip())
    }) {
        return Err(ConfigError::LocalForwarderIsLanListener);
    }
    Ok(lan)
}

/// The `[local_forwarder]` table (T-305 batch 4, `local_forward`): names at
/// or below `suffixes` go to the LAN DNS `server`, on `DoH` and port 53
/// alike, unfiltered. Validated at load: `server` a non-public IP (port 53
/// by default, never our own loopback port 53), `suffixes` lowercase, no
/// root dot, no public suffix, deduplicated. Inert without either; a
/// `server` alone is kept so a later save doesn't drop it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocalForwarderConfig {
    /// The LAN DNS server.
    pub server: Option<std::net::SocketAddr>,
    /// Suffixes whose names go to `server`.
    pub suffixes: Vec<String>,
}

/// Validates `[local_forwarder]` (T-305 batch 4).
fn validate_local_forwarder(
    file: &LocalForwarderConfigFile,
) -> Result<LocalForwarderConfig, ConfigError> {
    use crate::local_forward::{normalize_suffix, parse_server, MAX_LOCAL_SUFFIXES};
    let server = file
        .server
        .as_deref()
        .map(parse_server)
        .transpose()
        .map_err(|rejection| ConfigError::InvalidLocalForwarderServer(rejection.reason()))?;
    if file.suffixes.len() > MAX_LOCAL_SUFFIXES {
        return Err(ConfigError::TooManyLocalForwarderSuffixes {
            max: MAX_LOCAL_SUFFIXES,
        });
    }
    if server.is_none() && !file.suffixes.is_empty() {
        return Err(ConfigError::LocalForwarderWithoutServer);
    }
    let mut suffixes: Vec<String> = Vec::with_capacity(file.suffixes.len());
    if !file.suffixes.is_empty() {
        let psl = crate::public_suffix::Psl::parse(crate::public_suffix::PSL_DAT);
        for (index, raw) in file.suffixes.iter().enumerate() {
            let suffix = normalize_suffix(raw, &psl).map_err(|rejection| {
                ConfigError::InvalidLocalForwarderSuffix {
                    index,
                    reason: rejection.reason(),
                }
            })?;
            if !suffixes.contains(&suffix) {
                suffixes.push(suffix);
            }
        }
    }
    Ok(LocalForwarderConfig { server, suffixes })
}

/// The `[cctld_block]` table (T-115, SPEC.md §5.2) — pipeline step 3, block
/// by the query domain's own ccTLD suffix. No `enabled` flag, unlike
/// [`RatingFilterConfig`]/[`BlocklistBundlesConfig`] — an empty
/// `blocked_codes` already means "inert", same convention as
/// [`GeoipConfig::blocked_countries`] (see `pipeline::UpstreamContext::cctld_block`'s
/// own doc comment for why this field is a plain slice, not an
/// `Option<&T>`-gated one, unlike those two).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CctldBlockConfig {
    /// Already-validated, lowercased two-letter TLD codes (see
    /// [`ConfigError::InvalidCctldCode`]) — empty by default, an opt-in list
    /// like [`GeoipConfig::blocked_countries`], not a default policy.
    pub blocked_codes: Vec<String>,
}

/// Validates and lowercases one `[cctld_block] blocked_codes` entry — same
/// shape as [`validate_country_code`], but lowercased rather than uppercased:
/// this code is compared against a domain label (always lowercase after
/// [`crate::normalize_domain`]), not shown as a display code the way `GeoIP`'s
/// is.
pub(crate) fn validate_cctld_code(raw: &str) -> Result<String, ConfigError> {
    if raw.len() == 2 && raw.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        Ok(raw.to_ascii_lowercase())
    } else {
        Err(ConfigError::InvalidCctldCode(raw.to_string()))
    }
}

/// Validates a whole `[cctld_block] blocked_codes` list (T-115) — each entry
/// via [`validate_cctld_code`], deduplicated with first-seen order preserved
/// (same two-tier shape as [`validate_blocklist_bundle_sources`]).
pub(crate) fn validate_cctld_codes(raw: &[String]) -> Result<Vec<String>, ConfigError> {
    let mut out: Vec<String> = Vec::with_capacity(raw.len());
    for entry in raw {
        let code = validate_cctld_code(entry)?;
        if !out.contains(&code) {
            out.push(code);
        }
    }
    Ok(out)
}

/// T-286 — the user's answer to "may looked-up domains go to the filtering
/// providers and the baseline resolver?" (Store Policies 10.5.2). An enum,
/// not a bool: the file reads `domain_sharing_consent = "given"`, which says
/// what it means on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DomainSharingConsent {
    /// Never asked, declined, or withdrawn — the default, and what a
    /// pre-T-286 file without the key reads as.
    #[default]
    NotGiven,
    /// The user agreed.
    Given,
}

impl DomainSharingConsent {
    /// `Given` for `true`, `NotGiven` for `false`.
    #[must_use]
    pub const fn from_granted(granted: bool) -> Self {
        if granted {
            Self::Given
        } else {
            Self::NotGiven
        }
    }

    /// Whether the user agreed.
    #[must_use]
    pub const fn is_given(self) -> bool {
        matches!(self, Self::Given)
    }
}

/// Resolver config, loaded once at startup (T-144). No longer `Copy` as of
/// T-76 — `geoip.blocked_countries` is a `Vec<String>`, so this type is
/// `Clone` only now (every other field stays individually `Copy`, so a
/// caller that only reads e.g. `.port`/`.providers` is unaffected).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverConfig {
    /// The local `DoH` listener's port (SPEC.md §1: fixed-by-default,
    /// configurable, never a silent fallback on conflict). `0` is rejected
    /// ([`ConfigError::ZeroPort`]), but a privileged port (1-1023) is
    /// deliberately **not** rejected here — on Windows, binding one without
    /// elevation fails loudly via `BindError::Other` (not silently), which
    /// satisfies SPEC.md §1's "explicit error" requirement even though the
    /// error message itself won't say "this port needs admin." Fine for a
    /// hand-edited file; revisit when T-53 exposes `set_doh_port(port)` from
    /// the UI, where a bare bind failure is a worse user-facing message than
    /// catching the privileged-port case explicitly here.
    pub port: u16,
    /// How an unresponsive voter is interpreted (SPEC.md §3.3).
    pub timeout_mode: TimeoutMode,
    /// Per-query timeout, in milliseconds.
    pub timeout_ms: u32,
    /// The configured voter list (T-72/T-73), in order — built-in §3.4
    /// presets and/or user-added custom `https` endpoints, each with its own
    /// `enabled` flag. An all-disabled list is SPEC.md §3/§8.1's explicit
    /// pass-through case (`ProviderEntry::any_enabled` → `false`), not
    /// fail-closed and not a silent no-op.
    pub providers: Vec<ProviderEntry>,
    /// Cache TTL clamps/capacity (T-153) — reuses `cache::CacheConfig`
    /// directly rather than a parallel config-only copy, same reasoning
    /// already established for `providers` above: a second type here could
    /// drift from what `cache::clamp_ttl`/`Cache::new` actually honor.
    pub cache: CacheConfig,
    /// `GeoIP` blocked-country list (T-76, SPEC.md §3.5).
    pub geoip: GeoipConfig,
    /// Connection-admission limits (T-169, SPEC.md §1.1) — the concurrency
    /// backstop plus handshake/idle deadlines. Not admin-mutable (takes an
    /// `AppState` rebuild), so `dispatch.rs`'s config-rewrite routes carry
    /// its live value the same way they carry `port` — see
    /// [`crate::dispatch::PersistTarget`].
    pub limits: LimitsConfig,
    /// T-155 — when **every** enabled filtering voter fails to answer, may
    /// the unfiltered baseline resolver's answer be served? `false` (default)
    /// keeps today's behaviour: the timeout mode decides
    /// (`fail_open`/`degraded` still allow via baseline, `fail_closed`
    /// blocks), the only change being that the row logs as `BASELINE_FALLBACK`
    /// instead of hiding inside `QUORUM`. `true` serves the baseline answer
    /// regardless of mode. Independent of `timeout_mode`, which is about
    /// interpreting *one* unresponsive voter, not all of them.
    pub serve_baseline_when_filters_unreachable: bool,
    /// T-286 — the user's explicit opt-in to sending looked-up domains to the
    /// filtering providers and the baseline resolver (Store Policies 10.5.2).
    /// `not_given` (default, and the reading of a pre-T-286 file without the key)
    /// makes every `DoH` query `SERVFAIL` before the pipeline runs, and holds
    /// the baseline heartbeat, so no third party sees a query until the user
    /// agrees (DECISIONS.md 2026-11-27). Set by `POST /admin/consent`.
    pub domain_sharing_consent: DomainSharingConsent,
    /// T-146 — persist the in-memory query log to encrypted files (T-291:
    /// one per UTC day under `query-log/`, sealed with `encrypted_file` under
    /// the `key_store` persistence key) so it survives a restart (SPEC.md
    /// §6). `false` (default) keeps the log memory-only. Since T-291 the
    /// `/admin/ui` log card sets it through `POST /admin/query-log-policy`,
    /// behind a per-event confirm; a hand-edit still works. The configured
    /// window ([`Self::query_log_retention`]) is re-applied to a restored log.
    pub persist_query_log: bool,
    /// T-291 — how long the query log keeps entries (`"24h"` default,
    /// `"3d"`/`"7d"`/`"30d"`). Past `"24h"` the route requires
    /// `persist_query_log`; a hand-edited longer window without it is
    /// accepted and simply ends at the next service restart.
    pub query_log_retention: LogRetention,
    /// T-97 — persist the quorum-verdict cache to an encrypted file
    /// (`cache.enc`, same `encrypted_file` mechanism and `key_store`
    /// persistence key as `persist_query_log`) so a restart keeps a warm
    /// cache (SPEC.md §4). `false` (default) keeps the cache memory-only.
    /// Independent of `persist_query_log` — two separate flags. Like it, this
    /// has **no** admin route (a hand-edit only) and a passive `/admin/ui`
    /// indicator. Only `Allow` verdicts are persisted, and an entry whose TTL
    /// elapsed during downtime is dropped on restore (see `cache_persist_dto`).
    pub persist_cache: bool,
    /// T-124/T-126 — the `[rating_filter]` availability-zone "bubble"
    /// (SPEC.md §5.3). Default off. No admin route yet (Батч 4.4); carried
    /// through every config rewrite the same way `limits` is.
    pub rating_filter: RatingFilterConfig,
    /// T-138 (Батч 4.5) — the `[personal_zone]` personal learned zone
    /// (SPEC.md §5.1.1). Default off, no admin route (hand-edit only, the
    /// same "browsing-derived data, opt-in disclosure only" treatment as
    /// `persist_query_log`/`persist_cache`); carried through every config
    /// rewrite via [`crate::dispatch::PersistTarget`].
    pub personal_zone: PersonalZoneConfig,
    /// T-218 Фаза 7, Батч 7.3 — the `[blocklist_bundles]` public
    /// blocklist-bundle layer (SPEC.md §5 step 2 extension). Default off, no
    /// admin route yet (7.4+, hand-edit only for now, same as
    /// `[personal_zone]` before its own route lands); every config write
    /// persists the **live** value via `AppState::live_resolver_config`
    /// (ARCH-09) — never added to `PersistTarget`.
    pub blocklist_bundles: BlocklistBundlesConfig,
    /// Фаза 5, T-115 — the `[cctld_block]` pipeline step 3 (SPEC.md §5.2).
    /// Default off (empty list). Has an admin route from day one (T-118
    /// consumes it) — every config write persists the **live** value via
    /// `AppState::live_resolver_config` (ARCH-09), never a stale
    /// `PersistTarget` echo.
    pub cctld_block: CctldBlockConfig,
    /// T-305 batch 3b — `[plain_dns]`. Default off; admin route
    /// `POST /admin/plain-dns`; persisted live via
    /// `AppState::live_resolver_config` (ARCH-09), never `PersistTarget`.
    pub plain_dns: PlainDnsConfig,
    /// T-305 batch 4 — `[local_forwarder]`. Default inert; no admin route
    /// (hand-edited, picked up by `/admin/reset`); persisted live via
    /// `AppState::live_resolver_config`.
    pub local_forwarder: LocalForwarderConfig,
    /// T-305 batch 5b — `[admin]`. Not admin-mutable (a re-bind, like
    /// `port`), so carried through `PersistTarget`.
    pub admin: AdminConfig,
    /// T-305 batch 6 — `[lan]`. Server edition only; not admin-mutable,
    /// carried through `PersistTarget` like `admin`.
    pub lan: LanConfig,
    /// T-318 — `[jobs]`, the background tasks' intervals. Admin route
    /// `POST /admin/jobs`; persisted live via
    /// `AppState::live_resolver_config` (ARCH-09), never `PersistTarget`.
    pub jobs: JobIntervals,
}

impl Default for ResolverConfig {
    /// The MVP defaults `main.rs` hardcoded before T-144.
    fn default() -> Self {
        Self {
            port: 8443,
            timeout_mode: TimeoutMode::FailOpen,
            timeout_ms: 2000,
            providers: ProviderEntry::default_active_set(),
            cache: CacheConfig::default(),
            geoip: GeoipConfig::default(),
            limits: LimitsConfig::default(),
            serve_baseline_when_filters_unreachable: false,
            domain_sharing_consent: DomainSharingConsent::NotGiven,
            persist_query_log: false,
            query_log_retention: LogRetention::default(),
            persist_cache: false,
            rating_filter: RatingFilterConfig::default(),
            personal_zone: PersonalZoneConfig::default(),
            blocklist_bundles: BlocklistBundlesConfig::default(),
            cctld_block: CctldBlockConfig::default(),
            plain_dns: PlainDnsConfig::default(),
            local_forwarder: LocalForwarderConfig::default(),
            admin: AdminConfig::default(),
            lan: LanConfig::default(),
            jobs: JobIntervals::default(),
        }
    }
}

impl ResolverConfig {
    /// The admin listener's port must differ from the `DoH` port. A separate
    /// check, not part of [`Self::load`]: only the server edition runs that
    /// listener (see [`ConfigError::AdminPortIsDohPort`]).
    ///
    /// # Errors
    ///
    /// [`ConfigError::AdminPortIsDohPort`].
    pub fn check_admin_port(&self) -> Result<(), ConfigError> {
        if self.admin.port == self.port {
            return Err(ConfigError::AdminPortIsDohPort(self.port));
        }
        Ok(())
    }

    /// Loads the resolver config from `path`. A missing file is `Ok` with
    /// [`ResolverConfig::default`] — same "no file yet" tolerance
    /// `overrides::OverrideLists::load` already has. A present-but-malformed
    /// file is always `Err`, never a silent fallback to defaults: an
    /// operator who hand-edited the file and made a mistake should see an
    /// error, not have their edit silently discarded. A field absent from
    /// otherwise-valid TOML defaults to the MVP value for just that field
    /// (`ResolverConfigFile`'s own `#[serde(default)]`); an unknown key is
    /// rejected outright (`#[serde(deny_unknown_fields)]`), the same
    /// "graceful partial, loud typo" split `overrides.rs` already
    /// established.
    ///
    /// This does blocking file I/O — call at startup, not from a per-query
    /// hot path.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Io`] for a read failure other than "file not
    /// found", [`ConfigError::TooLarge`] if the file exceeds
    /// [`MAX_CONFIG_FILE_SIZE`], [`ConfigError::Toml`] if the file's TOML
    /// doesn't match the expected shape, [`ConfigError::ZeroPort`] if `port`
    /// is `0`, [`ConfigError::ZeroTimeout`] if `timeout_ms` is `0`, or one of
    /// [`ConfigError::ZeroMaxConnections`] / [`ConfigError::MaxConnectionsTooLarge`]
    /// / [`ConfigError::ZeroHandshakeTimeout`] / [`ConfigError::ZeroIdleTimeout`]
    /// for an out-of-range `[limits]` field.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let Some(raw) = read_config_text(path)? else {
            return Ok(Self::default());
        };
        // Legacy-sibling presence check (T-72, same pattern as T-144/T-145/
        // T-148): a bare `[providers]` table header is the pre-T-72 format;
        // `[[providers]]` (array of tables) is the new one. Checked before
        // the parse so the error names the migration, not just "invalid TOML".
        if raw
            .lines()
            .any(|line| line.trim_end() == "[providers]" || line.trim_end() == "[ providers ]")
        {
            return Err(ConfigError::LegacyProvidersTable);
        }
        let file: ResolverConfigFile = toml::from_str(&raw)
            .map_err(|err| ConfigError::Toml(ParseLocation::from_toml_error(&err, &raw)))?;

        if file.port == 0 {
            return Err(ConfigError::ZeroPort);
        }
        if file.timeout_ms == 0 {
            return Err(ConfigError::ZeroTimeout);
        }
        let admin = AdminConfig {
            port: file.admin.map_or(DEFAULT_ADMIN_PORT, |table| table.port),
        };
        if admin.port == 0 {
            return Err(ConfigError::ZeroAdminPort);
        }
        validate_limits(&file.limits)?;
        let cache = match CacheConfig::from_secs(
            file.cache.clamp_min_secs,
            file.cache.clamp_max_secs,
            file.cache.block_verdict_ttl_secs,
            file.cache.stale_grace_secs,
            file.cache.max_capacity,
        ) {
            Ok(cache) => cache,
            Err(crate::cache::CacheConfigError::ClampMinExceedsMax) => {
                return Err(ConfigError::CacheClampMinExceedsMax)
            }
            Err(crate::cache::CacheConfigError::ValueTooLarge { field, max }) => {
                return Err(ConfigError::CacheValueTooLarge { field, max })
            }
        };
        let mut blocked_countries = Vec::with_capacity(file.geoip.blocked_countries.len());
        for raw in &file.geoip.blocked_countries {
            blocked_countries.push(validate_country_code(raw)?);
        }
        let cctld_block_codes = validate_cctld_codes(&file.cctld_block.blocked_codes)?;
        let rating_filter_lists = validate_rating_filter_lists(&file.rating_filter.lists)?;
        let personal_zone = validate_personal_zone(&file.personal_zone)?;
        let local_forwarder = validate_local_forwarder(&file.local_forwarder)?;
        let lan = lan_from_file(&file, &local_forwarder)?;
        let jobs = file.jobs.to_live()?;
        // `None` (no `sources` key) skips validation entirely — it means
        // "every current source", not an empty explicit list (struct doc on
        // `BlocklistBundlesConfig`); only an explicit `Some(_)` gets the
        // usual "hand-edit typo is a loud error" validation.
        let blocklist_bundle_sources = match &file.blocklist_bundles.sources {
            None => None,
            Some(raw) => Some(validate_blocklist_bundle_sources(raw)?),
        };
        if file.blocklist_bundles.enabled
            && matches!(&blocklist_bundle_sources, Some(ids) if ids.is_empty())
        {
            // Loud, not silent (this file's own "hand-edit, warn on a
            // surprising-but-valid state" convention) — an *explicit* empty
            // `sources = []` under `enabled = true` is a switch that reads on
            // and filters nothing, unlike `[rating_filter] lists = []`
            // (harmless there; Батч 7.3's advisor review, struct doc above).
            // Omitting the key entirely (`None`) never reaches this branch.
            tracing::warn!(
                "[blocklist_bundles] is enabled with an explicit empty sources list - it will filter nothing"
            );
        }

        Ok(Self {
            port: file.port,
            timeout_mode: file.timeout_mode,
            timeout_ms: file.timeout_ms,
            providers: resolve_providers(&file.providers)?,
            cache,
            geoip: GeoipConfig { blocked_countries },
            limits: LimitsConfig {
                max_concurrent_connections: file.limits.max_concurrent_connections,
                handshake_timeout: Duration::from_millis(u64::from(
                    file.limits.handshake_timeout_ms,
                )),
                idle_timeout: Duration::from_millis(u64::from(file.limits.idle_timeout_ms)),
            },
            serve_baseline_when_filters_unreachable: file.serve_baseline_when_filters_unreachable,
            domain_sharing_consent: file.domain_sharing_consent,
            persist_query_log: file.persist_query_log,
            query_log_retention: file.query_log_retention,
            persist_cache: file.persist_cache,
            rating_filter: RatingFilterConfig {
                enabled: file.rating_filter.enabled,
                lists: rating_filter_lists,
            },
            personal_zone,
            blocklist_bundles: BlocklistBundlesConfig {
                enabled: file.blocklist_bundles.enabled,
                sources: blocklist_bundle_sources,
            },
            cctld_block: CctldBlockConfig {
                blocked_codes: cctld_block_codes,
            },
            plain_dns: PlainDnsConfig {
                enabled: file.plain_dns.is_some_and(|table| table.enabled),
            },
            local_forwarder,
            admin,
            lan,
            jobs,
        })
    }

    /// Persists this config to `path` as TOML (T-52 — the admin channel's
    /// `POST /admin/config` is the first writer this file has ever had).
    ///
    /// **Overwrites the whole file from struct fields** — any hand-written
    /// comments or formatting the operator added are lost. T-145 chose TOML
    /// specifically for comment support (DECISIONS.md); a format-preserving
    /// edit would avoid this, but is over-engineering for two booleans and
    /// an enum at this project's current scope. `CONFIGURATION.md` carries
    /// an explicit warning about this — a stated tradeoff, not a silent one.
    ///
    /// This does blocking file I/O — call from a place that's already
    /// accepted that cost (T-52's admin handler), not a per-query hot path.
    ///
    /// Written via [`crate::paths::write_atomic`] (ARCH-01): an interrupted
    /// write leaves the previous file, never a truncated one that `load`
    /// would silently read back as defaults.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::TomlSerialize`] if serialization fails (not
    /// expected for this struct's field types) or [`ConfigError::Io`] if the
    /// write itself fails.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        let cache_secs = self.cache.to_secs();
        let file = ResolverConfigFile {
            port: self.port,
            timeout_mode: self.timeout_mode,
            timeout_ms: self.timeout_ms,
            serve_baseline_when_filters_unreachable: self.serve_baseline_when_filters_unreachable,
            domain_sharing_consent: self.domain_sharing_consent,
            persist_query_log: self.persist_query_log,
            query_log_retention: self.query_log_retention,
            persist_cache: self.persist_cache,
            providers: self.providers.iter().map(ProviderFileEntry::from).collect(),
            cache: CacheConfigFile {
                clamp_min_secs: cache_secs.clamp_min_secs,
                clamp_max_secs: cache_secs.clamp_max_secs,
                block_verdict_ttl_secs: cache_secs.block_verdict_ttl_secs,
                stale_grace_secs: cache_secs.stale_grace_secs,
                max_capacity: cache_secs.max_capacity,
            },
            geoip: GeoipConfigFile {
                blocked_countries: self.geoip.blocked_countries.clone(),
            },
            rating_filter: RatingFilterConfigFile {
                enabled: self.rating_filter.enabled,
                lists: self.rating_filter.lists.clone(),
            },
            personal_zone: PersonalZoneConfigFile {
                enabled: self.personal_zone.enabled,
                frequency_window_days: self.personal_zone.frequency_window_days,
                frequency_top_n: self.personal_zone.frequency_top_n,
                regularity_window_days: self.personal_zone.regularity_window_days,
                regularity_min_days: self.personal_zone.regularity_min_days,
            },
            blocklist_bundles: BlocklistBundlesConfigFile {
                enabled: self.blocklist_bundles.enabled,
                sources: self.blocklist_bundles.sources.clone(),
            },
            cctld_block: CctldBlockConfigFile {
                blocked_codes: self.cctld_block.blocked_codes.clone(),
            },
            plain_dns: self
                .plain_dns
                .enabled
                .then_some(PlainDnsConfigFile { enabled: true }),
            local_forwarder: LocalForwarderConfigFile {
                server: self.local_forwarder.server.map(|addr| addr.to_string()),
                suffixes: self.local_forwarder.suffixes.clone(),
            },
            limits: LimitsConfigFile {
                max_concurrent_connections: self.limits.max_concurrent_connections,
                handshake_timeout_ms: duration_as_millis_u32(self.limits.handshake_timeout),
                idle_timeout_ms: duration_as_millis_u32(self.limits.idle_timeout),
            },
            admin: (self.admin != AdminConfig::default()).then_some(AdminConfigFile {
                port: self.admin.port,
            }),
            #[cfg(feature = "server")]
            lan: LanConfigFile {
                listen: self.lan.listen.iter().map(ToString::to_string).collect(),
                allow_from: self
                    .lan
                    .allow_from
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                doh_port: self.lan.doh_port,
                dot_port: self.lan.dot_port,
            },
            jobs: JobsConfigFile::from_live(&self.jobs),
        };
        let toml = toml::to_string(&file).map_err(ConfigError::TomlSerialize)?;
        crate::paths::write_atomic(path, toml.as_bytes()).map_err(ConfigError::Io)
    }
}

/// The `[limits]` range checks. Split out of [`ResolverConfig::load`]
/// (`too_many_lines`, T-305 batch 5b).
fn validate_limits(limits: &LimitsConfigFile) -> Result<(), ConfigError> {
    if limits.max_concurrent_connections == 0 {
        return Err(ConfigError::ZeroMaxConnections);
    }
    if limits.max_concurrent_connections > MAX_CONCURRENT_CONNECTIONS_CEILING {
        return Err(ConfigError::MaxConnectionsTooLarge);
    }
    if limits.handshake_timeout_ms == 0 {
        return Err(ConfigError::ZeroHandshakeTimeout);
    }
    if limits.idle_timeout_ms == 0 {
        return Err(ConfigError::ZeroIdleTimeout);
    }
    Ok(())
}

/// The file's text, or `None` when it does not exist (first run). Split out of
/// [`ResolverConfig::load`] (хвиля 13b, `too_many_lines`).
fn read_config_text(path: &Path) -> Result<Option<String>, ConfigError> {
    let mut handle = match File::open(path) {
        Ok(handle) => handle,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(ConfigError::Io(err)),
    };
    // Bounded read, not metadata-then-read - see overrides::OverrideLists
    // ::load's own comment for why a size check has to be enforced by
    // the call that actually allocates, not measured by a separate one.
    let mut raw = String::new();
    let read = handle
        .by_ref()
        .take(MAX_CONFIG_FILE_SIZE + 1)
        .read_to_string(&mut raw)
        .map_err(ConfigError::Io)?;
    if u64::try_from(read).unwrap_or(u64::MAX) > MAX_CONFIG_FILE_SIZE {
        return Err(ConfigError::TooLarge);
    }
    if raw.trim().is_empty() {
        return Err(ConfigError::Empty);
    }
    Ok(Some(raw))
}

/// Validates and uppercases one `[geoip] blocked_countries` entry (T-76,
/// widened to `pub(crate)` at T-77 for `dispatch.rs`'s admin-route reuse) —
/// see [`ConfigError::InvalidCountryCode`]'s own doc comment for why this is
/// a load-time (and, since T-77, live-write-time) rejection, not a silent
/// pass-through.
pub(crate) fn validate_country_code(raw: &str) -> Result<String, ConfigError> {
    if raw.len() == 2 && raw.bytes().all(|byte| byte.is_ascii_alphabetic()) {
        Ok(raw.to_ascii_uppercase())
    } else {
        Err(ConfigError::InvalidCountryCode(raw.to_string()))
    }
}

/// Validates the `[rating_filter] lists` entries (T-124/T-126, tightened by
/// T-127, extended by T-122/T-123 Батч 4.2): the result is lowercased and
/// deduplicated with first-seen order preserved. Two ordered checks, each
/// with its own error so a hand-edited file names the actual mistake:
/// 1. shape — a lowercase two-letter code, `"global"`, `"edu"`, or
///    `"gov-"` + a lowercase two-letter code, else
///    [`ConfigError::InvalidRatingFilterList`] (a `"uka"` typo, a bare
///    `"gov"` with no country suffix);
/// 2. membership in [`AVAILABLE_TOPN_LISTS`], else
///    [`ConfigError::UnknownRatingFilterList`] (well-formed, but no such
///    dataset — `topn_updater`'s download URL is fixed, so it could only
///    ever be inert; DECISIONS.md 2026-09-10 — `"gov-de"` is exactly this
///    case, Батч 4.2's stated gap).
///
/// After this, `lists ⊆ available_lists` is a guaranteed invariant for every
/// consumer. Unlike the `[geoip]` codes these stay lowercase: the published
/// list files are `data/topn/<lc>.txt`.
pub(crate) fn validate_rating_filter_lists(raw: &[String]) -> Result<Vec<String>, ConfigError> {
    fn is_country_code(s: &str) -> bool {
        s.len() == 2 && s.bytes().all(|byte| byte.is_ascii_lowercase())
    }

    let mut out: Vec<String> = Vec::with_capacity(raw.len());
    for entry in raw {
        let lc = entry.to_ascii_lowercase();
        let well_formed = lc == "global"
            || lc == "edu"
            || is_country_code(&lc)
            || lc.strip_prefix("gov-").is_some_and(is_country_code);
        if !well_formed {
            return Err(ConfigError::InvalidRatingFilterList(entry.clone()));
        }
        if !AVAILABLE_TOPN_LISTS.contains(&lc.as_str()) {
            return Err(ConfigError::UnknownRatingFilterList(entry.clone()));
        }
        if !out.contains(&lc) {
            out.push(lc);
        }
    }
    Ok(out)
}

/// Turns the parsed `[[providers]]` entries into the live [`ProviderEntry`]
/// list (T-72/T-73). An empty list (no `[[providers]]` at all) becomes
/// [`ProviderEntry::default_active_set`] (unchanged fresh-install behaviour).
/// A built-in `id` pulls `url`/`category`/`block_signature` from the preset
/// table and must not carry its own; a non-built-in `id` must carry `url`,
/// `display_name`, and `category`, with a `url` that passes
/// [`validate_provider_url`]. Ids must be unique and wire-shaped.
fn resolve_providers(entries: &[ProviderFileEntry]) -> Result<Vec<ProviderEntry>, ConfigError> {
    if entries.is_empty() {
        return Ok(ProviderEntry::default_active_set());
    }
    let mut seen: Vec<&str> = Vec::with_capacity(entries.len());
    let mut resolved = Vec::with_capacity(entries.len());
    for entry in entries {
        if !is_valid_provider_id(&entry.id) {
            return Err(ConfigError::InvalidProviderId(entry.id.clone()));
        }
        if seen.contains(&entry.id.as_str()) {
            return Err(ConfigError::DuplicateProviderId(entry.id.clone()));
        }
        seen.push(&entry.id);

        let spec = if let Some(preset) = builtin_preset(&entry.id) {
            if entry.url.is_some() || entry.category.is_some() || entry.block_signature.is_some() {
                return Err(ConfigError::BuiltinPresetOverride(entry.id.clone()));
            }
            preset
        } else {
            let (Some(url), Some(display_name), Some(category)) = (
                entry.url.as_deref(),
                entry.display_name.as_deref(),
                entry.category,
            ) else {
                return Err(ConfigError::IncompleteCustomProvider(entry.id.clone()));
            };
            if validate_provider_url(url).is_err() {
                return Err(ConfigError::InvalidProviderUrl(entry.id.clone()));
            }
            ProviderSpec {
                id: entry.id.clone(),
                display_name: display_name.to_string(),
                doh_url: url.to_string(),
                category,
                block_signature: entry
                    .block_signature
                    .unwrap_or(BlockSignature::NullIpOrNxdomain),
            }
        };
        resolved.push(ProviderEntry {
            spec,
            enabled: entry.enabled,
        });
    }
    Ok(resolved)
}

/// On-disk shape — a plain, hand-editable TOML table (same spirit as
/// `overrides.rs`'s own `OverrideListsFile`). Struct-level `#[serde(default)]`
/// (backed by `impl Default` below, mirroring [`ResolverConfig::default`])
/// fills any field absent from a partial file; `deny_unknown_fields` still
/// rejects a typo'd key (`"potr"`, `"timeoutMs"`, ...) loudly rather than
/// silently ignoring it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ResolverConfigFile {
    port: u16,
    timeout_mode: TimeoutMode,
    timeout_ms: u32,
    /// T-155 — see [`ResolverConfig::serve_baseline_when_filters_unreachable`].
    serve_baseline_when_filters_unreachable: bool,
    /// T-286 — see [`ResolverConfig::domain_sharing_consent`].
    domain_sharing_consent: DomainSharingConsent,
    /// T-146 — see [`ResolverConfig::persist_query_log`].
    persist_query_log: bool,
    /// T-291 — see [`ResolverConfig::query_log_retention`].
    query_log_retention: LogRetention,
    /// T-97 — see [`ResolverConfig::persist_cache`].
    persist_cache: bool,
    providers: Vec<ProviderFileEntry>,
    cache: CacheConfigFile,
    geoip: GeoipConfigFile,
    /// T-124/T-126 — see [`ResolverConfig::rating_filter`].
    rating_filter: RatingFilterConfigFile,
    /// T-138 (Батч 4.5) — see [`ResolverConfig::personal_zone`].
    personal_zone: PersonalZoneConfigFile,
    /// T-218 Фаза 7, Батч 7.3 — see [`ResolverConfig::blocklist_bundles`].
    blocklist_bundles: BlocklistBundlesConfigFile,
    /// Фаза 5, T-115 — see [`ResolverConfig::cctld_block`].
    cctld_block: CctldBlockConfigFile,
    /// T-305 batch 3b — see [`ResolverConfig::plain_dns`]. Left out of the
    /// file while off, like `local_forwarder` below.
    #[serde(skip_serializing_if = "Option::is_none")]
    plain_dns: Option<PlainDnsConfigFile>,
    /// T-305 batch 4 — see [`ResolverConfig::local_forwarder`]. Left out of
    /// the file while inert, so an unused table never reaches an older build
    /// (whose `deny_unknown_fields` would refuse it).
    #[serde(skip_serializing_if = "LocalForwarderConfigFile::is_inert")]
    local_forwarder: LocalForwarderConfigFile,
    /// T-169 — see [`ResolverConfig::limits`].
    limits: LimitsConfigFile,
    /// T-305 batch 5b — see [`ResolverConfig::admin`]. Written only when not
    /// the default, so a desktop file never carries it.
    #[serde(skip_serializing_if = "Option::is_none")]
    admin: Option<AdminConfigFile>,
    /// T-305 batch 6 — see [`ResolverConfig::lan`]. Exists only in the
    /// server build: the desktop build refuses a `[lan]` table outright.
    #[cfg(feature = "server")]
    #[serde(skip_serializing_if = "LanConfigFile::is_empty")]
    lan: LanConfigFile,
    /// T-318 — see [`ResolverConfig::jobs`]. Holds only the intervals that
    /// differ from the default, and is left out while there are none, so an
    /// untouched file never reaches an older build (whose
    /// `deny_unknown_fields` would refuse it).
    #[serde(skip_serializing_if = "JobsConfigFile::is_empty")]
    jobs: JobsConfigFile,
}

/// TOML-facing shape for [`JobIntervals`] (T-318): seconds per
/// [`Tunable`], absent = the task's default.
#[derive(Debug, Default, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
struct JobsConfigFile {
    #[serde(
        rename = "reachability_idle_secs",
        skip_serializing_if = "Option::is_none"
    )]
    reachability_idle: Option<u64>,
    #[serde(rename = "geoip_update_secs", skip_serializing_if = "Option::is_none")]
    geoip_update: Option<u64>,
    #[serde(rename = "topn_update_secs", skip_serializing_if = "Option::is_none")]
    topn_update: Option<u64>,
    #[serde(
        rename = "blocklist_update_secs",
        skip_serializing_if = "Option::is_none"
    )]
    blocklist_update: Option<u64>,
    #[serde(
        rename = "query_log_flush_secs",
        skip_serializing_if = "Option::is_none"
    )]
    query_log_flush: Option<u64>,
    #[serde(rename = "cache_flush_secs", skip_serializing_if = "Option::is_none")]
    cache_flush: Option<u64>,
    #[serde(
        rename = "zone_removal_flush_secs",
        skip_serializing_if = "Option::is_none"
    )]
    zone_removal_flush: Option<u64>,
    #[serde(rename = "personal_zone_secs", skip_serializing_if = "Option::is_none")]
    personal_zone: Option<u64>,
}

impl JobsConfigFile {
    fn field(&mut self, tunable: Tunable) -> &mut Option<u64> {
        match tunable {
            Tunable::ReachabilityIdle => &mut self.reachability_idle,
            Tunable::GeoipUpdater => &mut self.geoip_update,
            Tunable::TopnUpdater => &mut self.topn_update,
            Tunable::BlocklistUpdater => &mut self.blocklist_update,
            Tunable::QueryLogPersister => &mut self.query_log_flush,
            Tunable::CachePersister => &mut self.cache_flush,
            Tunable::ZoneRemovalPersister => &mut self.zone_removal_flush,
            Tunable::PersonalZoneTask => &mut self.personal_zone,
        }
    }

    fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    fn from_live(intervals: &JobIntervals) -> Self {
        let mut file = Self::default();
        for tunable in Tunable::ALL {
            let interval = intervals.get(tunable);
            if interval != tunable.range().default {
                *file.field(tunable) = Some(interval.as_secs());
            }
        }
        file
    }

    fn to_live(mut self) -> Result<JobIntervals, ConfigError> {
        let mut intervals = JobIntervals::default();
        for tunable in Tunable::ALL {
            if let Some(secs) = *self.field(tunable) {
                let Some(interval) = tunable.checked(secs) else {
                    let range = tunable.range();
                    return Err(ConfigError::JobIntervalOutOfRange {
                        key: tunable.config_key(),
                        min_secs: range.min.as_secs(),
                        max_secs: range.max.as_secs(),
                    });
                };
                intervals = intervals.with(tunable, interval);
            }
        }
        Ok(intervals)
    }
}

/// One `[[providers]]` array-of-tables entry (T-72/T-73). For a built-in
/// preset `id`, only `id` + `enabled` are written; a custom entry also
/// carries `url` / `display_name` / `category` / `block_signature`.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ProviderFileEntry {
    id: String,
    #[serde(default = "default_provider_enabled")]
    enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    category: Option<Category>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    block_signature: Option<BlockSignature>,
}

fn default_provider_enabled() -> bool {
    true
}

impl From<&ProviderEntry> for ProviderFileEntry {
    /// Round-trips the live entry back to disk shape — a built-in preset
    /// writes only `id` + `enabled` (its other fields come from the preset
    /// table on the next load), a custom entry writes all of them.
    fn from(entry: &ProviderEntry) -> Self {
        if builtin_preset(&entry.spec.id).is_some() {
            Self {
                id: entry.spec.id.clone(),
                enabled: entry.enabled,
                url: None,
                display_name: None,
                category: None,
                block_signature: None,
            }
        } else {
            Self {
                id: entry.spec.id.clone(),
                enabled: entry.enabled,
                url: Some(entry.spec.doh_url.clone()),
                display_name: Some(entry.spec.display_name.clone()),
                category: Some(entry.spec.category),
                block_signature: Some(entry.spec.block_signature),
            }
        }
    }
}

impl Default for ResolverConfigFile {
    fn default() -> Self {
        let defaults = ResolverConfig::default();
        let cache_secs = defaults.cache.to_secs();
        Self {
            port: defaults.port,
            timeout_mode: defaults.timeout_mode,
            timeout_ms: defaults.timeout_ms,
            serve_baseline_when_filters_unreachable: defaults
                .serve_baseline_when_filters_unreachable,
            domain_sharing_consent: defaults.domain_sharing_consent,
            persist_query_log: defaults.persist_query_log,
            query_log_retention: defaults.query_log_retention,
            persist_cache: defaults.persist_cache,
            providers: defaults
                .providers
                .iter()
                .map(ProviderFileEntry::from)
                .collect(),
            cache: CacheConfigFile {
                clamp_min_secs: cache_secs.clamp_min_secs,
                clamp_max_secs: cache_secs.clamp_max_secs,
                block_verdict_ttl_secs: cache_secs.block_verdict_ttl_secs,
                stale_grace_secs: cache_secs.stale_grace_secs,
                max_capacity: cache_secs.max_capacity,
            },
            geoip: GeoipConfigFile {
                blocked_countries: defaults.geoip.blocked_countries,
            },
            rating_filter: RatingFilterConfigFile {
                enabled: defaults.rating_filter.enabled,
                lists: defaults.rating_filter.lists,
            },
            personal_zone: PersonalZoneConfigFile {
                enabled: defaults.personal_zone.enabled,
                frequency_window_days: defaults.personal_zone.frequency_window_days,
                frequency_top_n: defaults.personal_zone.frequency_top_n,
                regularity_window_days: defaults.personal_zone.regularity_window_days,
                regularity_min_days: defaults.personal_zone.regularity_min_days,
            },
            blocklist_bundles: BlocklistBundlesConfigFile::default(),
            cctld_block: CctldBlockConfigFile {
                blocked_codes: defaults.cctld_block.blocked_codes,
            },
            plain_dns: None,
            local_forwarder: LocalForwarderConfigFile::default(),
            limits: LimitsConfigFile::default(),
            admin: None,
            #[cfg(feature = "server")]
            lan: LanConfigFile::default(),
            jobs: JobsConfigFile::default(),
        }
    }
}

/// TOML-facing shape for [`LimitsConfig`] (T-169) — milliseconds as `u32`,
/// mirroring how `timeout_ms` is a plain integer while the live type holds a
/// `Duration`. Same struct-level `#[serde(default, deny_unknown_fields)]`
/// "graceful partial, loud typo" split every other nested table here uses.
/// Range validation (`0`, and the `max_concurrent_connections` ceiling)
/// happens in [`ResolverConfig::load`], not here — this struct only
/// round-trips the raw integers.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
struct LimitsConfigFile {
    max_concurrent_connections: u32,
    handshake_timeout_ms: u32,
    idle_timeout_ms: u32,
}

impl Default for LimitsConfigFile {
    fn default() -> Self {
        let defaults = LimitsConfig::default();
        Self {
            max_concurrent_connections: defaults.max_concurrent_connections,
            handshake_timeout_ms: duration_as_millis_u32(defaults.handshake_timeout),
            idle_timeout_ms: duration_as_millis_u32(defaults.idle_timeout),
        }
    }
}

/// TOML-facing shape for [`GeoipConfig`] (T-76) — a plain, hand-editable
/// `[geoip]` table, same "graceful partial, loud typo" split every other
/// nested table in this file already established. Country-code validation
/// itself happens in [`ResolverConfig::load`] (via [`validate_country_code`]),
/// not here — this struct only has to round-trip the raw strings; the load
/// path is the one place `serde`'s own error type is already the wrong shape
/// to carry a per-entry validation failure cleanly.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
struct GeoipConfigFile {
    blocked_countries: Vec<String>,
}

/// TOML-facing shape for [`RatingFilterConfig`] (T-124/T-126) — a plain,
/// hand-editable `[rating_filter]` table, same "graceful partial, loud typo"
/// split every other nested table here uses. List-entry validation
/// (two-letter code or `"global"`, dedup) happens in [`ResolverConfig::load`]
/// via [`validate_rating_filter_lists`], not here — this struct only
/// round-trips the raw strings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
struct RatingFilterConfigFile {
    enabled: bool,
    lists: Vec<String>,
}

/// TOML-facing shape for [`BlocklistBundlesConfig`] (T-218 Фаза 7, Батч 7.3)
/// — same "graceful partial, loud typo" split every other nested table here
/// uses, plain `#[derive(Default)]` (an absent `sources` key deserializes to
/// `None` — struct doc on [`BlocklistBundlesConfig`] explains why that means
/// "every current source", not an empty list). Membership validation of an
/// explicit `Some(_)` happens in [`ResolverConfig::load`] via
/// [`validate_blocklist_bundle_sources`], not here.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
struct BlocklistBundlesConfigFile {
    enabled: bool,
    sources: Option<Vec<String>>,
}

/// TOML-facing shape for [`PlainDnsConfig`] (T-305 batch 3b).
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
struct PlainDnsConfigFile {
    enabled: bool,
}

/// TOML-facing shape for [`AdminConfig`] (T-305 batch 5b).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct AdminConfigFile {
    #[serde(default = "default_admin_port")]
    port: u16,
}

fn default_admin_port() -> u16 {
    DEFAULT_ADMIN_PORT
}

/// TOML-facing shape for [`LanConfig`] (T-305 batch 6).
#[cfg(feature = "server")]
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
struct LanConfigFile {
    listen: Vec<String>,
    allow_from: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    doh_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    dot_port: Option<u16>,
}

#[cfg(feature = "server")]
impl LanConfigFile {
    fn is_empty(&self) -> bool {
        self.listen.is_empty()
            && self.allow_from.is_empty()
            && self.doh_port.is_none()
            && self.dot_port.is_none()
    }
}

/// TOML-facing shape for [`LocalForwarderConfig`] (T-305 batch 4).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
struct LocalForwarderConfigFile {
    #[serde(skip_serializing_if = "Option::is_none")]
    server: Option<String>,
    suffixes: Vec<String>,
}

impl LocalForwarderConfigFile {
    fn is_inert(&self) -> bool {
        self.server.is_none() && self.suffixes.is_empty()
    }
}

/// TOML-facing shape for [`CctldBlockConfig`] (T-115) — same "graceful
/// partial, loud typo" split every other nested table here uses. Code
/// validation itself happens in [`ResolverConfig::load`] via
/// [`validate_cctld_codes`], not here.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
struct CctldBlockConfigFile {
    blocked_codes: Vec<String>,
}

/// TOML-facing shape for [`PersonalZoneConfig`] (T-138, Батч 4.5) — a plain,
/// hand-editable `[personal_zone]` table, same "graceful partial, loud typo"
/// split every other nested table here uses. Range validation happens in
/// [`ResolverConfig::load`] via [`validate_personal_zone`], not here.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
struct PersonalZoneConfigFile {
    enabled: bool,
    frequency_window_days: u32,
    frequency_top_n: u32,
    regularity_window_days: u32,
    regularity_min_days: u32,
}

impl Default for PersonalZoneConfigFile {
    fn default() -> Self {
        let defaults = PersonalZoneConfig::default();
        Self {
            enabled: defaults.enabled,
            frequency_window_days: defaults.frequency_window_days,
            frequency_top_n: defaults.frequency_top_n,
            regularity_window_days: defaults.regularity_window_days,
            regularity_min_days: defaults.regularity_min_days,
        }
    }
}

/// TOML-facing shape for `cache::CacheConfig` (T-153) — seconds as `u64`,
/// mirroring how `ResolverConfigFile.timeout_ms` is a plain integer while the
/// live `TimeoutConfig` holds a real `Duration`. `CacheConfig` itself stays
/// serde-free; [`CacheConfig::from_secs`]/[`CacheConfig::to_secs`] are the
/// only conversion between the two.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
struct CacheConfigFile {
    clamp_min_secs: u64,
    clamp_max_secs: u64,
    block_verdict_ttl_secs: u64,
    stale_grace_secs: u64,
    max_capacity: u64,
}

impl Default for CacheConfigFile {
    fn default() -> Self {
        let secs = CacheConfig::default().to_secs();
        Self {
            clamp_min_secs: secs.clamp_min_secs,
            clamp_max_secs: secs.clamp_max_secs,
            block_verdict_ttl_secs: secs.block_verdict_ttl_secs,
            stale_grace_secs: secs.stale_grace_secs,
            max_capacity: secs.max_capacity,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AdminConfig, BlocklistBundlesConfig, CacheConfig, CctldBlockConfig, ConfigError,
        GeoipConfig, LimitsConfig, PersonalZoneConfig, RatingFilterConfig, ResolverConfig,
        DEFAULT_ADMIN_PORT,
    };
    use crate::jobs::{JobIntervals, Tunable};
    use crate::query_log::LogRetention;
    use crate::timeout::TimeoutMode;
    use crate::upstream::{builtin_preset, BlockSignature, Category, ProviderEntry};
    use std::fs;
    use std::time::Duration;

    /// One built-in-preset voter entry with the given `enabled` flag.
    fn preset_entry(id: &str, enabled: bool) -> ProviderEntry {
        let Some(spec) = builtin_preset(id) else {
            panic!("{id} is a builtin preset");
        };
        ProviderEntry { spec, enabled }
    }

    fn temp_config_path() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("must be able to create a temp dir: {err}"),
        };
        let path = dir.path().join("resolver_config.toml");
        (dir, path)
    }

    #[test]
    fn load_of_missing_file_returns_defaults_not_an_error() {
        let (_dir, path) = temp_config_path();
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a missing file must not be an error: {err}"),
        };
        assert_eq!(config, ResolverConfig::default());
    }

    #[test]
    fn load_of_a_fully_specified_file_returns_exactly_those_values() {
        let (_dir, path) = temp_config_path();
        let toml = concat!(
            "port = 9000\ntimeout_mode = \"fail_closed\"\ntimeout_ms = 5000\n\n",
            "[[providers]]\nid = \"quad9\"\nenabled = false\n\n",
            "[[providers]]\nid = \"adguard\"\nenabled = false\n"
        );
        if let Err(err) = fs::write(&path, toml) {
            panic!("must be able to write the fixture file: {err}");
        }
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a valid file must load: {err}"),
        };
        assert_eq!(
            config,
            ResolverConfig {
                port: 9000,
                timeout_mode: TimeoutMode::FailClosed,
                timeout_ms: 5000,
                providers: vec![preset_entry("quad9", false), preset_entry("adguard", false)],
                cache: CacheConfig::default(),
                geoip: GeoipConfig::default(),
                limits: LimitsConfig::default(),
                serve_baseline_when_filters_unreachable: false,
                domain_sharing_consent: crate::config::DomainSharingConsent::NotGiven,
                persist_query_log: false,
                query_log_retention: LogRetention::Day,
                persist_cache: false,
                rating_filter: RatingFilterConfig::default(),
                personal_zone: PersonalZoneConfig::default(),
                blocklist_bundles: BlocklistBundlesConfig::default(),
                cctld_block: CctldBlockConfig::default(),
                plain_dns: crate::config::PlainDnsConfig::default(),
                local_forwarder: crate::config::LocalForwarderConfig::default(),
                admin: AdminConfig::default(),
                lan: crate::config::LanConfig::default(),
                jobs: crate::jobs::JobIntervals::default(),
            }
        );
    }

    // T-72/T-73: `[[providers]]` is an ordered array of tables; the list is
    // exactly what's written, no "fill the other from default" (that was the
    // pre-T-72 two-bool `[providers]` table).
    #[test]
    fn load_of_a_providers_array_keeps_exactly_the_listed_entries() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[[providers]]\nid = \"cloudflare-malware\"\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a valid [[providers]] file must load: {err}"),
        };
        assert_eq!(
            config.providers,
            vec![preset_entry("cloudflare-malware", true)]
        );
    }

    #[test]
    fn load_of_a_custom_provider_entry_carries_its_own_url_and_signature() {
        let (_dir, path) = temp_config_path();
        let toml = concat!(
            "[[providers]]\nid = \"my-nextdns\"\nenabled = true\n",
            "url = \"https://abc123.dns.nextdns.io/dns-query\"\n",
            "display_name = \"NextDNS (personal)\"\ncategory = \"SECURITY\"\n"
        );
        if let Err(err) = fs::write(&path, toml) {
            panic!("must be able to write the fixture file: {err}");
        }
        let Ok(config) = ResolverConfig::load(&path) else {
            panic!("a valid custom provider must load");
        };
        assert_eq!(config.providers.len(), 1);
        let entry = &config.providers[0];
        assert_eq!(entry.spec.id, "my-nextdns");
        assert_eq!(
            entry.spec.doh_url,
            "https://abc123.dns.nextdns.io/dns-query"
        );
        assert_eq!(entry.spec.category, Category::Security);
        assert_eq!(entry.spec.block_signature, BlockSignature::NullIpOrNxdomain);
    }

    #[test]
    fn load_rejects_a_legacy_providers_table() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[providers]\nquad9 = false\nadguard = false\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::LegacyProvidersTable)
        ));
    }

    #[test]
    fn load_rejects_a_custom_provider_with_an_ssrf_url() {
        let (_dir, path) = temp_config_path();
        let toml = concat!(
            "[[providers]]\nid = \"evil\"\nurl = \"https://127.0.0.1/dns-query\"\n",
            "display_name = \"x\"\ncategory = \"SECURITY\"\n"
        );
        if let Err(err) = fs::write(&path, toml) {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::InvalidProviderUrl(_))
        ));
    }

    #[test]
    fn load_rejects_duplicate_provider_ids_and_incomplete_custom_entries() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(
            &path,
            "[[providers]]\nid = \"quad9\"\n\n[[providers]]\nid = \"quad9\"\n",
        ) {
            panic!("write fixture: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::DuplicateProviderId(_))
        ));
        if let Err(err) = fs::write(&path, "[[providers]]\nid = \"mystery-provider\"\n") {
            panic!("write fixture: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::IncompleteCustomProvider(_))
        ));
    }

    #[test]
    fn load_rejects_a_misspelled_key_inside_a_providers_entry() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[[providers]]\nid = \"quad9\"\nenbaled = false\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::Toml(_))
        ));
    }

    // T-148: hard cutover, no dual-field migration shim - an old file still
    // using the pre-T-148 flat `voters_enabled` key is now a loud parse
    // error, not silently accepted (same "malformed file is fatal" rule
    // this file already applies to every other unknown key).
    #[test]
    fn load_rejects_the_old_flat_voters_enabled_key_as_unknown() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "voters_enabled = false\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::Toml(_))
        ));
    }

    #[test]
    fn load_of_a_partial_file_fills_the_rest_from_defaults() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "port = 9000\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a partial file must still load: {err}"),
        };
        assert_eq!(
            config,
            ResolverConfig {
                port: 9000,
                ..ResolverConfig::default()
            }
        );
    }

    #[test]
    fn load_rejects_a_misspelled_key_instead_of_silently_ignoring_it() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "potr = 9000\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::Toml(_))
        ));
    }

    #[test]
    fn load_rejects_structurally_invalid_toml() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "not valid toml ===") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::Toml(_))
        ));
    }

    #[test]
    fn load_rejects_a_file_one_byte_over_the_size_limit() {
        let (_dir, path) = temp_config_path();
        let oversized =
            "#".repeat(usize::try_from(super::MAX_CONFIG_FILE_SIZE + 1).unwrap_or(usize::MAX));
        if let Err(err) = fs::write(&path, oversized) {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::TooLarge)
        ));
    }

    #[test]
    fn load_accepts_a_file_exactly_at_the_size_limit() {
        let (_dir, path) = temp_config_path();
        let body = "port = 9000\n";
        let padding = "#".repeat(
            usize::try_from(super::MAX_CONFIG_FILE_SIZE).unwrap_or(usize::MAX) - body.len(),
        );
        if let Err(err) = fs::write(&path, format!("{body}{padding}")) {
            panic!("must be able to write the fixture file: {err}");
        }
        match ResolverConfig::load(&path) {
            Ok(config) => assert_eq!(config.port, 9000),
            Err(err) => panic!("a file exactly at the size limit must still load: {err}"),
        }
    }

    #[test]
    fn load_rejects_a_zero_port() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "port = 0\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::ZeroPort)
        ));
    }

    /// T-270 (хвиля 0): the two free-text custom-provider fields are the only
    /// `resolver_config.toml` strings with no shape validation, so a value
    /// built to close its string and open a new table must come back
    /// byte-identical, and `[cache]` must keep its default.
    #[test]
    fn save_then_load_keeps_a_table_injection_payload_inside_its_string() {
        let (_dir, path) = temp_config_path();
        let payload =
            "x\"]\n[cache]\nmax_capacity = 1\n#'''\"\"\"\u{202e}\u{0}`<img src=x onerror=a()>&|;%=";
        let Some(mut custom) = builtin_preset("quad9") else {
            panic!("quad9 is a builtin preset");
        };
        custom.id = "payload".to_string();
        custom.display_name = payload.to_string();
        custom.doh_url = format!("https://dns.example/{payload}");
        let mut config = ResolverConfig::default();
        config.providers.push(ProviderEntry {
            spec: custom,
            enabled: true,
        });
        assert!(config.save(&path).is_ok(), "must be able to save");
        let Ok(loaded) = ResolverConfig::load(&path) else {
            panic!("must be able to load what was just saved");
        };
        assert_eq!(loaded, config);
        assert_eq!(loaded.cache, ResolverConfig::default().cache);
    }

    #[test]
    fn save_then_load_round_trips_a_non_default_config() {
        let (_dir, path) = temp_config_path();
        let cache = match CacheConfig::from_secs(60, 7200, 7200, 172_800, 20_000) {
            Ok(cache) => cache,
            Err(err) => panic!("valid input must not be rejected: {err}"),
        };
        let Some(mut custom) = builtin_preset("quad9") else {
            panic!("quad9 is a builtin preset");
        };
        custom.id = "my-controld".to_string();
        custom.doh_url = "https://dns.controld.com/personal".to_string();
        custom.display_name = "ControlD".to_string();
        custom.category = Category::AdsTrackers;
        custom.block_signature = BlockSignature::NullIp;
        let config = ResolverConfig {
            port: 9443,
            timeout_mode: TimeoutMode::FailClosed,
            timeout_ms: 3500,
            providers: vec![
                preset_entry("quad9", false),
                preset_entry("adguard", true),
                ProviderEntry {
                    spec: custom,
                    enabled: true,
                },
            ],
            cache,
            geoip: GeoipConfig {
                blocked_countries: vec!["SE".to_string(), "DE".to_string()],
            },
            limits: LimitsConfig {
                max_concurrent_connections: 1234,
                handshake_timeout: Duration::from_millis(7_500),
                idle_timeout: Duration::from_millis(45_500),
            },
            serve_baseline_when_filters_unreachable: true,
            domain_sharing_consent: crate::config::DomainSharingConsent::Given,
            persist_query_log: true,
            query_log_retention: LogRetention::Day,
            persist_cache: true,
            rating_filter: RatingFilterConfig {
                enabled: true,
                lists: vec!["ua".to_string(), "global".to_string()],
            },
            personal_zone: PersonalZoneConfig::default(),
            blocklist_bundles: BlocklistBundlesConfig::default(),
            cctld_block: CctldBlockConfig {
                blocked_codes: vec!["ru".to_string(), "cn".to_string()],
            },
            plain_dns: crate::config::PlainDnsConfig { enabled: true },
            local_forwarder: crate::config::LocalForwarderConfig::default(),
            admin: AdminConfig { port: 9000 },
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
        if let Err(err) = config.save(&path) {
            panic!("must be able to save: {err}");
        }
        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("must be able to load what was just saved: {err}"),
        };
        assert_eq!(loaded, config);
    }

    #[test]
    fn save_overwrites_a_preexisting_file_entirely() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(
            &path,
            "port = 1\ntimeout_mode = \"fail_open\"\ntimeout_ms = 1\n",
        ) {
            panic!("must be able to write the fixture file: {err}");
        }
        let config = ResolverConfig::default();
        if let Err(err) = config.save(&path) {
            panic!("must be able to save: {err}");
        }
        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("must be able to load what was just saved: {err}"),
        };
        assert_eq!(loaded, config);
    }

    #[test]
    fn load_rejects_a_zero_timeout() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "timeout_ms = 0\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::ZeroTimeout)
        ));
    }

    // T-146: `persist_query_log` - absent from a partial file defaults to
    // `false` (memory-only log, today's behaviour); a `true` round-trips;
    // no admin route touches it, so `save()` is the only writer.
    #[test]
    fn persist_query_log_is_absent_by_default_and_round_trips_when_set() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "port = 9000\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        match ResolverConfig::load(&path) {
            Ok(config) => assert!(
                !config.persist_query_log,
                "a field absent from a partial file must default to false"
            ),
            Err(err) => panic!("a partial file must still load: {err}"),
        }

        let enabled = ResolverConfig {
            persist_query_log: true,
            ..ResolverConfig::default()
        };
        if let Err(err) = enabled.save(&path) {
            panic!("must be able to save: {err}");
        }
        match ResolverConfig::load(&path) {
            Ok(config) => assert!(config.persist_query_log, "a saved `true` must round-trip"),
            Err(err) => panic!("must be able to load what was just saved: {err}"),
        }
    }

    // T-291: `query_log_retention` - absent defaults to "24h"; every
    // choice round-trips by its stable name; an unknown value is loud.
    #[test]
    fn query_log_retention_defaults_to_a_day_and_round_trips_every_choice() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "port = 9000\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        match ResolverConfig::load(&path) {
            Ok(config) => assert_eq!(config.query_log_retention, LogRetention::Day),
            Err(err) => panic!("a partial file must still load: {err}"),
        }
        for retention in [
            LogRetention::Day,
            LogRetention::ThreeDays,
            LogRetention::SevenDays,
            LogRetention::ThirtyDays,
        ] {
            let config = ResolverConfig {
                persist_query_log: retention.needs_disk(),
                query_log_retention: retention,
                ..ResolverConfig::default()
            };
            if let Err(err) = config.save(&path) {
                panic!("must be able to save: {err}");
            }
            match ResolverConfig::load(&path) {
                Ok(back) => assert_eq!(back.query_log_retention, retention),
                Err(err) => panic!("must load what was just saved: {err}"),
            }
        }
        let Ok(text) = fs::read_to_string(&path) else {
            panic!("must read the saved file");
        };
        assert!(text.contains("query_log_retention = \"30d\""), "{text}");
    }

    // T-318: `[jobs]` loads, holds only what differs from the default, and
    // refuses a value outside its task's bounds or an unknown key.
    #[test]
    fn load_reads_jobs_intervals_and_defaults_the_rest() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(
            &path,
            "[jobs]\ngeoip_update_secs = 604800\ncache_flush_secs = 15\n",
        ) {
            panic!("must be able to write the fixture file: {err}");
        }
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a valid [jobs] table must load: {err}"),
        };
        assert_eq!(
            config.jobs,
            JobIntervals::default()
                .with(Tunable::GeoipUpdater, Duration::from_hours(168))
                .with(Tunable::CachePersister, Duration::from_secs(15))
        );
    }

    #[test]
    fn load_rejects_a_jobs_interval_out_of_range() {
        for (key, secs) in [
            ("geoip_update_secs", 86_399_u64),
            ("geoip_update_secs", 604_801),
            ("query_log_flush_secs", 14),
            ("personal_zone_secs", 901),
            ("reachability_idle_secs", 301),
        ] {
            let (_dir, path) = temp_config_path();
            if let Err(err) = fs::write(&path, format!("[jobs]\n{key} = {secs}\n")) {
                panic!("must be able to write the fixture file: {err}");
            }
            match ResolverConfig::load(&path) {
                Err(ConfigError::JobIntervalOutOfRange { key: got, .. }) => assert_eq!(got, key),
                other => panic!("{key} = {secs} must be refused, got {other:?}"),
            }
        }
    }

    #[test]
    fn load_rejects_an_unknown_jobs_key_and_a_fixed_task() {
        for line in [
            "pause_poll_secs = 5",
            "cert_trust_poll_secs = 60",
            "geoip_update = 86400",
        ] {
            let (_dir, path) = temp_config_path();
            if let Err(err) = fs::write(&path, format!("[jobs]\n{line}\n")) {
                panic!("must be able to write the fixture file: {err}");
            }
            assert!(ResolverConfig::load(&path).is_err(), "{line}");
        }
    }

    #[test]
    fn save_writes_no_jobs_table_while_every_interval_is_the_default() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = ResolverConfig::default().save(&path) {
            panic!("must be able to save: {err}");
        }
        let Ok(text) = fs::read_to_string(&path) else {
            panic!("the file must be readable");
        };
        assert!(!text.contains("[jobs]"), "{text}");
    }

    #[test]
    fn load_rejects_an_unknown_query_log_retention() {
        for bad in ["\"2d\"", "\"ThirtyDays\"", "30", "\"\""] {
            let (_dir, path) = temp_config_path();
            if let Err(err) = fs::write(&path, format!("query_log_retention = {bad}\n")) {
                panic!("must be able to write the fixture file: {err}");
            }
            assert!(
                matches!(ResolverConfig::load(&path), Err(ConfigError::Toml(_))),
                "{bad} must not load"
            );
        }
    }

    // A hand-edited longer window without persistence is accepted (the
    // operator's choice; it simply ends at the next restart).
    #[test]
    fn a_long_retention_without_persistence_still_loads() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "query_log_retention = \"7d\"\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        match ResolverConfig::load(&path) {
            Ok(config) => {
                assert_eq!(config.query_log_retention, LogRetention::SevenDays);
                assert!(!config.persist_query_log);
            }
            Err(err) => panic!("must load: {err}"),
        }
    }

    // T-97: `persist_cache` - independent second flag, same shape as
    // `persist_query_log`: absent from a partial file defaults to `false`
    // (memory-only cache), a `true` round-trips, `save()` is the only writer.
    #[test]
    fn persist_cache_is_absent_by_default_and_round_trips_when_set() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "port = 9000\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        match ResolverConfig::load(&path) {
            Ok(config) => assert!(
                !config.persist_cache,
                "a field absent from a partial file must default to false"
            ),
            Err(err) => panic!("a partial file must still load: {err}"),
        }

        let enabled = ResolverConfig {
            persist_cache: true,
            ..ResolverConfig::default()
        };
        if let Err(err) = enabled.save(&path) {
            panic!("must be able to save: {err}");
        }
        match ResolverConfig::load(&path) {
            Ok(config) => assert!(config.persist_cache, "a saved `true` must round-trip"),
            Err(err) => panic!("must be able to load what was just saved: {err}"),
        }
    }

    // T-97: an unknown key inside the file is still rejected loudly with the
    // new field present (deny_unknown_fields is unchanged).
    #[test]
    fn load_rejects_a_misspelled_persist_cache_key() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "persist_cahce = true\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::Toml(_))
        ));
    }

    // T-124/T-126: [rating_filter] - default OFF and empty, a hand-edited
    // table with valid lists round-trips, a bad list entry / a misspelled
    // key are both loud load-time errors (not a silently-inert filter).

    #[test]
    fn rating_filter_is_off_and_empty_by_default() {
        let (_dir, path) = temp_config_path();
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a missing file must still load: {err}"),
        };
        assert_eq!(config.rating_filter, RatingFilterConfig::default());
        assert!(!config.rating_filter.enabled);
        assert!(config.rating_filter.lists.is_empty());
    }

    #[test]
    fn load_of_a_rating_filter_table_lowercases_and_dedups_its_lists() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(
            &path,
            "[rating_filter]\nenabled = true\nlists = [\"UA\", \"global\", \"ua\"]\n",
        ) {
            panic!("must be able to write the fixture file: {err}");
        }
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a valid [rating_filter] table must load: {err}"),
        };
        assert!(config.rating_filter.enabled);
        assert_eq!(
            config.rating_filter.lists,
            vec!["ua".to_string(), "global".to_string()],
            "codes lowercased, order preserved, duplicate dropped"
        );
    }

    #[test]
    fn rating_filter_enabled_with_no_lists_is_not_a_load_error() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[rating_filter]\nenabled = true\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        match ResolverConfig::load(&path) {
            Ok(config) => {
                assert!(config.rating_filter.enabled);
                assert!(config.rating_filter.lists.is_empty());
            }
            Err(err) => panic!("an enabled-but-empty filter must still load: {err}"),
        }
    }

    #[test]
    fn load_rejects_a_bad_rating_filter_list_entry() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[rating_filter]\nlists = [\"uka\"]\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::InvalidRatingFilterList(entry)) if entry == "uka"
        ));
    }

    // T-127: a well-formed code that names no distributed dataset is a
    // distinct, loud rejection — not silently accepted then never loaded.
    #[test]
    fn load_rejects_a_rating_filter_list_code_with_no_dataset() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[rating_filter]\nlists = [\"fr\"]\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::UnknownRatingFilterList(entry)) if entry == "fr"
        ));
    }

    // ---- T-122/T-123 (Батч 4.2): `gov-<cc>` / `edu` code shapes ----

    #[test]
    fn load_accepts_the_new_gov_and_edu_codes() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(
            &path,
            "[rating_filter]\nenabled = true\nlists = [\"GOV-UA\", \"edu\"]\n",
        ) {
            panic!("must be able to write the fixture file: {err}");
        }
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("gov-ua/edu are published datasets, must load: {err}"),
        };
        assert_eq!(
            config.rating_filter.lists,
            vec!["gov-ua".to_string(), "edu".to_string()],
            "gov-* lowercases the same way a country code does"
        );
    }

    #[test]
    fn load_rejects_a_malformed_gov_code() {
        let (_dir, path) = temp_config_path();
        // Well-formed shape check must fire before the dataset-membership
        // check — `gov-` with no 2-letter country is a shape error, not a
        // "no such dataset" one.
        if let Err(err) = fs::write(&path, "[rating_filter]\nlists = [\"gov-\"]\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::InvalidRatingFilterList(entry)) if entry == "gov-"
        ));
    }

    #[test]
    fn load_rejects_a_gov_code_with_no_published_dataset() {
        let (_dir, path) = temp_config_path();
        // Well-formed (`gov-` + 2 letters), but Батч 4.2 shipped no
        // `gov-de.txt` (SPEC.md §5.3 stated gap) — must fail the same way
        // an unpublished country code already does (`"fr"` above).
        if let Err(err) = fs::write(&path, "[rating_filter]\nlists = [\"gov-de\"]\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::UnknownRatingFilterList(entry)) if entry == "gov-de"
        ));
    }

    #[test]
    fn load_rejects_a_bare_gov_code_with_no_country_suffix() {
        let (_dir, path) = temp_config_path();
        // A bare "gov" (no "-<cc>") must never be treated as a valid code —
        // the validator requires the "gov-" prefix precisely so this can't
        // collide with a future two-letter country code.
        if let Err(err) = fs::write(&path, "[rating_filter]\nlists = [\"gov\"]\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::InvalidRatingFilterList(entry)) if entry == "gov"
        ));
    }

    #[test]
    fn load_rejects_a_misspelled_rating_filter_key() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[rating_filter]\nenbaled = true\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::Toml(_))
        ));
    }

    // ---- T-138 (Батч 4.5): [personal_zone] validation ----

    #[test]
    fn load_of_a_missing_personal_zone_table_defaults_to_disabled() {
        let (_dir, path) = temp_config_path();
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("an absent table must default, not error: {err}"),
        };
        assert_eq!(config.personal_zone, PersonalZoneConfig::default());
    }

    #[test]
    fn load_accepts_a_fully_specified_personal_zone_table() {
        let (_dir, path) = temp_config_path();
        let toml = "[personal_zone]\nenabled = true\nfrequency_window_days = 21\n\
                     frequency_top_n = 50\nregularity_window_days = 10\nregularity_min_days = 3\n";
        if let Err(err) = fs::write(&path, toml) {
            panic!("must be able to write the fixture file: {err}");
        }
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a well-formed table must load: {err}"),
        };
        assert_eq!(
            config.personal_zone,
            PersonalZoneConfig {
                enabled: true,
                frequency_window_days: 21,
                frequency_top_n: 50,
                regularity_window_days: 10,
                regularity_min_days: 3,
            }
        );
    }

    #[test]
    fn load_rejects_a_zero_frequency_window() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[personal_zone]\nfrequency_window_days = 0\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::PersonalZoneWindowOutOfRange {
                field: "frequency_window_days"
            })
        ));
    }

    // Security/boundary: a window above the provable cap is rejected, not
    // silently accepted as an ever-growing per-domain ring.
    #[test]
    fn load_rejects_a_regularity_window_above_the_cap() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[personal_zone]\nregularity_window_days = 91\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::PersonalZoneWindowOutOfRange {
                field: "regularity_window_days"
            })
        ));
    }

    #[test]
    fn load_rejects_a_zero_frequency_top_n() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[personal_zone]\nfrequency_top_n = 0\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::ZeroPersonalZoneFrequencyTopN)
        ));
    }

    // Misuse/fool: a `regularity_min_days` above its own window can never be
    // satisfied by construction — rejected rather than silently inert.
    #[test]
    fn load_rejects_a_regularity_min_days_exceeding_its_window() {
        let (_dir, path) = temp_config_path();
        let toml = "[personal_zone]\nregularity_window_days = 5\nregularity_min_days = 6\n";
        if let Err(err) = fs::write(&path, toml) {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::PersonalZoneRegularityMinOutOfRange)
        ));
    }

    #[test]
    fn load_rejects_a_zero_regularity_min_days() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[personal_zone]\nregularity_min_days = 0\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::PersonalZoneRegularityMinOutOfRange)
        ));
    }

    #[test]
    fn load_rejects_a_misspelled_personal_zone_key() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[personal_zone]\nenbaled = true\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::Toml(_))
        ));
    }

    // T-218 Фаза 7, Батч 7.3: [blocklist_bundles] - default off, but unlike
    // [rating_filter] a missing `sources` key defaults to *every* published
    // source id, not empty (advisor review - Артборд F shows every source
    // checked on enable; struct doc on `BlocklistBundlesConfig` has the full
    // rationale). An unknown source id is a loud load-time error, same
    // "hand-edited file, no silent no-op" discipline every table here has.

    #[test]
    fn blocklist_bundles_is_off_by_default_and_sources_defaults_to_none() {
        let (_dir, path) = temp_config_path();
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a missing file must still load: {err}"),
        };
        assert_eq!(config.blocklist_bundles, BlocklistBundlesConfig::default());
        assert!(!config.blocklist_bundles.enabled);
        assert_eq!(
            config.blocklist_bundles.sources, None,
            "an absent [blocklist_bundles] table means \"every current source\", not a frozen list \
             (advisor review round 2 - a plain empty-Vec-by-default would freeze today's id set into \
             the file on the first unrelated admin save)"
        );
    }

    #[test]
    fn blocklist_bundles_enabled_with_no_sources_key_stays_none() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[blocklist_bundles]\nenabled = true\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("enabled with no sources key must still load: {err}"),
        };
        assert!(config.blocklist_bundles.enabled);
        assert_eq!(
            config.blocklist_bundles.sources, None,
            "an omitted sources key must stay None (\"every current source\"), never a frozen Vec"
        );
    }

    #[test]
    fn blocklist_bundles_enabled_with_an_explicit_empty_sources_list_still_loads() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[blocklist_bundles]\nenabled = true\nsources = []\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        match ResolverConfig::load(&path) {
            Ok(config) => {
                assert!(config.blocklist_bundles.enabled);
                assert_eq!(
                    config.blocklist_bundles.sources,
                    Some(Vec::new()),
                    "an explicit empty list is Some(vec![]), distinct from the None default"
                );
            }
            Err(err) => {
                panic!("an explicit empty sources list must still load (loud, not an error): {err}")
            }
        }
    }

    #[test]
    fn load_of_a_blocklist_bundles_table_dedups_its_sources() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(
            &path,
            "[blocklist_bundles]\nenabled = true\nsources = [\"hagezi-multi-pro\", \"1hosts-lite\", \"hagezi-multi-pro\"]\n",
        ) {
            panic!("must be able to write the fixture file: {err}");
        }
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a valid [blocklist_bundles] table must load: {err}"),
        };
        assert_eq!(
            config.blocklist_bundles.sources,
            Some(vec![
                "hagezi-multi-pro".to_string(),
                "1hosts-lite".to_string()
            ]),
            "order preserved, duplicate dropped"
        );
    }

    #[test]
    fn load_rejects_an_unknown_blocklist_bundle_source() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(
            &path,
            "[blocklist_bundles]\nsources = [\"not-a-real-source\"]\n",
        ) {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::UnknownBlocklistBundleSource(entry)) if entry == "not-a-real-source"
        ));
    }

    #[test]
    fn blocklist_bundle_source_ids_are_case_sensitive() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(
            &path,
            "[blocklist_bundles]\nsources = [\"HaGeZi-Multi-Pro\"]\n",
        ) {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::UnknownBlocklistBundleSource(_))
        ));
    }

    #[test]
    fn save_then_load_round_trips_a_blocklist_bundles_table_with_an_explicit_selection() {
        let (_dir, path) = temp_config_path();
        let config = ResolverConfig {
            blocklist_bundles: BlocklistBundlesConfig {
                enabled: true,
                sources: Some(vec!["hagezi-tif".to_string()]),
            },
            ..ResolverConfig::default()
        };
        if let Err(err) = config.save(&path) {
            panic!("must be able to save: {err}");
        }
        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("must be able to reload what was just saved: {err}"),
        };
        assert_eq!(loaded.blocklist_bundles, config.blocklist_bundles);
    }

    // Advisor review round 2: saving a config whose `blocklist_bundles` was
    // never touched (still `None`) must round-trip as `None`, not get
    // silently rewritten to a frozen `Some(<today's ids>)` - the whole point
    // of the `Option` design (struct doc on `BlocklistBundlesConfig`).
    #[test]
    fn save_then_load_of_an_untouched_blocklist_bundles_table_stays_none() {
        let (_dir, path) = temp_config_path();
        let config = ResolverConfig::default();
        assert_eq!(config.blocklist_bundles.sources, None);
        if let Err(err) = config.save(&path) {
            panic!("must be able to save: {err}");
        }
        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("must be able to reload what was just saved: {err}"),
        };
        assert_eq!(
            loaded.blocklist_bundles.sources, None,
            "an unrelated save must never freeze today's BLOCKLIST_SOURCES into the file"
        );
    }

    // T-305 batch 4: [local_forwarder].

    fn load_text(text: &str) -> Result<ResolverConfig, ConfigError> {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, text) {
            panic!("must be able to write the fixture file: {err}");
        }
        ResolverConfig::load(&path)
    }

    #[test]
    fn a_local_forwarder_table_loads_normalized_and_round_trips() {
        let config = match load_text(
            "[local_forwarder]\nserver = \"192.168.1.1\"\nsuffixes = [\"Corp.Local.\", \"corp.local\", \"home.arpa\"]\n",
        ) {
            Ok(config) => config,
            Err(err) => panic!("a valid table must load: {err}"),
        };
        assert_eq!(
            config.local_forwarder.server,
            Some(std::net::SocketAddr::from(([192, 168, 1, 1], 53)))
        );
        assert_eq!(config.local_forwarder.suffixes, ["corp.local", "home.arpa"]);
        let (_dir, path) = temp_config_path();
        if let Err(err) = config.save(&path) {
            panic!("must be able to save: {err}");
        }
        match ResolverConfig::load(&path) {
            Ok(loaded) => assert_eq!(loaded.local_forwarder, config.local_forwarder),
            Err(err) => panic!("must reload what was saved: {err}"),
        }
    }

    #[test]
    fn an_inert_local_forwarder_table_is_not_written() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = ResolverConfig::default().save(&path) {
            panic!("must be able to save: {err}");
        }
        let text = fs::read_to_string(&path).unwrap_or_default();
        assert!(!text.contains("local_forwarder"), "{text}");
    }

    #[test]
    fn the_admin_table_is_written_only_when_not_the_default() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let path = dir.path().join("resolver_config.toml");
        let mut config = ResolverConfig::default();
        if let Err(err) = config.save(&path) {
            panic!("save: {err}");
        }
        let text = fs::read_to_string(&path).unwrap_or_default();
        assert!(!text.contains("[admin]"), "{text}");
        config.admin.port = 9000;
        if let Err(err) = config.save(&path) {
            panic!("save: {err}");
        }
        match ResolverConfig::load(&path) {
            Ok(loaded) => assert_eq!(loaded.admin.port, 9000),
            Err(err) => panic!("load: {err}"),
        }
        for (text, expected) in [
            ("[admin]\n", Some(DEFAULT_ADMIN_PORT)),
            ("[admin]\nport = 0\n", None),
            ("[admin]\nport = 8444\nhost = \"0.0.0.0\"\n", None),
        ] {
            if let Err(err) = fs::write(&path, text) {
                panic!("write: {err}");
            }
            let loaded = ResolverConfig::load(&path)
                .ok()
                .map(|config| config.admin.port);
            assert_eq!(loaded, expected, "{text}");
        }
    }

    #[test]
    fn the_admin_port_must_differ_from_the_doh_port_only_where_checked() {
        let mut config = ResolverConfig {
            port: DEFAULT_ADMIN_PORT,
            ..ResolverConfig::default()
        };
        assert!(matches!(
            config.check_admin_port(),
            Err(ConfigError::AdminPortIsDohPort(DEFAULT_ADMIN_PORT))
        ));
        config.admin.port = 9000;
        assert!(config.check_admin_port().is_ok());
    }

    #[test]
    fn plain_dns_is_written_only_while_on() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = ResolverConfig::default().save(&path) {
            panic!("must be able to save: {err}");
        }
        let text = fs::read_to_string(&path).unwrap_or_default();
        assert!(!text.contains("plain_dns"), "{text}");

        let mut config = ResolverConfig::default();
        config.plain_dns.enabled = true;
        if let Err(err) = config.save(&path) {
            panic!("must be able to save: {err}");
        }
        let text = fs::read_to_string(&path).unwrap_or_default();
        assert!(text.contains("[plain_dns]"), "{text}");
        match ResolverConfig::load(&path) {
            Ok(loaded) => assert!(loaded.plain_dns.enabled),
            Err(err) => panic!("must reload what was saved: {err}"),
        }
    }

    #[test]
    fn a_server_without_suffixes_is_kept_and_suffixes_without_a_server_refused() {
        match load_text("[local_forwarder]\nserver = \"10.0.0.1:5353\"\n") {
            Ok(config) => assert!(config.local_forwarder.server.is_some()),
            Err(err) => panic!("a server alone is inert, not an error: {err}"),
        }
        assert!(matches!(
            load_text("[local_forwarder]\nsuffixes = [\"corp.local\"]\n"),
            Err(ConfigError::LocalForwarderWithoutServer)
        ));
    }

    #[test]
    fn a_bad_local_forwarder_table_is_refused_without_echoing_it() {
        for (text, server_error) in [
            ("server = \"8.8.8.8\"", true),
            ("server = \"dc1.corp.local\"", true),
            ("server = \"127.0.0.1\"", true),
            ("server = \"10.0.0.1\"\nsuffixes = [\"com\"]", false),
            (
                "server = \"10.0.0.1\"\nsuffixes = [\"ok.lan\", \"secret..lan\"]",
                false,
            ),
        ] {
            let Err(err) = load_text(&format!("[local_forwarder]\n{text}\n")) else {
                panic!("must be refused: {text}");
            };
            match (&err, server_error) {
                (ConfigError::InvalidLocalForwarderServer(_), true)
                | (ConfigError::InvalidLocalForwarderSuffix { .. }, false) => {}
                _ => panic!("{text}: unexpected {err:?}"),
            }
            let shown = err.to_string();
            for secret in ["8.8.8.8", "dc1", "secret", "\"com\""] {
                assert!(!shown.contains(secret), "{shown}");
            }
        }
        let many: Vec<String> = (0..=crate::local_forward::MAX_LOCAL_SUFFIXES)
            .map(|i| format!("\"z{i}.lan\""))
            .collect();
        assert!(matches!(
            load_text(&format!(
                "[local_forwarder]\nserver = \"10.0.0.1\"\nsuffixes = [{}]\n",
                many.join(", ")
            )),
            Err(ConfigError::TooManyLocalForwarderSuffixes { .. })
        ));
    }

    // T-305 batch 6: [lan].

    // T-305 batch 7a: the Linux package's example config, and the same
    // file with its commented-out tables switched on, load.
    #[cfg(feature = "server")]
    #[test]
    fn the_linux_package_example_config_loads() {
        let example = include_str!("../../../packaging/linux/resolver_config.example.toml");
        let loaded = match load_text(example) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the example must load: {err}"),
        };
        assert_eq!(loaded.port, 8443);
        assert!(!loaded.plain_dns.enabled);
        // Only the commented-out settings lines, not the prose.
        let uncommented: String = example
            .lines()
            .map(|line| match line.strip_prefix("# ") {
                Some(setting) if setting.starts_with('[') || setting.contains(" = ") => setting,
                _ => line,
            })
            .flat_map(|line| [line, "\n"])
            .collect();
        let loaded = match load_text(&uncommented) {
            Ok(loaded) => loaded,
            Err(err) => panic!("the example's optional tables must load: {err}"),
        };
        assert_eq!(loaded.lan.listen.len(), 1);
        assert!(loaded.local_forwarder.server.is_some());
    }

    #[cfg(feature = "server")]
    #[test]
    fn a_lan_table_loads_and_round_trips() {
        let config = match load_text(
            "[lan]\nlisten = [\"192.168.1.10\", \"fd00::10\"]\n\
             allow_from = [\"192.168.1.0/24\", \"fd00::/64\", \"192.168.1.0/24\"]\n",
        ) {
            Ok(config) => config,
            Err(err) => panic!("a valid table must load: {err}"),
        };
        assert!(config.lan.is_active());
        assert_eq!(config.lan.listen.len(), 2);
        assert_eq!(config.lan.allow_from.len(), 2, "duplicates are folded");
        let (_dir, path) = temp_config_path();
        if let Err(err) = config.save(&path) {
            panic!("must be able to save: {err}");
        }
        match ResolverConfig::load(&path) {
            Ok(loaded) => assert_eq!(loaded.lan, config.lan),
            Err(err) => panic!("must reload what was saved: {err}"),
        }
        let (_dir, path) = temp_config_path();
        if let Err(err) = ResolverConfig::default().save(&path) {
            panic!("must be able to save: {err}");
        }
        let text = fs::read_to_string(&path).unwrap_or_default();
        assert!(!text.contains("[lan]"), "{text}");
    }

    #[cfg(feature = "server")]
    #[test]
    fn lan_encrypted_ports_load_round_trip_and_are_checked() {
        let base = "[lan]\nlisten = [\"192.168.1.10\"]\nallow_from = [\"192.168.1.0/24\"]\n";
        let config = match load_text(&format!("{base}doh_port = 443\ndot_port = 853\n")) {
            Ok(config) => config,
            Err(err) => panic!("must load: {err}"),
        };
        assert_eq!(
            (config.lan.doh_port, config.lan.dot_port),
            (Some(443), Some(853))
        );
        let (_dir, path) = temp_config_path();
        if let Err(err) = config.save(&path) {
            panic!("must be able to save: {err}");
        }
        match ResolverConfig::load(&path) {
            Ok(loaded) => assert_eq!(loaded.lan, config.lan),
            Err(err) => panic!("must reload what was saved: {err}"),
        }
        let plain = match load_text(base) {
            Ok(config) => config,
            Err(err) => panic!("must load: {err}"),
        };
        let (_dir, path) = temp_config_path();
        if let Err(err) = plain.save(&path) {
            panic!("must be able to save: {err}");
        }
        let text = fs::read_to_string(&path).unwrap_or_default();
        assert!(!text.contains("_port"), "absent ports stay absent: {text}");

        for (extra, field) in [
            ("doh_port = 0\n", "doh_port"),
            ("dot_port = 53\n", "dot_port"),
            ("doh_port = 8853\ndot_port = 8853\n", "dot_port"),
        ] {
            assert!(
                matches!(
                    load_text(&format!("{base}{extra}")),
                    Err(ConfigError::InvalidLanPort { field: f, .. }) if f == field
                ),
                "{extra}"
            );
        }
        assert!(matches!(
            load_text("[lan]\nallow_from = [\"10.0.0.0/8\"]\ndoh_port = 443\n"),
            Err(ConfigError::InvalidLanPort {
                field: "doh_port",
                ..
            })
        ));
        assert!(load_text(&format!("{base}doh_port = 65535\n")).is_ok());
        assert!(load_text(&format!("{base}doh_port = 65536\n")).is_err());
    }

    #[cfg(feature = "server")]
    #[test]
    fn allow_from_without_listen_is_inert_and_kept() {
        let config = match load_text("[lan]\nallow_from = [\"10.0.0.0/8\"]\n") {
            Ok(config) => config,
            Err(err) => panic!("must load: {err}"),
        };
        assert!(!config.lan.is_active());
        assert_eq!(config.lan.allow_from.len(), 1);
    }

    #[cfg(feature = "server")]
    #[test]
    fn a_bad_lan_listen_address_is_refused() {
        for listen in [
            "0.0.0.0",
            "::",
            "127.0.0.1",
            "::1",
            "8.8.8.8",
            "2001:db8::1",
            "224.0.0.251",
            "ff02::fb",
            "fe80::1",
            "::ffff:192.168.1.10",
            "lan.example",
        ] {
            let text =
                format!("[lan]\nlisten = [\"{listen}\"]\nallow_from = [\"192.168.1.0/24\"]\n");
            assert!(
                matches!(load_text(&text), Err(ConfigError::InvalidLanListen { .. })),
                "{listen} must be refused"
            );
        }
        let twice =
            "[lan]\nlisten = [\"10.0.0.2\", \"10.0.0.2\"]\nallow_from = [\"10.0.0.0/24\"]\n";
        assert!(matches!(
            load_text(twice),
            Err(ConfigError::InvalidLanListen { index: 2, .. })
        ));
        // The entry is named by position, never echoed: it may be a name.
        let named =
            "[lan]\nlisten = [\"10.0.0.2\", \"lan.example\"]\nallow_from = [\"10.0.0.0/24\"]\n";
        match load_text(named) {
            Err(err) => {
                let text = err.to_string();
                assert!(!text.contains("lan.example"), "{text}");
                assert!(text.contains("entry 2"), "{text}");
            }
            Ok(_) => panic!("a name is not an address"),
        }
        for ok in [
            "10.1.2.3",
            "172.16.0.5",
            "100.64.1.1",
            "169.254.3.4",
            "fd12::5",
        ] {
            let text = format!("[lan]\nlisten = [\"{ok}\"]\nallow_from = [\"10.0.0.0/8\"]\n");
            assert!(load_text(&text).is_ok(), "{ok} must load");
        }
    }

    #[cfg(feature = "server")]
    #[test]
    fn allow_from_must_lie_wholly_inside_a_private_block() {
        for prefix in [
            "0.0.0.0/0",
            "10.0.0.0/7",
            "192.168.0.0/8",
            "172.16.0.0/11",
            "100.0.0.0/8",
            "8.8.8.0/24",
            "::/0",
            "fc00::/6",
            "2001:db8::/32",
            "192.168.1.10/24",
            "::ffff:192.168.1.0/120",
            "192.168.1.0",
        ] {
            let text = format!("[lan]\nlisten = [\"192.168.1.10\"]\nallow_from = [\"{prefix}\"]\n");
            assert!(
                matches!(
                    load_text(&text),
                    Err(ConfigError::InvalidLanAllowFrom { .. })
                ),
                "{prefix} must be refused"
            );
        }
        for prefix in [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "100.64.0.0/10",
            "169.254.0.0/16",
            "fc00::/7",
            "fe80::/10",
            "192.168.1.7/32",
        ] {
            let text = format!("[lan]\nlisten = [\"192.168.1.10\"]\nallow_from = [\"{prefix}\"]\n");
            assert!(load_text(&text).is_ok(), "{prefix} must load");
        }
    }

    #[cfg(feature = "server")]
    #[test]
    fn lan_listen_needs_allow_from_and_limits_hold() {
        assert!(matches!(
            load_text("[lan]\nlisten = [\"192.168.1.10\"]\n"),
            Err(ConfigError::LanListenWithoutAllowFrom)
        ));
        let listen: Vec<String> = (1..=super::MAX_LAN_LISTEN + 1)
            .map(|i| format!("\"10.0.0.{i}\""))
            .collect();
        assert!(matches!(
            load_text(&format!(
                "[lan]\nlisten = [{}]\nallow_from = [\"10.0.0.0/8\"]\n",
                listen.join(", ")
            )),
            Err(ConfigError::TooManyLanEntries {
                field: "listen",
                ..
            })
        ));
        let allow: Vec<String> = (0..=super::MAX_LAN_ALLOW_FROM)
            .map(|i| format!("\"10.{i}.0.0/16\""))
            .collect();
        assert!(matches!(
            load_text(&format!(
                "[lan]\nlisten = [\"10.0.0.1\"]\nallow_from = [{}]\n",
                allow.join(", ")
            )),
            Err(ConfigError::TooManyLanEntries {
                field: "allow_from",
                ..
            })
        ));
    }

    #[cfg(feature = "server")]
    #[test]
    fn the_local_forwarder_may_not_be_our_own_lan_listener() {
        let lan = "[lan]\nlisten = [\"192.168.1.10\"]\nallow_from = [\"192.168.1.0/24\"]\n";
        assert!(matches!(
            load_text(&format!(
                "{lan}[local_forwarder]\nserver = \"192.168.1.10\"\n"
            )),
            Err(ConfigError::LocalForwarderIsLanListener)
        ));
        assert!(load_text(&format!(
            "{lan}[local_forwarder]\nserver = \"192.168.1.10:5353\"\n"
        ))
        .is_ok());
        assert!(load_text(&format!(
            "{lan}[local_forwarder]\nserver = \"192.168.1.1\"\n"
        ))
        .is_ok());
    }

    #[cfg(not(feature = "server"))]
    #[test]
    fn the_desktop_build_refuses_a_lan_table() {
        assert!(matches!(
            load_text("[lan]\nlisten = [\"192.168.1.10\"]\nallow_from = [\"192.168.1.0/24\"]\n"),
            Err(ConfigError::Toml(_))
        ));
    }

    // Фаза 5, T-115: [cctld_block] - default empty (same "opt-in list, not a
    // default policy" convention as [geoip]), entries normalized to
    // lowercase (not uppercase, unlike [geoip] - a domain-label comparison,
    // not a display code), a malformed code is a loud load-time error, not
    // silently stored to match nothing.

    #[test]
    fn load_of_a_missing_cctld_block_table_defaults_to_an_empty_blocked_list() {
        let (_dir, path) = temp_config_path();
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a missing file must still load: {err}"),
        };
        assert_eq!(config.cctld_block, CctldBlockConfig::default());
        assert!(config.cctld_block.blocked_codes.is_empty());
    }

    #[test]
    fn load_of_a_cctld_block_table_normalizes_codes_to_lowercase() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[cctld_block]\nblocked_codes = [\"RU\", \"Cn\"]\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a valid [cctld_block] table must load: {err}"),
        };
        assert_eq!(
            config.cctld_block.blocked_codes,
            vec!["ru".to_string(), "cn".to_string()]
        );
    }

    #[test]
    fn load_of_a_cctld_block_table_dedups_its_codes() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(
            &path,
            "[cctld_block]\nblocked_codes = [\"ru\", \"cn\", \"ru\"]\n",
        ) {
            panic!("must be able to write the fixture file: {err}");
        }
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a valid [cctld_block] table must load: {err}"),
        };
        assert_eq!(
            config.cctld_block.blocked_codes,
            vec!["ru".to_string(), "cn".to_string()],
            "order preserved, duplicate dropped"
        );
    }

    #[test]
    fn load_rejects_a_three_letter_cctld_code() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[cctld_block]\nblocked_codes = [\"RUS\"]\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::InvalidCctldCode(code)) if code == "RUS"
        ));
    }

    #[test]
    fn load_rejects_a_non_alphabetic_cctld_code() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[cctld_block]\nblocked_codes = [\"1u\"]\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::InvalidCctldCode(_))
        ));
    }

    #[test]
    fn load_rejects_a_misspelled_key_inside_the_cctld_block_table() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[cctld_block]\nblcoked_codes = [\"ru\"]\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::Toml(_))
        ));
    }

    #[test]
    fn save_then_load_round_trips_a_cctld_block_table() {
        let (_dir, path) = temp_config_path();
        let config = ResolverConfig {
            cctld_block: CctldBlockConfig {
                blocked_codes: vec!["ru".to_string(), "cn".to_string()],
            },
            ..ResolverConfig::default()
        };
        if let Err(err) = config.save(&path) {
            panic!("must be able to save: {err}");
        }
        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("must be able to reload what was just saved: {err}"),
        };
        assert_eq!(loaded.cctld_block, config.cctld_block);
    }

    // T-76: [geoip] - default empty (SPEC.md §3.5's own stated default: an
    // opt-in list, not a default policy), entries normalized to uppercase,
    // a malformed code is a loud load-time error, not silently stored to
    // match nothing.

    #[test]
    fn load_of_a_missing_geoip_table_defaults_to_an_empty_blocked_list() {
        let (_dir, path) = temp_config_path();
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a missing file must still load: {err}"),
        };
        assert_eq!(config.geoip, GeoipConfig::default());
        assert!(config.geoip.blocked_countries.is_empty());
    }

    #[test]
    fn load_of_a_geoip_table_normalizes_country_codes_to_uppercase() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[geoip]\nblocked_countries = [\"se\", \"De\"]\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a valid [geoip] table must load: {err}"),
        };
        assert_eq!(
            config.geoip.blocked_countries,
            vec!["SE".to_string(), "DE".to_string()]
        );
    }

    #[test]
    fn load_rejects_a_three_letter_country_code() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[geoip]\nblocked_countries = [\"RUS\"]\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::InvalidCountryCode(code)) if code == "RUS"
        ));
    }

    #[test]
    fn load_rejects_a_non_alphabetic_country_code() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[geoip]\nblocked_countries = [\"1U\"]\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::InvalidCountryCode(_))
        ));
    }

    #[test]
    fn load_rejects_a_misspelled_key_inside_the_geoip_table() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[geoip]\nblcoked_countries = [\"SE\"]\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::Toml(_))
        ));
    }

    // T-153: [cache] follows the same nested-table conventions [providers]
    // already established (T-148) - partial table fills the rest from
    // default, typo'd key is a loud error, not silently ignored.

    #[test]
    fn load_of_a_partial_cache_table_fills_the_rest_from_default() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[cache]\nmax_capacity = 500\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a partial [cache] table must still load: {err}"),
        };
        let defaults = CacheConfig::default().to_secs();
        let secs = config.cache.to_secs();
        assert_eq!(secs.max_capacity, 500);
        assert_eq!(secs.clamp_min_secs, defaults.clamp_min_secs);
        assert_eq!(secs.clamp_max_secs, defaults.clamp_max_secs);
    }

    #[test]
    fn load_rejects_a_misspelled_key_inside_the_cache_table() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[cache]\nclmap_min_secs = 60\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::Toml(_))
        ));
    }

    #[test]
    fn load_rejects_a_cache_clamp_min_exceeding_clamp_max() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(
            &path,
            "[cache]\nclamp_min_secs = 100\nclamp_max_secs = 10\n",
        ) {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::CacheClampMinExceedsMax)
        ));
    }

    #[test]
    fn save_then_load_round_trips_a_non_default_cache_config() {
        let (_dir, path) = temp_config_path();
        let cache = match CacheConfig::from_secs(45, 1800, 1800, 43_200, 2_500) {
            Ok(cache) => cache,
            Err(err) => panic!("valid input must not be rejected: {err}"),
        };
        let config = ResolverConfig {
            cache,
            ..ResolverConfig::default()
        };
        if let Err(err) = config.save(&path) {
            panic!("must be able to save: {err}");
        }
        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("must be able to load what was just saved: {err}"),
        };
        assert_eq!(loaded, config);
    }

    // T-169: [limits] follows the same nested-table conventions [cache]/
    // [providers] already established - a partial table fills the rest from
    // default, a typo'd key is a loud error, `0` in any field is rejected at
    // load, and an absurdly large connection cap is rejected too (a value
    // that big is "no cap", not the SPEC.md §1.1 backstop).

    #[test]
    fn load_of_a_missing_limits_table_defaults() {
        let (_dir, path) = temp_config_path();
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a missing file must still load: {err}"),
        };
        assert_eq!(config.limits, LimitsConfig::default());
    }

    #[test]
    fn load_of_a_partial_limits_table_fills_the_rest_from_default() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[limits]\nmax_concurrent_connections = 512\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        let config = match ResolverConfig::load(&path) {
            Ok(config) => config,
            Err(err) => panic!("a partial [limits] table must still load: {err}"),
        };
        let defaults = LimitsConfig::default();
        assert_eq!(config.limits.max_concurrent_connections, 512);
        assert_eq!(config.limits.handshake_timeout, defaults.handshake_timeout);
        assert_eq!(config.limits.idle_timeout, defaults.idle_timeout);
    }

    #[test]
    fn load_rejects_a_misspelled_key_inside_the_limits_table() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[limits]\nmax_concurent_connections = 512\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::Toml(_))
        ));
    }

    #[test]
    fn load_rejects_a_zero_max_concurrent_connections() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[limits]\nmax_concurrent_connections = 0\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::ZeroMaxConnections)
        ));
    }

    #[test]
    fn load_rejects_a_max_concurrent_connections_over_the_ceiling() {
        let (_dir, path) = temp_config_path();
        let over = super::MAX_CONCURRENT_CONNECTIONS_CEILING + 1;
        if let Err(err) = fs::write(
            &path,
            format!("[limits]\nmax_concurrent_connections = {over}\n"),
        ) {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::MaxConnectionsTooLarge)
        ));
    }

    #[test]
    fn load_rejects_a_zero_handshake_timeout() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[limits]\nhandshake_timeout_ms = 0\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::ZeroHandshakeTimeout)
        ));
    }

    #[test]
    fn load_rejects_a_zero_idle_timeout() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "[limits]\nidle_timeout_ms = 0\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(matches!(
            ResolverConfig::load(&path),
            Err(ConfigError::ZeroIdleTimeout)
        ));
    }

    #[test]
    fn save_then_load_round_trips_a_non_default_limits_config() {
        let (_dir, path) = temp_config_path();
        let config = ResolverConfig {
            limits: LimitsConfig {
                max_concurrent_connections: 777,
                handshake_timeout: Duration::from_millis(6_500),
                idle_timeout: Duration::from_millis(21_500),
            },
            ..ResolverConfig::default()
        };
        if let Err(err) = config.save(&path) {
            panic!("must be able to save: {err}");
        }
        let loaded = match ResolverConfig::load(&path) {
            Ok(loaded) => loaded,
            Err(err) => panic!("must be able to load what was just saved: {err}"),
        };
        assert_eq!(loaded.limits, config.limits);
    }

    /// QA pass (rows `H-cfg-*-MF`/`-SB`): a fully written default config, the
    /// shape a fresh install persists — the base every mutation below edits.
    const QA_BASE_CONFIG: &str = concat!(
        "\nport = 8443\ntimeout_mode = \"fail_open\"\ntimeout_ms = 2000\n",
        "serve_baseline_when_filters_unreachable = false\npersist_query_log = false\n",
        "persist_cache = false\n\n",
        "[[providers]]\nid = \"quad9\"\nenabled = true\n\n",
        "[cache]\nclamp_min_secs = 30\nclamp_max_secs = 86400\nblock_verdict_ttl_secs = 86400\n",
        "stale_grace_secs = 86400\nmax_capacity = 10000\n\n",
        "[geoip]\nblocked_countries = []\n\n",
        "[rating_filter]\nenabled = false\nlists = []\n\n",
        "[personal_zone]\nenabled = false\nfrequency_window_days = 30\nfrequency_top_n = 200\n",
        "regularity_window_days = 14\nregularity_min_days = 5\n\n",
        "[blocklist_bundles]\nenabled = false\n\n",
        "[cctld_block]\nblocked_codes = []\n\n",
        "[limits]\nmax_concurrent_connections = 4096\nhandshake_timeout_ms = 10000\n",
        "idle_timeout_ms = 30000\n",
    );

    #[derive(Clone, Copy)]
    enum QaFieldKind {
        Unsigned,
        Bool,
        EnumString,
        IdString,
        StringArray,
    }

    /// `(section header, key, kind)` for every scalar/array field of
    /// `resolver_config.toml`; `""` = top level, `"[[providers]]"` = the
    /// first provider entry.
    const QA_FIELDS: &[(&str, &str, QaFieldKind)] = &[
        ("", "port", QaFieldKind::Unsigned),
        ("", "timeout_mode", QaFieldKind::EnumString),
        ("", "timeout_ms", QaFieldKind::Unsigned),
        (
            "",
            "serve_baseline_when_filters_unreachable",
            QaFieldKind::Bool,
        ),
        ("", "persist_query_log", QaFieldKind::Bool),
        ("", "persist_cache", QaFieldKind::Bool),
        ("[[providers]]", "id", QaFieldKind::IdString),
        ("[[providers]]", "enabled", QaFieldKind::Bool),
        ("[cache]", "clamp_min_secs", QaFieldKind::Unsigned),
        ("[cache]", "clamp_max_secs", QaFieldKind::Unsigned),
        ("[cache]", "block_verdict_ttl_secs", QaFieldKind::Unsigned),
        ("[cache]", "stale_grace_secs", QaFieldKind::Unsigned),
        ("[cache]", "max_capacity", QaFieldKind::Unsigned),
        ("[geoip]", "blocked_countries", QaFieldKind::StringArray),
        ("[rating_filter]", "enabled", QaFieldKind::Bool),
        ("[rating_filter]", "lists", QaFieldKind::StringArray),
        ("[personal_zone]", "enabled", QaFieldKind::Bool),
        (
            "[personal_zone]",
            "frequency_window_days",
            QaFieldKind::Unsigned,
        ),
        ("[personal_zone]", "frequency_top_n", QaFieldKind::Unsigned),
        (
            "[personal_zone]",
            "regularity_window_days",
            QaFieldKind::Unsigned,
        ),
        (
            "[personal_zone]",
            "regularity_min_days",
            QaFieldKind::Unsigned,
        ),
        ("[blocklist_bundles]", "enabled", QaFieldKind::Bool),
        ("[cctld_block]", "blocked_codes", QaFieldKind::StringArray),
        (
            "[limits]",
            "max_concurrent_connections",
            QaFieldKind::Unsigned,
        ),
        ("[limits]", "handshake_timeout_ms", QaFieldKind::Unsigned),
        ("[limits]", "idle_timeout_ms", QaFieldKind::Unsigned),
    ];

    /// `QA_BASE_CONFIG` with the `key = ...` line under `section` replaced
    /// by `replacement` (a whole line, or several).
    fn qa_with_line(section: &str, key: &str, replacement: &str) -> String {
        let start = QA_BASE_CONFIG.find(section).unwrap_or(0);
        let needle = format!("\n{key} = ");
        let Some(offset) = QA_BASE_CONFIG[start..].find(&needle) else {
            panic!("{section} {key} must be in QA_BASE_CONFIG");
        };
        let line_start = start + offset + 1;
        let line_end = QA_BASE_CONFIG[line_start..]
            .find('\n')
            .map_or(QA_BASE_CONFIG.len(), |end| line_start + end);
        format!(
            "{}{replacement}{}",
            &QA_BASE_CONFIG[..line_start],
            &QA_BASE_CONFIG[line_end..]
        )
    }

    #[test]
    fn every_config_field_rejects_wrong_type_bad_case_negative_and_duplicate_key() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, QA_BASE_CONFIG) {
            panic!("must be able to write the fixture file: {err}");
        }
        if let Err(err) = ResolverConfig::load(&path) {
            panic!("the unmutated base must load: {err}");
        }
        let mut cases = 0;
        for &(section, key, kind) in QA_FIELDS {
            let original = qa_with_line(section, key, "");
            let original_line = &QA_BASE_CONFIG[QA_BASE_CONFIG.find(section).unwrap_or(0)..]
                .lines()
                .find(|line| line.starts_with(&format!("{key} = ")))
                .unwrap_or_default();
            assert!(!original_line.is_empty() && original.len() < QA_BASE_CONFIG.len());
            let mut bad_values = vec![format!("{original_line}\n{original_line}")];
            bad_values.extend(
                match kind {
                    QaFieldKind::Unsigned => {
                        vec!["\"30\"", "-1", "1.5", "true", "9223372036854775807"]
                    }
                    QaFieldKind::Bool => vec!["True", "1", "\"false\""],
                    QaFieldKind::EnumString => vec!["42", "\"Fail_Open\"", "[]"],
                    QaFieldKind::IdString => vec!["42", "[]"],
                    QaFieldKind::StringArray => vec!["\"ua\"", "[1]", "true"],
                }
                .into_iter()
                .map(|value| format!("{key} = {value}")),
            );
            for bad in bad_values {
                let toml = qa_with_line(section, key, &bad);
                if let Err(err) = fs::write(&path, &toml) {
                    panic!("must be able to write the fixture file: {err}");
                }
                assert!(
                    ResolverConfig::load(&path).is_err(),
                    "{section} `{bad}` must be a load error"
                );
                cases += 1;
            }
        }
        assert!(
            cases > 100,
            "expected the full field table to run, got {cases}"
        );
    }

    /// T-256 — Security & Boundary through the file: each `[cache]` cap
    /// loads, cap + 1 is a load error that names the key, never the value.
    #[test]
    fn cache_caps_load_and_cap_plus_one_is_a_named_load_error() {
        let (_dir, path) = temp_config_path();
        for (key, cap) in [
            ("clamp_max_secs", 604_800_u64),
            ("block_verdict_ttl_secs", 604_800),
            ("stale_grace_secs", 604_800),
            ("max_capacity", 1_000_000),
        ] {
            for (value, ok) in [(cap, true), (cap + 1, false)] {
                let toml = qa_with_line("[cache]", key, &format!("{key} = {value}"));
                if let Err(err) = fs::write(&path, &toml) {
                    panic!("must be able to write the fixture file: {err}");
                }
                match ResolverConfig::load(&path) {
                    Ok(_) => assert!(ok, "{key} = {value} must be rejected"),
                    Err(err) => {
                        assert!(!ok, "{key} = {value} must load: {err}");
                        let text = err.to_string();
                        assert!(text.contains(key), "{text}");
                        assert!(!text.contains(&value.to_string()), "{text}");
                    }
                }
            }
        }
    }

    /// ARCH-01 (хвиля 13a): `save` must never truncate the live file in
    /// place. A directory squatting on `<path>.tmp` makes the temp-file step
    /// fail before any rename — the original must survive byte for byte.
    #[test]
    fn save_that_cannot_complete_leaves_the_original_file_intact() {
        let (_dir, path) = temp_config_path();
        let original = "port = 4443\n";
        if let Err(err) = fs::write(&path, original) {
            panic!("must be able to write the fixture file: {err}");
        }
        let mut tmp = path.as_os_str().to_owned();
        tmp.push(".tmp");
        if let Err(err) = fs::create_dir(&tmp) {
            panic!("must be able to create the blocking directory: {err}");
        }
        assert!(ResolverConfig::default().save(&path).is_err());
        match fs::read_to_string(&path) {
            Ok(got) => assert_eq!(got, original),
            Err(err) => panic!("original must still be readable: {err}"),
        }
    }

    /// T-252: neither the `toml` snippet nor serde's value-echoing message may
    /// reach `Display`/`Debug` — a custom provider URL can carry an account id.
    #[test]
    fn parse_error_never_echoes_the_offending_line_or_value() {
        let fixtures = [
            "port = 4443\n[[providers]]\nid = \"x\"\nurl = \"https://SENTINEL-acct.dns.nextdns.io/dns-query\n",
            "port = \"SENTINEL-acct\"\n",
            "[[providers]]\nid = \"quad9\"\nSENTINEL-acct = false\n",
        ];
        for fixture in fixtures {
            let (_dir, path) = temp_config_path();
            if let Err(err) = fs::write(&path, fixture) {
                panic!("must be able to write the fixture file: {err}");
            }
            let err = match ResolverConfig::load(&path) {
                Err(err @ ConfigError::Toml(_)) => err,
                other => panic!("expected a parse error, got {:?}", other.map(|_| ())),
            };
            for rendered in [format!("{err}"), format!("{err:?}")] {
                assert!(!rendered.contains("SENTINEL"), "leaked: {rendered}");
            }
        }
    }

    #[test]
    fn parse_error_reports_the_line_and_column() {
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "port = 4443\ntimeout_ms = \"slow\"\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        match ResolverConfig::load(&path) {
            Err(err @ ConfigError::Toml(_)) => {
                let rendered = format!("{err}");
                assert!(rendered.contains("line 2"), "got: {rendered}");
                assert!(rendered.contains("invalid type"), "got: {rendered}");
            }
            other => panic!("expected a parse error, got {:?}", other.map(|_| ())),
        }
    }

    /// Хвиля 13b: an empty or whitespace-only file is damage, not "all
    /// defaults"; a comments-only file still is a valid all-defaults config.
    #[test]
    fn load_rejects_an_empty_file_but_accepts_a_comments_only_one() {
        for empty in ["", "\n  \n\t"] {
            let (_dir, path) = temp_config_path();
            if let Err(err) = fs::write(&path, empty) {
                panic!("must be able to write the fixture file: {err}");
            }
            assert!(
                matches!(ResolverConfig::load(&path), Err(ConfigError::Empty)),
                "{empty:?}"
            );
        }
        let (_dir, path) = temp_config_path();
        if let Err(err) = fs::write(&path, "# hand-written, all defaults\n") {
            panic!("must be able to write the fixture file: {err}");
        }
        assert!(
            matches!(ResolverConfig::load(&path), Ok(config) if config == ResolverConfig::default())
        );
    }
}
