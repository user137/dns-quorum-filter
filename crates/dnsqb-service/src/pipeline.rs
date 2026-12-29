//! T-39: end-to-end request pipeline — allowlist → blocklist → cache →
//! quorum (SPEC.md §5). The intermediate §5.3 pipeline steps — ccTLD block
//! (§5.2) and the opt-in rating filter (§5.3) — aren't implemented yet
//! (Фаза 4/5); the former voter-scope step (§5.1) was removed at T-179.
//! RFC 8767 stale-if-error integration
//! (`should_serve_stale` stays an unconsumed predicate here) is also
//! deferred — see TASKS.md. Not wired to any network listener yet
//! (T-48 waits on the self-signed certificate).
//!
//! T-40 adds a second, non-`handle_query` entry point: [`invalidate_changed`]
//! is the reload-event counterpart, called whenever the override lists
//! change rather than once per query — see its own doc comment.
//!
//! T-41 added a pass-through for SPEC.md §3/§8.1's "every quorum provider
//! disabled" case (originally a 2-variant `Voters` enum); T-148 replaced
//! that all-or-nothing switch with a per-provider `EnabledProviders`
//! toggle; T-72/T-73 in turn replaced *that* with a runtime
//! `[[providers]]` list (`&[upstream::ProviderEntry]`) — see `handle_query`'s
//! `ProviderEntry::any_enabled` branch.
//!
//! T-76 wires SPEC.md §3.5's `GeoIP` filter into the two points named there:
//! a cache-hit `Allow` replay ([`cache_hit_response_with_meta`]) and a fresh
//! quorum `Allow` ([`handle_allow`]'s return path). Both apply live, never
//! cache the `GeoIP` verdict itself (SPEC.md's own reasoning: a country-list
//! edit must take effect on the very next query, not wait out a TTL) — see
//! [`GeoipFilter`]/[`crate::geoip::blocking_country`]. **SPEC-silent choice, stated
//! here rather than left implicit**: the allowlist branch is exempt (SPEC.md
//! §3.5's own pipeline snippet says so explicitly — allowlisted domains never
//! consult quorum *or* `GeoIP`), and the every-provider-disabled pass-through
//! ([`baseline_passthrough_with_meta`]) is *also* exempt, by the same "no
//! filtering at all" reasoning T-41 already documented for that branch — both
//! share [`resolve_via_baseline`], so exempting one without the other would
//! need splitting that shared helper for no behavioral gain today. T-79
//! filled in `QueryLogMeta.geoip_country`/`LogEntry.geoip_country`
//! (`Some(code)` on a `DecisionSource::Geoip` entry, `None` otherwise) via
//! [`geoip::blocking_country`], widened from a bare `bool` at that same task.
//! Non-A/AAAA queries bypass quorum (SPEC.md §3) and so this filter; T-299
//! instead strips HTTPS/SVCB `ipv4hint`/`ipv6hint` whenever a country is
//! blocked (`non_quorum_step`).

use crate::blocklist_updater::BlocklistBundleState;
use crate::cache::{
    chain_cache_ttl, clamp_ttl, is_cacheable, Cache, CacheConfig, CacheEntry, CacheKey, Verdict,
};
use crate::cctld_block;
use crate::geoip::{self, GeoipReader};
use crate::negative_cache_ttl;
use crate::overrides::{self, ListKind, OverrideLists};
use crate::query_log::{Decision, DecisionSource};
use crate::quorum::{requires_quorum, resolve, QuorumVerdict, VoterRecord};
use crate::rating_filter::ZoneLists;
use crate::reachability::NetworkReachability;
use crate::timeout::{query_with_timeout, TimeoutConfig, VoterOutcome};
use crate::upstream::{DohClient, ProviderEntry};
use crate::wire::{
    build_answer_response, build_block_response, build_nxdomain_response, build_servfail_response,
    ServiceRecordPolicy,
};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, SOA};
use hickory_proto::rr::{RData, Record, RecordType};
use std::net::IpAddr;
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

/// The cache and its config, bundled into one `handle_query` parameter
/// (T-76) — keeps the total parameter count under `clippy::too_many_arguments`
/// now that `geoip` is an eighth, the same "structural fix, not `#[allow]`"
/// precedent T-147/T-148 already established elsewhere in this file. Defined
/// here rather than reusing `dispatch::CacheState` (which owns the values,
/// not references, and importing it here would invert the crate's
/// `dispatch` → `pipeline` dependency direction).
pub struct CacheContext<'a> {
    /// The live cache.
    pub cache: &'a Cache,
    /// The config it was built from.
    pub config: &'a CacheConfig,
}

/// Per-query upstream-resolution inputs, bundled into one `handle_query`
/// parameter for the same `clippy::too_many_arguments` reason as
/// [`CacheContext`] (T-154 added `baseline_url` as what would have been an
/// eighth argument). `timeout` was previously its own parameter.
pub struct UpstreamContext<'a> {
    /// Timeout mode + per-query duration (SPEC.md §3.3).
    pub timeout: &'a TimeoutConfig,
    /// The baseline (non-filtering) resolver URL to use for this query,
    /// already chosen by the caller from `baseline_selector::BaselineSelector`
    /// (T-154) — `baseline_selector::BASELINE_CHAIN[0]` for the unchanged
    /// default. Goes into the same fan-out as the voters, so it has to be
    /// fixed before `quorum::resolve` starts.
    pub baseline_url: &'a str,
    /// T-155 — `config::ResolverConfig::serve_baseline_when_filters_unreachable`.
    /// `true`: when every enabled voter failed, serve the baseline answer
    /// regardless of timeout mode. `false` (default): the timeout mode's
    /// own verdict stands, only the log label changes to `BASELINE_FALLBACK`.
    pub serve_baseline_fallback: bool,
    /// T-152 — the machine's current network reachability. `Offline` short-
    /// circuits the A/AAAA quorum step to an immediate `SERVFAIL` (SPEC.md
    /// §3.7) instead of making every query wait out the full `2s × N` fan-out
    /// against upstreams that can't be reached anyway. Override lists still
    /// apply first (they're local).
    pub reachability: NetworkReachability,
    /// T-193 — the user paused filtering from the tray (`lifecycle::stop.flag`).
    /// `true` routes every A/AAAA query through the unfiltered baseline
    /// resolver, no quorum and no `GeoIP`, without `dnsqb-service` restarting —
    /// the same resolution as zero active voters. Snapshotted once per query,
    /// like `reachability`. Override lists still apply first (they're local)
    /// and the offline fast path still wins above this (the baseline is
    /// unreachable too).
    pub filtering_paused: bool,
    /// T-124 — the rating filter «bubble» (SPEC.md §5.3 step 5), or `None`
    /// when it is disabled or has no lists loaded (the caller,
    /// `dispatch::resolve_doh_request`, computes that). `Some` means: a
    /// domain outside every zone is `BLOCK`ed here and quorum is never
    /// consulted; a domain in a zone proceeds unchanged. Bundled here rather
    /// than as a ninth `handle_query` parameter, for the
    /// `clippy::too_many_arguments` reason [`CacheContext`] documents.
    pub rating_filter: Option<RatingFilterView<'a>>,
    /// T-218 Фаза 7, Батч 7.4 — the public blocklist-bundle layer (SPEC.md §5
    /// step 2 extension), or `None` when it is disabled or currently empty
    /// (the caller, `dispatch::resolve_doh_request`, computes that via
    /// `dispatch::blocklist_bundles_is_active`, the same
    /// enabled-and-non-empty gate `rating_filter_is_active` already
    /// established for the rating filter). `Some` means: a domain matching
    /// any bundle entry (suffix-inclusive, see
    /// `BlocklistBundleState::matches_domain`) is `BLOCK`ed here, in the same
    /// pipeline slot as the manual blocklist, never cached.
    pub blocklist_bundles: Option<&'a BlocklistBundleState>,
    /// Фаза 5, T-115 — the `[cctld_block]` blocked-code list (SPEC.md §5.2,
    /// pipeline step 3). **Not** `Option<&T>`-gated like `blocklist_bundles`/
    /// `rating_filter` above — those two have their own `enabled` flag
    /// separate from the list itself (`Option` there encodes "disabled OR
    /// empty" as two different reasons); `[cctld_block]` has no separate
    /// `enabled` field at all, so an empty slice already means "inert" on
    /// its own — the same convention [`GeoipFilter::blocked_countries`]
    /// already uses.
    pub cctld_block: &'a [String],
}

/// The rating-filter «bubble» inputs for one query (T-124) — the zone list
/// union and the lazy-hygiene removal overlay, taken as **two independent
/// snapshots** because they have different single writers (the top-N
/// refresher vs the pipeline). See [`crate::rating_filter`].
#[derive(Debug, Clone, Copy)]
pub struct RatingFilterView<'a> {
    /// The union of every active downloaded/curated availability-zone list
    /// (T-124/T-122/T-123 — country top-N, `global`, government, sci/edu).
    pub lists: &'a ZoneLists,
    /// T-138 (Батч 4.5) — the personal learned zone, a fully independent
    /// `ZoneLists` (its own writer/cadence — see `rating_filter`'s module
    /// doc). `rating_filter_step` checks it as a *second*, separate
    /// `zone_match` call, never merged into `lists` itself.
    pub personal: &'a ZoneLists,
    /// Registrable domains dropped from the bubble by lazy hygiene (T-108).
    /// The same overlay applies to both `lists` and `personal` — a fresh
    /// quorum block of an exact hygiene-eligible registrable evicts it
    /// regardless of which `ZoneLists` contributed it.
    pub removed: &'a std::collections::HashSet<String>,
}

/// SPEC.md §3.5's live `GeoIP` filter inputs for one query (T-76) — bundled
/// into one `handle_query` parameter for the same `clippy::too_many_arguments`
/// reason as [`CacheContext`]. `reader: None` means no database has ever
/// loaded yet (a fresh install, before `geoip_updater`'s first successful
/// check) — see [`geoip::blocking_country`]'s own doc comment for why that's
/// a no-op, not an error.
pub struct GeoipFilter<'a> {
    /// The loaded `GeoIP` database, or `None` before the first successful
    /// download.
    pub reader: Option<&'a GeoipReader>,
    /// The user's blocked-country list — empty by default (SPEC.md §3.5).
    pub blocked_countries: &'a [String],
}

/// The result of running a query through the pipeline.
#[derive(Debug)]
pub enum PipelineOutcome {
    /// A fully resolved response, ready to send to the client.
    ///
    /// **Carries the query domain and its records** (SPEC.md, Наскрізні
    /// вимоги: no domain names in service logs) — never pass this variant's
    /// `Message` (or the whole `PipelineOutcome`, since it derives `Debug`)
    /// to `tracing`/`{:?}` in a diagnostic-log context, same discipline as
    /// `quorum::QuorumOutcome::answer` (T-39), `UpstreamError::error_kind()`
    /// (T-29), and `overrides::InvalidReason` (T-37).
    Response(Message),
    /// Neither override list matched and `query`'s type gets no filtering
    /// here (filtering paused, no voters, or a type outside T-299's
    /// `carries_name_verdict`, e.g. DS/PTR) — the caller must proxy this
    /// query to a single upstream directly. That dispatch itself is a
    /// deliberately separate, already-documented gap (TASKS.md T-21/T-25),
    /// not this module's job: choosing *which* upstream to proxy an
    /// arbitrary record type to is a type-dispatch decision, not a verdict
    /// this pipeline computes.
    ProxyToSingleUpstream,
}

/// Enough information to build a `query_log::LogEntry` for a completed
/// `handle_query` call (T-147) — kept separate from `PipelineOutcome` rather
/// than folded into its `Response` variant, so a caller that only wants the
/// response (every existing test, before this task) doesn't have to
/// destructure it, and so `ProxyToSingleUpstream`'s lack of metadata is
/// explicit (`None`) rather than a caller inventing a placeholder.
#[derive(Debug)]
pub struct QueryLogMeta {
    /// The normalized query domain (same string `handle_query` itself uses
    /// for the overrides/cache lookups).
    pub domain: String,
    /// The query's record type.
    pub qtype: RecordType,
    /// Allowed, blocked, or failed to resolve.
    pub decision: Decision,
    /// Which pipeline step produced `decision`.
    pub decision_source: DecisionSource,
    /// Always empty except for `DecisionSource::Quorum` — matches
    /// `LogEntry.voters`'s own documented rule.
    pub voters: Vec<VoterRecord>,
    /// The ISO country code that triggered a `GeoIP` block (T-79) —
    /// `Some` only when `decision_source` is `DecisionSource::Geoip`,
    /// `None` otherwise, matching `LogEntry.geoip_country`'s own rule.
    pub geoip_country: Option<String>,
    /// The ISO country code of the first resolved A/AAAA record (T-161) —
    /// purely informational, `Some` whenever a real IP was actually
    /// resolved (regardless of `decision_source` or whether `GeoIP`
    /// blocking is even configured), `None` for a synthetic response
    /// (blocklist/quorum block) or no answer at all (SERVFAIL/NXDOMAIN/
    /// NODATA). Deliberately independent of [`geoip_country`] above, which
    /// can name a *different* IP's country when a response carries several
    /// and a later one is the one that matched `blocked_countries` — see
    /// [`geoip::resolved_ip_country`]'s own doc comment.
    ///
    /// [`geoip_country`]: Self::geoip_country
    pub resolved_ip_country: Option<String>,
    /// T-108 lazy hygiene — set to `Some(registrable)` **only** when quorum
    /// freshly blocked a domain that the rating filter had just admitted as
    /// an exact in-zone registrable (SPEC.md §5.3, DECISIONS.md 2026-09-09).
    /// It is an action signal for `dispatch::resolve_doh_request`, which
    /// calls `AppState::record_zone_removal` with it — **not** a log field
    /// (it is never written to the `LogEntry`). `None` on every other path,
    /// including a subdomain block (quorum already re-blocks that every time
    /// at no cost, so evicting the whole registrable would be pure
    /// collateral).
    pub zone_removal: Option<String>,
}

/// `Decision::Allowed` vs `Decision::Failed` from a resolved [`Message`] —
/// only valid where `Decision::Blocked` isn't a reachable outcome of the
/// branch calling it (allowlist pass-through, every-provider-disabled
/// pass-through, quorum `Allow`): each of those three shapes is either a
/// real/forwarded answer or a synthesized/forwarded SERVFAIL, never a block
/// response — `build_block_response`/cache-replayed blocks never reach this
/// helper.
fn decision_from_response(message: &Message) -> Decision {
    if message.metadata.response_code == ResponseCode::ServFail {
        Decision::Failed
    } else {
        Decision::Allowed
    }
}

/// Shared shape of `handle_query`'s two baseline-pass-through branches
/// (allowlist match, every provider disabled): resolve unfiltered via
/// [`resolve_via_baseline`], then pair the result with `QueryLogMeta` —
/// `voters` is always empty here, nothing was actually consulted for either
/// caller. Pulled out purely to keep `handle_query` itself readable, not
/// reused for any other reason.
///
/// Computes `resolved_ip_country` (T-161) from the real forwarded answer
/// even though both callers are exempt from `GeoIP` *filtering* (SPEC.md
/// §3.5's own pipeline snippet) — this is informational annotation of an IP
/// already being sent to the client, not a filtering decision, so it
/// doesn't contradict that exemption.
async fn baseline_passthrough_with_meta<C: DohClient + Sync>(
    client: &C,
    query: &Message,
    upstream: &UpstreamContext<'_>,
    domain: String,
    qtype: RecordType,
    decision_source: DecisionSource,
    geoip: &GeoipFilter<'_>,
) -> (PipelineOutcome, Option<QueryLogMeta>) {
    let message =
        resolve_via_baseline(client, query, upstream.timeout, upstream.baseline_url).await;
    let resolved_ip_country =
        geoip::resolved_ip_country(geoip.reader, &extract_ips(&message.answers));
    let meta = QueryLogMeta {
        domain,
        qtype,
        decision: decision_from_response(&message),
        decision_source,
        voters: Vec::new(),
        geoip_country: None,
        resolved_ip_country,
        zone_removal: None,
    };
    (PipelineOutcome::Response(message), Some(meta))
}

/// T-152 (SPEC.md §3.7): the offline fast path. No internet at all — every
/// voter and the baseline are unreachable, so the full fan-out would just
/// burn one `timeout_config.duration` per query for nothing; answer SERVFAIL
/// at once. Never a block-shaped `0.0.0.0` (Три Б — the web must recover
/// cleanly when connectivity returns, not stay poisoned by cached blocks),
/// and never cached (called *before* the cache read/write, same as the
/// 0-voters pass-through). The timeout *mode* is deliberately ignored:
/// `fail_open`/`closed`/`degraded` interpret *one* silent voter, not "the
/// whole network is down". Override lists ran before this — they are local
/// and still work offline. Logged as `Quorum` with no voters, the same
/// shape as the 0-voters pass-through: no `decision_source` names "offline"
/// and nothing was actually consulted.
fn offline_servfail_with_meta(
    query: &Message,
    log_domain: String,
    qtype: RecordType,
) -> (PipelineOutcome, Option<QueryLogMeta>) {
    let meta = QueryLogMeta {
        domain: log_domain,
        qtype,
        decision: Decision::Failed,
        decision_source: DecisionSource::Quorum,
        voters: Vec::new(),
        geoip_country: None,
        resolved_ip_country: None,
        zone_removal: None,
    };
    (
        PipelineOutcome::Response(build_servfail_response(query)),
        Some(meta),
    )
}

/// A blocklist match's response + metadata (T-147) — pulled out for the same
/// reason as [`baseline_passthrough_with_meta`]: keeping `handle_query`
/// itself short enough to read in one pass.
fn blocklist_response_with_meta(
    query: &Message,
    cache_config: &CacheConfig,
    domain: String,
    qtype: RecordType,
) -> (PipelineOutcome, Option<QueryLogMeta>) {
    let ttl = duration_to_ttl_secs(cache_config.block_verdict_ttl);
    let meta = QueryLogMeta {
        domain,
        qtype,
        decision: Decision::Blocked,
        decision_source: DecisionSource::Blocklist,
        voters: Vec::new(),
        geoip_country: None,
        // A blocklist response is synthesized (0.0.0.0/::, wire.rs), never
        // a real resolved IP - no country to report (T-161).
        resolved_ip_country: None,
        zone_removal: None,
    };
    (
        PipelineOutcome::Response(build_block_response(query, ttl)),
        Some(meta),
    )
}

/// Whether `domain` matches the active public blocklist bundle (T-218
/// Фаза 7, Батч 7.4) — `false` whenever `bundle` is `None` (disabled or
/// currently empty, per `dispatch::blocklist_bundles_is_active`). Pulled out
/// of `handle_query` purely to keep that function under
/// `clippy::too_many_lines`, same "extract a helper, not `#[allow]`"
/// precedent this file's other extracted helpers already follow.
fn blocklist_bundle_hit(bundle: Option<&BlocklistBundleState>, domain: &str) -> bool {
    bundle.is_some_and(|bundle| bundle.matches_domain(domain))
}

/// A public blocklist-bundle match's response + metadata (T-218 Фаза 7,
/// Батч 7.4) — same shape as [`blocklist_response_with_meta`], the manual
/// blocklist's sibling in the same pipeline slot (SPEC.md §5 step 2: "крок 2
/// не розрізняє походження запису"). Not cached, same reasoning as the
/// manual blocklist match (a cheap in-memory lookup, and the bundle can
/// change under the next `run_blocklist_updater` cycle).
fn blocklist_bundle_response_with_meta(
    query: &Message,
    cache_config: &CacheConfig,
    domain: String,
    qtype: RecordType,
) -> (PipelineOutcome, Option<QueryLogMeta>) {
    let ttl = duration_to_ttl_secs(cache_config.block_verdict_ttl);
    let meta = QueryLogMeta {
        domain,
        qtype,
        decision: Decision::Blocked,
        decision_source: DecisionSource::BlocklistBundle,
        voters: Vec::new(),
        geoip_country: None,
        // Synthesized (0.0.0.0/::, wire.rs), never a real resolved IP - no
        // country to report (T-161), same as the manual blocklist match.
        resolved_ip_country: None,
        zone_removal: None,
    };
    (
        PipelineOutcome::Response(build_block_response(query, ttl)),
        Some(meta),
    )
}

/// A ccTLD-block match's response + metadata (Фаза 5, T-115/T-116, SPEC.md
/// §5.2) — same shape as [`blocklist_bundle_response_with_meta`]: synthesized
/// `0.0.0.0`/`::`, `cache_config.block_verdict_ttl`, **not cached** (a local,
/// dependency-free check — the list can change under the next `/admin/
/// cctld-block` write, and re-checking it is cheap enough not to bother
/// caching the verdict).
fn cctld_block_response_with_meta(
    query: &Message,
    cache_config: &CacheConfig,
    domain: String,
    qtype: RecordType,
) -> (PipelineOutcome, Option<QueryLogMeta>) {
    let ttl = duration_to_ttl_secs(cache_config.block_verdict_ttl);
    let meta = QueryLogMeta {
        domain,
        qtype,
        decision: Decision::Blocked,
        decision_source: DecisionSource::CctldBlock,
        voters: Vec::new(),
        geoip_country: None,
        resolved_ip_country: None,
        zone_removal: None,
    };
    (
        PipelineOutcome::Response(build_block_response(query, ttl)),
        Some(meta),
    )
}

/// Pipeline step 5's verdict (T-124, SPEC.md §5.3) — a small `Copy` enum so
/// `handle_query` decides in one `match` without a large `Result` on the
/// return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RatingFilterStep {
    /// The filter is disabled (or has no zones) — no effect.
    Off,
    /// The domain is inside a zone; `exact` is `true` when quorum blocking
    /// it should also evict it via lazy hygiene (T-108) — i.e. `log_domain`
    /// itself is the matched registrable (not a subdomain of it) **and**
    /// that registrable comes from a hygiene-eligible source (Батч 4.2 —
    /// never true for a `GovernmentTopN`/`SciEdu` blanket-suffix entry).
    InZone { exact: bool },
    /// The domain is outside every zone — `handle_query` returns a BLOCK and
    /// never consults quorum.
    OutOfZone,
}

/// Resolves step 5 against the bubble. Matches `log_domain` (trimmed,
/// lowercased), never `domain` (which still has a trailing dot).
///
/// Checks the downloaded/curated `lists` first, then — only on a miss — the
/// T-138 personal zone (Батч 4.5), as two independent `zone_match` calls
/// rather than one merged lookup (see `RatingFilterView`'s own doc for why
/// they stay separate `ZoneLists` values). `exact`'s hygiene-eligibility
/// check is against whichever `ZoneLists` actually produced the match, so a
/// personal-zone hit is correctly evictable even though a `lists` hit from
/// a blanket-suffix source (Батч 4.2) would not be.
fn rating_filter_step(view: Option<RatingFilterView<'_>>, log_domain: &str) -> RatingFilterStep {
    let Some(rf) = view else {
        return RatingFilterStep::Off;
    };
    // T-122/T-123 (Батч 4.2): `exact` must also gate on hygiene eligibility,
    // not just string equality — a `GovernmentTopN`/`SciEdu` blanket-suffix
    // entry (e.g. `gov.ua`) must never be reported as evictable, or a
    // false-positive quorum block of the bare suffix itself would (via
    // T-108 lazy hygiene) drop the whole namespace it covers. Guarded here,
    // at the point `exact` is computed — not downstream where it's consumed.
    if let Some(registrable) = rf.lists.zone_match(log_domain, rf.removed) {
        return RatingFilterStep::InZone {
            exact: registrable == log_domain && rf.lists.is_hygiene_eligible(registrable),
        };
    }
    if let Some(registrable) = rf.personal.zone_match(log_domain, rf.removed) {
        return RatingFilterStep::InZone {
            exact: registrable == log_domain && rf.personal.is_hygiene_eligible(registrable),
        };
    }
    RatingFilterStep::OutOfZone
}

/// The rating filter «bubble»'s BLOCK (T-124, SPEC.md §5.3 step 5): the
/// domain was outside every active availability zone, so quorum was never
/// consulted. Synthesized `0.0.0.0`/`::` like a blocklist match; **not
/// cached** — the zone changes under an enable/disable toggle and under lazy
/// hygiene (T-108), so a cached BLOCK could outlive the reason for it (the
/// same reason a `blocklist` match isn't cached either).
fn rating_filter_block_with_meta(
    query: &Message,
    domain: String,
    qtype: RecordType,
    cache_config: &CacheConfig,
) -> (PipelineOutcome, Option<QueryLogMeta>) {
    let ttl = duration_to_ttl_secs(cache_config.block_verdict_ttl);
    let meta = QueryLogMeta {
        domain,
        qtype,
        decision: Decision::Blocked,
        decision_source: DecisionSource::RatingFilter,
        voters: Vec::new(),
        geoip_country: None,
        resolved_ip_country: None,
        zone_removal: None,
    };
    (
        PipelineOutcome::Response(build_block_response(query, ttl)),
        Some(meta),
    )
}

/// A fresh cache hit's response + metadata (T-147) — same reason as
/// [`blocklist_response_with_meta`].
///
/// SPEC.md §3.5: `GeoIP` applies live even on a cache-hit replay, checked
/// here (not baked into the cached [`CacheEntry`] itself) — see the module
/// doc comment for why the verdict is never cached. A `GeoIP`-blocked hit
/// still logs `DecisionSource::Geoip`, not `Cache` — the cached verdict was
/// `Allow`, but that's not what actually decided this response. The block
/// response's TTL is `cache_config.block_verdict_ttl`, the same constant
/// [`handle_allow`]'s own `GeoIP` block uses on the fresh-answer path — not
/// the *Allow* entry's own remaining TTL, which has no relationship to how
/// long a `GeoIP` block should be advertised and would leave the browser
/// holding a stale `0.0.0.0` for up to that remainder after a country is
/// removed from the list (advisor-caught before commit).
fn cache_hit_response_with_meta(
    query: &Message,
    entry: &CacheEntry,
    now: Instant,
    domain: String,
    qtype: RecordType,
    cache_config: &CacheConfig,
    geoip: &GeoipFilter<'_>,
) -> (PipelineOutcome, Option<QueryLogMeta>) {
    // Computed once regardless of which branch below returns (T-161) - a
    // `GeoIP`-blocked hit still resolved a real IP, it's just not
    // necessarily the same one `blocking_country` matched below.
    let resolved_ip_country = match &entry.verdict {
        Verdict::Allow(ips) => geoip::resolved_ip_country(geoip.reader, ips),
        Verdict::NxDomain | Verdict::Block => None,
    };
    if let Verdict::Allow(ips) = &entry.verdict {
        if let Some(country) = geoip::blocking_country(geoip.reader, geoip.blocked_countries, ips) {
            let ttl = duration_to_ttl_secs(cache_config.block_verdict_ttl);
            let meta = QueryLogMeta {
                domain,
                qtype,
                decision: Decision::Blocked,
                decision_source: DecisionSource::Geoip,
                voters: Vec::new(),
                geoip_country: Some(country),
                resolved_ip_country,
                zone_removal: None,
            };
            return (
                PipelineOutcome::Response(build_block_response(query, ttl)),
                Some(meta),
            );
        }
    }
    let decision = match entry.verdict {
        Verdict::Block => Decision::Blocked,
        Verdict::Allow(_) | Verdict::NxDomain => Decision::Allowed,
    };
    let meta = QueryLogMeta {
        domain,
        qtype,
        decision,
        decision_source: DecisionSource::Cache,
        voters: Vec::new(),
        geoip_country: None,
        resolved_ip_country,
        zone_removal: None,
    };
    (
        PipelineOutcome::Response(response_from_cache_entry(query, entry, now)),
        Some(meta),
    )
}

/// Steps 1 (allowlist) + 2 (manual blocklist, then the T-218 public bundle)
/// of SPEC.md §5 — plus deriving the query's domain identity, since step 1
/// needs it and there's no cheaper place to compute it once. Pulled out of
/// `handle_query` purely to keep that function under
/// `clippy::too_many_lines`, same "extract a helper, not `#[allow]`"
/// precedent this file's other extracted helpers (`quorum_block_response_with_meta`
/// etc.) already follow. `ControlFlow::Break` carries a fully-formed
/// `handle_query` return (no question in `query`, or step 1/2 matched);
/// `Continue` carries `(domain, log_domain, qtype)` for `handle_query` to
/// keep using below.
async fn overrides_step<C: DohClient + Sync>(
    query: &Message,
    client: &C,
    overrides: &OverrideLists,
    cache: &CacheContext<'_>,
    upstream: &UpstreamContext<'_>,
    geoip: &GeoipFilter<'_>,
) -> ControlFlow<(PipelineOutcome, Option<QueryLogMeta>), (String, String, RecordType)> {
    let Some(question) = query.queries.first() else {
        return ControlFlow::Break((PipelineOutcome::ProxyToSingleUpstream, None));
    };
    // `Name::to_ascii()`, not `.to_string()`/`Display` — the same
    // transformation `normalize_domain` itself performs internally
    // (`Name::from_utf8(...).to_ascii()`), so this string round-trips
    // through `overrides.decision`/`CacheKey::new` (both call
    // `normalize_domain`) without an unnecessary punycode->Unicode->
    // punycode detour. Empirically verified (not assumed) that a label
    // containing a literal dot escapes and re-parses to one label, not two.
    let domain = question.name().to_ascii();
    let qtype = question.query_type();
    // `LogEntry.domain`'s documented invariant is `normalize_domain`'s output
    // (lowercase, no trailing dot) - `domain` above is deliberately the
    // to_ascii() intermediate form instead (see the comment on it), so the
    // log gets its own, separately normalized copy rather than the two
    // uses drifting apart.
    let log_domain = domain.trim_end_matches('.').to_ascii_lowercase();

    // `Err` here means `domain` doesn't round-trip through
    // `normalize_domain` — practically unreachable for a string sourced
    // from an already wire-decoded `Name` (see the round-trip test below),
    // but treated as "no override match" rather than propagated, so a
    // theoretical edge case degrades safely instead of panicking.
    match overrides.decision(&domain) {
        Ok(Some(ListKind::Allowlist)) => {
            return ControlFlow::Break(
                baseline_passthrough_with_meta(
                    client,
                    query,
                    upstream,
                    log_domain.clone(),
                    qtype,
                    DecisionSource::Allowlist,
                    geoip,
                )
                .await,
            );
        }
        Ok(Some(ListKind::Blocklist)) => {
            return ControlFlow::Break(blocklist_response_with_meta(
                query,
                cache.config,
                log_domain.clone(),
                qtype,
            ));
        }
        Ok(None) | Err(_) => {}
    }

    // T-218 Батч 7.4 — same pipeline slot as the manual blocklist above.
    if blocklist_bundle_hit(upstream.blocklist_bundles, &log_domain) {
        return ControlFlow::Break(blocklist_bundle_response_with_meta(
            query,
            cache.config,
            log_domain,
            qtype,
        ));
    }

    // Фаза 5, T-115/T-116 — SPEC.md §5.3 step 3, right after Blocklist
    // (manual + bundle) and before Cache.
    if cctld_block::is_blocked(&log_domain, upstream.cctld_block) {
        return ControlFlow::Break(cctld_block_response_with_meta(
            query,
            cache.config,
            log_domain,
            qtype,
        ));
    }

    ControlFlow::Continue((domain, log_domain, qtype))
}

/// SPEC.md §5: run `query` through allowlist → blocklist → cache → quorum,
/// in that fixed order. Allowlist and blocklist apply regardless of query
/// type (an MX/TXT domain can be overridden too); cache and quorum apply
/// only to A/AAAA (`requires_quorum`) — HTTPS/SVCB/MX/TXT/SRV read the
/// name's A/AAAA verdict instead (T-299, [`non_quorum_step`]).
///
/// # Panics
///
/// Never panics — see the individual step comments for how each fallible
/// path (a malformed-per-`normalize_domain` domain, a missing SOA, an
/// upstream error) degrades instead of unwrapping.
pub async fn handle_query<C: DohClient + Sync>(
    query: &Message,
    client: &C,
    overrides: &OverrideLists,
    voters: &[ProviderEntry],
    cache: &CacheContext<'_>,
    upstream: &UpstreamContext<'_>,
    geoip: &GeoipFilter<'_>,
) -> (PipelineOutcome, Option<QueryLogMeta>) {
    let timeout_config = upstream.timeout;
    let baseline_url = upstream.baseline_url;
    let (domain, log_domain, qtype) =
        match overrides_step(query, client, overrides, cache, upstream, geoip).await {
            ControlFlow::Break(result) => return result,
            ControlFlow::Continue(identity) => identity,
        };

    if !requires_quorum(qtype) {
        if upstream.filtering_paused
            || !ProviderEntry::any_enabled(voters)
            || !carries_name_verdict(qtype)
        {
            return (PipelineOutcome::ProxyToSingleUpstream, None);
        }
        return non_quorum_step(
            query,
            client,
            cache,
            upstream,
            geoip,
            (&domain, log_domain, qtype),
        )
        .await;
    }

    if upstream.reachability == NetworkReachability::Offline {
        return offline_servfail_with_meta(query, log_domain, qtype);
    }

    if upstream.filtering_paused || !ProviderEntry::any_enabled(voters) {
        // SPEC.md §3, §8.1: explicit pass-through, not fail-closed, not a
        // silent no-op — OR-logic over an empty voter set is semantically
        // undefined, so resolution goes through the baseline resolver with
        // no filtering at all, the same path the allowlist branch above
        // already uses. A blocklist match still short-circuited above this
        // check regardless of `enabled` - disabling third-party voters does
        // not disable the user's own override rules, that's the pipeline's
        // fixed step order, not an inconsistency to "fix" later.
        //
        // T-193 — `upstream.filtering_paused` (the tray's "Призупинити
        // фільтрацію" → `lifecycle::stop.flag`) reaches the *identical*
        // resolution: baseline pass-through, never cached, logged `Quorum`
        // with `voters: vec![]`. It shares this branch rather than
        // duplicating it. The providers are left *enabled* on purpose so
        // resume needs zero config change — they are simply not consulted
        // while paused. The user's own allow/blocklist already ran above,
        // and the offline fast path already won above (the baseline is
        // unreachable too).
        //
        // Placed *before* the cache lookup below, not just before the
        // cache write - a fresh cache entry written while voters were
        // still enabled (e.g. a BLOCK verdict) must not be served here
        // either, or disabling every provider would silently keep
        // blocking via a stale cache hit instead of actually passing
        // through. Read and write both skip the cache for the same
        // reason: a cached record from a pass-through moment (or served
        // through one) would be indistinguishable from a genuinely-
        // filtered verdict once the user re-enables a provider and the
        // cache is later replayed.
        // SPEC-silent choice (T-147): none of the four Ф1 decision_source
        // values name "voters globally disabled" - `Quorum` is the closest
        // ("what quorum produces over zero active voters"), and `voters:
        // vec![]` (built by the shared helper below) makes clear nothing
        // was actually consulted, distinguishing this from a real quorum
        // resolution at a glance.
        return baseline_passthrough_with_meta(
            client,
            query,
            upstream,
            log_domain.clone(),
            qtype,
            DecisionSource::Quorum,
            geoip,
        )
        .await;
    }

    let Ok(key) = CacheKey::new(&domain, qtype) else {
        // Same practically-unreachable normalize_domain failure as the
        // overrides.decision() branch above, but on the A/AAAA path -
        // `ProxyToSingleUpstream` would be the wrong signal here (that
        // variant means "this type doesn't go through cache/quorum at all,"
        // not "an error occurred on the path that does"). An honest
        // SERVFAIL, consistent with this module's other no-usable-data
        // branches, not a routing decision that doesn't apply to A/AAAA.
        // Not logged (`None`): no decision_source value describes a
        // never-actually-attempted resolution, and this path is already
        // documented as practically unreachable.
        return (
            PipelineOutcome::Response(build_servfail_response(query)),
            None,
        );
    };

    let now = Instant::now();
    if let Some(entry) = cache.cache.get(&key).await {
        if entry.is_fresh(now) {
            return cache_hit_response_with_meta(
                query,
                &entry,
                now,
                log_domain.clone(),
                qtype,
                cache.config,
                geoip,
            );
        }
    }

    // Step 5 — rating filter «bubble» (SPEC.md §5.3), below the cache read on
    // purpose (SPEC.md §5.3 has the cache outrank the filter).
    let zone_hit_exact = match rating_filter_step(upstream.rating_filter, &log_domain) {
        RatingFilterStep::Off => false,
        RatingFilterStep::InZone { exact } => exact,
        RatingFilterStep::OutOfZone => {
            return rating_filter_block_with_meta(query, log_domain, qtype, cache.config);
        }
    };

    let outcome = resolve(client, query, timeout_config, voters, baseline_url).await;
    if outcome.filters_unreachable {
        // T-155: every enabled voter failed to answer. The verdict rests on
        // the baseline / the timeout mode, not on any filter — log it as
        // such, and (toggle on) serve the baseline answer regardless of
        // mode. Not cached: an Allow here isn't a real quorum verdict.
        return filters_unreachable_outcome(
            client, query, upstream, outcome, log_domain, qtype, geoip,
        )
        .await;
    }
    match outcome.verdict {
        QuorumVerdict::NotApplicable => (PipelineOutcome::ProxyToSingleUpstream, None),
        QuorumVerdict::Block => {
            quorum_block_response_with_meta(
                cache,
                key,
                query,
                outcome,
                log_domain,
                qtype,
                zone_hit_exact,
            )
            .await
        }
        QuorumVerdict::Allow => {
            quorum_allow_response_with_meta(cache, key, query, outcome, log_domain, qtype, geoip)
                .await
        }
    }
}

/// T-299: the non-A/AAAA types a block of the name applies to (SPEC.md
/// §3.2) — the ones that point a client at the name's own service. A
/// closed list, not "every other type": DS/DNSKEY/NS/SOA of the root and
/// TLDs and PTR of `.arpa` names must pass, or the bubble (which no TLD is
/// "in") would break DNSSEC validation and reverse lookups.
fn carries_name_verdict(qtype: RecordType) -> bool {
    matches!(
        qtype,
        RecordType::HTTPS | RecordType::SVCB | RecordType::MX | RecordType::TXT | RecordType::SRV
    )
}

/// The name a service-record query is about: `domain` without its leading
/// `_` labels (`_xmpp-client._tcp.example.com` → `example.com`, RFC 2782 /
/// RFC 8552; `_8443._https.` RFC 9460 §2.3). Only A/AAAA queries leave a
/// verdict, and they never carry those labels. All-underscore stays as is.
fn served_name(domain: &str) -> &str {
    let mut rest = domain;
    while let Some((label, tail)) = rest.split_once('.') {
        if !label.starts_with('_') || tail.is_empty() {
            break;
        }
        rest = tail;
    }
    rest
}

/// The cached quorum verdict for `(domain, qtype)`, if fresh.
async fn fresh_verdict(
    cache: &Cache,
    domain: &str,
    qtype: RecordType,
    now: Instant,
) -> Option<CacheEntry> {
    let key = CacheKey::new(domain, qtype).ok()?;
    cache.get(&key).await.filter(|entry| entry.is_fresh(now))
}

/// T-299: a [`carries_name_verdict`] query. Quorum never runs for it (SPEC.md
/// §3, ECH), and no provider is asked anything extra: a fresh cached
/// `Block` for the served name's A or AAAA ([`served_name`]), or the
/// bubble's out-of-zone verdict, answers NODATA (logged); otherwise the
/// query goes to the baseline, its answer keeps only the question's own
/// records ([`crate::wire::keep_question_types`]), and an HTTPS/SVCB answer keeps its address hints only where a fresh ALLOW
/// for that family exists and no `GeoIP` country is blocked (the hints'
/// addresses are never `GeoIP`-checked), and its records pointing at
/// another name only once the owner has some fresh ALLOW —
/// [`crate::wire::restrict_service_records`].
/// Not logged when proxied, as before.
async fn non_quorum_step<C: DohClient + Sync>(
    query: &Message,
    client: &C,
    cache: &CacheContext<'_>,
    upstream: &UpstreamContext<'_>,
    geoip: &GeoipFilter<'_>,
    (domain, log_domain, qtype): (&str, String, RecordType),
) -> (PipelineOutcome, Option<QueryLogMeta>) {
    let now = Instant::now();
    let served = served_name(domain);
    let v4 = fresh_verdict(cache.cache, served, RecordType::A, now).await;
    let v6 = fresh_verdict(cache.cache, served, RecordType::AAAA, now).await;
    if let Some(entry) = [&v4, &v6]
        .into_iter()
        .flatten()
        .find(|entry| matches!(entry.verdict, Verdict::Block))
    {
        let ttl = duration_to_ttl_secs(entry.expires_at.saturating_duration_since(now));
        let meta = QueryLogMeta {
            domain: log_domain,
            qtype,
            decision: Decision::Blocked,
            decision_source: DecisionSource::Cache,
            voters: Vec::new(),
            geoip_country: None,
            resolved_ip_country: None,
            zone_removal: None,
        };
        return (
            PipelineOutcome::Response(build_block_response(query, ttl)),
            Some(meta),
        );
    }
    if rating_filter_step(upstream.rating_filter, &log_domain) == RatingFilterStep::OutOfZone {
        return rating_filter_block_with_meta(query, log_domain, qtype, cache.config);
    }
    let mut response =
        resolve_via_baseline(client, query, upstream.timeout, upstream.baseline_url).await;
    crate::wire::keep_question_types(&mut response);
    if matches!(qtype, RecordType::HTTPS | RecordType::SVCB) {
        let allowed = |entry: &Option<CacheEntry>| {
            entry
                .as_ref()
                .is_some_and(|entry| matches!(entry.verdict, Verdict::Allow(_)))
        };
        let no_geoip = geoip.blocked_countries.is_empty();
        crate::wire::restrict_service_records(
            &mut response,
            ServiceRecordPolicy {
                v4_hints: no_geoip && allowed(&v4),
                v6_hints: no_geoip && allowed(&v6),
                other_targets: allowed(&v4) || allowed(&v6),
            },
        );
    }
    (PipelineOutcome::Response(response), None)
}

/// The `QuorumVerdict::Block` branch of `handle_query`'s quorum step —
/// extracted for `clippy::too_many_lines` like its `Allow` sibling. Caches
/// the `Block` verdict, then applies lazy hygiene (T-108): when quorum
/// blocked a domain the rating filter had just admitted as an *exact*
/// in-zone registrable (`zone_hit_exact`), `zone_removal` carries it so
/// `dispatch::resolve_doh_request` evicts it from the local bubble. A
/// subdomain block leaves `zone_hit_exact` false — quorum re-blocks that at
/// no cost, so evicting the whole registrable would be collateral
/// (DECISIONS.md 2026-09-09).
async fn quorum_block_response_with_meta(
    cache: &CacheContext<'_>,
    key: CacheKey,
    query: &Message,
    outcome: crate::quorum::QuorumOutcome,
    log_domain: String,
    qtype: RecordType,
    zone_hit_exact: bool,
) -> (PipelineOutcome, Option<QueryLogMeta>) {
    let ttl = cache.config.block_verdict_ttl;
    cache
        .cache
        .insert(key, CacheEntry::new(Verdict::Block, ttl))
        .await;
    let zone_removal = zone_hit_exact.then(|| log_domain.clone());
    let meta = QueryLogMeta {
        domain: log_domain,
        qtype,
        decision: Decision::Blocked,
        decision_source: DecisionSource::Quorum,
        voters: outcome.voters,
        geoip_country: None,
        // A quorum block response is synthesized (0.0.0.0/::), same as a
        // blocklist match - no real resolved IP (T-161).
        resolved_ip_country: None,
        zone_removal,
    };
    (
        PipelineOutcome::Response(build_block_response(query, duration_to_ttl_secs(ttl))),
        Some(meta),
    )
}

/// The `QuorumVerdict::Allow` branch of `handle_query`'s quorum step —
/// pulled out only to keep `handle_query` itself under
/// `clippy::too_many_lines` (T-76 added a fourth branch's worth of `GeoIP`
/// handling), same "structural fix, not `#[allow]`" precedent T-147/T-148
/// already established for this file's other extracted helpers.
async fn quorum_allow_response_with_meta(
    cache: &CacheContext<'_>,
    key: CacheKey,
    query: &Message,
    outcome: crate::quorum::QuorumOutcome,
    log_domain: String,
    qtype: RecordType,
    geoip: &GeoipFilter<'_>,
) -> (PipelineOutcome, Option<QueryLogMeta>) {
    let voters = outcome.voters;
    let result = handle_allow(cache, key, query, outcome.answer, geoip).await;
    let (message, decision, decision_source, voters, geoip_country, resolved_ip_country) =
        match result {
            AllowResult::Answer {
                response,
                resolved_ip_country,
            } => {
                let decision = decision_from_response(&response);
                (
                    response,
                    decision,
                    DecisionSource::Quorum,
                    voters,
                    None,
                    resolved_ip_country,
                )
            }
            // SPEC.md §3.5: the quorum verdict itself was Allow (and is cached
            // as such, unchanged — see handle_allow's own doc comment for why)
            // - GeoIP overrides only the response actually sent, and only this
            // log entry's own decision/decision_source/voters/geoip_country, not
            // the cached Verdict a later, country-list-edited query will re-read.
            AllowResult::GeoipBlocked {
                response,
                country,
                resolved_ip_country,
            } => (
                response,
                Decision::Blocked,
                DecisionSource::Geoip,
                Vec::new(),
                Some(country),
                resolved_ip_country,
            ),
        };
    let meta = QueryLogMeta {
        domain: log_domain,
        qtype,
        decision,
        decision_source,
        voters,
        geoip_country,
        resolved_ip_country,
        zone_removal: None,
    };
    (PipelineOutcome::Response(message), Some(meta))
}

/// `handle_query`'s T-155 branch: quorum ran, but `outcome.filters_unreachable`
/// — no enabled voter answered. Design (SPEC.md §3.7):
///
/// - **toggle on** + baseline answered → serve the baseline answer,
///   mode-invariant (even under `fail_closed`).
/// - **toggle off** → whatever `resolve` already decided under the timeout
///   mode stands (`fail_open`/`degraded` → the baseline `Allow`;
///   `fail_closed` → `Block`) — the *only* change is the log label.
/// - baseline also dead (either toggle) → an honest `SERVFAIL`.
///
/// Always `DecisionSource::BaselineFallback` (a marker for *why* the row
/// looks the way it does, not gated by the toggle) and carries `voters` —
/// the per-voter timeout record is the point of the distinct row. Never
/// writes the cache: an `Allow` here isn't a real quorum verdict, and a
/// cached one would outlive the outage. `GeoIP` *filtering* is deliberately
/// not layered on top (filtering already failed this round — a stated
/// narrowing, TASKS-DONE.md); the informational `resolved_ip_country`
/// annotation (T-161) is still computed.
///
/// Under `fail_closed` the early-return Block path can leave
/// `outcome.baseline_answer` empty even though the baseline is reachable
/// (it just hadn't settled when the first errored voter tripped the early
/// return). With the toggle on, this issues one direct baseline query to
/// get that answer rather than degrading to `SERVFAIL`.
async fn filters_unreachable_outcome<C: DohClient + Sync>(
    client: &C,
    query: &Message,
    upstream: &UpstreamContext<'_>,
    outcome: crate::quorum::QuorumOutcome,
    log_domain: String,
    qtype: RecordType,
    geoip: &GeoipFilter<'_>,
) -> (PipelineOutcome, Option<QueryLogMeta>) {
    let voters = outcome.voters;
    let serve_baseline_fallback = upstream.serve_baseline_fallback;
    let (message, decision) = if serve_baseline_fallback {
        // Toggle on — serve the baseline answer, mode-invariant.
        let answer = match outcome.baseline_answer {
            Some(answer) => crate::wire::forward_response(query, &answer),
            None => {
                resolve_via_baseline(client, query, upstream.timeout, upstream.baseline_url).await
            }
        };
        let decision = decision_from_response(&answer);
        (answer, decision)
    } else {
        match outcome.verdict {
            // fail_open / degraded: `resolve` already picked the baseline
            // `Allow` (or `None` if the baseline is down too).
            QuorumVerdict::Allow => match outcome.answer {
                Some(answer) => {
                    let forwarded = crate::wire::forward_response(query, &answer);
                    let decision = decision_from_response(&forwarded);
                    (forwarded, decision)
                }
                None => (build_servfail_response(query), Decision::Failed),
            },
            // fail_closed: the mode's block stands, relabelled. TTL 0 — not
            // cached here, and the client shouldn't cache a degraded-mode
            // block either.
            QuorumVerdict::Block => (build_block_response(query, 0), Decision::Blocked),
            // Unreachable — `filters_unreachable` is never set for a
            // `NotApplicable` outcome (see `quorum::resolve`) — but named
            // for exhaustiveness rather than a wildcard.
            QuorumVerdict::NotApplicable => (build_servfail_response(query), Decision::Failed),
        }
    };
    let resolved_ip_country =
        geoip::resolved_ip_country(geoip.reader, &extract_ips(&message.answers));
    let meta = QueryLogMeta {
        domain: log_domain,
        qtype,
        decision,
        decision_source: DecisionSource::BaselineFallback,
        voters,
        geoip_country: None,
        resolved_ip_country,
        zone_removal: None,
    };
    (PipelineOutcome::Response(message), Some(meta))
}

/// SPEC.md §5 step 1: one direct query to the baseline resolver (T-22),
/// forwarded as-is — used both by the allowlist branch (an allowlisted
/// domain never consults quorum, but the client still needs a real answer,
/// not just a verdict) and by the every-provider-disabled pass-through, where
/// this is the entire resolution path for *every* A/AAAA query while
/// filtering is off.
///
/// Bounded by `timeout_config.duration` via [`query_with_timeout`] — a bare
/// unbounded `client.query(...)` here would let one hung baseline stall
/// every query the browser makes for as long as voters stay disabled,
/// worse than no filtering at all (Три Б, user safety). `timeout_config`'s
/// `mode` is deliberately ignored: this call isn't casting an OR-vote, it's
/// "get a real answer or fail honestly" — the same principle already
/// governing the `TimedOut`/`Errored` branch below.
async fn resolve_via_baseline<C: DohClient + Sync>(
    client: &C,
    query: &Message,
    timeout_config: &TimeoutConfig,
    baseline_url: &str,
) -> Message {
    match query_with_timeout(client, baseline_url, query, timeout_config.duration).await {
        VoterOutcome::Responded(response) => crate::wire::forward_response(query, &response),
        // Три Б (user safety): an honest failure, not a silent block-shaped
        // `0.0.0.0` on a domain the user just allowlisted, or on ordinary
        // traffic while filtering is off.
        VoterOutcome::TimedOut | VoterOutcome::Errored(_) => build_servfail_response(query),
    }
}

/// T-25's call-site half of [`PipelineOutcome::ProxyToSingleUpstream`] — proxies `query` to the
/// baseline resolver, unfiltered, via the same bounded path `handle_query`'s own allowlist and
/// every-provider-disabled branches already use ([`resolve_via_baseline`]). A separate `pub` name
/// rather than exposing `resolve_via_baseline` itself: this function's contract to callers is
/// "the non-A/AAAA proxy step," not "the allowlist helper" — the two happen to share an
/// implementation because SPEC.md §5 step 1 is genuinely the same action in both cases.
pub async fn proxy_to_single_upstream<C: DohClient + Sync>(
    client: &C,
    query: &Message,
    timeout_config: &TimeoutConfig,
    baseline_url: &str,
) -> Message {
    resolve_via_baseline(client, query, timeout_config, baseline_url).await
}

/// [`handle_allow`]'s result — distinguishes a real answer (forwarded or
/// synthesized SERVFAIL, `Decision`/`DecisionSource` computed by the caller
/// the same way it always was) from a live `GeoIP` block (T-76), whose
/// `Decision`/`DecisionSource`/`voters` the caller must override outright
/// rather than derive from the response — see `handle_query`'s own match on
/// this type.
enum AllowResult {
    /// A named struct variant (T-161, widening the single-field tuple
    /// variant T-79 left here), not `(Message)` — matches `GeoipBlocked`'s
    /// own already-named shape below rather than introducing a new
    /// positional-tuple pattern for the second field.
    Answer {
        response: Message,
        /// The first resolved IP's country (T-161), independent of whether
        /// `GeoIP` blocking applies — `None` for a `SERVFAIL`/empty-answer
        /// response (no real IP to look up).
        resolved_ip_country: Option<String>,
    },
    /// A named struct variant (T-79), not a `(Message, String)` tuple — the
    /// caller destructures this by field name, so a future third field can't
    /// silently land at the wrong tuple position the way it could in a
    /// growing positional match.
    GeoipBlocked {
        response: Message,
        country: String,
        /// Same meaning as `Answer`'s own field of the same name (T-161) —
        /// the first IP's country, which may differ from `country` above
        /// when a *later* IP in the answer is the one that actually
        /// matched `blocked_countries`.
        resolved_ip_country: Option<String>,
    },
}

/// The `Allow`-verdict branch of `handle_query`'s quorum step — separated
/// out only because `handle_query` was otherwise growing past a readable
/// single function, not because this is reused elsewhere.
///
/// SPEC.md §3.5: `GeoIP` is checked on the *return* path, after the quorum
/// `Allow` verdict is cached exactly as it always was (unaffected by whether
/// `GeoIP` goes on to block this particular response) — never inside the
/// `is_cacheable(ttl)` branch below, which only runs for a positive answer
/// with a non-zero TTL and would silently skip the check for a TTL-0 answer.
/// This is also why the resolved `Verdict::Allow` is cached unchanged even
/// when this function returns [`AllowResult::GeoipBlocked`]: caching a
/// `Block` (or skipping the insert) would mean removing a country from the
/// blocked list doesn't take effect until the cache entry's TTL expires —
/// exactly what the module doc comment says `GeoIP` exists to avoid.
async fn handle_allow(
    cache: &CacheContext<'_>,
    key: CacheKey,
    query: &Message,
    answer: Option<Message>,
    geoip: &GeoipFilter<'_>,
) -> AllowResult {
    let Some(message) = answer else {
        // Every voter unresponsive under fail-open, or every Responded voter
        // had an unusable answer (SERVFAIL/REFUSED - representative_allow_
        // answer's is_usable_answer guard, quorum.rs, T-39) - either way, no
        // real data to hand back. Три Б: an honest SERVFAIL, not a
        // misleading empty NoError that a browser would read as "this
        // domain has no record" (SPEC.md §3.2's own reasoning about
        // misleading responses applies here too).
        return AllowResult::Answer {
            response: build_servfail_response(query),
            resolved_ip_country: None,
        };
    };

    // Set below only in the non-empty-answers branch (T-161) - stays `None`
    // for a genuine NXDOMAIN/NODATA, which has no IPs to look up.
    let mut resolved_ip_country = None;

    // An NXDOMAIN after a CNAME chain (RFC 6604) has answers but is still a
    // negative answer - cached as NXDOMAIN under the SOA TTL, not as an empty
    // Allow under the CNAME's TTL.
    let is_nxdomain = message.metadata.response_code == ResponseCode::NXDomain;
    if message.answers.is_empty() || is_nxdomain {
        // Genuine NXDOMAIN/NODATA (not a block - quorum already ruled that
        // out). RFC 2308 negative-caching TTL comes from the authority
        // section's SOA MINIMUM, not the same clamp source as a positive
        // answer's chain TTL. No IPs in an empty answer section, so GeoIP
        // has nothing to check here - falls straight through to the forward
        // below.
        let ttl = match find_soa(&message.authorities) {
            Some(soa) => clamp_ttl(negative_cache_ttl(soa), cache.config),
            // No SOA to derive a negative TTL from - Три Б: don't guess one,
            // just don't cache this answer.
            None => Duration::ZERO,
        };
        if is_cacheable(ttl) {
            let verdict = if is_nxdomain {
                Verdict::NxDomain
            } else {
                Verdict::Allow(Vec::new())
            };
            cache.cache.insert(key, CacheEntry::new(verdict, ttl)).await;
        }
    } else {
        let ips = extract_ips(&message.answers);
        let ttl = match chain_cache_ttl(&message.answers) {
            Some(secs) => clamp_ttl(secs, cache.config),
            None => Duration::ZERO,
        };
        if is_cacheable(ttl) {
            cache
                .cache
                .insert(key, CacheEntry::new(Verdict::Allow(ips.clone()), ttl))
                .await;
        }
        resolved_ip_country = geoip::resolved_ip_country(geoip.reader, &ips);
        if let Some(country) = geoip::blocking_country(geoip.reader, geoip.blocked_countries, &ips)
        {
            let block_ttl = duration_to_ttl_secs(cache.config.block_verdict_ttl);
            return AllowResult::GeoipBlocked {
                response: build_block_response(query, block_ttl),
                country,
                resolved_ip_country,
            };
        }
    }

    // The fresh path always forwards the real upstream response verbatim -
    // including a genuine NXDOMAIN. SPEC.md §3.2 forbids only a
    // *synthesized* BLOCK-NXDOMAIN, not forwarding a real one (this is the
    // same `forward_response` the ordinary quorum-Allow path already uses).
    // A cache-hit replay keeps the NXDOMAIN rcode (`Verdict::NxDomain`, T-305)
    // but not the CNAME chain or the SOA.
    AllowResult::Answer {
        response: crate::wire::forward_response(query, &message),
        resolved_ip_country,
    }
}

/// SPEC.md §5 (T-40): apply the `Cache` invalidation implied by an
/// override-list reload. `before`/`after` are two `OverrideLists` snapshots
/// — the one a caller was using, and the one `OverrideLists::load` just
/// produced. **Why this is needed at all, given `handle_query` always checks
/// overrides *before* cache:** while an override rule is active, no query
/// for a domain it covers can ever produce a new cache entry (the pipeline
/// short-circuits before touching the cache), so the only entry that can go
/// stale is one written *before* the rule existed. Invalidating at the
/// moment a rule is *added* clears that leftover immediately, so a later
/// removal of the same rule can't resurrect it from a still-fresh TTL.
/// Invalidation runs in both directions (added and removed entries alike),
/// not only newly-added ones — that doesn't rely on every prior reload
/// having gone through this exact path (e.g. the first reload after this
/// function existed, or a list edited by hand outside any diffing tool).
///
/// Not yet called from anywhere: no live file-watcher or UI writer exists
/// yet to trigger a reload in the first place (`overrides::OverrideLists`
/// itself has no file-write path — deferred to T-46/T-47) — same
/// "module ready, wiring task still pending" pattern as every prior slice's
/// modules before their own wiring task.
pub fn invalidate_changed(cache: &Cache, before: &OverrideLists, after: &OverrideLists) {
    let entries: Vec<(String, bool)> = overrides::changed_entries(before, after)
        .into_iter()
        .map(|entry| (entry.domain.clone(), entry.is_wildcard))
        .collect();
    cache.invalidate_matching(entries);
}

/// SOA record in `records` (RFC 2308, T-35's `negative_cache_ttl` input) —
/// `message.authorities`, not `answers`, per DNS convention for a negative
/// response.
fn find_soa(records: &[Record]) -> Option<&SOA> {
    records.iter().find_map(|record| match &record.data {
        RData::SOA(soa) => Some(soa),
        _ => None,
    })
}

/// The A/AAAA addresses in `records` — CNAME hops and any other record type
/// in the same answer section are skipped, not misinterpreted as an IP.
fn extract_ips(records: &[Record]) -> Vec<IpAddr> {
    records
        .iter()
        .filter_map(|record| match &record.data {
            RData::A(A(ip)) => Some(IpAddr::V4(*ip)),
            RData::AAAA(AAAA(ip)) => Some(IpAddr::V6(*ip)),
            _ => None,
        })
        .collect()
}

/// Reconstruct a response directly from a cache hit — no upstream `Message`
/// survives a cache round-trip, only [`Verdict`] and a TTL.
///
/// The served TTL is `entry.expires_at`'s **remaining** time as of `now`,
/// never the full `entry.ttl` the entry was inserted with — otherwise every
/// repeated hit would hand the client a freshly-extended TTL and the
/// effective cache lifetime would never actually expire from the client's
/// point of view (the exact discipline T-33/T-34/T-36 exist to enforce,
/// just on the read side instead of the write side).
fn response_from_cache_entry(query: &Message, entry: &CacheEntry, now: Instant) -> Message {
    let remaining_ttl = duration_to_ttl_secs(entry.expires_at.saturating_duration_since(now));
    match &entry.verdict {
        Verdict::Block => build_block_response(query, remaining_ttl),
        Verdict::NxDomain => build_nxdomain_response(query),
        Verdict::Allow(ips) => {
            let Some(question) = query.queries.first() else {
                return build_answer_response(query, Vec::new());
            };
            let records = ips
                .iter()
                .map(|ip| {
                    let rdata = match ip {
                        IpAddr::V4(v4) => RData::A(A(*v4)),
                        IpAddr::V6(v6) => RData::AAAA(AAAA(*v6)),
                    };
                    Record::from_rdata(question.name().clone(), remaining_ttl, rdata)
                })
                .collect();
            // An empty `ips` (a genuine NODATA on the fresh path) naturally
            // produces an empty `records` here - no separate branch needed,
            // `build_answer_response` is already NODATA-shaped for that.
            build_answer_response(query, records)
        }
    }
}

fn duration_to_ttl_secs(duration: Duration) -> u32 {
    u32::try_from(duration.as_secs()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use super::{
        handle_query, invalidate_changed, CacheContext, GeoipFilter, PipelineOutcome, QueryLogMeta,
        RatingFilterView, UpstreamContext,
    };
    use crate::blocklist_updater::BlocklistBundleState;
    use crate::cache::{Cache, CacheConfig, CacheEntry, CacheKey, Verdict};
    use crate::geoip::GeoipReader;
    use crate::overrides::{ListKind, OverrideEntry, OverrideLists};
    use crate::query_log::{Decision, DecisionSource};
    use crate::quorum::VoterVerdict;
    use crate::timeout::{TimeoutConfig, TimeoutMode};
    use crate::upstream::{builtin_preset, DohClient, ProviderEntry, UpstreamError};

    const QUAD9_URL: &str = "https://dns.quad9.net/dns-query";
    const ADGUARD_URL: &str = "https://dns.adguard-dns.com/dns-query";
    const BASELINE_URL: &str = crate::baseline_selector::BASELINE_CHAIN[0];

    /// Both Phase-1 voters enabled — the common `handle_query` voter set for
    /// these mechanics tests (the old `EnabledProviders::default()`). A fixed
    /// `quad9` + `adguard` pair, deliberately independent of the shipped
    /// `DEFAULT_PROVIDER_IDS` (T-170 widened that to three); `MockClient`
    /// only mocks these two plus baseline, and the assertions below count on
    /// exactly two voter records.
    fn default_voters() -> Vec<ProviderEntry> {
        ["quad9", "adguard"]
            .into_iter()
            .filter_map(builtin_preset)
            .map(|spec| ProviderEntry {
                spec,
                enabled: true,
            })
            .collect()
    }

    /// A configured voter list with every entry disabled — SPEC.md §3/§8.1's
    /// pass-through case (the old `EnabledProviders { quad9: false, adguard:
    /// false }`).
    fn no_voters() -> Vec<ProviderEntry> {
        default_voters()
            .into_iter()
            .map(|mut entry| {
                entry.enabled = false;
                entry
            })
            .collect()
    }

    /// Named built-in presets with per-entry `enabled` flags — for a test
    /// that needs a *configured but disabled* voter in the list (so it still
    /// gets a `VoterVerdict::Disabled` record).
    fn voters_flagged(pairs: &[(&str, bool)]) -> Vec<ProviderEntry> {
        pairs
            .iter()
            .filter_map(|(id, enabled)| builtin_preset(id).map(|spec| (spec, *enabled)))
            .map(|(spec, enabled)| ProviderEntry { spec, enabled })
            .collect()
    }
    use hickory_proto::op::{Message, Query, ResponseCode};
    use hickory_proto::rr::rdata::{A, SOA};
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::net::Ipv4Addr;
    use std::str::FromStr;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, Instant};

    // T-76: the same vendored MaxMind-DB test fixture geoip.rs's own tests
    // use (89.160.20.112 -> SE, maxmind/MaxMind-DB's own known-good
    // assertion) - loaded here too rather than a hand-rolled mock, so these
    // tests exercise a real GeoipReader::country lookup, not just the
    // pipeline's own plumbing around one.
    fn geoip_fixture() -> GeoipReader {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/geoip/GeoIP2-Country-Test.mmdb");
        let Ok(reader) = GeoipReader::open(&path) else {
            panic!("fixture must load");
        };
        reader
    }

    fn se_ip() -> Ipv4Addr {
        Ipv4Addr::new(89, 160, 20, 112)
    }

    /// TEST-NET-1 (RFC 5737) - never present in any real `GeoIP` database, see
    /// `geoip.rs`'s own tests for the same fixture-address choice.
    fn unmatched_ip() -> Ipv4Addr {
        Ipv4Addr::new(192, 0, 2, 1)
    }

    fn query_for(domain: &str, qtype: RecordType) -> Message {
        let Ok(name) = Name::from_str(domain) else {
            panic!("valid fixture domain");
        };
        let mut question = Query::new();
        question.set_name(name);
        question.set_query_type(qtype);
        let mut message = Message::query();
        message.add_query(question);
        message
    }

    fn allow_message_with_ip(ip: Ipv4Addr) -> Message {
        allow_message_with_ips(&[ip])
    }

    fn allow_message_with_ips(ips: &[Ipv4Addr]) -> Message {
        let mut message = Message::query();
        message.metadata.response_code = ResponseCode::NoError;
        for ip in ips {
            message
                .answers
                .push(Record::from_rdata(Name::root(), 300, RData::A(A(*ip))));
        }
        message
    }

    fn baseline_only_client(baseline: Message) -> MockClient {
        MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(baseline),
            calls: AtomicU32::new(0),
        }
    }

    fn nxdomain_message_with_soa(minimum: u32) -> Message {
        let mut message = Message::query();
        message.metadata.response_code = ResponseCode::NXDomain;
        let soa = SOA::new(Name::root(), Name::root(), 1, 3600, 900, 604_800, minimum);
        message
            .authorities
            .push(Record::from_rdata(Name::root(), minimum, RData::SOA(soa)));
        message
    }

    fn nxdomain_message_without_soa() -> Message {
        let mut message = Message::query();
        message.metadata.response_code = ResponseCode::NXDomain;
        message
    }

    fn overrides_with(entries: Vec<OverrideEntry>) -> OverrideLists {
        OverrideLists::from_entries_for_test(entries)
    }

    #[derive(Clone)]
    enum MockResponse {
        Instant(Message),
        Error,
        Panic,
    }

    struct MockClient {
        quad9: MockResponse,
        adguard: MockResponse,
        baseline: MockResponse,
        calls: AtomicU32,
    }

    impl MockClient {
        fn all_panic() -> Self {
            Self {
                quad9: MockResponse::Panic,
                adguard: MockResponse::Panic,
                baseline: MockResponse::Panic,
                calls: AtomicU32::new(0),
            }
        }
    }

    impl DohClient for MockClient {
        fn query(
            &self,
            url: &str,
            _query: &Message,
        ) -> impl std::future::Future<Output = Result<Message, UpstreamError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let response = if url == QUAD9_URL {
                &self.quad9
            } else if url == ADGUARD_URL {
                &self.adguard
            } else {
                &self.baseline
            };
            let result = match response {
                MockResponse::Instant(message) => Ok(message.clone()),
                MockResponse::Error => Err(UpstreamError::Decode(
                    "mock decode failure".to_string().into(),
                )),
                MockResponse::Panic => panic!("unexpected upstream call to {url}"),
            };
            std::future::ready(result)
        }
    }

    struct PendingClient;

    impl DohClient for PendingClient {
        fn query(
            &self,
            _url: &str,
            _query: &Message,
        ) -> impl std::future::Future<Output = Result<Message, UpstreamError>> {
            std::future::pending()
        }
    }

    /// Counts every upstream call and yields once before answering, so two
    /// concurrent `handle_query` calls for the same key both get past the
    /// cache-miss check before either writes its verdict — the interleaving a
    /// plain `std::future::ready` mock can't produce under `tokio::join!` on a
    /// current-thread runtime. Only the cache-stampede characterization test
    /// (T-206 / finding 3-C) uses it.
    struct StampedeClient {
        calls: AtomicU32,
        answer: Message,
    }

    impl DohClient for StampedeClient {
        fn query(
            &self,
            _url: &str,
            _query: &Message,
        ) -> impl std::future::Future<Output = Result<Message, UpstreamError>> + Send {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let answer = self.answer.clone();
            async move {
                tokio::task::yield_now().await;
                Ok(answer)
            }
        }
    }

    fn cache_config() -> CacheConfig {
        CacheConfig::default()
    }

    fn timeout_config() -> TimeoutConfig {
        TimeoutConfig::default()
    }

    // Design decision 2 (plan): `Name::to_ascii()` round-trips a label
    // containing a literal dot through `normalize_domain` without a false
    // override match or a panic - empirically verified, not assumed.
    #[tokio::test]
    async fn label_with_a_literal_dot_does_not_panic_or_false_match() {
        let Ok(odd_name) = Name::from_labels(vec![b"a.b".to_vec(), b"com".to_vec()]) else {
            panic!("valid fixture labels");
        };
        let mut question = Query::new();
        question.set_name(odd_name);
        question.set_query_type(RecordType::A);
        let mut query = Message::query();
        query.add_query(question);

        let overrides = overrides_with(vec![OverrideEntry {
            domain: "b.com".to_string(),
            is_wildcard: false,
            list: ListKind::Blocklist,
        }]);
        let cache = Cache::new(&cache_config());
        let client = MockClient {
            quad9: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 1, 1, 1))),
            adguard: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 1, 1, 1))),
            baseline: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 1, 1, 1))),
            calls: AtomicU32::new(0),
        };

        let (outcome, _meta) = handle_query(
            &query,
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        // Must not match the "b.com" blocklist entry - "a.b.com" (one label
        // containing a literal dot, then "com") is not "b.com" nor a
        // subdomain of it. A false match would produce a NULL-blocked
        // (0.0.0.0) NoError answer, which is *also* NoError - so the
        // discriminating assertion is the IP itself (the mock's real
        // 1.1.1.1, not build_block_response's UNSPECIFIED), not the
        // response code alone.
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected one A answer");
        };
        assert!(matches!(answer.data, RData::A(a) if a.0 == Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[tokio::test]
    async fn allowlist_match_resolves_via_baseline_without_consulting_quorum() {
        let overrides = overrides_with(vec![OverrideEntry {
            domain: "example.com".to_string(),
            is_wildcard: false,
            list: ListKind::Allowlist,
        }]);
        let cache = Cache::new(&cache_config());
        let baseline_ip = Ipv4Addr::new(93, 184, 216, 34);
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(allow_message_with_ip(baseline_ip)),
            calls: AtomicU32::new(0),
        };

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(response.answers, allow_message_with_ip(baseline_ip).answers);
    }

    #[tokio::test]
    async fn blocklist_match_never_consults_baseline_or_quorum() {
        let overrides = overrides_with(vec![OverrideEntry {
            domain: "example.com".to_string(),
            is_wildcard: false,
            list: ListKind::Blocklist,
        }]);
        let cache = Cache::new(&cache_config());
        let client = MockClient::all_panic();

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected a NULL-blocked A answer");
        };
        assert!(matches!(answer.data, RData::A(a) if a.0 == Ipv4Addr::UNSPECIFIED));
    }

    #[tokio::test]
    async fn blocklist_bundle_suffix_match_blocks_without_consulting_quorum() {
        // T-218 Фаза 7, Батч 7.4: a subdomain of a hashed bundle entry must
        // match (suffix/wildcard-inclusive semantics — module doc on
        // `BlocklistBundleState::matches_domain`), and must short-circuit
        // before quorum the same way a manual blocklist match already does
        // (`MockClient::all_panic()` below would panic on any real call).
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let client = MockClient::all_panic();
        let bundle = BlocklistBundleState::from_domains(["blocked.example"]);

        let (outcome, meta) = handle_query(
            &query_for("sub.blocked.example.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: Some(&bundle),
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected a NULL-blocked A answer");
        };
        assert!(matches!(answer.data, RData::A(a) if a.0 == Ipv4Addr::UNSPECIFIED));
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision, Decision::Blocked);
        assert_eq!(meta.decision_source, DecisionSource::BlocklistBundle);
        assert!(meta.voters.is_empty());
    }

    #[tokio::test]
    async fn blocklist_bundle_miss_falls_through_to_quorum() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let allowed_ip = Ipv4Addr::new(1, 1, 1, 1);
        let client = MockClient {
            quad9: MockResponse::Instant(allow_message_with_ip(allowed_ip)),
            adguard: MockResponse::Instant(allow_message_with_ip(allowed_ip)),
            baseline: MockResponse::Instant(allow_message_with_ip(allowed_ip)),
            calls: AtomicU32::new(0),
        };
        // The bundle is active but has no entry matching the queried domain
        // (nor any suffix of it) — quorum must still run normally.
        let bundle = BlocklistBundleState::from_domains(["other.example"]);

        let (outcome, meta) = handle_query(
            &query_for("allowed.example.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: Some(&bundle),
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(response.answers, allow_message_with_ip(allowed_ip).answers);
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision_source, DecisionSource::Quorum);
    }

    #[tokio::test]
    async fn inactive_blocklist_bundle_is_never_consulted() {
        // Same domain `blocklist_bundle_suffix_match_blocks_without_consulting_quorum`
        // blocks via `Some(&bundle)` — with `blocklist_bundles: None` here it
        // must fall through to quorum instead, proving the `None` gate
        // (computed by `dispatch::blocklist_bundles_is_active`) actually
        // matters, not just that a non-matching domain passes through.
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let allowed_ip = Ipv4Addr::new(1, 1, 1, 1);
        let client = MockClient {
            quad9: MockResponse::Instant(allow_message_with_ip(allowed_ip)),
            adguard: MockResponse::Instant(allow_message_with_ip(allowed_ip)),
            baseline: MockResponse::Instant(allow_message_with_ip(allowed_ip)),
            calls: AtomicU32::new(0),
        };

        let (_outcome, meta) = handle_query(
            &query_for("sub.blocked.example.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision_source, DecisionSource::Quorum);
    }

    #[tokio::test]
    async fn allowlist_wins_over_a_blocklist_bundle_match() {
        // SPEC.md §5: allowlist priority over step 2 already holds structurally
        // from the pipeline's fixed step order (step 1 before step 2), for a
        // bundle match exactly like it does for a manual blocklist entry
        // (`allowlist_wins_when_domain_is_in_both_lists` above) — this test
        // makes that explicit for the bundle source too.
        let overrides = overrides_with(vec![OverrideEntry {
            domain: "blocked.example".to_string(),
            is_wildcard: false,
            list: ListKind::Allowlist,
        }]);
        let cache = Cache::new(&cache_config());
        let baseline_ip = Ipv4Addr::new(93, 184, 216, 34);
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(allow_message_with_ip(baseline_ip)),
            calls: AtomicU32::new(0),
        };
        let bundle = BlocklistBundleState::from_domains(["blocked.example"]);

        let (outcome, _meta) = handle_query(
            &query_for("blocked.example.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: Some(&bundle),
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(response.answers, allow_message_with_ip(baseline_ip).answers);
    }

    #[tokio::test]
    async fn cctld_block_match_blocks_without_consulting_quorum() {
        // Фаза 5, T-115/T-116/T-119: a ccTLD match must short-circuit before
        // quorum (`MockClient::all_panic()` would panic on any real call),
        // same pipeline slot as the manual blocklist/bundle above. Both the
        // bare-suffix domain and a subdomain of it must match — this
        // module's own `cctld_block::is_blocked` doc explains why a bare
        // TLD matches itself here (deliberately unlike
        // `BlocklistBundleState::matches_domain`).
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let client = MockClient::all_panic();
        let blocked = vec!["ru".to_string()];

        for domain in ["example.ru.", "sub.example.ru."] {
            let (outcome, meta) = handle_query(
                &query_for(domain, RecordType::A),
                &client,
                &overrides,
                &default_voters(),
                &CacheContext {
                    cache: &cache,
                    config: &cache_config(),
                },
                &UpstreamContext {
                    blocklist_bundles: None,
                    cctld_block: &blocked,
                    timeout: &timeout_config(),
                    baseline_url: BASELINE_URL,
                    serve_baseline_fallback: false,
                    reachability: crate::reachability::NetworkReachability::Online,
                    filtering_paused: false,
                    rating_filter: None,
                },
                &GeoipFilter {
                    reader: None,
                    blocked_countries: &[],
                },
            )
            .await;
            let PipelineOutcome::Response(response) = outcome else {
                panic!("expected a Response for {domain}");
            };
            let Some(answer) = response.answers.first() else {
                panic!("expected a NULL-blocked A answer for {domain}");
            };
            assert!(matches!(answer.data, RData::A(a) if a.0 == Ipv4Addr::UNSPECIFIED));
            let Some(meta) = meta else {
                panic!("expected Some(meta) for {domain}");
            };
            assert_eq!(meta.decision, Decision::Blocked);
            assert_eq!(meta.decision_source, DecisionSource::CctldBlock);
            assert!(meta.voters.is_empty());
        }
    }

    #[tokio::test]
    async fn cctld_block_miss_falls_through_to_quorum() {
        // A domain whose TLD only shares a prefix with a blocked code
        // (`ruble` vs `ru`) must not match — falls through to quorum
        // normally, the end-to-end counterpart of
        // `cctld_block::is_blocked_rejects_a_tld_that_only_shares_a_prefix`.
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let allowed_ip = Ipv4Addr::new(1, 1, 1, 1);
        let client = MockClient {
            quad9: MockResponse::Instant(allow_message_with_ip(allowed_ip)),
            adguard: MockResponse::Instant(allow_message_with_ip(allowed_ip)),
            baseline: MockResponse::Instant(allow_message_with_ip(allowed_ip)),
            calls: AtomicU32::new(0),
        };
        let blocked = vec!["ru".to_string()];

        let (outcome, meta) = handle_query(
            &query_for("example.ruble.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &blocked,
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(response.answers, allow_message_with_ip(allowed_ip).answers);
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision, Decision::Allowed);
        assert_eq!(meta.decision_source, DecisionSource::Quorum);
    }

    #[tokio::test]
    async fn allowlist_wins_over_a_cctld_block_match() {
        // SPEC.md §5: allowlist priority over step 3 already holds
        // structurally from the pipeline's fixed step order (step 1 before
        // step 3), same as `allowlist_wins_over_a_blocklist_bundle_match`
        // above — this test makes that explicit for the ccTLD step too.
        let overrides = overrides_with(vec![OverrideEntry {
            domain: "example.ru".to_string(),
            is_wildcard: false,
            list: ListKind::Allowlist,
        }]);
        let cache = Cache::new(&cache_config());
        let baseline_ip = Ipv4Addr::new(93, 184, 216, 34);
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(allow_message_with_ip(baseline_ip)),
            calls: AtomicU32::new(0),
        };
        let blocked = vec!["ru".to_string()];

        let (outcome, _meta) = handle_query(
            &query_for("example.ru.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &blocked,
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(response.answers, allow_message_with_ip(baseline_ip).answers);
    }

    #[tokio::test]
    async fn allowlist_wins_when_domain_is_in_both_lists() {
        let overrides = overrides_with(vec![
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
        let cache = Cache::new(&cache_config());
        let baseline_ip = Ipv4Addr::new(93, 184, 216, 34);
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(allow_message_with_ip(baseline_ip)),
            calls: AtomicU32::new(0),
        };

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(response.answers, allow_message_with_ip(baseline_ip).answers);
    }

    #[tokio::test]
    async fn non_a_aaaa_without_a_verdict_asks_only_the_baseline() {
        // T-299: an MX with no cached verdict and no bubble is answered by the
        // baseline here (voters panic if asked), not handed back as a proxy.
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let client = baseline_only_client(allow_message_with_ip(Ipv4Addr::new(9, 9, 9, 9)));

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::MX),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        assert!(matches!(outcome, PipelineOutcome::Response(_)));
    }

    #[tokio::test]
    async fn fresh_cache_hit_makes_no_network_call() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let Ok(key) = CacheKey::new("example.com", RecordType::A) else {
            panic!("valid domain");
        };
        cache
            .insert(
                key,
                CacheEntry::new(
                    Verdict::Allow(vec![Ipv4Addr::new(1, 2, 3, 4).into()]),
                    Duration::from_secs(60),
                ),
            )
            .await;
        let client = MockClient::all_panic();

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected one cached A answer");
        };
        assert!(matches!(answer.data, RData::A(a) if a.0 == Ipv4Addr::new(1, 2, 3, 4)));
    }

    #[tokio::test]
    async fn cache_hit_serves_remaining_ttl_not_the_full_inserted_ttl() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let Ok(key) = CacheKey::new("example.com", RecordType::A) else {
            panic!("valid domain");
        };
        // Struct literal, not `CacheEntry::new` - directly places `expires_at`
        // ~30s in the future rather than relying on `tokio::time::advance`,
        // which moves tokio's virtual clock, not the `std::time::Instant`
        // `expires_at` is actually made of (advisor review: the paused-time
        // version of this test passed, but only via `Duration::as_secs`
        // sub-second truncation on an untouched ~60s value, not because 30s
        // had actually elapsed).
        cache
            .insert(
                key,
                CacheEntry {
                    verdict: Verdict::Allow(vec![Ipv4Addr::new(1, 2, 3, 4).into()]),
                    ttl: Duration::from_secs(60),
                    expires_at: Instant::now() + Duration::from_secs(30),
                },
            )
            .await;
        let client = MockClient::all_panic();

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected one cached A answer");
        };
        // Tight band around the ~30s remaining, not the full 60s inserted -
        // proves "remaining", not just "less than the full TTL".
        assert!(
            (25..=30).contains(&answer.ttl),
            "served TTL {} must reflect the ~30s remaining, not the full 60s entry.ttl",
            answer.ttl
        );
    }

    #[tokio::test]
    async fn cache_miss_allow_with_records_is_cached_and_reused() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let ip = Ipv4Addr::new(93, 184, 216, 34);
        let client = MockClient {
            quad9: MockResponse::Instant(allow_message_with_ip(ip)),
            adguard: MockResponse::Instant(allow_message_with_ip(ip)),
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected one A answer");
        };
        assert!(matches!(answer.data, RData::A(a) if a.0 == ip));
        let calls_after_miss = client.calls.load(Ordering::SeqCst);
        assert!(calls_after_miss > 0);

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        assert!(matches!(outcome, PipelineOutcome::Response(_)));
        assert_eq!(
            client.calls.load(Ordering::SeqCst),
            calls_after_miss,
            "second call must be a cache hit, no additional upstream calls"
        );
    }

    // T-206 / finding 3-C: `moka` does no single-flight and this project
    // deliberately adds none (PERFORMANCE.md "No request coalescing" / SPEC.md
    // §4). Two concurrent misses for the *same* `CacheKey` therefore each run
    // the full quorum fan-out. Pinned here so a future refactor either keeps
    // this or has to consciously revisit it, rather than changing the
    // amplification factor silently.
    #[tokio::test]
    async fn two_concurrent_misses_for_the_same_key_each_run_quorum() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let voters = default_voters();
        let voter_count = u32::try_from(voters.len()).unwrap_or(0);
        let client = StampedeClient {
            calls: AtomicU32::new(0),
            answer: allow_message_with_ip(Ipv4Addr::new(93, 184, 216, 34)),
        };

        let query = query_for("example.com.", RecordType::A);
        let cache_cfg = cache_config();
        let timeout_cfg = timeout_config();
        let cache_ctx = CacheContext {
            cache: &cache,
            config: &cache_cfg,
        };
        let upstream_ctx = UpstreamContext {
            blocklist_bundles: None,
            cctld_block: &[],
            timeout: &timeout_cfg,
            baseline_url: BASELINE_URL,
            serve_baseline_fallback: false,
            reachability: crate::reachability::NetworkReachability::Online,
            filtering_paused: false,
            rating_filter: None,
        };
        let geoip = GeoipFilter {
            reader: None,
            blocked_countries: &[],
        };

        let (first, second) = tokio::join!(
            handle_query(
                &query,
                &client,
                &overrides,
                &voters,
                &cache_ctx,
                &upstream_ctx,
                &geoip
            ),
            handle_query(
                &query,
                &client,
                &overrides,
                &voters,
                &cache_ctx,
                &upstream_ctx,
                &geoip
            ),
        );
        assert!(matches!(first.0, PipelineOutcome::Response(_)));
        assert!(matches!(second.0, PipelineOutcome::Response(_)));

        // Each concurrent miss fanned out to every enabled voter *and* the
        // always-queried baseline (`quorum::resolve`'s doc comment) — no
        // coalescing on the shared key.
        assert_eq!(
            client.calls.load(Ordering::SeqCst),
            2 * (voter_count + 1),
            "no single-flight: both concurrent misses each ran the full fan-out"
        );

        // ...and the verdict did land in the cache. A follow-up call with a
        // panic-on-contact client must be served from it — this is what
        // separates "two misses each ran quorum" from "the count happened to
        // match for another reason" (the T-59 lesson).
        let sealed_client = MockClient::all_panic();
        let (third, _meta) = handle_query(
            &query,
            &sealed_client,
            &overrides,
            &voters,
            &cache_ctx,
            &upstream_ctx,
            &geoip,
        )
        .await;
        assert!(
            matches!(third, PipelineOutcome::Response(_)),
            "the stampede's Allow verdict must have populated the shared cache"
        );
    }

    #[tokio::test]
    async fn cache_miss_genuine_nxdomain_with_soa_is_cached_with_negative_ttl() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let response = nxdomain_message_with_soa(120);
        let client = MockClient {
            quad9: MockResponse::Instant(response.clone()),
            adguard: MockResponse::Instant(response.clone()),
            baseline: MockResponse::Instant(response),
            calls: AtomicU32::new(0),
        };

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        assert!(matches!(outcome, PipelineOutcome::Response(_)));
        let calls_after_miss = client.calls.load(Ordering::SeqCst);

        // Directly inspect the cached entry's TTL (not just "it got cached")
        // - proves it came from the SOA's MINIMUM=120, not e.g. clamp_min's
        // 30s default, which would also make the entry cacheable and pass a
        // weaker assertion.
        let Ok(key) = CacheKey::new("example.com", RecordType::A) else {
            panic!("valid domain");
        };
        let Some(cached) = cache.get(&key).await else {
            panic!("expected the negative answer to be cached");
        };
        assert_eq!(cached.ttl, Duration::from_secs(120));
        // T-305 batch 1 (RFC 2308): the cache remembers it was NXDOMAIN, not
        // just "no records" — an OS search-suffix walk treats the two
        // differently.
        assert!(matches!(cached.verdict, Verdict::NxDomain));

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(replayed) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(replayed.metadata.response_code, ResponseCode::NXDomain);
        assert!(replayed.answers.is_empty());
        assert_eq!(
            client.calls.load(Ordering::SeqCst),
            calls_after_miss,
            "negative TTL from SOA must be enough to cache the entry"
        );
    }

    // RFC 6604: an NXDOMAIN at the end of a CNAME chain carries the chain in
    // the answer section. It is still a negative answer — cached as NXDOMAIN
    // with the SOA's negative TTL, not as an empty Allow under the CNAME's TTL.
    #[tokio::test]
    async fn nxdomain_after_a_cname_chain_is_cached_as_nxdomain_with_the_soa_ttl() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let mut response = nxdomain_message_with_soa(120);
        let Ok(owner) = Name::from_str("example.com.") else {
            panic!("valid fixture name");
        };
        let Ok(target) = Name::from_str("gone.example.net.") else {
            panic!("valid fixture name");
        };
        response.answers.push(Record::from_rdata(
            owner,
            3600,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(target)),
        ));
        let client = MockClient {
            quad9: MockResponse::Instant(response.clone()),
            adguard: MockResponse::Instant(response.clone()),
            baseline: MockResponse::Instant(response),
            calls: AtomicU32::new(0),
        };
        let upstream = UpstreamContext {
            blocklist_bundles: None,
            cctld_block: &[],
            timeout: &timeout_config(),
            baseline_url: BASELINE_URL,
            serve_baseline_fallback: false,
            reachability: crate::reachability::NetworkReachability::Online,
            filtering_paused: false,
            rating_filter: None,
        };
        let geoip = GeoipFilter {
            reader: None,
            blocked_countries: &[],
        };
        let cache_ctx = CacheContext {
            cache: &cache,
            config: &cache_config(),
        };
        let query = query_for("example.com.", RecordType::A);

        let (first, _meta) = handle_query(
            &query,
            &client,
            &overrides,
            &default_voters(),
            &cache_ctx,
            &upstream,
            &geoip,
        )
        .await;
        let PipelineOutcome::Response(first) = first else {
            panic!("expected a Response");
        };
        assert_eq!(first.metadata.response_code, ResponseCode::NXDomain);

        let Ok(key) = CacheKey::new("example.com", RecordType::A) else {
            panic!("valid domain");
        };
        let Some(cached) = cache.get(&key).await else {
            panic!("expected the negative answer to be cached");
        };
        assert!(matches!(cached.verdict, Verdict::NxDomain));
        assert_eq!(cached.ttl, Duration::from_secs(120));

        let (replay, _meta) = handle_query(
            &query,
            &client,
            &overrides,
            &default_voters(),
            &cache_ctx,
            &upstream,
            &geoip,
        )
        .await;
        let PipelineOutcome::Response(replay) = replay else {
            panic!("expected a Response");
        };
        assert_eq!(replay.metadata.response_code, ResponseCode::NXDomain);
    }

    #[tokio::test]
    async fn cache_miss_genuine_nxdomain_without_soa_is_never_cached() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let response = nxdomain_message_without_soa();
        let client = MockClient {
            quad9: MockResponse::Instant(response.clone()),
            adguard: MockResponse::Instant(response.clone()),
            baseline: MockResponse::Instant(response),
            calls: AtomicU32::new(0),
        };

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(fresh_response) = outcome else {
            panic!("expected a Response");
        };
        // Fresh path forwards the real upstream response verbatim, genuine
        // NXDOMAIN included.
        assert_eq!(
            fresh_response.metadata.response_code,
            ResponseCode::NXDomain
        );
        let calls_after_miss = client.calls.load(Ordering::SeqCst);

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        assert!(matches!(outcome, PipelineOutcome::Response(_)));
        assert!(
            client.calls.load(Ordering::SeqCst) > calls_after_miss,
            "without a SOA there is nothing to cache - the second call must go to quorum again"
        );
    }

    #[tokio::test]
    async fn cached_empty_allow_replays_as_nodata_not_literal_nxdomain() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let Ok(key) = CacheKey::new("example.com", RecordType::A) else {
            panic!("valid domain");
        };
        cache
            .insert(
                key,
                CacheEntry::new(Verdict::Allow(Vec::new()), Duration::from_secs(60)),
            )
            .await;
        let client = MockClient::all_panic();

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert!(response.answers.is_empty());
    }

    #[tokio::test]
    async fn all_voters_unresponsive_yields_servfail_not_cached() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let client = PendingClient;
        let config = TimeoutConfig {
            mode: TimeoutMode::FailOpen,
            duration: Duration::from_millis(5),
        };

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &config,
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);

        let Ok(key) = CacheKey::new("example.com", RecordType::A) else {
            panic!("valid domain");
        };
        assert!(cache.get(&key).await.is_none(), "must not be cached");
    }

    #[tokio::test]
    async fn baseline_error_on_allowlist_path_yields_servfail() {
        let overrides = overrides_with(vec![OverrideEntry {
            domain: "example.com".to_string(),
            is_wildcard: false,
            list: ListKind::Allowlist,
        }]);
        let cache = Cache::new(&cache_config());
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Error,
            calls: AtomicU32::new(0),
        };

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    }

    #[tokio::test]
    async fn invalidate_changed_evicts_a_cache_entry_for_a_newly_blocklisted_domain() {
        let cache = Cache::new(&cache_config());
        let Ok(key) = CacheKey::new("example.com", RecordType::A) else {
            panic!("valid domain");
        };
        // Simulates a pre-override quorum result already sitting in the
        // cache when the reload happens.
        cache
            .insert(
                key.clone(),
                CacheEntry::new(
                    Verdict::Allow(vec![Ipv4Addr::new(1, 2, 3, 4).into()]),
                    Duration::from_secs(300),
                ),
            )
            .await;

        let before = OverrideLists::empty();
        let after = overrides_with(vec![OverrideEntry {
            domain: "example.com".to_string(),
            is_wildcard: false,
            list: ListKind::Blocklist,
        }]);

        invalidate_changed(&cache, &before, &after);

        assert!(cache.get(&key).await.is_none());
    }

    #[tokio::test]
    async fn invalidate_changed_wildcard_entry_evicts_a_subdomain_cache_entry() {
        let cache = Cache::new(&cache_config());
        let Ok(key) = CacheKey::new("sub.example.com", RecordType::A) else {
            panic!("valid domain");
        };
        cache
            .insert(
                key.clone(),
                CacheEntry::new(
                    Verdict::Allow(vec![Ipv4Addr::new(1, 2, 3, 4).into()]),
                    Duration::from_secs(300),
                ),
            )
            .await;

        let before = OverrideLists::empty();
        let after = overrides_with(vec![OverrideEntry {
            domain: "example.com".to_string(),
            is_wildcard: true,
            list: ListKind::Blocklist,
        }]);

        invalidate_changed(&cache, &before, &after);

        assert!(cache.get(&key).await.is_none());
    }

    #[tokio::test]
    async fn invalidate_changed_handles_a_multi_entry_reload_in_one_predicate() {
        // Discriminating test (advisor review, T-40): every other test in
        // this module diffs to exactly 0 or 1 changed entries, so a wrong
        // quantifier in `Cache::invalidate_matching`'s `matchers.iter().any`
        // loop (e.g. `.all()`, or an early return after the first match)
        // would pass every one of them. Three cache entries, two changed
        // override entries (one exact, one wildcard), one entry that must
        // survive - this can't pass if the batch collapses to
        // first-entry-only, last-entry-only, or all-entries.
        let cache = Cache::new(&cache_config());
        let Ok(exact_key) = CacheKey::new("a.com", RecordType::A) else {
            panic!("valid domain");
        };
        let Ok(wildcard_sub_key) = CacheKey::new("sub.b.com", RecordType::A) else {
            panic!("valid domain");
        };
        let Ok(keep_key) = CacheKey::new("keep.com", RecordType::A) else {
            panic!("valid domain");
        };
        for key in [&exact_key, &wildcard_sub_key, &keep_key] {
            cache
                .insert(
                    key.clone(),
                    CacheEntry::new(
                        Verdict::Allow(vec![Ipv4Addr::new(1, 2, 3, 4).into()]),
                        Duration::from_secs(300),
                    ),
                )
                .await;
        }

        let before = OverrideLists::empty();
        let after = overrides_with(vec![
            OverrideEntry {
                domain: "a.com".to_string(),
                is_wildcard: false,
                list: ListKind::Blocklist,
            },
            OverrideEntry {
                domain: "b.com".to_string(),
                is_wildcard: true,
                list: ListKind::Blocklist,
            },
        ]);

        invalidate_changed(&cache, &before, &after);

        assert!(cache.get(&exact_key).await.is_none(), "a.com must be gone");
        assert!(
            cache.get(&wildcard_sub_key).await.is_none(),
            "sub.b.com must be gone (matches the *.b.com wildcard entry)"
        );
        assert!(
            cache.get(&keep_key).await.is_some(),
            "keep.com must survive - it matches neither changed entry"
        );
    }

    #[tokio::test]
    async fn invalidate_changed_is_a_noop_when_lists_are_unchanged() {
        let cache = Cache::new(&cache_config());
        let Ok(key) = CacheKey::new("example.com", RecordType::A) else {
            panic!("valid domain");
        };
        cache
            .insert(
                key.clone(),
                CacheEntry::new(
                    Verdict::Allow(vec![Ipv4Addr::new(1, 2, 3, 4).into()]),
                    Duration::from_secs(300),
                ),
            )
            .await;

        let lists = overrides_with(vec![OverrideEntry {
            domain: "other.com".to_string(),
            is_wildcard: false,
            list: ListKind::Blocklist,
        }]);

        invalidate_changed(&cache, &lists, &lists);

        assert!(
            cache.get(&key).await.is_some(),
            "a reload diffing to no changes must not wipe unrelated cache entries"
        );
    }

    #[tokio::test]
    async fn voters_disabled_yields_pass_through_via_baseline_without_consulting_quorum() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let baseline_ip = Ipv4Addr::new(93, 184, 216, 34);
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(allow_message_with_ip(baseline_ip)),
            calls: AtomicU32::new(0),
        };

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &no_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(response.answers, allow_message_with_ip(baseline_ip).answers);
    }

    #[tokio::test]
    async fn voters_disabled_is_never_cached() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 2, 3, 4))),
            calls: AtomicU32::new(0),
        };

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &no_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        assert!(matches!(outcome, PipelineOutcome::Response(_)));

        let Ok(key) = CacheKey::new("example.com", RecordType::A) else {
            panic!("valid domain");
        };
        assert!(
            cache.get(&key).await.is_none(),
            "a pass-through answer must never be cached - it would be indistinguishable \
             from a genuinely-filtered Allow once the user re-enables a provider"
        );
    }

    #[tokio::test]
    async fn voters_disabled_baseline_error_yields_servfail() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Error,
            calls: AtomicU32::new(0),
        };

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &no_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    }

    #[tokio::test(start_paused = true)]
    async fn voters_disabled_baseline_timeout_yields_servfail_not_a_hang() {
        // Advisor-review regression: resolve_via_baseline used to call the
        // baseline directly with no timeout - harmless for the handful of
        // allowlisted domains that path used to serve alone, but T-41 makes
        // it the entire resolution path for *every* A/AAAA query while
        // voters are disabled. An unbounded hang here would stall all
        // traffic, worse than no filtering at all. Paused time makes a
        // real hang observable without an actual wait (same technique as
        // quorum.rs's T-30 cancellation tests): if resolve_via_baseline
        // waited out PendingClient instead of being bounded by
        // timeout_config.duration, elapsed would jump to that duration
        // instead of staying near zero.
        let client = PendingClient;
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let config = TimeoutConfig {
            mode: TimeoutMode::FailOpen,
            duration: Duration::from_millis(5),
        };
        let started = tokio::time::Instant::now();

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &no_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &config,
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;

        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
        // Tied to `config.duration` itself (T-30's own precedent), not a
        // generous constant - a hardcoded fallback timeout inside
        // resolve_via_baseline that ignored `timeout_config` entirely would
        // still pass a "< 1s" assertion against this 5ms config.
        assert!(
            started.elapsed() < config.duration * 2,
            "resolve_via_baseline must be bounded by timeout_config.duration, not hang forever"
        );
    }

    #[tokio::test]
    async fn proxy_to_single_upstream_forwards_the_baseline_answer() {
        // T-143: proxy_to_single_upstream is a thin pub wrapper around
        // resolve_via_baseline (already fully covered above, including the
        // timeout-bound regression test) - this only proves the delegation
        // itself, not resolve_via_baseline's own behavior a second time.
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(9, 9, 9, 9))),
            calls: AtomicU32::new(0),
        };
        let query = query_for("example.com.", RecordType::TXT);

        let response =
            super::proxy_to_single_upstream(&client, &query, &timeout_config(), BASELINE_URL).await;

        assert_eq!(response.metadata.response_code, ResponseCode::NoError);
        assert_eq!(client.calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn voters_disabled_skips_a_stale_ready_block_cache_entry() {
        // Advisor-review regression: every-provider-disabled is checked *before*
        // the cache lookup, not just before the cache write - a BLOCK
        // verdict cached while voters were still enabled must not be
        // served here either, or disabling every provider would silently
        // keep blocking via a stale cache hit instead of actually passing
        // through (exactly the surprise SPEC.md §3 forbids). A test that
        // only proves the pass-through path is never *cached* (the
        // existing voters_disabled_is_never_cached) doesn't prove the
        // read side is skipped too - this one starts from a cache that's
        // already populated.
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let Ok(key) = CacheKey::new("example.com", RecordType::A) else {
            panic!("valid domain");
        };
        cache
            .insert(
                key,
                CacheEntry::new(Verdict::Block, Duration::from_secs(300)),
            )
            .await;
        let baseline_ip = Ipv4Addr::new(93, 184, 216, 34);
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(allow_message_with_ip(baseline_ip)),
            calls: AtomicU32::new(0),
        };

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &no_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected the real baseline A answer, not a NULL-blocked one");
        };
        assert!(
            matches!(answer.data, RData::A(a) if a.0 == baseline_ip),
            "a stale cached BLOCK verdict must not be served while voters are disabled"
        );
    }

    #[tokio::test]
    async fn voters_disabled_still_honors_blocklist() {
        // Disabling third-party voters does not disable the user's own
        // override rules - blocklist must still short-circuit above the
        // every-provider-disabled branch, and baseline must never be consulted for
        // a blocked domain regardless of voter state.
        let overrides = overrides_with(vec![OverrideEntry {
            domain: "example.com".to_string(),
            is_wildcard: false,
            list: ListKind::Blocklist,
        }]);
        let cache = Cache::new(&cache_config());
        let client = MockClient::all_panic();

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &no_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected a NULL-blocked A answer");
        };
        assert!(matches!(answer.data, RData::A(a) if a.0 == Ipv4Addr::UNSPECIFIED));
    }

    // T-193: `UpstreamContext.filtering_paused` (the tray "Призупинити
    // фільтрацію" flag) shares the `!any_enabled` branch — every A/AAAA query
    // goes through the unfiltered baseline, providers stay *enabled* (so
    // `default_voters()` here) but are never consulted, and nothing is cached.
    // The user's own lists and the offline fast path still win above it.

    #[tokio::test]
    async fn filtering_paused_serves_the_baseline_and_never_consults_quorum() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let baseline_ip = Ipv4Addr::new(93, 184, 216, 34);
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(allow_message_with_ip(baseline_ip)),
            calls: AtomicU32::new(0),
        };

        let (outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: true,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(response.answers, allow_message_with_ip(baseline_ip).answers);
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision_source, DecisionSource::Quorum);
        assert!(
            meta.voters.is_empty(),
            "a paused pass-through consulted no voter"
        );
        // Not cached — resume must be instant and see no stale pass-through.
        let Ok(key) = CacheKey::new("example.com", RecordType::A) else {
            panic!("valid domain");
        };
        assert!(cache.get(&key).await.is_none());
    }

    #[tokio::test]
    async fn filtering_paused_still_honors_the_blocklist() {
        // Pausing quorum does not disable the user's own block rules.
        let overrides = overrides_with(vec![OverrideEntry {
            domain: "example.com".to_string(),
            is_wildcard: false,
            list: ListKind::Blocklist,
        }]);
        let cache = Cache::new(&cache_config());
        let client = MockClient::all_panic();

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: true,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected a NULL-blocked A answer");
        };
        assert!(matches!(answer.data, RData::A(a) if a.0 == Ipv4Addr::UNSPECIFIED));
    }

    #[tokio::test]
    async fn filtering_paused_does_not_serve_a_stale_block_cache_entry() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let Ok(key) = CacheKey::new("example.com", RecordType::A) else {
            panic!("valid domain");
        };
        cache
            .insert(
                key,
                CacheEntry::new(Verdict::Block, Duration::from_secs(300)),
            )
            .await;
        let baseline_ip = Ipv4Addr::new(93, 184, 216, 34);
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(allow_message_with_ip(baseline_ip)),
            calls: AtomicU32::new(0),
        };

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: true,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected the real baseline A answer, not a NULL-blocked one");
        };
        assert!(
            matches!(answer.data, RData::A(a) if a.0 == baseline_ip),
            "a stale cached BLOCK verdict must not be served while filtering is paused"
        );
    }

    #[tokio::test]
    async fn filtering_paused_baseline_error_yields_servfail_not_a_fake_block() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Error,
            calls: AtomicU32::new(0),
        };

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: true,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    }

    #[tokio::test]
    async fn offline_outranks_filtering_paused() {
        // Both fast paths are live; offline is checked first (the baseline is
        // unreachable too), so a paused + offline query is an instant SERVFAIL
        // with nothing consulted.
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let client = MockClient::all_panic();

        let (outcome, _meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Offline,
                filtering_paused: true,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    }

    // T-147: QueryLogMeta - one test per branch that produces Some(meta),
    // plus the two branches that deliberately produce None.

    #[tokio::test]
    async fn allowlist_match_logs_allowed_via_allowlist_with_no_voters() {
        let overrides = overrides_with(vec![OverrideEntry {
            domain: "example.com".to_string(),
            is_wildcard: false,
            list: ListKind::Allowlist,
        }]);
        let cache = Cache::new(&cache_config());
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 2, 3, 4))),
            calls: AtomicU32::new(0),
        };

        let (_outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.domain, "example.com");
        assert_eq!(meta.decision, Decision::Allowed);
        assert_eq!(meta.decision_source, DecisionSource::Allowlist);
        assert!(meta.voters.is_empty());
    }

    #[tokio::test]
    async fn baseline_error_on_allowlist_path_logs_failed_decision() {
        let overrides = overrides_with(vec![OverrideEntry {
            domain: "example.com".to_string(),
            is_wildcard: false,
            list: ListKind::Allowlist,
        }]);
        let cache = Cache::new(&cache_config());
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Error,
            calls: AtomicU32::new(0),
        };

        let (_outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(
            meta.decision,
            Decision::Failed,
            "a SERVFAIL result must not be logged as Allowed"
        );
        assert_eq!(meta.decision_source, DecisionSource::Allowlist);
    }

    #[tokio::test]
    async fn blocklist_match_logs_blocked_via_blocklist_with_no_voters() {
        let overrides = overrides_with(vec![OverrideEntry {
            domain: "example.com".to_string(),
            is_wildcard: false,
            list: ListKind::Blocklist,
        }]);
        let cache = Cache::new(&cache_config());
        let client = MockClient::all_panic();

        let (_outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision, Decision::Blocked);
        assert_eq!(meta.decision_source, DecisionSource::Blocklist);
        assert!(meta.voters.is_empty());
    }

    #[tokio::test]
    async fn cache_hit_logs_the_cached_verdicts_decision_via_cache() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let Ok(block_key) = CacheKey::new("blocked.example", RecordType::A) else {
            panic!("valid domain");
        };
        cache
            .insert(
                block_key,
                CacheEntry::new(Verdict::Block, Duration::from_secs(60)),
            )
            .await;
        let Ok(allow_key) = CacheKey::new("allowed.example", RecordType::A) else {
            panic!("valid domain");
        };
        cache
            .insert(
                allow_key,
                CacheEntry::new(
                    Verdict::Allow(vec![Ipv4Addr::new(1, 2, 3, 4).into()]),
                    Duration::from_secs(60),
                ),
            )
            .await;
        let client = MockClient::all_panic();

        let (_outcome, meta) = handle_query(
            &query_for("blocked.example.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision, Decision::Blocked);
        assert_eq!(meta.decision_source, DecisionSource::Cache);

        let (_outcome, meta) = handle_query(
            &query_for("allowed.example.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision, Decision::Allowed);
        assert_eq!(meta.decision_source, DecisionSource::Cache);
    }

    #[tokio::test]
    async fn quorum_block_logs_blocked_via_quorum_with_the_blocking_voter() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let client = MockClient {
            quad9: MockResponse::Instant(nxdomain_message_with_soa(120)),
            adguard: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 2, 3, 4))),
            baseline: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 2, 3, 4))),
            calls: AtomicU32::new(0),
        };

        let (_outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision, Decision::Blocked);
        assert_eq!(meta.decision_source, DecisionSource::Quorum);
        assert_eq!(
            meta.voters.len(),
            2,
            "both Phase-1 providers must have a record, blocking or not"
        );
    }

    #[tokio::test]
    async fn quorum_allow_logs_allowed_via_quorum_with_both_voters() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let ip = Ipv4Addr::new(93, 184, 216, 34);
        let client = MockClient {
            quad9: MockResponse::Instant(allow_message_with_ip(ip)),
            adguard: MockResponse::Instant(allow_message_with_ip(ip)),
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };

        let (_outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision, Decision::Allowed);
        assert_eq!(meta.decision_source, DecisionSource::Quorum);
        assert_eq!(meta.voters.len(), 2);
    }

    #[tokio::test]
    async fn voters_disabled_logs_via_quorum_with_no_voters_consulted() {
        // SPEC-silent choice, documented in handle_query itself: no Ф1
        // decision_source value names "voters globally disabled", so this
        // uses Quorum with an empty voters list - distinguishable from a
        // real quorum resolution by the empty list, not by decision_source.
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 2, 3, 4))),
            calls: AtomicU32::new(0),
        };

        let (_outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &no_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision, Decision::Allowed);
        assert_eq!(meta.decision_source, DecisionSource::Quorum);
        assert!(meta.voters.is_empty());
    }

    // T-148: disabling a single provider must still run real quorum over
    // whichever provider(s) remain enabled - it's not the every-provider-
    // disabled pass-through, and the disabled provider must never actually
    // be queried (MockClient::Panic on its URL would fail the test if it
    // were).
    #[tokio::test]
    async fn single_provider_disabled_still_runs_quorum_not_passthrough() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 2, 3, 4))),
            baseline: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 2, 3, 4))),
            calls: AtomicU32::new(0),
        };

        let (_outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &voters_flagged(&[("quad9", false), ("adguard", true)]),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision, Decision::Allowed);
        assert_eq!(meta.decision_source, DecisionSource::Quorum);
        // Real quorum ran (not the every-provider-disabled pass-through,
        // which always logs an empty voters list) - and the disabled
        // provider's own entry actually carries VoterVerdict::Disabled, not
        // just "the list happens to have 2 entries" (a count-only assertion
        // would pass even if handle_query silently dropped the verdict on
        // its way from QuorumOutcome into QueryLogMeta).
        assert_eq!(meta.voters.len(), 2);
        let Some(quad9) = meta.voters.iter().find(|v| v.provider_id == "quad9") else {
            panic!("expected a Quad9 voter record");
        };
        assert_eq!(quad9.verdict, VoterVerdict::Disabled);
    }

    #[tokio::test]
    async fn non_a_aaaa_query_produces_no_log_metadata() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let client = baseline_only_client(allow_message_with_ip(Ipv4Addr::new(9, 9, 9, 9)));

        let (_outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::MX),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        assert!(meta.is_none());
    }

    #[tokio::test]
    async fn a_query_with_no_question_produces_no_log_metadata() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let client = MockClient::all_panic();

        let (_outcome, meta) = handle_query(
            &Message::query(),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        assert!(meta.is_none());
    }

    // T-76: GeoIP wiring at both of SPEC.md §3.5's named hook points (a
    // fresh quorum Allow and a cache-hit Allow replay). `nop_on_an_empty_
    // blocked_list` asserts the real answer, not just the response code -
    // `build_block_response` is also NoError for A/AAAA, the same trap
    // `label_with_a_literal_dot_does_not_panic_or_false_match` above already
    // documents.

    #[tokio::test]
    async fn geoip_nop_on_an_empty_blocked_list_serves_the_real_ip() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let ip = se_ip();
        let client = MockClient {
            quad9: MockResponse::Instant(allow_message_with_ip(ip)),
            adguard: MockResponse::Instant(allow_message_with_ip(ip)),
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };
        let reader = geoip_fixture();

        let (outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: Some(&reader),
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected the real A answer, not a NULL-blocked one");
        };
        assert!(matches!(answer.data, RData::A(a) if a.0 == ip));
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision, Decision::Allowed);
        assert_eq!(meta.decision_source, DecisionSource::Quorum);
        assert_eq!(
            meta.resolved_ip_country,
            Some("SE".to_string()),
            "resolved_ip_country (T-161) must be populated regardless of blocked_countries being empty"
        );
    }

    #[tokio::test]
    async fn geoip_blocks_a_fresh_quorum_allow_when_a_non_first_ip_matches() {
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        // The matching IP is deliberately second - a "check only ips[0]"
        // bug would pass a first-IP-matching version of this test but fail
        // this one, same discipline as `geoip.rs`'s own `blocks_any_is_true_
        // when_a_non_first_ip_matches_a_blocked_country`.
        let message = allow_message_with_ips(&[unmatched_ip(), se_ip()]);
        let client = MockClient {
            quad9: MockResponse::Instant(message.clone()),
            adguard: MockResponse::Instant(message.clone()),
            baseline: MockResponse::Instant(message),
            calls: AtomicU32::new(0),
        };
        let reader = geoip_fixture();

        let (outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: Some(&reader),
                blocked_countries: &["SE".to_string()],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected a NULL-blocked A answer");
        };
        assert!(matches!(answer.data, RData::A(a) if a.0 == Ipv4Addr::UNSPECIFIED));
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision, Decision::Blocked);
        assert_eq!(meta.decision_source, DecisionSource::Geoip);
        assert_eq!(meta.geoip_country, Some("SE".to_string()));
        assert!(
            meta.voters.is_empty(),
            "GeoIP isn't a quorum vote - voters must stay empty on a GeoIP-blocked entry"
        );
        // T-161: resolved_ip_country is the FIRST ip's country
        // (unmatched_ip, not in the database), deliberately different from
        // geoip_country above (SE, the SECOND ip - the one that actually
        // matched) - proves the two fields are independently computed, not
        // aliases of each other.
        assert_eq!(meta.resolved_ip_country, None);
    }

    #[tokio::test]
    async fn geoip_blocked_fresh_allow_still_caches_the_underlying_allow_verdict() {
        // The one property SPEC.md §3.5 actually depends on: the quorum
        // Allow verdict is cached unchanged even when GeoIP blocks this
        // particular response - caching a Block (or skipping the insert)
        // would mean removing a country from the list doesn't take effect
        // until the cache entry's TTL expires, exactly what GeoIP not being
        // cached is supposed to avoid. This test proves both halves in one
        // place: first with the country blocked (response is BLOCK, but the
        // cache holds Allow), then with the country removed and no upstream
        // client available at all (so a second network round-trip would
        // panic) - the second call can only be a genuine cache hit serving
        // the real IP.
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let ip = se_ip();
        let client = MockClient {
            quad9: MockResponse::Instant(allow_message_with_ip(ip)),
            adguard: MockResponse::Instant(allow_message_with_ip(ip)),
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };
        let reader = geoip_fixture();
        let cache_context = CacheContext {
            cache: &cache,
            config: &cache_config(),
        };
        let timeout_cfg = timeout_config();
        let upstream_ctx = UpstreamContext {
            blocklist_bundles: None,
            cctld_block: &[],
            timeout: &timeout_cfg,
            baseline_url: BASELINE_URL,
            serve_baseline_fallback: false,
            reachability: crate::reachability::NetworkReachability::Online,
            filtering_paused: false,
            rating_filter: None,
        };

        let (outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &cache_context,
            &upstream_ctx,
            &GeoipFilter {
                reader: Some(&reader),
                blocked_countries: &["SE".to_string()],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected a NULL-blocked A answer");
        };
        assert!(matches!(answer.data, RData::A(a) if a.0 == Ipv4Addr::UNSPECIFIED));
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision_source, DecisionSource::Geoip);
        assert_eq!(meta.geoip_country, Some("SE".to_string()));
        assert_eq!(meta.resolved_ip_country, Some("SE".to_string()));

        let Ok(key) = CacheKey::new("example.com", RecordType::A) else {
            panic!("valid domain");
        };
        let Some(cached) = cache.get(&key).await else {
            panic!("the underlying Allow verdict must still be cached");
        };
        assert_eq!(
            cached.verdict,
            Verdict::Allow(vec![ip.into()]),
            "the cached verdict must be the real Allow, never a Block, regardless of GeoIP"
        );

        // Second call: country removed, and a client that panics on any
        // call - if this weren't a genuine cache hit, the test would panic
        // here instead of asserting anything below.
        let (outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &MockClient::all_panic(),
            &overrides,
            &default_voters(),
            &cache_context,
            &upstream_ctx,
            &GeoipFilter {
                reader: Some(&reader),
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected the real A answer now that the country was removed");
        };
        assert!(matches!(answer.data, RData::A(a) if a.0 == ip));
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision, Decision::Allowed);
        assert_eq!(
            meta.decision_source,
            DecisionSource::Cache,
            "a country-list edit must take effect on the very next query, no cache invalidation"
        );
        assert_eq!(meta.geoip_country, None);
        assert_eq!(
            meta.resolved_ip_country,
            Some("SE".to_string()),
            "resolved_ip_country stays populated on an ordinary cache hit, unlike geoip_country"
        );
    }

    #[tokio::test]
    async fn geoip_blocks_a_cache_hit_allow_without_ever_consulting_quorum() {
        // Independently exercises cache_hit_response_with_meta's own GeoIP
        // check (not just reached transitively via a prior quorum call, as
        // in the test above) - the cache is pre-populated directly, and the
        // client panics on any call, proving quorum is never consulted for
        // a fresh cache hit either way.
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let ip = se_ip();
        let Ok(key) = CacheKey::new("example.com", RecordType::A) else {
            panic!("valid domain");
        };
        cache
            .insert(
                key.clone(),
                CacheEntry::new(Verdict::Allow(vec![ip.into()]), Duration::from_secs(300)),
            )
            .await;
        let client = MockClient::all_panic();
        let reader = geoip_fixture();

        let (outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: Some(&reader),
                blocked_countries: &["SE".to_string()],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected a NULL-blocked A answer");
        };
        assert!(matches!(answer.data, RData::A(a) if a.0 == Ipv4Addr::UNSPECIFIED));
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision, Decision::Blocked);
        assert_eq!(meta.decision_source, DecisionSource::Geoip);
        assert_eq!(meta.geoip_country, Some("SE".to_string()));
        assert_eq!(meta.resolved_ip_country, Some("SE".to_string()));

        // Unaffected by the GeoIP block - still the original Allow.
        let Some(cached) = cache.get(&key).await else {
            panic!("cache entry must survive a GeoIP-blocked read");
        };
        assert_eq!(cached.verdict, Verdict::Allow(vec![ip.into()]));
    }

    #[tokio::test]
    async fn voters_disabled_pass_through_is_exempt_from_geoip() {
        // SPEC-silent choice, stated in the module doc comment: the
        // every-provider-disabled pass-through shares resolve_via_baseline
        // with the allowlist branch and is documented as "no filtering at
        // all" - GeoIP (a filtering mechanism) is included in that scope by
        // the same reasoning. A blocked-country match here must not turn
        // into a BLOCK response.
        let overrides = OverrideLists::empty();
        let cache = Cache::new(&cache_config());
        let ip = se_ip();
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };
        let reader = geoip_fixture();

        let (outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &no_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: Some(&reader),
                blocked_countries: &["SE".to_string()],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected the real baseline A answer, not a NULL-blocked one");
        };
        assert!(matches!(answer.data, RData::A(a) if a.0 == ip));
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        assert_eq!(meta.decision_source, DecisionSource::Quorum);
        // T-161: the informational resolved_ip_country still populates here
        // even though GeoIP *blocking* is exempt on this branch - annotation
        // is not filtering, so the exemption above doesn't cover this field.
        assert_eq!(meta.resolved_ip_country, Some("SE".to_string()));
    }

    #[tokio::test]
    async fn allowlist_match_is_exempt_from_geoip() {
        // SPEC.md §3.5's own pipeline snippet, step 1: "ALLOW, ні quorum,
        // ні GeoIP не опитуються" - an allowlisted domain's real answer must
        // never be overridden by a blocked-country match.
        let overrides = overrides_with(vec![OverrideEntry {
            domain: "example.com".to_string(),
            is_wildcard: false,
            list: ListKind::Allowlist,
        }]);
        let cache = Cache::new(&cache_config());
        let ip = se_ip();
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        };
        let reader = geoip_fixture();

        let (outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &overrides,
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: Some(&reader),
                blocked_countries: &["SE".to_string()],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected the real baseline A answer, not a NULL-blocked one");
        };
        assert!(matches!(answer.data, RData::A(a) if a.0 == ip));
        let Some(meta) = meta else {
            panic!("expected Some(meta)");
        };
        // T-161: same "annotation, not filtering" property as the
        // every-provider-disabled test above.
        assert_eq!(meta.resolved_ip_country, Some("SE".to_string()));
    }

    // ---- T-155: every enabled voter unreachable ----

    /// Runs `handle_query` with both filtering voters returning an error and
    /// the given baseline response / mode / toggle. Returns the logged
    /// `(decision, decision_source)`.
    async fn run_filters_unreachable(
        mode: TimeoutMode,
        toggle: bool,
        baseline: MockResponse,
    ) -> (Decision, DecisionSource) {
        let client = MockClient {
            quad9: MockResponse::Error,
            adguard: MockResponse::Error,
            baseline,
            calls: AtomicU32::new(0),
        };
        let cache = Cache::new(&cache_config());
        let (_outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &OverrideLists::empty(),
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &TimeoutConfig {
                    mode,
                    duration: timeout_config().duration,
                },
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: toggle,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let Some(meta) = meta else {
            panic!("the filters-unreachable path always logs a row");
        };
        (meta.decision, meta.decision_source)
    }

    #[tokio::test]
    async fn toggle_on_serves_a_baseline_allow_under_every_timeout_mode() {
        for mode in [
            TimeoutMode::FailOpen,
            TimeoutMode::FailClosed,
            TimeoutMode::Degraded,
        ] {
            let got = run_filters_unreachable(
                mode,
                true,
                MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 1, 1, 1))),
            )
            .await;
            assert_eq!(
                got,
                (Decision::Allowed, DecisionSource::BaselineFallback),
                "toggle on is mode-invariant, got {got:?} for {mode:?}"
            );
        }
    }

    #[tokio::test]
    async fn toggle_off_follows_the_timeout_mode_but_relabels_the_row() {
        let allow = || MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(
            run_filters_unreachable(TimeoutMode::FailOpen, false, allow()).await,
            (Decision::Allowed, DecisionSource::BaselineFallback),
        );
        assert_eq!(
            run_filters_unreachable(TimeoutMode::Degraded, false, allow()).await,
            (Decision::Allowed, DecisionSource::BaselineFallback),
        );
        assert_eq!(
            run_filters_unreachable(TimeoutMode::FailClosed, false, allow()).await,
            (Decision::Blocked, DecisionSource::BaselineFallback),
        );
    }

    #[tokio::test]
    async fn a_dead_baseline_too_is_an_honest_servfail_whatever_the_toggle() {
        for toggle in [true, false] {
            let got =
                run_filters_unreachable(TimeoutMode::FailOpen, toggle, MockResponse::Error).await;
            assert_eq!(
                got,
                (Decision::Failed, DecisionSource::BaselineFallback),
                "toggle={toggle}"
            );
        }
    }

    #[tokio::test]
    async fn one_voter_still_answering_stays_a_plain_quorum_row() {
        let client = MockClient {
            quad9: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 1, 1, 1))),
            adguard: MockResponse::Error,
            baseline: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 1, 1, 1))),
            calls: AtomicU32::new(0),
        };
        let cache = Cache::new(&cache_config());
        let (_outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &OverrideLists::empty(),
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: true,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let Some(meta) = meta else {
            panic!("expected a logged row");
        };
        assert_eq!(
            meta.decision_source,
            DecisionSource::Quorum,
            "one live voter means filtering actually happened; toggle must not override"
        );
    }

    #[tokio::test]
    async fn baseline_fallback_allow_is_never_cached() {
        let client = MockClient {
            quad9: MockResponse::Error,
            adguard: MockResponse::Error,
            baseline: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 1, 1, 1))),
            calls: AtomicU32::new(0),
        };
        let cache = Cache::new(&cache_config());
        let _ = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &OverrideLists::empty(),
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: true,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let key = match CacheKey::new("example.com.", RecordType::A) {
            Ok(key) => key,
            Err(err) => panic!("valid cache key: {err:?}"),
        };
        assert!(
            cache.get(&key).await.is_none(),
            "a BASELINE_FALLBACK verdict must not populate the cache"
        );
    }

    // ---- T-152: offline fast path ----

    fn upstream_ctx_offline(timeout: &TimeoutConfig) -> UpstreamContext<'_> {
        UpstreamContext {
            blocklist_bundles: None,
            cctld_block: &[],
            timeout,
            baseline_url: BASELINE_URL,
            serve_baseline_fallback: false,
            reachability: crate::reachability::NetworkReachability::Offline,
            filtering_paused: false,
            rating_filter: None,
        }
    }

    #[tokio::test]
    async fn offline_answers_servfail_without_touching_any_upstream_or_the_cache() {
        let cache = Cache::new(&cache_config());
        let client = MockClient::all_panic();
        let timeout = timeout_config();
        let (outcome, meta) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &OverrideLists::empty(),
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &upstream_ctx_offline(&timeout),
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(
            response.metadata.response_code,
            hickory_proto::op::ResponseCode::ServFail
        );
        assert_eq!(client.calls.load(Ordering::SeqCst), 0, "no upstream call");
        let Some(meta) = meta else {
            panic!("offline still logs a row");
        };
        assert_eq!(meta.decision, Decision::Failed);
        let key = match CacheKey::new("example.com.", RecordType::A) {
            Ok(key) => key,
            Err(err) => panic!("valid cache key: {err:?}"),
        };
        assert!(cache.get(&key).await.is_none(), "offline must not cache");
    }

    #[tokio::test]
    async fn offline_still_serves_local_override_lists() {
        let cache = Cache::new(&cache_config());
        let client = MockClient::all_panic();
        let timeout = timeout_config();
        // Blocklist match — a local decision, must still block while offline.
        let (block_outcome, _) = handle_query(
            &query_for("blocked.test.", RecordType::A),
            &client,
            &overrides_with(vec![OverrideEntry {
                domain: "blocked.test".to_string(),
                is_wildcard: false,
                list: ListKind::Blocklist,
            }]),
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &upstream_ctx_offline(&timeout),
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(block_response) = block_outcome else {
            panic!("expected a Response");
        };
        assert!(
            block_response
                .answers
                .iter()
                .any(|r| matches!(&r.data, RData::A(a) if a.0.is_unspecified())),
            "a blocklisted domain is still NULL-blocked while offline"
        );
        assert_eq!(client.calls.load(Ordering::SeqCst), 0);

        // Allowlist match — the allowlist branch sits *above* the offline
        // check, so it still runs and tries the baseline; with the network
        // down that is an honest SERVFAIL, never a fake Allow.
        let allow_client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Error,
            calls: AtomicU32::new(0),
        };
        let (allow_outcome, allow_meta) = handle_query(
            &query_for("allowed.test.", RecordType::A),
            &allow_client,
            &overrides_with(vec![OverrideEntry {
                domain: "allowed.test".to_string(),
                is_wildcard: false,
                list: ListKind::Allowlist,
            }]),
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &upstream_ctx_offline(&timeout),
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(allow_response) = allow_outcome else {
            panic!("expected a Response");
        };
        assert_eq!(
            allow_response.metadata.response_code,
            hickory_proto::op::ResponseCode::ServFail,
            "an allowlisted domain offline is an honest SERVFAIL, not a fake Allow"
        );
        let Some(allow_meta) = allow_meta else {
            panic!("allowlist offline still logs a row");
        };
        assert_eq!(allow_meta.decision, Decision::Failed);
        assert_eq!(allow_meta.decision_source, DecisionSource::Allowlist);
    }

    #[tokio::test]
    async fn online_is_unaffected_by_the_offline_branch() {
        let cache = Cache::new(&cache_config());
        let client = MockClient {
            quad9: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 1, 1, 1))),
            adguard: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 1, 1, 1))),
            baseline: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 1, 1, 1))),
            calls: AtomicU32::new(0),
        };
        let (outcome, _) = handle_query(
            &query_for("example.com.", RecordType::A),
            &client,
            &OverrideLists::empty(),
            &default_voters(),
            &CacheContext {
                cache: &cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_ne!(
            response.metadata.response_code,
            hickory_proto::op::ResponseCode::ServFail,
            "an online query resolves normally"
        );
    }

    // ---- T-124/T-125/T-129/T-130/T-131: rating filter «bubble» (step 5) ----

    use crate::rating_filter::{ZoneLists, ZoneSource, ZoneSourceKind};
    use std::collections::HashSet;

    fn zone_of(domains: &[&str]) -> ZoneLists {
        ZoneLists::new(vec![ZoneSource::new(
            ZoneSourceKind::CountryTopN("ua".to_string()),
            domains.iter().map(|d| (*d).to_string()),
        )])
    }

    fn personal_zone_of(domains: &[&str]) -> ZoneLists {
        ZoneLists::new(vec![ZoneSource::new(
            ZoneSourceKind::Personal,
            domains.iter().map(|d| (*d).to_string()),
        )])
    }

    fn allowing_client() -> MockClient {
        let ip = Ipv4Addr::new(1, 1, 1, 1);
        MockClient {
            quad9: MockResponse::Instant(allow_message_with_ip(ip)),
            adguard: MockResponse::Instant(allow_message_with_ip(ip)),
            baseline: MockResponse::Instant(allow_message_with_ip(ip)),
            calls: AtomicU32::new(0),
        }
    }

    fn blocking_client() -> MockClient {
        // Both filtering voters NULL-block (0.0.0.0); baseline resolves.
        let blocked = allow_message_with_ip(Ipv4Addr::UNSPECIFIED);
        MockClient {
            quad9: MockResponse::Instant(blocked.clone()),
            adguard: MockResponse::Instant(blocked),
            baseline: MockResponse::Instant(allow_message_with_ip(Ipv4Addr::new(1, 1, 1, 1))),
            calls: AtomicU32::new(0),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_with_rating_filter<C: DohClient + Sync>(
        query: &Message,
        client: &C,
        overrides: &OverrideLists,
        cache: &Cache,
        zone: &ZoneLists,
        removed: &HashSet<String>,
        enabled: bool,
    ) -> (PipelineOutcome, Option<QueryLogMeta>) {
        // T-138: every existing caller of this helper predates the personal
        // zone and only exercises `lists` — a fixed empty one keeps them all
        // unchanged. `run_with_personal_zone` below is the dedicated helper
        // for tests that need a non-empty one.
        let empty_personal = ZoneLists::default();
        let view = (enabled && !zone.is_empty()).then_some(RatingFilterView {
            lists: zone,
            personal: &empty_personal,
            removed,
        });
        handle_query(
            query,
            client,
            overrides,
            &default_voters(),
            &CacheContext {
                cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: view,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await
    }

    /// T-138 (Батч 4.5) — same shape as [`run_with_rating_filter`], but with
    /// the *downloaded* `lists` fixed empty and a caller-supplied personal
    /// zone instead, so a test can prove the personal zone is reached and
    /// treated the same way on its own, not just as a side effect of the
    /// downloaded-lists path.
    async fn run_with_personal_zone<C: DohClient + Sync>(
        query: &Message,
        client: &C,
        overrides: &OverrideLists,
        cache: &Cache,
        personal: &ZoneLists,
        removed: &HashSet<String>,
    ) -> (PipelineOutcome, Option<QueryLogMeta>) {
        let empty_lists = ZoneLists::default();
        let view = Some(RatingFilterView {
            lists: &empty_lists,
            personal,
            removed,
        });
        handle_query(
            query,
            client,
            overrides,
            &default_voters(),
            &CacheContext {
                cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused: false,
                rating_filter: view,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries: &[],
            },
        )
        .await
    }

    // T-129 — a domain outside every zone is BLOCKed by step 5 and quorum is
    // never consulted (the mock client would panic on any call) and the
    // verdict is not cached.
    #[tokio::test]
    async fn out_of_zone_domain_is_blocked_without_consulting_quorum() {
        let cache = Cache::new(&cache_config());
        let zone = zone_of(&["rozetka.com.ua"]);
        let removed = HashSet::new();
        let query = query_for("nonsense-xyz.example.", RecordType::A);

        let (outcome, meta) = run_with_rating_filter(
            &query,
            &MockClient::all_panic(),
            &overrides_with(vec![]),
            &cache,
            &zone,
            &removed,
            true,
        )
        .await;

        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        let Some(answer) = response.answers.first() else {
            panic!("expected a NULL-block A answer");
        };
        assert!(matches!(answer.data, RData::A(a) if a.0 == Ipv4Addr::UNSPECIFIED));
        let Some(meta) = meta else {
            panic!("a rating-filter block still logs a row");
        };
        assert_eq!(meta.decision_source, DecisionSource::RatingFilter);
        assert_eq!(meta.decision, Decision::Blocked);
        assert!(meta.voters.is_empty());
        assert!(meta.zone_removal.is_none());
        let Ok(key) = CacheKey::new("nonsense-xyz.example.", RecordType::A) else {
            panic!("cache key");
        };
        assert!(
            cache.get(&key).await.is_none(),
            "a rating-filter block must not be cached"
        );
    }

    // T-130 — a domain inside a zone is NOT force-ALLOWed; it flows through
    // the normal quorum step, and a quorum block still blocks it.
    #[tokio::test]
    async fn in_zone_domain_continues_through_quorum_and_is_not_force_allowed() {
        let cache = Cache::new(&cache_config());
        let zone = zone_of(&["rozetka.com.ua"]);
        let removed = HashSet::new();

        // In zone + quorum allows -> allowed with the real upstream IP.
        let (allow_outcome, _) = run_with_rating_filter(
            &query_for("www.rozetka.com.ua.", RecordType::A),
            &allowing_client(),
            &overrides_with(vec![]),
            &cache,
            &zone,
            &removed,
            true,
        )
        .await;
        let PipelineOutcome::Response(resp) = allow_outcome else {
            panic!("expected a Response");
        };
        assert!(
            matches!(resp.answers.first().map(|r| &r.data), Some(RData::A(a)) if a.0 == Ipv4Addr::new(1, 1, 1, 1)),
            "an in-zone domain resolves through quorum, not a synthesized ALLOW"
        );

        // In zone + quorum blocks -> blocked by QUORUM (not RatingFilter).
        let (block_outcome, meta) = run_with_rating_filter(
            &query_for("shady.rozetka.com.ua.", RecordType::A),
            &blocking_client(),
            &overrides_with(vec![]),
            &Cache::new(&cache_config()),
            &zone,
            &removed,
            true,
        )
        .await;
        assert!(matches!(block_outcome, PipelineOutcome::Response(_)));
        let Some(meta) = meta else {
            panic!("logs a row")
        };
        assert_eq!(
            meta.decision_source,
            DecisionSource::Quorum,
            "an in-zone block comes from quorum, the filter just let it through"
        );
        assert_eq!(
            meta.zone_removal, None,
            "a subdomain block does not evict the whole registrable"
        );
    }

    // T-131 — a user allowlist entry wins over the rating filter even when
    // the domain is outside every zone (step 1 is above step 5).
    #[tokio::test]
    async fn user_allowlist_overrides_the_rating_filter() {
        let cache = Cache::new(&cache_config());
        let zone = zone_of(&["rozetka.com.ua"]);
        let removed = HashSet::new();
        let overrides = overrides_with(vec![OverrideEntry {
            domain: "off-list.example".to_string(),
            is_wildcard: false,
            list: ListKind::Allowlist,
        }]);
        let baseline_ip = Ipv4Addr::new(93, 184, 216, 34);
        let client = MockClient {
            quad9: MockResponse::Panic,
            adguard: MockResponse::Panic,
            baseline: MockResponse::Instant(allow_message_with_ip(baseline_ip)),
            calls: AtomicU32::new(0),
        };

        let (outcome, meta) = run_with_rating_filter(
            &query_for("off-list.example.", RecordType::A),
            &client,
            &overrides,
            &cache,
            &zone,
            &removed,
            true,
        )
        .await;

        let PipelineOutcome::Response(resp) = outcome else {
            panic!("expected a Response");
        };
        assert!(
            matches!(resp.answers.first().map(|r| &r.data), Some(RData::A(a)) if a.0 == baseline_ip),
            "an allowlisted out-of-zone domain still resolves"
        );
        assert_eq!(
            meta.map(|m| m.decision_source),
            Some(DecisionSource::Allowlist)
        );
    }

    // T-108 lazy hygiene — quorum blocking an *exact* in-zone registrable
    // surfaces `zone_removal` for `dispatch` to evict; a subdomain block
    // does not.
    #[tokio::test]
    async fn lazy_hygiene_surfaces_zone_removal_only_for_an_exact_registrable_block() {
        let zone = zone_of(&["rozetka.com.ua"]);
        let removed = HashSet::new();

        let (_, exact_meta) = run_with_rating_filter(
            &query_for("rozetka.com.ua.", RecordType::A),
            &blocking_client(),
            &overrides_with(vec![]),
            &Cache::new(&cache_config()),
            &zone,
            &removed,
            true,
        )
        .await;
        assert_eq!(
            exact_meta.and_then(|m| m.zone_removal),
            Some("rozetka.com.ua".to_string()),
            "quorum blocked the registrable itself -> evict it"
        );

        let (_, sub_meta) = run_with_rating_filter(
            &query_for("promo.rozetka.com.ua.", RecordType::A),
            &blocking_client(),
            &overrides_with(vec![]),
            &Cache::new(&cache_config()),
            &zone,
            &removed,
            true,
        )
        .await;
        assert_eq!(
            sub_meta.and_then(|m| m.zone_removal),
            None,
            "a subdomain block leaves the registrable in the bubble"
        );
    }

    // T-122/T-123 (Батч 4.2) — the blanket-suffix eviction guard. A quorum
    // block of the *exact* bare suffix a `GovernmentTopN` source holds must
    // never surface `zone_removal`, or T-108 lazy hygiene would (on the next
    // lookup) evict the whole namespace it covers, not one site.
    #[tokio::test]
    async fn a_blocked_blanket_suffix_never_surfaces_zone_removal() {
        let zone = ZoneLists::new(vec![ZoneSource::new(
            ZoneSourceKind::GovernmentTopN("ua".to_string()),
            ["gov.ua".to_string()],
        )]);
        let removed = HashSet::new();

        let (_, meta) = run_with_rating_filter(
            &query_for("gov.ua.", RecordType::A),
            &blocking_client(),
            &overrides_with(vec![]),
            &Cache::new(&cache_config()),
            &zone,
            &removed,
            true,
        )
        .await;
        assert_eq!(
            meta.and_then(|m| m.zone_removal),
            None,
            "a false-positive block of the blanket suffix itself must not \
             be recorded for eviction — it would evict every subdomain"
        );
    }

    // A domain already in the removal overlay is treated as out-of-zone by
    // step 5 (the union of the two independent snapshots) — the state the
    // lazy-hygiene loop reaches after an exact block.
    #[tokio::test]
    async fn a_removed_registrable_is_blocked_by_step_5_on_the_next_lookup() {
        let zone = zone_of(&["rozetka.com.ua"]);
        let mut removed = HashSet::new();
        removed.insert("rozetka.com.ua".to_string());

        let (outcome, meta) = run_with_rating_filter(
            &query_for("rozetka.com.ua.", RecordType::A),
            &MockClient::all_panic(),
            &overrides_with(vec![]),
            &Cache::new(&cache_config()),
            &zone,
            &removed,
            true,
        )
        .await;
        assert!(matches!(outcome, PipelineOutcome::Response(_)));
        assert_eq!(
            meta.map(|m| m.decision_source),
            Some(DecisionSource::RatingFilter),
            "a removed registrable is now out-of-zone"
        );
    }

    // T-138 (Батч 4.5) — the personal zone is a second, independent
    // `zone_match` check: a domain that misses the downloaded `lists`
    // entirely is still in-zone when the personal zone holds it.
    #[tokio::test]
    async fn personal_zone_domain_is_reached_when_topn_zone_misses() {
        let personal = personal_zone_of(&["my-favorite-site.example"]);
        let removed = HashSet::new();

        let (outcome, meta) = run_with_personal_zone(
            &query_for("my-favorite-site.example.", RecordType::A),
            &allowing_client(),
            &overrides_with(vec![]),
            &Cache::new(&cache_config()),
            &personal,
            &removed,
        )
        .await;
        assert!(matches!(outcome, PipelineOutcome::Response(_)));
        assert_ne!(
            meta.map(|m| m.decision_source),
            Some(DecisionSource::RatingFilter),
            "a personal-zone hit must proceed through quorum, not be \
             blocked as out-of-zone"
        );
    }

    // T-138 — a personal-zone entry is one specific learned hostname, not a
    // blanket suffix (`ZoneSourceKind::Personal::hygiene_eligible() ==
    // true`), so a fresh quorum block of it *does* surface `zone_removal` —
    // the opposite of the Батч 4.2 blanket-suffix guard above.
    #[tokio::test]
    async fn lazy_hygiene_evicts_a_personal_zone_domain_on_a_fresh_quorum_block() {
        let personal = personal_zone_of(&["turned-malicious.example"]);
        let removed = HashSet::new();

        let (_, meta) = run_with_personal_zone(
            &query_for("turned-malicious.example.", RecordType::A),
            &blocking_client(),
            &overrides_with(vec![]),
            &Cache::new(&cache_config()),
            &personal,
            &removed,
        )
        .await;
        assert_eq!(
            meta.and_then(|m| m.zone_removal),
            Some("turned-malicious.example".to_string()),
            "an exact block of a personal-zone entry must be evictable"
        );
    }

    // Fork B — an enabled filter with an empty bubble is inert (the caller
    // passes `None`), not a block-everything mode.
    #[tokio::test]
    async fn an_enabled_filter_with_no_lists_loaded_does_not_block() {
        let empty_zone = ZoneLists::default();
        let removed = HashSet::new();

        let (outcome, meta) = run_with_rating_filter(
            &query_for("anything.example.", RecordType::A),
            &allowing_client(),
            &overrides_with(vec![]),
            &Cache::new(&cache_config()),
            &empty_zone,
            &removed,
            true,
        )
        .await;
        assert!(matches!(outcome, PipelineOutcome::Response(_)));
        assert_eq!(
            meta.map(|m| m.decision_source),
            Some(DecisionSource::Quorum),
            "with no bubble the filter is skipped, quorum decides"
        );
    }

    // ---- T-299: a blocked name doesn't leak through HTTPS/SVCB/MX/TXT/SRV ----

    use hickory_proto::rr::rdata::svcb::{
        Alpn, EchConfigList, IpHint, SvcParamKey, SvcParamValue, SVCB,
    };
    use hickory_proto::rr::rdata::{AAAA, HTTPS};

    fn https_answer(target: Name) -> Message {
        let mut message = Message::query();
        message.metadata.response_code = ResponseCode::NoError;
        message.metadata.authentic_data = true;
        let svcb = SVCB::new(
            1,
            target,
            vec![
                (
                    SvcParamKey::Alpn,
                    SvcParamValue::Alpn(Alpn(vec!["h2".to_string()])),
                ),
                (
                    SvcParamKey::Ipv4Hint,
                    SvcParamValue::Ipv4Hint(IpHint(vec![A(Ipv4Addr::new(203, 0, 113, 7))])),
                ),
                (
                    SvcParamKey::EchConfigList,
                    SvcParamValue::EchConfigList(EchConfigList(vec![1, 2, 3])),
                ),
                (
                    SvcParamKey::Ipv6Hint,
                    SvcParamValue::Ipv6Hint(IpHint(vec![AAAA(std::net::Ipv6Addr::LOCALHOST)])),
                ),
            ],
        );
        let Ok(owner) = Name::from_str("example.com.") else {
            panic!("valid fixture domain");
        };
        message
            .answers
            .push(Record::from_rdata(owner, 300, RData::HTTPS(HTTPS(svcb))));
        message
    }

    fn hint_keys(response: &Message) -> Vec<SvcParamKey> {
        response
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::HTTPS(https) => Some(https.0.svc_params.iter().map(|(key, _)| *key)),
                _ => None,
            })
            .flatten()
            .collect()
    }

    async fn insert_verdict(cache: &Cache, qtype: RecordType, verdict: Verdict) {
        let Ok(key) = CacheKey::new("example.com", qtype) else {
            panic!("valid domain");
        };
        cache
            .insert(key, CacheEntry::new(verdict, Duration::from_secs(600)))
            .await;
    }

    async fn run_non_quorum<C: DohClient + Sync>(
        query: &Message,
        client: &C,
        cache: &Cache,
        blocked_countries: &[String],
        filtering_paused: bool,
    ) -> (PipelineOutcome, Option<QueryLogMeta>) {
        handle_query(
            query,
            client,
            &OverrideLists::empty(),
            &default_voters(),
            &CacheContext {
                cache,
                config: &cache_config(),
            },
            &UpstreamContext {
                blocklist_bundles: None,
                cctld_block: &[],
                timeout: &timeout_config(),
                baseline_url: BASELINE_URL,
                serve_baseline_fallback: false,
                reachability: crate::reachability::NetworkReachability::Online,
                filtering_paused,
                rating_filter: None,
            },
            &GeoipFilter {
                reader: None,
                blocked_countries,
            },
        )
        .await
    }

    #[test]
    fn the_served_name_drops_only_leading_underscore_labels() {
        for (domain, served) in [
            ("_xmpp-client._tcp.example.com", "example.com"),
            ("_dmarc.example.com", "example.com"),
            ("_8443._https.example.com", "example.com"),
            ("mail._x.example.com", "mail._x.example.com"),
            ("example.com", "example.com"),
            ("_a._b", "_b"),
            ("_only", "_only"),
        ] {
            assert_eq!(super::served_name(domain), served, "{domain}");
        }
    }

    #[tokio::test]
    async fn a_service_name_under_a_blocked_name_is_blocked_too() {
        // T-299 blind review: SRV/TXT/HTTPS names carry `_` labels, and no
        // A/AAAA verdict is ever kept under them.
        for (name, qtype) in [
            ("_xmpp-client._tcp.example.com.", RecordType::SRV),
            ("_dmarc.example.com.", RecordType::TXT),
            ("_8443._https.example.com.", RecordType::HTTPS),
        ] {
            let cache = Cache::new(&cache_config());
            insert_verdict(&cache, RecordType::A, Verdict::Block).await;
            let (outcome, meta) = run_non_quorum(
                &query_for(name, qtype),
                &MockClient::all_panic(),
                &cache,
                &[],
                false,
            )
            .await;
            let PipelineOutcome::Response(response) = outcome else {
                panic!("{name}: expected a Response");
            };
            assert!(response.answers.is_empty(), "{name}: NODATA");
            assert!(meta.is_some_and(|meta| meta.decision == Decision::Blocked));
        }
    }

    #[tokio::test]
    async fn an_https_record_owned_by_a_cname_target_is_not_the_names_own() {
        // T-299 blind review: TargetName "." means the record's owner (RFC
        // 9460 §2.5.1); behind a CNAME that is another name, judged by no
        // verdict here.
        let Ok(cdn) = Name::from_str("x.cdn.example.net.") else {
            panic!("valid fixture domain");
        };
        let mut upstream = https_answer(Name::root());
        let Some(https) = upstream.answers.pop() else {
            panic!("fixture has an HTTPS record");
        };
        let Ok(owner) = Name::from_str("example.com.") else {
            panic!("valid fixture domain");
        };
        upstream.answers.push(Record::from_rdata(
            owner,
            300,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(cdn.clone())),
        ));
        upstream
            .answers
            .push(Record::from_rdata(cdn, 300, https.data));

        let cache = Cache::new(&cache_config());
        let (outcome, _) = run_non_quorum(
            &query_for("example.com.", RecordType::HTTPS),
            &baseline_only_client(upstream.clone()),
            &cache,
            &[],
            false,
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert!(hint_keys(&response).is_empty(), "cold: the record goes");
        assert!(!response.metadata.authentic_data);
        assert!(response
            .answers
            .iter()
            .all(|r| r.ttl <= crate::wire::BLOCK_WIRE_TTL));

        let allow = || Verdict::Allow(vec![Ipv4Addr::new(203, 0, 113, 7).into()]);
        insert_verdict(&cache, RecordType::A, allow()).await;
        insert_verdict(&cache, RecordType::AAAA, allow()).await;
        let (outcome, _) = run_non_quorum(
            &query_for("example.com.", RecordType::HTTPS),
            &baseline_only_client(upstream),
            &cache,
            &[],
            false,
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(
            hint_keys(&response),
            vec![SvcParamKey::Alpn, SvcParamKey::EchConfigList],
            "allowed: kept as another name's record, without hints"
        );
    }

    #[tokio::test]
    async fn every_name_type_of_a_quorum_blocked_name_is_nodata_with_soa() {
        for (verdict_type, qtype) in [
            (RecordType::A, RecordType::HTTPS),
            (RecordType::AAAA, RecordType::SVCB),
            (RecordType::A, RecordType::MX),
            (RecordType::A, RecordType::TXT),
            (RecordType::AAAA, RecordType::SRV),
        ] {
            let cache = Cache::new(&cache_config());
            insert_verdict(&cache, verdict_type, Verdict::Block).await;
            let (outcome, meta) = run_non_quorum(
                &query_for("example.com.", qtype),
                &MockClient::all_panic(),
                &cache,
                &[],
                false,
            )
            .await;
            let PipelineOutcome::Response(response) = outcome else {
                panic!("{qtype}: expected a Response");
            };
            assert_eq!(response.metadata.response_code, ResponseCode::NoError);
            assert!(response.answers.is_empty(), "{qtype}: NODATA");
            let Some(soa) = response.authorities.first() else {
                panic!("{qtype}: NODATA carries an SOA");
            };
            assert!(matches!(&soa.data, RData::SOA(soa_data) if soa_data.minimum == soa.ttl));
            assert!(soa.ttl <= crate::wire::BLOCK_WIRE_TTL);
            let Some(meta) = meta else {
                panic!("{qtype}: a block is logged");
            };
            assert_eq!(meta.decision, Decision::Blocked);
            assert_eq!(meta.decision_source, DecisionSource::Cache);
            assert_eq!(meta.qtype, qtype);
        }
    }

    #[tokio::test]
    async fn https_without_a_verdict_loses_its_hints_but_keeps_ech_and_alpn() {
        let cache = Cache::new(&cache_config());
        let (outcome, meta) = run_non_quorum(
            &query_for("example.com.", RecordType::HTTPS),
            &baseline_only_client(https_answer(Name::root())),
            &cache,
            &[],
            false,
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(
            hint_keys(&response),
            vec![SvcParamKey::Alpn, SvcParamKey::EchConfigList]
        );
        assert!(
            !response.metadata.authentic_data,
            "changed data is never AD"
        );
        assert!(meta.is_none(), "a proxied answer stays unlogged");
    }

    #[tokio::test]
    async fn https_keeps_only_the_hints_a_fresh_allow_covers() {
        let all = vec![
            SvcParamKey::Alpn,
            SvcParamKey::Ipv4Hint,
            SvcParamKey::EchConfigList,
            SvcParamKey::Ipv6Hint,
        ];
        let allow = || Verdict::Allow(vec![Ipv4Addr::new(203, 0, 113, 7).into()]);
        for (v4, v6, countries, target, expected) in [
            (true, true, vec![], Name::root(), all.clone()),
            (
                true,
                false,
                vec![],
                Name::root(),
                vec![
                    SvcParamKey::Alpn,
                    SvcParamKey::Ipv4Hint,
                    SvcParamKey::EchConfigList,
                ],
            ),
            (
                true,
                true,
                vec!["ru".to_string()],
                Name::root(),
                vec![SvcParamKey::Alpn, SvcParamKey::EchConfigList],
            ),
            (
                true,
                true,
                vec![],
                Name::from_ascii("cdn.other.example.").unwrap_or_else(|_| Name::root()),
                vec![SvcParamKey::Alpn, SvcParamKey::EchConfigList],
            ),
        ] {
            let cache = Cache::new(&cache_config());
            if v4 {
                insert_verdict(&cache, RecordType::A, allow()).await;
            }
            if v6 {
                insert_verdict(&cache, RecordType::AAAA, allow()).await;
            }
            let (outcome, _) = run_non_quorum(
                &query_for("example.com.", RecordType::HTTPS),
                &baseline_only_client(https_answer(target.clone())),
                &cache,
                &countries,
                false,
            )
            .await;
            let PipelineOutcome::Response(response) = outcome else {
                panic!("expected a Response");
            };
            assert_eq!(
                hint_keys(&response),
                expected,
                "v4={v4} v6={v6} {countries:?} {target}"
            );
        }
    }

    #[tokio::test]
    async fn a_cold_names_record_for_another_target_is_held_back() {
        // T-299 closing review: with no verdict yet, a record sending the
        // client to another name would route it past the owner's block.
        let other = || Name::from_ascii("cdn.other.example.").unwrap_or_else(|_| Name::root());
        let cache = Cache::new(&cache_config());
        let (outcome, _) = run_non_quorum(
            &query_for("example.com.", RecordType::HTTPS),
            &baseline_only_client(https_answer(other())),
            &cache,
            &[],
            false,
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert!(response.answers.is_empty());

        insert_verdict(
            &cache,
            RecordType::AAAA,
            Verdict::Allow(vec![std::net::Ipv6Addr::LOCALHOST.into()]),
        )
        .await;
        let (outcome, _) = run_non_quorum(
            &query_for("example.com.", RecordType::HTTPS),
            &baseline_only_client(https_answer(other())),
            &cache,
            &[],
            false,
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert_eq!(
            hint_keys(&response),
            vec![SvcParamKey::Alpn, SvcParamKey::EchConfigList],
            "an allowed owner keeps the record, never another target's hints"
        );
    }

    #[tokio::test]
    async fn an_expired_verdict_counts_as_none() {
        // A zero TTL is never inserted at all (`is_cacheable`), so the entries
        // go in alive and expire while moka still holds them (stale grace).
        let cache = Cache::new(&cache_config());
        for (qtype, verdict) in [
            (RecordType::A, Verdict::Block),
            (
                RecordType::AAAA,
                Verdict::Allow(vec![std::net::Ipv6Addr::LOCALHOST.into()]),
            ),
        ] {
            let Ok(key) = CacheKey::new("example.com", qtype) else {
                panic!("valid domain");
            };
            cache
                .insert(
                    key.clone(),
                    CacheEntry::new(verdict, Duration::from_millis(1100)),
                )
                .await;
            assert!(cache.get(&key).await.is_some(), "{qtype} was inserted");
        }
        tokio::time::sleep(Duration::from_millis(1200)).await;
        for qtype in [RecordType::A, RecordType::AAAA] {
            let Ok(key) = CacheKey::new("example.com", qtype) else {
                panic!("valid domain");
            };
            assert!(
                cache.get(&key).await.is_some(),
                "{qtype} still held (stale)"
            );
        }
        let (outcome, meta) = run_non_quorum(
            &query_for("example.com.", RecordType::HTTPS),
            &baseline_only_client(https_answer(Name::root())),
            &cache,
            &[],
            false,
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert!(meta.is_none(), "an expired Block blocks nothing");
        assert_eq!(
            hint_keys(&response),
            vec![SvcParamKey::Alpn, SvcParamKey::EchConfigList],
            "an expired Allow keeps no hint"
        );
    }

    #[tokio::test]
    async fn paused_filtering_proxies_a_blocked_names_https_untouched() {
        let cache = Cache::new(&cache_config());
        insert_verdict(&cache, RecordType::A, Verdict::Block).await;
        let (outcome, meta) = run_non_quorum(
            &query_for("example.com.", RecordType::HTTPS),
            &MockClient::all_panic(),
            &cache,
            &[],
            true,
        )
        .await;
        assert!(matches!(outcome, PipelineOutcome::ProxyToSingleUpstream));
        assert!(meta.is_none());
    }

    #[tokio::test]
    async fn the_bubble_blocks_name_types_but_never_dnssec_or_reverse_lookups() {
        let cache = Cache::new(&cache_config());
        let zone = zone_of(&["rozetka.com.ua"]);
        let removed = HashSet::new();
        let (outcome, meta) = run_with_rating_filter(
            &query_for("nonsense-xyz.example.", RecordType::HTTPS),
            &MockClient::all_panic(),
            &overrides_with(vec![]),
            &cache,
            &zone,
            &removed,
            true,
        )
        .await;
        let PipelineOutcome::Response(response) = outcome else {
            panic!("expected a Response");
        };
        assert!(response.answers.is_empty());
        assert!(meta.is_some_and(|meta| meta.decision_source == DecisionSource::RatingFilter));

        for (name, qtype) in [
            (".", RecordType::DNSKEY),
            ("com.", RecordType::DS),
            ("com.", RecordType::NS),
            ("7.113.0.203.in-addr.arpa.", RecordType::PTR),
        ] {
            let (outcome, meta) = run_with_rating_filter(
                &query_for(name, qtype),
                &MockClient::all_panic(),
                &overrides_with(vec![]),
                &cache,
                &zone,
                &removed,
                true,
            )
            .await;
            assert!(
                matches!(outcome, PipelineOutcome::ProxyToSingleUpstream),
                "{name} {qtype} must pass the bubble"
            );
            assert!(meta.is_none());
        }
    }
}
