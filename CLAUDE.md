# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project state

**Current phase:** Фаза 5 (ccTLD block §5.2 + i18n T-151 + CLI `--help` T-235) **closed 2026-11-14** (Батч 5.7 last, not yet tagged) —
Батчі 5.1 (ccTLD backend), 5.2 (i18n infra) and T-236 (37 locales) shipped 2026-09-19; Батч 5.3 (ccTLD UI, T-118) shipped 2026-09-19; Батч 5.4 (the rest
of `/admin/ui` i18n, T-151 — ~330 keys × 37 locales) shipped 2026-09-22, **not yet verified in a real
browser** (`KNOWN-LIMITATIONS.md`); Батч 5.5 (`dnsqb-tray` i18n, T-151, 37 locales, own
`crates/dnsqb-tray/i18n/*.json` file tree — see TASKS.md for why not shared with `ui/i18n/`)
shipped 2026-09-22; Батч 5.6 (CLI `--help` for all three binaries, T-235 — closed; no `AttachConsole`/`unsafe`;
closed-stdout/non-Unicode-arg panics fixed by wave 4, T-246) shipped
2026-09-23; Батч 5.7 (`nudge_popup`, 37 pre-rendered text masks) shipped 2026-11-14. Фаза 7
(T-218, public blocklist bundles) fully closed 2026-09-17 (Батчі 7.1-7.4,
full stack). Фаза 4
(rating filter «bubble», per-country top-N zone infra, personal learned zone) fully closed
2026-09-11 — tag `v0.4.0` published 2026-09-12. Фаза 3 (production
hardening — watchdog, MSIX packaging) closed 2026-09-06 (`v0.3.0`, no longer `latest`); Фаза 2
(cert automation) closed 2026-08-31; Фаза 1 (PoC) closed 2026-08-29.

**Not started:** Фаза 6 (macOS/Linux port — see "Current phase boundaries" below for the
architectural seam it needs).

**In progress:** T-305 (opt-in port-53 listener + server edition) — batches 0–3a on `main`,
3b–7b (port-53 listener, forwarder, server runtime, admin sign-in, LAN, `packaging/linux/`, `packaging/windows-server/`) and T-310 `selftest` on branch `t305-port53`
(merges after the 1.0.0 build); remaining batches in TASKS.md.

Full batch-by-batch history (rationale, advisor catches, commit hashes, verification notes) lives
in `TASKS-DONE.md`; reversed/corrected decisions live in `DECISIONS.md`, git, and this file's
"Documentation map". This section is a current-state snapshot only — it does not repeat that
history.

**Maintaining this section:** it is a snapshot, not a log. A finished task updates the phase line,
the module table, and the workstream status, and adds a bullet to `KNOWN-LIMITATIONS.md`'s "Known
limitations in shipped code" *only* if it leaves a live limitation there. The task's own narrative
— rationale, reviewer catches, verification notes — goes to `TASKS-DONE.md`, never here or there.
`.github/workflows/claude-md-size.yml` enforces a hard byte-size ceiling in CI on every push
that touches this file; if that check fails, move the new prose to its owner file, never raise the
number. **The two fastest-growing sections (`Known limitations` and the old `Rust/tooling
gotchas`) are now split into their own files** (`KNOWN-LIMITATIONS.md`, `RUST-GOTCHAS.md`,
2026-09-12) for exactly this reason — a further regrowth means finding the next section to split
out, not raising the ceiling.

### What's built

`dnsqb-service` — a real `hyper` + `rustls` DoH listener on `127.0.0.1`, resolving queries end to
end through the pipeline (allowlist → blocklist → **ccTLD block, step 3, §5.2, Фаза 5, T-115** →
cache → quorum) plus live GeoIP filtering (SPEC.md §3.5 / §5.3 step 7) and the **rating filter
«bubble» step 5** (§5.3, default OFF; out-of-zone → BLOCK, in-zone → normal pipeline). (There is
no "voter scope" step any more — §5.1 was removed.) Startup also spawns three detached
`#[cfg(windows)]` watchdog tasks (heartbeat pipe
server, `service.hb` touch, the in-memory `service→watcher` decision loop — §7.1 #7: it acts and
logs but never persists, so that direction's `GaveUp` is **not durable** — the restart budget
resets on every service restart, a symmetric un-fixable-without-§7.1-#7-violation counterpart to
the watcher→service `restored` path).

The whole startup/serve-until-shutdown sequence lives in `orchestrate::run` (a lib module, `pub
async fn run()`), not `main.rs` — `main.rs` is a 3-line shim (`dnsqb_service::run().await`).
**`orchestrate::run` is called only from `dnsqb-service`'s own `main.rs`** — `dnsqb-watcher` links
the same lib but must never call `run()` or its private `run_service_to_watcher_watchdog` (§7.1
#7's single-writer invariant depends on that boundary now being enforced by "who actually calls
this," not by two physically separate `main.rs` files).

Modules under `crates/dnsqb-service/src/`:

| Module | Responsibility |
|---|---|
| `orchestrate` | `pub async fn run()` — the whole startup + accept-loop-until-`/admin/shutdown` sequence. Owns `serve_until_shutdown` (connection-gate + handshake/idle timeouts), the config/overrides/cert/cache/query-log/GeoIP startup loads, and `spawn_watchdog_tasks`/`spawn_flag_watchers`/`spawn_public_http_tasks`. Called only from `dnsqb-service`'s own `main.rs` — see the §7.1 #7 boundary note above |
| `admission` | `ConnectionGate` (bounded-concurrency backstop, SPEC.md §1.1): `tokio::sync::Semaphore` (lock-free permits) + `AtomicU64` reject count, **no** `Mutex`/`Arc<Mutex>`. `try_admit() -> Option<OwnedSemaphorePermit>` (owned so it survives `tokio::spawn`; releases on `Drop`), `rejected_count()` (cumulative), `active()` (max − available, live). Lives on `AppState` (`connection_gate()`); the accept loop calls `try_admit` before each `tokio::spawn`, `drop(stream)` (TCP-close before TLS) at the ceiling; `live_stats` reads both counters into `AdminStats` |
| `pipeline` | `handle_query` request flow; HTTPS/SVCB/MX/TXT/SRV → `non_quorum_step` (T-299: name's cached A/AAAA verdict + bubble, `wire::restrict_service_records`) (takes `UpstreamContext { timeout, baseline_url, serve_baseline_fallback, reachability, filtering_paused, rating_filter, blocklist_bundles }` bundle); `overrides_step` (extracted from `handle_query` for `clippy::too_many_lines`, Батч 7.4) resolves steps 1–2 — allowlist, manual blocklist, then the T-218 public bundle (`blocklist_bundle_hit`/`matches_domain`, `DecisionSource::BlocklistBundle`, **not cached**) — before deriving `(domain, log_domain, qtype)` for the rest of `handle_query`; `invalidate_changed` (cache eviction on override-list reload). Offline (T-152) → `offline_servfail_with_meta` before cache read. `outcome.filters_unreachable` (T-155) → `DecisionSource::BaselineFallback`, never cached. **Step 5 rating filter:** `rating_filter_step` after the cache read, before `resolve` — `RatingFilterView { lists, personal, removed }` snapshots (`personal` — the personal learned zone, checked as a second independent `zone_match` call on a `lists` miss); out-of-zone → `rating_filter_block_with_meta` (`DecisionSource::RatingFilter`, **not cached**); in-zone exact (hygiene-eligible on whichever `ZoneLists` matched) + quorum `Block` → `QueryLogMeta.zone_removal` (lazy-hygiene action signal, not a log field) |
| `quorum` | OR-logic `resolve(&[ProviderEntry], baseline_url)` over a runtime voter list (T-72/T-73, T-154); `evaluate(BlockSignature, &Message, &[SinkholeNet])` (3 heuristics `NullIp` / `NxdomainVsBaseline` / `NullIpOrNxdomain`, **+ T-175 sinkhole-prefix branch**: an A/AAAA answer inside a preset's `upstream::sinkhole_nets_for(id)` prefix (v4 or v6; IPv4-mapped AAAA unwrapped) → `Signal::NeedsBaseline`, composes with the signature); `is_blocked` / `known_signal` also carry the `&[SinkholeNet]` param; early-return via `FuturesUnordered`; `VoterRecord { provider_id: String, .. }` / `VoterVerdict`. `QuorumOutcome` carries `filters_unreachable: bool` (every enabled voter `!Responded` — computed in `finalize_outcome` + early-block from raw `VoterOutcome`s, can coexist with a `Block`) and `baseline_answer: Option<Message>` |
| `baseline_selector` | T-154(b) pure: `BASELINE_CHAIN` (Cloudflare Unfiltered → Quad9 Unsecured → Google, §3.4); `BaselineSelector` — sticky failover after `SWITCH_THRESHOLD`=3 consecutive full failures, `should_retry_primary` + `RETRY_PRIMARY_AFTER`=300s auto-return with hysteresis; `record(now, url_used, BaselineHealth) -> Option<BaselineEvent>`. Reader = hot path (`current()`); writer = the reachability prober |
| `blocklist_download` | T-218 Фаза 7, Батч 7.1 — pure, no-network core for the public blocklist bundles (SPEC.md §5 step 2 extension). `BLOCKLIST_SOURCES: &[BlocklistSource]` (7 logical sources / 8 URLs, `SourceFormat::{PlainDomain,AdblockNetRules}`), `MAX_BLOCKLIST_BYTES` = 128 MB (source-size guard, over-limit fetch in 7.2 keeps last-known-good like `topn_updater`). `hash_plain_domains`/`hash_adblock_domains` — streaming parse-and-hash (no intermediate `Vec<String>`) into a caller `Vec<u64>` via `std::collections::hash_map::RandomState::hash_one` (hashes never persisted — hot-path suffix-walk re-hashes every query, not a 24h-only cost, so hash stability across Rust versions doesn't matter and no new crypto dep is needed). `finalize` = `sort_unstable`+`dedup` for the eventual combined sorted `Vec<u64>` (O(log n) binary-search lookup, chosen over a `HashSet<u128>` for ~3x memory reduction at ~5.5M-entry scale). **T-233:** `validate_hashes` (parse-success ratio ≥ `MIN_PARSE_SUCCESS_RATIO` + < `MIN_CANARY_HITS_TO_REJECT` exact hits on `BLOCKLIST_CANARY_DOMAINS`) + `delta_verdict` (entry-count vs. the persisted `<id>.count` baseline, `Option<(usize, Duration)>` in → the clocks-injected split keeps floor/grace/multiplier bounds unit-testable) gate each source before `blocklist_updater` ever writes it to disk; `push_normalized` also drops any candidate that is itself an ICANN-section public suffix (`crate::public_suffix::Psl::is_public_suffix`, part 3 — PRIVATE-section entries like `github.io` are left unfiltered, `hagezi-hoster`/`hagezi-dyndns` intentionally list those as delegating-namespace block targets, DECISIONS.md 2026-09-18) — KNOWN-LIMITATIONS.md has what's still open (small-injection gap across all four gates). Sole caller is `blocklist_updater` (below) |
| `blocklist_updater` | T-218 Фаза 7, Батч 7.2 (core) + Батч 7.3 (config + spawn) — network fetch + atomic swap, built on `blocklist_download`. Per-source fetch bounded by `MAX_BLOCKLIST_BYTES`, `BLOCKLIST_FETCH_TIMEOUT` = 600s (128 MB cap needs ~1.7 Mbit/s sustained to clear in that window — a 180s draft would have made the cap practically unreachable and silently pinned large sources on last-known-good forever). Raw text atomically written to `<app-data>/blocklists/<id>.txt`; `BlocklistBundleState { seed: RandomState, domains: Vec<u64>, sources: Vec<BlocklistSourceStatus> }` swapped via `AppState.blocklist_bundles: RwLock<Arc<_>>` (same shape as `rating_filter_zone`). `BlocklistBundleState::matches_domain` (Батч 7.4, renamed from `contains_domain`) — suffix/wildcard walk, resolving 7.1's closing-review finding #2 (DECISIONS.md 2026-09-13): every source is subdomain-inclusive by intent, and the walk structurally never tests a bare TLD candidate. Failed source falls back to its last-known-good disk file, carries the *previous* `last_updated` forward, and still records `last_error` even when that fallback succeeds. **`run_blocklist_updater` (loop { refresh_all_sources; park_until_due }, 24h interval, mirrors `run_topn_updater`) is now spawned from `orchestrate::spawn_public_http_tasks`** — gated by `config::BlocklistBundlesConfig` (`enabled: bool`, `sources: Option<Vec<String>>` — `None` = every currently published source, resolved live each cycle, never frozen into `resolver_config.toml`; `Some(ids)` = an explicit, validated, no-longer-auto-tracking subset; `Some([])` = explicitly inert). Config lives on `AppState` as `RwLock<Arc<BlocklistBundlesConfig>>` + a `Notify` wake handle, same live-snapshot/`POST /admin/reset`-wake pattern as `rating_filter`/`personal_zone` (T-217: every `ResolverConfig{...}` write site in `dispatch.rs` reads the live snapshot, never a stale `PersistTarget` echo). ARCH-10: the updater warm-loads the *selected* files via `load_blocklist_bundles_from_disk` in `spawn_blocking` (listener already up), then defers its first fetch while every selected file is younger than the live interval (`refresh_schedule::last_success_age` + `jobs::park_until_due`; top-N/GeoIP-`user-country` same, plus sidecar-before-body) |
| `reachability` | T-152: `MARKERS` (3 independent `generate_204`-class — Google/Cloudflare/Apple); `verdict_from_probe_results` (raw Offline iff all fail), private `OfflineDebounce` — publishes `Offline` only after `OFFLINE_CONFIRM_CYCLES`=3 consecutive all-fail cycles (entry hysteresis; recovery not debounced), `next_probe_delay(previous, raw)` (idle 60s only when both Online, else recheck 3s); `probe_cycle` — steady Online hits one marker round-robin, escalates to the other two on failure (ARCH-20); `run_reachability_prober` (own `reqwest::Client`, publishes `NetworkReachability` on `AppState`, **also** drives `baseline_selector` via one real `DoH` sentinel probe per raw-Online cycle — a continuous heartbeat to the active baseline, acknowledged in the module-doc privacy note). Not wired into `/health` or watchdog channels |
| `cache` | `moka` per-entry-TTL cache; `CacheConfig`, `clamp_ttl`, `chain_cache_ttl`, `is_cacheable`, `invalidate_matching`, `clear`; T-97 added `snapshot()` (sync `moka::future::Cache::iter()`, best-effort) / `restore()` and `CacheKey::domain()`/`qtype()` accessors for `cache.enc` |
| `overrides` | allowlist/blocklist `load`/`save`/`decision`/`conflicts`; suffix-wildcard match; `InvalidEntry` (domain-redacting) |
| `upstream` | `ProviderSpec` / `ProviderEntry` / `Category` / `BlockSignature` + `BUILTIN_PRESETS` table (§3.4, T-72/T-73) + `builtin_preset` / `all_builtin_presets` / `validate_provider_url` (SSRF: `https` + non-loopback/private/link-local literal host; T-305: `bootstrap::OutboundResolver` drops the same classes from a custom host's lookup, `ReqwestDohClient` has no redirects (`UpstreamError::Redirect`) + `https_only`) / `is_valid_provider_id`; T-175 `SinkholeNet` (`IpAddr`+prefix, `v4()`/`v6()`, no `Default`, `contains` = XOR+`leading_zeros`) + `SINKHOLE_NETS` + `sinkhole_nets_for(id)` (builtin-only); `DohClient` trait + `ReqwestDohClient` (per-upstream HTTP/2 keep-alive + `connect_timeout` 500ms — T-154(a), restores multi-A failover for a blackholed address) |
| `http_client` | T-305 batch 2: `public_https_client(&ResolverMode)` (`https_only`, `OutboundResolver`) — the only `reqwest::Client` factory outside `upstream`/`admin` (source-scan test) |
| `bootstrap` | T-305 batch 3a: `OutboundResolver` behind every outbound client. `ResolverMode` (shared `AtomicBool` on `AppState`/`RuntimeInit`) off → OS lookup; on (plain-DNS listener up, the OS may point at us) → baselines from `PINNED_BASELINE`, other hosts via a `DoH` A/AAAA lookup to a pinned baseline (bootstrap client: pinned-only resolver, no proxy). `Destinations::PublicOnly` (`DoH` client only) then drops non-public addresses unless the host is built-in, pinned or an env proxy host; `public_https_client` uses `Any`. `examples/bootstrap_probe` re-checks the table |
| `timeout` | `TimeoutMode` (fail-open / fail-closed / degraded); `query_with_timeout` |
| `wire` | `precheck_raw` (header only, before decoding: FORMERR when QDCOUNT can't fit the bytes) + `precheck_query` (T-305: QR drop, BADVERS, NOTIMP, FORMERR, REFUSED, ANY→HINFO, `local_names` — localhost/invalid/local/onion/home.arpa/RFC 6303 reverse/single-label non-TLD — before consent); own OPT echoed in every response, RA=1; `upstream_query` (what every upstream gets: question + RD/CD/AD + own OPT, ID 0); DoH wire codec; block (`0.0.0.0`/`::`, NODATA+SOA, ≤60 s on the wire) / NXDOMAIN / SERVFAIL / direct-answer construction; AD-bit passthrough |
| `query_log` | in-memory ring buffer (`parking_lot::RwLock`); `LogEntry`, `DecisionSource` (9 producible, all 9 the DTO declares: +`BaselineFallback` T-155 — the one whose `voters` is **not** empty; +`RatingFilter` T-124; +`BlocklistBundle` Батч 7.4; +`CctldBlock` Фаза 5, T-116), `LogFilter` search, `clear`; `restore`. T-291: `LogRetention` (24h/3d/7d/30d → 10k–100k cap), live `set_retention`, monotonic `seq` cursor (`search(.., before_seq)`), `inspect` (status stats without cloning) |
| `rating_filter` | pure step-5 core (SPEC.md §5.3). `ZoneSourceKind` (`CountryTopN(cc)`/`Global`/`GovernmentTopN(cc)`/`SciEdu`/`Personal` — closed enum, all four kinds shipped), `ZoneSource { kind, registrables: HashSet }`, `ZoneLists(Vec<ZoneSource>)`. `zone_match(host, removed) -> Option<&str>` — one suffix walk, both the membership test and the exact-match identity for lazy hygiene; a hit on any suffix in the union = in zone. **No PSL** — the published lists are registrable-only, and `curate_topn` skips bare public suffixes (`overrides::suffix_matches` precedent). **Blanket-suffix entries:** a `GovernmentTopN`/`SciEdu` source can hold a whole registrar-restricted domain space (`gov.ua`, `gov`, `edu`, `int`) as one entry — the same PSL-free suffix walk then covers every subdomain automatically. `ZoneSourceKind::hygiene_eligible()` (`false` for these two, `true` for the CrUX-derived kinds **and** `Personal`) + `ZoneLists::is_hygiene_eligible()` gate lazy hygiene at **two** layers — `zone_match` itself only lets `removed` suppress a hygiene-eligible source's match (structural, not just caller discipline), and `pipeline::rating_filter_step`'s `exact` additionally requires eligibility — so a false-positive quorum block of the bare suffix itself can never evict the whole namespace it covers. **`Personal` deliberately lives in its own `AppState.rating_filter_personal_zone: Arc<ZoneLists>`, not folded into this module's own `ZoneLists`** — see the `pipeline` row above and the `personal_zone_*` rows below |
| `topn_download` | T-124 pure helpers — `TOPN_RAW_BASE` (`raw.githubusercontent.com/.../data/topn/`, the T-105 stable-URL contract), `AVAILABLE_TOPN_LISTS: &[&str]` (`ua`/`us`/`de`/`pl`/`gb`/`global` — the distribution contract; surfaced as `RatingFilterStatusView.available_lists` **and**, since T-127, gates config loading via `validate_rating_filter_lists`, so *removing* a code is a breaking change), `list_url`/`sha256_sidecar_url`, `parse_list` (skip `#`/blank, lowercase, dedup), `verify_sha256` (sha256sum-style first token, 64 hex; a malformed sidecar never matches). Mirrors `geoip_download` |
| `topn_updater` | `run_topn_updater` (`loop { refresh_all_lists; park_until_due }`, `TOPN_CHECK_INTERVAL` 24h, `Notify` wake on `/admin/reset` **and `POST /admin/rating-filter`**); `refresh_one_list_at` sidecar→match local file? reuse it : fetch→verify→`paths::write_atomic(<app-data>/topn/<list>.txt)`→`parse_list`→`ZoneSource` (ARCH-10); failed list keeps last-known-good. `load_zone_from_disk` seeds the bubble at startup (empty on fresh install, like `load_geoip_state(None)`). **Always spawned by `main.rs` whenever an app-data dir exists** — not gated on `[rating_filter]` enabled+non-empty; `refresh_all_lists` re-reads the config snapshot each cycle and returns immediately while disabled (enabling via the route needs no restart). **No DNS.** Mirrors `geoip_updater` |
| `config` | `ResolverConfig` (TOML); `[providers]` / `[cache]` / `[geoip]` / `[limits]` (`LimitsConfig`: `max_concurrent_connections` + `handshake_timeout_ms` + `idle_timeout_ms`, `Copy`, live type holds `Duration`s, `0` (any field) / `>1_000_000` (connections only) = fatal load error) tables + `serve_baseline_when_filters_unreachable` bool (default `false`) + `persist_cache` (default `false`, no admin route, carried via `PersistTarget`) + `persist_query_log`/`query_log_retention` (T-291, live `QueryLogPolicy`, written via `live_resolver_config`); per-field validation, loud errors. `validate_rating_filter_lists`: two ordered checks — shape (`InvalidRatingFilterList`, `"uka"`) then `topn_download::AVAILABLE_TOPN_LISTS` membership (`UnknownRatingFilterList`, `"fr"` — well-formed, no dataset); both fatal at load / `400` on the route, so `lists ⊆ available_lists` always holds. Removing a code from `AVAILABLE_TOPN_LISTS` is a breaking config change. **`[personal_zone]` — `PersonalZoneConfig`, `Copy`:** `enabled` + `frequency_window_days`/`frequency_top_n`/`regularity_window_days`/`regularity_min_days`, `validate_personal_zone` (window fields `1..=90` — `MAX_PERSONAL_ZONE_WINDOW_DAYS`, `frequency_top_n != 0`, `1 <= regularity_min_days <= regularity_window_days`). Also **no admin route**, but deliberately **not** carried through `PersistTarget` — persisted live via `live_resolver_config` (see the `dispatch` row). **`[blocklist_bundles]` — `BlocklistBundlesConfig`:** `enabled: bool` + `sources: Option<Vec<String>>` (`None` = every currently published `blocklist_download::BLOCKLIST_SOURCES` id, resolved live each refresh cycle rather than frozen into the file; `Some(ids)` = an explicit, validated, no-longer-auto-tracking subset; `Some([])` = explicitly inert, warns at load), `validate_blocklist_bundle_sources` (`UnknownBlocklistBundleSource` on an id outside `BLOCKLIST_SOURCES`). **Admin route since Батч 7.4 частина 2:** `POST /admin/blocklist-bundles` — see the `dispatch` row below. Same reasoning as `personal_zone` — **not** carried through `PersistTarget`: persisted live the same way. **`[cctld_block]` — `CctldBlockConfig`, Фаза 5, Батч 5.1:** `blocked_codes: Vec<String>` (lowercased, deduplicated, `validate_cctld_codes`/`validate_cctld_code`) — no `enabled` field, an empty list already means inert. Same live-read-not-`PersistTarget` treatment; admin route from day one, `POST /admin/cctld-block` — see the `cctld_block`/`dispatch` rows |
| `encrypted_file` | T-146 pure AEAD codec: `seal`/`open` over `XChaCha20Poly1305`; 6-byte cleartext header (`DQF1` / `FileKind` / version) is the AAD, validated **before** the AEAD open (`UnsupportedVersion` distinct from `Decrypt`); `EncryptedFileError` payload-free |
| `persist_dto` | T-146 serde mirrors of `LogEntry` (`SystemTime`↔u64 millis, `RecordType`↔u16, `error_kind` `&'static str` re-interned through a closed set); `PersistedFileV1` wrapper (struct, additive); `to_json`/`from_json` |
| `log_persist` | T-146/T-291: per-UTC-day sealed segments `query-log/d<day>.enc`; `QueryLogDisk` (`AppState.query_log_disk` mutex, lock order `persist_lock` → it) adopts existing files before the first write, flushes only changed days, prunes past the window, `erase` on every log clear / switch-off; `load_persisted_query_log` (corrupt / keyless → `.orphaned-<ts>`); legacy `query-log.enc` folded in once; `run_query_log_persister` (60s + policy wake + shutdown). Route `POST /admin/query-log-policy`. `paths::write_atomic` = temp + `sync_all` + `fs::rename` (Windows atomic-replace, scratch-probed). `rename_orphan` is `pub(crate)`, reused by `cache_persist` |
| `cache_persist_dto` | T-97 serde form of the verdict cache. `PersistedCacheEntry { domain, qtype: u16, expiry_millis: u64, verdict: PCacheVerdict }` — `expiry_millis` is an **absolute wall-clock** deadline (the live `CacheEntry.expires_at` is a monotonic `Instant`, unserialisable); `to_json(snapshot, now_wall, now_mono)` filters `Verdict::Block`/`NxDomain` + non-fresh + converts `Instant`→wall (clocks injected for tests); `from_json(plaintext, now_wall)` drops any entry whose deadline already passed. `PCacheVerdict` keeps `Block` representable (format-stable) though `to_json` never emits it. `IpAddr` kept un-mirrored (has its own serde impl) |
| `cache_persist` | T-97, sibling of `log_persist`: `persist_cache_snapshot` (→`seal(FileKind::Cache)`→`write_atomic`), `load_persisted_cache` (→`CacheInit { restore, flusher }`; independent `ciphertext_present` for `cache.enc`, shared `persistence-key`), `run_cache_persister` (60s + shutdown). `AppState::cache_snapshot`/`restore_cache` pass-throughs (lock dropped before `.await`) |
| `zone_removal_persist` | another `log_persist` sibling: `zone-removals.enc`, shared `persistence-key` (operational state of an already-opted-in feature, not new personal disclosure — see `personal_zone_persist`'s row for the contrast). Gated on `[rating_filter].enabled`, re-checked every flush tick (not just startup) so toggling it off stops new flushes without a restart |
| `personal_zone_stats` | pure core (no I/O). `DayIndex` (days-since-epoch, saturating both directions — never panics on a clock jump or a stale restored snapshot); `PersonalZoneStats` — per-domain fixed-length daily-count ring (`window_len_from_config` = `max(frequency_window_days, regularity_window_days)`), `MAX_TRACKED_DOMAINS = 2000` provable cap, batch eviction by `(last_visited, visits)`. `record_visit` is the hot-path entry (`rotate_day` first, `saturating_add`, no allocation on an already-tracked hostname). `derive_qualifying_domains` — the SPEC.md §5.1.1 frequency-top-N **union** regularity-X-of-Y criteria. Records are queried *hostnames*, not registrables (no PSL) |
| `personal_zone_persist` | `log_persist` sibling but sealed with its own, separate `personal-zone-key` (not the shared `persistence-key` — higher privacy tier). One task does rotate+republish+persist every cycle (no separate "did the day change" branch — recomputing is cheap at `MAX_TRACKED_DOMAINS` scale). `AppState.rating_filter_personal_zone: Arc<ZoneLists>` is fully independent of `rating_filter_zone` (different writers/cadences — see `rating_filter`'s own row) |
| `cctld_block` | Фаза 5, Батч 5.1 — SPEC.md §5.2, pipeline step 3. Pure, no-network: `is_blocked(normalized_domain, blocked) -> bool` compares the domain's own last label (`rsplit('.').next()`) against `[cctld_block].blocked_codes` (`config.rs`, lowercased, validated 2-letter entries), case-insensitive. **Deliberately blocks a bare TLD candidate too** (`is_blocked("ru", &["ru"])` → `true`) — unlike `blocklist_updater::BlocklistBundleState::matches_domain`, which structurally never does, because this list is operator-typed, not fetched from an untrusted third party. No `enabled` flag — an empty list already means inert, same convention as `GeoipFilter::blocked_countries`. `pipeline::overrides_step` runs it right after the manual-blocklist/blocklist-bundle checks (step 2), before Cache — same pipeline slot ordering as SPEC.md §5.3, so it also runs above the `filtering_paused` fast path (a pause does not exempt a ccTLD match, same as the blocklist/bundle). `POST /admin/cctld-block` (full-replace) mirrors `/admin/blocklist-bundles`'s shape exactly (`apply_cctld_block_change`, `dispatch.rs`) |
| `cert` / `paths` / `trust_store` / `cert_rotation` / `key_store` | self-signed leaf cert generation; `cert.pem` on disk, private key in the OS secret store via `key_store` (Windows Credential Manager through `keyring-core`; entry name = `dns-quorum-filter`/`doh-tls-private-key:<sha1(app-data dir)[..8]>` so a scratch instance never collides). `key_store` holds **five** secrets — `admin-token:<hash>` (T-307, the desktop install token, `load_or_create_admin_token`), `persistence-key:<hash>` (`load_or_create_persistence_key` — 32-byte `XChaCha20Poly1305` key; seals `query-log.enc`, `cache.enc`, **and** `zone-removals.enc`, `FileKind` in the AAD keeps them distinct; `getrandom` failure → `KeyStoreError::Rng`, no fallback; a stored key that isn't 32 bytes → `MalformedKey`; `orphaned_ciphertext` flag when a file exists but no key does — the "created exactly once" invariant rests on `instance::acquire`), `personal-zone-key:<hash>` (`load_or_create_personal_zone_key` — a **deliberately separate** key sealing only `personal-zone.enc`, higher privacy tier than the three sharing `persistence-key`; both public functions share one private `load_or_create_symmetric_key` mint-or-read core). `paths::write_atomic` lives here too; `cert::migrate_legacy_key_into_store` copies a pre-existing plaintext `key.pem` into the store once, and `discard_legacy_key_file` zero-and-unlinks it **only after** `tls` proves the stored key loads against `cert.pem` (so a mismatched plaintext key is never destroyed first — no plaintext-secret-write code path exists any more, see the gotchas section's `icacls` entry); `CurrentUser\Root` trust-store install/uninstall + read-only `trust_store::is_trusted(cert_path)` (shared `trusted_state` core with `ensure_installed`, `certutil -dump`/`-store` only, no route, called directly by the tray icon's trust-watch thread; **all `certutil` spawns go through `certutil_command` with `CREATE_NO_WINDOW`** — else the background poll flashes a console window); `cert_rotation::rotate_certificate` = ordered composition generate → `uninstall` (CN-exhaustive) → persist → `ensure_installed`, clear-before-persist forced by the shared CN, tray-only, the tray restarts the service after it (T-325) |
| `tls` | `load_or_generate_server_config` (runs the one-time `key.pem` migration, then loads `cert.pem` + the stored key, else regenerates — `CertOrigin::{Loaded,GeneratedFirstRun,Replaced}`) → `rustls::ServerConfig` (always `builder_with_provider(aws_lc_rs::default_provider())`) |
| `local_state` | `remove_all(app_data_dir: Option<&Path>) -> UninstallReport` — the in-app "prepare for removal" MSIX needs (no uninstall-time code hook). Calls `trust_store::uninstall()` + `key_store::delete_secret` for all 5 keyring entries; each of the 6 artifacts reports independently (`ArtifactOutcome::{Removed,NotPresent,Failed(&'static str)}`), never one collapsed bool. `remove_all`/`remove_cert` untested (real `CurrentUser\Root` sweep); `remove_secret` is tested |
| `listener` | `bind_listener` / `BindError`; `127.0.0.1`-only; explicit error on port conflict, never a silent fallback |
| `plain_dns` / `lan_gate` / `lan_tls` | T-305 3b: UDP+TCP `127.0.0.1`/`::1`:53, `[plain_dns] enabled`, `POST /admin/plain-dns`, `BIND_FAILED` never fails startup. Batch 6 (`server`): `[lan] listen` under `--supervised`, `SourceGate` (ACL → address + IPv6-/64 buckets → TCP caps) first; bootstrap = `plain_dns \|\| LAN`. T-312: `[lan] doh_port`/`dot_port`, own `lan-cert.pem` (`lan_tls`, 824 d, file key), gate + token before TLS, one 64-conn LAN TLS gate; DoT in `plain_dns`, LAN DoH = `Channel::LanDoh` with idle/age deadlines; padding `wire::encode_padded` |
| `windows_service` | T-305 7b, `server` + Windows: `--windows-service` → `dnsqb_winsvc::run` (SCM dispatcher before any runtime; the workspace's only `unsafe`, in crate `crates/dnsqb-winsvc`) → `orchestrate::run_with(ServiceHooks{stop, ready})`; log file in `<data-dir>\logs`; keys via `key_store::use_server_files` (file backend, no Credential Manager) |
| `run_mode` / `server_cli` | T-305 batch 5: `Invocation::{Run(RunMode), Cli}`; `--supervised --data-dir <abs>` and `config check`/`status`/`consent` only with the `server` feature (else exit 64); supervised = stderr log, no watchdog/flags, SIGTERM → shutdown; keys from `$CREDENTIALS_DIRECTORY`; CLI only via `AdminClient`, never the lock; `selftest` (T-310) and `/admin/selftest` (T-314) share pure `selftest::evaluate` — SERVICES.md |
| `desktop_auth` / `admin_session` / `request_gate` / `pipe_name` | T-307: `serve_desktop` gates the desktop listener — `/dns-query`, `/health`, UI assets open; other `/admin/*` need loopback Host, same-origin Origin on writes, then `Bearer` install token or a session; `login-code` (install token only) → one-time code (60 s, ≤ 4) → `login` → session (12 h, ≤ 8), else 401 `OPEN_FROM_TRAY`. `admin_session` (digests, tokens) and `request_gate` (Host/Origin/body) are shared with the server gate; `pipe_name` (T-308) = random pipe names for `admin_pipe` and the heartbeat pipe (`<app-data>\heartbeat-pipe`) |
| `admin_auth` / `admin_socket` / `admin_pipe` / `admin_local` | T-305 batch 5b, `server` only: argon2id browser password in `admin-auth` (0600, exact params or refused), sessions, wait after 5 failures, setup token; Unix `admin.sock` 0600 = OS-identity admin channel; Windows (7b) `admin_pipe` — TLS inside a named pipe, random name in `<data-dir>\admin-pipe`, default pipe ACL = admins + service; both call `admin_local::route` (`/admin/local/*`: password, setup-link — never in `ROUTES`) |
| `admin_gate` | T-305 batch 5b, `server` only: the two server channels — DoH port (`/dns-query`, `/health` only) and the `127.0.0.1:[admin] port` listener; pure `classify` (closed by default) → loopback Host/authority → same-origin `Origin` on writes → Bearer session; sign-in routes + audit line; SSE `StreamGuard`. `orchestrate::Channel` picks it from `RunMode` |
| `local_forward` | T-305 batch 4: `[local_forwarder]` (`server` non-public IP, `suffixes` no public suffix); `precheck_query_with` → `QueryPrecheck::Forward` before consent, unlogged; RFC 5452 random ID, OS-chosen port, connected socket, question match, UDP resend, TC→TCP, AD cleared; live on `ResolverMode` (also bootstrap proxy lookups) |
| `logging` | `init_logging(role, app_data_dir)` — all 3 binaries call it once → `%LOCALAPPDATA%\dns-quorum-filter\logs\<role>.log`. Dependency-free `tracing_subscriber::fmt().with_writer(Arc<File>)` (no `tracing-appender`), fixed INFO, no `env-filter`; startup rotation to `.log.old` at 5 MiB. Debug build also writes stdout. Exists because T-181 removed the console — the file is the only diagnostic |
| `lifecycle` / `startup_failure` | `stop.flag` (pause) / `quit.flag` (exit — the service stops on it itself via `pause_watch` and refuses to start while it exists; T-303 `removing.flag`: a <30 min tombstone, nothing starts during «Повністю видалити»; the watcher exits); хвиля 13b: `retry.flag` (tray «Спробувати ще раз» or a tile re-click from `GAVE_UP` → watcher resets its budget + starts the service) / `reset-config.flag` (service moves `resolver_config.toml` aside **only** after a `ConfigInvalid` start). Хвиля 14: `remove-all.flag` — the one service→tray flag (`/admin/request-remove-all`; acted on only if <30 s old). `startup_failure`: the service's own `startup-error.json` (closed `StartupFailure` enum, cleared by the guard holder each attempt) → watcher goes `VerifyingPid → GaveUp` with no restarts, tray names the reason. `set_/clear_/…_flag(app_data_dir)`; presence *is* the signal, contents unread. **Separate files, not `watchdog-state.json`** (§7.1 #7 single-writer kept). Who clears them: the watcher's `startup_plan` (below) → an app launch lifts a pause. `stop.flag` is read by `dnsqb-service` itself (`pause_watch`, below) — a pause keeps the service **up** serving the unfiltered baseline; the watcher no longer freezes or special-cases it (DECISIONS.md) |
| `jobs` | T-230: closed `JobId` + `only_when`; `JobRegistry` filled only by `orchestrate::spawn_job` (source-scan test counts every other `tokio::spawn`). T-318: 8 `Tunable`s (ranges here), live `JobIntervals` in a `watch` on `AppState` (`[jobs]`, `POST /admin/jobs`); loops sleep via `sleep_until_due`/`park_until_due` |
| `pause_watch` | T-193: `run_pause_watcher(app_data, state)` — detached 1 s poll of `lifecycle::stop.flag` (+ T-303 `quit.flag` → `AppState::request_shutdown`) → `AppState::filtering_paused` (`RwLock<bool>`, `Copy`, no `Arc` — mirrors `reachability`). `handle_query` snapshots it into `UpstreamContext.filtering_paused` and shares the `!ProviderEntry::any_enabled` branch: paused ⇒ baseline pass-through, never cached, `DecisionSource::Quorum` + empty voters. Providers stay *enabled* (resume = zero config change). Overrides + offline fast path still win above it. Same "detached loop publishes a `Copy` value to `AppState`" shape as `reachability`; loop itself untested by precedent |
| `dispatch` | route table (`ROUTES`), `serve` (generic over body type for testability), `resolve_doh_request`, `AppState<C>` (holds `in_flight: AtomicU64` **and** `gate: ConnectionGate` — `live_stats` fills `AdminStats.{in_flight, rejected_connections, active_connections}` from both); `serve_health` (`GET /health` — runs the local pipeline prefix for a sentinel domain, no upstream call); `read_watchdog_view(paths, now)` (reads `watchdog-state.json`, projects to `Option<WatchdogStatusView>`, stale/absent/internal-state → `None`, `now` injectable) fills `AdminStatusResponse.watchdog`. `POST /admin/rating-filter` → `serve_admin_rating_filter` → `apply_rating_filter_change` (holds `persist_lock` across validate→swap→cache-rebuild-if-still-on→persist; `wake_rating_filter_refresh`; response built after the guard drops). `rating_filter_is_active(&RatingFilterConfig, &ZoneLists) -> bool` = `enabled && !zone.is_empty()` — the **single** authority, called by both `resolve_doh_request` (pipeline gate) and `rating_filter_status_view` (the 3 `AdminStatusResponse` builders), so the badge and the pipeline can never disagree. **Deliberately takes only the downloaded `ZoneLists`, never the personal one** — the personal zone widens an already-active bubble, never activates one alone (an earlier draft that also checked the personal zone's emptiness here would let an `enabled=true`, empty-`lists` config get silently activated by personal-zone entries alone). **Not** in `FUZZ_EXCLUDED_ROUTES` (handler touches no external resource). `record_personal_visit`/`restore_personal_zone`/`rotate_and_republish_personal_zone`/`restore_rating_filter_removed` on `AppState` — see `personal_zone_stats`/`personal_zone_persist`/`zone_removal_persist`'s own rows. **One config write path (ARCH-09):** `live_resolver_config()` (full struct literal — a new `ResolverConfig` field fails to compile there) + `persist_live_config(&persist_guard, what)`; every writer live-applies its change under `persist_lock`, then persists the live state — no per-route field list to go stale. **`POST /admin/blocklist-bundles` → `serve_admin_blocklist_bundles` → `apply_blocklist_bundles_change`** (Батч 7.4 частина 2, mirrors the `rating-filter` route one line up but with no cache-rebuild branch — the bundle is consulted in `overrides_step`, steps 1-2, strictly before the step-4 cache read, so no cached verdict can ever have bypassed it). `blocklist_bundles_status_view` builds `AdminStatusResponse.blocklist_bundles` (`BlocklistBundlesStatusView` — `sources: Option<Vec<String>>` carried through **unresolved**, never turned from `None` into a concrete id list, or an echoed status→update round trip would freeze the "track everything" selection `config.rs`'s own design deliberately avoids) |
| `admin` / `admin_ui` | `/admin/*` JSON DTOs + `AdminClient` (incl. `AdminClient::health()` → `HealthResponse`, `set_category_enabled`); `WatchdogStatusView` (`RESTARTING` [incl. `BackoffWait`] / `GAVE_UP`, a 2-variant UI projection of the 7-variant `WatchdogState`, narrower than §7.1 #7 by design); embedded browser config page (`include_str!` HTML/CSS/JS, strict CSP, no `unsafe-inline`). Basic view ordered by user task + native `<details>` "Розширені" for the technical cards — order and fold rules: UI-SPEC.md §2.1 (T-294). `RatingFilterStatusView`/`ZoneListStatusView`/`RatingFilterConfigUpdate` DTOs + `AdminClient::set_rating_filter`; `#rating-filter-body` card + `#rating-filter-badge` slot. **T-218 Батч 7.4 частина 3:** `#blocklist-bundles-body` card — sibling of `#overrides-body`, basic view (not inside `<details>` "Розширені"), own fetch/render cycle off `GET /admin/status`; per-source checkboxes grouped by a client-side static `BLOCKLIST_SOURCE_META` catalogue into two clusters ("Реклама й трекери"/"Безпека й загрози", not the quorum categories), no confirm step, no hero badge, `<details class="bl-sources">` collapsed by default (DECISIONS.md 2026-09-17). Mockup: `mockups/gui-dashboard.html`; UI-SPEC.md §2.1/§3.3/§3.6. The `/admin/ui` hero's decisive priority ladder is **server-side** — `AdminStatusResponse.hero_state: HeroStateView` (11 variants; `FILTERS_DEGRADED` T-254; `CONSENT_REQUIRED` under the watchdog, T-286; `PLAIN_DNS_BIND_FAILED` under `NO_PROVIDERS`, T-305) computed by pure `admin::compute_hero_state(&HeroInputs)` (called from both status builders, like `rating_filter_is_active`); `cert` is `Option<CertTrustView>` — `None` "not yet polled" → `Protected`, never a fabricated `CertUnknown`. `AdminStatusResponse.startup_task` (T-243) = MSIX autostart registry `State` (`startup_task.rs`). `ProvidersResponse` += `category_states: Vec<CategoryFilterView>` (Off/Partial/On fold) + `master_switch_targets: Vec<Category>` (categories with ≥1 configured voter — the master-switch adult-opt-in guard). `main.js` is pure render (`HERO_PRESENTATION` map + `heroPresentation()`; `SERVICE_UNREACHABLE` synthesised client-side on a failed fetch — the one state the server can't self-report). Decisive assertions live in `admin::hero_and_category_tests` (real Rust tests), not `MAIN_JS.contains(...)`. **Authority boundary: `hero_state` drives the `/admin/ui` hero only — `dnsqb-tray/status.rs::from_response` keeps its own deliberately different ranking (Paused above the watchdog states); do not unify the tray onto this field.** The `/admin/*` DTO is versioned — `pub const ADMIN_DTO_SCHEMA_VERSION: u32` + `AdminStatusResponse.schema_version` (`#[serde(default)]` → `0` from a pre-versioning service); **every additive field carries `#[serde(default)]`** (with a `Default`/`#[default]` on its type — safe zero: `network`→`ONLINE`, `hero_state`→`PROTECTED`, `rating_filter`→off, …) so a newer consumer decoding an older service's response falls back instead of erroring; the load-bearing Ф1 fields (`active_providers`/`timeout_mode`/`timeout_ms`/`port`/`stats`/`persisted`) stay strict. `AdminClient::{status,apply,reset}` `tracing::warn!` on a version mismatch, never fail. **When you add an `AdminStatusResponse` field: bump the const AND add `#[serde(default)]`.** |
| `change_bus` / `events` | T-277 — `/admin/ui` live updates. `change_bus`: one `tokio::sync::watch` version per closed `Topic` (no payload but a counter). `dispatch::serve` bumps a `POST`'s topics from `route_topics` (+`Status`) on any non-4xx answer — `every_post_route_has_its_topics` fails a new `POST` route until listed or exempted; updater/health/personal-zone setters bump only on a real change; timer setters (pause, reachability, cert trust, baseline) never bump. `events::serve_streaming` (the accept loop's handler) answers `GET /admin/events` with SSE — `status` JSON from one 1 s sampler (parked with no subscriber), a frame per changed topic, `ping` every 10 s, ≤4 streams (503), ends on `/admin/shutdown` — and delegates everything else to `serve` (whose own arm answers 400). Client side: `paint()`/`cardBusy` in `main.js` — a busy card's background render waits, an idle one keeps typed text and open `?` |
| `watchdog/` (SPEC.md §7) | **Primitives:** `instance` (T-92: `Role` ∈ service/watcher/tray, `acquire` → `share_mode(0)` `<role>.lock` guard, `write_pid_file`/`read_pid_file`); `frame`/`channel` (T-84 pure: 20-byte `Frame`; `channel_status(misses)` → `Signal\|NoSignal` at `MISS_THRESHOLD`=3, no `Dead`); `pipe` (T-84 `#[cfg(windows)]` named-pipe; server `respond_once` + `recreate`, client `ping`); `heartbeat_file` (T-85: `touch`/`read` + pure `is_stale(now, mtime, threshold)`). **Decision core (3.2):** `vote` (T-87/T-88: two fixed-arity fns, never a slice — `vote_watcher_checks_service` 2-of-3, `vote_service_checks_watcher` unanimous → `Liveness`); `backoff` (T-90: `next_backoff` over `[1,2,4,8,16]s`, cap 16); `budget` (T-91: `RestartBudget::register_attempt(now)` → `{Allowed,GaveUp}`, 5/600s rolling per-target; `::restored(window, attempts)` from persisted fields — a watcher restart doesn't reset the count); `pid_check` (T-89: `verify_pid_alive(pid, expected_exe)` → `{Alive,Gone,IdentityMismatch}` via `sysinfo`, PID **+** exe identity); `spawn` (pure `resolve_sibling_path` rejects non-absolute; thin `spawn_sibling` → `NotFound`, never PATH/CWD; no `kill`); `state` (`WatchdogState` 7-variant + `WatchdogTarget` 2-variant + `WatchdogStateFile` §7.1 #7 + atomic `write`/`read`; `last_error: Option<WatchdogErrorLabel>` closed enum); `transition` (pure total automaton step, returns next state only). **Assembly:** `loop_driver` (pure `LoopDriver::{new,restored}` + `tick(now, &ChannelObs) -> TickOutcome{state, effects: Vec<Effect>}` — owns miss counters / `RestartBudget` / backoff deadline / spawn-once latch; `Direction::{WatcherToService, ServiceToWatcher}` a param); `launcher` (pure `plan_launch(Option<&PidFile>, Option<PidCheck>) -> {AlreadyRunning, Spawn}` idempotency; the impure shell `ensure_sibling_running(app_data, role)` = read pid file → `verify_pid_alive` → `plan_launch` → `spawn_sibling`, re-exported from `lib.rs`, called by both `dnsqb-watcher` and the `dnsqb-tray` safety net). The running I/O shells live in the two `main.rs` (`#[cfg(windows)]`, untested by the `dnsqb-service` main precedent). |
| `geoip` / `geoip_credentials` / `geoip_download` / `geoip_updater` | `GeoipReader` country lookup — `country()` tries the nested `["country","iso_code"]` path (DB-IP/GeoLite2) then falls back to a flat `["country_code"]` field (T-226(б)). `GeoipSource` = `UserCountry` (`sapics/ip-location-db`, default since T-226(б) 2026-09-12, PDDL, no registration) or `Maxmind` (opt-in, Basic auth, `.tar.gz` extract — T-80). **`DbIpLite`, the former default, is not selectable by any production code path any more** — no config field or route constructs it (`load_geoip_source` and its two `dispatch.rs` mirrors all fall back to `UserCountry`) — kept in the enum only as a one-line revert path, not a live option. `geoip_credentials::{save,load,clear}` (T-163) store the MaxMind account-id+license-key JSON blob in the OS secret store (`key_store::maxmind_credentials_entry`), not a file; `migrate_legacy_credentials_file` folds a pre-T-163 plaintext `geoip_maxmind.toml` in once and unlinks it (delete-after-store is safe here — a credential is re-typeable, unlike the TLS key). `geoip_updater::check_maxmind_credentials` = one status-only authed probe (10s timeout) for the save-time check; `MaxmindHealth` (`health_after_refresh`, pure) tracks whether the stored key is still accepted at the 24h background refresh. `GeoipSource` lives on `AppState` (`RwLock<Arc<_>>`); `run_geoip_updater` re-snapshots it each cycle and parks on `sleep`-or-`Notify` so a creds change is picked up with no restart. Bounded download + integrity gate (hard-fail sha256 for `user-country` — a confirmed real sidecar, unlike DB-IP's/MaxMind's opportunistic ones) + atomic swap |

Admin channel — same loopback TLS port as `/dns-query`, owner-only since T-307 (`desktop_auth` row), `application/json` CSRF gate on every
write route, every `400` body = `AdminErrorResponse { reason }` (closed enum, never the input, T-280), the full set enumerated in `dispatch::ROUTES` (a path/method not in that table can
never reach a handler): `GET /admin/status`; `POST /admin/config`, `/admin/reset`,
`/admin/shutdown`; `GET|POST /admin/overrides[/add|/remove]`, `/admin/cache-config[/apply]`,
`/admin/geoip[/add|/remove]`, `GET|POST /admin/geoip/maxmind` + `POST /admin/geoip/maxmind/clear`
(MaxMind creds → OS secret store; POST stores then runs a save-time probe → `check`, and updates
the live `GeoipSource` + wakes the updater; `refresh_health` on the view flags a key that started
failing later), `GET /admin/providers`
+ `POST /admin/providers/{add,remove,set-enabled,set-category-enabled}` (provider list edited
here, **not** `/admin/config` — which carries `timeout_mode` +
`serve_baseline_when_filters_unreachable`. `set-category-enabled` flips every voter in one
`Category` atomically, one `resolver_config.toml` write; turning on an empty `ADULT_CONTENT` adds
`opendns-familyshield` in the same txn, `EMPTY_ADULT_CATEGORY_DEFAULT_PRESET`, DECISIONS.md),
`/admin/log[/clear]`; `POST /admin/rating-filter` (`RatingFilterConfigUpdate { enabled, lists }`,
full replace; shares `persist_lock`; validates `lists` shape + `AVAILABLE_TOPN_LISTS` membership →
`400`; wakes `run_topn_updater`; rebuilds the verdict cache when it leaves the filter on; **not**
in `FUZZ_EXCLUDED_ROUTES`); `POST /admin/blocklist-bundles` (T-218 Батч 7.4 частина 2,
`BlocklistBundlesConfigUpdate { enabled, sources: Option<Vec<String>> }`, full replace; shares
`persist_lock`; validates `sources` (only when `Some`) via
`validate_blocklist_bundle_sources` → `400`; wakes `run_blocklist_updater`; **no** cache-rebuild
branch (`dispatch` row); **not** in `FUZZ_EXCLUDED_ROUTES`);
`POST /admin/cctld-block` (Фаза 5, Батч 5.1, `CctldBlockConfigUpdate { blocked_codes:
Vec<String> }`, full replace; shares `persist_lock`; validates codes via `validate_cctld_codes` →
`400`; no updater to wake; **not** in `FUZZ_EXCLUDED_ROUTES`); `POST /admin/selftest` (T-314, 409/429);
`POST /admin/consent` (T-286, `ConsentUpdate { granted }`, `persist_lock` + `persist_live_config`;
no consent = hero `CONSENT_REQUIRED`, tray `ConsentRequired` above `Paused`);
`POST /admin/request-remove-all` (хвиля 14, removes nothing: writes `remove-all.flag` for a live
tray → `REQUESTED`, else `TRAY_NOT_RUNNING`); `GET /admin/cert-status` (`CertStatusResponse { trusted: CertTrustView }`,
three-state `TRUSTED`/`NOT_TRUSTED`/`UNKNOWN`; read-only, no CSRF gate — a pure read of
`AppState.cert_trust` (`RwLock<Option<CertTrustView>>` — `None` "never checked" ≠ `Some(Unknown)`,
collapses to `UNKNOWN` on the wire), a cache kept warm by the detached `cert_watch::run_cert_trust_watch`
60 s poll (`spawn_blocking(is_trusted)` on `<app-data>/cert.pem`); `/admin/install-cert` →
`Trusted` pokes it synchronously; spawns no
`certutil` per call → **not** in `FUZZ_EXCLUDED_ROUTES`) + `POST /admin/install-cert`
(`ensure_installed` via `spawn_blocking`, `InstallCertResponse { outcome }`; mutates
`CurrentUser\Root`; **stays** in `FUZZ_EXCLUDED_ROUTES` — mutating);
`GET|POST /admin/jobs` (T-230/T-318, see `jobs`); `GET /admin/events` (T-277, SSE push stream, read-only, no CSRF gate — see `change_bus`/`events`); `GET /admin/ui`, `/admin/ui/main.js`, `/admin/ui/style.css`, `/admin/ui/favicon.png`, `/admin/ui/i18n/<locale>.json` for 37
supported locales (`admin_ui::I18N_DICTS`/`dispatch::I18N_ROUTES`,
`ui/i18n/GLOSSARY.md` — still exact-string matching, never path-parameterized). Also on the same
listener but
**not** an admin route: `GET /health` (watchdog channel 3 — no CSRF gate, read-only,
`HealthResponse { active_providers, geoip }`; the 200 itself is the health signal). The MaxMind
creds are their own OS secret-store entry with a single writer (that one POST route), not part of
`resolver_config.toml` — no shared lock.

**Every route that re-serializes `resolver_config.toml` holds `state.persist_lock`, live-applies
its change, then calls `AppState::persist_live_config`** (ARCH-09 — never a hand-written
`ResolverConfig { … }`) — skipping this (writing one field from a stale
in-memory copy of the rest) is this project's single most recurring bug class: reading a field
live but not holding the lock across the read+write, or vice versa, silently discards a
concurrent write to an unrelated field. Related: "A failed disk save must surface `persisted:
false`" under "Recurring patterns" below is the client-visible symptom of the same lock
discipline lapsing.

`dnsqb-tray` — tray icon (`tray-icon` / `tao` / `rfd`), polls `/admin/status` on its own OS thread.
Menu (T-325, SERVICES.md): status line · recovery/install-cert items on top only while they apply ·
pause · "Відкрити налаштування" (browser → `/admin/ui`) · "Усунення проблем ▸" (retry, reset settings,
watchdog, "Скинути кеш і лог" (soft `/admin/reset`), wizard, "Сертифікат ▸") · about · hide · quit · "Повністю
видалити" last (T-303: writes `removing.flag`+`quit.flag`, waits ≤15 s for service+watcher to exit, clears
cert+secrets under `TRUST_STORE_LOCK` (serialises every tray trust action), shows the report, spawns a hidden `powershell` (`self_uninstall.rs`) that waits for
this session's DNS-QF processes, then wipes all of `%LOCALAPPDATA%\dns-quorum-filter`, opens `ms-settings:appsfeatures` via
`explorer.exe`, then sets `QUIT_REQUESTED` so the event loop exits) ·
**"Призупинити ↔ Відновити фільтрацію"** (label flips on `stop.flag`; pause = `set_stop_flag`
**only** (no `/admin/shutdown`) behind a confirm dialog — the service stays up and serves the
unfiltered baseline via `pause_watch`; resume = `clear_stop_flag` +
`ensure_sibling_running(Service)` (idempotent no-op unless both siblings died mid-pause))
· **"Запустити фонового наглядача"** (`ensure_sibling_running(Watcher)` — the only manual recovery for a dead
watcher) · **"Сховати іконку"** (exits the tray only) · **"Вийти з DNS Quorum Filter"** (confirm
dialog → `set_quit_flag` + `ControlFlow::Exit`; the service stops within ~1 s,
the watcher on its next tick). T-325: after a rotation the tray restarts the service (old-cert
client → `/admin/shutdown` → `retry.flag`). Also takes the `Tray` single-instance guard + writes `tray.pid` on
startup, and runs `ensure_sibling_running(Watcher)` as a safety net if launched standalone.

Tray runtime icon: four colour blobs `crates/dnsqb-tray/icons/tray-32-{green,amber,grey,red}-rgba.bin`
(`gen-icon.py`, each with its own corner mark; grey "starting" before the first poll; T-322 `protection_alert` dialog: SERVICES.md). `status::icon_colour(TrayStatus,
cert_trusted) -> IconColour` picks one:
🟢 `Filtering` (incl. a partial degraded count — a recovered blip is not an alarm) · 🟡
`Filtering` when **every** recent quorum query degraded (`degraded_events == degraded_window`),
`ServiceRestarting`, `Offline` · ⚪ `Paused`, `ConsentRequired`,
`NoActiveProvider` · 🔴 `Unreachable`, `ServiceGaveUp`, **and `Filtering` when the cert isn't
trusted** (override — flips `Filtering` **only**; `NoActiveProvider`/`Paused`/`Offline`/watchdog
stay their row colour, SPEC §3/§8.1 "pass-through ≠ failure"). The cert issue reaches those other
states as a `status::cert_warning` tooltip suffix (`compose_tooltip`), not a red glyph.
`cert_trusted` = read-only `trust_store::is_trusted(cert.pem)` polled by a **dedicated thread**
(`status::spawn_trust_watch` — `certutil` is blocking, off the 2s poll loop; the displayed flag
seeds `true` so "unknown" ≠ "untrusted", but the poll *cadence* (`next_delay`) keys on a
**confirmed `Ok(true)`** — an `Err` first poll before `cert.pem` exists takes the 2→5→15→60→300s
back-off ladder, not the 300s slow branch, or a fresh install shows green for 5 min; `request_recheck()`
triggers: SERVICES.md).

**First-run onboarding** (`onboarding`, SERVICES.md): two independently-latched steps, consent
(T-286, `check_consent_offer` on the first status reading, `consent-offer.seen`) then cert
(`should_offer_onboarding`, only on a **confirmed** untrusted reading, `onboarding.seen`). Markers
live outside `lifecycle.rs` (cleared on startup). Same wizard on "Майстер налаштування".

**Tooltip states:** `Unreachable` / `ServiceRestarting` / `ServiceGaveUp` (read from
`watchdog-state.json` via `status::watchdog_override`, checked **before** `/admin/status`, ranked
above `NoActiveProvider`) / `ConsentRequired` (T-286, from `/admin/status`, fetched during a pause
too; above `Paused`) / `Paused` (read straight from `stop.flag`; ranked above `ServiceRestarting` and the admin states,
**below** `ServiceGaveUp`/`ServiceStartupFailed` — хвиля 13b, `status::local_status`) /
`Offline` (`from_response` returns it before `NoActiveProvider` when
`AdminStatusResponse.network == OFFLINE`; ranked below the watchdog states, above 0-voters) /
`NoActiveProvider` / `Filtering`; `Filtering` appends a degraded-upstream tooltip suffix when
`AdminStats.degraded_events > 0` (raw counts over the last 20 `QUORUM`/`BASELINE_FALLBACK` log
entries). **The tray *icon* only goes amber on `degraded_events == degraded_window` — a partial
count is a recovered blip, tooltip only.** `TrayStatus::Filtering` also carries
`rating_filter_active: bool` (from `AdminStatusResponse.rating_filter.active`); `compose_tooltip`
appends "— рейтинг-фільтр «бульбашка» активний" **after** the degraded suffix, **only when
`active`** (`enabled` but no list gets no tray suffix — the `/admin/ui` card's own notice covers
it). The icon colour is untouched by this — the bubble is a scope choice, not a health signal
(same "pass-through ≠ failure" rule as `NoActiveProvider`).

`dnsqb-watcher` — the watchdog process (SPEC.md §7), real `main`.
`#[tokio::main(flavor = "current_thread")]` (§7.1 #9 — flavor, not features, keeps it
single-threaded: the `dnsqb-service` lib dep unifies `rt-multi-thread` in regardless).
`windows_subsystem = "windows"` under `not(debug_assertions)` — the MSIX entry point, so a
console-subsystem build made the Start-menu tile open a terminal whose close killed the group.
Startup: exits on a fresh `removing.flag`; then `startup_plan` (T-303/T-304) — nothing runs →
**clears both flags** (an app restart lifts a pause); only the tray runs (it started this watcher)
→ clears `quit.flag`, keeps a pause; live service → keeps both, or with `quit.flag` stops it and exits; `Watcher` guard + `watcher.pid`; **idempotent
launcher** — `ensure_sibling_running(Tray)` **first** (icon in ~0.2 s), then
`ensure_sibling_running(Service)`, once each; a second watcher instance (re-clicked tile) hits
`AlreadyRunning` → `ensure_sibling_running(Tray)` + `exit(0)` ("click the tile again = show the
icon"; during a quit it does nothing) — plus `retry.flag` from a fresh `GAVE_UP` (T-266). Then the `watcher→service` loop (5s tick: IPC ping/pong channel
1, `service.hb`/`watcher.hb` channel 2, `GET /health` via `AdminClient` channel 3 — pinned to `cert.pem` only
(`tls_certs_only`, T-274);
`LoopDriver` 2-of-3 vote; `spawn_sibling(Service)` on a confirmed-dead service; **sole writer** of
`watchdog-state.json`, rewritten every tick for `mtime` freshness). The loop checks `quit.flag`
(→ stop service, `exit(0)`). **A pause keeps the service up** (it reads `stop.flag` itself via
`pause_watch` and serves the unfiltered baseline, not killed by the watcher), so the normal tick
sees a healthy service and is a no-op; a genuine crash mid-pause respawns (the new service
re-reads `stop.flag`). Children are spawned `DETACHED_PROCESS` via safe `creation_flags`; breakaway
from the job only outside an MSIX package (T-244 — in it, a survivor blocks the upgrade).
`resume`s a <90s-old state file via `LoopDriver::restored`. Depends on `dnsqb-service` as a lib
(§7.1 #6).

### GeoIP workstream (Фаза 2)

**Complete, closed 2026-08-31.** T-74–T-82 (reader, background updater, pipeline wiring, admin
routes/UI, MaxMind opt-in source + OS-secret-store creds) — full per-task history in
`TASKS-DONE.md`. Runtime provider list is no longer hardcoded to two (T-72/T-73: 10 §3.4 presets +
custom-URL entry, 3 `BlockSignature` heuristics, 4 `/admin/providers/*` routes). **T-164**
(ECS-enabled upstream) was **rejected** — Quad9 forwards the client's real /24 regardless, a
`127.0.0.1` resolver can't coarsen it; rationale in SPEC.md §3.4 "Розглянуті й відхилені
провайдери". **T-226(б) (2026-09-12, DECISIONS.md):** default GeoIP source changed to `sapics/ip-location-db`'s
`user-country` (PDDL, no registration) — DB-IP Lite kept, not removed.

GeoIP design invariants (SPEC.md §3.5): the verdict is never cached — a cheap local lookup applied
live on every cached-or-fresh ALLOW, so a blocked-country-list change takes effect on the next
lookup with no invalidation logic. `geoip::blocking_country` (the filtering decision) takes
`blocked_countries`; `geoip::resolved_ip_country` (informational log metadata, T-161) deliberately
does **not** — structurally incapable of becoming a filter later. The allowlist branch and the
every-provider-disabled pass-through are exempt from GeoIP *filtering* but still get
`resolved_ip_country` annotation.

### Known limitations in shipped code

Moved to [KNOWN-LIMITATIONS.md](KNOWN-LIMITATIONS.md) — this is the fastest-growing part of
`CLAUDE.md`, one bullet per newly-found live limitation, and was pushing the file toward its CI
size ceiling (`.github/workflows/claude-md-size.yml`). Read it before assuming a feature works
end to end; add a new bullet there, not here, only if a finished task leaves a live limitation
behind (narrative still goes to `TASKS-DONE.md`, never either of these files).

### Recurring patterns (seen across many task slices — apply, don't re-derive)

- **Backend before UI** — a config surface + admin route land before any `/admin/ui` card
  (T-153 / T-47 / T-52 / T-77).
- **`AppState`'s mutable slices are `RwLock<Arc<T>>`** — a reader `Arc::clone`s and holds no lock
  across `.await` (`CacheState`, `OverridesState`, `GeoipState`, `geoip_countries`).
- **`clippy::too_many_arguments` / `too_many_lines` are fixed structurally** — cohesive parameter
  structs, extracted helpers — never `#[allow(...)]` (T-147 / T-148 / T-153 / T-76).
- **"An always-on warning is functionally identical to no warning"** (Три Б, SPEC.md §8.1) —
  per-event confirm flows, not permanent banners (T-56 / T-57 / T-77).
- **A failed disk save must surface `persisted: false` to the client** — a silent live-apply that
  won't survive a restart is the recurring user-safety bug (T-57 / T-139 / T-149 / T-47 / T-77).
- **Hard TOML cutovers, no dual-format shim** — an old key/file becomes a loud parse error; only a
  legacy-sibling *presence* check warns (T-144 / T-145 / T-148).
- **A new `LogEntry` / DTO field is `None`/absent except for its owning `decision_source`(s)** —
  `voters` (`Quorum` **and** `BaselineFallback` — T-155: the latter *is* the per-voter timeout
  record), `geoip_country` (`Geoip` only).
- **Migration/cutover code that removes the source defers the delete only when the source is
  irreplaceable** — `cert::discard_legacy_key_file` erases `key.pem` only on `tls` load-success
  (T-67 closing-review: a mismatched plaintext key must survive as a recovery path), but
  `geoip_credentials::migrate_legacy_credentials_file` (T-163) unlinks in the same step it stores,
  because a `store_secret` `Ok` is the confirmation and a MaxMind credential is re-typeable from
  the portal. Decide per the *replaceability of the thing*, not a blanket rule.

### Runtime dependencies

Vetting rows are in `SECURITY.md`; the license allowlist and `[graph] targets =
["x86_64-pc-windows-msvc"]` restriction are in `deny.toml`. Notable feature choices:

- `tokio` — `rt-multi-thread` / `macros` / `net` / `sync` / `time`; `test-util` (dev) for paused time.
- `reqwest` — `default-features = false`, `rustls` / `http2` / `json` / `stream`; no `native-tls`.
- `hickory-proto` — DNS wire format (no hand-rolled parser).
- `hyper` (+`server`) / `hyper-util` (`server-graceful` for drain-on-shutdown) / `tokio-rustls`
  (`tls12`) / `http` / `http-body-util` / `bytes` — the DoH listener (T-143 / T-149).
- `rustls` — `default-features = false`, `aws_lc_rs` / `std` / `tls12` (exact set `reqwest` already
  activates). `rcgen` (`aws_lc_rs` / `pem` / `zeroize`, not `ring`) + `zeroize` — cert generation.
- `moka` — `default-features = false`, `future` (per-entry TTL `Expiry`).
- `maxminddb` (+`ipnetwork`, `default-features = false`) — GeoIP; `flate2` (`miniz_oxide` backend) +
  `sha1` (RustCrypto) — bounded gzip decompress + `.sha1` checksum-sidecar verify (T-75).
- `sha2` (RustCrypto — shares `digest`/`cpufeatures`/etc. with `sha1`) + `tar` (+`filetime`,
  `default-features = false`) — T-80's MaxMind GeoLite2 path: `.tar.gz.sha256` verify + read-only
  in-memory `.mmdb` extraction from the tarball (no hand-rolled tar parser).
- `serde` (+`derive`) / `serde_json` — admin JSON DTOs + embedded web UI. `toml` — both on-disk
  config files (`resolver_config.toml`, `overrides.toml`); replaced JSON at T-145 (DECISIONS.md).
- `parking_lot` — `query_log` ring-buffer lock (no critical section holds it across `.await`).
- `thiserror`, `base64`, `futures-util` (`FuturesUnordered` only), `tracing` (+`tracing-subscriber`
  — every call site grepped for domain-name leaks before the first real subscriber was wired).
- `url` — custom DoH provider URL parsing + literal-host SSRF classification (T-72). Already in the
  tree transitively via `reqwest`/`hickory-proto`; promoted to a direct dep, no new licence entry.
- `keyring-core` + `windows-native-keyring-store` (Windows only) — the OS secret store (`key_store.rs`):
  the TLS private key (T-67), the MaxMind blob (T-163), the persistence keys (T-146). Not the `keyring`
  crate since T-313: its required `v1` put the Unix/Apple stores (zbus) into `Cargo.lock`, which
  `cargo audit` flags. `unsafe` FFI stays in `windows-native-keyring-store`.
- `chacha20poly1305` (`default-features = false`, `features = ["alloc", "zeroize"]`) + `getrandom`
  — T-146's `encrypted_file` AEAD. RustCrypto, chosen over `aws-lc-rs` (user decision 2026-09-03 —
  pure Rust, no C toolchain). Full vetting/rationale: SECURITY.md row.
- `sysinfo` (`default-features = false`, `features = ["system"]`) — `watchdog::pid_check::
  verify_pid_alive` (T-89): the recycled-PID guard §7 requires before a restart (SPEC.md §7.1 #3).
  Links into `dnsqb-service` though only `dnsqb-watcher` calls it (§7.1 #6). Full vetting/rationale:
  SECURITY.md `sysinfo` row.
- `winreg` (T-227, `[target.'cfg(windows)'.dependencies]`) — `install_region::detect_system_region`
  reads `HKCU\Control Panel\International\Geo`'s `Name` value to suggest a matching rating-filter
  zone; chosen over `GetUserDefaultGeoName` directly (that Win32 call is `unsafe fn`, incompatible
  with this project's `forbid(unsafe_code)`) and over `sys-locale` (wraps UI display language, not
  region — wrong signal). Full vetting/rationale: SECURITY.md `winreg` row.
- `crates/dnsqb-tray`: `tray-icon` / `tao` / `rfd` (`default-features = false`) / `parking_lot` /
  `softbuffer` (T-229, `default-features = false` — its default features are Linux-only windowing
  backends); depends on `dnsqb-service` as a library for `AdminClient`.
- Dev-only: `tempfile` (`overrides` load tests), `x509-parser` (`cert` DER assertions), `proptest`
  (`default-features = false`, `std` — no `fork`/`timeout` process-spawning tail).

### Commands (from repo root)

- `cargo build --workspace` — build all four crates (`dnsqb-winsvc` is a library used only by the `server` feature). No `tauri-cli` / frontend build step of any
  kind — `dnsqb-tray` is a plain Rust binary, and `/admin/ui` is served from `include_str!`-embedded
  HTML/CSS/JS, no bundler. CI adds `--locked` to every `cargo` invocation (T-100) — run it that
  way locally too if you touched deps, so a stale-lock failure shows up before the push.
- Reproducible release build (T-100): `.cargo/config.toml` forces `/Brepro` on the MSVC triple and
  `Cargo.toml` sets `[profile.release] codegen-units = 1`; a `--release --workspace` build is
  byte-identical on rebuild. To reproduce the CI `repro` check locally, build `--release` twice in
  two differently-named dirs with `RUSTFLAGS="--remap-path-prefix=<dir>=src ..."` and compare
  `Get-FileHash` of the three `target/release/*.exe`. **Do not add rust-cache to a reproducibility
  build** — a restored `target/` can mask non-determinism.
- `cargo test --workspace --lib --bins` — unit tests. **`--bins` is required, not optional** —
  `dnsqb-tray` / `dnsqb-watcher` are `[[bin]]`-only crates with no `[lib]` target, so `--lib` alone
  never compiles or runs their `#[cfg(test)]` modules (caught when `dnsqb-tray/src/browser.rs`'s
  test turned out to have never run in CI). **`--lib --bins` also runs no `tests/` integration
  binary** — that is a third target class; each needs its own `cargo test --test <name>` line in
  CI (`conformance` and `admin_client` are the two wired in — T-201's `tests/admin_client.rs`
  would not have run without adding its line). **`cargo test ... --bins` builds the *test-harness*
  exes, NOT the runnable `target/debug/<name>.exe`** — before a manual end-to-end smoke after a
  `main.rs` edit, run `cargo build --workspace` or you'll run a stale binary. And a *running* smoke process holds `target/debug/<name>.exe` open → the next
  `cargo build` fails with a link error; kill lingering `dnsqb-*` processes first.
- `cargo test --test conformance -p dnsqb-service` — RFC-conformance tests, blocking. One
  assertion-free RFC 7871 placeholder stays `#[ignore]`d (ECS rejected, T-164).
- `cargo clippy --workspace --all-targets -- -D warnings` — lint gate, required (`lib.rs`/`main.rs`
  also carry `#![warn(clippy::pedantic)]` + `#![deny(clippy::unwrap_used, clippy::expect_used)]`); again
  with `-p dnsqb-service --features server`. `--test supervised --features server` is Unix-only (CI `linux`).
- `cargo fmt --all -- --check` — format gate.
- `cargo audit` / `cargo deny check` — dependency vetting, required (SECURITY.md, `deny.toml`).
- `cargo llvm-cov --workspace --lib --lcov --output-path lcov.info` — coverage artifact,
  non-blocking at the MVP stage (T-19).
- `cargo doc --workspace --no-deps --document-private-items` with `RUSTDOCFLAGS=-D warnings` —
  rustdoc gate, required. `lib.rs` carries `#![allow(rustdoc::private_intra_doc_links)]` (never
  published, always built with `--document-private-items`) — fix a broken link, don't add a second
  one-off `#[allow]`.
- `cargo test --workspace --doc` — doctest gate, required, and **now has teeth** (T-207, Батч RV):
  8 runnable `# Examples` on pure leaf functions of the `lib.rs` re-export surface
  (`normalize_domain`, `min_rrset_ttl`, `negative_cache_ttl`, `should_serve_stale`, `next_backoff`,
  `channel_status`, `ZoneLists::zone_match`, `SinkholeNet::contains`). The `min_rrset_ttl` /
  `negative_cache_ttl` examples construct `hickory_proto` `Record`/`SOA` values — the one place a
  doctest depends on a transitive dep's constructor API. `--lib --bins` does **not** run doctests
  — run `cargo test --workspace --doc --locked` before a push that touches a `pub` re-export's
  doc comment.
- `cargo run --example bootstrap_probe` — T-305 recalibrator (live, not CI): each `PINNED_BASELINE`
  address must answer `DoH` for its host over TLS, and every preset must answer in bootstrap mode.
  **Run before a release.**
- `cargo run --example sinkhole_probe` — T-175 recalibrator (live, not CI): each sinkhole-preset
  canary must still resolve inside its `SINKHOLE_NETS` prefix (A + AAAA), the provider's own site
  must not; non-zero exit if a prefix looks stale. **Run before a release** — a hard-coded prefix
  silently under-counts a voter if the provider rotates its block IP. `cargo test -p dnsqb-service
  --lib -- --ignored` also runs it as `#[ignore]`d live-verify tests (`quorum::tests::live_sinkhole_*`,
  plus `upstream`'s live-Quad9 test).
- `cargo run --example curate_topn -- lists=ua,global n=1000` — T-107 Фаза 4 curation tool
  (**no DNS** — one HTTP GET per list, seconds). Fetches a CrUX top bucket (per-country from
  `InternetHealthReport/crux-top-lists-country`, or `global` from `zakird/crux-top-lists`),
  normalises origin→registrable via a bundled pinned PSL (`src/public_suffix_list.dat`,
  MPL-2.0), writes `data/topn/<list>.txt` + `.txt.sha256` (stable paths, `#` provenance header) —
  the **raw** popular set, no content filtering. T-108 hygiene is lazy client-side (Батч 4.3): an
  in-zone domain quorum blocks is removed from the local zone set — a curation-time bulk scan
  (1000 DoH queries per resolver per regen) risks the address being rate-limited, and quorum runs
  anyway (DECISIONS.md 2026-09-09). Normally run via `.github/workflows/topn-curate.yml`
  (`workflow_dispatch`) → artifact → human PR. Example `#[cfg(test)]` modules run in CI via
  `cargo test --workspace --examples`.

All of the above run in `.github/workflows/ci.yml` on every push/PR, except `coverage`
(`continue-on-error: true`). Every `uses:` is pinned to a commit SHA (tag in a trailing comment) and
`taiki-e/install-action` installs an explicit tool version — bump both deliberately, ≥7 days old. Since Батч 3.7: `ci.yml` also
has a blocking `repro` job (T-100, cross-path bit-identical release build), `Swatinem/rust-cache`
on the cargo jobs (not `repro`), `concurrency: cancel-in-progress`, and `paths-ignore` for
`**/*.md` / `diagrams/**` / `mockups/**` — **a docs-only commit runs no CI at all** (`ci.yml` and
`codeql.yml` both skip it), so don't wait on a CI run after a pure-docs push.

`.github/workflows/release.yml` (T-102/T-103/T-156) — `workflow_dispatch` builds + signs the 3
binaries (ephemeral `test-signed`, or strict with a `CODESIGN_PFX` secret), then a `msix` job
packs+signs a `.msix` via `packaging/pack-msix.ps1` (same signing model); a `v*` tag additionally
re-proves reproducibility and opens a **draft** GitHub release; T-313 adds the server edition (Linux
`.deb`/`.rpm`, Windows Server zip), one `SHA256SUMS` and provenance for all (`checksums-provenance`). No
rust-cache here. Without a tag: `gh workflow run release.yml --ref <branch>`.

`packaging/pack-msix.ps1` — runnable standalone (`.\packaging\pack-msix.ps1 -BinDir
target\release -OutFile dist\dns-quorum-filter.msix`), needs the Windows SDK's `makeappx.exe`/
`signtool.exe` (`Windows Kits\10\bin\10.*\x64\`) — present on this dev machine as well as CI, so
it can be (and was, T-156) verified locally before ever pushing. `assets/gen-icon.py` (Pillow) —
regenerate `assets/icon/*.png` + `app.ico` + `wordmark.png`, the four tray glyph blobs
`crates/dnsqb-tray/icons/tray-32-{green,amber,grey,red}-rgba.bin` (`make_tray_glyph`) **and** the
nudge popup's base + 37 `icons/nudge-text/<locale>.bin` text masks (Батч 5.7 — re-run after any
`nudge.popupText` edit, a drift test fails otherwise) — never hand-edit a PNG/`.bin`. Needs Segoe
UI Bold and `pwsh` 7 (`gen-nudge-text.ps1`, GDI+, also the Yu Gothic UI / Microsoft YaHei UI /
Malgun Gothic / Leelawadee UI / Nirmala UI bold faces of a stock Windows 11).

`.github/workflows/codeql.yml` (T-101) is a separate workflow — CodeQL SAST, language `rust`,
`build-mode: none` (no cargo build), `runs-on: windows-latest` (cfg visibility for
`std::os::windows` code). It never fails the build on a finding — alerts land in the repo's
Security tab. Read them with `gh api repos/user137/dns-quorum-filter/code-scanning/alerts --jq
'.[] | {rule: .rule.id, sev: .rule.security_severity_level, path: .most_recent_instance.location.path}'`
— the `repo` scope already on the `gh` token covers code-scanning read+write on this public repo,
no `gh auth refresh` needed (verified 2026-09-01). Triage every finding in the same pass, same bar
as a clippy or audit finding.

Past `used in tests` dismissals (fixed test keys, a public cert thumbprint): TASKS-DONE.md T-165/T-146.

**Check the actual CI run after every push — local-green is not CI-green**, especially for
OS-permission/environment-dependent code. `gh run list --branch main --limit 5`; `gh run watch
<run-id> --exit-status`; `gh run view <run-id> --log-failed`. Confirmed the hard way: an
`icacls` fix (T-50) passed the full local gate on a Windows 11 Pro dev box but failed on
`windows-latest` CI (different default file ACLs) — and again by a `.rc`/manifest resource
divergence between this dev box's default `windows-gnu` host and the `windows-msvc` target CI and
`release.yml` actually build (T-241, RUST-GOTCHAS.md). **The same split applies to manual/smoke
testing of the packaged app, not just the automated suite: always test the artifact downloaded
from a GitHub Actions run or release** (`gh run download` / `gh release download`), **never a
local unsigned `cargo build`/`cargo run`** — this includes any pre-release Store-submission smoke
pass (T-238/T-239). A local build is a different toolchain, unsigned, and never MSIX-packaged;
none of that is guaranteed to match what a real install actually runs.

**`SPEC.md` is the source of truth for all design decisions.** Read it before proposing any
architectural change — most non-obvious choices are already deliberated there with explicit
reasoning (search by section number rather than re-deriving a decision from scratch).

## Rust/tooling gotchas

Moved to [RUST-GOTCHAS.md](RUST-GOTCHAS.md) — it was the single largest contributor to this
file regrowing past its CI size ceiling (`.github/workflows/claude-md-size.yml`). Read it
before touching wire-format/TTL/cache/persistence/watchdog/MSIX-packaging code; add a new
entry there, not here, on the same trigger CLAUDE.md's own maintenance rule already states.

## Documentation map — who owns what

| File | Owns | Update when |
|---|---|---|
| `SPEC.md` | full design + reasoning: architecture, RFC table, phased plan, open questions | a design decision changes or a new one is made |
| `UI-SPEC.md` | GUI: screen inventory, per-screen field/type tables, DTOs for the admin HTTP channel (not Tauri — that channel was removed at T-149) — no rationale, links back to SPEC.md §8 by section number | a screen, field, or DTO changes; rationale changes go in SPEC.md instead |
| `diagrams/` | architecture + UI diagrams, each anchored to a SOURCES section list; ground-truth ritual in `diagrams/README.md` applies from here on | a diagrammed state/flow/DTO changes — see the ritual's trigger list |
| `CLAUDE.md` | agent-facing summary: commands, architecture at a glance | architecture/commands change |
| `RUST-GOTCHAS.md` | non-obvious Rust/tooling gotchas learned by doing — split out of `CLAUDE.md` once it became that file's single largest section | a new empirically-verified gotcha is worth not re-deriving next time |
| `KNOWN-LIMITATIONS.md` | live limitations in shipped code, no task number unless noted — split out of `CLAUDE.md`'s `Project state` once it became the fastest-growing section | a finished task leaves a live limitation behind (narrative still goes to `TASKS-DONE.md`) |
| `crates/dnsqb-service/ui/i18n/GLOSSARY.md` | i18n translation rules for the pilot key set: untranslated terms, per-locale term conventions, the measured `Intl.PluralRules` category table, the `sr`-vs-`sr-Latn` rationale | a new locale is added, or a translation convention changes |
| `TASKS.md` | open backlog — status only, no reasoning; CI size gate `tasks-md-size.yml` | a task starts or gets added |
| `TASKS-DONE.md` | completed tasks, moved out of `TASKS.md` on finish, same format + a one-line implementation note per task | a task finishes |
| `DECISIONS.md` | retroactive corrections to already-shipped decisions, with reasoning; overrides SPEC.md by date on conflict | a past decision gets revised |
| `SECURITY.md` | threat model summary, hard security constraints, dependency-vetting table | threat model changes or a dependency is added |
| `README.md` | human-facing project description | repo structure changes, or the project's phase/status badge changes |
| `CONFIGURATION.md` | operator-facing reference for both TOML config files (`resolver_config.toml`, `overrides.toml`) — fields, defaults, validation, examples | a config field is added, changed, or removed |
| `SERVICES.md` | what each binary does, how to run it, its logs and startup behavior | a binary's runtime behavior, ports, or file I/O changes |
| `PERFORMANCE.md` | critical-path complexity analysis, load-test methodology and measured results — not design reasoning (that's SPEC.md) | a hot-path complexity fact changes, or a load-test run produces new numbers |
| `packaging/STORE-LISTING.md` + `store-listing/` | Microsoft Store text: listing per locale (37 JSON, `check.py` limits), `runFullTrust` justification, notes for certification | a feature, outbound connection, setup step or uninstall behaviour the listing describes changes |
| `docs/` | public site (GitHub Pages, en + `uk/`) and the privacy policy the Store reads | install/browser steps change, or a feature adds an outbound connection or a stored file (the privacy table must list it) |

Don't duplicate a fact across files — link to the owner instead. `SPEC.md` stays the deep source of
truth; the other files summarize or track state, they don't re-derive it.

## Development practices for this project

(Adapted from a personal cross-project practices file — see it only if a point below turns out to
need more detail than fits here.)

- **Test-first, where a unit is isolatable.** SPEC.md §8.1 already instantiates this for the
  UI↔backend boundary specifically (smoke / exploit / misuse / fuzz, four categories, not one
  "smoke" test) — the boundary itself moved from Tauri IPC to the `/admin/*` HTTP routes at
  T-149, but the four-category discipline still applies there unchanged (§8.1's own header note,
  SPEC.md §8). Apply the same discipline (write the failing test before the implementation) to
  the resolver, cache, and override-list logic too, not just the UI channel. A bug fix gets a
  regression test written first, reproducing the bug, before the fix.
- **Три Б (three safety legs) — check all three, not just "is this correct."** This project already
  embodies all three without naming them; naming them is useful as a completeness check when adding
  new logic:
  - *User safety* — does a failure mode leave the user worse off than no filtering at all, and will
    they notice? (Already why silent DoH fallback bypassing quorum is flagged as an open risk in
    SPEC.md, and why the watchdog "must **notify**, not silently self-heal.")
  - *Software safety* — is the code safe against adversarial/malformed input, provably from the line
    itself? Two concrete input boundaries in this project: DNS wire format from upstream providers
    (why `hickory-dns`, not a hand-rolled parser) and the `/admin/*` HTTP channel from the tray/
    browser UI, formerly Tauri IPC from the webview (SPEC.md §8.1's exploit/misuse/fuzz categories
    exist exactly for this leg, unchanged by the T-149 channel swap).
  - *Lower-layer safety* — every layer this project doesn't own and can't fix is untrusted: the OS
    trust store, upstream DoH providers, the GeoIP/top-sites data feeds (why atomic-replace +
    integrity check before swapping in a new file), and the browser's own DoH-fallback behavior
    (open question 10 in SPEC.md).
- **When SPEC.md is silent on a design question**, don't invent a solution silently — SPEC.md's own
  rule ("RFC over intuition or a competitor's behavior," §"Наскрізні вимоги") is the domain-specific
  version of this; for anything outside RFC's reach (UI/UX choices, non-protocol behavior), fall
  back to: (1) current industry consensus for that class of problem, (2) the API shape of an
  established, well-designed library in the same niche, (3) exposing only the safe/modern mode
  externally, never a legacy/unsafe one as a public entry point. Flag the gap and the choice made,
  don't silently pick one.
- **Any spawned system process (installer invoking `certutil`/`security`, watchdog restarting
  `dnsqb-service`) uses an absolute path, never PATH lookup** — same class of risk as an unquoted
  autostart path; PATH is attacker-influenceable input, not a trusted constant.
- **An empty/ignored `Result`/error branch (`let _ = ...`, `.ok()`, empty `Err(_) => {}`) needs a
  one-line comment saying why it's safe to ignore** — same bar as any other comment (WHY, not WHAT),
  applied to Rust's equivalent of an empty catch block.
- **Before committing, check what's actually staged** (`git status` after `git add`) — don't trust a
  filename alone to mean "no secrets in here."
- **When splitting one working tree into separate commits, `git restore --staged <file>` only
  unstages that file — everything else you `git add`ed stays staged.** Run `git diff --cached
  --stat` immediately before each `git commit` to confirm the file list actually matches that
  commit's intent.
- **Diagram ground-truth ritual** (`diagrams/README.md`, adapted from
  `~/.claude/diagram-ground-truth-ritual.md`). Check the SOURCES
  block of any diagram you touch, and run the sync checklist before calling doc changes done.
- **Security-ops practices** (`~/.claude/security-ops-practices.md`, alert triage / log
  investigation) apply when investigating the service's logs or a suspected incident.

## What this project is

A cross-platform local DoH (DNS-over-HTTPS) server that the browser is pointed at via its built-in
"Custom DoH provider" setting. It fans out each query in parallel to several public filtering DNS
providers (Quad9, AdGuard, Cloudflare, etc.) and blocks a domain if **any one** of them says block
(OR-logic quorum). This is a DNS-level filter, not a uBlock-style cosmetic/element blocker — scope
is deliberately limited to malware/phishing/ads/adult filtering at domain-resolution level.

Two rejected alternative designs, and why (see SPEC.md §"Чому саме такий дизайн"):
- Browser extension with live blocking: Manifest V3 `declarativeNetRequest` can't synchronously
  block a request on an async DoH lookup result; only Firefox still allows blocking `webRequest`.
- The app changing the OS's DNS settings: no reliable cross-platform crash-recovery guarantee,
  especially on Windows (no OS-level rollback primitive equivalent to macOS's Network Extension).
  The opt-in port-53 listener (T-305) only listens; the user points the OS at it (DECISIONS.md
  2026-11-28).

## Stack

Rust workspace, `#![forbid(unsafe_code)]` everywhere it's possible. Explicit reasons for each
crate are in SPEC.md §"Технічний стек" — don't substitute an alternative without checking that
section first (e.g. `hickory-dns` is chosen specifically to avoid hand-rolling a DNS wire-format
parser, `moka` specifically for its per-entry TTL `Expiry` trait, `rustls` to avoid a system
OpenSSL dependency).

| Component | Crate |
|---|---|
| Async runtime | `tokio` |
| DNS wire format | `hickory-dns` |
| DoH server | `hyper` |
| Upstream HTTP client | `reqwest` |
| TLS | `rustls` |
| Cache | `moka` (per-entry TTL) |
| GeoIP reader | `maxminddb` |
| UI | Tray icon (`tray-icon`/`tao`/`rfd`) + browser-based config page served by `dnsqb-service` |
| Fuzz/property tests | `proptest` |

## Architecture (from SPEC.md)

Two long-running processes:
- **`dnsqb-service`** — the DoH (+ opt-in port-53, T-305) server + quorum resolver. Desktop: loopback
  only; LAN only in the server edition with a mandatory ACL (DECISIONS.md 2026-11-28). No port fallback.
- **`dnsqb-watcher`** — minimal watchdog process, mutual-heartbeat with the service over 3
  independent channels (IPC socket, shared heartbeat file, HTTP `/health`), majority/unanimous
  voting to avoid a false-positive restart loop (SPEC.md §7).

### Request pipeline (fixed order — see SPEC.md §5.3 for the authoritative, most-recently-corrected version)

```
0. Consent (T-286)  → no `domain_sharing_consent` → SERVFAIL for every query, no upstream, no log
1. Allowlist        → ALLOW, nothing below is consulted
2. Blocklist        → BLOCK
3. ccTLD block (5.2)→ BLOCK on domain-suffix match, no network call
4. Cache            → cached quorum verdict, if present
5. Rating filter (5.3, opt-in, default-OFF; T-124 BUILT) → BLOCK (not cached) if domain outside
                       every active zone (curated per-country top-N ∪ global ∪ [gov/edu/personal
                       — 4.2/4.5] minus lazy-hygiene removals); in-zone → proceed unchanged,
                       NEVER force-ALLOW. Runtime host→registrable = suffix-walk, no PSL
6. Quorum           → query the enabled voter set, OR-logic
7. GeoIP (3.5)      → applied live to cached or fresh ALLOW responses, never cached itself
```

There is **no "voter scope" step** — §5.1 (top-sites excluded from Ads/Adult voters) was removed
2026-09-07 (T-179, DECISIONS.md); the top-sites mechanism is now only the rating-filter "bubble"
(step 5), which never narrows the voter set. Treat SPEC.md's §5.3 diagram as current, the §3.5/§5 ones as superseded context.

### Key non-obvious decisions worth knowing before touching related code

- **Local TLS cert is a single self-signed leaf on `127.0.0.1`, never a local CA** (SPEC.md §2).
  This is called out as the single largest attack surface in the project — a compromised CA key
  enables MITM of arbitrary domains, a compromised leaf key only enables spoofing localhost. Do not
  "simplify" this to a CA-based setup.
- **Block response is `0.0.0.0`/`::` (NULL blocking), never NXDOMAIN** for A/AAAA (SPEC.md §3.2) —
  NXDOMAIN causes some browsers to fall back to a different resolver, silently bypassing the
  filter. Non-A/AAAA types (MX, TXT, HTTPS/SVCB) get NODATA instead.
- **HTTPS/SVCB records bypass quorum entirely**, proxied to a single upstream (SPEC.md §3) —
  Firefox uses HTTPS RR for ECH keys. T-299: they (and MX/TXT/SRV) read the name's cached A/AAAA
  verdict and the bubble; unverified `ipv4hint`/`ipv6hint` are stripped.
- **Empty voter set is explicit pass-through, not fail-closed** (SPEC.md §3, §8.1) — if the user
  disables every provider, resolution goes through the unfiltered baseline resolver, and the UI
  must show this as a distinct state, not as a degraded/failure state.
- **GeoIP verdict is never cached alongside the quorum verdict** — it's a cheap local mmap lookup
  applied live on every read (cached or fresh) so a change to the blocked-country list takes effect
  immediately without cache invalidation logic (SPEC.md §3.5).
- **Rating filter «bubble» (§5.3, T-124 BUILT) can only BLOCK, never force-ALLOW.** A domain inside
  the allowed zones just continues through the normal pipeline (quorum → GeoIP) rather than skipping
  it. Out-of-zone → BLOCK, quorum never runs, **not cached**. Opt-in, default-OFF (mandatory, not
  a judgment). §5.1 (a separate always-on top-N voter-scope exemption) was removed — the bubble is
  the only top-sites mechanism (T-179). Runtime host→registrable is a **suffix walk over the zone
  set, not a PSL** (the published lists are already registrable-only). Lazy hygiene (T-108): a
  fresh quorum block of an *exact* in-zone registrable evicts it from an **in-memory** removal
  overlay (own lock, separate from the zone `Arc`); a subdomain block evicts nothing. Overlay
  persistence is Батч 4.5.
- Timeout handling is one of three configurable modes — `fail-open` (default), `fail-closed`,
  `degraded` — not a single hardcoded policy (SPEC.md §3.3).
- Default upstream set on first run (`DEFAULT_PROVIDER_IDS`, decided T-170 / DECISIONS.md
  2026-09-05) is **`quad9` + `cloudflare-malware` + `adguard`** — the two §3.4/§3.5 Security-tier
  voters plus AdGuard for ads out of the box. Adult stays an opt-in category toggle.

### RFC conformance is step 0 of implementation

SPEC.md's phased plan mandates writing the RFC-conformance test table (§"Фазований план", Крок 0)
*before* any resolver code — one row per RFC requirement, with a failing test written before the
implementation that satisfies it. When implementing DNS wire-format, TTL, or negative-caching
behavior, check this table first; default to the cited RFC's behavior over intuition or copying
Pi-hole/AdGuard Home behavior (this is a stated cross-cutting principle, SPEC.md §"Наскрізні
вимоги").

### Privacy constraints that affect design choices throughout

- Domain names are **in-memory ring buffer only** by default (query log) — disk persistence is
  opt-in and must be encrypted via platform secure storage.
- Diagnostic/service logs (errors, timeouts) must never contain domain names.
- Fanning a query out to N upstream providers is a deliberate privacy/coverage tradeoff (more
  third parties see uncached browsing history, in exchange for better threat coverage) — this must
  stay user-visible in the UI, not buried.

## Current phase boundaries

Don't build ahead of the current phase's scope without checking whether SPEC.md §"Фазований план"
already places that feature in a later phase for a stated reason.

**Second/third desktop platform (macOS, Linux) is its own final phase — `## Фаза 6`** (moved
there 2026-08-31: no macOS build/test access in this environment). It is a *planned* target, not
"maybe someday" — so the standing architectural invariant is that platform-specific code sits
behind a boundary that can be lifted under `#[cfg(target_os)]` / a trait **without a rewrite**,
never hard-coupled to Windows. `key_store` (via `keyring-core`, one store per OS) already meets this; `trust_store` does
not yet (no trait, no `#[cfg(target_os)]`) — the port builds that boundary from scratch, named
ahead of time. When adding Windows-specific code (a spawned `certutil`/`rundll32`, a registry
call), keep the seam visible rather than inlining the assumption.
