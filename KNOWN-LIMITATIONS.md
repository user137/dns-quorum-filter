# Known limitations in shipped code

No task number unless noted; the full open backlog with task numbers is in TASKS.md. Referenced
from CLAUDE.md's "Known limitations" pointer -- this file exists for the same reason
RUST-GOTCHAS.md does: it is the part of CLAUDE.md that grows fastest, one bullet per
newly-found live limitation, and was pushing the file toward its CI size ceiling
(.github/workflows/claude-md-size.yml). Same maintenance rule as CLAUDE.md's own "Project
state" section: a finished task adds a bullet here only if it leaves a live limitation behind --
the task's own narrative (rationale, advisor catches, verification notes) goes to
TASKS-DONE.md, never here.

- **Other Windows accounts on the same PC (after T-307)** — they no longer reach `/admin/*`, but can still
  send DNS queries to `/dns-query` (and port 53 when on), which then show in the owner's query log, and
  can hold the shared connection limit. A bookmark or a typed `/admin/ui` URL shows only the "open from
  the tray" panel; a service restart ends every browser session (open the settings from the tray again).
  If the browser first shows its certificate warning for longer than the code's 60 s, the page shows the
  same panel. Not yet seen in a browser: the routes were checked with curl on a scratch instance, the
  page's sign-in only by `smoke.js` (Firefox refuses an untrusted scratch certificate) — an MSIX install
  on a VM is still due. If the service cannot read or mint the install token (Credential Manager error at start),
  `/admin/*` stays closed until a restart and the tray shows "service unreachable" although DNS filtering works —
  the reason is only in `service.log`.
- **Heartbeat pipe access list (T-308)** — the pipe name is random per start and published only after
  the first instance exists, so another account cannot create it first. The pipe keeps Windows' default
  access list (any local account may open it for reading): such a client can hold the single instance for
  up to 15 s at a time and starve channel 1 — the 2-of-3 vote carries that. Between a service crash and
  its restart another account can create a pipe under the old name and answer pings until the watcher
  reads the new name. An explicit access list needs `unsafe` in the desktop build; not done.
- **After a failed «Повністю видалити» wipe the app will not start for up to 30 minutes (T-303)** —
  `removing.flag` stays in the folder the wipe could not delete (the helper removes it last, only once
  nothing else is left), and while it is younger than 30 min
  the service and watcher exit at once (logged only in that folder). The wipe's own message box
  tells the user to delete the folder by hand, which also removes the flag.
- **Blocklist-bundle step is empty for a few seconds after start (ARCH-10, wave 15)** — the
  on-disk bundle is warm-loaded in `spawn_blocking` after the listener is up (6–7 s of one core
  for a full set, PERFORMANCE.md), and on first enable or a fresh install it stays empty for the
  whole download; quorum filtering runs meanwhile and the hero stays green.
- **A `MaxMind` GeoIP source still re-downloads on every service start (ARCH-10)** — the
  first-cycle skip and sidecar-before-body apply only to `user-country`: MaxMind's local file is an
  extracted `.mmdb` (its archive digest can't be compared) and skipping would leave its health
  `Pending` for a day.
- **Autostart needs one launch (T-243)** — Windows registers the MSIX `DnsqbWatcherStartup` task
  only after the app's first launch; an install that is never launched starts nothing after a
  reboot. Told in README/release notes; `/admin/ui` can only show a task that already exists
  (`ImmediateRegistration` is Store-only, T-239).
- **`--help` of the installed service and tray can't be run directly (T-246 (1))** — launching
  `dnsqb-service.exe`/`dnsqb-tray.exe` from `WindowsApps\` gives «Access is denied»; only
  `dnsqb-watcher.exe` (the manifest's `Application`) runs. Every exe there grants `BUILTIN\Users`
  execute only through a `WIN://SYSAPPID` conditional ACE (needs package identity); the two
  undeclared exes evidently don't get one on a direct launch (inferred, not found in Microsoft's
  docs). Workaround: `Invoke-CommandInDesktopPackage`, or a build outside the package. Not fixed by
  adding manifest `Application` entries — low severity, the watcher's `--help` works.
- **Rating filter (T-124)** — ~~(a) enable-needs-restart~~ / ~~(b) already-cached domains outlive
  a new bubble~~ **both closed in Батч 4.4** (T-127: `run_topn_updater` always spawns; the enable
  route rebuilds the verdict cache). ~~(c) The lazy-hygiene removal overlay is in-memory only~~
  **closed in Батч 4.5** (T-108: `zone_removal_persist.rs`, `zone-removals.enc`, shared
  `persistence-key`, gated on `[rating_filter].enabled`). (d) The `#rating-filter-body` card's
  zone-count line reads `RatingFilterStatusView.loaded` (per-list, never a cross-source sum — a
  domain in both a country list and `global` would double-count, and since Батч 4.5 the personal
  source's own count is included the same way); a card shows "—" for a picked code with no loaded
  list yet. Not a bug — a stated choice, same "never a fake 0/0" discipline as T-66. (e) No
  `/admin/ui` button to clear the learned personal zone (Батч 4.5, T-138) — same stated gap as
  T-96/T-97's encrypted stores, clearable only via full uninstall (T-70). (f) A `[personal_zone]`
  window-length change (`frequency_window_days`/`regularity_window_days`) only fully applies after
  a restart — a live config reload (`/admin/reset`) picks up the new thresholds but
  `PersonalZoneStats`'s ring stays sized to whatever `window_len` it was constructed with; a
  *smaller* window is correctly capped at derive time, a *larger* one is under-served until
  `from_persisted` rebuilds it with the new size on the next process start. (The separate,
  deeper T-221 gap this bullet used to describe — `[personal_zone].enabled` and the other
  thresholds not reaching the live gate at startup at all — is fixed; see TASKS-DONE.md.)
- **Encrypted query-log persistence (T-146)** — best-effort scrub only (no defence vs VSS shadow
  copies / SSD wear-levelling, same honesty as `key_store::overwrite_with_zeros`); a hard crash
  loses ≤60s of the log tail (periodic rewrite of the changed per-day segments, not append-only —
  deliberate); an orphaned segment or legacy `query-log.enc` (key gone) is moved to `.orphaned-<ts>` and **never** decrypted/
  recovered, a fresh key is minted (a query log is re-creatable — warn+proceed, unlike a TLS
  key); the `persistence-key` entry (like the TLS key) is deleted only by the in-app «Повністю
  видалити» (`local_state::remove_all`) — a plain Windows uninstall leaves it (SECURITY.md, T-70
  MSIX residual risk). T-291: query-log orphans (`query-log*.orphaned-*`) are now removed by every
  log clear / switch-off; until then they stay. **Orphaned `cache.enc` files accumulate indefinitely** —
  `rename_orphan` never deletes (a key *might* resurface), but for a re-creatable store that
  recovery value is ~nil while each incident leaves a permanent undecryptable blob of
  browsing-derived data; no cleanup path exists yet.
- **A web page the user allows "access to other apps and services on this device" can use the
  service (ARCH-14, decided 2026-11-14: document, no code)** — `GET /dns-query?dns=` has no
  `Origin`/`Sec-Fetch-Site` check, so such a page can time the verdict cache (which domains were
  resolved recently) and write the query log, the cache and personal-zone counters. Chrome, Edge,
  Brave, Opera and Firefox all ask first (Local Network Access) and send nothing on Block or with no
  answer; Vivaldi not measured. README and the browser card tell the user to choose Block.
- **Firefox "Increased Protection" (TRR mode 2) opens blocked sites (T-257, closed 2026-11-14 as a
  platform limit)** — Firefox falls back to the system DNS for every block response form tried
  (`0.0.0.0`, NXDOMAIN, NODATA, `127.0.0.1`, `192.0.2.1`), silently. Only "Max Protection" (mode 3)
  is supported; README and the browser card say so. SPEC.md §3.2's "a client does not retry
  `0.0.0.0` on another resolver" does not hold for this mode.
- **Long query-log windows (T-291)** — the `/admin/ui` retention control was clicked in Firefox on a
  local debug scratch instance (2026-11-14), not yet on a GitHub-built artifact; the "Older" pager
  (needs >1000 entries) is covered only by `smoke.js`;
  resident memory at the 30-day cap (100 000 entries) is not measured yet (restore time is —
  PERFORMANCE.md). A clock that starts days ahead (RTC/VM drift before NTP) makes the first flush
  prune day files that are still inside the real window — permanent on disk, as the in-memory
  age eviction already is in memory; no guard. `/admin/query-log-policy`, `/admin/log/clear` and
  `/admin/reset` do their file I/O (and may wait out a running flush) inline on a tokio worker,
  like the other synchronous `apply_*` routes.
- **Encrypted cache persistence (T-97)** — same scrub / ≤60s-crash-loss / orphan-rename / key-left-
  by-a-plain-uninstall caveats as the query log (shared `persistence-key`). **Only `Verdict::Allow`
  is persisted** — `Block` is dropped at snapshot (so `fail_closed` timeout-blocks never cross a
  restart), meaning a fresh quorum `Block` costs one round-trip to re-derive after a restart. An
  entry whose **absolute wall-clock deadline** elapsed during downtime is dropped on restore, never
  served stale (RFC 8767 stale-if-error is still unconsumed — `should_serve_stale`). The restored
  entry's `ttl` is the *remaining* lifetime, not the original (diagnostic-only field). A
  `/admin/cache-config/apply` builds a fresh empty `Cache` (T-153) — the next flush overwrites
  `cache.enc` near-empty.
- **`fail_closed` timeout-Block is still cached in memory** for `block_verdict_ttl` — a network
  outage poisons the *in-memory* cache with blocks that outlive it. T-152's offline fast path does
  **not** write the cache, and T-97 does **not** persist `Block`, so a restart / watchdog restart
  still clears these; a retrofit of the pre-existing `fail_closed` branch is a separate task (Батч
  3.4 scoped it out).
- **Non-A/AAAA queries have no offline fast path** — HTTPS/SVCB/MX/TXT and the rest fall
  through to their own per-query timeout while offline, not the instant SERVFAIL A/AAAA gets (T-152).
- **A non-A/AAAA query is filtered only by what is already known about the name** (T-299): a
  cached A/AAAA `Block` or the bubble. MX/TXT/SRV of a name nobody has asked A for yet pass
  unfiltered. HTTPS on a cold name arrives without `ipv4hint`/`ipv6hint` and without records for
  another TargetName (ServiceMode/AliasMode — ECH for such a site starts on the next lookup, ≤ 60 s).
  A DNSSEC-validating client behind us (Unbound/BIND forwarding, systemd-resolved `DNSSEC=yes`) sees
  that changed signed RRset as Bogus (RFC 4035 §5) and loses the HTTPS record; any local change does.
  That is not only a cold name: while any GeoIP country is blocked, every signed HTTPS record with
  hints is changed on every query, and so is one with `ipv6hint` for a client that never asks AAAA
  (IPv4-only hosts) — the hint is always stripped there.
- **A `BASELINE_FALLBACK` ALLOW is not GeoIP-filtered** (T-155) — filtering already failed that
  round; `resolved_ip_country` (T-161) is still annotated. `BASELINE_FALLBACK` is also the one
  `DecisionSource` whose `LogEntry.voters` is deliberately non-empty (it carries the per-voter
  timeout record).
- **reachability markers / `BASELINE_CHAIN` / failover thresholds are not configurable** (T-152/
  T-154) — Ф3 defaults, §7.1 #8-style.
- **`should_serve_stale` (`lib.rs`) is an unconsumed predicate** — RFC 8767 stale-if-error is not
  wired into the live pipeline. Before wiring it, re-check `quorum::combine`'s `incomplete` flag
  against `is_usable_answer` (see the gotchas entry): `incomplete` currently won't fire on a
  SERVFAIL voter, exactly the case stale-if-error exists for.
- **A fresh quorum ALLOW that GeoIP then blocks logs `voters: Vec::new()`** (consistent with the
  "voters empty except for Quorum" rule) — so those samples fall outside `admin::degraded_counts`
  (which filters `decision_source == Quorum`), narrowing T-56's degradation window. A stated
  limitation, not a bug.
- **`#overrides-body` in `/admin/ui` still has the dead-`persisted: false` add-then-refresh bug**
  that was fixed for `#geoip-body` at T-77 — a failed disk save on an overrides add shows the tag
  appearing with no "won't survive restart" warning. Left as a pre-existing gap, not fixed in
  passing.
- **`geoip_country` (the log DTO field) has no UI column yet** — DTO-ready since T-79. It is the
  blocking IP's country, populated only on `GEOIP` rows; `resolved_ip_country` (T-161) is the
  first-IP field the log UI actually renders.
- **`quorum::resolve` has an unenforced precondition** (documented on its doc comment): called with
  an all-disabled `&[ProviderEntry]` it returns a cacheable baseline ALLOW indistinguishable from a
  filtered one. The one shipped caller (`pipeline::handle_query`) gates this out via
  `ProviderEntry::any_enabled`.
- **Custom provider SSRF check: CGNAT and a few ranges still pass (T-72, T-305 batch 2)** —
  `validate_provider_url` rejects a non-`https` scheme and a loopback/private/link-local literal
  host (also IPv4-mapped/-compatible IPv6 and RFC 6761 `localhost`); the `DoH` client's resolver
  drops the same address classes from a custom host's lookup, follows no redirect and sends no
  plain `http`. Still accepted: CGNAT `100.64/10`, `0/8` beyond `0.0.0.0`, broadcast, NAT64
  (deliberately — a public path on IPv6-only networks). Built-in preset/baseline hosts resolve
  unfiltered, and so does the proxy host `reqwest` uses for `https://` (first of `HTTPS_PROXY`,
  then `ALL_PROXY`; the operator's choice); a request through it is resolved by the proxy, outside
  this check.
  Only these environment variables count: `reqwest` is built without `system-proxy`, so a proxy
  set only in Windows settings is not used at all (requests go direct).
- **Plain DNS (T-305 batch 3b)** — port takeover was checked on the VM and does not happen
  (DECISIONS.md 2026-11-28). The card cannot name the program holding port 53 (it points at
  `netstat`). An "off" (or a reset to off) immediately followed
  by an "on" from a *second* client can find the old sockets not yet closed: the status is
  `BIND_FAILED`, `enabled` stays true, and the next toggle or start retries. One client toggling
  is safe (the route answers after the sockets close). TCP queries on one connection are answered
  one after another (RFC 7766 §6.2.1.1 SHOULD is concurrent); a slow lookup holds the rest of that
  connection.
- **Local-name forwarder (T-305 batch 4)** — names under a `[local_forwarder]` suffix skip the
  quorum, the user's own allow/blocklist, consent and the query log by design; the forwarder is
  config-file only (no card in `/admin/ui`), and the port-53 card's confirmation still says local
  names stop resolving on a domain PC. With port 53 on, a proxy host under a suffix is looked up
  through the LAN server on every connection (not cached), inside `reqwest`'s 500 ms connect timeout:
  a lost datagram (resend at 1 s) or a slow LAN server fails that one connection. A multi-label IDN public suffix is not
  recognised as one. A custom DoH provider resolving to a LAN address is still refused. The LAN server is
  trusted: a CNAME it returns to a public name, with that name's address, reaches the client unfiltered. An
  error reply without a question section is not accepted (the question must match), so such a server's
  FORMERR/REFUSED becomes SERVFAIL after 4 s. The additional section (SRV glue) is not passed on. Each
  `/admin/reset` starts a fresh 64-forward limit while older forwards finish.
- **"Check" button in `/admin/ui` (T-314, branch `t305-port53`, not in 1.0.0)** — runs the `selftest` checks
  inside the service. It can't see whether the browser is pointed at this DoH; with `[limits]
  max_concurrent_connections = 1` its probe of the service's own listener can be refused while the page holds
  the only slot; firewall and queries from other machines are not checked; its test queries stay in the query log
  (marked as its own, so they don't count as the browser). The CLI `selftest`'s queries carry no such mark: on the
  server they still move the "last query" line. Checked in Firefox on a desktop instance only, not on the server's page.
- **Server edition, supervised mode (T-305 batch 5, not released)** — admin sign-in (5b) is done; no server artifact is
  published. The session token lives in the tab's
  `sessionStorage`: a new tab or a closed browser means signing in again. The sign-in wait after 5 failures is global: any local account can keep it at 60 s
  (the socket, the Windows admin pipe and the setup link are outside it). Linux is
  checked in CI and on Ubuntu Server 26.04 and Fedora Server 45 VMs, x86_64 only (T-309; ARM64 only in CI). Consent can be given or withdrawn only while the service runs
  (`consent grant` against a stopped one exits 2). `selftest` (T-310) checks neither the firewall nor queries from
  other machines, names the holder of a taken port 53 only as advice (`ss`/`netstat`), takes the forwarder suffixes
  from the file rather than the running service, and its test queries stay in the query log (and the cache).
  LAN DoH/DoT (T-312): the certificate is self-signed with IP SANs only — no host name, no public CA, so
  Android "Private DNS" (needs a host name and a public CA) can't use it; checked with rustls test clients and
  `openssl s_client` (certificate) and `dig +tls`/`+https` (answers) only — iOS/macOS profiles and Windows 11's built-in DoH are not verified, and iOS likely can't
  trust it at all (its trust toggle lists CA certificates; this leaf is `cA=FALSE`, T-319); Firefox, with its own
  store, likely refuses it as an authority for the same reason (not tried). The certificate is dated from the clock
  at start: a machine without a battery-backed clock that starts before NTP (and without `systemd-time-wait-sync`)
  can issue one dated ahead, which clients reject as not yet valid until the next start replaces it (one issued with
  the clock behind is accepted and only expires sooner). DoT answers one query at a
  time per connection (RFC 7766 order, head-of-line). The 4-connections-per-address cap is shared by TCP 53, DoT and
  DoH; all LAN TLS connections together cap at 64. A renewal happens only at startup, so a service left running past
  the last 30 days of the 824 serves an expiring certificate (`status`/`selftest` say so). LAN (batch 6): no `allow_from` default from the interfaces' own subnets (std can't list them): the operator
  writes it. The rate limit is per address (and per IPv6 /64) in hashed 4096-slot tables, so two sources may share
  one bucket; all IPv6 hosts of one /64 share 1000 queries/s. One allowed client sending uncached names while an
  upstream times out can fill a socket's 256 in-flight queries (no per-source share), and 16 allowed IPv4 hosts
  holding idle TCP connections can fill the listener's 64; TCP connect/close churn takes no token. A hand-edited
  `[lan]` takes effect only on restart, and a config write before then (consent, a provider toggle) writes the
  running table back — `/admin/reset` warns, an edit without a reset doesn't (the same holds for `[admin]` and
  `[limits]`). The `/admin/ui` port-53 card describes only the loopback listener; the LAN listeners show in
  `status` and, read-only, on the server's network card (T-324) — `[lan]` is changed only in the file.
  Linux package (batch 7a): in the release from T-313 (with `SHA256SUMS` and build provenance) and, from 1.0.0, in
  the signed apt/dnf repository (`packaging/linux/README.md`). Its key has no expiry and no subkey: a rotated or
  revoked key does not reach installed machines (an admin fetches `key.asc` again; no keyring package yet), and
  neither apt's `Release` (no `Valid-Until`) nor dnf's `repomd.xml` expires, so a replayed old signed index is not
  detected (HTTPS to GitHub Pages prevents it); a repository update restarts a running service, and no test yet starts
  the new version on the previous version's data directory;
  the `.deb`/`.rpm` themselves are not reproducible (file times). The
  admin socket sits in the 0700 data directory, so the CLI needs `sudo` (no `dnsqb-admin` group). Keys come in
  through `ImportCredential=`, which needs systemd 254 (older: no keys, persistence refused with a reason). The
  data directory exists only after the first start, and the settings file is edited with the service stopped,
  in place: a file root creates or moves there with mode 0600 (`mktemp`, umask 077) is unreadable to the
  service, and the start fails (`CONFIG_UNREADABLE`, the log names the file). The aarch64 binary is
  static but not PIE (x86_64 is static-pie): no ASLR on ARM64 — the Rust 1.98 target spec has no static-pie for
  aarch64 musl; moving the toolchain to 1.102 or later lifts it (T-313). One `[lan]` address that appears more
  than ~10 s after boot uses up the 5 restarts, and the whole service (loopback too) stays failed until
  `reset-failed` — enable the distribution's wait-online service. A `[lan]` address from DHCP that changes
  at boot does the same (T-309: Hyper-V's Default Switch gives a new lease each boot): `[lan]` needs a static
  address. On Fedora (SELinux enforcing) the service runs as `unconfined_service_t`: no policy module confines
  it, so "no AVC denials" (T-309) says little.
  Windows Server (batch 7b): a release zip from T-313, signed the same way as the desktop binaries (test-signed without a production certificate), no MSI or winget, a
  PowerShell script installs it and does not check that the binary is the server edition (T-313). No persistence (query log, cache, personal zone) and no MaxMind: the
  keys would need Credential Manager, which this edition doesn't use. Logs go to
  `<data-dir>\logs\dnsqb-service.log` only, not the Event Log; a failed start exits without reporting a stop, so
  the SCM events show it as an unexpected termination (the log names the cause, except for a missing data
  directory or a link in its place: the service stops before the log opens), and `admin-pipe` stays behind
  until the next start (harmless: the CLI pins the certificate). The admin CLI needs an administrator prompt. Any
  local account may open the admin pipe for reading: each such client holds one of its 4 instances for up to 10 s,
  so one that keeps reopening it can keep the admin CLI out (it gets nothing from the service; the log names it
  at most once a minute). The service never creates its data directory: after deleting it, run the install
  script again before starting the service. The service checks only that the directory exists and is no link,
  not its owner or access list: if an administrator deletes it and an ordinary account creates a plain directory
  of that name before the install script runs again, a service started then uses it (the script itself refuses
  it). Started from a console (`--supervised` without the service), the server edition on Windows creates a
  missing data directory with the parent's inherited access list and does not warn. The keys could come from a `%CREDENTIALS_DIRECTORY%` set in the
  service's environment (the Linux mechanism), but that path is neither documented for Windows nor tested. The
  pipe audit line says only `(pipe)`, not which administrator. The scripts don't
  open the firewall for `[lan]`, and SCM recovery is 5 restarts 2 s apart, reset after 600 s without a failure:
  after that it stays stopped until started by hand.
  CI installs the `.rpm` in a Fedora container without systemd; it runs under systemd only on the T-309 VM.
- **Bootstrap addresses are hard-coded (T-305 batch 3a)** — with the plain-DNS listener on, the
  baseline hosts are reached only at `PINNED_BASELINE`'s addresses (from the providers' docs,
  2026-11-28); a retired address is lost silently until `examples/bootstrap_probe` (release
  checklist) catches it. The IPv6 entries were not probed from the dev network (no IPv6 route).
  A custom provider or proxy host that only resolves inside a corporate/split-horizon DNS cannot
  be looked up in that mode — the bootstrap lookup goes to the public baselines (`localhost` and
  IP literals work). Its answers are kept 5 min (stale up to 24 h while refreshing), not per TTL.
  The bootstrap chain always starts at Cloudflare (it ignores the baseline selector's sticky
  failover), so a blocked Cloudflare costs each refresh up to 3 s before Quad9 answers.
- **`GET /admin/log?voter=<id>` for a *removed custom* provider is a 400 (T-72/T-73)** —
  `serve_admin_log` validates the facet against currently-configured ids ∪ every built-in preset,
  so a toggled-off preset stays filterable but a since-removed custom id does not; that voter's
  historical log rows become unfilterable by voter. Not worth a full log scan for the id.
- ~~`cleanbrowsing-{security,adult}` have the wrong `block_signature`~~ — **fixed T-174**
  (2026-09-05): both were `NullIp` but block via NXDOMAIN; now `NullIpOrNxdomain`, live-verified.
- ~~`adguard-family` / `opendns-familyshield` / `dns4eu-{protective,child}` may block via a
  provider-specific sinkhole IP no `BlockSignature` recognises~~ — **resolved T-175 (2026-09-06)**.
  `quorum::evaluate` / `is_blocked` / `known_signal` gained a `&[SinkholeNet]` param; `upstream::
  sinkhole_nets_for(id)` returns a per-preset **network prefix** (RDAP-verified owner, not a
  vendor block-page doc): `adguard`/`adguard-family` `94.140.14.0/24`, `opendns-familyshield`
  `146.112.61.104/29`, `dns4eu-{protective,child}` `51.15.69.11/32` + native-v6
  `2001:bc8:…:3ec9/128` (both exact — Scaleway general hosting, no widening). `is_sinkhole_ip`
  matches **A and AAAA** (IPv4-mapped `::ffff:a.b.c.d` unwrapped to the v4 prefix — OpenDNS does
  this; `adguard*` returned NODATA on AAAA, no v6 entry). An answer in the prefix →
  `Signal::NeedsBaseline` (block only if baseline resolved `NoError`); composes with the existing
  signature. `adguard` (shipped default) also blocks some malware this way — quorum now counts it.
  Latent bug fixed en route: pre-T-175 a `NullIp`-signature voter returning a sinkhole IP was
  `NotBlocked`, so `representative_allow_answer` could forward the block-page IP to the browser as
  a real answer; now excluded (routes to the existing Allow/`answer: None` path).
  **Residual brittleness (Три Б):** the table is hard-coded — a provider moving its block IP to a
  different prefix silently under-counts that voter (false negative, never a wrong block). No
  passive alarm (the "0-in-prefix" predicate isn't computable — CDN variance dominates). Mitigation
  = `examples/sinkhole_probe.rs`, now a **recalibrator** (canary domain must land in the prefix,
  provider's own site must not; queries A + AAAA) — run before a release. DNS4EU's `/32` /
  `/128` rely entirely on it. Plus two `#[ignore]`d live smoke tests in `quorum.rs`
  (`live_sinkhole_presets_block_their_canary_through_the_prefix` /
  `..._do_not_block_a_normal_domain`) covering the 3 presets with a stable public canary
  (`internetbadguys.com`, `pornhub.com`) — `cargo test --lib -- --ignored`.
- **T-160** — `main.rs`'s `load_geoip_state` reads the ~8.3 MB `geoip.mmdb` synchronously at
  startup, unconditionally (even with an empty `blocked_countries`) — a one-time startup-latency
  cost, filed not fixed.
- **T-169** — the accept-loop backstop is built: `admission::ConnectionGate` cap +
  `handshake_timeout` (`tokio::time::timeout` around `acceptor.accept`) + `idle_timeout` (http1
  `header_read_timeout` / http2 keep-alive), all from the `[limits]` table. **Residual, filed not
  fixed:** there is **no separate, smaller cap on concurrent in-flight *quorum* resolutions** —
  the inbound-connection cap covers the primary vector, and the outbound fan-out ceiling
  (`concurrent queries × providers ≤ 10`) is bounded in time by `query_with_timeout` (2 s) +
  `UPSTREAM_CONNECT_TIMEOUT` (500 ms) but has no ceiling of its own (PERFORMANCE.md "Fan-out
  ceiling"). Also: `[limits]` is not admin-mutable and `apply_admin_reset` does not rebuild the
  gate, so a `[limits]` change needs a full service restart (same as `port`).
- **`key_store::overwrite_with_zeros` before
  unlinking a migrated plaintext file is a best-effort scrub only** — no defence against VSS shadow
  copies or SSD wear-levelling.
- **Fuzz coverage (T-58, widened since)** — `overrides::parse_pattern`, `wire::decode_wire_message`,
  a dedicated `/admin/config` POST-body pass, **and**
  `dispatch::serve_never_panics_on_arbitrary_input_for_any_documented_route`: a proptest driven by
  `ROUTES` itself, so every route not in `FUZZ_EXCLUDED_ROUTES` is exercised — each route's GET
  query pair and each non-GET body, **`/dns-query` POST included** (`application/dns-message` +
  arbitrary bytes; the `decode`-branch reachability is pinned by a temporary `panic!()` per that
  test's comment). Still outside the fuzz surface: the one excluded mutating route
  (`/admin/install-cert` — real `certutil` / trust-store mutation; method + content-type gate tests
  only) and the upstream/quorum response-decode path (the property
  runs against a benign mock client).
- **The status indicator (T-56, narrowed)** — watchdog state is built (T-95: tray
  `ServiceRestarting`/`ServiceGaveUp` + `/admin/status.watchdog`); browser-DoH-usage detection
  (indicator condition 1) is still unbuilt (blocked on T-134). The full single-indicator UI (all
  conditions as competing states, not a `Filtering` suffix) is still future.
- **`user-country`'s GeoIP download URL has no fallback candidate (T-226(б), 2026-09-12)** —
  unlike DB-IP's two calendar-month URLs, `sapics/ip-location-db` publishes only one rolling
  release asset for this file, and its own README already records renaming its distribution once
  (June 2026). If the asset is ever renamed again, every refresh attempt fails forever; the
  existing "keep last-known-good + `tracing::warn!`" behavior absorbs it silently — the only
  user-visible signal is an aging `database_built_at_ms` on the GeoIP card, nothing louder.
- **`[blocklist_bundles]` can stay actively blocking on a stale, non-empty set** (T-218, Батч
  7.4) — `enabled = true` with `sources = Some([])` (or a config edit that shrinks `sources` to an
  empty explicit list) makes `refresh_all_sources` return before touching the bundle, same as
  `enabled = false`; `blocklist_bundles_is_active` only checks `config.enabled`, not whether
  `sources` is now empty, so a *previously* populated bundle keeps blocking every query
  indefinitely. Same already-accepted class of staleness as `[rating_filter]`/
  `topn_updater::refresh_all_lists` (an emptied `lists` doesn't clear the zone either), but a
  larger blast radius here (up to ~5.5M hashed entries, not a curated top-N list). **The
  `#blocklist-bundles-body` card now renders this state (Батч 7.4 частина 3, 2026-09-17)** — an
  all-unchecked selection shows an explicit "лишається чинним, не очищується автоматично" notice
  instead of a silent Fork-B "loading" lie, so an operator reading `/admin/ui` is no longer blind
  to it either; the underlying staleness itself is still unfixed — the card explains the state, it
  doesn't clear it.
- **Partial runtime integrity check on the 7 fetched blocklist sources** (T-218 Фаза 7, T-233,
  narrowed 2026-09-17, extended same day, PSL filter added 2026-09-18). `blocklist_download::validate_hashes`
  gates each source on a parse-success ratio (`MIN_PARSE_SUCCESS_RATIO` = 0.5) and an exact-match
  canary-domain check (`BLOCKLIST_CANARY_DOMAINS`, ≥2 hits rejects); `delta_verdict` additionally
  gates on the entry count vs. the last successful cycle's count (persisted in a new
  `<id>.count` file next to `<id>.txt`, `MAX_COUNT_GROWTH_MULTIPLIER` = 5× /
  `MIN_COUNT_RETENTION_DIVISOR` = 5, skipped below `MIN_COUNT_BASELINE` = 5000 entries or past a
  7-day `DELTA_CHECK_GRACE_PERIOD` since the last success). All three run **before** the fetched
  body ever reaches disk — a rejected cycle falls back to last-known-good exactly like a network
  failure, and never poisons that fallback or the delta baseline (T-233's own closing-review
  catch, part 1: the write used to happen before the hash/validate step). **Ingestion also drops
  any candidate that is itself, in its entirety, an ICANN-section public suffix** (`co.uk`,
  `pl.ua`, …) via `public_suffix::Psl::is_public_suffix`, so a single such line no longer blocks
  the whole legitimate namespace under it — measured against the real ~4.1M lines across all
  eight sources (2026-09-17): 4 ICANN-section hits total, none in `hagezi-hoster`/`hagezi-dyndns`
  (whose 468/8 bare PRIVATE-section entries are their intended purpose and are deliberately left
  unfiltered — DECISIONS.md has the full measurement). Still open:
  - **None of the checks catches injecting a small number of legitimate domains into a
    large list** — T-233's own stated primary threat model. Ratio is unaffected (the injected
    lines are valid domains); canary only catches the 12 specific compiled-in domains; delta is
    unaffected at any realistic injection volume (1,000 domains into `hagezi-nrd`'s measured
    3,181,194 entries is a 0.03% shift, far inside any threshold wide enough to tolerate that
    source's own day-to-day registration churn); the PSL filter only catches a *single whole
    public suffix as one entry*, not a handful of ordinary-looking registrable domains. This is a
    structural gap across all four gates, not a bug in any one of them — closing it needs a much
    larger, continuously maintained canary set (or an equivalent reputation signal), nothing
    already planned.
  - **The canary gate is per-source, not per-bundle** — a source with fewer than 2 injected
    canaries (or a different injected domain per source) passes even though the combined
    multi-source bundle could still accumulate several. Deliberate (per-source is what makes
    last-known-good fallback work at all), but a real limit worth knowing before relying on the
    canary check as a cross-source guarantee.
  - **The two smallest real sources get no delta protection** — `hagezi-hoster`/`hagezi-dyndns`
    (1,251/1,547 entries measured 2026-09-17) sit below `MIN_COUNT_BASELINE`, so `delta_verdict`
    skips them unconditionally; there is no per-source-calibrated threshold, only the one global
    floor (no multi-day history exists yet to calibrate anything tighter).
  - **The PSL filter doesn't consult PSL exception rules** (e.g. `!city.kawasaki.jp`) —
    `is_public_suffix` can treat a string as a public suffix when an exception rule would actually
    make it registrable. The failure direction is under-filtering (one fewer real block-target
    line kept), never over-blocking, so this is accepted rather than reproducing
    `Psl::registrable`'s full exception walk on the ingestion hot path (`public_suffix.rs`'s own
    doc on `is_public_suffix` has the detail).
  - **A source frozen on a rejected/failed cycle ages silently** — same accepted posture as
    `user-country` GeoIP's own bullet below: the only operator-visible signal is
    `last_error`/an aging `last_updated` on the `#blocklist-bundles-body` card, no escalation after
    N consecutive rejections.
  - **Resource exhaustion (large `Vec<u64>` within `MAX_BLOCKLIST_BYTES`)** — mitigated by T-232's
    `spawn_blocking` move (CPU cost hits the blocking pool, not the async worker), not eliminated.
  See T-233 in `TASKS-DONE.md` (closed 2026-09-18, all three planned parts shipped) for the full
  threat-model writeup; the one remaining structural gap (small-domain injection) is tracked as
  T-234 in `TASKS.md`'s backlog.
- **The browser-nudge popup text (Batch 5.7)** is pre-rendered per locale and was checked on a
  preview sheet of all 37 decoded masks, not yet shown live on screen (T-238 deferred list); its 35
  non-uk/en translations share the caveat below.
- **i18n locale dictionaries (T-236, Батч 5.4) — 35 of 37 are machine-translated, not natively reviewed; the whole `/admin/ui` key set (~330 keys after Батч 5.4), not just the T-236 pilot.**
  `uk`/`en` predate T-236 (Батч 5.2) and were reviewed then; the other 35 `ui/i18n/*.json` files
  were translated by Claude with a self-review pass covering structural correctness only (glossary
  consistency, JSON validity, the measured `Intl.PluralRules` category shape) — not idiomatic
  quality or register, which only a native speaker can confirm. See `ui/i18n/GLOSSARY.md`'s own
  closing note. Also: `ar`/`he`/`ur` (RTL) get a correct `document.dir` but not a mirrored
  flex/grid layout — text reads right-to-left correctly, but component layout (the locale
  switcher, cards, buttons) stays left-to-right-oriented; full RTL mirroring via CSS logical
  properties is unscoped future work.
  **Verified in a real browser 2026-09-22** (T-238 smoke test, `chrome-devtools` MCP, live
  `setLocale()` across all 37 locales, both collapsed and expanded "Розширені" view): 0 raw
  `a.b.c` keys, 0 unsubstituted `{token}`s, `#advanced-settings`'s open state survives a locale
  switch. **One real regression found this way, filed and fixed as T-240 (`TASKS-DONE.md`,
  2026-09-23)**: the custom DoH-provider add-form (`customProviderForm()`) caches its whole DOM
  node to protect in-progress typed input (T-47) and, as a side effect, never re-translated on a
  later `setLocale()` — the one render path in the whole batch a fresh-module-per-locale `node vm`
  smoke structurally cannot reach, exactly as anticipated below. Fixed by
  `retranslateCustomProviderForm()`; **the fix itself was not re-verified in a real browser**
  (T-240's own closing note, TASKS-DONE.md) — a native Windows cert-trust confirmation dialog
  blocked automating a scratch instance. RTL mirroring, the first-visit browser-setup auto-open
  label, and the tray/CLI (Батч 5.5/5.6) remain unexercised by this pass.
  Translated browser-menu labels in `browserSetup.*` are quoted in English on purpose.
- **Tray tooltips are capped at 127 UTF-16 units** (T-253) — the shell's `szTip` limit. Segments go in
  priority order and the first one that overflows ends the tooltip (bubble, then counts go first), so
  a Filtering tooltip with every warning on may show no counts. Failure tooltips
  (`tooltip.startupFailed.*`/`tooltip.gaveUp`, хвиля 13b) were written for the old 63-unit limit and
  name only the cause and the menu item; the full reason is in `service.log`.
- **A refused request's reason stays in the language it failed in** (T-280). The card's own sentence
  ("Could not apply: …") re-translates on a locale switch, the `error.reason.*` text inside it does not
  until the next action; pinned by `smoke.js`.
