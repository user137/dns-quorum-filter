# Security

Threat model summary, hard constraints, and dependency-vetting table. Full reasoning behind each
item lives in `SPEC.md` — this file tracks the current state, `SPEC.md` explains why.

## Threat model (summary — see SPEC.md §"Наскрізні вимоги", §2, §8.1 for full reasoning)

- **Other accounts on the same PC (security review 2026-11-28, T-307).** Windows loopback is shared by
  every logged-on account. Since T-307 the desktop `/admin/*` answers only the install owner: a 32-byte
  install token in that user's Credential Manager (`admin-token:<hash>`, DPAPI-bound to the user), sent as
  `Bearer` by the tray and watcher, and browser sessions the tray opens with a one-time code (60 s, single
  use, ≤ 4 live; session 12 h, ≤ 8, SHA-256 digests in memory only). Every gated request also needs a
  loopback `Host` and, on writes, a same-origin `Origin` (DNS rebinding). Still open to other accounts:
  `/dns-query` and `/health` (their queries land in the owner's query log), and the shared
  `[limits] max_concurrent_connections` on the port, which another account can exhaust — DNS for the
  owner then stops until those connections close. Separately, the cert staging copy in the shared
  `%SystemRoot%\Temp` gets a random 128-bit name and is created with `create_new`, so another account
  can't pre-create it and swap in its own CA; a thumbprint re-check afterwards only confirms our cert
  landed.

- **Local DoH cert compromise** — the largest single attack surface in the project. Mitigated by
  using a single self-signed leaf certificate on `127.0.0.1` (never a local CA): a compromised
  private key spoofs localhost only, not arbitrary domains; since T-308 the leaf is also limited to TLS server use
  (KeyUsage `digitalSignature`, EKU `serverAuth` — not code signing). See SPEC.md §2. **Current storage
  posture (T-67, 2026-08-31):** the private key is held in the OS secret store — Windows
  Credential Manager via `keyring-core` + `windows-native-keyring-store` (`key_store.rs`), keyed on an entry name derived
  from the app-data directory (`dns-quorum-filter` / `doh-tls-private-key:<sha1(dir)[..8]>`) so a
  scratch/isolated instance never collides with the real one. Only the public `cert.pem` is on
  disk. A pre-T-67 install's plaintext `key.pem` is picked up once by
  `cert::migrate_legacy_key_into_store` (decode → store → zero-and-unlink the file), keeping the
  existing trusted cert. `windows-native-keyring-store` contains the Win32 FFI, so
  `dnsqb-service`'s crate-wide `#![forbid(unsafe_code)]` stays intact. The two-phase `icacls.exe`
  ACL helpers went out with the last plaintext secret file when **T-163** moved the MaxMind
  credentials into the OS store too — nothing this crate writes to disk is secret any more.
  macOS Keychain / Linux Secret Service: a store per OS added in `key_store` by **T-71** (no
  build/test access here).
- **MaxMind account id + license key (T-80 / T-163).** The opt-in MaxMind GeoLite2 advanced mode's
  credentials are held in the OS secret store (`key_store::maxmind_credentials_entry`,
  `maxmind-credentials:<sha1(dir)[..8]>`) as a small JSON blob — the same `keyring-core` primitive as
  the TLS key, resolved once at startup and refreshed at runtime (T-163). A pre-T-163 install's
  plaintext `%LOCALAPPDATA%\dns-quorum-filter\geoip_maxmind.toml` (a dedicated file, never a table
  in `resolver_config.toml` — see `geoip_credentials.rs`'s module doc for why) is migrated once by
  `geoip_credentials::migrate_legacy_credentials_file` (parse → store → zero-and-unlink), then the
  file is gone. Leak surface while in memory / in transit is closed by: `LicenseKey`'s redacting
  `Debug` + no `Display` / no `Serialize`; the download using an `Authorization: Basic` header,
  never a URL query parameter; `reqwest` 0.13 stripping `Authorization` on the cross-host redirect
  to Cloudflare R2 (verified in the vendored `redirect.rs`); and every MaxMind `reqwest::Error`
  being mapped to a coarse label, never logged via `Display`.
- **Opt-in encrypted on-disk stores (T-146/T-97/Батч 4.5 T-108/T-138).** Four files, all off by
  default, all `XChaCha20Poly1305` via `encrypted_file.rs`, all `%LOCALAPPDATA%\dns-quorum-filter`:
  `query-log/d<day>.enc` per-UTC-day segments (browsing history, T-291; formerly one
  `query-log.enc`, folded in and deleted on first start) / `cache.enc` (which domains resolved, `Allow` only) /
  `zone-removals.enc` (the T-108 lazy-hygiene overlay — which registrables quorum already
  blocked) share one `persistence-key` Credential Manager entry (`FileKind` in the AEAD header
  keeps them distinct); `personal-zone.enc` (which sites *this specific user* visits often/
  regularly, T-138) uses its own, deliberately **separate** `personal-zone-key` entry — a higher
  privacy tier than the other three, so a compromised shared key can't also unlock the
  per-user browsing-frequency profile. No admin route/toggle for any of the four (hand-edit
  `resolver_config.toml` only) — each gets a passive `/admin/ui` indicator while its flag is on.
  Same orphan-file handling for all four: a missing key with a file present renames it aside
  (`.orphaned-<unix_ts>`) rather than overwriting or attempting recovery.
- **~~Tauri IPC boundary (webview → Rust backend)~~ — historical, the channel no longer exists
  (T-149, SPEC.md "Відкриті питання" п.13, DECISIONS.md).** `crates/dnsqb-ui` is deleted; no
  process embeds a webview or exposes Rust functions to JS via `#[tauri::command]` anymore. The
  underlying principle (explicit allowlisted surface, no raw internal structs exposed, four test
  categories not one smoke test — SPEC.md §8.1) carries forward to the admin HTTP channel below,
  not lost with the removal.
- **Admin HTTP channel (browser/tray → `dnsqb-service`, loopback, T-52/T-149)** — the exposed route
  set is a structural allowlist, not just documentation: `dispatch::ROUTES` is the actual table
  `serve()` dispatches from (checked before the handler-selection `match`), so a path/method pair
  not listed there can never reach a handler no matter what arm a future `match` edit adds
  (T-59, verified empirically — an unlisted arm added to the `match` without a `ROUTES` entry stays
  unreachable; `serve_matches_the_documented_admin_route_allowlist` fails if `ROUTES` itself drifts
  from its own hand-written expected copy). Every one of the 20 `POST /admin/*` routes
  requires `Content-Type: application/json` (`dispatch::content_type_is_json`) as its CSRF
  defense (since T-307 the desktop gate adds a same-origin `Origin` check on writes and the
  owner's token or session) — enforced per route by `every_json_post_route_rejects_a_missing_or_wrong_content_type`,
  which iterates `ROUTES` itself, so a new POST route is covered without editing the test: not a
  CORS-simple content type, so a cross-origin write forces a preflight this service never
  answers. (`POST /dns-query` is the one POST outside this gate; it accepts only
  `application/dns-message` (RFC 8484), also not CORS-simple. The preflight-free path is `GET
  /dns-query?dns=`, which carries no `Origin`/`Sec-Fetch-Site` check: whether a foreign page can
  time the cache through it, or write the query log / verdict cache / personal-zone counters, is
  ARCH-14, `review/arch/04-SECURITY.md` — measured 2026-10-06: every tested browser asks for Local
  Network Access first and sends nothing without it; decided 2026-11-14 to document, not gate, see
  DECISIONS.md and KNOWN-LIMITATIONS.md.) Every field these routes accept, with the sink it reaches and the
  test that pins it, is tabulated in the T-270 injection audit (`review/QA-FIX-PLAN.md`, wave 0). DNS-rebinding is closed independently by the leaf cert's narrow SAN set
  (`127.0.0.1`/`::1`/`localhost` only, T-48), and since T-307 also by the desktop gate's loopback
  `Host` check. `POST /admin/reset` (T-149) reloads
  both on-disk TOML files and clears the cache + query log — a malformed file on disk fails closed
  (500, live state untouched), never a partial apply. **`POST /admin/shutdown` (T-149) is the
  highest blast-radius route on this whole channel** — it terminates the entire `dnsqb-service`
  process (a graceful drain via `hyper_util::server::graceful::GracefulShutdown`, never
  `std::process::exit`). What the browser does next depends on its DoH mode: Chrome in `secure`
  mode fails hard (no resolution at all, QA rows `I-*-dead-doh`), an automatic/fallback mode
  silently drops to system DNS, unfiltered (SPEC.md "Відкриті питання" п.10). `dnsqb-watcher`
  (Фаза 3, shipped) respawns a service it finds dead within its 5/600 s restart budget — measured
  ≈37 s in the 0.8.0 QA pass — so a shutdown from anyone but the watcher itself is an outage, not
  a stop. The only shipped caller is the watcher (`dnsqb-watcher/src/main.rs`), on seeing
  `quit.flag` (tray «Вийти з DNS Quorum Filter», behind a confirm dialog); the tray's pause no
  longer touches this route at all — it writes `stop.flag`, and the running service serves the
  unfiltered baseline itself (`pause_watch`). Reachable only from this same loopback-only,
  CSRF-gated, cert-pinned channel. `GET /admin/events` (T-277, the `/admin/ui` push stream) is
  read-only like `GET /admin/status` and carries no CSRF gate for the same reason; each frame is a
  closed topic name plus a version counter, or the status DTO `GET /admin/status` already returns —
  never a domain name. At most 4 streams at once (`503` past that; each holds a connection-gate
  permit for its lifetime), and every stream ends on `/admin/shutdown`. The embedded web UI (`GET /admin/ui`, T-149) ships `Content-Security-Policy: default-src
  'self'; frame-ancestors 'none'` — the latter specifically to keep the page from becoming
  iframe-able/clickjackable once T-49 installs the cert and the current incidental
  untrusted-cert protection against framing goes away.
- **Upstream DoH providers and DNS wire format** — parsed via `hickory-dns`, not a hand-rolled
  parser, specifically because this is historically the highest-CVE-density code class in C-based
  DNS software.
- **GeoIP / top-sites data feeds** — binary blobs that influence blocking decisions; atomic
  replacement is gated on TLS + checksum verification before swapping in a new file (SPEC.md §3.5).
  T-80's MaxMind advanced mode fetches a Basic-auth'd `.tar.gz` from `download.maxmind.com` and
  extracts the `.mmdb` member in memory (`tar` crate, read-only, bounded) before the same atomic
  swap; a `.tar.gz.sha256` sidecar is verified opportunistically (present mismatch → hard fail,
  absent → the TLS + gzip-CRC + structural-parse fallback). **T-226(б), 2026-09-12: the
  fresh-install default GeoIP source is now `sapics/ip-location-db`'s `user-country`** (a bare
  `.mmdb`, no gzip/tar wrapper), chosen over the originally-proposed GeoLite2 mirror after research
  found that mirror's underlying data requires MaxMind's prior written consent to redistribute
  (`maxmind.com/en/geolite/eula`) — a real legal risk `user-country` avoids entirely, since it's
  built directly from the public RIR delegated-stats files/BGP routing archives it's licensed
  PDDL (public domain) for. Its sha256 sidecar is confirmed to genuinely exist (published under a
  separate `checksum` release tag, verified this session to match a live download exactly) — a
  stronger integrity story than the merely-opportunistic DB-IP/MaxMind sidecars, though still
  wired the same opportunistic-fetch/hard-fail-on-mismatch way in code. `GeoipSource::DbIpLite`'s
  code is kept, not deleted, but is no longer selectable by any config field or route — a cheap
  revert path, not a live option; an upgraded install's already-on-disk DB-IP file still serves
  (and still gets `DatabaseSource::DbIpLite`'s classification/attribution) until its first
  successful `user-country` refresh replaces it. See DECISIONS.md 2026-09-12 for the full
  reasoning.
- **Local-name forwarder (T-305 batch 4)** — `[local_forwarder]` sends names under the operator's
  suffixes to a LAN DNS server in plain text, unfiltered. Bounded by validation, not trust: the
  server must be a non-public IP literal (no name to resolve through ourselves, no internet hop),
  never our own loopback :53; a suffix may not be a public suffix (bare IDN TLDs included) or
  `localhost`/`invalid`/`onion`. Replies: random ID, an OS-chosen (randomised ephemeral) source port on a connected socket, the
  question must match, AD is cleared; 64 forwards in flight at most, 4 s each. Neither the suffixes nor the
  server appear in errors or logs.
- **Server edition, supervised mode (T-305 batch 5, unreleased)** — only in a build with the `server` cargo
  feature, which no workspace crate or release workflow enables: a desktop build refuses `--supervised`/
  `--data-dir` (exit 64), and siblings are spawned with no arguments (test). No server artifact is published
  until batch 5b is finished. The DoH port serves only `/dns-query` and `/health`; `/admin/*` is a separate
  `127.0.0.1` listener (`[admin] port`) where every request passes, in order: a closed route table (unknown →
  sign-in required, desktop-only routes and `/admin/local/*` → 404), a loopback `Host`/authority (both present
  must agree, no userinfo, one header), for a write an absent or exactly same-origin `Origin` (`null` refused),
  then a Bearer session (argon2id password; 15 min idle / 8 h; only a write extends it; an event stream ends
  within 10 s of its session). The browser setup link (`admin setup-link`) is issued only over the local admin
  channel (the 0600 Unix socket, or the Windows Server pipe), printed to the terminal, valid 10 minutes, consumed only once a password is saved, voided by any password
  save, never logged. Hashing, the file write and the in-memory swap finish together even if the request is dropped,
  and every answer on the admin port is `Cache-Control: no-store`. Off
  Windows there is no OS secret store: keys are read only from systemd credentials in an absolute
  `$CREDENTIALS_DIRECTORY` (≤ 4096 bytes each, never written or deleted by us — a delete of a present one is an
  error), the TLS key is `tls-key.pem` in the data directory (PKCS#8 PEM, written owner-only 0600 through a
  temporary file; readable by others → a warning; one that doesn't fit `cert.pem` → a new pair; unreadable or not PKCS#8 →
  startup fails and neither file is touched), and `trust_store` returns `Unsupported` without spawning anything. The
  CLI only talks to the running service over the Unix admin socket (Windows Server: the named pipe below) with a
  10 s limit; it creates no file and takes no lock in the data directory, so running it as root leaves nothing the
  service account can't open. A new data directory is 0700 and the instance lock 0600 (a readable lock lets
  any account `flock` it and keep the service from starting); a pre-existing shared directory is warned about.
- **Windows Server service (T-305 batch 7b, unreleased)** — the same binary under the SCM as the virtual account
  `NT SERVICE\dnsqb-service` (no password, no rights beyond its own), installed by an administrator's script.
  The data directory `%ProgramData%\dns-quorum-filter` is created first, before the binary is copied or the service
  exists, in one call with its final access list (SYSTEM and Administrators full; the service SID modify on what is
  inside but on the directory itself no delete, so it cannot rename it and leave a link in its place; inheritance
  off; owner Administrators), so there is no moment an ordinary account could plant a file or link in it. An
  existing one is accepted only with exactly that owner and list and is never repaired: an ordinary account can
  create a directory there but cannot make Administrators its owner, so a planted one, a link (also one whose
  target is gone), or one that inherits is refused before anything changes. The service is created disabled and
  may start only once it runs as its own account; a failed install removes it again. The service itself never
  creates the directory: missing or a link, it does not start (it does not check the owner or list itself —
  KNOWN-LIMITATIONS.md). Purge refuses while any process still runs as the
  service and removes links without following them (each directory is checked again just before it is entered). The
  service does not use Credential Manager (an administrator could not clean the virtual account's vault): the TLS
  key is `tls-key.pem` in that directory, persistence keys and MaxMind are unavailable. The admin channel is a
  named pipe, not a port: `\\.\pipe\dnsqb-admin-<128-bit random>`, a new name per start, written to the data
  directory for the CLI (not a secret: any local account can list pipe names — the protection is the pipe's
  access list and the pinned TLS certificate below); local clients only; the first instance is created
  with `first_pipe_instance` (an existing pipe of that name fails the start) and a new instance is always waiting
  before a connected one is handed off, so the name is never free for an impostor while the service runs; the
  default pipe access list gives write access to SYSTEM, Administrators and the service only (CI checks the list
  and that a standard user is refused). TLS runs inside the pipe with the DoH certificate and the CLI pins
  `<data-dir>\cert.pem`, so a pipe taken over after the service stops cannot answer as it. At most 4
  connections, 10 s for the handshake and the headers (a local account that keeps reopening it for reading can
  hold all 4 and keep the CLI out — not reach the service). The
  local routes (password, setup link) and the audit line (`(pipe)`) are those of the Unix socket. The SCM
  dispatcher is the project's only `unsafe` (the `windows-service` macro), confined to the `dnsqb-winsvc` crate.
- **LAN listeners (T-305 batch 6, server edition, unreleased)** — the first non-loopback bind. Plain DNS
  on port 53, and since T-312 optional DoH/DoT ports (`/admin/*`, `/health` and the desktop DoH port stay on
  `127.0.0.1`), only under `--supervised`, only on
  `[lan] listen` addresses that are private unicast (never a wildcard). Every datagram and connection passes a
  `SourceGate` before the in-flight cap, decoding or any other state: the source (IPv4-mapped unwrapped) must be in
  `allow_from` — mandatory, no default, each prefix wholly inside a private block — else a datagram gets no
  answer and a TCP connection is closed right after the kernel's handshake (a scan still sees 53/tcp open); then
  a per-source token bucket (100/s, burst 200 per IPv4 address or IPv6 address, plus 1000/s, burst 2000 per IPv6
  /64 so a host rotating its address gains nothing; fixed 4096-slot tables keyed by `RandomState`, so a
  spoofed-source flood costs O(1) per packet and no memory); TCP at most 4 connections per source and 16 per
  IPv6 /64, every query charged to the same buckets. The answer to an allowed but spoofed source is still bounded by that bucket and by
  the UDP size cap (512 without OPT, 1232 with), the amplification ceiling. ANY is answered minimally (RFC 8482),
  AXFR/IXFR refused (batch 1).
- **LAN DoH/DoT (T-312)** — a network TLS listener. Admission happens before TLS: the same `SourceGate` (ACL,
  per-source connection cap shared with TCP 53, and one query token per connection, so handshakes are rate-limited
  like queries), then one 64-connection limit for all LAN TLS listeners, then the handshake deadline. The LAN DoH
  channel serves `/dns-query` only (anything else 404; `/admin/*` and `/health` never mount there), costs a token
  per request (`429`, stream only), caps HTTP/2 at 16 streams and closes a connection after the idle deadline
  without a request and at 10 minutes — hyper's HTTP/2 has no idle timeout of its own, and PINGs only catch a dead
  peer. Own certificate and key (`lan-cert.pem`, `lan-tls-key.pem` 0600, file only — never the OS secret store),
  self-signed leaf, not a CA, IP SANs only, own CN so the desktop's certificate removal/rotation never touches it;
  `cert.pem` (pinned by the CLI and `AdminClient`) is unchanged by LAN address changes. An invalid key file stops
  startup instead of being replaced. TLS hides queries from the Wi-Fi; responses are padded (RFC 8467) when asked.
  Log lines for failed handshakes and connections are throttled (one LAN client could otherwise write one per
  connection).
- **Browser silent DoH-fallback** — open, not fully closed: if `dnsqb-service` errors or times out,
  the browser may silently fall back to system DNS, bypassing quorum entirely with no built-in
  mitigation in the current design (SPEC.md, Відкриті питання, п.10).

## Hard constraints (see SPEC.md §"Наскрізні вимоги" for the full list)

- Desktop edition listens only on loopback (`127.0.0.1`, and `::1` for plain DNS on port 53, T-305) — never
  `0.0.0.0`. A network bind exists only in the server edition and needs both the command-line flag
  (`--supervised`) and a `[lan]` table — a config field alone never binds, and the desktop build refuses the table —
  and only with a mandatory source ACL of private prefixes, dropped silently on deny, per-source rate limits, ANY
  answered minimally (RFC 8482) and AXFR/IXFR refused — never an open resolver (amplification). `/admin/*` stays loopback-only on servers
  too, behind server-mode admin authentication: the CLI authenticates by OS identity (Unix socket / named pipe),
  the browser by an app-own argon2id password with a `Host`/`Origin` check — never the OS account password
  (DECISIONS.md 2026-11-28). This separates admins from other local accounts only; root/SYSTEM and code running
  as the service account stay all-powerful.
- `#![forbid(unsafe_code)]` in every crate where possible; any `unsafe` needs an explicit
  justification comment.
- Domain names live only in the in-memory ring buffer by default; disk persistence of the query log
  is opt-in and must be encrypted via platform secure storage. Diagnostic/service logs never contain
  domain names.
- Elevated privileges only once, for the one-time trust-store install/uninstall step — the main
  process runs as a normal user, never with standing elevated privileges.
- CI must run `cargo audit` (known CVEs) and `cargo deny` (license/duplicate checks) as required
  steps, not optional ones. A CodeQL SAST scan (`.github/workflows/codeql.yml`, language `rust`,
  `build-mode: none`) runs on every push/PR — its alerts are triaged and fixed in the same pass,
  not left open because the other gates are green (T-101).
- Reproducible builds / signed release binaries — the app installs a trusted certificate into the
  system, so binary trust is as security-critical as the certificate itself. Built (Батч 3.7,
  T-100/T-102/T-103): pinned toolchain + tracked `Cargo.lock` + `--locked` everywhere +
  `/Brepro` + `codegen-units = 1`, verified by a blocking CI job that clean-builds twice in
  different paths and compares SHA-256 (proven on the pinned toolchain + `windows-latest` runner
  image; a different Windows SDK could change `link.exe` output — untested). A third party on the
  same toolchain/SDK can rebuild a tag's source and confirm the unsigned binaries byte-for-byte. **CI signing is `test-signed` with an ephemeral certificate —
  not trusted; production trust comes only from Microsoft Store re-signing the MSIX at
  publication** (a real cert can be supplied as the `CODESIGN_PFX` secret to sign strictly
  instead). The `v*`-tag release job re-proves reproducibility before it publishes a **draft**
  release; a human publishes it. T-313: the server edition is in the release too — the Windows Server binary
  (`ci.yml` `repro` and `release.yml` `repro-gate` rebuild it twice; since the T-313 review `repro-gate` also
  compares those builds with the hashes `build-sign` recorded before signing, so the claim covers the shipped
  files) and the Linux musl binaries (built twice in two paths in
  `release.yml`, `--remap-path-prefix` + `-ffile-prefix-map`); the `.deb`/`.rpm`/`.msix`/`.zip` containers carry
  file times and are not reproducible. One `SHA256SUMS` covers every release file, and each file gets a GitHub
  build provenance attestation (`actions/attest`, Sigstore; SLSA Build L2 — a GitHub-hosted runner, not an
  isolated builder), checked with `gh attestation verify --signer-workflow … --source-ref refs/tags/<tag>`.
  From 1.0.0, Linux packages are also served from a signed apt/dnf repository on GitHub Pages
  (`user137/dns-quorum-filter-packages`): RSA 4096 key `C1B7 FBD2 2619 C93D 3A29 2ACB C4BA 2F6A 6C61 EC92`, no expiry and no subkey (rpm 4.14 on EL8 does not
  read EdDSA, and a rotated subkey would never reach installed machines); the key lives only in that repository's
  `publish` environment (owner approval per run, own passphrase) and the maintainer's passphrase-protected backups (on their PC and home-lab server, not offline); a run signs nothing that fails
  `SHA256SUMS` or `gh attestation verify --deny-self-hosted-runners` for its tag; each `.rpm` is signed once and
  kept, with its own attestation.
- MSIX packaging (Батч 3.8, T-156) — `runFullTrust`, not an AppContainer sandbox: the app already
  needs ordinary Win32 access outside any package (spawning siblings, `CurrentUser\Root`,
  Credential Manager), and grants no capability beyond that (no hidden MITM/proxy — this is a DoH
  filter the browser is explicitly pointed at). The `.msix` signature must match `<Identity
  Publisher>` exactly (`packaging/pack-msix.ps1` derives both from one `-Publisher` value, never
  two literals). **The sideload trust certificate is a *different* certificate from the one the
  running app installs for `127.0.0.1` DoH traffic** — trusting one does not trust the other, and
  the two must never be conflated in operator-facing instructions. Sideloading needs the cert in
  `Cert:\LocalMachine\TrustedPeople` specifically (`Cert:\CurrentUser\...` → `0x800B0109`; no
  checked store → `0x800B010A`; `\LocalMachine\Root` alone insufficient — T-178), which requires
  an elevated session — a real (if one-time, install-only) elevation cost this project's "no
  persistent elevated privileges" principle doesn't otherwise carry. `packaging/Trust-TestCert.ps1`
  (shipped beside the `.msix`) performs exactly that one write and nothing else: it refuses any
  cert whose subject isn't `CN=dns-quorum-filter` or that lacks the Code Signing EKU, so it can't
  be repurposed to trust an arbitrary certificate, and `-Remove` reverses it for the T-70 flow.
- **T-70 residual risk, MSIX-specific**: MSIX has no uninstall-time code hook at all — the OS just
  deletes the package's files, nothing runs afterward. `local_state::remove_all` (tray "Повністю
  видалити"; `/admin/ui`'s danger-zone card only asks the tray, хвиля 14) is therefore an **in-app,
  user-triggered** action
  that must run *before* the package is removed, not an automatic cleanup step. If a user removes
  the app from Windows Settings without running it first, the trusted certificate and Credential
  Manager secrets are left behind — the same class of bug as any other left-behind trusted cert,
  but not structurally preventable under MSIX's model. Stated, not silently assumed away.
  Since хвиля 14 no admin route removes anything: `POST /admin/request-remove-all` can at most
  make the running tray show its native confirm (and only within 30 s of the request), so a local
  process that passes the CSRF gate gets a dialog, not a wipe.

## Dependency vetting

When a crate is added, add a row here **before merging**, not after. This table is a
**current-state snapshot**, not a log — `cargo audit` and `cargo deny` run clean on every CI
push (see CLAUDE.md's Commands section), which already re-verifies every row on every commit,
so "clean as of DATE" is not restated per crate. Full historical detail (exact advisory IDs,
which batch/task added a crate, the date it was checked) lives in `git blame` and each task's
own note in `TASKS-DONE.md` — not duplicated here. A row states only what's still true and
actionable today: why this crate over an alternative, where its `unsafe` (if any) lives, and
any accepted risk that isn't obvious from the crate's name.

| Crate | Why this one (not an alternative) | `unsafe` / accepted risk |
|---|---|---|
| `hickory-proto` 0.26.1 | Avoids a hand-rolled DNS wire-format parser — historically the highest-CVE-density code class in C-based DNS software | — (past DNSSEC-validation CVEs are fixed in this version) |
| `tokio` 1.53.1 | Async runtime for concurrent upstream queries | — |
| `reqwest` 0.13.4 | `rustls` backend avoids a system OpenSSL dependency (a stated stack constraint); `json` (T-52, admin DTOs) and `stream` (T-75, bounded GeoIP download) added later | — |
| `futures-util` 0.3.34 | Only `FuturesUnordered`/`StreamExt`, not the full `futures` crate | — (historical `Mutex`-soundness advisories don't apply — that type isn't used here) |
| `tracing` 0.1.44 + `tracing-subscriber` 0.3.23 | Diagnostic-only logging; `error_kind()` deliberately avoids a raw error's `Display` (`reqwest::Error`'s message embeds the request URL, i.e. the domain) | `tracing-subscriber`'s RUSTSEC-2025-0055 (ANSI-escape log injection) has an affected range that does **not** include 0.3.23 — checked specifically, not just "clean at add time" |
| `moka` 0.12.16 | Per-entry TTL via its `Expiry` trait (SPEC §4) | — |
| `serde` + `serde_json` | Admin-channel DTO layer | — |
| `tempfile` (dev) | RAII cleanup in `overrides.rs`'s load tests | dev-only, never shipped |
| `parking_lot` 0.12.5 | `std`-backed `RwLock` for the query-log ring buffer — no `.await` is ever held under this lock, so a `tokio::sync::RwLock` would only add overhead | — |
| `rcgen` 0.14.9 | `aws_lc_rs` feature, not the default `ring` — avoids a second crypto implementation in the binary; `IsCa::ExplicitNoCa`, not the `NoCa` default — encodes "not a CA" directly in the cert's bytes, provable rather than assumed | `zeroize` feature only wipes the key on an explicit call, no `ZeroizeOnDrop` — best-effort |
| `x509-parser` (dev) | Empirically decodes `rcgen`'s DER output rather than trusting its docs | dev-only |
| `zeroize` 1.9.0 | Wraps private-key bytes in memory (`Zeroizing<Vec<u8>>`) | **Best-effort only, not a guarantee** — by the time `.zeroize()` runs the bytes may already be in the OS page cache or swap; no test asserts an actual wipe |
| `rustls` 0.23.43 | Always `builder_with_provider(aws_lc_rs::default_provider())`, never the plain `builder()` — otherwise the resolved crypto provider silently depends on whatever `rustls` features are active anywhere else in the dependency graph | — |
| `aws-lc-sys` 0.44.0 (← `aws-lc-rs` 1.18.0 ← `rcgen` + `rustls` + `rustls-webpki`) | Not a chosen crate — the transitive C-crypto backend behind the `aws_lc_rs` feature picked for `rcgen`/`rustls` (over `ring`, to avoid a second crypto impl in the binary). Links into all three `.exe`s. `ring` is **not** in the ship graph (`cargo tree -e no-dev --target x86_64-pc-windows-msvc -i ring` → nothing) | **The largest `unsafe` C surface in the shipped binary** (vendored AWS-LC via C + generated bindings). Accepted: it is the crypto core `rustls` has no pure-Rust production alternative for, first-party `#![forbid(unsafe_code)]` is intact, and the alternative (`ring`) is the same class of risk. Vetted at each `Cargo.lock` bump like any other dep |
| `hyper` 1.11.0 | The DoH listener's HTTP implementation (T-143) | — |
| `hyper-util` 0.1.20 | `server-graceful` for drain-on-shutdown; the `auto` builder negotiates HTTP/1.1 vs 2 per connection — a self-signed leaf cert doesn't always get ALPN h2 | — |
| `tokio-rustls` 0.26.4 | Standard `tokio` integration for `rustls` | — |
| `http` 1.5.0 | The shared `Request`/`Response` types `hyper` itself is built on | — |
| `http-body-util` 0.1.5 | `Limited::new` wraps a request body **before** `.collect()` — bounds the allocation itself, not just a length check on an already-fully-collected body (SPEC §8.1) | — |
| `bytes` 1.12.1 | Response bodies for the DoH listener | — |
| `toml` 1.1.4 | Replaced `serde_json` for on-disk config (T-145, comment support). `overrides.toml`'s parse-error variant deliberately carries **no** `toml::de::Error` payload — its `Display` echoes the offending input line, which is a domain name; `resolver_config.toml`'s variant keeps only `ParseLocation` (error kind + line/column) since T-252 — a custom provider URL can carry an account id, and serde's `message()` echoes values too | **Neither file's content reaches a log line** |
| `tray-icon` 0.26.0 (+`muda` 0.21) | Same publisher as the removed `tauri` row — replaced the Tauri-based UI (T-149). Bumped from 0.21.3 (T-253): before 0.24.2 every `NOTIFYICONDATAW` left `cbSize` zeroed, so the shell read it as the V1 struct and cut every tooltip to 63 characters, hiding all status suffixes. No API change on our side; the extra lockfile crates (`dirs` 7, `png` 0.18) are Linux/macOS-only — `cargo tree --target x86_64-pc-windows-msvc -i` empty — and `keyboard-types` 0.8 comes in via `muda` | — |
| `tao` 0.37.3 | Owns the tray's main thread (`EventLoop::run` never returns) — the admin-status poll runs on its own OS thread instead | — |
| `softbuffer` 0.4.8 (T-229, `default-features = false`) | Paints the browser-nudge popup's pre-rendered static image onto a second `tao` window created on the same event loop — the only alternative that avoided this was a Windows balloon tip, rejected because `tray-icon` 0.21 doesn't expose the private `uID` its own icon registered under, so attaching a balloon to it needs a second `Shell_NotifyIcon` registration (a new dependency either way, plus either hand-rolled `unsafe` FFI or a heavier GUI-toolkit crate). Its own default features (`kms`/`x11`/`wayland` + dlopen variants) are Linux-only windowing backends, irrelevant on this Windows-only target, hence disabled | No `unsafe` in this crate's own code — `softbuffer`'s public API is fully safe; the `SharedWindow` newtype in `nudge_popup.rs` only delegates already-safe `HasWindowHandle`/`HasDisplayHandle` trait methods, `forbid(unsafe_code)` intact. Pulled `bytemuck`/`objc2-io-surface`/`objc2-quartz-core` into `Cargo.lock` (its disabled `kms`/macOS features) — confirmed **lockfile-only, never compiled for this target** (`cargo tree -e no-dev --target x86_64-pc-windows-msvc -i <crate>` → empty for all three; only `softbuffer` itself appears), same lockfile-only reasoning the old `keyring` row had, not a new live liability |
| `rfd` 0.15.4 | `default-features = false` — the Linux-only XDG-portal backend never enters the tree on this Windows-only target | Backs the confirm dialog on the channel's highest-blast-radius action ("Зупинити фільтрацію") — a real security-UX role, not cosmetic |
| `proptest` 1.11.0 (dev) | `default-features = false` excludes `fork`/`timeout` — no process-spawning transitive deps | dev-only; the real property tests: `overrides::parse_pattern`, `wire::decode_wire_message`, a fuzz pass over `/admin/config` POST bodies, and the `ROUTES`-driven `serve_never_panics_on_arbitrary_input_for_any_documented_route` (every route not in `FUZZ_EXCLUDED_ROUTES`, `/dns-query` POST included) |
| `maxminddb` 0.31.0 (+`ipnetwork`) | `default-features = false` — no `mmap`/`simdutf8`/`unsafe-str-decode`; reads the whole DB into an owned `Vec<u8>` instead | Keeps `#![forbid(unsafe_code)]` true for this crate's usage with no exception needed |
| `flate2` 1.1.9 | `miniz_oxide` backend — pure Rust, no C toolchain, same `forbid(unsafe_code)` reasoning as `maxminddb` | — |
| `sha1` 0.10.7 | Verifies the DB-IP `.sha1` sidecar — chosen to match what db-ip.com actually publishes, not for collision resistance | Threat model here is cross-host consistency, not a resourced adversary |
| `sha2` 0.10.9 | Same role for MaxMind's `.sha256` sidecar, and (T-226(б)) `user-country`'s `.sha256` sidecar — a genuinely confirmed one, not merely opportunistic | — |
| `tar` 0.4.46 (+`filetime`) | Read-only, in-memory `.tar.gz` extraction — no path is ever built from an archive entry, so there's **no path-traversal surface**. Chosen over a hand-rolled tar parser for the same reason as `hickory-proto`: untrusted network input into a hand-written parser | — |
| `keyring-core` 1.0.0 + `windows-native-keyring-store` 1.1.0 (Windows only; until T-313 through `keyring` 4.2.0) | The single boundary storing five secrets — the TLS key, MaxMind credentials, the shared persistence key, (Батч 4.5) the separate personal-zone key, and (T-307) the desktop admin install token. `key_store` installs the Windows store as `keyring-core`'s default once, as `keyring`'s `v1` module did, so entry names are unchanged | `unsafe` Win32 FFI is contained in `windows-native-keyring-store`, `forbid(unsafe_code)` intact. `keyring` was dropped (T-313, user decision 2026-12-27) because its required `v1` feature put the Linux Secret Service stores (`zbus`, `secret-service`, …) into `Cargo.lock`: never compiled here, but `cargo audit` reads the whole lockfile and RUSTSEC-2026-0724 (`zbus`) reddened CI — the liability this row used to warn about. Both crates were already in the tree; no new crate. |
| `sysinfo` 0.39.6 (+`ntapi`→`winapi` 0.3.9, `windows` 0.62 family) | The one caller: `verify_pid_alive` — PID+exe-identity check before a watchdog restart (§7.1 #3) | `unsafe` FFI is contained in `ntapi`/`windows-*`, `forbid(unsafe_code)` intact. **This is the same FFI stack §7.1 #2 *rejected* for the `single-instance` guard crate (which had a trivial safe lock-file alternative) — accepted here because no such alternative exists for a process-*identity* check.** The asymmetry is the decision, not an oversight. Links into `dnsqb-service` though only `dnsqb-watcher` calls it (§7.1 #6, accepted). |
| `chacha20poly1305` 0.11.0 (+`aead`/`poly1305`/`universal-hash`/`chacha20`/`cipher`) | Pure Rust, no C toolchain — chosen over promoting `aws-lc-rs` (user decision, 2026-09-03). Sole use: `encrypted_file::{seal,open}` for the four opt-in encrypted stores — query log, cache, the T-108 zone-removal overlay, and (Батч 4.5) the personal learned zone | SIMD `unsafe` contained in `chacha20`/`poly1305`, `forbid(unsafe_code)` intact. `chacha20` was pinned off a yanked 0.10.1 to 0.10.2 via `cargo update` — a real fixed issue, not hypothetical. |
| `argon2` 0.6.0 (+`blake2` 0.11, `password-hash`/`phc` 0.6, `base64ct`), **server feature only** (T-305 batch 5b) | RustCrypto (`RustCrypto/password-hashes`, ~100M downloads, 0.6.0 released 2026-08-27); argon2id is the RFC 9106 / OWASP first choice for passwords, pure Rust like `chacha20poly1305`. Sole use: `admin_auth` — the server edition's browser password, m=64 MiB t=3 p=4, one hash at a time. Default features off: the salt comes from our own `getrandom` call | SIMD `unsafe` contained in `argon2`/`blake2`, `forbid(unsafe_code)` intact. A stored hash is accepted only with exactly these parameters, so a planted file cannot make a sign-in allocate gigabytes. Not in the MSIX build; `deny.toml` checks all features so it stays inside the gate. |
| `windows-service` 0.8.1 (+`widestring` 1.2.1), **server feature, Windows only** (T-305 batch 7b), in the separate crate `dnsqb-winsvc` | Mullvad (`mullvad/windows-service-rs`, MIT/Apache-2.0, ~3M downloads, 0.8.1 released 2026-05-08); the established safe wrapper over the service-control-manager API (`StartServiceCtrlDispatcherW`, `RegisterServiceCtrlHandlerExW`, `SetServiceStatus`). Sole use: running the server edition as the Windows service `dnsqb-service` — dispatcher, Stop/Shutdown handler, status reports. Reuses the `windows-sys` 0.61 already in the graph | Its `define_windows_service!` macro expands an `unsafe` block (turning SCM's argument array into strings) into the calling crate, so it is invoked only in `dnsqb-winsvc`, one `#[allow(unsafe_code)]` module; `dnsqb-service` keeps `forbid(unsafe_code)` and calls a safe `run`. Not in the MSIX build |
| `getrandom` 0.3 | Promoted transitive→direct; its one call site draws the 24-byte `XChaCha20Poly1305` nonce | **A `fill` failure returns an `Rng` error and the flush is abandoned — never a zero or predictable fallback nonce** (nonce reuse under a fixed key breaks Poly1305 authentication and leaks the XOR of the plaintexts) |
| `embed-resource` 3.0.11 (**build-dep**; +`vswhom`/`vswhom-sys`/`winreg` on the msvc target, `memchr` on gnu) | T-177 — embeds the app icon + `VERSIONINFO` into the three `.exe`s so they are identifiable in Task Manager, not bare names. Chosen over `winresource`: it emits `cargo:rustc-link-arg-bins` (per-executable, non-propagating), whereas `winresource` on the gnu toolchain emits a `rustc-link-lib` that leaks the `dnsqb-service` resource into the tray/watcher binaries and collides with theirs | Runs only at build time, never linked into a shipped binary. `unsafe` FFI (`vswhom-sys` — locates the Windows SDK's `rc.exe`) executes on the build host only; `#![forbid(unsafe_code)]` in every shipped crate but `dnsqb-winsvc` (its own row) is intact. Each `build.rs` writes a generated `.rc` to `OUT_DIR` and panics on a `Failed` compile — a resource-compiler-less contributor build degrades to a `cargo:warning`, CI (with `rc.exe`) produces the real thing |
| `winreg` 0.55.0 (T-227, `[target.'cfg(windows)'.dependencies]`, `dnsqb-service`) | Callers: `startup_task::read_startup_task` (T-243, хвиля 3 — one DWORD `State` under `HKCU\…\AppModel\SystemAppData\<PFN>\DnsqbWatcherStartup`; the PFN comes from the exe's install-dir name and is validated against the MSIX character sets before it enters the path, a non-package dir → no read) and `install_region::detect_system_region`, reading `HKCU\Control Panel\International\Geo`'s `Name` value (confirmed present and holding a 2-letter ISO code on this dev box) to suggest a matching rating-filter zone. Chosen over calling `GetUserDefaultGeoName` directly via the `windows` crate — that function is `unsafe fn` and this project's crates carry `#![forbid(unsafe_code)]`, which cannot be locally `#[allow]`-ed around; `sys-locale` was also considered and rejected — it wraps `GetUserPreferredUILanguages` (UI display language), not the region setting, so a user running Windows in a non-native display language would get the wrong country from it. Already present pre-T-227 as a `embed-resource` build-dep on this target (row above) — this is its first appearance as a **direct runtime** dependency (`cargo tree -e no-dev --target x86_64-pc-windows-msvc -i winreg` now prints `dnsqb-service`, not empty), and reuses the same `windows-sys` 0.59.0 already pulled by `rfd` (no new duplicate version per `cargo deny check`) | `unsafe` Win32 registry FFI is contained in `winreg` itself, `forbid(unsafe_code)` intact in every crate of this project but `dnsqb-winsvc` (its own row). Read-only, one key, one value, `.ok()?` on every fallible step — absent key/value, wrong type, or non-2-letter content all fold to `None` (a UX nicety, never a required signal, so no error path is worth surfacing) |
| `sys-locale` 0.3.2 (T-151 Батч 5.5, `dnsqb-tray`; **T-235 Батч 5.6 promoted it to `dnsqb-service` too**) | Sole caller: `i18n::detect_locale`/`cli_help::detect_locale` — OS-display-language auto-detect (no manual switcher in either the tray or `--help`). This is exactly the signal T-227's `winreg` row above rejected it for (UI display language, not region) — the opposite need here, so that earlier rejection doesn't apply; picking it over hand-rolling `GetUserDefaultLocaleName` avoids a second `unsafe extern "system"` FFI surface in a `forbid(unsafe_code)` crate. `dnsqb-service`'s own `cli_help` module needed the exact same OS-language signal as the tray's `--help` text is shared across all three binaries (T-235's own design: one dictionary, not three) | Zero further crates in its own dependency tree on this target (`cargo tree -p sys-locale` prints only itself) — no new duplicate-version or license-allowlist entries. Read-only OS query, one `Option<String>` result; `detect_locale`'s own post-processing (split/lowercase/lookup) is pure and has no fallible external call of its own to fail loudly on |

Crates that are planned but not yet pinned to a version are tracked in `SPEC.md` §"Технічний
стек" / `CLAUDE.md` §"Stack" — that's design-time rationale, not a substitute for this
table once a version actually lands in `Cargo.lock`.
