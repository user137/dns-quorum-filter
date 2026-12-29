//! T-67 / T-163: this crate's secrets in platform secure storage instead of
//! plaintext files on disk (SPEC.md §2: "Приватний ключ — у платформному secure
//! storage … **ніколи не plaintext-файлом поруч із конфігом**"; the ACL-locked
//! plaintext files were the explicitly-tracked MVP fallback, "технічний борг …
//! а не дефолт назавжди"). Five secrets go through here (the fifth, T-307's
//! desktop admin install token, [`admin_token_entry`]): the local `DoH`
//! listener's TLS private key (T-67, [`tls_key_entry`]), the optional
//! `MaxMind GeoLite2` download credentials (T-163, [`maxmind_credentials_entry`]),
//! the symmetric key for the opt-in encrypted on-disk persistence
//! (T-146, [`persistence_key_entry`] / [`load_or_create_persistence_key`] —
//! the query log, the verdict cache at T-97, and the T-108 zone-removal
//! overlay at Батч 4.5), and the *separate* symmetric key for the personal
//! learned rating-filter zone (T-138, Батч 4.5,
//! [`personal_zone_key_entry`] / [`load_or_create_personal_zone_key`]) — a
//! deliberately distinct key from the persistence one, because that store's
//! privacy tier is higher (it encodes which sites this specific user visits
//! often, not just an already-opted-in feature's operational state).
//!
//! **The persistence key is created exactly once.** [`load_or_create_persistence_key`]
//! mints it on first run and reads it back on every run after; nothing
//! rotates or re-mints it while a stored copy exists. That "exactly once"
//! rests on `watchdog::instance::acquire` (SPEC.md §7.1) guaranteeing a
//! single live `dnsqb-service` — two concurrent processes could otherwise
//! both see "no key" and race to store different ones.
//!
//! This is the crate's single boundary to the OS secret store — the only
//! module that names [`keyring_core`]. The store is Windows Credential Manager
//! (DPAPI-backed) through `windows-native-keyring-store`, installed once as
//! `keyring_core`'s default ([`entry`]) — what the `keyring` crate's `v1` module
//! did, without the macOS/Linux stores it also pulled in (T-313). The `unsafe`
//! FFI stays entirely inside `windows-native-keyring-store`, and this crate's
//! `#![forbid(unsafe_code)]` is untouched. macOS/Linux: T-71 adds their store
//! here.
//!
//! **Entry names are derived from the app-data directory, not fixed constants.**
//! A Credential Manager entry is per-Windows-user and machine-global — it does
//! *not* live under `%LOCALAPPDATA%`. Running an isolated `dnsqb-service.exe`
//! with `LOCALAPPDATA` pointed at a scratch directory (this project's standard
//! verification technique) would otherwise make that instance read and
//! overwrite the real install's stored secrets, and two instances would fight
//! over one entry. A short SHA-1 of the directory path gives every install —
//! real or scratch — its own stable entries with no operator bookkeeping.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;

#[cfg(windows)]
use keyring_core::Entry;
use zeroize::Zeroizing;

/// The `keyring` "service" component, shared by every entry this crate creates.
#[cfg(windows)]
const KEY_STORE_SERVICE: &str = "dns-quorum-filter";

/// Whether Credential Manager could be installed as `keyring_core`'s default
/// store; set up on the first [`entry`] call.
#[cfg(windows)]
static STORE_READY: std::sync::LazyLock<bool> =
    std::sync::LazyLock::new(|| match windows_native_keyring_store::Store::new() {
        Ok(store) => {
            keyring_core::set_default_store(store);
            true
        }
        Err(err) => {
            tracing::warn!(error = %err, "Windows Credential Manager is unavailable");
            false
        }
    });

/// The Credential Manager entry `user` under [`KEY_STORE_SERVICE`]; every
/// store call goes through here, so the store is always installed first.
#[cfg(windows)]
fn entry(user: &str) -> Result<Entry, keyring_core::Error> {
    if !*STORE_READY {
        return Err(keyring_core::Error::NoDefaultStore);
    }
    Entry::new(KEY_STORE_SERVICE, user)
}

/// T-305 batch 7b: the server edition on Windows keeps its secrets as Linux
/// does (the TLS key a file in the data directory, the other keys only from
/// a credential), never in Credential Manager. The service runs as a virtual
/// account whose credential store an administrator can't see or clear, so
/// removing the data directory must remove every secret. Set once, at the
/// start of a supervised run, before any key is read.
#[cfg(all(windows, feature = "server"))]
static SERVER_FILES: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Switches this process to the server edition's file-backed secrets.
#[cfg(all(windows, feature = "server"))]
pub(crate) fn use_server_files() {
    SERVER_FILES.store(true, std::sync::atomic::Ordering::SeqCst);
}

#[cfg(all(windows, feature = "server"))]
fn server_files() -> bool {
    SERVER_FILES.load(std::sync::atomic::Ordering::SeqCst)
}

/// The TLS key is the file `tls-key.pem` (off Windows, and the server
/// edition on Windows), not a credential-store entry: an operator-visible
/// file is never silently replaced, and goes to disk before `cert.pem`.
pub(crate) fn tls_key_is_file() -> bool {
    #[cfg(all(windows, feature = "server"))]
    {
        server_files()
    }
    #[cfg(all(windows, not(feature = "server")))]
    {
        false
    }
    #[cfg(not(windows))]
    {
        true
    }
}

/// Serializes every test that touches the real OS credential store, across all
/// modules (`key_store`, `geoip_credentials`, `dispatch`, `tls`). The Windows
/// Credential Manager backend is not safe for concurrent add/read/delete from
/// one process even on distinct entries — a parallel run intermittently sees a
/// just-written secret as absent. Each such test takes this lock on its first
/// line and holds it (RAII drop order puts it last, after any per-test cleanup
/// guard). Not `#[cfg(test)]`-gated behind a feature; it is only referenced
/// from `#[cfg(test)]` code.
#[cfg(test)]
pub(crate) static STORE_TEST_GUARD: parking_lot::Mutex<()> = parking_lot::Mutex::new(());

/// A fresh temp app-data dir for a test that reaches the real credential
/// store. Holds [`STORE_TEST_GUARD`] for its lifetime and, on `Drop` — panic
/// path included (T-265) — deletes every entry this module derives from the
/// dir, then removes the dir and only then releases the lock.
#[cfg(test)]
pub(crate) struct StoreTestDir {
    dir: tempfile::TempDir,
    _guard: parking_lot::MutexGuard<'static, ()>,
}

#[cfg(test)]
impl StoreTestDir {
    pub(crate) fn new() -> Self {
        let guard = STORE_TEST_GUARD.lock();
        let Ok(dir) = tempfile::tempdir() else {
            panic!("must be able to create a temp dir");
        };
        Self { dir, _guard: guard }
    }

    pub(crate) fn path(&self) -> &Path {
        self.dir.path()
    }
}

#[cfg(test)]
impl Drop for StoreTestDir {
    fn drop(&mut self) {
        for entry in [
            tls_key_entry(self.path()),
            maxmind_credentials_entry(self.path()),
            persistence_key_entry(self.path()),
            personal_zone_key_entry(self.path()),
            admin_token_entry(self.path()),
        ] {
            // Best-effort: a panic here would mask the real test failure.
            let _ = delete_secret(&entry);
        }
    }
}

/// Errors from the OS credential store, other than "no such entry" (which every
/// function below maps to `Ok(None)` / `Ok(())` before it can reach here).
#[derive(Debug, thiserror::Error)]
pub enum KeyStoreError {
    /// The OS credential store rejected the operation — backend unavailable,
    /// access denied, an ambiguous match.
    ///
    /// The wrapped [`keyring_core::Error`]'s `Display` describes *store access*
    /// failures; it never carries a domain name or query string the way
    /// [`reqwest::Error`] does (CLAUDE.md's "no domain names in service logs"
    /// gotcha). Keeping the real payload is therefore both safe and genuinely
    /// useful for diagnosing a Credential Manager failure — do **not**
    /// "harmonise" this into a payload-free variant by analogy with
    /// `overrides::InvalidReason` / `OverrideError::Parse`, which redact domain
    /// text that this type structurally cannot contain.
    #[cfg(windows)]
    #[error("OS credential store error: {0}")]
    Backend(#[from] keyring_core::Error),
    /// No secret store for this edition here (T-305 batch 5; the server
    /// edition on Windows, batch 7b): a key can only be read from a systemd
    /// credential ([`load_secret`]), never stored.
    #[cfg(any(not(windows), feature = "server"))]
    #[error(
        "no secret store for the server edition here; on Linux supply the key as a systemd \
         credential (LoadCredential=, see SERVICES.md)"
    )]
    Unavailable,
    /// A systemd credential file exists but can't be read.
    #[cfg(any(not(windows), test, feature = "server"))]
    #[error("cannot read the systemd credential: {0}")]
    Credential(#[source] std::io::Error),
    /// A systemd credential larger than any secret this crate keeps.
    #[cfg(any(not(windows), test, feature = "server"))]
    #[error("the systemd credential is larger than {MAX_CREDENTIAL_BYTES} bytes")]
    CredentialTooLarge,
    /// The TLS key file (`tls-key.pem`, off Windows) can't be read or
    /// written.
    #[cfg(any(not(windows), test, feature = "server"))]
    #[error("cannot read or write the TLS key file: {0}")]
    KeyFile(#[source] std::io::Error),
    /// The TLS key file is not one PKCS#8 PEM private key of at most
    /// 16 KiB. Payload-free: the file holds key material.
    #[cfg(any(not(windows), test, feature = "server"))]
    #[error("the TLS key file is not a PKCS#8 private key")]
    KeyFileInvalid,
    /// A delete of a secret that comes from a systemd credential.
    #[cfg(any(not(windows), test, feature = "server"))]
    #[error("the secret is a systemd credential; remove it from the service unit instead")]
    CredentialReadOnly,
    /// The OS RNG failed while generating a new persistence key
    /// ([`load_or_create_persistence_key`]). No key is written; the caller
    /// leaves persistence disabled for the run rather than fall back to a
    /// weak or fixed key.
    #[error("the OS random number generator failed while generating the persistence key")]
    Rng,
    /// The stored persistence key is not 32 bytes — the credential-store
    /// entry was truncated or overwritten by something else. Treated as
    /// unusable rather than padded or guessed.
    #[error("the stored persistence key has an unexpected length")]
    MalformedKey,
}

/// The `keyring` "user" component for the secret named by `prefix` in the
/// install rooted at `app_data_dir` — `<prefix>:<8-byte app-data-dir hash,
/// hex>`. See the module documentation for why this is path-derived rather than
/// constant, and [`crate::paths::app_data_dir_hash`] for the hash itself and
/// how the path is normalized before hashing.
fn entry_name(prefix: &str, app_data_dir: &Path) -> String {
    format!("{prefix}:{}", crate::paths::app_data_dir_hash(app_data_dir))
}

/// Credential-store entry holding the local `DoH` listener's TLS private key
/// (T-67) for the install rooted at `app_data_dir`.
pub(crate) fn tls_key_entry(app_data_dir: &Path) -> String {
    entry_name("doh-tls-private-key", app_data_dir)
}

/// The TLS key's file in the data directory off Windows (T-305 batch 5b,
/// DECISIONS.md 2026-12-25): there is no OS secret store, and a per-run key
/// would change the certificate an operator pinned on every restart.
#[cfg(any(not(windows), test, feature = "server"))]
pub(crate) const TLS_KEY_FILE: &str = "tls-key.pem";

/// A P-256 PKCS#8 key is ~240 bytes of PEM.
#[cfg(any(not(windows), test, feature = "server"))]
const MAX_TLS_KEY_FILE_BYTES: u64 = 16 * 1024;

/// The TLS private key (PKCS#8 DER) of the install at `app_data_dir`, or
/// `Ok(None)` if none is kept yet: the OS secret store on Windows, else
/// `tls-key.pem`.
///
/// # Errors
///
/// A store failure ([`load_secret`]); off Windows an unreadable or invalid
/// key file.
pub(crate) fn load_tls_key(
    app_data_dir: &Path,
) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    #[cfg(all(windows, not(feature = "server")))]
    {
        load_secret(&tls_key_entry(app_data_dir))
    }
    #[cfg(all(windows, feature = "server"))]
    {
        if server_files() {
            read_tls_key_file(&app_data_dir.join(TLS_KEY_FILE))
        } else {
            load_secret(&tls_key_entry(app_data_dir))
        }
    }
    #[cfg(not(windows))]
    {
        read_tls_key_file(&app_data_dir.join(TLS_KEY_FILE))
    }
}

/// Keeps `pkcs8_der` as the install's TLS private key, replacing any other
/// (see [`load_tls_key`] for where).
///
/// # Errors
///
/// A store failure ([`store_secret`]); off Windows a failed write.
pub(crate) fn store_tls_key(app_data_dir: &Path, pkcs8_der: &[u8]) -> Result<(), KeyStoreError> {
    #[cfg(all(windows, not(feature = "server")))]
    {
        store_secret(&tls_key_entry(app_data_dir), pkcs8_der)
    }
    #[cfg(all(windows, feature = "server"))]
    {
        if server_files() {
            write_tls_key_file(&app_data_dir.join(TLS_KEY_FILE), pkcs8_der)
        } else {
            store_secret(&tls_key_entry(app_data_dir), pkcs8_der)
        }
    }
    #[cfg(not(windows))]
    {
        write_tls_key_file(&app_data_dir.join(TLS_KEY_FILE), pkcs8_der)
    }
}

/// Reads a key file written by [`write_tls_key_file`]. Missing is `Ok(None)`.
/// Readable by other accounts is a warning, not a refusal: refusing would
/// replace the certificate an operator trusts, and the mode is theirs to fix.
#[cfg(any(not(windows), test, feature = "server"))]
pub(crate) fn read_tls_key_file(path: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::PrivateKeyDer;
    use std::io::Read;
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(KeyStoreError::KeyFile(err)),
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file
            .metadata()
            .map_err(KeyStoreError::KeyFile)?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            tracing::warn!(
                "{} is readable by other accounts (mode {:o}); chmod 600 it",
                path.display(),
                mode & 0o777
            );
        }
    }
    let mut pem = Zeroizing::new(Vec::with_capacity(
        usize::try_from(MAX_TLS_KEY_FILE_BYTES + 64).unwrap_or_default(),
    ));
    file.take(MAX_TLS_KEY_FILE_BYTES + 1)
        .read_to_end(&mut pem)
        .map_err(KeyStoreError::KeyFile)?;
    if u64::try_from(pem.len()).map_or(true, |len| len > MAX_TLS_KEY_FILE_BYTES) {
        return Err(KeyStoreError::KeyFileInvalid);
    }
    match PrivateKeyDer::from_pem_slice(&pem) {
        Ok(PrivateKeyDer::Pkcs8(der)) => Ok(Some(Zeroizing::new(der.secret_pkcs8_der().to_vec()))),
        _ => Err(KeyStoreError::KeyFileInvalid),
    }
}

/// Writes `pkcs8_der` as a `PRIVATE KEY` PEM, owner-only
/// ([`crate::paths::write_private_atomic`]).
#[cfg(any(not(windows), test, feature = "server"))]
pub(crate) fn write_tls_key_file(path: &Path, pkcs8_der: &[u8]) -> Result<(), KeyStoreError> {
    use base64::Engine as _;
    // Sized up front so neither buffer reallocates and leaves an unwiped copy.
    let encoded_len = pkcs8_der.len().div_ceil(3) * 4;
    let mut encoded = Zeroizing::new(String::with_capacity(encoded_len));
    base64::engine::general_purpose::STANDARD.encode_string(pkcs8_der, &mut encoded);
    let mut pem = Zeroizing::new(String::with_capacity(encoded_len + encoded_len / 64 + 64));
    pem.push_str("-----BEGIN PRIVATE KEY-----\n");
    for line in encoded.as_bytes().chunks(64) {
        // Base64 output is ASCII, so every 64-byte chunk is valid UTF-8.
        pem.push_str(std::str::from_utf8(line).map_err(|_| KeyStoreError::KeyFileInvalid)?);
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    crate::paths::write_private_atomic(path, pem.as_bytes()).map_err(KeyStoreError::KeyFile)
}

/// Credential-store entry holding the optional `MaxMind GeoLite2` download
/// credentials (T-163) for the install rooted at `app_data_dir`.
pub(crate) fn maxmind_credentials_entry(app_data_dir: &Path) -> String {
    entry_name("maxmind-credentials", app_data_dir)
}

/// Credential-store entry holding the 32-byte symmetric key for the opt-in
/// encrypted on-disk persistence (T-146) for the install rooted at
/// `app_data_dir`.
pub(crate) fn persistence_key_entry(app_data_dir: &Path) -> String {
    entry_name("persistence-key", app_data_dir)
}

/// Credential-store entry holding the 32-byte symmetric key for the personal
/// learned rating-filter zone (T-138, Батч 4.5) for the install rooted at
/// `app_data_dir`. Deliberately a separate entry from
/// [`persistence_key_entry`] — see the module docs.
pub(crate) fn personal_zone_key_entry(app_data_dir: &Path) -> String {
    entry_name("personal-zone-key", app_data_dir)
}

/// Credential-store entry holding the desktop's install token (T-307): 32
/// random bytes the tray and the watcher send to reach `/admin/*`. In the
/// owner's credential store, not a file: the app-data folder can inherit
/// read access for other accounts. The server edition has none — its admin
/// channels authenticate otherwise.
pub(crate) fn admin_token_entry(app_data_dir: &Path) -> String {
    entry_name("admin-token", app_data_dir)
}

/// The install token as sent (base64url, 43 characters), minting and storing
/// one when there is none. A stored value of the wrong length is replaced:
/// the token is re-mintable (a holder of the old one only fails until it
/// reads the new one), unlike a key that seals data.
///
/// # Errors
///
/// [`KeyStoreError::Rng`], or the store's own error from [`load_secret`] /
/// [`store_secret`].
pub(crate) fn load_or_create_admin_token(
    app_data_dir: &Path,
) -> Result<Zeroizing<String>, KeyStoreError> {
    let entry = admin_token_entry(app_data_dir);
    if let Some(existing) = load_secret(&entry)? {
        if let Ok(bytes) = <[u8; 32]>::try_from(existing.as_slice()) {
            let bytes = Zeroizing::new(bytes);
            return Ok(crate::admin_session::encode_token(&bytes));
        }
        tracing::warn!("the stored admin token is malformed; replacing it");
    }
    let mut bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(bytes.as_mut_slice()).map_err(|_| KeyStoreError::Rng)?;
    store_secret(&entry, bytes.as_slice())?;
    Ok(crate::admin_session::encode_token(&bytes))
}

/// The install token for a client, without minting one: `None` before the
/// service first ran, and where there is no credential store (the server
/// edition, which needs none).
///
/// # Errors
///
/// The store's own error from [`load_secret`].
pub(crate) fn load_admin_token(
    app_data_dir: &Path,
) -> Result<Option<Zeroizing<String>>, KeyStoreError> {
    let Some(existing) = load_secret(&admin_token_entry(app_data_dir))? else {
        return Ok(None);
    };
    Ok(<[u8; 32]>::try_from(existing.as_slice())
        .ok()
        .map(|bytes| crate::admin_session::encode_token(&Zeroizing::new(bytes))))
}

/// The persistence key plus a one-shot signal for a key/ciphertext mismatch.
pub struct PersistenceKey {
    /// The 32-byte `XChaCha20Poly1305` key, wiped on drop.
    pub key: Zeroizing<[u8; 32]>,
    /// `true` when no stored key was found **and** a persisted ciphertext
    /// file already exists on disk. The freshly minted `key` cannot decrypt
    /// that file, so the caller must move it aside (rename to
    /// `<name>.orphaned-<timestamp>`) rather than let the next flush
    /// overwrite it — see [`load_or_create_persistence_key`].
    pub orphaned_ciphertext: bool,
}

impl std::fmt::Debug for PersistenceKey {
    /// Never prints the key bytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistenceKey")
            .field("key", &"<redacted 32 bytes>")
            .field("orphaned_ciphertext", &self.orphaned_ciphertext)
            .finish()
    }
}

/// Copies a stored secret into a fixed 32-byte key, rejecting any other
/// length rather than padding or truncating.
fn key_from_secret(bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, KeyStoreError> {
    if bytes.len() != 32 {
        return Err(KeyStoreError::MalformedKey);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    // `bytes.len() == 32` is checked immediately above - provable from the
    // line, not from a caller invariant.
    key.copy_from_slice(bytes);
    Ok(key)
}

/// Returns the install's persistence key, minting and storing one on first
/// run. `ciphertext_present` is whether a persisted ciphertext file already
/// exists on disk — used only to set [`PersistenceKey::orphaned_ciphertext`]
/// when a key has to be freshly minted despite a file already being there
/// (Credential Manager cleared, or the app-data directory copied to another
/// Windows account). Idempotent once a key exists: every later run reads the
/// same bytes back (see the module docs on the "exactly once" invariant).
///
/// # Errors
///
/// [`KeyStoreError::Backend`] for a credential-store failure other than a
/// missing entry; [`KeyStoreError::Rng`] if the OS RNG fails while minting a
/// new key (persistence must then stay disabled for the run — never a
/// fallback key); [`KeyStoreError::MalformedKey`] if a stored key is not
/// exactly 32 bytes.
pub fn load_or_create_persistence_key(
    app_data_dir: &Path,
    ciphertext_present: bool,
) -> Result<PersistenceKey, KeyStoreError> {
    load_or_create_symmetric_key(&persistence_key_entry(app_data_dir), ciphertext_present)
}

/// Returns the install's personal-zone key (T-138, Батч 4.5), minting and
/// storing one on first run — same idempotent "exactly once" invariant and
/// error/orphan semantics as [`load_or_create_persistence_key`], just a
/// separate entry (see the module docs for why).
///
/// # Errors
///
/// Same as [`load_or_create_persistence_key`].
pub fn load_or_create_personal_zone_key(
    app_data_dir: &Path,
    ciphertext_present: bool,
) -> Result<PersistenceKey, KeyStoreError> {
    load_or_create_symmetric_key(&personal_zone_key_entry(app_data_dir), ciphertext_present)
}

/// Shared mint-or-read core for both symmetric-key entries above — kept as
/// one function rather than duplicated per entry, since this is exactly the
/// place where a copy-paste divergence (RNG failure handling, key-length
/// validation) would be a real security bug, not a stylistic nit.
fn load_or_create_symmetric_key(
    entry: &str,
    ciphertext_present: bool,
) -> Result<PersistenceKey, KeyStoreError> {
    if let Some(existing) = load_secret(entry)? {
        return Ok(PersistenceKey {
            key: key_from_secret(&existing)?,
            orphaned_ciphertext: false,
        });
    }
    let mut key = Zeroizing::new([0u8; 32]);
    // A failing OS RNG aborts key creation - never a zero or fixed key.
    getrandom::fill(key.as_mut_slice()).map_err(|_| KeyStoreError::Rng)?;
    store_secret(entry, key.as_slice())?;
    Ok(PersistenceKey {
        key,
        orphaned_ciphertext: ciphertext_present,
    })
}

/// Store `bytes` under `entry`, overwriting any existing value — so this is
/// also the rotation / credentials-update write path.
///
/// # Errors
///
/// Returns [`KeyStoreError::Backend`] if the OS credential store rejects the
/// write (e.g. the secret exceeds the platform's per-entry size limit — for
/// Windows Credential Manager, `CRED_MAX_CREDENTIAL_BLOB_SIZE` = 2560 bytes;
/// this project's ECDSA P-256 key DER is ~121 bytes and its `MaxMind`
/// credentials JSON blob is ~60).
#[cfg(windows)]
pub(crate) fn store_secret(entry: &str, bytes: &[u8]) -> Result<(), KeyStoreError> {
    #[cfg(feature = "server")]
    if server_files() {
        return Err(KeyStoreError::Unavailable);
    }
    self::entry(entry)?.set_secret(bytes)?;
    Ok(())
}

/// No secret store here: nothing can be kept (see [`KeyStoreError::Unavailable`]).
#[cfg(not(windows))]
pub(crate) fn store_secret(_entry: &str, _bytes: &[u8]) -> Result<(), KeyStoreError> {
    Err(KeyStoreError::Unavailable)
}

/// Load the secret stored under `entry`, or `Ok(None)` if the store holds no
/// such entry (first run, or the entry was deleted).
///
/// The returned bytes are wrapped in [`Zeroizing`] so the in-memory copy is
/// wiped on drop.
///
/// # Errors
///
/// Returns [`KeyStoreError::Backend`] for any store failure other than a
/// missing entry.
#[cfg(windows)]
pub(crate) fn load_secret(entry: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    #[cfg(feature = "server")]
    if server_files() {
        return load_credential(entry);
    }
    match self::entry(entry)?.get_secret() {
        Ok(bytes) => Ok(Some(Zeroizing::new(bytes))),
        Err(keyring_core::Error::NoEntry) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// Delete the entry, if it exists. A missing entry is `Ok(())` (idempotent), so
/// an uninstaller, a repeated rotation, or the `MaxMind`-credentials "switch
/// back to DB-IP Lite" route can call this unconditionally.
///
/// # Errors
///
/// Returns [`KeyStoreError::Backend`] for any store failure other than a
/// missing entry.
#[cfg(windows)]
pub(crate) fn delete_secret(entry: &str) -> Result<(), KeyStoreError> {
    #[cfg(feature = "server")]
    if server_files() {
        return delete_named_credential(entry);
    }
    match self::entry(entry)?.delete_credential() {
        Ok(()) | Err(keyring_core::Error::NoEntry) => Ok(()),
        Err(err) => Err(err.into()),
    }
}

/// Off Windows (T-305 batch 5, the server edition): the secret comes from a
/// systemd credential — `$CREDENTIALS_DIRECTORY/<name>`, see
/// [`credential_name`]. No variable, no credential of that name, or an entry
/// with no credential name is `Ok(None)`; the caller then tries to store a
/// fresh secret, gets [`KeyStoreError::Unavailable`], and keeps that feature
/// off for the run. (The TLS key is a file here, [`load_tls_key`].)
///
/// # Errors
///
/// [`KeyStoreError::Credential`] for a relative `$CREDENTIALS_DIRECTORY` or
/// an unreadable file; [`KeyStoreError::CredentialTooLarge`].
#[cfg(not(windows))]
pub(crate) fn load_secret(entry: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    load_credential(entry)
}

#[cfg(any(not(windows), feature = "server"))]
fn load_credential(entry: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    let Some(name) = credential_name(entry) else {
        return Ok(None);
    };
    let Some(dir) = std::env::var_os("CREDENTIALS_DIRECTORY") else {
        return Ok(None);
    };
    read_credential(Path::new(&dir), name)
}

/// The largest credential read: the 32-byte keys and the `MaxMind` JSON blob
/// (~60 bytes) fit many times over.
#[cfg(any(not(windows), test, feature = "server"))]
const MAX_CREDENTIAL_BYTES: u64 = 4096;

/// The systemd credential name for a key-store entry, by its kind (the part
/// of [`entry_name`] before `:`). The TLS key has none: it is a file,
/// `tls-key.pem`.
#[cfg(any(not(windows), test, feature = "server"))]
fn credential_name(entry: &str) -> Option<&'static str> {
    match entry.split_once(':')?.0 {
        "persistence-key" => Some("dnsqb-persistence-key"),
        "personal-zone-key" => Some("dnsqb-personal-zone-key"),
        "maxmind-credentials" => Some("dnsqb-maxmind-credentials"),
        _ => None,
    }
}

/// Reads `dir/name`, at most [`MAX_CREDENTIAL_BYTES`]. A missing file is
/// `Ok(None)`.
#[cfg(any(not(windows), test, feature = "server"))]
fn read_credential(dir: &Path, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, KeyStoreError> {
    use std::io::Read;
    if !dir.is_absolute() {
        return Err(KeyStoreError::Credential(std::io::Error::other(
            "CREDENTIALS_DIRECTORY is not an absolute path",
        )));
    }
    let file = match std::fs::File::open(dir.join(name)) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(KeyStoreError::Credential(err)),
    };
    // Room for the cap plus one probe byte, so the buffer never reallocates
    // and leaves an unwiped copy behind.
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        usize::try_from(MAX_CREDENTIAL_BYTES + 64).unwrap_or_default(),
    ));
    file.take(MAX_CREDENTIAL_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(KeyStoreError::Credential)?;
    if u64::try_from(bytes.len()).map_or(true, |len| len > MAX_CREDENTIAL_BYTES) {
        return Err(KeyStoreError::CredentialTooLarge);
    }
    Ok(Some(bytes))
}

/// Off Windows nothing is stored, but a systemd credential can't be deleted
/// from here either: one that exists is an error, so a "cleared" `MaxMind`
/// login can't silently come back on the next read.
///
/// # Errors
///
/// [`KeyStoreError::CredentialReadOnly`] while the credential exists; the
/// errors of [`load_secret`].
#[cfg(not(windows))]
pub(crate) fn delete_secret(entry: &str) -> Result<(), KeyStoreError> {
    delete_named_credential(entry)
}

#[cfg(any(not(windows), feature = "server"))]
fn delete_named_credential(entry: &str) -> Result<(), KeyStoreError> {
    let dir = std::env::var_os("CREDENTIALS_DIRECTORY");
    delete_credential(dir.as_deref().map(Path::new), entry)
}

#[cfg(any(not(windows), test, feature = "server"))]
fn delete_credential(dir: Option<&Path>, entry: &str) -> Result<(), KeyStoreError> {
    let (Some(dir), Some(name)) = (dir, credential_name(entry)) else {
        return Ok(());
    };
    match read_credential(dir, name)? {
        Some(_) => Err(KeyStoreError::CredentialReadOnly),
        None => Ok(()),
    }
}

/// Truncate `path` in place and overwrite it with zeros, flushing to disk
/// (`sync_all`) before returning. Truncate-in-place (rather than
/// delete-and-recreate) keeps the file's existing restrictive ACL for the
/// short window before it is removed. Bounded at 64 KiB — the pre-migration
/// plaintext files this scrubs (`key.pem`, `geoip_maxmind.toml`) are a few
/// hundred bytes.
///
/// **Best-effort scrub, not a guarantee** (same honesty as the `zeroize`
/// vetting row): it defeats a naive undelete that scrapes freed clusters, but
/// not VSS shadow copies, SSD wear-levelling / TRIM remapping, or a filesystem
/// that had already journalled the original bytes elsewhere.
///
/// # Errors
///
/// Propagates any I/O error from stat/create/write/sync.
pub(crate) fn overwrite_with_zeros(path: &Path) -> io::Result<()> {
    let len = usize::try_from(fs::metadata(path)?.len().min(64 * 1024)).unwrap_or(0);
    let mut file = File::create(path)?;
    file.write_all(&vec![0u8; len])?;
    file.sync_all()
}

/// [`overwrite_with_zeros`] then delete. A bare unlink leaves the secret bytes
/// readable on disk. A failed overwrite is logged but not fatal — the removal
/// is what takes the file off disk regardless.
///
/// # Errors
///
/// Propagates the I/O error from `remove_file` (the overwrite failure is only
/// logged).
pub(crate) fn erase_and_remove(path: &Path) -> io::Result<()> {
    if let Err(err) = overwrite_with_zeros(path) {
        tracing::warn!("could not zero {path:?} before removal: {err}");
    }
    fs::remove_file(path)
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use super::load_or_create_personal_zone_key;
    use super::{
        credential_name, delete_credential, delete_secret, erase_and_remove,
        load_or_create_persistence_key, load_secret, maxmind_credentials_entry,
        overwrite_with_zeros, persistence_key_entry, personal_zone_key_entry, read_credential,
        read_tls_key_file, store_secret, tls_key_entry, write_tls_key_file, KeyStoreError,
        MAX_CREDENTIAL_BYTES, TLS_KEY_FILE,
    };
    use std::path::Path;
    #[cfg(windows)]
    use std::path::PathBuf;

    #[test]
    fn each_kept_secret_has_its_own_credential_name_and_the_tls_key_none() {
        let dir = Path::new("/var/lib/dnsqb");
        assert_eq!(
            credential_name(&persistence_key_entry(dir)),
            Some("dnsqb-persistence-key")
        );
        assert_eq!(
            credential_name(&personal_zone_key_entry(dir)),
            Some("dnsqb-personal-zone-key")
        );
        assert_eq!(
            credential_name(&maxmind_credentials_entry(dir)),
            Some("dnsqb-maxmind-credentials")
        );
        assert_eq!(credential_name(&tls_key_entry(dir)), None);
        assert_eq!(credential_name("persistence-key"), None);
    }

    #[test]
    fn a_credential_is_read_whole_missing_is_none_and_oversized_is_refused() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let key = [7u8; 32];
        let max = usize::try_from(MAX_CREDENTIAL_BYTES).unwrap_or(usize::MAX);
        for (name, bytes) in [
            ("key", key.to_vec()),
            ("max", vec![1u8; max]),
            ("big", vec![1u8; max + 1]),
        ] {
            if let Err(err) = std::fs::write(dir.path().join(name), bytes) {
                panic!("{err}");
            }
        }
        assert!(matches!(
            read_credential(dir.path(), "key"),
            Ok(Some(bytes)) if bytes.as_slice() == key
        ));
        assert!(matches!(
            read_credential(dir.path(), "max"),
            Ok(Some(bytes)) if bytes.len() == max
        ));
        assert!(matches!(
            read_credential(dir.path(), "big"),
            Err(KeyStoreError::CredentialTooLarge)
        ));
        assert!(matches!(read_credential(dir.path(), "absent"), Ok(None)));
        let maxmind = maxmind_credentials_entry(Path::new("/var/lib/dnsqb"));
        assert!(matches!(
            delete_credential(Some(dir.path()), &maxmind),
            Ok(())
        ));
        if let Err(err) = std::fs::write(dir.path().join("dnsqb-maxmind-credentials"), b"{}") {
            panic!("{err}");
        }
        assert!(matches!(
            delete_credential(Some(dir.path()), &maxmind),
            Err(KeyStoreError::CredentialReadOnly)
        ));
        assert!(matches!(delete_credential(None, &maxmind), Ok(())));
        assert!(matches!(
            read_credential(Path::new("relative"), "key"),
            Err(KeyStoreError::Credential(_))
        ));
    }

    #[test]
    fn the_tls_key_file_round_trips_and_is_owner_only() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let path = dir.path().join(TLS_KEY_FILE);
        assert!(matches!(read_tls_key_file(&path), Ok(None)));
        let Ok(key) = rcgen::KeyPair::generate() else {
            panic!("key");
        };
        let der = key.serialize_der();
        if let Err(err) = write_tls_key_file(&path, &der) {
            panic!("write: {err}");
        }
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(text.starts_with("-----BEGIN PRIVATE KEY-----\n"), "{text}");
        assert!(text.lines().all(|line| line.len() <= 64));
        match read_tls_key_file(&path) {
            Ok(Some(read)) => assert_eq!(read.as_slice(), der.as_slice()),
            other => panic!("read back: {other:?}"),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).map(|meta| meta.permissions().mode() & 0o777);
            assert_eq!(mode.ok(), Some(0o600));
        }
    }

    #[test]
    fn a_tls_key_file_that_is_not_one_pkcs8_key_is_refused() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let path = dir.path().join(TLS_KEY_FILE);
        let Ok(key) = rcgen::KeyPair::generate() else {
            panic!("key");
        };
        let certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        let oversized = format!("{}{}", key.serialize_pem(), "#".repeat(20 * 1024));
        for (case, content) in ["not a key", certificate, oversized.as_str()]
            .into_iter()
            .enumerate()
        {
            if let Err(err) = std::fs::write(&path, content) {
                panic!("write: {err}");
            }
            assert!(
                matches!(read_tls_key_file(&path), Err(KeyStoreError::KeyFileInvalid)),
                "case {case}"
            );
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn without_an_os_store_secrets_are_unavailable_and_persistence_is_refused() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let entry = persistence_key_entry(dir.path());
        assert!(matches!(
            store_secret(&entry, b"k"),
            Err(KeyStoreError::Unavailable)
        ));
        // No systemd credential in a test run: nothing to read, and the
        // fresh key below can't be kept.
        if std::env::var_os("CREDENTIALS_DIRECTORY").is_none() {
            assert!(matches!(load_secret(&entry), Ok(None)));
        }
        assert!(delete_secret(&entry).is_ok());
        assert!(matches!(
            load_or_create_persistence_key(dir.path(), false),
            Err(KeyStoreError::Unavailable)
        ));
    }

    /// A distinct `keyring` entry name per test run, so a real dev machine's or
    /// CI session's stored secrets are never touched and parallel tests don't
    /// collide. Deleted by [`ScratchEntry`]'s `Drop`. Also holds
    /// [`super::STORE_TEST_GUARD`] for its lifetime, so credential-store tests
    /// across the whole crate run one at a time (the Windows backend races
    /// under concurrent access even on distinct entries).
    #[cfg(windows)]
    struct ScratchEntry {
        name: String,
        _guard: parking_lot::MutexGuard<'static, ()>,
    }

    #[cfg(windows)]
    impl ScratchEntry {
        fn new(tag: &str) -> Self {
            let guard = super::STORE_TEST_GUARD.lock();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            Self {
                name: format!("test:{tag}:{nanos}:{:?}", std::thread::current().id()),
                _guard: guard,
            }
        }
        fn name(&self) -> &str {
            &self.name
        }
    }

    #[cfg(windows)]
    impl Drop for ScratchEntry {
        fn drop(&mut self) {
            // Best-effort cleanup; a leaked test entry is harmless and a
            // panic here would mask the real test failure.
            let _ = delete_secret(&self.name);
        }
    }

    #[test]
    fn entry_name_is_stable_path_specific_and_normalized() {
        let a = tls_key_entry(Path::new(r"C:\Users\x\AppData\Local\dns-quorum-filter"));
        let b = tls_key_entry(Path::new(r"C:\Users\x\AppData\Local\dns-quorum-filter"));
        let c = tls_key_entry(Path::new(r"C:\scratch\dns-quorum-filter"));
        // Trailing separator + case differ but must not change the entry — the
        // cross-process (service vs. tray) stability guarantee.
        let d = tls_key_entry(Path::new(r"C:\Users\x\AppData\local\dns-quorum-filter\"));
        assert_eq!(a, b, "same path must yield the same entry");
        assert_ne!(a, c, "a different path must yield a different entry");
        assert_eq!(a, d, "case / trailing separator must be normalized away");
        assert!(a.starts_with("doh-tls-private-key:"));
    }

    #[test]
    fn tls_and_maxmind_entries_differ_for_the_same_dir() {
        let dir = Path::new(r"C:\Users\x\AppData\Local\dns-quorum-filter");
        let key = tls_key_entry(dir);
        let creds = maxmind_credentials_entry(dir);
        assert_ne!(key, creds, "the two secrets must not share one entry");
        assert!(creds.starts_with("maxmind-credentials:"));
        // Same dir hash suffix, different prefix.
        assert_eq!(
            key.rsplit(':').next(),
            creds.rsplit(':').next(),
            "both entries are derived from the same normalized path"
        );
    }

    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[test]
    fn round_trips_a_binary_secret() {
        let entry = ScratchEntry::new("round-trip");
        let payload = [0u8, 1, 2, 250, 255, 0, 7];
        if let Err(err) = store_secret(entry.name(), &payload) {
            panic!("store must succeed against the OS credential store: {err}");
        }
        match load_secret(entry.name()) {
            Ok(Some(got)) => assert_eq!(got.as_slice(), payload),
            Ok(None) => panic!("load must return the stored bytes, got Ok(None)"),
            Err(err) => panic!("load must return the stored bytes, got Err({err})"),
        }
    }

    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[test]
    fn set_secret_overwrites_an_existing_entry() {
        let entry = ScratchEntry::new("overwrite");
        if let Err(err) = store_secret(entry.name(), b"first") {
            panic!("first store must succeed: {err}");
        }
        if let Err(err) = store_secret(entry.name(), b"second-value") {
            panic!("overwriting store must succeed: {err}");
        }
        match load_secret(entry.name()) {
            Ok(Some(got)) => assert_eq!(got.as_slice(), b"second-value"),
            Ok(None) => panic!("load must return the overwritten bytes, got Ok(None)"),
            Err(err) => panic!("load must return the overwritten bytes, got Err({err})"),
        }
    }

    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[test]
    fn load_of_an_unknown_entry_is_ok_none_not_err() {
        let entry = ScratchEntry::new("absent");
        match load_secret(entry.name()) {
            Ok(None) => {}
            Ok(Some(_)) => panic!("a missing entry must be Ok(None), got Ok(Some(_))"),
            Err(err) => panic!("a missing entry must be Ok(None), got Err({err})"),
        }
    }

    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[test]
    fn delete_is_idempotent() {
        let entry = ScratchEntry::new("delete");
        if let Err(err) = store_secret(entry.name(), b"x") {
            panic!("store must succeed: {err}");
        }
        if let Err(err) = delete_secret(entry.name()) {
            panic!("first delete must succeed: {err}");
        }
        if let Err(err) = delete_secret(entry.name()) {
            panic!("second delete of a now-absent entry must still be Ok: {err}");
        }
        match load_secret(entry.name()) {
            Ok(None) => {}
            Ok(Some(_)) => panic!("entry must be gone after delete, got Ok(Some(_))"),
            Err(err) => panic!("entry must be gone after delete, got Err({err})"),
        }
    }

    #[test]
    fn overwrite_with_zeros_replaces_every_byte_with_zero() {
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("must be able to create a temp dir: {err}"),
        };
        let path = dir.path().join("secret.bin");
        let original = b"an ACL-locked plaintext secret that must be scrubbed";
        if let Err(err) = std::fs::write(&path, original) {
            panic!("must be able to write the fixture: {err}");
        }
        if let Err(err) = overwrite_with_zeros(&path) {
            panic!("overwrite_with_zeros must succeed: {err}");
        }
        let after = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) => panic!("must be able to read the file back: {err}"),
        };
        assert_eq!(
            after.len(),
            original.len(),
            "length must be preserved (truncate-in-place, then rewrite)"
        );
        assert!(
            after.iter().all(|&b| b == 0),
            "every byte must be zero, got {after:?}"
        );
    }

    #[test]
    fn erase_and_remove_deletes_the_file() {
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("must be able to create a temp dir: {err}"),
        };
        let path = dir.path().join("secret.bin");
        if let Err(err) = std::fs::write(&path, b"secret") {
            panic!("must be able to write the fixture: {err}");
        }
        if let Err(err) = erase_and_remove(&path) {
            panic!("erase_and_remove must succeed: {err}");
        }
        assert!(!path.exists(), "file must be gone after erase_and_remove");
    }

    /// Like [`ScratchEntry`] but for [`load_or_create_persistence_key`], whose
    /// entry name is derived from an app-data *path* (which need not exist on
    /// disk — [`persistence_key_entry`] only hashes the string). `Drop`
    /// deletes the derived credential-store entry.
    #[cfg(windows)]
    struct ScratchPersistDir {
        dir: PathBuf,
        _guard: parking_lot::MutexGuard<'static, ()>,
    }

    #[cfg(windows)]
    impl ScratchPersistDir {
        fn new(tag: &str) -> Self {
            let guard = super::STORE_TEST_GUARD.lock();
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos());
            let dir = PathBuf::from(format!(
                r"C:\scratch\dnsqb-persist-test\{tag}-{nanos}-{:?}",
                std::thread::current().id()
            ));
            Self { dir, _guard: guard }
        }
    }

    #[cfg(windows)]
    impl Drop for ScratchPersistDir {
        fn drop(&mut self) {
            // Best-effort - a leaked test entry is harmless.
            let _ = delete_secret(&persistence_key_entry(&self.dir));
            let _ = delete_secret(&personal_zone_key_entry(&self.dir));
        }
    }

    #[test]
    fn persistence_key_entry_differs_from_the_other_three_and_shares_the_dir_hash() {
        let dir = Path::new(r"C:\Users\x\AppData\Local\dns-quorum-filter");
        let persist = persistence_key_entry(dir);
        let personal = personal_zone_key_entry(dir);
        assert!(persist.starts_with("persistence-key:"));
        assert!(personal.starts_with("personal-zone-key:"));
        assert_ne!(persist, tls_key_entry(dir));
        assert_ne!(persist, maxmind_credentials_entry(dir));
        assert_ne!(persist, personal);
        assert_eq!(
            persist.rsplit(':').next(),
            tls_key_entry(dir).rsplit(':').next(),
            "all four entries derive from the same normalized path hash"
        );
        assert_eq!(persist.rsplit(':').next(), personal.rsplit(':').next());
    }

    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[test]
    fn personal_zone_key_first_run_generates_and_persists_a_key() {
        let scratch = ScratchPersistDir::new("personal-zone-first-run");
        let pk = match load_or_create_personal_zone_key(&scratch.dir, false) {
            Ok(pk) => pk,
            Err(err) => panic!("first run must mint a key: {err}"),
        };
        assert!(!pk.orphaned_ciphertext, "no ciphertext file was present");
        assert!(
            !pk.key.iter().all(|&b| b == 0),
            "a freshly generated key must not be all zeros"
        );
        match load_secret(&personal_zone_key_entry(&scratch.dir)) {
            Ok(Some(stored)) => assert_eq!(stored.len(), 32),
            Ok(None) => panic!("the minted key must be persisted"),
            Err(err) => panic!("reading the minted key back failed: {err}"),
        }
    }

    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[test]
    fn personal_zone_key_and_persistence_key_are_independent_secrets() {
        let scratch = ScratchPersistDir::new("personal-zone-independent");
        let persistence = match load_or_create_persistence_key(&scratch.dir, false) {
            Ok(pk) => pk,
            Err(err) => panic!("persistence key: {err}"),
        };
        let personal = match load_or_create_personal_zone_key(&scratch.dir, false) {
            Ok(pk) => pk,
            Err(err) => panic!("personal-zone key: {err}"),
        };
        assert_ne!(
            persistence.key.as_slice(),
            personal.key.as_slice(),
            "the two secrets must not collide on the same bytes"
        );
    }

    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[test]
    fn first_run_generates_and_persists_a_key() {
        let scratch = ScratchPersistDir::new("first-run");
        let pk = match load_or_create_persistence_key(&scratch.dir, false) {
            Ok(pk) => pk,
            Err(err) => panic!("first run must mint a key: {err}"),
        };
        assert!(!pk.orphaned_ciphertext, "no ciphertext file was present");
        assert!(
            !pk.key.iter().all(|&b| b == 0),
            "a freshly generated key must not be all zeros"
        );
        // It was actually written to the store.
        match load_secret(&persistence_key_entry(&scratch.dir)) {
            Ok(Some(stored)) => assert_eq!(stored.len(), 32),
            Ok(None) => panic!("the minted key must be persisted"),
            Err(err) => panic!("reading the minted key back failed: {err}"),
        }
    }

    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[test]
    fn a_second_call_returns_the_same_key() {
        let scratch = ScratchPersistDir::new("idempotent");
        let first = match load_or_create_persistence_key(&scratch.dir, false) {
            Ok(pk) => pk,
            Err(err) => panic!("first call: {err}"),
        };
        let second = match load_or_create_persistence_key(&scratch.dir, false) {
            Ok(pk) => pk,
            Err(err) => panic!("second call: {err}"),
        };
        assert!(
            first.key.as_slice() == second.key.as_slice(),
            "the second call must return the same stored key bytes"
        );
        assert!(!second.orphaned_ciphertext);
    }

    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[test]
    fn ciphertext_present_with_no_stored_key_signals_an_orphan() {
        let scratch = ScratchPersistDir::new("orphan");
        let pk = match load_or_create_persistence_key(&scratch.dir, true) {
            Ok(pk) => pk,
            Err(err) => panic!("must still mint a key: {err}"),
        };
        assert!(
            pk.orphaned_ciphertext,
            "a ciphertext file with no key must flag the caller to move it aside"
        );
        assert!(
            !pk.key.iter().all(|&b| b == 0),
            "a key must still have been minted"
        );
    }

    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[test]
    fn once_a_key_exists_ciphertext_present_does_not_signal_an_orphan() {
        let scratch = ScratchPersistDir::new("no-orphan-when-key-exists");
        if let Err(err) = load_or_create_persistence_key(&scratch.dir, false) {
            panic!("seed the key: {err}");
        }
        let pk = match load_or_create_persistence_key(&scratch.dir, true) {
            Ok(pk) => pk,
            Err(err) => panic!("second call: {err}"),
        };
        assert!(
            !pk.orphaned_ciphertext,
            "the stored key can decrypt the existing file - not an orphan"
        );
    }

    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[test]
    fn a_stored_key_of_the_wrong_length_is_rejected() {
        let scratch = ScratchPersistDir::new("malformed");
        if let Err(err) = store_secret(&persistence_key_entry(&scratch.dir), b"not thirty-two") {
            panic!("seed a malformed entry: {err}");
        }
        match load_or_create_persistence_key(&scratch.dir, false) {
            Err(KeyStoreError::MalformedKey) => {}
            Ok(_) => panic!("a wrong-length stored key must not be accepted"),
            Err(err) => panic!("expected MalformedKey, got {err}"),
        }
    }
}
