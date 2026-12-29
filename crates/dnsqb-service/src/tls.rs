//! `rustls::ServerConfig` construction from the persisted certificate (T-142)
//! and the private key held in platform secure storage (T-67, [`key_store`]) —
//! the load-vs-regenerate decision `cert::write_cert_and_key_to_app_data`
//! (T-50) explicitly left for "the future listener-wiring caller"
//! ([`load_or_generate_server_config`], which also runs the one-time
//! `key.pem` → credential-store migration). Actual TCP accept / request
//! dispatch (`hyper`, `DoH` GET/POST parsing → `pipeline::handle_query`) is a
//! separate task — this module only produces the TLS material a real listener
//! needs.
//!
//! `cert.pem` is read via `CertificateDer::from_pem_slice` (re-exported by
//! `rustls` itself — confirmed via `rustls`'s `lib.rs`,
//! `pub mod pki_types { pub use pki_types::*; }` — gated on `rustls`'s own
//! `std` feature, which this crate already enables) rather than a separate
//! `pem` crate dependency. The private key comes back from the store as raw
//! PKCS#8 DER (see [`load_server_config_from_dir`] for why the encoding is
//! known, not guessed).
//!
//! Builds every `ServerConfig` via `builder_with_provider(aws_lc_rs::
//! default_provider())`, never the plain `ServerConfig::builder()`. The
//! plain form resolves the process-default crypto provider from whichever
//! `rustls` crypto-backend crate features are enabled across the *whole*
//! dependency graph, and `.expect()`s that resolution to be unambiguous
//! (confirmed by reading `rustls` 0.23.43's own source,
//! `CryptoProvider::get_default_or_install_from_crate_features`) — true
//! today (only `aws_lc_rs` is active in this workspace, confirmed via
//! `cargo tree -f "{p} {f}" -p rustls`), but that's a fact about the current
//! dependency graph, not something this module's own code proves. A future
//! dependency enabling `ring` anywhere in the graph would silently turn that
//! `.expect()` into a runtime panic on the `DoH` server's startup path.
//! Naming the provider explicitly makes this module correct independent of
//! what else the crate graph does — the same "provable from the line
//! itself" standard this project already holds bounds/index checks to.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rcgen::{CertifiedKey, KeyPair};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;

use crate::cert::{self, CertError};
use crate::key_store;

/// Errors producing a [`ServerConfig`] from the local certificate.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// Generating or persisting a fresh certificate failed.
    #[error("failed to generate or persist certificate: {0}")]
    Cert(#[from] CertError),
    /// Reading `cert.pem` back off disk failed.
    #[error("failed to read {path:?}: {source}")]
    Io {
        /// The file that failed to read.
        path: PathBuf,
        /// The underlying OS error.
        #[source]
        source: std::io::Error,
    },
    /// `cert.pem` did not contain a well-formed PEM block of the expected kind.
    #[error("{path:?} is not a valid PEM file: {source}")]
    Pem {
        /// The file that failed to parse.
        path: PathBuf,
        /// The underlying PEM-decode error.
        #[source]
        source: rustls::pki_types::pem::Error,
    },
    /// The OS credential store rejected reading the private key.
    #[error("failed to read the private key from secure storage: {0}")]
    KeyStore(#[from] key_store::KeyStoreError),
    /// `cert.pem` is present but the OS credential store holds no matching
    /// private key — treated as "no usable certificate", so the caller
    /// regenerates (`CertOrigin::Replaced`).
    #[error("cert.pem is present but no private key is stored")]
    NoStoredKey,
    /// `rustls` rejected the certificate/key pair — e.g. the key's
    /// `SubjectPublicKeyInfo` does not match the certificate's.
    #[error("TLS configuration rejected the certificate/key: {0}")]
    Rustls(#[from] rustls::Error),
}

/// Build a [`ServerConfig`] from an in-memory freshly generated cert/key —
/// pure, no filesystem involved. Takes a **shared borrow**: both
/// `cert.der()` and `signing_key.serialize_der()` are non-consuming
/// (confirmed by reading `rcgen` 0.14.9's source), so the caller can still
/// hand the owned `certified_key` to
/// [`cert::write_cert_and_key_to_app_data`] afterward.
pub(crate) fn server_config_from_certified_key(
    certified_key: &CertifiedKey<KeyPair>,
) -> Result<ServerConfig, TlsError> {
    let cert_der = certified_key.cert.der().clone();
    // rcgen 0.14.9's `KeyPair::serialize_der()`/`serialize_pem()` are
    // PKCS#8 (confirmed by reading `key_pair.rs`'s doc comments and its own
    // `PrivatePkcs8KeyDer` `From` impl), never PKCS#1/SEC1 — safe to tag
    // directly here rather than round-tripping through PEM just to let the
    // tag be read back, unlike the on-disk load path below where the file's
    // actual header must be trusted instead of assumed.
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        certified_key.signing_key.serialize_der(),
    ));
    build_server_config(vec![cert_der], key_der, DOH_ALPN)
}

/// ALPN offered on a `DoH` port: h2 preferred, http/1.1 as fallback.
pub(crate) const DOH_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

/// ALPN offered on a `DoT` port (RFC 7858 §3.2, IANA "dot"): a client that
/// offers ALPN without it is refused by rustls (no shared protocol); one that
/// offers none is served.
#[cfg(feature = "server")]
pub(crate) const DOT_ALPN: &[&[u8]] = &[b"dot"];

/// Load `cert.pem` from `dir` and its private key from the OS credential store
/// ([`key_store`], keyed on `dir`), then build a [`ServerConfig`]. `dir` is a
/// parameter (mirrors `paths.rs`'s pure/impure split) so tests can point it at
/// a temp directory — the keyring entry name is derived from it, so a temp
/// `dir` gets its own store entry too. Any missing/unreadable/unparseable
/// `cert.pem`, a missing stored key, or a `rustls` rejection is `Err` — callers
/// decide what "no usable certificate" means; this function doesn't guess.
pub(crate) fn load_server_config_from_dir(dir: &Path) -> Result<ServerConfig, TlsError> {
    let cert_path = dir.join("cert.pem");

    let cert_bytes = std::fs::read(&cert_path).map_err(|source| TlsError::Io {
        path: cert_path.clone(),
        source,
    })?;
    let cert_der = CertificateDer::from_pem_slice(&cert_bytes).map_err(|source| TlsError::Pem {
        path: cert_path,
        source,
    })?;

    let key_bytes = key_store::load_tls_key(dir)?.ok_or(TlsError::NoStoredKey)?;
    // The store always holds PKCS#8 DER: `write_cert_and_key_to_app_data` writes
    // `rcgen`'s `serialize_der()` output, and `migrate_legacy_key_into_store`
    // only accepts a PKCS#8 `key.pem` — so tagging the bytes directly is sound,
    // no PEM-header round-trip needed.
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes.to_vec()));

    build_server_config(vec![cert_der], key_der, DOH_ALPN)
}

/// Shared builder tail for both the fresh-generation and load-from-disk
/// paths — see this module's own doc comment for why the crypto provider is
/// named explicitly (`builder_with_provider`) rather than relying on
/// `ServerConfig::builder()`'s ambient crate-feature resolution.
pub(crate) fn build_server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key_der: PrivateKeyDer<'static>,
    alpn: &[&[u8]],
) -> Result<ServerConfig, TlsError> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key_der)?;
    // Without an ALPN offer, the handshake completes with no protocol
    // selected and a strict client's HTTP/2 negotiation isn't guaranteed to
    // land predictably (T-143) — h2 preferred, http/1.1 as fallback, matching
    // hyper-util's `auto` builder's own ability to serve either.
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok(config)
}

/// Where this run's certificate came from — extracted out of
/// [`load_or_generate_server_config`] as a pure decision so the
/// user-safety-relevant branch (an existing certificate being silently
/// replaced) is provable by a test, not just asserted in a doc comment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CertOrigin {
    /// Loaded — `cert.pem` and the stored key were both present and usable.
    Loaded,
    /// Neither `cert.pem` nor a stored key existed yet — first run.
    GeneratedFirstRun,
    /// `cert.pem` existed but the pair couldn't be used (the stored key was
    /// missing, undecryptable, or didn't match), so a fresh pair was generated
    /// and the old `cert.pem` overwritten. SPEC.md's user-safety principle:
    /// this must be visible, not silent — it could mean a user's T-49 manual
    /// trust-store install is about to be invalidated.
    Replaced,
}

/// `load_succeeded` alone decides `Loaded` vs. not: a load can only succeed if
/// `cert.pem` existed and parsed and the store held a key, so
/// `existing_files_present` (here: `cert.pem` present) only distinguishes the
/// two failure origins.
fn cert_origin(existing_files_present: bool, load_succeeded: bool) -> CertOrigin {
    match (existing_files_present, load_succeeded) {
        (_, true) => CertOrigin::Loaded,
        (true, false) => CertOrigin::Replaced,
        (false, false) => CertOrigin::GeneratedFirstRun,
    }
}

/// Load the certificate persisted at `%LOCALAPPDATA%\dns-quorum-filter\`, or
/// generate and persist a fresh one if none exists or the existing one
/// can't be used (SPEC.md §2; T-50 left this decision to "the future
/// listener-wiring caller" — this is that caller). See [`CertOrigin`] for
/// the decision logging is based on.
///
/// `dir` is the service's data directory (`cert.pem` lives there; the key
/// entry name is derived from it). Not directly unit-tested: its generate
/// branch stores a key in the real OS secret store.
/// [`server_config_from_certified_key`], [`load_server_config_from_dir`],
/// and [`cert_origin`] carry the actual test coverage for the logic this
/// function orchestrates.
///
/// # Errors
///
/// Returns [`TlsError`] if generating/persisting a fresh certificate fails,
/// or `rustls` rejects the resulting certificate/key pair.
pub fn load_or_generate_server_config(dir: &Path) -> Result<ServerConfig, TlsError> {
    // A pre-T-67 install has a plaintext `key.pem`; copy it into the OS
    // credential store once (this does not delete the file). A failure here is
    // not fatal — fall through and regenerate if the load below then can't
    // find a usable key.
    if let Err(err) = cert::migrate_legacy_key_into_store(dir) {
        tracing::warn!("legacy key.pem migration failed, will regenerate if needed: {err}");
    }

    // Where the key is an operator-visible file: one that cannot be read
    // or is not our format stops startup and is left alone, never silently
    // replaced along with the certificate it pins (DECISIONS.md 2026-12-25
    // accepts replacing a mismatched key only).
    if key_store::tls_key_is_file() {
        key_store::load_tls_key(dir)?;
    }
    let existing_files_present = dir.join("cert.pem").exists()
        && key_store::load_tls_key(dir).is_ok_and(|stored| stored.is_some());
    let load_result = load_server_config_from_dir(dir);

    match cert_origin(existing_files_present, load_result.is_ok()) {
        CertOrigin::Loaded => tracing::info!("using existing TLS certificate"),
        CertOrigin::GeneratedFirstRun => {
            tracing::info!("no existing certificate found, generating one (first run)");
        }
        CertOrigin::Replaced => {
            let load_err = load_result.as_ref().err().map(ToString::to_string);
            tracing::warn!("existing certificate could not be used, regenerating: {load_err:?}");
        }
    }

    if let Ok(config) = load_result {
        // The stored key just built a working `ServerConfig` against `cert.pem`,
        // so any leftover plaintext `key.pem` (freshly migrated, or stale from
        // an aborted earlier run) is now provably redundant — erase it. On the
        // regenerate path below, `key.pem` is deliberately left as a recovery
        // artifact; the next successful start discards it.
        cert::discard_legacy_key_file(dir);
        Ok(config)
    } else {
        let certified_key = cert::generate_self_signed_cert()?;
        let config = server_config_from_certified_key(&certified_key)?;
        cert::write_cert_and_key(dir, certified_key)?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        cert_origin, load_server_config_from_dir, server_config_from_certified_key, CertOrigin,
        TlsError,
    };
    use crate::cert::generate_self_signed_cert;
    #[cfg(windows)]
    use crate::key_store;
    use rcgen::CertifiedKey;
    #[cfg(windows)]
    use std::path::Path;

    /// Stores a key under a temp dir's derived entry for the duration of a
    /// test and deletes it on drop, so the real per-install entry is never
    /// touched and parallel tests don't collide. Also holds
    /// [`key_store::STORE_TEST_GUARD`] so credential-store tests across the
    /// whole crate run serially (the Windows backend races under concurrent
    /// access even on distinct entries).
    #[cfg(windows)]
    struct StoredKeyGuard {
        entry: String,
        _guard: parking_lot::MutexGuard<'static, ()>,
    }

    #[cfg(windows)]
    impl StoredKeyGuard {
        fn store(dir: &Path, der: &[u8]) -> Self {
            let guard = key_store::STORE_TEST_GUARD.lock();
            let entry = key_store::tls_key_entry(dir);
            if let Err(err) = key_store::store_secret(&entry, der) {
                panic!("storing the test key must succeed: {err}");
            }
            Self {
                entry,
                _guard: guard,
            }
        }
    }

    #[cfg(windows)]
    impl Drop for StoredKeyGuard {
        fn drop(&mut self) {
            let _ = key_store::delete_secret(&self.entry);
        }
    }

    // An unparsable key file stops startup and neither file is touched: only
    // a readable key that does not match `cert.pem` is replaced.
    #[cfg(not(windows))]
    #[test]
    fn off_windows_an_invalid_key_file_stops_startup_and_keeps_both_files() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        if let Err(err) = super::load_or_generate_server_config(dir.path()) {
            panic!("first run: {err}");
        }
        let key_path = dir.path().join(crate::key_store::TLS_KEY_FILE);
        let cert_path = dir.path().join("cert.pem");
        if let Err(err) = std::fs::write(&key_path, b"not a key") {
            panic!("write: {err}");
        }
        let cert_before = std::fs::read(&cert_path).unwrap_or_default();
        assert!(matches!(
            super::load_or_generate_server_config(dir.path()),
            Err(TlsError::KeyStore(_))
        ));
        assert_eq!(
            std::fs::read(&key_path).ok().as_deref(),
            Some(&b"not a key"[..])
        );
        assert_eq!(std::fs::read(&cert_path).unwrap_or_default(), cert_before);
    }

    // T-305 batch 5b: off Windows the key is a file in the data directory, so
    // the whole load-or-generate path runs without an OS store.
    #[cfg(not(windows))]
    #[test]
    fn off_windows_the_certificate_survives_a_restart_and_a_foreign_key_is_replaced() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let cert = |dir: &std::path::Path| std::fs::read(dir.join("cert.pem")).unwrap_or_default();
        if let Err(err) = super::load_or_generate_server_config(dir.path()) {
            panic!("first run: {err}");
        }
        let first = cert(dir.path());
        assert!(!first.is_empty());
        if let Err(err) = super::load_or_generate_server_config(dir.path()) {
            panic!("restart: {err}");
        }
        assert_eq!(
            cert(dir.path()),
            first,
            "a restart must keep the certificate"
        );

        let Ok(other) = rcgen::KeyPair::generate() else {
            panic!("key");
        };
        if let Err(err) = std::fs::write(
            dir.path().join(crate::key_store::TLS_KEY_FILE),
            other.serialize_pem(),
        ) {
            panic!("write: {err}");
        }
        if let Err(err) = super::load_or_generate_server_config(dir.path()) {
            panic!("foreign key: {err}");
        }
        assert_ne!(
            cert(dir.path()),
            first,
            "a key that doesn't fit is replaced"
        );
        if let Err(err) = load_server_config_from_dir(dir.path()) {
            panic!("the replacement pair must load: {err}");
        }
    }

    #[test]
    fn cert_origin_is_loaded_whenever_load_succeeds_regardless_of_existing_files() {
        assert_eq!(cert_origin(true, true), CertOrigin::Loaded);
        assert_eq!(cert_origin(false, true), CertOrigin::Loaded);
    }

    #[test]
    fn cert_origin_is_first_run_when_no_files_existed_and_load_failed() {
        assert_eq!(cert_origin(false, false), CertOrigin::GeneratedFirstRun);
    }

    #[test]
    fn cert_origin_is_replaced_when_files_existed_but_load_failed() {
        // The safety-relevant branch: an on-disk cert existed but couldn't
        // be used, so it's about to be silently overwritten unless the
        // caller logs a `warn!` distinct from the ordinary first-run case.
        assert_eq!(cert_origin(true, false), CertOrigin::Replaced);
    }

    #[test]
    fn server_config_advertises_h2_then_http1_1_via_alpn() {
        let certified_key = match generate_self_signed_cert() {
            Ok(ck) => ck,
            Err(err) => panic!("generation must succeed: {err}"),
        };
        let config = match server_config_from_certified_key(&certified_key) {
            Ok(config) => config,
            Err(err) => panic!("a matching cert/key pair must build a ServerConfig: {err}"),
        };
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn server_config_builds_from_a_freshly_generated_matching_cert_and_key() {
        let certified_key = match generate_self_signed_cert() {
            Ok(ck) => ck,
            Err(err) => panic!("generation must succeed: {err}"),
        };
        if let Err(err) = server_config_from_certified_key(&certified_key) {
            panic!("a matching cert/key pair must build a ServerConfig: {err}");
        }
    }

    #[test]
    fn server_config_rejects_a_mismatched_cert_and_key_pair() {
        let a = match generate_self_signed_cert() {
            Ok(ck) => ck,
            Err(err) => panic!("generation must succeed: {err}"),
        };
        let b = match generate_self_signed_cert() {
            Ok(ck) => ck,
            Err(err) => panic!("generation must succeed: {err}"),
        };
        // Cross-paired on purpose: `a`'s cert with `b`'s key. rustls's
        // `with_single_cert` verifies the key's SubjectPublicKeyInfo matches
        // the cert's - this proves this function actually surfaces that
        // check, not just that it succeeds for a self-consistent pair.
        let mismatched = CertifiedKey {
            cert: a.cert,
            signing_key: b.signing_key,
        };
        match server_config_from_certified_key(&mismatched) {
            Err(TlsError::Rustls(_)) => {}
            Ok(_) => panic!("mismatched cert/key must be rejected by rustls, got: Ok(_)"),
            Err(err) => {
                panic!("mismatched cert/key must be rejected by rustls, got a different Err: {err}")
            }
        }
    }

    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[test]
    fn load_server_config_from_dir_succeeds_with_cert_pem_and_a_stored_key() {
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("must be able to create a temp dir: {err}"),
        };
        let certified_key = match generate_self_signed_cert() {
            Ok(ck) => ck,
            Err(err) => panic!("generation must succeed: {err}"),
        };
        if let Err(err) = std::fs::write(dir.path().join("cert.pem"), certified_key.cert.pem()) {
            panic!("must be able to write cert.pem: {err}");
        }
        let _guard = StoredKeyGuard::store(dir.path(), &certified_key.signing_key.serialize_der());

        if let Err(err) = load_server_config_from_dir(dir.path()) {
            panic!("loading cert.pem plus a stored matching key must succeed: {err}");
        }
    }

    #[test]
    fn load_server_config_from_dir_fails_when_cert_pem_is_absent() {
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("must be able to create a temp dir: {err}"),
        };
        assert!(matches!(
            load_server_config_from_dir(dir.path()),
            Err(TlsError::Io { .. })
        ));
    }

    // Needs a writable OS secret store (Windows only).
    #[cfg(windows)]
    #[test]
    fn load_server_config_from_dir_fails_when_cert_pem_present_but_no_stored_key() {
        // No `StoredKeyGuard` here (the entry is deliberately never set), so
        // take the credential-store serialization lock directly — this test
        // still reads the store and must not race a concurrent one.
        let _store_guard = key_store::STORE_TEST_GUARD.lock();
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("must be able to create a temp dir: {err}"),
        };
        let certified_key = match generate_self_signed_cert() {
            Ok(ck) => ck,
            Err(err) => panic!("generation must succeed: {err}"),
        };
        if let Err(err) = std::fs::write(dir.path().join("cert.pem"), certified_key.cert.pem()) {
            panic!("must be able to write cert.pem: {err}");
        }
        assert!(matches!(
            load_server_config_from_dir(dir.path()),
            Err(TlsError::NoStoredKey)
        ));
    }

    #[test]
    fn load_server_config_from_dir_fails_on_corrupt_cert_pem_content() {
        let dir = match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("must be able to create a temp dir: {err}"),
        };
        if let Err(err) = std::fs::write(dir.path().join("cert.pem"), b"not a pem file") {
            panic!("must be able to write cert.pem: {err}");
        }
        assert!(matches!(
            load_server_config_from_dir(dir.path()),
            Err(TlsError::Pem { .. })
        ));
    }
}
