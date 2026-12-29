//! T-312: the certificate and TLS configurations of the server edition's LAN
//! `DoH` and `DoT` listeners.
//!
//! A certificate of its own (`lan-cert.pem`), not `cert.pem`: the admin
//! channel and the CLI pin `cert.pem`, and a change of LAN addresses must not
//! change that fingerprint. The key is a file, `lan-tls-key.pem` (0600) —
//! LAN listeners exist only under `--supervised`, where every key is a file.
//! A key file that cannot be read or is not our format stops startup and is
//! left alone (DECISIONS.md 2026-12-25).
//!
//! The SAN holds the `[lan] listen` addresses only, and the certificate is
//! valid for [`LAN_CERT_VALIDITY`] — within Apple's 825-day limit for TLS
//! server certificates, which a 100-year window would break. `lan-cert.info`
//! (written last, beside it) records the addresses and the expiry, so no X.509
//! parser is needed. The pair is replaced, with a warning naming the new
//! fingerprint (clients have to trust it again), only when the record is
//! missing or unreadable, a `listen` address is not in it, the expiry is less
//! than [`RENEW_BEFORE`] away, or the key does not match the certificate.
//! Removing an address keeps the certificate.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;
use zeroize::{Zeroize, Zeroizing};

use crate::cert::{self, CertError};
use crate::key_store;
use crate::tls::{build_server_config, TlsError, DOH_ALPN, DOT_ALPN};

/// The certificate file.
pub(crate) const LAN_CERT_FILE: &str = "lan-cert.pem";
/// The private key file (owner-only).
pub(crate) const LAN_KEY_FILE: &str = "lan-tls-key.pem";
/// Addresses and expiry of the certificate, one `key value` per line.
pub(crate) const LAN_CERT_INFO_FILE: &str = "lan-cert.info";

/// 824 days: one under Apple's 825-day ceiling, so a clock a little off on
/// either side still passes.
pub(crate) const LAN_CERT_VALIDITY: Duration = Duration::from_hours(824 * 24);
/// Backdated by a day so a client whose clock runs behind accepts it.
const BACKDATE: Duration = Duration::from_hours(24);
/// A certificate this close to its expiry is replaced at startup.
pub(crate) const RENEW_BEFORE: Duration =
    Duration::from_hours(crate::admin::LAN_CERT_RENEW_DAYS * 24);
/// `lan-cert.info` is a few lines; anything larger is not ours.
const MAX_INFO_BYTES: u64 = 4096;

/// The LAN TLS material a supervised run serves with.
#[derive(Clone)]
pub(crate) struct LanTls {
    /// For the `DoH` port (ALPN h2, http/1.1).
    pub(crate) doh: Arc<ServerConfig>,
    /// For the `DoT` port (ALPN dot).
    pub(crate) dot: Arc<ServerConfig>,
    /// `AB:CD:..` SHA-256 of the certificate.
    pub(crate) sha256: String,
    /// When the certificate expires.
    pub(crate) expires: SystemTime,
}

impl std::fmt::Debug for LanTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LanTls")
            .field("sha256", &self.sha256)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

/// What `lan-cert.info` records.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CertInfo {
    expires_unix: u64,
    addrs: Vec<IpAddr>,
}

impl CertInfo {
    fn render(&self) -> String {
        use std::fmt::Write as _;
        let mut text = format!("expires {}\n", self.expires_unix);
        for addr in &self.addrs {
            // Writing to a `String` cannot fail.
            let _ = writeln!(text, "addr {addr}");
        }
        text
    }

    /// `None` for anything but exactly one `expires` and well-formed lines.
    fn parse(text: &str) -> Option<Self> {
        let mut expires_unix = None;
        let mut addrs = Vec::new();
        for line in text.lines().filter(|line| !line.trim().is_empty()) {
            let (key, value) = line.split_once(' ')?;
            match key {
                "expires" if expires_unix.is_none() => expires_unix = Some(value.parse().ok()?),
                "addr" => addrs.push(value.parse().ok()?),
                _ => return None,
            }
        }
        Some(Self {
            expires_unix: expires_unix?,
            addrs,
        })
    }

    fn expires(&self) -> SystemTime {
        UNIX_EPOCH
            .checked_add(Duration::from_secs(self.expires_unix))
            .unwrap_or(UNIX_EPOCH)
    }
}

/// Why the recorded certificate can't be kept, if it can.
fn replacement_reason(
    info: Option<&CertInfo>,
    listen: &[IpAddr],
    now: SystemTime,
) -> Option<&'static str> {
    let Some(info) = info else {
        return Some("no certificate record");
    };
    if !listen.iter().all(|ip| info.addrs.contains(ip)) {
        return Some("a [lan] listen address is not in the certificate");
    }
    let left = info.expires().duration_since(now).unwrap_or(Duration::ZERO);
    if left > LAN_CERT_VALIDITY {
        // Only a certificate issued with the clock ahead expires this late:
        // clients reject it as not yet valid.
        return Some("the certificate was issued with the clock ahead");
    }
    (left < RENEW_BEFORE).then_some("the certificate is in its last days before renewal")
}

fn read_info(path: &Path) -> Option<CertInfo> {
    use std::io::Read;
    let file = std::fs::File::open(path).ok()?;
    let mut text = String::new();
    file.take(MAX_INFO_BYTES + 1)
        .read_to_string(&mut text)
        .ok()?;
    if u64::try_from(text.len()).map_or(true, |len| len > MAX_INFO_BYTES) {
        return None;
    }
    CertInfo::parse(&text)
}

fn configs(
    cert_der: &CertificateDer<'static>,
    key_der: &[u8],
) -> Result<(ServerConfig, ServerConfig), TlsError> {
    let key = || PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec()));
    let doh = build_server_config(vec![cert_der.clone()], key(), DOH_ALPN)?;
    let dot = build_server_config(vec![cert_der.clone()], key(), DOT_ALPN)?;
    Ok((doh, dot))
}

fn finish(
    cert_der: &CertificateDer<'static>,
    key_der: &[u8],
    expires: SystemTime,
) -> Result<LanTls, TlsError> {
    let (doh, dot) = configs(cert_der, key_der)?;
    Ok(LanTls {
        doh: Arc::new(doh),
        dot: Arc::new(dot),
        sha256: cert::der_fingerprint(cert_der.as_ref()),
        expires,
    })
}

/// Loads the LAN certificate in `dir` if it covers `listen` and is not near
/// its expiry, else generates and writes a new one (see the module doc).
///
/// # Errors
///
/// [`TlsError::KeyStore`] when `lan-tls-key.pem` exists but can't be read or
/// is not a PKCS#8 key (startup stops; nothing is replaced); otherwise a
/// failure to generate or write the new pair.
pub(crate) fn load_or_generate(
    dir: &Path,
    listen: &[IpAddr],
    now: SystemTime,
) -> Result<LanTls, TlsError> {
    let key_path = dir.join(LAN_KEY_FILE);
    let cert_path = dir.join(LAN_CERT_FILE);
    let existing_key = key_store::read_tls_key_file(&key_path)?;
    let info = read_info(&dir.join(LAN_CERT_INFO_FILE));
    let reason = match (
        &existing_key,
        replacement_reason(info.as_ref(), listen, now),
    ) {
        (None, _) => Some("no key"),
        (Some(_), reason) => reason,
    };
    if let (Some(key), None, Some(info)) = (&existing_key, reason, &info) {
        let loaded = std::fs::read(&cert_path)
            .map_err(|source| TlsError::Io {
                path: cert_path.clone(),
                source,
            })
            .and_then(|pem| {
                CertificateDer::from_pem_slice(&pem).map_err(|source| TlsError::Pem {
                    path: cert_path.clone(),
                    source,
                })
            })
            .and_then(|der| finish(&der, key, info.expires()));
        match loaded {
            Ok(tls) => {
                tracing::info!("LAN certificate SHA-256 {}", tls.sha256);
                return Ok(tls);
            }
            Err(err) => tracing::warn!("LAN certificate unusable ({err}), replacing it"),
        }
    } else if let Some(reason) = reason.filter(|_| cert_path.exists()) {
        tracing::warn!("LAN certificate replaced: {reason}");
    }
    generate(dir, listen, now)
}

fn generate(dir: &Path, listen: &[IpAddr], now: SystemTime) -> Result<LanTls, TlsError> {
    let not_before = now.checked_sub(BACKDATE).unwrap_or(now);
    let expires = not_before
        .checked_add(LAN_CERT_VALIDITY)
        .unwrap_or(not_before);
    let rcgen::CertifiedKey {
        cert: generated,
        mut signing_key,
    } = cert::generate_lan_cert(listen, not_before, LAN_CERT_VALIDITY)?;
    let key_der = Zeroizing::new(signing_key.serialize_der());
    signing_key.zeroize();
    let cert_der = generated.der().clone();
    let tls = finish(&cert_der, &key_der, expires)?;
    std::fs::create_dir_all(dir).map_err(|err| TlsError::Cert(CertError::Io(err)))?;
    // Key first, record last: a crash in between leaves a pair that fails
    // to load (or no record) and is replaced on the next start.
    key_store::write_tls_key_file(&dir.join(LAN_KEY_FILE), &key_der)?;
    crate::paths::write_atomic(&dir.join(LAN_CERT_FILE), generated.pem().as_bytes())
        .map_err(|err| TlsError::Cert(CertError::Io(err)))?;
    let info = CertInfo {
        expires_unix: expires
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs()),
        addrs: listen.to_vec(),
    };
    crate::paths::write_atomic(&dir.join(LAN_CERT_INFO_FILE), info.render().as_bytes())
        .map_err(|err| TlsError::Cert(CertError::Io(err)))?;
    tracing::warn!(
        "new LAN certificate {}, SHA-256 {}; clients must trust it again",
        LAN_CERT_FILE,
        tls.sha256
    );
    Ok(tls)
}

/// Test clients: trusts only `dir`'s `lan-cert.pem`, offers `alpn`, and
/// connects to `addr` (TCP, then TLS for its IP).
#[cfg(test)]
pub(crate) async fn test_client(
    dir: &Path,
    alpn: &[&[u8]],
    addr: std::net::SocketAddr,
) -> std::io::Result<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
    use rustls::pki_types::{CertificateDer, ServerName};
    let pem = std::fs::read(dir.join(LAN_CERT_FILE))?;
    let der = CertificateDer::from_pem_slice(&pem).map_err(std::io::Error::other)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(der).map_err(std::io::Error::other)?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(std::io::Error::other)?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    connector
        .connect(ServerName::IpAddress(addr.ip().into()), tcp)
        .await
}

#[cfg(test)]
mod tests {
    use super::{
        load_or_generate, replacement_reason, CertInfo, LAN_CERT_FILE, LAN_CERT_INFO_FILE,
        LAN_CERT_VALIDITY, LAN_KEY_FILE, RENEW_BEFORE,
    };
    use std::net::IpAddr;
    use std::time::{Duration, SystemTime};

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap_or(IpAddr::from([0, 0, 0, 0]))
    }

    fn tempdir() -> tempfile::TempDir {
        match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("tempdir: {err}"),
        }
    }

    #[test]
    fn validity_stays_inside_apples_limit() {
        assert!(LAN_CERT_VALIDITY <= Duration::from_hours(825 * 24));
    }

    #[test]
    fn the_record_round_trips_and_rejects_junk() {
        let info = CertInfo {
            expires_unix: 1_900_000_000,
            addrs: vec![ip("192.168.1.10"), ip("fd00::10")],
        };
        assert_eq!(CertInfo::parse(&info.render()), Some(info));
        for junk in [
            "",
            "addr 192.168.1.10\n",
            "expires x\n",
            "expires 1\nexpires 2\n",
            "expires 1\naddr lan\n",
            "expires 1\nother 2\n",
        ] {
            assert_eq!(CertInfo::parse(junk), None, "{junk:?}");
        }
    }

    #[test]
    fn a_certificate_is_kept_until_an_address_is_added_or_it_nears_expiry() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_hours(500_000);
        let info = CertInfo {
            expires_unix: 1_800_000_000 + RENEW_BEFORE.as_secs() + 1,
            addrs: vec![ip("192.168.1.10"), ip("fd00::10")],
        };
        assert_eq!(
            replacement_reason(Some(&info), &[ip("192.168.1.10")], now),
            None
        );
        assert!(replacement_reason(Some(&info), &[ip("192.168.1.11")], now).is_some());
        assert!(replacement_reason(None, &[ip("192.168.1.10")], now).is_some());
        let later = now + Duration::from_secs(2);
        assert!(replacement_reason(Some(&info), &[ip("192.168.1.10")], later).is_some());
    }

    // A certificate issued while the clock ran ahead is "not yet valid" for
    // clients once the clock is right; its far expiry must not keep it.
    #[test]
    fn a_certificate_from_a_clock_that_ran_ahead_is_replaced() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_hours(500_000);
        let at = |from_now: Duration| CertInfo {
            expires_unix: (now + from_now)
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
            addrs: vec![ip("192.168.1.10")],
        };
        let listen = [ip("192.168.1.10")];
        let issued_now = at(LAN_CERT_VALIDITY.saturating_sub(super::BACKDATE));
        assert_eq!(replacement_reason(Some(&issued_now), &listen, now), None);
        let ahead = at(LAN_CERT_VALIDITY + Duration::from_hours(48));
        assert!(replacement_reason(Some(&ahead), &listen, now).is_some());
    }

    #[test]
    fn a_restart_keeps_the_pair_and_a_new_address_replaces_it() {
        let dir = tempdir();
        let now = SystemTime::now();
        let listen = [ip("192.168.1.10")];
        let first = match load_or_generate(dir.path(), &listen, now) {
            Ok(tls) => tls,
            Err(err) => panic!("first run: {err}"),
        };
        assert_eq!(
            first.dot.alpn_protocols,
            vec![b"dot".to_vec()],
            "DoT offers only dot"
        );
        assert_eq!(
            first.doh.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
        let again = match load_or_generate(dir.path(), &listen, now) {
            Ok(tls) => tls,
            Err(err) => panic!("restart: {err}"),
        };
        assert_eq!(again.sha256, first.sha256, "same listen keeps the cert");
        assert!(!dir.path().join("cert.pem").exists(), "cert.pem untouched");

        let wider = [ip("192.168.1.10"), ip("192.168.1.11")];
        let replaced = match load_or_generate(dir.path(), &wider, now) {
            Ok(tls) => tls,
            Err(err) => panic!("new address: {err}"),
        };
        assert_ne!(replaced.sha256, first.sha256);
        let narrower = match load_or_generate(dir.path(), &[ip("192.168.1.11")], now) {
            Ok(tls) => tls,
            Err(err) => panic!("fewer addresses: {err}"),
        };
        assert_eq!(narrower.sha256, replaced.sha256, "removing keeps it");

        let near_expiry = now + LAN_CERT_VALIDITY - RENEW_BEFORE;
        let renewed = match load_or_generate(dir.path(), &wider, near_expiry) {
            Ok(tls) => tls,
            Err(err) => panic!("renewal: {err}"),
        };
        assert_ne!(renewed.sha256, replaced.sha256);
    }

    #[test]
    fn an_invalid_key_file_stops_startup_and_keeps_the_files() {
        let dir = tempdir();
        let listen = [ip("192.168.1.10")];
        if let Err(err) = load_or_generate(dir.path(), &listen, SystemTime::now()) {
            panic!("first run: {err}");
        }
        let key_path = dir.path().join(LAN_KEY_FILE);
        if let Err(err) = std::fs::write(&key_path, b"not a key") {
            panic!("write: {err}");
        }
        let cert_before = std::fs::read(dir.path().join(LAN_CERT_FILE)).unwrap_or_default();
        assert!(load_or_generate(dir.path(), &listen, SystemTime::now()).is_err());
        assert_eq!(std::fs::read(&key_path).unwrap_or_default(), b"not a key");
        assert_eq!(
            std::fs::read(dir.path().join(LAN_CERT_FILE)).unwrap_or_default(),
            cert_before
        );
    }

    #[test]
    fn a_foreign_key_or_a_lost_record_replaces_the_pair() {
        let dir = tempdir();
        let listen = [ip("192.168.1.10")];
        let first = match load_or_generate(dir.path(), &listen, SystemTime::now()) {
            Ok(tls) => tls,
            Err(err) => panic!("first run: {err}"),
        };
        if let Err(err) = std::fs::remove_file(dir.path().join(LAN_CERT_INFO_FILE)) {
            panic!("remove: {err}");
        }
        let second = match load_or_generate(dir.path(), &listen, SystemTime::now()) {
            Ok(tls) => tls,
            Err(err) => panic!("lost record: {err}"),
        };
        assert_ne!(second.sha256, first.sha256);

        let other = tempdir();
        if let Err(err) = load_or_generate(other.path(), &listen, SystemTime::now()) {
            panic!("other: {err}");
        }
        if let Err(err) = std::fs::copy(
            other.path().join(LAN_KEY_FILE),
            dir.path().join(LAN_KEY_FILE),
        ) {
            panic!("copy: {err}");
        }
        let third = match load_or_generate(dir.path(), &listen, SystemTime::now()) {
            Ok(tls) => tls,
            Err(err) => panic!("foreign key: {err}"),
        };
        assert_ne!(third.sha256, second.sha256);
    }

    #[test]
    fn the_lan_certificate_has_its_own_name_and_only_the_listen_addresses() {
        let listen = [ip("192.168.1.10"), ip("fd00::10")];
        let Ok(key) = crate::cert::generate_lan_cert(&listen, SystemTime::now(), LAN_CERT_VALIDITY)
        else {
            panic!("generate");
        };
        let Ok((_, parsed)) = x509_parser::parse_x509_certificate(key.cert.der()) else {
            panic!("parse");
        };
        let cn: Vec<_> = parsed
            .subject()
            .iter_common_name()
            .filter_map(|cn| cn.as_str().ok())
            .collect();
        assert_eq!(cn, vec![crate::cert::LAN_CERT_COMMON_NAME]);
        assert_ne!(
            crate::cert::LAN_CERT_COMMON_NAME,
            crate::cert::CERT_COMMON_NAME
        );
        let Ok(Some(san)) = parsed.subject_alternative_name() else {
            panic!("SAN present");
        };
        let ips: Vec<IpAddr> = san
            .value
            .general_names
            .iter()
            .filter_map(|name| match name {
                x509_parser::extensions::GeneralName::IPAddress(bytes) => match bytes.len() {
                    4 => <[u8; 4]>::try_from(*bytes).ok().map(IpAddr::from),
                    16 => <[u8; 16]>::try_from(*bytes).ok().map(IpAddr::from),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        assert_eq!(ips, listen.to_vec());
        assert_eq!(san.value.general_names.len(), 2, "no names");
        let lifetime =
            parsed.validity().not_after.timestamp() - parsed.validity().not_before.timestamp();
        assert!(lifetime <= 825 * 24 * 60 * 60);
    }
}
