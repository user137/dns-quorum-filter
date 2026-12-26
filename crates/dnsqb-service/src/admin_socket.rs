//! T-305 batch 5b: the server edition's local admin channel on Unix — HTTP
//! over a Unix socket, `<data-dir>/admin.sock` or `--admin-socket`. Whoever
//! can open the socket file is an admin (DECISIONS.md 2026-11-28: the CLI
//! goes by OS identity, never a password): it is created 0600, so only the
//! service's own account and root reach it; a packaged service gives it a
//! group instead (batch 7a). The peer's uid goes into the audit line.
//!
//! What it serves is `admin_local`'s, shared with the Windows named pipe.

use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::UnixListener;
use tokio::sync::Semaphore;

use crate::admin_auth::AdminAuth;
use crate::admin_local::{route, Peer, SocketInfo};
use crate::dispatch::AppState;
use crate::upstream::DohClient;

/// The socket's name inside the data directory when `--admin-socket` is not given.
pub(crate) const DEFAULT_SOCKET: &str = "admin.sock";

/// Connections served at once; one more is closed at once.
const MAX_CONNECTIONS: usize = 16;
/// A client that connects and sends nothing is dropped after this.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// A bound socket; the file is removed again when this is dropped.
#[derive(Debug)]
pub(crate) struct AdminSocket {
    listener: UnixListener,
    path: PathBuf,
}

impl Drop for AdminSocket {
    fn drop(&mut self) {
        match std::fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => tracing::warn!("cannot remove {}: {err}", self.path.display()),
        }
    }
}

/// Removes `path` if it is a socket left by an earlier run. The instance lock
/// covers the data directory only, and `--admin-socket` may name a shared
/// path: a socket that still answers belongs to another running service and
/// is refused, never removed. Anything other than a socket is refused too.
fn clear_stale(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            match std::os::unix::net::UnixStream::connect(path) {
                // Nobody listens: left by a run that ended.
                Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                    std::fs::remove_file(path)
                }
                Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                Ok(_) => Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!("{} is in use by another running service", path.display()),
                )),
                // Not ours to judge (another account's socket, say): refuse.
                Err(err) => Err(err),
            }
        }
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} exists and is not a socket", path.display()),
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// A directory only this account can enter, next to `path`, removed on drop.
struct Staging(PathBuf);

impl Drop for Staging {
    fn drop(&mut self) {
        // Best effort: after the rename it is empty; a leftover only costs a
        // directory entry, never access.
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `<parent>/.<8 hex>`: about as long as the socket's own path once `/s` is
/// added, so a path that fits a socket address (108 bytes) still fits.
fn staging_dir(path: &Path) -> io::Result<Staging> {
    use std::fmt::Write;
    use std::os::unix::fs::DirBuilderExt;

    let mut suffix = [0u8; 4];
    getrandom::fill(&mut suffix).map_err(|err| io::Error::other(err.to_string()))?;
    let name = suffix.iter().fold(String::from("."), |mut acc, byte| {
        // Writing to a `String` cannot fail.
        let _ = write!(acc, "{byte:02x}");
        acc
    });
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let dir = parent.join(name);
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    Ok(Staging(dir))
}

/// Binds the socket owner-only. It is bound inside a fresh 0700 directory,
/// set to 0600, then renamed into place, so no other account can connect
/// while it still has the umask's mode. Call only while holding the instance
/// lock.
///
/// # Errors
///
/// A non-socket file or a live socket at `path`, or any bind, chmod or rename
/// failure.
pub(crate) fn bind(path: &Path) -> io::Result<AdminSocket> {
    clear_stale(path)?;
    let staging = staging_dir(path)?;
    let inner = staging.0.join("s");
    let listener = UnixListener::bind(&inner)?;
    std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o600))?;
    std::fs::rename(&inner, path)?;
    Ok(AdminSocket {
        listener,
        path: path.to_path_buf(),
    })
}

/// Serves the socket until the service shuts down.
pub(crate) async fn serve<C>(
    socket: AdminSocket,
    state: Arc<AppState<C>>,
    auth: Arc<AdminAuth>,
    info: SocketInfo,
) where
    C: DohClient + Sync + Send + 'static,
{
    let gate = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut shutdown = state.shutdown_handle();
    loop {
        // The select only picks; handling happens after it, so the watch
        // guard it may hold is gone before the next `.await` (not `Send`).
        let accepted = tokio::select! {
            accepted = socket.listener.accept() => accepted,
            _ = shutdown.wait_for(|stop| *stop) => return,
        };
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(err) => {
                tracing::warn!("admin socket accept failed: {err}");
                tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
                continue;
            }
        };
        // Waiting for a slot here would also hold off shutdown.
        let Ok(permit) = Arc::clone(&gate).try_acquire_owned() else {
            tracing::warn!("admin socket: {MAX_CONNECTIONS} connections open, one refused");
            continue;
        };
        let uid = stream.peer_cred().ok().map(|cred| cred.uid());
        let state = Arc::clone(&state);
        let auth = Arc::clone(&auth);
        let info = info.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(move |req| {
                route(
                    req,
                    Arc::clone(&state),
                    Arc::clone(&auth),
                    info.clone(),
                    Peer::Uid(uid),
                )
            });
            let served = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(TokioIo::new(stream), service)
                .await;
            if let Err(err) = served {
                tracing::debug!("admin socket connection ended: {err}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{bind, clear_stale};
    use crate::cert::sha256_fingerprint as cert_fingerprint;
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};

    fn temp() -> tempfile::TempDir {
        match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("{err}"),
        }
    }

    #[tokio::test]
    async fn the_socket_is_owner_only_and_replaces_a_stale_one() {
        let dir = temp();
        let path = dir.path().join("admin.sock");
        // A crash leaves the file behind with nobody listening.
        match std::os::unix::net::UnixListener::bind(&path) {
            Ok(stale) => drop(stale),
            Err(err) => panic!("{err}"),
        }
        let second = match bind(&path) {
            Ok(socket) => socket,
            Err(err) => panic!("a stale socket must be replaced: {err}"),
        };
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) => panic!("{err}"),
        };
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let entries: Vec<_> = match std::fs::read_dir(dir.path()) {
            Ok(entries) => entries
                .filter_map(Result::ok)
                .map(|e| e.file_name())
                .collect(),
            Err(err) => panic!("{err}"),
        };
        assert_eq!(
            entries,
            vec![std::ffi::OsString::from("admin.sock")],
            "no staging left"
        );
        drop(second);
        assert!(!path.exists(), "the socket is removed on shutdown");
    }

    #[tokio::test]
    async fn a_socket_another_service_listens_on_is_never_removed() {
        let dir = temp();
        let path = dir.path().join("admin.sock");
        let live = match bind(&path) {
            Ok(socket) => socket,
            Err(err) => panic!("{err}"),
        };
        assert!(bind(&path).is_err(), "a live socket is refused");
        assert!(
            std::os::unix::net::UnixStream::connect(&path).is_ok(),
            "and still answers"
        );
        drop(live);
    }

    #[test]
    fn the_fingerprint_is_the_certificates_sha256_in_browser_form() {
        let dir = temp();
        let path = dir.path().join("cert.pem");
        assert_eq!(cert_fingerprint(&path), None);
        let Ok(certified) = crate::cert::generate_self_signed_cert() else {
            panic!("cert");
        };
        if let Err(err) = std::fs::write(&path, certified.cert.pem()) {
            panic!("{err}");
        }
        let Some(fingerprint) = cert_fingerprint(&path) else {
            panic!("no fingerprint");
        };
        assert_eq!(fingerprint.len(), 32 * 3 - 1);
        assert!(fingerprint
            .split(':')
            .all(|pair| pair.len() == 2 && pair.bytes().all(|b| b.is_ascii_hexdigit())));
    }

    #[tokio::test]
    async fn a_file_that_is_not_a_socket_is_never_replaced() {
        let dir = temp();
        let path = dir.path().join("admin.sock");
        if let Err(err) = std::fs::write(&path, b"keep me") {
            panic!("{err}");
        }
        assert!(bind(&path).is_err());
        assert_eq!(std::fs::read(&path).ok().as_deref(), Some(&b"keep me"[..]));
        assert!(clear_stale(&dir.path().join("absent")).is_ok());
    }
}
