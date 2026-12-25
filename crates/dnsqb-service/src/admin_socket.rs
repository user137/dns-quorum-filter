//! T-305 batch 5b: the server edition's local admin channel on Unix — HTTP
//! over a Unix socket, `<data-dir>/admin.sock` or `--admin-socket`. Whoever
//! can open the socket file is an admin (DECISIONS.md 2026-11-28: the CLI
//! goes by OS identity, never a password): it is created 0600, so only the
//! service's own account and root reach it; a packaged service gives it a
//! group instead (batch 7a). The peer's uid goes into the audit line.
//!
//! The socket serves every admin route the service has, plus the routes
//! only it may reach (setting the password). Those are matched here, before
//! the shared router, and are not in `dispatch::ROUTES`, so no TCP listener
//! can serve them.

use std::convert::Infallible;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{header, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::UnixListener;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::admin::{
    LocalPasswordOutcome, LocalPasswordResponse, LocalPasswordUpdate, LocalSetupLinkResponse,
    ADMIN_LOCAL_PASSWORD_PATH, ADMIN_LOCAL_SETUP_LINK_PATH,
};
use crate::admin_auth::SETUP_TOKEN_LIFETIME;
use crate::admin_auth::{AdminAuth, SetOutcome};
use crate::dispatch::{
    content_type_is_json, json_response, status_response, AppState, MAX_ADMIN_BODY_SIZE,
};
use crate::events::{serve_streaming, EventBody};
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

/// Removes `path` if it is a socket left by an earlier run (the caller holds
/// the instance lock, so no live service owns it). Anything else there is
/// refused, never replaced.
fn clear_stale(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(path),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} exists and is not a socket", path.display()),
        )),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
    }
}

/// Binds the socket owner-only. It is bound under a temporary name, set to
/// 0600, then renamed into place, so it is never reachable with the umask's
/// mode. Call only while holding the instance lock.
///
/// # Errors
///
/// A non-socket file at `path`, or any bind, chmod or rename failure.
pub(crate) fn bind(path: &Path) -> io::Result<AdminSocket> {
    let mut staging = path.as_os_str().to_owned();
    staging.push(".new");
    let staging = PathBuf::from(staging);
    clear_stale(path)?;
    clear_stale(&staging)?;
    let listener = UnixListener::bind(&staging)?;
    let placed = std::fs::set_permissions(&staging, std::fs::Permissions::from_mode(0o600))
        .and_then(|()| std::fs::rename(&staging, path));
    if let Err(err) = placed {
        // Best effort: the staging socket is useless now; the error that
        // matters is the one returned.
        let _ = std::fs::remove_file(&staging);
        return Err(err);
    }
    Ok(AdminSocket {
        listener,
        path: path.to_path_buf(),
    })
}

/// Serves the socket until the service shuts down.
/// What the socket's own routes need besides the sign-in state.
#[derive(Debug, Clone)]
pub(crate) struct SocketInfo {
    /// The admin listener's port, for a setup link.
    pub(crate) admin_port: u16,
    /// The served certificate, for its fingerprint.
    pub(crate) cert: PathBuf,
}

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
                    uid,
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

async fn route<C>(
    req: Request<Incoming>,
    state: Arc<AppState<C>>,
    auth: Arc<AdminAuth>,
    info: SocketInfo,
    uid: Option<u32>,
) -> Result<Response<EventBody>, Infallible>
where
    C: DohClient + Sync + Send + 'static,
{
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let response = if path == ADMIN_LOCAL_PASSWORD_PATH {
        if method == Method::POST {
            set_password(req, &auth).await.map(BodyExt::boxed)
        } else {
            status_response(StatusCode::METHOD_NOT_ALLOWED).map(BodyExt::boxed)
        }
    } else if path == ADMIN_LOCAL_SETUP_LINK_PATH {
        if method == Method::POST {
            setup_link(&auth, &info).map(BodyExt::boxed)
        } else {
            status_response(StatusCode::METHOD_NOT_ALLOWED).map(BodyExt::boxed)
        }
    } else if crate::admin_gate::desktop_only(&path) {
        // The packaged service opens this socket to a group (batch 7a):
        // stopping the service and the desktop's trust-store routes stay off.
        status_response(StatusCode::NOT_FOUND).map(BodyExt::boxed)
    } else {
        serve_streaming(req, state).await?
    };
    if method != Method::GET && method != Method::HEAD {
        // Writes only: the path names the route, never a domain or a body.
        let who = uid.map_or_else(|| String::from("uid:?"), |uid| format!("uid:{uid}"));
        tracing::info!(
            "admin socket {method} {path} -> {} ({who})",
            response.status().as_u16()
        );
    }
    Ok(response)
}

async fn set_password<B>(req: Request<B>, auth: &AdminAuth) -> Response<Full<Bytes>>
where
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if !content_type_is_json(content_type) {
        return status_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let Ok(collected) = Limited::new(req.into_body(), MAX_ADMIN_BODY_SIZE)
        .collect()
        .await
    else {
        return status_response(StatusCode::BAD_REQUEST);
    };
    let bytes = Zeroizing::new(collected.to_bytes().to_vec());
    let Ok(update) = serde_json::from_slice::<LocalPasswordUpdate>(&bytes) else {
        return status_response(StatusCode::BAD_REQUEST);
    };
    let LocalPasswordUpdate { password, if_unset } = update;
    let (outcome, problem) = match auth.set_local(Zeroizing::new(password), if_unset).await {
        SetOutcome::Saved(_) => {
            tracing::info!("the browser password was set over the admin socket");
            (LocalPasswordOutcome::Saved, None)
        }
        SetOutcome::AlreadySet => (LocalPasswordOutcome::AlreadySet, None),
        SetOutcome::Rejected(problem) => (LocalPasswordOutcome::Rejected, Some(problem)),
        SetOutcome::Failed(err) => {
            tracing::error!("cannot set the browser password: {err}");
            return status_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
        // `set_local` checks no current password and never waits.
        SetOutcome::NotAuthorized | SetOutcome::Wait(_) => {
            return status_response(StatusCode::INTERNAL_SERVER_ERROR)
        }
    };
    json_response(&LocalPasswordResponse { outcome, problem })
}

/// A new one-time setup link, replacing an earlier one. The token goes only
/// into this response, never into the log.
fn setup_link(auth: &AdminAuth, info: &SocketInfo) -> Response<Full<Bytes>> {
    let token = match auth.issue_setup_token() {
        Ok(token) => token,
        Err(err) => {
            tracing::error!("cannot make a setup link: {err}");
            return status_response(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let mut response = json_response(&LocalSetupLinkResponse {
        token: token.to_string(),
        admin_port: info.admin_port,
        expires_in_secs: SETUP_TOKEN_LIFETIME.as_secs(),
        cert_sha256: cert_fingerprint(&info.cert),
    });
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response
}

/// `AB:CD:..` SHA-256 of the certificate's DER, as browsers show it.
fn cert_fingerprint(path: &Path) -> Option<String> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::CertificateDer;
    use sha2::{Digest, Sha256};
    let pem = std::fs::read(path).ok()?;
    let der = CertificateDer::from_pem_slice(&pem).ok()?;
    let hex: Vec<String> = Sha256::digest(der.as_ref())
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect();
    Some(hex.join(":"))
}

#[cfg(test)]
mod tests {
    use super::{bind, cert_fingerprint, clear_stale};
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
        let first = match bind(&path) {
            Ok(socket) => socket,
            Err(err) => panic!("{err}"),
        };
        // A crash leaves the file; `forget` keeps `Drop` from removing it.
        std::mem::forget(first);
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
        drop(second);
        assert!(!path.exists(), "the socket is removed on shutdown");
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
