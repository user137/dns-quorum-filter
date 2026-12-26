//! T-305 batch 7b: the server edition's local admin channel on Windows — HTTPS
//! over a named pipe, what `admin_socket` is on Unix (`admin_local` serves
//! both). Whoever can open the pipe for writing is an admin by OS identity
//! (DECISIONS.md 2026-11-28): a pipe's default access list gives that to
//! SYSTEM, Administrators and the service's own account, and only read access
//! to everyone else. `reject_remote_clients` keeps it local.
//!
//! A pipe name is not a secret (anyone can list `\\.\pipe\`), and once the
//! service stops any account could create a pipe of the same name. So the
//! pipe carries TLS with the service's own certificate, which the CLI pins
//! (`<data-dir>\cert.pem`): an impostor has no key. The name is random per
//! start and written to `<data-dir>\admin-pipe`, which only administrators
//! and the service can read. While the service runs, a new pending instance
//! exists before a connected one is handed off, so the name is never free.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use crate::admin_auth::AdminAuth;
use crate::admin_local::{route, Peer, SocketInfo};
use crate::dispatch::AppState;
use crate::upstream::DohClient;

/// The file in the data directory that names the current pipe.
pub(crate) const PIPE_NAME_FILE: &str = "admin-pipe";
const PIPE_PREFIX: &str = r"\\.\pipe\dnsqb-admin-";
/// Hex digits after [`PIPE_PREFIX`]: 16 random bytes.
const PIPE_SUFFIX_LEN: usize = 32;

/// Connections served at once; one more is closed at once. Admin commands
/// are one request each.
const MAX_CONNECTIONS: usize = 4;
/// A client that connects and never finishes TLS, or never sends a request,
/// is dropped after this: a reader-only open can hold an instance no longer.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// `\\.\pipe\dnsqb-admin-` and 32 lowercase hex digits; anything else read
/// from [`PIPE_NAME_FILE`] is not ours.
pub(crate) fn is_valid_name(name: &str) -> bool {
    name.strip_prefix(PIPE_PREFIX).is_some_and(|suffix| {
        suffix.len() == PIPE_SUFFIX_LEN
            && suffix
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn random_name() -> io::Result<String> {
    use std::fmt::Write as _;
    let mut bytes = [0u8; PIPE_SUFFIX_LEN / 2];
    getrandom::fill(&mut bytes).map_err(|err| io::Error::other(err.to_string()))?;
    Ok(bytes
        .iter()
        .fold(String::from(PIPE_PREFIX), |mut name, byte| {
            // Writing to a `String` cannot fail.
            let _ = write!(name, "{byte:02x}");
            name
        }))
}

fn next_instance(name: &str) -> io::Result<NamedPipeServer> {
    ServerOptions::new()
        .reject_remote_clients(true)
        .create(name)
}

/// The published pipe name; the name file is removed when this is dropped.
#[derive(Debug)]
pub(crate) struct AdminPipe {
    name: String,
    name_file: PathBuf,
}

impl Drop for AdminPipe {
    fn drop(&mut self) {
        match std::fs::remove_file(&self.name_file) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => tracing::warn!("cannot remove {}: {err}", self.name_file.display()),
        }
    }
}

/// Creates the pipe's first instance under a fresh random name and publishes
/// the name in `data_dir`. Call only while holding the instance lock.
///
/// # Errors
///
/// The RNG, the pipe creation (`first_pipe_instance`: a pipe of that name
/// already exists), or writing the name file.
pub(crate) fn bind(data_dir: &Path) -> io::Result<(AdminPipe, NamedPipeServer)> {
    let name_file = data_dir.join(PIPE_NAME_FILE);
    match std::fs::remove_file(&name_file) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err),
    }
    let name = random_name()?;
    let first = ServerOptions::new()
        .first_pipe_instance(true)
        .reject_remote_clients(true)
        .create(&name)?;
    crate::paths::write_private_atomic(&name_file, name.as_bytes())?;
    Ok((AdminPipe { name, name_file }, first))
}

/// Serves the pipe until the service shuts down.
pub(crate) async fn serve<C>(
    pipe: AdminPipe,
    first: NamedPipeServer,
    acceptor: TlsAcceptor,
    state: Arc<AppState<C>>,
    auth: Arc<AdminAuth>,
    info: SocketInfo,
) where
    C: DohClient + Sync + Send + 'static,
{
    let gate = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let mut shutdown = state.shutdown_handle();
    let mut server = first;
    loop {
        // The select only picks; handling happens after it, so the watch
        // guard it may hold is gone before the next `.await` (not `Send`).
        let connected = tokio::select! {
            connected = server.connect() => connected,
            _ = shutdown.wait_for(|stop| *stop) => return,
        };
        // The next instance exists before this one is handed off, so the
        // name is never free for another account to take.
        let next = match next_instance(&pipe.name) {
            Ok(next) => next,
            Err(err) => {
                tracing::error!("admin pipe: cannot create the next instance ({err}); closing it");
                return;
            }
        };
        let client = std::mem::replace(&mut server, next);
        if let Err(err) = connected {
            tracing::warn!("admin pipe connect failed: {err}");
            tokio::time::sleep(CONNECT_ERROR_BACKOFF).await;
            continue;
        }
        // Waiting for a slot here would also hold off shutdown.
        let Ok(permit) = Arc::clone(&gate).try_acquire_owned() else {
            tracing::warn!("admin pipe: {MAX_CONNECTIONS} connections open, one refused");
            continue;
        };
        let acceptor = acceptor.clone();
        let state = Arc::clone(&state);
        let auth = Arc::clone(&auth);
        let info = info.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let tls = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(client)).await {
                Ok(Ok(tls)) => tls,
                Ok(Err(err)) => {
                    tracing::debug!("admin pipe TLS handshake failed: {err}");
                    return;
                }
                Err(_) => {
                    tracing::debug!("admin pipe TLS handshake timed out");
                    return;
                }
            };
            let service = service_fn(move |req| {
                route(
                    req,
                    Arc::clone(&state),
                    Arc::clone(&auth),
                    info.clone(),
                    Peer::Pipe,
                )
            });
            let outcome = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(TokioIo::new(tls), service)
                .await;
            if let Err(err) = outcome {
                tracing::debug!("admin pipe connection ended: {err}");
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{bind, is_valid_name, random_name, PIPE_NAME_FILE};

    #[test]
    fn only_our_prefix_and_32_lowercase_hex_digits_are_a_pipe_name() {
        let name = random_name().unwrap_or_default();
        assert!(is_valid_name(&name), "{name}");
        let hex = "0123456789abcdef0123456789abcdef";
        assert!(is_valid_name(&format!(r"\\.\pipe\dnsqb-admin-{hex}")));
        for bad in [
            String::new(),
            format!(r"\\.\pipe\dnsqb-admin-{}", &hex[1..]),
            format!(r"\\.\pipe\dnsqb-admin-{hex}0"),
            format!(r"\\.\pipe\dnsqb-admin-{}", hex.to_uppercase()),
            format!(r"\\server\pipe\dnsqb-admin-{hex}"),
            format!(r"\\.\pipe\other-{hex}"),
            format!(r"\\.\pipe\dnsqb-admin-{hex}\.."),
        ] {
            assert!(!is_valid_name(&bad), "{bad}");
        }
    }

    #[tokio::test]
    async fn bind_publishes_a_fresh_name_and_dropping_removes_it() {
        let dir = tempfile::tempdir().unwrap_or_else(|err| panic!("{err}"));
        let file = dir.path().join(PIPE_NAME_FILE);
        std::fs::write(&file, "stale").unwrap_or_else(|err| panic!("{err}"));
        let (pipe, _first) = bind(dir.path()).unwrap_or_else(|err| panic!("{err}"));
        let published = std::fs::read_to_string(&file).unwrap_or_default();
        assert!(is_valid_name(&published), "{published}");
        assert_eq!(published, pipe.name);
        // A second first instance of the same name is refused.
        assert!(tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(true)
            .create(&pipe.name)
            .is_err());
        drop(pipe);
        assert!(!file.exists());
    }
}
