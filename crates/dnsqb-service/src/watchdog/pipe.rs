//! T-84 — watchdog channel 1 transport: a single duplex named pipe carrying
//! ping/pong frames both directions (SPEC.md §7.1 #1). `dnsqb-service` is the
//! server (longer-lived, always present); `dnsqb-watcher` is the client. Thin
//! I/O only — the frame codec is [`super::frame`]. `#[cfg(windows)]`; the Unix
//! domain-socket half is Фаза 6.
//!
//! T-308: the name is random per service start and published in
//! `<app-data>\heartbeat-pipe`, written after the first instance exists, so
//! another account cannot create the pipe first and answer as the service.
//! Remote clients are rejected. The pipe keeps its default access list (any
//! local account may open it for reading); a client that opens it and sends
//! nothing is dropped after [`READ_TIMEOUT`]. KNOWN-LIMITATIONS.md has the rest.

use std::io;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::windows::named_pipe::{
    ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
};

use super::frame::{self, Frame, FrameKind, FRAME_LEN};

/// The file in the app-data directory that names the current pipe.
pub(crate) const PIPE_NAME_FILE: &str = "heartbeat-pipe";
const PIPE_PREFIX: &str = r"\\.\pipe\dns-quorum-filter\heartbeat-";
/// The watcher pings every 5 s; three missed pings and the client is not one.
const READ_TIMEOUT: Duration = Duration::from_secs(15);

fn name_file(app_data_dir: &Path) -> PathBuf {
    app_data_dir.join(PIPE_NAME_FILE)
}

/// The published pipe name, if it has our shape.
///
/// # Errors
///
/// Reading the file, or [`io::ErrorKind::InvalidData`] for a name that isn't
/// ours (a `\\host\pipe\…` from a damaged file would reach another machine).
fn published_name(app_data_dir: &Path) -> io::Result<String> {
    let name = std::fs::read_to_string(name_file(app_data_dir))?;
    if crate::pipe_name::is_valid(PIPE_PREFIX, &name) {
        Ok(name)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "the heartbeat pipe name file holds no valid name",
        ))
    }
}

fn instance(name: &str, first: bool) -> io::Result<NamedPipeServer> {
    ServerOptions::new()
        .first_pipe_instance(first)
        .reject_remote_clients(true)
        .create(name)
}

/// The server half of the heartbeat pipe (owned by `dnsqb-service`).
pub struct HeartbeatPipeServer {
    name: String,
    pipe: NamedPipeServer,
}

impl HeartbeatPipeServer {
    /// Create the pipe under a fresh random name, publish the name, and
    /// return a server ready to [`accept`](Self::accept) its first client.
    ///
    /// # Errors
    ///
    /// The RNG, the pipe creation (a pipe of that name already exists), or
    /// writing the name file.
    pub fn bind(app_data_dir: &Path) -> io::Result<Self> {
        let name = crate::pipe_name::random(PIPE_PREFIX)?;
        let pipe = instance(&name, true)?;
        crate::paths::write_atomic(&name_file(app_data_dir), name.as_bytes())?;
        Ok(Self { name, pipe })
    }

    /// Wait for a client to connect to the current pipe instance.
    ///
    /// # Errors
    ///
    /// Propagates a connect error.
    pub async fn accept(&mut self) -> io::Result<()> {
        self.pipe.connect().await
    }

    /// Read one frame; if it is a [`FrameKind::Ping`], reply with the matching
    /// [`FrameKind::Pong`]. Returns the frame that was read.
    ///
    /// # Errors
    ///
    /// An I/O error, [`io::ErrorKind::TimedOut`] when no frame arrives within
    /// [`READ_TIMEOUT`], or [`io::ErrorKind::InvalidData`] if the bytes don't
    /// decode as a frame.
    pub async fn respond_once(&mut self, now_millis: u64) -> io::Result<Frame> {
        let incoming = tokio::time::timeout(READ_TIMEOUT, read_frame(&mut self.pipe))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no heartbeat frame"))??;
        if incoming.kind == FrameKind::Ping {
            write_frame(&mut self.pipe, &incoming.pong(now_millis)).await?;
        }
        Ok(incoming)
    }

    /// Drop the current client and open the next pipe instance to wait again.
    /// Every instance after the first must be created with
    /// `first_pipe_instance(false)` or the recreate fails (SPEC.md §7.1 #1) —
    /// this is the path the Батч 3.3 accept loop takes. The next instance is
    /// created before the current one is dropped, so the name is never free.
    ///
    /// # Errors
    ///
    /// Propagates the OS error if the next instance can't be created.
    pub fn recreate(&mut self) -> io::Result<()> {
        self.pipe = instance(&self.name, false)?;
        Ok(())
    }
}

/// The client half of the heartbeat pipe (owned by `dnsqb-watcher`).
pub struct HeartbeatPipeClient {
    pipe: NamedPipeClient,
}

impl HeartbeatPipeClient {
    /// Connect to the heartbeat pipe the service published for the install
    /// rooted at `app_data_dir`. Read on every connect: a restarted service
    /// has a new name.
    ///
    /// # Errors
    ///
    /// No or a malformed name file, or the OS error if no server pipe is
    /// listening under that name.
    pub fn connect(app_data_dir: &Path) -> io::Result<Self> {
        let pipe = ClientOptions::new().open(published_name(app_data_dir)?)?;
        Ok(Self { pipe })
    }

    /// Send a ping with `seq` / `now_millis` and wait for the pong.
    ///
    /// # Errors
    ///
    /// An I/O error, or [`io::ErrorKind::InvalidData`] if the reply doesn't
    /// decode as a frame.
    pub async fn ping(&mut self, seq: u64, now_millis: u64) -> io::Result<Frame> {
        write_frame(&mut self.pipe, &Frame::ping(seq, now_millis)).await?;
        read_frame(&mut self.pipe).await
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &Frame) -> io::Result<()> {
    w.write_all(&frame::encode(frame)).await?;
    w.flush().await
}

async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Frame> {
    let mut buf = [0u8; FRAME_LEN];
    r.read_exact(&mut buf).await?;
    frame::parse(&buf).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

#[cfg(test)]
mod tests {
    use super::{HeartbeatPipeClient, HeartbeatPipeServer, PIPE_NAME_FILE, PIPE_PREFIX};
    use crate::watchdog::frame::FrameKind;
    use std::io::ErrorKind;

    fn temp_dir() -> tempfile::TempDir {
        match tempfile::tempdir() {
            Ok(dir) => dir,
            Err(err) => panic!("must be able to create a temp dir: {err}"),
        }
    }

    fn published(dir: &std::path::Path) -> String {
        std::fs::read_to_string(dir.join(PIPE_NAME_FILE)).unwrap_or_default()
    }

    // Boundary / isolation (§7.1 #1, T-308): every start draws a new name, so
    // neither a scratch instance nor another account can guess it in advance.
    #[tokio::test]
    async fn every_bind_publishes_a_new_name() {
        let dir = temp_dir();
        let first = HeartbeatPipeServer::bind(dir.path()).unwrap_or_else(|err| panic!("{err}"));
        let first_name = published(dir.path());
        assert!(crate::pipe_name::is_valid(PIPE_PREFIX, &first_name));
        drop(first);
        let _second = HeartbeatPipeServer::bind(dir.path()).unwrap_or_else(|err| panic!("{err}"));
        assert_ne!(published(dir.path()), first_name);
    }

    // Misuse / error: no name file, a name that isn't ours, or a name whose
    // pipe is gone (a stopped service) - an error, never a panic.
    #[tokio::test]
    async fn a_missing_foreign_or_stale_name_is_refused() {
        let dir = temp_dir();
        let missing = HeartbeatPipeClient::connect(dir.path())
            .err()
            .map(|err| err.kind());
        assert_eq!(missing, Some(ErrorKind::NotFound));
        let file = dir.path().join(PIPE_NAME_FILE);
        for foreign in [
            r"\\otherhost\pipe\dns-quorum-filter\heartbeat-0123456789abcdef0123456789abcdef",
            r"\\.\pipe\dns-quorum-filter\heartbeat-short",
        ] {
            std::fs::write(&file, foreign).unwrap_or_else(|err| panic!("{err}"));
            let refused = HeartbeatPipeClient::connect(dir.path())
                .err()
                .map(|err| err.kind());
            assert_eq!(refused, Some(ErrorKind::InvalidData), "{foreign}");
        }
        let server = HeartbeatPipeServer::bind(dir.path()).unwrap_or_else(|err| panic!("{err}"));
        drop(server);
        assert!(HeartbeatPipeClient::connect(dir.path()).is_err());
    }

    // Security: a client that connects and sends nothing is dropped, so it
    // cannot hold the only instance and starve the watcher.
    #[tokio::test(start_paused = true)]
    async fn a_silent_client_times_out() {
        let dir = temp_dir();
        let mut server =
            HeartbeatPipeServer::bind(dir.path()).unwrap_or_else(|err| panic!("{err}"));
        let _silent =
            HeartbeatPipeClient::connect(dir.path()).unwrap_or_else(|err| panic!("{err}"));
        if let Err(err) = server.accept().await {
            panic!("accept: {err}");
        }
        let err = server.respond_once(1).await.err().map(|err| err.kind());
        assert_eq!(err, Some(ErrorKind::TimedOut));
    }

    // Happy path + Concurrency: a real server/client ping→pong over the pipe,
    // seq echoed. Recovery: after the first client drops, the server recreates
    // the next instance (the Батч 3.3 loop's path) and a second client works.
    #[tokio::test]
    async fn ping_pong_round_trip_and_recreate_for_the_next_client() {
        let dir = temp_dir();
        let dir_path = dir.path().to_path_buf();
        let mut server = match HeartbeatPipeServer::bind(&dir_path) {
            Ok(server) => server,
            Err(err) => panic!("bind must succeed: {err}"),
        };

        for expected_seq in [1_u64, 2_u64] {
            let client_path = dir_path.clone();
            let client = tokio::spawn(async move {
                let mut client = match HeartbeatPipeClient::connect(&client_path) {
                    Ok(client) => client,
                    Err(err) => panic!("connect must succeed: {err}"),
                };
                match client.ping(expected_seq, 100).await {
                    Ok(pong) => pong,
                    Err(err) => panic!("ping must get a pong: {err}"),
                }
            });

            if let Err(err) = server.accept().await {
                panic!("accept must succeed: {err}");
            }
            let seen = match server.respond_once(200).await {
                Ok(frame) => frame,
                Err(err) => panic!("respond_once must succeed: {err}"),
            };
            assert_eq!(seen.kind, FrameKind::Ping);
            assert_eq!(seen.seq, expected_seq);

            let pong = match client.await {
                Ok(pong) => pong,
                Err(err) => panic!("client task must not panic: {err}"),
            };
            assert_eq!(pong.kind, FrameKind::Pong);
            assert_eq!(pong.seq, expected_seq, "pong echoes the ping seq");

            if expected_seq == 1 {
                if let Err(err) = server.recreate() {
                    panic!("recreate must succeed: {err}");
                }
            }
        }
    }
}
