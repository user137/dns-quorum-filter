//! T-305 batch 5: the server edition's supervised mode on a real process —
//! start, `/health`, SIGTERM, exit codes. Unix only (SIGTERM); built only with
//! the `server` feature (`required-features` in `Cargo.toml`).
//!
//! Only the first test lets the service get as far as its background tasks
//! (one `GeoIP`/reachability start, stopped within seconds); the others fail
//! before anything talks to the network.
#![cfg(unix)]

use std::fs;
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use dnsqb_service::AdminClient;

const BIN: &str = env!("CARGO_BIN_EXE_dnsqb-service");

fn free_port() -> u16 {
    match std::net::TcpListener::bind("127.0.0.1:0").and_then(|socket| socket.local_addr()) {
        Ok(addr) => addr.port(),
        Err(err) => panic!("free port: {err}"),
    }
}

fn write_config(dir: &Path, port: u16, extra: &str) {
    let config = format!("port = {port}\n{extra}");
    if let Err(err) = fs::write(dir.join("resolver_config.toml"), config) {
        panic!("config: {err}");
    }
}

/// The service with its stderr (the whole log in this mode) captured; the
/// logs these tests produce stay far below a pipe buffer.
fn start(dir: &Path, credentials: Option<&Path>) -> Child {
    let mut command = Command::new(BIN);
    command
        .args(["--supervised", "--data-dir"])
        .arg(dir)
        .env_remove("CREDENTIALS_DIRECTORY")
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    if let Some(credentials) = credentials {
        command.env("CREDENTIALS_DIRECTORY", credentials);
    }
    match command.spawn() {
        Ok(child) => child,
        Err(err) => panic!("spawn: {err}"),
    }
}

fn stderr_of(child: &mut Child) -> String {
    use std::io::Read;
    let mut text = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        if let Err(err) = stderr.read_to_string(&mut text) {
            panic!("stderr: {err}");
        }
    }
    text
}

fn wait_exit(child: &mut Child, limit: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(err) => panic!("wait: {err}"),
        }
    }
    // Never leave a stray service behind a failed assertion.
    let _ = child.kill();
    let _ = child.wait();
    None
}

fn tempdir() -> tempfile::TempDir {
    match tempfile::tempdir() {
        Ok(dir) => dir,
        Err(err) => panic!("tempdir: {err}"),
    }
}

#[tokio::test]
async fn starts_answers_health_and_stops_cleanly_on_sigterm() {
    let dir = tempdir();
    let port = free_port();
    // The query-log key comes from a systemd credential.
    write_config(dir.path(), port, "persist_query_log = true\n");
    let credentials = tempdir();
    if let Err(err) = fs::write(credentials.path().join("dnsqb-persistence-key"), [9u8; 32]) {
        panic!("credential: {err}");
    }
    // The tray's flag files mean nothing to a supervised service.
    if let Err(err) = fs::write(dir.path().join("quit.flag"), b"") {
        panic!("quit.flag: {err}");
    }
    let mut child = start(dir.path(), Some(credentials.path()));

    let deadline = Instant::now() + Duration::from_secs(30);
    let healthy = loop {
        if dir.path().join("cert.pem").exists() {
            if let Ok(client) = AdminClient::new(dir.path(), port) {
                if client.health().await.is_ok() {
                    break true;
                }
            }
        }
        if Instant::now() > deadline {
            break false;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    };
    let pid = child.id().to_string();
    let signalled = Command::new("/bin/kill").args(["-TERM", &pid]).status();
    let status = wait_exit(&mut child, Duration::from_secs(15));

    assert!(healthy, "no /health answer within 30 s");
    assert!(matches!(signalled, Ok(status) if status.success()));
    assert!(status.is_some_and(|status| status.success()), "{status:?}");
    assert!(
        !dir.path().join("logs").exists(),
        "supervised logs go to stderr"
    );
    let log = stderr_of(&mut child);
    assert!(log.contains("restored 0 query-log entries"), "{log}");
    assert!(log.contains("SIGTERM received"), "{log}");
}

#[test]
fn a_taken_port_fails_startup() {
    let dir = tempdir();
    let taken = match std::net::TcpListener::bind("127.0.0.1:0") {
        Ok(socket) => socket,
        Err(err) => panic!("bind: {err}"),
    };
    let port = match taken.local_addr() {
        Ok(addr) => addr.port(),
        Err(err) => panic!("addr: {err}"),
    };
    write_config(dir.path(), port, "");
    let mut child = start(dir.path(), None);
    let status = wait_exit(&mut child, Duration::from_secs(20));
    assert!(status.is_some_and(|status| !status.success()), "{status:?}");
    let log = stderr_of(&mut child);
    assert!(log.contains("already in use"), "{log}");
}

#[test]
fn a_second_instance_on_the_same_data_dir_fails() {
    let dir = tempdir();
    write_config(dir.path(), free_port(), "");
    // The same exclusive lock the running instance would hold.
    let lock = match fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.path().join("service.lock"))
    {
        Ok(file) => file,
        Err(err) => panic!("lock file: {err}"),
    };
    if let Err(err) = lock.try_lock() {
        panic!("lock: {err:?}");
    }
    let mut child = start(dir.path(), None);
    let status = wait_exit(&mut child, Duration::from_secs(20));
    assert!(status.is_some_and(|status| !status.success()), "{status:?}");
    let log = stderr_of(&mut child);
    assert!(log.contains("already running"), "{log}");
}

#[test]
fn a_relative_data_dir_is_refused() {
    let mut child = match Command::new(BIN)
        .args(["--supervised", "--data-dir", "state"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => panic!("spawn: {err}"),
    };
    let status = wait_exit(&mut child, Duration::from_secs(10));
    assert_eq!(status.and_then(|status| status.code()), Some(64));
}
