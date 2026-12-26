//! T-305 batch 5: the server edition's supervised mode on a real process —
//! start, `/health`, SIGTERM, exit codes. Unix only (SIGTERM); built only with
//! the `server` feature (`required-features` in `Cargo.toml`).
//!
//! Only the first test lets the service get as far as its background tasks
//! (one `GeoIP`/reachability start, stopped within seconds); the others fail
//! before anything talks to the network.
#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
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

/// Writes the config with a free admin port (bound at startup, fatal when
/// taken: parallel tests must not share the default); returns that port.
fn write_config(dir: &Path, port: u16, extra: &str) -> u16 {
    let admin = free_port();
    let config = format!("port = {port}\n{extra}\n[admin]\nport = {admin}\n");
    if let Err(err) = fs::write(dir.join("resolver_config.toml"), config) {
        panic!("config: {err}");
    }
    admin
}

/// An HTTPS client pinned to the service's `cert.pem`; HTTP/1 so a test can
/// send its own `Host`.
fn pinned_client(dir: &Path) -> reqwest::Client {
    let pem = fs::read(dir.join("cert.pem")).unwrap_or_default();
    let built = reqwest::Certificate::from_pem(&pem).and_then(|cert| {
        reqwest::Client::builder()
            .tls_certs_only([cert])
            .no_proxy()
            .http1_only()
            .timeout(Duration::from_secs(10))
            .build()
    });
    match built {
        Ok(client) => client,
        Err(err) => panic!("client: {err}"),
    }
}

async fn http_status(request: reqwest::RequestBuilder) -> u16 {
    match request.send().await {
        Ok(response) => response.status().as_u16(),
        Err(err) => panic!("request: {err}"),
    }
}

async fn session_token(request: reqwest::RequestBuilder) -> String {
    let response = match request.send().await {
        Ok(response) => response,
        Err(err) => panic!("request: {err}"),
    };
    assert_eq!(response.status().as_u16(), 200);
    let body: serde_json::Value = response.json().await.unwrap_or_default();
    body["token"].as_str().unwrap_or_default().to_owned()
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
fn an_admin_port_equal_to_the_doh_port_fails_startup() {
    let dir = tempdir();
    let port = free_port();
    let config = format!("port = {port}\n[admin]\nport = {port}\n");
    if let Err(err) = fs::write(dir.path().join("resolver_config.toml"), config) {
        panic!("config: {err}");
    }
    let mut child = start(dir.path(), None);
    let status = wait_exit(&mut child, Duration::from_secs(20));
    assert!(status.is_some_and(|status| !status.success()), "{status:?}");
    let log = stderr_of(&mut child);
    assert!(log.contains("also the DoH port"), "{log}");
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

/// One DoH POST for `name` A, pinned to the service's own `cert.pem`.
async fn doh_a(dir: &Path, port: u16, name: &str) -> hickory_proto::op::Message {
    use hickory_proto::op::{Message, Query};
    use hickory_proto::rr::{Name, RecordType};
    use std::str::FromStr;
    let mut query = Message::query();
    let Ok(name) = Name::from_str(name) else {
        panic!("name");
    };
    query.add_query(Query::query(name, RecordType::A));
    let body = match query.to_vec() {
        Ok(body) => body,
        Err(err) => panic!("encode: {err}"),
    };
    let cert = match fs::read(dir.join("cert.pem")).map(|pem| reqwest::Certificate::from_pem(&pem))
    {
        Ok(Ok(cert)) => cert,
        other => panic!("cert: {other:?}"),
    };
    let client = match reqwest::Client::builder().tls_certs_only([cert]).build() {
        Ok(client) => client,
        Err(err) => panic!("client: {err}"),
    };
    let response = client
        .post(format!("https://127.0.0.1:{port}/dns-query"))
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(body)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status);
    let bytes = match response {
        Ok(response) => match response.bytes().await {
            Ok(bytes) => bytes,
            Err(err) => panic!("body: {err}"),
        },
        Err(err) => panic!("doh: {err}"),
    };
    match Message::from_vec(&bytes) {
        Ok(message) => message,
        Err(err) => panic!("decode: {err}"),
    }
}

async fn wait_healthy(dir: &Path, port: u16) -> bool {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if dir.join("cert.pem").exists() {
            if let Ok(client) = AdminClient::new(dir, port) {
                if client.health().await.is_ok() {
                    return true;
                }
            }
        }
        if Instant::now() > deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

fn sigterm(child: &mut Child) -> Option<ExitStatus> {
    let pid = child.id().to_string();
    let signalled = Command::new("/bin/kill").args(["-TERM", &pid]).status();
    assert!(matches!(signalled, Ok(status) if status.success()));
    wait_exit(child, Duration::from_secs(15))
}

/// A server command's exit code.
fn cli_code(command: &[&str], dir: &Path, cwd: &Path) -> Option<i32> {
    match Command::new(BIN)
        .args(command)
        .arg("--data-dir")
        .arg(dir)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) => output.status.code(),
        Err(err) => panic!("{command:?}: {err}"),
    }
}

/// `admin password set --password-stdin` with `password` piped in; the exit
/// code and stdout.
fn password_set(dir: &Path, cwd: &Path, password: &str, extra: &[&str]) -> (Option<i32>, String) {
    use std::io::Write as _;
    let mut child = match Command::new(BIN)
        .args(["admin", "password", "set", "--password-stdin"])
        .args(extra)
        .arg("--data-dir")
        .arg(dir)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => panic!("password set: {err}"),
    };
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(err) = writeln!(stdin, "{password}") {
            panic!("stdin: {err}");
        }
    }
    match child.wait_with_output() {
        Ok(output) => (
            output.status.code(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        ),
        Err(err) => panic!("password set: {err}"),
    }
}

fn is_empty_dir(dir: &Path) -> bool {
    match fs::read_dir(dir) {
        Ok(mut entries) => entries.next().is_none(),
        Err(err) => panic!("read_dir: {err}"),
    }
}

/// The first-run path an operator takes: nothing resolves before consent,
/// `consent grant --yes` turns filtering on, the log survives a restart, and
/// nothing is written outside the data directory. The domain is on the
/// manual blocklist, so no upstream is ever asked.
#[tokio::test]
async fn consent_then_filtering_then_restart_keeps_the_log() {
    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::RData;
    let dir = tempdir();
    let home = tempdir();
    let cwd = tempdir();
    let port = free_port();
    // The cache persister too: every persister must end on SIGTERM well
    // inside the 15 s wait below.
    let admin_port = write_config(
        dir.path(),
        port,
        "persist_query_log = true\npersist_cache = true\n",
    );
    if let Err(err) = fs::write(
        dir.path().join("overrides.toml"),
        "blocklist = [\"blocked.example\"]\n",
    ) {
        panic!("overrides: {err}");
    }
    let credentials = tempdir();
    if let Err(err) = fs::write(credentials.path().join("dnsqb-persistence-key"), [7u8; 32]) {
        panic!("credential: {err}");
    }
    let run = |dir: &Path| {
        let mut command = Command::new(BIN);
        command
            .args(["--supervised", "--data-dir"])
            .arg(dir)
            .env("CREDENTIALS_DIRECTORY", credentials.path())
            .env("HOME", home.path())
            .current_dir(cwd.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        match command.spawn() {
            Ok(child) => child,
            Err(err) => panic!("spawn: {err}"),
        }
    };

    let mut child = run(dir.path());
    assert!(
        wait_healthy(dir.path(), port).await,
        "no /health within 30 s"
    );
    let before = doh_a(dir.path(), port, "blocked.example.").await;
    assert_eq!(before.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(cli_code(&["status"], dir.path(), cwd.path()), Some(1));

    // A server shell's proxy setting must not reach the loopback admin channel.
    let granted = Command::new(BIN)
        .args(["consent", "grant", "--yes", "--data-dir"])
        .arg(dir.path())
        .env("HOME", home.path())
        .env("HTTPS_PROXY", "http://127.0.0.1:1")
        .env("https_proxy", "http://127.0.0.1:1")
        .current_dir(cwd.path())
        .stdin(Stdio::null())
        .output();
    match &granted {
        Ok(output) => assert!(output.status.success(), "{output:?}"),
        Err(err) => panic!("consent: {err}"),
    }
    let status = Command::new(BIN)
        .args(["status", "--json", "--data-dir"])
        .arg(dir.path())
        .current_dir(cwd.path())
        .output();
    match &status {
        Ok(output) => {
            let text = String::from_utf8_lossy(&output.stdout);
            assert!(
                text.contains("\"domain_sharing_consent\": \"given\""),
                "{text}"
            );
        }
        Err(err) => panic!("status: {err}"),
    }

    assert_eq!(cli_code(&["status"], dir.path(), cwd.path()), Some(0));

    // T-305 batch 5b: the browser password, over the owner-only admin socket.
    let socket = dir.path().join("admin.sock");
    let mode = |path: &Path| fs::metadata(path).map(|meta| meta.permissions().mode() & 0o777);
    assert_eq!(mode(&socket).ok(), Some(0o600));
    let password = "violet kettle under the stairs";
    assert_eq!(
        password_set(dir.path(), cwd.path(), "too short", &[]).0,
        Some(1)
    );
    assert!(!dir.path().join("admin-auth").exists());
    let (code, out) = password_set(dir.path(), cwd.path(), password, &[]);
    assert_eq!(code, Some(0), "{out}");
    let auth = dir.path().join("admin-auth");
    assert_eq!(mode(&auth).ok(), Some(0o600));
    let stored = fs::read_to_string(&auth).unwrap_or_default();
    assert!(stored.starts_with("$argon2id$"), "{stored}");
    assert!(!stored.contains(password));
    let (code, out) = password_set(
        dir.path(),
        cwd.path(),
        "another long enough passphrase",
        &["--if-unset"],
    );
    assert_eq!(code, Some(0));
    assert!(out.contains("already set"), "{out}");
    assert_eq!(fs::read_to_string(&auth).unwrap_or_default(), stored);
    // The socket alone is enough for a command that talks to the service.
    let by_socket = Command::new(BIN)
        .args(["status", "--admin-socket"])
        .arg(&socket)
        .current_dir(cwd.path())
        .stdin(Stdio::null())
        .output();
    assert!(
        matches!(&by_socket, Ok(output) if output.status.code() == Some(0)),
        "{by_socket:?}"
    );

    // The signed-in admin listener: its own port, loopback Host only, a
    // session for everything but the page and sign-in; the DoH port serves
    // no admin route.
    let web = pinned_client(dir.path());
    let admin_url = |path: &str| format!("https://127.0.0.1:{admin_port}{path}");
    assert_eq!(http_status(web.get(admin_url("/admin/status"))).await, 401);
    assert_eq!(http_status(web.get(admin_url("/admin/ui"))).await, 200);
    assert_eq!(
        http_status(
            web.get(admin_url("/admin/ui"))
                .header("host", "evil.example")
        )
        .await,
        403
    );
    let doh_admin = format!("https://127.0.0.1:{port}/admin/status");
    assert_eq!(http_status(web.get(doh_admin)).await, 404);
    let signed_in = session_token(
        web.post(admin_url("/admin/login"))
            .json(&serde_json::json!({ "password": password })),
    )
    .await;
    let bearer = format!("Bearer {signed_in}");
    assert_eq!(
        http_status(
            web.get(admin_url("/admin/status"))
                .header("authorization", &bearer)
        )
        .await,
        200
    );
    assert_eq!(
        http_status(
            web.post(admin_url("/admin/shutdown"))
                .header("authorization", &bearer)
        )
        .await,
        404
    );

    // A setup link replaces the password and signs in; the old session ends.
    let link = Command::new(BIN)
        .args(["admin", "setup-link", "--data-dir"])
        .arg(dir.path())
        .current_dir(cwd.path())
        .stdin(Stdio::null())
        .output();
    let link_text = match &link {
        Ok(output) if output.status.success() => {
            String::from_utf8_lossy(&output.stdout).into_owned()
        }
        other => panic!("setup-link: {other:?}"),
    };
    let setup_token = link_text
        .split("#setup=")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_default()
        .to_owned();
    assert_eq!(setup_token.len(), 43, "{link_text}");
    assert!(link_text.contains(&format!("127.0.0.1:{admin_port}/admin/ui#setup=")));
    let new_password = "another long enough passphrase";
    let fresh = session_token(
        web.post(admin_url("/admin/setup"))
            .json(&serde_json::json!({ "token": setup_token, "password": new_password })),
    )
    .await;
    assert_eq!(
        http_status(
            web.get(admin_url("/admin/status"))
                .header("authorization", &bearer)
        )
        .await,
        401
    );
    let fresh_bearer = format!("Bearer {fresh}");
    assert_eq!(
        http_status(
            web.post(admin_url("/admin/logout"))
                .header("authorization", &fresh_bearer)
        )
        .await,
        204
    );

    // A stopped (not dead) service still accepts TCP: the command must give up.
    let pid = child.id().to_string();
    let stopped = Command::new("/bin/kill").args(["-STOP", &pid]).status();
    assert!(matches!(stopped, Ok(status) if status.success()));
    let started = Instant::now();
    let hung = cli_code(&["status"], dir.path(), cwd.path());
    let resumed = Command::new("/bin/kill").args(["-CONT", &pid]).status();
    assert!(matches!(resumed, Ok(status) if status.success()));
    assert_eq!(hung, Some(2));
    assert!(started.elapsed() < Duration::from_secs(20));

    let after = doh_a(dir.path(), port, "blocked.example.").await;
    assert_eq!(after.metadata.response_code, ResponseCode::NoError);
    let blocked = after.answers.iter().any(
        |record| matches!(&record.data, RData::A(a) if a.0 == std::net::Ipv4Addr::UNSPECIFIED),
    );
    assert!(blocked, "{after:?}");

    let cert_before = fs::read(dir.path().join("cert.pem")).unwrap_or_default();
    assert_eq!(mode(&dir.path().join("tls-key.pem")).ok(), Some(0o600));
    let first = sigterm(&mut child);
    assert!(first.is_some_and(|status| status.success()), "{first:?}");
    assert_eq!(cli_code(&["status"], dir.path(), cwd.path()), Some(2));
    assert!(!socket.exists(), "the socket is removed on exit");
    let log = stderr_of(&mut child);
    assert!(
        log.contains("admin socket POST /admin/local/password -> 200 (uid:"),
        "{log}"
    );
    assert!(!log.contains(password), "the password reached the log");
    assert!(!log.contains(new_password), "the password reached the log");
    assert!(
        !log.contains(&setup_token),
        "the setup link reached the log"
    );
    assert!(
        !log.contains(&signed_in) && !log.contains(&fresh),
        "a session reached the log"
    );
    assert!(log.contains("admin POST /admin/login -> 200"), "{log}");
    let config = fs::read_to_string(dir.path().join("resolver_config.toml")).unwrap_or_default();
    assert!(!config.contains("argon2"), "the hash reached the config");

    let mut child = run(dir.path());
    assert!(
        wait_healthy(dir.path(), port).await,
        "no /health after restart"
    );
    assert_eq!(
        fs::read(dir.path().join("cert.pem")).unwrap_or_default(),
        cert_before,
        "a restart must keep the certificate"
    );
    let second = sigterm(&mut child);
    assert!(second.is_some_and(|status| status.success()), "{second:?}");
    let log = stderr_of(&mut child);
    assert!(log.contains("restored 1 query-log entries"), "{log}");
    assert!(is_empty_dir(home.path()), "HOME written to");
    assert!(is_empty_dir(cwd.path()), "working directory written to");
}

/// `selftest --json`: the named result of every check.
fn selftest(dir: &Path, cwd: &Path) -> (Option<i32>, serde_json::Value) {
    match Command::new(BIN)
        .args(["selftest", "--json", "--data-dir"])
        .arg(dir)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .output()
    {
        Ok(output) => (
            output.status.code(),
            serde_json::from_slice(&output.stdout).unwrap_or_default(),
        ),
        Err(err) => panic!("selftest: {err}"),
    }
}

fn result_of<'a>(report: &'a serde_json::Value, name: &str) -> &'a str {
    report["checks"]
        .as_array()
        .and_then(|checks| checks.iter().find(|check| check["name"] == name))
        .and_then(|check| check["result"].as_str())
        .unwrap_or("missing")
}

/// T-310: `selftest` before and after consent. Its one live query reaches
/// the providers, so the `filtering` result depends on the runner's network
/// and is only required to be there; the rest are answered locally.
#[tokio::test]
async fn selftest_names_the_missing_consent_then_passes_the_local_checks() {
    let dir = tempdir();
    // A temporary directory follows the umask (often 0755); selftest warns about that.
    if let Err(err) = fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)) {
        panic!("chmod: {err}");
    }
    let cwd = tempdir();
    let port = free_port();
    write_config(dir.path(), port, "");
    if let Err(err) = fs::write(
        dir.path().join("overrides.toml"),
        "blocklist = [\"blocked.example\", \"*.wild.example\"]\n",
    ) {
        panic!("overrides: {err}");
    }
    let mut child = start(dir.path(), None);
    assert!(
        wait_healthy(dir.path(), port).await,
        "no /health within 30 s"
    );

    let (code, report) = selftest(dir.path(), cwd.path());
    assert_eq!(code, Some(1), "{report}");
    assert_eq!(report["exit"], 1);
    assert_eq!(result_of(&report, "consent"), "fail");
    assert_eq!(result_of(&report, "filtering"), "skip");
    assert_eq!(result_of(&report, "block"), "skip");

    assert_eq!(
        cli_code(&["consent", "grant", "--yes"], dir.path(), cwd.path()),
        Some(0)
    );
    let (code, report) = selftest(dir.path(), cwd.path());
    for (name, expected) in [
        ("data_directory", "ok"),
        ("configuration", "ok"),
        ("service", "ok"),
        ("consent", "ok"),
        ("doh_listener", "ok"),
        ("port_53", "skip"),
        ("block", "ok"),
        ("browser_sign_in", "info"),
    ] {
        assert_eq!(result_of(&report, name), expected, "{name}: {report}");
    }
    assert_ne!(result_of(&report, "filtering"), "missing", "{report}");
    assert_eq!(report["exit"].as_i64(), code.map(i64::from));
    // The blocklist entry is never printed.
    assert!(!report.to_string().contains("blocked.example"), "{report}");

    let status = sigterm(&mut child);
    assert!(status.is_some_and(|status| status.success()), "{status:?}");
}
