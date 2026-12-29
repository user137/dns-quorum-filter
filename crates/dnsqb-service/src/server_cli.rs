//! T-305 batch 5 — the server edition's commands next to `--supervised`:
//! `config check`, `status [--json]`, `consent show|grant [--yes]|withdraw`,
//! `admin password set --password-stdin [--if-unset]` (batch 5b), `selftest
//! [--json]` (T-310, [`crate::selftest`]). Only in a `server` build.
//!
//! Nothing here writes into the data directory itself: the commands talk to
//! the running service — on Unix over its local admin socket, whose file
//! permissions decide who may (batch 5b); elsewhere over the TLS admin
//! channel pinned to the service's own `cert.pem` — and `config check` only
//! reads. A command run as another user (root) therefore can't leave files
//! the service account can't open. Consent while the service is stopped is
//! not offered yet — start the service first.
//!
//! Exit codes: 0 done / protected; 1 a negative answer (invalid config, not
//! protected, consent not given or not saved, password refused); 2 the
//! service doesn't answer or the data directory is missing; 64 a refused
//! command line (`main`, or a password on a terminal).

use std::io::{BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use zeroize::{Zeroize, Zeroizing};

use crate::admin::{
    AdminClient, AdminClientError, AdminStatusResponse, HeroStateView, LocalPasswordOutcome,
    LocalPasswordUpdate,
};
use crate::admin_auth::PasswordProblem;
use crate::config::DomainSharingConsent;

/// Where the privacy policy lives (same page the tray's consent dialog names).
const PRIVACY_POLICY_URL: &str = "https://user137.github.io/dns-quorum-filter/privacy.html";

pub(crate) use crate::selftest::{
    config_report, explain, is_denied, wire_name, Refusal, EXIT_NEGATIVE, EXIT_UNREACHABLE,
    SERVICE_TIMEOUT,
};
pub(crate) const EXIT_USAGE: u8 = 64;

/// A password on stdin longer than this is refused unread (the rule's limit
/// is 128 characters, at most 512 bytes).
const MAX_STDIN_PASSWORD_BYTES: u64 = 1024;

/// One command, its data directory and, on Unix, the admin socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliCommand {
    data_dir: Option<PathBuf>,
    admin_socket: Option<PathBuf>,
    action: CliAction,
}

impl CliCommand {
    /// The data directory, when given.
    pub(crate) fn data_dir(&self) -> Option<&Path> {
        self.data_dir.as_deref()
    }

    #[cfg(test)]
    pub(crate) fn new(data_dir: PathBuf, action: CliAction) -> Self {
        Self::with_socket(Some(data_dir), None, action)
    }

    /// The parser guarantees a data directory for `config check` and one of
    /// the two for the rest.
    pub(crate) fn with_socket(
        data_dir: Option<PathBuf>,
        admin_socket: Option<PathBuf>,
        action: CliAction,
    ) -> Self {
        Self {
            data_dir,
            admin_socket,
            action,
        }
    }
}

/// What to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CliAction {
    /// Validate `resolver_config.toml` and `overrides.toml`.
    ConfigCheck,
    /// The running service's state; the admin status DTO with `json`.
    Status {
        /// Print the DTO as JSON.
        json: bool,
    },
    /// The consent text and the current answer.
    ConsentShow,
    /// Give consent; without `yes`, only after a typed `yes` on a terminal.
    ConsentGrant {
        /// Skip the question (scripts).
        yes: bool,
    },
    /// Withdraw consent.
    ConsentWithdraw,
    /// Print a one-time browser link that sets the password (Unix, over the
    /// admin socket).
    AdminSetupLink,
    /// Check the installation and the running service; read-only, one
    /// outgoing query (T-310). A report per check, as JSON with `json`.
    Selftest {
        /// Print the report as JSON.
        json: bool,
    },
    /// Set the browser password from stdin (Unix, over the admin socket).
    AdminPasswordSet {
        /// `--password-stdin` was given (the parser refuses it missing).
        password_stdin: bool,
        /// Leave an existing password alone.
        if_unset: bool,
    },
}

/// Runs `command`; the process exit code.
pub async fn run_cli(command: &CliCommand) -> ExitCode {
    // Selftest reports a missing directory as one of its checks.
    if !matches!(command.action, CliAction::Selftest { .. }) {
        if let Some(dir) = command.data_dir.as_deref() {
            if let Err(code) = check_data_dir(dir) {
                return code;
            }
        }
    }
    match command.action {
        CliAction::ConfigCheck => match command.data_dir.as_deref() {
            Some(dir) => config_check(dir),
            None => fail(EXIT_USAGE, "config check needs --data-dir"),
        },
        CliAction::Status { json } => status(command, json).await,
        CliAction::ConsentShow => consent_show(command).await,
        CliAction::ConsentGrant { yes } => consent_set(command, true, yes).await,
        CliAction::ConsentWithdraw => consent_set(command, false, true).await,
        CliAction::AdminPasswordSet { if_unset, .. } => password_set(command, if_unset).await,
        CliAction::AdminSetupLink => setup_link(command).await,
        CliAction::Selftest { json } => crate::selftest::run(command, json).await,
    }
}

fn check_data_dir(dir: &Path) -> Result<(), ExitCode> {
    match std::fs::metadata(dir) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(fail(
            EXIT_UNREACHABLE,
            &format!("{} is not a directory", dir.display()),
        )),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Err(fail(
            EXIT_UNREACHABLE,
            &format!("no data directory at {}", dir.display()),
        )),
        // EACCES and the like: say so, not "missing".
        Err(err) => Err(fail(
            EXIT_UNREACHABLE,
            &format!("cannot open {}: {err}", dir.display()),
        )),
    }
}

impl Refusal {
    fn report(self) -> ExitCode {
        fail(self.code, &self.text)
    }
}

fn config_check(dir: &Path) -> ExitCode {
    let lines = match config_report(dir, true) {
        Ok(lines) => lines,
        Err(refusal) => return refusal.report(),
    };
    let mut code = ExitCode::SUCCESS;
    for (line, ok) in lines {
        say(&line);
        if !ok {
            code = ExitCode::from(EXIT_NEGATIVE);
        }
    }
    code
}

/// The running service's admin client, or the exit code saying why not.
fn client(command: &CliCommand) -> Result<AdminClient, ExitCode> {
    admin_channel(command).map_err(Refusal::report)
}

/// [`client`] without printing.
/// Unix: the local admin socket; whether it opens is the OS's decision.
#[cfg(unix)]
pub(crate) fn admin_channel(command: &CliCommand) -> Result<AdminClient, Refusal> {
    let socket = match (&command.admin_socket, &command.data_dir) {
        (Some(socket), _) => socket.clone(),
        (None, Some(dir)) => dir.join(crate::admin_socket::DEFAULT_SOCKET),
        (None, None) => return Err(Refusal::new(EXIT_USAGE, "this command needs --data-dir")),
    };
    match std::fs::symlink_metadata(&socket) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(Refusal::new(
                EXIT_UNREACHABLE,
                format!(
                    "the service is not running (no admin socket at {})",
                    socket.display()
                ),
            ))
        }
        Err(err) => {
            return Err(Refusal::new(
                EXIT_UNREACHABLE,
                format!(
                    "cannot reach {} ({err}); run as the service's account or root",
                    socket.display()
                ),
            )
            .denied_if(err.kind() == std::io::ErrorKind::PermissionDenied))
        }
    }
    AdminClient::over_socket(&socket).map_err(|err| {
        Refusal::new(
            EXIT_UNREACHABLE,
            format!("cannot build the admin client: {err}"),
        )
        .denied_if(is_denied(&err))
    })
}

/// Windows (T-305 batch 7b): the named pipe the running service published in
/// `<data-dir>\admin-pipe`. That directory is for administrators and the
/// service only, so an ordinary account stops here.
#[cfg(windows)]
pub(crate) fn admin_channel(command: &CliCommand) -> Result<AdminClient, Refusal> {
    use crate::admin_pipe::{is_valid_name, PIPE_NAME_FILE};
    let Some(dir) = &command.data_dir else {
        return Err(Refusal::new(EXIT_USAGE, "this command needs --data-dir"));
    };
    let file = dir.join(PIPE_NAME_FILE);
    let name = match std::fs::read_to_string(&file) {
        Ok(name) => name,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(Refusal::new(
                EXIT_UNREACHABLE,
                format!("the service is not running (no {})", file.display()),
            ))
        }
        Err(err) => {
            return Err(Refusal::new(
                EXIT_UNREACHABLE,
                format!(
                    "cannot read {} ({err}); run from an administrator prompt",
                    file.display()
                ),
            )
            .denied_if(err.kind() == std::io::ErrorKind::PermissionDenied))
        }
    };
    let name = name.trim();
    if !is_valid_name(name) {
        return Err(Refusal::new(
            EXIT_UNREACHABLE,
            format!("{} does not name an admin pipe", file.display()),
        ));
    }
    AdminClient::over_pipe(name, dir).map_err(|err| {
        Refusal::new(
            EXIT_UNREACHABLE,
            format!("cannot build the admin client: {}", explain(&err)),
        )
        .denied_if(is_denied(&err))
    })
}

/// Neither Unix nor Windows: no local admin channel; the service's TCP ports
/// serve `DoH` and the signed-in browser admin only.
#[cfg(not(any(unix, windows)))]
pub(crate) fn admin_channel(_command: &CliCommand) -> Result<AdminClient, Refusal> {
    Err(Refusal::new(
        EXIT_UNREACHABLE,
        "no command-line admin channel on this platform",
    ))
}

async fn fetch_status(client: &AdminClient) -> Result<AdminStatusResponse, ExitCode> {
    status_of(client).await.map_err(Refusal::report)
}

/// [`fetch_status`] without printing.
pub(crate) async fn status_of(client: &AdminClient) -> Result<AdminStatusResponse, Refusal> {
    match tokio::time::timeout(SERVICE_TIMEOUT, client.status()).await {
        Ok(Ok(status)) => Ok(status),
        Ok(Err(err)) => Err(Refusal::new(
            EXIT_UNREACHABLE,
            format!("the service does not answer: {}", explain(&err)),
        )
        .denied_if(is_denied(&err))),
        Err(_) => Err(Refusal::new(
            EXIT_UNREACHABLE,
            "the service did not answer within 10 s",
        )),
    }
}

async fn status(command: &CliCommand, json: bool) -> ExitCode {
    let status = match client(command) {
        Ok(client) => match fetch_status(&client).await {
            Ok(status) => status,
            Err(code) => return code,
        },
        Err(code) => return code,
    };
    if json {
        match serde_json::to_string_pretty(&status) {
            Ok(text) => say(&text),
            Err(err) => return fail(EXIT_NEGATIVE, &format!("cannot encode the status: {err}")),
        }
    } else {
        say(&format!("state: {}", wire_name(&status.hero_state)));
        say(&format!(
            "consent: {}",
            wire_name(&status.domain_sharing_consent)
        ));
        say(&format!("DoH: https://127.0.0.1:{}/dns-query", status.port));
        if let Some(fingerprint) = &status.cert_sha256 {
            say(&format!("certificate SHA-256: {fingerprint}"));
        }
        say(&format!("port 53: {}", wire_name(&status.plain_dns.state)));
        if let Some(lan) = &status.plain_dns.lan {
            say(&format!(
                "LAN: {} (allow_from {}); dropped: {} not allowed, {} over the rate limit, \
                 {} under load",
                lan.listening_on.join(", "),
                lan.allow_from.join(", "),
                lan.acl_dropped,
                lan.rate_limited,
                lan.udp_dropped
            ));
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs());
            if let Some(line) = lan.encrypted_summary(now) {
                say(&line);
            }
        }
    }
    if !json {
        if let Some(advice) = status_advice(status.hero_state) {
            say(&format!("next: {advice}"));
        }
    }
    if is_protected(status.hero_state) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_NEGATIVE)
    }
}

/// T-323: one next step for each state that needs one, in the CLI's own terms.
/// Exhaustive on purpose: a new hero state has to be placed here.
fn status_advice(state: HeroStateView) -> Option<&'static str> {
    match state {
        HeroStateView::Protected => None,
        HeroStateView::WatchdogGaveUp | HeroStateView::WatchdogRestarting => {
            Some("the service keeps restarting; see its log (journalctl -u dnsqb-service)")
        }
        HeroStateView::ConsentRequired => {
            Some("nothing is filtered until you allow it: dnsqb-service consent grant --data-dir <dir>")
        }
        HeroStateView::Offline => {
            Some("the service sees no internet; check this machine's network, firewall or proxy")
        }
        HeroStateView::Paused => Some("filtering is paused; turn it back on on the admin page"),
        HeroStateView::NoProviders => {
            Some("no filtering provider is on, so queries go out unfiltered; turn one on on the admin page")
        }
        HeroStateView::PlainDnsBindFailed => {
            Some("port 53 could not be opened; see what holds it: sudo ss -lunp 'sport = :53'")
        }
        HeroStateView::CertNotTrusted | HeroStateView::CertUnknown => {
            Some("clients must trust this service's certificate; compare the SHA-256 above")
        }
        HeroStateView::FiltersDegraded => {
            Some("filtering providers are not answering; run dnsqb-service selftest --data-dir <dir>")
        }
    }
}

/// Exhaustive on purpose: a new hero state has to be placed here.
fn is_protected(state: HeroStateView) -> bool {
    match state {
        HeroStateView::Protected => true,
        HeroStateView::WatchdogGaveUp
        | HeroStateView::WatchdogRestarting
        | HeroStateView::ConsentRequired
        | HeroStateView::Offline
        | HeroStateView::Paused
        | HeroStateView::NoProviders
        | HeroStateView::PlainDnsBindFailed
        | HeroStateView::CertNotTrusted
        | HeroStateView::FiltersDegraded
        | HeroStateView::CertUnknown => false,
    }
}

async fn consent_show(command: &CliCommand) -> ExitCode {
    match consent_text() {
        Ok(text) => say(&text),
        Err(code) => return code,
    }
    match client(command) {
        Ok(client) => match fetch_status(&client).await {
            Ok(status) => {
                say(&format!(
                    "consent: {}",
                    wire_name(&status.domain_sharing_consent)
                ));
                ExitCode::SUCCESS
            }
            Err(code) => code,
        },
        Err(code) => code,
    }
}

async fn consent_set(command: &CliCommand, grant: bool, confirmed: bool) -> ExitCode {
    let client = match client(command) {
        Ok(client) => client,
        Err(code) => return code,
    };
    if !confirmed {
        let text = match consent_text() {
            Ok(text) => text,
            Err(code) => return code,
        };
        if !ask_yes(&text) {
            return fail(EXIT_NEGATIVE, "consent not given");
        }
    }
    let status = match tokio::time::timeout(SERVICE_TIMEOUT, client.set_consent(grant)).await {
        Ok(Ok(status)) => status,
        Err(_) => {
            return fail(
                EXIT_UNREACHABLE,
                "no answer within 10 s; the change may or may not have been made, \
                 check with `consent show`",
            )
        }
        Ok(Err(err)) => {
            return fail(
                EXIT_UNREACHABLE,
                &format!(
                    "the request failed ({}); the change may or may not have been made, \
                     check with `consent show`",
                    explain(&err)
                ),
            )
        }
    };
    let wanted = if grant {
        DomainSharingConsent::Given
    } else {
        DomainSharingConsent::NotGiven
    };
    if status.domain_sharing_consent != wanted {
        return fail(EXIT_NEGATIVE, "the service did not take the change");
    }
    if !status.persisted {
        return fail(
            EXIT_NEGATIVE,
            "applied, but not saved: the service could not write resolver_config.toml, \
             so a restart undoes it",
        );
    }
    say(if grant {
        "consent given"
    } else {
        "consent withdrawn; nothing is sent any more"
    });
    ExitCode::SUCCESS
}

/// Reads the new password from stdin (never argv: other accounts can read a
/// process's arguments). One trailing newline is dropped, so
/// `printf '%s\n' "$P" |` and `printf %s "$P" |` both work.
fn read_password_stdin() -> Result<Zeroizing<String>, ExitCode> {
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Err(fail(
            EXIT_USAGE,
            "stdin is a terminal and would show the password: pipe it in, e.g. \
             `read -rs P && printf %s \"$P\" | dnsqb-service admin password set --password-stdin ...`",
        ));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    if let Err(err) = stdin
        .lock()
        .take(MAX_STDIN_PASSWORD_BYTES + 1)
        .read_to_end(&mut bytes)
    {
        return Err(fail(EXIT_NEGATIVE, &format!("cannot read stdin: {err}")));
    }
    if bytes.len() as u64 > MAX_STDIN_PASSWORD_BYTES {
        return Err(fail(EXIT_NEGATIVE, "the password on stdin is too long"));
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
        if bytes.last() == Some(&b'\r') {
            bytes.pop();
        }
    }
    match std::str::from_utf8(&bytes) {
        Ok("") => Err(fail(EXIT_NEGATIVE, "no password on stdin")),
        Ok(text) => Ok(Zeroizing::new(text.to_owned())),
        Err(_) => Err(fail(EXIT_NEGATIVE, "the password on stdin is not UTF-8")),
    }
}

/// Prints the link to stdout only: it sets the password, so it is a secret
/// for its 10 minutes.
async fn setup_link(command: &CliCommand) -> ExitCode {
    let client = match client(command) {
        Ok(client) => client,
        Err(code) => return code,
    };
    let mut link = match tokio::time::timeout(SERVICE_TIMEOUT, client.local_setup_link()).await {
        Ok(Ok(link)) => link,
        Ok(Err(AdminClientError::Request(err)))
            if err.status().is_some_and(|s| s.is_server_error()) =>
        {
            return fail(
                EXIT_NEGATIVE,
                "the service could not make a link (its log says why)",
            )
        }
        Ok(Err(err)) => {
            return fail(
                EXIT_UNREACHABLE,
                &format!("the service does not answer: {}", explain(&err)),
            )
        }
        Err(_) => return fail(EXIT_UNREACHABLE, "the service did not answer within 10 s"),
    };
    let port = link.admin_port;
    let minutes = link.expires_in_secs / 60;
    let url = Zeroizing::new(format!(
        "https://127.0.0.1:{port}/admin/ui#setup={}",
        link.token
    ));
    link.token.zeroize();
    say(&format!(
        "Open within {minutes} minutes, once, to set the browser password:\n  {}\n\
         From another computer: ssh -L {port}:127.0.0.1:{port} <this server>, then open it there.",
        url.as_str()
    ));
    if let Some(fingerprint) = &link.cert_sha256 {
        say(&format!(
            "The browser will warn about the certificate; its SHA-256 must be:\n  {fingerprint}"
        ));
    }
    ExitCode::SUCCESS
}

async fn password_set(command: &CliCommand, if_unset: bool) -> ExitCode {
    if cfg!(not(unix)) {
        return fail(
            EXIT_UNREACHABLE,
            "setting the password needs the local admin socket, which is Unix-only for now",
        );
    }
    let password = match read_password_stdin() {
        Ok(password) => password,
        Err(code) => return code,
    };
    let client = match client(command) {
        Ok(client) => client,
        Err(code) => return code,
    };
    let mut update = LocalPasswordUpdate {
        password: password.to_string(),
        if_unset,
    };
    let answer = tokio::time::timeout(SERVICE_TIMEOUT, client.set_local_password(&update)).await;
    update.password.zeroize();
    let response = match answer {
        Ok(Ok(response)) => response,
        Ok(Err(AdminClientError::Request(err)))
            if err.status().is_some_and(|s| s.is_server_error()) =>
        {
            return fail(
                EXIT_NEGATIVE,
                "the service could not save the password (its log says why)",
            )
        }
        Ok(Err(err)) => {
            return fail(
                EXIT_UNREACHABLE,
                &format!("the service does not answer: {}", explain(&err)),
            )
        }
        Err(_) => {
            return fail(
                EXIT_UNREACHABLE,
                "no answer within 10 s; the password may or may not have been set",
            )
        }
    };
    match (response.outcome, response.problem) {
        (LocalPasswordOutcome::Saved, _) => {
            say("password set; every browser session was signed out");
            ExitCode::SUCCESS
        }
        (LocalPasswordOutcome::AlreadySet, _) => {
            say("a password is already set; left unchanged (--if-unset)");
            ExitCode::SUCCESS
        }
        (LocalPasswordOutcome::Rejected, problem) => fail(
            EXIT_NEGATIVE,
            match problem {
                Some(PasswordProblem::TooShort) => "too short: use at least 15 characters",
                Some(PasswordProblem::TooLong) => "too long: use at most 128 characters",
                Some(PasswordProblem::Common) => "too common or too simple: choose another",
                None => "refused",
            },
        ),
    }
}

/// The same words the settings page shows (English), and the policy link.
/// Missing text is a failure: consent is never asked for without it.
fn consent_text() -> Result<String, ExitCode> {
    crate::admin_ui::i18n_dict("en")
        .and_then(|json| serde_json::from_str::<serde_json::Value>(json).ok())
        .and_then(|dict| {
            dict.get("hero.CONSENT_REQUIRED.detail.server")
                .and_then(serde_json::Value::as_str)
                .map(|detail| format!("{detail}\n\nPrivacy policy: {PRIVACY_POLICY_URL}"))
        })
        .ok_or_else(|| fail(EXIT_NEGATIVE, "the consent text is missing from this build"))
}

/// `yes` typed on a terminal. Anything else — no terminal, end of input, a
/// read error, another answer — is a no.
fn ask_yes(text: &str) -> bool {
    let stdin = std::io::stdin();
    if !stdin.is_terminal() {
        let _ = writeln!(
            std::io::stderr(),
            "dnsqb-service: not a terminal; pass --yes to give consent from a script"
        );
        return false;
    }
    say(text);
    let mut out = std::io::stdout();
    // A closed stdout can't show the question; the answer below still decides.
    let _ = write!(out, "\nType yes to allow: ");
    let _ = out.flush();
    let mut answer = String::new();
    match stdin.lock().read_line(&mut answer) {
        Ok(read) if read > 0 => is_yes(&answer),
        _ => false,
    }
}

/// T-323: `yes` or `y`, in any case — what a terminal user types.
fn is_yes(answer: &str) -> bool {
    let answer = answer.trim();
    answer.eq_ignore_ascii_case("yes") || answer.eq_ignore_ascii_case("y")
}

fn say(text: &str) {
    // A closed stdout (`| head`) is not worth a panic (T-246).
    let _ = writeln!(std::io::stdout(), "{text}");
}

fn fail(code: u8, text: &str) -> ExitCode {
    let _ = writeln!(std::io::stderr(), "dnsqb-service: {text}");
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::{config_check, consent_text, is_protected, wire_name};
    use crate::admin::HeroStateView;
    use std::process::ExitCode;

    #[test]
    fn only_protected_is_success() {
        assert!(is_protected(HeroStateView::Protected));
        assert!(!is_protected(HeroStateView::ConsentRequired));
        assert!(!is_protected(HeroStateView::PlainDnsBindFailed));
    }

    #[test]
    fn the_consent_text_is_the_settings_page_text_with_the_policy_link() {
        let Ok(text) = consent_text() else {
            panic!("consent text");
        };
        assert!(text.contains("unfiltered reference DNS"), "{text}");
        assert!(text.contains("devices that use this server"), "{text}");
        assert!(!text.contains("browser"), "{text}");
        assert!(text.contains("/privacy.html"), "{text}");
    }

    #[test]
    fn yes_and_y_in_any_case_are_consent_anything_else_is_not() {
        for answer in ["yes", "YES", "Yes\n", " y ", "Y\r\n"] {
            assert!(super::is_yes(answer), "{answer:?}");
        }
        for answer in ["", "no", "n", "yess", "ye", "yes please", "так"] {
            assert!(!super::is_yes(answer), "{answer:?}");
        }
    }

    #[test]
    fn only_a_protected_state_has_no_advice() {
        use HeroStateView as H;
        for state in [
            H::WatchdogGaveUp,
            H::WatchdogRestarting,
            H::ConsentRequired,
            H::Offline,
            H::Paused,
            H::NoProviders,
            H::PlainDnsBindFailed,
            H::CertNotTrusted,
            H::FiltersDegraded,
            H::CertUnknown,
        ] {
            assert!(super::status_advice(state).is_some(), "{state:?}");
        }
        assert_eq!(super::status_advice(H::Protected), None);
    }

    #[test]
    fn wire_names_are_the_dto_spelling() {
        assert_eq!(wire_name(&HeroStateView::Protected), "PROTECTED");
    }

    // The data dir is owner-only: another account can't learn the port, so
    // `status` is "no answer" (2), never "not protected" (1); `config check`
    // still says the config could not be checked (1).
    #[cfg(unix)]
    #[tokio::test]
    async fn an_unreadable_data_dir_is_no_answer_for_status() {
        use super::{run_cli, CliAction, CliCommand};
        use std::os::unix::fs::PermissionsExt;
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        if let Err(err) = std::fs::write(dir.path().join("resolver_config.toml"), "port = 8443\n") {
            panic!("{err}");
        }
        let set =
            |mode| std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode));
        if let Err(err) = set(0o000) {
            panic!("{err}");
        }
        // root ignores the mode; nothing to check then.
        let readable = std::fs::read_dir(dir.path()).is_ok();
        let status = run_cli(&CliCommand::new(
            dir.path().to_path_buf(),
            CliAction::Status { json: false },
        ))
        .await;
        let check = config_check(dir.path());
        if let Err(err) = set(0o700) {
            panic!("{err}");
        }
        if !readable {
            assert_eq!(status, ExitCode::from(2));
            assert_eq!(check, ExitCode::from(1));
        }
    }

    #[test]
    fn config_check_accepts_defaults_and_rejects_a_bad_file() {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        assert_eq!(config_check(dir.path()), ExitCode::SUCCESS);
        if let Err(err) = std::fs::write(dir.path().join("resolver_config.toml"), "port = 0\n") {
            panic!("{err}");
        }
        assert_eq!(config_check(dir.path()), ExitCode::from(1));
        if let Err(err) = std::fs::write(dir.path().join("resolver_config.toml"), "port = 8443\n") {
            panic!("{err}");
        }
        assert_eq!(config_check(dir.path()), ExitCode::SUCCESS);
        let same = "port = 8443\n[admin]\nport = 8443\n";
        if let Err(err) = std::fs::write(dir.path().join("resolver_config.toml"), same) {
            panic!("{err}");
        }
        assert_eq!(config_check(dir.path()), ExitCode::from(1));
    }
}
