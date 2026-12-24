//! T-305 batch 5 — the server edition's commands next to `--supervised`:
//! `config check`, `status [--json]`, `consent show|grant [--yes]|withdraw`.
//! Only in a `server` build.
//!
//! Nothing here writes into the data directory itself: `status` and
//! `consent` talk to the running service over its admin channel (pinned to
//! the service's own `cert.pem`), and `config check` only reads. A command
//! run as another user (root) therefore can't leave files the service
//! account can't open. Consent while the service is stopped is not offered
//! yet — start the service first.
//!
//! Exit codes: 0 done / protected; 1 a negative answer (invalid config, not
//! protected, consent not given or not saved); 2 the service doesn't answer
//! or the data directory is missing; 64 a refused command line (`main`).

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use crate::admin::{AdminClient, AdminClientError, AdminStatusResponse, HeroStateView};
use crate::config::{ConfigError, DomainSharingConsent, ResolverConfig};
use crate::overrides::OverrideLists;

/// Where the privacy policy lives (same page the tray's consent dialog names).
const PRIVACY_POLICY_URL: &str = "https://user137.github.io/dns-quorum-filter/privacy.html";

/// How long a command waits for the service: a stopped-but-alive process
/// still accepts TCP in the kernel and would otherwise hang the command.
const SERVICE_TIMEOUT: Duration = Duration::from_secs(10);

const EXIT_NEGATIVE: u8 = 1;
const EXIT_UNREACHABLE: u8 = 2;

/// One command and the data directory it works on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliCommand {
    data_dir: PathBuf,
    action: CliAction,
}

impl CliCommand {
    pub(crate) fn new(data_dir: PathBuf, action: CliAction) -> Self {
        Self { data_dir, action }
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
}

/// Runs `command`; the process exit code.
pub async fn run_cli(command: &CliCommand) -> ExitCode {
    let dir = command.data_dir.as_path();
    match std::fs::metadata(dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return fail(
                EXIT_UNREACHABLE,
                &format!("{} is not a directory", dir.display()),
            )
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return fail(
                EXIT_UNREACHABLE,
                &format!("no data directory at {}", dir.display()),
            )
        }
        // EACCES and the like: say so, not "missing".
        Err(err) => {
            return fail(
                EXIT_UNREACHABLE,
                &format!("cannot open {}: {err}", dir.display()),
            )
        }
    }
    match command.action {
        CliAction::ConfigCheck => config_check(dir),
        CliAction::Status { json } => status(dir, json).await,
        CliAction::ConsentShow => consent_show(dir).await,
        CliAction::ConsentGrant { yes } => consent_set(dir, true, yes).await,
        CliAction::ConsentWithdraw => consent_set(dir, false, true).await,
    }
}

/// Whether `path` exists; an unreadable directory is not "absent".
fn present(path: &Path) -> Result<bool, ExitCode> {
    path.try_exists()
        .map_err(|err| fail(EXIT_NEGATIVE, &format!("{}: {err}", path.display())))
}

fn config_check(dir: &Path) -> ExitCode {
    let config_path = dir.join("resolver_config.toml");
    let overrides_path = dir.join("overrides.toml");
    let (config_present, overrides_present) =
        match (present(&config_path), present(&overrides_path)) {
            (Ok(config), Ok(overrides)) => (config, overrides),
            (Err(code), _) | (_, Err(code)) => return code,
        };
    let mut code = ExitCode::SUCCESS;
    if config_present {
        match ResolverConfig::load(&config_path) {
            Ok(_) => say("resolver_config.toml: ok"),
            Err(err) => {
                say(&format!("resolver_config.toml: {err}"));
                code = ExitCode::from(EXIT_NEGATIVE);
            }
        }
    } else {
        say("resolver_config.toml: none, defaults apply");
    }
    if overrides_present {
        match OverrideLists::load(&overrides_path) {
            Ok((_, invalid)) if invalid.is_empty() => say("overrides.toml: ok"),
            // The service skips these lines too; the count only, no domains.
            Ok((_, invalid)) => say(&format!(
                "overrides.toml: ok, {} invalid line(s) skipped",
                invalid.len()
            )),
            Err(err) => {
                say(&format!("overrides.toml: {err}"));
                code = ExitCode::from(EXIT_NEGATIVE);
            }
        }
    } else {
        say("overrides.toml: none");
    }
    code
}

/// The running service's admin client, or the exit code saying why not.
fn client(dir: &Path) -> Result<AdminClient, ExitCode> {
    // No port, no answer: exit 2 whatever the reason (1 means "running but
    // not protected"). The data dir is 0700, so another account lands here.
    let port = match ResolverConfig::load(&dir.join("resolver_config.toml")) {
        Ok(config) => config.port,
        Err(ConfigError::Io(io)) if io.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(fail(
                EXIT_UNREACHABLE,
                &format!(
                    "cannot read resolver_config.toml ({io}); run as the service's account or root"
                ),
            ))
        }
        Err(err) => {
            return Err(fail(
                EXIT_UNREACHABLE,
                &format!("resolver_config.toml: {err}; the service's port is unknown"),
            ))
        }
    };
    AdminClient::new(dir, port).map_err(|err| {
        let why = match &err {
            AdminClientError::CertRead(io) if io.kind() == std::io::ErrorKind::NotFound => {
                String::from("the service has not run here (no cert.pem)")
            }
            AdminClientError::CertRead(io) => {
                format!("cannot read cert.pem ({io}); run as the service's account or root")
            }
            AdminClientError::ClientBuild(_) | AdminClientError::Request(_) => {
                format!("cert.pem is not usable: {err}")
            }
        };
        fail(EXIT_UNREACHABLE, &why)
    })
}

async fn fetch_status(client: &AdminClient) -> Result<AdminStatusResponse, ExitCode> {
    match tokio::time::timeout(SERVICE_TIMEOUT, client.status()).await {
        Ok(Ok(status)) => Ok(status),
        Ok(Err(err)) => Err(fail(
            EXIT_UNREACHABLE,
            &format!("the service does not answer: {err}"),
        )),
        Err(_) => Err(fail(
            EXIT_UNREACHABLE,
            "the service did not answer within 10 s",
        )),
    }
}

async fn status(dir: &Path, json: bool) -> ExitCode {
    let status = match client(dir) {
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
        say(&format!("port 53: {}", wire_name(&status.plain_dns.state)));
    }
    if is_protected(status.hero_state) {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_NEGATIVE)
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

async fn consent_show(dir: &Path) -> ExitCode {
    match consent_text() {
        Ok(text) => say(&text),
        Err(code) => return code,
    }
    match client(dir) {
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

async fn consent_set(dir: &Path, grant: bool, confirmed: bool) -> ExitCode {
    let client = match client(dir) {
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
                    "the request failed ({err}); the change may or may not have been made, \
                     check with `consent show`"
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

/// The same words the settings page shows (English), and the policy link.
/// Missing text is a failure: consent is never asked for without it.
fn consent_text() -> Result<String, ExitCode> {
    crate::admin_ui::i18n_dict("en")
        .and_then(|json| serde_json::from_str::<serde_json::Value>(json).ok())
        .and_then(|dict| {
            dict.get("hero.CONSENT_REQUIRED.detail")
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
        Ok(read) if read > 0 => answer.trim() == "yes",
        _ => false,
    }
}

/// A DTO enum's wire spelling (`PROTECTED`, `GIVEN`, ...).
fn wire_name<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name,
        _ => String::from("?"),
    }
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
        assert!(text.contains("/privacy.html"), "{text}");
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
    }
}
