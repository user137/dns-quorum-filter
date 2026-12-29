//! T-310 — `dnsqb-service selftest`: one command that says whether an
//! installation works and, for each problem, what to do about it.
//!
//! Read-only: no `POST`, nothing written. Its own queries do leave a trace —
//! log entries (the live one also a cache entry), on disk when persistence
//! is on. Exactly one query leaves the machine per run: a random name under
//! `example.com` that every enabled provider and the baseline see once, like
//! one browser lookup. Port 53 and the blocklist are probed with names the
//! service answers itself.
//!
//! [`evaluate`] decides everything from collected facts and is tested without
//! a network; the CLI's `run` (server build) collects them over the admin
//! channel, [`collect_in_service`] inside the service for `POST
//! /admin/selftest` (T-314, both editions).

use std::fmt::Write as _;
#[cfg(feature = "server")]
use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
#[cfg(feature = "server")]
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, RecordType};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::admin::{
    AdminClient, AdminClientError, AdminStatusResponse, CertTrustView, DecisionSourceView,
    LogEntryView, NetworkStatusView, OverrideListsResponse, PlainDnsBindFailureView,
    PlainDnsStateView, SelftestCheckView, SelftestOutcomeView, VoterVerdictView,
};
use crate::config::{DomainSharingConsent, ResolverConfig};
use crate::overrides::OverrideLists;
#[cfg(feature = "server")]
use crate::server_cli::{admin_channel, status_of, CliCommand};
use crate::wire::{decode_wire_message, encode_wire_message, precheck_query, QueryPrecheck};

/// How long a command waits for the service: a stopped-but-alive process
/// still accepts TCP in the kernel and would otherwise hang the command.
pub(crate) const SERVICE_TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) const EXIT_NEGATIVE: u8 = 1;
pub(crate) const EXIT_UNREACHABLE: u8 = 2;

/// Why a command can't go on: its exit code and what to tell the user.
/// `selftest` puts the text in its report; the other commands print it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) code: u8,
    pub(crate) text: String,
    /// The OS refused this account: `selftest` then advises root or an
    /// administrator prompt instead of starting the service.
    pub(crate) denied: bool,
}

impl Refusal {
    pub(crate) fn new(code: u8, text: impl Into<String>) -> Self {
        Self {
            code,
            text: text.into(),
            denied: false,
        }
    }

    pub(crate) fn denied_if(mut self, denied: bool) -> Self {
        self.denied = denied;
        self
    }
}

/// Whether `path` exists; an unreadable directory is not "absent".
fn present(path: &Path) -> Result<bool, Refusal> {
    path.try_exists().map_err(|err| {
        Refusal::new(EXIT_NEGATIVE, format!("{}: {err}", path.display()))
            .denied_if(err.kind() == std::io::ErrorKind::PermissionDenied)
    })
}

/// One line per settings file and whether it is usable.
///
/// `admin_port`: also check `[admin] port` — only where an admin listener
/// starts (the server edition), so a desktop with `port = 8444` is not refused.
pub(crate) fn config_report(dir: &Path, admin_port: bool) -> Result<Vec<(String, bool)>, Refusal> {
    let config_path = dir.join("resolver_config.toml");
    let overrides_path = dir.join("overrides.toml");
    let config_present = present(&config_path)?;
    let overrides_present = present(&overrides_path)?;
    let mut lines = Vec::with_capacity(2);
    if config_present {
        // The admin-port check runs where the server starts, not in `load`.
        let checked = ResolverConfig::load(&config_path).and_then(|config| {
            if admin_port {
                config.check_admin_port()
            } else {
                Ok(())
            }
        });
        match checked {
            Ok(()) => lines.push((String::from("resolver_config.toml: ok"), true)),
            Err(err) => lines.push((format!("resolver_config.toml: {err}"), false)),
        }
    } else {
        lines.push((
            String::from("resolver_config.toml: none, defaults apply"),
            true,
        ));
    }
    if overrides_present {
        match OverrideLists::load(&overrides_path) {
            Ok((_, invalid)) if invalid.is_empty() => {
                lines.push((String::from("overrides.toml: ok"), true));
            }
            // The service skips these lines too; the count only, no domains.
            Ok((_, invalid)) => lines.push((
                format!(
                    "overrides.toml: ok, {} invalid line(s) skipped",
                    invalid.len()
                ),
                true,
            )),
            Err(err) => lines.push((format!("overrides.toml: {err}"), false)),
        }
    } else {
        lines.push((String::from("overrides.toml: none"), true));
    }
    Ok(lines)
}

/// `err`, plus the hint to change accounts when the OS refused the socket.
pub(crate) fn explain(err: &AdminClientError) -> String {
    if !is_denied(err) {
        return err.to_string();
    }
    if cfg!(windows) {
        format!("{err}; run from an administrator prompt")
    } else {
        format!("{err}; run as the service's account or root")
    }
}

/// Whether the OS refused this account somewhere in `err`'s chain.
pub(crate) fn is_denied(err: &AdminClientError) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(current) = source {
        if current
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
        {
            return true;
        }
        source = current.source();
    }
    false
}

/// A DTO enum's wire spelling (`PROTECTED`, `GIVEN`, ...).
pub(crate) fn wire_name<T: serde::Serialize>(value: &T) -> String {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(name)) => name,
        _ => String::from("?"),
    }
}

/// How long one port-53 exchange may take: the answer is local.
const PORT_53_TIMEOUT: Duration = Duration::from_secs(3);

/// Where the port-53 probes go (the loopback listener, `plain_dns`).
const PORT_53: SocketAddr = SocketAddr::new(
    std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
    crate::plain_dns::PLAIN_DNS_PORT,
);

/// The reserved domain (RFC 2606) under which the live query's random name
/// sits.
const LIVE_PARENT: &str = "example.com";

/// The result of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Outcome {
    Ok,
    Fail,
    Warn,
    Skip,
    Info,
}

#[cfg(feature = "server")]
impl Outcome {
    fn marker(self) -> &'static str {
        match self {
            Self::Ok => "[ ok ]",
            Self::Fail => "[FAIL]",
            Self::Warn => "[warn]",
            Self::Skip => "[skip]",
            Self::Info => "[info]",
        }
    }
}

/// One line of the report. `name` and `cause` are stable identifiers for
/// monitoring and for `/admin/ui`'s localized advice (T-314): one `name` can
/// fail or be skipped for several reasons, each with its own advice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Check {
    pub(crate) name: &'static str,
    pub(crate) result: Outcome,
    pub(crate) cause: &'static str,
    pub(crate) detail: String,
    pub(crate) advice: Option<String>,
}

impl Check {
    /// The `/admin/selftest` form: no CLI advice (the page has its own,
    /// localized by `name` and `cause`).
    pub(crate) fn into_view(self) -> SelftestCheckView {
        SelftestCheckView {
            name: self.name.to_owned(),
            result: match self.result {
                Outcome::Ok => SelftestOutcomeView::Ok,
                Outcome::Fail => SelftestOutcomeView::Fail,
                Outcome::Warn => SelftestOutcomeView::Warn,
                Outcome::Skip => SelftestOutcomeView::Skip,
                Outcome::Info => SelftestOutcomeView::Info,
            },
            cause: self.cause.to_owned(),
            detail: self.detail,
        }
    }
}

fn check(
    name: &'static str,
    result: Outcome,
    cause: &'static str,
    detail: impl Into<String>,
) -> Check {
    Check {
        name,
        result,
        cause,
        detail: detail.into(),
        advice: None,
    }
}

fn advised(
    name: &'static str,
    result: Outcome,
    cause: &'static str,
    detail: impl Into<String>,
    advice: impl Into<String>,
) -> Check {
    Check {
        name,
        result,
        cause,
        detail: detail.into(),
        advice: Some(advice.into()),
    }
}

/// The data directory as found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DirState {
    /// Missing, or not a directory — the reason.
    Unusable(String),
    /// This account may not open it — the reason.
    Denied(String),
    /// Unix: no access for group or others.
    #[cfg(unix)]
    Private,
    /// Unix: these permission bits are open to group or others.
    #[cfg(unix)]
    OpenToOthers(u32),
    /// Windows: owner and access list are not checked here.
    #[cfg(not(unix))]
    Unchecked,
}

/// `localhost A` on port 53: over UDP, then over TCP.
pub(crate) type Port53Probes = (Result<(), String>, Result<(), String>);

/// The blocklist probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum BlockProbe {
    /// No blocklist entry the service would answer from the list.
    NoCandidate,
    /// `Ok` = `0.0.0.0`; `Err` = what came instead. `udp` only while port 53
    /// listens.
    Asked {
        doh: Result<(), String>,
        udp: Option<Result<(), String>>,
    },
}

/// What only one edition reports.
#[derive(Debug, Clone)]
pub(crate) enum EditionFacts {
    /// The data directory, the browser password and the LAN listener.
    Server {
        dir: DirState,
        /// Whether `admin-auth` exists; `None` without a usable directory.
        admin_auth: Option<Result<bool, Refusal>>,
    },
    /// Whether this Windows account trusts `cert.pem` (`None`: not polled
    /// yet). The service's own probe pins `cert.pem`, so it cannot see this.
    Desktop { cert_trust: Option<CertTrustView> },
}

/// Everything [`evaluate`] needs. A probe is `None` when it was not run
/// because an earlier check already explains why.
#[derive(Debug, Clone)]
pub(crate) struct Inputs {
    pub(crate) edition: EditionFacts,
    /// Per settings file: the line and whether it is usable; `None` without
    /// a usable directory.
    pub(crate) config: Option<Result<Vec<(String, bool)>, Refusal>>,
    pub(crate) status: Result<AdminStatusResponse, Refusal>,
    pub(crate) health: Option<Result<(), String>>,
    /// UDP, then TCP: `localhost A` on port 53.
    pub(crate) port_53: Option<Port53Probes>,
    /// The live query: its log entry (`None`: none found).
    pub(crate) live: Option<Result<Option<LogEntryView>, String>>,
    pub(crate) block: Option<BlockProbe>,
}

/// What the prerequisite checks allow the live query to do.
pub(crate) fn live_query_allowed(status: &AdminStatusResponse) -> bool {
    status.domain_sharing_consent == DomainSharingConsent::Given
        && !status.paused
        && !status.active_providers.is_empty()
        && status.network == NetworkStatusView::Online
}

/// The report, in order, and the exit code: 2 when the service doesn't
/// answer (it wins over 1), 1 on any failure, else 0.
pub(crate) fn evaluate(inputs: &Inputs) -> (Vec<Check>, u8) {
    let mut checks = Vec::with_capacity(16);
    let dir_denied = matches!(
        inputs.edition,
        EditionFacts::Server {
            dir: DirState::Denied(_),
            ..
        }
    );
    if let EditionFacts::Server { dir, .. } = &inputs.edition {
        checks.push(data_directory(dir));
    }
    checks.push(configuration(inputs.config.as_ref(), dir_denied));
    match &inputs.status {
        Ok(status) => {
            checks.push(check(
                "service",
                Outcome::Ok,
                "answers",
                format!(
                    "answers: version {}, {} edition",
                    status.app_version,
                    wire_name(&status.edition).to_lowercase()
                ),
            ));
            service_checks(status, inputs, &mut checks);
        }
        // One failure for a missing `sudo`, not one per file it hides.
        Err(refusal) if refusal.denied || dir_denied => {
            checks.push(if dir_denied {
                check("service", Outcome::Skip, "needs_rights", NEEDS_RIGHTS)
            } else {
                advised(
                    "service",
                    Outcome::Fail,
                    "denied",
                    refusal.text.clone(),
                    ACCESS_ADVICE,
                )
            });
            for name in SERVICE_DEPENDENT {
                checks.push(check(name, Outcome::Skip, "needs_rights", NEEDS_RIGHTS));
            }
        }
        Err(refusal) => {
            checks.push(advised(
                "service",
                Outcome::Fail,
                "not_running",
                refusal.text.clone(),
                SERVICE_ADVICE,
            ));
            for name in SERVICE_DEPENDENT {
                checks.push(check(
                    name,
                    Outcome::Skip,
                    "service_down",
                    "the service does not answer",
                ));
            }
        }
    }
    if let EditionFacts::Server { admin_auth, .. } = &inputs.edition {
        checks.push(browser_sign_in(admin_auth.as_ref(), dir_denied));
    }
    let code = if inputs.status.is_err() {
        EXIT_UNREACHABLE
    } else if checks.iter().any(|c| c.result == Outcome::Fail) {
        EXIT_NEGATIVE
    } else {
        0
    };
    (checks, code)
}

const NEEDS_RIGHTS: &str = "not checked without root or administrator rights";

#[cfg(unix)]
const ACCESS_ADVICE: &str = "run it as root: sudo dnsqb-service selftest --data-dir <dir>";
#[cfg(not(unix))]
const ACCESS_ADVICE: &str = "run it from an administrator prompt";

#[cfg(unix)]
const SERVICE_ADVICE: &str = "start it: systemctl start dnsqb-service (after repeated failures, \
     systemctl reset-failed dnsqb-service first); see why it stopped: journalctl -u dnsqb-service";
#[cfg(not(unix))]
const SERVICE_ADVICE: &str = "start it: Start-Service dnsqb-service; its log is in \
     <data-dir>\\logs\\dnsqb-service.log";

const SERVICE_DEPENDENT: [&str; 11] = [
    "consent",
    "providers",
    "network",
    "baseline",
    "doh_listener",
    "port_53",
    "port_53_answers",
    "lan",
    "filtering",
    "block",
    "certificate",
];

fn data_directory(dir: &DirState) -> Check {
    const NAME: &str = "data_directory";
    match dir {
        DirState::Unusable(reason) => advised(
            NAME,
            Outcome::Fail,
            "unusable",
            reason.clone(),
            "check --data-dir: the directory the service runs with",
        ),
        DirState::Denied(reason) => {
            advised(NAME, Outcome::Fail, "denied", reason.clone(), ACCESS_ADVICE)
        }
        #[cfg(unix)]
        DirState::Private => check(
            NAME,
            Outcome::Ok,
            "private",
            "present, private to its owner",
        ),
        #[cfg(unix)]
        DirState::OpenToOthers(mode) => advised(
            NAME,
            Outcome::Warn,
            "open_to_others",
            format!("present, mode {mode:03o}: open to other accounts"),
            "chmod 0700 the data directory",
        ),
        #[cfg(not(unix))]
        DirState::Unchecked => check(
            NAME,
            Outcome::Info,
            "unchecked",
            "present; owner and access list are not checked here",
        ),
    }
}

fn configuration(config: Option<&Result<Vec<(String, bool)>, Refusal>>, dir_denied: bool) -> Check {
    const NAME: &str = "configuration";
    match config {
        None if dir_denied => check(NAME, Outcome::Skip, "needs_rights", NEEDS_RIGHTS),
        None => check(NAME, Outcome::Skip, "no_data_dir", "no data directory"),
        Some(Err(refusal)) if refusal.denied => {
            check(NAME, Outcome::Skip, "needs_rights", NEEDS_RIGHTS)
        }
        Some(Err(refusal)) => check(NAME, Outcome::Fail, "unreadable", refusal.text.clone()),
        Some(Ok(lines)) => {
            let detail = lines
                .iter()
                .map(|(line, _)| line.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            if lines.iter().all(|(_, ok)| *ok) {
                check(NAME, Outcome::Ok, "valid", detail)
            } else {
                advised(
                    NAME,
                    Outcome::Fail,
                    "invalid",
                    detail,
                    "fix the file (CONFIGURATION.md); the service refuses to start with it",
                )
            }
        }
    }
}

fn service_checks(status: &AdminStatusResponse, inputs: &Inputs, checks: &mut Vec<Check>) {
    let consent = status.domain_sharing_consent == DomainSharingConsent::Given;
    checks.push(if consent {
        check("consent", Outcome::Ok, "given", "given")
    } else {
        advised(
            "consent",
            Outcome::Fail,
            "not_given",
            "not given: every query gets SERVFAIL",
            "dnsqb-service consent show, then consent grant",
        )
    });
    checks.push(if status.active_providers.is_empty() {
        advised(
            "providers",
            Outcome::Fail,
            "none_enabled",
            "no provider enabled: queries pass unfiltered",
            "enable providers on the admin page (Providers)",
        )
    } else {
        let ids: Vec<&str> = status
            .active_providers
            .iter()
            .map(|p| p.id.as_str())
            .collect();
        check(
            "providers",
            Outcome::Ok,
            "enabled",
            format!("{} enabled: {}", ids.len(), ids.join(", ")),
        )
    });
    checks.push(match status.network {
        NetworkStatusView::Online => check("network", Outcome::Ok, "online", "online"),
        NetworkStatusView::Offline => advised(
            "network",
            Outcome::Fail,
            "offline",
            "offline: no connectivity check answered",
            "check the network, a firewall or a proxy for outgoing HTTPS (443)",
        ),
    });
    checks.push(check(
        "baseline",
        Outcome::Info,
        "in_use",
        format!(
            "unfiltered resolver in use: {}",
            wire_name(&status.baseline_endpoint).to_lowercase()
        ),
    ));
    // Only the desktop runs without a data directory; on the server a missing
    // config means the directory was unusable or denied, said by its own row.
    let no_dir = matches!(inputs.edition, EditionFacts::Desktop { .. }) && inputs.config.is_none();
    checks.push(match &inputs.health {
        Some(Ok(())) => check(
            "doh_listener",
            Outcome::Ok,
            "answers",
            format!("https://127.0.0.1:{}/dns-query answers", status.port),
        ),
        Some(Err(reason)) => advised(
            "doh_listener",
            Outcome::Fail,
            "no_answer",
            format!("127.0.0.1:{}: {reason}", status.port),
            "see the service log",
        ),
        None if no_dir => check(
            "doh_listener",
            Outcome::Skip,
            "no_data_dir",
            "not checked: no data directory (cert.pem)",
        ),
        None => check("doh_listener", Outcome::Skip, "not_checked", "not checked"),
    });
    port_53_checks(status, inputs.port_53.as_ref(), checks);
    if let EditionFacts::Server { .. } = inputs.edition {
        checks.push(lan(status));
    }
    checks.push(filtering(status, inputs.live.as_ref(), no_dir));
    checks.push(block(consent, inputs.block.as_ref(), no_dir));
    checks.push(match &inputs.edition {
        EditionFacts::Desktop { cert_trust } => desktop_certificate(*cert_trust),
        EditionFacts::Server { .. } => match &status.cert_sha256 {
            Some(fingerprint) => check(
                "certificate",
                Outcome::Info,
                "fingerprint",
                format!("SHA-256 {fingerprint}"),
            ),
            None => check(
                "certificate",
                Outcome::Info,
                "unreadable",
                "cert.pem could not be read",
            ),
        },
    });
}

fn lan(status: &AdminStatusResponse) -> Check {
    match &status.plain_dns.lan {
        None => check("lan", Outcome::Skip, "off", "no [lan] listen addresses"),
        Some(lan) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs());
            let encrypted = lan
                .encrypted_summary(now)
                .map(|line| format!("; {line}"))
                .unwrap_or_default();
            advised(
                "lan",
                Outcome::Info,
                "listening",
                format!(
                    "{} (allow_from {}); dropped: {} not allowed, {} over the rate limit, \
                     {} under load{encrypted}; not queried from this host",
                    lan.listening_on.join(", "),
                    lan.allow_from.join(", "),
                    lan.acl_dropped,
                    lan.rate_limited,
                    lan.udp_dropped
                ),
                "the firewall must let UDP and TCP 53 (and the DoH/DoT ports) in from \
                 allow_from; test from a client",
            )
        }
    }
}

/// The desktop's certificate row: whether this account trusts `cert.pem` —
/// the browser refuses the `DoH` connection otherwise.
fn desktop_certificate(trust: Option<CertTrustView>) -> Check {
    const NAME: &str = "certificate";
    match trust {
        Some(CertTrustView::Trusted) => check(NAME, Outcome::Ok, "trusted", "trusted by Windows"),
        Some(CertTrustView::NotTrusted) => advised(
            NAME,
            Outcome::Fail,
            "not_trusted",
            "not trusted by Windows: the browser refuses the connection",
            "install the certificate from the tray menu",
        ),
        Some(CertTrustView::Unknown) | None => {
            check(NAME, Outcome::Info, "unknown", "trust not known yet")
        }
    }
}

#[cfg(unix)]
const PORT_HOLDER_ADVICE: &str = "see who holds it: ss -lntup 'sport = :53' (often \
     systemd-resolved or dnsmasq); stop it or set [plain_dns] enabled = false";
#[cfg(not(unix))]
const PORT_HOLDER_ADVICE: &str = "see who holds it: netstat -ano | findstr :53 (often the DNS \
     Server role, ICS or Hyper-V); stop it or set [plain_dns] enabled = false";

fn port_53_checks(
    status: &AdminStatusResponse,
    probes: Option<&Port53Probes>,
    checks: &mut Vec<Check>,
) {
    match status.plain_dns.state {
        PlainDnsStateView::Off => {
            checks.push(check(
                "port_53",
                Outcome::Skip,
                "off",
                "off ([plain_dns] enabled)",
            ));
            checks.push(check(
                "port_53_answers",
                Outcome::Skip,
                "off",
                "port 53 is off",
            ));
        }
        PlainDnsStateView::BindFailed => {
            let (cause, why) = match status.plain_dns.bind_failure {
                Some(PlainDnsBindFailureView::PortInUse) => ("port_in_use", "the port is in use"),
                Some(PlainDnsBindFailureView::PermissionDenied) => {
                    ("permission_denied", "permission denied")
                }
                Some(PlainDnsBindFailureView::Other) | None => ("bind_failed", "the bind failed"),
            };
            checks.push(advised(
                "port_53",
                Outcome::Fail,
                cause,
                format!("not listening: {why}"),
                PORT_HOLDER_ADVICE,
            ));
            checks.push(check(
                "port_53_answers",
                Outcome::Skip,
                "not_listening",
                "not listening",
            ));
        }
        PlainDnsStateView::Listening => {
            checks.push(check(
                "port_53",
                Outcome::Ok,
                "listening",
                "listening on loopback",
            ));
            checks.push(match probes {
                Some((Ok(()), Ok(()))) => check(
                    "port_53_answers",
                    Outcome::Ok,
                    "answers",
                    "localhost answered over UDP and TCP",
                ),
                Some((udp, tcp)) => {
                    let mut detail = String::new();
                    for (transport, result) in [("UDP", udp), ("TCP", tcp)] {
                        if let Err(reason) = result {
                            let _ = write!(detail, "{transport}: {reason}; ");
                        }
                    }
                    advised(
                        "port_53_answers",
                        Outcome::Fail,
                        "no_answer",
                        detail.trim_end_matches("; ").to_owned(),
                        "a firewall rule or another program may answer on 127.0.0.1:53",
                    )
                }
                None => check(
                    "port_53_answers",
                    Outcome::Skip,
                    "not_checked",
                    "not checked",
                ),
            });
        }
    }
}

/// Why the live query was not sent: its `cause` and detail.
fn why_not_live(status: &AdminStatusResponse, no_dir: bool) -> (&'static str, &'static str) {
    if status.domain_sharing_consent != DomainSharingConsent::Given {
        ("no_consent", "no consent")
    } else if status.paused {
        ("paused", "filtering is paused")
    } else if status.active_providers.is_empty() {
        ("no_providers", "no provider enabled")
    } else if status.network != NetworkStatusView::Online {
        ("offline", "offline")
    } else if no_dir {
        ("no_data_dir", "not checked: no data directory (cert.pem)")
    } else {
        ("not_checked", "not checked")
    }
}

fn filtering(
    status: &AdminStatusResponse,
    live: Option<&Result<Option<LogEntryView>, String>>,
    no_dir: bool,
) -> Check {
    const NAME: &str = "filtering";
    let Some(live) = live else {
        let (cause, why) = why_not_live(status, no_dir);
        return check(NAME, Outcome::Skip, cause, why);
    };
    let entry = match live {
        Err(reason) => {
            return advised(
                NAME,
                Outcome::Fail,
                "probe_failed",
                reason.clone(),
                "see the service log",
            )
        }
        Ok(None) => {
            return check(
                NAME,
                Outcome::Fail,
                "no_log_entry",
                "the test query left no log entry: it never reached the providers",
            )
        }
        Ok(Some(entry)) => entry,
    };
    match entry.decision_source {
        DecisionSourceView::Quorum | DecisionSourceView::BaselineFallback => {}
        other => {
            return check(
                NAME,
                Outcome::Skip,
                answered_before(other),
                format!(
                    "answered by {} before the providers",
                    wire_name(&other).to_lowercase()
                ),
            )
        }
    }
    let mut answered = 0_usize;
    let mut failed: Vec<&str> = Vec::new();
    let mut not_awaited = 0_usize;
    for voter in &entry.voters {
        match &voter.status {
            VoterVerdictView::Allow { .. } | VoterVerdictView::Block => answered += 1,
            VoterVerdictView::Timeout
            | VoterVerdictView::Error { .. }
            | VoterVerdictView::Pending => failed.push(&voter.provider_name),
            VoterVerdictView::Canceled => not_awaited += 1,
            VoterVerdictView::Disabled => {}
        }
    }
    let waited = if not_awaited > 0 {
        format!(", {not_awaited} not awaited (an early answer decided)")
    } else {
        String::new()
    };
    if answered == 0 {
        let detail = if failed.is_empty() && not_awaited > 0 {
            String::from("no provider answer was awaited")
        } else if failed.is_empty() {
            String::from("no provider was asked")
        } else {
            format!("no provider answered: {}", failed.join(", "))
        };
        return advised(
            NAME,
            Outcome::Fail,
            "no_answer",
            detail,
            "check outgoing HTTPS (443) to the providers; see the admin page's query log",
        );
    }
    if failed.is_empty() {
        check(
            NAME,
            Outcome::Ok,
            "answered",
            format!("{answered} provider(s) answered{waited}"),
        )
    } else {
        advised(
            NAME,
            Outcome::Warn,
            "partly_answered",
            format!(
                "{answered} answered; no answer from {}{waited}",
                failed.join(", ")
            ),
            "one slow answer is normal; if it repeats, check that provider",
        )
    }
}

/// Which step answered the test name before the providers: its `cause`.
fn answered_before(source: DecisionSourceView) -> &'static str {
    match source {
        DecisionSourceView::RatingFilter => "answered_by_rating_filter",
        DecisionSourceView::Allowlist => "answered_by_allowlist",
        DecisionSourceView::Blocklist
        | DecisionSourceView::BlocklistBundle
        | DecisionSourceView::CcTldBlock => "answered_by_blocklist",
        DecisionSourceView::GeoIp => "answered_by_geoip",
        DecisionSourceView::Cache => "answered_by_cache",
        DecisionSourceView::Quorum | DecisionSourceView::BaselineFallback => "answered_before",
    }
}

fn block(consent: bool, probe: Option<&BlockProbe>, no_dir: bool) -> Check {
    const NAME: &str = "block";
    if !consent {
        return check(NAME, Outcome::Skip, "no_consent", "no consent");
    }
    match probe {
        None if no_dir => check(
            NAME,
            Outcome::Skip,
            "no_data_dir",
            "not checked: no data directory (cert.pem)",
        ),
        None => check(NAME, Outcome::Skip, "not_checked", "not checked"),
        Some(BlockProbe::NoCandidate) => advised(
            NAME,
            Outcome::Skip,
            "no_candidate",
            "no exact blocklist entry to test with",
            "add a domain to your blocklist to test blocking",
        ),
        Some(BlockProbe::Asked { doh, udp }) => {
            let mut problems = Vec::new();
            if let Err(reason) = doh {
                problems.push(format!("DoH: {reason}"));
            }
            if let Some(Err(reason)) = udp {
                problems.push(format!("port 53: {reason}"));
            }
            if problems.is_empty() {
                let via = if udp.is_some() {
                    "DoH and port 53"
                } else {
                    "DoH"
                };
                check(
                    NAME,
                    Outcome::Ok,
                    "blocked",
                    format!("an entry of your blocklist answered 0.0.0.0 over {via}"),
                )
            } else {
                advised(
                    NAME,
                    Outcome::Fail,
                    "not_blocked",
                    format!("an entry of your blocklist: {}", problems.join("; ")),
                    "see the service log",
                )
            }
        }
    }
}

fn browser_sign_in(admin_auth: Option<&Result<bool, Refusal>>, dir_denied: bool) -> Check {
    const NAME: &str = "browser_sign_in";
    match admin_auth {
        None if dir_denied => check(NAME, Outcome::Skip, "needs_rights", NEEDS_RIGHTS),
        None => check(NAME, Outcome::Skip, "no_data_dir", "no data directory"),
        Some(Err(refusal)) if refusal.denied => {
            check(NAME, Outcome::Skip, "needs_rights", NEEDS_RIGHTS)
        }
        Some(Ok(true)) => check(NAME, Outcome::Ok, "password_set", "a password is set"),
        Some(Ok(false)) => advised(
            NAME,
            Outcome::Info,
            "no_password",
            "no password: the admin page stays closed",
            "for the admin page: dnsqb-service admin setup-link",
        ),
        Some(Err(refusal)) => check(NAME, Outcome::Warn, "unreadable", refusal.text.clone()),
    }
}

/// A blocklist entry the service answers from the list: exact, not under an
/// allowlist entry (the allowlist wins), not a name answered before the lists
/// (local names, the forwarder's suffixes).
pub(crate) fn block_candidate<'a>(
    overrides: &'a OverrideListsResponse,
    forwarder_suffixes: &[String],
) -> Option<&'a str> {
    let under = |domain: &str, suffix: &str| {
        domain == suffix
            || domain
                .strip_suffix(suffix)
                .is_some_and(|head| head.ends_with('.'))
    };
    overrides
        .blocklist
        .iter()
        .filter(|entry| !entry.is_wildcard)
        .map(|entry| entry.domain.as_str())
        .find(|domain| {
            !overrides
                .allowlist
                .iter()
                .any(|allow| under(domain, &allow.domain))
                && !forwarder_suffixes
                    .iter()
                    .any(|suffix| under(domain, suffix))
                && a_query(domain, 0)
                    .is_some_and(|query| matches!(precheck_query(&query), QueryPrecheck::Resolve))
        })
}

/// An `A` query for `domain` with `id`, recursion desired.
fn a_query(domain: &str, id: u16) -> Option<Message> {
    let name = Name::from_str(&format!("{domain}.")).ok()?;
    let mut message = Message::query();
    message.metadata.id = id;
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(name, RecordType::A));
    Some(message)
}

/// `Ok` when `response` answers `query` with exactly `expected` among its A
/// records.
fn expect_a(query: &Message, response: &Message, expected: Ipv4Addr) -> Result<(), String> {
    if response.metadata.message_type != MessageType::Response
        || response.metadata.id != query.metadata.id
        || response.queries != query.queries
    {
        return Err(String::from("the answer does not match the question"));
    }
    let addresses: Vec<Ipv4Addr> = response
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::A(A(ip)) => Some(*ip),
            _ => None,
        })
        .collect();
    if addresses.contains(&expected) {
        Ok(())
    } else if addresses.is_empty() {
        Err(format!(
            "{} with no address",
            response.metadata.response_code
        ))
    } else {
        Err(format!("got {addresses:?}, expected {expected}"))
    }
}

#[cfg(feature = "server")]
/// Runs the self-test and prints the report; the exit code.
pub(crate) async fn run(command: &CliCommand, json: bool) -> ExitCode {
    let inputs = collect(command).await;
    let (checks, code) = evaluate(&inputs);
    if json {
        #[derive(Serialize)]
        struct Report<'a> {
            checks: &'a [Check],
            exit: u8,
        }
        match serde_json::to_string_pretty(&Report {
            checks: &checks,
            exit: code,
        }) {
            Ok(text) => print(&text),
            Err(err) => {
                let _ = writeln!(std::io::stderr(), "dnsqb-service: cannot encode: {err}");
                return ExitCode::from(EXIT_NEGATIVE);
            }
        }
    } else {
        print(&render(&checks));
    }
    ExitCode::from(code)
}

#[cfg(feature = "server")]
fn render(checks: &[Check]) -> String {
    let mut text = String::new();
    for item in checks {
        let _ = writeln!(
            text,
            "{} {:<16} {}",
            item.result.marker(),
            item.name,
            item.detail
        );
        if let Some(advice) = &item.advice {
            let _ = writeln!(text, "{:23}-> {advice}", "");
        }
    }
    text
}

#[cfg(feature = "server")]
fn print(text: &str) {
    // A closed stdout (`| head`) is not worth a panic (T-246).
    let _ = writeln!(std::io::stdout(), "{}", text.trim_end());
}

#[cfg(feature = "server")]
async fn collect(command: &CliCommand) -> Inputs {
    let dir = command.data_dir();
    let dir_state = dir.map_or_else(
        || DirState::Unusable(String::from("no --data-dir")),
        dir_state,
    );
    let usable = !matches!(dir_state, DirState::Unusable(_) | DirState::Denied(_));
    let config = match dir {
        Some(dir) if usable => Some(config_report(dir, true)),
        _ => None,
    };
    let admin_auth = match dir {
        Some(dir) if usable => Some(admin_auth_present(dir)),
        _ => None,
    };
    let status = match admin_channel(command) {
        Ok(client) => status_of(&client).await.map(|status| (client, status)),
        Err(refusal) => Err(refusal),
    };
    let (status, probes) = match status {
        Ok((admin, status)) => {
            let probes = probe_service(dir, &admin, &status).await;
            (Ok(status), probes)
        }
        Err(refusal) => (Err(refusal), Probes::default()),
    };
    Inputs {
        edition: EditionFacts::Server {
            dir: dir_state,
            admin_auth,
        },
        config,
        status,
        health: probes.health,
        port_53: probes.port_53,
        live: probes.live,
        block: probes.block,
    }
}

/// Whether the browser password file exists.
#[cfg(feature = "server")]
fn admin_auth_present(dir: &Path) -> Result<bool, Refusal> {
    dir.join(crate::admin_auth::AUTH_FILE)
        .try_exists()
        .map_err(|err| {
            Refusal::new(
                EXIT_NEGATIVE,
                format!("cannot read the password file: {err}"),
            )
            .denied_if(err.kind() == std::io::ErrorKind::PermissionDenied)
        })
}

#[cfg(feature = "server")]
#[derive(Default)]
struct Probes {
    health: Option<Result<(), String>>,
    port_53: Option<Port53Probes>,
    live: Option<Result<Option<LogEntryView>, String>>,
    block: Option<BlockProbe>,
}

#[cfg(feature = "server")]
async fn probe_service(
    dir: Option<&Path>,
    admin: &AdminClient,
    status: &AdminStatusResponse,
) -> Probes {
    let listening = status.plain_dns.state == PlainDnsStateView::Listening;
    let mut probes = Probes::default();
    let doh = match dir.map(|dir| AdminClient::new(dir, status.port)) {
        Some(Ok(doh)) => Some(doh),
        Some(Err(err)) => {
            probes.health = Some(Err(explain(&err)));
            None
        }
        None => {
            probes.health = Some(Err(String::from("needs --data-dir (cert.pem)")));
            None
        }
    };
    if let Some(doh) = &doh {
        if probes.health.is_none() {
            probes.health = Some(
                match tokio::time::timeout(SERVICE_TIMEOUT, doh.health()).await {
                    Ok(Ok(_)) => Ok(()),
                    Ok(Err(err)) => Err(explain(&err)),
                    Err(_) => Err(String::from("no answer within 10 s")),
                },
            );
        }
    }
    if listening {
        probes.port_53 = Some(probe_port_53().await);
    }
    let consent = status.domain_sharing_consent == DomainSharingConsent::Given;
    if let (Some(doh), Some(Ok(()))) = (&doh, &probes.health) {
        if live_query_allowed(status) {
            probes.live = Some(live_query(doh, admin).await);
        }
        if consent {
            probes.block = Some(block_probe(dir, doh, admin, listening).await);
        }
    }
    probes
}

async fn probe_port_53() -> Port53Probes {
    let udp = match random_id().and_then(|id| a_query("localhost", id).ok_or_else(name_error)) {
        Ok(query) => udp_exchange(&query, Ipv4Addr::LOCALHOST).await,
        Err(reason) => Err(reason),
    };
    let tcp = match random_id().and_then(|id| a_query("localhost", id).ok_or_else(name_error)) {
        Ok(query) => tcp_exchange(&query, Ipv4Addr::LOCALHOST).await,
        Err(reason) => Err(reason),
    };
    (udp, tcp)
}

fn name_error() -> String {
    String::from("cannot build the query")
}

fn random_id() -> Result<u16, String> {
    let mut bytes = [0_u8; 2];
    getrandom::fill(&mut bytes).map_err(|err| format!("no randomness: {err}"))?;
    Ok(u16::from_be_bytes(bytes))
}

/// A run's marker for [`crate::admin::SELFTEST_MARKER_HEADER`]: 128 random
/// bits, hex.
pub(crate) fn random_marker() -> Result<String, String> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|err| format!("no randomness: {err}"))?;
    let mut marker = String::with_capacity(32);
    for byte in bytes {
        let _ = write!(marker, "{byte:02x}");
    }
    Ok(marker)
}

fn random_label() -> Result<String, String> {
    let mut bytes = [0_u8; 8];
    getrandom::fill(&mut bytes).map_err(|err| format!("no randomness: {err}"))?;
    let mut label = String::from("selftest-");
    for byte in bytes {
        let _ = write!(label, "{byte:02x}");
    }
    Ok(label)
}

async fn udp_exchange(query: &Message, expected: Ipv4Addr) -> Result<(), String> {
    let wire = encode_wire_message(query).map_err(|err| err.to_string())?;
    let exchange = async {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        socket.connect(PORT_53).await?;
        socket.send(&wire).await?;
        let mut buf = vec![0_u8; 4096];
        let len = socket.recv(&mut buf).await?;
        buf.truncate(len);
        Ok::<_, std::io::Error>(buf)
    };
    let reply = match tokio::time::timeout(PORT_53_TIMEOUT, exchange).await {
        Ok(Ok(reply)) => reply,
        Ok(Err(err)) => return Err(err.to_string()),
        Err(_) => return Err(String::from("no answer within 3 s")),
    };
    let response = decode_wire_message(&reply).map_err(|err| err.to_string())?;
    expect_a(query, &response, expected)
}

async fn tcp_exchange(query: &Message, expected: Ipv4Addr) -> Result<(), String> {
    let wire = encode_wire_message(query).map_err(|err| err.to_string())?;
    let len = u16::try_from(wire.len()).map_err(|_| String::from("query too long"))?;
    let exchange = async {
        let mut stream = tokio::net::TcpStream::connect(PORT_53).await?;
        let mut framed = len.to_be_bytes().to_vec();
        framed.extend_from_slice(&wire);
        stream.write_all(&framed).await?;
        let mut prefix = [0_u8; 2];
        stream.read_exact(&mut prefix).await?;
        let mut reply = vec![0_u8; usize::from(u16::from_be_bytes(prefix))];
        stream.read_exact(&mut reply).await?;
        Ok::<_, std::io::Error>(reply)
    };
    let reply = match tokio::time::timeout(PORT_53_TIMEOUT, exchange).await {
        Ok(Ok(reply)) => reply,
        Ok(Err(err)) => return Err(err.to_string()),
        Err(_) => return Err(String::from("no answer within 3 s")),
    };
    let response = decode_wire_message(&reply).map_err(|err| err.to_string())?;
    expect_a(query, &response, expected)
}

/// One `DoH` exchange; `Ok` when the answer carries `expected`, `Err` with
/// what came instead. `expected` `None`: any well-formed answer will do.
async fn doh_exchange(
    doh: &AdminClient,
    query: &Message,
    expected: Option<Ipv4Addr>,
    marker: Option<&str>,
) -> Result<(), String> {
    let wire = encode_wire_message(query).map_err(|err| err.to_string())?;
    let reply =
        match tokio::time::timeout(SERVICE_TIMEOUT, doh.dns_query_marked(wire, marker)).await {
            Ok(Ok(reply)) => reply,
            Ok(Err(err)) => return Err(explain(&err)),
            Err(_) => return Err(String::from("no answer within 10 s")),
        };
    let response = decode_wire_message(&reply).map_err(|err| err.to_string())?;
    match expected {
        Some(expected) => expect_a(query, &response, expected),
        None if response.queries == query.queries => Ok(()),
        None => Err(String::from("the answer does not match the question")),
    }
}

/// Sends the live query over `DoH`; the random label to find its log entry by.
async fn send_live_query(doh: &AdminClient, marker: Option<&str>) -> Result<String, String> {
    let label = random_label()?;
    // ID 0, as RFC 8484 §4.1 recommends for DoH.
    let query = a_query(&format!("{label}.{LIVE_PARENT}"), 0).ok_or_else(name_error)?;
    doh_exchange(doh, &query, None, marker).await?;
    Ok(label)
}

#[cfg(feature = "server")]
async fn live_query(
    doh: &AdminClient,
    admin: &AdminClient,
) -> Result<Option<LogEntryView>, String> {
    let label = send_live_query(doh, None).await?;
    match tokio::time::timeout(SERVICE_TIMEOUT, admin.log_matching(&label, 1)).await {
        Ok(Ok(page)) => Ok(page.entries.into_iter().next()),
        Ok(Err(err)) => Err(format!("cannot read the query log: {}", explain(&err))),
        Err(_) => Err(String::from("the query log did not answer within 10 s")),
    }
}

#[cfg(feature = "server")]
async fn block_probe(
    dir: Option<&Path>,
    doh: &AdminClient,
    admin: &AdminClient,
    listening: bool,
) -> BlockProbe {
    let overrides = match tokio::time::timeout(SERVICE_TIMEOUT, admin.overrides()).await {
        Ok(Ok(overrides)) => overrides,
        Ok(Err(err)) => {
            let reason = format!("cannot read the blocklist: {}", explain(&err));
            return BlockProbe::Asked {
                doh: Err(reason),
                udp: None,
            };
        }
        Err(_) => {
            return BlockProbe::Asked {
                doh: Err(String::from("the blocklist did not answer within 10 s")),
                udp: None,
            }
        }
    };
    // The file's suffixes: the live ones are not in the status.
    let suffixes = dir
        .and_then(|dir| ResolverConfig::load(&dir.join("resolver_config.toml")).ok())
        .map(|config| config.local_forwarder.suffixes)
        .unwrap_or_default();
    block_probe_with(&overrides, &suffixes, doh, listening, None).await
}

/// Asks for the first [`block_candidate`] over `DoH` and, while port 53
/// listens, over UDP.
async fn block_probe_with(
    overrides: &OverrideListsResponse,
    suffixes: &[String],
    doh: &AdminClient,
    listening: bool,
    marker: Option<&str>,
) -> BlockProbe {
    let Some(domain) = block_candidate(overrides, suffixes) else {
        return BlockProbe::NoCandidate;
    };
    let doh_result = match a_query(domain, 0) {
        Some(query) => doh_exchange(doh, &query, Some(Ipv4Addr::UNSPECIFIED), marker).await,
        None => Err(name_error()),
    };
    let udp = if listening {
        Some(
            match random_id().and_then(|id| a_query(domain, id).ok_or_else(name_error)) {
                Ok(query) => udp_exchange(&query, Ipv4Addr::UNSPECIFIED).await,
                Err(reason) => Err(reason),
            },
        )
    } else {
        None
    };
    BlockProbe::Asked {
        doh: doh_result,
        udp,
    }
}

/// What `POST /admin/selftest` (T-314) takes from the running service: the
/// same facts the CLI reads over the admin channel, read in-process.
pub(crate) struct ServiceFacts {
    pub(crate) status: AdminStatusResponse,
    /// `None` when the service runs without a data directory (no `cert.pem`).
    pub(crate) app_data: Option<PathBuf>,
    pub(crate) server_edition: bool,
    pub(crate) cert_trust: Option<CertTrustView>,
    pub(crate) overrides: OverrideListsResponse,
    pub(crate) forwarder_suffixes: Vec<String>,
}

/// Whether this run will send the live query out — the only part of a run
/// that reaches third parties, so the only part `/admin/selftest` limits.
pub(crate) fn sends_live_query(facts: &ServiceFacts) -> bool {
    facts.app_data.is_some() && live_query_allowed(&facts.status)
}

/// The in-service counterpart of the CLI's `collect`: the probes go to the
/// service's own listeners like any client's, carrying `marker` so the
/// service logs them as its own; the log entry of the live query comes from
/// `find_log(label)`. Nothing is asked of a listener that failed `/health`.
///
/// # Errors
///
/// The blocking local checks did not finish (their task panicked).
pub(crate) async fn collect_in_service(
    facts: ServiceFacts,
    marker: &str,
    find_log: impl FnOnce(&str) -> Option<LogEntryView>,
) -> Result<Inputs, String> {
    let ServiceFacts {
        status,
        app_data,
        server_edition,
        cert_trust,
        overrides,
        forwarder_suffixes,
    } = facts;
    let local = match app_data.clone() {
        Some(dir) => {
            let port = status.port;
            Some(
                tokio::task::spawn_blocking(move || read_local(&dir, server_edition, port))
                    .await
                    .map_err(|err| err.to_string())?,
            )
        }
        None => None,
    };
    let (dir, admin_auth, config, doh) = match local {
        Some(local) => (
            Some(local.dir),
            local.admin_auth,
            Some(local.config),
            Some(local.doh),
        ),
        None => (None, None, None, None),
    };
    let edition = if server_edition {
        EditionFacts::Server {
            dir: dir.unwrap_or_else(|| DirState::Unusable(String::from("no data directory"))),
            admin_auth,
        }
    } else {
        EditionFacts::Desktop { cert_trust }
    };
    let mut health = None;
    let doh = match doh {
        Some(Ok(doh)) => Some(doh),
        Some(Err(err)) => {
            health = Some(Err(explain(&err)));
            None
        }
        None => None,
    };
    if let Some(doh) = &doh {
        health = Some(
            match tokio::time::timeout(SERVICE_TIMEOUT, doh.health()).await {
                Ok(Ok(_)) => Ok(()),
                Ok(Err(err)) => Err(explain(&err)),
                Err(_) => Err(String::from("no answer within 10 s")),
            },
        );
    }
    let listening = status.plain_dns.state == PlainDnsStateView::Listening;
    let port_53 = if listening {
        Some(probe_port_53().await)
    } else {
        None
    };
    let consent = status.domain_sharing_consent == DomainSharingConsent::Given;
    let mut live = None;
    let mut block = None;
    if let (Some(doh), Some(Ok(()))) = (&doh, &health) {
        if live_query_allowed(&status) {
            live = Some(
                send_live_query(doh, Some(marker))
                    .await
                    .map(|label| find_log(&label)),
            );
        }
        if consent {
            block = Some(
                block_probe_with(
                    &overrides,
                    &forwarder_suffixes,
                    doh,
                    listening,
                    Some(marker),
                )
                .await,
            );
        }
    }
    Ok(Inputs {
        edition,
        config,
        status: Ok(status),
        health,
        port_53,
        live,
        block,
    })
}

/// The blocking part of [`collect_in_service`]: file metadata, the settings
/// files, `cert.pem` for the `DoH` client.
struct LocalFacts {
    dir: DirState,
    admin_auth: Option<Result<bool, Refusal>>,
    config: Result<Vec<(String, bool)>, Refusal>,
    doh: Result<AdminClient, AdminClientError>,
}

fn read_local(dir: &Path, server_edition: bool, port: u16) -> LocalFacts {
    LocalFacts {
        dir: dir_state(dir),
        admin_auth: server_admin_auth(dir, server_edition),
        config: config_report(dir, server_edition),
        doh: AdminClient::new(dir, port),
    }
}

#[cfg(feature = "server")]
fn server_admin_auth(dir: &Path, server_edition: bool) -> Option<Result<bool, Refusal>> {
    server_edition.then(|| admin_auth_present(dir))
}

/// No browser password outside the server build.
#[cfg(not(feature = "server"))]
fn server_admin_auth(_dir: &Path, _server_edition: bool) -> Option<Result<bool, Refusal>> {
    None
}

#[cfg(unix)]
fn dir_state(dir: &Path) -> DirState {
    use std::os::unix::fs::PermissionsExt as _;
    // `metadata` follows a link: with `DynamicUser` the packaged directory
    // is a symlink into /var/lib/private.
    match std::fs::metadata(dir) {
        Ok(meta) if meta.is_dir() => {
            let open = meta.permissions().mode() & 0o077;
            if open == 0 {
                DirState::Private
            } else {
                DirState::OpenToOthers(meta.permissions().mode() & 0o777)
            }
        }
        Ok(_) => DirState::Unusable(format!("{} is not a directory", dir.display())),
        Err(err) => unusable(dir, &err),
    }
}

#[cfg(not(unix))]
fn dir_state(dir: &Path) -> DirState {
    match std::fs::metadata(dir) {
        Ok(meta) if meta.is_dir() => DirState::Unchecked,
        Ok(_) => DirState::Unusable(format!("{} is not a directory", dir.display())),
        Err(err) => unusable(dir, &err),
    }
}

fn unusable(dir: &Path, err: &std::io::Error) -> DirState {
    match err.kind() {
        std::io::ErrorKind::NotFound => {
            DirState::Unusable(format!("no data directory at {}", dir.display()))
        }
        std::io::ErrorKind::PermissionDenied => {
            DirState::Denied(format!("cannot open {}: {err}", dir.display()))
        }
        _ => DirState::Unusable(format!("cannot open {}: {err}", dir.display())),
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "server")]
    use super::render;
    use super::{
        a_query, block_candidate, evaluate, expect_a, live_query_allowed, BlockProbe, Check,
        DirState, EditionFacts, Inputs, Outcome,
    };
    use crate::admin::{
        AdminStatusResponse, CertTrustView, DecisionSourceView, LogEntryView, NetworkStatusView,
        OverrideDomainView, OverrideListsResponse, PlainDnsBindFailureView, PlainDnsStateView,
        VoterResultView, VoterVerdictView,
    };
    use crate::config::DomainSharingConsent;
    use crate::selftest::Refusal;
    use hickory_proto::op::{Message, MessageType};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record};
    use std::net::Ipv4Addr;

    fn healthy_status() -> AdminStatusResponse {
        let json = serde_json::json!({
            "active_providers": [
                {"id": "quad9", "display_name": "Quad9", "category": "SECURITY"}
            ],
            "timeout_mode": "fail_open",
            "timeout_ms": 1500,
            "port": 8443,
            "stats": {
                "total": 0, "blocked": 0, "degraded_window": 0, "degraded_events": 0,
                "in_flight": 0, "rejected_connections": 0, "active_connections": 0
            },
            "persisted": true,
            "domain_sharing_consent": "given",
            "app_version": "1.0.0",
            "edition": "SERVER",
            "cert_sha256": "AB:CD"
        });
        match serde_json::from_value(json) {
            Ok(status) => status,
            Err(err) => panic!("fixture status: {err}"),
        }
    }

    #[cfg(unix)]
    const PLAIN_DIR: DirState = DirState::Private;
    #[cfg(not(unix))]
    const PLAIN_DIR: DirState = DirState::Unchecked;

    fn voter(name: &str, status: VoterVerdictView) -> VoterResultView {
        VoterResultView {
            provider_name: name.to_owned(),
            status,
        }
    }

    fn entry(source: DecisionSourceView, voters: Vec<VoterResultView>) -> LogEntryView {
        let json = serde_json::json!({
            "timestamp_ms": 0,
            "domain": "selftest-00.example.com",
            "qtype": "A",
            "decision": "ALLOWED",
            "decision_source": "QUORUM",
            "voters": [],
            "geoip_country": null,
            "resolved_ip_country": null,
            "latency_ms": 1
        });
        let mut view: LogEntryView = match serde_json::from_value(json) {
            Ok(view) => view,
            Err(err) => panic!("fixture entry: {err}"),
        };
        view.decision_source = source;
        view.voters = voters;
        view
    }

    fn healthy() -> Inputs {
        Inputs {
            edition: EditionFacts::Server {
                dir: PLAIN_DIR,
                admin_auth: Some(Ok(true)),
            },
            config: Some(Ok(vec![
                (String::from("resolver_config.toml: ok"), true),
                (String::from("overrides.toml: ok"), true),
            ])),
            status: Ok(healthy_status()),
            health: Some(Ok(())),
            port_53: None,
            live: Some(Ok(Some(entry(
                DecisionSourceView::Quorum,
                vec![voter("quad9", VoterVerdictView::Allow { ip_count: 0 })],
            )))),
            block: Some(BlockProbe::Asked {
                doh: Ok(()),
                udp: None,
            }),
        }
    }

    fn result_of(checks: &[Check], name: &str) -> Outcome {
        match checks.iter().find(|c| c.name == name) {
            Some(found) => found.result,
            None => panic!("no check named {name}"),
        }
    }

    fn with_status(change: impl FnOnce(&mut AdminStatusResponse)) -> Inputs {
        let mut inputs = healthy();
        if let Ok(status) = inputs.status.as_mut() {
            change(status);
        }
        inputs
    }

    #[test]
    fn a_healthy_installation_passes_with_every_check_named() {
        let (checks, code) = evaluate(&healthy());
        assert_eq!(code, 0);
        let names: Vec<&str> = checks.iter().map(|c| c.name).collect();
        assert_eq!(
            names,
            [
                "data_directory",
                "configuration",
                "service",
                "consent",
                "providers",
                "network",
                "baseline",
                "doh_listener",
                "port_53",
                "port_53_answers",
                "lan",
                "filtering",
                "block",
                "certificate",
                "browser_sign_in",
            ]
        );
        assert!(checks.iter().all(|c| c.result != Outcome::Fail));
        assert_eq!(result_of(&checks, "filtering"), Outcome::Ok);
        assert_eq!(result_of(&checks, "port_53"), Outcome::Skip);
    }

    #[test]
    fn json_names_its_results_in_lowercase() {
        let (checks, _) = evaluate(&healthy());
        let json = serde_json::to_value(&checks).unwrap_or_default();
        assert_eq!(json[0]["name"], "data_directory");
        assert_eq!(json[2]["result"], "ok");
        assert!(json[0].get("advice").is_some());
    }

    #[test]
    fn an_unreachable_service_exits_2_and_skips_what_needs_it() {
        let mut inputs = healthy();
        inputs.status = Err(Refusal::new(2, "the service is not running"));
        // A broken config at the same time: 2 still wins.
        inputs.config = Some(Ok(vec![(String::from("resolver_config.toml: bad"), false)]));
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 2);
        assert_eq!(result_of(&checks, "service"), Outcome::Fail);
        assert_eq!(result_of(&checks, "configuration"), Outcome::Fail);
        for name in ["consent", "filtering", "block", "port_53", "lan"] {
            assert_eq!(result_of(&checks, name), Outcome::Skip, "{name}");
        }
        assert_eq!(checks.len(), 15);
    }

    #[test]
    fn a_missing_sudo_is_one_failure_with_the_rights_advice() {
        // The data directory hides everything (Linux: /var/lib/private).
        let mut inputs = healthy();
        inputs.edition = EditionFacts::Server {
            dir: DirState::Denied(String::from("cannot open /var/lib/x: denied")),
            admin_auth: None,
        };
        inputs.config = None;
        inputs.status = Err(Refusal::new(2, "cannot reach the socket").denied_if(true));
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 2);
        let failures: Vec<&Check> = checks
            .iter()
            .filter(|c| c.result == Outcome::Fail)
            .collect();
        assert_eq!(failures.len(), 1, "{checks:?}");
        assert_eq!(failures[0].name, "data_directory");
        assert!(failures[0]
            .advice
            .as_deref()
            .is_some_and(|a| !a.contains("start")));
        assert!(checks
            .iter()
            .all(|c| c.advice.as_deref().is_none_or(|a| !a.contains("start it"))));

        // The directory opens, the files and the channel don't (Windows).
        let mut inputs = healthy();
        inputs.config = Some(Err(Refusal::new(1, "denied").denied_if(true)));
        inputs.edition = EditionFacts::Server {
            dir: PLAIN_DIR,
            admin_auth: Some(Err(Refusal::new(1, "denied").denied_if(true))),
        };
        inputs.status = Err(Refusal::new(2, "cannot read admin-pipe").denied_if(true));
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 2);
        let failures: Vec<&str> = checks
            .iter()
            .filter(|c| c.result == Outcome::Fail)
            .map(|c| c.name)
            .collect();
        assert_eq!(failures, ["service"]);
        assert_eq!(result_of(&checks, "configuration"), Outcome::Skip);
        assert_eq!(result_of(&checks, "browser_sign_in"), Outcome::Skip);
    }

    #[test]
    fn a_missing_directory_fails_and_skips_the_files() {
        let mut inputs = healthy();
        inputs.edition = EditionFacts::Server {
            dir: DirState::Unusable(String::from("no data directory at /x")),
            admin_auth: None,
        };
        inputs.config = None;
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 1);
        assert_eq!(result_of(&checks, "data_directory"), Outcome::Fail);
        assert_eq!(result_of(&checks, "configuration"), Outcome::Skip);
        assert_eq!(result_of(&checks, "browser_sign_in"), Outcome::Skip);
    }

    #[cfg(unix)]
    #[test]
    fn a_directory_open_to_others_warns() {
        let mut inputs = healthy();
        inputs.edition = EditionFacts::Server {
            dir: DirState::OpenToOthers(0o755),
            admin_auth: Some(Ok(true)),
        };
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 0);
        assert_eq!(result_of(&checks, "data_directory"), Outcome::Warn);
    }

    #[test]
    fn an_invalid_config_fails() {
        let mut inputs = healthy();
        inputs.config = Some(Ok(vec![
            (String::from("resolver_config.toml: bad port"), false),
            (String::from("overrides.toml: ok"), true),
        ]));
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 1);
        assert_eq!(result_of(&checks, "configuration"), Outcome::Fail);
    }

    #[test]
    fn no_consent_fails_and_skips_the_queries() {
        let mut inputs = with_status(|s| s.domain_sharing_consent = DomainSharingConsent::NotGiven);
        inputs.live = None;
        inputs.block = None;
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 1);
        assert_eq!(result_of(&checks, "consent"), Outcome::Fail);
        assert_eq!(result_of(&checks, "filtering"), Outcome::Skip);
        assert_eq!(result_of(&checks, "block"), Outcome::Skip);
    }

    #[test]
    fn no_providers_fails() {
        let mut inputs = with_status(|s| s.active_providers.clear());
        inputs.live = None;
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 1);
        assert_eq!(result_of(&checks, "providers"), Outcome::Fail);
        assert_eq!(result_of(&checks, "filtering"), Outcome::Skip);
    }

    #[test]
    fn offline_fails() {
        let mut inputs = with_status(|s| s.network = NetworkStatusView::Offline);
        inputs.live = None;
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 1);
        assert_eq!(result_of(&checks, "network"), Outcome::Fail);
    }

    #[test]
    fn a_failed_health_probe_fails() {
        let mut inputs = healthy();
        inputs.health = Some(Err(String::from("connection refused")));
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 1);
        assert_eq!(result_of(&checks, "doh_listener"), Outcome::Fail);
    }

    #[test]
    fn port_53_bind_failure_fails_with_the_holder_advice() {
        let inputs = with_status(|s| {
            s.plain_dns.state = PlainDnsStateView::BindFailed;
            s.plain_dns.bind_failure = Some(PlainDnsBindFailureView::PortInUse);
        });
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 1);
        let port = checks.iter().find(|c| c.name == "port_53");
        assert!(port.is_some_and(|c| c.result == Outcome::Fail
            && c.detail.contains("in use")
            && c.advice.as_deref().is_some_and(|a| a.contains(":53"))));
        assert_eq!(result_of(&checks, "port_53_answers"), Outcome::Skip);
    }

    #[test]
    fn port_53_that_does_not_answer_fails() {
        let mut inputs = with_status(|s| s.plain_dns.state = PlainDnsStateView::Listening);
        inputs.port_53 = Some((Ok(()), Err(String::from("no answer within 3 s"))));
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 1);
        assert_eq!(result_of(&checks, "port_53"), Outcome::Ok);
        let answers = checks.iter().find(|c| c.name == "port_53_answers");
        assert!(answers.is_some_and(|c| c.result == Outcome::Fail && c.detail.starts_with("TCP")));
    }

    #[test]
    fn port_53_that_answers_passes() {
        let mut inputs = with_status(|s| s.plain_dns.state = PlainDnsStateView::Listening);
        inputs.port_53 = Some((Ok(()), Ok(())));
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 0);
        assert_eq!(result_of(&checks, "port_53_answers"), Outcome::Ok);
    }

    fn filtering_with(source: DecisionSourceView, voters: Vec<VoterResultView>) -> (Outcome, u8) {
        let mut inputs = healthy();
        inputs.live = Some(Ok(Some(entry(source, voters))));
        let (checks, code) = evaluate(&inputs);
        (result_of(&checks, "filtering"), code)
    }

    #[test]
    fn one_silent_provider_warns_but_all_silent_fails() {
        let partial = vec![
            voter("quad9", VoterVerdictView::Allow { ip_count: 0 }),
            voter("adguard", VoterVerdictView::Timeout),
        ];
        assert_eq!(
            filtering_with(DecisionSourceView::Quorum, partial),
            (Outcome::Warn, 0)
        );
        let none = vec![
            voter("quad9", VoterVerdictView::Timeout),
            voter(
                "adguard",
                VoterVerdictView::Error {
                    message: String::from("CONNECT"),
                },
            ),
        ];
        assert_eq!(
            filtering_with(DecisionSourceView::Quorum, none.clone()),
            (Outcome::Fail, 1)
        );
        assert_eq!(
            filtering_with(DecisionSourceView::BaselineFallback, none),
            (Outcome::Fail, 1)
        );
    }

    #[test]
    fn an_empty_voter_list_or_a_missing_entry_is_never_ok() {
        assert_eq!(
            filtering_with(DecisionSourceView::Quorum, Vec::new()),
            (Outcome::Fail, 1)
        );
        let only_disabled = vec![voter("quad9", VoterVerdictView::Disabled)];
        assert_eq!(
            filtering_with(DecisionSourceView::Quorum, only_disabled),
            (Outcome::Fail, 1)
        );
        let mut inputs = healthy();
        inputs.live = Some(Ok(None));
        let (checks, code) = evaluate(&inputs);
        assert_eq!((result_of(&checks, "filtering"), code), (Outcome::Fail, 1));
        inputs.live = Some(Err(String::from("no answer within 10 s")));
        let (checks, code) = evaluate(&inputs);
        assert_eq!((result_of(&checks, "filtering"), code), (Outcome::Fail, 1));
    }

    #[test]
    fn canceled_and_pending_voters_are_classified() {
        let early = vec![
            voter("quad9", VoterVerdictView::Block),
            voter("adguard", VoterVerdictView::Canceled),
        ];
        assert_eq!(
            filtering_with(DecisionSourceView::Quorum, early),
            (Outcome::Ok, 0)
        );
        let pending = vec![
            voter("quad9", VoterVerdictView::Allow { ip_count: 1 }),
            voter("adguard", VoterVerdictView::Pending),
        ];
        assert_eq!(
            filtering_with(DecisionSourceView::Quorum, pending),
            (Outcome::Warn, 0)
        );
    }

    #[test]
    fn an_answer_before_the_providers_is_skipped_with_its_source() {
        for source in [
            DecisionSourceView::RatingFilter,
            DecisionSourceView::Allowlist,
            DecisionSourceView::Cache,
        ] {
            assert_eq!(filtering_with(source, Vec::new()), (Outcome::Skip, 0));
        }
    }

    #[test]
    fn block_results() {
        let mut inputs = healthy();
        inputs.block = Some(BlockProbe::NoCandidate);
        let (checks, code) = evaluate(&inputs);
        assert_eq!((result_of(&checks, "block"), code), (Outcome::Skip, 0));
        inputs.block = Some(BlockProbe::Asked {
            doh: Ok(()),
            udp: Some(Err(String::from("got [1.2.3.4], expected 0.0.0.0"))),
        });
        let (checks, code) = evaluate(&inputs);
        assert_eq!((result_of(&checks, "block"), code), (Outcome::Fail, 1));
    }

    #[test]
    fn no_browser_password_is_information_not_a_warning() {
        let mut inputs = healthy();
        inputs.edition = EditionFacts::Server {
            dir: PLAIN_DIR,
            admin_auth: Some(Ok(false)),
        };
        let (checks, code) = evaluate(&inputs);
        assert_eq!(
            (result_of(&checks, "browser_sign_in"), code),
            (Outcome::Info, 0)
        );
    }

    #[cfg(feature = "server")]
    #[test]
    fn the_report_does_not_print_the_blocklist_entry() {
        let mut inputs = healthy();
        inputs.block = Some(BlockProbe::Asked {
            doh: Err(String::from("NoError with no address")),
            udp: None,
        });
        let (checks, _) = evaluate(&inputs);
        let text = render(&checks);
        assert!(text.contains("[FAIL] block"));
        assert!(text.contains("an entry of your blocklist"));
    }

    fn lists(block: &[(&str, bool)], allow: &[&str]) -> OverrideListsResponse {
        OverrideListsResponse {
            allowlist: allow
                .iter()
                .map(|d| OverrideDomainView {
                    domain: (*d).to_owned(),
                    is_wildcard: false,
                })
                .collect(),
            blocklist: block
                .iter()
                .map(|(d, w)| OverrideDomainView {
                    domain: (*d).to_owned(),
                    is_wildcard: *w,
                })
                .collect(),
            conflicts: Vec::new(),
            persisted: true,
        }
    }

    #[test]
    fn the_block_candidate_is_exact_not_allowed_and_not_local() {
        let overrides = lists(
            &[
                ("ads.test-wild.net", true),
                ("tracker.allowed.org", false),
                ("printer", false),
                ("nas.home.arpa", false),
                ("pc.corp.example", false),
                ("blocked.example.net", false),
            ],
            &["allowed.org"],
        );
        let suffixes = vec![String::from("corp.example")];
        assert_eq!(
            block_candidate(&overrides, &suffixes),
            Some("blocked.example.net")
        );
        let none = lists(&[("only.wild.net", true)], &[]);
        assert_eq!(block_candidate(&none, &[]), None);
        // `notallowed.org` is not under `allowed.org`.
        let near = lists(&[("notallowed.org", false)], &["allowed.org"]);
        assert_eq!(block_candidate(&near, &[]), Some("notallowed.org"));
    }

    fn reply_to(query: &Message, ip: Option<Ipv4Addr>) -> Message {
        let mut reply = query.clone();
        reply.metadata.message_type = MessageType::Response;
        if let (Some(ip), Some(question)) = (ip, query.queries.first()) {
            reply.answers.push(Record::from_rdata(
                question.name().clone(),
                60,
                RData::A(A(ip)),
            ));
        }
        reply
    }

    #[test]
    fn an_answer_must_match_the_question_and_carry_the_address() {
        let Some(query) = a_query("localhost", 7) else {
            panic!("query");
        };
        assert_eq!(
            expect_a(
                &query,
                &reply_to(&query, Some(Ipv4Addr::LOCALHOST)),
                Ipv4Addr::LOCALHOST
            ),
            Ok(())
        );
        let mut wrong_id = reply_to(&query, Some(Ipv4Addr::LOCALHOST));
        wrong_id.metadata.id = 8;
        assert!(expect_a(&query, &wrong_id, Ipv4Addr::LOCALHOST).is_err());
        assert!(expect_a(&query, &query, Ipv4Addr::LOCALHOST).is_err());
        assert!(expect_a(&query, &reply_to(&query, None), Ipv4Addr::LOCALHOST).is_err());
        assert!(expect_a(
            &query,
            &reply_to(&query, Some(Ipv4Addr::new(1, 2, 3, 4))),
            Ipv4Addr::UNSPECIFIED
        )
        .is_err());
    }

    fn cause_of(checks: &[Check], name: &str) -> &'static str {
        match checks.iter().find(|c| c.name == name) {
            Some(found) => found.cause,
            None => panic!("no check named {name}"),
        }
    }

    #[test]
    fn json_carries_the_cause() {
        let (checks, _) = evaluate(&healthy());
        let json = serde_json::to_value(&checks).unwrap_or_default();
        assert_eq!(json[0]["cause"], checks[0].cause);
        assert!(checks.iter().all(|c| !c.cause.is_empty()));
    }

    #[test]
    fn the_desktop_has_no_directory_password_or_lan_rows() {
        let mut inputs = healthy();
        inputs.edition = EditionFacts::Desktop {
            cert_trust: Some(CertTrustView::Trusted),
        };
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 0, "{checks:?}");
        let names: Vec<&str> = checks.iter().map(|c| c.name).collect();
        for absent in ["data_directory", "browser_sign_in", "lan"] {
            assert!(!names.contains(&absent), "{absent} in {names:?}");
        }
        assert_eq!(
            (
                result_of(&checks, "certificate"),
                cause_of(&checks, "certificate")
            ),
            (Outcome::Ok, "trusted")
        );
    }

    #[test]
    fn the_desktop_certificate_row_follows_the_trust_state() {
        for (trust, result, cause) in [
            (
                Some(CertTrustView::NotTrusted),
                Outcome::Fail,
                "not_trusted",
            ),
            (Some(CertTrustView::Unknown), Outcome::Info, "unknown"),
            (None, Outcome::Info, "unknown"),
        ] {
            let mut inputs = healthy();
            inputs.edition = EditionFacts::Desktop { cert_trust: trust };
            let (checks, _) = evaluate(&inputs);
            assert_eq!(
                (
                    result_of(&checks, "certificate"),
                    cause_of(&checks, "certificate")
                ),
                (result, cause),
                "{trust:?}"
            );
        }
    }

    #[test]
    fn a_pause_skips_the_live_query_instead_of_failing_it() {
        let mut inputs = with_status(|status| status.paused = true);
        assert!(inputs
            .status
            .as_ref()
            .is_ok_and(|status| !live_query_allowed(status)));
        inputs.live = None;
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 0, "{checks:?}");
        assert_eq!(
            (
                result_of(&checks, "filtering"),
                cause_of(&checks, "filtering")
            ),
            (Outcome::Skip, "paused")
        );
    }

    #[test]
    fn no_data_directory_skips_what_needs_cert_pem() {
        let mut inputs = healthy();
        inputs.edition = EditionFacts::Desktop { cert_trust: None };
        inputs.config = None;
        inputs.health = None;
        inputs.live = None;
        inputs.block = None;
        let (checks, code) = evaluate(&inputs);
        assert_eq!(code, 0, "{checks:?}");
        for name in ["configuration", "doh_listener", "filtering", "block"] {
            assert_eq!(
                (result_of(&checks, name), cause_of(&checks, name)),
                (Outcome::Skip, "no_data_dir"),
                "{name}"
            );
        }
    }

    #[test]
    fn a_rating_filter_answer_names_its_cause() {
        let mut inputs = healthy();
        inputs.live = Some(Ok(Some(entry(
            DecisionSourceView::RatingFilter,
            Vec::new(),
        ))));
        let (checks, _) = evaluate(&inputs);
        assert_eq!(cause_of(&checks, "filtering"), "answered_by_rating_filter");
    }
}
