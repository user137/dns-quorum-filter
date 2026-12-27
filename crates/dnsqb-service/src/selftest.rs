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
//! a network; [`run`] collects them.

use std::fmt::Write as _;
use std::io::Write as _;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, RecordType};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::admin::{
    AdminClient, AdminStatusResponse, DecisionSourceView, LogEntryView, NetworkStatusView,
    OverrideListsResponse, PlainDnsBindFailureView, PlainDnsStateView, VoterVerdictView,
};
use crate::config::{DomainSharingConsent, ResolverConfig};
use crate::server_cli::{
    admin_channel, config_report, explain, status_of, wire_name, CliCommand, Refusal,
    EXIT_NEGATIVE, EXIT_UNREACHABLE, SERVICE_TIMEOUT,
};
use crate::wire::{decode_wire_message, encode_wire_message, precheck_query, QueryPrecheck};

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

/// One line of the report. `name` is a stable identifier for monitoring.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Check {
    pub(crate) name: &'static str,
    pub(crate) result: Outcome,
    pub(crate) detail: String,
    pub(crate) advice: Option<String>,
}

fn check(name: &'static str, result: Outcome, detail: impl Into<String>) -> Check {
    Check {
        name,
        result,
        detail: detail.into(),
        advice: None,
    }
}

fn advised(
    name: &'static str,
    result: Outcome,
    detail: impl Into<String>,
    advice: impl Into<String>,
) -> Check {
    Check {
        name,
        result,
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

/// Everything [`evaluate`] needs. A probe is `None` when it was not run
/// because an earlier check already explains why.
#[derive(Debug, Clone)]
pub(crate) struct Inputs {
    pub(crate) dir: DirState,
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
    /// Whether `admin-auth` exists.
    pub(crate) admin_auth: Option<Result<bool, Refusal>>,
}

/// What the prerequisite checks allow the live query to do.
pub(crate) fn live_query_allowed(status: &AdminStatusResponse) -> bool {
    status.domain_sharing_consent == DomainSharingConsent::Given
        && !status.active_providers.is_empty()
        && status.network == NetworkStatusView::Online
}

/// The report, in order, and the exit code: 2 when the service doesn't
/// answer (it wins over 1), 1 on any failure, else 0.
pub(crate) fn evaluate(inputs: &Inputs) -> (Vec<Check>, u8) {
    let mut checks = Vec::with_capacity(16);
    let dir_denied = matches!(inputs.dir, DirState::Denied(_));
    checks.push(data_directory(&inputs.dir));
    checks.push(configuration(inputs.config.as_ref(), dir_denied));
    match &inputs.status {
        Ok(status) => {
            checks.push(check(
                "service",
                Outcome::Ok,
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
                check("service", Outcome::Skip, NEEDS_RIGHTS)
            } else {
                advised(
                    "service",
                    Outcome::Fail,
                    refusal.text.clone(),
                    ACCESS_ADVICE,
                )
            });
            for name in SERVICE_DEPENDENT {
                checks.push(check(name, Outcome::Skip, NEEDS_RIGHTS));
            }
        }
        Err(refusal) => {
            checks.push(advised(
                "service",
                Outcome::Fail,
                refusal.text.clone(),
                SERVICE_ADVICE,
            ));
            for name in SERVICE_DEPENDENT {
                checks.push(check(name, Outcome::Skip, "the service does not answer"));
            }
        }
    }
    checks.push(browser_sign_in(inputs.admin_auth.as_ref(), dir_denied));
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
            reason.clone(),
            "check --data-dir: the directory the service runs with",
        ),
        DirState::Denied(reason) => advised(NAME, Outcome::Fail, reason.clone(), ACCESS_ADVICE),
        #[cfg(unix)]
        DirState::Private => check(NAME, Outcome::Ok, "present, private to its owner"),
        #[cfg(unix)]
        DirState::OpenToOthers(mode) => advised(
            NAME,
            Outcome::Warn,
            format!("present, mode {mode:03o}: open to other accounts"),
            "chmod 0700 the data directory",
        ),
        #[cfg(not(unix))]
        DirState::Unchecked => check(
            NAME,
            Outcome::Info,
            "present; owner and access list are not checked here",
        ),
    }
}

fn configuration(config: Option<&Result<Vec<(String, bool)>, Refusal>>, dir_denied: bool) -> Check {
    const NAME: &str = "configuration";
    match config {
        None if dir_denied => check(NAME, Outcome::Skip, NEEDS_RIGHTS),
        None => check(NAME, Outcome::Skip, "no data directory"),
        Some(Err(refusal)) if refusal.denied => check(NAME, Outcome::Skip, NEEDS_RIGHTS),
        Some(Err(refusal)) => check(NAME, Outcome::Fail, refusal.text.clone()),
        Some(Ok(lines)) => {
            let detail = lines
                .iter()
                .map(|(line, _)| line.as_str())
                .collect::<Vec<_>>()
                .join("; ");
            if lines.iter().all(|(_, ok)| *ok) {
                check(NAME, Outcome::Ok, detail)
            } else {
                advised(
                    NAME,
                    Outcome::Fail,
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
        check("consent", Outcome::Ok, "given")
    } else {
        advised(
            "consent",
            Outcome::Fail,
            "not given: every query gets SERVFAIL",
            "dnsqb-service consent show, then consent grant",
        )
    });
    checks.push(if status.active_providers.is_empty() {
        advised(
            "providers",
            Outcome::Fail,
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
            format!("{} enabled: {}", ids.len(), ids.join(", ")),
        )
    });
    checks.push(match status.network {
        NetworkStatusView::Online => check("network", Outcome::Ok, "online"),
        NetworkStatusView::Offline => advised(
            "network",
            Outcome::Fail,
            "offline: no connectivity check answered",
            "check the network, a firewall or a proxy for outgoing HTTPS (443)",
        ),
    });
    checks.push(check(
        "baseline",
        Outcome::Info,
        format!(
            "unfiltered resolver in use: {}",
            wire_name(&status.baseline_endpoint).to_lowercase()
        ),
    ));
    checks.push(match &inputs.health {
        Some(Ok(())) => check(
            "doh_listener",
            Outcome::Ok,
            format!("https://127.0.0.1:{}/dns-query answers", status.port),
        ),
        Some(Err(reason)) => advised(
            "doh_listener",
            Outcome::Fail,
            format!("127.0.0.1:{}: {reason}", status.port),
            "see the service log",
        ),
        None => check("doh_listener", Outcome::Skip, "not checked"),
    });
    port_53_checks(status, inputs.port_53.as_ref(), checks);
    checks.push(match &status.plain_dns.lan {
        None => check("lan", Outcome::Skip, "no [lan] listen addresses"),
        Some(lan) => advised(
            "lan",
            Outcome::Info,
            format!(
                "{} (allow_from {}); dropped: {} not allowed, {} over the rate limit, \
                 {} under load; not queried from this host",
                lan.listening_on.join(", "),
                lan.allow_from.join(", "),
                lan.acl_dropped,
                lan.rate_limited,
                lan.udp_dropped
            ),
            "the firewall must let UDP and TCP 53 in from allow_from; test from a client",
        ),
    });
    checks.push(filtering(status, inputs.live.as_ref()));
    checks.push(block(consent, inputs.block.as_ref()));
    checks.push(match &status.cert_sha256 {
        Some(fingerprint) => check(
            "certificate",
            Outcome::Info,
            format!("SHA-256 {fingerprint}"),
        ),
        None => check("certificate", Outcome::Info, "cert.pem could not be read"),
    });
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
            checks.push(check("port_53", Outcome::Skip, "off ([plain_dns] enabled)"));
            checks.push(check("port_53_answers", Outcome::Skip, "port 53 is off"));
        }
        PlainDnsStateView::BindFailed => {
            let why = match status.plain_dns.bind_failure {
                Some(PlainDnsBindFailureView::PortInUse) => "the port is in use",
                Some(PlainDnsBindFailureView::PermissionDenied) => "permission denied",
                Some(PlainDnsBindFailureView::Other) | None => "the bind failed",
            };
            checks.push(advised(
                "port_53",
                Outcome::Fail,
                format!("not listening: {why}"),
                PORT_HOLDER_ADVICE,
            ));
            checks.push(check("port_53_answers", Outcome::Skip, "not listening"));
        }
        PlainDnsStateView::Listening => {
            checks.push(check("port_53", Outcome::Ok, "listening on loopback"));
            checks.push(match probes {
                Some((Ok(()), Ok(()))) => check(
                    "port_53_answers",
                    Outcome::Ok,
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
                        detail.trim_end_matches("; ").to_owned(),
                        "a firewall rule or another program may answer on 127.0.0.1:53",
                    )
                }
                None => check("port_53_answers", Outcome::Skip, "not checked"),
            });
        }
    }
}

fn filtering(
    status: &AdminStatusResponse,
    live: Option<&Result<Option<LogEntryView>, String>>,
) -> Check {
    const NAME: &str = "filtering";
    let Some(live) = live else {
        let why = if status.domain_sharing_consent != DomainSharingConsent::Given {
            "no consent"
        } else if status.active_providers.is_empty() {
            "no provider enabled"
        } else if status.network != NetworkStatusView::Online {
            "offline"
        } else {
            "not checked"
        };
        return check(NAME, Outcome::Skip, why);
    };
    let entry = match live {
        Err(reason) => return advised(NAME, Outcome::Fail, reason.clone(), "see the service log"),
        Ok(None) => {
            return check(
                NAME,
                Outcome::Fail,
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
            detail,
            "check outgoing HTTPS (443) to the providers; see the admin page's query log",
        );
    }
    if failed.is_empty() {
        check(
            NAME,
            Outcome::Ok,
            format!("{answered} provider(s) answered{waited}"),
        )
    } else {
        advised(
            NAME,
            Outcome::Warn,
            format!(
                "{answered} answered; no answer from {}{waited}",
                failed.join(", ")
            ),
            "one slow answer is normal; if it repeats, check that provider",
        )
    }
}

fn block(consent: bool, probe: Option<&BlockProbe>) -> Check {
    const NAME: &str = "block";
    if !consent {
        return check(NAME, Outcome::Skip, "no consent");
    }
    match probe {
        None => check(NAME, Outcome::Skip, "not checked"),
        Some(BlockProbe::NoCandidate) => advised(
            NAME,
            Outcome::Skip,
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
                    format!("an entry of your blocklist answered 0.0.0.0 over {via}"),
                )
            } else {
                advised(
                    NAME,
                    Outcome::Fail,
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
        None if dir_denied => check(NAME, Outcome::Skip, NEEDS_RIGHTS),
        None => check(NAME, Outcome::Skip, "no data directory"),
        Some(Err(refusal)) if refusal.denied => check(NAME, Outcome::Skip, NEEDS_RIGHTS),
        Some(Ok(true)) => check(NAME, Outcome::Ok, "a password is set"),
        Some(Ok(false)) => advised(
            NAME,
            Outcome::Info,
            "no password: the admin page stays closed",
            "for the admin page: dnsqb-service admin setup-link",
        ),
        Some(Err(refusal)) => check(NAME, Outcome::Warn, refusal.text.clone()),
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

fn print(text: &str) {
    // A closed stdout (`| head`) is not worth a panic (T-246).
    let _ = writeln!(std::io::stdout(), "{}", text.trim_end());
}

async fn collect(command: &CliCommand) -> Inputs {
    let dir = command.data_dir();
    let dir_state = dir.map_or_else(
        || DirState::Unusable(String::from("no --data-dir")),
        dir_state,
    );
    let usable = !matches!(dir_state, DirState::Unusable(_) | DirState::Denied(_));
    let config = match dir {
        Some(dir) if usable => Some(config_report(dir)),
        _ => None,
    };
    let admin_auth = match dir {
        Some(dir) if usable => Some(dir.join(crate::admin_auth::AUTH_FILE).try_exists().map_err(
            |err| {
                Refusal::new(
                    EXIT_NEGATIVE,
                    format!("cannot read the password file: {err}"),
                )
                .denied_if(err.kind() == std::io::ErrorKind::PermissionDenied)
            },
        )),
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
        dir: dir_state,
        config,
        status,
        health: probes.health,
        port_53: probes.port_53,
        live: probes.live,
        block: probes.block,
        admin_auth,
    }
}

#[derive(Default)]
struct Probes {
    health: Option<Result<(), String>>,
    port_53: Option<Port53Probes>,
    live: Option<Result<Option<LogEntryView>, String>>,
    block: Option<BlockProbe>,
}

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
    if let Some(doh) = &doh {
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
) -> Result<(), String> {
    let wire = encode_wire_message(query).map_err(|err| err.to_string())?;
    let reply = match tokio::time::timeout(SERVICE_TIMEOUT, doh.dns_query(wire)).await {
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

async fn live_query(
    doh: &AdminClient,
    admin: &AdminClient,
) -> Result<Option<LogEntryView>, String> {
    let label = random_label()?;
    // ID 0, as RFC 8484 §4.1 recommends for DoH.
    let query = a_query(&format!("{label}.{LIVE_PARENT}"), 0).ok_or_else(name_error)?;
    doh_exchange(doh, &query, None).await?;
    match tokio::time::timeout(SERVICE_TIMEOUT, admin.log_matching(&label, 1)).await {
        Ok(Ok(page)) => Ok(page.entries.into_iter().next()),
        Ok(Err(err)) => Err(format!("cannot read the query log: {}", explain(&err))),
        Err(_) => Err(String::from("the query log did not answer within 10 s")),
    }
}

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
    let Some(domain) = block_candidate(&overrides, &suffixes) else {
        return BlockProbe::NoCandidate;
    };
    let doh_result = match a_query(domain, 0) {
        Some(query) => doh_exchange(doh, &query, Some(Ipv4Addr::UNSPECIFIED)).await,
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
    use super::{
        a_query, block_candidate, evaluate, expect_a, render, BlockProbe, Check, DirState, Inputs,
        Outcome,
    };
    use crate::admin::{
        AdminStatusResponse, DecisionSourceView, LogEntryView, NetworkStatusView,
        OverrideDomainView, OverrideListsResponse, PlainDnsBindFailureView, PlainDnsStateView,
        VoterResultView, VoterVerdictView,
    };
    use crate::config::DomainSharingConsent;
    use crate::server_cli::Refusal;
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
            dir: PLAIN_DIR,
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
            admin_auth: Some(Ok(true)),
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
        inputs.dir = DirState::Denied(String::from("cannot open /var/lib/x: denied"));
        inputs.config = None;
        inputs.admin_auth = None;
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
        inputs.admin_auth = Some(Err(Refusal::new(1, "denied").denied_if(true)));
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
        inputs.dir = DirState::Unusable(String::from("no data directory at /x"));
        inputs.config = None;
        inputs.admin_auth = None;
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
        inputs.dir = DirState::OpenToOthers(0o755);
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
        inputs.admin_auth = Some(Ok(false));
        let (checks, code) = evaluate(&inputs);
        assert_eq!(
            (result_of(&checks, "browser_sign_in"), code),
            (Outcome::Info, 0)
        );
    }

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
}
