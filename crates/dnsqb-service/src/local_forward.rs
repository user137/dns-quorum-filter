//! Local-name forwarder (T-305 batch 4, `[local_forwarder]`): names at or
//! below the operator's own suffixes (an Active Directory domain such as
//! `corp.local`, a homenet `home.arpa`, a private reverse zone) go to the
//! LAN's DNS server instead of the public providers, on both transports.
//!
//! The server is an IP literal of a non-public address: a host name would
//! itself need resolving (through us, when the OS points at our port 53),
//! and a public address would carry local names over the internet in plain
//! text. A suffix may not be a public suffix (`com`, `co.uk`): that would
//! move a whole public namespace past the filter. Forwarded answers are not
//! filtered, cached or logged.
//!
//! Every query gets a random ID and a fresh socket on a port the OS picks
//! from its randomised ephemeral range (RFC 5452 §9.2), connected to the server, so the OS drops datagrams from any
//! other address; a reply must also repeat our question. A truncated reply
//! is retried over TCP. The forwarder holds no validated DNSSEC chain, so a
//! forwarded answer never carries the AD bit.

use crate::config::LocalForwarderConfig;
use crate::log_throttle::WarnThrottle;
use crate::public_suffix::{is_icann_tld, Psl};
use crate::wire::{
    build_servfail_response, decode_wire_message, encode_wire_message, forward_response,
    EDNS_UDP_PAYLOAD_SIZE,
};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query};
use hickory_proto::rr::Name;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::Instant;

/// At most this many `suffixes`.
pub(crate) const MAX_LOCAL_SUFFIXES: usize = 32;
/// The whole exchange with the server, UDP retry and TCP fallback included.
/// A LAN server recursing upstream on a cold cache took over a second on
/// the VM (Hyper-V's gateway DNS), so this leaves room for a slow first
/// answer; stub resolvers wait longer still.
const FORWARD_TIMEOUT: Duration = Duration::from_secs(4);
/// When an unanswered UDP query is sent once more (at most half the
/// deadline): a `DoH` client does not retransmit for us.
const UDP_RESEND_AFTER: Duration = Duration::from_secs(1);
/// Forwards in flight at once; above it a query gets SERVFAIL, so a flood
/// of local names can't open sockets without bound.
const MAX_FORWARDS_IN_FLIGHT: usize = 64;
/// Larger than the payload size we advertise ([`EDNS_UDP_PAYLOAD_SIZE`]).
const UDP_RECV_BUFFER: usize = 4096;
const DNS_PORT: u16 = 53;

/// Special-use names that stay answered here (RFC 6761, 7686), whatever the
/// configuration says.
const NEVER_FORWARDED: [&str; 3] = ["localhost", "invalid", "onion"];

/// Why a `[local_forwarder] server` value is refused. The value itself is
/// never echoed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServerRejection {
    NotAnAddress,
    PublicAddress,
    OwnListener,
    LinkLocalV6,
    Unusable,
}

impl ServerRejection {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::NotAnAddress => "not an IP address (a host name is not accepted)",
            Self::PublicAddress => {
                "a public address; only a LAN or loopback DNS server is accepted"
            }
            Self::OwnListener => "loopback port 53 is this app's own listener",
            Self::LinkLocalV6 => "an IPv6 link-local address; use the server's IPv4 or ULA address",
            Self::Unusable => "an unspecified, multicast or broadcast address, or port 0",
        }
    }
}

/// Why a `[local_forwarder] suffixes` entry is refused. The entry itself is
/// never echoed: it is a domain name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SuffixRejection {
    NotADomainName,
    PublicSuffix,
    SpecialUse,
}

impl SuffixRejection {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::NotADomainName => "not an ASCII domain name",
            Self::PublicSuffix => {
                "a public suffix (a whole public namespace would skip the filter)"
            }
            Self::SpecialUse => "localhost, invalid and onion are always answered locally",
        }
    }
}

/// The server address of a `server` value: an IP, or `IP:port` /
/// `[IPv6]:port`; port 53 when none is given.
pub(crate) fn parse_server(raw: &str) -> Result<SocketAddr, ServerRejection> {
    let raw = raw.trim();
    let addr = raw
        .parse::<SocketAddr>()
        .or_else(|_| {
            raw.parse::<IpAddr>()
                .map(|ip| SocketAddr::new(ip, DNS_PORT))
        })
        .map_err(|_| ServerRejection::NotAnAddress)?;
    let ip = addr.ip().to_canonical();
    let port = addr.port();
    if port == 0 {
        return Err(ServerRejection::Unusable);
    }
    let allowed = match ip {
        IpAddr::V4(v4) => v4_server(v4, port),
        IpAddr::V6(v6) => v6_server(v6, port),
    };
    allowed.map(|()| SocketAddr::new(ip, port))
}

fn v4_server(ip: Ipv4Addr, port: u16) -> Result<(), ServerRejection> {
    if ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast() {
        return Err(ServerRejection::Unusable);
    }
    if ip.is_loopback() {
        return if port == DNS_PORT {
            Err(ServerRejection::OwnListener)
        } else {
            Ok(())
        };
    }
    let [first, second, ..] = ip.octets();
    let shared = first == 100 && (64..=127).contains(&second); // RFC 6598
    if ip.is_private() || ip.is_link_local() || shared {
        Ok(())
    } else {
        Err(ServerRejection::PublicAddress)
    }
}

fn v6_server(ip: Ipv6Addr, port: u16) -> Result<(), ServerRejection> {
    if ip.is_unspecified() || ip.is_multicast() {
        return Err(ServerRejection::Unusable);
    }
    if ip.is_loopback() {
        return if port == DNS_PORT {
            Err(ServerRejection::OwnListener)
        } else {
            Ok(())
        };
    }
    let first = ip.segments()[0];
    if first & 0xffc0 == 0xfe80 {
        return Err(ServerRejection::LinkLocalV6);
    }
    if first & 0xfe00 == 0xfc00 {
        Ok(()) // fc00::/7 unique local
    } else {
        Err(ServerRejection::PublicAddress)
    }
}

/// A `suffixes` entry, lowercased and without the root dot.
pub(crate) fn normalize_suffix(raw: &str, psl: &Psl) -> Result<String, SuffixRejection> {
    let trimmed = raw.trim();
    let name = trimmed
        .strip_suffix('.')
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    let well_formed = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    if !well_formed {
        return Err(SuffixRejection::NotADomainName);
    }
    if NEVER_FORWARDED
        .iter()
        .any(|special| is_at_or_below(&name, special))
    {
        return Err(SuffixRejection::SpecialUse);
    }
    // `home.arpa` is listed as a public suffix, but RFC 8375 makes it the
    // homenet's own local zone — exactly what a forwarder is for.
    // A single label is refused only as an ICANN TLD (also in its `xn--`
    // form, .укр): `lan`/`corp`/`internal` are what local networks use. A
    // longer name is refused when it is a suffix in either section of the
    // list — `duckdns.org`/`github.io` (PRIVATE) delegate whole namespaces
    // to strangers just like `co.uk`. The list's rules are ASCII, so a
    // multi-label IDN public suffix (rare) is not caught.
    let public = if name.contains('.') {
        psl.registrable(&name).is_none()
    } else {
        is_icann_tld(&name)
    };
    if name != "home.arpa" && public {
        return Err(SuffixRejection::PublicSuffix);
    }
    Ok(name)
}

/// `name` is `zone` or below it (both lowercase, no root dot).
fn is_at_or_below(name: &str, zone: &str) -> bool {
    name.strip_suffix(zone)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// The live forwarder: the validated `[local_forwarder]` table and what
/// forwarding needs. Inert (forwards nothing) without a server or suffixes.
#[derive(Debug)]
pub(crate) struct LocalForwarder {
    config: LocalForwarderConfig,
    zones: Vec<Name>,
    permits: Semaphore,
    timeout: Duration,
    throttle: parking_lot::Mutex<WarnThrottle>,
}

impl Default for LocalForwarder {
    fn default() -> Self {
        Self::from_config(&LocalForwarderConfig::default())
    }
}

impl LocalForwarder {
    pub(crate) fn from_config(config: &LocalForwarderConfig) -> Self {
        Self::with_limits(config, FORWARD_TIMEOUT, MAX_FORWARDS_IN_FLIGHT)
    }

    fn with_limits(config: &LocalForwarderConfig, timeout: Duration, in_flight: usize) -> Self {
        let zones = if config.server.is_some() {
            // Validated at load; an entry that still fails to parse matches
            // nothing rather than everything.
            config
                .suffixes
                .iter()
                .filter_map(|suffix| Name::from_ascii(suffix).ok())
                .filter(|zone| !zone.is_root())
                .collect()
        } else {
            Vec::new()
        };
        Self {
            config: config.clone(),
            zones,
            permits: Semaphore::new(in_flight),
            timeout,
            throttle: parking_lot::Mutex::new(WarnThrottle::default()),
        }
    }

    /// The table this forwarder was built from, for the config writer.
    pub(crate) fn config(&self) -> &LocalForwarderConfig {
        &self.config
    }

    /// Suffixes in effect: zero when inert.
    pub(crate) fn active_suffixes(&self) -> usize {
        self.zones.len()
    }

    /// Whether `name` goes to the LAN server. Label-wise and
    /// case-insensitive: `evilcorp.local` is not under `corp.local`.
    pub(crate) fn covers(&self, name: &Name) -> bool {
        self.zones.iter().any(|zone| zone.zone_of(name))
    }

    /// [`Self::covers`] for a host name; a name that doesn't parse is not
    /// covered.
    pub(crate) fn covers_host(&self, host: &str) -> bool {
        !self.zones.is_empty() && Name::from_ascii(host).is_ok_and(|name| self.covers(&name))
    }

    /// The reply to the client's `query`: the server's answer (AD cleared),
    /// or SERVFAIL when there is none.
    pub(crate) async fn answer(&self, query: &Message) -> Message {
        let Some(question) = query.queries.first() else {
            return build_servfail_response(query);
        };
        let dnssec_ok = query
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok);
        match self
            .exchange(
                question.clone(),
                query.metadata.checking_disabled,
                dnssec_ok,
            )
            .await
        {
            Some(reply) => {
                let mut response = forward_response(query, &reply);
                response.metadata.authentic_data = false;
                response
            }
            None => build_servfail_response(query),
        }
    }

    /// One question to the server; `None` on no server, no permit, an I/O
    /// error or no matching reply before the deadline.
    pub(crate) async fn exchange(
        &self,
        question: Query,
        checking_disabled: bool,
        dnssec_ok: bool,
    ) -> Option<Message> {
        let server = self.config.server?;
        let Ok(_permit) = self.permits.try_acquire() else {
            self.warn("too many forwards in flight, answered SERVFAIL");
            return None;
        };
        let Some(id) = random_u16() else {
            self.warn("no random query ID available");
            return None;
        };
        let request = forward_query(id, question.clone(), checking_disabled, dnssec_ok);
        let Ok(wire) = encode_wire_message(&request) else {
            self.warn("the query could not be encoded");
            return None;
        };
        let deadline = Instant::now() + self.timeout;
        let expected = Expected { id, question };
        let result = match udp_exchange(server, &wire, &expected, deadline).await {
            Ok(Udp::Reply(reply)) if !reply.metadata.truncation => Ok(reply),
            Ok(Udp::Reply(_) | Udp::TooLarge) => {
                tcp_exchange(server, &wire, &expected, deadline).await
            }
            Err(err) => Err(err),
        };
        match result {
            Ok(reply) => Some(reply),
            Err(err) => {
                self.warn_io(&err);
                None
            }
        }
    }

    fn warn(&self, what: &str) {
        if let Some(suppressed) = self.throttle.lock().admit(std::time::Instant::now()) {
            tracing::warn!("local forwarder: {what} ({suppressed} similar suppressed)");
        }
    }

    fn warn_io(&self, err: &io::Error) {
        if let Some(suppressed) = self.throttle.lock().admit(std::time::Instant::now()) {
            tracing::warn!(
                "local forwarder: no answer from the LAN server: {kind} ({suppressed} similar suppressed)",
                kind = err.kind()
            );
        }
    }
}

/// What a reply must repeat to be accepted.
struct Expected {
    id: u16,
    question: Query,
}

impl Expected {
    fn accepts(&self, bytes: &[u8]) -> Option<Message> {
        let reply = decode_wire_message(bytes).ok()?;
        let [question] = reply.queries.as_slice() else {
            return None;
        };
        // `Name` equality is case-insensitive.
        let same_question = question.name() == self.question.name()
            && question.query_type() == self.question.query_type()
            && question.query_class() == self.question.query_class();
        (reply.metadata.id == self.id
            && reply.metadata.message_type == MessageType::Response
            && same_question)
            .then_some(reply)
    }
}

/// Our query to the server: the client's question and CD bit, RD set, our
/// own OPT with only the DO bit copied (no client option is passed on).
fn forward_query(id: u16, question: Query, checking_disabled: bool, dnssec_ok: bool) -> Message {
    let mut message = Message::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.metadata.checking_disabled = checking_disabled;
    message.add_query(question);
    let mut edns = Edns::new();
    edns.set_max_payload(EDNS_UDP_PAYLOAD_SIZE);
    edns.set_dnssec_ok(dnssec_ok);
    message.set_edns(edns);
    message
}

/// How a UDP exchange ended, short of an error.
enum Udp {
    Reply(Message),
    /// Windows' WSAEMSGSIZE: a datagram larger than the buffer (the server
    /// ignored our payload size). TCP has no such limit.
    TooLarge,
}

/// An error a connected UDP socket reports for one ICMP message, not for
/// the socket: port unreachable (`ECONNREFUSED` on Linux, WSAECONNRESET
/// 10054 on Windows). Anyone on the LAN can send one, so it must not end
/// the exchange.
fn is_icmp_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset
    ) || err.raw_os_error() == Some(10054)
}

/// UDP: send, wait; resend once after [`UDP_RESEND_AFTER`] or halfway to the
/// deadline, whichever is sooner. A datagram that doesn't match, and an
/// ICMP error, are skipped.
async fn udp_exchange(
    server: SocketAddr,
    wire: &[u8],
    expected: &Expected,
    deadline: Instant,
) -> io::Result<Udp> {
    let socket = bind_udp(server)?;
    socket.connect(server).await?;
    socket.send(wire).await?;
    let now = Instant::now();
    let resend_at = now + UDP_RESEND_AFTER.min(deadline.saturating_duration_since(now) / 2);
    let mut resent = false;
    let mut buf = vec![0u8; UDP_RECV_BUFFER];
    loop {
        let wake = if resent { deadline } else { resend_at };
        match tokio::time::timeout_at(wake, socket.recv(&mut buf)).await {
            Ok(Ok(len)) => {
                if let Some(reply) = buf.get(..len).and_then(|bytes| expected.accepts(bytes)) {
                    return Ok(Udp::Reply(reply));
                }
            }
            Ok(Err(err)) if err.raw_os_error() == Some(10040) => return Ok(Udp::TooLarge),
            Ok(Err(err)) if is_icmp_error(&err) => {}
            Ok(Err(err)) => return Err(err),
            Err(_) if !resent => {
                // The ICMP error from an earlier send can make this send
                // fail too; the deadline still decides.
                match socket.send(wire).await {
                    Ok(_) => {}
                    Err(err) if is_icmp_error(&err) => {}
                    Err(err) => return Err(err),
                }
                resent = true;
            }
            Err(_) => return Err(io::ErrorKind::TimedOut.into()),
        }
    }
}

/// TCP (RFC 7766): the same query with a length prefix, within what is left
/// of the deadline.
async fn tcp_exchange(
    server: SocketAddr,
    wire: &[u8],
    expected: &Expected,
    deadline: Instant,
) -> io::Result<Message> {
    let exchange = async {
        let len =
            u16::try_from(wire.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let mut framed = Vec::with_capacity(wire.len().saturating_add(2));
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(wire);
        let mut stream = TcpStream::connect(server).await?;
        stream.write_all(&framed).await?;
        let mut len_bytes = [0u8; 2];
        stream.read_exact(&mut len_bytes).await?;
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(len_bytes))];
        stream.read_exact(&mut body).await?;
        expected
            .accepts(&body)
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
    };
    tokio::time::timeout_at(deadline, exchange)
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
}

/// A UDP socket of the server's address family (on loopback for a loopback
/// server) on port 0: the OS picks a port from its randomised ephemeral range
/// (Windows and Linux both randomise it), which is the source-port entropy
/// RFC 5452 §9.2 asks for. Never an explicit port: on the VM, binding the
/// unspecified address to a chosen port raised the Windows Defender Firewall
/// "blocked some features" prompt; port 0 did not.
fn bind_udp(server: SocketAddr) -> io::Result<UdpSocket> {
    let local_ip = match server.ip() {
        ip if ip.is_loopback() => ip,
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    into_tokio(std::net::UdpSocket::bind((local_ip, 0))?)
}

fn into_tokio(socket: std::net::UdpSocket) -> io::Result<UdpSocket> {
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket)
}

fn random_u16() -> Option<u16> {
    let mut bytes = [0u8; 2];
    getrandom::fill(&mut bytes).ok()?;
    Some(u16::from_le_bytes(bytes))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::public_suffix::test_psl;
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{RData, Record, RecordType};
    use std::str::FromStr;

    fn config(server: SocketAddr, suffixes: &[&str]) -> LocalForwarderConfig {
        LocalForwarderConfig {
            server: Some(server),
            suffixes: suffixes.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn name(text: &str) -> Name {
        match Name::from_str(text) {
            Ok(name) => name,
            Err(err) => panic!("{text}: {err}"),
        }
    }

    fn client_query(text: &str, qtype: RecordType) -> Message {
        let mut message = Message::query();
        message.metadata.id = 0x4242;
        message.add_query(Query::query(name(text), qtype));
        message
    }

    #[test]
    fn server_values_are_checked() {
        let ok = |raw: &str, want: &str| match parse_server(raw) {
            Ok(addr) => assert_eq!(addr.to_string(), want, "{raw}"),
            Err(err) => panic!("{raw}: {err:?}"),
        };
        ok("192.168.1.1", "192.168.1.1:53");
        ok(" 10.0.0.2:5353 ", "10.0.0.2:5353");
        ok("172.16.0.1", "172.16.0.1:53");
        ok("100.64.0.1", "100.64.0.1:53");
        ok("169.254.1.1", "169.254.1.1:53");
        ok("127.0.0.1:5353", "127.0.0.1:5353");
        ok("fd00::1", "[fd00::1]:53");
        ok("[::ffff:192.168.1.1]:53", "192.168.1.1:53");
        ok("[::1]:5300", "[::1]:5300");
        let refused = |raw: &str, want: ServerRejection| {
            assert_eq!(parse_server(raw), Err(want), "{raw}");
        };
        refused("dc.corp.local", ServerRejection::NotAnAddress);
        refused("", ServerRejection::NotAnAddress);
        refused("8.8.8.8", ServerRejection::PublicAddress);
        refused("[::ffff:8.8.8.8]:53", ServerRejection::PublicAddress);
        refused("2001:4860:4860::8888", ServerRejection::PublicAddress);
        refused("127.0.0.1", ServerRejection::OwnListener);
        refused("[::1]:53", ServerRejection::OwnListener);
        refused("fe80::1", ServerRejection::LinkLocalV6);
        refused("0.0.0.0", ServerRejection::Unusable);
        refused("255.255.255.255", ServerRejection::Unusable);
        refused("224.0.0.251", ServerRejection::Unusable);
        refused("192.168.1.1:0", ServerRejection::Unusable);
    }

    #[test]
    fn suffix_values_are_checked() {
        let psl = test_psl();
        for (raw, want) in [
            ("corp.local", "corp.local"),
            ("CORP.Local.", "corp.local"),
            ("local", "local"),
            ("lan", "lan"),
            ("internal", "internal"),
            ("corp", "corp"),
            ("home.arpa", "home.arpa"),
            ("ad.example.com", "ad.example.com"),
            ("168.192.in-addr.arpa", "168.192.in-addr.arpa"),
            ("d.f.ip6.arpa", "d.f.ip6.arpa"),
            ("myhome.duckdns.org", "myhome.duckdns.org"),
        ] {
            assert_eq!(normalize_suffix(raw, &psl), Ok(want.to_owned()), "{raw}");
        }
        for (raw, want) in [
            ("com", SuffixRejection::PublicSuffix),
            ("co.uk", SuffixRejection::PublicSuffix),
            ("xn--j1amh", SuffixRejection::PublicSuffix),
            ("XN--P1AI.", SuffixRejection::PublicSuffix),
            ("arpa", SuffixRejection::PublicSuffix),
            ("in-addr.arpa", SuffixRejection::PublicSuffix),
            ("ip6.arpa", SuffixRejection::PublicSuffix),
            // PRIVATE-section suffixes: a whole delegating namespace.
            ("duckdns.org", SuffixRejection::PublicSuffix),
            ("github.io", SuffixRejection::PublicSuffix),
            ("blogspot.com", SuffixRejection::PublicSuffix),
            ("githubusercontent.com", SuffixRejection::PublicSuffix),
            ("localhost", SuffixRejection::SpecialUse),
            ("box.localhost", SuffixRejection::SpecialUse),
            ("invalid", SuffixRejection::SpecialUse),
            ("x.onion", SuffixRejection::SpecialUse),
            ("", SuffixRejection::NotADomainName),
            (".", SuffixRejection::NotADomainName),
            ("a..b", SuffixRejection::NotADomainName),
            ("corp\\.local", SuffixRejection::NotADomainName),
            ("кorp.local", SuffixRejection::NotADomainName),
            ("a b.local", SuffixRejection::NotADomainName),
        ] {
            assert_eq!(normalize_suffix(raw, &psl), Err(want), "{raw:?}");
        }
    }

    #[test]
    fn coverage_is_label_wise_and_case_insensitive() {
        let server = SocketAddr::from(([192, 168, 1, 1], 53));
        let forwarder = LocalForwarder::from_config(&config(server, &["corp.local"]));
        for covered in [
            "corp.local.",
            "dc1.corp.local.",
            "DC1.Corp.LOCAL.",
            "_ldap._tcp.dc._msdcs.corp.local.",
        ] {
            assert!(forwarder.covers(&name(covered)), "{covered}");
        }
        for not_covered in [
            "evilcorp.local.",
            "local.",
            "corp.local.example.",
            "printer.local.",
        ] {
            assert!(!forwarder.covers(&name(not_covered)), "{not_covered}");
        }
        assert!(forwarder.covers_host("dc1.corp.local"));
        assert!(!forwarder.covers_host("example.com"));
    }

    #[test]
    fn without_a_server_or_suffixes_nothing_is_covered() {
        let no_server = LocalForwarderConfig {
            server: None,
            suffixes: vec!["corp.local".to_owned()],
        };
        let forwarder = LocalForwarder::from_config(&no_server);
        assert_eq!(forwarder.active_suffixes(), 0);
        assert!(!forwarder.covers(&name("dc1.corp.local.")));
        let no_suffixes = config(SocketAddr::from(([192, 168, 1, 1], 53)), &[]);
        assert!(!LocalForwarder::from_config(&no_suffixes).covers(&name("corp.local.")));
        // The inert table is still kept for the config writer.
        assert_eq!(forwarder.config(), &no_server);
    }

    /// How the fake server treats each query it receives, in order.
    #[derive(Clone, Copy)]
    pub(crate) enum Script {
        /// The right answer: 10.0.0.5, AD set.
        Answer,
        /// Nothing.
        Ignore,
        /// A reply with another ID, then the right answer.
        WrongIdFirst,
        /// A reply to another question, then the right answer.
        WrongQuestionFirst,
        /// TC=1 and no records (the answer then comes over TCP).
        Truncated,
    }

    fn answer_for(query: &Message, id: u16) -> Vec<u8> {
        let mut reply = Message::new(id, MessageType::Response, OpCode::Query);
        reply.queries.clone_from(&query.queries);
        reply.metadata.authentic_data = true;
        if let Some(question) = query.queries.first() {
            reply.answers.push(Record::from_rdata(
                question.name().clone(),
                60,
                RData::A(A::new(10, 0, 0, 5)),
            ));
        }
        encode_wire_message(&reply).unwrap_or_default()
    }

    /// A UDP (and, for [`Script::Truncated`], TCP) server on one loopback
    /// port that plays `script` for successive datagrams.
    pub(crate) async fn fake_server(script: Vec<Script>) -> SocketAddr {
        let (udp, tcp) = loop {
            let Ok(tcp) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
                panic!("tcp bind");
            };
            let Ok(addr) = tcp.local_addr() else {
                panic!("tcp addr");
            };
            if let Ok(udp) = UdpSocket::bind(addr).await {
                break (udp, tcp);
            }
        };
        let Ok(addr) = udp.local_addr() else {
            panic!("udp addr");
        };
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            for step in script {
                let Ok((len, from)) = udp.recv_from(&mut buf).await else {
                    return;
                };
                let Ok(query) = decode_wire_message(&buf[..len]) else {
                    return;
                };
                let id = query.metadata.id;
                let replies: Vec<Vec<u8>> = match step {
                    Script::Answer => vec![answer_for(&query, id)],
                    Script::Ignore => Vec::new(),
                    Script::WrongIdFirst => {
                        vec![
                            answer_for(&query, id.wrapping_add(1)),
                            answer_for(&query, id),
                        ]
                    }
                    Script::WrongQuestionFirst => {
                        let mut other = query.clone();
                        other.queries =
                            vec![Query::query(name("other.corp.local."), RecordType::A)];
                        vec![answer_for(&other, id), answer_for(&query, id)]
                    }
                    Script::Truncated => {
                        let mut reply = Message::new(id, MessageType::Response, OpCode::Query);
                        reply.queries.clone_from(&query.queries);
                        reply.metadata.truncation = true;
                        vec![encode_wire_message(&reply).unwrap_or_default()]
                    }
                };
                for reply in replies {
                    let _ = udp.send_to(&reply, from).await; // a test peer; a lost reply fails the test
                }
            }
        });
        tokio::spawn(async move {
            let Ok((mut stream, _)) = tcp.accept().await else {
                return;
            };
            let mut len = [0u8; 2];
            if stream.read_exact(&mut len).await.is_err() {
                return;
            }
            let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
            if stream.read_exact(&mut body).await.is_err() {
                return;
            }
            let Ok(query) = decode_wire_message(&body) else {
                return;
            };
            let reply = answer_for(&query, query.metadata.id);
            let Ok(reply_len) = u16::try_from(reply.len()) else {
                return;
            };
            let _ = stream.write_all(&reply_len.to_be_bytes()).await; // test peer
            let _ = stream.write_all(&reply).await; // test peer
        });
        addr
    }

    fn forwarder_at(server: SocketAddr, timeout: Duration) -> LocalForwarder {
        LocalForwarder::with_limits(&config(server, &["corp.local"]), timeout, 4)
    }

    fn assert_forwarded_answer(reply: &Message) {
        assert_eq!(reply.metadata.id, 0x4242);
        assert_eq!(
            reply.metadata.response_code,
            hickory_proto::op::ResponseCode::NoError
        );
        assert!(!reply.metadata.authentic_data, "AD is never forwarded");
        let addrs: Vec<_> = reply
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(a) => Some(a.0),
                _ => None,
            })
            .collect();
        assert_eq!(addrs, [Ipv4Addr::new(10, 0, 0, 5)]);
    }

    #[tokio::test]
    async fn a_local_name_is_answered_by_the_lan_server() {
        let server = fake_server(vec![Script::Answer]).await;
        let forwarder = forwarder_at(server, FORWARD_TIMEOUT);
        let reply = forwarder
            .answer(&client_query("dc1.corp.local.", RecordType::A))
            .await;
        assert_forwarded_answer(&reply);
    }

    #[tokio::test]
    async fn spoofed_replies_are_skipped_and_the_real_one_accepted() {
        for script in [Script::WrongIdFirst, Script::WrongQuestionFirst] {
            let server = fake_server(vec![script]).await;
            let forwarder = forwarder_at(server, FORWARD_TIMEOUT);
            let reply = forwarder
                .answer(&client_query("dc1.corp.local.", RecordType::A))
                .await;
            assert_forwarded_answer(&reply);
        }
    }

    #[tokio::test]
    async fn a_lost_datagram_is_sent_again() {
        let server = fake_server(vec![Script::Ignore, Script::Answer]).await;
        let forwarder = forwarder_at(server, Duration::from_millis(600));
        let reply = forwarder
            .answer(&client_query("dc1.corp.local.", RecordType::A))
            .await;
        assert_forwarded_answer(&reply);
    }

    // A port-unreachable (ICMP, possibly spoofed by anyone on the LAN)
    // surfaces as a receive error on the connected socket; it must not end
    // the exchange — the resend still reaches a server that is up by then.
    #[tokio::test]
    async fn a_port_unreachable_does_not_end_the_exchange() {
        let addr = {
            let Ok(probe) = UdpSocket::bind("127.0.0.1:0").await else {
                panic!("probe bind");
            };
            let Ok(addr) = probe.local_addr() else {
                panic!("probe addr");
            };
            addr
        };
        let forwarder = forwarder_at(addr, Duration::from_millis(800));
        let query = client_query("dc1.corp.local.", RecordType::A);
        let asked = tokio::spawn(async move { forwarder.answer(&query).await });
        tokio::time::sleep(Duration::from_millis(150)).await;
        let Ok(server) = UdpSocket::bind(addr).await else {
            panic!("server bind");
        };
        let mut buf = vec![0u8; 4096];
        let Ok(Ok((len, from))) =
            tokio::time::timeout(Duration::from_secs(2), server.recv_from(&mut buf)).await
        else {
            panic!("no resend reached the server");
        };
        let Ok(received) = decode_wire_message(&buf[..len]) else {
            panic!("decode");
        };
        if let Err(err) = server
            .send_to(&answer_for(&received, received.metadata.id), from)
            .await
        {
            panic!("send: {err}");
        }
        match asked.await {
            Ok(reply) => assert_forwarded_answer(&reply),
            Err(err) => panic!("{err}"),
        }
    }

    #[tokio::test]
    async fn a_truncated_reply_is_retried_over_tcp() {
        let server = fake_server(vec![Script::Truncated]).await;
        let forwarder = forwarder_at(server, FORWARD_TIMEOUT);
        let reply = forwarder
            .answer(&client_query("dc1.corp.local.", RecordType::A))
            .await;
        assert_forwarded_answer(&reply);
    }

    #[tokio::test]
    async fn a_silent_server_is_servfail_by_the_deadline() {
        let server = fake_server(vec![Script::Ignore, Script::Ignore]).await;
        let forwarder = forwarder_at(server, Duration::from_millis(300));
        let started = std::time::Instant::now();
        let reply = forwarder
            .answer(&client_query("dc1.corp.local.", RecordType::A))
            .await;
        assert_eq!(
            reply.metadata.response_code,
            hickory_proto::op::ResponseCode::ServFail
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn the_deadline_leaves_room_for_a_resend_and_a_slow_answer() {
        assert!(FORWARD_TIMEOUT >= UDP_RESEND_AFTER * 3);
    }

    #[tokio::test]
    async fn with_no_permit_left_the_answer_is_servfail() {
        let server = fake_server(vec![Script::Answer]).await;
        let forwarder =
            LocalForwarder::with_limits(&config(server, &["corp.local"]), FORWARD_TIMEOUT, 0);
        let reply = forwarder
            .answer(&client_query("dc1.corp.local.", RecordType::A))
            .await;
        assert_eq!(
            reply.metadata.response_code,
            hickory_proto::op::ResponseCode::ServFail
        );
    }

    #[test]
    fn the_forwarded_query_carries_no_client_option() {
        let query = forward_query(
            7,
            Query::query(name("dc1.corp.local."), RecordType::A),
            true,
            true,
        );
        assert_eq!(query.metadata.id, 7);
        assert!(query.metadata.recursion_desired && query.metadata.checking_disabled);
        let Some(edns) = query.edns.as_ref() else {
            panic!("own OPT expected");
        };
        assert!(edns.flags().dnssec_ok);
        assert_eq!(edns.max_payload(), EDNS_UDP_PAYLOAD_SIZE);
        assert!(edns.options().as_ref().is_empty());
    }

    #[test]
    fn precheck_forwards_covered_names_before_the_local_answers() {
        use crate::wire::{precheck_query_with, QueryPrecheck};
        let server = SocketAddr::from(([192, 168, 1, 1], 53));
        let forwarder = LocalForwarder::from_config(&config(
            server,
            &["corp.local", "home.arpa", "168.192.in-addr.arpa"],
        ));
        for (text, qtype) in [
            ("dc1.corp.local.", RecordType::A),
            ("router.home.arpa.", RecordType::AAAA),
            ("1.1.168.192.in-addr.arpa.", RecordType::PTR),
            ("_ldap._tcp.dc._msdcs.corp.local.", RecordType::SRV),
        ] {
            let query = client_query(text, qtype);
            assert!(
                matches!(
                    precheck_query_with(&query, Some(&forwarder)),
                    QueryPrecheck::Forward
                ),
                "{text}"
            );
            // Without the forwarder the same name is answered locally.
            assert!(
                matches!(crate::wire::precheck_query(&query), QueryPrecheck::Reply(_)),
                "{text}"
            );
        }
        for text in ["printer.local.", "localhost.", "1.1.10.in-addr.arpa."] {
            let query = client_query(text, RecordType::A);
            assert!(
                matches!(
                    precheck_query_with(&query, Some(&forwarder)),
                    QueryPrecheck::Reply(_)
                ),
                "{text}"
            );
        }
        let public = client_query("example.com.", RecordType::A);
        assert!(matches!(
            precheck_query_with(&public, Some(&forwarder)),
            QueryPrecheck::Resolve
        ));
        // The protocol checks still come first: ANY stays the RFC 8482 HINFO.
        let any = client_query("dc1.corp.local.", RecordType::ANY);
        assert!(matches!(
            precheck_query_with(&any, Some(&forwarder)),
            QueryPrecheck::Reply(_)
        ));
    }

    #[tokio::test]
    async fn each_query_socket_gets_its_own_os_chosen_port() {
        let server: SocketAddr = "10.0.0.1:53".parse().unwrap_or_else(|err| panic!("{err}"));
        let first = bind_udp(server).unwrap_or_else(|err| panic!("{err}"));
        let second = bind_udp(server).unwrap_or_else(|err| panic!("{err}"));
        let port = |socket: &UdpSocket| {
            socket
                .local_addr()
                .unwrap_or_else(|err| panic!("{err}"))
                .port()
        };
        assert_ne!(port(&first), 0);
        assert_ne!(port(&first), port(&second));
    }
}
