//! Plain DNS on port 53 (T-305 batch 3b): RFC 1035 UDP and TCP, RFC 7766
//! framing. The desktop listener is on `127.0.0.1` and `::1` only, opt-in
//! (`[plain_dns] enabled`); the app never changes the OS DNS settings —
//! pointing Windows here is the user's own step.
//!
//! The loopback addresses are constants. The only other bind is the server
//! edition's `[lan] listen` (batch 6, `bind_addrs`): a `server` build under
//! `--supervised` only, always behind a [`SourceGate`] (SECURITY.md). Every query goes through
//! the same [`Resolve`] function as `DoH` (`dispatch::resolve_message`); this
//! module only frames, bounds and truncates.
//!
//! Each listener is one task that owns its socket, and the per-query and
//! per-connection tasks live in that task's own `JoinSet`: aborting the
//! listener task drops all of them, so the port is free again at once.

use crate::log_throttle::WarnThrottle;
use crate::wire::{decode_wire_message, encode_wire_message, formerr_for_undecodable};
use futures_util::future::BoxFuture;
use hickory_proto::op::Message;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;

/// The well-known DNS port (RFC 1035 §4.2).
pub(crate) const PLAIN_DNS_PORT: u16 = 53;

/// The desktop listener's addresses (the server's LAN ones: `bind_addrs`).
const LOOPBACK: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
];

/// Largest UDP query read; anything longer is cut and fails to decode.
const UDP_RECV_BUFFER: usize = 4096;
/// UDP queries being resolved at once per socket; more are dropped (counted).
const UDP_IN_FLIGHT: usize = 256;
/// TCP connections open at once per listener; more are closed at accept.
const TCP_CONNECTIONS: usize = 64;
/// Queries one TCP connection may send before it is closed.
const TCP_QUERIES_PER_CONNECTION: usize = 100;
/// Deadline for reading one whole TCP message (length + body), and for
/// writing one answer: a trickling peer can't hold a slot.
const TCP_MESSAGE_TIMEOUT: Duration = Duration::from_secs(10);
/// T-312: the longest a `DoT` connection lives, as a LAN `DoH` one.
const DOT_MAX_AGE: Duration = Duration::from_mins(10);
/// RFC 1035 §4.2.1: the UDP size without EDNS.
const UDP_PLAIN_LIMIT: u16 = 512;
/// The largest UDP answer we send whatever the client's OPT says (DNS Flag
/// Day 2020) — the same value we advertise in our own OPT.
const UDP_EDNS_LIMIT: u16 = 1232;
/// Pause after a socket error that is not about one datagram, so a broken
/// socket can't spin the loop.
const SOCKET_ERROR_BACKOFF: Duration = Duration::from_millis(50);

/// Who may use a listener (T-305 batch 6: the server's LAN listeners).
/// Loopback listeners have none. Asked before anything else is done with a
/// datagram or a connection; a refused datagram gets no answer, a refused
/// connection is closed after the kernel's handshake.
pub(crate) trait SourceGate: Send + Sync {
    /// One query from `peer` — a UDP datagram, or each query on an admitted
    /// TCP connection. `false`: drop it (TCP: close the connection).
    fn admit_query(&self, peer: IpAddr) -> bool;
    /// A new TCP connection from `peer`. `None`: close it. The returned
    /// value holds the source's slot until the connection ends.
    fn admit_connection(&self, peer: IpAddr) -> Option<Box<dyn Send>>;
}

/// The optional gate every serving loop carries.
pub(crate) type Gate = Option<Arc<dyn SourceGate>>;

/// How a message arrived: decides truncation (UDP) and padding (TLS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    Udp,
    Tcp,
    /// `DoT` (RFC 7858): TCP framing inside TLS; responses padded (RFC 8467).
    #[cfg_attr(not(feature = "server"), allow(dead_code))]
    Tls,
}

/// T-312: what a `DoT` listener adds to a TCP one.
#[cfg(feature = "server")]
#[derive(Clone)]
pub(crate) struct DotTls {
    /// The LAN certificate with ALPN `dot`.
    pub(crate) acceptor: tokio_rustls::TlsAcceptor,
    /// Deadline for the TLS handshake (`[limits] handshake_timeout_ms`).
    pub(crate) handshake_timeout: Duration,
    /// Shared by every LAN TLS listener, `DoH` and `DoT` alike.
    pub(crate) connections: Arc<crate::admission::ConnectionGate>,
}

/// Runs one decoded query through the pipeline. `None`: send nothing.
pub(crate) type Resolve = Arc<dyn Fn(Message) -> BoxFuture<'static, Option<Message>> + Send + Sync>;

/// Why the listeners could not start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BindFailure {
    /// Another program holds the port.
    PortInUse,
    /// The OS refused (on Windows also an excluded or reserved port).
    PermissionDenied,
    /// Anything else.
    Other,
}

impl BindFailure {
    fn from_io(err: &io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::AddrInUse => Self::PortInUse,
            io::ErrorKind::PermissionDenied => Self::PermissionDenied,
            _ => Self::Other,
        }
    }
}

/// Bound sockets, not yet served.
#[derive(Debug)]
pub(crate) struct Sockets {
    udp: Vec<UdpSocket>,
    tcp: Vec<TcpListener>,
}

impl Sockets {
    /// The bound UDP addresses (TCP uses the same ones).
    pub(crate) fn local_addrs(&self) -> Vec<SocketAddr> {
        self.udp
            .iter()
            .filter_map(|socket| socket.local_addr().ok())
            .collect()
    }
}

/// Binds UDP and TCP on `127.0.0.1:port` and `[::1]:port`. `::1` missing
/// (IPv6 off) is skipped; any other failure on either address fails the
/// whole bind, so no half-listening state exists. Must run inside a Tokio
/// runtime.
pub(crate) fn bind(port: u16) -> Result<Sockets, BindFailure> {
    let mut sockets = Sockets {
        udp: Vec::new(),
        tcp: Vec::new(),
    };
    for ip in LOOPBACK {
        match bind_one(SocketAddr::new(ip, port)) {
            Ok((udp, tcp)) => {
                sockets.udp.push(udp);
                sockets.tcp.push(tcp);
            }
            // No usable IPv6 (address gone, or the stack not installed —
            // WSAEAFNOSUPPORT 10047): serve 127.0.0.1 alone.
            Err(err)
                if ip.is_ipv6()
                    && (err.kind() == io::ErrorKind::AddrNotAvailable
                        || err.raw_os_error() == Some(10047)) =>
            {
                tracing::info!("plain DNS: ::1 is not available, listening on 127.0.0.1 only");
            }
            Err(err) => {
                tracing::warn!("plain DNS: bind failed: {err}");
                return Err(BindFailure::from_io(&err));
            }
        }
    }
    Ok(sockets)
}

/// Binds UDP and TCP on each of `ips` at `port` (T-305 batch 6, the LAN
/// listeners). Every address must bind; the first failure names its
/// address. Must run inside a Tokio runtime.
#[cfg(feature = "server")]
pub(crate) fn bind_addrs(ips: &[IpAddr], port: u16) -> Result<Sockets, (IpAddr, io::Error)> {
    let mut sockets = Sockets {
        udp: Vec::new(),
        tcp: Vec::new(),
    };
    for &ip in ips {
        let (udp, tcp) = bind_one(SocketAddr::new(ip, port)).map_err(|err| (ip, err))?;
        sockets.udp.push(udp);
        sockets.tcp.push(tcp);
    }
    Ok(sockets)
}

/// Attempts at a free UDP+TCP port pair when port 0 (tests) is asked for.
const ANY_PORT_ATTEMPTS: u64 = 64;

/// UDP and TCP on one address. Port 0 means "any free pair" (tests only):
/// Windows hands out ephemeral ports in sequence for both protocols, so a
/// port the other protocol has excluded (Hyper-V ranges of 100) would fail
/// every retry in a row — each attempt takes a random high port instead.
fn bind_one(addr: SocketAddr) -> io::Result<(UdpSocket, TcpListener)> {
    let bind_pair = |at: SocketAddr| {
        std::net::UdpSocket::bind(at).and_then(|udp| {
            let tcp = std::net::TcpListener::bind(udp.local_addr()?)?;
            Ok((udp, tcp))
        })
    };
    let (udp, tcp) = if addr.port() == 0 {
        use std::hash::BuildHasher;
        let seed = std::collections::hash_map::RandomState::new();
        let mut attempt: u64 = 0;
        loop {
            attempt += 1;
            let offset = u16::try_from(seed.hash_one(attempt) % 16_384).unwrap_or(0);
            match bind_pair(SocketAddr::new(addr.ip(), 49_152 + offset)) {
                Ok(pair) => break pair,
                Err(_) if attempt < ANY_PORT_ATTEMPTS => {}
                Err(err) => return Err(err),
            }
        }
    } else {
        bind_pair(addr)?
    };
    udp.set_nonblocking(true)?;
    tcp.set_nonblocking(true)?;
    Ok((UdpSocket::from_std(udp)?, TcpListener::from_std(tcp)?))
}

/// Counters the admin status reads.
#[derive(Debug, Default)]
pub(crate) struct Counters {
    /// UDP queries dropped because [`UDP_IN_FLIGHT`] were already running.
    pub(crate) udp_dropped: AtomicU64,
}

/// Serves `sockets` until the returned set is dropped or aborted. `gate`
/// screens every source (the LAN listeners); `None` admits all (loopback).
pub(crate) fn spawn(
    sockets: Sockets,
    resolve: &Resolve,
    counters: &Arc<Counters>,
    gate: &Gate,
) -> JoinSet<()> {
    let mut tasks = JoinSet::new();
    for socket in sockets.udp {
        tasks.spawn(serve_udp(
            socket,
            Arc::clone(resolve),
            Arc::clone(counters),
            gate.clone(),
        ));
    }
    for listener in sockets.tcp {
        tasks.spawn(serve_tcp(listener, Arc::clone(resolve), gate.clone(), None));
    }
    tasks
}

/// Binds TCP only on each of `ips` at `port` (T-312, LAN `DoH`/`DoT`). Every
/// address must bind; the first failure names its address. Must run inside
/// a Tokio runtime.
#[cfg(feature = "server")]
pub(crate) fn bind_tcp_addrs(
    ips: &[IpAddr],
    port: u16,
) -> Result<Vec<TcpListener>, (IpAddr, io::Error)> {
    ips.iter()
        .map(|&ip| {
            std::net::TcpListener::bind(SocketAddr::new(ip, port))
                .and_then(|listener| {
                    listener.set_nonblocking(true)?;
                    TcpListener::from_std(listener)
                })
                .map_err(|err| (ip, err))
        })
        .collect()
}

/// T-312: serves `DoT` (RFC 7858) on `listeners` until the set is dropped.
/// `gate` screens every source before TLS.
#[cfg(feature = "server")]
pub(crate) fn spawn_dot(
    listeners: Vec<TcpListener>,
    resolve: &Resolve,
    gate: &Arc<dyn SourceGate>,
    tls: &DotTls,
) -> JoinSet<()> {
    let mut tasks = JoinSet::new();
    for listener in listeners {
        tasks.spawn(serve_tcp(
            listener,
            Arc::clone(resolve),
            Some(Arc::clone(gate)),
            Some(tls.clone()),
        ));
    }
    tasks
}

/// Logs `message` at most once a minute per loop.
fn throttled_warn(throttle: &mut WarnThrottle, message: &str, err: &io::Error) {
    if let Some(suppressed) = throttle.admit(Instant::now()) {
        tracing::warn!("plain DNS: {message}: {err} ({suppressed} more suppressed)");
    }
}

/// Errors `recv_from` reports for one datagram on Windows: WSAECONNRESET
/// (an ICMP port-unreachable for an earlier reply) and WSAEMSGSIZE (a
/// datagram longer than the buffer). The socket is fine; read the next one.
fn is_per_datagram(err: &io::Error) -> bool {
    matches!(err.kind(), io::ErrorKind::ConnectionReset)
        || matches!(err.raw_os_error(), Some(10040 | 10054))
}

async fn serve_udp(socket: UdpSocket, resolve: Resolve, counters: Arc<Counters>, gate: Gate) {
    let mut queries: JoinSet<(Option<Vec<u8>>, SocketAddr)> = JoinSet::new();
    let mut buf = vec![0u8; UDP_RECV_BUFFER];
    let mut throttle = WarnThrottle::default();
    loop {
        tokio::select! {
            received = socket.recv_from(&mut buf) => {
                let (len, peer) = match received {
                    Ok(received) => received,
                    Err(err) => {
                        throttled_warn(&mut throttle, "receive failed", &err);
                        if !is_per_datagram(&err) {
                            tokio::time::sleep(SOCKET_ERROR_BACKOFF).await;
                        }
                        continue;
                    }
                };
                // The gate first: an unlisted or flooding source touches no
                // other state, not even the in-flight count.
                if gate.as_ref().is_some_and(|gate| !gate.admit_query(peer.ip())) {
                    continue;
                }
                if queries.len() >= UDP_IN_FLIGHT {
                    counters.udp_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                let wire = buf.get(..len).unwrap_or_default().to_vec();
                let resolve = Arc::clone(&resolve);
                queries.spawn(async move { (answer(&wire, &resolve, Framing::Udp).await, peer) });
            }
            Some(done) = queries.join_next(), if !queries.is_empty() => {
                // A query task only ends by returning: nothing aborts it
                // while this loop runs, and a panic has nothing to send.
                let Ok((Some(reply), peer)) = done else { continue };
                if let Err(err) = socket.send_to(&reply, peer).await {
                    throttled_warn(&mut throttle, "send failed", &err);
                }
            }
        }
    }
}

/// No `DoT` without the `server` feature.
#[cfg(not(feature = "server"))]
#[derive(Clone)]
enum DotTls {}

/// TCP 53, or `DoT` when `tls` is set. A `DoT` connection also costs its
/// source one query token before the handshake (a handshake is the costly
/// part), and needs a slot of the shared LAN TLS limit.
async fn serve_tcp(listener: TcpListener, resolve: Resolve, gate: Gate, tls: Option<DotTls>) {
    let mut connections: JoinSet<()> = JoinSet::new();
    let mut throttle = WarnThrottle::default();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                match accepted {
                    Ok((stream, peer)) => {
                        let slot = if let Some(gate) = &gate {
                            let Some(slot) = gate.admit_connection(peer.ip()) else {
                                drop(stream);
                                continue;
                            };
                            Some(slot)
                        } else {
                            None
                        };
                        let tls_permit = match &tls {
                            Some(tls) => {
                                if gate.as_ref().is_some_and(|gate| !gate.admit_query(peer.ip())) {
                                    drop(stream);
                                    continue;
                                }
                                let Some(permit) = dot_permit(tls) else {
                                    drop(stream);
                                    continue;
                                };
                                Some(permit)
                            }
                            None => None,
                        };
                        if connections.len() >= TCP_CONNECTIONS {
                            drop(stream);
                            continue;
                        }
                        let resolve = Arc::clone(&resolve);
                        let gate = gate.clone();
                        let tls = tls.clone();
                        connections.spawn(async move {
                            serve_accepted(stream, resolve, gate.as_deref(), peer.ip(), tls).await;
                            // The source's slot and the TLS slot are held for
                            // the whole connection, handshake included.
                            drop(tls_permit);
                            drop(slot);
                        });
                    }
                    // A peer that reset before we accepted is its own
                    // problem; only a listener-level error backs off.
                    Err(err) if err.kind() == io::ErrorKind::ConnectionReset
                        || err.kind() == io::ErrorKind::ConnectionAborted => {}
                    Err(err) => {
                        throttled_warn(&mut throttle, "accept failed", &err);
                        tokio::time::sleep(SOCKET_ERROR_BACKOFF).await;
                    }
                }
            }
            // Reaps finished connections so the count above stays true; a
            // connection's end (or panic) needs no further action.
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

#[cfg(feature = "server")]
fn dot_permit(tls: &DotTls) -> Option<tokio::sync::OwnedSemaphorePermit> {
    tls.connections.try_admit()
}

#[cfg(not(feature = "server"))]
fn dot_permit(tls: &DotTls) -> Option<tokio::sync::OwnedSemaphorePermit> {
    match *tls {}
}

/// One accepted connection: plain, or after a TLS handshake within its
/// deadline (a failed or late handshake just closes it).
async fn serve_accepted(
    stream: TcpStream,
    resolve: Resolve,
    gate: Option<&dyn SourceGate>,
    peer: IpAddr,
    tls: Option<DotTls>,
) {
    let Some(tls) = tls else {
        serve_tcp_connection(stream, resolve, gate, peer, Framing::Tcp).await;
        return;
    };
    #[cfg(feature = "server")]
    {
        let handshake = tokio::time::timeout(tls.handshake_timeout, tls.acceptor.accept(stream));
        if let Ok(Ok(stream)) = handshake.await {
            serve_tcp_connection(stream, resolve, gate, peer, Framing::Tls).await;
        }
    }
    #[cfg(not(feature = "server"))]
    match tls {}
}

/// RFC 7766: length-prefixed messages, answered in order. Closes on EOF, a
/// zero length, a message not read within [`TCP_MESSAGE_TIMEOUT`], a failed
/// write, after [`TCP_QUERIES_PER_CONNECTION`] queries, or when `gate`
/// refuses a query (over the source's rate). Each answer is flushed: TLS
/// can hold written bytes in its buffer, and the peer would wait for them
/// until the next query.
async fn serve_tcp_connection<S: AsyncRead + AsyncWrite + Unpin>(
    mut stream: S,
    resolve: Resolve,
    gate: Option<&dyn SourceGate>,
    peer: IpAddr,
    framing: Framing,
) {
    let messages = serve_messages(&mut stream, &resolve, gate, peer, framing);
    if framing == Framing::Tls {
        // T-312: a slot of the shared LAN TLS limit is released by this age
        // at the latest, as the LAN `DoH` connections are (elapsed = done).
        drop(tokio::time::timeout(DOT_MAX_AGE, messages).await);
    } else {
        messages.await;
    }
    // Ending cleanly (TLS close_notify, TCP FIN) is best effort: the
    // connection is done either way.
    let _ = tokio::time::timeout(TCP_MESSAGE_TIMEOUT, stream.shutdown()).await;
}

async fn serve_messages<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    resolve: &Resolve,
    gate: Option<&dyn SourceGate>,
    peer: IpAddr,
    framing: Framing,
) {
    for _ in 0..TCP_QUERIES_PER_CONNECTION {
        let read = tokio::time::timeout(TCP_MESSAGE_TIMEOUT, read_message(stream)).await;
        let Ok(Ok(Some(wire))) = read else {
            return;
        };
        if gate.is_some_and(|gate| !gate.admit_query(peer)) {
            return;
        }
        let Some(reply) = answer(&wire, resolve, framing).await else {
            continue;
        };
        let Ok(len) = u16::try_from(reply.len()) else {
            return;
        };
        let mut framed = Vec::with_capacity(reply.len().saturating_add(2));
        framed.extend_from_slice(&len.to_be_bytes());
        framed.extend_from_slice(&reply);
        let written = tokio::time::timeout(TCP_MESSAGE_TIMEOUT, async {
            stream.write_all(&framed).await?;
            stream.flush().await
        })
        .await;
        if !matches!(written, Ok(Ok(()))) {
            return;
        }
    }
}

/// One length-prefixed message; `None` on a clean EOF or a zero length.
async fn read_message<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 2];
    match stream.read_exact(&mut len).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err),
    }
    let len = usize::from(u16::from_be_bytes(len));
    if len == 0 {
        return Ok(None);
    }
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok(Some(body))
}

/// The wire answer to one query, or `None` to send nothing (shorter than a
/// header, or a response). UDP answers are cut to the client's size limit;
/// TLS answers are padded when the query asked (RFC 7830 §3).
async fn answer(wire: &[u8], resolve: &Resolve, framing: Framing) -> Option<Vec<u8>> {
    match crate::wire::precheck_raw(wire) {
        crate::wire::RawPrecheck::Drop => return None,
        crate::wire::RawPrecheck::Reply(bytes) => return Some(bytes),
        crate::wire::RawPrecheck::Decode => {}
    }
    let Ok(query) = decode_wire_message(wire) else {
        return formerr_for_undecodable(wire);
    };
    let limit = (framing == Framing::Udp).then(|| udp_limit(&query));
    let padding_query = (framing == Framing::Tls).then(|| query.clone());
    let response = resolve(query).await?;
    let bytes = match &padding_query {
        Some(query) => crate::wire::encode_padded(query, &response),
        None => encode_wire_message(&response),
    }
    .ok()?;
    match limit {
        Some(limit) if bytes.len() > usize::from(limit) => {
            // RFC 1035 §4.2.1 / RFC 6891 §7: TC=1 with the question (and our
            // OPT) only; the client retries over TCP.
            let truncated = encode_wire_message(&response.truncate()).ok()?;
            (truncated.len() <= usize::from(limit)).then_some(truncated)
        }
        Some(_) | None => Some(bytes),
    }
}

/// The largest UDP answer `query`'s sender takes: its OPT size within
/// 512…1232, or 512 without OPT.
fn udp_limit(query: &Message) -> u16 {
    query.edns.as_ref().map_or(UDP_PLAIN_LIMIT, |edns| {
        edns.max_payload().clamp(UDP_PLAIN_LIMIT, UDP_EDNS_LIMIT)
    })
}

#[cfg(test)]
mod tests {
    use super::{answer, bind, spawn, udp_limit, BindFailure, Counters, Resolve};
    use crate::wire::{decode_wire_message, encode_wire_message};
    use hickory_proto::op::{Edns, Message, MessageType, Query, ResponseCode};
    use hickory_proto::rr::rdata::A;
    use hickory_proto::rr::{Name, RData, Record, RecordType};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::str::FromStr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Answers with `records` A records for the question.
    fn answering(records: usize) -> Resolve {
        Arc::new(move |query: Message| {
            Box::pin(async move {
                let mut response = Message::new(
                    query.metadata.id,
                    MessageType::Response,
                    query.metadata.op_code,
                );
                response.queries.clone_from(&query.queries);
                if let Some(edns) = &query.edns {
                    let mut own = Edns::new();
                    own.set_max_payload(1232);
                    own.set_dnssec_ok(edns.flags().dnssec_ok);
                    response.set_edns(own);
                }
                let name = query.queries.first().map(|q| q.name().clone())?;
                for i in 0..records {
                    let last = u8::try_from(i % 250).unwrap_or(0);
                    response.answers.push(Record::from_rdata(
                        name.clone(),
                        60,
                        RData::A(A(Ipv4Addr::new(192, 0, 2, last))),
                    ));
                }
                Some(response)
            })
        })
    }

    fn query(edns_size: Option<u16>) -> Message {
        let mut query = Message::query();
        query.metadata.id = 0x1234;
        let Ok(name) = Name::from_str("example.com.") else {
            panic!("fixture name");
        };
        query.add_query(Query::query(name, RecordType::A));
        if let Some(size) = edns_size {
            let mut edns = Edns::new();
            edns.set_max_payload(size);
            query.set_edns(edns);
        }
        query
    }

    fn wire(message: &Message) -> Vec<u8> {
        match encode_wire_message(message) {
            Ok(bytes) => bytes,
            Err(err) => panic!("encode: {err}"),
        }
    }

    fn decoded(bytes: &[u8]) -> Message {
        match decode_wire_message(bytes) {
            Ok(message) => message,
            Err(err) => panic!("decode: {err}"),
        }
    }

    #[test]
    fn the_udp_limit_follows_the_client_opt_within_bounds() {
        assert_eq!(udp_limit(&query(None)), 512);
        assert_eq!(udp_limit(&query(Some(4096))), 1232);
        assert_eq!(udp_limit(&query(Some(1400))), 1232);
        assert_eq!(udp_limit(&query(Some(800))), 800);
        assert_eq!(udp_limit(&query(Some(100))), 512);
    }

    #[tokio::test]
    async fn a_small_answer_goes_out_whole() {
        let Some(bytes) = answer(&wire(&query(None)), &answering(2), super::Framing::Udp).await
        else {
            panic!("must answer");
        };
        let reply = decoded(&bytes);
        assert_eq!(reply.answers.len(), 2);
        assert!(!reply.metadata.truncation);
    }

    // RFC 1035 §4.2.1: without OPT a UDP answer is at most 512 bytes; a
    // larger one is cut to the question with TC=1.
    #[tokio::test]
    async fn a_large_udp_answer_without_opt_is_truncated_to_512() {
        let Some(bytes) = answer(&wire(&query(None)), &answering(60), super::Framing::Udp).await
        else {
            panic!("must answer");
        };
        assert!(bytes.len() <= 512, "{}", bytes.len());
        let reply = decoded(&bytes);
        assert!(reply.metadata.truncation);
        assert!(reply.answers.is_empty());
        assert_eq!(reply.queries.len(), 1);
        assert_eq!(reply.metadata.id, 0x1234);
    }

    // OPT 4096 is honoured only up to 1232; the truncated answer keeps OPT.
    #[tokio::test]
    async fn an_opt_size_above_1232_is_capped() {
        let Some(bytes) = answer(
            &wire(&query(Some(4096))),
            &answering(100),
            super::Framing::Udp,
        )
        .await
        else {
            panic!("must answer");
        };
        assert!(bytes.len() <= 1232);
        let medium = answer(
            &wire(&query(Some(4096))),
            &answering(40),
            super::Framing::Udp,
        )
        .await;
        let Some(medium) = medium else {
            panic!("must answer");
        };
        // 40 records fit in 1232 but not in 512.
        assert!(medium.len() > 512 && medium.len() <= 1232);
        assert!(!decoded(&medium).metadata.truncation);
        let reply = decoded(&bytes);
        assert!(reply.metadata.truncation && reply.edns.is_some());
    }

    #[tokio::test]
    async fn tcp_answers_are_never_truncated() {
        let Some(bytes) = answer(&wire(&query(None)), &answering(60), super::Framing::Tcp).await
        else {
            panic!("must answer");
        };
        let reply = decoded(&bytes);
        assert!(!reply.metadata.truncation);
        assert_eq!(reply.answers.len(), 60);
    }

    // Misuse: garbage after a valid header gets FORMERR; a response or a
    // short packet gets nothing (no reflection).
    #[tokio::test]
    async fn garbage_is_formerr_and_responses_or_runts_are_silent() {
        let mut garbage = vec![0xab, 0xcd, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        garbage.extend_from_slice(&[0xff; 7]);
        let Some(bytes) = answer(&garbage, &answering(1), super::Framing::Udp).await else {
            panic!("garbage gets FORMERR");
        };
        assert_eq!(
            decoded(&bytes).metadata.response_code,
            ResponseCode::FormErr
        );
        let mut response = query(None);
        response.metadata.message_type = MessageType::Response;
        assert_eq!(
            answer(&wire(&response), &answering(1), super::Framing::Udp).await,
            None
        );
        assert_eq!(
            answer(&[0u8; 11], &answering(1), super::Framing::Udp).await,
            None
        );
    }

    fn served() -> (tokio::task::JoinSet<()>, SocketAddr, Arc<Counters>) {
        let sockets = match bind(0) {
            Ok(sockets) => sockets,
            Err(err) => panic!("bind port 0: {err:?}"),
        };
        let Some(addr) = sockets.local_addrs().into_iter().find(SocketAddr::is_ipv4) else {
            panic!("127.0.0.1 is always bound");
        };
        let counters = Arc::new(Counters::default());
        (
            spawn(sockets, &answering(1), &counters, &None),
            addr,
            counters,
        )
    }

    #[tokio::test]
    async fn a_udp_query_is_answered() {
        let (_tasks, addr, _) = served();
        let client = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
            Ok(client) => client,
            Err(err) => panic!("client bind: {err}"),
        };
        if let Err(err) = client.send_to(&wire(&query(None)), addr).await {
            panic!("send: {err}");
        }
        let mut buf = [0u8; 1500];
        let received = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf)).await;
        let Ok(Ok(len)) = received else {
            panic!("no UDP answer");
        };
        let reply = decoded(buf.get(..len).unwrap_or_default());
        assert_eq!(reply.metadata.id, 0x1234);
        assert_eq!(reply.answers.len(), 1);
    }

    // Windows: a reply to a client that already closed comes back as an ICMP
    // port-unreachable, and the next `recv_from` fails with WSAECONNRESET;
    // a datagram over the buffer fails with WSAEMSGSIZE. Neither may stop
    // the listener.
    #[tokio::test]
    async fn gone_clients_and_oversized_datagrams_do_not_stop_the_udp_listener() {
        let (_tasks, addr, _) = served();
        for _ in 0..5 {
            let gone = match std::net::UdpSocket::bind("127.0.0.1:0") {
                Ok(gone) => gone,
                Err(err) => panic!("bind: {err}"),
            };
            if let Err(err) = gone.send_to(&wire(&query(None)), addr) {
                panic!("send: {err}");
            }
        }
        let client = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
            Ok(client) => client,
            Err(err) => panic!("client bind: {err}"),
        };
        if let Err(err) = client
            .send_to(&vec![0u8; super::UDP_RECV_BUFFER + 1000], addr)
            .await
        {
            panic!("send oversized: {err}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        if let Err(err) = client.send_to(&wire(&query(None)), addr).await {
            panic!("send: {err}");
        }
        let mut buf = [0u8; 1500];
        let received = tokio::time::timeout(Duration::from_secs(5), client.recv(&mut buf)).await;
        let Ok(Ok(len)) = received else {
            panic!("the listener stopped answering");
        };
        assert_eq!(
            decoded(buf.get(..len).unwrap_or_default()).metadata.id,
            0x1234
        );
    }

    async fn tcp_exchange<S>(stream: &mut S, message: &[u8]) -> Message
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let Ok(len) = u16::try_from(message.len()) else {
            panic!("fixture fits");
        };
        let mut framed = len.to_be_bytes().to_vec();
        framed.extend_from_slice(message);
        if let Err(err) = stream.write_all(&framed).await {
            panic!("write: {err}");
        }
        if let Err(err) = stream.flush().await {
            panic!("flush: {err}");
        }
        let mut len = [0u8; 2];
        if let Err(err) = stream.read_exact(&mut len).await {
            panic!("read length: {err}");
        }
        let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
        if let Err(err) = stream.read_exact(&mut body).await {
            panic!("read body: {err}");
        }
        decoded(&body)
    }

    // RFC 7766: several queries on one connection, answered in order.
    #[tokio::test]
    async fn tcp_queries_on_one_connection_are_answered_in_order() {
        let (_tasks, addr, _) = served();
        let mut stream = match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => stream,
            Err(err) => panic!("connect: {err}"),
        };
        for id in [1u16, 2, 3] {
            let mut q = query(None);
            q.metadata.id = id;
            let reply = tcp_exchange(&mut stream, &wire(&q)).await;
            assert_eq!(reply.metadata.id, id);
        }
    }

    // The connection closes after its query budget.
    #[tokio::test]
    async fn a_tcp_connection_closes_after_its_query_budget() {
        let (_tasks, addr, _) = served();
        let mut stream = match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => stream,
            Err(err) => panic!("connect: {err}"),
        };
        for _ in 0..super::TCP_QUERIES_PER_CONNECTION {
            tcp_exchange(&mut stream, &wire(&query(None))).await;
        }
        let mut probe = [0u8; 1];
        let closed = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut probe)).await;
        assert!(matches!(closed, Ok(Ok(0) | Err(_))), "{closed:?}");
    }

    // Slow loris: a connection that never sends a whole message is closed
    // after the message deadline, even if it trickles bytes.
    #[tokio::test(start_paused = true)]
    async fn a_trickling_tcp_peer_is_closed_at_the_message_deadline() {
        let (_tasks, addr, _) = served();
        let mut stream = match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => stream,
            Err(err) => panic!("connect: {err}"),
        };
        // Length 100, then one byte every 4 s.
        if let Err(err) = stream.write_all(&[0, 100]).await {
            panic!("write: {err}");
        }
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_secs(4)).await;
            if stream.write_all(&[0]).await.is_err() {
                break;
            }
        }
        let mut probe = [0u8; 1];
        let closed = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut probe)).await;
        assert!(matches!(closed, Ok(Ok(0) | Err(_))), "{closed:?}");
    }

    // Saturation: past the in-flight cap a datagram is dropped and counted,
    // never queued.
    #[tokio::test]
    async fn udp_queries_past_the_in_flight_cap_are_dropped_and_counted() {
        let started = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&started);
        let stuck: Resolve = Arc::new(move |_query| {
            seen.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending())
        });
        let sockets = match bind(0) {
            Ok(sockets) => sockets,
            Err(err) => panic!("bind: {err:?}"),
        };
        let Some(addr) = sockets.local_addrs().into_iter().find(SocketAddr::is_ipv4) else {
            panic!("127.0.0.1 is always bound");
        };
        let counters = Arc::new(Counters::default());
        let _tasks = spawn(sockets, &stuck, &counters, &None);
        let client = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
            Ok(client) => client,
            Err(err) => panic!("client bind: {err}"),
        };
        // Fill the cap in small batches: a burst can overflow the kernel's
        // receive buffer first (Linux), and those datagrams never reach us.
        for _ in 0..500 {
            if started.load(Ordering::SeqCst) >= super::UDP_IN_FLIGHT {
                break;
            }
            for _ in 0..16 {
                if let Err(err) = client.send_to(&wire(&query(None)), addr).await {
                    panic!("send: {err}");
                }
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(started.load(Ordering::SeqCst), super::UDP_IN_FLIGHT);
        for _ in 0..200 {
            if counters.udp_dropped.load(Ordering::SeqCst) >= 1 {
                break;
            }
            if let Err(err) = client.send_to(&wire(&query(None)), addr).await {
                panic!("send: {err}");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(started.load(Ordering::SeqCst), super::UDP_IN_FLIGHT);
        assert!(counters.udp_dropped.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn binding_a_taken_port_is_port_in_use() {
        let taken = match std::net::UdpSocket::bind("127.0.0.1:0") {
            Ok(socket) => socket,
            Err(err) => panic!("bind: {err}"),
        };
        let port = match taken.local_addr() {
            Ok(addr) => addr.port(),
            Err(err) => panic!("local_addr: {err}"),
        };
        assert_eq!(bind(port).err(), Some(BindFailure::PortInUse));
    }

    // Aborting the served set frees the port at once (the sockets live only
    // in the listener tasks).
    #[tokio::test]
    async fn dropping_the_served_set_frees_the_port() {
        let (tasks, addr, _) = served();
        drop(tasks);
        tokio::task::yield_now().await;
        let mut rebound = None;
        for _ in 0..50 {
            if let Ok(sockets) = bind(addr.port()) {
                rebound = Some(sockets);
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(rebound.is_some(), "port {} still held", addr.port());
    }

    // T-305 batch 6: the source gate of the LAN listeners.

    /// Admits connections when `connect`, and `queries` queries in all.
    struct CountingGate {
        connect: bool,
        queries: AtomicUsize,
    }

    impl super::SourceGate for CountingGate {
        fn admit_query(&self, _peer: std::net::IpAddr) -> bool {
            self.queries
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                    left.checked_sub(1)
                })
                .is_ok()
        }

        fn admit_connection(&self, _peer: std::net::IpAddr) -> Option<Box<dyn Send>> {
            self.connect.then(|| Box::new(()) as Box<dyn Send>)
        }
    }

    fn served_behind(gate: &super::Gate) -> (tokio::task::JoinSet<()>, SocketAddr) {
        let sockets = match bind(0) {
            Ok(sockets) => sockets,
            Err(err) => panic!("bind port 0: {err:?}"),
        };
        let Some(addr) = sockets.local_addrs().into_iter().find(SocketAddr::is_ipv4) else {
            panic!("127.0.0.1 is always bound");
        };
        let counters = Arc::new(Counters::default());
        (spawn(sockets, &answering(1), &counters, gate), addr)
    }

    async fn udp_reply(addr: SocketAddr) -> Option<Message> {
        let client = match tokio::net::UdpSocket::bind("127.0.0.1:0").await {
            Ok(client) => client,
            Err(err) => panic!("client bind: {err}"),
        };
        if let Err(err) = client.send_to(&wire(&query(None)), addr).await {
            panic!("send: {err}");
        }
        let mut buf = [0u8; 1500];
        match tokio::time::timeout(Duration::from_millis(500), client.recv(&mut buf)).await {
            Ok(Ok(len)) => Some(decoded(buf.get(..len).unwrap_or_default())),
            _ => None,
        }
    }

    async fn closed_without_a_reply(stream: &mut tokio::net::TcpStream) -> bool {
        let mut probe = [0u8; 64];
        let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut probe)).await;
        matches!(read, Ok(Ok(0) | Err(_)))
    }

    #[tokio::test]
    async fn a_refused_source_gets_silence_on_udp_and_a_closed_tcp_connection() {
        let gate = Arc::new(CountingGate {
            connect: false,
            queries: AtomicUsize::new(0),
        });
        let (_tasks, addr) = served_behind(&Some(gate));
        assert!(udp_reply(addr).await.is_none());
        let mut stream = match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => stream,
            Err(err) => panic!("connect: {err}"),
        };
        // The query may or may not be written before the close lands.
        let mut framed = vec![0u8, 0];
        framed.extend_from_slice(&wire(&query(None)));
        drop(stream.write_all(&framed).await);
        assert!(closed_without_a_reply(&mut stream).await);
    }

    #[tokio::test]
    async fn a_source_over_its_rate_loses_udp_answers_and_its_tcp_connection() {
        let gate = Arc::new(CountingGate {
            connect: true,
            queries: AtomicUsize::new(3),
        });
        let (_tasks, addr) = served_behind(&Some(gate));
        assert!(udp_reply(addr).await.is_some());
        let mut stream = match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => stream,
            Err(err) => panic!("connect: {err}"),
        };
        tcp_exchange(&mut stream, &wire(&query(None))).await;
        tcp_exchange(&mut stream, &wire(&query(None))).await;
        // The budget is spent: the next query closes the connection.
        let Ok(len) = u16::try_from(wire(&query(None)).len()) else {
            panic!("fixture fits");
        };
        let mut framed = len.to_be_bytes().to_vec();
        framed.extend_from_slice(&wire(&query(None)));
        if let Err(err) = stream.write_all(&framed).await {
            panic!("write: {err}");
        }
        assert!(closed_without_a_reply(&mut stream).await);
        assert!(udp_reply(addr).await.is_none());
    }

    // The LAN listener speaks DNS only: an HTTP request on TCP 53 gets no
    // HTTP answer (its first two bytes read as a DNS length, never met).
    #[tokio::test(start_paused = true)]
    async fn http_on_the_dns_port_gets_no_http_answer() {
        let gate = Arc::new(CountingGate {
            connect: true,
            queries: AtomicUsize::new(usize::MAX),
        });
        let (_tasks, addr) = served_behind(&Some(gate));
        let mut stream = match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => stream,
            Err(err) => panic!("connect: {err}"),
        };
        if let Err(err) = stream
            .write_all(b"GET /admin/status HTTP/1.1\r\nHost: 192.168.1.10\r\n\r\n")
            .await
        {
            panic!("write: {err}");
        }
        let mut reply = Vec::new();
        let read = tokio::time::timeout(
            super::TCP_MESSAGE_TIMEOUT + Duration::from_secs(1),
            stream.read_to_end(&mut reply),
        )
        .await;
        assert!(matches!(read, Ok(Ok(_) | Err(_)) | Err(_)));
        assert!(reply.is_empty(), "{reply:?}");
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn the_lan_gate_on_a_real_listener_drops_unlisted_sources() {
        let parse = |text: &str| match text.parse::<crate::ip_prefix::IpPrefix>() {
            Ok(prefix) => prefix,
            Err(err) => panic!("{text}: {err}"),
        };
        let outside = Arc::new(crate::lan_gate::LanGate::new(vec![parse("10.0.0.0/8")]));
        let gate: super::Gate = Some(outside.clone());
        let (_tasks, addr) = served_behind(&gate);
        assert!(udp_reply(addr).await.is_none());
        assert_eq!(outside.acl_dropped(), 1);
        let inside = Arc::new(crate::lan_gate::LanGate::new(vec![parse("127.0.0.0/8")]));
        let gate: super::Gate = Some(inside.clone());
        let (_tasks, addr) = served_behind(&gate);
        assert!(udp_reply(addr).await.is_some());
        assert_eq!(inside.acl_dropped(), 0);
    }

    // T-305 batch 6: a LAN address that can't be bound is named, with its
    // error — the startup failure message depends on it.
    #[cfg(feature = "server")]
    #[tokio::test]
    async fn bind_addrs_names_the_address_that_failed() {
        let taken = match std::net::UdpSocket::bind("127.0.0.1:0") {
            Ok(taken) => taken,
            Err(err) => panic!("bind: {err}"),
        };
        let port = match taken.local_addr() {
            Ok(addr) => addr.port(),
            Err(err) => panic!("local_addr: {err}"),
        };
        let ip = std::net::IpAddr::from([127, 0, 0, 1]);
        match super::bind_addrs(&[ip], port) {
            Err((failed, err)) => {
                assert_eq!(failed, ip);
                assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
            }
            Ok(_) => panic!("a taken port must fail"),
        }
        drop(taken);
    }
    // T-312: a stream that buffers writes (TLS does) gets each answer
    // without waiting for the next query: the connection flushes.
    #[tokio::test]
    async fn each_answer_is_flushed_to_a_buffering_stream() {
        let (server, mut client) = tokio::io::duplex(4096);
        let connection = tokio::spawn(super::serve_tcp_connection(
            tokio::io::BufWriter::new(server),
            answering(1),
            None,
            std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
            super::Framing::Tcp,
        ));
        let reply = tokio::time::timeout(
            Duration::from_secs(2),
            tcp_exchange(&mut client, &wire(&query(None))),
        )
        .await;
        assert!(
            reply.is_ok_and(|reply| reply.metadata.id == 0x1234),
            "the answer stayed buffered"
        );
        connection.abort();
    }

    // T-312: DoT (RFC 7858) — TCP framing inside TLS with ALPN `dot`.

    #[cfg(feature = "server")]
    struct Dot {
        _tasks: tokio::task::JoinSet<()>,
        _dir: tempfile::TempDir,
        dir: std::path::PathBuf,
        addr: SocketAddr,
    }

    #[cfg(feature = "server")]
    fn served_dot(gate: &Arc<dyn super::SourceGate>, tls_connections: u32) -> Dot {
        let Ok(dir) = tempfile::tempdir() else {
            panic!("tempdir");
        };
        let localhost = std::net::IpAddr::V4(Ipv4Addr::LOCALHOST);
        let tls = match crate::lan_tls::load_or_generate(
            dir.path(),
            &[localhost],
            std::time::SystemTime::now(),
        ) {
            Ok(tls) => tls,
            Err(err) => panic!("LAN certificate: {err}"),
        };
        let listeners = match super::bind_tcp_addrs(&[localhost], 0) {
            Ok(listeners) => listeners,
            Err((_, err)) => panic!("bind: {err}"),
        };
        let Some(Ok(addr)) = listeners.first().map(tokio::net::TcpListener::local_addr) else {
            panic!("one listener");
        };
        let dot = super::DotTls {
            acceptor: tokio_rustls::TlsAcceptor::from(Arc::clone(&tls.dot)),
            handshake_timeout: Duration::from_millis(500),
            connections: Arc::new(crate::admission::ConnectionGate::new(tls_connections)),
        };
        let tasks = super::spawn_dot(listeners, &answering(1), gate, &dot);
        Dot {
            _tasks: tasks,
            dir: dir.path().to_path_buf(),
            _dir: dir,
            addr,
        }
    }

    #[cfg(feature = "server")]
    fn open_gate(queries: usize) -> Arc<dyn super::SourceGate> {
        Arc::new(CountingGate {
            connect: true,
            queries: AtomicUsize::new(queries),
        })
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn dot_answers_each_query_on_one_connection_and_pads_when_asked() {
        let dot = served_dot(&open_gate(100), 64);
        let mut stream = match crate::lan_tls::test_client(&dot.dir, &[b"dot"], dot.addr).await {
            Ok(stream) => stream,
            Err(err) => panic!("DoT handshake: {err}"),
        };
        assert_eq!(stream.get_ref().1.alpn_protocol(), Some(&b"dot"[..]));
        let mut padded = query(Some(1232));
        if let Some(edns) = padded.edns.as_mut() {
            edns.options_mut()
                .insert(hickory_proto::rr::rdata::opt::EdnsOption::Unknown(
                    12,
                    Vec::new(),
                ));
        }
        for id in [7u16, 8] {
            padded.metadata.id = id;
            let reply = tcp_exchange(&mut stream, &wire(&padded)).await;
            assert_eq!(reply.metadata.id, id);
            assert_eq!(wire(&reply).len() % crate::wire::RESPONSE_PADDING_BLOCK, 0);
        }
        // No Padding option in the query: none in the answer (RFC 7830 §3).
        let bare = tcp_exchange(&mut stream, &wire(&query(Some(1232)))).await;
        let has_padding = bare.edns.as_ref().is_some_and(|edns| {
            edns.options()
                .get(hickory_proto::rr::rdata::opt::EdnsCode::Padding)
                .is_some()
        });
        assert!(!has_padding);
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn dot_needs_its_alpn_when_one_is_offered() {
        let dot = served_dot(&open_gate(100), 64);
        let refused = crate::lan_tls::test_client(&dot.dir, &[b"h2"], dot.addr).await;
        assert!(refused.is_err(), "a DoH ALPN on the DoT port must fail");
        // No ALPN at all is still DoT (RFC 7858 predates ALPN `dot`).
        let mut stream = match crate::lan_tls::test_client(&dot.dir, &[], dot.addr).await {
            Ok(stream) => stream,
            Err(err) => panic!("handshake without ALPN: {err}"),
        };
        assert_eq!(
            tcp_exchange(&mut stream, &wire(&query(None)))
                .await
                .metadata
                .id,
            0x1234
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn a_refused_source_never_reaches_the_dot_handshake() {
        let refused: Arc<dyn super::SourceGate> = Arc::new(CountingGate {
            connect: false,
            queries: AtomicUsize::new(100),
        });
        let dot = served_dot(&refused, 64);
        assert!(crate::lan_tls::test_client(&dot.dir, &[b"dot"], dot.addr)
            .await
            .is_err());
        // A source with no query token left can't start a handshake either.
        let spent = served_dot(&open_gate(0), 64);
        assert!(
            crate::lan_tls::test_client(&spent.dir, &[b"dot"], spent.addr)
                .await
                .is_err()
        );
    }

    #[cfg(feature = "server")]
    #[tokio::test]
    async fn dot_connections_respect_the_lan_tls_limit_and_stalled_handshakes_end() {
        let dot = served_dot(&open_gate(100), 1);
        // A peer that never starts TLS holds the one slot only until the
        // handshake deadline.
        let mut stalled = match tokio::net::TcpStream::connect(dot.addr).await {
            Ok(stream) => stream,
            Err(err) => panic!("connect: {err}"),
        };
        let second = crate::lan_tls::test_client(&dot.dir, &[b"dot"], dot.addr).await;
        assert!(second.is_err(), "the limit of 1 is taken");
        assert!(closed_without_a_reply(&mut stalled).await);
        let third = crate::lan_tls::test_client(&dot.dir, &[b"dot"], dot.addr).await;
        assert!(third.is_ok(), "the slot came back: {:?}", third.err());
    }
}
