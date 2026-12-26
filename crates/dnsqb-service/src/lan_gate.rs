//! Who may query the server edition's LAN listeners (T-305 batch 6): the
//! `[lan] allow_from` ACL, a per-source token bucket, and a per-source TCP
//! connection cap. Checked on `recv_from` / `accept`, before anything is
//! decoded or any other state is touched; a refused datagram gets no
//! answer, a refused TCP connection is closed right after the kernel's
//! handshake (so a port scan still sees 53/tcp open).
//!
//! The bucket and connection tables are fixed arrays indexed by a keyed
//! hash of the source address, and for IPv6 a second set by its /64 (a
//! LAN is one /64; a host rotating its address stays inside it): O(1) per
//! packet, no eviction, bounded memory whatever the sources. Two sources
//! that land in the same slot share it — a stricter limit for both, never
//! a looser one.

use crate::ip_prefix::IpPrefix;
use crate::plain_dns::SourceGate;
use parking_lot::Mutex;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;

/// Slots in each bucket and connection table.
const SLOTS: usize = 4096;
/// Queries per second each source (IPv4 /32, IPv6 /128) may send, sustained.
const RATE_PER_SECOND: u64 = 100;
/// Queries a source may send in a burst.
const BURST: u64 = 200;
/// Queries per second one IPv6 /64 may send in all, sustained — a LAN is
/// one /64, so this is the whole IPv6 side of a network; it stops a host
/// that rotates its address from escaping [`RATE_PER_SECOND`].
const NETWORK_RATE_PER_SECOND: u64 = 1000;
/// Queries one IPv6 /64 may send in a burst.
const NETWORK_BURST: u64 = 2000;
/// TCP connections one source may hold at once (of the listener's 64).
const TCP_PER_SOURCE: u8 = 4;
/// TCP connections one IPv6 /64 may hold at once.
const TCP_PER_NETWORK: u8 = 16;
/// Tokens are counted in thousandths so a millisecond refills a whole
/// number of them.
const MILLI: u64 = 1000;

#[derive(Debug, Clone, Copy, Default)]
struct Bucket {
    milli_tokens: u64,
    /// `None`: never used, so full.
    refilled_at: Option<Instant>,
}

impl Bucket {
    /// Credits the whole milliseconds since the last refill and returns the
    /// tokens (in thousandths) now available, at most `burst`.
    fn refill(&mut self, now: Instant, rate_per_second: u64, burst: u64) -> u64 {
        let capacity = burst * MILLI;
        match self.refilled_at {
            None => {
                self.refilled_at = Some(now);
                self.milli_tokens = capacity;
            }
            Some(at) => {
                let elapsed_ms = u64::try_from(now.saturating_duration_since(at).as_millis())
                    .unwrap_or(u64::MAX);
                // Only whole milliseconds are credited, and only they move
                // the clock: the remainder carries over, so packets closer
                // together than a millisecond can't erase the refill.
                self.refilled_at = Some(
                    at.checked_add(Duration::from_millis(elapsed_ms))
                        .unwrap_or(now),
                );
                let refill = elapsed_ms.saturating_mul(rate_per_second * MILLI / 1000);
                self.milli_tokens = self.milli_tokens.saturating_add(refill).min(capacity);
            }
        }
        self.milli_tokens
    }
}

/// The two levels a source is counted at: itself, and for IPv6 its /64.
#[derive(Debug, Clone, Copy)]
struct Slots {
    host: usize,
    network: Option<usize>,
}

#[derive(Debug)]
struct Buckets {
    host: Vec<Bucket>,
    network: Vec<Bucket>,
}

#[derive(Debug)]
struct Connections {
    host: Vec<u8>,
    network: Vec<u8>,
}

/// The LAN listeners' gate. One per process, shared by every LAN socket.
#[derive(Debug)]
pub(crate) struct LanGate {
    allow_from: Vec<IpPrefix>,
    seed: RandomState,
    buckets: Mutex<Buckets>,
    connections: Arc<Mutex<Connections>>,
    acl_dropped: AtomicU64,
    rate_limited: AtomicU64,
}

/// A held TCP connection's per-source (and per-/64) slots; released on drop.
struct ConnectionSlot {
    connections: Arc<Mutex<Connections>>,
    slots: Slots,
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        let mut connections = self.connections.lock();
        if let Some(count) = connections.host.get_mut(self.slots.host) {
            *count = count.saturating_sub(1);
        }
        if let Some(count) = self
            .slots
            .network
            .and_then(|slot| connections.network.get_mut(slot))
        {
            *count = count.saturating_sub(1);
        }
    }
}

/// An IPv4-mapped IPv6 source is the IPv4 host it carries.
fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

impl LanGate {
    pub(crate) fn new(allow_from: Vec<IpPrefix>) -> Self {
        Self {
            allow_from,
            seed: RandomState::new(),
            buckets: Mutex::new(Buckets {
                host: vec![Bucket::default(); SLOTS],
                network: vec![Bucket::default(); SLOTS],
            }),
            connections: Arc::new(Mutex::new(Connections {
                host: vec![0; SLOTS],
                network: vec![0; SLOTS],
            })),
            acl_dropped: AtomicU64::new(0),
            rate_limited: AtomicU64::new(0),
        }
    }

    /// Queries dropped because the source is outside `allow_from`.
    pub(crate) fn acl_dropped(&self) -> u64 {
        self.acl_dropped.load(Ordering::Relaxed)
    }

    /// Queries dropped (or TCP connections closed) over the rate limit.
    pub(crate) fn rate_limited(&self) -> u64 {
        self.rate_limited.load(Ordering::Relaxed)
    }

    fn allowed(&self, ip: IpAddr) -> bool {
        let allowed = self.allow_from.iter().any(|prefix| prefix.contains(ip));
        if !allowed {
            self.acl_dropped.fetch_add(1, Ordering::Relaxed);
        }
        allowed
    }

    fn index(&self, key: (u8, u128)) -> usize {
        let hash = self.seed.hash_one(key);
        // `SLOTS` fits in u64 and the remainder is below it, so both
        // conversions hold; 0 is a valid slot either way.
        usize::try_from(hash % u64::try_from(SLOTS).unwrap_or(1)).unwrap_or(0)
    }

    /// `ip`'s slots: its own address, and for IPv6 its /64.
    fn slots(&self, ip: IpAddr) -> Slots {
        match ip {
            IpAddr::V4(v4) => Slots {
                host: self.index((4, u128::from(v4.to_bits()))),
                network: None,
            },
            IpAddr::V6(v6) => Slots {
                host: self.index((6, v6.to_bits())),
                network: Some(self.index((64, v6.to_bits() >> 64))),
            },
        }
    }

    /// Takes one token from `ip`'s bucket and, for IPv6, its /64's — both
    /// or neither.
    fn take_token(&self, ip: IpAddr) -> bool {
        let slots = self.slots(ip);
        let now = Instant::now();
        let mut buckets = self.buckets.lock();
        let Buckets { host, network } = &mut *buckets;
        let Some(host) = host.get_mut(slots.host) else {
            return false;
        };
        let host_ok = host.refill(now, RATE_PER_SECOND, BURST) >= MILLI;
        let mut network = match slots.network {
            Some(slot) => match network.get_mut(slot) {
                Some(bucket) => Some(bucket),
                None => return false,
            },
            None => None,
        };
        let network_ok = network.as_deref_mut().is_none_or(|bucket| {
            bucket.refill(now, NETWORK_RATE_PER_SECOND, NETWORK_BURST) >= MILLI
        });
        if host_ok && network_ok {
            host.milli_tokens -= MILLI;
            if let Some(bucket) = network {
                bucket.milli_tokens -= MILLI;
            }
            true
        } else {
            self.rate_limited.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

impl SourceGate for LanGate {
    fn admit_query(&self, peer: IpAddr) -> bool {
        let peer = canonical(peer);
        self.allowed(peer) && self.take_token(peer)
    }

    fn admit_connection(&self, peer: IpAddr) -> Option<Box<dyn Send>> {
        let peer = canonical(peer);
        if !self.allowed(peer) {
            return None;
        }
        let slots = self.slots(peer);
        let mut connections = self.connections.lock();
        let Connections { host, network } = &mut *connections;
        let host = host.get_mut(slots.host)?;
        let network = match slots.network {
            Some(slot) => Some(network.get_mut(slot)?),
            None => None,
        };
        if *host >= TCP_PER_SOURCE
            || network
                .as_ref()
                .is_some_and(|count| **count >= TCP_PER_NETWORK)
        {
            self.rate_limited.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        *host += 1;
        if let Some(count) = network {
            *count += 1;
        }
        drop(connections);
        Some(Box::new(ConnectionSlot {
            connections: Arc::clone(&self.connections),
            slots,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::{LanGate, BURST, NETWORK_BURST, RATE_PER_SECOND, TCP_PER_NETWORK, TCP_PER_SOURCE};
    use crate::plain_dns::SourceGate;
    use std::net::IpAddr;
    use std::time::Duration;

    fn ip(text: &str) -> IpAddr {
        match text.parse() {
            Ok(ip) => ip,
            Err(err) => panic!("{text}: {err}"),
        }
    }

    /// The first of `candidates` sharing no host slot (and, with
    /// `network_too`, no /64 slot) with any of `taken`: the seed is random,
    /// so a fixed second address would share a slot once in about 4096 runs.
    fn apart(gate: &LanGate, taken: &[IpAddr], candidates: &[&str], network_too: bool) -> IpAddr {
        let used: Vec<_> = taken.iter().map(|ip| gate.slots(*ip)).collect();
        for candidate in candidates.iter().map(|text| ip(text)) {
            let slots = gate.slots(candidate);
            if used.iter().all(|other| {
                other.host != slots.host
                    && (!network_too || other.network.is_none() || other.network != slots.network)
            }) {
                return candidate;
            }
        }
        panic!("every candidate shares a slot");
    }

    fn gate(prefixes: &[&str]) -> LanGate {
        LanGate::new(
            prefixes
                .iter()
                .map(|text| match text.parse() {
                    Ok(prefix) => prefix,
                    Err(err) => panic!("{text}: {err}"),
                })
                .collect(),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn only_allowed_sources_pass_and_mapped_ones_count_as_ipv4() {
        let gate = gate(&["192.168.1.0/24", "fd00::/64"]);
        assert!(gate.admit_query(ip("192.168.1.20")));
        assert!(gate.admit_query(ip("::ffff:192.168.1.21")));
        assert!(gate.admit_query(ip("fd00::5")));
        assert!(!gate.admit_query(ip("192.168.2.1")));
        assert!(!gate.admit_query(ip("::ffff:10.0.0.1")));
        assert!(!gate.admit_query(ip("fd00:0:0:1::5")));
        assert!(!gate.admit_query(ip("8.8.8.8")));
        assert_eq!(gate.acl_dropped(), 4);
        assert_eq!(gate.rate_limited(), 0);
        assert!(gate.admit_connection(ip("10.0.0.1")).is_none());
        assert_eq!(gate.acl_dropped(), 5);
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_is_allowed_then_the_rate_holds() {
        let gate = gate(&["10.0.0.0/8"]);
        let source = ip("10.0.0.7");
        for i in 0..BURST {
            assert!(gate.admit_query(source), "query {i} is inside the burst");
        }
        assert!(!gate.admit_query(source));
        assert_eq!(gate.rate_limited(), 1);
        // Another source has its own bucket.
        let other = apart(
            &gate,
            &[source],
            &["10.0.0.8", "10.0.0.9", "10.0.0.10"],
            true,
        );
        assert!(gate.admit_query(other));
        // A tenth of a second refills RATE / 10 tokens.
        tokio::time::advance(Duration::from_millis(100)).await;
        for _ in 0..RATE_PER_SECOND / 10 {
            assert!(gate.admit_query(source));
        }
        assert!(!gate.admit_query(source));
        // A long pause refills to the burst, never beyond.
        tokio::time::advance(Duration::from_secs(3600)).await;
        for _ in 0..BURST {
            assert!(gate.admit_query(source));
        }
        assert!(!gate.admit_query(source));
    }

    // A source sending faster than one packet per millisecond still gets
    // its sustained rate, not nothing: refused packets must not eat the
    // part-millisecond refill.
    #[tokio::test(start_paused = true)]
    async fn a_flood_faster_than_a_millisecond_still_gets_the_sustained_rate() {
        let gate = gate(&["10.0.0.0/8"]);
        let source = ip("10.0.0.7");
        for _ in 0..BURST {
            assert!(gate.admit_query(source));
        }
        let mut admitted: u64 = 0;
        for _ in 0..2000 {
            tokio::time::advance(Duration::from_micros(500)).await;
            if gate.admit_query(source) {
                admitted += 1;
            }
        }
        assert!(
            (RATE_PER_SECOND - 2..=RATE_PER_SECOND).contains(&admitted),
            "{admitted} admitted in one second"
        );
    }

    // A LAN is one /64: each IPv6 host has its own bucket, and the /64 as
    // a whole a wider one, so rotating addresses gains a host nothing past
    // the network's limit.
    #[tokio::test(start_paused = true)]
    async fn ipv6_hosts_are_limited_each_and_their_64_together() {
        let gate = gate(&["fd00::/48"]);
        for _ in 0..BURST {
            assert!(gate.admit_query(ip("fd00:0:0:1::1")));
        }
        assert!(!gate.admit_query(ip("fd00:0:0:1::1")));
        // Another host in the same /64 has its own bucket.
        let first = ip("fd00:0:0:1::1");
        let neighbour = apart(
            &gate,
            &[first],
            &["fd00:0:0:1::2", "fd00:0:0:1::3", "fd00:0:0:1::4"],
            false,
        );
        let other_network = apart(
            &gate,
            &[first],
            &["fd00:0:0:2::1", "fd00:0:0:3::1", "fd00:0:0:4::1"],
            true,
        );
        assert!(gate.admit_query(neighbour));
        // Rotating host bits drains only the /64's bucket.
        let mut admitted: u64 = 1 + BURST;
        for host in 5..20_000u32 {
            let source = IpAddr::from(std::net::Ipv6Addr::from(
                0xfd00_0000_0000_0001_0000_0000_0000_0000_u128 + u128::from(host),
            ));
            if gate.admit_query(source) {
                admitted += 1;
            }
        }
        assert_eq!(admitted, NETWORK_BURST);
        // Another /64 is untouched.
        assert!(gate.admit_query(other_network));
    }

    #[tokio::test(start_paused = true)]
    async fn ipv6_tcp_is_capped_per_host_and_per_64() {
        let gate = gate(&["fd00::/48"]);
        let first: Vec<_> = (0..TCP_PER_SOURCE)
            .map(|_| gate.admit_connection(ip("fd00:0:0:1::1")))
            .collect();
        assert!(first.iter().all(Option::is_some));
        assert!(gate.admit_connection(ip("fd00:0:0:1::1")).is_none());
        let mut held = Vec::new();
        for host in 2..100u16 {
            if let Some(slot) = gate.admit_connection(IpAddr::from(std::net::Ipv6Addr::new(
                0xfd00, 0, 0, 1, 0, 0, 0, host,
            ))) {
                held.push(slot);
            }
        }
        assert_eq!(held.len() + first.len(), usize::from(TCP_PER_NETWORK));
        let other_network = apart(
            &gate,
            &[ip("fd00:0:0:1::1")],
            &["fd00:0:0:2::1", "fd00:0:0:3::1", "fd00:0:0:4::1"],
            true,
        );
        assert!(gate.admit_connection(other_network).is_some());
        drop(first);
        assert!(gate.admit_connection(ip("fd00:0:0:1::1")).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn tcp_connections_per_source_are_capped_and_released() {
        let gate = gate(&["10.0.0.0/8"]);
        let source = ip("10.0.0.7");
        let held: Vec<_> = (0..TCP_PER_SOURCE)
            .map(|_| gate.admit_connection(source))
            .collect();
        assert!(held.iter().all(Option::is_some));
        assert!(gate.admit_connection(source).is_none());
        let other = apart(
            &gate,
            &[source],
            &["10.0.0.8", "10.0.0.9", "10.0.0.10"],
            true,
        );
        assert!(gate.admit_connection(other).is_some());
        drop(held);
        assert!(gate.admit_connection(source).is_some());
    }
}
