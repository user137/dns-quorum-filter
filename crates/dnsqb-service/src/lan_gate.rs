//! Who may query the server edition's LAN listeners (T-305 batch 6): the
//! `[lan] allow_from` ACL, a per-source token bucket, and a per-source TCP
//! connection cap. Checked on `recv_from` / `accept`, before anything is
//! decoded or any other state is touched; a refusal sends nothing.
//!
//! The bucket and connection tables are fixed arrays indexed by a keyed
//! hash of the source (/32 for IPv4, /64 for IPv6): O(1) per packet, no
//! eviction, bounded memory whatever the sources. Two sources that land in
//! the same slot share it — a stricter limit for both, never a looser one.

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

/// Slots in the bucket and connection tables.
const SLOTS: usize = 4096;
/// Queries per second each source may send, sustained.
const RATE_PER_SECOND: u64 = 100;
/// Queries a source may send in a burst.
const BURST: u64 = 200;
/// TCP connections one source may hold at once (of the listener's 64).
const TCP_PER_SOURCE: u8 = 4;
/// Tokens are counted in thousandths so a millisecond refills a whole
/// number of them.
const MILLI: u64 = 1000;

#[derive(Debug, Clone, Copy, Default)]
struct Bucket {
    milli_tokens: u64,
    /// `None`: never used, so full.
    refilled_at: Option<Instant>,
}

/// The LAN listeners' gate. One per process, shared by every LAN socket.
#[derive(Debug)]
pub(crate) struct LanGate {
    allow_from: Vec<IpPrefix>,
    seed: RandomState,
    buckets: Mutex<Vec<Bucket>>,
    connections: Arc<Mutex<Vec<u8>>>,
    acl_dropped: AtomicU64,
    rate_limited: AtomicU64,
}

/// A held per-source TCP slot; released on drop.
struct ConnectionSlot {
    connections: Arc<Mutex<Vec<u8>>>,
    slot: usize,
}

impl Drop for ConnectionSlot {
    fn drop(&mut self) {
        if let Some(count) = self.connections.lock().get_mut(self.slot) {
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
            buckets: Mutex::new(vec![Bucket::default(); SLOTS]),
            connections: Arc::new(Mutex::new(vec![0; SLOTS])),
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

    /// The table slot of `ip`'s /32 or /64.
    fn slot(&self, ip: IpAddr) -> usize {
        let hash = match ip {
            IpAddr::V4(v4) => self.seed.hash_one((4u8, v4.to_bits())),
            IpAddr::V6(v6) => self.seed.hash_one((6u8, v6.to_bits() >> 64)),
        };
        // `SLOTS` fits in u64 and the remainder is below it, so both
        // conversions hold; 0 is a valid slot either way.
        usize::try_from(hash % u64::try_from(SLOTS).unwrap_or(1)).unwrap_or(0)
    }

    /// Takes one token from `ip`'s bucket.
    fn take_token(&self, ip: IpAddr) -> bool {
        let slot = self.slot(ip);
        let now = Instant::now();
        let mut buckets = self.buckets.lock();
        let Some(bucket) = buckets.get_mut(slot) else {
            return false;
        };
        let capacity = BURST * MILLI;
        let available = match bucket.refilled_at {
            None => {
                bucket.refilled_at = Some(now);
                capacity
            }
            Some(at) => {
                let elapsed_ms = u64::try_from(now.saturating_duration_since(at).as_millis())
                    .unwrap_or(u64::MAX);
                // Only whole milliseconds are credited, and only they move
                // the clock: the remainder carries over, so packets closer
                // together than a millisecond can't erase the refill.
                bucket.refilled_at = Some(
                    at.checked_add(Duration::from_millis(elapsed_ms))
                        .unwrap_or(now),
                );
                let refill = elapsed_ms.saturating_mul(RATE_PER_SECOND * MILLI / 1000);
                bucket.milli_tokens.saturating_add(refill).min(capacity)
            }
        };
        if available >= MILLI {
            bucket.milli_tokens = available - MILLI;
            true
        } else {
            bucket.milli_tokens = available;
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
        let slot = self.slot(peer);
        let mut connections = self.connections.lock();
        let count = connections.get_mut(slot)?;
        if *count >= TCP_PER_SOURCE {
            self.rate_limited.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        *count += 1;
        Some(Box::new(ConnectionSlot {
            connections: Arc::clone(&self.connections),
            slot,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::{LanGate, BURST, RATE_PER_SECOND, TCP_PER_SOURCE};
    use crate::plain_dns::SourceGate;
    use std::net::IpAddr;
    use std::time::Duration;

    fn ip(text: &str) -> IpAddr {
        match text.parse() {
            Ok(ip) => ip,
            Err(err) => panic!("{text}: {err}"),
        }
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
        // Another source has its own bucket (unless it shares the slot,
        // which a random seed makes vanishingly unlikely for two hosts).
        assert!(gate.admit_query(ip("10.0.0.8")));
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

    #[tokio::test(start_paused = true)]
    async fn an_ipv6_source_is_limited_per_64() {
        let gate = gate(&["fd00::/48"]);
        for _ in 0..BURST {
            assert!(gate.admit_query(ip("fd00:0:0:1::1")));
        }
        // Same /64, other host bits: same bucket.
        assert!(!gate.admit_query(ip("fd00:0:0:1::ffff")));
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
        assert!(gate.admit_connection(ip("10.0.0.8")).is_some());
        drop(held);
        assert!(gate.admit_connection(source).is_some());
    }
}
