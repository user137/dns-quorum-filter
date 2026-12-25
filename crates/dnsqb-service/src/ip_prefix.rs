//! An IP network prefix (`192.168.1.0/24`, `fd00::/8`) and the one bit test
//! every prefix match in this crate goes through: the T-175 sinkhole
//! prefixes and the server's `[lan] allow_from` (T-305 batch 6).

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// Whether `ip` is inside `net/prefix` (same family only). XOR then count
/// leading equal bits — no shift, so there is no `<< 32` / `<< 128`
/// overflow path and nothing about `WIDTH - prefix` to prove from the line.
pub(crate) fn net_contains(net: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(net), IpAddr::V4(ip)) => {
            (ip.to_bits() ^ net.to_bits()).leading_zeros() >= u32::from(prefix)
        }
        (IpAddr::V6(net), IpAddr::V6(ip)) => {
            (ip.to_bits() ^ net.to_bits()).leading_zeros() >= u32::from(prefix)
        }
        _ => false,
    }
}

/// A network prefix with no host bits set, parsed from `addr/len`.
/// IPv4-mapped IPv6 networks are refused: a v4 range is written as v4.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpPrefix {
    addr: IpAddr,
    len: u8,
}

/// Why a prefix string was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum IpPrefixError {
    /// Not `address/length`.
    #[error("not address/length")]
    Syntax,
    /// The length is larger than the address family allows.
    #[error("prefix length out of range")]
    Length,
    /// Bits after the prefix length are set (`192.168.1.10/24`).
    #[error("host bits set after the prefix length")]
    HostBits,
    /// An IPv4-mapped IPv6 network (`::ffff:0:0/96` and inside it).
    #[error("IPv4-mapped IPv6 network; write the IPv4 range")]
    Ipv4Mapped,
}

impl IpPrefix {
    /// `::/128`, which no source address equals — the fail-closed value
    /// for a constant table entry that failed to build.
    #[cfg(feature = "server")]
    pub(crate) const NONE: Self = Self {
        addr: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        len: 128,
    };

    /// The network address.
    #[must_use]
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// The prefix length.
    #[must_use]
    pub fn prefix_len(&self) -> u8 {
        self.len
    }

    /// Whether `ip` is inside this prefix (same family only).
    #[must_use]
    pub fn contains(&self, ip: IpAddr) -> bool {
        net_contains(self.addr, self.len, ip)
    }

    /// Whether every address of `other` is inside this prefix.
    #[must_use]
    pub fn covers(&self, other: &Self) -> bool {
        other.len >= self.len && self.contains(other.addr)
    }

    /// A prefix built from a constant table; `None` if `len` is too long or
    /// host bits are set.
    pub(crate) fn new(addr: IpAddr, len: u8) -> Option<Self> {
        let width = if addr.is_ipv4() { 32 } else { 128 };
        if len > width {
            return None;
        }
        // The address must equal itself masked to `len`: every address
        // that shares the first `len` bits with it and has zero host bits.
        let masked = match addr {
            IpAddr::V4(v4) => {
                let bits = v4.to_bits();
                let host = u32::MAX.checked_shr(u32::from(len)).unwrap_or(0);
                IpAddr::V4((bits & !host).into())
            }
            IpAddr::V6(v6) => {
                let bits = v6.to_bits();
                let host = u128::MAX.checked_shr(u32::from(len)).unwrap_or(0);
                IpAddr::V6((bits & !host).into())
            }
        };
        (masked == addr).then_some(Self { addr, len })
    }
}

impl IpPrefixError {
    /// A fixed, human-readable reason.
    #[must_use]
    pub fn reason(self) -> &'static str {
        match self {
            Self::Syntax => "not address/length",
            Self::Length => "prefix length out of range",
            Self::HostBits => "host bits set after the prefix length; write the network address",
            Self::Ipv4Mapped => "an IPv4-mapped IPv6 network; write the IPv4 range",
        }
    }
}

impl FromStr for IpPrefix {
    type Err = IpPrefixError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (addr, len) = text.split_once('/').ok_or(IpPrefixError::Syntax)?;
        let addr: IpAddr = addr.parse().map_err(|_| IpPrefixError::Syntax)?;
        // Digits only: `u8::from_str` would also take a leading `+`.
        if len.is_empty() || len.len() > 3 || !len.bytes().all(|b| b.is_ascii_digit()) {
            return Err(IpPrefixError::Syntax);
        }
        let len: u8 = len.parse().map_err(|_| IpPrefixError::Length)?;
        if let IpAddr::V6(v6) = addr {
            if v6.to_ipv4_mapped().is_some() {
                return Err(IpPrefixError::Ipv4Mapped);
            }
        }
        let width = if addr.is_ipv4() { 32 } else { 128 };
        if len > width {
            return Err(IpPrefixError::Length);
        }
        Self::new(addr, len).ok_or(IpPrefixError::HostBits)
    }
}

impl fmt::Display for IpPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

#[cfg(test)]
mod tests {
    use super::{IpPrefix, IpPrefixError};
    use std::net::IpAddr;

    fn prefix(text: &str) -> IpPrefix {
        match text.parse() {
            Ok(prefix) => prefix,
            Err(err) => panic!("{text}: {err}"),
        }
    }

    fn ip(text: &str) -> IpAddr {
        match text.parse() {
            Ok(ip) => ip,
            Err(err) => panic!("{text}: {err}"),
        }
    }

    #[test]
    fn a_prefix_contains_exactly_its_range() {
        let net = prefix("192.168.1.0/24");
        assert!(net.contains(ip("192.168.1.0")));
        assert!(net.contains(ip("192.168.1.255")));
        assert!(!net.contains(ip("192.168.2.0")));
        assert!(!net.contains(ip("192.168.0.255")));
        assert!(!net.contains(ip("::ffff:192.168.1.1")));
        let v6 = prefix("fd00:1:2::/48");
        assert!(v6.contains(ip("fd00:1:2:ffff::1")));
        assert!(!v6.contains(ip("fd00:1:3::1")));
        assert!(prefix("0.0.0.0/0").contains(ip("203.0.113.1")));
        assert!(prefix("10.0.0.1/32").contains(ip("10.0.0.1")));
        assert!(!prefix("10.0.0.1/32").contains(ip("10.0.0.2")));
        assert!(prefix("::1/128").contains(ip("::1")));
    }

    #[test]
    fn covers_needs_the_whole_range_inside() {
        let ten = prefix("10.0.0.0/8");
        assert!(ten.covers(&prefix("10.1.0.0/16")));
        assert!(ten.covers(&ten));
        assert!(!ten.covers(&prefix("10.0.0.0/7")));
        assert!(!ten.covers(&prefix("0.0.0.0/0")));
        assert!(!ten.covers(&prefix("11.0.0.0/16")));
        assert!(!ten.covers(&prefix("fd00::/8")));
    }

    #[test]
    fn malformed_prefixes_are_refused_with_their_reason() {
        let cases = [
            ("192.168.1.0", IpPrefixError::Syntax),
            ("192.168.1.0/", IpPrefixError::Syntax),
            ("192.168.1.0/+24", IpPrefixError::Syntax),
            ("192.168.1.0/024x", IpPrefixError::Syntax),
            ("192.168.1/24", IpPrefixError::Syntax),
            ("lan/24", IpPrefixError::Syntax),
            ("192.168.1.0/33", IpPrefixError::Length),
            ("fd00::/129", IpPrefixError::Length),
            ("192.168.1.0/999", IpPrefixError::Length),
            ("192.168.1.10/24", IpPrefixError::HostBits),
            ("fd00::1/64", IpPrefixError::HostBits),
            ("::ffff:192.168.1.0/120", IpPrefixError::Ipv4Mapped),
        ];
        for (text, expected) in cases {
            assert_eq!(text.parse::<IpPrefix>(), Err(expected), "{text}");
        }
    }

    #[test]
    fn display_round_trips() {
        for text in ["192.168.1.0/24", "fd00::/8", "10.0.0.1/32", "0.0.0.0/0"] {
            assert_eq!(prefix(text).to_string(), text);
        }
    }
}
